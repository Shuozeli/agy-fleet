#!/usr/bin/env python3
"""Read-only health/quota/failure monitor for the live agy-fleet deployment.

Prints a compact snapshot plus ALERTS/NOTICES. State of the previous run is kept
in data/monitor-state.json so failures/zero-artifact jobs are reported once.
Exit code: 0 = no alerts, 1 = alerts present, 2 = snapshot itself failed.
"""
from __future__ import annotations

import datetime as dt
import json
import os
import subprocess
import sys
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DB = ROOT / "data" / "fleet.db"
STATE = ROOT / "data" / "monitor-state.json"
BASE = os.environ.get("FLEET_HTTP_BASE", "http://127.0.0.1:18080")
WORKERS = [f"agy-worker-{i:02d}" for i in range(1, 6)]


def parse_dt(value: str | None) -> dt.datetime | None:
    if not value:
        return None
    try:
        parsed = dt.datetime.fromisoformat(value.strip().replace("Z", "+00:00"))
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=dt.timezone.utc)
        return parsed.astimezone(dt.timezone.utc)
    except Exception:
        return None


def run(cmd: list[str], timeout: float = 10) -> tuple[int, str]:
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        return p.returncode, (p.stdout or "") + (p.stderr or "")
    except Exception as e:  # noqa: BLE001
        return 127, str(e)


def main() -> int:
    now = dt.datetime.now(dt.timezone.utc)
    local = dt.datetime.now().astimezone()
    alerts: list[str] = []
    notices: list[str] = []

    try:
        previous = json.loads(STATE.read_text()) if STATE.exists() else {}
    except Exception:
        previous = {}
    last_check = parse_dt(previous.get("last_check")) or (now - dt.timedelta(minutes=15))
    if last_check > now:
        last_check = now - dt.timedelta(minutes=15)

    print(f"[agy-fleet monitor] {now.strftime('%Y-%m-%dT%H:%M:%SZ')} local={local.strftime('%Y-%m-%d %H:%M:%S %Z')}")
    print(f"window_since={last_check.strftime('%Y-%m-%dT%H:%M:%SZ')}")

    # --- containers -----------------------------------------------------------
    rc, out = run(["docker", "ps", "-a", "--filter", "name=agy-fleet", "--format", "{{.Names}}|{{.State}}|{{.Status}}"])
    if rc != 0:
        alerts.append(f"docker ps failed: {out.strip()[:200]}")
        containers = []
    else:
        containers = [line.split("|", 2) for line in out.strip().splitlines() if line.strip()]
    expected = ["agy-fleet-fleet-controller-1"] + [f"agy-fleet-{w}-1" for w in WORKERS]
    names = {c[0] for c in containers if len(c) >= 3}
    running = [c for c in containers if len(c) >= 3 and c[1] == "running"]
    print(f"containers={len(running)}/{len(expected)} running")
    for name in expected:
        if name not in names:
            alerts.append(f"missing container: {name}")
        else:
            c = next(x for x in containers if x[0] == name)
            if len(c) >= 3 and c[1] != "running":
                alerts.append(f"container not running: {name} state={c[1]} status={c[2]}")
    restarts: dict[str, int] = {}
    for w in WORKERS:
        crc, cout = run(["docker", "inspect", f"agy-fleet-{w}-1", "--format", "{{.RestartCount}}|{{.State.OOMKilled}}"])
        if crc == 0 and "|" in cout:
            parts = cout.strip().split("|", 1)
            try:
                restarts[w] = int(parts[0])
            except ValueError:
                restarts[w] = -1
            if parts[1].strip() == "true":
                alerts.append(f"{w}: container OOMKilled=true")
            if restarts[w] > 0:
                alerts.append(f"{w}: container RestartCount={restarts[w]}")
        else:
            restarts[w] = -1

    # --- controller HTTP ------------------------------------------------------
    def get_json(path: str):
        with urllib.request.urlopen(BASE + path, timeout=5) as resp:
            return json.load(resp)

    health_ok = False
    try:
        health = get_json("/healthz")
        health_ok = health.get("status") == "ok"
    except Exception as e:  # noqa: BLE001
        alerts.append(f"healthz failed: {e}")
    print(f"healthz={'ok' if health_ok else 'FAIL'}")

    pool = None
    try:
        pool = get_json("/api/pool/status")
    except Exception as e:  # noqa: BLE001
        alerts.append(f"/api/pool/status failed: {e}")

    # --- sqlite (read-only) ---------------------------------------------------
    if not DB.exists():
        alerts.append(f"database missing: {DB}")
        rows_jobs, rows_blocks = [], []
    else:
        import sqlite3

        con = sqlite3.connect(f"file:{DB}?mode=ro", uri=True, timeout=5)
        con.row_factory = sqlite3.Row
        rows_jobs = con.execute(
            """
            SELECT j.job_id, j.batch_id, j.worker_id, j.status, j.attempt, j.timeout_seconds,
                   j.created_at, j.finished_at, j.error_message,
                   (SELECT COUNT(*) FROM assets a WHERE a.job_id = j.job_id) AS assets,
                   COALESCE(b.game_project, '') AS project
            FROM jobs j LEFT JOIN batches b ON b.batch_id = j.batch_id
            ORDER BY j.created_at DESC
            """
        ).fetchall()
        rows_blocks = con.execute(
            "SELECT worker_id, blocked_until, source_job_id, reason, detected_at FROM worker_quota_blocks ORDER BY worker_id"
        ).fetchall()
        con.close()

    if pool:
        print(
            "pool: queued={queued_jobs} running={running_jobs} eligible={eligible}/{total} "
            "available={available_slots}/{total_capacity} blocked={quota_blocked_workers}".format(
                eligible=sum(1 for w in pool.get("workers", []) if w.get("eligible")),
                total=len(pool.get("workers", [])),
                **pool,
            )
        )
        for w in pool.get("workers", []):
            print(
                f"  {w.get('worker_id')}: {w.get('auth_status')}/{w.get('connection_state')} "
                f"eligible={w.get('eligible')} active={w.get('active_jobs')} avail={w.get('available_slots')} "
                f"quota_blocked={w.get('quota_blocked')} until={w.get('quota_blocked_until') or '-'} "
                f"retry_after={w.get('quota_retry_after_seconds')}s restarts={restarts.get(str(w.get('worker_id')), '?')}"
            )
            if w.get("auth_status") != "READY":
                alerts.append(f"{w.get('worker_id')}: auth_status={w.get('auth_status')}")
            if w.get("connection_state") != "ONLINE":
                alerts.append(f"{w.get('worker_id')}: connection_state={w.get('connection_state')}")
        if pool.get("available_slots", 0) == 0:
            notices.append("all workers are quota-blocked / no available slots")
        if pool.get("queued_jobs", 0) > 0 and pool.get("available_slots", 0) > 0:
            notices.append(f"queued_jobs={pool['queued_jobs']} while {pool['available_slots']} slots available (check scheduling)")

    active_blocks = [b for b in rows_blocks if (parse_dt(b["blocked_until"]) or now) > now and (parse_dt(b["detected_at"]) or dt.datetime.min.replace(tzinfo=dt.timezone.utc)).astimezone(dt.timezone.utc) <= now]
    print(f"quota_blocks: {len(active_blocks)} active of {len(rows_blocks)} rows")
    for b in active_blocks:
        until = parse_dt(b["blocked_until"])
        secs = int((until - now).total_seconds()) if until else -1
        detect = parse_dt(b["detected_at"])
        label = f"{b['worker_id']}: blocked_until={b['blocked_until']} retry_after={secs}s source_job={str(b['source_job_id'])[:8]}"
        if detect and detect > last_check:
            notices.append("NEW " + label)
        else:
            print(f"  {label}")

    # --- job window -----------------------------------------------------------
    new_jobs = [j for j in rows_jobs if (parse_dt(j["created_at"]) or dt.datetime.min.replace(tzinfo=dt.timezone.utc)) > last_check]
    new_terminal = [j for j in new_jobs if j["status"] in ("COMPLETED", "FAILED", "CANCELLED", "DENIED")]
    new_failed = [j for j in new_terminal if j["status"] in ("FAILED", "CANCELLED", "DENIED") or int(j["assets"]) == 0]
    new_completed = [j for j in new_terminal if j not in new_failed]
    print(f"new_jobs_since_last_check: total={len(new_jobs)} ok={len(new_completed)} failed_or_empty={len(new_failed)}")
    for j in new_failed:
        alerts.append(
            f"job {str(j['job_id'])[:8]} project={j['project']} worker={j['worker_id']} "
            f"status={j['status']} attempt={j['attempt']} assets={j['assets']} error={str(j['error_message'] or '')[:140]}"
        )
    for j in new_jobs:
        if j["status"] in ("COMPLETED", "FAILED", "CANCELLED", "DENIED"):
            continue
        created = parse_dt(j["created_at"])
        tmo = int(j["timeout_seconds"] or 0) or 300
        age = (now - created).total_seconds() if created else 0
        if age > tmo + 120:
            alerts.append(
                f"STUCK job {str(j['job_id'])[:8]} worker={j['worker_id']} status={j['status']} age={int(age)}s > timeout+120s"
            )
    active = [j for j in rows_jobs if j["status"] in ("QUEUED", "RUNNING", "GENERATING", "AWAITING_APPROVAL")]
    if active:
        print("active_jobs=" + ", ".join(f"{str(j['job_id'])[:8]}:{j['worker_id']}:{j['status']}:age{int((now-(parse_dt(j['created_at']) or now)).total_seconds())}s" for j in active))

    # --- controller recent warnings/errors -----------------------------------
    since = last_check.strftime("%Y-%m-%dT%H:%M:%SZ")
    lrc, lout = run(["docker", "logs", f"--since", since, "agy-fleet-fleet-controller-1"], timeout=10)
    if lrc == 0:
        bad = []
        for line in lout.splitlines():
            clean = line
            # strip ANSI
            import re
            clean = re.sub(r"\x1b\[[0-9;]*m", "", clean)
            if " WARN " in clean or " ERROR " in clean:
                bad.append(clean.strip())
        if bad:
            notices.append(f"controller WARN/ERROR lines since last check: {len(bad)} (latest: {bad[-1][:180]})")

    for n in notices:
        print("NOTICE:", n)
    if alerts:
        print("ALERTS:")
        for a in alerts:
            print("  -", a)
    else:
        print("ALERTS: none")

    try:
        STATE.write_text(json.dumps({"last_check": now.strftime("%Y-%m-%dT%H:%M:%SZ")}))
    except Exception as e:  # noqa: BLE001
        print(f"WARN could not write monitor state: {e}")
    return 1 if alerts else 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as exc:  # noqa: BLE001
        print(f"MONITOR_CRASHED: {type(exc).__name__}: {exc}")
        sys.exit(2)
