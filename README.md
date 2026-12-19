# agy-fleet — Self-Hosted Antigravity Worker Fleet & Image-Generation Gateway (Rust)

Lightweight, containerized **Happy-Coder-style agent proxy and central image-generation audit controller** built in Rust (`tonic` gRPC, `axum` Web UI, embedded `SQLite` WAL, atomic local file vault, and `portable-pty`).

> **Unofficial project — not affiliated with or endorsed by Google, Antigravity, or any other vendor mentioned here.**
> Use it only with accounts, credentials, and workloads you are authorized to operate, and comply with all applicable
> terms of service and laws. See [Security & Responsible Use](#security--responsible-use).

> **Status:** early-stage (`0.1.0`). Interfaces may change between minor versions.

## Architecture

- **`fleet-controller`** (`crates/fleet-controller`): Central gRPC hub (`:8443`) + embedded Studio Web Dashboard & HMAC-signed asset file server (`:8080`). Stores all jobs, events, workers, and audited asset metadata in **SQLite (WAL)** (`/data/fleet.db`) and saves every generated PNG atomically into `/data/assets/` with an immutable `.audit.json` sidecar.
- **`agy-proxy`** (`crates/agy-proxy`): Runs inside each employee's Docker container alongside the **unmodified `agy` CLI**. Opens a persistent outbound gRPC tunnel (`ConnectWorker`) to `fleet-controller`, runs `agy -p --output-format stream-json` for structured job progress & cancellation, runs `agy login --no-browser` in a PTY for 3-click self-service onboarding, supports `AttachTerminal` interactive PTY/tmux sessions, and exposes a local Unix socket (`/tmp/agy-proxy.sock`) for `agy-audit-hook`.
- **`agy-audit-hook`** (`crates/agy-audit-hook`): Lightweight binary wired into read-only `~/.gemini/config/hooks.json` (`UserPromptSubmit`, `PreToolUse`, `PostToolUse`, `Stop`). Enforces studio policy & Happy-style approval gates and automatically uploads every generated PNG to `fleet-controller`.
- **`fleetctl`** (`crates/fleetctl`): CLI for employees & art directors (`ls`, `login`, `logout`, `submit`, `watch`, `approve`, `cancel`, `attach`, `audit`, `download`, `review`).

### 1-to-1 Seat Isolation

Every RPC verifies the caller's Workspace identity (HS256/RS256 OIDC JWT, or opt-in dev headers) and binds execution, login, and terminal attachment strictly 1-to-1 to that employee's own worker container—no cross-employee seat pooling.

### Shared Worker Pool API (No Employee Role, Dynamic Sharding)

In addition to the 1-to-1 employee APIs above, `fleet-controller` exposes a separate
**shared pool** API that treats every connected, `READY` worker as one pool. It has
**no authentication, no employee identity and no role/seat binding** (intended for a
trusted internal network); `client_label` is an optional free-form string stored only
for traceability.

- **gRPC**: `agyfleet.v1.PoolService` on the same `:8443` port
  - `SubmitPoolBatch(PoolBatchRequest) returns (PoolBatchHandle)`
  - `WatchPoolBatchProgress(PoolBatchRef) returns (stream ProgressEvent)`
  - `GetPoolJob(PoolJobRef) returns (PoolJobStatus)` (includes signed asset download URLs)
  - `CancelPoolJob(PoolJobRef) returns (PoolJobStatus)`
  - `GetPoolStatus(Empty) returns (PoolStats)` (per-worker load, queue depth, capacity)
- **HTTP** (same `:8080` port, no auth headers):
  - `POST /api/pool/batches` — submit a batch; one independently schedulable job per prompt
  - `GET  /api/pool/jobs/:job_id` — status, placement, attempt count, produced assets
  - `POST /api/pool/jobs/:job_id/cancel` — cancel queued or running shard
  - `GET  /api/pool/batches/:batch_id` — all shard statuses in a batch
  - `GET  /api/pool/status` — per-worker load/capacity and pool queue depth
  - `POST /api/pool/workers/:worker_id/quota/reset` — operator override to clear a quota circuit

```bash
# Submit three prompts to the shared pool (no Authorization header needed)
curl -sS -X POST http://127.0.0.1:8080/api/pool/batches \
  -H 'content-type: application/json' \
  -d '{
    "game_project": "aurora",
    "client_label": "render-farm",
    "timeout_seconds": 300,
    "prompts": [
      {"label": "v1", "prompt": "isometric forest knight sprite"},
      {"label": "v2", "prompt": "isometric forest archer sprite"},
      {"label": "v3", "prompt": "isometric forest mage sprite"}
    ]
  }'

curl -sS http://127.0.0.1:8080/api/pool/jobs/<job_id>
curl -sS http://127.0.0.1:8080/api/pool/status
```

Scheduling semantics:

- **Per-prompt/job dynamic sharding**: each prompt becomes its own job and is dispatched
  independently. A worker is eligible when its tunnel is connected and `auth_status == READY`;
  its effective capacity is `min(worker.max_concurrency, policy.max_parallel_per_worker)`.
  The scheduler picks the least-loaded eligible worker by `active_jobs / capacity`
  (ties: fewer active jobs, then round-robin). Active employee-batch jobs count toward
  the same worker capacity, so the pool never oversubscribes a seat.
- **Global queue**: when all eligible workers are at capacity, overflow jobs stay `QUEUED`
  in one shared FIFO queue. Any slot release (job completion, cancel, worker connect/auth
  becoming `READY`) wakes the scheduler. With no connected `READY` worker, submission is
  rejected with gRPC `UNAVAILABLE` / HTTP `503`.
- **Conversation affinity**: a batch may pass `conversation_id`. If that conversation is
  known to the pool, every job in the batch is pinned to its owning worker (and queued if
  that worker is momentarily full; if the owner is offline/not `READY` the request is
  rejected). A new conversation's generated id is recorded against the worker that ran it,
  so the next request carrying that id sticks to the same seat. Conversations are stored in
  SQLite (`conversation_owners`) and survive controller restarts. Passing an unknown
  `conversation_id` attempts it on the next scheduled worker and records ownership.
- **One automatic retry on disconnect**: if a worker's tunnel drops while a fresh-session
  pool job is in flight, the controller requeues the shard and dispatches it once more to
  another available worker (`attempt` becomes `2`). A second disconnect marks it `FAILED`.
  Affinity-pinned jobs (continuing an existing conversation) are **not** moved to another
  seat on disconnect because the conversation lives on the original worker; they fail with
  an explicit affinity error instead. Worker-reported job failures/timeouts are not retried.
- **Results**: `GetPoolJob` / `GET /api/pool/jobs/:job_id` returns the produced assets with
  HMAC-signed download URLs. Assets remain visible in the regular audit vault/dashboard,
  attributed to the worker seat that actually generated them. Pool jobs are isolated from
  the employee seat APIs: they cannot be watched/cancelled through `ImageGenService` by an
  employee, and pool endpoints refuse non-pool ids.
- **Approval caveat**: pool jobs follow worker-side hook configuration. If workers run with
  `AGY_REQUIRE_PRE_TOOL_APPROVAL=true`, a pool shard will wait in `AWAITING_APPROVAL`; there
  is currently no pool-level approval endpoint (run pool workers with approval disabled).

### Public Image Generation API (Sanitized Facade)

For external callers and agents that should see only a plain image generation API, expose
the product-style facade instead of the internal `/api/pool/*` routes:

- `POST /v1/images/generations` — body `{"prompt": "...", "project"?: "...", "timeout_seconds"?: 300, "reference_images"?: [...]}`; returns `202` with `id`, `status`, `created_at`, `images`.
- `GET /v1/images/generations/:id` — returns `status` (`processing | succeeded | failed`),
  `images[]` (`url`, `mime_type`, `width`, `height`, `bytes`) and a generic `error` on failure.

The facade accepts one prompt per request, is unauthenticated like the pool API, and
deliberately filters out worker ids, retry attempts, job ids, internal error text and all
other scheduling metadata. Client-facing documentation lives in
[`docs/image-generation-api.md`](docs/image-generation-api.md).

**Reference images (img2img):** the facade accepts up to 3 reference images per request via
`reference_images` (aliases: `images`, `image`). Entries may be http(s) URLs, `data:` URLs,
raw base64 strings, or objects `{"url": ...}` / `{"data"/"base64"/"b64_json": ..., "mime_type"?: ...}`
(PNG / JPEG / WebP, max 8 MB each). The controller downloads URLs with `curl` (installed in
the controller runtime image), decodes/validates/sniffs the bytes, and keeps them inline
with the queued pool job until dispatch or terminal state. `DispatchJobCommand.reference_images`
carries them to the worker (gRPC limits raised to 64 MiB). `agy-proxy` writes them to
`/tmp/agy-fleet-refs/<job_id>/reference_N.<ext>` (outside `/workspace`), appends their absolute
paths plus instructions to pass them via `generate_image`'s `ImagePaths` argument to the prompt,
and removes the directory when the job ends. The worker sets `AGY_FLEET_REFERENCE_PATHS` and
`AGY_FLEET_REFERENCE_SHA256`; `agy-audit-hook` and the job-runner fallback exclude those paths
and digests so supplied references are never uploaded as generated outputs. The real capability
was verified against `agy 1.6.1`: `generate_image` accepts `ImagePaths` (max 3 images) and
conditioned remasters closely matched the supplied shield reference.

### Quota Circuit Breaker (Image-Generation 429 Protection)

- **Detection:** when a worker forwards a `PostToolUse` hook payload whose structured `error` field
  reports image-generation quota/capacity exhaustion (`RESOURCE_EXHAUSTED`, HTTP 429, quota exceeded,
  etc.), `fleet-controller` parses it with `fleet_core::quota::detect_quota_exhaustion`. Only
  structured error fields are inspected, so prompt text mentioning quota words never opens a circuit.
  The provider reset duration is parsed from messages like `reset after 51m41s` / `2h35m24s`;
  if absent, a conservative 30-minute cooldown is used (plus a 30-second safety margin, clamped
  1 minute..7 days).
- **State:** persisted in SQLite `worker_quota_blocks` (migration `003_quota_blocks.sql`) so a
  controller restart does not route work back into an exhausted account. Re-login into a different
  `signed_in_email` clears the old account's block automatically.
- **Scheduling:** while a block is unexpired the worker is drained: the shared scheduler skips it,
  capacity/available slots count it as ineligible, queued pinned-conversation jobs fail with an
  explicit affinity/quota message instead of moving seats, and new submissions are rejected with
  `UNAVAILABLE` / HTTP 503 when no unblocked READY worker remains. Once `blocked_until` passes the
  worker is automatically eligible again (half-open); a repeat 429 re-opens the circuit.
- **Transparent failover:** if an in-flight pool job with no artifact yet hits a quota error on
  attempt 1, the controller cancels that doomed attempt and requeues the job onto a healthy worker
  (attempt 2). The public generation stays `processing` and succeeds without client resubmission.
  If no other unblocked READY worker exists, the job fails immediately with an explicit
  capacity-exhausted error instead of waiting in the queue. Pinned conversations are not moved;
  jobs that already produced artifacts are allowed to finish.
- **Introspection / operator reset (internal API, unauthenticated):**
  `GET /api/pool/status` includes per-worker `quota_blocked`, `quota_blocked_until`,
  `quota_block_reason`, `quota_retry_after_seconds`, plus top-level `quota_blocked_workers`.
  `POST /api/pool/workers/:worker_id/quota/reset` clears a circuit immediately and wakes the scheduler.
- **Timeout cleanup fix:** `agy-proxy` now terminates the child process group via direct
  `libc::kill(-pid, SIGKILL)` (pid > 1 guard) instead of spawning a shell `kill` utility; expired
  jobs no longer restart the whole worker container.
- **Zero-artifact jobs are failures:** pool dispatch commands set `require_artifact = true`.
  If `agy` exits successfully but no generated artifact was uploaded (quota 429, text-only
  refusal, etc.), the worker reports the job as `FAILED` with an explicit error instead of a
  misleading `COMPLETED`.
- **Terminal-state guard:** once a pool job is finalized (`FAILED` by quota fail-fast, `CANCELLED`,
  etc.), late `Progress` / `HookEvent` / `JobFinished` frames from the same or old worker are
  ignored, and the doomed upstream process is cancelled. A stale completion can no longer
  resurrect a failed job or overwrite its final status.
- **Partial artifacts:** the public facade now returns every artifact a job produced. A job that
  timed out/lost its worker after generating usable images is reported as `succeeded` with those
  images instead of discarding them; quota failures with no artifacts remain `failed`.

## Quick Start (Local Build & Tests)

Prerequisites: recent stable Rust (CI uses current stable), `protoc` (Protocol Buffers compiler),
`bash`/`curl`, and `git`. Docker is only needed for the container deployment.

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

## Running with Docker Compose

Prerequisites: Docker Desktop / Docker Engine with Compose v2 and a host with enough free disk space
(the default worker image includes the CLI and browser/keyring dependencies; budget several GB per image).
The examples below are for local research/self-hosting; they do not ship real credentials or accounts.

```bash
cargo build --workspace --bins   # optional: verify everything builds first
cp .env.example .env
cp configs/employees.example.yaml configs/employees.yaml

# Generate strong secrets and put them in .env (never use the change-me placeholders):
openssl rand -hex 32   # FLEET_HMAC_SECRET
openssl rand -hex 32   # FLEET_JWT_SECRET
# Also replace AGY_WORKER_0N_TOKEN and matching worker_token values in configs/employees.yaml.

docker compose up --build
```

> **Local dashboard note:** `FLEET_ALLOW_DEV_HEADERS` defaults to `false`. For a localhost-only demo of the
> dashboard without minting JWTs, you may set it to `true` in `.env`; anyone who can reach the API in that mode
> can impersonate any employee/admin. Never enable dev headers on a shared or internet-facing host.

Then open **http://localhost:8080** for the Studio Dashboard (self-service 3-click `agy login --no-browser`, batch submission, live Happy-style approval queue, and Audit Asset Gallery), or use `fleetctl`:

```bash
export FLEET_CONTROLLER_ADDR=http://127.0.0.1:8443
export FLEET_EMPLOYEE_EMAIL=alice@studio.example.com

fleetctl ls
fleetctl login
fleetctl submit --project aurora --prompt "isometric forest knight sprite" --watch
fleetctl audit --project aurora
fleetctl review <asset-id> --approve --note "ready for build"
```

## Operations & Monitoring

- `scripts/monitor-fleet.py` is an optional read-only health monitor for a local Compose deployment. It checks
  containers/restarts, `/healthz`, `/api/pool/status`, recent failures/zero-artifact jobs/stuck jobs, quota-circuit
  state and recent controller warnings. Run it manually or on a schedule; state is stored under `data/` (gitignored).
- Useful endpoints: `GET /healthz`, `GET /api/pool/status`, and the public image API documented in
  [`docs/image-generation-api.md`](docs/image-generation-api.md).
- Keep `data/` and `.env` private: the SQLite DB, generated assets, backups and account emails are runtime data,
  not part of the source release.

## Security & Responsible Use

- **Trusted-network design:** the shared pool API (`/api/pool/*`) and the public image facade (`/v1/images/*`)
  are intentionally **unauthenticated** and can consume real generation quota. Bind them to localhost / a private
  network behind your own authenticated reverse proxy. Do not expose them directly to the public internet.
- **SSRF surface:** reference-image URLs submitted to `/v1/images/generations` are fetched server-side by the
  controller. Only expose that endpoint to trusted callers or add egress filtering/allow-listing.
- **Secrets:** copy `.env.example` to `.env`, replace every placeholder secret/token, keep `.env` and
  `configs/employees.yaml` private, and rotate credentials if they were ever shared. Dev header auth
  (`FLEET_ALLOW_DEV_HEADERS=true`) is for localhost development only.
- **Trademarks/terms:** Antigravity, Gemini and other names are trademarks of their respective owners. This
  project is unofficial and does not grant rights to third-party services or accounts. You are responsible for
  confirming that automated proxying, multi-account pooling and request distribution comply with the terms that
  apply to your accounts.
- Report security issues privately as described in [SECURITY.md](SECURITY.md). General contribution guidance is
  in [CONTRIBUTING.md](CONTRIBUTING.md).

## License

Licensed under the Apache License, Version 2.0. See [LICENSE](LICENSE).
