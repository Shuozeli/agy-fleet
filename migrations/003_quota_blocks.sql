-- Persistent per-worker quota circuit breaker state.
-- A worker with an unexpired blocked_until entry is temporarily drained from the
-- shared pool; when the deadline passes it becomes eligible again (half-open).
CREATE TABLE IF NOT EXISTS worker_quota_blocks (
    worker_id       TEXT PRIMARY KEY,
    blocked_until   TEXT NOT NULL,
    reason          TEXT NOT NULL DEFAULT '',
    source_job_id   TEXT NOT NULL DEFAULT '',
    signed_in_email TEXT,
    detected_at     TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
);
CREATE INDEX IF NOT EXISTS idx_worker_quota_blocks_until ON worker_quota_blocks (blocked_until);
