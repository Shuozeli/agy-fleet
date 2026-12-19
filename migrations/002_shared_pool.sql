-- Shared worker-pool migration (idempotent: only run when batches.pool_mode is missing).
-- Rebuilds `batches` and `jobs` to drop seat/worker foreign keys so pool jobs can be
-- queued without an owning employee and assigned to workers dynamically.
PRAGMA foreign_keys=OFF;
BEGIN IMMEDIATE;

CREATE TABLE batches_new (
    batch_id         TEXT PRIMARY KEY,
    employee_email   TEXT NOT NULL DEFAULT '',
    game_project     TEXT NOT NULL,
    tags_json        TEXT NOT NULL DEFAULT '{}',
    created_at       TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
    pool_mode        INTEGER NOT NULL DEFAULT 0,
    pool_client      TEXT NOT NULL DEFAULT ''
);
INSERT INTO batches_new (batch_id, employee_email, game_project, tags_json, created_at, pool_mode, pool_client)
    SELECT batch_id, employee_email, game_project, tags_json, created_at, 0, '' FROM batches;
DROP TABLE batches;
ALTER TABLE batches_new RENAME TO batches;

CREATE TABLE jobs_new (
    job_id                    TEXT PRIMARY KEY,
    batch_id                  TEXT REFERENCES batches(batch_id),
    worker_id                 TEXT NOT NULL DEFAULT '',
    employee_email            TEXT NOT NULL DEFAULT '',
    conversation_id           TEXT,
    label                     TEXT,
    prompt                    TEXT NOT NULL,
    reference_ids             TEXT NOT NULL DEFAULT '[]',
    status                    TEXT NOT NULL,
    error_message             TEXT,
    started_at                TEXT,
    finished_at               TEXT,
    created_at                TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
    pool_mode                 INTEGER NOT NULL DEFAULT 0,
    pool_client               TEXT NOT NULL DEFAULT '',
    attempt                   INTEGER NOT NULL DEFAULT 0,
    requested_conversation_id TEXT,
    affinity_worker_id        TEXT,
    output_subdir             TEXT NOT NULL DEFAULT '',
    timeout_seconds           INTEGER NOT NULL DEFAULT 0
);
INSERT INTO jobs_new (
    job_id, batch_id, worker_id, employee_email, conversation_id, label, prompt,
    reference_ids, status, error_message, started_at, finished_at, created_at,
    pool_mode, pool_client, attempt, requested_conversation_id, affinity_worker_id,
    output_subdir, timeout_seconds
)
    SELECT job_id, batch_id, worker_id, employee_email, conversation_id, label, prompt,
           reference_ids, status, error_message, started_at, finished_at, created_at,
           0, '', 0, NULL, NULL, '', 0
    FROM jobs;
DROP TABLE jobs;
ALTER TABLE jobs_new RENAME TO jobs;

CREATE INDEX IF NOT EXISTS idx_jobs_employee_created ON jobs (employee_email, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_jobs_batch ON jobs (batch_id);
CREATE INDEX IF NOT EXISTS idx_jobs_pool_queue ON jobs (pool_mode, status, created_at);
CREATE INDEX IF NOT EXISTS idx_assets_job ON assets (job_id);

-- Conversation -> owning worker affinity for the shared pool.
CREATE TABLE IF NOT EXISTS conversation_owners (
    conversation_id TEXT PRIMARY KEY,
    worker_id       TEXT NOT NULL,
    job_id          TEXT NOT NULL DEFAULT '',
    updated_at      TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
);

COMMIT;
PRAGMA foreign_keys=ON;
