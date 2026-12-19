CREATE TABLE IF NOT EXISTS workers (
    worker_id        TEXT PRIMARY KEY,
    employee_email   TEXT UNIQUE NOT NULL,
    container_id     TEXT,
    auth_status      TEXT NOT NULL DEFAULT 'LOGGED_OUT',
    connection_state TEXT NOT NULL DEFAULT 'OFFLINE',
    max_concurrency  INTEGER NOT NULL DEFAULT 2,
    agy_version      TEXT,
    last_heartbeat   TEXT,
    signed_in_email  TEXT,
    created_at       TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
);

CREATE TABLE IF NOT EXISTS batches (
    batch_id         TEXT PRIMARY KEY,
    employee_email   TEXT NOT NULL REFERENCES workers(employee_email),
    game_project     TEXT NOT NULL,
    tags_json        TEXT NOT NULL DEFAULT '{}',
    created_at       TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
);

CREATE TABLE IF NOT EXISTS jobs (
    job_id           TEXT PRIMARY KEY,
    batch_id         TEXT REFERENCES batches(batch_id),
    worker_id        TEXT NOT NULL REFERENCES workers(worker_id),
    employee_email   TEXT NOT NULL,
    conversation_id  TEXT,
    label            TEXT,
    prompt           TEXT NOT NULL,
    reference_ids    TEXT NOT NULL DEFAULT '[]',
    status           TEXT NOT NULL,
    error_message    TEXT,
    started_at       TEXT,
    finished_at      TEXT,
    created_at       TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
);

CREATE TABLE IF NOT EXISTS job_events (
    event_id         INTEGER PRIMARY KEY AUTOINCREMENT,
    job_id           TEXT REFERENCES jobs(job_id),
    worker_id        TEXT NOT NULL,
    source           TEXT NOT NULL,
    phase            TEXT NOT NULL,
    payload_json     TEXT NOT NULL,
    created_at       TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
);

CREATE TABLE IF NOT EXISTS assets (
    asset_id         TEXT PRIMARY KEY,
    job_id           TEXT REFERENCES jobs(job_id),
    worker_id        TEXT NOT NULL REFERENCES workers(worker_id),
    employee_email   TEXT NOT NULL,
    game_project     TEXT NOT NULL DEFAULT 'unassigned',
    conversation_id  TEXT,
    prompt_excerpt   TEXT NOT NULL,
    tool_args_json   TEXT NOT NULL DEFAULT '{}',
    sha256           TEXT NOT NULL,
    rel_path         TEXT NOT NULL,
    thumb_rel_path   TEXT,
    mime_type        TEXT NOT NULL,
    byte_size        INTEGER NOT NULL,
    width            INTEGER,
    height           INTEGER,
    review_status    TEXT NOT NULL DEFAULT 'PENDING',
    reviewed_by      TEXT,
    review_note      TEXT,
    reviewed_at      TEXT,
    created_at       TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
);

CREATE INDEX IF NOT EXISTS idx_jobs_employee_created ON jobs (employee_email, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_jobs_batch ON jobs (batch_id);
CREATE INDEX IF NOT EXISTS idx_job_events_job ON job_events (job_id, event_id ASC);
CREATE INDEX IF NOT EXISTS idx_assets_project_review ON assets (game_project, review_status, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_assets_employee_created ON assets (employee_email, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_assets_sha256 ON assets (sha256);
