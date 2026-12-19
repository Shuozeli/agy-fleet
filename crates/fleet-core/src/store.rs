use std::collections::HashMap;
use std::path::Path;
use std::sync::{Arc, Mutex};

use chrono::{DateTime, Utc};
use rusqlite::{params, Connection, OptionalExtension};

use crate::{CoreError, Result};

const MIGRATION_001: &str = include_str!("../../../migrations/001_init.sql");
const MIGRATION_002: &str = include_str!("../../../migrations/002_shared_pool.sql");
const MIGRATION_003: &str = include_str!("../../../migrations/003_quota_blocks.sql");

const JOB_COLUMNS: &str = "job_id, batch_id, worker_id, employee_email, conversation_id, label, prompt, reference_ids, status, error_message, started_at, finished_at, created_at, pool_mode, pool_client, attempt, requested_conversation_id, affinity_worker_id, output_subdir, timeout_seconds";
const BATCH_COLUMNS: &str =
    "batch_id, employee_email, game_project, tags_json, created_at, pool_mode, pool_client";
const ASSET_COLUMNS: &str = "asset_id, job_id, worker_id, employee_email, game_project, conversation_id, prompt_excerpt, tool_args_json, sha256, rel_path, thumb_rel_path, mime_type, byte_size, width, height, review_status, reviewed_by, review_note, reviewed_at, created_at";

#[derive(Debug, Clone)]
pub struct WorkerRecord {
    pub worker_id: String,
    pub employee_email: String,
    pub container_id: Option<String>,
    pub auth_status: String,
    pub connection_state: String,
    pub max_concurrency: i32,
    pub agy_version: Option<String>,
    pub last_heartbeat: Option<String>,
    pub signed_in_email: Option<String>,
    pub created_at: String,
}

#[derive(Debug, Clone)]
pub struct QuotaBlockRecord {
    pub worker_id: String,
    /// RFC 3339 timestamp. At/after this instant the worker becomes eligible again.
    pub blocked_until: String,
    pub reason: String,
    pub source_job_id: String,
    pub signed_in_email: Option<String>,
    pub detected_at: String,
}

impl QuotaBlockRecord {
    pub fn blocked_until_datetime(&self) -> Option<DateTime<Utc>> {
        DateTime::parse_from_rfc3339(self.blocked_until.trim())
            .ok()
            .map(|d| d.with_timezone(&Utc))
    }
}

#[derive(Debug, Clone)]
pub struct BatchRecord {
    pub batch_id: String,
    pub employee_email: String,
    pub game_project: String,
    pub tags_json: String,
    pub created_at: String,
    pub pool_mode: bool,
    pub pool_client: String,
}

#[derive(Debug, Clone)]
pub struct JobRecord {
    pub job_id: String,
    pub batch_id: Option<String>,
    pub worker_id: String,
    pub employee_email: String,
    pub conversation_id: Option<String>,
    pub label: Option<String>,
    pub prompt: String,
    pub reference_ids_json: String,
    pub status: String,
    pub error_message: Option<String>,
    pub started_at: Option<String>,
    pub finished_at: Option<String>,
    pub created_at: String,
    pub pool_mode: bool,
    pub pool_client: String,
    /// Number of times this job has been dispatched to a worker (1 = first try, 2 = automatic retry).
    pub attempt: i32,
    /// Conversation id supplied by the caller (distinct from a worker-generated one).
    pub requested_conversation_id: Option<String>,
    /// Worker that owns the requested conversation; this job is pinned to it while set.
    pub affinity_worker_id: Option<String>,
    pub output_subdir: String,
    pub timeout_seconds: i32,
}

#[derive(Debug, Clone)]
pub struct JobEventRecord {
    pub event_id: i64,
    pub job_id: Option<String>,
    pub worker_id: String,
    pub source: String,
    pub phase: String,
    pub payload_json: String,
    pub created_at: String,
}

#[derive(Debug, Clone)]
pub struct AssetRecord {
    pub asset_id: String,
    pub job_id: Option<String>,
    pub worker_id: String,
    pub employee_email: String,
    pub game_project: String,
    pub conversation_id: Option<String>,
    pub prompt_excerpt: String,
    pub tool_args_json: String,
    pub sha256: String,
    pub rel_path: String,
    pub thumb_rel_path: Option<String>,
    pub mime_type: String,
    pub byte_size: i64,
    pub width: Option<i32>,
    pub height: Option<i32>,
    pub review_status: String,
    pub reviewed_by: Option<String>,
    pub review_note: Option<String>,
    pub reviewed_at: Option<String>,
    pub created_at: String,
}

#[derive(Debug, Clone)]
pub struct NewAsset {
    pub asset_id: String,
    pub job_id: Option<String>,
    pub worker_id: String,
    pub employee_email: String,
    pub game_project: String,
    pub conversation_id: Option<String>,
    pub prompt_excerpt: String,
    pub tool_args_json: String,
    pub sha256: String,
    pub rel_path: String,
    pub thumb_rel_path: Option<String>,
    pub mime_type: String,
    pub byte_size: i64,
    pub width: Option<i32>,
    pub height: Option<i32>,
}

#[derive(Debug, Clone, Default)]
pub struct AssetFilter {
    pub game_project: Option<String>,
    pub employee_email: Option<String>,
    pub review_status: Option<String>,
    pub search_prompt: Option<String>,
    pub limit: i64,
    pub offset: i64,
}

#[derive(Clone)]
pub struct FleetStore {
    conn: Arc<Mutex<Connection>>,
}

impl FleetStore {
    pub fn open(path: impl AsRef<Path>) -> Result<Self> {
        let path = path.as_ref();
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)?;
            }
        }
        let conn = Connection::open(path)?;
        Self::init(conn)
    }

    pub fn open_in_memory() -> Result<Self> {
        let conn = Connection::open_in_memory()?;
        Self::init(conn)
    }

    fn init(conn: Connection) -> Result<Self> {
        conn.execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA synchronous  = NORMAL;
             PRAGMA foreign_keys = ON;
             PRAGMA busy_timeout = 5000;",
        )?;
        conn.execute_batch(MIGRATION_001)?;
        // Backwards-compatible additive migration for existing SQLite databases.
        let has_signed_in_col: bool = conn
            .prepare("PRAGMA table_info(workers)")?
            .query_map([], |r| r.get::<_, String>(1))?
            .filter_map(|r| r.ok())
            .any(|name| name == "signed_in_email");
        if !has_signed_in_col {
            conn.execute("ALTER TABLE workers ADD COLUMN signed_in_email TEXT", [])?;
        }
        let has_pool_col: bool = conn
            .prepare("PRAGMA table_info(batches)")?
            .query_map([], |r| r.get::<_, String>(1))?
            .filter_map(|r| r.ok())
            .any(|name| name == "pool_mode");
        if !has_pool_col {
            if let Err(e) = conn.execute_batch(MIGRATION_002) {
                let _ = conn.execute_batch("ROLLBACK; PRAGMA foreign_keys=ON;");
                return Err(e.into());
            }
        }
        conn.execute_batch(MIGRATION_003)?;
        Ok(Self {
            conn: Arc::new(Mutex::new(conn)),
        })
    }

    pub fn journal_mode(&self) -> Result<String> {
        let conn = self.conn.lock().unwrap();
        let mode: String = conn.query_row("PRAGMA journal_mode;", [], |r| r.get(0))?;
        Ok(mode)
    }

    // -------------------------------------------------------------------------
    // Workers
    // -------------------------------------------------------------------------
    pub fn upsert_worker(
        &self,
        worker_id: &str,
        employee_email: &str,
        max_concurrency: i32,
        auth_status: &str,
        connection_state: &str,
        agy_version: Option<&str>,
    ) -> Result<WorkerRecord> {
        let email = employee_email.trim().to_lowercase();
        let now = now_rfc3339();
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "INSERT INTO workers (worker_id, employee_email, auth_status, connection_state, max_concurrency, agy_version, last_heartbeat)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
             ON CONFLICT(worker_id) DO UPDATE SET
               employee_email = excluded.employee_email,
               auth_status = excluded.auth_status,
               connection_state = excluded.connection_state,
               max_concurrency = excluded.max_concurrency,
               agy_version = COALESCE(excluded.agy_version, workers.agy_version),
               last_heartbeat = excluded.last_heartbeat",
            params![
                worker_id,
                email,
                auth_status,
                connection_state,
                max_concurrency.max(1),
                agy_version,
                now
            ],
        )?;
        drop(conn);
        self.get_worker(worker_id)?
            .ok_or_else(|| CoreError::Internal("worker missing right after upsert".into()))
    }

    pub fn update_worker_heartbeat(
        &self,
        worker_id: &str,
        auth_status: &str,
        signed_in_email: Option<&str>,
    ) -> Result<()> {
        let now = now_rfc3339();
        let clean_email = signed_in_email
            .map(|s| s.trim().to_lowercase())
            .filter(|s| !s.is_empty());
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "UPDATE workers
             SET auth_status = ?2,
                 connection_state = 'ONLINE',
                 last_heartbeat = ?3,
                 signed_in_email = CASE WHEN ?2 = 'READY' THEN COALESCE(?4, signed_in_email) ELSE NULL END
             WHERE worker_id = ?1",
            params![worker_id, auth_status, now, clean_email],
        )?;
        Ok(())
    }

    pub fn set_worker_offline(&self, worker_id: &str) -> Result<()> {
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "UPDATE workers SET connection_state = 'OFFLINE' WHERE worker_id = ?1",
            params![worker_id],
        )?;
        Ok(())
    }

    pub fn update_worker_auth_status(
        &self,
        worker_id: &str,
        auth_status: &str,
        signed_in_email: Option<&str>,
    ) -> Result<()> {
        let now = now_rfc3339();
        let clean_email = signed_in_email
            .map(|s| s.trim().to_lowercase())
            .filter(|s| !s.is_empty());
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "UPDATE workers
             SET auth_status = ?2,
                 last_heartbeat = ?3,
                 signed_in_email = CASE WHEN ?2 = 'READY' THEN COALESCE(?4, signed_in_email) ELSE NULL END
             WHERE worker_id = ?1",
            params![worker_id, auth_status, now, clean_email],
        )?;
        Ok(())
    }

    pub fn get_worker(&self, worker_id: &str) -> Result<Option<WorkerRecord>> {
        let conn = self.conn.lock().unwrap();
        conn.query_row(
            "SELECT worker_id, employee_email, container_id, auth_status, connection_state, max_concurrency, agy_version, last_heartbeat, signed_in_email, created_at
             FROM workers WHERE worker_id = ?1",
            params![worker_id],
            row_to_worker,
        )
        .optional()
        .map_err(Into::into)
    }

    pub fn get_worker_by_email(&self, employee_email: &str) -> Result<Option<WorkerRecord>> {
        let email = employee_email.trim().to_lowercase();
        let conn = self.conn.lock().unwrap();
        conn.query_row(
            "SELECT worker_id, employee_email, container_id, auth_status, connection_state, max_concurrency, agy_version, last_heartbeat, signed_in_email, created_at
             FROM workers WHERE employee_email = ?1",
            params![email],
            row_to_worker,
        )
        .optional()
        .map_err(Into::into)
    }

    pub fn list_workers(&self) -> Result<Vec<WorkerRecord>> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare(
            "SELECT worker_id, employee_email, container_id, auth_status, connection_state, max_concurrency, agy_version, last_heartbeat, signed_in_email, created_at
             FROM workers ORDER BY employee_email ASC",
        )?;
        let rows = stmt
            .query_map([], row_to_worker)?
            .collect::<std::result::Result<Vec<_>, _>>()?;
        Ok(rows)
    }

    // -------------------------------------------------------------------------
    // Worker quota circuit breaker state (persisted across restarts)
    // -------------------------------------------------------------------------
    pub fn set_quota_block(
        &self,
        worker_id: &str,
        blocked_until: &str,
        reason: &str,
        source_job_id: &str,
        signed_in_email: Option<&str>,
    ) -> Result<()> {
        let now = now_rfc3339();
        let clean_email = signed_in_email
            .map(|s| s.trim().to_lowercase())
            .filter(|s| !s.is_empty());
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "INSERT INTO worker_quota_blocks
                (worker_id, blocked_until, reason, source_job_id, signed_in_email, detected_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)
             ON CONFLICT(worker_id) DO UPDATE SET
                blocked_until = excluded.blocked_until,
                reason = excluded.reason,
                source_job_id = excluded.source_job_id,
                signed_in_email = excluded.signed_in_email,
                detected_at = excluded.detected_at",
            params![
                worker_id,
                blocked_until,
                reason,
                source_job_id,
                clean_email,
                now
            ],
        )?;
        Ok(())
    }

    /// Clears a worker's quota block. Returns true when a row was actually removed.
    pub fn clear_quota_block(&self, worker_id: &str) -> Result<bool> {
        let conn = self.conn.lock().unwrap();
        let updated = conn.execute(
            "DELETE FROM worker_quota_blocks WHERE worker_id = ?1",
            params![worker_id],
        )?;
        Ok(updated > 0)
    }

    pub fn get_quota_block(&self, worker_id: &str) -> Result<Option<QuotaBlockRecord>> {
        let conn = self.conn.lock().unwrap();
        conn.query_row(
            "SELECT worker_id, blocked_until, reason, source_job_id, signed_in_email, detected_at
             FROM worker_quota_blocks WHERE worker_id = ?1",
            params![worker_id],
            row_to_quota_block,
        )
        .optional()
        .map_err(Into::into)
    }

    pub fn list_quota_blocks(&self) -> Result<Vec<QuotaBlockRecord>> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare(
            "SELECT worker_id, blocked_until, reason, source_job_id, signed_in_email, detected_at
             FROM worker_quota_blocks ORDER BY worker_id ASC",
        )?;
        let rows = stmt
            .query_map([], row_to_quota_block)?
            .collect::<std::result::Result<Vec<_>, _>>()?;
        Ok(rows)
    }

    /// Blocks whose `blocked_until` is still in the future (the circuit is open).
    pub fn list_active_quota_blocks(&self, now: DateTime<Utc>) -> Result<Vec<QuotaBlockRecord>> {
        let all = self.list_quota_blocks()?;
        Ok(all
            .into_iter()
            .filter(|b| b.blocked_until_datetime().is_some_and(|until| until > now))
            .collect())
    }

    // -------------------------------------------------------------------------
    // Batches & Jobs
    // -------------------------------------------------------------------------
    pub fn create_batch(
        &self,
        batch_id: &str,
        employee_email: &str,
        game_project: &str,
        tags_json: &str,
    ) -> Result<BatchRecord> {
        let email = employee_email.trim().to_lowercase();
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "INSERT INTO batches (batch_id, employee_email, game_project, tags_json)
             VALUES (?1, ?2, ?3, ?4)",
            params![batch_id, email, game_project, tags_json],
        )?;
        let sql = format!("SELECT {BATCH_COLUMNS} FROM batches WHERE batch_id = ?1");
        let batch = conn.query_row(&sql, params![batch_id], row_to_batch)?;
        Ok(batch)
    }

    /// Creates a batch that belongs to the shared worker pool (no employee/seat owner).
    pub fn create_pool_batch(
        &self,
        batch_id: &str,
        game_project: &str,
        tags_json: &str,
        client_label: &str,
    ) -> Result<BatchRecord> {
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "INSERT INTO batches (batch_id, employee_email, game_project, tags_json, pool_mode, pool_client)
             VALUES (?1, '', ?2, ?3, 1, ?4)",
            params![batch_id, game_project, tags_json, client_label.trim()],
        )?;
        let sql = format!("SELECT {BATCH_COLUMNS} FROM batches WHERE batch_id = ?1");
        let batch = conn.query_row(&sql, params![batch_id], row_to_batch)?;
        Ok(batch)
    }

    pub fn get_batch(&self, batch_id: &str) -> Result<Option<BatchRecord>> {
        let conn = self.conn.lock().unwrap();
        let sql = format!("SELECT {BATCH_COLUMNS} FROM batches WHERE batch_id = ?1");
        conn.query_row(&sql, params![batch_id], row_to_batch)
            .optional()
            .map_err(Into::into)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn create_job(
        &self,
        job_id: &str,
        batch_id: Option<&str>,
        worker_id: &str,
        employee_email: &str,
        conversation_id: Option<&str>,
        label: Option<&str>,
        prompt: &str,
        reference_ids: &[String],
    ) -> Result<JobRecord> {
        let email = employee_email.trim().to_lowercase();
        let refs_json = serde_json::to_string(reference_ids)?;
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "INSERT INTO jobs (job_id, batch_id, worker_id, employee_email, conversation_id, label, prompt, reference_ids, status)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, 'QUEUED')",
            params![
                job_id,
                batch_id,
                worker_id,
                email,
                conversation_id,
                label,
                prompt,
                refs_json
            ],
        )?;
        drop(conn);
        self.get_job(job_id)?
            .ok_or_else(|| CoreError::Internal("job missing right after insert".into()))
    }

    /// Creates a QUEUED job owned by the shared worker pool. It has no seat/worker until
    /// the scheduler dispatches it, and retains everything needed to dispatch it later.
    #[allow(clippy::too_many_arguments)]
    pub fn create_pool_job(
        &self,
        job_id: &str,
        batch_id: &str,
        label: &str,
        prompt: &str,
        reference_ids: &[String],
        requested_conversation_id: Option<&str>,
        affinity_worker_id: Option<&str>,
        output_subdir: &str,
        timeout_seconds: i32,
        pool_client: &str,
    ) -> Result<JobRecord> {
        let refs_json = serde_json::to_string(reference_ids)?;
        let requested = requested_conversation_id.filter(|s| !s.trim().is_empty());
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "INSERT INTO jobs (
                job_id, batch_id, worker_id, employee_email, conversation_id, label, prompt,
                reference_ids, status, pool_mode, pool_client, attempt, requested_conversation_id,
                affinity_worker_id, output_subdir, timeout_seconds
             ) VALUES (?1, ?2, '', '', ?3, ?4, ?5, ?6, 'QUEUED', 1, ?7, 0, ?8, ?9, ?10, ?11)",
            params![
                job_id,
                batch_id,
                requested,
                label,
                prompt,
                refs_json,
                pool_client,
                requested,
                affinity_worker_id,
                output_subdir,
                timeout_seconds
            ],
        )?;
        drop(conn);
        self.get_job(job_id)?
            .ok_or_else(|| CoreError::Internal("pool job missing right after insert".into()))
    }

    pub fn list_queued_pool_jobs(&self) -> Result<Vec<JobRecord>> {
        let conn = self.conn.lock().unwrap();
        let sql = format!(
            "SELECT {JOB_COLUMNS} FROM jobs
             WHERE pool_mode = 1 AND status = 'QUEUED'
             ORDER BY created_at ASC, rowid ASC"
        );
        let mut stmt = conn.prepare(&sql)?;
        let rows = stmt
            .query_map([], row_to_job)?
            .collect::<std::result::Result<Vec<_>, _>>()?;
        Ok(rows)
    }

    /// Number of non-terminal dispatched jobs per worker (employee batches and pool jobs alike).
    pub fn count_active_jobs_by_worker(&self) -> Result<HashMap<String, i32>> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare(
            "SELECT worker_id, COUNT(*) FROM jobs
             WHERE worker_id <> '' AND status IN ('RUNNING', 'GENERATING', 'AWAITING_APPROVAL')
             GROUP BY worker_id",
        )?;
        let rows = stmt
            .query_map([], |r| {
                Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)? as i32))
            })?
            .collect::<std::result::Result<HashMap<_, _>, _>>()?;
        Ok(rows)
    }

    /// Returns `(queued_pool_jobs, running_pool_jobs)`.
    pub fn pool_queue_counts(&self) -> Result<(i64, i64)> {
        let conn = self.conn.lock().unwrap();
        let queued: i64 = conn.query_row(
            "SELECT COUNT(*) FROM jobs WHERE pool_mode = 1 AND status = 'QUEUED'",
            [],
            |r| r.get(0),
        )?;
        let running: i64 = conn.query_row(
            "SELECT COUNT(*) FROM jobs WHERE pool_mode = 1 AND status IN ('RUNNING', 'GENERATING', 'AWAITING_APPROVAL')",
            [],
            |r| r.get(0),
        )?;
        Ok((queued, running))
    }

    /// Atomically marks a queued pool job as dispatched to `worker_id` for `attempt`
    /// (1 = first try, 2 = one automatic retry).
    pub fn mark_pool_job_dispatched(
        &self,
        job_id: &str,
        worker_id: &str,
        attempt: i32,
        conversation_id: Option<&str>,
    ) -> Result<bool> {
        let now = now_rfc3339();
        let conn = self.conn.lock().unwrap();
        let updated = conn.execute(
            "UPDATE jobs
             SET worker_id = ?2,
                 attempt = ?3,
                 status = 'RUNNING',
                 conversation_id = ?4,
                 error_message = NULL,
                 finished_at = NULL,
                 started_at = COALESCE(started_at, ?5)
             WHERE job_id = ?1 AND pool_mode = 1 AND status = 'QUEUED'",
            params![
                job_id,
                worker_id,
                attempt,
                conversation_id.filter(|s| !s.is_empty()),
                now
            ],
        )?;
        Ok(updated == 1)
    }

    /// Puts an in-flight pool job back into the shared queue (used for the single
    /// automatic retry when its worker disconnects). Clears the generated conversation
    /// so the retry starts a fresh session; the caller-specified conversation stays in
    /// `requested_conversation_id`.
    pub fn requeue_pool_job(&self, job_id: &str) -> Result<bool> {
        let conn = self.conn.lock().unwrap();
        let updated = conn.execute(
            "UPDATE jobs
             SET status = 'QUEUED',
                 worker_id = '',
                 conversation_id = NULL,
                 error_message = NULL,
                 finished_at = NULL
             WHERE job_id = ?1 AND pool_mode = 1
               AND status IN ('RUNNING', 'GENERATING', 'AWAITING_APPROVAL')",
            params![job_id],
        )?;
        Ok(updated == 1)
    }

    /// Records which worker owns a conversation (affinity for future requests).
    pub fn set_conversation_owner(
        &self,
        conversation_id: &str,
        worker_id: &str,
        job_id: &str,
    ) -> Result<()> {
        let cid = conversation_id.trim();
        if cid.is_empty() || worker_id.trim().is_empty() {
            return Ok(());
        }
        let now = now_rfc3339();
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "INSERT INTO conversation_owners (conversation_id, worker_id, job_id, updated_at)
             VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT(conversation_id) DO UPDATE SET
                 worker_id = excluded.worker_id,
                 job_id = excluded.job_id,
                 updated_at = excluded.updated_at",
            params![cid, worker_id, job_id, now],
        )?;
        Ok(())
    }

    pub fn get_conversation_owner(&self, conversation_id: &str) -> Result<Option<String>> {
        let cid = conversation_id.trim();
        if cid.is_empty() {
            return Ok(None);
        }
        let conn = self.conn.lock().unwrap();
        conn.query_row(
            "SELECT worker_id FROM conversation_owners WHERE conversation_id = ?1",
            params![cid],
            |r| r.get(0),
        )
        .optional()
        .map_err(Into::into)
    }

    pub fn get_job(&self, job_id: &str) -> Result<Option<JobRecord>> {
        let conn = self.conn.lock().unwrap();
        let sql = format!("SELECT {JOB_COLUMNS} FROM jobs WHERE job_id = ?1");
        conn.query_row(&sql, params![job_id], row_to_job)
            .optional()
            .map_err(Into::into)
    }

    pub fn list_jobs_for_batch(&self, batch_id: &str) -> Result<Vec<JobRecord>> {
        let conn = self.conn.lock().unwrap();
        let sql = format!(
            "SELECT {JOB_COLUMNS} FROM jobs WHERE batch_id = ?1 ORDER BY created_at ASC, rowid ASC"
        );
        let mut stmt = conn.prepare(&sql)?;
        let rows = stmt
            .query_map(params![batch_id], row_to_job)?
            .collect::<std::result::Result<Vec<_>, _>>()?;
        Ok(rows)
    }

    pub fn list_active_jobs_for_worker(&self, worker_id: &str) -> Result<Vec<JobRecord>> {
        let conn = self.conn.lock().unwrap();
        let sql = format!(
            "SELECT {JOB_COLUMNS} FROM jobs
             WHERE worker_id = ?1 AND status IN ('RUNNING', 'GENERATING', 'AWAITING_APPROVAL')
             ORDER BY created_at ASC, rowid ASC"
        );
        let mut stmt = conn.prepare(&sql)?;
        let rows = stmt
            .query_map(params![worker_id], row_to_job)?
            .collect::<std::result::Result<Vec<_>, _>>()?;
        Ok(rows)
    }

    /// Marks any non-terminal jobs left behind from a prior controller crash/restart as FAILED.
    pub fn fail_orphaned_jobs(&self, reason: &str) -> Result<usize> {
        let now = now_rfc3339();
        let conn = self.conn.lock().unwrap();
        let updated = conn.execute(
            "UPDATE jobs
             SET status = 'FAILED',
                 error_message = COALESCE(error_message, ?1),
                 finished_at = COALESCE(finished_at, ?2)
             WHERE status IN ('QUEUED', 'RUNNING', 'GENERATING', 'AWAITING_APPROVAL')",
            params![reason, now],
        )?;
        Ok(updated)
    }

    pub fn list_recent_jobs(
        &self,
        employee_email: Option<&str>,
        limit: i64,
    ) -> Result<Vec<JobRecord>> {
        let conn = self.conn.lock().unwrap();
        let limit = limit.clamp(1, 200);
        if let Some(email) = employee_email {
            let sql = format!(
                "SELECT {JOB_COLUMNS} FROM jobs WHERE employee_email = ?1 ORDER BY created_at DESC LIMIT ?2"
            );
            let mut stmt = conn.prepare(&sql)?;
            let rows = stmt
                .query_map(params![email.to_lowercase(), limit], row_to_job)?
                .collect::<std::result::Result<Vec<_>, _>>()?;
            Ok(rows)
        } else {
            let sql = format!("SELECT {JOB_COLUMNS} FROM jobs ORDER BY created_at DESC LIMIT ?1");
            let mut stmt = conn.prepare(&sql)?;
            let rows = stmt
                .query_map(params![limit], row_to_job)?
                .collect::<std::result::Result<Vec<_>, _>>()?;
            Ok(rows)
        }
    }

    pub fn update_job_status(
        &self,
        job_id: &str,
        status: &str,
        conversation_id: Option<&str>,
        error_message: Option<&str>,
    ) -> Result<()> {
        let now = now_rfc3339();
        let is_terminal = matches!(status, "COMPLETED" | "CANCELLED" | "DENIED" | "FAILED");
        let started_ts = if status == "RUNNING" {
            Some(now.clone())
        } else {
            None
        };
        let finished_ts = if is_terminal { Some(now) } else { None };
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "UPDATE jobs
             SET status = ?2,
                 conversation_id = COALESCE(?3, conversation_id),
                 error_message = COALESCE(?4, error_message),
                 started_at = COALESCE(started_at, ?5),
                 finished_at = COALESCE(?6, finished_at)
             WHERE job_id = ?1",
            params![
                job_id,
                status,
                conversation_id.filter(|s| !s.is_empty()),
                error_message.filter(|s| !s.is_empty()),
                started_ts,
                finished_ts
            ],
        )?;
        Ok(())
    }

    pub fn append_job_event(
        &self,
        job_id: Option<&str>,
        worker_id: &str,
        source: &str,
        phase: &str,
        payload_json: &str,
    ) -> Result<i64> {
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "INSERT INTO job_events (job_id, worker_id, source, phase, payload_json)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![
                job_id.filter(|s| !s.is_empty()),
                worker_id,
                source,
                phase,
                payload_json
            ],
        )?;
        Ok(conn.last_insert_rowid())
    }

    pub fn list_job_events(&self, job_id: &str) -> Result<Vec<JobEventRecord>> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare(
            "SELECT event_id, job_id, worker_id, source, phase, payload_json, created_at
             FROM job_events WHERE job_id = ?1 ORDER BY event_id ASC",
        )?;
        let rows = stmt
            .query_map(params![job_id], |r| {
                Ok(JobEventRecord {
                    event_id: r.get(0)?,
                    job_id: r.get(1)?,
                    worker_id: r.get(2)?,
                    source: r.get(3)?,
                    phase: r.get(4)?,
                    payload_json: r.get(5)?,
                    created_at: r.get(6)?,
                })
            })?
            .collect::<std::result::Result<Vec<_>, _>>()?;
        Ok(rows)
    }

    // -------------------------------------------------------------------------
    // Assets & Audit Review
    // -------------------------------------------------------------------------
    pub fn insert_asset(&self, asset: &NewAsset) -> Result<AssetRecord> {
        let email = asset.employee_email.trim().to_lowercase();
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "INSERT INTO assets (
                asset_id, job_id, worker_id, employee_email, game_project,
                conversation_id, prompt_excerpt, tool_args_json, sha256,
                rel_path, thumb_rel_path, mime_type, byte_size, width, height
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15)",
            params![
                asset.asset_id,
                asset.job_id.as_deref().filter(|s| !s.is_empty()),
                asset.worker_id,
                email,
                asset.game_project,
                asset.conversation_id.as_deref().filter(|s| !s.is_empty()),
                asset.prompt_excerpt,
                asset.tool_args_json,
                asset.sha256,
                asset.rel_path,
                asset.thumb_rel_path,
                asset.mime_type,
                asset.byte_size,
                asset.width,
                asset.height
            ],
        )?;
        drop(conn);
        self.get_asset(&asset.asset_id)?
            .ok_or_else(|| CoreError::Internal("asset missing right after insert".into()))
    }

    pub fn get_asset(&self, asset_id: &str) -> Result<Option<AssetRecord>> {
        let conn = self.conn.lock().unwrap();
        let sql = format!("SELECT {ASSET_COLUMNS} FROM assets WHERE asset_id = ?1");
        conn.query_row(&sql, params![asset_id], row_to_asset)
            .optional()
            .map_err(Into::into)
    }

    pub fn list_assets_for_job(&self, job_id: &str) -> Result<Vec<AssetRecord>> {
        let conn = self.conn.lock().unwrap();
        let sql = format!("SELECT {ASSET_COLUMNS} FROM assets WHERE job_id = ?1 ORDER BY created_at ASC, rowid ASC");
        let mut stmt = conn.prepare(&sql)?;
        let rows = stmt
            .query_map(params![job_id], row_to_asset)?
            .collect::<std::result::Result<Vec<_>, _>>()?;
        Ok(rows)
    }

    pub fn query_assets(&self, filter: &AssetFilter) -> Result<(Vec<AssetRecord>, i64)> {
        let mut clauses: Vec<&'static str> = Vec::new();
        let mut bind_vals: Vec<String> = Vec::new();

        if let Some(proj) = filter
            .game_project
            .as_deref()
            .filter(|s| !s.trim().is_empty())
        {
            clauses.push("game_project = ?");
            bind_vals.push(proj.trim().to_string());
        }
        if let Some(emp) = filter
            .employee_email
            .as_deref()
            .filter(|s| !s.trim().is_empty())
        {
            clauses.push("employee_email = ?");
            bind_vals.push(emp.trim().to_lowercase());
        }
        if let Some(status) = filter
            .review_status
            .as_deref()
            .filter(|s| !s.trim().is_empty())
        {
            clauses.push("review_status = ?");
            bind_vals.push(status.trim().to_ascii_uppercase());
        }
        if let Some(q) = filter
            .search_prompt
            .as_deref()
            .filter(|s| !s.trim().is_empty())
        {
            clauses.push("LOWER(prompt_excerpt) LIKE ?");
            bind_vals.push(format!("%{}%", q.trim().to_lowercase()));
        }

        let where_sql = if clauses.is_empty() {
            String::new()
        } else {
            format!("WHERE {}", clauses.join(" AND "))
        };

        let limit = if filter.limit <= 0 {
            50
        } else {
            filter.limit.min(200)
        };
        let offset = filter.offset.max(0);

        let conn = self.conn.lock().unwrap();
        let count_sql = format!("SELECT COUNT(*) FROM assets {where_sql}");
        let total_count: i64 = {
            let mut stmt = conn.prepare(&count_sql)?;
            let params_iter = rusqlite::params_from_iter(bind_vals.iter());
            stmt.query_row(params_iter, |r| r.get(0))?
        };

        let data_sql = format!(
            "SELECT asset_id, job_id, worker_id, employee_email, game_project, conversation_id,
                    prompt_excerpt, tool_args_json, sha256, rel_path, thumb_rel_path, mime_type,
                    byte_size, width, height, review_status, reviewed_by, review_note, reviewed_at, created_at
             FROM assets {where_sql}
             ORDER BY created_at DESC
             LIMIT {limit} OFFSET {offset}"
        );
        let mut stmt = conn.prepare(&data_sql)?;
        let params_iter = rusqlite::params_from_iter(bind_vals.iter());
        let assets = stmt
            .query_map(params_iter, row_to_asset)?
            .collect::<std::result::Result<Vec<_>, _>>()?;

        Ok((assets, total_count))
    }

    pub fn review_asset(
        &self,
        asset_id: &str,
        review_status: &str,
        reviewed_by: &str,
        review_note: &str,
    ) -> Result<AssetRecord> {
        let status = review_status.trim().to_ascii_uppercase();
        if !matches!(status.as_str(), "APPROVED" | "REJECTED" | "PENDING") {
            return Err(CoreError::InvalidArgument(format!(
                "invalid review_status '{review_status}', expected APPROVED, REJECTED, or PENDING"
            )));
        }
        let now = now_rfc3339();
        let conn = self.conn.lock().unwrap();
        let updated = conn.execute(
            "UPDATE assets SET review_status = ?2, reviewed_by = ?3, review_note = ?4, reviewed_at = ?5 WHERE asset_id = ?1",
            params![asset_id, status, reviewed_by.to_lowercase(), review_note, now],
        )?;
        drop(conn);
        if updated == 0 {
            return Err(CoreError::NotFound(format!("asset '{asset_id}' not found")));
        }
        self.get_asset(asset_id)?
            .ok_or_else(|| CoreError::NotFound(format!("asset '{asset_id}' not found")))
    }
}

fn now_rfc3339() -> String {
    Utc::now().to_rfc3339()
}

fn row_to_worker(r: &rusqlite::Row<'_>) -> rusqlite::Result<WorkerRecord> {
    Ok(WorkerRecord {
        worker_id: r.get(0)?,
        employee_email: r.get(1)?,
        container_id: r.get(2)?,
        auth_status: r.get(3)?,
        connection_state: r.get(4)?,
        max_concurrency: r.get(5)?,
        agy_version: r.get(6)?,
        last_heartbeat: r.get(7)?,
        signed_in_email: r.get(8)?,
        created_at: r.get(9)?,
    })
}

fn row_to_quota_block(r: &rusqlite::Row<'_>) -> rusqlite::Result<QuotaBlockRecord> {
    Ok(QuotaBlockRecord {
        worker_id: r.get(0)?,
        blocked_until: r.get(1)?,
        reason: r.get(2)?,
        source_job_id: r.get(3)?,
        signed_in_email: r.get(4)?,
        detected_at: r.get(5)?,
    })
}

fn row_to_batch(r: &rusqlite::Row<'_>) -> rusqlite::Result<BatchRecord> {
    Ok(BatchRecord {
        batch_id: r.get(0)?,
        employee_email: r.get(1)?,
        game_project: r.get(2)?,
        tags_json: r.get(3)?,
        created_at: r.get(4)?,
        pool_mode: r.get::<_, i64>(5)? != 0,
        pool_client: r.get(6)?,
    })
}

fn row_to_job(r: &rusqlite::Row<'_>) -> rusqlite::Result<JobRecord> {
    Ok(JobRecord {
        job_id: r.get(0)?,
        batch_id: r.get(1)?,
        worker_id: r.get(2)?,
        employee_email: r.get(3)?,
        conversation_id: r.get(4)?,
        label: r.get(5)?,
        prompt: r.get(6)?,
        reference_ids_json: r.get(7)?,
        status: r.get(8)?,
        error_message: r.get(9)?,
        started_at: r.get(10)?,
        finished_at: r.get(11)?,
        created_at: r.get(12)?,
        pool_mode: r.get::<_, i64>(13)? != 0,
        pool_client: r.get(14)?,
        attempt: r.get(15)?,
        requested_conversation_id: r.get(16)?,
        affinity_worker_id: r.get(17)?,
        output_subdir: r.get(18)?,
        timeout_seconds: r.get(19)?,
    })
}

fn row_to_asset(r: &rusqlite::Row<'_>) -> rusqlite::Result<AssetRecord> {
    Ok(AssetRecord {
        asset_id: r.get(0)?,
        job_id: r.get(1)?,
        worker_id: r.get(2)?,
        employee_email: r.get(3)?,
        game_project: r.get(4)?,
        conversation_id: r.get(5)?,
        prompt_excerpt: r.get(6)?,
        tool_args_json: r.get(7)?,
        sha256: r.get(8)?,
        rel_path: r.get(9)?,
        thumb_rel_path: r.get(10)?,
        mime_type: r.get(11)?,
        byte_size: r.get(12)?,
        width: r.get(13)?,
        height: r.get(14)?,
        review_status: r.get(15)?,
        reviewed_by: r.get(16)?,
        review_note: r.get(17)?,
        reviewed_at: r.get(18)?,
        created_at: r.get(19)?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn opens_on_disk_sqlite_in_wal_mode_and_runs_full_audit_lifecycle() {
        let tmp = TempDir::new().unwrap();
        let db_path = tmp.path().join("fleet.db");
        let store = FleetStore::open(&db_path).expect("open store");
        assert_eq!(store.journal_mode().unwrap().to_lowercase(), "wal");

        let w = store
            .upsert_worker(
                "agy-worker-alice",
                "alice@studio.example.com",
                2,
                "READY",
                "ONLINE",
                Some("1.0.0"),
            )
            .unwrap();
        assert_eq!(w.employee_email, "alice@studio.example.com");

        let b = store
            .create_batch("batch-1", "alice@studio.example.com", "aurora", "{}")
            .unwrap();
        assert_eq!(b.game_project, "aurora");

        let job = store
            .create_job(
                "job-1",
                Some("batch-1"),
                "agy-worker-alice",
                "alice@studio.example.com",
                None,
                Some("hero_v1"),
                "pixel art knight with glowing shield",
                &[],
            )
            .unwrap();
        assert_eq!(job.status, "QUEUED");

        store
            .update_job_status("job-1", "RUNNING", Some("conv-77"), None)
            .unwrap();
        store
            .append_job_event(
                "job-1".into(),
                "agy-worker-alice",
                "hook_pre_tool",
                "GENERATING",
                "{}",
            )
            .unwrap();

        let asset = store
            .insert_asset(&NewAsset {
                asset_id: "asset-1".into(),
                job_id: Some("job-1".into()),
                worker_id: "agy-worker-alice".into(),
                employee_email: "alice@studio.example.com".into(),
                game_project: "aurora".into(),
                conversation_id: Some("conv-77".into()),
                prompt_excerpt: "pixel art knight with glowing shield".into(),
                tool_args_json: r#"{"TypeName":"image-generator"}"#.into(),
                sha256: "abcdef123456".into(),
                rel_path: "aurora/2026/12/alice/asset-1_abcdef123456.png".into(),
                thumb_rel_path: None,
                mime_type: "image/png".into(),
                byte_size: 4096,
                width: Some(512),
                height: Some(512),
            })
            .unwrap();
        assert_eq!(asset.review_status, "PENDING");

        let (found, total) = store
            .query_assets(&AssetFilter {
                game_project: Some("aurora".into()),
                search_prompt: Some("knight".into()),
                ..Default::default()
            })
            .unwrap();
        assert_eq!(total, 1);
        assert_eq!(found[0].asset_id, "asset-1");

        let reviewed = store
            .review_asset("asset-1", "APPROVED", "lead@studio.example.com", "ship it")
            .unwrap();
        assert_eq!(reviewed.review_status, "APPROVED");
        assert_eq!(
            reviewed.reviewed_by.as_deref(),
            Some("lead@studio.example.com")
        );

        store
            .update_job_status("job-1", "COMPLETED", None, None)
            .unwrap();
        let finished = store.get_job("job-1").unwrap().unwrap();
        assert_eq!(finished.status, "COMPLETED");
        assert!(finished.started_at.is_some());
        assert!(finished.finished_at.is_some());

        let events = store.list_job_events("job-1").unwrap();
        assert_eq!(events.len(), 1);
    }

    #[test]
    fn paginates_and_filters_assets_and_rejects_invalid_review_status() {
        let store = FleetStore::open_in_memory().unwrap();
        store
            .upsert_worker(
                "w-a",
                "alice@studio.example.com",
                2,
                "READY",
                "ONLINE",
                Some("1.0"),
            )
            .unwrap();
        store
            .upsert_worker(
                "w-b",
                "bob@studio.example.com",
                2,
                "READY",
                "ONLINE",
                Some("1.0"),
            )
            .unwrap();

        for i in 0..4 {
            let (wid, email, proj) = if i < 3 {
                ("w-a", "alice@studio.example.com", "aurora")
            } else {
                ("w-b", "bob@studio.example.com", "nebula")
            };
            store
                .insert_asset(&NewAsset {
                    asset_id: format!("a-{i}"),
                    job_id: None,
                    worker_id: wid.into(),
                    employee_email: email.into(),
                    game_project: proj.into(),
                    conversation_id: None,
                    prompt_excerpt: format!("sword variant {i}"),
                    tool_args_json: "{}".into(),
                    sha256: format!("sha{i}"),
                    rel_path: format!("p/a-{i}.png"),
                    thumb_rel_path: None,
                    mime_type: "image/png".into(),
                    byte_size: 100,
                    width: Some(64),
                    height: Some(64),
                })
                .unwrap();
        }

        let (page, total) = store
            .query_assets(&AssetFilter {
                game_project: Some("aurora".into()),
                employee_email: Some("alice@studio.example.com".into()),
                limit: 2,
                offset: 1,
                ..Default::default()
            })
            .unwrap();
        assert_eq!(total, 3);
        assert_eq!(page.len(), 2);

        assert!(matches!(
            store.review_asset("a-0", "MAYBE", "lead@studio.example.com", ""),
            Err(CoreError::InvalidArgument(_))
        ));
        assert!(matches!(
            store.review_asset("missing", "APPROVED", "lead@studio.example.com", ""),
            Err(CoreError::NotFound(_))
        ));
    }

    #[test]
    fn persists_lists_expires_and_clears_worker_quota_blocks() {
        let tmp = TempDir::new().unwrap();
        let db_path = tmp.path().join("fleet.db");
        let store = FleetStore::open(&db_path).unwrap();
        let now = Utc::now();
        let future = (now + chrono::Duration::minutes(10))
            .to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
        let past =
            (now - chrono::Duration::minutes(1)).to_rfc3339_opts(chrono::SecondsFormat::Secs, true);

        store
            .set_quota_block(
                "w1",
                &future,
                "ResourceExhausted HTTP 429",
                "job-1",
                Some("Account@Studio.Local"),
            )
            .unwrap();
        // An expired block remains as history but is not active.
        store
            .set_quota_block("w2", &past, "old block", "job-old", None)
            .unwrap();

        let block = store.get_quota_block("w1").unwrap().unwrap();
        assert_eq!(block.worker_id, "w1");
        assert_eq!(block.blocked_until, future);
        assert_eq!(block.reason, "ResourceExhausted HTTP 429");
        assert_eq!(block.source_job_id, "job-1");
        assert_eq!(
            block.signed_in_email.as_deref(),
            Some("account@studio.local")
        );

        let active = store.list_active_quota_blocks(now).unwrap();
        assert_eq!(active.len(), 1);
        assert_eq!(active[0].worker_id, "w1");
        assert_eq!(store.list_quota_blocks().unwrap().len(), 2);

        // Persisted across reopening the database.
        drop(store);
        let store = FleetStore::open(&db_path).unwrap();
        assert!(store.get_quota_block("w1").unwrap().is_some());

        // Upsert refreshes the deadline/reason.
        let extended =
            (now + chrono::Duration::hours(2)).to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
        store
            .set_quota_block("w1", &extended, "still limited", "job-2", None)
            .unwrap();
        let refreshed = store.get_quota_block("w1").unwrap().unwrap();
        assert_eq!(refreshed.blocked_until, extended);
        assert_eq!(refreshed.reason, "still limited");
        assert!(refreshed.signed_in_email.is_none());

        assert!(store.clear_quota_block("w1").unwrap());
        assert!(store.get_quota_block("w1").unwrap().is_none());
        assert!(!store.clear_quota_block("w1").unwrap());
    }
}
