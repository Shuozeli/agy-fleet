use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use chrono::{Duration as ChronoDuration, Utc};
use serde::Serialize;
use tokio::sync::{
    broadcast, mpsc, oneshot, Mutex as AsyncMutex, OwnedSemaphorePermit, RwLock, Semaphore,
};
use tracing::{info, warn};
use uuid::Uuid;

use fleet_core::auth::{AuthProvider, CallerIdentity};
use fleet_core::config::PolicyConfig;
use fleet_core::quota::{detect_quota_exhaustion, QuotaExhaustion};
use fleet_core::store::{AssetFilter, AssetRecord, FleetStore, JobRecord, NewAsset, WorkerRecord};
use fleet_core::vault::{LocalVault, VaultWriteMeta};
use fleet_core::{CoreError, Result};
use fleet_proto::v1::{
    self as pb, controller_command, worker_frame, ApprovalDecision, ApprovalRequest,
    ArtifactHeader, ArtifactReceipt, AssetMetadata, ControllerCommand, DispatchJobCommand,
    ImageBatchHandle, ImageBatchRequest, JobRef, JobStatus, LoginChallenge, LoginResult,
    LogoutCommand, LogoutResult, PoolBatchHandle, PoolBatchRequest, PoolJobStatus, PoolStats,
    PoolWorkerLoad, ProgressEvent, PtyFrame, ReferenceImage, StartLoginCommand,
    SubmitLoginCodeCommand, WorkerFrame, WorkerInfo,
};

#[derive(Debug, Clone, Serialize)]
pub struct PendingApprovalInfo {
    pub approval_id: String,
    pub worker_id: String,
    pub employee_email: String,
    pub job_id: String,
    pub batch_id: String,
    pub tool_name: String,
    pub tool_args_json: String,
    pub reason: String,
    pub created_at_ms: i64,
}

struct ConnectedWorker {
    conn_id: u64,
    worker_id: String,
    employee_email: String,
    max_concurrency: i32,
    cmd_tx: mpsc::Sender<ControllerCommand>,
}

struct PendingLogin {
    employee_email: String,
    worker_id: String,
    challenge_tx: Option<oneshot::Sender<LoginChallenge>>,
    result_tx: Option<oneshot::Sender<LoginResult>>,
}

struct PtyRoute {
    employee_email: String,
    worker_id: String,
    out_tx: mpsc::Sender<PtyFrame>,
}

pub struct FleetHub {
    store: FleetStore,
    vault: LocalVault,
    auth: AuthProvider,
    policy: PolicyConfig,
    public_http_base_url: String,
    signed_url_ttl_secs: i64,
    next_conn_id: AtomicU64,
    workers: RwLock<HashMap<String, ConnectedWorker>>,
    email_to_worker: RwLock<HashMap<String, String>>,
    batch_channels: RwLock<HashMap<String, broadcast::Sender<ProgressEvent>>>,
    batch_history: RwLock<HashMap<String, Vec<ProgressEvent>>>,
    job_permits: RwLock<HashMap<String, OwnedSemaphorePermit>>,
    pending_approvals: RwLock<HashMap<String, PendingApprovalInfo>>,
    pending_logins: RwLock<HashMap<String, PendingLogin>>,
    pending_logouts: RwLock<HashMap<String, oneshot::Sender<LogoutResult>>>,
    pty_routes: RwLock<HashMap<String, PtyRoute>>,
    /// Serializes every shared-pool scheduling decision (submit/cancel/finish/disconnect).
    pool_dispatch_lock: AsyncMutex<()>,
    /// Round-robin cursor used only to break ties between equally loaded workers.
    pool_rr_cursor: AtomicU64,
    /// Inline reference images (img2img inputs) keyed by pool job id. Kept until
    /// the job reaches a terminal state; retries re-send the same references.
    pool_references: RwLock<HashMap<String, Vec<ReferenceImage>>>,
}

impl FleetHub {
    pub fn new(
        store: FleetStore,
        vault: LocalVault,
        auth: AuthProvider,
        policy: PolicyConfig,
        public_http_base_url: String,
    ) -> Arc<Self> {
        Arc::new(Self {
            store,
            vault,
            auth,
            policy,
            public_http_base_url,
            signed_url_ttl_secs: 600,
            next_conn_id: AtomicU64::new(1),
            workers: RwLock::new(HashMap::new()),
            email_to_worker: RwLock::new(HashMap::new()),
            batch_channels: RwLock::new(HashMap::new()),
            batch_history: RwLock::new(HashMap::new()),
            job_permits: RwLock::new(HashMap::new()),
            pending_approvals: RwLock::new(HashMap::new()),
            pending_logins: RwLock::new(HashMap::new()),
            pending_logouts: RwLock::new(HashMap::new()),
            pty_routes: RwLock::new(HashMap::new()),
            pool_dispatch_lock: AsyncMutex::new(()),
            pool_rr_cursor: AtomicU64::new(0),
            pool_references: RwLock::new(HashMap::new()),
        })
    }

    pub async fn close_all_streams(&self) {
        self.workers.write().await.clear();
        self.email_to_worker.write().await.clear();
        self.batch_channels.write().await.clear();
        self.pty_routes.write().await.clear();
        self.pending_approvals.write().await.clear();
        self.pending_logins.write().await.clear();
        self.pending_logouts.write().await.clear();
        self.job_permits.write().await.clear();
        self.pool_references.write().await.clear();
    }

    pub fn store(&self) -> &FleetStore {
        &self.store
    }

    pub fn vault(&self) -> &LocalVault {
        &self.vault
    }

    pub fn auth(&self) -> &AuthProvider {
        &self.auth
    }

    pub fn policy(&self) -> &PolicyConfig {
        &self.policy
    }

    pub fn public_http_base_url(&self) -> &str {
        &self.public_http_base_url
    }

    // -------------------------------------------------------------------------
    // Worker Tunnel Registration & Incoming Frame Handling
    // -------------------------------------------------------------------------
    #[allow(clippy::too_many_arguments)]
    pub async fn register_worker(
        &self,
        worker_id: String,
        employee_email: String,
        max_concurrency: i32,
        agy_version: Option<String>,
        auth_status: String,
        signed_in_email: Option<String>,
        cmd_tx: mpsc::Sender<ControllerCommand>,
    ) -> Result<u64> {
        let email = employee_email.trim().to_lowercase();
        let max_c = max_concurrency.max(1);
        let auth_st = if auth_status.trim().is_empty() {
            "LOGGED_OUT".to_string()
        } else {
            auth_status.trim().to_ascii_uppercase()
        };

        self.store.upsert_worker(
            &worker_id,
            &email,
            max_c,
            &auth_st,
            "ONLINE",
            agy_version.as_deref(),
        )?;
        self.store
            .update_worker_auth_status(&worker_id, &auth_st, signed_in_email.as_deref())?;
        self.clear_quota_block_if_account_changed(&worker_id);

        let conn_id = self.next_conn_id.fetch_add(1, Ordering::SeqCst);
        {
            let mut workers = self.workers.write().await;
            workers.insert(
                worker_id.clone(),
                ConnectedWorker {
                    conn_id,
                    worker_id: worker_id.clone(),
                    employee_email: email.clone(),
                    max_concurrency: max_c,
                    cmd_tx,
                },
            );
        }
        {
            let mut e2w = self.email_to_worker.write().await;
            e2w.insert(email.clone(), worker_id.clone());
        }

        info!(worker_id = %worker_id, employee = %email, auth_status = %auth_st, "worker connected");
        if let Err(e) = self.schedule_pool().await {
            warn!(error = %e, "shared pool scheduling after worker registration failed");
        }
        Ok(conn_id)
    }

    pub async fn unregister_worker(&self, worker_id: &str, conn_id: u64) {
        // Hold the pool dispatch lock so no pool job can be dispatched to this worker
        // after we snapshot its in-flight jobs and while we requeue them.
        let _dispatch_guard = self.pool_dispatch_lock.lock().await;
        let mut removed_email: Option<String> = None;
        {
            let mut workers = self.workers.write().await;
            if let Some(existing) = workers.get(worker_id) {
                if existing.conn_id == conn_id {
                    removed_email = Some(existing.employee_email.clone());
                    workers.remove(worker_id);
                }
            }
        }
        if let Some(email) = removed_email {
            let mut e2w = self.email_to_worker.write().await;
            if e2w.get(&email).map(|s| s.as_str()) == Some(worker_id) {
                e2w.remove(&email);
            }
            drop(e2w);

            let _ = self.store.set_worker_offline(worker_id);

            // Clean up any pending approvals belonging to this disconnected worker.
            {
                let mut approvals = self.pending_approvals.write().await;
                approvals.retain(|_, a| a.worker_id != worker_id);
            }

            // Fail any in-flight jobs on this worker and release their concurrency permits.
            if let Ok(active_jobs) = self.store.list_active_jobs_for_worker(worker_id) {
                for job in active_jobs {
                    if job.pool_mode {
                        // A job that continues an existing conversation cannot move to
                        // another seat (the conversation lives on this worker), so it fails
                        // rather than silently losing context. Fresh-session jobs get one
                        // automatic retry on another available worker.
                        let pinned = job
                            .requested_conversation_id
                            .as_deref()
                            .map(|s| !s.trim().is_empty())
                            .unwrap_or(false);
                        let can_retry = !pinned && job.attempt < 2;
                        if can_retry {
                            match self.store.requeue_pool_job(&job.job_id) {
                                Ok(true) => {
                                    info!(
                                        job_id = %job.job_id,
                                        worker_id = %worker_id,
                                        attempt = job.attempt,
                                        "pool job requeued after worker disconnect"
                                    );
                                    if let Some(batch_id) = job.batch_id.clone() {
                                        self.publish_progress(ProgressEvent {
                                            batch_id,
                                            job_id: job.job_id.clone(),
                                            conversation_id: String::new(),
                                            phase: "QUEUED".into(),
                                            message: format!(
                                                "Worker '{}' disconnected; retrying on another worker (attempt {})",
                                                worker_id,
                                                job.attempt + 1
                                            ),
                                            approval_id: String::new(),
                                            tool_name: String::new(),
                                            tool_args_json: String::new(),
                                            asset_ids: Vec::new(),
                                            timestamp_ms: Utc::now().timestamp_millis(),
                                        })
                                        .await;
                                    }
                                }
                                Ok(false) => {}
                                Err(e) => {
                                    warn!(job_id = %job.job_id, error = %e, "failed to requeue pool job");
                                }
                            }
                        } else {
                            let msg = if pinned {
                                format!(
                                    "conversation owner '{}' disconnected mid-job; affinity-pinned conversation was not moved to another worker",
                                    worker_id
                                )
                            } else {
                                format!(
                                    "worker '{}' disconnected while job was in progress; automatic retry already used",
                                    worker_id
                                )
                            };
                            self.pool_references.write().await.remove(&job.job_id);
                            let _ = self.store.update_job_status(
                                &job.job_id,
                                "FAILED",
                                None,
                                Some(&msg),
                            );
                            if let Some(batch_id) = job.batch_id.clone() {
                                self.publish_progress(ProgressEvent {
                                    batch_id,
                                    job_id: job.job_id.clone(),
                                    conversation_id: job.conversation_id.unwrap_or_default(),
                                    phase: "FAILED".into(),
                                    message: msg,
                                    approval_id: String::new(),
                                    tool_name: String::new(),
                                    tool_args_json: String::new(),
                                    asset_ids: Vec::new(),
                                    timestamp_ms: Utc::now().timestamp_millis(),
                                })
                                .await;
                            }
                        }
                    } else {
                        {
                            let mut permits = self.job_permits.write().await;
                            permits.remove(&job.job_id);
                        }
                        let msg = "worker disconnected while job was in progress";
                        let _ =
                            self.store
                                .update_job_status(&job.job_id, "FAILED", None, Some(msg));
                        if let Some(batch_id) = job.batch_id {
                            self.publish_progress(ProgressEvent {
                                batch_id,
                                job_id: job.job_id,
                                conversation_id: job.conversation_id.unwrap_or_default(),
                                phase: "FAILED".into(),
                                message: msg.into(),
                                approval_id: String::new(),
                                tool_name: String::new(),
                                tool_args_json: String::new(),
                                asset_ids: Vec::new(),
                                timestamp_ms: Utc::now().timestamp_millis(),
                            })
                            .await;
                        }
                    }
                }
            }

            info!(worker_id = %worker_id, employee = %email, "worker disconnected");
        }

        // Requeued pool jobs can immediately move to other workers with free slots.
        if let Err(e) = self.schedule_pool_locked().await {
            warn!(error = %e, "shared pool scheduling after worker disconnect failed");
        }
    }

    pub async fn handle_worker_frame(&self, worker_id: &str, frame: WorkerFrame) {
        let Some(payload) = frame.payload else {
            return;
        };
        match payload {
            worker_frame::Payload::Register(_) => {}
            worker_frame::Payload::Heartbeat(hb) => {
                let auth_st = if hb.auth_status.is_empty() {
                    "LOGGED_OUT"
                } else {
                    &hb.auth_status
                };
                let signed_in = if hb.signed_in_email.is_empty() {
                    None
                } else {
                    Some(hb.signed_in_email.as_str())
                };
                if let Err(e) = self
                    .store
                    .update_worker_heartbeat(worker_id, auth_st, signed_in)
                {
                    warn!(worker_id = %worker_id, error = %e, "heartbeat store update failed");
                }
                if auth_st == "READY" {
                    // A worker that just became READY may unblock queued pool jobs.
                    if let Err(e) = self.schedule_pool().await {
                        warn!(error = %e, "shared pool scheduling after heartbeat failed");
                    }
                }
            }
            worker_frame::Payload::Progress(ev) => {
                let job_meta = if ev.job_id.is_empty() {
                    None
                } else {
                    self.store.get_job(&ev.job_id).ok().flatten()
                };
                if let Some(j) = &job_meta {
                    if j.pool_mode
                        && (j.worker_id != worker_id || is_terminal_job_status(&j.status))
                    {
                        // Stale progress from an old attempt/worker or after the controller
                        // already finalized this pool job (timeout, cancel, quota failure).
                        return;
                    }
                    if j.pool_mode && !ev.conversation_id.trim().is_empty() {
                        let _ = self.store.set_conversation_owner(
                            &ev.conversation_id,
                            worker_id,
                            &ev.job_id,
                        );
                    }
                }
                if !ev.job_id.is_empty() {
                    let _ = self.store.update_job_status(
                        &ev.job_id,
                        &ev.phase,
                        if ev.conversation_id.is_empty() {
                            None
                        } else {
                            Some(ev.conversation_id.as_str())
                        },
                        None,
                    );
                    let payload_json = serde_json::json!({
                        "message": ev.message,
                        "tool_name": ev.tool_name,
                        "asset_ids": ev.asset_ids,
                    })
                    .to_string();
                    let _ = self.store.append_job_event(
                        Some(&ev.job_id),
                        worker_id,
                        "stream_json",
                        &ev.phase,
                        &payload_json,
                    );
                }
                self.publish_progress(ev).await;
            }
            worker_frame::Payload::HookEvent(hook) => {
                let quota_job_id = hook.job_id.clone();
                let hook_job = if hook.job_id.is_empty() {
                    None
                } else {
                    self.store.get_job(&hook.job_id).ok().flatten()
                };
                let hook_owned_and_active = hook_job
                    .as_ref()
                    .map(|j| {
                        !j.pool_mode
                            || (j.worker_id == worker_id && !is_terminal_job_status(&j.status))
                    })
                    .unwrap_or(true);
                // Only structured error fields are inspected for provider quota errors.
                let quota_signal = if hook.event_type == "post_tool" {
                    detect_quota_exhaustion(&hook.payload_json)
                } else {
                    None
                };
                let source = format!("hook_{}", hook.event_type);
                let phase = match hook.event_type.as_str() {
                    "pre_tool" => "GENERATING",
                    "post_tool" => "ARTIFACT_CAPTURED",
                    "stop" => "COMPLETED",
                    _ => "RUNNING",
                };
                let _ = self.store.append_job_event(
                    if hook.job_id.is_empty() {
                        None
                    } else {
                        Some(hook.job_id.as_str())
                    },
                    worker_id,
                    &source,
                    phase,
                    &hook.payload_json,
                );
                if hook_owned_and_active
                    && !hook.batch_id.is_empty()
                    && !hook.job_id.is_empty()
                    && hook.event_type == "pre_tool"
                {
                    let _ = self.store.update_job_status(
                        &hook.job_id,
                        "GENERATING",
                        if hook.conversation_id.is_empty() {
                            None
                        } else {
                            Some(hook.conversation_id.as_str())
                        },
                        None,
                    );
                    self.publish_progress(ProgressEvent {
                        batch_id: hook.batch_id,
                        job_id: hook.job_id,
                        conversation_id: hook.conversation_id,
                        phase: "GENERATING".into(),
                        message: format!("Executing tool {}", hook.tool_name),
                        approval_id: String::new(),
                        tool_name: hook.tool_name,
                        tool_args_json: hook.payload_json,
                        asset_ids: Vec::new(),
                        timestamp_ms: Utc::now().timestamp_millis(),
                    })
                    .await;
                }
                if let Some(signal) = quota_signal {
                    self.handle_worker_quota_exhausted(worker_id, &quota_job_id, signal)
                        .await;
                }
            }
            worker_frame::Payload::ApprovalRequest(req) => {
                self.handle_approval_request(worker_id, req).await;
            }
            worker_frame::Payload::JobFinished(fin) => {
                let job_meta = if fin.job_id.is_empty() {
                    None
                } else {
                    self.store.get_job(&fin.job_id).ok().flatten()
                };
                if let Some(j) = &job_meta {
                    if j.pool_mode
                        && (j.worker_id != worker_id || is_terminal_job_status(&j.status))
                    {
                        // Ignore a stale/duplicate completion from a previous attempt/owner,
                        // or a late frame after the controller already finalized this job.
                        return;
                    }
                }
                let is_pool = job_meta.as_ref().map(|j| j.pool_mode).unwrap_or(false);
                // Release bounded fan-out concurrency slot first so next queued job proceeds immediately.
                {
                    let mut permits = self.job_permits.write().await;
                    permits.remove(&fin.job_id);
                }
                let _ = self.store.update_job_status(
                    &fin.job_id,
                    &fin.status,
                    if fin.conversation_id.is_empty() {
                        None
                    } else {
                        Some(fin.conversation_id.as_str())
                    },
                    if fin.error_message.is_empty() {
                        None
                    } else {
                        Some(fin.error_message.as_str())
                    },
                );
                let _ = self.store.append_job_event(
                    Some(&fin.job_id),
                    worker_id,
                    "controller",
                    &fin.status,
                    &serde_json::json!({"error": fin.error_message}).to_string(),
                );
                if is_pool && !fin.conversation_id.trim().is_empty() {
                    let _ = self.store.set_conversation_owner(
                        &fin.conversation_id,
                        worker_id,
                        &fin.job_id,
                    );
                }
                if is_pool {
                    // Terminal state reached: inline reference images are no longer needed.
                    self.pool_references.write().await.remove(&fin.job_id);
                }
                self.publish_progress(ProgressEvent {
                    batch_id: fin.batch_id,
                    job_id: fin.job_id,
                    conversation_id: fin.conversation_id,
                    phase: fin.status,
                    message: fin.error_message,
                    approval_id: String::new(),
                    tool_name: String::new(),
                    tool_args_json: String::new(),
                    asset_ids: Vec::new(),
                    timestamp_ms: Utc::now().timestamp_millis(),
                })
                .await;
                if is_pool {
                    if let Err(e) = self.schedule_pool().await {
                        warn!(error = %e, "shared pool scheduling after job finish failed");
                    }
                }
            }
            worker_frame::Payload::LoginChallenge(ch) => {
                let mut logins = self.pending_logins.write().await;
                if let Some(waiter) = logins.get_mut(&ch.login_session_id) {
                    if let Some(tx) = waiter.challenge_tx.take() {
                        let _ = tx.send(ch);
                    }
                }
            }
            worker_frame::Payload::LoginResult(res) => {
                if res.auth_status == "READY" {
                    let signed_in = if res.signed_in_email.is_empty() {
                        None
                    } else {
                        Some(res.signed_in_email.as_str())
                    };
                    let _ = self
                        .store
                        .update_worker_auth_status(worker_id, "READY", signed_in);
                    self.clear_quota_block_if_account_changed(worker_id);
                    if let Err(e) = self.schedule_pool().await {
                        warn!(error = %e, "shared pool scheduling after worker auth became READY failed");
                    }
                }
                let mut logins = self.pending_logins.write().await;
                if res.auth_status == "PROMPT_REQUIRED" {
                    // Keep the pending login session alive for Workspace quota/tier/project follow-up input!
                    if let Some(waiter) = logins.get_mut(&res.login_session_id) {
                        if let Some(tx) = waiter.result_tx.take() {
                            let _ = tx.send(res);
                        }
                    }
                } else if let Some(mut waiter) = logins.remove(&res.login_session_id) {
                    if let Some(tx) = waiter.result_tx.take() {
                        let _ = tx.send(res);
                    }
                }
            }
            worker_frame::Payload::LogoutResult(res) => {
                if res.success {
                    let _ = self
                        .store
                        .update_worker_auth_status(worker_id, "LOGGED_OUT", None);
                }
                let mut logouts = self.pending_logouts.write().await;
                if let Some(tx) = logouts.remove(&res.request_id) {
                    let _ = tx.send(res);
                }
            }
            worker_frame::Payload::PtyOutput(frame) => {
                let tx = {
                    let routes = self.pty_routes.read().await;
                    routes.get(&frame.pty_session_id).map(|r| r.out_tx.clone())
                };
                if let Some(tx) = tx {
                    let _ = tx.send(frame).await;
                }
            }
        }
    }

    async fn handle_approval_request(&self, worker_id: &str, req: ApprovalRequest) {
        let employee_email = {
            let workers = self.workers.read().await;
            workers
                .get(worker_id)
                .map(|w| w.employee_email.clone())
                .unwrap_or_default()
        };

        let info = PendingApprovalInfo {
            approval_id: req.approval_id.clone(),
            worker_id: worker_id.to_string(),
            employee_email,
            job_id: req.job_id.clone(),
            batch_id: req.batch_id.clone(),
            tool_name: req.tool_name.clone(),
            tool_args_json: req.tool_args_json.clone(),
            reason: req.reason.clone(),
            created_at_ms: Utc::now().timestamp_millis(),
        };

        {
            let mut approvals = self.pending_approvals.write().await;
            approvals.insert(req.approval_id.clone(), info);
        }

        if !req.job_id.is_empty() {
            let _ = self
                .store
                .update_job_status(&req.job_id, "AWAITING_APPROVAL", None, None);
            let _ = self.store.append_job_event(
                Some(&req.job_id),
                worker_id,
                "approval",
                "AWAITING_APPROVAL",
                &serde_json::json!({
                    "approval_id": req.approval_id,
                    "tool_name": req.tool_name,
                    "reason": req.reason,
                })
                .to_string(),
            );
        }

        self.publish_progress(ProgressEvent {
            batch_id: req.batch_id,
            job_id: req.job_id,
            conversation_id: String::new(),
            phase: "AWAITING_APPROVAL".into(),
            message: req.reason,
            approval_id: req.approval_id,
            tool_name: req.tool_name,
            tool_args_json: req.tool_args_json,
            asset_ids: Vec::new(),
            timestamp_ms: Utc::now().timestamp_millis(),
        })
        .await;
    }

    async fn publish_progress(&self, ev: ProgressEvent) {
        if ev.batch_id.is_empty() {
            return;
        }
        {
            let mut hist = self.batch_history.write().await;
            let list = hist.entry(ev.batch_id.clone()).or_default();
            if list.len() < 512 {
                list.push(ev.clone());
            }
        }
        let tx = {
            let chans = self.batch_channels.read().await;
            chans.get(&ev.batch_id).cloned()
        };
        if let Some(tx) = tx {
            let _ = tx.send(ev);
        }
    }

    async fn get_or_create_batch_channel(
        &self,
        batch_id: &str,
    ) -> broadcast::Sender<ProgressEvent> {
        {
            let chans = self.batch_channels.read().await;
            if let Some(tx) = chans.get(batch_id) {
                return tx.clone();
            }
        }
        let mut chans = self.batch_channels.write().await;
        chans
            .entry(batch_id.to_string())
            .or_insert_with(|| broadcast::channel(256).0)
            .clone()
    }

    /// Strict 1-to-1 lookup: resolves ONLY the calling employee's own connected worker.
    async fn require_caller_connected_worker(
        &self,
        caller: &CallerIdentity,
    ) -> Result<(String, mpsc::Sender<ControllerCommand>, i32)> {
        let worker_id = {
            let e2w = self.email_to_worker.read().await;
            e2w.get(&caller.email).cloned()
        }
        .ok_or_else(|| {
            CoreError::NotFound(format!(
                "no online agy worker connected for '{}'",
                caller.email
            ))
        })?;

        let workers = self.workers.read().await;
        let w = workers.get(&worker_id).ok_or_else(|| {
            CoreError::NotFound(format!(
                "worker '{}' for '{}' is offline",
                worker_id, caller.email
            ))
        })?;
        AuthProvider::ensure_strict_seat_owner(caller, &w.employee_email)?;
        Ok((w.worker_id.clone(), w.cmd_tx.clone(), w.max_concurrency))
    }

    // -------------------------------------------------------------------------
    // Client Operations: Image Batch Fan-Out, Progress Watch, Cancel, Approvals
    // -------------------------------------------------------------------------
    pub async fn submit_image_batch(
        self: &Arc<Self>,
        caller: &CallerIdentity,
        req: ImageBatchRequest,
    ) -> Result<ImageBatchHandle> {
        self.policy.validate_batch_size(req.prompts.len())?;
        for spec in &req.prompts {
            self.policy.check_prompt(&spec.prompt)?;
        }

        let (worker_id, cmd_tx, worker_max_c) =
            self.require_caller_connected_worker(caller).await?;

        // Enforce that the employee's worker is authenticated via `agy login`.
        if let Some(rec) = self.store.get_worker(&worker_id)? {
            if rec.auth_status != "READY" {
                return Err(CoreError::PolicyViolation(format!(
                    "worker '{}' auth_status is '{}'; complete self-service agy login first",
                    worker_id, rec.auth_status
                )));
            }
        }

        let game_project = if req.game_project.trim().is_empty() {
            "unassigned".to_string()
        } else {
            req.game_project.trim().to_string()
        };
        let batch_id = Uuid::new_v4().to_string();
        let tags_json = serde_json::to_string(&req.tags)?;
        self.store
            .create_batch(&batch_id, &caller.email, &game_project, &tags_json)?;

        let _ = self.get_or_create_batch_channel(&batch_id).await;

        let effective_parallel = {
            let requested = if req.max_parallel <= 0 {
                worker_max_c
            } else {
                req.max_parallel
            };
            requested
                .min(worker_max_c)
                .min(self.policy.max_parallel_per_worker)
                .max(1) as usize
        };
        let timeout_secs = if req.timeout_seconds <= 0 {
            self.policy.default_job_timeout_seconds
        } else {
            req.timeout_seconds
        };

        let mut job_ids = Vec::with_capacity(req.prompts.len());
        let mut commands = Vec::with_capacity(req.prompts.len());

        for (idx, spec) in req.prompts.iter().enumerate() {
            let job_id = Uuid::new_v4().to_string();
            let label = if spec.label.trim().is_empty() {
                format!("variant_{}", idx + 1)
            } else {
                spec.label.trim().to_string()
            };
            self.store.create_job(
                &job_id,
                Some(&batch_id),
                &worker_id,
                &caller.email,
                if req.conversation_id.is_empty() {
                    None
                } else {
                    Some(req.conversation_id.as_str())
                },
                Some(&label),
                &spec.prompt,
                &spec.reference_asset_ids,
            )?;

            self.publish_progress(ProgressEvent {
                batch_id: batch_id.clone(),
                job_id: job_id.clone(),
                conversation_id: req.conversation_id.clone(),
                phase: "QUEUED".into(),
                message: format!("Queued {label}"),
                approval_id: String::new(),
                tool_name: String::new(),
                tool_args_json: String::new(),
                asset_ids: Vec::new(),
                timestamp_ms: Utc::now().timestamp_millis(),
            })
            .await;

            job_ids.push(job_id.clone());
            commands.push(DispatchJobCommand {
                job_id,
                batch_id: batch_id.clone(),
                game_project: game_project.clone(),
                conversation_id: req.conversation_id.clone(),
                label,
                prompt: spec.prompt.clone(),
                reference_asset_ids: spec.reference_asset_ids.clone(),
                output_subdir: spec.output_subdir.clone(),
                timeout_seconds: timeout_secs,
                reference_images: Vec::new(),
                require_artifact: false,
            });
        }

        // Bounded concurrency fan-out scheduler scoped strictly to caller's own worker.
        let hub = Arc::clone(self);
        let sem = Arc::new(Semaphore::new(effective_parallel));
        let wid = worker_id.clone();
        tokio::spawn(async move {
            for cmd in commands {
                let Ok(permit) = Arc::clone(&sem).acquire_owned().await else {
                    break;
                };
                // Skip jobs that were already cancelled while queued.
                if let Ok(Some(rec)) = hub.store.get_job(&cmd.job_id) {
                    if rec.status == "CANCELLED" {
                        drop(permit);
                        continue;
                    }
                }
                {
                    let mut permits = hub.job_permits.write().await;
                    permits.insert(cmd.job_id.clone(), permit);
                }
                let _ = hub
                    .store
                    .update_job_status(&cmd.job_id, "RUNNING", None, None);
                hub.publish_progress(ProgressEvent {
                    batch_id: cmd.batch_id.clone(),
                    job_id: cmd.job_id.clone(),
                    conversation_id: cmd.conversation_id.clone(),
                    phase: "RUNNING".into(),
                    message: format!("Dispatched {} to {}", cmd.label, wid),
                    approval_id: String::new(),
                    tool_name: String::new(),
                    tool_args_json: String::new(),
                    asset_ids: Vec::new(),
                    timestamp_ms: Utc::now().timestamp_millis(),
                })
                .await;

                if cmd_tx
                    .send(ControllerCommand {
                        payload: Some(controller_command::Payload::DispatchJob(cmd.clone())),
                    })
                    .await
                    .is_err()
                {
                    let mut permits = hub.job_permits.write().await;
                    permits.remove(&cmd.job_id);
                    let _ = hub.store.update_job_status(
                        &cmd.job_id,
                        "FAILED",
                        None,
                        Some("worker disconnected during dispatch"),
                    );
                    hub.publish_progress(ProgressEvent {
                        batch_id: cmd.batch_id,
                        job_id: cmd.job_id,
                        conversation_id: String::new(),
                        phase: "FAILED".into(),
                        message: "worker disconnected during dispatch".into(),
                        approval_id: String::new(),
                        tool_name: String::new(),
                        tool_args_json: String::new(),
                        asset_ids: Vec::new(),
                        timestamp_ms: Utc::now().timestamp_millis(),
                    })
                    .await;
                }
            }
        });

        Ok(ImageBatchHandle {
            batch_id,
            worker_id,
            employee_email: caller.email.clone(),
            job_ids,
        })
    }

    pub async fn subscribe_batch_progress(
        &self,
        caller: &CallerIdentity,
        batch_id: &str,
    ) -> Result<(Vec<ProgressEvent>, broadcast::Receiver<ProgressEvent>)> {
        let batch = self
            .store
            .get_batch(batch_id)?
            .ok_or_else(|| CoreError::NotFound(format!("batch '{batch_id}' not found")))?;
        if !AuthProvider::can_audit_all(caller) {
            AuthProvider::ensure_strict_seat_owner(caller, &batch.employee_email)?;
        }

        let tx = self.get_or_create_batch_channel(batch_id).await;
        let rx = tx.subscribe();
        let history = {
            let hist = self.batch_history.read().await;
            hist.get(batch_id).cloned().unwrap_or_default()
        };
        Ok((history, rx))
    }

    pub async fn cancel_job(&self, caller: &CallerIdentity, job_id: &str) -> Result<JobStatus> {
        let job = self
            .store
            .get_job(job_id)?
            .ok_or_else(|| CoreError::NotFound(format!("job '{job_id}' not found")))?;
        AuthProvider::ensure_strict_seat_owner(caller, &job.employee_email)?;

        let was_queued = job.status == "QUEUED";
        self.store
            .update_job_status(job_id, "CANCELLED", None, Some("cancelled by caller"))?;

        {
            let mut permits = self.job_permits.write().await;
            permits.remove(job_id);
        }

        if !was_queued {
            let tx = {
                let workers = self.workers.read().await;
                workers.get(&job.worker_id).map(|w| w.cmd_tx.clone())
            };
            if let Some(tx) = tx {
                let _ = tx
                    .send(ControllerCommand {
                        payload: Some(controller_command::Payload::CancelJob(JobRef {
                            job_id: job_id.to_string(),
                        })),
                    })
                    .await;
            }
        }

        if let Some(batch_id) = job.batch_id.clone() {
            self.publish_progress(ProgressEvent {
                batch_id,
                job_id: job_id.to_string(),
                conversation_id: job.conversation_id.clone().unwrap_or_default(),
                phase: "CANCELLED".into(),
                message: "Cancelled by user".into(),
                approval_id: String::new(),
                tool_name: String::new(),
                tool_args_json: String::new(),
                asset_ids: Vec::new(),
                timestamp_ms: Utc::now().timestamp_millis(),
            })
            .await;
        }

        let updated = self.store.get_job(job_id)?.unwrap_or(job);
        Ok(job_record_to_status(&updated))
    }

    pub async fn list_pending_approvals(
        &self,
        caller: &CallerIdentity,
    ) -> Vec<PendingApprovalInfo> {
        let approvals = self.pending_approvals.read().await;
        approvals
            .values()
            .filter(|a| {
                AuthProvider::can_review(caller)
                    || a.employee_email.eq_ignore_ascii_case(&caller.email)
            })
            .cloned()
            .collect()
    }

    pub async fn respond_approval(
        &self,
        caller: &CallerIdentity,
        decision: ApprovalDecision,
    ) -> Result<()> {
        let pending = {
            let approvals = self.pending_approvals.read().await;
            approvals.get(&decision.approval_id).cloned()
        }
        .ok_or_else(|| {
            CoreError::NotFound(format!("approval '{}' not found", decision.approval_id))
        })?;

        if !AuthProvider::can_review(caller) {
            AuthProvider::ensure_strict_seat_owner(caller, &pending.employee_email)?;
        }

        {
            let mut approvals = self.pending_approvals.write().await;
            approvals.remove(&decision.approval_id);
        }

        let tx = {
            let workers = self.workers.read().await;
            workers.get(&pending.worker_id).map(|w| w.cmd_tx.clone())
        }
        .ok_or_else(|| CoreError::NotFound(format!("worker '{}' is offline", pending.worker_id)))?;

        tx.send(ControllerCommand {
            payload: Some(controller_command::Payload::ApprovalDecision(
                decision.clone(),
            )),
        })
        .await
        .map_err(|_| CoreError::Internal("failed to send approval decision to worker".into()))?;

        let next_phase = if decision.allow {
            "GENERATING"
        } else {
            "DENIED"
        };
        if !pending.job_id.is_empty() {
            let _ = self.store.append_job_event(
                Some(&pending.job_id),
                &pending.worker_id,
                "approval",
                next_phase,
                &serde_json::json!({
                    "approval_id": decision.approval_id,
                    "allow": decision.allow,
                    "by": caller.email,
                    "reason": decision.reason,
                })
                .to_string(),
            );
        }
        if !pending.batch_id.is_empty() {
            self.publish_progress(ProgressEvent {
                batch_id: pending.batch_id,
                job_id: pending.job_id,
                conversation_id: String::new(),
                phase: next_phase.into(),
                message: format!(
                    "Approval {} by {}",
                    if decision.allow { "granted" } else { "denied" },
                    caller.email
                ),
                approval_id: decision.approval_id,
                tool_name: pending.tool_name,
                tool_args_json: String::new(),
                asset_ids: Vec::new(),
                timestamp_ms: Utc::now().timestamp_millis(),
            })
            .await;
        }
        Ok(())
    }

    // -------------------------------------------------------------------------
    // Shared Worker Pool (no employee role): dynamic per-job load balancing
    // -------------------------------------------------------------------------

    /// Opens/refreshes a worker's quota circuit in SQLite until the reset deadline
    /// (plus a small safety margin). Returns the blocked-until timestamp.
    async fn open_quota_circuit(
        &self,
        worker_id: &str,
        job_id: &str,
        signal: &QuotaExhaustion,
    ) -> Result<chrono::DateTime<Utc>> {
        let cooldown = signal.cooldown_secs();
        let until = Utc::now() + ChronoDuration::seconds(cooldown + 30);
        let signed_in_email = self
            .store
            .get_worker(worker_id)?
            .and_then(|w| w.signed_in_email);
        self.store.set_quota_block(
            worker_id,
            &until.to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
            &signal.reason,
            job_id,
            signed_in_email.as_deref(),
        )?;
        info!(
            worker_id = %worker_id,
            job_id = %job_id,
            blocked_until = %until.to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
            cooldown_secs = cooldown,
            "worker quota circuit opened"
        );
        Ok(until)
    }

    /// Operator override: clear a quota circuit immediately and allow scheduling again.
    pub fn clear_worker_quota_block(&self, worker_id: &str) -> Result<bool> {
        let removed = self.store.clear_quota_block(worker_id)?;
        if removed {
            info!(worker_id = %worker_id, "worker quota circuit manually cleared");
        }
        Ok(removed)
    }

    /// True when another connected READY worker has no open quota circuit.
    async fn has_other_healthy_worker(&self, exclude_worker_id: &str) -> bool {
        let connected: Vec<String> = {
            let workers = self.workers.read().await;
            workers.keys().cloned().collect()
        };
        let blocked: HashSet<String> = self
            .store
            .list_active_quota_blocks(Utc::now())
            .unwrap_or_default()
            .into_iter()
            .map(|b| b.worker_id)
            .collect();
        for wid in connected {
            if wid == exclude_worker_id || blocked.contains(&wid) {
                continue;
            }
            if self
                .store
                .get_worker(&wid)
                .ok()
                .flatten()
                .is_some_and(|w| w.auth_status == "READY")
            {
                return true;
            }
        }
        false
    }

    /// Quota belongs to the signed-in account. If a worker is re-logged into a
    /// different account, a block recorded for the old account no longer applies.
    fn clear_quota_block_if_account_changed(&self, worker_id: &str) {
        let Ok(Some(block)) = self.store.get_quota_block(worker_id) else {
            return;
        };
        let Some(old_email) = block.signed_in_email else {
            return;
        };
        let Ok(Some(worker)) = self.store.get_worker(worker_id) else {
            return;
        };
        let Some(new_email) = worker.signed_in_email else {
            return;
        };
        if !old_email.eq_ignore_ascii_case(&new_email) {
            if let Ok(true) = self.store.clear_quota_block(worker_id) {
                info!(
                    worker_id = %worker_id,
                    old_account = %old_email,
                    new_account = %new_email,
                    "worker account changed; quota circuit cleared"
                );
            }
        }
    }

    /// Handles a quota-exhaustion signal observed on a worker:
    /// 1. opens the worker's quota circuit so no new shards are routed there;
    /// 2. if this is a pool job still in flight with no artifact yet, transparently
    ///    cancels the doomed attempt and requeues it once onto the healthy pool;
    /// 3. if artifacts already exist, lets the current attempt finish so partial
    ///    results are preserved.
    async fn handle_worker_quota_exhausted(
        &self,
        worker_id: &str,
        job_id: &str,
        signal: QuotaExhaustion,
    ) {
        if let Err(e) = self.open_quota_circuit(worker_id, job_id, &signal).await {
            warn!(worker_id = %worker_id, error = %e, "failed to persist quota circuit state");
            return;
        }
        if job_id.trim().is_empty() {
            return;
        }
        let job = match self.store.get_job(job_id) {
            Ok(Some(j)) if j.pool_mode && j.worker_id == worker_id => j,
            _ => return,
        };
        if !matches!(
            job.status.as_str(),
            "RUNNING" | "GENERATING" | "AWAITING_APPROVAL"
        ) {
            return;
        }
        let has_assets = self
            .store
            .list_assets_for_job(job_id)
            .map(|assets| !assets.is_empty())
            .unwrap_or(false);
        if has_assets {
            info!(
                job_id = %job_id,
                worker_id = %worker_id,
                "quota exhausted after artifacts were already produced; keeping the current attempt"
            );
            return;
        }
        let pinned = job
            .requested_conversation_id
            .as_deref()
            .map(|s| !s.trim().is_empty())
            .unwrap_or(false);
        let can_failover =
            !pinned && job.attempt < 2 && self.has_other_healthy_worker(worker_id).await;
        if can_failover {
            match self.store.requeue_pool_job(job_id) {
                Ok(true) => {
                    info!(
                        job_id = %job_id,
                        worker_id = %worker_id,
                        from_attempt = job.attempt,
                        "pool job requeued after quota exhaustion"
                    );
                    // Stop the old worker's doomed process; its stale frames are ignored
                    // once the job has been reassigned.
                    let tx = {
                        let workers = self.workers.read().await;
                        workers.get(worker_id).map(|w| w.cmd_tx.clone())
                    };
                    if let Some(tx) = tx {
                        let _ = tx
                            .send(ControllerCommand {
                                payload: Some(controller_command::Payload::CancelJob(JobRef {
                                    job_id: job_id.to_string(),
                                })),
                            })
                            .await;
                    }
                    if let Some(batch_id) = job.batch_id.clone() {
                        self.publish_progress(ProgressEvent {
                            batch_id,
                            job_id: job_id.to_string(),
                            conversation_id: String::new(),
                            phase: "QUEUED".into(),
                            message: format!(
                                "Generation capacity temporarily exhausted on one resource; retrying automatically (attempt {})",
                                job.attempt + 1
                            ),
                            approval_id: String::new(),
                            tool_name: String::new(),
                            tool_args_json: String::new(),
                            asset_ids: Vec::new(),
                            timestamp_ms: Utc::now().timestamp_millis(),
                        })
                        .await;
                    }
                    if let Err(e) = self.schedule_pool().await {
                        warn!(error = %e, "shared pool scheduling after quota failover failed");
                    }
                }
                Ok(false) => {}
                Err(e) => {
                    warn!(job_id = %job_id, error = %e, "failed to requeue pool job after quota error")
                }
            }
        } else {
            let msg = if pinned {
                format!(
                    "generation capacity exhausted on conversation owner '{}'; affinity-pinned job was not moved to another worker",
                    worker_id
                )
            } else if job.attempt >= 2 {
                format!(
                    "generation capacity exhausted on worker '{}'; automatic retry already used",
                    worker_id
                )
            } else {
                format!(
                    "generation capacity exhausted on worker '{}'; no other healthy capacity is available",
                    worker_id
                )
            };
            self.pool_references.write().await.remove(job_id);
            let _ = self
                .store
                .update_job_status(job_id, "FAILED", None, Some(&msg));
            // Stop the doomed upstream process; any late frames it emits are ignored
            // because the job is already terminal.
            let tx = {
                let workers = self.workers.read().await;
                workers.get(worker_id).map(|w| w.cmd_tx.clone())
            };
            if let Some(tx) = tx {
                let _ = tx
                    .send(ControllerCommand {
                        payload: Some(controller_command::Payload::CancelJob(JobRef {
                            job_id: job_id.to_string(),
                        })),
                    })
                    .await;
            }
            if let Some(batch_id) = job.batch_id.clone() {
                self.publish_progress(ProgressEvent {
                    batch_id,
                    job_id: job_id.to_string(),
                    conversation_id: job.conversation_id.clone().unwrap_or_default(),
                    phase: "FAILED".into(),
                    message: msg,
                    approval_id: String::new(),
                    tool_name: String::new(),
                    tool_args_json: String::new(),
                    asset_ids: Vec::new(),
                    timestamp_ms: Utc::now().timestamp_millis(),
                })
                .await;
            }
        }
    }

    /// Serialized entry point for the shared-pool scheduler.
    pub async fn schedule_pool(&self) -> Result<()> {
        let _guard = self.pool_dispatch_lock.lock().await;
        self.schedule_pool_locked().await
    }

    /// Dispatches queued pool jobs to the least-loaded eligible READY workers.
    ///
    /// The caller must hold `pool_dispatch_lock`. Every shard is assigned
    /// independently: load = active jobs / effective capacity, ties rotate through
    /// the sorted worker list. Jobs with a conversation affinity only run on the
    /// owning worker. Remaining jobs stay in the global FIFO queue.
    async fn schedule_pool_locked(&self) -> Result<()> {
        let mut excluded: HashSet<String> = HashSet::new();
        loop {
            let queued = self.store.list_queued_pool_jobs()?;
            if queued.is_empty() {
                break;
            }

            let mut connected: Vec<(String, i32)> = Vec::new();
            let mut tx_map: HashMap<String, mpsc::Sender<ControllerCommand>> = HashMap::new();
            {
                let workers = self.workers.read().await;
                for (id, w) in workers.iter() {
                    connected.push((id.clone(), w.max_concurrency));
                    tx_map.insert(id.clone(), w.cmd_tx.clone());
                }
            }
            connected.sort_by(|a, b| a.0.cmp(&b.0));
            if connected.is_empty() {
                break;
            }

            let mut active = self.store.count_active_jobs_by_worker()?;
            // Workers with an open quota circuit are drained until blocked_until.
            let quota_blocks: HashMap<String, String> = self
                .store
                .list_active_quota_blocks(Utc::now())?
                .into_iter()
                .map(|b| (b.worker_id, b.blocked_until))
                .collect();
            let policy_cap = self.policy.max_parallel_per_worker.max(1);
            let mut progressed = false;

            for job in queued {
                let pinned = job
                    .affinity_worker_id
                    .clone()
                    .filter(|s| !s.trim().is_empty());
                if let Some(ref pinned_wid) = pinned {
                    let connected_match = connected.iter().any(|(id, _)| id == pinned_wid);
                    let ready = self
                        .store
                        .get_worker(pinned_wid)?
                        .map(|w| w.auth_status == "READY")
                        .unwrap_or(false);
                    if !connected_match || !ready {
                        let msg = format!(
                            "conversation owner '{}' is unavailable (offline or not READY); affinity-pinned job stays on its owning worker",
                            pinned_wid
                        );
                        self.fail_pool_job(&job, &msg).await;
                        progressed = true;
                        continue;
                    }
                    if let Some(until) = quota_blocks.get(pinned_wid) {
                        let msg = format!(
                            "conversation owner '{}' is temporarily quota-blocked until {}; affinity-pinned job was not moved to another worker",
                            pinned_wid, until
                        );
                        self.fail_pool_job(&job, &msg).await;
                        progressed = true;
                        continue;
                    }
                }

                // Collect workers with a free effective slot.
                let mut candidates: Vec<(usize, i32, i32)> = Vec::new();
                for (idx, (wid, max_c)) in connected.iter().enumerate() {
                    if excluded.contains(wid) {
                        continue;
                    }
                    if quota_blocks.contains_key(wid) {
                        continue;
                    }
                    if let Some(ref p) = pinned {
                        if p != wid {
                            continue;
                        }
                    }
                    let Some(rec) = self.store.get_worker(wid)? else {
                        continue;
                    };
                    if rec.auth_status != "READY" {
                        continue;
                    }
                    let cap = (*max_c).min(policy_cap).max(1);
                    let a = *active.get(wid).unwrap_or(&0);
                    if a >= cap {
                        continue;
                    }
                    candidates.push((idx, a, cap));
                }
                if candidates.is_empty() {
                    continue; // wait in the global queue until a slot frees up / wakes up
                }

                // Least-loaded by utilization ratio (active/capacity), then fewer active
                // jobs; equal candidates are taken in round-robin order.
                let n = connected.len();
                let start = (self.pool_rr_cursor.load(Ordering::Relaxed) as usize) % n;
                let mut chosen: Option<(usize, i32, i32)> = None;
                for offset in 0..n {
                    let idx = (start + offset) % n;
                    let Some(&(c_idx, a, cap)) = candidates.iter().find(|(ci, _, _)| *ci == idx)
                    else {
                        continue;
                    };
                    let replace = match chosen {
                        None => true,
                        Some((_, ba, bc)) => {
                            let lhs = a as i64 * bc as i64;
                            let rhs = ba as i64 * cap as i64;
                            lhs < rhs || (lhs == rhs && a < ba)
                        }
                    };
                    if replace {
                        chosen = Some((c_idx, a, cap));
                    }
                }
                let Some((c_idx, _, _)) = chosen else {
                    continue;
                };
                let chosen_id = connected[c_idx].0.clone();
                let Some(cmd_tx) = tx_map.get(&chosen_id).cloned() else {
                    continue;
                };
                self.pool_rr_cursor
                    .store(((c_idx + 1) % n) as u64, Ordering::Relaxed);

                let attempt = job.attempt + 1;
                let requested_cid = job
                    .requested_conversation_id
                    .clone()
                    .filter(|s| !s.trim().is_empty());
                if !self.store.mark_pool_job_dispatched(
                    &job.job_id,
                    &chosen_id,
                    attempt,
                    requested_cid.as_deref(),
                )? {
                    continue;
                }
                if let Some(cid) = &requested_cid {
                    // Unknown-but-supplied conversations become owned by the worker we try.
                    let _ = self
                        .store
                        .set_conversation_owner(cid, &chosen_id, &job.job_id);
                }

                let cmd = self.build_pool_dispatch_command(&job).await?;
                let batch_id = job.batch_id.clone().unwrap_or_default();
                let label = job.label.clone().unwrap_or_else(|| job.job_id.clone());
                self.publish_progress(ProgressEvent {
                    batch_id: batch_id.clone(),
                    job_id: job.job_id.clone(),
                    conversation_id: requested_cid.clone().unwrap_or_default(),
                    phase: "RUNNING".into(),
                    message: format!(
                        "Dispatched {} to {} (attempt {})",
                        label, chosen_id, attempt
                    ),
                    approval_id: String::new(),
                    tool_name: String::new(),
                    tool_args_json: String::new(),
                    asset_ids: Vec::new(),
                    timestamp_ms: Utc::now().timestamp_millis(),
                })
                .await;

                if cmd_tx
                    .send(ControllerCommand {
                        payload: Some(controller_command::Payload::DispatchJob(cmd)),
                    })
                    .await
                    .is_ok()
                {
                    *active.entry(chosen_id.clone()).or_insert(0) += 1;
                    progressed = true;
                    info!(
                        job_id = %job.job_id,
                        worker_id = %chosen_id,
                        attempt,
                        "pool job dispatched"
                    );
                } else {
                    // Worker vanished between selection and send: treat like a disconnect.
                    excluded.insert(chosen_id.clone());
                    progressed = true;
                    let can_retry = requested_cid.is_none() && attempt < 2;
                    if can_retry {
                        let _ = self.store.requeue_pool_job(&job.job_id);
                        self.publish_progress(ProgressEvent {
                            batch_id,
                            job_id: job.job_id.clone(),
                            conversation_id: String::new(),
                            phase: "QUEUED".into(),
                            message: format!(
                                "Worker '{}' disconnected during dispatch; retrying on another worker (attempt {})",
                                chosen_id,
                                attempt + 1
                            ),
                            approval_id: String::new(),
                            tool_name: String::new(),
                            tool_args_json: String::new(),
                            asset_ids: Vec::new(),
                            timestamp_ms: Utc::now().timestamp_millis(),
                        })
                        .await;
                    } else {
                        let msg = format!("worker '{}' disconnected during dispatch", chosen_id);
                        let _ =
                            self.store
                                .update_job_status(&job.job_id, "FAILED", None, Some(&msg));
                        self.pool_references.write().await.remove(&job.job_id);
                        self.publish_progress(ProgressEvent {
                            batch_id,
                            job_id: job.job_id.clone(),
                            conversation_id: String::new(),
                            phase: "FAILED".into(),
                            message: msg,
                            approval_id: String::new(),
                            tool_name: String::new(),
                            tool_args_json: String::new(),
                            asset_ids: Vec::new(),
                            timestamp_ms: Utc::now().timestamp_millis(),
                        })
                        .await;
                    }
                }
            }

            if !progressed {
                break;
            }
        }
        Ok(())
    }

    async fn build_pool_dispatch_command(&self, job: &JobRecord) -> Result<DispatchJobCommand> {
        let game_project = match job.batch_id.as_deref() {
            Some(bid) => self
                .store
                .get_batch(bid)?
                .map(|b| b.game_project)
                .unwrap_or_else(|| "unassigned".to_string()),
            None => "unassigned".to_string(),
        };
        let reference_asset_ids: Vec<String> =
            serde_json::from_str(&job.reference_ids_json).unwrap_or_default();
        let timeout_seconds = if job.timeout_seconds > 0 {
            job.timeout_seconds
        } else {
            self.policy.default_job_timeout_seconds
        };
        let reference_images = self
            .pool_references
            .read()
            .await
            .get(&job.job_id)
            .cloned()
            .unwrap_or_default();
        Ok(DispatchJobCommand {
            job_id: job.job_id.clone(),
            batch_id: job.batch_id.clone().unwrap_or_default(),
            game_project,
            conversation_id: job.requested_conversation_id.clone().unwrap_or_default(),
            label: job.label.clone().unwrap_or_default(),
            prompt: job.prompt.clone(),
            reference_asset_ids,
            output_subdir: job.output_subdir.clone(),
            timeout_seconds,
            reference_images,
            require_artifact: true,
        })
    }

    async fn fail_pool_job(&self, job: &JobRecord, msg: &str) {
        self.pool_references.write().await.remove(&job.job_id);
        let _ = self
            .store
            .update_job_status(&job.job_id, "FAILED", None, Some(msg));
        if let Some(batch_id) = job.batch_id.clone() {
            self.publish_progress(ProgressEvent {
                batch_id,
                job_id: job.job_id.clone(),
                conversation_id: job.conversation_id.clone().unwrap_or_default(),
                phase: "FAILED".into(),
                message: msg.to_string(),
                approval_id: String::new(),
                tool_name: String::new(),
                tool_args_json: String::new(),
                asset_ids: Vec::new(),
                timestamp_ms: Utc::now().timestamp_millis(),
            })
            .await;
        }
    }

    /// Shared-pool batch submission: one independently schedulable job per prompt.
    /// No caller identity, employee role or seat binding is consulted.
    pub async fn submit_pool_batch(
        self: &Arc<Self>,
        req: PoolBatchRequest,
    ) -> Result<PoolBatchHandle> {
        self.policy.validate_batch_size(req.prompts.len())?;
        for spec in &req.prompts {
            self.policy.check_prompt(&spec.prompt)?;
        }
        if req.prompts.iter().any(|s| s.prompt.trim().is_empty()) {
            return Err(CoreError::InvalidArgument(
                "prompt cannot be empty".to_string(),
            ));
        }
        if req.reference_images.len() > 3 {
            return Err(CoreError::InvalidArgument(
                "at most 3 reference images are supported per request".to_string(),
            ));
        }

        let connected_ids: HashSet<String> = {
            let workers = self.workers.read().await;
            workers.keys().cloned().collect()
        };
        let active_quota_blocks: HashMap<String, String> = self
            .store
            .list_active_quota_blocks(Utc::now())?
            .into_iter()
            .map(|b| (b.worker_id, b.blocked_until))
            .collect();
        let mut any_ready = false;
        for wid in &connected_ids {
            if active_quota_blocks.contains_key(wid) {
                continue; // circuit open: drained until its quota resets
            }
            if self
                .store
                .get_worker(wid)?
                .map(|w| w.auth_status == "READY")
                .unwrap_or(false)
            {
                any_ready = true;
                break;
            }
        }
        if connected_ids.is_empty() || !any_ready {
            let message = if !active_quota_blocks.is_empty() {
                "no READY workers are currently available in the shared pool (quota circuits are open)"
            } else {
                "no READY workers are currently connected to the shared pool"
            };
            return Err(CoreError::Unavailable(message.to_string()));
        }

        let requested_conversation = if req.conversation_id.trim().is_empty() {
            None
        } else {
            Some(req.conversation_id.trim().to_string())
        };
        // Conversation affinity: a known conversation is pinned to its owner worker.
        let affinity_worker: Option<String> = match &requested_conversation {
            Some(cid) => match self.store.get_conversation_owner(cid)? {
                Some(owner) => {
                    let connected = connected_ids.contains(&owner);
                    let ready = self
                        .store
                        .get_worker(&owner)?
                        .map(|w| w.auth_status == "READY")
                        .unwrap_or(false);
                    if !connected || !ready {
                        return Err(CoreError::Unavailable(format!(
                            "conversation '{}' belongs to worker '{}' which is unavailable (offline or not READY)",
                            cid, owner
                        )));
                    }
                    if let Some(until) = active_quota_blocks.get(&owner) {
                        return Err(CoreError::Unavailable(format!(
                            "conversation '{}' belongs to worker '{}' which is temporarily quota-blocked until {}",
                            cid, owner, until
                        )));
                    }
                    Some(owner)
                }
                None => None,
            },
            None => None,
        };

        let game_project = if req.game_project.trim().is_empty() {
            "unassigned".to_string()
        } else {
            req.game_project.trim().to_string()
        };
        let client_label = req.client_label.trim().to_string();
        let batch_id = Uuid::new_v4().to_string();
        let tags_json = serde_json::to_string(&req.tags)?;
        self.store
            .create_pool_batch(&batch_id, &game_project, &tags_json, &client_label)?;
        let _ = self.get_or_create_batch_channel(&batch_id).await;

        let timeout_secs = if req.timeout_seconds <= 0 {
            self.policy.default_job_timeout_seconds
        } else {
            req.timeout_seconds
        };

        let mut job_ids = Vec::with_capacity(req.prompts.len());
        for (idx, spec) in req.prompts.iter().enumerate() {
            let job_id = Uuid::new_v4().to_string();
            let label = if spec.label.trim().is_empty() {
                format!("variant_{}", idx + 1)
            } else {
                spec.label.trim().to_string()
            };
            self.store.create_pool_job(
                &job_id,
                &batch_id,
                &label,
                &spec.prompt,
                &spec.reference_asset_ids,
                requested_conversation.as_deref(),
                affinity_worker.as_deref(),
                &spec.output_subdir,
                timeout_secs,
                &client_label,
            )?;
            if !req.reference_images.is_empty() {
                self.pool_references
                    .write()
                    .await
                    .insert(job_id.clone(), req.reference_images.clone());
            }
            self.publish_progress(ProgressEvent {
                batch_id: batch_id.clone(),
                job_id: job_id.clone(),
                conversation_id: requested_conversation.clone().unwrap_or_default(),
                phase: "QUEUED".into(),
                message: format!("Queued {} in shared pool", label),
                approval_id: String::new(),
                tool_name: String::new(),
                tool_args_json: String::new(),
                asset_ids: Vec::new(),
                timestamp_ms: Utc::now().timestamp_millis(),
            })
            .await;
            job_ids.push(job_id);
        }

        if let Err(e) = self.schedule_pool().await {
            warn!(batch_id = %batch_id, error = %e, "initial pool scheduling failed; jobs remain queued");
        }
        let jobs = self.pool_job_statuses(&job_ids)?;
        Ok(PoolBatchHandle {
            batch_id,
            job_ids,
            jobs,
            client_label,
        })
    }

    pub async fn subscribe_pool_batch_progress(
        &self,
        batch_id: &str,
    ) -> Result<(Vec<ProgressEvent>, broadcast::Receiver<ProgressEvent>)> {
        let batch = self
            .store
            .get_batch(batch_id)?
            .ok_or_else(|| CoreError::NotFound(format!("pool batch '{batch_id}' not found")))?;
        if !batch.pool_mode {
            return Err(CoreError::NotFound(format!(
                "pool batch '{batch_id}' not found"
            )));
        }
        let tx = self.get_or_create_batch_channel(batch_id).await;
        let rx = tx.subscribe();
        let history = {
            let hist = self.batch_history.read().await;
            hist.get(batch_id).cloned().unwrap_or_default()
        };
        Ok((history, rx))
    }

    pub fn pool_job_status(&self, job_id: &str) -> Result<PoolJobStatus> {
        let job = self
            .store
            .get_job(job_id)?
            .filter(|j| j.pool_mode)
            .ok_or_else(|| CoreError::NotFound(format!("pool job '{job_id}' not found")))?;
        let assets = self
            .store
            .list_assets_for_job(job_id)?
            .into_iter()
            .map(|r| self.asset_record_to_proto(r))
            .collect();
        Ok(pool_job_to_proto(&job, assets))
    }

    pub fn pool_job_statuses(&self, job_ids: &[String]) -> Result<Vec<PoolJobStatus>> {
        job_ids.iter().map(|id| self.pool_job_status(id)).collect()
    }

    pub fn list_pool_jobs_for_batch(&self, batch_id: &str) -> Result<Vec<PoolJobStatus>> {
        let batch = self
            .store
            .get_batch(batch_id)?
            .ok_or_else(|| CoreError::NotFound(format!("pool batch '{batch_id}' not found")))?;
        if !batch.pool_mode {
            return Err(CoreError::NotFound(format!(
                "pool batch '{batch_id}' not found"
            )));
        }
        let jobs = self.store.list_jobs_for_batch(batch_id)?;
        jobs.iter()
            .map(|j| {
                let assets = self
                    .store
                    .list_assets_for_job(&j.job_id)?
                    .into_iter()
                    .map(|r| self.asset_record_to_proto(r))
                    .collect();
                Ok(pool_job_to_proto(j, assets))
            })
            .collect()
    }

    pub async fn cancel_pool_job(&self, job_id: &str) -> Result<PoolJobStatus> {
        let _guard = self.pool_dispatch_lock.lock().await;
        let job = self
            .store
            .get_job(job_id)?
            .filter(|j| j.pool_mode)
            .ok_or_else(|| CoreError::NotFound(format!("pool job '{job_id}' not found")))?;
        if matches!(
            job.status.as_str(),
            "COMPLETED" | "CANCELLED" | "DENIED" | "FAILED"
        ) {
            self.pool_references.write().await.remove(job_id);
            drop(_guard);
            return self.pool_job_status(job_id);
        }
        let was_queued = job.status == "QUEUED";
        self.store.update_job_status(
            job_id,
            "CANCELLED",
            None,
            Some("cancelled by pool caller"),
        )?;
        self.pool_references.write().await.remove(job_id);
        if !was_queued && !job.worker_id.is_empty() {
            let tx = {
                let workers = self.workers.read().await;
                workers.get(&job.worker_id).map(|w| w.cmd_tx.clone())
            };
            if let Some(tx) = tx {
                let _ = tx
                    .send(ControllerCommand {
                        payload: Some(controller_command::Payload::CancelJob(JobRef {
                            job_id: job_id.to_string(),
                        })),
                    })
                    .await;
            }
        }
        if let Some(batch_id) = job.batch_id.clone() {
            self.publish_progress(ProgressEvent {
                batch_id,
                job_id: job_id.to_string(),
                conversation_id: job.conversation_id.clone().unwrap_or_default(),
                phase: "CANCELLED".into(),
                message: "Cancelled by pool caller".into(),
                approval_id: String::new(),
                tool_name: String::new(),
                tool_args_json: String::new(),
                asset_ids: Vec::new(),
                timestamp_ms: Utc::now().timestamp_millis(),
            })
            .await;
        }
        if let Err(e) = self.schedule_pool_locked().await {
            warn!(error = %e, "shared pool scheduling after cancel failed");
        }
        drop(_guard);
        self.pool_job_status(job_id)
    }

    /// Live load-balanced view of the shared pool for introspection.
    pub async fn pool_stats(&self) -> Result<PoolStats> {
        let worker_records = self.store.list_workers()?;
        let connected_ids: HashSet<String> = {
            let workers = self.workers.read().await;
            workers.keys().cloned().collect()
        };
        let active = self.store.count_active_jobs_by_worker()?;
        let now = Utc::now();
        let quota_blocks: HashMap<String, _> = self
            .store
            .list_active_quota_blocks(now)?
            .into_iter()
            .map(|b| (b.worker_id.clone(), b))
            .collect();
        let policy_cap = self.policy.max_parallel_per_worker.max(1);
        let mut workers_out = Vec::with_capacity(worker_records.len());
        let mut total_capacity = 0i32;
        let mut total_available = 0i32;
        for rec in worker_records {
            let active_jobs = *active.get(&rec.worker_id).unwrap_or(&0);
            let effective_cap = rec.max_concurrency.min(policy_cap).max(1);
            let quota_block = quota_blocks.get(&rec.worker_id);
            let quota_blocked = quota_block.is_some();
            let quota_blocked_until = quota_block
                .map(|b| b.blocked_until.clone())
                .unwrap_or_default();
            let quota_block_reason = quota_block.map(|b| b.reason.clone()).unwrap_or_default();
            let quota_retry_after_seconds = quota_block
                .and_then(|b| b.blocked_until_datetime())
                .map(|until| (until - now).num_seconds().max(0).min(i32::MAX as i64) as i32)
                .unwrap_or(0);
            let eligible = connected_ids.contains(&rec.worker_id)
                && rec.auth_status == "READY"
                && !quota_blocked;
            let available_slots = if eligible {
                (effective_cap - active_jobs).max(0)
            } else {
                0
            };
            if eligible {
                total_capacity += effective_cap;
                total_available += available_slots;
            }
            workers_out.push(PoolWorkerLoad {
                worker_id: rec.worker_id,
                auth_status: rec.auth_status,
                connection_state: rec.connection_state,
                max_concurrency: effective_cap,
                active_jobs,
                available_slots,
                eligible,
                quota_blocked,
                quota_blocked_until,
                quota_block_reason,
                quota_retry_after_seconds,
            });
        }
        let (queued_jobs, running_jobs) = self.store.pool_queue_counts()?;
        let quota_blocked_workers = workers_out.iter().filter(|w| w.quota_blocked).count() as i32;
        Ok(PoolStats {
            workers: workers_out,
            queued_jobs: queued_jobs as i32,
            running_jobs: running_jobs as i32,
            total_capacity,
            available_slots: total_available,
            quota_blocked_workers,
        })
    }

    // -------------------------------------------------------------------------
    // Employee Self-Service Login Onboarding (`agy login --no-browser`)
    // -------------------------------------------------------------------------
    pub async fn start_worker_login(&self, caller: &CallerIdentity) -> Result<LoginChallenge> {
        let (worker_id, cmd_tx, _) = self.require_caller_connected_worker(caller).await?;
        let login_session_id = Uuid::new_v4().to_string();
        let (ch_tx, ch_rx) = oneshot::channel();

        {
            let mut logins = self.pending_logins.write().await;
            // Enforce at most 1 active login attempt per worker by dropping stale entries for this worker.
            logins.retain(|_, v| v.worker_id != worker_id);
            logins.insert(
                login_session_id.clone(),
                PendingLogin {
                    employee_email: caller.email.clone(),
                    worker_id: worker_id.clone(),
                    challenge_tx: Some(ch_tx),
                    result_tx: None,
                },
            );
        }

        cmd_tx
            .send(ControllerCommand {
                payload: Some(controller_command::Payload::StartLogin(StartLoginCommand {
                    login_session_id: login_session_id.clone(),
                    timeout_seconds: 300,
                })),
            })
            .await
            .map_err(|_| CoreError::Internal("worker tunnel closed while starting login".into()))?;

        match tokio::time::timeout(Duration::from_secs(30), ch_rx).await {
            Ok(Ok(mut challenge)) => {
                challenge.worker_id = worker_id;
                challenge.employee_email = caller.email.clone();
                if challenge.instructions.is_empty() {
                    challenge.instructions = format!(
                        "Sign in with your Google Workspace account ({}) and paste the one-time authorization code.",
                        caller.email
                    );
                }
                Ok(challenge)
            }
            Ok(Err(_)) => Err(CoreError::Internal(
                "login challenge channel closed unexpectedly".into(),
            )),
            Err(_) => {
                self.pending_logins.write().await.remove(&login_session_id);
                Err(CoreError::Internal(
                    "timed out waiting for agy login --no-browser OAuth URL".into(),
                ))
            }
        }
    }

    pub async fn submit_login_code(
        &self,
        caller: &CallerIdentity,
        login_session_id: &str,
        authorization_code: &str,
    ) -> Result<LoginResult> {
        let code = authorization_code.trim();
        if code.is_empty() {
            return Err(CoreError::InvalidArgument(
                "authorization_code cannot be empty".into(),
            ));
        }

        let (worker_id, res_rx) = {
            let mut logins = self.pending_logins.write().await;
            let waiter = logins.get_mut(login_session_id).ok_or_else(|| {
                CoreError::NotFound(format!(
                    "login_session_id '{login_session_id}' not found or expired"
                ))
            })?;
            AuthProvider::ensure_strict_seat_owner(caller, &waiter.employee_email)?;
            let (tx, rx) = oneshot::channel();
            waiter.result_tx = Some(tx);
            (waiter.worker_id.clone(), rx)
        };

        let cmd_tx = {
            let workers = self.workers.read().await;
            workers.get(&worker_id).map(|w| w.cmd_tx.clone())
        }
        .ok_or_else(|| CoreError::NotFound(format!("worker '{worker_id}' is offline")))?;

        // Never log `code`!
        cmd_tx
            .send(ControllerCommand {
                payload: Some(controller_command::Payload::SubmitLoginCode(
                    SubmitLoginCodeCommand {
                        login_session_id: login_session_id.to_string(),
                        authorization_code: code.to_string(),
                    },
                )),
            })
            .await
            .map_err(|_| {
                CoreError::Internal("worker tunnel closed while submitting login code".into())
            })?;

        match tokio::time::timeout(Duration::from_secs(60), res_rx).await {
            Ok(Ok(res)) => Ok(res),
            Ok(Err(_)) => Err(CoreError::Internal(
                "login result channel closed unexpectedly".into(),
            )),
            Err(_) => {
                self.pending_logins.write().await.remove(login_session_id);
                Err(CoreError::Internal(
                    "timed out waiting for agy login verification".into(),
                ))
            }
        }
    }

    pub async fn logout_worker(&self, caller: &CallerIdentity) -> Result<()> {
        let (worker_id, cmd_tx, _) = self.require_caller_connected_worker(caller).await?;
        let request_id = Uuid::new_v4().to_string();
        let (tx, rx) = oneshot::channel();
        {
            let mut logouts = self.pending_logouts.write().await;
            logouts.insert(request_id.clone(), tx);
        }

        cmd_tx
            .send(ControllerCommand {
                payload: Some(controller_command::Payload::Logout(LogoutCommand {
                    request_id: request_id.clone(),
                })),
            })
            .await
            .map_err(|_| CoreError::Internal("worker tunnel closed during logout".into()))?;

        match tokio::time::timeout(Duration::from_secs(20), rx).await {
            Ok(Ok(res)) if res.success => {
                let _ = self
                    .store
                    .update_worker_auth_status(&worker_id, "LOGGED_OUT", None);
                Ok(())
            }
            Ok(Ok(res)) => Err(CoreError::Internal(format!(
                "agy logout failed: {}",
                res.message
            ))),
            Ok(Err(_)) => Err(CoreError::Internal("logout channel dropped".into())),
            Err(_) => {
                self.pending_logouts.write().await.remove(&request_id);
                Err(CoreError::Internal(
                    "timed out waiting for agy logout".into(),
                ))
            }
        }
    }

    // -------------------------------------------------------------------------
    // Interactive PTY Routing (Happy-style Terminal Takeover)
    // -------------------------------------------------------------------------
    pub async fn open_pty_session(
        &self,
        caller: &CallerIdentity,
    ) -> Result<(
        String,
        mpsc::Sender<ControllerCommand>,
        mpsc::Receiver<PtyFrame>,
    )> {
        let (worker_id, cmd_tx, _) = self.require_caller_connected_worker(caller).await?;
        let pty_session_id = Uuid::new_v4().to_string();
        let (out_tx, out_rx) = mpsc::channel(128);
        {
            let mut routes = self.pty_routes.write().await;
            routes.insert(
                pty_session_id.clone(),
                PtyRoute {
                    employee_email: caller.email.clone(),
                    worker_id,
                    out_tx,
                },
            );
        }
        Ok((pty_session_id, cmd_tx, out_rx))
    }

    pub async fn close_pty_session(&self, pty_session_id: &str) {
        let removed = self.pty_routes.write().await.remove(pty_session_id);
        if let Some(route) = removed {
            info!(
                pty_session_id = %pty_session_id,
                worker_id = %route.worker_id,
                employee = %route.employee_email,
                "closing interactive PTY session"
            );
            let tx = {
                let workers = self.workers.read().await;
                workers.get(&route.worker_id).map(|w| w.cmd_tx.clone())
            };
            if let Some(tx) = tx {
                let _ = tx
                    .send(ControllerCommand {
                        payload: Some(controller_command::Payload::PtyInput(PtyFrame {
                            pty_session_id: pty_session_id.to_string(),
                            payload: Some(pb::pty_frame::Payload::Close(true)),
                        })),
                    })
                    .await;
            }
        }
    }

    // -------------------------------------------------------------------------
    // Artifact Ingestion & Audit Vault Queries
    // -------------------------------------------------------------------------
    pub async fn ingest_artifact(
        &self,
        header: ArtifactHeader,
        bytes: Vec<u8>,
    ) -> Result<ArtifactReceipt> {
        // Verify worker_id matches the registered employee_email so a worker cannot forge another user's audit rows.
        let worker = self
            .store
            .get_worker(&header.worker_id)?
            .ok_or_else(|| CoreError::NotFound(format!("unknown worker '{}'", header.worker_id)))?;
        if !header.employee_email.is_empty()
            && !worker
                .employee_email
                .eq_ignore_ascii_case(&header.employee_email)
        {
            return Err(CoreError::PermissionDenied(format!(
                "worker '{}' cannot upload artifacts attributed to '{}'",
                header.worker_id, header.employee_email
            )));
        }

        let asset_id = Uuid::new_v4().to_string();
        let game_project = if header.game_project.trim().is_empty() {
            "unassigned".to_string()
        } else {
            header.game_project.trim().to_string()
        };
        let prompt_excerpt = if header.prompt_excerpt.trim().is_empty() {
            "(interactive agy session)".to_string()
        } else {
            header.prompt_excerpt.trim().to_string()
        };
        let tool_args_json = if header.tool_args_json.trim().is_empty() {
            "{}".to_string()
        } else {
            header.tool_args_json.clone()
        };

        let meta = VaultWriteMeta {
            asset_id: asset_id.clone(),
            job_id: if header.job_id.is_empty() {
                None
            } else {
                Some(header.job_id.clone())
            },
            worker_id: worker.worker_id.clone(),
            employee_email: worker.employee_email.clone(),
            game_project: game_project.clone(),
            conversation_id: if header.conversation_id.is_empty() {
                None
            } else {
                Some(header.conversation_id.clone())
            },
            prompt_excerpt: prompt_excerpt.clone(),
            tool_args_json: tool_args_json.clone(),
            filename: if header.filename.is_empty() {
                "generated.png".to_string()
            } else {
                header.filename.clone()
            },
            mime_type: header.mime_type.clone(),
        };

        let expected_sha = if header.expected_sha256.trim().is_empty() {
            None
        } else {
            Some(header.expected_sha256.as_str())
        };
        let stored = self.vault.store_bytes(&meta, &bytes, expected_sha)?;

        self.store.insert_asset(&NewAsset {
            asset_id: asset_id.clone(),
            job_id: meta.job_id.clone(),
            worker_id: worker.worker_id.clone(),
            employee_email: worker.employee_email.clone(),
            game_project,
            conversation_id: meta.conversation_id.clone(),
            prompt_excerpt,
            tool_args_json,
            sha256: stored.sha256.clone(),
            rel_path: stored.rel_path.clone(),
            thumb_rel_path: None,
            mime_type: stored.mime_type.clone(),
            byte_size: stored.byte_size,
            width: stored.width,
            height: stored.height,
        })?;

        let _ = self.store.append_job_event(
            meta.job_id.as_deref(),
            &worker.worker_id,
            "hook_post_tool",
            "ARTIFACT_CAPTURED",
            &serde_json::json!({
                "asset_id": asset_id,
                "sha256": stored.sha256,
                "rel_path": stored.rel_path,
                "byte_size": stored.byte_size,
            })
            .to_string(),
        );

        let signed_url = self.vault.sign_download_url(
            &self.public_http_base_url,
            &asset_id,
            self.signed_url_ttl_secs,
        );

        if !header.batch_id.is_empty() {
            self.publish_progress(ProgressEvent {
                batch_id: header.batch_id,
                job_id: header.job_id,
                conversation_id: header.conversation_id,
                phase: "ARTIFACT_CAPTURED".into(),
                message: format!("Audited asset {} ({} bytes)", asset_id, stored.byte_size),
                approval_id: String::new(),
                tool_name: "image-generator".into(),
                tool_args_json: String::new(),
                asset_ids: vec![asset_id.clone()],
                timestamp_ms: Utc::now().timestamp_millis(),
            })
            .await;
        }

        Ok(ArtifactReceipt {
            asset_id,
            sha256: stored.sha256,
            rel_path: stored.rel_path,
            byte_size: stored.byte_size,
            signed_download_url: signed_url,
        })
    }

    pub fn list_workers_for_caller(&self, caller: &CallerIdentity) -> Result<Vec<WorkerInfo>> {
        let all = self.store.list_workers()?;
        let filtered: Vec<WorkerRecord> = if AuthProvider::can_audit_all(caller) {
            all
        } else {
            all.into_iter()
                .filter(|w| w.employee_email.eq_ignore_ascii_case(&caller.email))
                .collect()
        };
        Ok(filtered.into_iter().map(worker_record_to_proto).collect())
    }

    pub fn query_audit_log(
        &self,
        caller: &CallerIdentity,
        mut filter: AssetFilter,
    ) -> Result<(Vec<AssetMetadata>, i64)> {
        if !AuthProvider::can_audit_all(caller) {
            // Employees can only query their own audited assets unless Reviewer/Admin.
            filter.employee_email = Some(caller.email.clone());
        }
        let (rows, total) = self.store.query_assets(&filter)?;
        let protos = rows
            .into_iter()
            .map(|r| self.asset_record_to_proto(r))
            .collect();
        Ok((protos, total))
    }

    pub fn get_asset_for_caller(
        &self,
        caller: &CallerIdentity,
        asset_id: &str,
    ) -> Result<AssetMetadata> {
        let rec = self
            .store
            .get_asset(asset_id)?
            .ok_or_else(|| CoreError::NotFound(format!("asset '{asset_id}' not found")))?;
        if !AuthProvider::can_audit_all(caller) {
            AuthProvider::ensure_strict_seat_owner(caller, &rec.employee_email)?;
        }
        Ok(self.asset_record_to_proto(rec))
    }

    pub fn read_asset_bytes_for_caller(
        &self,
        caller: &CallerIdentity,
        asset_id: &str,
    ) -> Result<(AssetRecord, Vec<u8>)> {
        let rec = self
            .store
            .get_asset(asset_id)?
            .ok_or_else(|| CoreError::NotFound(format!("asset '{asset_id}' not found")))?;
        if !AuthProvider::can_audit_all(caller) {
            AuthProvider::ensure_strict_seat_owner(caller, &rec.employee_email)?;
        }
        let bytes = self.vault.read_asset_bytes(&rec.rel_path)?;
        Ok((rec, bytes))
    }

    pub fn review_asset(
        &self,
        caller: &CallerIdentity,
        asset_id: &str,
        review_status: &str,
        review_note: &str,
    ) -> Result<AssetMetadata> {
        if !AuthProvider::can_review(caller) {
            return Err(CoreError::PermissionDenied(
                "only reviewers or admins can approve/reject audited assets".into(),
            ));
        }
        let updated =
            self.store
                .review_asset(asset_id, review_status, &caller.email, review_note)?;
        Ok(self.asset_record_to_proto(updated))
    }

    pub fn asset_record_to_proto(&self, r: AssetRecord) -> AssetMetadata {
        let signed = self.vault.sign_download_url(
            &self.public_http_base_url,
            &r.asset_id,
            self.signed_url_ttl_secs,
        );
        AssetMetadata {
            asset_id: r.asset_id,
            job_id: r.job_id.unwrap_or_default(),
            worker_id: r.worker_id,
            employee_email: r.employee_email,
            game_project: r.game_project,
            conversation_id: r.conversation_id.unwrap_or_default(),
            prompt_excerpt: r.prompt_excerpt,
            tool_args_json: r.tool_args_json,
            sha256: r.sha256,
            rel_path: r.rel_path,
            mime_type: r.mime_type,
            byte_size: r.byte_size,
            width: r.width.unwrap_or(0),
            height: r.height.unwrap_or(0),
            review_status: r.review_status,
            reviewed_by: r.reviewed_by.unwrap_or_default(),
            review_note: r.review_note.unwrap_or_default(),
            reviewed_at: r.reviewed_at.unwrap_or_default(),
            created_at: r.created_at,
            signed_download_url: signed,
        }
    }
}

pub fn worker_record_to_proto(w: WorkerRecord) -> WorkerInfo {
    WorkerInfo {
        worker_id: w.worker_id,
        employee_email: w.employee_email,
        auth_status: w.auth_status,
        connection_state: w.connection_state,
        max_concurrency: w.max_concurrency,
        agy_version: w.agy_version.unwrap_or_default(),
        last_heartbeat: w.last_heartbeat.unwrap_or_default(),
        signed_in_email: w.signed_in_email.unwrap_or_default(),
    }
}

pub fn job_record_to_status(j: &JobRecord) -> JobStatus {
    JobStatus {
        job_id: j.job_id.clone(),
        batch_id: j.batch_id.clone().unwrap_or_default(),
        worker_id: j.worker_id.clone(),
        employee_email: j.employee_email.clone(),
        conversation_id: j.conversation_id.clone().unwrap_or_default(),
        label: j.label.clone().unwrap_or_default(),
        status: j.status.clone(),
        error_message: j.error_message.clone().unwrap_or_default(),
    }
}

pub fn is_terminal_job_status(status: &str) -> bool {
    matches!(status, "COMPLETED" | "FAILED" | "CANCELLED" | "DENIED")
}

pub fn pool_job_to_proto(j: &JobRecord, assets: Vec<AssetMetadata>) -> PoolJobStatus {
    PoolJobStatus {
        job_id: j.job_id.clone(),
        batch_id: j.batch_id.clone().unwrap_or_default(),
        worker_id: j.worker_id.clone(),
        label: j.label.clone().unwrap_or_default(),
        status: j.status.clone(),
        conversation_id: j.conversation_id.clone().unwrap_or_default(),
        error_message: j.error_message.clone().unwrap_or_default(),
        attempt: j.attempt,
        assets,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use fleet_core::auth::{AuthConfig, Role};
    use fleet_proto::v1::{ImagePromptSpec, JobFinished};
    use tempfile::TempDir;

    fn test_hub() -> (TempDir, Arc<FleetHub>) {
        let tmp = TempDir::new().unwrap();
        let store = FleetStore::open(tmp.path().join("fleet.db")).unwrap();
        let vault = LocalVault::open(tmp.path(), b"hub-test-hmac".to_vec()).unwrap();
        let auth = AuthProvider::new(AuthConfig {
            allow_dev_headers: true,
            ..Default::default()
        });
        let hub = FleetHub::new(
            store,
            vault,
            auth,
            PolicyConfig {
                max_prompts_per_batch: 10,
                max_parallel_per_worker: 2,
                ..Default::default()
            },
            "http://localhost:8080".into(),
        );
        (tmp, hub)
    }

    #[tokio::test]
    async fn enforces_bounded_fanout_concurrency_per_employee_worker() {
        let (_tmp, hub) = test_hub();
        let (tx, mut rx) = mpsc::channel(16);
        hub.register_worker(
            "agy-worker-alice".into(),
            "alice@studio.example.com".into(),
            2,
            Some("2.0".into()),
            "READY".into(),
            Some("alice@studio.example.com".into()),
            tx,
        )
        .await
        .unwrap();

        let alice = CallerIdentity {
            email: "alice@studio.example.com".into(),
            role: Role::Employee,
        };
        let handle = hub
            .submit_image_batch(
                &alice,
                ImageBatchRequest {
                    game_project: "aurora".into(),
                    conversation_id: String::new(),
                    prompts: (1..=3)
                        .map(|i| ImagePromptSpec {
                            label: format!("v{i}"),
                            prompt: format!("sprite {i}"),
                            reference_asset_ids: Vec::new(),
                            output_subdir: String::new(),
                        })
                        .collect(),
                    max_parallel: 2,
                    timeout_seconds: 30,
                    tags: HashMap::new(),
                },
            )
            .await
            .unwrap();
        assert_eq!(handle.job_ids.len(), 3);

        // Exactly 2 jobs must be dispatched initially; 3rd waits for a permit.
        let cmd1 = tokio::time::timeout(Duration::from_secs(2), rx.recv())
            .await
            .unwrap()
            .unwrap();
        let cmd2 = tokio::time::timeout(Duration::from_secs(2), rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert!(tokio::time::timeout(Duration::from_millis(150), rx.recv())
            .await
            .is_err());

        let first_job_id = match cmd1.payload {
            Some(controller_command::Payload::DispatchJob(d)) => d.job_id,
            other => panic!("unexpected cmd1: {other:?}"),
        };
        assert!(matches!(
            cmd2.payload,
            Some(controller_command::Payload::DispatchJob(_))
        ));

        // Finishing job 1 releases its permit and immediately dispatches job 3.
        hub.handle_worker_frame(
            "agy-worker-alice",
            WorkerFrame {
                payload: Some(worker_frame::Payload::JobFinished(JobFinished {
                    job_id: first_job_id,
                    batch_id: handle.batch_id.clone(),
                    conversation_id: "c1".into(),
                    status: "COMPLETED".into(),
                    error_message: String::new(),
                })),
            },
        )
        .await;

        let cmd3 = tokio::time::timeout(Duration::from_secs(2), rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert!(matches!(
            cmd3.payload,
            Some(controller_command::Payload::DispatchJob(_))
        ));
    }

    #[tokio::test]
    async fn blocks_worker_artifact_spoofing_and_guards_stale_disconnects() {
        let (_tmp, hub) = test_hub();
        let (tx1, _rx1) = mpsc::channel(4);
        let conn1 = hub
            .register_worker(
                "agy-worker-alice".into(),
                "alice@studio.example.com".into(),
                2,
                None,
                "READY".into(),
                None,
                tx1,
            )
            .await
            .unwrap();

        // Reconnect replaces connection 1 with connection 2
        let (tx2, _rx2) = mpsc::channel(4);
        let _conn2 = hub
            .register_worker(
                "agy-worker-alice".into(),
                "alice@studio.example.com".into(),
                2,
                None,
                "READY".into(),
                None,
                tx2,
            )
            .await
            .unwrap();

        // Late disconnect of conn1 must NOT knock conn2 offline
        hub.unregister_worker("agy-worker-alice", conn1).await;
        let rec = hub.store().get_worker("agy-worker-alice").unwrap().unwrap();
        assert_eq!(rec.connection_state, "ONLINE");

        // Alice's worker cannot forge an artifact attributed to Bob
        let spoof = hub
            .ingest_artifact(
                ArtifactHeader {
                    worker_id: "agy-worker-alice".into(),
                    employee_email: "bob@studio.example.com".into(),
                    job_id: String::new(),
                    batch_id: String::new(),
                    game_project: "aurora".into(),
                    conversation_id: String::new(),
                    prompt_excerpt: "spoof".into(),
                    tool_args_json: "{}".into(),
                    filename: "x.png".into(),
                    mime_type: "image/png".into(),
                    expected_sha256: String::new(),
                },
                vec![1, 2, 3, 4],
            )
            .await;
        assert!(matches!(spoof, Err(CoreError::PermissionDenied(_))));
    }

    async fn connect_test_worker(
        hub: &Arc<FleetHub>,
        id: &str,
        max_c: i32,
    ) -> (u64, mpsc::Receiver<ControllerCommand>) {
        let (tx, rx) = mpsc::channel(64);
        let conn = hub
            .register_worker(
                id.to_string(),
                format!("{}@studio.example.com", id),
                max_c,
                Some("2.0".into()),
                "READY".into(),
                None,
                tx,
            )
            .await
            .unwrap();
        (conn, rx)
    }

    fn pool_req(conversation_id: &str, prompts: &[&str]) -> PoolBatchRequest {
        PoolBatchRequest {
            game_project: "aurora".into(),
            conversation_id: conversation_id.into(),
            prompts: prompts
                .iter()
                .enumerate()
                .map(|(i, p)| pb::ImagePromptSpec {
                    label: format!("p{}", i + 1),
                    prompt: (*p).into(),
                    reference_asset_ids: Vec::new(),
                    output_subdir: String::new(),
                })
                .collect(),
            timeout_seconds: 30,
            tags: HashMap::new(),
            client_label: "unit-test".into(),
            reference_images: Vec::new(),
        }
    }

    fn drain_dispatches(rx: &mut mpsc::Receiver<ControllerCommand>) -> Vec<DispatchJobCommand> {
        let mut out = Vec::new();
        while let Ok(cmd) = rx.try_recv() {
            if let Some(controller_command::Payload::DispatchJob(d)) = cmd.payload {
                out.push(d);
            }
        }
        out
    }

    #[tokio::test]
    async fn pool_shards_across_least_loaded_workers_and_queues_when_all_full() {
        let (_tmp, hub) = test_hub();
        let (_c1, mut rx1) = connect_test_worker(&hub, "pool-w1", 2).await;
        let (_c2, mut rx2) = connect_test_worker(&hub, "pool-w2", 2).await;
        let (_c3, mut rx3) = connect_test_worker(&hub, "pool-w3", 2).await;

        let handle = hub
            .submit_pool_batch(pool_req(
                "",
                &["p1", "p2", "p3", "p4", "p5", "p6", "p7", "p8"],
            ))
            .await
            .unwrap();
        assert_eq!(handle.job_ids.len(), 8);
        assert_eq!(handle.client_label, "unit-test");

        let fresh: Vec<_> = handle
            .job_ids
            .iter()
            .map(|id| hub.pool_job_status(id).unwrap())
            .collect();
        let running: Vec<_> = fresh.iter().filter(|j| j.status == "RUNNING").collect();
        let queued: Vec<_> = fresh.iter().filter(|j| j.status == "QUEUED").collect();
        assert_eq!(running.len(), 6, "3 workers x 2 slots must run immediately");
        assert_eq!(
            queued.len(),
            2,
            "overflow must wait in the global pool queue"
        );
        for w in ["pool-w1", "pool-w2", "pool-w3"] {
            assert_eq!(
                running.iter().filter(|j| j.worker_id == w).count(),
                2,
                "each worker should receive two shards initially"
            );
        }
        assert!(queued
            .iter()
            .all(|j| j.worker_id.is_empty() && j.attempt == 0));

        let d1 = drain_dispatches(&mut rx1);
        let d2 = drain_dispatches(&mut rx2);
        let d3 = drain_dispatches(&mut rx3);
        assert_eq!((d1.len(), d2.len(), d3.len()), (2, 2, 2));
        // Every prompt got its own independently schedulable job.
        let all_prompts: HashSet<String> = d1
            .iter()
            .chain(d2.iter())
            .chain(d3.iter())
            .map(|d| d.prompt.clone())
            .collect();
        assert_eq!(all_prompts.len(), 6);

        // Finish one w1 job: the freed slot must immediately pull one queued job.
        let finished_job = d1[0].job_id.clone();
        hub.handle_worker_frame(
            "pool-w1",
            WorkerFrame {
                payload: Some(worker_frame::Payload::JobFinished(JobFinished {
                    job_id: finished_job,
                    batch_id: handle.batch_id.clone(),
                    conversation_id: "conv-w1".into(),
                    status: "COMPLETED".into(),
                    error_message: String::new(),
                })),
            },
        )
        .await;
        let w1_more = drain_dispatches(&mut rx1);
        assert_eq!(
            w1_more.len(),
            1,
            "w1 (now 1/2) is the least loaded and gets the next shard"
        );
        let queued_now: Vec<_> = handle
            .job_ids
            .iter()
            .map(|id| hub.pool_job_status(id).unwrap())
            .filter(|j| j.status == "QUEUED")
            .collect();
        assert_eq!(queued_now.len(), 1);
    }

    #[tokio::test]
    async fn pool_conversation_affinity_pins_jobs_and_never_migrates_pinned_work() {
        let (_tmp, hub) = test_hub();
        let (c1, mut rx1) = connect_test_worker(&hub, "pool-w1", 2).await;
        let (_c2, mut rx2) = connect_test_worker(&hub, "pool-w2", 2).await;

        // 1. Fresh conversation starts on w1 (round-robin from sorted worker list).
        let first = hub
            .submit_pool_batch(pool_req("", &["first"]))
            .await
            .unwrap();
        let first_job = hub.pool_job_status(&first.job_ids[0]).unwrap();
        assert_eq!(first_job.worker_id, "pool-w1");
        let _ = drain_dispatches(&mut rx1);
        let _ = drain_dispatches(&mut rx2);

        // 2. Worker-generated conversation id is reported -> controller records owner w1.
        hub.handle_worker_frame(
            "pool-w1",
            WorkerFrame {
                payload: Some(worker_frame::Payload::Progress(ProgressEvent {
                    batch_id: first.batch_id.clone(),
                    job_id: first.job_ids[0].clone(),
                    conversation_id: "conv-affinity".into(),
                    phase: "RUNNING".into(),
                    message: "Session initialized".into(),
                    approval_id: String::new(),
                    tool_name: String::new(),
                    tool_args_json: String::new(),
                    asset_ids: Vec::new(),
                    timestamp_ms: 1,
                })),
            },
        )
        .await;
        assert_eq!(
            hub.store()
                .get_conversation_owner("conv-affinity")
                .unwrap()
                .as_deref(),
            Some("pool-w1")
        );

        // 3. Follow-up with that conversation sticks to w1 even though w2 is idle.
        let second = hub
            .submit_pool_batch(pool_req("conv-affinity", &["follow-up"]))
            .await
            .unwrap();
        let second_job = hub.pool_job_status(&second.job_ids[0]).unwrap();
        assert_eq!(second_job.worker_id, "pool-w1");
        let w1_try2 = drain_dispatches(&mut rx1);
        assert_eq!(w1_try2.len(), 1);
        assert_eq!(w1_try2[0].conversation_id, "conv-affinity");
        assert!(drain_dispatches(&mut rx2).is_empty());

        // 4. w1 is now full (2/2). Another turn for the same conversation must wait
        // for w1 instead of leaking onto idle w2.
        let third = hub
            .submit_pool_batch(pool_req("conv-affinity", &["follow-up-2"]))
            .await
            .unwrap();
        let third_job = hub.pool_job_status(&third.job_ids[0]).unwrap();
        assert_eq!(third_job.status, "QUEUED");
        assert!(third_job.worker_id.is_empty());

        // 5. An unrelated fresh job still spreads onto the idle w2.
        let fourth = hub
            .submit_pool_batch(pool_req("", &["independent"]))
            .await
            .unwrap();
        assert_eq!(
            hub.pool_job_status(&fourth.job_ids[0]).unwrap().worker_id,
            "pool-w2"
        );
        let _ = drain_dispatches(&mut rx2);

        // 6. w1 disconnects: pinned jobs fail instead of moving to another seat;
        //    the fresh job is retried once on w2.
        hub.unregister_worker("pool-w1", c1).await;
        let j2 = hub.pool_job_status(&second.job_ids[0]).unwrap();
        assert_eq!(j2.status, "FAILED");
        assert!(j2.error_message.contains("affinity"));
        let j3 = hub.pool_job_status(&third.job_ids[0]).unwrap();
        assert_eq!(j3.status, "FAILED");
        let j1 = hub.pool_job_status(&first.job_ids[0]).unwrap();
        assert_eq!(j1.status, "RUNNING");
        assert_eq!(j1.worker_id, "pool-w2");
        assert_eq!(j1.attempt, 2);
    }

    #[tokio::test]
    async fn pool_disconnect_requeues_once_then_fails_after_retry_exhausted() {
        let (_tmp, hub) = test_hub();
        let (c1, mut rx1) = connect_test_worker(&hub, "pool-r1", 2).await;
        let (c2, mut rx2) = connect_test_worker(&hub, "pool-r2", 2).await;
        let handle = hub
            .submit_pool_batch(pool_req("", &["survive-a-disconnect"]))
            .await
            .unwrap();
        let jid = handle.job_ids[0].clone();
        let s = hub.pool_job_status(&jid).unwrap();
        assert_eq!(
            (s.worker_id.as_str(), s.status.as_str(), s.attempt),
            ("pool-r1", "RUNNING", 1)
        );
        assert_eq!(drain_dispatches(&mut rx1).len(), 1);

        hub.unregister_worker("pool-r1", c1).await;
        let retried = hub.pool_job_status(&jid).unwrap();
        assert_eq!(retried.worker_id, "pool-r2");
        assert_eq!(retried.status, "RUNNING");
        assert_eq!(retried.attempt, 2);
        let r2_cmds = drain_dispatches(&mut rx2);
        assert_eq!(r2_cmds.len(), 1);
        assert_eq!(r2_cmds[0].job_id, jid);
        assert_eq!(
            r2_cmds[0].conversation_id, "",
            "retry starts a fresh session"
        );

        // Second disconnect exhausts the single automatic retry.
        hub.unregister_worker("pool-r2", c2).await;
        let failed = hub.pool_job_status(&jid).unwrap();
        assert_eq!(failed.status, "FAILED");
        assert!(failed.error_message.contains("retry"));
    }

    #[tokio::test]
    async fn pool_rejects_when_no_ready_worker_and_cancel_frees_slot() {
        let (_tmp, hub) = test_hub();
        assert!(matches!(
            hub.submit_pool_batch(pool_req("", &["no workers"])).await,
            Err(CoreError::Unavailable(_))
        ));
        let (_c1, mut rx1) = connect_test_worker(&hub, "pool-c1", 1).await;
        let (_c2, mut rx2) = connect_test_worker(&hub, "pool-c2", 1).await;
        let h = hub
            .submit_pool_batch(pool_req("", &["a", "b", "c"]))
            .await
            .unwrap();
        let statuses: Vec<_> = h
            .job_ids
            .iter()
            .map(|id| hub.pool_job_status(id).unwrap().status)
            .collect();
        assert_eq!(statuses, vec!["RUNNING", "RUNNING", "QUEUED"]);
        let _ = drain_dispatches(&mut rx1);
        let _ = drain_dispatches(&mut rx2);

        // Cancel the running shard on c1 -> c2's shard untouched, queued shard gets c1.
        let running_on_c1 = h
            .job_ids
            .iter()
            .map(|id| hub.pool_job_status(id).unwrap())
            .find(|j| j.worker_id == "pool-c1")
            .unwrap();
        let cancelled = hub.cancel_pool_job(&running_on_c1.job_id).await.unwrap();
        assert_eq!(cancelled.status, "CANCELLED");
        let c1_more = drain_dispatches(&mut rx1);
        assert_eq!(
            c1_more.len(),
            1,
            "freed slot must dispatch the queued shard"
        );
        assert!(hub.pool_job_status(&h.job_ids[2]).unwrap().worker_id == "pool-c1");
    }

    #[tokio::test]
    async fn pool_retry_resends_reference_images_and_terminal_state_releases_them() {
        let (_tmp, hub) = test_hub();
        let (c1, mut rx1) = connect_test_worker(&hub, "pool-ref1", 2).await;
        let (_c2, mut rx2) = connect_test_worker(&hub, "pool-ref2", 2).await;
        let png = vec![0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A, 1, 2, 3, 4];
        let sha = fleet_core::vault::sha256_hex(&png);
        let mut req = pool_req("", &["img2img retry"]);
        req.reference_images = vec![ReferenceImage {
            mime_type: "image/png".into(),
            data: png.clone(),
            sha256: sha.clone(),
        }];
        let handle = hub.submit_pool_batch(req).await.unwrap();
        let jid = handle.job_ids[0].clone();
        let first = drain_dispatches(&mut rx1);
        assert_eq!(first.len(), 1);
        assert_eq!(first[0].reference_images.len(), 1);
        assert_eq!(first[0].reference_images[0].data, png);
        assert!(hub.pool_references.read().await.contains_key(&jid));

        // Disconnect -> automatic retry must carry the same inline reference bytes.
        hub.unregister_worker("pool-ref1", c1).await;
        let retry = drain_dispatches(&mut rx2);
        assert_eq!(retry.len(), 1);
        assert_eq!(retry[0].reference_images.len(), 1);
        assert_eq!(retry[0].reference_images[0].sha256, sha);
        assert_eq!(hub.pool_job_status(&jid).unwrap().worker_id, "pool-ref2");

        // Terminal completion releases the cached reference bytes.
        hub.handle_worker_frame(
            "pool-ref2",
            WorkerFrame {
                payload: Some(worker_frame::Payload::JobFinished(JobFinished {
                    job_id: jid.clone(),
                    batch_id: handle.batch_id.clone(),
                    conversation_id: "conv-ref".into(),
                    status: "COMPLETED".into(),
                    error_message: String::new(),
                })),
            },
        )
        .await;
        assert_eq!(hub.pool_job_status(&jid).unwrap().status, "COMPLETED");
        assert!(!hub.pool_references.read().await.contains_key(&jid));
    }

    #[tokio::test]
    async fn quota_hook_error_opens_circuit_requeues_inflight_job_and_blocks_scheduling() {
        let (_tmp, hub) = test_hub();
        let (_c1, mut rx1) = connect_test_worker(&hub, "pool-q1", 2).await;
        let (_c2, mut rx2) = connect_test_worker(&hub, "pool-q2", 2).await;
        let first = hub
            .submit_pool_batch(pool_req("", &["quota failover"]))
            .await
            .unwrap();
        let job_id = first.job_ids[0].clone();
        let before = hub.pool_job_status(&job_id).unwrap();
        assert_eq!((before.worker_id.as_str(), before.attempt), ("pool-q1", 1));
        assert_eq!(drain_dispatches(&mut rx1).len(), 1);

        // Simulate a PostToolUse hook error from the real provider quota shape.
        let payload = serde_json::json!({
            "conversationId": "conv-quota",
            "toolCall": {"name": "generate_image", "args": {"Prompt": "a shield"}},
            "error": "image generation quota exceeded, try again later: transport error (ResourceExhausted, HTTP 429): You have exhausted your capacity on this model. Your quota will reset after 42m10s.",
            "result": ""
        })
        .to_string();
        hub.handle_worker_frame(
            "pool-q1",
            WorkerFrame {
                payload: Some(worker_frame::Payload::HookEvent(pb::HookEventNotice {
                    job_id: job_id.clone(),
                    batch_id: first.batch_id.clone(),
                    conversation_id: "conv-quota".into(),
                    event_type: "post_tool".into(),
                    tool_name: "generate_image".into(),
                    payload_json: payload,
                })),
            },
        )
        .await;

        // Old attempt is cancelled, job is transparently retried on the healthy worker.
        let mut old_worker_cmds = Vec::new();
        while let Ok(cmd) = rx1.try_recv() {
            if let Some(payload) = cmd.payload {
                old_worker_cmds.push(match payload {
                    controller_command::Payload::CancelJob(j) => {
                        assert_eq!(j.job_id, job_id);
                        "cancel"
                    }
                    controller_command::Payload::DispatchJob(_) => "dispatch",
                    _ => "other",
                });
            }
        }
        assert!(
            old_worker_cmds.contains(&"cancel"),
            "doomed attempt must be cancelled"
        );
        assert!(!old_worker_cmds.contains(&"dispatch"));

        let after = hub.pool_job_status(&job_id).unwrap();
        assert_eq!(after.status, "RUNNING");
        assert_eq!(after.worker_id, "pool-q2");
        assert_eq!(after.attempt, 2);
        let retry_cmds = drain_dispatches(&mut rx2);
        assert_eq!(retry_cmds.len(), 1);
        assert_eq!(retry_cmds[0].job_id, job_id);

        // Circuit is persisted with the parsed reset duration (+30s safety margin).
        let block = hub.store().get_quota_block("pool-q1").unwrap().unwrap();
        let until = block.blocked_until_datetime().unwrap();
        let expected = Utc::now() + ChronoDuration::seconds(42 * 60 + 10 + 30);
        assert!(
            (until - expected).num_seconds().abs() <= 3,
            "unexpected blocked_until {until}"
        );
        assert!(block.reason.contains("ResourceExhausted"));
        assert_eq!(block.source_job_id, job_id);

        let stats = hub.pool_stats().await.unwrap();
        assert_eq!(stats.quota_blocked_workers, 1);
        let q1 = stats
            .workers
            .iter()
            .find(|w| w.worker_id == "pool-q1")
            .unwrap();
        let q2 = stats
            .workers
            .iter()
            .find(|w| w.worker_id == "pool-q2")
            .unwrap();
        assert!(q1.quota_blocked && !q1.eligible);
        assert_eq!(q1.available_slots, 0);
        assert!(q1.quota_retry_after_seconds > 2500);
        assert!(q1.quota_blocked_until.ends_with('Z'));
        assert!(!q2.quota_blocked && q2.eligible);
        assert_eq!(
            q2.available_slots, 1,
            "q2 has one running retry out of capacity 2"
        );
        assert_eq!((stats.total_capacity, stats.available_slots), (2, 1));

        // New work skips the blocked worker and keeps using the healthy one.
        let second = hub
            .submit_pool_batch(pool_req("", &["healthy only"]))
            .await
            .unwrap();
        assert_eq!(
            hub.pool_job_status(&second.job_ids[0]).unwrap().worker_id,
            "pool-q2"
        );
        assert!(drain_dispatches(&mut rx1).is_empty());

        // With every READY worker circuit-open, submission fails fast as unavailable.
        hub.handle_worker_quota_exhausted(
            "pool-q2",
            "",
            QuotaExhaustion {
                reason: "HTTP 429 quota exhausted".into(),
                reset_after_secs: Some(600),
            },
        )
        .await;
        assert!(matches!(
            hub.submit_pool_batch(pool_req("", &["all blocked"])).await,
            Err(CoreError::Unavailable(_))
        ));

        // Operator reset clears the block; scheduling can use q1 again.
        assert!(hub.clear_worker_quota_block("pool-q1").unwrap());
        assert!(hub.store().get_quota_block("pool-q1").unwrap().is_none());
        assert!(!hub.clear_worker_quota_block("pool-q1").unwrap());
        hub.schedule_pool().await.unwrap();
        let q1_after = hub.pool_stats().await.unwrap();
        let q1 = q1_after
            .workers
            .iter()
            .find(|w| w.worker_id == "pool-q1")
            .unwrap();
        assert!(q1.eligible && !q1.quota_blocked);
    }

    #[tokio::test]
    async fn quota_exhaustion_with_no_healthy_alternative_fails_job_instead_of_queueing_forever() {
        let (_tmp, hub) = test_hub();
        let (_c1, mut rx1) = connect_test_worker(&hub, "pool-last1", 2).await;
        let (c2, _rx2) = connect_test_worker(&hub, "pool-last2", 2).await;
        let batch = hub
            .submit_pool_batch(pool_req("", &["last healthy seat"]))
            .await
            .unwrap();
        let job_id = batch.job_ids[0].clone();
        let status = hub.pool_job_status(&job_id).unwrap();
        assert_eq!(status.worker_id, "pool-last1");
        let _ = drain_dispatches(&mut rx1);

        // Mark the only alternative worker as quota-blocked first.
        hub.handle_worker_quota_exhausted(
            "pool-last2",
            "",
            QuotaExhaustion {
                reason: "HTTP 429 quota exceeded".into(),
                reset_after_secs: Some(3600),
            },
        )
        .await;
        assert!(hub.pool_job_status(&job_id).unwrap().status == "RUNNING");

        // Now the running worker also reports quota exhaustion: there is nowhere to
        // fail over, so the job must fail immediately rather than wait indefinitely.
        let payload = serde_json::json!({
            "toolCall": {"name": "generate_image", "args": {}},
            "error": "ResourceExhausted HTTP 429 quota exceeded, reset after 30m."
        })
        .to_string();
        hub.handle_worker_frame(
            "pool-last1",
            WorkerFrame {
                payload: Some(worker_frame::Payload::HookEvent(pb::HookEventNotice {
                    job_id: job_id.clone(),
                    batch_id: batch.batch_id.clone(),
                    conversation_id: String::new(),
                    event_type: "post_tool".into(),
                    tool_name: "generate_image".into(),
                    payload_json: payload,
                })),
            },
        )
        .await;
        let failed = hub.pool_job_status(&job_id).unwrap();
        assert_eq!(failed.status, "FAILED");
        assert!(failed.error_message.contains("no other healthy capacity"));
        assert_eq!(failed.attempt, 1);
        assert_eq!(hub.pool_stats().await.unwrap().queued_jobs, 0);

        // The controller also cancels the doomed upstream process on that worker.
        let mut saw_cancel = false;
        while let Ok(cmd) = rx1.try_recv() {
            if matches!(
                cmd.payload,
                Some(controller_command::Payload::CancelJob(ref j)) if j.job_id == job_id
            ) {
                saw_cancel = true;
            }
        }
        assert!(
            saw_cancel,
            "failed quota attempt must be cancelled on its worker"
        );

        // Late progress / completion frames from the same worker must not resurrect
        // or overwrite a pool job the controller already finalized.
        hub.handle_worker_frame(
            "pool-last1",
            WorkerFrame {
                payload: Some(worker_frame::Payload::Progress(ProgressEvent {
                    batch_id: batch.batch_id.clone(),
                    job_id: job_id.clone(),
                    conversation_id: String::new(),
                    phase: "GENERATING".into(),
                    message: "late progress".into(),
                    approval_id: String::new(),
                    tool_name: String::new(),
                    tool_args_json: String::new(),
                    asset_ids: Vec::new(),
                    timestamp_ms: 1,
                })),
            },
        )
        .await;
        assert_eq!(hub.pool_job_status(&job_id).unwrap().status, "FAILED");
        hub.handle_worker_frame(
            "pool-last1",
            WorkerFrame {
                payload: Some(worker_frame::Payload::JobFinished(JobFinished {
                    job_id: job_id.clone(),
                    batch_id: batch.batch_id.clone(),
                    conversation_id: "late-conv".into(),
                    status: "COMPLETED".into(),
                    error_message: String::new(),
                })),
            },
        )
        .await;
        let still = hub.pool_job_status(&job_id).unwrap();
        assert_eq!(still.status, "FAILED");
        assert_eq!(still.attempt, 1);
        assert!(still.assets.is_empty());
        // Old worker connection id remains valid; no need to unregister for the assertion.
        let _ = c2;
    }
}
