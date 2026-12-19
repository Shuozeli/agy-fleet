use std::collections::{BTreeSet, HashMap};
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::UnixListener;
use tokio::sync::{mpsc, oneshot, RwLock};
use tonic::metadata::MetadataValue;
use tonic::Request;
use tracing::{info, warn};
use uuid::Uuid;

use fleet_core::hook_ipc::{HookEventKind, HookIpcRequest, HookIpcResponse};
use fleet_core::vault::sha256_hex;
use fleet_proto::v1::worker_tunnel_service_client::WorkerTunnelServiceClient;
use fleet_proto::v1::{
    artifact_chunk, worker_frame, ApprovalDecision, ApprovalRequest, ArtifactChunk, ArtifactHeader,
    ArtifactReceipt, HookEventNotice, WorkerFrame,
};

use crate::config::WorkerConfig;

#[derive(Clone, Default)]
pub struct ApprovalBroker {
    waiters: Arc<RwLock<HashMap<String, oneshot::Sender<ApprovalDecision>>>>,
}

impl ApprovalBroker {
    pub async fn register(&self, approval_id: String) -> oneshot::Receiver<ApprovalDecision> {
        let (tx, rx) = oneshot::channel();
        self.waiters.write().await.insert(approval_id, tx);
        rx
    }

    pub async fn resolve(&self, decision: ApprovalDecision) {
        if let Some(tx) = self.waiters.write().await.remove(&decision.approval_id) {
            let _ = tx.send(decision);
        }
    }

    pub async fn remove(&self, approval_id: &str) {
        self.waiters.write().await.remove(approval_id);
    }
}

#[derive(Clone)]
pub struct ArtifactUploader {
    worker_id: String,
    employee_email: String,
    controller_addr: String,
    worker_token: Option<String>,
}

impl ArtifactUploader {
    pub fn new(cfg: &WorkerConfig) -> Self {
        Self {
            worker_id: cfg.worker_id.clone(),
            employee_email: cfg.employee_email.clone(),
            controller_addr: cfg.controller_addr.clone(),
            worker_token: cfg.worker_token.clone(),
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn upload_file(
        &self,
        path: &Path,
        job_id: &str,
        batch_id: &str,
        game_project: &str,
        conversation_id: &str,
        prompt_excerpt: &str,
        tool_args_json: &str,
    ) -> anyhow::Result<ArtifactReceipt> {
        let bytes = tokio::fs::read(path).await?;
        let sha = sha256_hex(&bytes);
        let filename = path
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("generated.png")
            .to_string();
        let mime_type = guess_mime(&filename).to_string();

        let header = ArtifactHeader {
            worker_id: self.worker_id.clone(),
            employee_email: self.employee_email.clone(),
            job_id: job_id.to_string(),
            batch_id: batch_id.to_string(),
            game_project: game_project.to_string(),
            conversation_id: conversation_id.to_string(),
            prompt_excerpt: prompt_excerpt.to_string(),
            tool_args_json: tool_args_json.to_string(),
            filename,
            mime_type,
            expected_sha256: sha,
        };

        let mut chunks = Vec::with_capacity(1 + (bytes.len() / (64 * 1024)) + 1);
        chunks.push(ArtifactChunk {
            payload: Some(artifact_chunk::Payload::Header(header)),
        });
        for part in bytes.chunks(64 * 1024) {
            chunks.push(ArtifactChunk {
                payload: Some(artifact_chunk::Payload::Data(part.to_vec())),
            });
        }

        let mut client = WorkerTunnelServiceClient::connect(self.controller_addr.clone()).await?;
        let mut req = Request::new(tokio_stream::iter(chunks));
        if let Some(tok) = &self.worker_token {
            req.metadata_mut()
                .insert("x-worker-token", MetadataValue::try_from(tok.as_str())?);
        }
        let receipt = client.upload_artifact(req).await?.into_inner();
        Ok(receipt)
    }
}

fn guess_mime(filename: &str) -> &'static str {
    let lc = filename.to_ascii_lowercase();
    if lc.ends_with(".png") {
        "image/png"
    } else if lc.ends_with(".jpg") || lc.ends_with(".jpeg") {
        "image/jpeg"
    } else if lc.ends_with(".webp") {
        "image/webp"
    } else {
        "application/octet-stream"
    }
}

#[derive(Debug, Clone)]
pub struct ActiveJobContext {
    pub job_id: String,
    pub batch_id: String,
    pub game_project: String,
    pub prompt: String,
}

#[derive(Clone)]
pub struct HookServerState {
    pub cfg: WorkerConfig,
    pub tunnel_tx: Arc<RwLock<Option<mpsc::Sender<WorkerFrame>>>>,
    pub approvals: ApprovalBroker,
    pub uploader: ArtifactUploader,
    /// Tracks files already uploaded per job_id/conversation so fallback/Stop hooks never double-upload.
    pub uploaded_by_job: Arc<RwLock<HashMap<String, BTreeSet<String>>>>,
    /// Maps active `conversation_id` (and subagent `rootConversationId`) to its owning job & project.
    pub conv_to_job: Arc<RwLock<HashMap<String, ActiveJobContext>>>,
}

impl HookServerState {
    async fn send_frame(&self, frame: WorkerFrame) {
        let tx = self.tunnel_tx.read().await.clone();
        if let Some(tx) = tx {
            let _ = tx.send(frame).await;
        }
    }

    pub async fn handle_hook_request(&self, req: HookIpcRequest) -> HookIpcResponse {
        let conversation_id = req.conversation_id.clone().unwrap_or_default();
        let mapped_ctx = if !conversation_id.is_empty() {
            self.conv_to_job.read().await.get(&conversation_id).cloned()
        } else {
            None
        };

        let job_id = req
            .job_id
            .clone()
            .filter(|s| !s.is_empty())
            .or_else(|| mapped_ctx.as_ref().map(|c| c.job_id.clone()))
            .unwrap_or_default();
        let batch_id = req
            .batch_id
            .clone()
            .filter(|s| !s.is_empty())
            .or_else(|| mapped_ctx.as_ref().map(|c| c.batch_id.clone()))
            .unwrap_or_default();
        let game_project = req
            .game_project
            .clone()
            .filter(|s| !s.is_empty())
            .or_else(|| mapped_ctx.as_ref().map(|c| c.game_project.clone()))
            .unwrap_or_else(|| "unassigned".to_string());
        let tool_name = req.tool_name.clone().unwrap_or_default();
        let payload_json =
            serde_json::to_string(&req.raw_payload).unwrap_or_else(|_| "{}".to_string());

        match req.event {
            HookEventKind::Prompt => {
                self.send_frame(WorkerFrame {
                    payload: Some(worker_frame::Payload::HookEvent(HookEventNotice {
                        job_id,
                        batch_id,
                        conversation_id,
                        event_type: "prompt".into(),
                        tool_name,
                        payload_json,
                    })),
                })
                .await;
                HookIpcResponse::allow()
            }
            HookEventKind::PreTool => {
                // 1. Check studio blocked prompt terms locally before tool runs.
                let lower = payload_json.to_lowercase();
                for term in &self.cfg.blocked_prompt_terms {
                    let needle = term.trim().to_lowercase();
                    if !needle.is_empty() && lower.contains(&needle) {
                        return HookIpcResponse::deny(format!(
                            "blocked by studio policy term '{term}'"
                        ));
                    }
                }

                // 2. If Happy-style interactive approval is enabled, pause hook and ask controller/client.
                if self.cfg.require_pre_tool_approval {
                    let approval_id = Uuid::new_v4().to_string();
                    let rx = self.approvals.register(approval_id.clone()).await;

                    self.send_frame(WorkerFrame {
                        payload: Some(worker_frame::Payload::ApprovalRequest(ApprovalRequest {
                            approval_id: approval_id.clone(),
                            job_id: job_id.clone(),
                            batch_id: batch_id.clone(),
                            tool_name: if tool_name.is_empty() {
                                "image-generator".into()
                            } else {
                                tool_name.clone()
                            },
                            tool_args_json: payload_json.clone(),
                            reason: format!(
                                "Confirm image generation tool '{}' before execution",
                                if tool_name.is_empty() {
                                    "image-generator"
                                } else {
                                    &tool_name
                                }
                            ),
                        })),
                    })
                    .await;

                    match tokio::time::timeout(Duration::from_secs(300), rx).await {
                        Ok(Ok(dec)) if dec.allow => HookIpcResponse::allow(),
                        Ok(Ok(dec)) => HookIpcResponse::deny(if dec.reason.is_empty() {
                            "denied by operator".to_string()
                        } else {
                            dec.reason
                        }),
                        Ok(Err(_)) | Err(_) => {
                            self.approvals.remove(&approval_id).await;
                            HookIpcResponse::deny("approval timed out or disconnected")
                        }
                    }
                } else {
                    self.send_frame(WorkerFrame {
                        payload: Some(worker_frame::Payload::HookEvent(HookEventNotice {
                            job_id,
                            batch_id,
                            conversation_id,
                            event_type: "pre_tool".into(),
                            tool_name,
                            payload_json,
                        })),
                    })
                    .await;
                    HookIpcResponse::allow()
                }
            }
            HookEventKind::PostTool | HookEventKind::Stop => {
                let prompt_excerpt = extract_prompt_excerpt(&req.raw_payload)
                    .or_else(|| {
                        mapped_ctx
                            .as_ref()
                            .map(|c| c.prompt.trim().chars().take(500).collect::<String>())
                            .filter(|s| !s.is_empty())
                    })
                    .unwrap_or_else(|| "(agy image generation)".to_string());
                let mut uploaded_ids = Vec::new();
                let unique_paths: BTreeSet<String> =
                    req.discovered_image_paths.into_iter().collect();
                let dedup_key = if !job_id.is_empty() {
                    job_id.clone()
                } else if !conversation_id.is_empty() {
                    format!("conv:{conversation_id}")
                } else {
                    "interactive".to_string()
                };

                for p_str in unique_paths {
                    let path = Path::new(&p_str);
                    if !path.is_file() {
                        continue;
                    }
                    let canonical_key = normalize_dedup_path(path);
                    let sha_key = file_sha256_key(path).await;
                    {
                        let seen = self.uploaded_by_job.read().await;
                        if seen.get(&dedup_key).is_some_and(|s| {
                            s.contains(&canonical_key)
                                || sha_key.as_ref().is_some_and(|k| s.contains(k))
                        }) {
                            continue;
                        }
                    }
                    match self
                        .uploader
                        .upload_file(
                            path,
                            &job_id,
                            &batch_id,
                            &game_project,
                            &conversation_id,
                            &prompt_excerpt,
                            &payload_json,
                        )
                        .await
                    {
                        Ok(receipt) => {
                            info!(
                                asset_id = %receipt.asset_id,
                                job_id = %job_id,
                                project = %game_project,
                                path = %p_str,
                                "uploaded hook image artifact to central vault"
                            );
                            uploaded_ids.push(receipt.asset_id);
                            let mut guard = self.uploaded_by_job.write().await;
                            let entry = guard.entry(dedup_key.clone()).or_default();
                            entry.insert(canonical_key);
                            if let Some(k) = sha_key {
                                entry.insert(k);
                            }
                        }
                        Err(e) => {
                            warn!(path = %p_str, error = %e, "failed to upload artifact from hook");
                        }
                    }
                }

                let event_type = match req.event {
                    HookEventKind::Stop => "stop",
                    _ => "post_tool",
                };
                self.send_frame(WorkerFrame {
                    payload: Some(worker_frame::Payload::HookEvent(HookEventNotice {
                        job_id,
                        batch_id,
                        conversation_id,
                        event_type: event_type.into(),
                        tool_name,
                        payload_json,
                    })),
                })
                .await;

                HookIpcResponse::allow_with_assets(uploaded_ids)
            }
        }
    }
}

pub fn normalize_dedup_path(path: &Path) -> String {
    std::fs::canonicalize(path)
        .unwrap_or_else(|_| path.to_path_buf())
        .to_string_lossy()
        .into_owned()
}

pub async fn file_sha256_key(path: &Path) -> Option<String> {
    let bytes = tokio::fs::read(path).await.ok()?;
    Some(format!("sha256:{}", sha256_hex(&bytes)))
}

fn extract_prompt_excerpt(raw: &serde_json::Value) -> Option<String> {
    if let Some(s) = raw.get("lastUserInput").and_then(|v| v.as_str()) {
        if !s.trim().is_empty() {
            return Some(s.trim().chars().take(500).collect());
        }
    }
    for key in ["prompt", "Prompt", "brief", "description", "text"] {
        if let Some(s) = raw
            .get("toolCall")
            .and_then(|tc| tc.get("args"))
            .and_then(|a| a.get(key))
            .and_then(|v| v.as_str())
        {
            if !s.trim().is_empty() {
                return Some(s.trim().chars().take(500).collect());
            }
        }
        if let Some(s) = raw.get(key).and_then(|v| v.as_str()) {
            if !s.trim().is_empty() {
                return Some(s.trim().chars().take(500).collect());
            }
        }
        if let Some(s) = raw
            .get("args")
            .and_then(|a| a.get(key))
            .and_then(|v| v.as_str())
        {
            if !s.trim().is_empty() {
                return Some(s.trim().chars().take(500).collect());
            }
        }
    }
    None
}

pub async fn start_hook_unix_server(
    state: HookServerState,
    mut shutdown_rx: oneshot::Receiver<()>,
) -> anyhow::Result<tokio::task::JoinHandle<()>> {
    let sock_path = state.cfg.hook_socket_path.clone();
    if sock_path.exists() {
        let _ = std::fs::remove_file(&sock_path);
    }
    if let Some(parent) = sock_path.parent() {
        std::fs::create_dir_all(parent)?;
    }

    let listener = UnixListener::bind(&sock_path)?;
    info!(socket = %sock_path.display(), "agy-proxy hook IPC listener started");

    let handle = tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = &mut shutdown_rx => {
                    break;
                }
                accept_res = listener.accept() => {
                    match accept_res {
                        Ok((stream, _)) => {
                            let st = state.clone();
                            tokio::spawn(async move {
                                let (read_half, mut write_half) = stream.into_split();
                                let mut reader = BufReader::new(read_half);
                                let mut line = String::new();
                                if reader.read_line(&mut line).await.is_ok() && !line.trim().is_empty() {
                                    let resp = match serde_json::from_str::<HookIpcRequest>(line.trim()) {
                                        Ok(req) => st.handle_hook_request(req).await,
                                        Err(e) => HookIpcResponse::deny(format!("invalid hook IPC payload: {e}")),
                                    };
                                    if let Ok(mut encoded) = serde_json::to_string(&resp) {
                                        encoded.push('\n');
                                        let _ = write_half.write_all(encoded.as_bytes()).await;
                                        let _ = write_half.shutdown().await;
                                    }
                                }
                            });
                        }
                        Err(e) => {
                            warn!(error = %e, "hook socket accept error");
                        }
                    }
                }
            }
        }
        let _ = std::fs::remove_file(&sock_path);
    });

    Ok(handle)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn denies_blocked_policy_terms_and_resolves_approval_broker() {
        let mut cfg = WorkerConfig::default_for_dev("w-alice", "alice@studio.example.com");
        cfg.blocked_prompt_terms = vec!["secret-codename".into()];
        let (tx, _rx) = mpsc::channel(8);
        let state = HookServerState {
            cfg: cfg.clone(),
            tunnel_tx: Arc::new(RwLock::new(Some(tx))),
            approvals: ApprovalBroker::default(),
            uploader: ArtifactUploader::new(&cfg),
            uploaded_by_job: Arc::new(RwLock::new(HashMap::new())),
            conv_to_job: Arc::new(RwLock::new(HashMap::new())),
        };

        let blocked = state
            .handle_hook_request(HookIpcRequest {
                event: HookEventKind::PreTool,
                job_id: Some("j1".into()),
                batch_id: None,
                game_project: Some("aurora".into()),
                conversation_id: None,
                tool_name: Some("invoke_subagent".into()),
                raw_payload: serde_json::json!({"args": {"Prompt": "draw SECRET-CODENAME hero"}}),
                discovered_image_paths: Vec::new(),
            })
            .await;
        assert_eq!(blocked.decision, "deny");

        let allowed = state
            .handle_hook_request(HookIpcRequest {
                event: HookEventKind::PreTool,
                job_id: Some("j1".into()),
                batch_id: None,
                game_project: Some("aurora".into()),
                conversation_id: None,
                tool_name: Some("invoke_subagent".into()),
                raw_payload: serde_json::json!({"args": {"Prompt": "draw forest slime"}}),
                discovered_image_paths: Vec::new(),
            })
            .await;
        assert_eq!(allowed.decision, "allow");

        // ApprovalBroker allow / deny roundtrip
        let rx = state.approvals.register("ap-1".into()).await;
        state
            .approvals
            .resolve(ApprovalDecision {
                approval_id: "ap-1".into(),
                allow: false,
                reason: "needs art review".into(),
            })
            .await;
        let dec = rx.await.unwrap();
        assert!(!dec.allow);
        assert_eq!(dec.reason, "needs art review");
    }
}
