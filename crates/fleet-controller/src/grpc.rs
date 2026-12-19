use std::pin::Pin;
use std::sync::Arc;

use futures::Stream;
use tokio::sync::mpsc;
use tokio_stream::wrappers::ReceiverStream;
use tokio_stream::StreamExt;
use tonic::{Request, Response, Status, Streaming};
use tracing::warn;

use fleet_core::store::AssetFilter;
use fleet_proto::v1::audit_service_server::AuditService;
use fleet_proto::v1::auth_onboarding_service_server::AuthOnboardingService;
use fleet_proto::v1::image_gen_service_server::ImageGenService;
use fleet_proto::v1::pool_service_server::PoolService;
use fleet_proto::v1::terminal_service_server::TerminalService;
use fleet_proto::v1::worker_tunnel_service_server::WorkerTunnelService;
use fleet_proto::v1::{
    artifact_chunk, controller_command, worker_frame, ApprovalDecision, ArtifactChunk,
    ArtifactReceipt, AssetChunk, AssetMetadata, AssetRef, AuditLogPage, AuditQuery, BatchRef,
    ControllerCommand, Empty, ImageBatchHandle, ImageBatchRequest, JobRef, JobStatus,
    LoginChallenge, LoginCodeSubmission, LoginResult, PoolBatchHandle, PoolBatchRef,
    PoolBatchRequest, PoolJobRef, PoolJobStatus, PoolStats, ProgressEvent, PtyFrame,
    ReviewAssetRequest, WorkerFrame, WorkerList,
};

use crate::hub::FleetHub;

type BoxStream<T> = Pin<Box<dyn Stream<Item = std::result::Result<T, Status>> + Send + 'static>>;

#[derive(Clone)]
pub struct FleetGrpcService {
    hub: Arc<FleetHub>,
}

impl FleetGrpcService {
    pub fn new(hub: Arc<FleetHub>) -> Self {
        Self { hub }
    }
}

#[tonic::async_trait]
impl ImageGenService for FleetGrpcService {
    async fn submit_image_batch(
        &self,
        request: Request<ImageBatchRequest>,
    ) -> std::result::Result<Response<ImageBatchHandle>, Status> {
        let caller = self
            .hub
            .auth()
            .authenticate_grpc_metadata(request.metadata())?;
        let handle = self
            .hub
            .submit_image_batch(&caller, request.into_inner())
            .await?;
        Ok(Response::new(handle))
    }

    type WatchBatchProgressStream = BoxStream<ProgressEvent>;

    async fn watch_batch_progress(
        &self,
        request: Request<BatchRef>,
    ) -> std::result::Result<Response<Self::WatchBatchProgressStream>, Status> {
        let caller = self
            .hub
            .auth()
            .authenticate_grpc_metadata(request.metadata())?;
        let batch_id = request.into_inner().batch_id;
        let expected_jobs: std::collections::HashSet<String> = self
            .hub
            .store()
            .list_jobs_for_batch(&batch_id)?
            .into_iter()
            .map(|j| j.job_id)
            .collect();
        let (history, mut rx) = self
            .hub
            .subscribe_batch_progress(&caller, &batch_id)
            .await?;

        let stream = async_stream::try_stream! {
            let mut terminal_jobs = std::collections::HashSet::new();
            let is_terminal = |phase: &str| {
                matches!(phase, "COMPLETED" | "FAILED" | "CANCELLED")
            };

            for ev in history {
                if is_terminal(&ev.phase) && !ev.job_id.is_empty() {
                    terminal_jobs.insert(ev.job_id.clone());
                }
                yield ev;
            }
            if !expected_jobs.is_empty() && expected_jobs.is_subset(&terminal_jobs) {
                return;
            }

            loop {
                match rx.recv().await {
                    Ok(ev) => {
                        if is_terminal(&ev.phase) && !ev.job_id.is_empty() {
                            terminal_jobs.insert(ev.job_id.clone());
                        }
                        let done = !expected_jobs.is_empty() && expected_jobs.is_subset(&terminal_jobs);
                        yield ev;
                        if done {
                            break;
                        }
                    }
                    Err(tokio::sync::broadcast::error::RecvError::Lagged(skipped)) => {
                        warn!(batch_id = %batch_id, skipped, "progress watcher lagged");
                        continue;
                    }
                    Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
                }
            }
        };

        Ok(Response::new(Box::pin(stream)))
    }

    async fn cancel_job(
        &self,
        request: Request<JobRef>,
    ) -> std::result::Result<Response<JobStatus>, Status> {
        let caller = self
            .hub
            .auth()
            .authenticate_grpc_metadata(request.metadata())?;
        let status = self
            .hub
            .cancel_job(&caller, &request.into_inner().job_id)
            .await?;
        Ok(Response::new(status))
    }

    async fn respond_approval(
        &self,
        request: Request<ApprovalDecision>,
    ) -> std::result::Result<Response<Empty>, Status> {
        let caller = self
            .hub
            .auth()
            .authenticate_grpc_metadata(request.metadata())?;
        self.hub
            .respond_approval(&caller, request.into_inner())
            .await?;
        Ok(Response::new(Empty {}))
    }
}

#[tonic::async_trait]
impl AuditService for FleetGrpcService {
    async fn list_workers(
        &self,
        request: Request<Empty>,
    ) -> std::result::Result<Response<WorkerList>, Status> {
        let caller = self
            .hub
            .auth()
            .authenticate_grpc_metadata(request.metadata())?;
        let workers = self.hub.list_workers_for_caller(&caller)?;
        Ok(Response::new(WorkerList { workers }))
    }

    async fn query_audit_log(
        &self,
        request: Request<AuditQuery>,
    ) -> std::result::Result<Response<AuditLogPage>, Status> {
        let caller = self
            .hub
            .auth()
            .authenticate_grpc_metadata(request.metadata())?;
        let q = request.into_inner();
        let (assets, total_count) = self.hub.query_audit_log(
            &caller,
            AssetFilter {
                game_project: non_empty(q.game_project),
                employee_email: non_empty(q.employee_email),
                review_status: non_empty(q.review_status),
                search_prompt: non_empty(q.search_prompt),
                limit: q.limit as i64,
                offset: q.offset as i64,
            },
        )?;
        Ok(Response::new(AuditLogPage {
            assets,
            total_count,
        }))
    }

    async fn get_asset(
        &self,
        request: Request<AssetRef>,
    ) -> std::result::Result<Response<AssetMetadata>, Status> {
        let caller = self
            .hub
            .auth()
            .authenticate_grpc_metadata(request.metadata())?;
        let asset = self
            .hub
            .get_asset_for_caller(&caller, &request.into_inner().asset_id)?;
        Ok(Response::new(asset))
    }

    type DownloadAssetStream = BoxStream<AssetChunk>;

    async fn download_asset(
        &self,
        request: Request<AssetRef>,
    ) -> std::result::Result<Response<Self::DownloadAssetStream>, Status> {
        let caller = self
            .hub
            .auth()
            .authenticate_grpc_metadata(request.metadata())?;
        let (_, bytes) = self
            .hub
            .read_asset_bytes_for_caller(&caller, &request.into_inner().asset_id)?;

        let stream = async_stream::try_stream! {
            for chunk in bytes.chunks(64 * 1024) {
                yield AssetChunk { data: chunk.to_vec() };
            }
        };
        Ok(Response::new(Box::pin(stream)))
    }

    async fn review_asset(
        &self,
        request: Request<ReviewAssetRequest>,
    ) -> std::result::Result<Response<AssetMetadata>, Status> {
        let caller = self
            .hub
            .auth()
            .authenticate_grpc_metadata(request.metadata())?;
        let req = request.into_inner();
        let updated =
            self.hub
                .review_asset(&caller, &req.asset_id, &req.review_status, &req.review_note)?;
        Ok(Response::new(updated))
    }
}

#[tonic::async_trait]
impl AuthOnboardingService for FleetGrpcService {
    async fn start_worker_login(
        &self,
        request: Request<Empty>,
    ) -> std::result::Result<Response<LoginChallenge>, Status> {
        let caller = self
            .hub
            .auth()
            .authenticate_grpc_metadata(request.metadata())?;
        let challenge = self.hub.start_worker_login(&caller).await?;
        Ok(Response::new(challenge))
    }

    async fn submit_login_code(
        &self,
        request: Request<LoginCodeSubmission>,
    ) -> std::result::Result<Response<LoginResult>, Status> {
        let caller = self
            .hub
            .auth()
            .authenticate_grpc_metadata(request.metadata())?;
        let req = request.into_inner();
        let res = self
            .hub
            .submit_login_code(&caller, &req.login_session_id, &req.authorization_code)
            .await?;
        Ok(Response::new(res))
    }

    async fn logout_worker(
        &self,
        request: Request<Empty>,
    ) -> std::result::Result<Response<Empty>, Status> {
        let caller = self
            .hub
            .auth()
            .authenticate_grpc_metadata(request.metadata())?;
        self.hub.logout_worker(&caller).await?;
        Ok(Response::new(Empty {}))
    }
}

#[tonic::async_trait]
impl TerminalService for FleetGrpcService {
    type AttachTerminalStream = BoxStream<PtyFrame>;

    async fn attach_terminal(
        &self,
        request: Request<Streaming<PtyFrame>>,
    ) -> std::result::Result<Response<Self::AttachTerminalStream>, Status> {
        let caller = self
            .hub
            .auth()
            .authenticate_grpc_metadata(request.metadata())?;
        let (pty_session_id, cmd_tx, mut out_rx) = self.hub.open_pty_session(&caller).await?;
        let mut in_stream = request.into_inner();
        let hub = Arc::clone(&self.hub);
        let sid = pty_session_id.clone();

        tokio::spawn(async move {
            while let Some(item) = in_stream.next().await {
                match item {
                    Ok(mut frame) => {
                        frame.pty_session_id = sid.clone();
                        let is_close = matches!(
                            frame.payload,
                            Some(fleet_proto::v1::pty_frame::Payload::Close(true))
                        );
                        if cmd_tx
                            .send(ControllerCommand {
                                payload: Some(controller_command::Payload::PtyInput(frame)),
                            })
                            .await
                            .is_err()
                        {
                            break;
                        }
                        if is_close {
                            break;
                        }
                    }
                    Err(_) => break,
                }
            }
            hub.close_pty_session(&sid).await;
        });

        let stream = async_stream::try_stream! {
            while let Some(frame) = out_rx.recv().await {
                yield frame;
            }
        };
        Ok(Response::new(Box::pin(stream)))
    }
}

#[tonic::async_trait]
impl WorkerTunnelService for FleetGrpcService {
    type ConnectWorkerStream = BoxStream<ControllerCommand>;

    async fn connect_worker(
        &self,
        request: Request<Streaming<WorkerFrame>>,
    ) -> std::result::Result<Response<Self::ConnectWorkerStream>, Status> {
        let worker_token = request
            .metadata()
            .get("x-worker-token")
            .and_then(|v| v.to_str().ok())
            .map(|s| s.to_string());

        let mut in_stream = request.into_inner();
        let first = in_stream
            .next()
            .await
            .ok_or_else(|| Status::invalid_argument("worker closed stream before Register frame"))?
            .map_err(|e| Status::internal(format!("failed reading Register frame: {e}")))?;

        let reg = match first.payload {
            Some(worker_frame::Payload::Register(r)) => r,
            _ => {
                return Err(Status::invalid_argument(
                    "first worker frame must be WorkerRegister",
                ));
            }
        };

        self.hub
            .auth()
            .verify_worker_auth(&reg.worker_id, worker_token.as_deref())?;

        let (cmd_tx, cmd_rx) = mpsc::channel::<ControllerCommand>(128);
        let conn_id = self
            .hub
            .register_worker(
                reg.worker_id.clone(),
                reg.employee_email.clone(),
                reg.max_concurrency,
                if reg.agy_version.is_empty() {
                    None
                } else {
                    Some(reg.agy_version.clone())
                },
                reg.auth_status.clone(),
                if reg.signed_in_email.is_empty() {
                    None
                } else {
                    Some(reg.signed_in_email.clone())
                },
                cmd_tx,
            )
            .await?;

        let hub = Arc::clone(&self.hub);
        let worker_id = reg.worker_id.clone();
        tokio::spawn(async move {
            while let Some(item) = in_stream.next().await {
                match item {
                    Ok(frame) => hub.handle_worker_frame(&worker_id, frame).await,
                    Err(e) => {
                        warn!(worker_id = %worker_id, error = %e, "worker tunnel read error");
                        break;
                    }
                }
            }
            hub.unregister_worker(&worker_id, conn_id).await;
        });

        let out_stream = ReceiverStream::new(cmd_rx).map(Ok);
        Ok(Response::new(Box::pin(out_stream)))
    }

    async fn upload_artifact(
        &self,
        request: Request<Streaming<ArtifactChunk>>,
    ) -> std::result::Result<Response<ArtifactReceipt>, Status> {
        let worker_token = request
            .metadata()
            .get("x-worker-token")
            .and_then(|v| v.to_str().ok())
            .map(|s| s.to_string());

        let mut stream = request.into_inner();
        let mut header = None;
        let mut bytes = Vec::new();

        while let Some(chunk) = stream.next().await {
            let chunk = chunk?;
            match chunk.payload {
                Some(artifact_chunk::Payload::Header(h)) => {
                    self.hub
                        .auth()
                        .verify_worker_auth(&h.worker_id, worker_token.as_deref())?;
                    header = Some(h);
                }
                Some(artifact_chunk::Payload::Data(d)) => {
                    bytes.extend_from_slice(&d);
                }
                None => {}
            }
        }

        let header = header
            .ok_or_else(|| Status::invalid_argument("UploadArtifact stream missing header"))?;
        let receipt = self.hub.ingest_artifact(header, bytes).await?;
        Ok(Response::new(receipt))
    }
}

// =============================================================================
// Shared Worker Pool Service (unauthenticated by design: trusted internal API)
// =============================================================================
#[tonic::async_trait]
impl PoolService for FleetGrpcService {
    async fn submit_pool_batch(
        &self,
        request: Request<PoolBatchRequest>,
    ) -> std::result::Result<Response<PoolBatchHandle>, Status> {
        let handle = self.hub.submit_pool_batch(request.into_inner()).await?;
        Ok(Response::new(handle))
    }

    type WatchPoolBatchProgressStream = BoxStream<ProgressEvent>;

    async fn watch_pool_batch_progress(
        &self,
        request: Request<PoolBatchRef>,
    ) -> std::result::Result<Response<Self::WatchPoolBatchProgressStream>, Status> {
        let batch_id = request.into_inner().batch_id;
        let expected_jobs: std::collections::HashSet<String> = self
            .hub
            .store()
            .list_jobs_for_batch(&batch_id)?
            .into_iter()
            .filter(|j| j.pool_mode)
            .map(|j| j.job_id)
            .collect();
        let (history, mut rx) = self.hub.subscribe_pool_batch_progress(&batch_id).await?;

        let stream = async_stream::try_stream! {
            let mut terminal_jobs = std::collections::HashSet::new();
            let is_terminal = |phase: &str| {
                matches!(phase, "COMPLETED" | "FAILED" | "CANCELLED")
            };

            for ev in history {
                if is_terminal(&ev.phase) && !ev.job_id.is_empty() {
                    terminal_jobs.insert(ev.job_id.clone());
                }
                yield ev;
            }
            if !expected_jobs.is_empty() && expected_jobs.is_subset(&terminal_jobs) {
                return;
            }

            loop {
                match rx.recv().await {
                    Ok(ev) => {
                        if is_terminal(&ev.phase) && !ev.job_id.is_empty() {
                            terminal_jobs.insert(ev.job_id.clone());
                        }
                        let done = !expected_jobs.is_empty() && expected_jobs.is_subset(&terminal_jobs);
                        yield ev;
                        if done {
                            break;
                        }
                    }
                    Err(tokio::sync::broadcast::error::RecvError::Lagged(skipped)) => {
                        warn!(batch_id = %batch_id, skipped, "pool progress watcher lagged");
                        continue;
                    }
                    Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
                }
            }
        };

        Ok(Response::new(Box::pin(stream)))
    }

    async fn get_pool_job(
        &self,
        request: Request<PoolJobRef>,
    ) -> std::result::Result<Response<PoolJobStatus>, Status> {
        let status = self.hub.pool_job_status(&request.into_inner().job_id)?;
        Ok(Response::new(status))
    }

    async fn cancel_pool_job(
        &self,
        request: Request<PoolJobRef>,
    ) -> std::result::Result<Response<PoolJobStatus>, Status> {
        let status = self
            .hub
            .cancel_pool_job(&request.into_inner().job_id)
            .await?;
        Ok(Response::new(status))
    }

    async fn get_pool_status(
        &self,
        _request: Request<Empty>,
    ) -> std::result::Result<Response<PoolStats>, Status> {
        let stats = self.hub.pool_stats().await?;
        Ok(Response::new(stats))
    }
}

fn non_empty(s: String) -> Option<String> {
    let t = s.trim();
    if t.is_empty() {
        None
    } else {
        Some(t.to_string())
    }
}
