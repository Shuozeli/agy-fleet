use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use chrono::Utc;
use tokio::sync::{mpsc, oneshot, watch, RwLock};
use tokio_stream::StreamExt;
use tonic::metadata::MetadataValue;
use tonic::Request;
use tracing::{info, warn};

use fleet_proto::v1::worker_tunnel_service_client::WorkerTunnelServiceClient;
use fleet_proto::v1::{
    controller_command, worker_frame, LogoutResult, WorkerFrame, WorkerHeartbeat, WorkerRegister,
};

use crate::config::WorkerConfig;
use crate::hook_server::{
    start_hook_unix_server, ApprovalBroker, ArtifactUploader, HookServerState,
};
use crate::job_runner::JobRunner;
use crate::login_manager::LoginManager;
use crate::pty_manager::PtyManager;

/// Controller commands may carry up to three inline reference images (8 MB each).
const MAX_CONTROLLER_MESSAGE_BYTES: usize = 64 * 1024 * 1024;

async fn connect_controller(
    addr: &str,
) -> anyhow::Result<WorkerTunnelServiceClient<tonic::transport::Channel>> {
    let channel = tonic::transport::Endpoint::from_shared(addr.to_string())?
        .connect()
        .await?;
    Ok(WorkerTunnelServiceClient::new(channel)
        .max_decoding_message_size(MAX_CONTROLLER_MESSAGE_BYTES)
        .max_encoding_message_size(MAX_CONTROLLER_MESSAGE_BYTES))
}

pub struct ProxyHandle {
    shutdown_tx: Option<watch::Sender<bool>>,
    hook_shutdown_tx: Option<oneshot::Sender<()>>,
    connected_rx: watch::Receiver<bool>,
    main_task: tokio::task::JoinHandle<()>,
    hook_task: tokio::task::JoinHandle<()>,
}

impl ProxyHandle {
    pub async fn wait_connected(&mut self, timeout: Duration) -> anyhow::Result<()> {
        if *self.connected_rx.borrow() {
            return Ok(());
        }
        tokio::time::timeout(timeout, async {
            while self.connected_rx.changed().await.is_ok() {
                if *self.connected_rx.borrow() {
                    return;
                }
            }
        })
        .await
        .map_err(|_| anyhow::anyhow!("timed out waiting for agy-proxy tunnel to connect"))?;
        Ok(())
    }

    pub async fn shutdown(mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(true);
        }
        if let Some(tx) = self.hook_shutdown_tx.take() {
            let _ = tx.send(());
        }
        let _ = self.main_task.await;
        let _ = self.hook_task.await;
    }
}

pub struct ProxyAgent;

impl ProxyAgent {
    pub async fn start(cfg: WorkerConfig) -> anyhow::Result<ProxyHandle> {
        std::fs::create_dir_all(&cfg.workspace_dir)?;

        let tunnel_tx_slot: Arc<RwLock<Option<mpsc::Sender<WorkerFrame>>>> =
            Arc::new(RwLock::new(None));
        let approvals = ApprovalBroker::default();
        let uploader = ArtifactUploader::new(&cfg);

        let hook_state = HookServerState {
            cfg: cfg.clone(),
            tunnel_tx: Arc::clone(&tunnel_tx_slot),
            approvals: approvals.clone(),
            uploader,
            uploaded_by_job: Arc::new(RwLock::new(HashMap::new())),
            conv_to_job: Arc::new(RwLock::new(HashMap::new())),
        };

        let (hook_shutdown_tx, hook_shutdown_rx) = oneshot::channel();
        let hook_task = start_hook_unix_server(hook_state.clone(), hook_shutdown_rx).await?;

        let login_mgr = LoginManager::new(
            cfg.worker_id.clone(),
            cfg.employee_email.clone(),
            cfg.agy_bin.clone(),
        );
        let pty_mgr = PtyManager::new(
            cfg.agy_bin.clone(),
            cfg.workspace_dir.clone(),
            cfg.use_tmux,
            cfg.pty_command_override.clone(),
        );
        let job_runner = JobRunner::new(cfg.clone(), hook_state);

        let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
        let (connected_tx, connected_rx) = watch::channel(false);

        let main_task = tokio::spawn(async move {
            let mut backoff = Duration::from_millis(250);
            loop {
                if *shutdown_rx.borrow() {
                    break;
                }
                let res = run_single_connection(
                    &cfg,
                    &tunnel_tx_slot,
                    &approvals,
                    &login_mgr,
                    &pty_mgr,
                    &job_runner,
                    &connected_tx,
                    &mut shutdown_rx,
                )
                .await;
                let _ = connected_tx.send(false);
                *tunnel_tx_slot.write().await = None;
                match res {
                    Ok(true) => break, // clean shutdown
                    Ok(false) => {
                        warn!(worker_id = %cfg.worker_id, "tunnel stream closed; reconnecting");
                        backoff = Duration::from_millis(250);
                    }
                    Err(e) => {
                        warn!(worker_id = %cfg.worker_id, error = %e, "tunnel connect error; backing off");
                        backoff = (backoff * 2).min(Duration::from_secs(10));
                    }
                }

                tokio::select! {
                    _ = shutdown_rx.changed() => break,
                    _ = tokio::time::sleep(backoff) => {}
                }
            }
            login_mgr.abort_active_login();
            pty_mgr.close_all();
            job_runner.cancel_all().await;
        });

        Ok(ProxyHandle {
            shutdown_tx: Some(shutdown_tx),
            hook_shutdown_tx: Some(hook_shutdown_tx),
            connected_rx,
            main_task,
            hook_task,
        })
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_single_connection(
    cfg: &WorkerConfig,
    tunnel_tx_slot: &Arc<RwLock<Option<mpsc::Sender<WorkerFrame>>>>,
    approvals: &ApprovalBroker,
    login_mgr: &LoginManager,
    pty_mgr: &PtyManager,
    job_runner: &JobRunner,
    connected_tx: &watch::Sender<bool>,
    shutdown_rx: &mut watch::Receiver<bool>,
) -> anyhow::Result<bool> {
    let mut client = tokio::select! {
        _ = shutdown_rx.changed() => return Ok(true),
        conn = connect_controller(&cfg.controller_addr) => conn?,
    };
    let (tx, rx) = mpsc::channel::<WorkerFrame>(256);
    let (stop_stream_tx, stop_stream_rx) = oneshot::channel::<()>();

    let (initial_auth, initial_email) = login_mgr.check_auth_info();
    let version = login_mgr.agy_version();
    tx.send(WorkerFrame {
        payload: Some(worker_frame::Payload::Register(WorkerRegister {
            worker_id: cfg.worker_id.clone(),
            employee_email: cfg.employee_email.clone(),
            max_concurrency: cfg.max_concurrency,
            agy_version: version,
            auth_status: initial_auth,
            signed_in_email: initial_email.unwrap_or_default(),
        })),
    })
    .await?;

    let mut req = Request::new(async_stream::stream! {
        let mut rx = rx;
        let mut stop = stop_stream_rx;
        loop {
            tokio::select! {
                _ = &mut stop => break,
                item = rx.recv() => match item {
                    Some(frame) => yield frame,
                    None => break,
                }
            }
        }
    });
    if let Some(tok) = &cfg.worker_token {
        req.metadata_mut()
            .insert("x-worker-token", MetadataValue::try_from(tok.as_str())?);
    }

    let mut cmd_stream = client.connect_worker(req).await?.into_inner();
    *tunnel_tx_slot.write().await = Some(tx.clone());
    let _ = connected_tx.send(true);
    info!(worker_id = %cfg.worker_id, controller = %cfg.controller_addr, "outbound gRPC tunnel established");

    let mut hb_interval = tokio::time::interval(cfg.heartbeat_interval);
    hb_interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

    loop {
        tokio::select! {
            _ = shutdown_rx.changed() => {
                let _ = stop_stream_tx.send(());
                return Ok(true);
            }
            _ = hb_interval.tick() => {
                let (auth_status, signed_in_email) = login_mgr.check_auth_info();
                let active_jobs = job_runner.active_count().await;
                let active_pty_sessions = pty_mgr.active_count();
                let hb = WorkerFrame {
                    payload: Some(worker_frame::Payload::Heartbeat(WorkerHeartbeat {
                        worker_id: cfg.worker_id.clone(),
                        auth_status,
                        active_jobs,
                        active_pty_sessions,
                        timestamp_ms: Utc::now().timestamp_millis(),
                        signed_in_email: signed_in_email.unwrap_or_default(),
                    })),
                };
                if tx.send(hb).await.is_err() {
                    return Ok(false);
                }
            }
            cmd_item = cmd_stream.next() => {
                match cmd_item {
                    Some(Ok(cmd)) => {
                        dispatch_controller_command(
                            cmd,
                            tx.clone(),
                            approvals.clone(),
                            login_mgr.clone(),
                            pty_mgr.clone(),
                            job_runner.clone(),
                        ).await;
                    }
                    Some(Err(e)) => {
                        return Err(anyhow::anyhow!("controller stream error: {e}"));
                    }
                    None => {
                        return Ok(false);
                    }
                }
            }
        }
    }
}

async fn dispatch_controller_command(
    cmd: fleet_proto::v1::ControllerCommand,
    tunnel_tx: mpsc::Sender<WorkerFrame>,
    approvals: ApprovalBroker,
    login_mgr: LoginManager,
    pty_mgr: PtyManager,
    job_runner: JobRunner,
) {
    let Some(payload) = cmd.payload else {
        return;
    };
    match payload {
        controller_command::Payload::DispatchJob(job_cmd) => {
            job_runner.spawn_job(job_cmd, tunnel_tx);
        }
        controller_command::Payload::CancelJob(job_ref) => {
            job_runner.cancel_job(&job_ref.job_id).await;
        }
        controller_command::Payload::ApprovalDecision(dec) => {
            approvals.resolve(dec).await;
        }
        controller_command::Payload::StartLogin(start) => {
            tokio::spawn(async move {
                match login_mgr
                    .start_login(start.login_session_id.clone(), start.timeout_seconds)
                    .await
                {
                    Ok(challenge) => {
                        let _ = tunnel_tx
                            .send(WorkerFrame {
                                payload: Some(worker_frame::Payload::LoginChallenge(challenge)),
                            })
                            .await;
                    }
                    Err(e) => {
                        warn!(error = %e, "start_login failed on worker");
                    }
                }
            });
        }
        controller_command::Payload::SubmitLoginCode(sub) => {
            tokio::spawn(async move {
                let res = login_mgr
                    .submit_login_code(sub.login_session_id, sub.authorization_code)
                    .await;
                let _ = tunnel_tx
                    .send(WorkerFrame {
                        payload: Some(worker_frame::Payload::LoginResult(res)),
                    })
                    .await;
            });
        }
        controller_command::Payload::Logout(logout) => {
            tokio::spawn(async move {
                let (success, message) = login_mgr.run_logout().await;
                let _ = tunnel_tx
                    .send(WorkerFrame {
                        payload: Some(worker_frame::Payload::LogoutResult(LogoutResult {
                            request_id: logout.request_id,
                            success,
                            message,
                        })),
                    })
                    .await;
            });
        }
        controller_command::Payload::PtyInput(frame) => {
            pty_mgr.handle_input_frame(frame, tunnel_tx);
        }
    }
}
