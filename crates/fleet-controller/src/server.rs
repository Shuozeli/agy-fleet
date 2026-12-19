use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;

use tokio::net::TcpListener;
use tokio::sync::oneshot;
use tokio_stream::wrappers::TcpListenerStream;
use tonic::transport::Server;
use tracing::info;

use fleet_core::auth::{AuthConfig, AuthProvider};
use fleet_core::config::{EmployeesConfig, PolicyConfig};
use fleet_core::store::FleetStore;
use fleet_core::vault::LocalVault;
use fleet_proto::v1::audit_service_server::AuditServiceServer;
use fleet_proto::v1::auth_onboarding_service_server::AuthOnboardingServiceServer;
use fleet_proto::v1::image_gen_service_server::ImageGenServiceServer;
use fleet_proto::v1::pool_service_server::PoolServiceServer;
use fleet_proto::v1::terminal_service_server::TerminalServiceServer;
use fleet_proto::v1::worker_tunnel_service_server::WorkerTunnelServiceServer;

use crate::grpc::FleetGrpcService;
use crate::hub::FleetHub;
use crate::web;

#[derive(Debug, Clone)]
pub struct ControllerConfig {
    pub grpc_listen: SocketAddr,
    pub http_listen: SocketAddr,
    pub public_http_base_url: Option<String>,
    pub data_dir: PathBuf,
    pub hmac_secret: String,
    pub max_asset_bytes: Option<usize>,
    pub auth: AuthConfig,
    pub policy: PolicyConfig,
    pub employees: Option<EmployeesConfig>,
}

pub struct FleetServer {
    pub grpc_addr: SocketAddr,
    pub http_addr: SocketAddr,
    pub hub: Arc<FleetHub>,
    grpc_shutdown: Option<oneshot::Sender<()>>,
    http_shutdown: Option<oneshot::Sender<()>>,
    grpc_task: tokio::task::JoinHandle<()>,
    http_task: tokio::task::JoinHandle<()>,
}

impl FleetServer {
    pub async fn start(mut cfg: ControllerConfig) -> anyhow::Result<Self> {
        std::fs::create_dir_all(&cfg.data_dir)?;
        let db_path = cfg.data_dir.join("fleet.db");
        let store = FleetStore::open(&db_path)?;
        if let Ok(recovered) = store.fail_orphaned_jobs("interrupted by controller restart") {
            if recovered > 0 {
                info!(
                    recovered,
                    "marked orphaned in-flight jobs as FAILED on startup"
                );
            }
        }
        let mut vault = LocalVault::open(&cfg.data_dir, cfg.hmac_secret.as_bytes().to_vec())?;
        if let Some(max_bytes) = cfg.max_asset_bytes {
            vault = vault.with_max_bytes(max_bytes);
        }

        // Seed declarative employee roster into SQLite and AuthConfig if provided.
        if let Some(emp_cfg) = cfg.employees.take() {
            if cfg.auth.allowed_domain.is_none() {
                cfg.auth.allowed_domain = emp_cfg.workspace_domain.clone();
            }
            for e in emp_cfg.employees {
                let email = e.employee_email.trim().to_lowercase();
                match e.role.trim().to_ascii_lowercase().as_str() {
                    "admin" => {
                        cfg.auth.admin_emails.insert(email.clone());
                    }
                    "reviewer" => {
                        cfg.auth.reviewer_emails.insert(email.clone());
                    }
                    _ => {}
                }
                if let Some(tok) = e.worker_token {
                    cfg.auth.worker_tokens.insert(e.worker_id.clone(), tok);
                }
                store.upsert_worker(
                    &e.worker_id,
                    &email,
                    e.max_concurrency,
                    "LOGGED_OUT",
                    "OFFLINE",
                    None,
                )?;
            }
        }

        let grpc_listener = TcpListener::bind(cfg.grpc_listen).await?;
        let grpc_addr = grpc_listener.local_addr()?;

        let http_listener = TcpListener::bind(cfg.http_listen).await?;
        let http_addr = http_listener.local_addr()?;

        let public_http_base_url = cfg
            .public_http_base_url
            .unwrap_or_else(|| format!("http://{http_addr}"));

        let hub = FleetHub::new(
            store,
            vault,
            AuthProvider::new(cfg.auth),
            cfg.policy,
            public_http_base_url,
        );

        let grpc_svc = FleetGrpcService::new(Arc::clone(&hub));
        let (grpc_tx, grpc_rx) = oneshot::channel::<()>();
        let grpc_incoming = TcpListenerStream::new(grpc_listener);

        let grpc_task = tokio::spawn(async move {
            // Worker commands may carry inline reference images for img2img.
            let tunnel_svc = WorkerTunnelServiceServer::new(grpc_svc.clone())
                .max_decoding_message_size(64 * 1024 * 1024)
                .max_encoding_message_size(64 * 1024 * 1024);
            let res = Server::builder()
                .add_service(ImageGenServiceServer::new(grpc_svc.clone()))
                .add_service(AuditServiceServer::new(grpc_svc.clone()))
                .add_service(AuthOnboardingServiceServer::new(grpc_svc.clone()))
                .add_service(TerminalServiceServer::new(grpc_svc.clone()))
                .add_service(PoolServiceServer::new(grpc_svc.clone()))
                .add_service(tunnel_svc)
                .serve_with_incoming_shutdown(grpc_incoming, async {
                    let _ = grpc_rx.await;
                })
                .await;
            if let Err(e) = res {
                tracing::error!(error = %e, "gRPC server exited with error");
            }
        });

        let router = web::build_router(Arc::clone(&hub));
        let (http_tx, http_rx) = oneshot::channel::<()>();
        let http_task = tokio::spawn(async move {
            let res = axum::serve(http_listener, router)
                .with_graceful_shutdown(async {
                    let _ = http_rx.await;
                })
                .await;
            if let Err(e) = res {
                tracing::error!(error = %e, "HTTP server exited with error");
            }
        });

        info!(%grpc_addr, %http_addr, data_dir = %cfg.data_dir.display(), "fleet-controller started");

        Ok(Self {
            grpc_addr,
            http_addr,
            hub,
            grpc_shutdown: Some(grpc_tx),
            http_shutdown: Some(http_tx),
            grpc_task,
            http_task,
        })
    }

    pub async fn shutdown(mut self) {
        self.hub.close_all_streams().await;
        if let Some(tx) = self.grpc_shutdown.take() {
            let _ = tx.send(());
        }
        if let Some(tx) = self.http_shutdown.take() {
            let _ = tx.send(());
        }
        let _ = self.grpc_task.await;
        let _ = self.http_task.await;
    }
}
