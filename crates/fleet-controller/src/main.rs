use std::net::SocketAddr;
use std::path::PathBuf;

use clap::Parser;
use fleet_controller::{ControllerConfig, FleetServer};
use fleet_core::auth::AuthConfig;
use fleet_core::config::{EmployeesConfig, PolicyConfig};
use tracing::info;
use tracing_subscriber::EnvFilter;

#[derive(Parser, Debug)]
#[command(
    name = "fleet-controller",
    about = "Central Happy-style agy fleet proxy & audit vault"
)]
struct Args {
    #[arg(long, env = "FLEET_GRPC_LISTEN", default_value = "0.0.0.0:8443")]
    grpc_listen: SocketAddr,

    #[arg(long, env = "FLEET_HTTP_LISTEN", default_value = "0.0.0.0:8080")]
    http_listen: SocketAddr,

    #[arg(long, env = "FLEET_PUBLIC_HTTP_URL")]
    public_http_url: Option<String>,

    #[arg(long, env = "FLEET_DATA_DIR", default_value = "/data")]
    data_dir: PathBuf,

    #[arg(long, env = "FLEET_HMAC_SECRET")]
    hmac_secret: String,

    #[arg(long, env = "FLEET_JWT_SECRET")]
    jwt_secret: Option<String>,

    #[arg(long, env = "FLEET_OIDC_RSA_PUBKEY_FILE")]
    oidc_rsa_pubkey_file: Option<PathBuf>,

    #[arg(long, env = "FLEET_WORKSPACE_DOMAIN")]
    workspace_domain: Option<String>,

    #[arg(long, env = "FLEET_ALLOW_DEV_HEADERS", default_value_t = false)]
    allow_dev_headers: bool,

    #[arg(long, env = "FLEET_ALLOW_INSECURE_WORKERS", default_value_t = false)]
    allow_insecure_workers: bool,

    #[arg(long, env = "FLEET_EMPLOYEES_FILE")]
    employees_file: Option<PathBuf>,
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .init();

    let args = Args::parse();

    let oidc_rsa_public_key_pem = match args.oidc_rsa_pubkey_file {
        Some(p) => Some(std::fs::read_to_string(p)?),
        None => None,
    };

    let employees = match args.employees_file {
        Some(p) if p.exists() => Some(EmployeesConfig::from_file(&p)?),
        _ => None,
    };

    let policy = employees
        .as_ref()
        .map(|e| e.policy.clone())
        .unwrap_or_else(PolicyConfig::default);

    let cfg = ControllerConfig {
        grpc_listen: args.grpc_listen,
        http_listen: args.http_listen,
        public_http_base_url: args.public_http_url,
        data_dir: args.data_dir,
        hmac_secret: args.hmac_secret,
        max_asset_bytes: None,
        auth: AuthConfig {
            jwt_secret: args.jwt_secret,
            oidc_rsa_public_key_pem,
            allowed_domain: args.workspace_domain,
            allow_dev_headers: args.allow_dev_headers,
            allow_insecure_worker_registration: args.allow_insecure_workers,
            ..Default::default()
        },
        policy,
        employees,
    };

    let server = FleetServer::start(cfg).await?;
    info!(grpc = %server.grpc_addr, http = %server.http_addr, "ready; press Ctrl+C to shut down");

    tokio::signal::ctrl_c().await?;
    info!("shutting down fleet-controller...");
    server.shutdown().await;
    Ok(())
}
