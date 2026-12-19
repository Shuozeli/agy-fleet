use std::path::PathBuf;
use std::time::Duration;

use agy_proxy::{ProxyAgent, WorkerConfig};
use clap::Parser;
use tracing::info;
use tracing_subscriber::EnvFilter;

#[derive(Parser, Debug)]
#[command(
    name = "agy-proxy",
    about = "Happy-style per-employee Antigravity CLI proxy daemon"
)]
struct Args {
    #[arg(long, env = "AGY_WORKER_ID")]
    worker_id: String,

    #[arg(long, env = "AGY_EMPLOYEE_EMAIL")]
    employee_email: String,

    #[arg(
        long,
        env = "AGY_CONTROLLER_ADDR",
        default_value = "http://fleet-controller:8443"
    )]
    controller_addr: String,

    #[arg(long, env = "AGY_WORKER_TOKEN")]
    worker_token: Option<String>,

    #[arg(long, env = "AGY_WORKSPACE_DIR", default_value = "/workspace")]
    workspace_dir: PathBuf,

    #[arg(long, env = "AGY_FLEET_SOCK", default_value = "/tmp/agy-proxy.sock")]
    hook_socket_path: PathBuf,

    #[arg(long, env = "AGY_BIN", default_value = "agy")]
    agy_bin: String,

    #[arg(long, env = "AGY_MAX_CONCURRENCY", default_value_t = 2)]
    max_concurrency: i32,

    #[arg(long, env = "AGY_HEARTBEAT_SECS", default_value_t = 30)]
    heartbeat_secs: u64,

    #[arg(long, env = "AGY_REQUIRE_PRE_TOOL_APPROVAL", default_value_t = false)]
    require_pre_tool_approval: bool,

    #[arg(long, env = "AGY_BLOCKED_TERMS", value_delimiter = ',')]
    blocked_terms: Vec<String>,

    #[arg(long, env = "AGY_USE_TMUX", default_value_t = true)]
    use_tmux: bool,
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .init();

    let args = Args::parse();
    let cfg = WorkerConfig {
        worker_id: args.worker_id.clone(),
        employee_email: args.employee_email.clone(),
        controller_addr: args.controller_addr.clone(),
        worker_token: args.worker_token,
        workspace_dir: args.workspace_dir,
        hook_socket_path: args.hook_socket_path,
        agy_bin: args.agy_bin,
        max_concurrency: args.max_concurrency,
        heartbeat_interval: Duration::from_secs(args.heartbeat_secs.max(5)),
        require_pre_tool_approval: args.require_pre_tool_approval,
        blocked_prompt_terms: args.blocked_terms,
        use_tmux: args.use_tmux,
        pty_command_override: None,
    };

    let handle = ProxyAgent::start(cfg).await?;
    info!(worker_id = %args.worker_id, employee = %args.employee_email, "agy-proxy running");

    tokio::signal::ctrl_c().await?;
    info!("shutting down agy-proxy...");
    handle.shutdown().await;
    Ok(())
}
