use std::path::PathBuf;
use std::time::Duration;

#[derive(Debug, Clone)]
pub struct WorkerConfig {
    pub worker_id: String,
    pub employee_email: String,
    pub controller_addr: String,
    pub worker_token: Option<String>,
    pub workspace_dir: PathBuf,
    pub hook_socket_path: PathBuf,
    pub agy_bin: String,
    pub max_concurrency: i32,
    pub heartbeat_interval: Duration,
    pub require_pre_tool_approval: bool,
    pub blocked_prompt_terms: Vec<String>,
    pub use_tmux: bool,
    /// Optional command override for interactive PTY sessions (used by integration tests).
    pub pty_command_override: Option<Vec<String>>,
}

impl WorkerConfig {
    pub fn default_for_dev(
        worker_id: impl Into<String>,
        employee_email: impl Into<String>,
    ) -> Self {
        Self {
            worker_id: worker_id.into(),
            employee_email: employee_email.into(),
            controller_addr: "http://127.0.0.1:8443".to_string(),
            worker_token: None,
            workspace_dir: PathBuf::from("/workspace"),
            hook_socket_path: PathBuf::from("/tmp/agy-proxy.sock"),
            agy_bin: "agy".to_string(),
            max_concurrency: 2,
            heartbeat_interval: Duration::from_secs(30),
            require_pre_tool_approval: false,
            blocked_prompt_terms: Vec::new(),
            use_tmux: true,
            pty_command_override: None,
        }
    }
}
