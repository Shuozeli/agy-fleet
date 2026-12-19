use std::collections::{HashMap, HashSet};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::time::Duration;

use agy_proxy::{ProxyAgent, ProxyHandle, WorkerConfig};
use axum::Router;
use fleet_controller::{web, ControllerConfig, FleetServer};
use fleet_core::auth::{AuthConfig, Role};
use fleet_core::config::PolicyConfig;
use fleet_proto::v1::audit_service_client::AuditServiceClient;
use fleet_proto::v1::auth_onboarding_service_client::AuthOnboardingServiceClient;
use fleet_proto::v1::image_gen_service_client::ImageGenServiceClient;
use fleet_proto::v1::terminal_service_client::TerminalServiceClient;
use fleet_proto::v1::worker_tunnel_service_client::WorkerTunnelServiceClient;
use fleet_proto::v1::{BatchRef, ProgressEvent};
use tempfile::TempDir;
use tokio_stream::StreamExt;
use tonic::metadata::MetadataValue;
use tonic::transport::Channel;
use tonic::Request;

pub const DEFAULT_DOMAIN: &str = "studio.example.com";
pub const DEFAULT_JWT_SECRET: &str = "e2e-suite-jwt-secret-key";
pub const DEFAULT_HMAC_SECRET: &str = "e2e-suite-hmac-secret-key";

/// Locates compiled sibling workspace binaries in `target/debug/<name>`.
pub fn workspace_bin(name: &str) -> PathBuf {
    let cur = std::env::current_exe().expect("current_exe");
    let target_dir = cur
        .parent()
        .and_then(|p| p.parent())
        .expect("target/debug dir");
    let path = target_dir.join(name);
    assert!(
        path.is_file(),
        "expected compiled workspace binary at '{}' (run `cargo build --workspace --bins`)",
        path.display()
    );
    path
}

pub fn hook_bin() -> PathBuf {
    workspace_bin("agy-audit-hook")
}

pub fn fleetctl_bin() -> PathBuf {
    workspace_bin("fleetctl")
}

pub fn auth_req<T>(jwt: &str, msg: T) -> Request<T> {
    let mut req = Request::new(msg);
    req.metadata_mut().insert(
        "authorization",
        MetadataValue::try_from(format!("Bearer {jwt}")).unwrap(),
    );
    req
}

pub fn dev_header_req<T>(email: &str, role: Option<&str>, msg: T) -> Request<T> {
    let mut req = Request::new(msg);
    req.metadata_mut()
        .insert("x-employee-email", MetadataValue::try_from(email).unwrap());
    if let Some(r) = role {
        req.metadata_mut()
            .insert("x-employee-role", MetadataValue::try_from(r).unwrap());
    }
    req
}

pub fn sample_png(width: u32, height: u32) -> Vec<u8> {
    let mut buf = Vec::with_capacity(33);
    buf.extend_from_slice(b"\x89PNG\r\n\x1a\n");
    buf.extend_from_slice(&13u32.to_be_bytes());
    buf.extend_from_slice(b"IHDR");
    buf.extend_from_slice(&width.to_be_bytes());
    buf.extend_from_slice(&height.to_be_bytes());
    buf.extend_from_slice(&[8, 6, 0, 0, 0]);
    buf.extend_from_slice(&[0xAA, 0x69, 0x71, 0xDE]);
    buf
}

pub fn sample_jpeg(width: u16, height: u16) -> Vec<u8> {
    let mut buf = vec![0xFF, 0xD8, 0xFF, 0xC0, 0x00, 0x0B, 0x08];
    buf.extend_from_slice(&height.to_be_bytes());
    buf.extend_from_slice(&width.to_be_bytes());
    buf.extend_from_slice(&[0x03, 0x01, 0x11, 0x00, 0xFF, 0xD9]);
    buf
}

pub fn sample_webp(width: u32, height: u32) -> Vec<u8> {
    let mut buf = vec![0u8; 30];
    buf[0..4].copy_from_slice(b"RIFF");
    buf[8..12].copy_from_slice(b"WEBP");
    buf[12..16].copy_from_slice(b"VP8X");
    let w = (width.saturating_sub(1)).to_le_bytes();
    let h = (height.saturating_sub(1)).to_le_bytes();
    buf[24..27].copy_from_slice(&w[0..3]);
    buf[27..30].copy_from_slice(&h[0..3]);
    buf
}

pub struct MockAgyPaths {
    pub bin_path: String,
    pub auth_state_file: PathBuf,
    pub active_dir: PathBuf,
    pub peak_file: PathBuf,
    pub meta_dir: PathBuf,
}

/// Generates a deterministic mock `agy` executable supporting:
/// - `login --status`, `login --no-browser` (with ANSI escape sequences), `logout`, `--version`
/// - `-p <prompt> --output-format stream-json [--conversation <cid>]`
/// - Directives embedded inside prompt text:
///   - `SLEEP_FOREVER` (sleeps 30s for cancel/timeout/crash tests)
///   - `SLEEP_SHORT` (sleeps 0.35s for bounded concurrency checks)
///   - `STREAM_ERROR` (emits JSON error event & exits 1)
///   - `EXIT_FAIL` (writes stderr & exits 3)
///   - `MULTI_IMAGE_3` (writes 3 PNGs and reports all 3 to `PostToolUse`)
///   - `NO_HOOK_FALLBACK` (writes PNG & emits `tool_result` without invoking `post_tool` hook)
pub fn create_mock_agy(dir: &Path, name: &str, pre_logged_in: bool) -> MockAgyPaths {
    let hook = hook_bin();
    let script = dir.join(format!("mock-agy-{name}.sh"));
    let auth_state = dir.join(format!("auth-state-{name}"));
    let active_dir = dir.join(format!("active-{name}"));
    let peak_file = dir.join(format!("peak-{name}.txt"));
    let meta_dir = dir.join(format!("meta-{name}"));

    std::fs::create_dir_all(&active_dir).unwrap();
    std::fs::create_dir_all(&meta_dir).unwrap();
    if pre_logged_in {
        std::fs::write(&auth_state, "ready\n").unwrap();
    }

    let body = format!(
        r#"#!/bin/sh
set -u
STATE="{state}"
HOOK_BIN="{hook}"
ACTIVE_DIR="{active}"
PEAK_FILE="{peak}"
META_DIR="{meta}"

if [ "${{1:-}}" = "--version" ]; then
  echo "agy 2.0.0-e2e"
  exit 0
fi

if [ "${{1:-}}" = "login" ] && [ "${{2:-}}" = "--status" ]; then
  if [ -f "$STATE" ]; then echo "Signed in as {name}.google@studio.example.com (Google OAuth)."; exit 0; else exit 1; fi
fi

if [ "${{1:-}}" = "login" ] && [ "${{2:-}}" = "--no-browser" ]; then
  printf '\033[32mOpen URL:\033[0m https://accounts.google.com/o/oauth2/v2/auth?client_id=e2e&worker={name}\n'
  printf 'Paste authorization code: '
  read CODE
  case "$CODE" in
    VALID-WORKSPACE-CODE|SENTINEL-OAUTH-*)
      echo "authenticated" > "$STATE"
      echo "Signed in!"
      exit 0
      ;;
    *)
      echo "Invalid authorization code" >&2
      exit 1
      ;;
  esac
fi

if [ "${{1:-}}" = "logout" ]; then
  rm -f "$STATE"
  exit 0
fi

if [ "${{1:-}}" = "-p" ]; then
  PROMPT="${{2:-}}"
  PASSED_CONV=""
  shift 2
  while [ "$#" -gt 0 ]; do
    if [ "$1" = "--conversation" ] && [ "$#" -ge 2 ]; then
      PASSED_CONV="$2"
      shift 2
    else
      shift
    fi
  done

  JID="${{AGY_FLEET_JOB_ID:-local-$$}}"
  CONV_ID="${{PASSED_CONV:-conv-{name}-$JID}}"
  printf 'conv=%s\nrefs=%s\nref_paths=%s\nref_shas=%s\nprompt=%s\n' "$PASSED_CONV" "${{AGY_FLEET_REFERENCE_IDS:-}}" "${{AGY_FLEET_REFERENCE_PATHS:-}}" "${{AGY_FLEET_REFERENCE_SHA256:-}}" "$PROMPT" > "$META_DIR/$JID.txt"
  if [ -n "${{AGY_FLEET_REFERENCE_PATHS:-}}" ]; then
    printf '%s\n' "$AGY_FLEET_REFERENCE_PATHS" | while IFS= read -r rp; do
      if [ -f "$rp" ]; then
        sz=$(wc -c < "$rp" | tr -d ' ')
        printf 'ref_exists=yes:%s:%s\n' "$sz" "$rp" >> "$META_DIR/$JID.txt"
      else
        printf 'ref_exists=no:%s\n' "$rp" >> "$META_DIR/$JID.txt"
      fi
    done
  fi

  # Track active concurrency & peak
  MARKER="$ACTIVE_DIR/$JID"
  touch "$MARKER"
  CUR=$(ls -1 "$ACTIVE_DIR" 2>/dev/null | wc -l | tr -d ' ')
  PREV=$(cat "$PEAK_FILE" 2>/dev/null || echo 0)
  if [ "$CUR" -gt "$PREV" ] 2>/dev/null; then
    echo "$CUR" > "$PEAK_FILE"
  fi
  cleanup() {{ rm -f "$MARKER"; }}
  trap cleanup EXIT INT TERM

  echo "{{\"type\":\"init\",\"conversation_id\":\"$CONV_ID\"}}"
  echo "{{\"type\":\"thinking\",\"text\":\"planning $PROMPT\"}}"

  case "$PROMPT" in
    *SLEEP_FOREVER*)
      sleep 30
      exit 0
      ;;
    *SLEEP_SHORT*)
      sleep 0.35
      ;;
    *STREAM_ERROR*)
      echo "{{\"type\":\"error\",\"error\":\"simulated agy stream failure\"}}"
      exit 1
      ;;
    *EXIT_FAIL*)
      echo "simulated fatal agy crash" >&2
      exit 3
      ;;
    *TEXT_ONLY_NO_IMAGE*)
      echo "{{\"type\":\"result\",\"conversation_id\":\"$CONV_ID\",\"result\":\"OK. No image was requested.\"}}"
      exit 0
      ;;
  esac

  printf '{{"conversation_id":"%s","prompt":"%s"}}' "$CONV_ID" "$PROMPT" | "$HOOK_BIN" --event prompt >/dev/null
  echo "{{\"type\":\"tool_call\",\"tool_name\":\"invoke_subagent\",\"args\":{{\"TypeName\":\"image-generator\",\"Prompt\":\"$PROMPT\"}}}}"

  PRE_OUT=$(printf '{{"conversation_id":"%s","tool_name":"invoke_subagent","args":{{"TypeName":"image-generator","Prompt":"%s"}}}}' "$CONV_ID" "$PROMPT" | "$HOOK_BIN" --event pre_tool --fail-closed)
  case "$PRE_OUT" in
    *'"decision":"deny"'*)
      echo "{{\"type\":\"error\",\"error\":\"PreToolUse denied: $PRE_OUT\"}}"
      exit 2
      ;;
  esac

  # Simulated image-generation quota exhaustion: only the named worker fails;
  # other workers treat the same prompt as a normal generation request.
  case "$PROMPT" in
    *QUOTA_ALICE*)
      if [ "{name}" = "alice" ]; then
        printf '{{"conversation_id":"%s","tool_name":"generate_image","stepIdx":1,"error":"image generation quota exceeded, try again later: transport error (ResourceExhausted, HTTP 429): You have exhausted your capacity on this model. Your quota will reset after 42m10s.","result":"","toolCall":{{"name":"generate_image","args":{{"ImageName":"quota_sim","Prompt":"quota simulation"}}}}}}' "$CONV_ID" | "$HOOK_BIN" --event post_tool --fail-closed >/dev/null
        echo '{{"type":"thinking","text":"Unable to generate image because the image generation quota was exhausted."}}'
        echo "{{\"type\":\"result\",\"conversation_id\":\"$CONV_ID\",\"result\":\"No image was produced because quota was exhausted.\"}}"
        exit 0
      fi
      ;;
  esac

  OUT_DIR="${{AGY_FLEET_OUTPUT_DIR:-.}}"
  mkdir -p "$OUT_DIR"

  write_png() {{
    printf '\211PNG\r\n\032\n\000\000\000\rIHDR\000\000\000@\000\000\000 \010\006\000\000\000\252\151\161\336%s' "$2" > "$1"
  }}

  case "$PROMPT" in
    *MULTI_IMAGE_3*)
      F1="$OUT_DIR/sprite_1.png"
      F2="$OUT_DIR/sprite_2.png"
      F3="$OUT_DIR/sprite_3.png"
      write_png "$F1" "one-$JID"
      write_png "$F2" "two-$JID"
      write_png "$F3" "three-$JID"
      printf '{{"conversation_id":"%s","tool_name":"invoke_subagent","args":{{"Prompt":"%s"}},"result":"Saved %s %s %s"}}' "$CONV_ID" "$PROMPT" "$F1" "$F2" "$F3" | "$HOOK_BIN" --event post_tool --fail-closed >/dev/null
      echo "{{\"type\":\"tool_result\",\"tool_name\":\"invoke_subagent\",\"result\":\"Saved $F1 $F2 $F3\"}}"
      ;;
    *NO_HOOK_FALLBACK*)
      F1="$OUT_DIR/fallback.png"
      write_png "$F1" "fb-$JID"
      echo "{{\"type\":\"tool_result\",\"tool_name\":\"invoke_subagent\",\"result\":\"Saved fallback image $F1\"}}"
      ;;
    *)
      F1="$OUT_DIR/generated.png"
      write_png "$F1" "single-$JID-$PROMPT"
      printf '{{"conversation_id":"%s","tool_name":"invoke_subagent","args":{{"Prompt":"%s"}},"result":"Saved generated image %s"}}' "$CONV_ID" "$PROMPT" "$F1" | "$HOOK_BIN" --event post_tool --fail-closed >/dev/null
      echo "{{\"type\":\"tool_result\",\"tool_name\":\"invoke_subagent\",\"result\":\"Saved generated image $F1\"}}"
      ;;
  esac

  printf '{{"conversation_id":"%s"}}' "$CONV_ID" | "$HOOK_BIN" --event stop >/dev/null
  echo "{{\"type\":\"result\",\"conversation_id\":\"$CONV_ID\",\"result\":\"Completed $PROMPT\"}}"
  exit 0
fi

exit 0
"#,
        state = auth_state.display(),
        hook = hook.display(),
        active = active_dir.display(),
        peak = peak_file.display(),
        meta = meta_dir.display(),
        name = name,
    );

    std::fs::write(&script, body).unwrap();
    std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();

    MockAgyPaths {
        bin_path: script.to_string_lossy().into_owned(),
        auth_state_file: auth_state,
        active_dir,
        peak_file,
        meta_dir,
    }
}

pub struct WorkerSpawnOpts {
    pub pre_logged_in: bool,
    pub max_concurrency: i32,
    pub require_pre_tool_approval: bool,
    pub blocked_prompt_terms: Vec<String>,
    pub heartbeat_interval: Duration,
    pub pty_command_override: Option<Vec<String>>,
}

impl Default for WorkerSpawnOpts {
    fn default() -> Self {
        Self {
            pre_logged_in: true,
            max_concurrency: 2,
            require_pre_tool_approval: false,
            blocked_prompt_terms: Vec::new(),
            heartbeat_interval: Duration::from_secs(60),
            pty_command_override: Some(vec!["/bin/sh".into()]),
        }
    }
}

pub struct SpawnedWorker {
    pub worker_id: String,
    pub employee_email: String,
    pub sock_path: PathBuf,
    pub workspace_dir: PathBuf,
    pub mock: MockAgyPaths,
    pub handle: ProxyHandle,
}

pub struct TestCluster {
    pub tmp: TempDir,
    pub server: FleetServer,
    pub grpc_url: String,
    pub http_url: String,
}

impl TestCluster {
    pub fn default_config(tmp: &TempDir) -> ControllerConfig {
        let mut worker_tokens = HashMap::new();
        for name in ["alice", "bob", "carol", "dave"] {
            worker_tokens.insert(format!("agy-worker-{name}"), format!("tok-{name}"));
        }
        let mut reviewers = HashSet::new();
        reviewers.insert(format!("lead@{DEFAULT_DOMAIN}"));
        let mut admins = HashSet::new();
        admins.insert(format!("admin@{DEFAULT_DOMAIN}"));

        ControllerConfig {
            grpc_listen: "127.0.0.1:0".parse().unwrap(),
            http_listen: "127.0.0.1:0".parse().unwrap(),
            public_http_base_url: None,
            data_dir: tmp.path().join("controller_data"),
            hmac_secret: DEFAULT_HMAC_SECRET.into(),
            max_asset_bytes: None,
            auth: AuthConfig {
                jwt_secret: Some(DEFAULT_JWT_SECRET.into()),
                allowed_domain: Some(DEFAULT_DOMAIN.into()),
                allow_dev_headers: false,
                reviewer_emails: reviewers,
                admin_emails: admins,
                worker_tokens,
                ..Default::default()
            },
            policy: PolicyConfig {
                max_prompts_per_batch: 8,
                max_parallel_per_worker: 4,
                default_job_timeout_seconds: 25,
                require_pre_tool_approval: false,
                blocked_prompt_terms: vec!["forbidden-ip".into()],
            },
            employees: None,
        }
    }

    pub async fn start_default() -> Self {
        let tmp = TempDir::new().unwrap();
        let cfg = Self::default_config(&tmp);
        Self::start_with(tmp, cfg).await
    }

    pub async fn start_with(tmp: TempDir, cfg: ControllerConfig) -> Self {
        let server = FleetServer::start(cfg).await.expect("controller start");
        let grpc_url = format!("http://{}", server.grpc_addr);
        let http_url = format!("http://{}", server.http_addr);
        Self {
            tmp,
            server,
            grpc_url,
            http_url,
        }
    }

    pub fn jwt(&self, email: &str, role: Role) -> String {
        self.server
            .hub
            .auth()
            .issue_hs256_token(email, role, 3600)
            .expect("issue jwt")
    }

    pub fn alice_jwt(&self) -> String {
        self.jwt(&format!("alice@{DEFAULT_DOMAIN}"), Role::Employee)
    }

    pub fn bob_jwt(&self) -> String {
        self.jwt(&format!("bob@{DEFAULT_DOMAIN}"), Role::Employee)
    }

    pub fn lead_jwt(&self) -> String {
        self.jwt(&format!("lead@{DEFAULT_DOMAIN}"), Role::Reviewer)
    }

    pub fn admin_jwt(&self) -> String {
        self.jwt(&format!("admin@{DEFAULT_DOMAIN}"), Role::Admin)
    }

    pub async fn spawn_worker(
        &self,
        slug: &str,
        token: Option<&str>,
        opts: WorkerSpawnOpts,
    ) -> SpawnedWorker {
        let worker_id = format!("agy-worker-{slug}");
        let employee_email = format!("{slug}@{DEFAULT_DOMAIN}");
        let mock = create_mock_agy(self.tmp.path(), slug, opts.pre_logged_in);
        let sock_path = self.tmp.path().join(format!("{slug}.sock"));
        let workspace_dir = self.tmp.path().join(format!("work_{slug}"));

        let mut handle = ProxyAgent::start(WorkerConfig {
            worker_id: worker_id.clone(),
            employee_email: employee_email.clone(),
            controller_addr: self.grpc_url.clone(),
            worker_token: token.map(|s| s.to_string()),
            workspace_dir: workspace_dir.clone(),
            hook_socket_path: sock_path.clone(),
            agy_bin: mock.bin_path.clone(),
            max_concurrency: opts.max_concurrency,
            heartbeat_interval: opts.heartbeat_interval,
            require_pre_tool_approval: opts.require_pre_tool_approval,
            blocked_prompt_terms: opts.blocked_prompt_terms,
            use_tmux: false,
            pty_command_override: opts.pty_command_override,
        })
        .await
        .expect("proxy start");

        handle
            .wait_connected(Duration::from_secs(5))
            .await
            .expect("worker connected");

        SpawnedWorker {
            worker_id,
            employee_email,
            sock_path,
            workspace_dir,
            mock,
            handle,
        }
    }

    pub async fn image_client(&self) -> ImageGenServiceClient<Channel> {
        ImageGenServiceClient::connect(self.grpc_url.clone())
            .await
            .unwrap()
    }

    pub async fn audit_client(&self) -> AuditServiceClient<Channel> {
        AuditServiceClient::connect(self.grpc_url.clone())
            .await
            .unwrap()
    }

    pub async fn auth_client(&self) -> AuthOnboardingServiceClient<Channel> {
        AuthOnboardingServiceClient::connect(self.grpc_url.clone())
            .await
            .unwrap()
    }

    pub async fn terminal_client(&self) -> TerminalServiceClient<Channel> {
        TerminalServiceClient::connect(self.grpc_url.clone())
            .await
            .unwrap()
    }

    pub async fn tunnel_client(&self) -> WorkerTunnelServiceClient<Channel> {
        WorkerTunnelServiceClient::connect(self.grpc_url.clone())
            .await
            .unwrap()
    }

    pub fn http_router(&self) -> Router {
        web::build_router(self.server.hub.clone())
    }

    pub async fn collect_batch_events(
        &self,
        jwt: &str,
        batch_id: &str,
        timeout: Duration,
    ) -> Vec<ProgressEvent> {
        let mut client = self.image_client().await;
        let mut stream = client
            .watch_batch_progress(auth_req(
                jwt,
                BatchRef {
                    batch_id: batch_id.to_string(),
                },
            ))
            .await
            .unwrap()
            .into_inner();

        let mut events = Vec::new();
        let res = tokio::time::timeout(timeout, async {
            while let Some(item) = stream.next().await {
                events.push(item.unwrap());
            }
        })
        .await;
        assert!(
            res.is_ok(),
            "timed out collecting events for batch {batch_id}; got {events:?}"
        );
        events
    }

    pub async fn shutdown(self) {
        self.server.shutdown().await;
    }
}
