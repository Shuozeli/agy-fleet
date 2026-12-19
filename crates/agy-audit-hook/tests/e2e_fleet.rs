use std::collections::{HashMap, HashSet};
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::time::Duration;

use agy_proxy::{ProxyAgent, WorkerConfig};
use axum::body::Body;
use fleet_controller::{web, ControllerConfig, FleetServer};
use fleet_core::auth::{AuthConfig, Role};
use fleet_core::config::PolicyConfig;
use fleet_proto::v1::audit_service_client::AuditServiceClient;
use fleet_proto::v1::auth_onboarding_service_client::AuthOnboardingServiceClient;
use fleet_proto::v1::image_gen_service_client::ImageGenServiceClient;
use fleet_proto::v1::terminal_service_client::TerminalServiceClient;
use fleet_proto::v1::{
    pty_frame, ApprovalDecision, AssetRef, AuditQuery, BatchRef, Empty, ImageBatchRequest,
    ImagePromptSpec, JobRef, LoginCodeSubmission, PtyFrame, PtyInit, ReviewAssetRequest,
    WindowSize,
};
use http::StatusCode;
use http_body_util::BodyExt;
use tempfile::TempDir;
use tokio::sync::mpsc;
use tokio_stream::wrappers::ReceiverStream;
use tokio_stream::StreamExt;
use tonic::metadata::MetadataValue;
use tonic::Request;
use tower::ServiceExt;

fn auth_req<T>(jwt: &str, msg: T) -> Request<T> {
    let mut req = Request::new(msg);
    req.metadata_mut().insert(
        "authorization",
        MetadataValue::try_from(format!("Bearer {jwt}")).unwrap(),
    );
    req
}

/// Builds a realistic mock `agy` shell script that supports:
/// - `login --status`, `login --no-browser`, `logout`, `--version`
/// - `-p <prompt> --output-format stream-json`: invokes the REAL `agy-audit-hook` binary
///   for `prompt`, `pre_tool` (blocking on Happy-style approval!), `post_tool` (writing a real
///   64x32 PNG and triggering Unix-socket upload to `fleet-controller`), and `stop`.
fn create_mock_agy_binary(dir: &Path, hook_bin: &str, name: &str) -> String {
    let script = dir.join(format!("mock-agy-{name}.sh"));
    let auth_state = dir.join(format!("auth-state-{name}"));
    let body = format!(
        r#"#!/bin/sh
set -u
STATE="{state}"
HOOK_BIN="{hook_bin}"

if [ "${{1:-}}" = "--version" ]; then
  echo "agy 2.0.0-test"
  exit 0
fi

if [ "${{1:-}}" = "login" ] && [ "${{2:-}}" = "--status" ]; then
  if [ -f "$STATE" ]; then exit 0; else exit 1; fi
fi

if [ "${{1:-}}" = "login" ] && [ "${{2:-}}" = "--no-browser" ]; then
  echo "Open this link to sign in: https://accounts.google.com/o/oauth2/v2/auth?client_id=test&worker={name}"
  printf "Paste authorization code: "
  read CODE
  if [ "$CODE" = "VALID-WORKSPACE-CODE" ]; then
    echo "authenticated" > "$STATE"
    echo "Login succeeded"
    exit 0
  else
    echo "Invalid authorization code" >&2
    exit 1
  fi
fi

if [ "${{1:-}}" = "logout" ]; then
  rm -f "$STATE"
  exit 0
fi

# Print mode: agy -p <prompt> --output-format stream-json ...
if [ "${{1:-}}" = "-p" ]; then
  PROMPT="${{2:-}}"
  CONV_ID="conv-{name}-${{AGY_FLEET_JOB_ID:-local}}"
  echo "{{\"type\":\"init\",\"conversation_id\":\"$CONV_ID\"}}"

  # Support cancel test via "SLEEP_FOREVER" prompt marker
  case "$PROMPT" in
    *SLEEP_FOREVER*)
      echo "{{\"type\":\"thinking\",\"text\":\"waiting before cancel\"}}"
      sleep 30
      exit 0
      ;;
  esac

  # 1. UserPromptSubmit hook
  printf '{{"conversation_id":"%s","prompt":"%s"}}' "$CONV_ID" "$PROMPT" | "$HOOK_BIN" --event prompt >/dev/null

  # 2. PreToolUse hook (blocks for Happy-style approval when enabled)
  echo "{{\"type\":\"tool_call\",\"tool_name\":\"invoke_subagent\",\"args\":{{\"TypeName\":\"image-generator\",\"Prompt\":\"$PROMPT\"}}}}"
  PRE_OUT=$(printf '{{"conversation_id":"%s","tool_name":"invoke_subagent","args":{{"TypeName":"image-generator","Prompt":"%s"}}}}' "$CONV_ID" "$PROMPT" | "$HOOK_BIN" --event pre_tool --fail-closed)
  case "$PRE_OUT" in
    *'"decision":"deny"'*)
      echo "{{\"type\":\"error\",\"error\":\"PreToolUse denied: $PRE_OUT\"}}"
      exit 2
      ;;
  esac

  # 3. Generate a valid 64x32 PNG binary into AGY_FLEET_OUTPUT_DIR
  OUT_FILE="${{AGY_FLEET_OUTPUT_DIR}}/generated.png"
  # Base64 of valid 64x32 PNG header + minimal IHDR chunk
  printf '\211PNG\r\n\032\n\000\000\000\rIHDR\000\000\000@\000\000\000 \010\006\000\000\000\252\151\161\336' > "$OUT_FILE"

  # 4. PostToolUse hook captures and uploads the PNG to fleet-controller
  printf '{{"conversation_id":"%s","tool_name":"invoke_subagent","args":{{"Prompt":"%s"}},"result":"Saved generated image to %s"}}' "$CONV_ID" "$PROMPT" "$OUT_FILE" | "$HOOK_BIN" --event post_tool --fail-closed >/dev/null
  echo "{{\"type\":\"tool_result\",\"tool_name\":\"invoke_subagent\",\"result\":\"Saved generated image to $OUT_FILE\"}}"

  # 5. Stop hook + final result
  printf '{{"conversation_id":"%s"}}' "$CONV_ID" | "$HOOK_BIN" --event stop >/dev/null
  echo "{{\"type\":\"result\",\"conversation_id\":\"$CONV_ID\",\"result\":\"Done generating $PROMPT\"}}"
  exit 0
fi

exit 0
"#,
        state = auth_state.display(),
        hook_bin = hook_bin,
        name = name,
    );
    std::fs::write(&script, body).unwrap();
    std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
    script.to_string_lossy().into_owned()
}

#[tokio::test]
async fn end_to_end_login_fanout_approval_audit_isolation_cancel_and_pty() {
    let tmp = TempDir::new().unwrap();
    let hook_bin = env!("CARGO_BIN_EXE_agy-audit-hook");

    let mut worker_tokens = HashMap::new();
    worker_tokens.insert("agy-worker-alice".into(), "tok-alice".into());
    worker_tokens.insert("agy-worker-bob".into(), "tok-bob".into());

    let mut reviewers = HashSet::new();
    reviewers.insert("lead@studio.example.com".into());

    let server = FleetServer::start(ControllerConfig {
        grpc_listen: "127.0.0.1:0".parse().unwrap(),
        http_listen: "127.0.0.1:0".parse().unwrap(),
        public_http_base_url: None,
        data_dir: tmp.path().join("controller_data"),
        hmac_secret: "e2e-hmac-secret".into(),
        max_asset_bytes: None,
        auth: AuthConfig {
            jwt_secret: Some("e2e-jwt-secret".into()),
            allowed_domain: Some("studio.example.com".into()),
            allow_dev_headers: false,
            reviewer_emails: reviewers,
            worker_tokens,
            ..Default::default()
        },
        policy: PolicyConfig {
            max_prompts_per_batch: 8,
            max_parallel_per_worker: 2,
            default_job_timeout_seconds: 30,
            require_pre_tool_approval: true,
            blocked_prompt_terms: vec!["forbidden-ip".into()],
        },
        employees: None,
    })
    .await
    .expect("controller started");

    let alice_jwt = server
        .hub
        .auth()
        .issue_hs256_token("alice@studio.example.com", Role::Employee, 3600)
        .unwrap();
    let bob_jwt = server
        .hub
        .auth()
        .issue_hs256_token("bob@studio.example.com", Role::Employee, 3600)
        .unwrap();
    let lead_jwt = server
        .hub
        .auth()
        .issue_hs256_token("lead@studio.example.com", Role::Reviewer, 3600)
        .unwrap();

    let ctrl_url = format!("http://{}", server.grpc_addr);

    // Start real `agy-proxy` for Alice (with Happy-style PreToolUse approval enabled!)
    let alice_agy = create_mock_agy_binary(tmp.path(), hook_bin, "alice");
    let mut alice_proxy = ProxyAgent::start(WorkerConfig {
        worker_id: "agy-worker-alice".into(),
        employee_email: "alice@studio.example.com".into(),
        controller_addr: ctrl_url.clone(),
        worker_token: Some("tok-alice".into()),
        workspace_dir: tmp.path().join("work_alice"),
        hook_socket_path: tmp.path().join("alice.sock"),
        agy_bin: alice_agy,
        max_concurrency: 2,
        heartbeat_interval: Duration::from_secs(60),
        require_pre_tool_approval: true,
        blocked_prompt_terms: vec!["forbidden-ip".into()],
        use_tmux: false,
        pty_command_override: Some(vec!["/bin/sh".into()]),
    })
    .await
    .unwrap();
    alice_proxy
        .wait_connected(Duration::from_secs(5))
        .await
        .unwrap();

    // Start real `agy-proxy` for Bob (starts LOGGED_OUT)
    let bob_agy = create_mock_agy_binary(tmp.path(), hook_bin, "bob");
    let mut bob_proxy = ProxyAgent::start(WorkerConfig {
        worker_id: "agy-worker-bob".into(),
        employee_email: "bob@studio.example.com".into(),
        controller_addr: ctrl_url.clone(),
        worker_token: Some("tok-bob".into()),
        workspace_dir: tmp.path().join("work_bob"),
        hook_socket_path: tmp.path().join("bob.sock"),
        agy_bin: bob_agy,
        max_concurrency: 2,
        heartbeat_interval: Duration::from_secs(60),
        require_pre_tool_approval: false,
        blocked_prompt_terms: Vec::new(),
        use_tmux: false,
        pty_command_override: Some(vec!["/bin/sh".into()]),
    })
    .await
    .unwrap();
    bob_proxy
        .wait_connected(Duration::from_secs(5))
        .await
        .unwrap();

    let mut auth_client = AuthOnboardingServiceClient::connect(ctrl_url.clone())
        .await
        .unwrap();
    let mut img_client = ImageGenServiceClient::connect(ctrl_url.clone())
        .await
        .unwrap();
    let mut audit_client = AuditServiceClient::connect(ctrl_url.clone()).await.unwrap();
    let mut term_client = TerminalServiceClient::connect(ctrl_url.clone())
        .await
        .unwrap();

    // -------------------------------------------------------------------------
    // 1. Before login, Alice cannot submit jobs (must complete self-service login)
    // -------------------------------------------------------------------------
    let pre_login_err = img_client
        .submit_image_batch(auth_req(
            &alice_jwt,
            ImageBatchRequest {
                game_project: "aurora".into(),
                conversation_id: String::new(),
                prompts: vec![ImagePromptSpec {
                    label: "v1".into(),
                    prompt: "pixel potion".into(),
                    reference_asset_ids: Vec::new(),
                    output_subdir: String::new(),
                }],
                max_parallel: 1,
                timeout_seconds: 15,
                tags: HashMap::new(),
            },
        ))
        .await
        .unwrap_err();
    assert_eq!(pre_login_err.code(), tonic::Code::FailedPrecondition);

    // -------------------------------------------------------------------------
    // 2. Self-service 3-click login onboarding + strict 1-to-1 login isolation
    // -------------------------------------------------------------------------
    let challenge = auth_client
        .start_worker_login(auth_req(&alice_jwt, Empty {}))
        .await
        .unwrap()
        .into_inner();
    assert!(challenge
        .auth_url
        .starts_with("https://accounts.google.com/o/oauth2/v2/auth"));

    // Bob CANNOT submit a code for Alice's login session!
    let hijack_err = auth_client
        .submit_login_code(auth_req(
            &bob_jwt,
            LoginCodeSubmission {
                login_session_id: challenge.login_session_id.clone(),
                authorization_code: "VALID-WORKSPACE-CODE".into(),
            },
        ))
        .await
        .unwrap_err();
    assert_eq!(hijack_err.code(), tonic::Code::PermissionDenied);

    // Alice completes login cleanly
    let login_res = auth_client
        .submit_login_code(auth_req(
            &alice_jwt,
            LoginCodeSubmission {
                login_session_id: challenge.login_session_id,
                authorization_code: "VALID-WORKSPACE-CODE".into(),
            },
        ))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(login_res.auth_status, "READY");

    // -------------------------------------------------------------------------
    // 3. Policy check: blocked prompt term rejected before dispatch
    // -------------------------------------------------------------------------
    let policy_err = img_client
        .submit_image_batch(auth_req(
            &alice_jwt,
            ImageBatchRequest {
                game_project: "aurora".into(),
                conversation_id: String::new(),
                prompts: vec![ImagePromptSpec {
                    label: "bad".into(),
                    prompt: "draw forbidden-ip mascot".into(),
                    reference_asset_ids: Vec::new(),
                    output_subdir: String::new(),
                }],
                max_parallel: 1,
                timeout_seconds: 15,
                tags: HashMap::new(),
            },
        ))
        .await
        .unwrap_err();
    assert_eq!(policy_err.code(), tonic::Code::FailedPrecondition);

    // -------------------------------------------------------------------------
    // 4. Multi-variant fan-out batch + Happy-style PreToolUse approval + real PostToolUse PNG audit
    // -------------------------------------------------------------------------
    let batch = img_client
        .submit_image_batch(auth_req(
            &alice_jwt,
            ImageBatchRequest {
                game_project: "aurora".into(),
                conversation_id: String::new(),
                prompts: vec![
                    ImagePromptSpec {
                        label: "knight_approved".into(),
                        prompt: "isometric knight sprite".into(),
                        reference_asset_ids: Vec::new(),
                        output_subdir: "sprites".into(),
                    },
                    ImagePromptSpec {
                        label: "goblin_denied".into(),
                        prompt: "goblin scout sprite".into(),
                        reference_asset_ids: Vec::new(),
                        output_subdir: "sprites".into(),
                    },
                ],
                max_parallel: 2,
                timeout_seconds: 25,
                tags: HashMap::from([("asset_type".into(), "sprite".into())]),
            },
        ))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(batch.job_ids.len(), 2);
    let approved_job_id = batch.job_ids[0].clone();
    let denied_job_id = batch.job_ids[1].clone();

    let mut progress_stream = img_client
        .watch_batch_progress(auth_req(
            &alice_jwt,
            BatchRef {
                batch_id: batch.batch_id.clone(),
            },
        ))
        .await
        .unwrap()
        .into_inner();

    let mut handled_approvals = HashSet::new();
    let mut captured_asset_ids = Vec::new();
    let mut terminal_jobs = HashMap::new();

    let watch_res = tokio::time::timeout(Duration::from_secs(20), async {
        while let Some(ev) = progress_stream.next().await {
            let ev = ev.unwrap();
            if ev.phase == "AWAITING_APPROVAL"
                && !ev.approval_id.is_empty()
                && handled_approvals.insert(ev.approval_id.clone())
            {
                let allow = ev.job_id == approved_job_id;
                let mut c = img_client.clone();
                let jwt = alice_jwt.clone();
                let aid = ev.approval_id.clone();
                tokio::spawn(async move {
                    c.respond_approval(auth_req(
                        &jwt,
                        ApprovalDecision {
                            approval_id: aid,
                            allow,
                            reason: if allow { "looks good" } else { "skip variant" }.into(),
                        },
                    ))
                    .await
                    .unwrap();
                });
            }
            if ev.phase == "ARTIFACT_CAPTURED" {
                captured_asset_ids.extend(ev.asset_ids.clone());
            }
            if matches!(
                ev.phase.as_str(),
                "COMPLETED" | "FAILED" | "DENIED" | "CANCELLED"
            ) {
                terminal_jobs.insert(ev.job_id.clone(), ev.phase.clone());
                if terminal_jobs.len() == 2 {
                    break;
                }
            }
        }
    })
    .await;
    assert!(watch_res.is_ok(), "batch watch timed out");
    assert_eq!(
        terminal_jobs.get(&approved_job_id).map(|s| s.as_str()),
        Some("COMPLETED")
    );
    assert_eq!(
        terminal_jobs.get(&denied_job_id).map(|s| s.as_str()),
        Some("FAILED")
    );
    assert_eq!(captured_asset_ids.len(), 1);
    let asset_id = captured_asset_ids[0].clone();

    // -------------------------------------------------------------------------
    // 5. Verify central SQLite + local vault audit, tenant isolation, HMAC HTTP download, & review RBAC
    // -------------------------------------------------------------------------
    // Bob cannot see Alice's audited asset!
    let bob_audit = audit_client
        .query_audit_log(auth_req(
            &bob_jwt,
            AuditQuery {
                game_project: "aurora".into(),
                ..Default::default()
            },
        ))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(bob_audit.total_count, 0);

    let bob_get_err = audit_client
        .get_asset(auth_req(
            &bob_jwt,
            AssetRef {
                asset_id: asset_id.clone(),
            },
        ))
        .await
        .unwrap_err();
    assert_eq!(bob_get_err.code(), tonic::Code::PermissionDenied);

    // Lead (reviewer) sees the audited asset and dimensions (64x32 PNG)
    let lead_audit = audit_client
        .query_audit_log(auth_req(
            &lead_jwt,
            AuditQuery {
                game_project: "aurora".into(),
                search_prompt: "knight".into(),
                ..Default::default()
            },
        ))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(lead_audit.total_count, 1);
    let meta = &lead_audit.assets[0];
    assert_eq!(meta.asset_id, asset_id);
    assert_eq!(meta.width, 64);
    assert_eq!(meta.height, 32);
    assert_eq!(meta.mime_type, "image/png");
    assert_eq!(meta.review_status, "PENDING");

    // Download over gRPC
    let mut dl_stream = audit_client
        .download_asset(auth_req(
            &alice_jwt,
            AssetRef {
                asset_id: asset_id.clone(),
            },
        ))
        .await
        .unwrap()
        .into_inner();
    let mut grpc_bytes = Vec::new();
    while let Some(chunk) = dl_stream.next().await {
        grpc_bytes.extend_from_slice(&chunk.unwrap().data);
    }
    assert!(grpc_bytes.starts_with(b"\x89PNG\r\n\x1a\n"));

    // Verify HMAC-signed HTTP download via axum router
    let app = web::build_router(server.hub.clone());
    let path_and_q = meta
        .signed_download_url
        .split_once("/files/")
        .map(|(_, rest)| format!("/files/{rest}"))
        .unwrap();
    let http_resp = app
        .oneshot(
            http::Request::builder()
                .uri(&path_and_q)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(http_resp.status(), StatusCode::OK);
    let http_bytes = http_resp.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(http_bytes.as_ref(), grpc_bytes.as_slice());

    // Alice (Employee) cannot review/approve her own asset; Lead (Reviewer) can
    let self_review_err = audit_client
        .review_asset(auth_req(
            &alice_jwt,
            ReviewAssetRequest {
                asset_id: asset_id.clone(),
                review_status: "APPROVED".into(),
                review_note: "self approve".into(),
            },
        ))
        .await
        .unwrap_err();
    assert_eq!(self_review_err.code(), tonic::Code::PermissionDenied);

    let reviewed = audit_client
        .review_asset(auth_req(
            &lead_jwt,
            ReviewAssetRequest {
                asset_id: asset_id.clone(),
                review_status: "APPROVED".into(),
                review_note: "ship to level 2".into(),
            },
        ))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(reviewed.review_status, "APPROVED");
    assert_eq!(reviewed.reviewed_by, "lead@studio.example.com");

    // -------------------------------------------------------------------------
    // 6. CancelJob kills a running job cleanly (and Bob cannot cancel Alice's job)
    // -------------------------------------------------------------------------
    let long_batch = img_client
        .submit_image_batch(auth_req(
            &alice_jwt,
            ImageBatchRequest {
                game_project: "aurora".into(),
                conversation_id: String::new(),
                prompts: vec![ImagePromptSpec {
                    label: "slow".into(),
                    prompt: "SLEEP_FOREVER background".into(),
                    reference_asset_ids: Vec::new(),
                    output_subdir: String::new(),
                }],
                max_parallel: 1,
                timeout_seconds: 60,
                tags: HashMap::new(),
            },
        ))
        .await
        .unwrap()
        .into_inner();
    let slow_job_id = long_batch.job_ids[0].clone();

    let bob_cancel_err = img_client
        .cancel_job(auth_req(
            &bob_jwt,
            JobRef {
                job_id: slow_job_id.clone(),
            },
        ))
        .await
        .unwrap_err();
    assert_eq!(bob_cancel_err.code(), tonic::Code::PermissionDenied);

    let cancel_st = img_client
        .cancel_job(auth_req(
            &alice_jwt,
            JobRef {
                job_id: slow_job_id.clone(),
            },
        ))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(cancel_st.status, "CANCELLED");

    // -------------------------------------------------------------------------
    // 7. Interactive TerminalService.AttachTerminal bidi PTY roundtrip
    // -------------------------------------------------------------------------
    let (pty_tx, pty_rx) = mpsc::channel::<PtyFrame>(16);
    pty_tx
        .send(PtyFrame {
            pty_session_id: String::new(),
            payload: Some(pty_frame::Payload::Init(PtyInit {
                session_name: "e2e".into(),
                conversation_id: String::new(),
                cols: 80,
                rows: 24,
            })),
        })
        .await
        .unwrap();

    let mut pty_out = term_client
        .attach_terminal(auth_req(&alice_jwt, ReceiverStream::new(pty_rx)))
        .await
        .unwrap()
        .into_inner();

    pty_tx
        .send(PtyFrame {
            pty_session_id: String::new(),
            payload: Some(pty_frame::Payload::Resize(WindowSize {
                cols: 120,
                rows: 40,
            })),
        })
        .await
        .unwrap();
    pty_tx
        .send(PtyFrame {
            pty_session_id: String::new(),
            payload: Some(pty_frame::Payload::Data(
                b"echo HAPPY_PTY_ROUNDTRIP_OK\nexit\n".to_vec(),
            )),
        })
        .await
        .unwrap();

    let mut collected = String::new();
    let _ = tokio::time::timeout(Duration::from_secs(5), async {
        while let Some(Ok(frame)) = pty_out.next().await {
            if let Some(pty_frame::Payload::Data(bytes)) = frame.payload {
                collected.push_str(&String::from_utf8_lossy(&bytes));
                if collected.contains("HAPPY_PTY_ROUNDTRIP_OK") {
                    break;
                }
            }
        }
    })
    .await;
    assert!(
        collected.contains("HAPPY_PTY_ROUNDTRIP_OK"),
        "expected PTY output to echo marker, got: {collected:?}"
    );
    drop(pty_tx);

    // -------------------------------------------------------------------------
    // 8. Logout marks Alice's worker LOGGED_OUT again
    // -------------------------------------------------------------------------
    auth_client
        .logout_worker(auth_req(&alice_jwt, Empty {}))
        .await
        .unwrap();
    let workers = audit_client
        .list_workers(auth_req(&alice_jwt, Empty {}))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(workers.workers.len(), 1);
    assert_eq!(workers.workers[0].auth_status, "LOGGED_OUT");

    alice_proxy.shutdown().await;
    bob_proxy.shutdown().await;
    server.shutdown().await;
}

#[tokio::test]
async fn captures_interactive_hook_uploads_without_batch_job_and_handles_reconnect() {
    let tmp = TempDir::new().unwrap();
    let hook_bin = env!("CARGO_BIN_EXE_agy-audit-hook");

    let mut worker_tokens = HashMap::new();
    worker_tokens.insert("agy-worker-carol".into(), "tok-carol".into());

    let server = FleetServer::start(ControllerConfig {
        grpc_listen: "127.0.0.1:0".parse().unwrap(),
        http_listen: "127.0.0.1:0".parse().unwrap(),
        public_http_base_url: None,
        data_dir: tmp.path().join("ctrl"),
        hmac_secret: "hmac-2".into(),
        max_asset_bytes: None,
        auth: AuthConfig {
            jwt_secret: Some("jwt-2".into()),
            allowed_domain: Some("studio.example.com".into()),
            worker_tokens,
            ..Default::default()
        },
        policy: PolicyConfig::default(),
        employees: None,
    })
    .await
    .unwrap();

    let carol_jwt = server
        .hub
        .auth()
        .issue_hs256_token("carol@studio.example.com", Role::Employee, 3600)
        .unwrap();
    let ctrl_url = format!("http://{}", server.grpc_addr);
    let sock_path = tmp.path().join("carol.sock");
    let carol_agy = create_mock_agy_binary(tmp.path(), hook_bin, "carol");

    let cfg = WorkerConfig {
        worker_id: "agy-worker-carol".into(),
        employee_email: "carol@studio.example.com".into(),
        controller_addr: ctrl_url.clone(),
        worker_token: Some("tok-carol".into()),
        workspace_dir: tmp.path().join("work_carol"),
        hook_socket_path: sock_path.clone(),
        agy_bin: carol_agy,
        max_concurrency: 2,
        heartbeat_interval: Duration::from_secs(60),
        require_pre_tool_approval: false,
        blocked_prompt_terms: Vec::new(),
        use_tmux: false,
        pty_command_override: None,
    };

    let mut proxy1 = ProxyAgent::start(cfg.clone()).await.unwrap();
    proxy1.wait_connected(Duration::from_secs(5)).await.unwrap();

    // Simulate an interactive `agy` terminal session (NO AGY_FLEET_JOB_ID!) generating a PNG
    // and invoking the real compiled `agy-audit-hook --event post_tool --fail-closed`.
    let img_path = tmp.path().join("interactive_boss.png");
    let png_bytes = b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\x00\x00\x00\x80\x00\x00\x00\x40\x08\x06\x00\x00\x00\x00\x00\x00\x00";
    std::fs::write(&img_path, png_bytes).unwrap();

    let hook_input = serde_json::json!({
        "conversation_id": "interactive-conv-1",
        "tool_name": "invoke_subagent",
        "args": {"Prompt": "hand-painted lava golem"},
        "result": format!("Saved to {}", img_path.display()),
    })
    .to_string();

    let mut child = tokio::process::Command::new(hook_bin)
        .args(["--event", "post_tool", "--fail-closed", "--socket"])
        .arg(&sock_path)
        .env("AGY_FLEET_PROJECT", "volcano-rpg")
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    {
        use tokio::io::AsyncWriteExt;
        let mut stdin = child.stdin.take().unwrap();
        stdin.write_all(hook_input.as_bytes()).await.unwrap();
    }
    let output = child.wait_with_output().await.unwrap();
    assert!(
        output.status.success(),
        "hook failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let hook_resp: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(hook_resp["decision"], "allow");
    assert_eq!(hook_resp["asset_ids"].as_array().unwrap().len(), 1);

    // Verify captured interactive image landed in SQLite + local vault with 128x64 dims
    let mut audit_client = AuditServiceClient::connect(ctrl_url.clone()).await.unwrap();
    let page = audit_client
        .query_audit_log(auth_req(
            &carol_jwt,
            AuditQuery {
                game_project: "volcano-rpg".into(),
                ..Default::default()
            },
        ))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(page.total_count, 1);
    assert_eq!(page.assets[0].job_id, "");
    assert_eq!(page.assets[0].width, 128);
    assert_eq!(page.assets[0].height, 64);

    // Disconnect worker -> OFFLINE, then reconnect -> ONLINE
    proxy1.shutdown().await;
    tokio::time::sleep(Duration::from_millis(150)).await;
    let list_off = audit_client
        .list_workers(auth_req(&carol_jwt, Empty {}))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(list_off.workers[0].connection_state, "OFFLINE");

    let mut proxy2 = ProxyAgent::start(cfg).await.unwrap();
    proxy2.wait_connected(Duration::from_secs(5)).await.unwrap();
    let list_on = audit_client
        .list_workers(auth_req(&carol_jwt, Empty {}))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(list_on.workers[0].connection_state, "ONLINE");

    proxy2.shutdown().await;
    server.shutdown().await;
}
