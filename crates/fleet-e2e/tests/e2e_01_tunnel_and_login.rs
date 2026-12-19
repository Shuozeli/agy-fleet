use std::collections::HashMap;
use std::time::Duration;

use agy_proxy::{ProxyAgent, WorkerConfig};
use fleet_controller::FleetServer;
use fleet_e2e::{auth_req, create_mock_agy, TestCluster, WorkerSpawnOpts, DEFAULT_DOMAIN};
use fleet_proto::v1::{
    worker_frame, Empty, ImageBatchRequest, ImagePromptSpec, LoginCodeSubmission, WorkerFrame,
    WorkerHeartbeat, WorkerRegister,
};
use tempfile::TempDir;
use tokio::sync::mpsc;
use tokio_stream::wrappers::ReceiverStream;
use tonic::metadata::MetadataValue;
use tonic::{Code, Request};

#[tokio::test]
async fn e2e_001_worker_registers_with_valid_token_online() {
    let cluster = TestCluster::start_default().await;
    let alice = cluster
        .spawn_worker("alice", Some("tok-alice"), WorkerSpawnOpts::default())
        .await;

    let mut audit = cluster.audit_client().await;
    let list = audit
        .list_workers(auth_req(&cluster.alice_jwt(), Empty {}))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(list.workers.len(), 1);
    assert_eq!(list.workers[0].worker_id, "agy-worker-alice");
    assert_eq!(list.workers[0].connection_state, "ONLINE");
    assert_eq!(list.workers[0].auth_status, "READY");
    assert_eq!(list.workers[0].agy_version, "agy 2.0.0-e2e");

    alice.handle.shutdown().await;
    cluster.shutdown().await;
}

#[tokio::test]
async fn e2e_002_worker_with_wrong_token_rejected() {
    let cluster = TestCluster::start_default().await;
    let mut tunnel = cluster.tunnel_client().await;
    let (tx, rx) = mpsc::channel(4);
    tx.send(WorkerFrame {
        payload: Some(worker_frame::Payload::Register(WorkerRegister {
            worker_id: "agy-worker-alice".into(),
            employee_email: format!("alice@{DEFAULT_DOMAIN}"),
            max_concurrency: 2,
            agy_version: "2.0".into(),
            auth_status: "READY".into(),
            signed_in_email: String::new(),
        })),
    })
    .await
    .unwrap();

    let mut req = Request::new(ReceiverStream::new(rx));
    req.metadata_mut()
        .insert("x-worker-token", MetadataValue::from_static("wrong-token"));
    let err = tunnel.connect_worker(req).await.unwrap_err();
    assert_eq!(err.code(), Code::PermissionDenied);

    cluster.shutdown().await;
}

#[tokio::test]
async fn e2e_003_unregistered_worker_rejected_when_strict() {
    let cluster = TestCluster::start_default().await;
    let mut tunnel = cluster.tunnel_client().await;
    let (tx, rx) = mpsc::channel(4);
    tx.send(WorkerFrame {
        payload: Some(worker_frame::Payload::Register(WorkerRegister {
            worker_id: "agy-worker-rogue".into(),
            employee_email: format!("rogue@{DEFAULT_DOMAIN}"),
            max_concurrency: 2,
            agy_version: "2.0".into(),
            auth_status: "READY".into(),
            signed_in_email: String::new(),
        })),
    })
    .await
    .unwrap();

    let err = tunnel
        .connect_worker(Request::new(ReceiverStream::new(rx)))
        .await
        .unwrap_err();
    assert_eq!(err.code(), Code::PermissionDenied);

    cluster.shutdown().await;
}

#[tokio::test]
async fn e2e_004_worker_sending_non_register_first_frame_rejected() {
    let cluster = TestCluster::start_default().await;
    let mut tunnel = cluster.tunnel_client().await;
    let (tx, rx) = mpsc::channel(4);
    tx.send(WorkerFrame {
        payload: Some(worker_frame::Payload::Heartbeat(WorkerHeartbeat {
            worker_id: "agy-worker-alice".into(),
            auth_status: "READY".into(),
            active_jobs: 0,
            active_pty_sessions: 0,
            timestamp_ms: 1,
            signed_in_email: String::new(),
        })),
    })
    .await
    .unwrap();

    let err = tunnel
        .connect_worker(Request::new(ReceiverStream::new(rx)))
        .await
        .unwrap_err();
    assert_eq!(err.code(), Code::InvalidArgument);

    cluster.shutdown().await;
}

#[tokio::test]
async fn e2e_005_worker_disconnect_marks_offline() {
    let cluster = TestCluster::start_default().await;
    let alice = cluster
        .spawn_worker("alice", Some("tok-alice"), WorkerSpawnOpts::default())
        .await;

    alice.handle.shutdown().await;
    tokio::time::sleep(Duration::from_millis(120)).await;

    let mut audit = cluster.audit_client().await;
    let list = audit
        .list_workers(auth_req(&cluster.alice_jwt(), Empty {}))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(list.workers[0].connection_state, "OFFLINE");

    cluster.shutdown().await;
}

#[tokio::test]
async fn e2e_006_worker_auto_reconnects_after_controller_restart() {
    let tmp = TempDir::new().unwrap();
    let cfg = TestCluster::default_config(&tmp);
    let server1 = FleetServer::start(cfg.clone()).await.unwrap();
    let grpc_addr = server1.grpc_addr;
    let http_addr = server1.http_addr;
    let grpc_url = format!("http://{grpc_addr}");

    let mock = create_mock_agy(tmp.path(), "alice", true);
    let mut proxy = ProxyAgent::start(WorkerConfig {
        worker_id: "agy-worker-alice".into(),
        employee_email: format!("alice@{DEFAULT_DOMAIN}"),
        controller_addr: grpc_url.clone(),
        worker_token: Some("tok-alice".into()),
        workspace_dir: tmp.path().join("work_alice"),
        hook_socket_path: tmp.path().join("alice.sock"),
        agy_bin: mock.bin_path,
        max_concurrency: 2,
        heartbeat_interval: Duration::from_secs(30),
        require_pre_tool_approval: false,
        blocked_prompt_terms: Vec::new(),
        use_tmux: false,
        pty_command_override: None,
    })
    .await
    .unwrap();
    proxy.wait_connected(Duration::from_secs(5)).await.unwrap();

    // Tear down controller #1 and start controller #2 on the exact same port + data_dir.
    server1.shutdown().await;
    let mut cfg2 = cfg;
    cfg2.grpc_listen = grpc_addr;
    cfg2.http_listen = http_addr;
    let server2 = FleetServer::start(cfg2).await.unwrap();

    // Worker should automatically reconnect with backoff and mark ONLINE on server2.
    let deadline = tokio::time::Instant::now() + Duration::from_secs(6);
    let mut online = false;
    while tokio::time::Instant::now() < deadline {
        if let Ok(Some(rec)) = server2.hub.store().get_worker("agy-worker-alice") {
            if rec.connection_state == "ONLINE" {
                online = true;
                break;
            }
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(
        online,
        "worker did not auto-reconnect after controller restart"
    );

    proxy.shutdown().await;
    server2.shutdown().await;
}

#[tokio::test]
async fn e2e_007_rapid_reconnect_does_not_mark_worker_offline() {
    let cluster = TestCluster::start_default().await;
    let mut t1 = cluster.tunnel_client().await;
    let mut t2 = cluster.tunnel_client().await;

    let make_reg = || WorkerFrame {
        payload: Some(worker_frame::Payload::Register(WorkerRegister {
            worker_id: "agy-worker-alice".into(),
            employee_email: format!("alice@{DEFAULT_DOMAIN}"),
            max_concurrency: 2,
            agy_version: "2.0".into(),
            auth_status: "READY".into(),
            signed_in_email: String::new(),
        })),
    };

    let (tx1, rx1) = mpsc::channel(4);
    tx1.send(make_reg()).await.unwrap();
    let mut r1 = Request::new(ReceiverStream::new(rx1));
    r1.metadata_mut()
        .insert("x-worker-token", MetadataValue::from_static("tok-alice"));
    let _s1 = t1.connect_worker(r1).await.unwrap();

    // Open second connection before dropping first
    let (tx2, rx2) = mpsc::channel(4);
    tx2.send(make_reg()).await.unwrap();
    let mut r2 = Request::new(ReceiverStream::new(rx2));
    r2.metadata_mut()
        .insert("x-worker-token", MetadataValue::from_static("tok-alice"));
    let _s2 = t2.connect_worker(r2).await.unwrap();

    // Close stale connection 1
    drop(tx1);
    drop(_s1);
    tokio::time::sleep(Duration::from_millis(120)).await;

    let rec = cluster
        .server
        .hub
        .store()
        .get_worker("agy-worker-alice")
        .unwrap()
        .unwrap();
    assert_eq!(rec.connection_state, "ONLINE");

    drop(tx2);
    cluster.shutdown().await;
}

#[tokio::test]
async fn e2e_008_heartbeat_syncs_external_auth_status_changes() {
    let cluster = TestCluster::start_default().await;
    let alice = cluster
        .spawn_worker(
            "alice",
            Some("tok-alice"),
            WorkerSpawnOpts {
                pre_logged_in: true,
                heartbeat_interval: Duration::from_millis(150),
                ..Default::default()
            },
        )
        .await;

    let before = cluster
        .server
        .hub
        .store()
        .get_worker("agy-worker-alice")
        .unwrap()
        .unwrap();
    assert_eq!(before.auth_status, "READY");

    // Simulate external OAuth expiry/revocation by removing auth state file
    std::fs::remove_file(&alice.mock.auth_state_file).unwrap();

    let deadline = tokio::time::Instant::now() + Duration::from_secs(4);
    let mut synced = false;
    while tokio::time::Instant::now() < deadline {
        let rec = cluster
            .server
            .hub
            .store()
            .get_worker("agy-worker-alice")
            .unwrap()
            .unwrap();
        if rec.auth_status == "LOGGED_OUT" && rec.last_heartbeat != before.last_heartbeat {
            synced = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(80)).await;
    }
    assert!(synced, "heartbeat did not sync external auth expiry");

    alice.handle.shutdown().await;
    cluster.shutdown().await;
}

#[tokio::test]
async fn e2e_009_self_service_login_flow_marks_worker_ready() {
    let cluster = TestCluster::start_default().await;
    let alice = cluster
        .spawn_worker(
            "alice",
            Some("tok-alice"),
            WorkerSpawnOpts {
                pre_logged_in: false,
                ..Default::default()
            },
        )
        .await;

    let mut auth = cluster.auth_client().await;
    let ch = auth
        .start_worker_login(auth_req(&cluster.alice_jwt(), Empty {}))
        .await
        .unwrap()
        .into_inner();
    assert!(ch
        .auth_url
        .starts_with("https://accounts.google.com/o/oauth2/v2/auth"));
    assert_eq!(ch.worker_id, "agy-worker-alice");
    assert_eq!(ch.employee_email, format!("alice@{DEFAULT_DOMAIN}"));

    let res = auth
        .submit_login_code(auth_req(
            &cluster.alice_jwt(),
            LoginCodeSubmission {
                login_session_id: ch.login_session_id,
                authorization_code: "VALID-WORKSPACE-CODE".into(),
            },
        ))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(res.auth_status, "READY");
    assert_eq!(res.signed_in_email, "alice.google@studio.example.com");

    let mut audit = cluster.audit_client().await;
    let wlist = audit
        .list_workers(auth_req(&cluster.alice_jwt(), Empty {}))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(
        wlist.workers[0].signed_in_email,
        "alice.google@studio.example.com"
    );

    alice.handle.shutdown().await;
    cluster.shutdown().await;
}

#[tokio::test]
async fn e2e_010_start_login_fails_not_found_when_worker_offline() {
    let cluster = TestCluster::start_default().await;
    let mut auth = cluster.auth_client().await;
    let err = auth
        .start_worker_login(auth_req(&cluster.alice_jwt(), Empty {}))
        .await
        .unwrap_err();
    assert_eq!(err.code(), Code::NotFound);
    cluster.shutdown().await;
}

#[tokio::test]
async fn e2e_011_submit_login_with_invalid_code_stays_logged_out() {
    let cluster = TestCluster::start_default().await;
    let alice = cluster
        .spawn_worker(
            "alice",
            Some("tok-alice"),
            WorkerSpawnOpts {
                pre_logged_in: false,
                ..Default::default()
            },
        )
        .await;

    let mut auth = cluster.auth_client().await;
    let ch = auth
        .start_worker_login(auth_req(&cluster.alice_jwt(), Empty {}))
        .await
        .unwrap()
        .into_inner();
    let res = auth
        .submit_login_code(auth_req(
            &cluster.alice_jwt(),
            LoginCodeSubmission {
                login_session_id: ch.login_session_id,
                authorization_code: "WRONG-OAUTH-CODE".into(),
            },
        ))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(res.auth_status, "FAILED");

    let rec = cluster
        .server
        .hub
        .store()
        .get_worker("agy-worker-alice")
        .unwrap()
        .unwrap();
    assert_eq!(rec.auth_status, "LOGGED_OUT");

    alice.handle.shutdown().await;
    cluster.shutdown().await;
}

#[tokio::test]
async fn e2e_012_submit_login_empty_code_and_unknown_session_rejected() {
    let cluster = TestCluster::start_default().await;
    let mut auth = cluster.auth_client().await;

    let empty_err = auth
        .submit_login_code(auth_req(
            &cluster.alice_jwt(),
            LoginCodeSubmission {
                login_session_id: "sess-x".into(),
                authorization_code: "   ".into(),
            },
        ))
        .await
        .unwrap_err();
    assert_eq!(empty_err.code(), Code::InvalidArgument);

    let unknown_err = auth
        .submit_login_code(auth_req(
            &cluster.alice_jwt(),
            LoginCodeSubmission {
                login_session_id: "does-not-exist".into(),
                authorization_code: "VALID-WORKSPACE-CODE".into(),
            },
        ))
        .await
        .unwrap_err();
    assert_eq!(unknown_err.code(), Code::NotFound);

    cluster.shutdown().await;
}

#[tokio::test]
async fn e2e_013_second_start_login_supersedes_prior_session() {
    let cluster = TestCluster::start_default().await;
    let alice = cluster
        .spawn_worker(
            "alice",
            Some("tok-alice"),
            WorkerSpawnOpts {
                pre_logged_in: false,
                ..Default::default()
            },
        )
        .await;

    let mut auth = cluster.auth_client().await;
    let ch1 = auth
        .start_worker_login(auth_req(&cluster.alice_jwt(), Empty {}))
        .await
        .unwrap()
        .into_inner();
    let ch2 = auth
        .start_worker_login(auth_req(&cluster.alice_jwt(), Empty {}))
        .await
        .unwrap()
        .into_inner();
    assert_ne!(ch1.login_session_id, ch2.login_session_id);

    // Old session rejected
    let stale_err = auth
        .submit_login_code(auth_req(
            &cluster.alice_jwt(),
            LoginCodeSubmission {
                login_session_id: ch1.login_session_id,
                authorization_code: "VALID-WORKSPACE-CODE".into(),
            },
        ))
        .await
        .unwrap_err();
    assert_eq!(stale_err.code(), Code::NotFound);

    // New session succeeds
    let ok = auth
        .submit_login_code(auth_req(
            &cluster.alice_jwt(),
            LoginCodeSubmission {
                login_session_id: ch2.login_session_id,
                authorization_code: "VALID-WORKSPACE-CODE".into(),
            },
        ))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(ok.auth_status, "READY");

    alice.handle.shutdown().await;
    cluster.shutdown().await;
}

#[tokio::test]
async fn e2e_014_logout_marks_logged_out_and_blocks_jobs_until_relogin() {
    let cluster = TestCluster::start_default().await;
    let alice = cluster
        .spawn_worker("alice", Some("tok-alice"), WorkerSpawnOpts::default())
        .await;

    let mut auth = cluster.auth_client().await;
    let mut img = cluster.image_client().await;

    auth.logout_worker(auth_req(&cluster.alice_jwt(), Empty {}))
        .await
        .unwrap();

    let err = img
        .submit_image_batch(auth_req(
            &cluster.alice_jwt(),
            ImageBatchRequest {
                game_project: "aurora".into(),
                conversation_id: String::new(),
                prompts: vec![ImagePromptSpec {
                    label: "v1".into(),
                    prompt: "pixel shield".into(),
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
    assert_eq!(err.code(), Code::FailedPrecondition);

    // Re-login restores submission ability
    let ch = auth
        .start_worker_login(auth_req(&cluster.alice_jwt(), Empty {}))
        .await
        .unwrap()
        .into_inner();
    let res = auth
        .submit_login_code(auth_req(
            &cluster.alice_jwt(),
            LoginCodeSubmission {
                login_session_id: ch.login_session_id,
                authorization_code: "VALID-WORKSPACE-CODE".into(),
            },
        ))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(res.auth_status, "READY");
    assert_eq!(res.signed_in_email, "alice.google@studio.example.com");

    let mut audit = cluster.audit_client().await;
    let wlist = audit
        .list_workers(auth_req(&cluster.alice_jwt(), Empty {}))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(
        wlist.workers[0].signed_in_email,
        "alice.google@studio.example.com"
    );

    let handle = img
        .submit_image_batch(auth_req(
            &cluster.alice_jwt(),
            ImageBatchRequest {
                game_project: "aurora".into(),
                conversation_id: String::new(),
                prompts: vec![ImagePromptSpec {
                    label: "v1".into(),
                    prompt: "pixel shield".into(),
                    reference_asset_ids: Vec::new(),
                    output_subdir: String::new(),
                }],
                max_parallel: 1,
                timeout_seconds: 15,
                tags: HashMap::new(),
            },
        ))
        .await
        .unwrap()
        .into_inner();
    let events = cluster
        .collect_batch_events(
            &cluster.alice_jwt(),
            &handle.batch_id,
            Duration::from_secs(10),
        )
        .await;
    assert!(events.iter().any(|e| e.phase == "COMPLETED"));

    alice.handle.shutdown().await;
    cluster.shutdown().await;
}
