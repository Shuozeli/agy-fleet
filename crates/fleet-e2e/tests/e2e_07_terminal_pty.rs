use std::time::Duration;

use fleet_e2e::{auth_req, hook_bin, sample_png, TestCluster, WorkerSpawnOpts};
use fleet_proto::v1::{pty_frame, AuditQuery, PtyFrame, PtyInit, WindowSize};
use tokio::sync::mpsc;
use tokio_stream::wrappers::ReceiverStream;
use tokio_stream::StreamExt;
use tonic::Code;

async fn read_until_marker(
    stream: &mut tonic::Streaming<PtyFrame>,
    marker: &str,
    timeout: Duration,
) -> (String, bool) {
    let mut acc = String::new();
    let mut closed = false;
    let _ = tokio::time::timeout(timeout, async {
        while let Some(Ok(frame)) = stream.next().await {
            match frame.payload {
                Some(pty_frame::Payload::Data(bytes)) => {
                    acc.push_str(&String::from_utf8_lossy(&bytes));
                    if !marker.is_empty() && acc.contains(marker) {
                        break;
                    }
                }
                Some(pty_frame::Payload::Close(true)) => {
                    closed = true;
                    break;
                }
                _ => {}
            }
        }
    })
    .await;
    (acc, closed)
}

#[tokio::test]
async fn e2e_083_attach_terminal_echoes_stdin_stdout_cleanly() {
    let cluster = TestCluster::start_default().await;
    let alice = cluster
        .spawn_worker("alice", Some("tok-alice"), WorkerSpawnOpts::default())
        .await;

    let mut term = cluster.terminal_client().await;
    let (tx, rx) = mpsc::channel(16);
    tx.send(PtyFrame {
        pty_session_id: String::new(),
        payload: Some(pty_frame::Payload::Init(PtyInit {
            session_name: "s-83".into(),
            conversation_id: String::new(),
            cols: 80,
            rows: 24,
        })),
    })
    .await
    .unwrap();

    let mut out = term
        .attach_terminal(auth_req(&cluster.alice_jwt(), ReceiverStream::new(rx)))
        .await
        .unwrap()
        .into_inner();

    tx.send(PtyFrame {
        pty_session_id: String::new(),
        payload: Some(pty_frame::Payload::Data(
            b"echo E2E_\"\"083_OK\nexit\n".to_vec(),
        )),
    })
    .await
    .unwrap();

    let (text, _) = read_until_marker(&mut out, "E2E_083_OK", Duration::from_secs(5)).await;
    assert!(text.contains("E2E_083_OK"), "got {text:?}");

    drop(tx);
    alice.handle.shutdown().await;
    cluster.shutdown().await;
}

#[tokio::test]
async fn e2e_084_attach_terminal_handles_live_window_resize() {
    let cluster = TestCluster::start_default().await;
    let alice = cluster
        .spawn_worker("alice", Some("tok-alice"), WorkerSpawnOpts::default())
        .await;

    let mut term = cluster.terminal_client().await;
    let (tx, rx) = mpsc::channel(16);
    tx.send(PtyFrame {
        pty_session_id: String::new(),
        payload: Some(pty_frame::Payload::Init(PtyInit {
            session_name: "s-84".into(),
            conversation_id: String::new(),
            cols: 80,
            rows: 24,
        })),
    })
    .await
    .unwrap();

    let mut out = term
        .attach_terminal(auth_req(&cluster.alice_jwt(), ReceiverStream::new(rx)))
        .await
        .unwrap()
        .into_inner();

    tx.send(PtyFrame {
        pty_session_id: String::new(),
        payload: Some(pty_frame::Payload::Resize(WindowSize {
            cols: 132,
            rows: 42,
        })),
    })
    .await
    .unwrap();
    tx.send(PtyFrame {
        pty_session_id: String::new(),
        payload: Some(pty_frame::Payload::Data(
            b"echo RESIZE_\"\"ALIVE_84\nexit\n".to_vec(),
        )),
    })
    .await
    .unwrap();

    let (text, _) = read_until_marker(&mut out, "RESIZE_ALIVE_84", Duration::from_secs(5)).await;
    assert!(text.contains("RESIZE_ALIVE_84"), "got {text:?}");

    drop(tx);
    alice.handle.shutdown().await;
    cluster.shutdown().await;
}

#[tokio::test]
async fn e2e_085_attach_terminal_client_close_tears_down_remote_pty() {
    let cluster = TestCluster::start_default().await;
    let alice = cluster
        .spawn_worker("alice", Some("tok-alice"), WorkerSpawnOpts::default())
        .await;

    let mut term = cluster.terminal_client().await;
    let (tx, rx) = mpsc::channel(16);
    tx.send(PtyFrame {
        pty_session_id: String::new(),
        payload: Some(pty_frame::Payload::Init(PtyInit {
            session_name: "s-85".into(),
            conversation_id: String::new(),
            cols: 80,
            rows: 24,
        })),
    })
    .await
    .unwrap();

    let mut out = term
        .attach_terminal(auth_req(&cluster.alice_jwt(), ReceiverStream::new(rx)))
        .await
        .unwrap()
        .into_inner();

    tx.send(PtyFrame {
        pty_session_id: String::new(),
        payload: Some(pty_frame::Payload::Data(b"echo STARTED_\"\"85\n".to_vec())),
    })
    .await
    .unwrap();
    let (t, _) = read_until_marker(&mut out, "STARTED_85", Duration::from_secs(5)).await;
    assert!(t.contains("STARTED_85"));

    // Send explicit Close(true) frame
    tx.send(PtyFrame {
        pty_session_id: String::new(),
        payload: Some(pty_frame::Payload::Close(true)),
    })
    .await
    .unwrap();
    drop(tx);

    let (_, closed) = read_until_marker(&mut out, "", Duration::from_secs(4)).await;
    assert!(closed || out.next().await.is_none());

    alice.handle.shutdown().await;
    cluster.shutdown().await;
}

#[tokio::test]
async fn e2e_086_attach_terminal_remote_process_exit_sends_close() {
    let cluster = TestCluster::start_default().await;
    let alice = cluster
        .spawn_worker("alice", Some("tok-alice"), WorkerSpawnOpts::default())
        .await;

    let mut term = cluster.terminal_client().await;
    let (tx, rx) = mpsc::channel(16);
    tx.send(PtyFrame {
        pty_session_id: String::new(),
        payload: Some(pty_frame::Payload::Init(PtyInit {
            session_name: "s-86".into(),
            conversation_id: String::new(),
            cols: 80,
            rows: 24,
        })),
    })
    .await
    .unwrap();

    let mut out = term
        .attach_terminal(auth_req(&cluster.alice_jwt(), ReceiverStream::new(rx)))
        .await
        .unwrap()
        .into_inner();

    tx.send(PtyFrame {
        pty_session_id: String::new(),
        payload: Some(pty_frame::Payload::Data(b"exit 0\n".to_vec())),
    })
    .await
    .unwrap();

    let (_, closed) = read_until_marker(&mut out, "", Duration::from_secs(5)).await;
    assert!(closed, "remote exit 0 must propagate Close(true)");

    drop(tx);
    alice.handle.shutdown().await;
    cluster.shutdown().await;
}

#[tokio::test]
async fn e2e_087_attach_terminal_fails_not_found_when_worker_offline() {
    let cluster = TestCluster::start_default().await;
    let mut term = cluster.terminal_client().await;
    let (tx, rx) = mpsc::channel(4);
    let _ = tx.send(PtyFrame::default()).await;

    let err = term
        .attach_terminal(auth_req(&cluster.alice_jwt(), ReceiverStream::new(rx)))
        .await
        .unwrap_err();
    assert_eq!(err.code(), Code::NotFound);

    cluster.shutdown().await;
}

#[tokio::test]
async fn e2e_088_two_employees_attach_concurrent_ptys_without_crosstalk() {
    let cluster = TestCluster::start_default().await;
    let alice = cluster
        .spawn_worker("alice", Some("tok-alice"), WorkerSpawnOpts::default())
        .await;
    let bob = cluster
        .spawn_worker("bob", Some("tok-bob"), WorkerSpawnOpts::default())
        .await;

    let mut t1 = cluster.terminal_client().await;
    let mut t2 = cluster.terminal_client().await;
    let (tx1, rx1) = mpsc::channel(16);
    let (tx2, rx2) = mpsc::channel(16);

    for tx in [&tx1, &tx2] {
        tx.send(PtyFrame {
            pty_session_id: String::new(),
            payload: Some(pty_frame::Payload::Init(PtyInit {
                session_name: "iso".into(),
                conversation_id: String::new(),
                cols: 80,
                rows: 24,
            })),
        })
        .await
        .unwrap();
    }

    let mut out1 = t1
        .attach_terminal(auth_req(&cluster.alice_jwt(), ReceiverStream::new(rx1)))
        .await
        .unwrap()
        .into_inner();
    let mut out2 = t2
        .attach_terminal(auth_req(&cluster.bob_jwt(), ReceiverStream::new(rx2)))
        .await
        .unwrap()
        .into_inner();

    tx1.send(PtyFrame {
        pty_session_id: String::new(),
        payload: Some(pty_frame::Payload::Data(
            b"echo ALICE_\"\"ONLY_SECRET_88\nexit\n".to_vec(),
        )),
    })
    .await
    .unwrap();
    tx2.send(PtyFrame {
        pty_session_id: String::new(),
        payload: Some(pty_frame::Payload::Data(
            b"echo BOB_\"\"ONLY_SECRET_88\nexit\n".to_vec(),
        )),
    })
    .await
    .unwrap();

    let ((a_out, _), (b_out, _)) = tokio::join!(
        read_until_marker(&mut out1, "ALICE_ONLY_SECRET_88", Duration::from_secs(5)),
        read_until_marker(&mut out2, "BOB_ONLY_SECRET_88", Duration::from_secs(5)),
    );
    assert!(a_out.contains("ALICE_ONLY_SECRET_88"));
    assert!(!a_out.contains("BOB_ONLY_SECRET_88"));
    assert!(b_out.contains("BOB_ONLY_SECRET_88"));
    assert!(!b_out.contains("ALICE_ONLY_SECRET_88"));

    drop(tx1);
    drop(tx2);
    alice.handle.shutdown().await;
    bob.handle.shutdown().await;
    cluster.shutdown().await;
}

#[tokio::test]
async fn e2e_089_single_employee_multiplexes_two_simultaneous_pty_sessions() {
    let cluster = TestCluster::start_default().await;
    let alice = cluster
        .spawn_worker("alice", Some("tok-alice"), WorkerSpawnOpts::default())
        .await;

    let mut t1 = cluster.terminal_client().await;
    let mut t2 = cluster.terminal_client().await;
    let (tx1, rx1) = mpsc::channel(16);
    let (tx2, rx2) = mpsc::channel(16);

    tx1.send(PtyFrame {
        pty_session_id: String::new(),
        payload: Some(pty_frame::Payload::Init(PtyInit {
            session_name: "pane-1".into(),
            conversation_id: String::new(),
            cols: 80,
            rows: 24,
        })),
    })
    .await
    .unwrap();
    tx2.send(PtyFrame {
        pty_session_id: String::new(),
        payload: Some(pty_frame::Payload::Init(PtyInit {
            session_name: "pane-2".into(),
            conversation_id: String::new(),
            cols: 80,
            rows: 24,
        })),
    })
    .await
    .unwrap();

    let mut out1 = t1
        .attach_terminal(auth_req(&cluster.alice_jwt(), ReceiverStream::new(rx1)))
        .await
        .unwrap()
        .into_inner();
    let mut out2 = t2
        .attach_terminal(auth_req(&cluster.alice_jwt(), ReceiverStream::new(rx2)))
        .await
        .unwrap()
        .into_inner();

    tx1.send(PtyFrame {
        pty_session_id: String::new(),
        payload: Some(pty_frame::Payload::Data(
            b"echo PANE_\"\"ONE_89\nexit\n".to_vec(),
        )),
    })
    .await
    .unwrap();
    tx2.send(PtyFrame {
        pty_session_id: String::new(),
        payload: Some(pty_frame::Payload::Data(
            b"echo PANE_\"\"TWO_89\nexit\n".to_vec(),
        )),
    })
    .await
    .unwrap();

    let ((o1, _), (o2, _)) = tokio::join!(
        read_until_marker(&mut out1, "PANE_ONE_89", Duration::from_secs(5)),
        read_until_marker(&mut out2, "PANE_TWO_89", Duration::from_secs(5)),
    );
    assert!(o1.contains("PANE_ONE_89") && !o1.contains("PANE_TWO_89"));
    assert!(o2.contains("PANE_TWO_89") && !o2.contains("PANE_ONE_89"));

    drop(tx1);
    drop(tx2);
    alice.handle.shutdown().await;
    cluster.shutdown().await;
}

#[tokio::test]
async fn e2e_090_interactive_pty_invoking_audit_hook_captures_asset_in_vault() {
    let cluster = TestCluster::start_default().await;
    let alice = cluster
        .spawn_worker("alice", Some("tok-alice"), WorkerSpawnOpts::default())
        .await;

    let img_path = alice.workspace_dir.join("pty_dragon.png");
    std::fs::write(&img_path, sample_png(80, 40)).unwrap();

    let mut term = cluster.terminal_client().await;
    let (tx, rx) = mpsc::channel(16);
    tx.send(PtyFrame {
        pty_session_id: String::new(),
        payload: Some(pty_frame::Payload::Init(PtyInit {
            session_name: "audit-pty".into(),
            conversation_id: String::new(),
            cols: 120,
            rows: 30,
        })),
    })
    .await
    .unwrap();

    let mut out = term
        .attach_terminal(auth_req(&cluster.alice_jwt(), ReceiverStream::new(rx)))
        .await
        .unwrap()
        .into_inner();

    let cmd = format!(
        "printf '{{\"conversation_id\":\"pty-c90\",\"tool_name\":\"invoke_subagent\",\"args\":{{\"Prompt\":\"pty dragon\"}},\"result\":\"Saved {}\"}}' | AGY_FLEET_PROJECT=pty-game {} --event post_tool --fail-closed --socket {} && echo PTY_HOOK_\"\"DONE_90\nexit\n",
        img_path.display(),
        hook_bin().display(),
        alice.sock_path.display()
    );
    tx.send(PtyFrame {
        pty_session_id: String::new(),
        payload: Some(pty_frame::Payload::Data(cmd.into_bytes())),
    })
    .await
    .unwrap();

    let (text, _) = read_until_marker(&mut out, "PTY_HOOK_DONE_90", Duration::from_secs(6)).await;
    assert!(text.contains("PTY_HOOK_DONE_90"), "got {text:?}");

    let mut audit = cluster.audit_client().await;
    let page = audit
        .query_audit_log(auth_req(
            &cluster.alice_jwt(),
            AuditQuery {
                game_project: "pty-game".into(),
                ..Default::default()
            },
        ))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(page.total_count, 1);
    assert_eq!((page.assets[0].width, page.assets[0].height), (80, 40));

    drop(tx);
    alice.handle.shutdown().await;
    cluster.shutdown().await;
}
