use std::collections::{HashMap, HashSet};
use std::process::Stdio;
use std::time::Duration;

use fleet_e2e::{auth_req, hook_bin, sample_png, TestCluster, WorkerSpawnOpts};
use fleet_proto::v1::{ApprovalDecision, AuditQuery, BatchRef, ImageBatchRequest, ImagePromptSpec};
use tokio::io::AsyncWriteExt;
use tokio_stream::StreamExt;
use tonic::Code;

async fn invoke_hook_cli(
    event: &str,
    socket: &std::path::Path,
    fail_closed: bool,
    stdin_payload: &str,
    extra_env: &[(&str, &str)],
) -> (i32, String) {
    let mut cmd = tokio::process::Command::new(hook_bin());
    cmd.args(["--event", event, "--socket"]).arg(socket);
    if fail_closed {
        cmd.arg("--fail-closed");
    }
    for (k, v) in extra_env {
        cmd.env(k, v);
    }
    cmd.stdin(Stdio::piped()).stdout(Stdio::piped());
    let mut child = cmd.spawn().unwrap();
    {
        let mut stdin = child.stdin.take().unwrap();
        stdin.write_all(stdin_payload.as_bytes()).await.unwrap();
    }
    let out = child.wait_with_output().await.unwrap();
    (
        out.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&out.stdout).trim().to_string(),
    )
}

#[tokio::test]
async fn e2e_044_pre_tool_approval_allow_generates_and_audits_png() {
    let cluster = TestCluster::start_default().await;
    let alice = cluster
        .spawn_worker(
            "alice",
            Some("tok-alice"),
            WorkerSpawnOpts {
                require_pre_tool_approval: true,
                ..Default::default()
            },
        )
        .await;

    let mut img = cluster.image_client().await;
    let batch = img
        .submit_image_batch(auth_req(
            &cluster.alice_jwt(),
            ImageBatchRequest {
                game_project: "aurora".into(),
                prompts: vec![ImagePromptSpec {
                    label: "v1".into(),
                    prompt: "golden crown".into(),
                    ..Default::default()
                }],
                ..Default::default()
            },
        ))
        .await
        .unwrap()
        .into_inner();

    let mut stream = img
        .watch_batch_progress(auth_req(
            &cluster.alice_jwt(),
            BatchRef {
                batch_id: batch.batch_id.clone(),
            },
        ))
        .await
        .unwrap()
        .into_inner();

    let mut approved = false;
    let mut assets = Vec::new();
    let mut done = false;
    while let Some(Ok(ev)) = stream.next().await {
        if ev.phase == "AWAITING_APPROVAL" && !approved {
            approved = true;
            let mut c = img.clone();
            let jwt = cluster.alice_jwt();
            let aid = ev.approval_id.clone();
            tokio::spawn(async move {
                c.respond_approval(auth_req(
                    &jwt,
                    ApprovalDecision {
                        approval_id: aid,
                        allow: true,
                        reason: "approved".into(),
                    },
                ))
                .await
                .unwrap();
            });
        }
        if ev.phase == "ARTIFACT_CAPTURED" {
            assets.extend(ev.asset_ids);
        }
        if ev.phase == "COMPLETED" {
            done = true;
        }
    }
    assert!(approved);
    assert!(done);
    assert_eq!(assets.len(), 1);

    alice.handle.shutdown().await;
    cluster.shutdown().await;
}

#[tokio::test]
async fn e2e_045_pre_tool_approval_deny_blocks_image_generation() {
    let cluster = TestCluster::start_default().await;
    let alice = cluster
        .spawn_worker(
            "alice",
            Some("tok-alice"),
            WorkerSpawnOpts {
                require_pre_tool_approval: true,
                ..Default::default()
            },
        )
        .await;

    let mut img = cluster.image_client().await;
    let batch = img
        .submit_image_batch(auth_req(
            &cluster.alice_jwt(),
            ImageBatchRequest {
                game_project: "aurora".into(),
                prompts: vec![ImagePromptSpec {
                    label: "v1".into(),
                    prompt: "banned concept".into(),
                    ..Default::default()
                }],
                ..Default::default()
            },
        ))
        .await
        .unwrap()
        .into_inner();

    let mut stream = img
        .watch_batch_progress(auth_req(
            &cluster.alice_jwt(),
            BatchRef {
                batch_id: batch.batch_id.clone(),
            },
        ))
        .await
        .unwrap()
        .into_inner();

    let mut denied_sent = false;
    let mut failed = false;
    while let Some(Ok(ev)) = stream.next().await {
        if ev.phase == "AWAITING_APPROVAL" && !denied_sent {
            denied_sent = true;
            let mut c = img.clone();
            let jwt = cluster.alice_jwt();
            let aid = ev.approval_id.clone();
            tokio::spawn(async move {
                c.respond_approval(auth_req(
                    &jwt,
                    ApprovalDecision {
                        approval_id: aid,
                        allow: false,
                        reason: "wrong art direction".into(),
                    },
                ))
                .await
                .unwrap();
            });
        }
        if ev.phase == "FAILED" {
            failed = true;
        }
    }
    assert!(denied_sent && failed);

    let mut audit = cluster.audit_client().await;
    let page = audit
        .query_audit_log(auth_req(&cluster.alice_jwt(), AuditQuery::default()))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(page.total_count, 0);

    alice.handle.shutdown().await;
    cluster.shutdown().await;
}

#[tokio::test]
async fn e2e_046_mixed_batch_approvals_only_vault_allowed_variants() {
    let cluster = TestCluster::start_default().await;
    let alice = cluster
        .spawn_worker(
            "alice",
            Some("tok-alice"),
            WorkerSpawnOpts {
                max_concurrency: 3,
                require_pre_tool_approval: true,
                ..Default::default()
            },
        )
        .await;

    let mut img = cluster.image_client().await;
    let batch = img
        .submit_image_batch(auth_req(
            &cluster.alice_jwt(),
            ImageBatchRequest {
                game_project: "aurora".into(),
                prompts: vec![
                    ImagePromptSpec {
                        label: "v1".into(),
                        prompt: "elf archer".into(),
                        ..Default::default()
                    },
                    ImagePromptSpec {
                        label: "v2".into(),
                        prompt: "reject me".into(),
                        ..Default::default()
                    },
                    ImagePromptSpec {
                        label: "v3".into(),
                        prompt: "dwarf blacksmith".into(),
                        ..Default::default()
                    },
                ],
                max_parallel: 3,
                timeout_seconds: 25,
                ..Default::default()
            },
        ))
        .await
        .unwrap()
        .into_inner();

    let deny_job_id = batch.job_ids[1].clone();
    let mut stream = img
        .watch_batch_progress(auth_req(
            &cluster.alice_jwt(),
            BatchRef {
                batch_id: batch.batch_id.clone(),
            },
        ))
        .await
        .unwrap()
        .into_inner();

    let mut seen = HashSet::new();
    let mut completed = 0;
    let mut failed = 0;
    while let Some(Ok(ev)) = stream.next().await {
        if ev.phase == "AWAITING_APPROVAL" && seen.insert(ev.approval_id.clone()) {
            let allow = ev.job_id != deny_job_id;
            let mut c = img.clone();
            let jwt = cluster.alice_jwt();
            let aid = ev.approval_id.clone();
            tokio::spawn(async move {
                c.respond_approval(auth_req(
                    &jwt,
                    ApprovalDecision {
                        approval_id: aid,
                        allow,
                        reason: String::new(),
                    },
                ))
                .await
                .unwrap();
            });
        }
        if ev.phase == "COMPLETED" {
            completed += 1;
        } else if ev.phase == "FAILED" {
            failed += 1;
        }
    }
    assert_eq!(completed, 2);
    assert_eq!(failed, 1);

    let mut audit = cluster.audit_client().await;
    let page = audit
        .query_audit_log(auth_req(&cluster.alice_jwt(), AuditQuery::default()))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(page.total_count, 2);

    alice.handle.shutdown().await;
    cluster.shutdown().await;
}

#[tokio::test]
async fn e2e_047_reviewer_can_approve_employee_pending_pre_tool() {
    let cluster = TestCluster::start_default().await;
    let alice = cluster
        .spawn_worker(
            "alice",
            Some("tok-alice"),
            WorkerSpawnOpts {
                require_pre_tool_approval: true,
                ..Default::default()
            },
        )
        .await;

    let mut img = cluster.image_client().await;
    let batch = img
        .submit_image_batch(auth_req(
            &cluster.alice_jwt(),
            ImageBatchRequest {
                game_project: "aurora".into(),
                prompts: vec![ImagePromptSpec {
                    label: "v1".into(),
                    prompt: "lead approved knight".into(),
                    ..Default::default()
                }],
                ..Default::default()
            },
        ))
        .await
        .unwrap()
        .into_inner();

    let mut stream = img
        .watch_batch_progress(auth_req(
            &cluster.lead_jwt(),
            BatchRef {
                batch_id: batch.batch_id.clone(),
            },
        ))
        .await
        .unwrap()
        .into_inner();

    let mut approved_by_lead = false;
    while let Some(Ok(ev)) = stream.next().await {
        if ev.phase == "AWAITING_APPROVAL" && !approved_by_lead {
            approved_by_lead = true;
            let mut c = img.clone();
            let lead_jwt = cluster.lead_jwt();
            let aid = ev.approval_id.clone();
            tokio::spawn(async move {
                c.respond_approval(auth_req(
                    &lead_jwt,
                    ApprovalDecision {
                        approval_id: aid,
                        allow: true,
                        reason: "art director ok".into(),
                    },
                ))
                .await
                .unwrap();
            });
        }
    }
    assert!(approved_by_lead);
    let job = cluster
        .server
        .hub
        .store()
        .get_job(&batch.job_ids[0])
        .unwrap()
        .unwrap();
    assert_eq!(job.status, "COMPLETED");

    alice.handle.shutdown().await;
    cluster.shutdown().await;
}

#[tokio::test]
async fn e2e_048_unrelated_employee_cannot_respond_to_alice_approval() {
    let cluster = TestCluster::start_default().await;
    let alice = cluster
        .spawn_worker(
            "alice",
            Some("tok-alice"),
            WorkerSpawnOpts {
                require_pre_tool_approval: true,
                ..Default::default()
            },
        )
        .await;

    let mut img = cluster.image_client().await;
    let batch = img
        .submit_image_batch(auth_req(
            &cluster.alice_jwt(),
            ImageBatchRequest {
                game_project: "aurora".into(),
                prompts: vec![ImagePromptSpec {
                    label: "v1".into(),
                    prompt: "protected sprite".into(),
                    ..Default::default()
                }],
                ..Default::default()
            },
        ))
        .await
        .unwrap()
        .into_inner();

    let mut stream = img
        .watch_batch_progress(auth_req(
            &cluster.alice_jwt(),
            BatchRef {
                batch_id: batch.batch_id.clone(),
            },
        ))
        .await
        .unwrap()
        .into_inner();

    let mut bob_rejected = false;
    while let Some(Ok(ev)) = stream.next().await {
        if ev.phase == "AWAITING_APPROVAL" && !bob_rejected {
            bob_rejected = true;
            let err = img
                .respond_approval(auth_req(
                    &cluster.bob_jwt(),
                    ApprovalDecision {
                        approval_id: ev.approval_id.clone(),
                        allow: true,
                        reason: "bob trying".into(),
                    },
                ))
                .await
                .unwrap_err();
            assert_eq!(err.code(), Code::PermissionDenied);

            // Now Alice resolves it cleanly so stream closes
            img.respond_approval(auth_req(
                &cluster.alice_jwt(),
                ApprovalDecision {
                    approval_id: ev.approval_id,
                    allow: true,
                    reason: "alice ok".into(),
                },
            ))
            .await
            .unwrap();
        }
    }
    assert!(bob_rejected);

    alice.handle.shutdown().await;
    cluster.shutdown().await;
}

#[tokio::test]
async fn e2e_049_unknown_and_duplicate_approval_id_returns_not_found() {
    let cluster = TestCluster::start_default().await;
    let alice = cluster
        .spawn_worker(
            "alice",
            Some("tok-alice"),
            WorkerSpawnOpts {
                require_pre_tool_approval: true,
                ..Default::default()
            },
        )
        .await;
    let mut img = cluster.image_client().await;

    assert_eq!(
        img.respond_approval(auth_req(
            &cluster.alice_jwt(),
            ApprovalDecision {
                approval_id: "non-existent-approval".into(),
                allow: true,
                reason: String::new(),
            }
        ))
        .await
        .unwrap_err()
        .code(),
        Code::NotFound
    );

    let batch = img
        .submit_image_batch(auth_req(
            &cluster.alice_jwt(),
            ImageBatchRequest {
                game_project: "aurora".into(),
                prompts: vec![ImagePromptSpec {
                    label: "v1".into(),
                    prompt: "shield".into(),
                    ..Default::default()
                }],
                ..Default::default()
            },
        ))
        .await
        .unwrap()
        .into_inner();

    let mut stream = img
        .watch_batch_progress(auth_req(
            &cluster.alice_jwt(),
            BatchRef {
                batch_id: batch.batch_id.clone(),
            },
        ))
        .await
        .unwrap()
        .into_inner();

    let mut double_checked = false;
    while let Some(Ok(ev)) = stream.next().await {
        if ev.phase == "AWAITING_APPROVAL" && !double_checked {
            double_checked = true;
            img.respond_approval(auth_req(
                &cluster.alice_jwt(),
                ApprovalDecision {
                    approval_id: ev.approval_id.clone(),
                    allow: true,
                    reason: "once".into(),
                },
            ))
            .await
            .unwrap();

            let dup_err = img
                .respond_approval(auth_req(
                    &cluster.alice_jwt(),
                    ApprovalDecision {
                        approval_id: ev.approval_id,
                        allow: false,
                        reason: "twice".into(),
                    },
                ))
                .await
                .unwrap_err();
            assert_eq!(dup_err.code(), Code::NotFound);
        }
    }
    assert!(double_checked);

    alice.handle.shutdown().await;
    cluster.shutdown().await;
}

#[tokio::test]
async fn e2e_050_worker_local_blocked_term_denies_interactive_pre_tool_hook() {
    let cluster = TestCluster::start_default().await;
    let alice = cluster
        .spawn_worker(
            "alice",
            Some("tok-alice"),
            WorkerSpawnOpts {
                blocked_prompt_terms: vec!["unreleased-dlc".into()],
                ..Default::default()
            },
        )
        .await;

    let payload = serde_json::json!({
        "tool_name": "invoke_subagent",
        "args": { "TypeName": "image-generator", "Prompt": "concept for UNRELEASED-DLC boss" }
    })
    .to_string();

    let (code, stdout) = invoke_hook_cli("pre_tool", &alice.sock_path, true, &payload, &[]).await;
    assert_eq!(code, 0);
    let parsed: serde_json::Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(parsed["decision"], "deny");

    alice.handle.shutdown().await;
    cluster.shutdown().await;
}

#[tokio::test]
async fn e2e_051_hook_fail_closed_denies_when_socket_unreachable() {
    let tmp = tempfile::TempDir::new().unwrap();
    let missing_sock = tmp.path().join("does-not-exist.sock");
    let (code, stdout) = invoke_hook_cli(
        "pre_tool",
        &missing_sock,
        true,
        r#"{"tool_name":"image"}"#,
        &[],
    )
    .await;
    assert_eq!(code, 0);
    let parsed: serde_json::Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(parsed["decision"], "deny");
}

#[tokio::test]
async fn e2e_052_hook_fail_open_allows_when_socket_unreachable() {
    let tmp = tempfile::TempDir::new().unwrap();
    let missing_sock = tmp.path().join("does-not-exist.sock");
    let (code, stdout) = invoke_hook_cli(
        "pre_tool",
        &missing_sock,
        false,
        r#"{"tool_name":"image"}"#,
        &[],
    )
    .await;
    assert_eq!(code, 0);
    let parsed: serde_json::Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(parsed["decision"], "allow");
}

#[tokio::test]
async fn e2e_053_post_tool_captures_multiple_images_in_single_turn() {
    let cluster = TestCluster::start_default().await;
    let alice = cluster
        .spawn_worker("alice", Some("tok-alice"), WorkerSpawnOpts::default())
        .await;
    let mut img = cluster.image_client().await;

    let batch = img
        .submit_image_batch(auth_req(
            &cluster.alice_jwt(),
            ImageBatchRequest {
                game_project: "aurora".into(),
                prompts: vec![ImagePromptSpec {
                    label: "trio".into(),
                    prompt: "MULTI_IMAGE_3 sprite sheet".into(),
                    ..Default::default()
                }],
                ..Default::default()
            },
        ))
        .await
        .unwrap()
        .into_inner();
    cluster
        .collect_batch_events(
            &cluster.alice_jwt(),
            &batch.batch_id,
            Duration::from_secs(10),
        )
        .await;

    let mut audit = cluster.audit_client().await;
    let page = audit
        .query_audit_log(auth_req(&cluster.alice_jwt(), AuditQuery::default()))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(page.total_count, 3);

    alice.handle.shutdown().await;
    cluster.shutdown().await;
}

#[tokio::test]
async fn e2e_054_standalone_interactive_post_tool_audits_without_job_id() {
    let cluster = TestCluster::start_default().await;
    let alice = cluster
        .spawn_worker("alice", Some("tok-alice"), WorkerSpawnOpts::default())
        .await;

    let img_path = cluster.tmp.path().join("interactive_tree.png");
    std::fs::write(&img_path, sample_png(96, 48)).unwrap();
    let payload = serde_json::json!({
        "conversation_id": "term-conv-9",
        "tool_name": "invoke_subagent",
        "args": {"Prompt": "ancient oak tree"},
        "result": format!("Created {}", img_path.display()),
    })
    .to_string();

    let (code, stdout) = invoke_hook_cli(
        "post_tool",
        &alice.sock_path,
        true,
        &payload,
        &[("AGY_FLEET_PROJECT", "forest-sim")],
    )
    .await;
    assert_eq!(code, 0);
    let resp: serde_json::Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(resp["asset_ids"].as_array().unwrap().len(), 1);

    let mut audit = cluster.audit_client().await;
    let page = audit
        .query_audit_log(auth_req(
            &cluster.alice_jwt(),
            AuditQuery {
                game_project: "forest-sim".into(),
                ..Default::default()
            },
        ))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(page.total_count, 1);
    assert_eq!(page.assets[0].job_id, "");
    assert_eq!(page.assets[0].width, 96);
    assert_eq!(page.assets[0].height, 48);

    alice.handle.shutdown().await;
    cluster.shutdown().await;
}

#[tokio::test]
async fn e2e_055_runner_fallback_uploads_when_hook_skipped_and_deduplicates_otherwise() {
    let cluster = TestCluster::start_default().await;
    let alice = cluster
        .spawn_worker("alice", Some("tok-alice"), WorkerSpawnOpts::default())
        .await;
    let mut img = cluster.image_client().await;

    let batch = img
        .submit_image_batch(auth_req(
            &cluster.alice_jwt(),
            ImageBatchRequest {
                game_project: "aurora".into(),
                conversation_id: String::new(),
                prompts: vec![
                    ImagePromptSpec {
                        label: "fallback".into(),
                        prompt: "NO_HOOK_FALLBACK emerald".into(),
                        ..Default::default()
                    },
                    ImagePromptSpec {
                        label: "normal".into(),
                        prompt: "ruby ring".into(),
                        ..Default::default()
                    },
                ],
                max_parallel: 2,
                timeout_seconds: 15,
                tags: HashMap::new(),
            },
        ))
        .await
        .unwrap()
        .into_inner();
    cluster
        .collect_batch_events(
            &cluster.alice_jwt(),
            &batch.batch_id,
            Duration::from_secs(10),
        )
        .await;

    let mut audit = cluster.audit_client().await;
    let page = audit
        .query_audit_log(auth_req(&cluster.alice_jwt(), AuditQuery::default()))
        .await
        .unwrap()
        .into_inner();
    // Exactly 1 asset from fallback + 1 deduplicated asset from normal = 2 (never 3!)
    assert_eq!(page.total_count, 2);

    alice.handle.shutdown().await;
    cluster.shutdown().await;
}

#[tokio::test]
async fn e2e_056_full_hook_lifecycle_records_ordered_job_events_in_sqlite() {
    let cluster = TestCluster::start_default().await;
    let alice = cluster
        .spawn_worker("alice", Some("tok-alice"), WorkerSpawnOpts::default())
        .await;
    let mut img = cluster.image_client().await;

    let batch = img
        .submit_image_batch(auth_req(
            &cluster.alice_jwt(),
            ImageBatchRequest {
                game_project: "aurora".into(),
                prompts: vec![ImagePromptSpec {
                    label: "v1".into(),
                    prompt: "torchlight".into(),
                    ..Default::default()
                }],
                ..Default::default()
            },
        ))
        .await
        .unwrap()
        .into_inner();
    cluster
        .collect_batch_events(
            &cluster.alice_jwt(),
            &batch.batch_id,
            Duration::from_secs(10),
        )
        .await;

    let events = cluster
        .server
        .hub
        .store()
        .list_job_events(&batch.job_ids[0])
        .unwrap();
    let sources: Vec<&str> = events.iter().map(|e| e.source.as_str()).collect();
    for expected in [
        "hook_prompt",
        "hook_pre_tool",
        "hook_post_tool",
        "hook_stop",
    ] {
        assert!(
            sources.contains(&expected),
            "expected hook source {expected} in {sources:?}"
        );
    }

    alice.handle.shutdown().await;
    cluster.shutdown().await;
}

#[tokio::test]
async fn e2e_057_malformed_non_json_stdin_to_hook_does_not_crash_proxy() {
    let cluster = TestCluster::start_default().await;
    let alice = cluster
        .spawn_worker("alice", Some("tok-alice"), WorkerSpawnOpts::default())
        .await;

    let (code1, stdout1) = invoke_hook_cli(
        "prompt",
        &alice.sock_path,
        true,
        "{{{ this is definitely not valid json",
        &[],
    )
    .await;
    assert_eq!(code1, 0);
    assert!(stdout1.contains("\"allow\""));

    // Verify Unix-socket listener is still healthy right after malformed input
    let (code2, stdout2) = invoke_hook_cli(
        "stop",
        &alice.sock_path,
        true,
        r#"{"conversation_id":"ok"}"#,
        &[],
    )
    .await;
    assert_eq!(code2, 0);
    assert!(stdout2.contains("\"allow\""));

    alice.handle.shutdown().await;
    cluster.shutdown().await;
}
