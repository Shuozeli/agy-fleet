use std::collections::HashMap;
use std::process::Stdio;
use std::time::Duration;

use fleet_core::auth::Role;
use fleet_core::config::EmployeesConfig;
use fleet_e2e::{auth_req, fleetctl_bin, TestCluster, WorkerSpawnOpts, DEFAULT_DOMAIN};
use fleet_proto::v1::{
    AuditQuery, BatchRef, Empty, ImageBatchRequest, ImagePromptSpec, LoginCodeSubmission,
};
use tempfile::TempDir;
use tokio::io::AsyncWriteExt;
use tokio_stream::StreamExt;

async fn run_fleetctl(
    addr: &str,
    jwt: &str,
    args: &[&str],
    stdin_data: Option<&str>,
) -> (bool, String, String) {
    let mut cmd = tokio::process::Command::new(fleetctl_bin());
    cmd.args(["--addr", addr, "--token", jwt])
        .args(args)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if stdin_data.is_some() {
        cmd.stdin(Stdio::piped());
    }
    let mut child = cmd.spawn().unwrap();
    if let Some(input) = stdin_data {
        let mut stdin = child.stdin.take().unwrap();
        stdin.write_all(input.as_bytes()).await.unwrap();
    }
    let out = child.wait_with_output().await.unwrap();
    (
        out.status.success(),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

#[tokio::test]
async fn e2e_091_fleetctl_ls_prints_live_worker_table() {
    let cluster = TestCluster::start_default().await;
    let alice = cluster
        .spawn_worker("alice", Some("tok-alice"), WorkerSpawnOpts::default())
        .await;

    let (ok, stdout, stderr) =
        run_fleetctl(&cluster.grpc_url, &cluster.alice_jwt(), &["ls"], None).await;
    assert!(ok, "fleetctl ls failed: {stderr}");
    assert!(stdout.contains("agy-worker-alice"), "stdout: {stdout}");
    assert!(stdout.contains("ONLINE"));
    assert!(stdout.contains("READY"));

    alice.handle.shutdown().await;
    cluster.shutdown().await;
}

#[tokio::test]
async fn e2e_092_fleetctl_login_and_logout_complete_onboarding_via_cli() {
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

    let (ok_in, stdout_in, stderr_in) = run_fleetctl(
        &cluster.grpc_url,
        &cluster.alice_jwt(),
        &["login"],
        Some("VALID-WORKSPACE-CODE\n"),
    )
    .await;
    assert!(ok_in, "fleetctl login failed: {stderr_in}");
    assert!(stdout_in.contains("https://accounts.google.com/"));
    assert!(stdout_in.contains("READY"));

    let (ok_out, stdout_out, stderr_out) =
        run_fleetctl(&cluster.grpc_url, &cluster.alice_jwt(), &["logout"], None).await;
    assert!(ok_out, "fleetctl logout failed: {stderr_out}");
    assert!(stdout_out.contains("Signed out"));

    alice.handle.shutdown().await;
    cluster.shutdown().await;
}

#[tokio::test]
async fn e2e_093_fleetctl_submit_watch_streams_progress_and_exits_cleanly() {
    let cluster = TestCluster::start_default().await;
    let alice = cluster
        .spawn_worker("alice", Some("tok-alice"), WorkerSpawnOpts::default())
        .await;

    let (ok, stdout, stderr) = run_fleetctl(
        &cluster.grpc_url,
        &cluster.alice_jwt(),
        &[
            "submit",
            "--project",
            "cli-rpg",
            "--prompt",
            "bronze key",
            "--prompt",
            "silver lock",
            "--max-parallel",
            "2",
            "--watch",
        ],
        None,
    )
    .await;
    assert!(ok, "fleetctl submit --watch failed: {stderr}");
    assert!(stdout.contains("2 jobs"), "stdout: {stdout}");
    assert!(stdout.contains("phase=ARTIFACT_CAPTURED"));
    assert!(stdout.contains("phase=COMPLETED"));

    alice.handle.shutdown().await;
    cluster.shutdown().await;
}

#[tokio::test]
async fn e2e_094_fleetctl_approve_allow_and_deny_unblock_happy_approvals() {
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
                prompts: vec![
                    ImagePromptSpec {
                        label: "v1".into(),
                        prompt: "cli allow sword".into(),
                        ..Default::default()
                    },
                    ImagePromptSpec {
                        label: "v2".into(),
                        prompt: "cli deny sword".into(),
                        ..Default::default()
                    },
                ],
                max_parallel: 2,
                timeout_seconds: 25,
                ..Default::default()
            },
        ))
        .await
        .unwrap()
        .into_inner();
    let allow_job = batch.job_ids[0].clone();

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

    let mut handled = std::collections::HashSet::new();
    let mut completed = 0;
    let mut failed = 0;
    while let Some(Ok(ev)) = stream.next().await {
        if ev.phase == "AWAITING_APPROVAL" && handled.insert(ev.approval_id.clone()) {
            let allow = ev.job_id == allow_job;
            let addr = cluster.grpc_url.clone();
            let jwt = cluster.alice_jwt();
            let aid = ev.approval_id.clone();
            tokio::spawn(async move {
                let flag = if allow { "--allow" } else { "--deny" };
                let (ok, _, err) = run_fleetctl(
                    &addr,
                    &jwt,
                    &["approve", &aid, flag, "--reason", "cli test"],
                    None,
                )
                .await;
                assert!(ok, "fleetctl approve failed: {err}");
            });
        }
        if ev.phase == "COMPLETED" {
            completed += 1;
        } else if ev.phase == "FAILED" {
            failed += 1;
        }
    }
    assert_eq!(completed, 1);
    assert_eq!(failed, 1);

    alice.handle.shutdown().await;
    cluster.shutdown().await;
}

#[tokio::test]
async fn e2e_095_fleetctl_cancel_terminates_active_job() {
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
                    label: "slow".into(),
                    prompt: "SLEEP_FOREVER cli cancel".into(),
                    ..Default::default()
                }],
                ..Default::default()
            },
        ))
        .await
        .unwrap()
        .into_inner();

    tokio::time::sleep(Duration::from_millis(150)).await;
    let (ok, stdout, stderr) = run_fleetctl(
        &cluster.grpc_url,
        &cluster.alice_jwt(),
        &["cancel", &batch.job_ids[0]],
        None,
    )
    .await;
    assert!(ok, "fleetctl cancel failed: {stderr}");
    assert!(stdout.contains("CANCELLED"), "stdout: {stdout}");

    alice.handle.shutdown().await;
    cluster.shutdown().await;
}

#[tokio::test]
async fn e2e_096_fleetctl_audit_download_and_review_pipeline() {
    let cluster = TestCluster::start_default().await;
    let alice = cluster
        .spawn_worker("alice", Some("tok-alice"), WorkerSpawnOpts::default())
        .await;

    // Submit & complete 1 asset
    let (ok_sub, _, err_sub) = run_fleetctl(
        &cluster.grpc_url,
        &cluster.alice_jwt(),
        &[
            "submit",
            "--project",
            "cli-vault",
            "--prompt",
            "emerald crown",
            "--watch",
        ],
        None,
    )
    .await;
    assert!(ok_sub, "submit failed: {err_sub}");

    let (ok_aud, aud_out, err_aud) = run_fleetctl(
        &cluster.grpc_url,
        &cluster.lead_jwt(),
        &["audit", "--project", "cli-vault", "--search", "crown"],
        None,
    )
    .await;
    assert!(ok_aud, "audit failed: {err_aud}");
    assert!(aud_out.contains("Showing 1 of 1"), "audit out: {aud_out}");
    let asset_id = aud_out
        .lines()
        .nth(1)
        .unwrap()
        .split_whitespace()
        .next()
        .unwrap()
        .to_string();

    let dl_path = cluster.tmp.path().join("cli_downloaded.png");
    let dl_str = dl_path.to_string_lossy().into_owned();
    let (ok_dl, _, err_dl) = run_fleetctl(
        &cluster.grpc_url,
        &cluster.lead_jwt(),
        &["download", &asset_id, "-o", &dl_str],
        None,
    )
    .await;
    assert!(ok_dl, "download failed: {err_dl}");
    let bytes = std::fs::read(&dl_path).unwrap();
    assert!(bytes.starts_with(b"\x89PNG"));

    let (ok_rev, rev_out, err_rev) = run_fleetctl(
        &cluster.grpc_url,
        &cluster.lead_jwt(),
        &["review", &asset_id, "--approve", "--note", "ship it"],
        None,
    )
    .await;
    assert!(ok_rev, "review failed: {err_rev}");
    assert!(rev_out.contains("APPROVED"), "review out: {rev_out}");

    alice.handle.shutdown().await;
    cluster.shutdown().await;
}

#[tokio::test]
async fn e2e_097_fifteen_employee_fleet_concurrent_stress_and_zero_crosstalk() {
    let tmp = TempDir::new().unwrap();
    let mut cfg = TestCluster::default_config(&tmp);
    for i in 1..=15 {
        cfg.auth
            .worker_tokens
            .insert(format!("agy-worker-emp{i:02}"), format!("tok-emp{i:02}"));
    }
    let cluster = TestCluster::start_with(tmp, cfg).await;

    // Spin up all 15 employee worker proxies concurrently
    let mut workers = Vec::with_capacity(15);
    for i in 1..=15 {
        let slug = format!("emp{i:02}");
        let tok = format!("tok-emp{i:02}");
        let w = cluster
            .spawn_worker(&slug, Some(&tok), WorkerSpawnOpts::default())
            .await;
        workers.push(w);
    }

    // Verify all 15 workers appear ONLINE to Reviewer
    let mut audit = cluster.audit_client().await;
    let wlist = audit
        .list_workers(auth_req(&cluster.lead_jwt(), Empty {}))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(wlist.workers.len(), 15);
    assert!(wlist.workers.iter().all(|w| w.connection_state == "ONLINE"));

    // Fan out 15 concurrent batches simultaneously (1 per employee seat)
    let mut batch_tasks = Vec::with_capacity(15);
    for i in 1..=15 {
        let email = format!("emp{i:02}@{DEFAULT_DOMAIN}");
        let jwt = cluster.jwt(&email, Role::Employee);
        let grpc_url = cluster.grpc_url.clone();
        batch_tasks.push(tokio::spawn(async move {
            let mut img =
                fleet_proto::v1::image_gen_service_client::ImageGenServiceClient::connect(
                    grpc_url.clone(),
                )
                .await
                .unwrap();
            let handle = img
                .submit_image_batch(auth_req(
                    &jwt,
                    ImageBatchRequest {
                        game_project: "studio-15".into(),
                        prompts: vec![ImagePromptSpec {
                            label: format!("emp{i:02}_sprite"),
                            prompt: format!("unique sprite for emp{i:02}"),
                            ..Default::default()
                        }],
                        max_parallel: 1,
                        timeout_seconds: 25,
                        tags: HashMap::new(),
                        conversation_id: String::new(),
                    },
                ))
                .await
                .unwrap()
                .into_inner();
            assert_eq!(handle.worker_id, format!("agy-worker-emp{i:02}"));

            let mut stream = img
                .watch_batch_progress(auth_req(
                    &jwt,
                    BatchRef {
                        batch_id: handle.batch_id,
                    },
                ))
                .await
                .unwrap()
                .into_inner();
            let mut completed = false;
            while let Some(Ok(ev)) = stream.next().await {
                if ev.phase == "COMPLETED" {
                    completed = true;
                }
            }
            assert!(completed, "emp{i:02} did not complete");

            // Employee must see ONLY their own 1 audited asset (strict zero cross-tenant leak!)
            let mut ac =
                fleet_proto::v1::audit_service_client::AuditServiceClient::connect(grpc_url)
                    .await
                    .unwrap();
            let own = ac
                .query_audit_log(auth_req(
                    &jwt,
                    AuditQuery {
                        game_project: "studio-15".into(),
                        ..Default::default()
                    },
                ))
                .await
                .unwrap()
                .into_inner();
            assert_eq!(own.total_count, 1);
            assert_eq!(own.assets[0].employee_email, email);
        }));
    }
    for t in batch_tasks {
        t.await.unwrap();
    }

    // Reviewer sees all 15 audited assets across the studio
    let all = audit
        .query_audit_log(auth_req(
            &cluster.lead_jwt(),
            AuditQuery {
                game_project: "studio-15".into(),
                ..Default::default()
            },
        ))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(all.total_count, 15);

    for w in workers {
        w.handle.shutdown().await;
    }
    cluster.shutdown().await;
}

#[tokio::test]
async fn e2e_098_mid_job_worker_crash_fails_active_job_without_affecting_peers() {
    let cluster = TestCluster::start_default().await;
    let alice = cluster
        .spawn_worker("alice", Some("tok-alice"), WorkerSpawnOpts::default())
        .await;
    let bob = cluster
        .spawn_worker("bob", Some("tok-bob"), WorkerSpawnOpts::default())
        .await;

    let mut img = cluster.image_client().await;
    let alice_batch = img
        .submit_image_batch(auth_req(
            &cluster.alice_jwt(),
            ImageBatchRequest {
                game_project: "aurora".into(),
                prompts: vec![ImagePromptSpec {
                    label: "crash".into(),
                    prompt: "SLEEP_FOREVER before crash".into(),
                    ..Default::default()
                }],
                ..Default::default()
            },
        ))
        .await
        .unwrap()
        .into_inner();

    // Give Alice's job time to become RUNNING, then abruptly shut down Alice's worker mid-job
    tokio::time::sleep(Duration::from_millis(200)).await;
    alice.handle.shutdown().await;

    // Alice's watch stream should terminate with FAILED (no controller deadlock!)
    let alice_events = cluster
        .collect_batch_events(
            &cluster.alice_jwt(),
            &alice_batch.batch_id,
            Duration::from_secs(6),
        )
        .await;
    assert!(alice_events.iter().any(|e| e.phase == "FAILED"));

    // Bob's worker remains completely unaffected and completes cleanly
    let bob_batch = img
        .submit_image_batch(auth_req(
            &cluster.bob_jwt(),
            ImageBatchRequest {
                game_project: "aurora".into(),
                prompts: vec![ImagePromptSpec {
                    label: "ok".into(),
                    prompt: "bob healthy shield".into(),
                    ..Default::default()
                }],
                ..Default::default()
            },
        ))
        .await
        .unwrap()
        .into_inner();
    let bob_events = cluster
        .collect_batch_events(
            &cluster.bob_jwt(),
            &bob_batch.batch_id,
            Duration::from_secs(10),
        )
        .await;
    assert!(bob_events.iter().any(|e| e.phase == "COMPLETED"));

    bob.handle.shutdown().await;
    cluster.shutdown().await;
}

#[tokio::test]
async fn e2e_099_employees_yaml_bootstrap_seeds_roster_roles_and_tokens() {
    let tmp = TempDir::new().unwrap();
    let yaml = r#"
workspace_domain: gamecorp.test
policy:
  max_prompts_per_batch: 4
  max_parallel_per_worker: 2
  blocked_prompt_terms:
    - "secret-boss"
employees:
  - worker_id: agy-worker-lead
    employee_email: lead@gamecorp.test
    role: reviewer
    max_concurrency: 2
    worker_token: yaml-tok-lead
  - worker_id: agy-worker-dev1
    employee_email: dev1@gamecorp.test
    role: employee
    max_concurrency: 2
    worker_token: yaml-tok-dev1
"#;
    let emp_cfg = EmployeesConfig::from_yaml_str(yaml).unwrap();
    let mut cfg = TestCluster::default_config(&tmp);
    cfg.auth.allowed_domain = None; // should be inherited from employees.yaml!
    cfg.auth.worker_tokens.clear();
    cfg.auth.reviewer_emails.clear();
    cfg.auth.admin_emails.clear();
    cfg.policy = emp_cfg.policy.clone();
    cfg.employees = Some(emp_cfg);

    let cluster = TestCluster::start_with(tmp, cfg).await;

    // Seeded workers are visible immediately in SQLite before even connecting!
    let lead_jwt = cluster.jwt("lead@gamecorp.test", Role::Employee); // role upgraded from YAML!
    let outsider_jwt = cluster.jwt("someone@other.test", Role::Employee);

    let mut audit = cluster.audit_client().await;
    let list = audit
        .list_workers(auth_req(&lead_jwt, Empty {}))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(list.workers.len(), 2);

    // Domain constraint inherited from YAML rejects other domains
    assert_eq!(
        audit
            .list_workers(auth_req(&outsider_jwt, Empty {}))
            .await
            .unwrap_err()
            .code(),
        tonic::Code::PermissionDenied
    );

    cluster.shutdown().await;
}

#[tokio::test]
async fn e2e_100_security_audit_oauth_code_never_leaks_to_sqlite_or_vault() {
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

    let sentinel_code = "SENTINEL-OAUTH-998877665544332211";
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
                authorization_code: sentinel_code.into(),
            },
        ))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(res.auth_status, "READY");

    // Also run a normal image gen job to generate SQLite rows + vault sidecar
    let mut img = cluster.image_client().await;
    let batch = img
        .submit_image_batch(auth_req(
            &cluster.alice_jwt(),
            ImageBatchRequest {
                game_project: "aurora".into(),
                prompts: vec![ImagePromptSpec {
                    label: "v1".into(),
                    prompt: "clean lantern".into(),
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

    // Scan raw SQLite DB file + WAL file + every file under controller_data for sentinel_code!
    let data_dir = cluster.tmp.path().join("controller_data");
    let mut stack = vec![data_dir];
    let mut scanned_files = 0usize;
    while let Some(dir) = stack.pop() {
        for entry in std::fs::read_dir(dir).unwrap() {
            let entry = entry.unwrap();
            let path = entry.path();
            if path.is_dir() {
                stack.push(path);
            } else if path.is_file() {
                scanned_files += 1;
                let raw = std::fs::read(&path).unwrap();
                let hay = String::from_utf8_lossy(&raw);
                assert!(
                    !hay.contains(sentinel_code),
                    "SECURITY REGRESSION: OAuth code leaked into '{}'",
                    path.display()
                );
            }
        }
    }
    assert!(scanned_files >= 3, "expected sqlite db + asset + sidecar");

    alice.handle.shutdown().await;
    cluster.shutdown().await;
}
