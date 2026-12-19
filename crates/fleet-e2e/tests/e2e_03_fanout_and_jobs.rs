use std::collections::HashMap;
use std::time::Duration;

use fleet_e2e::{auth_req, TestCluster, WorkerSpawnOpts};
use fleet_proto::v1::{AuditQuery, BatchRef, ImageBatchRequest, ImagePromptSpec, JobRef};
use tempfile::TempDir;
use tokio_stream::StreamExt;
use tonic::Code;

#[tokio::test]
async fn e2e_029_single_prompt_streams_full_lifecycle_phases() {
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
                prompts: vec![ImagePromptSpec {
                    label: "hero".into(),
                    prompt: "pixel paladin".into(),
                    reference_asset_ids: Vec::new(),
                    output_subdir: "heroes".into(),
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
            &batch.batch_id,
            Duration::from_secs(10),
        )
        .await;
    let phases: Vec<&str> = events.iter().map(|e| e.phase.as_str()).collect();
    for expected in [
        "QUEUED",
        "RUNNING",
        "GENERATING",
        "ARTIFACT_CAPTURED",
        "COMPLETED",
    ] {
        assert!(
            phases.contains(&expected),
            "expected phase {expected} in {phases:?}"
        );
    }

    alice.handle.shutdown().await;
    cluster.shutdown().await;
}

#[tokio::test]
async fn e2e_030_multi_variant_fanout_respects_concurrency_cap() {
    let cluster = TestCluster::start_default().await;
    let alice = cluster
        .spawn_worker(
            "alice",
            Some("tok-alice"),
            WorkerSpawnOpts {
                max_concurrency: 2,
                ..Default::default()
            },
        )
        .await;

    let mut img = cluster.image_client().await;
    let prompts = (1..=6)
        .map(|i| ImagePromptSpec {
            label: format!("var_{i}"),
            prompt: format!("SLEEP_SHORT monster variant {i}"),
            reference_asset_ids: Vec::new(),
            output_subdir: "monsters".into(),
        })
        .collect();
    let batch = img
        .submit_image_batch(auth_req(
            &cluster.alice_jwt(),
            ImageBatchRequest {
                game_project: "aurora".into(),
                conversation_id: String::new(),
                prompts,
                max_parallel: 2,
                timeout_seconds: 25,
                tags: HashMap::new(),
            },
        ))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(batch.job_ids.len(), 6);

    let events = cluster
        .collect_batch_events(
            &cluster.alice_jwt(),
            &batch.batch_id,
            Duration::from_secs(20),
        )
        .await;
    let completed = events.iter().filter(|e| e.phase == "COMPLETED").count();
    assert_eq!(completed, 6);

    let peak: usize = std::fs::read_to_string(&alice.mock.peak_file)
        .unwrap_or_else(|_| "0".into())
        .trim()
        .parse()
        .unwrap_or(0);
    assert!(
        (1..=2).contains(&peak),
        "peak concurrent jobs must stay <= 2, observed {peak}"
    );

    alice.handle.shutdown().await;
    cluster.shutdown().await;
}

#[tokio::test]
async fn e2e_031_requested_max_parallel_clamped_to_policy_cap() {
    let tmp = TempDir::new().unwrap();
    let mut cfg = TestCluster::default_config(&tmp);
    cfg.policy.max_parallel_per_worker = 1;
    let cluster = TestCluster::start_with(tmp, cfg).await;

    let alice = cluster
        .spawn_worker(
            "alice",
            Some("tok-alice"),
            WorkerSpawnOpts {
                max_concurrency: 4,
                ..Default::default()
            },
        )
        .await;

    let mut img = cluster.image_client().await;
    let prompts = (1..=3)
        .map(|i| ImagePromptSpec {
            label: format!("p{i}"),
            prompt: format!("SLEEP_SHORT tree {i}"),
            reference_asset_ids: Vec::new(),
            output_subdir: String::new(),
        })
        .collect();
    let batch = img
        .submit_image_batch(auth_req(
            &cluster.alice_jwt(),
            ImageBatchRequest {
                game_project: "aurora".into(),
                conversation_id: String::new(),
                prompts,
                max_parallel: 4, // must be clamped to policy=1
                timeout_seconds: 20,
                tags: HashMap::new(),
            },
        ))
        .await
        .unwrap()
        .into_inner();

    let events = cluster
        .collect_batch_events(
            &cluster.alice_jwt(),
            &batch.batch_id,
            Duration::from_secs(15),
        )
        .await;
    assert_eq!(events.iter().filter(|e| e.phase == "COMPLETED").count(), 3);

    let peak: usize = std::fs::read_to_string(&alice.mock.peak_file)
        .unwrap()
        .trim()
        .parse()
        .unwrap();
    assert_eq!(peak, 1, "expected policy clamp to 1, got peak {peak}");

    alice.handle.shutdown().await;
    cluster.shutdown().await;
}

#[tokio::test]
async fn e2e_032_empty_batch_and_blank_prompt_rejected() {
    let cluster = TestCluster::start_default().await;
    let alice = cluster
        .spawn_worker("alice", Some("tok-alice"), WorkerSpawnOpts::default())
        .await;
    let mut img = cluster.image_client().await;

    assert_eq!(
        img.submit_image_batch(auth_req(
            &cluster.alice_jwt(),
            ImageBatchRequest {
                game_project: "aurora".into(),
                prompts: Vec::new(),
                ..Default::default()
            }
        ))
        .await
        .unwrap_err()
        .code(),
        Code::InvalidArgument
    );

    assert_eq!(
        img.submit_image_batch(auth_req(
            &cluster.alice_jwt(),
            ImageBatchRequest {
                game_project: "aurora".into(),
                prompts: vec![ImagePromptSpec {
                    label: "blank".into(),
                    prompt: "   \t  ".into(),
                    ..Default::default()
                }],
                ..Default::default()
            }
        ))
        .await
        .unwrap_err()
        .code(),
        Code::InvalidArgument
    );

    alice.handle.shutdown().await;
    cluster.shutdown().await;
}

#[tokio::test]
async fn e2e_033_batch_exceeding_max_prompts_policy_rejected() {
    let tmp = TempDir::new().unwrap();
    let mut cfg = TestCluster::default_config(&tmp);
    cfg.policy.max_prompts_per_batch = 2;
    let cluster = TestCluster::start_with(tmp, cfg).await;
    let alice = cluster
        .spawn_worker("alice", Some("tok-alice"), WorkerSpawnOpts::default())
        .await;

    let mut img = cluster.image_client().await;
    let prompts = (1..=3)
        .map(|i| ImagePromptSpec {
            label: format!("v{i}"),
            prompt: format!("icon {i}"),
            ..Default::default()
        })
        .collect();
    let err = img
        .submit_image_batch(auth_req(
            &cluster.alice_jwt(),
            ImageBatchRequest {
                game_project: "aurora".into(),
                prompts,
                ..Default::default()
            },
        ))
        .await
        .unwrap_err();
    assert_eq!(err.code(), Code::FailedPrecondition);

    alice.handle.shutdown().await;
    cluster.shutdown().await;
}

#[tokio::test]
async fn e2e_034_blocked_prompt_term_case_insensitive_rejected() {
    let cluster = TestCluster::start_default().await;
    let alice = cluster
        .spawn_worker("alice", Some("tok-alice"), WorkerSpawnOpts::default())
        .await;
    let mut img = cluster.image_client().await;

    let err = img
        .submit_image_batch(auth_req(
            &cluster.alice_jwt(),
            ImageBatchRequest {
                game_project: "aurora".into(),
                prompts: vec![ImagePromptSpec {
                    label: "bad".into(),
                    prompt: "Create FoRbIdDeN-IP dragon".into(),
                    ..Default::default()
                }],
                ..Default::default()
            },
        ))
        .await
        .unwrap_err();
    assert_eq!(err.code(), Code::FailedPrecondition);

    alice.handle.shutdown().await;
    cluster.shutdown().await;
}

#[tokio::test]
async fn e2e_035_unauthenticated_worker_rejects_batch_submission() {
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

    let mut img = cluster.image_client().await;
    let err = img
        .submit_image_batch(auth_req(
            &cluster.alice_jwt(),
            ImageBatchRequest {
                game_project: "aurora".into(),
                prompts: vec![ImagePromptSpec {
                    label: "v1".into(),
                    prompt: "castle".into(),
                    ..Default::default()
                }],
                ..Default::default()
            },
        ))
        .await
        .unwrap_err();
    assert_eq!(err.code(), Code::FailedPrecondition);

    alice.handle.shutdown().await;
    cluster.shutdown().await;
}

#[tokio::test]
async fn e2e_036_late_watch_subscriber_replays_history_and_completes() {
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
                    prompt: "treasure chest".into(),
                    ..Default::default()
                }],
                ..Default::default()
            },
        ))
        .await
        .unwrap()
        .into_inner();

    // First watcher waits until full completion
    let first = cluster
        .collect_batch_events(
            &cluster.alice_jwt(),
            &batch.batch_id,
            Duration::from_secs(10),
        )
        .await;
    assert!(first.iter().any(|e| e.phase == "COMPLETED"));

    // Late subscriber connects AFTER batch finished -> immediately replays history & closes!
    let replayed = cluster
        .collect_batch_events(
            &cluster.alice_jwt(),
            &batch.batch_id,
            Duration::from_secs(3),
        )
        .await;
    assert!(replayed.iter().any(|e| e.phase == "QUEUED"));
    assert!(replayed.iter().any(|e| e.phase == "COMPLETED"));

    alice.handle.shutdown().await;
    cluster.shutdown().await;
}

#[tokio::test]
async fn e2e_037_multiple_concurrent_watchers_receive_all_events() {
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
                    prompt: "SLEEP_SHORT wizard tower".into(),
                    ..Default::default()
                }],
                ..Default::default()
            },
        ))
        .await
        .unwrap()
        .into_inner();

    let mut c1 = cluster.image_client().await;
    let mut c2 = cluster.image_client().await;
    let s1 = c1
        .watch_batch_progress(auth_req(
            &cluster.alice_jwt(),
            BatchRef {
                batch_id: batch.batch_id.clone(),
            },
        ))
        .await
        .unwrap()
        .into_inner();
    let s2 = c2
        .watch_batch_progress(auth_req(
            &cluster.alice_jwt(),
            BatchRef {
                batch_id: batch.batch_id.clone(),
            },
        ))
        .await
        .unwrap()
        .into_inner();

    let (ev1, ev2) = tokio::join!(
        async move {
            let mut v = Vec::new();
            let mut s = s1;
            while let Some(Ok(e)) = s.next().await {
                v.push(e);
            }
            v
        },
        async move {
            let mut v = Vec::new();
            let mut s = s2;
            while let Some(Ok(e)) = s.next().await {
                v.push(e);
            }
            v
        }
    );
    assert!(ev1.iter().any(|e| e.phase == "COMPLETED"));
    assert!(ev2.iter().any(|e| e.phase == "COMPLETED"));
    assert!(ev1.iter().any(|e| e.phase == "ARTIFACT_CAPTURED"));
    assert!(ev2.iter().any(|e| e.phase == "ARTIFACT_CAPTURED"));

    alice.handle.shutdown().await;
    cluster.shutdown().await;
}

#[tokio::test]
async fn e2e_038_conversation_id_persisted_on_jobs_and_assets() {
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
                    prompt: "magic lantern".into(),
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

    let job = cluster
        .server
        .hub
        .store()
        .get_job(&batch.job_ids[0])
        .unwrap()
        .unwrap();
    let expected_conv = format!("conv-alice-{}", batch.job_ids[0]);
    assert_eq!(job.conversation_id.as_deref(), Some(expected_conv.as_str()));

    let mut audit = cluster.audit_client().await;
    let page = audit
        .query_audit_log(auth_req(&cluster.alice_jwt(), AuditQuery::default()))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(page.assets[0].conversation_id, expected_conv);

    alice.handle.shutdown().await;
    cluster.shutdown().await;
}

#[tokio::test]
async fn e2e_039_resume_conversation_forwards_flag_to_agy() {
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
                conversation_id: "existing-conv-777".into(),
                prompts: vec![ImagePromptSpec {
                    label: "v1".into(),
                    prompt: "add mossy texture".into(),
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

    let meta_txt = std::fs::read_to_string(
        alice
            .mock
            .meta_dir
            .join(format!("{}.txt", batch.job_ids[0])),
    )
    .unwrap();
    assert!(
        meta_txt.contains("conv=existing-conv-777"),
        "got {meta_txt}"
    );

    alice.handle.shutdown().await;
    cluster.shutdown().await;
}

#[tokio::test]
async fn e2e_040_cancel_running_job_kills_process_and_frees_slot() {
    let cluster = TestCluster::start_default().await;
    let alice = cluster
        .spawn_worker(
            "alice",
            Some("tok-alice"),
            WorkerSpawnOpts {
                max_concurrency: 1,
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
                        label: "slow".into(),
                        prompt: "SLEEP_FOREVER boss".into(),
                        ..Default::default()
                    },
                    ImagePromptSpec {
                        label: "fast".into(),
                        prompt: "small coin icon".into(),
                        ..Default::default()
                    },
                ],
                max_parallel: 1,
                timeout_seconds: 30,
                ..Default::default()
            },
        ))
        .await
        .unwrap()
        .into_inner();

    // Give job 0 a moment to start running, then cancel it
    tokio::time::sleep(Duration::from_millis(200)).await;
    let st = img
        .cancel_job(auth_req(
            &cluster.alice_jwt(),
            JobRef {
                job_id: batch.job_ids[0].clone(),
            },
        ))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(st.status, "CANCELLED");

    // Job 1 should now proceed and complete once job 0's permit is freed!
    let events = cluster
        .collect_batch_events(
            &cluster.alice_jwt(),
            &batch.batch_id,
            Duration::from_secs(10),
        )
        .await;
    assert!(events
        .iter()
        .any(|e| e.job_id == batch.job_ids[1] && e.phase == "COMPLETED"));

    alice.handle.shutdown().await;
    cluster.shutdown().await;
}

#[tokio::test]
async fn e2e_041_cancel_queued_job_prevents_dispatch() {
    let cluster = TestCluster::start_default().await;
    let alice = cluster
        .spawn_worker(
            "alice",
            Some("tok-alice"),
            WorkerSpawnOpts {
                max_concurrency: 1,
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
                        label: "first".into(),
                        prompt: "SLEEP_SHORT sword".into(),
                        ..Default::default()
                    },
                    ImagePromptSpec {
                        label: "queued_second".into(),
                        prompt: "never run me".into(),
                        ..Default::default()
                    },
                ],
                max_parallel: 1,
                timeout_seconds: 20,
                ..Default::default()
            },
        ))
        .await
        .unwrap()
        .into_inner();

    // Immediately cancel the 2nd job while the 1st job holds the single permit
    let st = img
        .cancel_job(auth_req(
            &cluster.alice_jwt(),
            JobRef {
                job_id: batch.job_ids[1].clone(),
            },
        ))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(st.status, "CANCELLED");

    let events = cluster
        .collect_batch_events(
            &cluster.alice_jwt(),
            &batch.batch_id,
            Duration::from_secs(10),
        )
        .await;
    assert!(events
        .iter()
        .any(|e| e.job_id == batch.job_ids[0] && e.phase == "COMPLETED"));
    assert!(!alice
        .mock
        .meta_dir
        .join(format!("{}.txt", batch.job_ids[1]))
        .exists());

    alice.handle.shutdown().await;
    cluster.shutdown().await;
}

#[tokio::test]
async fn e2e_042_job_timeout_kills_hung_process_and_marks_failed() {
    let cluster = TestCluster::start_default().await;
    let alice = cluster
        .spawn_worker(
            "alice",
            Some("tok-alice"),
            WorkerSpawnOpts {
                max_concurrency: 1,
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
                        label: "hung".into(),
                        prompt: "SLEEP_FOREVER hung".into(),
                        ..Default::default()
                    },
                    ImagePromptSpec {
                        label: "next".into(),
                        prompt: "fast gem".into(),
                        ..Default::default()
                    },
                ],
                max_parallel: 1,
                timeout_seconds: 1,
                ..Default::default()
            },
        ))
        .await
        .unwrap()
        .into_inner();

    let events = cluster
        .collect_batch_events(
            &cluster.alice_jwt(),
            &batch.batch_id,
            Duration::from_secs(10),
        )
        .await;
    let failed_ev = events
        .iter()
        .find(|e| e.job_id == batch.job_ids[0] && e.phase == "FAILED")
        .expect("timed out job should fail");
    assert!(failed_ev.message.contains("timed out"));
    assert!(events
        .iter()
        .any(|e| e.job_id == batch.job_ids[1] && e.phase == "COMPLETED"));

    alice.handle.shutdown().await;
    cluster.shutdown().await;
}

#[tokio::test]
async fn e2e_043_stream_error_and_nonzero_exit_isolated_per_job() {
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
                prompts: vec![
                    ImagePromptSpec {
                        label: "err1".into(),
                        prompt: "STREAM_ERROR broken".into(),
                        ..Default::default()
                    },
                    ImagePromptSpec {
                        label: "err2".into(),
                        prompt: "EXIT_FAIL crash".into(),
                        ..Default::default()
                    },
                    ImagePromptSpec {
                        label: "good".into(),
                        prompt: "healthy slime".into(),
                        ..Default::default()
                    },
                ],
                max_parallel: 2,
                timeout_seconds: 15,
                ..Default::default()
            },
        ))
        .await
        .unwrap()
        .into_inner();

    let events = cluster
        .collect_batch_events(
            &cluster.alice_jwt(),
            &batch.batch_id,
            Duration::from_secs(10),
        )
        .await;
    let f1 = events
        .iter()
        .find(|e| e.job_id == batch.job_ids[0] && e.phase == "FAILED")
        .unwrap();
    assert!(f1.message.contains("simulated agy stream failure"));

    let f2 = events
        .iter()
        .find(|e| e.job_id == batch.job_ids[1] && e.phase == "FAILED")
        .unwrap();
    assert!(f2.message.contains("simulated fatal agy crash"));

    assert!(events
        .iter()
        .any(|e| e.job_id == batch.job_ids[2] && e.phase == "COMPLETED"));

    alice.handle.shutdown().await;
    cluster.shutdown().await;
}
