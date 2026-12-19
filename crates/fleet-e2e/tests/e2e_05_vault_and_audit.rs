use std::collections::HashMap;
use std::os::unix::fs::PermissionsExt;
use std::time::Duration;

use fleet_controller::FleetServer;
use fleet_core::vault::sha256_hex;
use fleet_e2e::{
    auth_req, sample_jpeg, sample_png, sample_webp, TestCluster, WorkerSpawnOpts, DEFAULT_DOMAIN,
};
use fleet_proto::v1::{
    artifact_chunk, ArtifactChunk, ArtifactHeader, AssetRef, AuditQuery, ImageBatchRequest,
    ImagePromptSpec, ReviewAssetRequest,
};
use tempfile::TempDir;
use tokio_stream::StreamExt;
use tonic::metadata::MetadataValue;
use tonic::{Code, Request};

#[allow(clippy::too_many_arguments, clippy::result_large_err)]
async fn upload_raw_artifact(
    cluster: &TestCluster,
    worker_id: &str,
    worker_token: &str,
    employee_email: &str,
    game_project: &str,
    filename: &str,
    prompt_excerpt: &str,
    bytes: Vec<u8>,
    expected_sha256: String,
) -> Result<fleet_proto::v1::ArtifactReceipt, tonic::Status> {
    let mut tunnel = cluster.tunnel_client().await;
    let mut chunks = vec![ArtifactChunk {
        payload: Some(artifact_chunk::Payload::Header(ArtifactHeader {
            worker_id: worker_id.into(),
            employee_email: employee_email.into(),
            job_id: String::new(),
            batch_id: String::new(),
            game_project: game_project.into(),
            conversation_id: "conv-upload".into(),
            prompt_excerpt: prompt_excerpt.into(),
            tool_args_json: "{}".into(),
            filename: filename.into(),
            mime_type: String::new(),
            expected_sha256,
        })),
    }];
    for part in bytes.chunks(32 * 1024) {
        chunks.push(ArtifactChunk {
            payload: Some(artifact_chunk::Payload::Data(part.to_vec())),
        });
    }
    let mut req = Request::new(tokio_stream::iter(chunks));
    req.metadata_mut().insert(
        "x-worker-token",
        MetadataValue::try_from(worker_token).unwrap(),
    );
    tunnel.upload_artifact(req).await.map(|r| r.into_inner())
}

#[tokio::test]
async fn e2e_058_atomic_png_has_exact_sha256_readonly_perms_and_sidecar() {
    let cluster = TestCluster::start_default().await;
    let alice = cluster
        .spawn_worker("alice", Some("tok-alice"), WorkerSpawnOpts::default())
        .await;

    let png = sample_png(128, 64);
    let expected = sha256_hex(&png);
    let receipt = upload_raw_artifact(
        &cluster,
        "agy-worker-alice",
        "tok-alice",
        &format!("alice@{DEFAULT_DOMAIN}"),
        "aurora",
        "shield.png",
        "wooden buckler",
        png.clone(),
        expected.clone(),
    )
    .await
    .unwrap();

    assert_eq!(receipt.sha256, expected);
    assert_eq!(receipt.byte_size, png.len() as i64);

    let full_path = cluster
        .server
        .hub
        .vault()
        .resolve_safe_path(&receipt.rel_path)
        .unwrap();
    let mode = std::fs::metadata(&full_path).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o444, "vault asset must be read-only 0444");

    let sidecar = full_path.with_extension("audit.json");
    assert!(sidecar.exists());
    let sidecar_json: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&sidecar).unwrap()).unwrap();
    assert_eq!(sidecar_json["sha256"], expected);
    assert_eq!(sidecar_json["width"], 128);
    assert_eq!(sidecar_json["height"], 64);

    alice.handle.shutdown().await;
    cluster.shutdown().await;
}

#[tokio::test]
async fn e2e_059_jpeg_and_webp_detect_exact_mime_and_dimensions() {
    let cluster = TestCluster::start_default().await;
    let alice = cluster
        .spawn_worker("alice", Some("tok-alice"), WorkerSpawnOpts::default())
        .await;

    let jpg = sample_jpeg(320, 200);
    let jpg_r = upload_raw_artifact(
        &cluster,
        "agy-worker-alice",
        "tok-alice",
        &format!("alice@{DEFAULT_DOMAIN}"),
        "aurora",
        "bg.jpg",
        "sunset skybox",
        jpg,
        String::new(),
    )
    .await
    .unwrap();

    let webp = sample_webp(512, 256);
    let webp_r = upload_raw_artifact(
        &cluster,
        "agy-worker-alice",
        "tok-alice",
        &format!("alice@{DEFAULT_DOMAIN}"),
        "aurora",
        "prop.webp",
        "crate prop",
        webp,
        String::new(),
    )
    .await
    .unwrap();

    let mut audit = cluster.audit_client().await;
    let jm = audit
        .get_asset(auth_req(
            &cluster.alice_jwt(),
            AssetRef {
                asset_id: jpg_r.asset_id,
            },
        ))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(jm.mime_type, "image/jpeg");
    assert_eq!((jm.width, jm.height), (320, 200));

    let wm = audit
        .get_asset(auth_req(
            &cluster.alice_jwt(),
            AssetRef {
                asset_id: webp_r.asset_id,
            },
        ))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(wm.mime_type, "image/webp");
    assert_eq!((wm.width, wm.height), (512, 256));

    alice.handle.shutdown().await;
    cluster.shutdown().await;
}

#[tokio::test]
async fn e2e_060_large_multichunk_upload_and_download_bit_exact() {
    let cluster = TestCluster::start_default().await;
    let alice = cluster
        .spawn_worker("alice", Some("tok-alice"), WorkerSpawnOpts::default())
        .await;

    let mut big_png = sample_png(1024, 1024);
    big_png.extend((0..300_000).map(|i| (i % 251) as u8));
    let expected_sha = sha256_hex(&big_png);

    let receipt = upload_raw_artifact(
        &cluster,
        "agy-worker-alice",
        "tok-alice",
        &format!("alice@{DEFAULT_DOMAIN}"),
        "aurora",
        "atlas_4k.png",
        "large atlas",
        big_png.clone(),
        expected_sha.clone(),
    )
    .await
    .unwrap();

    let mut audit = cluster.audit_client().await;
    let mut dl = audit
        .download_asset(auth_req(
            &cluster.alice_jwt(),
            AssetRef {
                asset_id: receipt.asset_id,
            },
        ))
        .await
        .unwrap()
        .into_inner();
    let mut got = Vec::new();
    let mut chunk_count = 0;
    while let Some(c) = dl.next().await {
        chunk_count += 1;
        got.extend_from_slice(&c.unwrap().data);
    }
    assert!(chunk_count >= 4, "expected multi-chunk stream");
    assert_eq!(got, big_png);
    assert_eq!(sha256_hex(&got), expected_sha);

    alice.handle.shutdown().await;
    cluster.shutdown().await;
}

#[tokio::test]
async fn e2e_061_mismatched_sha256_rejected_with_no_tmp_or_db_leaks() {
    let cluster = TestCluster::start_default().await;
    let alice = cluster
        .spawn_worker("alice", Some("tok-alice"), WorkerSpawnOpts::default())
        .await;

    let err = upload_raw_artifact(
        &cluster,
        "agy-worker-alice",
        "tok-alice",
        &format!("alice@{DEFAULT_DOMAIN}"),
        "aurora",
        "corrupt.png",
        "bad checksum",
        sample_png(16, 16),
        "0000000000000000000000000000000000000000000000000000000000000000".into(),
    )
    .await
    .unwrap_err();
    assert_eq!(err.code(), Code::DataLoss);

    let mut audit = cluster.audit_client().await;
    let page = audit
        .query_audit_log(auth_req(&cluster.alice_jwt(), AuditQuery::default()))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(page.total_count, 0);

    let tmp_entries: Vec<_> =
        std::fs::read_dir(cluster.server.hub.vault().assets_root().join(".tmp"))
            .unwrap()
            .collect();
    assert!(tmp_entries.is_empty(), "expected clean .tmp dir");

    alice.handle.shutdown().await;
    cluster.shutdown().await;
}

#[tokio::test]
async fn e2e_062_empty_and_oversized_artifacts_rejected() {
    let tmp = TempDir::new().unwrap();
    let mut cfg = TestCluster::default_config(&tmp);
    cfg.max_asset_bytes = Some(1024);
    let cluster = TestCluster::start_with(tmp, cfg).await;
    let alice = cluster
        .spawn_worker("alice", Some("tok-alice"), WorkerSpawnOpts::default())
        .await;

    let empty_err = upload_raw_artifact(
        &cluster,
        "agy-worker-alice",
        "tok-alice",
        &format!("alice@{DEFAULT_DOMAIN}"),
        "aurora",
        "empty.png",
        "empty",
        Vec::new(),
        String::new(),
    )
    .await
    .unwrap_err();
    assert_eq!(empty_err.code(), Code::InvalidArgument);

    let big_err = upload_raw_artifact(
        &cluster,
        "agy-worker-alice",
        "tok-alice",
        &format!("alice@{DEFAULT_DOMAIN}"),
        "aurora",
        "huge.png",
        "too big",
        vec![7u8; 2048],
        String::new(),
    )
    .await
    .unwrap_err();
    assert_eq!(big_err.code(), Code::FailedPrecondition);

    alice.handle.shutdown().await;
    cluster.shutdown().await;
}

#[tokio::test]
async fn e2e_063_path_traversal_in_project_and_filename_sanitized() {
    let cluster = TestCluster::start_default().await;
    let alice = cluster
        .spawn_worker("alice", Some("tok-alice"), WorkerSpawnOpts::default())
        .await;

    let receipt = upload_raw_artifact(
        &cluster,
        "agy-worker-alice",
        "tok-alice",
        &format!("alice@{DEFAULT_DOMAIN}"),
        "../../etc/passwd",
        "../../../evil.png",
        "sanitization check",
        sample_png(32, 32),
        String::new(),
    )
    .await
    .unwrap();

    assert!(!receipt.rel_path.contains(".."));
    let full = cluster
        .server
        .hub
        .vault()
        .resolve_safe_path(&receipt.rel_path)
        .unwrap();
    assert!(full.starts_with(cluster.server.hub.vault().assets_root()));
    assert!(full.is_file());

    alice.handle.shutdown().await;
    cluster.shutdown().await;
}

#[tokio::test]
async fn e2e_064_query_audit_log_filters_by_project_employee_status_and_search() {
    let cluster = TestCluster::start_default().await;
    let alice = cluster
        .spawn_worker("alice", Some("tok-alice"), WorkerSpawnOpts::default())
        .await;
    let bob = cluster
        .spawn_worker("bob", Some("tok-bob"), WorkerSpawnOpts::default())
        .await;

    let r1 = upload_raw_artifact(
        &cluster,
        "agy-worker-alice",
        "tok-alice",
        &format!("alice@{DEFAULT_DOMAIN}"),
        "aurora",
        "a.png",
        "Ice Dragon Boss",
        sample_png(32, 32),
        String::new(),
    )
    .await
    .unwrap();
    let _r2 = upload_raw_artifact(
        &cluster,
        "agy-worker-bob",
        "tok-bob",
        &format!("bob@{DEFAULT_DOMAIN}"),
        "nebula",
        "b.png",
        "Space Ship Hull",
        sample_png(32, 32),
        String::new(),
    )
    .await
    .unwrap();

    let mut audit = cluster.audit_client().await;
    audit
        .review_asset(auth_req(
            &cluster.lead_jwt(),
            ReviewAssetRequest {
                asset_id: r1.asset_id.clone(),
                review_status: "APPROVED".into(),
                review_note: "good".into(),
            },
        ))
        .await
        .unwrap();

    // Combined filter: project + employee + status + case-insensitive prompt search
    let page = audit
        .query_audit_log(auth_req(
            &cluster.lead_jwt(),
            AuditQuery {
                game_project: "aurora".into(),
                employee_email: format!("alice@{DEFAULT_DOMAIN}"),
                review_status: "APPROVED".into(),
                search_prompt: "dragon".into(),
                ..Default::default()
            },
        ))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(page.total_count, 1);
    assert_eq!(page.assets[0].asset_id, r1.asset_id);

    alice.handle.shutdown().await;
    bob.handle.shutdown().await;
    cluster.shutdown().await;
}

#[tokio::test]
async fn e2e_065_query_audit_log_pagination_returns_non_overlapping_pages() {
    let cluster = TestCluster::start_default().await;
    let alice = cluster
        .spawn_worker("alice", Some("tok-alice"), WorkerSpawnOpts::default())
        .await;

    for i in 0..5 {
        upload_raw_artifact(
            &cluster,
            "agy-worker-alice",
            "tok-alice",
            &format!("alice@{DEFAULT_DOMAIN}"),
            "aurora",
            &format!("p{i}.png"),
            &format!("prompt number {i}"),
            sample_png(16, 16),
            String::new(),
        )
        .await
        .unwrap();
    }

    let mut audit = cluster.audit_client().await;
    let p1 = audit
        .query_audit_log(auth_req(
            &cluster.alice_jwt(),
            AuditQuery {
                limit: 2,
                offset: 0,
                ..Default::default()
            },
        ))
        .await
        .unwrap()
        .into_inner();
    let p2 = audit
        .query_audit_log(auth_req(
            &cluster.alice_jwt(),
            AuditQuery {
                limit: 2,
                offset: 2,
                ..Default::default()
            },
        ))
        .await
        .unwrap()
        .into_inner();
    let p3 = audit
        .query_audit_log(auth_req(
            &cluster.alice_jwt(),
            AuditQuery {
                limit: 2,
                offset: 4,
                ..Default::default()
            },
        ))
        .await
        .unwrap()
        .into_inner();

    assert_eq!(p1.total_count, 5);
    assert_eq!(p1.assets.len(), 2);
    assert_eq!(p2.assets.len(), 2);
    assert_eq!(p3.assets.len(), 1);
    let ids: std::collections::HashSet<_> = p1
        .assets
        .iter()
        .chain(&p2.assets)
        .chain(&p3.assets)
        .map(|a| a.asset_id.clone())
        .collect();
    assert_eq!(ids.len(), 5);

    alice.handle.shutdown().await;
    cluster.shutdown().await;
}

#[tokio::test]
async fn e2e_066_review_asset_transitions_and_error_codes() {
    let cluster = TestCluster::start_default().await;
    let alice = cluster
        .spawn_worker("alice", Some("tok-alice"), WorkerSpawnOpts::default())
        .await;

    let r = upload_raw_artifact(
        &cluster,
        "agy-worker-alice",
        "tok-alice",
        &format!("alice@{DEFAULT_DOMAIN}"),
        "aurora",
        "helm.png",
        "steel helmet",
        sample_png(32, 32),
        String::new(),
    )
    .await
    .unwrap();

    let mut audit = cluster.audit_client().await;
    let approved = audit
        .review_asset(auth_req(
            &cluster.lead_jwt(),
            ReviewAssetRequest {
                asset_id: r.asset_id.clone(),
                review_status: "APPROVED".into(),
                review_note: "looks sharp".into(),
            },
        ))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(approved.review_status, "APPROVED");
    assert!(!approved.reviewed_at.is_empty());

    let rejected = audit
        .review_asset(auth_req(
            &cluster.lead_jwt(),
            ReviewAssetRequest {
                asset_id: r.asset_id.clone(),
                review_status: "REJECTED".into(),
                review_note: "clipping issue".into(),
            },
        ))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(rejected.review_status, "REJECTED");
    assert_eq!(rejected.review_note, "clipping issue");

    assert_eq!(
        audit
            .review_asset(auth_req(
                &cluster.lead_jwt(),
                ReviewAssetRequest {
                    asset_id: r.asset_id,
                    review_status: "BOGUS".into(),
                    review_note: String::new(),
                }
            ))
            .await
            .unwrap_err()
            .code(),
        Code::InvalidArgument
    );
    assert_eq!(
        audit
            .review_asset(auth_req(
                &cluster.lead_jwt(),
                ReviewAssetRequest {
                    asset_id: "missing-asset-id".into(),
                    review_status: "APPROVED".into(),
                    review_note: String::new(),
                }
            ))
            .await
            .unwrap_err()
            .code(),
        Code::NotFound
    );

    alice.handle.shutdown().await;
    cluster.shutdown().await;
}

#[tokio::test]
async fn e2e_067_controller_restart_preserves_sqlite_and_vault_files() {
    let tmp = TempDir::new().unwrap();
    let cfg = TestCluster::default_config(&tmp);
    let data_dir = cfg.data_dir.clone();

    let server1 = FleetServer::start(cfg.clone()).await.unwrap();
    let cluster1_url = format!("http://{}", server1.grpc_addr);
    let alice_jwt = server1
        .hub
        .auth()
        .issue_hs256_token(
            &format!("alice@{DEFAULT_DOMAIN}"),
            fleet_core::auth::Role::Employee,
            3600,
        )
        .unwrap();

    server1
        .hub
        .store()
        .upsert_worker(
            "agy-worker-alice",
            &format!("alice@{DEFAULT_DOMAIN}"),
            2,
            "READY",
            "ONLINE",
            Some("2.0"),
        )
        .unwrap();
    let png = sample_png(40, 20);
    let receipt = server1
        .hub
        .ingest_artifact(
            ArtifactHeader {
                worker_id: "agy-worker-alice".into(),
                employee_email: format!("alice@{DEFAULT_DOMAIN}"),
                job_id: String::new(),
                batch_id: String::new(),
                game_project: "aurora".into(),
                conversation_id: "c1".into(),
                prompt_excerpt: "persisted gem".into(),
                tool_args_json: "{}".into(),
                filename: "gem.png".into(),
                mime_type: "image/png".into(),
                expected_sha256: sha256_hex(&png),
            },
            png.clone(),
        )
        .await
        .unwrap();
    let _ = cluster1_url;
    server1.shutdown().await;

    // Restart completely fresh controller pointing at the same data_dir
    let mut cfg2 = cfg;
    cfg2.data_dir = data_dir;
    let server2 = FleetServer::start(cfg2).await.unwrap();
    let mut audit = fleet_proto::v1::audit_service_client::AuditServiceClient::connect(format!(
        "http://{}",
        server2.grpc_addr
    ))
    .await
    .unwrap();

    let got = audit
        .get_asset(auth_req(
            &alice_jwt,
            AssetRef {
                asset_id: receipt.asset_id.clone(),
            },
        ))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(got.prompt_excerpt, "persisted gem");

    let mut dl = audit
        .download_asset(auth_req(
            &alice_jwt,
            AssetRef {
                asset_id: receipt.asset_id,
            },
        ))
        .await
        .unwrap()
        .into_inner();
    let mut bytes = Vec::new();
    while let Some(c) = dl.next().await {
        bytes.extend_from_slice(&c.unwrap().data);
    }
    assert_eq!(bytes, png);

    server2.shutdown().await;
}

#[tokio::test]
async fn e2e_068_sqlite_wal_mode_verified_under_concurrent_traffic() {
    let cluster = TestCluster::start_default().await;
    assert_eq!(
        cluster
            .server
            .hub
            .store()
            .journal_mode()
            .unwrap()
            .to_lowercase(),
        "wal"
    );
    let alice = cluster
        .spawn_worker("alice", Some("tok-alice"), WorkerSpawnOpts::default())
        .await;

    let mut tasks = Vec::new();
    for i in 0..6 {
        let grpc_url = cluster.grpc_url.clone();
        let jwt = cluster.alice_jwt();
        tasks.push(tokio::spawn(async move {
            let mut tunnel =
                fleet_proto::v1::worker_tunnel_service_client::WorkerTunnelServiceClient::connect(
                    grpc_url.clone(),
                )
                .await
                .unwrap();
            let png = sample_png(16, 16);
            let mut req = Request::new(tokio_stream::iter(vec![
                ArtifactChunk {
                    payload: Some(artifact_chunk::Payload::Header(ArtifactHeader {
                        worker_id: "agy-worker-alice".into(),
                        employee_email: format!("alice@{DEFAULT_DOMAIN}"),
                        job_id: String::new(),
                        batch_id: String::new(),
                        game_project: "aurora".into(),
                        conversation_id: String::new(),
                        prompt_excerpt: format!("concurrent {i}"),
                        tool_args_json: "{}".into(),
                        filename: format!("c{i}.png"),
                        mime_type: "image/png".into(),
                        expected_sha256: sha256_hex(&png),
                    })),
                },
                ArtifactChunk {
                    payload: Some(artifact_chunk::Payload::Data(png)),
                },
            ]));
            req.metadata_mut()
                .insert("x-worker-token", MetadataValue::from_static("tok-alice"));
            tunnel.upload_artifact(req).await.unwrap();

            let mut audit =
                fleet_proto::v1::audit_service_client::AuditServiceClient::connect(grpc_url)
                    .await
                    .unwrap();
            audit
                .query_audit_log(auth_req(&jwt, AuditQuery::default()))
                .await
                .unwrap();
        }));
    }
    for t in tasks {
        t.await.unwrap();
    }

    let mut audit = cluster.audit_client().await;
    let page = audit
        .query_audit_log(auth_req(&cluster.alice_jwt(), AuditQuery::default()))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(page.total_count, 6);

    alice.handle.shutdown().await;
    cluster.shutdown().await;
}

#[tokio::test]
async fn e2e_069_identical_png_bytes_get_distinct_audit_records_with_shared_sha256() {
    let cluster = TestCluster::start_default().await;
    let alice = cluster
        .spawn_worker("alice", Some("tok-alice"), WorkerSpawnOpts::default())
        .await;

    let same_png = sample_png(48, 48);
    let r1 = upload_raw_artifact(
        &cluster,
        "agy-worker-alice",
        "tok-alice",
        &format!("alice@{DEFAULT_DOMAIN}"),
        "aurora",
        "one.png",
        "first prompt",
        same_png.clone(),
        String::new(),
    )
    .await
    .unwrap();
    let r2 = upload_raw_artifact(
        &cluster,
        "agy-worker-alice",
        "tok-alice",
        &format!("alice@{DEFAULT_DOMAIN}"),
        "aurora",
        "two.png",
        "second prompt",
        same_png,
        String::new(),
    )
    .await
    .unwrap();

    assert_ne!(r1.asset_id, r2.asset_id);
    assert_eq!(r1.sha256, r2.sha256);

    alice.handle.shutdown().await;
    cluster.shutdown().await;
}

#[tokio::test]
async fn e2e_070_reference_asset_ids_persisted_and_forwarded_to_worker() {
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
                    label: "derived".into(),
                    prompt: "armor recolor".into(),
                    reference_asset_ids: vec!["ref-asset-001".into(), "ref-asset-002".into()],
                    output_subdir: String::new(),
                }],
                max_parallel: 1,
                timeout_seconds: 15,
                tags: HashMap::new(),
                conversation_id: String::new(),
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
    assert!(job.reference_ids_json.contains("ref-asset-001"));
    assert!(job.reference_ids_json.contains("ref-asset-002"));

    let meta_txt = std::fs::read_to_string(
        alice
            .mock
            .meta_dir
            .join(format!("{}.txt", batch.job_ids[0])),
    )
    .unwrap();
    assert!(
        meta_txt.contains("refs=ref-asset-001,ref-asset-002"),
        "got {meta_txt}"
    );

    alice.handle.shutdown().await;
    cluster.shutdown().await;
}
