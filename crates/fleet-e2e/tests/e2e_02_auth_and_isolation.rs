use std::collections::HashMap;
use std::time::Duration;

use fleet_core::auth::Role;
use fleet_e2e::{
    auth_req, dev_header_req, sample_png, TestCluster, WorkerSpawnOpts, DEFAULT_DOMAIN,
    DEFAULT_JWT_SECRET,
};
use fleet_proto::v1::{
    artifact_chunk, ArtifactChunk, ArtifactHeader, AssetRef, AuditQuery, BatchRef, Empty,
    ImageBatchRequest, ImagePromptSpec, JobRef, LoginCodeSubmission, ReviewAssetRequest,
};
use jsonwebtoken::{encode, Algorithm, EncodingKey, Header};
use serde::Serialize;
use tempfile::TempDir;
use tokio_stream::StreamExt;
use tonic::metadata::MetadataValue;
use tonic::{Code, Request};

#[derive(Serialize)]
struct CustomClaims {
    sub: String,
    email: String,
    hd: String,
    role: String,
    exp: usize,
    iss: String,
    aud: String,
}

#[tokio::test]
async fn e2e_015_missing_bearer_jwt_rejected_across_services() {
    let cluster = TestCluster::start_default().await;
    let mut audit = cluster.audit_client().await;
    let mut auth = cluster.auth_client().await;
    let mut img = cluster.image_client().await;

    assert_eq!(
        audit
            .list_workers(Request::new(Empty {}))
            .await
            .unwrap_err()
            .code(),
        Code::Unauthenticated
    );
    assert_eq!(
        auth.start_worker_login(Request::new(Empty {}))
            .await
            .unwrap_err()
            .code(),
        Code::Unauthenticated
    );
    assert_eq!(
        img.cancel_job(Request::new(JobRef {
            job_id: "j1".into()
        }))
        .await
        .unwrap_err()
        .code(),
        Code::Unauthenticated
    );

    cluster.shutdown().await;
}

#[tokio::test]
async fn e2e_016_malformed_or_wrong_signature_jwt_rejected() {
    let cluster = TestCluster::start_default().await;
    let mut audit = cluster.audit_client().await;

    let bad_err = audit
        .list_workers(auth_req("not.a.valid.jwt", Empty {}))
        .await
        .unwrap_err();
    assert_eq!(bad_err.code(), Code::Unauthenticated);

    let forged = encode(
        &Header::new(Algorithm::HS256),
        &CustomClaims {
            sub: format!("alice@{DEFAULT_DOMAIN}"),
            email: format!("alice@{DEFAULT_DOMAIN}"),
            hd: DEFAULT_DOMAIN.into(),
            role: "admin".into(),
            exp: 9_999_999_999,
            iss: "x".into(),
            aud: "y".into(),
        },
        &EncodingKey::from_secret(b"attacker-wrong-secret"),
    )
    .unwrap();
    let forged_err = audit
        .list_workers(auth_req(&forged, Empty {}))
        .await
        .unwrap_err();
    assert_eq!(forged_err.code(), Code::Unauthenticated);

    cluster.shutdown().await;
}

#[tokio::test]
async fn e2e_017_expired_jwt_rejected() {
    let cluster = TestCluster::start_default().await;
    let expired = encode(
        &Header::new(Algorithm::HS256),
        &CustomClaims {
            sub: format!("alice@{DEFAULT_DOMAIN}"),
            email: format!("alice@{DEFAULT_DOMAIN}"),
            hd: DEFAULT_DOMAIN.into(),
            role: "employee".into(),
            exp: 1_000_000,
            iss: "studio".into(),
            aud: "fleet".into(),
        },
        &EncodingKey::from_secret(DEFAULT_JWT_SECRET.as_bytes()),
    )
    .unwrap();

    let mut audit = cluster.audit_client().await;
    let err = audit
        .list_workers(auth_req(&expired, Empty {}))
        .await
        .unwrap_err();
    assert_eq!(err.code(), Code::Unauthenticated);

    cluster.shutdown().await;
}

#[tokio::test]
async fn e2e_018_wrong_audience_or_issuer_rejected() {
    let tmp = TempDir::new().unwrap();
    let mut cfg = TestCluster::default_config(&tmp);
    cfg.auth.expected_audience = Some("agy-fleet-prod".into());
    cfg.auth.expected_issuer = Some("https://accounts.google.com".into());
    let cluster = TestCluster::start_with(tmp, cfg).await;

    let wrong_aud = encode(
        &Header::new(Algorithm::HS256),
        &CustomClaims {
            sub: format!("alice@{DEFAULT_DOMAIN}"),
            email: format!("alice@{DEFAULT_DOMAIN}"),
            hd: DEFAULT_DOMAIN.into(),
            role: "employee".into(),
            exp: 9_999_999_999,
            iss: "https://accounts.google.com".into(),
            aud: "other-app".into(),
        },
        &EncodingKey::from_secret(DEFAULT_JWT_SECRET.as_bytes()),
    )
    .unwrap();

    let mut audit = cluster.audit_client().await;
    assert_eq!(
        audit
            .list_workers(auth_req(&wrong_aud, Empty {}))
            .await
            .unwrap_err()
            .code(),
        Code::Unauthenticated
    );

    // Matching aud + iss succeeds
    let valid_jwt = cluster.alice_jwt();
    assert!(audit
        .list_workers(auth_req(&valid_jwt, Empty {}))
        .await
        .is_ok());

    cluster.shutdown().await;
}

#[tokio::test]
async fn e2e_019_outside_workspace_domain_rejected() {
    let cluster = TestCluster::start_default().await;
    let personal_jwt = cluster.jwt("outsider@gmail.com", Role::Employee);
    let mut audit = cluster.audit_client().await;

    let err = audit
        .list_workers(auth_req(&personal_jwt, Empty {}))
        .await
        .unwrap_err();
    assert_eq!(err.code(), Code::PermissionDenied);

    cluster.shutdown().await;
}

#[tokio::test]
async fn e2e_020_dev_headers_honored_only_when_explicitly_enabled() {
    let strict_cluster = TestCluster::start_default().await;
    let mut audit1 = strict_cluster.audit_client().await;
    assert_eq!(
        audit1
            .list_workers(dev_header_req(
                &format!("alice@{DEFAULT_DOMAIN}"),
                None,
                Empty {}
            ))
            .await
            .unwrap_err()
            .code(),
        Code::Unauthenticated
    );
    strict_cluster.shutdown().await;

    let tmp = TempDir::new().unwrap();
    let mut cfg = TestCluster::default_config(&tmp);
    cfg.auth.allow_dev_headers = true;
    let dev_cluster = TestCluster::start_with(tmp, cfg).await;
    let mut audit2 = dev_cluster.audit_client().await;
    assert!(audit2
        .list_workers(dev_header_req(
            &format!("alice@{DEFAULT_DOMAIN}"),
            None,
            Empty {}
        ))
        .await
        .is_ok());
    dev_cluster.shutdown().await;
}

#[tokio::test]
async fn e2e_021_strict_seat_lock_bob_cannot_start_login_on_alice_worker() {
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

    // Only Alice's worker is online; Bob must get NotFound (never routed onto Alice's container)
    let mut auth = cluster.auth_client().await;
    let err = auth
        .start_worker_login(auth_req(&cluster.bob_jwt(), Empty {}))
        .await
        .unwrap_err();
    assert_eq!(err.code(), Code::NotFound);

    alice.handle.shutdown().await;
    cluster.shutdown().await;
}

#[tokio::test]
async fn e2e_022_strict_seat_lock_bob_cannot_hijack_alice_login_session() {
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

    let hijack = auth
        .submit_login_code(auth_req(
            &cluster.bob_jwt(),
            LoginCodeSubmission {
                login_session_id: ch.login_session_id,
                authorization_code: "VALID-WORKSPACE-CODE".into(),
            },
        ))
        .await
        .unwrap_err();
    assert_eq!(hijack.code(), Code::PermissionDenied);

    alice.handle.shutdown().await;
    cluster.shutdown().await;
}

#[tokio::test]
async fn e2e_023_admin_cannot_borrow_alice_seat_to_run_image_gen() {
    let cluster = TestCluster::start_default().await;
    let alice = cluster
        .spawn_worker("alice", Some("tok-alice"), WorkerSpawnOpts::default())
        .await;

    // Admin has no worker of their own; must NOT borrow Alice's online seat.
    let mut img = cluster.image_client().await;
    let err = img
        .submit_image_batch(auth_req(
            &cluster.admin_jwt(),
            ImageBatchRequest {
                game_project: "aurora".into(),
                conversation_id: String::new(),
                prompts: vec![ImagePromptSpec {
                    label: "v1".into(),
                    prompt: "castle gate".into(),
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
    assert_eq!(err.code(), Code::NotFound);

    alice.handle.shutdown().await;
    cluster.shutdown().await;
}

#[tokio::test]
async fn e2e_024_bob_cannot_cancel_or_watch_alice_batch() {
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
                    label: "slow".into(),
                    prompt: "SLEEP_FOREVER dragon".into(),
                    reference_asset_ids: Vec::new(),
                    output_subdir: String::new(),
                }],
                max_parallel: 1,
                timeout_seconds: 30,
                tags: HashMap::new(),
            },
        ))
        .await
        .unwrap()
        .into_inner();

    assert_eq!(
        img.cancel_job(auth_req(
            &cluster.bob_jwt(),
            JobRef {
                job_id: batch.job_ids[0].clone()
            }
        ))
        .await
        .unwrap_err()
        .code(),
        Code::PermissionDenied
    );
    assert_eq!(
        img.watch_batch_progress(auth_req(
            &cluster.bob_jwt(),
            BatchRef {
                batch_id: batch.batch_id.clone()
            }
        ))
        .await
        .unwrap_err()
        .code(),
        Code::PermissionDenied
    );

    // Clean up Alice's sleeping job
    img.cancel_job(auth_req(
        &cluster.alice_jwt(),
        JobRef {
            job_id: batch.job_ids[0].clone(),
        },
    ))
    .await
    .unwrap();

    alice.handle.shutdown().await;
    cluster.shutdown().await;
}

#[tokio::test]
async fn e2e_025_list_workers_scopes_employee_vs_reviewer_and_admin() {
    let cluster = TestCluster::start_default().await;
    let alice = cluster
        .spawn_worker("alice", Some("tok-alice"), WorkerSpawnOpts::default())
        .await;
    let bob = cluster
        .spawn_worker("bob", Some("tok-bob"), WorkerSpawnOpts::default())
        .await;

    let mut audit = cluster.audit_client().await;
    let alice_list = audit
        .list_workers(auth_req(&cluster.alice_jwt(), Empty {}))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(alice_list.workers.len(), 1);
    assert_eq!(alice_list.workers[0].worker_id, "agy-worker-alice");

    let lead_list = audit
        .list_workers(auth_req(&cluster.lead_jwt(), Empty {}))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(lead_list.workers.len(), 2);

    let admin_list = audit
        .list_workers(auth_req(&cluster.admin_jwt(), Empty {}))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(admin_list.workers.len(), 2);

    alice.handle.shutdown().await;
    bob.handle.shutdown().await;
    cluster.shutdown().await;
}

#[tokio::test]
async fn e2e_026_employee_audit_queries_and_downloads_strictly_scoped_to_self() {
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
                    label: "v1".into(),
                    prompt: "golden goblet".into(),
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
            &batch.batch_id,
            Duration::from_secs(10),
        )
        .await;
    let asset_id = events
        .iter()
        .find_map(|e| e.asset_ids.first().cloned())
        .expect("asset captured");

    let mut audit = cluster.audit_client().await;
    // Bob requests employee_email=alice -> controller overrides filter to bob -> 0 results
    let bob_page = audit
        .query_audit_log(auth_req(
            &cluster.bob_jwt(),
            AuditQuery {
                employee_email: format!("alice@{DEFAULT_DOMAIN}"),
                ..Default::default()
            },
        ))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(bob_page.total_count, 0);

    assert_eq!(
        audit
            .get_asset(auth_req(
                &cluster.bob_jwt(),
                AssetRef {
                    asset_id: asset_id.clone()
                }
            ))
            .await
            .unwrap_err()
            .code(),
        Code::PermissionDenied
    );
    assert_eq!(
        audit
            .download_asset(auth_req(&cluster.bob_jwt(), AssetRef { asset_id }))
            .await
            .unwrap_err()
            .code(),
        Code::PermissionDenied
    );

    alice.handle.shutdown().await;
    cluster.shutdown().await;
}

#[tokio::test]
async fn e2e_027_reviewer_and_admin_can_audit_download_and_review_all_employees() {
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
                    label: "v1".into(),
                    prompt: "crystal wand".into(),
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
            &batch.batch_id,
            Duration::from_secs(10),
        )
        .await;
    let asset_id = events
        .iter()
        .find_map(|e| e.asset_ids.first().cloned())
        .unwrap();

    let mut audit = cluster.audit_client().await;
    // Reviewer downloads & approves
    let mut dl = audit
        .download_asset(auth_req(
            &cluster.lead_jwt(),
            AssetRef {
                asset_id: asset_id.clone(),
            },
        ))
        .await
        .unwrap()
        .into_inner();
    let mut bytes = Vec::new();
    while let Some(c) = dl.next().await {
        bytes.extend_from_slice(&c.unwrap().data);
    }
    assert!(bytes.starts_with(b"\x89PNG"));

    let rev = audit
        .review_asset(auth_req(
            &cluster.lead_jwt(),
            ReviewAssetRequest {
                asset_id: asset_id.clone(),
                review_status: "APPROVED".into(),
                review_note: "lgtm".into(),
            },
        ))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(rev.review_status, "APPROVED");

    // Admin can also view and override review
    let rev2 = audit
        .review_asset(auth_req(
            &cluster.admin_jwt(),
            ReviewAssetRequest {
                asset_id,
                review_status: "REJECTED".into(),
                review_note: "needs rework".into(),
            },
        ))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(rev2.review_status, "REJECTED");
    assert_eq!(rev2.reviewed_by, format!("admin@{DEFAULT_DOMAIN}"));

    alice.handle.shutdown().await;
    cluster.shutdown().await;
}

#[tokio::test]
async fn e2e_028_employee_cannot_review_and_worker_cannot_spoof_email() {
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
                    label: "v1".into(),
                    prompt: "iron axe".into(),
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
            &batch.batch_id,
            Duration::from_secs(10),
        )
        .await;
    let asset_id = events
        .iter()
        .find_map(|e| e.asset_ids.first().cloned())
        .unwrap();

    let mut audit = cluster.audit_client().await;
    assert_eq!(
        audit
            .review_asset(auth_req(
                &cluster.alice_jwt(),
                ReviewAssetRequest {
                    asset_id,
                    review_status: "APPROVED".into(),
                    review_note: "self approve".into(),
                }
            ))
            .await
            .unwrap_err()
            .code(),
        Code::PermissionDenied
    );

    // Worker tries to upload artifact claiming employee_email = bob
    let mut tunnel = cluster.tunnel_client().await;
    let png = sample_png(16, 16);
    let chunks = vec![
        ArtifactChunk {
            payload: Some(artifact_chunk::Payload::Header(ArtifactHeader {
                worker_id: "agy-worker-alice".into(),
                employee_email: format!("bob@{DEFAULT_DOMAIN}"),
                job_id: String::new(),
                batch_id: String::new(),
                game_project: "aurora".into(),
                conversation_id: String::new(),
                prompt_excerpt: "spoof".into(),
                tool_args_json: "{}".into(),
                filename: "spoof.png".into(),
                mime_type: "image/png".into(),
                expected_sha256: String::new(),
            })),
        },
        ArtifactChunk {
            payload: Some(artifact_chunk::Payload::Data(png)),
        },
    ];
    let mut req = Request::new(tokio_stream::iter(chunks));
    req.metadata_mut()
        .insert("x-worker-token", MetadataValue::from_static("tok-alice"));
    assert_eq!(
        tunnel.upload_artifact(req).await.unwrap_err().code(),
        Code::PermissionDenied
    );

    alice.handle.shutdown().await;
    cluster.shutdown().await;
}
