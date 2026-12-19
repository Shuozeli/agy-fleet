use std::collections::{HashMap, HashSet};
use std::path::Path;
use std::time::Duration;

use axum::body::Body;
use axum::routing::get;
use axum::Router;
use base64::Engine as _;
use fleet_e2e::{TestCluster, WorkerSpawnOpts};
use fleet_proto::v1::pool_service_client::PoolServiceClient;
use fleet_proto::v1::{Empty, ImagePromptSpec, PoolBatchRef, PoolBatchRequest, PoolJobRef};
use http::Request as HttpRequest;
use http_body_util::BodyExt;
use tempfile::TempDir;
use tokio::net::TcpListener;
use tokio::time::sleep;
use tokio_stream::StreamExt;
use tower::ServiceExt;

fn prompt(label: &str, text: &str) -> ImagePromptSpec {
    ImagePromptSpec {
        label: label.into(),
        prompt: text.into(),
        reference_asset_ids: Vec::new(),
        output_subdir: String::new(),
    }
}

async fn pool_client(cluster: &TestCluster) -> PoolServiceClient<tonic::transport::Channel> {
    PoolServiceClient::connect(cluster.grpc_url.clone())
        .await
        .unwrap()
}

async fn call_json(
    app: &Router,
    method: &str,
    uri: &str,
    body: Option<serde_json::Value>,
) -> (http::StatusCode, serde_json::Value) {
    let mut builder = HttpRequest::builder().method(method).uri(uri);
    let body = match body {
        Some(v) => {
            builder = builder.header("content-type", "application/json");
            Body::from(v.to_string())
        }
        None => Body::empty(),
    };
    let resp = app
        .clone()
        .oneshot(builder.body(body).unwrap())
        .await
        .unwrap();
    let status = resp.status();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    let json = serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null);
    (status, json)
}

async fn wait_for_generation(app: &Router, id: &str) -> serde_json::Value {
    let mut last = serde_json::Value::Null;
    for _ in 0..200 {
        let (code, json) =
            call_json(app, "GET", &format!("/v1/images/generations/{id}"), None).await;
        assert_eq!(code, http::StatusCode::OK);
        if json["status"] != "processing" {
            return json;
        }
        last = json;
        sleep(Duration::from_millis(50)).await;
    }
    panic!("generation {id} did not finish; last={last}");
}

fn recorded_reference_files(meta: &str) -> Vec<(usize, String)> {
    meta.lines()
        .filter_map(|line| {
            let rest = line.strip_prefix("ref_exists=yes:")?;
            let (size, path) = rest.split_once(':')?;
            Some((size.parse::<usize>().ok()?, path.to_string()))
        })
        .collect()
}

#[tokio::test]
async fn e2e_090_pool_grpc_shards_each_prompt_across_three_shared_workers_without_auth() {
    let tmp = TempDir::new().unwrap();
    let mut cfg = TestCluster::default_config(&tmp);
    cfg.policy.max_prompts_per_batch = 12;
    let cluster = TestCluster::start_with(tmp, cfg).await;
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
    let bob = cluster
        .spawn_worker(
            "bob",
            Some("tok-bob"),
            WorkerSpawnOpts {
                max_concurrency: 2,
                ..Default::default()
            },
        )
        .await;
    let carol = cluster
        .spawn_worker(
            "carol",
            Some("tok-carol"),
            WorkerSpawnOpts {
                max_concurrency: 2,
                ..Default::default()
            },
        )
        .await;

    // Deliberately no Authorization / dev headers: PoolService is unauthenticated.
    let mut client = pool_client(&cluster).await;
    let handle = client
        .submit_pool_batch(PoolBatchRequest {
            game_project: "pool-e2e".into(),
            conversation_id: String::new(),
            prompts: (1..=9)
                .map(|i| {
                    prompt(
                        &format!("shard_{i}"),
                        &format!("SLEEP_SHORT shared pool shard {i}"),
                    )
                })
                .collect(),
            timeout_seconds: 25,
            tags: HashMap::new(),
            client_label: "render-farm".into(),
            reference_images: Vec::new(),
        })
        .await
        .unwrap()
        .into_inner();
    assert_eq!(handle.job_ids.len(), 9);
    assert_eq!(handle.jobs.len(), 9);
    assert_eq!(handle.client_label, "render-farm");

    // With 3 workers x 2 slots = 6 pool slots, at most 6 shards run immediately;
    // the reset must already be queued or running, never rejected.
    let initial_running = handle.jobs.iter().filter(|j| j.status == "RUNNING").count();
    let initial_queued = handle.jobs.iter().filter(|j| j.status == "QUEUED").count();
    assert_eq!(initial_running + initial_queued, 9);
    assert!(
        initial_running <= 6,
        "expected <=6 immediately running shards, got {initial_running}"
    );
    assert!(
        initial_queued >= 3,
        "expected >=3 queued shards, got {initial_queued}"
    );

    let mut watch = client
        .watch_pool_batch_progress(PoolBatchRef {
            batch_id: handle.batch_id.clone(),
        })
        .await
        .unwrap()
        .into_inner();
    let events = tokio::time::timeout(Duration::from_secs(25), async {
        let mut events = Vec::new();
        while let Some(item) = watch.next().await {
            events.push(item.unwrap());
        }
        events
    })
    .await
    .expect("pool batch progress stream should close after all shards finish");

    let completed_events = events.iter().filter(|e| e.phase == "COMPLETED").count();
    assert_eq!(completed_events, 9, "expected 9 COMPLETED progress events");
    assert!(events.iter().any(|e| e.phase == "ARTIFACT_CAPTURED"));

    let mut per_worker: HashMap<String, usize> = HashMap::new();
    for job_id in &handle.job_ids {
        let status = client
            .get_pool_job(PoolJobRef {
                job_id: job_id.clone(),
            })
            .await
            .unwrap()
            .into_inner();
        assert_eq!(status.status, "COMPLETED", "job {job_id}: {status:?}");
        assert_eq!(status.attempt, 1);
        assert_eq!(status.error_message, "");
        assert!(!status.worker_id.is_empty());
        assert!(!status.conversation_id.is_empty());
        assert_eq!(
            status.assets.len(),
            1,
            "each shard should produce one audited asset"
        );
        assert!(status.assets[0].signed_download_url.contains("/files/"));
        *per_worker.entry(status.worker_id.clone()).or_default() += 1;
    }
    assert_eq!(
        per_worker.len(),
        3,
        "all three workers should have been used"
    );
    let mut total_checked = 0;
    for w in ["agy-worker-alice", "agy-worker-bob", "agy-worker-carol"] {
        let n = per_worker.get(w).copied().unwrap_or(0);
        assert!(
            n >= 2,
            "each worker fills both slots initially: {w} got {n} ({per_worker:?})"
        );
        total_checked += n;
    }
    assert_eq!(total_checked, 9);

    // The mock agy writes one meta file per executed job, independently proving
    // each worker really executed exactly three shards.
    for (name, worker) in [("alice", &alice), ("bob", &bob), ("carol", &carol)] {
        let executed = std::fs::read_dir(&worker.mock.meta_dir).unwrap().count();
        assert_eq!(
            executed,
            per_worker.get(&worker.worker_id).copied().unwrap_or(0),
            "{name}'s executed shards must match controller-reported placement"
        );
        assert!(
            executed >= 2,
            "{name} should have executed at least its two initial shards"
        );
    }

    let stats = client.get_pool_status(Empty {}).await.unwrap().into_inner();
    assert_eq!(stats.queued_jobs, 0);
    assert_eq!(stats.running_jobs, 0);
    assert_eq!(stats.total_capacity, 6);
    assert_eq!(stats.available_slots, 6);
    let eligible: HashSet<_> = stats
        .workers
        .iter()
        .filter(|w| w.eligible)
        .map(|w| w.worker_id.as_str())
        .collect();
    assert_eq!(eligible.len(), 3);
    assert!(stats
        .workers
        .iter()
        .all(|w| w.active_jobs == 0 && w.available_slots == 2));

    for w in [alice, bob, carol] {
        w.handle.shutdown().await;
    }
    cluster.shutdown().await;
}

#[tokio::test]
async fn e2e_091_pool_http_api_no_auth_conversation_affinity_and_cancel() {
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
    let bob = cluster
        .spawn_worker(
            "bob",
            Some("tok-bob"),
            WorkerSpawnOpts {
                max_concurrency: 1,
                ..Default::default()
            },
        )
        .await;
    let app = cluster.http_router();

    // 1. Submit via HTTP without any auth headers. Sorted+round-robin starts on alice.
    let (status, body) = call_json(
        &app,
        "POST",
        "/api/pool/batches",
        Some(serde_json::json!({
            "game_project": "pool-http",
            "timeout_seconds": 25,
            "client_label": "http-client",
            "prompts": [{"label": "first", "prompt": "SLEEP_SHORT http shard"}]
        })),
    )
    .await;
    assert_eq!(status, http::StatusCode::OK, "body: {body}");
    assert_eq!(body["client_label"], "http-client");
    let job_id = body["jobs"][0]["job_id"].as_str().unwrap().to_string();
    assert_eq!(body["jobs"][0]["status"], "RUNNING");
    assert_eq!(body["jobs"][0]["worker_id"], "agy-worker-alice");

    // Poll GET /api/pool/jobs/:id until the shard and its asset land.
    let mut first_status = serde_json::Value::Null;
    for _ in 0..120 {
        let (code, json) = call_json(&app, "GET", &format!("/api/pool/jobs/{job_id}"), None).await;
        assert_eq!(code, http::StatusCode::OK);
        if json["status"] == "COMPLETED" {
            first_status = json;
            break;
        }
        sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(
        first_status["status"], "COMPLETED",
        "status: {first_status}"
    );
    assert_eq!(first_status["worker_id"], "agy-worker-alice");
    let conversation_id = first_status["conversation_id"]
        .as_str()
        .unwrap()
        .to_string();
    assert!(
        conversation_id.starts_with("conv-alice-"),
        "unexpected generated conversation id {conversation_id}"
    );
    assert_eq!(first_status["assets"].as_array().unwrap().len(), 1);
    assert!(first_status["assets"][0]["signed_download_url"]
        .as_str()
        .unwrap()
        .contains("/files/"));

    // 2. Follow-up with the generated conversation_id: round-robin would pick bob,
    // but affinity must pin the job to alice and pass --conversation through.
    let (status, body) = call_json(
        &app,
        "POST",
        "/api/pool/batches",
        Some(serde_json::json!({
            "game_project": "pool-http",
            "conversation_id": conversation_id,
            "timeout_seconds": 25,
            "prompts": [{"label": "follow_up", "prompt": "SLEEP_SHORT follow up on the same seat"}]
        })),
    )
    .await;
    assert_eq!(status, http::StatusCode::OK, "body: {body}");
    let follow_job_id = body["jobs"][0]["job_id"].as_str().unwrap().to_string();
    assert_eq!(body["jobs"][0]["worker_id"], "agy-worker-alice");
    let follow_batch_id = body["batch_id"].as_str().unwrap().to_string();

    let mut follow_status = serde_json::Value::Null;
    for _ in 0..120 {
        let (_, json) = call_json(
            &app,
            "GET",
            &format!("/api/pool/jobs/{follow_job_id}"),
            None,
        )
        .await;
        if json["status"] == "COMPLETED" {
            follow_status = json;
            break;
        }
        sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(
        follow_status["status"], "COMPLETED",
        "status: {follow_status}"
    );
    assert_eq!(follow_status["worker_id"], "agy-worker-alice");
    assert_eq!(follow_status["conversation_id"], conversation_id);
    let alice_meta =
        std::fs::read_to_string(alice.mock.meta_dir.join(format!("{follow_job_id}.txt"))).unwrap();
    assert!(
        alice_meta.contains(&format!("conv={conversation_id}")),
        "worker did not receive --conversation: {alice_meta}"
    );
    assert!(
        !bob.mock
            .meta_dir
            .join(format!("{follow_job_id}.txt"))
            .exists(),
        "affinity-pinned job must not run on bob"
    );

    // 3. Batch introspection + pool status endpoints (still no auth).
    let (code, batch_json) = call_json(
        &app,
        "GET",
        &format!("/api/pool/batches/{follow_batch_id}"),
        None,
    )
    .await;
    assert_eq!(code, http::StatusCode::OK);
    assert_eq!(batch_json["batch_id"], follow_batch_id);
    assert_eq!(batch_json["jobs"][0]["status"], "COMPLETED");
    let (code, stats) = call_json(&app, "GET", "/api/pool/status", None).await;
    assert_eq!(code, http::StatusCode::OK);
    assert_eq!(stats["workers"].as_array().unwrap().len(), 2);
    assert_eq!(stats["queued_jobs"], 0);
    assert_eq!(stats["running_jobs"], 0);
    assert_eq!(stats["total_capacity"], 2);
    assert_eq!(stats["available_slots"], 2);

    // 4. Fill both single-slot workers with long jobs; the third shard queues.
    let (status, body) = call_json(
        &app,
        "POST",
        "/api/pool/batches",
        Some(serde_json::json!({
            "game_project": "pool-http",
            "timeout_seconds": 60,
            "prompts": [
                {"label": "hold_1", "prompt": "SLEEP_FOREVER hold one slot"},
                {"label": "hold_2", "prompt": "SLEEP_FOREVER hold another slot"},
                {"label": "overflow", "prompt": "SLEEP_FOREVER overflow shard"}
            ]
        })),
    )
    .await;
    assert_eq!(status, http::StatusCode::OK, "body: {body}");
    let jobs = body["jobs"].as_array().unwrap();
    let overflow = jobs.iter().find(|j| j["label"] == "overflow").unwrap();
    assert_eq!(overflow["status"], "QUEUED");
    let overflow_id = overflow["job_id"].as_str().unwrap().to_string();
    let hold_ids: Vec<String> = jobs
        .iter()
        .filter(|j| j["status"] == "RUNNING")
        .map(|j| j["job_id"].as_str().unwrap().to_string())
        .collect();
    assert_eq!(hold_ids.len(), 2);

    // Cancel the queued overflow shard over HTTP -> CANCELLED, no auth.
    let (code, cancelled) = call_json(
        &app,
        "POST",
        &format!("/api/pool/jobs/{overflow_id}/cancel"),
        None,
    )
    .await;
    assert_eq!(code, http::StatusCode::OK, "body: {cancelled}");
    assert_eq!(cancelled["status"], "CANCELLED");

    // Cancel both running shards so the workers can shut down promptly.
    for id in &hold_ids {
        let (code, cancelled) =
            call_json(&app, "POST", &format!("/api/pool/jobs/{id}/cancel"), None).await;
        assert_eq!(code, http::StatusCode::OK);
        assert_eq!(cancelled["status"], "CANCELLED");
    }
    // Unknown pool job -> 404 JSON error.
    let (code, _) = call_json(&app, "GET", "/api/pool/jobs/does-not-exist", None).await;
    assert_eq!(code, http::StatusCode::NOT_FOUND);

    alice.handle.shutdown().await;
    bob.handle.shutdown().await;
    cluster.shutdown().await;
}

#[tokio::test]
async fn e2e_092_pool_requeues_running_shard_to_another_worker_on_disconnect() {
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
    let bob = cluster
        .spawn_worker(
            "bob",
            Some("tok-bob"),
            WorkerSpawnOpts {
                max_concurrency: 1,
                ..Default::default()
            },
        )
        .await;

    let mut client = pool_client(&cluster).await;
    let handle = client
        .submit_pool_batch(PoolBatchRequest {
            game_project: "pool-retry".into(),
            conversation_id: String::new(),
            prompts: vec![prompt("long", "SLEEP_FOREVER survive a disconnect")],
            timeout_seconds: 60,
            tags: HashMap::new(),
            client_label: String::new(),
            reference_images: Vec::new(),
        })
        .await
        .unwrap()
        .into_inner();
    let job_id = handle.job_ids[0].clone();
    let before = client
        .get_pool_job(PoolJobRef {
            job_id: job_id.clone(),
        })
        .await
        .unwrap()
        .into_inner();
    assert_eq!(before.status, "RUNNING");
    assert_eq!(before.worker_id, "agy-worker-alice");
    assert_eq!(before.attempt, 1);

    // Wait until alice's mock process is genuinely running the shard, then kill the worker.
    let mut started = false;
    for _ in 0..100 {
        if std::fs::read_dir(&alice.mock.active_dir)
            .map(|d| d.count())
            .unwrap_or(0)
            > 0
        {
            started = true;
            break;
        }
        sleep(Duration::from_millis(50)).await;
    }
    assert!(started, "alice should have started the shard");
    alice.handle.shutdown().await;

    // Controller notices the tunnel drop, requeues once, and dispatches to bob.
    let mut after = before.clone();
    for _ in 0..120 {
        after = client
            .get_pool_job(PoolJobRef {
                job_id: job_id.clone(),
            })
            .await
            .unwrap()
            .into_inner();
        if after.worker_id == "agy-worker-bob" && after.attempt == 2 && after.status == "RUNNING" {
            break;
        }
        sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(after.worker_id, "agy-worker-bob", "status: {after:?}");
    assert_eq!(after.attempt, 2, "status: {after:?}");
    assert_eq!(after.status, "RUNNING", "status: {after:?}");
    assert_eq!(after.error_message, "");
    let mut bob_started = false;
    for _ in 0..100 {
        if std::fs::read_dir(&bob.mock.meta_dir)
            .map(|d| d.count())
            .unwrap_or(0)
            == 1
        {
            bob_started = true;
            break;
        }
        sleep(Duration::from_millis(50)).await;
    }
    assert!(
        bob_started,
        "bob should have received and started the retried shard"
    );

    let cancelled = client
        .cancel_pool_job(PoolJobRef {
            job_id: job_id.clone(),
        })
        .await
        .unwrap()
        .into_inner();
    assert_eq!(cancelled.status, "CANCELLED");

    bob.handle.shutdown().await;
    cluster.shutdown().await;
}

#[tokio::test]
async fn e2e_093_public_image_generation_facade_hides_internal_details() {
    let cluster = TestCluster::start_default().await;
    let app = cluster.http_router();

    // No capacity yet -> generic 503, never exposing internal readiness/worker state.
    let (status, body) = call_json(
        &app,
        "POST",
        "/v1/images/generations",
        Some(serde_json::json!({"prompt": "SLEEP_SHORT public facade"})),
    )
    .await;
    assert_eq!(status, http::StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(body["error"]["type"], "service_unavailable");
    let raw = body.to_string();
    assert!(
        !raw.contains("worker") && !raw.contains("READY") && !raw.contains("pool"),
        "{raw}"
    );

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

    // Submit: 202 + processing.
    let (status, created) = call_json(
        &app,
        "POST",
        "/v1/images/generations",
        Some(serde_json::json!({
            "prompt": "SLEEP_SHORT a tiny red lantern on white background",
            "project": "public-api-e2e",
            "timeout_seconds": 20
        })),
    )
    .await;
    assert_eq!(status, http::StatusCode::ACCEPTED, "body: {created}");
    assert_eq!(created["status"], "processing");
    assert_eq!(created["images"].as_array().unwrap().len(), 0);
    assert_eq!(
        created
            .as_object()
            .unwrap()
            .keys()
            .cloned()
            .collect::<HashSet<_>>(),
        ["id", "status", "created_at", "images"]
            .into_iter()
            .map(String::from)
            .collect::<HashSet<_>>()
    );
    let id = created["id"].as_str().unwrap().to_string();

    // Poll until succeeded.
    let mut done = serde_json::Value::Null;
    for _ in 0..120 {
        let (code, json) =
            call_json(&app, "GET", &format!("/v1/images/generations/{id}"), None).await;
        assert_eq!(code, http::StatusCode::OK);
        if json["status"] == "succeeded" {
            done = json;
            break;
        }
        assert_eq!(json["status"], "processing", "unexpected body: {json}");
        sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(done["status"], "succeeded");
    assert_eq!(done["id"], id);
    let images = done["images"].as_array().unwrap();
    assert_eq!(images.len(), 1, "body: {done}");
    assert!(images[0]["url"].as_str().unwrap().contains("/files/"));
    assert!(images[0]["mime_type"]
        .as_str()
        .unwrap()
        .starts_with("image/"));
    assert!(images[0]["width"].as_i64().unwrap() > 0);
    assert!(images[0]["height"].as_i64().unwrap() > 0);
    assert!(images[0]["bytes"].as_i64().unwrap() > 0);
    // Sanitized payload: no placement/queue/retry/job/asset-internal fields leak.
    let text = done.to_string();
    for forbidden in [
        "worker",
        "agy-worker",
        "attempt",
        "job_id",
        "batch_id",
        "conversation_id",
        "pool",
        "shard",
        "queue",
        "assets",
        "employee",
        "agy-proxy",
        "agy-audit",
    ] {
        assert!(
            !text.contains(forbidden),
            "public response leaked '{forbidden}': {text}"
        );
    }

    // A failed generation also stays generic and hides the underlying error text.
    let (status, created) = call_json(
        &app,
        "POST",
        "/v1/images/generations",
        Some(serde_json::json!({"prompt": "STREAM_ERROR public failure path"})),
    )
    .await;
    assert_eq!(status, http::StatusCode::ACCEPTED);
    let fail_id = created["id"].as_str().unwrap().to_string();
    let mut failed = serde_json::Value::Null;
    for _ in 0..120 {
        let (_, json) = call_json(
            &app,
            "GET",
            &format!("/v1/images/generations/{fail_id}"),
            None,
        )
        .await;
        if json["status"] == "failed" {
            failed = json;
            break;
        }
        sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(failed["status"], "failed", "body: {failed}");
    assert_eq!(failed["error"]["type"], "generation_failed");
    assert_eq!(
        failed["error"]["message"],
        "Image generation failed. Please try again later."
    );
    let text = failed.to_string();
    assert!(
        !text.contains("simulated") && !text.contains("agy") && !text.contains("worker"),
        "{text}"
    );

    // Request validation errors are JSON with a stable shape.
    let (code, err) = call_json(
        &app,
        "POST",
        "/v1/images/generations",
        Some(serde_json::json!({})),
    )
    .await;
    assert_eq!(code, http::StatusCode::BAD_REQUEST);
    assert_eq!(err["error"]["type"], "invalid_request");
    let (code, err) = call_json(
        &app,
        "POST",
        "/v1/images/generations",
        Some(serde_json::json!({"prompt": "   "})),
    )
    .await;
    assert_eq!(code, http::StatusCode::BAD_REQUEST);
    assert_eq!(err["error"]["type"], "invalid_request");
    let (code, err) = call_json(
        &app,
        "GET",
        "/v1/images/generations/00000000-0000-0000-0000-000000000000",
        None,
    )
    .await;
    assert_eq!(code, http::StatusCode::NOT_FOUND);
    assert_eq!(err["error"]["type"], "not_found");
    assert_eq!(err["error"]["message"], "Generation not found.");

    alice.handle.shutdown().await;
    cluster.shutdown().await;
}

#[tokio::test]
async fn e2e_094_public_reference_images_base64_url_aliases_materialize_and_never_leak() {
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
    let app = cluster.http_router();

    // Tiny local image server for URL-based reference inputs.
    let ref_png = fleet_e2e::sample_png(32, 32);
    let ref_webp = fleet_e2e::sample_webp(64, 64);
    let served_webp = ref_webp.clone();
    let file_server = Router::new().route(
        "/ref.webp",
        get(move || {
            let bytes = served_webp.clone();
            async move { ([(axum::http::header::CONTENT_TYPE, "image/webp")], bytes) }
        }),
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ref_addr = listener.local_addr().unwrap();
    let file_server_task = tokio::spawn(async move {
        let _ = axum::serve(listener, file_server).await;
    });
    let b64_png = base64::engine::general_purpose::STANDARD.encode(&ref_png);

    // --- 1. Canonical `reference_images` with raw base64 inside an object ---
    let (status, created) = call_json(
        &app,
        "POST",
        "/v1/images/generations",
        Some(serde_json::json!({
            "prompt": "SLEEP_SHORT restyle the attached reference as a luminous icon",
            "reference_images": [{"data": b64_png, "mime_type": "image/png"}]
        })),
    )
    .await;
    assert_eq!(status, http::StatusCode::ACCEPTED, "body: {created}");
    let gen_id = created["id"].as_str().unwrap().to_string();
    let done = wait_for_generation(&app, &gen_id).await;
    assert_eq!(done["status"], "succeeded", "body: {done}");
    assert_eq!(
        done["images"].as_array().unwrap().len(),
        1,
        "only the generated output must be returned (not the supplied reference): {done}"
    );
    let jobs = cluster
        .server
        .hub
        .store()
        .list_jobs_for_batch(&gen_id)
        .unwrap();
    assert_eq!(jobs.len(), 1);
    let meta = std::fs::read_to_string(alice.mock.meta_dir.join(format!("{}.txt", jobs[0].job_id)))
        .unwrap();
    assert!(
        meta.contains("ImagePaths"),
        "effective prompt must instruct the tool: {meta}"
    );
    assert!(
        meta.contains("Reference images for this request"),
        "meta: {meta}"
    );
    let refs = recorded_reference_files(&meta);
    assert_eq!(
        refs.len(),
        1,
        "worker should materialize exactly one reference: {meta}"
    );
    assert_eq!(
        refs[0].0,
        ref_png.len(),
        "materialized reference bytes must match"
    );
    assert!(
        refs[0].1.contains("reference_1.png") && !refs[0].1.contains("/workspace/"),
        "references must live outside the workspace: {}",
        refs[0].1
    );
    let mut cleaned = false;
    for _ in 0..60 {
        if !Path::new(&refs[0].1).exists() {
            cleaned = true;
            break;
        }
        sleep(Duration::from_millis(50)).await;
    }
    assert!(
        cleaned,
        "per-job reference file should be removed after completion"
    );

    // --- 2. `images` alias with an http URL ---
    let (status, created) = call_json(
        &app,
        "POST",
        "/v1/images/generations",
        Some(serde_json::json!({
            "prompt": "SLEEP_SHORT repaint the reference image in a painterly style",
            "images": [format!("http://{ref_addr}/ref.webp")]
        })),
    )
    .await;
    assert_eq!(status, http::StatusCode::ACCEPTED, "body: {created}");
    let gen_id = created["id"].as_str().unwrap().to_string();
    let done = wait_for_generation(&app, &gen_id).await;
    assert_eq!(done["status"], "succeeded", "body: {done}");
    assert_eq!(done["images"].as_array().unwrap().len(), 1, "body: {done}");
    let job = &cluster
        .server
        .hub
        .store()
        .list_jobs_for_batch(&gen_id)
        .unwrap()[0];
    let meta =
        std::fs::read_to_string(alice.mock.meta_dir.join(format!("{}.txt", job.job_id))).unwrap();
    let refs = recorded_reference_files(&meta);
    assert_eq!(refs.len(), 1, "meta: {meta}");
    assert_eq!(
        refs[0].0,
        ref_webp.len(),
        "downloaded URL bytes must match served WebP"
    );
    assert!(refs[0].1.ends_with("reference_1.webp"), "meta: {meta}");
    assert!(
        meta.contains(&format!(
            "ref_shas={}",
            fleet_core::vault::sha256_hex(&ref_webp)
        )),
        "meta should record reference digest: {meta}"
    );

    // --- 3. `image` alias with a data URL ---
    let data_url = format!(
        "data:image/png;base64,{}",
        base64::engine::general_purpose::STANDARD.encode(&ref_png)
    );
    let (status, created) = call_json(
        &app,
        "POST",
        "/v1/images/generations",
        Some(serde_json::json!({
            "prompt": "SLEEP_SHORT make an icon using the supplied data-url image",
            "image": data_url
        })),
    )
    .await;
    assert_eq!(status, http::StatusCode::ACCEPTED, "body: {created}");
    let gen_id = created["id"].as_str().unwrap().to_string();
    let done = wait_for_generation(&app, &gen_id).await;
    assert_eq!(done["status"], "succeeded", "body: {done}");
    assert_eq!(done["images"].as_array().unwrap().len(), 1, "body: {done}");
    let job = &cluster
        .server
        .hub
        .store()
        .list_jobs_for_batch(&gen_id)
        .unwrap()[0];
    let meta =
        std::fs::read_to_string(alice.mock.meta_dir.join(format!("{}.txt", job.job_id))).unwrap();
    assert_eq!(recorded_reference_files(&meta).len(), 1, "meta: {meta}");

    // --- 3b. Large reference (>4 MB) exercises the raised transport message limits ---
    let mut big_png = ref_png.clone();
    big_png.resize(5 * 1024 * 1024, 0);
    let big_b64 = base64::engine::general_purpose::STANDARD.encode(&big_png);
    let (status, created) = call_json(
        &app,
        "POST",
        "/v1/images/generations",
        Some(serde_json::json!({
            "prompt": "SLEEP_SHORT large reference payload",
            "reference_images": [{"data": big_b64, "mime_type": "image/png"}]
        })),
    )
    .await;
    assert_eq!(status, http::StatusCode::ACCEPTED, "body: {created}");
    let gen_id = created["id"].as_str().unwrap().to_string();
    let done = wait_for_generation(&app, &gen_id).await;
    assert_eq!(done["status"], "succeeded", "body: {done}");
    assert_eq!(done["images"].as_array().unwrap().len(), 1, "body: {done}");
    let job = &cluster
        .server
        .hub
        .store()
        .list_jobs_for_batch(&gen_id)
        .unwrap()[0];
    let meta =
        std::fs::read_to_string(alice.mock.meta_dir.join(format!("{}.txt", job.job_id))).unwrap();
    let refs = recorded_reference_files(&meta);
    assert_eq!(refs.len(), 1, "meta: {meta}");
    assert_eq!(
        refs[0].0,
        big_png.len(),
        "large reference must arrive intact on the worker"
    );

    // --- 4. Validation errors are 400 JSON and never create a generation ---
    let (code, err) = call_json(
        &app,
        "POST",
        "/v1/images/generations",
        Some(serde_json::json!({
            "prompt": "SLEEP_SHORT too many references",
            "reference_images": [
                format!("http://{ref_addr}/ref.webp"),
                format!("http://{ref_addr}/ref.webp"),
                format!("http://{ref_addr}/ref.webp"),
                format!("http://{ref_addr}/ref.webp")
            ]
        })),
    )
    .await;
    assert_eq!(code, http::StatusCode::BAD_REQUEST, "body: {err}");
    assert_eq!(err["error"]["type"], "invalid_request");
    assert!(err["error"]["message"]
        .as_str()
        .unwrap()
        .contains("At most 3 reference images"));

    let (code, err) = call_json(
        &app,
        "POST",
        "/v1/images/generations",
        Some(serde_json::json!({
            "prompt": "SLEEP_SHORT malformed base64",
            "reference_images": [{"data": "!!!not-valid-base64!!!"}]
        })),
    )
    .await;
    assert_eq!(code, http::StatusCode::BAD_REQUEST, "body: {err}");
    assert_eq!(err["error"]["type"], "invalid_request");
    assert!(err["error"]["message"]
        .as_str()
        .unwrap()
        .contains("reference_images[0]"));

    let (code, err) = call_json(
        &app,
        "POST",
        "/v1/images/generations",
        Some(serde_json::json!({
            "prompt": "SLEEP_SHORT not an image",
            "reference_images": [base64::engine::general_purpose::STANDARD.encode(b"plain text, not an image")]
        })),
    )
    .await;
    assert_eq!(code, http::StatusCode::BAD_REQUEST, "body: {err}");
    assert_eq!(err["error"]["type"], "invalid_request");
    assert!(err["error"]["message"]
        .as_str()
        .unwrap()
        .contains("unsupported or invalid image format"));

    let (code, err) = call_json(
        &app,
        "POST",
        "/v1/images/generations",
        Some(serde_json::json!({
            "prompt": "SLEEP_SHORT missing URL",
            "images": [format!("http://{ref_addr}/does-not-exist.png")]
        })),
    )
    .await;
    assert_eq!(code, http::StatusCode::BAD_REQUEST, "body: {err}");
    assert_eq!(err["error"]["type"], "invalid_request");
    assert!(err["error"]["message"]
        .as_str()
        .unwrap()
        .contains("could not be downloaded"));

    file_server_task.abort();
    alice.handle.shutdown().await;
    cluster.shutdown().await;
}

#[tokio::test]
async fn e2e_095_quota_circuit_breaker_fails_over_inflight_job_and_drains_worker() {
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
    let bob = cluster
        .spawn_worker(
            "bob",
            Some("tok-bob"),
            WorkerSpawnOpts {
                max_concurrency: 1,
                ..Default::default()
            },
        )
        .await;
    let app = cluster.http_router();

    // 1. First shard goes to alice; the mock worker reports a real-shaped
    //    image-generation quota 429 from its PostToolUse hook and produces nothing.
    let (status, created) = call_json(
        &app,
        "POST",
        "/v1/images/generations",
        Some(serde_json::json!({
            "prompt": "QUOTA_ALICE faithfully remaster the attached icon grid",
            "project": "quota-e2e",
            "timeout_seconds": 30
        })),
    )
    .await;
    assert_eq!(status, http::StatusCode::ACCEPTED, "body: {created}");
    let gen_id = created["id"].as_str().unwrap().to_string();

    // The quota error must be handled transparently: the same public generation
    // ends up succeeded on the healthy worker without the caller resubmitting.
    let done = wait_for_generation(&app, &gen_id).await;
    assert_eq!(done["status"], "succeeded", "body: {done}");
    assert_eq!(done["images"].as_array().unwrap().len(), 1, "body: {done}");

    let jobs = cluster
        .server
        .hub
        .store()
        .list_jobs_for_batch(&gen_id)
        .unwrap();
    assert_eq!(jobs.len(), 1);
    assert_eq!(jobs[0].status, "COMPLETED");
    assert_eq!(jobs[0].worker_id, "agy-worker-bob");
    assert_eq!(
        jobs[0].attempt, 2,
        "must be the transparent automatic retry"
    );
    assert_eq!(jobs[0].error_message, None);

    // 2. Internal pool status exposes alice's open circuit and removes her capacity.
    let (code, pool) = call_json(&app, "GET", "/api/pool/status", None).await;
    assert_eq!(code, http::StatusCode::OK);
    let alice_load = pool["workers"]
        .as_array()
        .unwrap()
        .iter()
        .find(|w| w["worker_id"] == "agy-worker-alice")
        .unwrap();
    let bob_load = pool["workers"]
        .as_array()
        .unwrap()
        .iter()
        .find(|w| w["worker_id"] == "agy-worker-bob")
        .unwrap();
    assert_eq!(alice_load["quota_blocked"], true);
    assert_eq!(alice_load["eligible"], false);
    assert_eq!(alice_load["available_slots"], 0);
    assert!(alice_load["quota_retry_after_seconds"].as_i64().unwrap() > 2400);
    assert!(alice_load["quota_blocked_until"]
        .as_str()
        .unwrap()
        .ends_with('Z'));
    assert!(alice_load["quota_block_reason"]
        .as_str()
        .unwrap()
        .contains("ResourceExhausted"));
    assert_eq!(bob_load["quota_blocked"], false);
    assert_eq!(bob_load["eligible"], true);
    assert_eq!(bob_load["available_slots"], 1);
    assert_eq!(pool["quota_blocked_workers"], 1);
    assert_eq!(pool["total_capacity"], 1);
    assert_eq!(pool["available_slots"], 1);

    // 3. New normal work skips the blocked worker and runs on bob on first attempt.
    let (status, created2) = call_json(
        &app,
        "POST",
        "/v1/images/generations",
        Some(serde_json::json!({
            "prompt": "SLEEP_SHORT normal job after circuit opened",
            "project": "quota-e2e",
            "timeout_seconds": 30
        })),
    )
    .await;
    assert_eq!(status, http::StatusCode::ACCEPTED, "body: {created2}");
    let gen_id2 = created2["id"].as_str().unwrap().to_string();
    let done2 = wait_for_generation(&app, &gen_id2).await;
    assert_eq!(done2["status"], "succeeded", "body: {done2}");
    let jobs2 = cluster
        .server
        .hub
        .store()
        .list_jobs_for_batch(&gen_id2)
        .unwrap();
    assert_eq!(jobs2[0].worker_id, "agy-worker-bob");
    assert_eq!(jobs2[0].attempt, 1);
    assert_eq!(
        std::fs::read_dir(&alice.mock.meta_dir).unwrap().count(),
        1,
        "alice must not have received the follow-up job"
    );
    assert_eq!(std::fs::read_dir(&bob.mock.meta_dir).unwrap().count(), 2);

    // 4. Operator reset puts alice back into the eligible pool.
    let (code, reset) = call_json(
        &app,
        "POST",
        "/api/pool/workers/agy-worker-alice/quota/reset",
        None,
    )
    .await;
    assert_eq!(code, http::StatusCode::OK, "body: {reset}");
    assert_eq!(reset["ok"], true);
    assert_eq!(reset["was_blocked"], true);
    let (_, pool2) = call_json(&app, "GET", "/api/pool/status", None).await;
    let alice_after = pool2["workers"]
        .as_array()
        .unwrap()
        .iter()
        .find(|w| w["worker_id"] == "agy-worker-alice")
        .unwrap();
    assert_eq!(alice_after["quota_blocked"], false);
    assert_eq!(alice_after["eligible"], true);
    assert_eq!(alice_after["available_slots"], 1);
    assert_eq!(pool2["quota_blocked_workers"], 0);
    assert_eq!(pool2["total_capacity"], 2);
    assert_eq!(pool2["available_slots"], 2);

    alice.handle.shutdown().await;
    bob.handle.shutdown().await;
    cluster.shutdown().await;
}

#[tokio::test]
async fn e2e_096_pool_job_without_any_artifact_is_failed_not_completed() {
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
    let app = cluster.http_router();

    // The agent exits successfully but produces no image and no quota hook error
    // (e.g. it answered in text or silently refused). For the image API this must
    // be FAILED, not a fake COMPLETED success.
    let (status, created) = call_json(
        &app,
        "POST",
        "/v1/images/generations",
        Some(serde_json::json!({
            "prompt": "TEXT_ONLY_NO_IMAGE just reply OK without generating",
            "project": "no-artifact-e2e",
            "timeout_seconds": 30
        })),
    )
    .await;
    assert_eq!(status, http::StatusCode::ACCEPTED, "body: {created}");
    let gen_id = created["id"].as_str().unwrap().to_string();
    let done = wait_for_generation(&app, &gen_id).await;
    assert_eq!(done["status"], "failed", "body: {done}");
    assert_eq!(done["error"]["type"], "generation_failed");
    assert_eq!(
        done["error"]["message"],
        "Image generation failed. Please try again later."
    );
    assert_eq!(done["images"].as_array().unwrap().len(), 0);

    let jobs = cluster
        .server
        .hub
        .store()
        .list_jobs_for_batch(&gen_id)
        .unwrap();
    assert_eq!(jobs.len(), 1);
    assert_eq!(jobs[0].status, "FAILED");
    assert_eq!(jobs[0].attempt, 1);
    assert!(
        jobs[0]
            .error_message
            .as_deref()
            .unwrap_or("")
            .contains("without producing any image artifact"),
        "error: {:?}",
        jobs[0].error_message
    );
    assert_eq!(
        cluster
            .server
            .hub
            .store()
            .list_assets_for_job(&jobs[0].job_id)
            .unwrap()
            .len(),
        0
    );

    // A zero-artifact failure is not a quota signal by itself: the worker stays
    // healthy and serves the next genuine image job normally.
    let (_, pool) = call_json(&app, "GET", "/api/pool/status", None).await;
    let alice_load = pool["workers"]
        .as_array()
        .unwrap()
        .iter()
        .find(|w| w["worker_id"] == "agy-worker-alice")
        .unwrap();
    assert_eq!(alice_load["quota_blocked"], false);
    assert_eq!(alice_load["eligible"], true);

    let (status, created2) = call_json(
        &app,
        "POST",
        "/v1/images/generations",
        Some(serde_json::json!({
            "prompt": "SLEEP_SHORT a genuine image after the zero-artifact failure",
            "project": "no-artifact-e2e",
            "timeout_seconds": 30
        })),
    )
    .await;
    assert_eq!(status, http::StatusCode::ACCEPTED, "body: {created2}");
    let gen_id2 = created2["id"].as_str().unwrap().to_string();
    let done2 = wait_for_generation(&app, &gen_id2).await;
    assert_eq!(done2["status"], "succeeded", "body: {done2}");
    assert_eq!(done2["images"].as_array().unwrap().len(), 1);

    alice.handle.shutdown().await;
    cluster.shutdown().await;
}
