use std::time::Duration;

use axum::body::Body;
use fleet_core::vault::sha256_hex;
use fleet_e2e::{sample_png, TestCluster, WorkerSpawnOpts, DEFAULT_DOMAIN};
use fleet_proto::v1::ArtifactHeader;
use http::{header, Method, Request, StatusCode};
use http_body_util::BodyExt;
use serde_json::Value;
use tempfile::TempDir;
use tower::ServiceExt;

async fn http_json(
    app: &axum::Router,
    method: Method,
    uri: &str,
    bearer: Option<&str>,
    body: Option<Value>,
) -> (StatusCode, Value) {
    let mut builder = Request::builder().method(method).uri(uri);
    if let Some(tok) = bearer {
        builder = builder.header(header::AUTHORIZATION, format!("Bearer {tok}"));
    }
    let req = if let Some(b) = body {
        builder
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(b.to_string()))
            .unwrap()
    } else {
        builder.body(Body::empty()).unwrap()
    };
    let resp = app.clone().oneshot(req).await.unwrap();
    let status = resp.status();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    let val = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    (status, val)
}

#[tokio::test]
async fn e2e_071_serves_dashboard_html_and_healthz() {
    let cluster = TestCluster::start_default().await;
    let app = cluster.http_router();

    let idx = app
        .clone()
        .oneshot(Request::builder().uri("/").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(idx.status(), StatusCode::OK);
    let html = idx.into_body().collect().await.unwrap().to_bytes();
    assert!(std::str::from_utf8(&html)
        .unwrap()
        .contains("AGY Studio Fleet"));

    let (st, val) = http_json(&app, Method::GET, "/healthz", None, None).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(val["status"], "ok");

    cluster.shutdown().await;
}

#[tokio::test]
async fn e2e_072_signed_file_endpoint_serves_exact_png_and_headers() {
    let cluster = TestCluster::start_default().await;
    let alice = cluster
        .spawn_worker("alice", Some("tok-alice"), WorkerSpawnOpts::default())
        .await;

    let png = sample_png(64, 32);
    let receipt = cluster
        .server
        .hub
        .ingest_artifact(
            ArtifactHeader {
                worker_id: "agy-worker-alice".into(),
                employee_email: format!("alice@{DEFAULT_DOMAIN}"),
                job_id: String::new(),
                batch_id: String::new(),
                game_project: "aurora".into(),
                conversation_id: String::new(),
                prompt_excerpt: "potion".into(),
                tool_args_json: "{}".into(),
                filename: "potion.png".into(),
                mime_type: "image/png".into(),
                expected_sha256: sha256_hex(&png),
            },
            png.clone(),
        )
        .await
        .unwrap();

    let path_q = receipt
        .signed_download_url
        .split_once("/files/")
        .map(|(_, rest)| format!("/files/{rest}"))
        .unwrap();

    let resp = cluster
        .http_router()
        .oneshot(Request::builder().uri(path_q).body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(
        resp.headers().get(header::CONTENT_TYPE).unwrap(),
        "image/png"
    );
    assert!(resp
        .headers()
        .get(header::CACHE_CONTROL)
        .unwrap()
        .to_str()
        .unwrap()
        .contains("private"));
    let body = resp.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(body.as_ref(), png.as_slice());

    alice.handle.shutdown().await;
    cluster.shutdown().await;
}

#[tokio::test]
async fn e2e_073_signed_file_endpoint_rejects_tampered_mismatched_and_expired() {
    let cluster = TestCluster::start_default().await;
    let alice = cluster
        .spawn_worker("alice", Some("tok-alice"), WorkerSpawnOpts::default())
        .await;

    let r1 = cluster
        .server
        .hub
        .ingest_artifact(
            ArtifactHeader {
                worker_id: "agy-worker-alice".into(),
                employee_email: format!("alice@{DEFAULT_DOMAIN}"),
                job_id: String::new(),
                batch_id: String::new(),
                game_project: "aurora".into(),
                conversation_id: String::new(),
                prompt_excerpt: "a".into(),
                tool_args_json: "{}".into(),
                filename: "a.png".into(),
                mime_type: "image/png".into(),
                expected_sha256: String::new(),
            },
            sample_png(16, 16),
        )
        .await
        .unwrap();
    let r2 = cluster
        .server
        .hub
        .ingest_artifact(
            ArtifactHeader {
                worker_id: "agy-worker-alice".into(),
                employee_email: format!("alice@{DEFAULT_DOMAIN}"),
                job_id: String::new(),
                batch_id: String::new(),
                game_project: "aurora".into(),
                conversation_id: String::new(),
                prompt_excerpt: "b".into(),
                tool_args_json: "{}".into(),
                filename: "b.png".into(),
                mime_type: "image/png".into(),
                expected_sha256: String::new(),
            },
            sample_png(16, 16),
        )
        .await
        .unwrap();

    let app = cluster.http_router();

    // 1. Tampered sig
    let tampered = format!("/files/{}?exp=9999999999&sig=0000", r1.asset_id);
    assert_eq!(
        app.clone()
            .oneshot(
                Request::builder()
                    .uri(tampered)
                    .body(Body::empty())
                    .unwrap()
            )
            .await
            .unwrap()
            .status(),
        StatusCode::FORBIDDEN
    );

    // 2. Valid signature for r1 replayed against r2
    let query_part = r1.signed_download_url.split_once('?').unwrap().1;
    let mismatched = format!("/files/{}?{query_part}", r2.asset_id);
    assert_eq!(
        app.clone()
            .oneshot(
                Request::builder()
                    .uri(mismatched)
                    .body(Body::empty())
                    .unwrap()
            )
            .await
            .unwrap()
            .status(),
        StatusCode::FORBIDDEN
    );

    // 3. Valid signature computed for past timestamp
    let past_exp = 1_000_000i64;
    let past_sig = cluster
        .server
        .hub
        .vault()
        .compute_signature(&r1.asset_id, past_exp);
    let expired = format!("/files/{}?exp={past_exp}&sig={past_sig}", r1.asset_id);
    assert_eq!(
        app.oneshot(Request::builder().uri(expired).body(Body::empty()).unwrap())
            .await
            .unwrap()
            .status(),
        StatusCode::FORBIDDEN
    );

    alice.handle.shutdown().await;
    cluster.shutdown().await;
}

#[tokio::test]
async fn e2e_074_http_api_workers_auth_and_scoping() {
    let cluster = TestCluster::start_default().await;
    let alice = cluster
        .spawn_worker("alice", Some("tok-alice"), WorkerSpawnOpts::default())
        .await;
    let bob = cluster
        .spawn_worker("bob", Some("tok-bob"), WorkerSpawnOpts::default())
        .await;
    let app = cluster.http_router();

    let (st_unauth, _) = http_json(&app, Method::GET, "/api/workers", None, None).await;
    assert_eq!(st_unauth, StatusCode::UNAUTHORIZED);

    let (st_emp, v_emp) = http_json(
        &app,
        Method::GET,
        "/api/workers",
        Some(&cluster.alice_jwt()),
        None,
    )
    .await;
    assert_eq!(st_emp, StatusCode::OK);
    assert_eq!(v_emp["workers"].as_array().unwrap().len(), 1);

    let (st_lead, v_lead) = http_json(
        &app,
        Method::GET,
        "/api/workers",
        Some(&cluster.lead_jwt()),
        None,
    )
    .await;
    assert_eq!(st_lead, StatusCode::OK);
    assert_eq!(v_lead["workers"].as_array().unwrap().len(), 2);

    alice.handle.shutdown().await;
    bob.handle.shutdown().await;
    cluster.shutdown().await;
}

#[tokio::test]
async fn e2e_075_http_api_batches_and_jobs_validation_and_execution() {
    let cluster = TestCluster::start_default().await;
    let alice = cluster
        .spawn_worker("alice", Some("tok-alice"), WorkerSpawnOpts::default())
        .await;
    let app = cluster.http_router();
    let jwt = cluster.alice_jwt();

    // 400 on empty prompt
    let (st_empty, _) = http_json(
        &app,
        Method::POST,
        "/api/batches",
        Some(&jwt),
        Some(serde_json::json!({ "game_project": "aurora", "prompts": [] })),
    )
    .await;
    assert_eq!(st_empty, StatusCode::BAD_REQUEST);

    // 412 on blocked policy term
    let (st_pol, _) = http_json(
        &app,
        Method::POST,
        "/api/batches",
        Some(&jwt),
        Some(serde_json::json!({
            "game_project": "aurora",
            "prompts": [{ "prompt": "secret forbidden-ip asset" }]
        })),
    )
    .await;
    assert_eq!(st_pol, StatusCode::PRECONDITION_FAILED);

    // 200 valid batch
    let (st_ok, v_ok) = http_json(
        &app,
        Method::POST,
        "/api/batches",
        Some(&jwt),
        Some(serde_json::json!({
            "game_project": "aurora",
            "prompts": [{ "label": "http_v1", "prompt": "http shield icon" }]
        })),
    )
    .await;
    assert_eq!(st_ok, StatusCode::OK);
    let batch_id = v_ok["batch_id"].as_str().unwrap();
    cluster
        .collect_batch_events(&jwt, batch_id, Duration::from_secs(10))
        .await;

    let (st_jobs, v_jobs) = http_json(&app, Method::GET, "/api/jobs", Some(&jwt), None).await;
    assert_eq!(st_jobs, StatusCode::OK);
    assert_eq!(v_jobs["jobs"].as_array().unwrap().len(), 1);
    assert_eq!(v_jobs["jobs"][0]["status"], "COMPLETED");

    alice.handle.shutdown().await;
    cluster.shutdown().await;
}

#[tokio::test]
async fn e2e_076_http_api_happy_approvals_allow_and_deny() {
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
    let app = cluster.http_router();
    let jwt = cluster.alice_jwt();

    let (st, v) = http_json(
        &app,
        Method::POST,
        "/api/batches",
        Some(&jwt),
        Some(serde_json::json!({
            "game_project": "aurora",
            "prompts": [{ "prompt": "web approved orb" }]
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let batch_id = v["batch_id"].as_str().unwrap().to_string();

    // Poll /api/approvals until the Happy-style approval appears
    let mut approval_id = None;
    for _ in 0..40 {
        let (_, ap) = http_json(&app, Method::GET, "/api/approvals", Some(&jwt), None).await;
        if let Some(first) = ap["approvals"].as_array().and_then(|a| a.first()) {
            approval_id = first["approval_id"].as_str().map(|s| s.to_string());
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let aid = approval_id.expect("pending approval visible in HTTP API");

    let (st_res, _) = http_json(
        &app,
        Method::POST,
        &format!("/api/approvals/{aid}"),
        Some(&jwt),
        Some(serde_json::json!({ "allow": true, "reason": "ok via web" })),
    )
    .await;
    assert_eq!(st_res, StatusCode::OK);

    let events = cluster
        .collect_batch_events(&jwt, &batch_id, Duration::from_secs(10))
        .await;
    assert!(events.iter().any(|e| e.phase == "COMPLETED"));

    alice.handle.shutdown().await;
    cluster.shutdown().await;
}

#[tokio::test]
async fn e2e_077_http_api_assets_query_filters_and_working_signed_urls() {
    let cluster = TestCluster::start_default().await;
    let alice = cluster
        .spawn_worker("alice", Some("tok-alice"), WorkerSpawnOpts::default())
        .await;
    let app = cluster.http_router();

    let png = sample_png(24, 24);
    cluster
        .server
        .hub
        .ingest_artifact(
            ArtifactHeader {
                worker_id: "agy-worker-alice".into(),
                employee_email: format!("alice@{DEFAULT_DOMAIN}"),
                job_id: String::new(),
                batch_id: String::new(),
                game_project: "cyber-racer".into(),
                conversation_id: String::new(),
                prompt_excerpt: "neon hovercar".into(),
                tool_args_json: "{}".into(),
                filename: "car.png".into(),
                mime_type: "image/png".into(),
                expected_sha256: sha256_hex(&png),
            },
            png.clone(),
        )
        .await
        .unwrap();

    let (st, v) = http_json(
        &app,
        Method::GET,
        "/api/assets?game_project=cyber-racer&search_prompt=hovercar&review_status=PENDING",
        Some(&cluster.alice_jwt()),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(v["total_count"], 1);
    let signed_url = v["assets"][0]["signed_download_url"].as_str().unwrap();
    let path_q = format!("/files/{}", signed_url.split_once("/files/").unwrap().1);
    let file_resp = app
        .oneshot(Request::builder().uri(path_q).body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(file_resp.status(), StatusCode::OK);
    assert_eq!(
        file_resp
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .as_ref(),
        png.as_slice()
    );

    alice.handle.shutdown().await;
    cluster.shutdown().await;
}

#[tokio::test]
async fn e2e_078_http_api_review_asset_enforces_reviewer_rbac() {
    let cluster = TestCluster::start_default().await;
    let alice = cluster
        .spawn_worker("alice", Some("tok-alice"), WorkerSpawnOpts::default())
        .await;
    let app = cluster.http_router();

    let r = cluster
        .server
        .hub
        .ingest_artifact(
            ArtifactHeader {
                worker_id: "agy-worker-alice".into(),
                employee_email: format!("alice@{DEFAULT_DOMAIN}"),
                job_id: String::new(),
                batch_id: String::new(),
                game_project: "aurora".into(),
                conversation_id: String::new(),
                prompt_excerpt: "sword".into(),
                tool_args_json: "{}".into(),
                filename: "s.png".into(),
                mime_type: "image/png".into(),
                expected_sha256: String::new(),
            },
            sample_png(16, 16),
        )
        .await
        .unwrap();

    let uri = format!("/api/assets/{}/review", r.asset_id);
    let (st_emp, _) = http_json(
        &app,
        Method::POST,
        &uri,
        Some(&cluster.alice_jwt()),
        Some(serde_json::json!({ "review_status": "APPROVED", "review_note": "me" })),
    )
    .await;
    assert_eq!(st_emp, StatusCode::FORBIDDEN);

    let (st_lead, v_lead) = http_json(
        &app,
        Method::POST,
        &uri,
        Some(&cluster.lead_jwt()),
        Some(serde_json::json!({ "review_status": "APPROVED", "review_note": "approved by lead" })),
    )
    .await;
    assert_eq!(st_lead, StatusCode::OK);
    assert_eq!(v_lead["review_status"], "APPROVED");

    alice.handle.shutdown().await;
    cluster.shutdown().await;
}

#[tokio::test]
async fn e2e_079_http_api_three_click_login_and_logout() {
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
    let app = cluster.http_router();
    let jwt = cluster.alice_jwt();

    let (st1, v1) = http_json(
        &app,
        Method::POST,
        "/api/auth/login/start",
        Some(&jwt),
        Some(serde_json::json!({ "login_hint": "alice.google@studio.example.com" })),
    )
    .await;
    assert_eq!(st1, StatusCode::OK);
    let url = v1["auth_url"].as_str().unwrap();
    assert!(url.starts_with("https://accounts.google.com/"));
    assert!(url.contains("login_hint=alice.google%40studio.example.com"));

    let (st2, v2) = http_json(
        &app,
        Method::POST,
        "/api/auth/login/submit",
        Some(&jwt),
        Some(serde_json::json!({
            "login_session_id": v1["login_session_id"],
            "authorization_code": "VALID-WORKSPACE-CODE"
        })),
    )
    .await;
    assert_eq!(st2, StatusCode::OK);
    assert_eq!(v2["auth_status"], "READY");
    assert_eq!(v2["signed_in_email"], "alice.google@studio.example.com");

    let (st3, _) = http_json(&app, Method::POST, "/api/auth/logout", Some(&jwt), None).await;
    assert_eq!(st3, StatusCode::OK);

    alice.handle.shutdown().await;
    cluster.shutdown().await;
}

#[tokio::test]
async fn e2e_080_http_api_login_submit_rejects_foreign_session_403() {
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
    let app = cluster.http_router();

    let (_, v1) = http_json(
        &app,
        Method::POST,
        "/api/auth/login/start",
        Some(&cluster.alice_jwt()),
        None,
    )
    .await;

    let (st_bob, _) = http_json(
        &app,
        Method::POST,
        "/api/auth/login/submit",
        Some(&cluster.bob_jwt()),
        Some(serde_json::json!({
            "login_session_id": v1["login_session_id"],
            "authorization_code": "VALID-WORKSPACE-CODE"
        })),
    )
    .await;
    assert_eq!(st_bob, StatusCode::FORBIDDEN);

    alice.handle.shutdown().await;
    cluster.shutdown().await;
}

#[tokio::test]
async fn e2e_081_http_api_jobs_scopes_employee_vs_reviewer() {
    let cluster = TestCluster::start_default().await;
    let alice = cluster
        .spawn_worker("alice", Some("tok-alice"), WorkerSpawnOpts::default())
        .await;
    let bob = cluster
        .spawn_worker("bob", Some("tok-bob"), WorkerSpawnOpts::default())
        .await;
    let app = cluster.http_router();

    let (_, b1) = http_json(
        &app,
        Method::POST,
        "/api/batches",
        Some(&cluster.alice_jwt()),
        Some(
            serde_json::json!({ "game_project": "aurora", "prompts": [{"prompt": "alice tile"}] }),
        ),
    )
    .await;
    let (_, b2) = http_json(
        &app,
        Method::POST,
        "/api/batches",
        Some(&cluster.bob_jwt()),
        Some(serde_json::json!({ "game_project": "aurora", "prompts": [{"prompt": "bob tile"}] })),
    )
    .await;
    cluster
        .collect_batch_events(
            &cluster.alice_jwt(),
            b1["batch_id"].as_str().unwrap(),
            Duration::from_secs(10),
        )
        .await;
    cluster
        .collect_batch_events(
            &cluster.bob_jwt(),
            b2["batch_id"].as_str().unwrap(),
            Duration::from_secs(10),
        )
        .await;

    let (_, v_bob) = http_json(
        &app,
        Method::GET,
        "/api/jobs",
        Some(&cluster.bob_jwt()),
        None,
    )
    .await;
    assert_eq!(v_bob["jobs"].as_array().unwrap().len(), 1);
    assert_eq!(
        v_bob["jobs"][0]["employee_email"],
        format!("bob@{DEFAULT_DOMAIN}")
    );

    let (_, v_lead) = http_json(
        &app,
        Method::GET,
        "/api/jobs",
        Some(&cluster.lead_jwt()),
        None,
    )
    .await;
    assert_eq!(v_lead["jobs"].as_array().unwrap().len(), 2);

    alice.handle.shutdown().await;
    bob.handle.shutdown().await;
    cluster.shutdown().await;
}

#[tokio::test]
async fn e2e_082_http_dev_headers_blocked_when_disabled_and_allowed_when_enabled() {
    let strict = TestCluster::start_default().await;
    let resp1 = strict
        .http_router()
        .oneshot(
            Request::builder()
                .uri("/api/workers")
                .header("x-employee-email", format!("alice@{DEFAULT_DOMAIN}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp1.status(), StatusCode::UNAUTHORIZED);
    strict.shutdown().await;

    let tmp = TempDir::new().unwrap();
    let mut cfg = TestCluster::default_config(&tmp);
    cfg.auth.allow_dev_headers = true;
    let dev = TestCluster::start_with(tmp, cfg).await;
    let resp2 = dev
        .http_router()
        .oneshot(
            Request::builder()
                .uri("/api/workers")
                .header("x-employee-email", format!("alice@{DEFAULT_DOMAIN}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp2.status(), StatusCode::OK);
    dev.shutdown().await;
}
