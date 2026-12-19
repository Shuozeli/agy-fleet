use std::collections::HashMap;
use std::process::Stdio;
use std::sync::Arc;
use std::time::Duration;

use axum::extract::rejection::JsonRejection;
use axum::extract::{DefaultBodyLimit, Path, Query, State};
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::{Html, IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use base64::Engine as _;
use chrono::Utc;
use serde::{Deserialize, Serialize};
use tower_http::cors::CorsLayer;
use tracing::warn;

use fleet_core::auth::AuthProvider;
use fleet_core::parser::append_oauth_login_hint;
use fleet_core::store::AssetFilter;
use fleet_core::vault::sha256_hex;
use fleet_core::CoreError;
use fleet_proto::v1::{
    ApprovalDecision, ImageBatchRequest, ImagePromptSpec, PoolBatchRequest, PoolJobStatus,
    ReferenceImage,
};

use crate::hub::FleetHub;

const DASHBOARD_HTML: &str = include_str!("../../../web/index.html");
/// Public generation requests may carry up to three base64-encoded reference images.
const PUBLIC_GENERATE_MAX_BODY_BYTES: usize = 48 * 1024 * 1024;
const PUBLIC_MAX_REFERENCE_IMAGES: usize = 3;
const PUBLIC_MAX_REFERENCE_BYTES: usize = 8 * 1024 * 1024;

pub fn build_router(hub: Arc<FleetHub>) -> Router {
    Router::new()
        .route("/", get(index_html))
        .route("/healthz", get(healthz))
        .route("/files/:asset_id", get(serve_signed_file))
        .route("/api/workers", get(api_list_workers))
        .route("/api/jobs", get(api_list_jobs))
        .route("/api/batches", post(api_submit_batch))
        .route("/api/approvals", get(api_list_approvals))
        .route("/api/approvals/:approval_id", post(api_respond_approval))
        .route("/api/assets", get(api_query_assets))
        .route("/api/assets/:asset_id/review", post(api_review_asset))
        .route("/api/auth/login/start", post(api_start_login))
        .route("/api/auth/login/submit", post(api_submit_login_code))
        .route("/api/auth/logout", post(api_logout))
        // Shared worker pool API: intentionally unauthenticated (trusted internal API),
        // with no employee identity, role or seat binding.
        .route("/api/pool/batches", post(api_pool_submit_batch))
        .route("/api/pool/batches/:batch_id", get(api_pool_get_batch))
        .route("/api/pool/jobs/:job_id", get(api_pool_get_job))
        .route("/api/pool/jobs/:job_id/cancel", post(api_pool_cancel_job))
        .route("/api/pool/status", get(api_pool_status))
        .route(
            "/api/pool/workers/:worker_id/quota/reset",
            post(api_pool_clear_quota_block),
        )
        // Public, product-style image generation facade. Neutral paths and sanitized
        // payloads only; never exposes internal scheduling/placement details.
        .route(
            "/v1/images/generations",
            post(api_public_generate_image)
                .layer(DefaultBodyLimit::max(PUBLIC_GENERATE_MAX_BODY_BYTES)),
        )
        .route(
            "/v1/images/generations/:generation_id",
            get(api_public_get_generation),
        )
        .layer(CorsLayer::permissive())
        .with_state(hub)
}

struct ApiError(CoreError);

impl From<CoreError> for ApiError {
    fn from(value: CoreError) -> Self {
        Self(value)
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let code = match &self.0 {
            CoreError::Unauthenticated(_) => StatusCode::UNAUTHORIZED,
            CoreError::PermissionDenied(_) => StatusCode::FORBIDDEN,
            CoreError::NotFound(_) => StatusCode::NOT_FOUND,
            CoreError::InvalidArgument(_) => StatusCode::BAD_REQUEST,
            CoreError::PolicyViolation(_) => StatusCode::PRECONDITION_FAILED,
            CoreError::Unavailable(_) => StatusCode::SERVICE_UNAVAILABLE,
            CoreError::ChecksumMismatch { .. } => StatusCode::BAD_REQUEST,
            _ => StatusCode::INTERNAL_SERVER_ERROR,
        };
        (
            code,
            Json(serde_json::json!({ "error": self.0.to_string() })),
        )
            .into_response()
    }
}

async fn index_html() -> Html<&'static str> {
    Html(DASHBOARD_HTML)
}

async fn healthz() -> impl IntoResponse {
    Json(serde_json::json!({ "status": "ok" }))
}

#[derive(Deserialize)]
struct SignedQuery {
    exp: i64,
    sig: String,
}

async fn serve_signed_file(
    State(hub): State<Arc<FleetHub>>,
    Path(asset_id): Path<String>,
    Query(q): Query<SignedQuery>,
) -> std::result::Result<Response, ApiError> {
    let now = Utc::now().timestamp();
    if !hub
        .vault()
        .verify_download_signature(&asset_id, q.exp, &q.sig, now)
    {
        return Err(ApiError(CoreError::PermissionDenied(
            "invalid or expired asset download signature".into(),
        )));
    }

    let rec = hub
        .store()
        .get_asset(&asset_id)?
        .ok_or_else(|| CoreError::NotFound(format!("asset '{asset_id}' not found")))?;
    let bytes = hub.vault().read_asset_bytes(&rec.rel_path)?;

    let resp = (
        [
            (header::CONTENT_TYPE, rec.mime_type),
            (
                header::CACHE_CONTROL,
                "private, max-age=300, immutable".to_string(),
            ),
        ],
        bytes,
    )
        .into_response();
    Ok(resp)
}

async fn api_list_workers(
    State(hub): State<Arc<FleetHub>>,
    headers: HeaderMap,
) -> std::result::Result<impl IntoResponse, ApiError> {
    let caller = hub.auth().authenticate_http_headers(&headers)?;
    let workers = hub.list_workers_for_caller(&caller)?;
    let json_workers: Vec<_> = workers
        .into_iter()
        .map(|w| {
            serde_json::json!({
                "worker_id": w.worker_id,
                "employee_email": w.employee_email,
                "auth_status": w.auth_status,
                "connection_state": w.connection_state,
                "max_concurrency": w.max_concurrency,
                "agy_version": w.agy_version,
                "last_heartbeat": w.last_heartbeat,
                "signed_in_email": w.signed_in_email,
            })
        })
        .collect();
    Ok(Json(serde_json::json!({ "workers": json_workers })))
}

async fn api_list_jobs(
    State(hub): State<Arc<FleetHub>>,
    headers: HeaderMap,
) -> std::result::Result<impl IntoResponse, ApiError> {
    let caller = hub.auth().authenticate_http_headers(&headers)?;
    let email_filter = if AuthProvider::can_audit_all(&caller) {
        None
    } else {
        Some(caller.email.as_str())
    };
    let jobs = hub.store().list_recent_jobs(email_filter, 50)?;
    let out: Vec<_> = jobs
        .into_iter()
        .map(|j| {
            serde_json::json!({
                "job_id": j.job_id,
                "batch_id": j.batch_id,
                "worker_id": j.worker_id,
                "employee_email": j.employee_email,
                "conversation_id": j.conversation_id,
                "label": j.label,
                "prompt": j.prompt,
                "status": j.status,
                "error_message": j.error_message,
                "created_at": j.created_at,
            })
        })
        .collect();
    Ok(Json(serde_json::json!({ "jobs": out })))
}

#[derive(Deserialize)]
struct SubmitBatchBody {
    #[serde(default)]
    game_project: String,
    #[serde(default)]
    conversation_id: String,
    #[serde(default)]
    max_parallel: i32,
    #[serde(default)]
    timeout_seconds: i32,
    #[serde(default)]
    tags: HashMap<String, String>,
    prompts: Vec<PromptBody>,
}

#[derive(Deserialize)]
struct PromptBody {
    #[serde(default)]
    label: String,
    prompt: String,
    #[serde(default)]
    reference_asset_ids: Vec<String>,
    #[serde(default)]
    output_subdir: String,
}

async fn api_submit_batch(
    State(hub): State<Arc<FleetHub>>,
    headers: HeaderMap,
    Json(body): Json<SubmitBatchBody>,
) -> std::result::Result<impl IntoResponse, ApiError> {
    let caller = hub.auth().authenticate_http_headers(&headers)?;
    let req = ImageBatchRequest {
        game_project: body.game_project,
        conversation_id: body.conversation_id,
        prompts: body
            .prompts
            .into_iter()
            .map(|p| ImagePromptSpec {
                label: p.label,
                prompt: p.prompt,
                reference_asset_ids: p.reference_asset_ids,
                output_subdir: p.output_subdir,
            })
            .collect(),
        max_parallel: body.max_parallel,
        timeout_seconds: body.timeout_seconds,
        tags: body.tags,
    };
    let handle = hub.submit_image_batch(&caller, req).await?;
    Ok(Json(serde_json::json!({
        "batch_id": handle.batch_id,
        "worker_id": handle.worker_id,
        "employee_email": handle.employee_email,
        "job_ids": handle.job_ids,
    })))
}

async fn api_list_approvals(
    State(hub): State<Arc<FleetHub>>,
    headers: HeaderMap,
) -> std::result::Result<impl IntoResponse, ApiError> {
    let caller = hub.auth().authenticate_http_headers(&headers)?;
    let approvals = hub.list_pending_approvals(&caller).await;
    Ok(Json(serde_json::json!({ "approvals": approvals })))
}

#[derive(Deserialize)]
struct ApprovalBody {
    allow: bool,
    #[serde(default)]
    reason: String,
}

async fn api_respond_approval(
    State(hub): State<Arc<FleetHub>>,
    headers: HeaderMap,
    Path(approval_id): Path<String>,
    Json(body): Json<ApprovalBody>,
) -> std::result::Result<impl IntoResponse, ApiError> {
    let caller = hub.auth().authenticate_http_headers(&headers)?;
    hub.respond_approval(
        &caller,
        ApprovalDecision {
            approval_id,
            allow: body.allow,
            reason: body.reason,
        },
    )
    .await?;
    Ok(Json(serde_json::json!({ "ok": true })))
}

#[derive(Deserialize, Default)]
struct AssetsQuery {
    game_project: Option<String>,
    employee_email: Option<String>,
    review_status: Option<String>,
    search_prompt: Option<String>,
    limit: Option<i64>,
    offset: Option<i64>,
}

async fn api_query_assets(
    State(hub): State<Arc<FleetHub>>,
    headers: HeaderMap,
    Query(q): Query<AssetsQuery>,
) -> std::result::Result<impl IntoResponse, ApiError> {
    let caller = hub.auth().authenticate_http_headers(&headers)?;
    let (assets, total_count) = hub.query_audit_log(
        &caller,
        AssetFilter {
            game_project: q.game_project,
            employee_email: q.employee_email,
            review_status: q.review_status,
            search_prompt: q.search_prompt,
            limit: q.limit.unwrap_or(50),
            offset: q.offset.unwrap_or(0),
        },
    )?;

    let out: Vec<_> = assets.into_iter().map(asset_proto_to_json).collect();
    Ok(Json(serde_json::json!({
        "assets": out,
        "total_count": total_count,
    })))
}

#[derive(Deserialize)]
struct ReviewBody {
    review_status: String,
    #[serde(default)]
    review_note: String,
}

async fn api_review_asset(
    State(hub): State<Arc<FleetHub>>,
    headers: HeaderMap,
    Path(asset_id): Path<String>,
    Json(body): Json<ReviewBody>,
) -> std::result::Result<impl IntoResponse, ApiError> {
    let caller = hub.auth().authenticate_http_headers(&headers)?;
    let updated = hub.review_asset(&caller, &asset_id, &body.review_status, &body.review_note)?;
    Ok(Json(asset_proto_to_json(updated)))
}

#[derive(Deserialize, Default)]
struct StartLoginBody {
    #[serde(default)]
    login_hint: String,
}

async fn api_start_login(
    State(hub): State<Arc<FleetHub>>,
    headers: HeaderMap,
    body: Option<Json<StartLoginBody>>,
) -> std::result::Result<impl IntoResponse, ApiError> {
    let caller = hub.auth().authenticate_http_headers(&headers)?;
    let mut ch = hub.start_worker_login(&caller).await?;
    if let Some(Json(b)) = body {
        if !b.login_hint.trim().is_empty() {
            ch.auth_url = append_oauth_login_hint(&ch.auth_url, &b.login_hint);
        }
    }
    Ok(Json(serde_json::json!({
        "login_session_id": ch.login_session_id,
        "worker_id": ch.worker_id,
        "employee_email": ch.employee_email,
        "auth_url": ch.auth_url,
        "instructions": ch.instructions,
        "expires_in_seconds": ch.expires_in_seconds,
    })))
}

#[derive(Deserialize)]
struct SubmitCodeBody {
    login_session_id: String,
    authorization_code: String,
}

async fn api_submit_login_code(
    State(hub): State<Arc<FleetHub>>,
    headers: HeaderMap,
    Json(body): Json<SubmitCodeBody>,
) -> std::result::Result<impl IntoResponse, ApiError> {
    let caller = hub.auth().authenticate_http_headers(&headers)?;
    let res = hub
        .submit_login_code(&caller, &body.login_session_id, &body.authorization_code)
        .await?;
    Ok(Json(serde_json::json!({
        "worker_id": res.worker_id,
        "auth_status": res.auth_status,
        "message": res.message,
        "signed_in_email": res.signed_in_email,
    })))
}

async fn api_logout(
    State(hub): State<Arc<FleetHub>>,
    headers: HeaderMap,
) -> std::result::Result<impl IntoResponse, ApiError> {
    let caller = hub.auth().authenticate_http_headers(&headers)?;
    hub.logout_worker(&caller).await?;
    Ok(Json(serde_json::json!({ "ok": true })))
}

// =============================================================================
// Shared Worker Pool HTTP API (/api/pool/*) — no auth, no employee role/seat
// =============================================================================

#[derive(Deserialize)]
struct PoolSubmitBody {
    #[serde(default)]
    game_project: String,
    #[serde(default)]
    conversation_id: String,
    #[serde(default)]
    timeout_seconds: i32,
    #[serde(default)]
    client_label: String,
    #[serde(default)]
    tags: HashMap<String, String>,
    prompts: Vec<PromptBody>,
}

fn pool_job_status_to_json(s: &PoolJobStatus) -> serde_json::Value {
    serde_json::json!({
        "job_id": s.job_id,
        "batch_id": s.batch_id,
        "worker_id": s.worker_id,
        "label": s.label,
        "status": s.status,
        "conversation_id": s.conversation_id,
        "error_message": s.error_message,
        "attempt": s.attempt,
        "assets": s.assets.iter().cloned().map(asset_proto_to_json).collect::<Vec<_>>(),
    })
}

async fn api_pool_submit_batch(
    State(hub): State<Arc<FleetHub>>,
    Json(body): Json<PoolSubmitBody>,
) -> std::result::Result<impl IntoResponse, ApiError> {
    let req = PoolBatchRequest {
        game_project: body.game_project,
        conversation_id: body.conversation_id,
        prompts: body
            .prompts
            .into_iter()
            .map(|p| ImagePromptSpec {
                label: p.label,
                prompt: p.prompt,
                reference_asset_ids: p.reference_asset_ids,
                output_subdir: p.output_subdir,
            })
            .collect(),
        timeout_seconds: body.timeout_seconds,
        tags: body.tags,
        client_label: body.client_label,
        reference_images: Vec::new(),
    };
    let handle = hub.submit_pool_batch(req).await?;
    let jobs: Vec<_> = handle.jobs.iter().map(pool_job_status_to_json).collect();
    Ok(Json(serde_json::json!({
        "batch_id": handle.batch_id,
        "client_label": handle.client_label,
        "job_ids": handle.job_ids,
        "jobs": jobs,
    })))
}

async fn api_pool_get_job(
    State(hub): State<Arc<FleetHub>>,
    Path(job_id): Path<String>,
) -> std::result::Result<impl IntoResponse, ApiError> {
    let status = hub.pool_job_status(&job_id)?;
    Ok(Json(pool_job_status_to_json(&status)))
}

async fn api_pool_cancel_job(
    State(hub): State<Arc<FleetHub>>,
    Path(job_id): Path<String>,
) -> std::result::Result<impl IntoResponse, ApiError> {
    let status = hub.cancel_pool_job(&job_id).await?;
    Ok(Json(pool_job_status_to_json(&status)))
}

async fn api_pool_get_batch(
    State(hub): State<Arc<FleetHub>>,
    Path(batch_id): Path<String>,
) -> std::result::Result<impl IntoResponse, ApiError> {
    let batch = hub
        .store()
        .get_batch(&batch_id)?
        .filter(|b| b.pool_mode)
        .ok_or_else(|| CoreError::NotFound(format!("pool batch '{batch_id}' not found")))?;
    let jobs = hub.list_pool_jobs_for_batch(&batch_id)?;
    let jobs: Vec<_> = jobs.iter().map(pool_job_status_to_json).collect();
    Ok(Json(serde_json::json!({
        "batch_id": batch.batch_id,
        "client_label": batch.pool_client,
        "game_project": batch.game_project,
        "jobs": jobs,
    })))
}

async fn api_pool_status(
    State(hub): State<Arc<FleetHub>>,
) -> std::result::Result<impl IntoResponse, ApiError> {
    let stats = hub.pool_stats().await?;
    let workers: Vec<_> = stats
        .workers
        .into_iter()
        .map(|w| {
            serde_json::json!({
                "worker_id": w.worker_id,
                "auth_status": w.auth_status,
                "connection_state": w.connection_state,
                "max_concurrency": w.max_concurrency,
                "active_jobs": w.active_jobs,
                "available_slots": w.available_slots,
                "eligible": w.eligible,
                "quota_blocked": w.quota_blocked,
                "quota_blocked_until": w.quota_blocked_until,
                "quota_block_reason": w.quota_block_reason,
                "quota_retry_after_seconds": w.quota_retry_after_seconds,
            })
        })
        .collect();
    Ok(Json(serde_json::json!({
        "workers": workers,
        "queued_jobs": stats.queued_jobs,
        "running_jobs": stats.running_jobs,
        "total_capacity": stats.total_capacity,
        "available_slots": stats.available_slots,
        "quota_blocked_workers": stats.quota_blocked_workers,
    })))
}

async fn api_pool_clear_quota_block(
    State(hub): State<Arc<FleetHub>>,
    Path(worker_id): Path<String>,
) -> std::result::Result<impl IntoResponse, ApiError> {
    let was_blocked = hub.clear_worker_quota_block(&worker_id)?;
    // Waking the scheduler lets queued jobs flow back to this worker immediately.
    hub.schedule_pool().await?;
    Ok(Json(serde_json::json!({
        "ok": true,
        "worker_id": worker_id,
        "was_blocked": was_blocked,
    })))
}

// =============================================================================
// Public Image Generation API (/v1/images/generations)
//
// A deliberately narrow, product-facing facade over the internal shared pool.
// It accepts one prompt, returns a generation id, and exposes only public
// generation state + downloadable images. Internal concepts (workers, shards,
// attempts, queues, accounts, CLI/provider details) never appear in responses.
// =============================================================================

struct PublicApiError {
    status: StatusCode,
    kind: &'static str,
    message: String,
}

impl PublicApiError {
    fn new(status: StatusCode, kind: &'static str, message: impl Into<String>) -> Self {
        Self {
            status,
            kind,
            message: message.into(),
        }
    }
}

impl IntoResponse for PublicApiError {
    fn into_response(self) -> Response {
        (
            self.status,
            Json(serde_json::json!({
                "error": { "message": self.message, "type": self.kind }
            })),
        )
            .into_response()
    }
}

impl From<CoreError> for PublicApiError {
    fn from(err: CoreError) -> Self {
        match err {
            CoreError::InvalidArgument(msg) => {
                PublicApiError::new(StatusCode::BAD_REQUEST, "invalid_request", msg)
            }
            CoreError::PolicyViolation(_) => PublicApiError::new(
                StatusCode::BAD_REQUEST,
                "invalid_request",
                "The request could not be accepted. Please revise the prompt and try again.",
            ),
            CoreError::Unavailable(_) => PublicApiError::new(
                StatusCode::SERVICE_UNAVAILABLE,
                "service_unavailable",
                "Image generation is temporarily unavailable. Please try again later.",
            ),
            other => {
                warn!(error = %other, "public image generation request failed");
                PublicApiError::new(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "internal_error",
                    "Image generation failed due to an internal error.",
                )
            }
        }
    }
}

#[derive(Deserialize)]
struct PublicGenerateBody {
    prompt: String,
    #[serde(default)]
    project: Option<String>,
    #[serde(default)]
    timeout_seconds: Option<i32>,
    /// Canonical img2img field: up to 3 URLs, data URLs, raw base64 strings or objects.
    #[serde(default)]
    reference_images: Option<Vec<ReferenceImageInput>>,
    /// Alias for `reference_images` (array form).
    #[serde(default)]
    images: Option<Vec<ReferenceImageInput>>,
    /// Alias for a single reference image (string/object or array).
    #[serde(default)]
    image: Option<ReferenceImageOneOrMany>,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum ReferenceImageOneOrMany {
    One(ReferenceImageInput),
    Many(Vec<ReferenceImageInput>),
}

#[derive(Deserialize)]
#[serde(untagged)]
enum ReferenceImageInput {
    Text(String),
    Object(ReferenceImageObject),
}

#[derive(Deserialize, Default)]
struct ReferenceImageObject {
    #[serde(default)]
    url: Option<String>,
    #[serde(default)]
    data: Option<String>,
    #[serde(default)]
    base64: Option<String>,
    #[serde(default)]
    b64_json: Option<String>,
    #[serde(default)]
    mime_type: Option<String>,
    #[serde(default)]
    media_type: Option<String>,
}

enum ReferenceSource {
    Url(String),
    Base64 {
        payload: String,
        hint: Option<String>,
    },
}

fn invalid_reference(index: usize, detail: &str) -> PublicApiError {
    PublicApiError::new(
        StatusCode::BAD_REQUEST,
        "invalid_request",
        format!("reference_images[{index}]: {detail}"),
    )
}

fn parse_reference_input(
    input: ReferenceImageInput,
    index: usize,
) -> std::result::Result<ReferenceSource, PublicApiError> {
    match input {
        ReferenceImageInput::Text(raw) => parse_reference_string(raw.trim(), None, index),
        ReferenceImageInput::Object(obj) => {
            let url = obj
                .url
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty());
            let data = obj
                .data
                .or(obj.base64)
                .or(obj.b64_json)
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty());
            match (url, data) {
                (Some(u), None) => {
                    if u.starts_with("http://") || u.starts_with("https://") {
                        Ok(ReferenceSource::Url(u))
                    } else if u.starts_with("data:") {
                        parse_data_url(&u, index)
                    } else {
                        Err(invalid_reference(
                            index,
                            "\"url\" must be an http:// or https:// URL",
                        ))
                    }
                }
                (None, Some(d)) => {
                    let hint = obj.mime_type.or(obj.media_type);
                    parse_reference_string(&d, hint, index)
                }
                (Some(_), Some(_)) => Err(invalid_reference(
                    index,
                    "provide either \"url\" or base64 \"data\", not both",
                )),
                (None, None) => Err(invalid_reference(
                    index,
                    "provide a \"url\" or base64 \"data\" value",
                )),
            }
        }
    }
}

fn parse_reference_string(
    raw: &str,
    hint: Option<String>,
    index: usize,
) -> std::result::Result<ReferenceSource, PublicApiError> {
    if raw.is_empty() {
        return Err(invalid_reference(index, "value cannot be empty"));
    }
    if raw.starts_with("http://") || raw.starts_with("https://") {
        return Ok(ReferenceSource::Url(raw.to_string()));
    }
    if raw.starts_with("data:") {
        return parse_data_url(raw, index);
    }
    // Anything else is treated as raw base64 for convenience.
    Ok(ReferenceSource::Base64 {
        payload: raw.to_string(),
        hint,
    })
}

fn parse_data_url(raw: &str, index: usize) -> std::result::Result<ReferenceSource, PublicApiError> {
    let rest = raw
        .strip_prefix("data:")
        .ok_or_else(|| invalid_reference(index, "malformed data URL"))?;
    let (meta, payload) = rest
        .split_once(',')
        .ok_or_else(|| invalid_reference(index, "malformed data URL (missing comma)"))?;
    let meta_lc = meta.to_ascii_lowercase();
    if !meta_lc.split(';').any(|part| part.trim() == "base64") {
        return Err(invalid_reference(
            index,
            "data URLs must be base64-encoded (data:image/...;base64,...)",
        ));
    }
    let hint = meta
        .split(';')
        .next()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty() && s != "application/octet-stream");
    Ok(ReferenceSource::Base64 {
        payload: payload.to_string(),
        hint,
    })
}

fn decode_reference_base64(
    payload: &str,
    index: usize,
) -> std::result::Result<Vec<u8>, PublicApiError> {
    let cleaned: String = payload.chars().filter(|c| !c.is_whitespace()).collect();
    // Reject obviously oversized payloads before decoding (base64 expands ~4/3).
    if cleaned.len() > PUBLIC_MAX_REFERENCE_BYTES.saturating_mul(2) {
        return Err(invalid_reference(
            index,
            "image is too large (maximum 8 MB per reference image)",
        ));
    }
    use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD};
    STANDARD
        .decode(&cleaned)
        .or_else(|_| STANDARD_NO_PAD.decode(&cleaned))
        .or_else(|_| URL_SAFE.decode(&cleaned))
        .or_else(|_| URL_SAFE_NO_PAD.decode(&cleaned))
        .map_err(|_| invalid_reference(index, "invalid base64 data"))
}

fn sniff_reference_image(bytes: &[u8]) -> Option<&'static str> {
    if bytes.len() >= 8 && &bytes[..8] == b"\x89PNG\r\n\x1a\n" {
        Some("image/png")
    } else if bytes.len() >= 3 && bytes[0] == 0xFF && bytes[1] == 0xD8 && bytes[2] == 0xFF {
        Some("image/jpeg")
    } else if bytes.len() >= 12 && &bytes[..4] == b"RIFF" && &bytes[8..12] == b"WEBP" {
        Some("image/webp")
    } else {
        None
    }
}

async fn fetch_reference_url(
    url: &str,
    index: usize,
) -> std::result::Result<Vec<u8>, PublicApiError> {
    if url.len() > 4096 {
        return Err(invalid_reference(index, "URL is too long"));
    }
    let max_bytes = PUBLIC_MAX_REFERENCE_BYTES.to_string();
    let fetch = tokio::process::Command::new("curl")
        .args([
            "-fsSL",
            "--proto",
            "=http,https",
            "--proto-redir",
            "=http,https",
            "--connect-timeout",
            "5",
            "--max-time",
            "25",
            "--max-redirs",
            "3",
            "--max-filesize",
            &max_bytes,
            "--user-agent",
            "image-generation-api/1.0",
            "--",
            url,
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .output();
    let output = match tokio::time::timeout(Duration::from_secs(30), fetch).await {
        Ok(Ok(output)) => output,
        Ok(Err(e)) => {
            warn!(index, error = %e, "failed to launch reference image download");
            return Err(invalid_reference(
                index,
                "could not be downloaded (choose a URL that returns a PNG, JPEG, or WebP image directly)",
            ));
        }
        Err(_) => {
            return Err(invalid_reference(
                index,
                "could not be downloaded within the time limit",
            ));
        }
    };
    if !output.status.success() {
        let stderr: String = String::from_utf8_lossy(&output.stderr)
            .chars()
            .take(200)
            .collect();
        warn!(index, code = ?output.status.code(), stderr = %stderr, "reference image URL download failed");
        return Err(invalid_reference(
            index,
            "could not be downloaded (choose a URL that returns a PNG, JPEG, or WebP image directly)",
        ));
    }
    if output.stdout.len() > PUBLIC_MAX_REFERENCE_BYTES {
        return Err(invalid_reference(
            index,
            "image is too large (maximum 8 MB per reference image)",
        ));
    }
    Ok(output.stdout)
}

async fn resolve_reference_images(
    inputs: Vec<ReferenceImageInput>,
) -> std::result::Result<Vec<ReferenceImage>, PublicApiError> {
    if inputs.len() > PUBLIC_MAX_REFERENCE_IMAGES {
        return Err(PublicApiError::new(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "At most 3 reference images are supported per request.",
        ));
    }
    let mut out = Vec::with_capacity(inputs.len());
    for (index, input) in inputs.into_iter().enumerate() {
        let source = parse_reference_input(input, index)?;
        let (bytes, _hint) = match source {
            ReferenceSource::Url(url) => (fetch_reference_url(&url, index).await?, None),
            ReferenceSource::Base64 { payload, hint } => {
                (decode_reference_base64(&payload, index)?, hint)
            }
        };
        if bytes.is_empty() {
            return Err(invalid_reference(index, "image is empty"));
        }
        if bytes.len() > PUBLIC_MAX_REFERENCE_BYTES {
            return Err(invalid_reference(
                index,
                "image is too large (maximum 8 MB per reference image)",
            ));
        }
        let Some(mime_type) = sniff_reference_image(&bytes) else {
            return Err(invalid_reference(
                index,
                "unsupported or invalid image format (expected PNG, JPEG, or WebP)",
            ));
        };
        out.push(ReferenceImage {
            mime_type: mime_type.to_string(),
            sha256: sha256_hex(&bytes),
            data: bytes,
        });
    }
    Ok(out)
}

fn public_generation_json(
    hub: &FleetHub,
    generation_id: &str,
) -> std::result::Result<serde_json::Value, PublicApiError> {
    let batch = hub
        .store()
        .get_batch(generation_id)
        .map_err(PublicApiError::from)?
        .filter(|b| b.pool_mode)
        .ok_or_else(|| {
            PublicApiError::new(StatusCode::NOT_FOUND, "not_found", "Generation not found.")
        })?;
    let jobs = hub
        .list_pool_jobs_for_batch(generation_id)
        .map_err(PublicApiError::from)?;

    let is_terminal = |s: &str| matches!(s, "COMPLETED" | "FAILED" | "CANCELLED" | "DENIED");
    let still_working = jobs.iter().any(|j| !is_terminal(&j.status));
    let mut images = Vec::new();
    for job in &jobs {
        // Return every artifact actually produced. A job that timed out or lost its
        // worker after generating usable images still exposes those images instead
        // of discarding them. Quota failures produce no artifacts and stay `failed`.
        for a in &job.assets {
            images.push(serde_json::json!({
                "url": a.signed_download_url,
                "mime_type": a.mime_type,
                "width": a.width,
                "height": a.height,
                "bytes": a.byte_size,
            }));
        }
    }

    let status = if still_working {
        "processing"
    } else if images.is_empty() {
        "failed"
    } else {
        "succeeded"
    };
    let mut out = serde_json::json!({
        "id": generation_id,
        "status": status,
        "created_at": batch.created_at,
        "images": images,
    });
    if status == "failed" {
        let cancelled = jobs.iter().any(|j| j.status == "CANCELLED");
        let message = if cancelled {
            "The generation was cancelled."
        } else if jobs
            .iter()
            .any(|j| j.status == "COMPLETED" && j.assets.is_empty())
        {
            "No image was produced. Please try again later."
        } else {
            "Image generation failed. Please try again later."
        };
        out["error"] = serde_json::json!({ "message": message, "type": "generation_failed" });
    }
    Ok(out)
}

async fn api_public_generate_image(
    State(hub): State<Arc<FleetHub>>,
    payload: std::result::Result<Json<PublicGenerateBody>, JsonRejection>,
) -> std::result::Result<Response, PublicApiError> {
    let Json(body) = payload.map_err(|_| {
        PublicApiError::new(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "Request body must be a JSON object with a non-empty \"prompt\" string.",
        )
    })?;
    let PublicGenerateBody {
        prompt: raw_prompt,
        project,
        timeout_seconds: timeout_opt,
        reference_images: refs_canonical,
        images: refs_images,
        image: refs_image,
    } = body;
    let prompt = raw_prompt.trim().to_string();
    if prompt.is_empty() {
        return Err(PublicApiError::new(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "The \"prompt\" field must be a non-empty string.",
        ));
    }
    if prompt.chars().count() > 8000 {
        return Err(PublicApiError::new(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "The \"prompt\" field is too long.",
        ));
    }
    let timeout_seconds = timeout_opt.unwrap_or(0);
    if timeout_seconds < 0 {
        return Err(PublicApiError::new(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "The \"timeout_seconds\" field must be a positive integer.",
        ));
    }

    // `image`, `images` and `reference_images` are accepted aliases; combine them
    // in that order so callers can use whichever name they prefer.
    let mut reference_inputs: Vec<ReferenceImageInput> = Vec::new();
    if let Some(image) = refs_image {
        match image {
            ReferenceImageOneOrMany::One(one) => reference_inputs.push(one),
            ReferenceImageOneOrMany::Many(many) => reference_inputs.extend(many),
        }
    }
    if let Some(images) = refs_images {
        reference_inputs.extend(images);
    }
    if let Some(refs) = refs_canonical {
        reference_inputs.extend(refs);
    }
    if reference_inputs.len() > PUBLIC_MAX_REFERENCE_IMAGES {
        return Err(PublicApiError::new(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "At most 3 reference images are supported per request.",
        ));
    }
    let reference_images = resolve_reference_images(reference_inputs).await?;

    let req = PoolBatchRequest {
        game_project: project.unwrap_or_default().trim().to_string(),
        conversation_id: String::new(),
        prompts: vec![ImagePromptSpec {
            label: "image".to_string(),
            prompt,
            reference_asset_ids: Vec::new(),
            output_subdir: String::new(),
        }],
        timeout_seconds,
        tags: HashMap::new(),
        client_label: "image-generations-api".to_string(),
        reference_images,
    };
    let handle = hub
        .submit_pool_batch(req)
        .await
        .map_err(PublicApiError::from)?;
    let json = public_generation_json(&hub, &handle.batch_id)?;
    Ok((StatusCode::ACCEPTED, Json(json)).into_response())
}

async fn api_public_get_generation(
    State(hub): State<Arc<FleetHub>>,
    Path(generation_id): Path<String>,
) -> std::result::Result<Response, PublicApiError> {
    let json = public_generation_json(&hub, &generation_id)?;
    Ok(Json(json).into_response())
}

#[derive(Serialize)]
struct AssetJson {
    asset_id: String,
    job_id: String,
    worker_id: String,
    employee_email: String,
    game_project: String,
    conversation_id: String,
    prompt_excerpt: String,
    sha256: String,
    rel_path: String,
    mime_type: String,
    byte_size: i64,
    width: i32,
    height: i32,
    review_status: String,
    reviewed_by: String,
    review_note: String,
    reviewed_at: String,
    created_at: String,
    signed_download_url: String,
}

fn asset_proto_to_json(a: fleet_proto::v1::AssetMetadata) -> AssetJson {
    AssetJson {
        asset_id: a.asset_id,
        job_id: a.job_id,
        worker_id: a.worker_id,
        employee_email: a.employee_email,
        game_project: a.game_project,
        conversation_id: a.conversation_id,
        prompt_excerpt: a.prompt_excerpt,
        sha256: a.sha256,
        rel_path: a.rel_path,
        mime_type: a.mime_type,
        byte_size: a.byte_size,
        width: a.width,
        height: a.height,
        review_status: a.review_status,
        reviewed_by: a.reviewed_by,
        review_note: a.review_note,
        reviewed_at: a.reviewed_at,
        created_at: a.created_at,
        signed_download_url: a.signed_download_url,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Body;
    use fleet_core::auth::AuthConfig;
    use fleet_core::config::PolicyConfig;
    use fleet_core::store::FleetStore;
    use fleet_core::vault::{sha256_hex, LocalVault};
    use fleet_proto::v1::ArtifactHeader;
    use http::Request;
    use http_body_util::BodyExt;
    use tempfile::TempDir;
    use tower::ServiceExt;

    #[tokio::test]
    async fn serves_dashboard_and_verifies_hmac_signed_downloads() {
        let tmp = TempDir::new().unwrap();
        let store = FleetStore::open(tmp.path().join("fleet.db")).unwrap();
        let vault = LocalVault::open(tmp.path(), b"http-test-hmac".to_vec()).unwrap();
        store
            .upsert_worker(
                "agy-worker-alice",
                "alice@studio.example.com",
                2,
                "READY",
                "ONLINE",
                None,
            )
            .unwrap();

        let auth = AuthProvider::new(AuthConfig {
            allow_dev_headers: true,
            ..Default::default()
        });
        let hub = FleetHub::new(
            store,
            vault,
            auth,
            PolicyConfig::default(),
            "http://localhost:8080".into(),
        );

        let png = b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\x00\x00\x00\x10\x00\x00\x00\x10\x08\x06\x00\x00\x00\x1f\xf3\xff\x61".to_vec();
        let receipt = hub
            .ingest_artifact(
                ArtifactHeader {
                    worker_id: "agy-worker-alice".into(),
                    employee_email: "alice@studio.example.com".into(),
                    job_id: String::new(),
                    batch_id: String::new(),
                    game_project: "aurora".into(),
                    conversation_id: "conv-1".into(),
                    prompt_excerpt: "forest tree tile".into(),
                    tool_args_json: "{}".into(),
                    filename: "tree.png".into(),
                    mime_type: "image/png".into(),
                    expected_sha256: sha256_hex(&png),
                },
                png.clone(),
            )
            .await
            .unwrap();

        let app = build_router(Arc::clone(&hub));

        // 1. Health check
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/healthz")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);

        // 2. Valid HMAC signed download URL
        let path_and_q = receipt
            .signed_download_url
            .strip_prefix("http://localhost:8080")
            .unwrap();
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(path_and_q)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let body = resp.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(body.as_ref(), png.as_slice());

        // 3. Tampered signature rejected with 403
        let bad_uri = format!("/files/{}?exp=9999999999&sig=deadbeef", receipt.asset_id);
        let resp = app
            .oneshot(Request::builder().uri(bad_uri).body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);
    }
}
