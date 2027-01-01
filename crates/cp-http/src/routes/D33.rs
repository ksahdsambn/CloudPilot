//! Task D33: Non-overlapping `/api/v1` notification outbox worker & tenant-filtered SSE replay/stream routes (`MSG-01`, `MSG-02`, `UI-01`).
//!
//! Mounted routes (zero overlap with `C13` `/events/stream` or `D16` `/notifications/*`):
//! - `GET  /api/v1/events/replay`
//! - `GET  /api/v1/events/stream/filtered`
//! - `GET  /api/v1/notifications/outbox/status`
//! - `POST /api/v1/notifications/outbox/dispatch`

use crate::common::{
    ping_envelope, resync_required_envelope, set_request_id_header, sse_response, ApiError,
    AppState, AuthContext, ExtractedRequestId, SseProtocolStream, SseResumeParams,
    SSE_HEARTBEAT_INTERVAL,
};
use crate::routes::c01::C01HttpState;
use crate::routes::c02::C02HttpDeps;
use axum::body::Bytes;
use axum::extract::{Extension, Query};
use axum::http::{header::CONTENT_TYPE, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use cp_core::{Clock, RequestId};
use cp_db::repos::d33::TenantEventFeedResult;
use cp_domain::orchestration::events::{EventOrchestrationService, ReplayResponseEnvelope};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::sync::Arc;
use tokio::sync::oneshot;

/// Shared HTTP dependencies for D33 routes (`Extension<Arc<D33HttpDeps>>`).
#[derive(Clone)]
pub struct D33HttpDeps {
    pub service: Arc<EventOrchestrationService>,
    pub clock: Arc<dyn Clock>,
}

impl std::fmt::Debug for D33HttpDeps {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("D33HttpDeps").finish()
    }
}

impl D33HttpDeps {
    #[must_use]
    pub fn new(service: Arc<EventOrchestrationService>, clock: Arc<dyn Clock>) -> Self {
        Self { service, clock }
    }
}

#[derive(Clone, Debug, Default, Deserialize)]
pub struct ReplayLimitParams {
    pub limit: Option<i64>,
}

#[derive(Clone, Debug, Default, Deserialize)]
pub struct DispatchOutboxRequestDto {
    #[serde(default)]
    pub limit: Option<i64>,
    #[serde(default)]
    pub flush_digests: bool,
    #[serde(default)]
    pub force_digest_flush: bool,
}

#[derive(Clone, Debug, Serialize)]
pub struct DispatchOutboxResponseDto {
    pub flushed_digest_ids: Vec<String>,
    pub claimed: usize,
    pub accepted: usize,
    pub delivered: usize,
    pub retried: usize,
    pub failed: usize,
    pub suppressed: usize,
}

/// Pre-mounted non-overlapping D33 router merged into `cp_http::routes::build_router()`.
pub fn router() -> Router<AppState> {
    Router::new()
        .route("/events/replay", get(replay_events))
        .route("/events/stream/filtered", get(events_stream_filtered))
        .route("/notifications/outbox/status", get(get_outbox_status))
        .route(
            "/notifications/outbox/dispatch",
            post(dispatch_outbox_batch),
        )
}

/// Mount D33 routes with pre-attached [`D33HttpDeps`] extension (useful in isolated tests).
pub fn router_with_deps(deps: Arc<D33HttpDeps>) -> Router<AppState> {
    router().layer(Extension(deps))
}

fn require_deps(
    maybe: Option<Extension<Arc<D33HttpDeps>>>,
    request_id: &RequestId,
) -> Result<Arc<D33HttpDeps>, ApiError> {
    maybe.map(|Extension(d)| d).ok_or_else(|| {
        ApiError::service_unavailable(
            request_id.clone(),
            "Event orchestration service is not configured",
        )
    })
}

fn json_ok_with_request_id<T: Serialize>(body: &T, request_id: &RequestId) -> Response {
    let bytes = serde_json::to_vec(body).unwrap_or_else(|_| b"{}".to_vec());
    let mut resp = (StatusCode::OK, [(CONTENT_TYPE, "application/json")], bytes).into_response();
    set_request_id_header(resp.headers_mut(), request_id);
    resp
}

async fn replay_events(
    auth: AuthContext,
    ExtractedRequestId(request_id): ExtractedRequestId,
    resume: SseResumeParams,
    Query(extra): Query<ReplayLimitParams>,
    maybe_deps: Option<Extension<Arc<D33HttpDeps>>>,
) -> Result<Response, ApiError> {
    let deps = require_deps(maybe_deps, &request_id)?;
    let limit = extra.limit.unwrap_or(100).clamp(1, 500);

    let feed = deps
        .service
        .replay_events_for_principal(
            &auth.principal,
            resume.last_event_id,
            resume.invalid_cursor,
            &resume.topics,
            limit,
        )
        .await
        .map_err(|e| ApiError::new(e, request_id.clone()))?;

    let envelope = match feed {
        TenantEventFeedResult::Events { events, has_more } => {
            let last_event_id = events.last().map(|e| e.event_id.clone());
            ReplayResponseEnvelope {
                events,
                has_more,
                resync_required: false,
                resync_reason: None,
                suggested_endpoints: Vec::new(),
                last_event_id,
            }
        }
        TenantEventFeedResult::ResyncRequired {
            reason,
            suggested_endpoints,
        } => ReplayResponseEnvelope {
            events: Vec::new(),
            has_more: false,
            resync_required: true,
            resync_reason: Some(reason),
            suggested_endpoints,
            last_event_id: None,
        },
    };

    Ok(json_ok_with_request_id(&envelope, &request_id))
}

async fn events_stream_filtered(
    auth: AuthContext,
    resume: SseResumeParams,
    maybe_deps: Option<Extension<Arc<D33HttpDeps>>>,
    c01_state: Option<Extension<Arc<C01HttpState>>>,
    c02_deps: Option<Extension<C02HttpDeps>>,
) -> Result<Response, ApiError> {
    let deps = require_deps(maybe_deps, &auth.request_id)?;
    let now = deps.clock.now_utc();

    let ctx = deps
        .service
        .load_principal_visibility_context(&auth.principal)
        .await
        .map_err(|e| ApiError::new(e, auth.request_id.clone()))?;
    if !ctx.active {
        return Err(ApiError::unauthorized(
            auth.request_id.clone(),
            "UNAUTHORIZED",
            "user account or API token is inactive or revoked",
        ));
    }

    let mut initial_events = Vec::new();
    let replay_result = deps
        .service
        .replay_events_for_principal(
            &auth.principal,
            resume.last_event_id,
            resume.invalid_cursor,
            &resume.topics,
            200,
        )
        .await
        .map_err(|e| ApiError::new(e, auth.request_id.clone()))?;

    match replay_result {
        TenantEventFeedResult::ResyncRequired {
            reason,
            suggested_endpoints,
        } => {
            let refs: Vec<&str> = suggested_endpoints.iter().map(String::as_str).collect();
            initial_events.push(resync_required_envelope(&reason, &refs, now));
        }
        TenantEventFeedResult::Events { events, has_more } => {
            initial_events.push(ping_envelope(now));
            initial_events.extend(events);
            if has_more {
                initial_events.push(resync_required_envelope("replay_limit_exceeded", &[], now));
            }
        }
    }

    let live_rx = deps
        .service
        .sse_publisher()
        .subscribe_filtered_mpsc(ctx, resume.topics, 256);

    let c01_rx = c01_state.as_ref().map(|Extension(st)| {
        st.service
            .revocation_hub()
            .subscribe_session(auth.principal.user_id, auth.principal.session_id)
    });
    let c02_rx = c02_deps.as_ref().map(|Extension(c02)| {
        c02.broadcaster
            .subscribe_user_oneshot(auth.principal.user_id)
    });
    let api_tok_rx = Some(
        deps.service
            .api_token_revocation_hub()
            .subscribe_principal(auth.principal.user_id, auth.principal.api_token_id),
    );
    let merged_revocation_rx = merge_revocation_receivers(c01_rx, c02_rx, api_tok_rx);

    let stream = SseProtocolStream::from_mpsc(
        initial_events,
        live_rx,
        merged_revocation_rx,
        SSE_HEARTBEAT_INTERVAL,
    );
    Ok(sse_response(stream, &auth.request_id))
}

async fn get_outbox_status(
    auth: AuthContext,
    ExtractedRequestId(request_id): ExtractedRequestId,
    maybe_deps: Option<Extension<Arc<D33HttpDeps>>>,
) -> Result<Response, ApiError> {
    if !auth.principal.role.is_super_admin() {
        return Err(ApiError::forbidden(
            request_id,
            "FORBIDDEN",
            "only super_admin may inspect global outbox dispatch status",
        ));
    }
    let deps = require_deps(maybe_deps, &request_id)?;
    let stats = deps
        .service
        .outbox_stats()
        .await
        .map_err(|e| ApiError::new(e, request_id.clone()))?;

    Ok(json_ok_with_request_id(
        &json!({
            "stats": stats,
            "checked_at": deps.clock.now_utc(),
        }),
        &request_id,
    ))
}

async fn dispatch_outbox_batch(
    auth: AuthContext,
    ExtractedRequestId(request_id): ExtractedRequestId,
    maybe_deps: Option<Extension<Arc<D33HttpDeps>>>,
    body: Bytes,
) -> Result<Response, ApiError> {
    if !auth.principal.role.is_super_admin() {
        return Err(ApiError::forbidden(
            request_id,
            "FORBIDDEN",
            "only super_admin may trigger outbox dispatch cycles",
        ));
    }
    auth.require_can_mutate()
        .map_err(|e| ApiError::new(e, request_id.clone()))?;

    let deps = require_deps(maybe_deps, &request_id)?;

    let req: DispatchOutboxRequestDto = if body.is_empty() {
        DispatchOutboxRequestDto::default()
    } else {
        serde_json::from_slice(&body).map_err(|e| {
            ApiError::validation(
                request_id.clone(),
                format!("invalid dispatch request JSON: {e}"),
                Vec::new(),
            )
        })?
    };

    let limit = req.limit.unwrap_or(50).clamp(1, 500);
    let (flushed, report) = if req.flush_digests || req.force_digest_flush {
        deps.service
            .run_cycle(req.force_digest_flush, limit)
            .await
            .map_err(|e| ApiError::new(e, request_id.clone()))?
    } else {
        let rep = deps
            .service
            .dispatch_due_outbox(limit)
            .await
            .map_err(|e| ApiError::new(e, request_id.clone()))?;
        (Vec::new(), rep)
    };

    let dto = DispatchOutboxResponseDto {
        flushed_digest_ids: flushed.into_iter().map(|id| id.0.to_string()).collect(),
        claimed: report.claimed,
        accepted: report.accepted,
        delivered: report.delivered,
        retried: report.retried,
        failed: report.failed,
        suppressed: report.suppressed,
    };
    Ok(json_ok_with_request_id(&dto, &request_id))
}

fn merge_revocation_receivers(
    c01_rx: Option<oneshot::Receiver<String>>,
    c02_rx: Option<oneshot::Receiver<String>>,
    api_tok_rx: Option<oneshot::Receiver<String>>,
) -> Option<oneshot::Receiver<String>> {
    let receivers: Vec<oneshot::Receiver<String>> =
        [c01_rx, c02_rx, api_tok_rx].into_iter().flatten().collect();
    if receivers.is_empty() {
        return None;
    }
    if receivers.len() == 1 {
        return receivers.into_iter().next();
    }

    let (tx, rx) = oneshot::channel::<String>();
    tokio::spawn(async move {
        let mut iter = receivers.into_iter();
        let mut r1 = iter.next();
        let mut r2 = iter.next();
        let mut r3 = iter.next();
        loop {
            if r1.is_none() && r2.is_none() && r3.is_none() {
                break;
            }
            tokio::select! {
                res = async { r1.as_mut().unwrap().await }, if r1.is_some() => {
                    r1 = None;
                    if let Ok(reason) = res {
                        let _ = tx.send(reason);
                        break;
                    }
                }
                res = async { r2.as_mut().unwrap().await }, if r2.is_some() => {
                    r2 = None;
                    if let Ok(reason) = res {
                        let _ = tx.send(reason);
                        break;
                    }
                }
                res = async { r3.as_mut().unwrap().await }, if r3.is_some() => {
                    r3 = None;
                    if let Ok(reason) = res {
                        let _ = tx.send(reason);
                        break;
                    }
                }
            }
        }
    });
    Some(rx)
}

/// Compile-time check ensuring [`Json`] import stays clean if schema helpers are extended.
#[allow(dead_code)]
fn _json_marker() -> Json<Value> {
    Json(json!({}))
}
