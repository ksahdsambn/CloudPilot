//! Task C12: Unified command dispatch middleware & wiring helpers (`RT-01`, `JOB-01`).

use crate::common::{
    set_request_id_header, ApiError, AppState, AuthContext, ExtractedRequestId,
    OptionalConfirmationToken, OptionalIdempotencyKey, X_IDEMPOTENCY_REPLAYED_HEADER,
};
use axum::http::header::CONTENT_TYPE;
use axum::http::{HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Router;
use cp_core::{CommandBus, CommandEnvelope, RequestId, ResourceGenerationRef};
use cp_jobs::commands::{PgCommandBus, SyncCommandOutcome};
use serde::Serialize;
use serde_json::Value;
use std::sync::Arc;

/// Shared C12 HTTP dependency wired via `axum::Extension<C12CommandDeps>`.
#[derive(Clone, Debug)]
pub struct C12CommandDeps {
    pub bus: Arc<PgCommandBus>,
}

impl C12CommandDeps {
    #[must_use]
    pub fn new(bus: Arc<PgCommandBus>) -> Self {
        Self { bus }
    }
}

/// Dispatch an HTTP mutating command through [`PgCommandBus`] and format `202` / `X-Idempotency-Replayed` / `ApiError`.
#[allow(clippy::too_many_arguments)]
pub async fn dispatch_http_command(
    bus: &PgCommandBus,
    ctx: AuthContext,
    ExtractedRequestId(request_id): ExtractedRequestId,
    OptionalIdempotencyKey(idempotency_key): OptionalIdempotencyKey,
    OptionalConfirmationToken(confirmation_token): OptionalConfirmationToken,
    action: impl Into<String>,
    target_resources: Vec<ResourceGenerationRef>,
    payload: Value,
) -> Result<Response, ApiError> {
    let envelope = CommandEnvelope {
        principal: ctx.principal,
        request_id: request_id.clone(),
        idempotency_key,
        confirmation_token,
        action: action.into(),
        target_resources,
        payload,
    };

    let outcome = bus
        .dispatch(envelope)
        .await
        .map_err(|e| ApiError::new(e, request_id))?;

    let status = StatusCode::from_u16(outcome.status_code).unwrap_or(StatusCode::ACCEPTED);
    let body_bytes = serde_json::to_vec(&outcome.body).unwrap_or_else(|_| b"{}".to_vec());
    let mut resp = (status, [(CONTENT_TYPE, "application/json")], body_bytes).into_response();
    if outcome.replayed {
        resp.headers_mut().insert(
            X_IDEMPOTENCY_REPLAYED_HEADER.clone(),
            HeaderValue::from_static("true"),
        );
    }
    Ok(resp)
}

/// Convert a [`SyncCommandOutcome`] into an HTTP JSON response with `X-Request-Id` and
/// `X-Idempotency-Replayed: true` when replayed.
pub fn sync_outcome_to_response<T: Serialize>(
    outcome: SyncCommandOutcome<T>,
    request_id: &RequestId,
) -> Response {
    match outcome {
        SyncCommandOutcome::Replayed { status_code, body } => {
            let status = StatusCode::from_u16(status_code).unwrap_or(StatusCode::OK);
            let body_bytes = serde_json::to_vec(&body).unwrap_or_else(|_| b"{}".to_vec());
            let mut resp =
                (status, [(CONTENT_TYPE, "application/json")], body_bytes).into_response();
            resp.headers_mut().insert(
                X_IDEMPOTENCY_REPLAYED_HEADER.clone(),
                HeaderValue::from_static("true"),
            );
            set_request_id_header(resp.headers_mut(), request_id);
            resp
        }
        SyncCommandOutcome::Executed {
            status_code,
            value: _,
            body,
        } => {
            let status = StatusCode::from_u16(status_code).unwrap_or(StatusCode::OK);
            let body_bytes = serde_json::to_vec(&body).unwrap_or_else(|_| b"{}".to_vec());
            let mut resp =
                (status, [(CONTENT_TYPE, "application/json")], body_bytes).into_response();
            set_request_id_header(resp.headers_mut(), request_id);
            resp
        }
    }
}

pub fn router() -> Router<AppState> {
    Router::new()
}
