//! Task D32: Lifecycle orchestration status & manual tick routes (`/api/v1/system/orchestration/*`).

use crate::common::{set_request_id_header, ApiError, AppState, AuthContext, ExtractedRequestId};
use axum::{
    extract::Extension,
    http::StatusCode,
    response::{IntoResponse, Response},
    routing::{get, post},
    Json, Router,
};
use cp_core::{CoreError, ErrorCode, RequestId};
use cp_domain::orchestration::lifecycle::{
    LifecycleOrchestrator, LifecycleTickOptions, LifecycleTickReport,
};
use serde::{Deserialize, Serialize};
use std::sync::Arc;

#[derive(Clone)]
pub struct D32HttpDeps {
    pub orchestrator: Arc<LifecycleOrchestrator>,
}

impl std::fmt::Debug for D32HttpDeps {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("D32HttpDeps").finish()
    }
}

impl D32HttpDeps {
    #[must_use]
    pub fn new(orchestrator: Arc<LifecycleOrchestrator>) -> Self {
        Self { orchestrator }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct OrchestrationStatusDto {
    pub status: String,
    pub last_report: Option<LifecycleTickReport>,
}

#[derive(Clone, Debug, Default, Deserialize)]
pub struct TriggerTickRequestDto {
    pub run_cost_sync: Option<bool>,
    pub batch_limit: Option<i64>,
}

pub fn router() -> Router<AppState> {
    Router::new()
        .route(
            "/system/orchestration/status",
            get(get_orchestration_status),
        )
        .route(
            "/system/orchestration/tick",
            post(trigger_orchestration_tick),
        )
}

pub fn router_with_deps(deps: Arc<D32HttpDeps>) -> Router<AppState> {
    router().layer(Extension(deps))
}

fn require_deps(
    maybe: Option<Extension<Arc<D32HttpDeps>>>,
    request_id: &RequestId,
) -> Result<Arc<D32HttpDeps>, ApiError> {
    maybe.map(|Extension(d)| d).ok_or_else(|| {
        ApiError::new(
            CoreError::new(
                ErrorCode::MaintenanceMode,
                "D32 LifecycleOrchestrator is not wired on this router",
            ),
            request_id.clone(),
        )
    })
}

async fn get_orchestration_status(
    auth: AuthContext,
    ExtractedRequestId(request_id): ExtractedRequestId,
    maybe_deps: Option<Extension<Arc<D32HttpDeps>>>,
) -> Result<Response, ApiError> {
    auth.require_super_admin()
        .map_err(|e| ApiError::new(e, request_id.clone()))?;
    let deps = require_deps(maybe_deps, &request_id)?;
    let last_report = deps.orchestrator.last_report().await;
    let dto = OrchestrationStatusDto {
        status: "ready".to_string(),
        last_report,
    };
    let mut resp = (StatusCode::OK, Json(dto)).into_response();
    set_request_id_header(resp.headers_mut(), &request_id);
    Ok(resp)
}

async fn trigger_orchestration_tick(
    auth: AuthContext,
    ExtractedRequestId(request_id): ExtractedRequestId,
    maybe_deps: Option<Extension<Arc<D32HttpDeps>>>,
    body_opt: Option<Json<TriggerTickRequestDto>>,
) -> Result<Response, ApiError> {
    auth.require_super_admin()
        .map_err(|e| ApiError::new(e, request_id.clone()))?;
    let deps = require_deps(maybe_deps, &request_id)?;
    let req = body_opt.map(|Json(b)| b).unwrap_or_default();
    let opts = LifecycleTickOptions {
        batch_limit: req.batch_limit.unwrap_or(50).clamp(1, 500),
        run_cost_sync: req.run_cost_sync.unwrap_or(false),
        ..LifecycleTickOptions::default()
    };
    let report = deps
        .orchestrator
        .run_lifecycle_tick(opts)
        .await
        .map_err(|e| ApiError::new(e, request_id.clone()))?;
    let mut resp = (StatusCode::OK, Json(report)).into_response();
    set_request_id_header(resp.headers_mut(), &request_id);
    Ok(resp)
}
