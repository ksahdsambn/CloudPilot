//! Task D34: Unified `/api/v1/overview` HTTP route (`UI-01`, `COST-01`, `TRF-01..03`).
//!
//! Endpoint mounted under `/api/v1` by `routes::build_router`:
//! - `GET /overview?scope=global|personal`

use crate::common::{set_request_id_header, ApiError, AppState, AuthContext, ExtractedRequestId};
use crate::routes::c06::JobSummaryDto;
use axum::{
    extract::{Extension, Query},
    http::StatusCode,
    response::{IntoResponse, Response},
    routing::get,
    Json, Router,
};
use chrono::{DateTime, Utc};
use cp_core::{AuthIdentityType, Clock, CoreError, ErrorCode, RequestId};
use cp_db::repos::d22::{CostSummaryView, CreditsView};
use cp_db::repos::d34::{D34Repo, OverviewJobItem, OverviewScope};
use cp_domain::overview::{OverviewDashboard, OverviewService, OverviewTrafficTrendPoint};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::sync::Arc;

/// Runtime services injected via Axum `Extension<Arc<D34HttpServices>>`.
#[derive(Clone)]
pub struct D34HttpServices {
    pub overview: Arc<OverviewService>,
}

impl std::fmt::Debug for D34HttpServices {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("D34HttpServices").finish()
    }
}

impl D34HttpServices {
    #[must_use]
    pub fn new(overview: Arc<OverviewService>) -> Self {
        Self { overview }
    }

    #[must_use]
    pub fn from_repo(repo: D34Repo, clock: Arc<dyn Clock>) -> Self {
        Self::new(Arc::new(OverviewService::new(repo, clock)))
    }
}

#[derive(Clone, Debug, Default, Deserialize)]
pub struct OverviewQuery {
    pub scope: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OverviewInstanceCountsDto {
    pub total: i64,
    pub running: i64,
    pub stopped: i64,
    pub locked: i64,
    pub pending_destruction: i64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OverviewTrafficSummaryDto {
    pub total_used_bytes: i64,
    pub total_quota_bytes: Option<i64>,
    pub trend: Vec<OverviewTrafficTrendPoint>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct OverviewResponseDto {
    pub scope: OverviewScope,
    pub instance_counts: OverviewInstanceCountsDto,
    pub traffic_summary: OverviewTrafficSummaryDto,
    pub cost_summary: CostSummaryView,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub credits_summary: Option<CreditsView>,
    pub pending_alerts: Vec<Value>,
    pub recent_jobs: Vec<JobSummaryDto>,
    pub generated_at: DateTime<Utc>,
}

impl From<OverviewDashboard> for OverviewResponseDto {
    fn from(dash: OverviewDashboard) -> Self {
        let recent_jobs = dash.recent_jobs.into_iter().map(job_item_to_dto).collect();
        Self {
            scope: dash.scope,
            instance_counts: OverviewInstanceCountsDto {
                total: dash.instances.total,
                running: dash.instances.running,
                stopped: dash.instances.stopped,
                locked: dash.instances.breaker_locked,
                pending_destruction: dash.instances.pending_destruction,
            },
            traffic_summary: OverviewTrafficSummaryDto {
                total_used_bytes: dash.traffic.total_used_bytes,
                total_quota_bytes: dash.traffic.total_quota_bytes,
                trend: dash.traffic.trend,
            },
            cost_summary: dash.cost_summary,
            credits_summary: dash.credits_summary,
            pending_alerts: dash.pending_alerts,
            recent_jobs,
            generated_at: dash.generated_at,
        }
    }
}

fn job_item_to_dto(item: OverviewJobItem) -> JobSummaryDto {
    JobSummaryDto {
        id: item.id.0.to_string(),
        batch_id: item.batch_id.map(|b| b.to_string()),
        job_type: item.job_type,
        target_type: item.target_type,
        target_id: item.target_id,
        target_generation: item.target_generation,
        status: item.status,
        attempt_count: item.attempt_count,
        max_attempts: item.max_attempts,
        cloud_operation_id: item.cloud_operation_id,
        error_code: item.error_code,
        error_message: item.error_message,
        next_retry_at: item.next_retry_at,
        created_at: item.created_at,
        updated_at: item.updated_at,
        finished_at: item.finished_at,
    }
}

/// Mount all D34 overview routes under `/api/v1`.
pub fn router() -> Router<AppState> {
    Router::new().route("/overview", get(get_overview))
}

/// Standalone router with [`D34HttpServices`] attached (useful for integration tests).
pub fn router_with_services(services: Arc<D34HttpServices>) -> Router<AppState> {
    router().layer(Extension(services))
}

fn require_services(
    maybe: Option<Extension<Arc<D34HttpServices>>>,
    request_id: &RequestId,
) -> Result<Arc<D34HttpServices>, ApiError> {
    maybe.map(|Extension(s)| s).ok_or_else(|| {
        ApiError::service_unavailable(request_id.clone(), "Overview service is not configured")
    })
}

fn require_overview_read_scope(auth: &AuthContext) -> Result<(), ApiError> {
    if auth.principal.identity_type == AuthIdentityType::ApiToken
        && !(auth.principal.has_scope("read") || auth.principal.has_scope("admin"))
    {
        return Err(ApiError::forbidden(
            auth.request_id.clone(),
            "FORBIDDEN",
            "Missing required API token scope: read",
        ));
    }
    Ok(())
}

async fn get_overview(
    auth: AuthContext,
    ExtractedRequestId(request_id): ExtractedRequestId,
    Query(query): Query<OverviewQuery>,
    maybe_svc: Option<Extension<Arc<D34HttpServices>>>,
) -> Result<Response, ApiError> {
    require_overview_read_scope(&auth)?;

    let scope = OverviewScope::parse(query.scope.as_deref())
        .map_err(|e| ApiError::new(e, request_id.clone()))?;

    if scope == OverviewScope::Global && !auth.principal.role.is_super_admin() {
        return Err(ApiError::new(
            CoreError::new(
                ErrorCode::Forbidden,
                "Only super_admin may request global overview scope",
            ),
            request_id,
        ));
    }

    let svc = require_services(maybe_svc, &request_id)?;
    let dashboard = svc
        .overview
        .get_overview(&auth.principal, scope)
        .await
        .map_err(|e| ApiError::new(e, request_id.clone()))?;

    let dto = OverviewResponseDto::from(dashboard);
    let mut resp = (StatusCode::OK, Json(dto)).into_response();
    set_request_id_header(resp.headers_mut(), &request_id);
    Ok(resp)
}
