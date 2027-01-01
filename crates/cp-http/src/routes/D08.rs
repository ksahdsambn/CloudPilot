//! Task D08: Traffic overview, user traffic summary, AWS shared pool,
//! and shared pool ledger HTTP routes (`TRF-01`, `TRF-02`, `NET-01`, `NET-02`).

use crate::common::{
    set_request_id_header, ApiError, AppState, AuthContext, ExtractedRequestId, PaginationParams,
};
use axum::{
    extract::{Extension, Path, Query},
    http::StatusCode,
    response::{IntoResponse, Response},
    routing::get,
    Json, Router,
};
use cp_core::{AccountId, AuthIdentityType, Clock, CoreError, ErrorCode, RequestId, Role, UserId};
use cp_db::repos::d08::D08Repo;
use cp_domain::authz::C02AuthzService;
use cp_domain::metering::ledger::{
    GlobalTrafficOverviewDto, SharedPoolLedgerEventDto, SharedTrafficPoolDto, TrafficLedgerService,
    UserTrafficSummaryDto,
};
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use uuid::Uuid;

/// Runtime services injected via Axum `Extension<Arc<D08HttpServices>>`.
#[derive(Clone)]
pub struct D08HttpServices {
    pub ledger: Arc<TrafficLedgerService>,
    pub authz: Option<Arc<C02AuthzService>>,
}

impl std::fmt::Debug for D08HttpServices {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("D08HttpServices")
            .field("has_authz", &self.authz.is_some())
            .finish()
    }
}

impl D08HttpServices {
    #[must_use]
    pub fn new(ledger: Arc<TrafficLedgerService>) -> Self {
        Self {
            ledger,
            authz: None,
        }
    }

    #[must_use]
    pub fn from_repo(repo: D08Repo, clock: Arc<dyn Clock>) -> Self {
        Self::new(Arc::new(TrafficLedgerService::new(repo, clock)))
    }

    #[must_use]
    pub fn with_authz(mut self, authz: Arc<C02AuthzService>) -> Self {
        self.authz = Some(authz);
        self
    }
}

#[derive(Clone, Debug, Default, Deserialize)]
pub struct TrafficPeriodQuery {
    pub period: Option<String>,
}

#[derive(Clone, Debug, Default, Deserialize)]
pub struct TrafficOverviewQuery {
    pub account_id: Option<String>,
    pub period: Option<String>,
}

#[derive(Clone, Debug, Default, Deserialize)]
pub struct ListPoolsQuery {
    pub account_id: Option<String>,
    pub period: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ListPoolsResponse {
    pub items: Vec<SharedTrafficPoolDto>,
    pub pagination: cp_core::PaginationMeta,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ListPoolLedgerResponse {
    pub items: Vec<SharedPoolLedgerEventDto>,
    pub pagination: cp_core::PaginationMeta,
}

/// Mount all D08 traffic ledger & shared-pool routes under `/api/v1`.
pub fn router() -> Router<AppState> {
    Router::new()
        .route("/traffic/overview", get(get_traffic_overview))
        .route("/traffic/me/summary", get(get_my_traffic_summary))
        .route(
            "/traffic/users/{user_id}/summary",
            get(get_user_traffic_summary),
        )
        .route("/traffic/pools", get(list_shared_pools))
        .route("/traffic/pools/{id}", get(get_shared_pool))
        .route("/traffic/pools/{id}/ledger", get(get_shared_pool_ledger))
}

/// Standalone router with [`D08HttpServices`] attached (useful for integration tests).
pub fn router_with_services(services: Arc<D08HttpServices>) -> Router<AppState> {
    router().layer(Extension(services))
}

fn require_services(
    maybe: Option<Extension<Arc<D08HttpServices>>>,
    request_id: &RequestId,
) -> Result<Arc<D08HttpServices>, ApiError> {
    maybe.map(|Extension(s)| s).ok_or_else(|| {
        ApiError::service_unavailable(
            request_id.clone(),
            "Traffic ledger service is not configured",
        )
    })
}

fn require_traffic_read_scope(auth: &AuthContext) -> Result<(), ApiError> {
    if auth.principal.identity_type == AuthIdentityType::ApiToken
        && !(auth.principal.has_scope("traffic:read")
            || auth.principal.has_scope("read")
            || auth.principal.has_scope("admin"))
    {
        return Err(ApiError::forbidden(
            auth.request_id.clone(),
            "FORBIDDEN",
            "Missing required API token scope: traffic:read",
        ));
    }
    Ok(())
}

fn parse_uuid_param(
    raw: &str,
    field_name: &str,
    not_found_msg: &str,
    request_id: &RequestId,
) -> Result<Uuid, ApiError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 128 {
        return Err(ApiError::new(
            CoreError::new(
                ErrorCode::ValidationError,
                format!("Invalid {field_name} parameter"),
            ),
            request_id.clone(),
        ));
    }
    Uuid::parse_str(trimmed).map_err(|_| ApiError::not_found(request_id.clone(), not_found_msg))
}

fn json_with_request_id<T: Serialize>(value: T, request_id: &RequestId) -> Response {
    let mut resp = (StatusCode::OK, Json(value)).into_response();
    set_request_id_header(resp.headers_mut(), request_id);
    resp
}

async fn get_traffic_overview(
    auth: AuthContext,
    ExtractedRequestId(request_id): ExtractedRequestId,
    Query(query): Query<TrafficOverviewQuery>,
    maybe_svc: Option<Extension<Arc<D08HttpServices>>>,
) -> Result<Response, ApiError> {
    auth.require_super_admin()
        .map_err(|e| ApiError::new(e, request_id.clone()))?;
    require_traffic_read_scope(&auth)?;
    let svc = require_services(maybe_svc, &request_id)?;

    let account_id = match query
        .account_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(raw) => {
            let uuid = Uuid::parse_str(raw).map_err(|_| {
                ApiError::new(
                    CoreError::new(
                        ErrorCode::ValidationError,
                        "account_id must be a valid UUID",
                    )
                    .with_detail("account_id", "invalid UUID"),
                    request_id.clone(),
                )
            })?;
            Some(AccountId(uuid))
        }
        None => None,
    };

    let overview: GlobalTrafficOverviewDto = svc
        .ledger
        .get_global_overview(&auth.principal, account_id, query.period.as_deref())
        .await
        .map_err(|e| ApiError::new(e, request_id.clone()))?;

    Ok(json_with_request_id(overview, &request_id))
}

async fn get_my_traffic_summary(
    auth: AuthContext,
    ExtractedRequestId(request_id): ExtractedRequestId,
    Query(query): Query<TrafficPeriodQuery>,
    maybe_svc: Option<Extension<Arc<D08HttpServices>>>,
) -> Result<Response, ApiError> {
    auth.require_role(&[Role::SuperAdmin, Role::Member, Role::Readonly])
        .map_err(|e| ApiError::new(e, request_id.clone()))?;
    require_traffic_read_scope(&auth)?;
    let svc = require_services(maybe_svc, &request_id)?;

    let summary: UserTrafficSummaryDto = svc
        .ledger
        .get_user_traffic_summary(
            &auth.principal,
            auth.principal.user_id,
            query.period.as_deref(),
        )
        .await
        .map_err(|e| ApiError::new(e, request_id.clone()))?
        .ok_or_else(|| ApiError::not_found(request_id.clone(), "User not found"))?;

    Ok(json_with_request_id(summary, &request_id))
}

async fn get_user_traffic_summary(
    auth: AuthContext,
    ExtractedRequestId(request_id): ExtractedRequestId,
    Path(user_id): Path<String>,
    Query(query): Query<TrafficPeriodQuery>,
    maybe_svc: Option<Extension<Arc<D08HttpServices>>>,
) -> Result<Response, ApiError> {
    auth.require_super_admin()
        .map_err(|e| ApiError::new(e, request_id.clone()))?;
    require_traffic_read_scope(&auth)?;
    let svc = require_services(maybe_svc, &request_id)?;

    let target_uuid = parse_uuid_param(&user_id, "user_id", "User not found", &request_id)?;
    let summary: UserTrafficSummaryDto = svc
        .ledger
        .get_user_traffic_summary(
            &auth.principal,
            UserId(target_uuid),
            query.period.as_deref(),
        )
        .await
        .map_err(|e| ApiError::new(e, request_id.clone()))?
        .ok_or_else(|| ApiError::not_found(request_id.clone(), "User not found"))?;

    Ok(json_with_request_id(summary, &request_id))
}

async fn list_shared_pools(
    auth: AuthContext,
    ExtractedRequestId(request_id): ExtractedRequestId,
    pagination: PaginationParams,
    Query(query): Query<ListPoolsQuery>,
    maybe_svc: Option<Extension<Arc<D08HttpServices>>>,
) -> Result<Response, ApiError> {
    auth.require_super_admin()
        .map_err(|e| ApiError::new(e, request_id.clone()))?;
    require_traffic_read_scope(&auth)?;
    let svc = require_services(maybe_svc, &request_id)?;

    let _resolved = pagination
        .resolve_sort(&["period", "region", "used_bytes"], "period", "id")
        .map_err(|e| ApiError::new(e, request_id.clone()))?;

    let (items, pagination_meta) = svc
        .ledger
        .list_shared_pools(
            &auth.principal,
            query.account_id,
            query.period.as_deref(),
            &pagination.to_page_request(),
        )
        .await
        .map_err(|e| ApiError::new(e, request_id.clone()))?;

    Ok(json_with_request_id(
        ListPoolsResponse {
            items,
            pagination: pagination_meta,
        },
        &request_id,
    ))
}

async fn get_shared_pool(
    auth: AuthContext,
    ExtractedRequestId(request_id): ExtractedRequestId,
    Path(id): Path<String>,
    maybe_svc: Option<Extension<Arc<D08HttpServices>>>,
) -> Result<Response, ApiError> {
    auth.require_super_admin()
        .map_err(|e| ApiError::new(e, request_id.clone()))?;
    require_traffic_read_scope(&auth)?;
    let svc = require_services(maybe_svc, &request_id)?;

    let pool_id = parse_uuid_param(&id, "id", "Shared traffic pool not found", &request_id)?;
    let pool = svc
        .ledger
        .get_shared_pool(&auth.principal, pool_id)
        .await
        .map_err(|e| ApiError::new(e, request_id.clone()))?
        .ok_or_else(|| ApiError::not_found(request_id.clone(), "Shared traffic pool not found"))?;

    Ok(json_with_request_id(pool, &request_id))
}

async fn get_shared_pool_ledger(
    auth: AuthContext,
    ExtractedRequestId(request_id): ExtractedRequestId,
    Path(id): Path<String>,
    pagination: PaginationParams,
    maybe_svc: Option<Extension<Arc<D08HttpServices>>>,
) -> Result<Response, ApiError> {
    auth.require_super_admin()
        .map_err(|e| ApiError::new(e, request_id.clone()))?;
    require_traffic_read_scope(&auth)?;
    let svc = require_services(maybe_svc, &request_id)?;

    let pool_id = parse_uuid_param(&id, "id", "Shared traffic pool not found", &request_id)?;
    let _resolved = pagination
        .resolve_sort(&["occurred_at"], "occurred_at", "id")
        .map_err(|e| ApiError::new(e, request_id.clone()))?;

    let (items, pagination_meta) = svc
        .ledger
        .list_shared_pool_ledger(&auth.principal, pool_id, &pagination.to_page_request())
        .await
        .map_err(|e| ApiError::new(e, request_id.clone()))?
        .ok_or_else(|| ApiError::not_found(request_id.clone(), "Shared traffic pool not found"))?;

    Ok(json_with_request_id(
        ListPoolLedgerResponse {
            items,
            pagination: pagination_meta,
        },
        &request_id,
    ))
}
