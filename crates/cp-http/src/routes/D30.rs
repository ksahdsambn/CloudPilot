//! Task D30: Auto-Destruction Countdown & Maintenance Lock HTTP routes (`TRF-03`, `SCH-01`, `VM-03`).
//!
//! Non-overlapping route surface merged into `cp_http::routes::build_router()`:
//! - `GET  /api/v1/destruction-countdowns` & `/api/v1/traffic/countdowns`
//! - `GET  /api/v1/destruction-countdowns/{id}` & `/api/v1/traffic/countdowns/{id}`
//! - `POST /api/v1/destruction-countdowns/{id}/cancel` & `/api/v1/traffic/countdowns/{id}/cancel`
//! - `POST /api/v1/destruction-countdowns/{id}/extend` & `/api/v1/traffic/countdowns/{id}/extend`
//! - `POST /api/v1/destruction-countdowns/{id}/execute` & `/api/v1/traffic/countdowns/{id}/execute`
//! - `GET/POST /api/v1/maintenance-locks`
//! - `POST /api/v1/maintenance-locks/{id}/release`

use crate::common::{
    canonical_params_digest_str, canonical_request_digest, compute_target_scope_digest,
    digest_str_to_bytes, require_recent_reauth, set_request_id_header, ApiError, AppState,
    AuthContext, ExtractedRequestId, OptionalConfirmationToken, OptionalIdempotencyKey,
    PaginationParams,
};
use crate::routes::c12::{sync_outcome_to_response, C12CommandDeps};
use axum::{
    extract::{Extension, Path, Query},
    http::{HeaderValue, StatusCode},
    response::{IntoResponse, Response},
    routing::{get, post},
    Json, Router,
};
use chrono::{DateTime, Utc};
use cp_core::{
    AuthIdentityType, AuthPrincipal, Clock, CoreError, CoreResult, DestructionCountdownId,
    DestructionState, DestructionTriggerPath, ErrorCode, InstanceId, MaintenanceLockEntity,
    MaintenanceLockId, MaintenanceLockKind, PageRequest, PaginationMeta, RequestId,
};
use cp_db::{
    db::DbPools,
    repos::d30::{
        DestructionCountdownFilter, DestructionCountdownRecord, DestructionCountdownSort,
        MaintenanceLockFilter,
    },
};
use cp_domain::compute::destroy::DependentCleanupSummary;
use cp_domain::policies::destruction::{
    canonical_execute_countdown_confirmation_params, CountdownExecutionOutcome,
    DestructionCountdownService,
};
use cp_jobs::commands::{PgCommandBus, SyncCommandSpec};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::sync::Arc;
use uuid::Uuid;

pub const ACTION_COUNTDOWN_CANCEL: &str = "destruction_countdown.cancel";
pub const ACTION_COUNTDOWN_EXTEND: &str = "destruction_countdown.extend";
pub const ACTION_COUNTDOWN_EXECUTE: &str = "destruction_countdown.execute";
pub const ACTION_MAINTENANCE_LOCK_CREATE: &str = "maintenance_lock.create";
pub const ACTION_MAINTENANCE_LOCK_RELEASE: &str = "maintenance_lock.release";

/// Shared HTTP dependencies for D30 endpoints (`Extension<Arc<D30HttpDeps>>`).
#[derive(Clone)]
pub struct D30HttpDeps {
    pub service: Arc<DestructionCountdownService>,
    pub bus: Arc<PgCommandBus>,
    pub clock: Arc<dyn Clock>,
}

impl std::fmt::Debug for D30HttpDeps {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("D30HttpDeps").finish()
    }
}

impl D30HttpDeps {
    #[must_use]
    pub fn new(
        service: Arc<DestructionCountdownService>,
        bus: Arc<PgCommandBus>,
        clock: Arc<dyn Clock>,
    ) -> Self {
        Self {
            service,
            bus,
            clock,
        }
    }

    #[must_use]
    pub fn with_pools(
        service: Arc<DestructionCountdownService>,
        pools: &DbPools,
        clock: Arc<dyn Clock>,
    ) -> Self {
        let bus = Arc::new(PgCommandBus::from_pools(pools).with_clock(Arc::clone(&clock)));
        Self {
            service,
            bus,
            clock,
        }
    }

    #[must_use]
    pub fn with_bus(mut self, bus: Arc<PgCommandBus>) -> Self {
        self.bus = bus;
        self
    }
}

// ============================================================================
// OpenAPI & Route DTOs
// ============================================================================

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DestructionCountdownDto {
    pub id: String,
    pub instance_id: String,
    pub instance_generation: i64,
    pub trigger_path: DestructionTriggerPath,
    pub status: DestructionState,
    pub version: i64,
    pub notice_accepted: bool,
    pub notice_receipt_id: Option<String>,
    pub notice_sent_at: Option<DateTime<Utc>>,
    pub notice_accepted_at: Option<DateTime<Utc>>,
    pub execute_after: Option<DateTime<Utc>>,
    pub snapshot_before_destroy: bool,
    pub policy_id: Option<String>,
    pub policy_version: i64,
    pub schedule_version: i64,
    pub final_verified_at: Option<DateTime<Utc>>,
    pub cancelled_at: Option<DateTime<Utc>>,
    pub cancel_reason: Option<String>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
    pub evidence_payload: Value,
}

impl From<DestructionCountdownRecord> for DestructionCountdownDto {
    fn from(r: DestructionCountdownRecord) -> Self {
        Self {
            id: r.id.0.to_string(),
            instance_id: r.instance_id.0.to_string(),
            instance_generation: r.resource_generation,
            trigger_path: r.trigger_path,
            status: r.status,
            version: r.version,
            notice_accepted: r.notice_accepted,
            notice_receipt_id: r.notice_receipt_id,
            notice_sent_at: r.notice_sent_at,
            notice_accepted_at: r.notice_accepted_at,
            execute_after: r.scheduled_destroy_at,
            snapshot_before_destroy: r.snapshot_before_destroy,
            policy_id: r.policy_id.map(|u| u.to_string()),
            policy_version: r.policy_version,
            schedule_version: r.schedule_version,
            final_verified_at: r.final_verified_at,
            cancelled_at: r.cancelled_at,
            cancel_reason: r.cancel_reason,
            created_at: r.created_at,
            updated_at: r.updated_at,
            evidence_payload: r.evidence_payload,
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DestructionCountdownListResponseDto {
    pub items: Vec<DestructionCountdownDto>,
    pub pagination: PaginationMeta,
}

#[derive(Clone, Debug, Default, Deserialize)]
pub struct ListCountdownsQueryDto {
    pub instance_id: Option<String>,
    pub status: Option<DestructionState>,
    pub trigger_path: Option<DestructionTriggerPath>,
    #[serde(default)]
    pub active_only: bool,
    pub limit: Option<u32>,
    pub cursor: Option<String>,
    pub sort_by: Option<String>,
    pub sort_dir: Option<String>,
}

#[derive(Clone, Debug, Default, Deserialize)]
pub struct CancelCountdownRequestDto {
    pub expected_version: Option<i64>,
    pub reason: Option<String>,
}

#[derive(Clone, Debug, Deserialize)]
pub struct ExtendCountdownRequestDto {
    pub extend_minutes: i64,
    pub expected_version: i64,
    pub reason: Option<String>,
}

#[derive(Clone, Debug, Default, Deserialize)]
pub struct ExecuteCountdownRequestDto {
    pub expected_version: Option<i64>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ExecuteCountdownResponseDto {
    pub countdown: DestructionCountdownDto,
    pub executed_cloud_delete: bool,
    pub pre_destroy_snapshot_id: Option<String>,
    pub pre_destroy_snapshot_name: Option<String>,
    pub cloud_operation_ids: Vec<String>,
    pub cleanup: DependentCleanupSummary,
    pub partial_cleanup_pending: bool,
    pub reconciled_after_timeout: bool,
    pub blocked_reason: Option<String>,
}

impl From<CountdownExecutionOutcome> for ExecuteCountdownResponseDto {
    fn from(o: CountdownExecutionOutcome) -> Self {
        Self {
            countdown: DestructionCountdownDto::from(o.countdown),
            executed_cloud_delete: o.executed_cloud_delete,
            pre_destroy_snapshot_id: o.pre_destroy_snapshot_id.map(|s| s.0.to_string()),
            pre_destroy_snapshot_name: o.pre_destroy_snapshot_name,
            cloud_operation_ids: o.cloud_operation_ids,
            cleanup: o.cleanup,
            partial_cleanup_pending: o.partial_cleanup_pending,
            reconciled_after_timeout: o.reconciled_after_timeout,
            blocked_reason: o.blocked_reason,
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct MaintenanceLockDto {
    pub id: String,
    pub instance_id: String,
    pub lock_type: MaintenanceLockKind,
    pub reason: String,
    pub expires_at: Option<DateTime<Utc>>,
    pub released_at: Option<DateTime<Utc>>,
    pub active: bool,
    pub created_by: String,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

impl MaintenanceLockDto {
    #[must_use]
    pub fn from_entity(e: MaintenanceLockEntity, now: DateTime<Utc>) -> Self {
        let active = e.released_at.is_none() && e.expires_at.is_none_or(|exp| exp > now);
        Self {
            id: e.id.0.to_string(),
            instance_id: e.instance_id.0.to_string(),
            lock_type: e.lock_type,
            reason: e.reason,
            expires_at: e.expires_at,
            released_at: e.released_at,
            active,
            created_by: e.created_by.0.to_string(),
            created_at: e.created_at,
            updated_at: e.updated_at,
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct MaintenanceLockListResponseDto {
    pub items: Vec<MaintenanceLockDto>,
    pub pagination: PaginationMeta,
}

#[derive(Clone, Debug, Default, Deserialize)]
pub struct ListMaintenanceLocksQueryDto {
    pub instance_id: Option<String>,
    pub lock_type: Option<MaintenanceLockKind>,
    #[serde(default)]
    pub active_only: bool,
    pub limit: Option<u32>,
    pub cursor: Option<String>,
    pub sort_by: Option<String>,
    pub sort_dir: Option<String>,
}

#[derive(Clone, Debug, Deserialize)]
pub struct CreateMaintenanceLockRequestDto {
    pub instance_id: String,
    pub lock_type: MaintenanceLockKind,
    pub reason: String,
    pub expires_at: Option<DateTime<Utc>>,
}

// ============================================================================
// Router Assembly (zero overlap with D03 / D09 / D28)
// ============================================================================

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/destruction-countdowns", get(list_destruction_countdowns))
        .route(
            "/destruction-countdowns/{id}",
            get(get_destruction_countdown),
        )
        .route(
            "/destruction-countdowns/{id}/cancel",
            post(cancel_destruction_countdown),
        )
        .route(
            "/destruction-countdowns/{id}/extend",
            post(extend_destruction_countdown),
        )
        .route(
            "/destruction-countdowns/{id}/execute",
            post(execute_destruction_countdown),
        )
        .route("/traffic/countdowns", get(list_destruction_countdowns))
        .route("/traffic/countdowns/{id}", get(get_destruction_countdown))
        .route(
            "/traffic/countdowns/{id}/cancel",
            post(cancel_destruction_countdown),
        )
        .route(
            "/traffic/countdowns/{id}/extend",
            post(extend_destruction_countdown),
        )
        .route(
            "/traffic/countdowns/{id}/execute",
            post(execute_destruction_countdown),
        )
        .route(
            "/maintenance-locks",
            get(list_maintenance_locks).post(create_maintenance_lock),
        )
        .route(
            "/maintenance-locks/{id}/release",
            post(release_maintenance_lock),
        )
}

pub fn router_with_deps(deps: Arc<D30HttpDeps>) -> Router<AppState> {
    router().layer(Extension(deps))
}

// ============================================================================
// Helpers
// ============================================================================

fn require_deps(
    deps_ext: Option<Extension<Arc<D30HttpDeps>>>,
    c12_ext: Option<Extension<C12CommandDeps>>,
    request_id: &RequestId,
) -> Result<(Arc<D30HttpDeps>, Arc<PgCommandBus>), ApiError> {
    let Extension(deps) = deps_ext.ok_or_else(|| {
        ApiError::new(
            CoreError::new(ErrorCode::InternalError, "D30HttpDeps extension missing"),
            request_id.clone(),
        )
    })?;
    let bus = c12_ext
        .map(|Extension(c12)| c12.bus)
        .unwrap_or_else(|| Arc::clone(&deps.bus));
    Ok((deps, bus))
}

fn require_api_scope(
    auth: &AuthContext,
    accepted: &[&str],
    request_id: &RequestId,
) -> Result<(), ApiError> {
    if auth.principal.identity_type != AuthIdentityType::ApiToken {
        return Ok(());
    }
    let ok = auth.principal.scopes.iter().any(|s| {
        let s = s.trim();
        accepted.contains(&s)
    });
    if ok {
        Ok(())
    } else {
        Err(ApiError::new(
            CoreError::new(ErrorCode::Forbidden, "API token lacks required scope"),
            request_id.clone(),
        ))
    }
}

fn parse_uuid_param(raw: &str, field: &str, request_id: &RequestId) -> Result<Uuid, ApiError> {
    Uuid::parse_str(raw.trim()).map_err(|_| {
        ApiError::validation(
            request_id.clone(),
            format!("{field} must be a valid UUID"),
            vec![],
        )
    })
}

fn json_with_request_id<T: Serialize>(
    status: StatusCode,
    value: T,
    request_id: &RequestId,
) -> Response {
    let mut resp = (status, Json(value)).into_response();
    set_request_id_header(resp.headers_mut(), request_id);
    resp
}

async fn verify_confirmation(
    deps: &Arc<D30HttpDeps>,
    principal: &AuthPrincipal,
    raw_token: Option<&str>,
    action_type: &str,
    params_val: &Value,
) -> CoreResult<()> {
    let now = deps.clock.now_utc();
    require_recent_reauth(principal, now)?;
    let raw_tok = raw_token.ok_or_else(|| {
        CoreError::new(
            ErrorCode::ConfirmationRequired,
            format!("X-Confirmation-Token header is required for {action_type}"),
        )
    })?;
    let scope_str = compute_target_scope_digest(&[])?;
    let scope_bytes = digest_str_to_bytes(&scope_str)?;
    let p_str = canonical_params_digest_str(params_val)?;
    let p_bytes = digest_str_to_bytes(&p_str)?;
    deps.service
        .authz()
        .verify_and_consume_confirmation(principal, raw_tok, action_type, &scope_bytes, &p_bytes)
        .await
}

// ============================================================================
// Handlers: Destruction Countdowns
// ============================================================================

async fn list_destruction_countdowns(
    auth: AuthContext,
    ExtractedRequestId(request_id): ExtractedRequestId,
    deps_ext: Option<Extension<Arc<D30HttpDeps>>>,
    c12_ext: Option<Extension<C12CommandDeps>>,
    Query(q): Query<ListCountdownsQueryDto>,
) -> Result<Response, ApiError> {
    require_api_scope(
        &auth,
        &[
            "traffic:read",
            "automation:read",
            "instances:read",
            "admin",
            "*",
        ],
        &request_id,
    )?;
    let (deps, _) = require_deps(deps_ext, c12_ext, &request_id)?;

    let sort_dir = match q.sort_dir.as_deref().map(str::trim) {
        None | Some("") | Some("asc") | Some("ASC") => Some(cp_core::SortDir::Asc),
        Some("desc") | Some("DESC") => Some(cp_core::SortDir::Desc),
        Some(_) => {
            return Err(ApiError::validation(
                request_id,
                "sort_dir must be 'asc' or 'desc'",
                vec![],
            ));
        }
    };
    let page_params = PaginationParams::new(q.limit, q.cursor, None, q.sort_by.clone(), sort_dir)
        .map_err(|e| ApiError::new(e, request_id.clone()))?;

    let sort_by = match q.sort_by.as_deref().map(str::trim) {
        None | Some("") | Some("execute_after") => DestructionCountdownSort::ExecuteAfter,
        Some("created_at") => DestructionCountdownSort::CreatedAt,
        Some(_) => {
            return Err(ApiError::validation(
                request_id,
                "sort_by must be 'execute_after' or 'created_at'",
                vec![],
            ));
        }
    };

    let instance_id = match q
        .instance_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(raw) => Some(InstanceId(parse_uuid_param(
            raw,
            "instance_id",
            &request_id,
        )?)),
        None => None,
    };

    let (items, pagination) = deps
        .service
        .list_countdowns(
            &auth.principal,
            &DestructionCountdownFilter {
                instance_id,
                status: q.status,
                trigger_path: q.trigger_path,
                active_only: q.active_only,
            },
            sort_by,
            &PageRequest {
                limit: page_params.limit,
                cursor: page_params.cursor,
                sort_by: page_params.sort_by,
                sort_dir: Some(page_params.sort_dir),
            },
        )
        .await
        .map_err(|e| ApiError::new(e, request_id.clone()))?;

    Ok(json_with_request_id(
        StatusCode::OK,
        DestructionCountdownListResponseDto {
            items: items
                .into_iter()
                .map(DestructionCountdownDto::from)
                .collect(),
            pagination,
        },
        &request_id,
    ))
}

async fn get_destruction_countdown(
    auth: AuthContext,
    ExtractedRequestId(request_id): ExtractedRequestId,
    deps_ext: Option<Extension<Arc<D30HttpDeps>>>,
    c12_ext: Option<Extension<C12CommandDeps>>,
    Path(id_raw): Path<String>,
) -> Result<Response, ApiError> {
    require_api_scope(
        &auth,
        &[
            "traffic:read",
            "automation:read",
            "instances:read",
            "admin",
            "*",
        ],
        &request_id,
    )?;
    let (deps, _) = require_deps(deps_ext, c12_ext, &request_id)?;
    let id = DestructionCountdownId(parse_uuid_param(&id_raw, "id", &request_id)?);

    let rec = deps
        .service
        .get_countdown(&auth.principal, id)
        .await
        .map_err(|e| ApiError::new(e, request_id.clone()))?;

    Ok(json_with_request_id(
        StatusCode::OK,
        DestructionCountdownDto::from(rec),
        &request_id,
    ))
}

#[allow(clippy::too_many_arguments)]
async fn cancel_destruction_countdown(
    auth: AuthContext,
    ExtractedRequestId(request_id): ExtractedRequestId,
    OptionalIdempotencyKey(idem_key): OptionalIdempotencyKey,
    deps_ext: Option<Extension<Arc<D30HttpDeps>>>,
    c12_ext: Option<Extension<C12CommandDeps>>,
    Path(id_raw): Path<String>,
    maybe_body: Option<Json<CancelCountdownRequestDto>>,
) -> Result<Response, ApiError> {
    auth.require_can_mutate()
        .map_err(|e| ApiError::new(e, request_id.clone()))?;
    require_api_scope(
        &auth,
        &[
            "traffic:write",
            "automation:write",
            "instances:write",
            "admin",
            "*",
        ],
        &request_id,
    )?;
    let (deps, bus) = require_deps(deps_ext, c12_ext, &request_id)?;
    let countdown_id = DestructionCountdownId(parse_uuid_param(&id_raw, "id", &request_id)?);
    let body = maybe_body.map(|Json(b)| b).unwrap_or_default();

    let params_val = json!({
        "id": countdown_id.0.to_string(),
        "expected_version": body.expected_version,
        "reason": body.reason,
    });
    let req_dig = canonical_request_digest(
        ACTION_COUNTDOWN_CANCEL,
        Some(&countdown_id.0.to_string()),
        &params_val,
    )
    .map_err(|e| ApiError::new(e, request_id.clone()))?;
    let request_digest =
        digest_str_to_bytes(&req_dig).map_err(|e| ApiError::new(e, request_id.clone()))?;

    let spec = SyncCommandSpec {
        principal: auth.principal.clone(),
        request_id: request_id.clone(),
        idempotency_key: idem_key,
        action: ACTION_COUNTDOWN_CANCEL.to_string(),
        request_digest,
        cloud_account_id: None,
        beneficiary_user_id: None,
        region: None,
        source_ip: auth.source_ip,
        bypass_maintenance_gate: false,
        allow_readonly_self_service: false,
        accepted_api_scopes: vec![
            "traffic:write",
            "automation:write",
            "instances:write",
            "admin",
            "*",
        ],
        audit_action: None,
    };

    let svc = Arc::clone(&deps.service);
    let principal = auth.principal;
    let source_ip = auth.source_ip;
    let req_id_clone = request_id.clone();

    let outcome = bus
        .execute_sync_command(spec, move || async move {
            let cancelled = svc
                .cancel_countdown(
                    &principal,
                    countdown_id,
                    body.expected_version,
                    body.reason.as_deref().unwrap_or("cancelled_by_user"),
                    source_ip,
                    Some(req_id_clone.0),
                )
                .await?;
            Ok((
                StatusCode::OK.as_u16(),
                DestructionCountdownDto::from(cancelled),
            ))
        })
        .await
        .map_err(|e| ApiError::new(e, request_id.clone()))?;

    Ok(sync_outcome_to_response(outcome, &request_id))
}

#[allow(clippy::too_many_arguments)]
async fn extend_destruction_countdown(
    auth: AuthContext,
    ExtractedRequestId(request_id): ExtractedRequestId,
    OptionalIdempotencyKey(idem_key): OptionalIdempotencyKey,
    deps_ext: Option<Extension<Arc<D30HttpDeps>>>,
    c12_ext: Option<Extension<C12CommandDeps>>,
    Path(id_raw): Path<String>,
    Json(body): Json<ExtendCountdownRequestDto>,
) -> Result<Response, ApiError> {
    auth.require_can_mutate()
        .map_err(|e| ApiError::new(e, request_id.clone()))?;
    require_api_scope(
        &auth,
        &[
            "traffic:write",
            "automation:write",
            "instances:write",
            "admin",
            "*",
        ],
        &request_id,
    )?;
    let (deps, bus) = require_deps(deps_ext, c12_ext, &request_id)?;
    let countdown_id = DestructionCountdownId(parse_uuid_param(&id_raw, "id", &request_id)?);

    let params_val = json!({
        "id": countdown_id.0.to_string(),
        "extend_minutes": body.extend_minutes,
        "expected_version": body.expected_version,
        "reason": body.reason,
    });
    let req_dig = canonical_request_digest(
        ACTION_COUNTDOWN_EXTEND,
        Some(&countdown_id.0.to_string()),
        &params_val,
    )
    .map_err(|e| ApiError::new(e, request_id.clone()))?;
    let request_digest =
        digest_str_to_bytes(&req_dig).map_err(|e| ApiError::new(e, request_id.clone()))?;

    let spec = SyncCommandSpec {
        principal: auth.principal.clone(),
        request_id: request_id.clone(),
        idempotency_key: idem_key,
        action: ACTION_COUNTDOWN_EXTEND.to_string(),
        request_digest,
        cloud_account_id: None,
        beneficiary_user_id: None,
        region: None,
        source_ip: auth.source_ip,
        bypass_maintenance_gate: false,
        allow_readonly_self_service: false,
        accepted_api_scopes: vec![
            "traffic:write",
            "automation:write",
            "instances:write",
            "admin",
            "*",
        ],
        audit_action: None,
    };

    let svc = Arc::clone(&deps.service);
    let principal = auth.principal;
    let source_ip = auth.source_ip;
    let req_id_clone = request_id.clone();

    let outcome = bus
        .execute_sync_command(spec, move || async move {
            let extended = svc
                .extend_countdown(
                    &principal,
                    countdown_id,
                    body.expected_version,
                    body.extend_minutes,
                    body.reason.as_deref(),
                    source_ip,
                    Some(req_id_clone.0),
                )
                .await?;
            Ok((
                StatusCode::OK.as_u16(),
                DestructionCountdownDto::from(extended),
            ))
        })
        .await
        .map_err(|e| ApiError::new(e, request_id.clone()))?;

    Ok(sync_outcome_to_response(outcome, &request_id))
}

#[allow(clippy::too_many_arguments)]
async fn execute_destruction_countdown(
    auth: AuthContext,
    ExtractedRequestId(request_id): ExtractedRequestId,
    OptionalIdempotencyKey(idem_key): OptionalIdempotencyKey,
    OptionalConfirmationToken(confirm_token): OptionalConfirmationToken,
    deps_ext: Option<Extension<Arc<D30HttpDeps>>>,
    c12_ext: Option<Extension<C12CommandDeps>>,
    Path(id_raw): Path<String>,
    maybe_body: Option<Json<ExecuteCountdownRequestDto>>,
) -> Result<Response, ApiError> {
    auth.require_can_mutate()
        .map_err(|e| ApiError::new(e, request_id.clone()))?;
    require_api_scope(
        &auth,
        &[
            "traffic:write",
            "instances:destroy",
            "instances:write",
            "admin",
            "*",
        ],
        &request_id,
    )?;
    let (deps, bus) = require_deps(deps_ext, c12_ext, &request_id)?;
    let countdown_id = DestructionCountdownId(parse_uuid_param(&id_raw, "id", &request_id)?);
    let body = maybe_body.map(|Json(b)| b).unwrap_or_default();

    let confirm_params =
        canonical_execute_countdown_confirmation_params(countdown_id, body.expected_version);
    let req_dig = canonical_request_digest(
        ACTION_COUNTDOWN_EXECUTE,
        Some(&countdown_id.0.to_string()),
        &confirm_params,
    )
    .map_err(|e| ApiError::new(e, request_id.clone()))?;
    let request_digest =
        digest_str_to_bytes(&req_dig).map_err(|e| ApiError::new(e, request_id.clone()))?;

    let spec = SyncCommandSpec {
        principal: auth.principal.clone(),
        request_id: request_id.clone(),
        idempotency_key: idem_key,
        action: ACTION_COUNTDOWN_EXECUTE.to_string(),
        request_digest,
        cloud_account_id: None,
        beneficiary_user_id: None,
        region: None,
        source_ip: auth.source_ip,
        bypass_maintenance_gate: false,
        allow_readonly_self_service: false,
        accepted_api_scopes: vec![
            "traffic:write",
            "instances:destroy",
            "instances:write",
            "admin",
            "*",
        ],
        audit_action: None,
    };

    let deps_clone = Arc::clone(&deps);
    let principal = auth.principal;
    let req_id_clone = request_id.clone();

    let outcome = bus
        .execute_sync_command(spec, move || async move {
            verify_confirmation(
                &deps_clone,
                &principal,
                confirm_token.as_deref(),
                ACTION_COUNTDOWN_EXECUTE,
                &confirm_params,
            )
            .await?;

            let exec_res = deps_clone
                .service
                .execute_countdown(
                    &principal,
                    countdown_id,
                    body.expected_version,
                    Some(req_id_clone.0),
                )
                .await?;
            Ok((
                StatusCode::OK.as_u16(),
                ExecuteCountdownResponseDto::from(exec_res),
            ))
        })
        .await
        .map_err(|e| ApiError::new(e, request_id.clone()))?;

    Ok(sync_outcome_to_response(outcome, &request_id))
}

// ============================================================================
// Handlers: Maintenance Locks
// ============================================================================

async fn list_maintenance_locks(
    auth: AuthContext,
    ExtractedRequestId(request_id): ExtractedRequestId,
    deps_ext: Option<Extension<Arc<D30HttpDeps>>>,
    c12_ext: Option<Extension<C12CommandDeps>>,
    Query(q): Query<ListMaintenanceLocksQueryDto>,
) -> Result<Response, ApiError> {
    require_api_scope(
        &auth,
        &[
            "automation:read",
            "instances:read",
            "traffic:read",
            "admin",
            "*",
        ],
        &request_id,
    )?;
    let (deps, _) = require_deps(deps_ext, c12_ext, &request_id)?;

    let sort_dir = match q.sort_dir.as_deref().map(str::trim) {
        None | Some("") | Some("desc") | Some("DESC") => Some(cp_core::SortDir::Desc),
        Some("asc") | Some("ASC") => Some(cp_core::SortDir::Asc),
        Some(_) => {
            return Err(ApiError::validation(
                request_id,
                "sort_dir must be 'asc' or 'desc'",
                vec![],
            ));
        }
    };
    let page_params = PaginationParams::new(q.limit, q.cursor, None, q.sort_by, sort_dir)
        .map_err(|e| ApiError::new(e, request_id.clone()))?;

    let instance_id = match q
        .instance_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(raw) => Some(InstanceId(parse_uuid_param(
            raw,
            "instance_id",
            &request_id,
        )?)),
        None => None,
    };

    let now = deps.clock.now_utc();
    let (items, pagination) = deps
        .service
        .list_maintenance_locks(
            &auth.principal,
            &MaintenanceLockFilter {
                instance_id,
                active_only: q.active_only,
                lock_type: q.lock_type,
            },
            &PageRequest {
                limit: page_params.limit,
                cursor: page_params.cursor,
                sort_by: page_params.sort_by,
                sort_dir: Some(page_params.sort_dir),
            },
        )
        .await
        .map_err(|e| ApiError::new(e, request_id.clone()))?;

    Ok(json_with_request_id(
        StatusCode::OK,
        MaintenanceLockListResponseDto {
            items: items
                .into_iter()
                .map(|l| MaintenanceLockDto::from_entity(l, now))
                .collect(),
            pagination,
        },
        &request_id,
    ))
}

#[allow(clippy::too_many_arguments)]
async fn create_maintenance_lock(
    auth: AuthContext,
    ExtractedRequestId(request_id): ExtractedRequestId,
    OptionalIdempotencyKey(idem_key): OptionalIdempotencyKey,
    deps_ext: Option<Extension<Arc<D30HttpDeps>>>,
    c12_ext: Option<Extension<C12CommandDeps>>,
    Json(body): Json<CreateMaintenanceLockRequestDto>,
) -> Result<Response, ApiError> {
    auth.require_can_mutate()
        .map_err(|e| ApiError::new(e, request_id.clone()))?;
    require_api_scope(
        &auth,
        &["automation:write", "instances:write", "admin", "*"],
        &request_id,
    )?;
    let (deps, bus) = require_deps(deps_ext, c12_ext, &request_id)?;
    let instance_id = InstanceId(parse_uuid_param(
        &body.instance_id,
        "instance_id",
        &request_id,
    )?);

    let params_val = json!({
        "instance_id": instance_id.0.to_string(),
        "lock_type": body.lock_type,
        "reason": body.reason,
        "expires_at": body.expires_at,
    });
    let req_dig = canonical_request_digest(
        ACTION_MAINTENANCE_LOCK_CREATE,
        Some(&instance_id.0.to_string()),
        &params_val,
    )
    .map_err(|e| ApiError::new(e, request_id.clone()))?;
    let request_digest =
        digest_str_to_bytes(&req_dig).map_err(|e| ApiError::new(e, request_id.clone()))?;

    let spec = SyncCommandSpec {
        principal: auth.principal.clone(),
        request_id: request_id.clone(),
        idempotency_key: idem_key,
        action: ACTION_MAINTENANCE_LOCK_CREATE.to_string(),
        request_digest,
        cloud_account_id: None,
        beneficiary_user_id: None,
        region: None,
        source_ip: auth.source_ip,
        bypass_maintenance_gate: false,
        allow_readonly_self_service: false,
        accepted_api_scopes: vec!["automation:write", "instances:write", "admin", "*"],
        audit_action: None,
    };

    let deps_clone = Arc::clone(&deps);
    let principal = auth.principal;
    let source_ip = auth.source_ip;
    let req_id_clone = request_id.clone();

    let outcome = bus
        .execute_sync_command(spec, move || async move {
            let lock = deps_clone
                .service
                .create_maintenance_lock(
                    &principal,
                    instance_id,
                    body.lock_type,
                    body.reason,
                    body.expires_at,
                    source_ip,
                    Some(req_id_clone.0),
                )
                .await?;
            let now = deps_clone.clock.now_utc();
            Ok((
                StatusCode::CREATED.as_u16(),
                MaintenanceLockDto::from_entity(lock, now),
            ))
        })
        .await
        .map_err(|e| ApiError::new(e, request_id.clone()))?;

    Ok(sync_outcome_to_response(outcome, &request_id))
}

#[allow(clippy::too_many_arguments)]
async fn release_maintenance_lock(
    auth: AuthContext,
    ExtractedRequestId(request_id): ExtractedRequestId,
    OptionalIdempotencyKey(idem_key): OptionalIdempotencyKey,
    deps_ext: Option<Extension<Arc<D30HttpDeps>>>,
    c12_ext: Option<Extension<C12CommandDeps>>,
    Path(id_raw): Path<String>,
) -> Result<Response, ApiError> {
    auth.require_can_mutate()
        .map_err(|e| ApiError::new(e, request_id.clone()))?;
    require_api_scope(
        &auth,
        &["automation:write", "instances:write", "admin", "*"],
        &request_id,
    )?;
    let (deps, bus) = require_deps(deps_ext, c12_ext, &request_id)?;
    let lock_id = MaintenanceLockId(parse_uuid_param(&id_raw, "id", &request_id)?);

    let params_val = json!({ "id": lock_id.0.to_string() });
    let req_dig = canonical_request_digest(
        ACTION_MAINTENANCE_LOCK_RELEASE,
        Some(&lock_id.0.to_string()),
        &params_val,
    )
    .map_err(|e| ApiError::new(e, request_id.clone()))?;
    let request_digest =
        digest_str_to_bytes(&req_dig).map_err(|e| ApiError::new(e, request_id.clone()))?;

    let spec = SyncCommandSpec {
        principal: auth.principal.clone(),
        request_id: request_id.clone(),
        idempotency_key: idem_key,
        action: ACTION_MAINTENANCE_LOCK_RELEASE.to_string(),
        request_digest,
        cloud_account_id: None,
        beneficiary_user_id: None,
        region: None,
        source_ip: auth.source_ip,
        bypass_maintenance_gate: false,
        allow_readonly_self_service: false,
        accepted_api_scopes: vec!["automation:write", "instances:write", "admin", "*"],
        audit_action: None,
    };

    let deps_clone = Arc::clone(&deps);
    let principal = auth.principal;
    let source_ip = auth.source_ip;
    let req_id_clone = request_id.clone();

    let outcome = bus
        .execute_sync_command(spec, move || async move {
            let lock = deps_clone
                .service
                .release_maintenance_lock(&principal, lock_id, source_ip, Some(req_id_clone.0))
                .await?;
            let now = deps_clone.clock.now_utc();
            Ok((
                StatusCode::OK.as_u16(),
                MaintenanceLockDto::from_entity(lock, now),
            ))
        })
        .await
        .map_err(|e| ApiError::new(e, request_id.clone()))?;

    Ok(sync_outcome_to_response(outcome, &request_id))
}

/// Compile-time contract check.
pub fn _d30_route_contract_marker(_s: DestructionState, _h: Option<HeaderValue>) {}
