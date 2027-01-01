//! Task D31: Ownership Transfer Preview, Atomic Cascade Execution, Rollback Check & History HTTP routes (`ID-02`, `ID-03`, `COST-02`, `API-01`).
//!
//! Non-overlapping route surface merged into `cp_http::routes::build_router()`:
//! - `POST /api/v1/ownership-transfers/preview`
//! - `POST /api/v1/ownership-transfers`
//! - `GET  /api/v1/ownership-transfers/history`
//! - `GET  /api/v1/ownership-transfers/{id}/rollback-check`
//! - `GET  /api/v1/instances/{id}/ownership-history`
//!
//! Note: `/api/v1/search` is already mounted by `c05::router()`, so D31 does NOT register a
//! duplicate `/search` route. See `fragments/D31/wiring.md` for the `C05` -> `D31` global search
//! index delegation hook and `C02` -> `D31` ownership transfer delegation notes.

use crate::common::{
    canonical_request_digest, digest_str_to_bytes, require_recent_reauth, set_request_id_header,
    ApiError, AppState, AuthContext, ExtractedRequestId, OptionalConfirmationToken,
    OptionalIdempotencyKey,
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
    AuthIdentityType, Clock, CoreError, ErrorCode, ErrorDetail, InstanceId, OwnershipTransferMode,
    RequestId, SshKeyId, UserId,
};
use cp_db::repos::d31::{
    OwnershipHistoryEntry, RollbackCheckReport, TransferConflictPolicy, TransferExecuteInput,
    TransferExecuteOutcome, TransferPreviewInput, TransferPreviewReport,
};
use cp_domain::orchestration::ownership::{
    OwnershipOrchestrationService, ACTION_OWNERSHIP_TRANSFER, ACTION_OWNERSHIP_TRANSFER_PREVIEW,
};
use cp_jobs::commands::{PgCommandBus, SyncCommandSpec};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::sync::Arc;
use uuid::Uuid;

/// Shared HTTP dependencies for D31 endpoints (`Extension<Arc<D31HttpDeps>>`).
#[derive(Clone)]
pub struct D31HttpDeps {
    pub service: Arc<OwnershipOrchestrationService>,
    pub bus: Arc<PgCommandBus>,
    pub clock: Arc<dyn Clock>,
}

impl D31HttpDeps {
    #[must_use]
    pub fn new(
        service: Arc<OwnershipOrchestrationService>,
        bus: Arc<PgCommandBus>,
        clock: Arc<dyn Clock>,
    ) -> Self {
        Self {
            service,
            bus,
            clock,
        }
    }
}

#[derive(Clone, Debug, Deserialize)]
pub struct OwnershipTransferPreviewRequestDto {
    pub instance_ids: Vec<String>,
    pub target_user_id: String,
    #[serde(default = "default_transfer_mode")]
    pub mode: OwnershipTransferMode,
    #[serde(default)]
    pub rebind_ssh_key_id: Option<String>,
    #[serde(default)]
    pub allow_maintenance_locks: Option<bool>,
    #[serde(default)]
    pub allow_breaker_locks: Option<bool>,
    #[serde(default)]
    pub cancel_active_countdowns: Option<bool>,
    #[serde(default)]
    pub withdraw_ungranted_dns: Option<bool>,
}

#[derive(Clone, Debug, Deserialize)]
pub struct OwnershipTransferRequestDto {
    pub instance_ids: Vec<String>,
    pub target_user_id: String,
    #[serde(default = "default_transfer_mode")]
    pub mode: OwnershipTransferMode,
    #[serde(default)]
    pub rebind_ssh_key_id: Option<String>,
    #[serde(default)]
    pub reason: Option<String>,
    #[serde(default)]
    pub allow_maintenance_locks: Option<bool>,
    #[serde(default)]
    pub allow_breaker_locks: Option<bool>,
    #[serde(default)]
    pub cancel_active_countdowns: Option<bool>,
    #[serde(default)]
    pub withdraw_ungranted_dns: Option<bool>,
}

fn default_transfer_mode() -> OwnershipTransferMode {
    OwnershipTransferMode::CleanRebuild
}

#[derive(Clone, Debug, Serialize)]
pub struct OwnershipTransferPreviewResponseDto {
    pub eligible: bool,
    pub blockers: Vec<String>,
    pub affected_schedules: Vec<String>,
    pub affected_destructions: Vec<String>,
    pub preserved_admin_locks: Vec<String>,
    pub affected_dns_bindings: Vec<String>,
    pub affected_static_ips: Vec<String>,
    pub affected_snapshots: Vec<String>,
    pub affected_disks: Vec<String>,
    pub target_quota_sufficient: bool,
    pub ledger_split_note: Option<String>,
    pub affected_traffic_rules: Vec<String>,
    pub affected_snapshot_policies: Vec<String>,
    pub affected_ip_rotation_policies: Vec<String>,
    pub affected_cost_allocations: Vec<String>,
    pub active_breaker_locks: Vec<String>,
    pub active_maintenance_locks: Vec<String>,
    pub in_flight_job_ids: Vec<String>,
}

impl From<TransferPreviewReport> for OwnershipTransferPreviewResponseDto {
    fn from(r: TransferPreviewReport) -> Self {
        Self {
            eligible: r.eligible,
            blockers: r.blockers,
            affected_schedules: r
                .affected_schedules
                .into_iter()
                .map(|u| u.to_string())
                .collect(),
            affected_destructions: r
                .affected_destructions
                .into_iter()
                .map(|u| u.to_string())
                .collect(),
            preserved_admin_locks: r.preserved_admin_locks,
            affected_dns_bindings: r
                .affected_dns_bindings
                .into_iter()
                .map(|u| u.to_string())
                .collect(),
            affected_static_ips: r
                .affected_static_ips
                .into_iter()
                .map(|u| u.to_string())
                .collect(),
            affected_snapshots: r
                .affected_snapshots
                .into_iter()
                .map(|u| u.to_string())
                .collect(),
            affected_disks: r
                .affected_disks
                .into_iter()
                .map(|u| u.to_string())
                .collect(),
            target_quota_sufficient: r.target_quota_sufficient,
            ledger_split_note: r.ledger_split_note,
            affected_traffic_rules: r
                .affected_traffic_rules
                .into_iter()
                .map(|u| u.to_string())
                .collect(),
            affected_snapshot_policies: r
                .affected_snapshot_policies
                .into_iter()
                .map(|u| u.to_string())
                .collect(),
            affected_ip_rotation_policies: r
                .affected_ip_rotation_policies
                .into_iter()
                .map(|u| u.to_string())
                .collect(),
            affected_cost_allocations: r
                .affected_cost_allocations
                .into_iter()
                .map(|u| u.to_string())
                .collect(),
            active_breaker_locks: r
                .active_breaker_locks
                .into_iter()
                .map(|u| u.to_string())
                .collect(),
            active_maintenance_locks: r
                .active_maintenance_locks
                .into_iter()
                .map(|u| u.to_string())
                .collect(),
            in_flight_job_ids: r
                .in_flight_job_ids
                .into_iter()
                .map(|u| u.to_string())
                .collect(),
        }
    }
}

#[derive(Clone, Debug, Serialize)]
pub struct OwnershipTransferResponseDto {
    pub transfer_id: String,
    pub transferred_instance_ids: Vec<String>,
    pub revoked_schedule_ids: Vec<String>,
    pub cancelled_destruction_ids: Vec<String>,
    pub completed_at: DateTime<Utc>,
    pub cascaded_static_ip_ids: Vec<String>,
    pub cascaded_disk_ids: Vec<String>,
    pub cascaded_snapshot_ids: Vec<String>,
    pub cascaded_snapshot_policy_ids: Vec<String>,
    pub cascaded_dns_binding_ids: Vec<String>,
    pub withdrawn_dns_binding_ids: Vec<String>,
    pub cascaded_traffic_rule_ids: Vec<String>,
    pub cascaded_ip_rotation_policy_ids: Vec<String>,
    pub cascaded_cost_allocation_ids: Vec<String>,
    pub preserved_admin_lock_ids: Vec<String>,
}

impl From<TransferExecuteOutcome> for OwnershipTransferResponseDto {
    fn from(o: TransferExecuteOutcome) -> Self {
        Self {
            transfer_id: o.transfer_id.to_string(),
            transferred_instance_ids: o
                .transferred_instance_ids
                .into_iter()
                .map(|i| i.0.to_string())
                .collect(),
            revoked_schedule_ids: o
                .revoked_schedule_ids
                .into_iter()
                .map(|u| u.to_string())
                .collect(),
            cancelled_destruction_ids: o
                .cancelled_destruction_ids
                .into_iter()
                .map(|u| u.to_string())
                .collect(),
            completed_at: o.completed_at,
            cascaded_static_ip_ids: o
                .cascaded_static_ip_ids
                .into_iter()
                .map(|u| u.to_string())
                .collect(),
            cascaded_disk_ids: o
                .cascaded_disk_ids
                .into_iter()
                .map(|u| u.to_string())
                .collect(),
            cascaded_snapshot_ids: o
                .cascaded_snapshot_ids
                .into_iter()
                .map(|u| u.to_string())
                .collect(),
            cascaded_snapshot_policy_ids: o
                .cascaded_snapshot_policy_ids
                .into_iter()
                .map(|u| u.to_string())
                .collect(),
            cascaded_dns_binding_ids: o
                .cascaded_dns_binding_ids
                .into_iter()
                .map(|u| u.to_string())
                .collect(),
            withdrawn_dns_binding_ids: o
                .withdrawn_dns_binding_ids
                .into_iter()
                .map(|u| u.to_string())
                .collect(),
            cascaded_traffic_rule_ids: o
                .cascaded_traffic_rule_ids
                .into_iter()
                .map(|u| u.to_string())
                .collect(),
            cascaded_ip_rotation_policy_ids: o
                .cascaded_ip_rotation_policy_ids
                .into_iter()
                .map(|u| u.to_string())
                .collect(),
            cascaded_cost_allocation_ids: o
                .cascaded_cost_allocation_ids
                .into_iter()
                .map(|u| u.to_string())
                .collect(),
            preserved_admin_lock_ids: o
                .preserved_admin_lock_ids
                .into_iter()
                .map(|u| u.to_string())
                .collect(),
        }
    }
}

#[derive(Clone, Debug, Deserialize)]
pub struct HistoryQueryDto {
    pub instance_id: Option<String>,
    pub limit: Option<i64>,
}

/// Non-overlapping `/api/v1` router for D31 ownership transfers & history.
pub fn router() -> Router<AppState> {
    Router::new()
        .route(
            "/ownership-transfers/preview",
            post(preview_ownership_transfer),
        )
        .route("/ownership-transfers", post(execute_ownership_transfer))
        .route(
            "/ownership-transfers/history",
            get(list_ownership_transfer_history),
        )
        .route(
            "/ownership-transfers/{id}/rollback-check",
            get(check_ownership_transfer_rollback),
        )
        .route(
            "/instances/{id}/ownership-history",
            get(list_instance_ownership_history),
        )
}

/// Convenience builder for tests/wiring that attaches `D31HttpDeps` as an Axum `Extension`.
pub fn router_with_deps(deps: Arc<D31HttpDeps>) -> Router<AppState> {
    router().layer(Extension(deps))
}

// ============================================================================
// Helpers
// ============================================================================

fn require_deps(
    deps_ext: Option<Extension<Arc<D31HttpDeps>>>,
    c12_ext: Option<Extension<C12CommandDeps>>,
    request_id: &RequestId,
) -> Result<(Arc<D31HttpDeps>, Arc<PgCommandBus>), ApiError> {
    let Extension(deps) = deps_ext.ok_or_else(|| {
        ApiError::service_unavailable(
            request_id.clone(),
            "D31 ownership transfer service is not wired",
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
    let ok = auth
        .principal
        .scopes
        .iter()
        .any(|s| accepted.contains(&s.trim()));
    if ok {
        Ok(())
    } else {
        Err(ApiError::new(
            CoreError::new(
                ErrorCode::Forbidden,
                format!(
                    "missing required API token scope (accepted: {})",
                    accepted.join(", ")
                ),
            ),
            request_id.clone(),
        ))
    }
}

fn parse_uuid_field(raw: &str, field: &str, request_id: &RequestId) -> Result<Uuid, ApiError> {
    Uuid::parse_str(raw.trim()).map_err(|_| {
        ApiError::validation(
            request_id.clone(),
            format!("invalid UUID for {field}"),
            vec![ErrorDetail {
                field: field.to_string(),
                reason: "must be a valid UUID".to_string(),
                code: Some("INVALID_UUID".to_string()),
            }],
        )
    })
}

fn parse_instance_ids(
    raw_ids: &[String],
    request_id: &RequestId,
) -> Result<Vec<InstanceId>, ApiError> {
    if raw_ids.is_empty() {
        return Err(ApiError::validation(
            request_id.clone(),
            "instance_ids must contain at least one instance ID",
            vec![ErrorDetail {
                field: "instance_ids".to_string(),
                reason: "at least one instance ID is required".to_string(),
                code: Some("MIN_ITEMS".to_string()),
            }],
        ));
    }
    let mut out = Vec::with_capacity(raw_ids.len());
    for raw in raw_ids {
        out.push(InstanceId(parse_uuid_field(
            raw,
            "instance_ids",
            request_id,
        )?));
    }
    Ok(out)
}

fn json_with_request_id<T: Serialize>(
    status: StatusCode,
    body: &T,
    request_id: &RequestId,
) -> Response {
    let mut resp = (status, Json(body)).into_response();
    set_request_id_header(resp.headers_mut(), request_id);
    resp
}

// ============================================================================
// Handlers
// ============================================================================

/// `POST /api/v1/ownership-transfers/preview`
async fn preview_ownership_transfer(
    auth: AuthContext,
    ExtractedRequestId(request_id): ExtractedRequestId,
    OptionalIdempotencyKey(idem_key): OptionalIdempotencyKey,
    deps_ext: Option<Extension<Arc<D31HttpDeps>>>,
    c12_ext: Option<Extension<C12CommandDeps>>,
    Json(body): Json<OwnershipTransferPreviewRequestDto>,
) -> Result<Response, ApiError> {
    auth.require_super_admin()
        .map_err(|e| ApiError::new(e, request_id.clone()))?;
    require_api_scope(
        &auth,
        &["users:read", "users:write", "admin", "*"],
        &request_id,
    )?;
    let (deps, bus) = require_deps(deps_ext, c12_ext, &request_id)?;

    let instance_ids = parse_instance_ids(&body.instance_ids, &request_id)?;
    let target_user_id = UserId(parse_uuid_field(
        &body.target_user_id,
        "target_user_id",
        &request_id,
    )?);
    let rebind_ssh_key_id = match body
        .rebind_ssh_key_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(raw) => Some(SshKeyId(parse_uuid_field(
            raw,
            "rebind_ssh_key_id",
            &request_id,
        )?)),
        None => None,
    };

    let preview_input = TransferPreviewInput {
        instance_ids,
        target_user_id,
        mode: body.mode,
        rebind_ssh_key_id,
        conflict_policy: TransferConflictPolicy {
            allow_maintenance_locks: body.allow_maintenance_locks.unwrap_or(false),
            allow_breaker_locks: body.allow_breaker_locks.unwrap_or(false),
            cancel_active_countdowns: body.cancel_active_countdowns.unwrap_or(true),
            withdraw_ungranted_dns: body.withdraw_ungranted_dns.unwrap_or(false),
            expected_transfer_id: None,
        },
    };

    if idem_key.is_some() {
        let req_dig = canonical_request_digest(
            ACTION_OWNERSHIP_TRANSFER_PREVIEW,
            None,
            &json!({
                "instance_ids": body.instance_ids,
                "target_user_id": body.target_user_id,
                "mode": body.mode,
                "rebind_ssh_key_id": body.rebind_ssh_key_id,
            }),
        )
        .map_err(|e| ApiError::new(e, request_id.clone()))?;
        let request_digest =
            digest_str_to_bytes(&req_dig).map_err(|e| ApiError::new(e, request_id.clone()))?;

        let spec = SyncCommandSpec {
            principal: auth.principal.clone(),
            request_id: request_id.clone(),
            idempotency_key: idem_key,
            action: ACTION_OWNERSHIP_TRANSFER_PREVIEW.to_string(),
            request_digest,
            cloud_account_id: None,
            beneficiary_user_id: Some(target_user_id),
            region: None,
            source_ip: auth.source_ip,
            bypass_maintenance_gate: true,
            allow_readonly_self_service: false,
            accepted_api_scopes: vec!["users:read", "users:write", "admin", "*"],
            audit_action: None,
        };

        let svc = Arc::clone(&deps.service);
        let principal = auth.principal;
        let outcome = bus
            .execute_sync_command(spec, move || async move {
                let report = svc.preview_transfer(&principal, &preview_input).await?;
                Ok((
                    StatusCode::OK.as_u16(),
                    OwnershipTransferPreviewResponseDto::from(report),
                ))
            })
            .await
            .map_err(|e| ApiError::new(e, request_id.clone()))?;
        return Ok(sync_outcome_to_response(outcome, &request_id));
    }

    let report = deps
        .service
        .preview_transfer(&auth.principal, &preview_input)
        .await
        .map_err(|e| ApiError::new(e, request_id.clone()))?;

    Ok(json_with_request_id(
        StatusCode::OK,
        &OwnershipTransferPreviewResponseDto::from(report),
        &request_id,
    ))
}

/// `POST /api/v1/ownership-transfers`
async fn execute_ownership_transfer(
    auth: AuthContext,
    ExtractedRequestId(request_id): ExtractedRequestId,
    OptionalIdempotencyKey(idem_key): OptionalIdempotencyKey,
    OptionalConfirmationToken(confirm_token): OptionalConfirmationToken,
    deps_ext: Option<Extension<Arc<D31HttpDeps>>>,
    c12_ext: Option<Extension<C12CommandDeps>>,
    Json(body): Json<OwnershipTransferRequestDto>,
) -> Result<Response, ApiError> {
    auth.require_super_admin()
        .map_err(|e| ApiError::new(e, request_id.clone()))?;
    let (deps, bus) = require_deps(deps_ext, c12_ext, &request_id)?;
    let now = deps.clock.now_utc();
    require_recent_reauth(&auth.principal, now)
        .map_err(|e| ApiError::new(e, request_id.clone()))?;

    let instance_ids = parse_instance_ids(&body.instance_ids, &request_id)?;
    let target_user_id = UserId(parse_uuid_field(
        &body.target_user_id,
        "target_user_id",
        &request_id,
    )?);
    let rebind_ssh_key_id = match body
        .rebind_ssh_key_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(raw) => Some(SshKeyId(parse_uuid_field(
            raw,
            "rebind_ssh_key_id",
            &request_id,
        )?)),
        None => None,
    };
    if body.reason.as_ref().is_some_and(|r| r.len() > 500) {
        return Err(ApiError::validation(
            request_id,
            "reason must not exceed 500 characters",
            vec![ErrorDetail {
                field: "reason".to_string(),
                reason: "max length is 500 characters".to_string(),
                code: Some("MAX_LENGTH".to_string()),
            }],
        ));
    }

    let req_dig = canonical_request_digest(
        ACTION_OWNERSHIP_TRANSFER,
        None,
        &json!({
            "instance_ids": body.instance_ids,
            "target_user_id": body.target_user_id,
            "mode": body.mode,
            "rebind_ssh_key_id": body.rebind_ssh_key_id,
            "reason": body.reason,
        }),
    )
    .map_err(|e| ApiError::new(e, request_id.clone()))?;
    let request_digest =
        digest_str_to_bytes(&req_dig).map_err(|e| ApiError::new(e, request_id.clone()))?;

    let spec = SyncCommandSpec {
        principal: auth.principal.clone(),
        request_id: request_id.clone(),
        idempotency_key: idem_key,
        action: ACTION_OWNERSHIP_TRANSFER.to_string(),
        request_digest,
        cloud_account_id: None,
        beneficiary_user_id: Some(target_user_id),
        region: None,
        source_ip: auth.source_ip,
        bypass_maintenance_gate: false,
        allow_readonly_self_service: false,
        accepted_api_scopes: vec!["users:write", "admin", "*"],
        audit_action: None,
    };

    let exec_input = TransferExecuteInput {
        transfer_id: Uuid::new_v4(),
        instance_ids,
        target_user_id,
        mode: body.mode,
        rebind_ssh_key_id,
        reason: body.reason,
        conflict_policy: TransferConflictPolicy {
            allow_maintenance_locks: body.allow_maintenance_locks.unwrap_or(false),
            allow_breaker_locks: body.allow_breaker_locks.unwrap_or(false),
            cancel_active_countdowns: body.cancel_active_countdowns.unwrap_or(true),
            withdraw_ungranted_dns: body.withdraw_ungranted_dns.unwrap_or(false),
            expected_transfer_id: None,
        },
        source_ip: auth.source_ip,
        request_id: Some(request_id.0.clone()),
    };

    let svc = Arc::clone(&deps.service);
    let principal = auth.principal;
    let outcome = bus
        .execute_sync_command(spec, move || async move {
            let result = svc
                .execute_transfer(&principal, &exec_input, confirm_token.as_deref())
                .await?;
            Ok((
                StatusCode::OK.as_u16(),
                OwnershipTransferResponseDto::from(result),
            ))
        })
        .await
        .map_err(|e| ApiError::new(e, request_id.clone()))?;

    Ok(sync_outcome_to_response(outcome, &request_id))
}

/// `GET /api/v1/ownership-transfers/history`
async fn list_ownership_transfer_history(
    auth: AuthContext,
    ExtractedRequestId(request_id): ExtractedRequestId,
    deps_ext: Option<Extension<Arc<D31HttpDeps>>>,
    c12_ext: Option<Extension<C12CommandDeps>>,
    Query(q): Query<HistoryQueryDto>,
) -> Result<Response, ApiError> {
    require_api_scope(
        &auth,
        &["users:read", "instances:read", "admin", "*"],
        &request_id,
    )?;
    let (deps, _) = require_deps(deps_ext, c12_ext, &request_id)?;
    let instance_id = match q
        .instance_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(raw) => Some(InstanceId(parse_uuid_field(
            raw,
            "instance_id",
            &request_id,
        )?)),
        None => None,
    };
    let items: Vec<OwnershipHistoryEntry> = deps
        .service
        .list_ownership_history(&auth.principal, instance_id, q.limit.unwrap_or(50))
        .await
        .map_err(|e| ApiError::new(e, request_id.clone()))?;
    Ok(json_with_request_id(
        StatusCode::OK,
        &json!({ "items": items }),
        &request_id,
    ))
}

/// `GET /api/v1/instances/{id}/ownership-history`
async fn list_instance_ownership_history(
    auth: AuthContext,
    ExtractedRequestId(request_id): ExtractedRequestId,
    deps_ext: Option<Extension<Arc<D31HttpDeps>>>,
    c12_ext: Option<Extension<C12CommandDeps>>,
    Path(raw_id): Path<String>,
) -> Result<Response, ApiError> {
    require_api_scope(
        &auth,
        &["users:read", "instances:read", "admin", "*"],
        &request_id,
    )?;
    let (deps, _) = require_deps(deps_ext, c12_ext, &request_id)?;
    let instance_id = InstanceId(parse_uuid_field(&raw_id, "id", &request_id)?);
    let items: Vec<OwnershipHistoryEntry> = deps
        .service
        .list_ownership_history(&auth.principal, Some(instance_id), 100)
        .await
        .map_err(|e| ApiError::new(e, request_id.clone()))?;
    if items.is_empty() && !auth.principal.role.is_super_admin() {
        return Err(ApiError::not_found(
            request_id,
            "The requested resource was not found",
        ));
    }
    Ok(json_with_request_id(
        StatusCode::OK,
        &json!({ "items": items }),
        &request_id,
    ))
}

/// `GET /api/v1/ownership-transfers/{id}/rollback-check`
async fn check_ownership_transfer_rollback(
    auth: AuthContext,
    ExtractedRequestId(request_id): ExtractedRequestId,
    deps_ext: Option<Extension<Arc<D31HttpDeps>>>,
    c12_ext: Option<Extension<C12CommandDeps>>,
    Path(raw_id): Path<String>,
) -> Result<Response, ApiError> {
    auth.require_super_admin()
        .map_err(|e| ApiError::new(e, request_id.clone()))?;
    require_api_scope(&auth, &["users:read", "admin", "*"], &request_id)?;
    let (deps, _) = require_deps(deps_ext, c12_ext, &request_id)?;
    let transfer_id = parse_uuid_field(&raw_id, "id", &request_id)?;
    let report: RollbackCheckReport = deps
        .service
        .check_rollback_state(&auth.principal, transfer_id)
        .await
        .map_err(|e| ApiError::new(e, request_id.clone()))?;
    Ok(json_with_request_id(StatusCode::OK, &report, &request_id))
}

/// Compile-time contract check.
pub fn _d31_route_contract_marker(_h: Option<HeaderValue>) {}
