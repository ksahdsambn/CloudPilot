//! Task D03: Safe Compute Instance Destruction, Unmonitoring, Protection Locks & Cleanup HTTP Routes (`CF-03`, `TRF-03`, `VM-03`).

use crate::common::{
    canonical_request_digest, digest_str_to_bytes, set_request_id_header, ApiError, AppState,
    AuthContext, ExtractedRequestId, OptionalConfirmationToken, OptionalIdempotencyKey,
};
use crate::routes::c12::{sync_outcome_to_response, C12CommandDeps};
use axum::{
    body::Bytes,
    extract::{Extension, Path, Query},
    http::{Method, StatusCode},
    response::{IntoResponse, Response},
    routing::{delete, get, patch, post},
    Json, Router,
};
use chrono::{DateTime, Utc};
use cp_core::{
    Clock, CoreError, DestructionState, DiskId, ErrorCode, InstanceEntity, InstanceId,
    MaintenanceLockEntity, MaintenanceLockId, MaintenanceLockKind, MaintenanceLockRepo, RequestId,
    TriggerSource,
};
use cp_db::repos::d03::{CreateMaintenanceLockInput, D03Repo, DestructionExecutionRecord};
use cp_domain::compute::destroy::{
    BatchDestroyCommand, BatchDestroyOutcome, ComputeDestroyService, DestroyInstanceCommand,
    DestroyInstanceOutcome, DestroyMode, DestroyPrecheckReport, ReMonitorInstanceCommand,
    UnmonitorInstanceCommand, UpdateProtectionFlagsCommand,
};
use cp_jobs::commands::{PgCommandBus, SyncCommandSpec};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::sync::Arc;
use uuid::Uuid;

/// Shared dependencies injected via Axum `Extension(Arc<D03HttpDeps>)`.
#[derive(Clone)]
pub struct D03HttpDeps {
    pub repo: D03Repo,
    pub service: Arc<ComputeDestroyService>,
    pub bus: Arc<PgCommandBus>,
    pub clock: Arc<dyn Clock>,
}

impl std::fmt::Debug for D03HttpDeps {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("D03HttpDeps").finish()
    }
}

impl D03HttpDeps {
    #[must_use]
    pub fn new(
        repo: D03Repo,
        service: Arc<ComputeDestroyService>,
        bus: Arc<PgCommandBus>,
        clock: Arc<dyn Clock>,
    ) -> Self {
        Self {
            repo,
            service,
            bus,
            clock,
        }
    }
}

fn require_deps(
    deps_ext: Option<Extension<Arc<D03HttpDeps>>>,
    c12_ext: Option<Extension<C12CommandDeps>>,
    request_id: &RequestId,
) -> Result<(Arc<D03HttpDeps>, Arc<PgCommandBus>), ApiError> {
    let Extension(deps) = deps_ext.ok_or_else(|| {
        ApiError::new(
            CoreError::new(
                ErrorCode::MaintenanceMode,
                "D03 destruction service is not wired on this router",
            ),
            request_id.clone(),
        )
    })?;
    let bus = c12_ext
        .map(|Extension(c12)| c12.bus)
        .unwrap_or_else(|| Arc::clone(&deps.bus));
    Ok((deps, bus))
}

fn parse_uuid_param(raw: &str, field: &str, request_id: &RequestId) -> Result<Uuid, ApiError> {
    Uuid::parse_str(raw.trim()).map_err(|_| {
        ApiError::new(
            CoreError::new(ErrorCode::ValidationError, format!("invalid {field} UUID"))
                .with_detail(field, "must be a valid UUID"),
            request_id.clone(),
        )
    })
}

fn parse_optional_json<T: for<'de> Deserialize<'de> + Default>(
    bytes: &Bytes,
    request_id: &RequestId,
) -> Result<T, ApiError> {
    if bytes.iter().all(|b| b.is_ascii_whitespace()) {
        return Ok(T::default());
    }
    serde_json::from_slice::<T>(bytes).map_err(|e| {
        ApiError::new(
            CoreError::new(
                ErrorCode::ValidationError,
                format!("invalid JSON body: {e}"),
            )
            .with_detail("body", "malformed JSON request payload"),
            request_id.clone(),
        )
    })
}

fn compute_digest(
    method: &Method,
    path: &str,
    payload: &Value,
    request_id: &RequestId,
) -> Result<Vec<u8>, ApiError> {
    let d = canonical_request_digest(method.as_str(), Some(path), payload)
        .map_err(|e| ApiError::new(e, request_id.clone()))?;
    digest_str_to_bytes(&d).map_err(|e| ApiError::new(e, request_id.clone()))
}

#[derive(Clone, Debug, Default, Deserialize)]
pub struct DestroyModeQuery {
    #[serde(default)]
    pub mode: Option<DestroyMode>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct DestroyInstanceHttpRequest {
    #[serde(default)]
    pub mode: Option<DestroyMode>,
    #[serde(default)]
    pub expected_generation: Option<i64>,
    #[serde(default)]
    pub expected_arn: Option<String>,
    #[serde(default)]
    pub snapshot_before_destroy: bool,
    #[serde(default)]
    pub snapshot_name: Option<String>,
    #[serde(default)]
    pub snapshot_retention_days: Option<i32>,
    #[serde(default = "default_true")]
    pub cleanup_dns: bool,
    #[serde(default)]
    pub cleanup_static_ip: bool,
    #[serde(default)]
    pub release_static_ip: bool,
    #[serde(default)]
    pub cleanup_disk_ids: Vec<String>,
    #[serde(default)]
    pub delete_detached_disks: bool,
    #[serde(default)]
    pub force_auto_destroy: bool,
    #[serde(default)]
    pub reason: Option<String>,
}

fn default_true() -> bool {
    true
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct UnmonitorHttpRequest {
    #[serde(default)]
    pub expected_generation: Option<i64>,
    #[serde(default)]
    pub withdraw_dns: bool,
    #[serde(default)]
    pub reason: Option<String>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct ProtectionPatchHttpRequest {
    #[serde(default)]
    pub protection_locked: Option<bool>,
    #[serde(default)]
    pub destroy_protected: Option<bool>,
    #[serde(default)]
    pub auto_destroy_authorized: Option<bool>,
    #[serde(default)]
    pub expected_version: Option<i64>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct BatchDestroyHttpRequest {
    pub instance_ids: Vec<String>,
    #[serde(default)]
    pub expected_generations: BTreeMap<String, i64>,
    #[serde(default)]
    pub snapshot_before_destroy: bool,
    #[serde(default)]
    pub snapshot_retention_days: Option<i32>,
    #[serde(default = "default_true")]
    pub cleanup_dns: bool,
    #[serde(default)]
    pub cleanup_static_ip: bool,
    #[serde(default)]
    pub release_static_ip: bool,
    #[serde(default)]
    pub force_auto_destroy: bool,
    #[serde(default)]
    pub reason: Option<String>,
}

#[derive(Clone, Debug, Deserialize)]
pub struct InstanceActionDispatchRequest {
    pub action: String,
    #[serde(default)]
    pub expected_generation: Option<i64>,
    #[serde(default)]
    pub expected_arn: Option<String>,
    #[serde(default)]
    pub snapshot_before_destroy: bool,
    #[serde(default)]
    pub snapshot_name: Option<String>,
    #[serde(default)]
    pub snapshot_retention_days: Option<i32>,
    #[serde(default = "default_true")]
    pub cleanup_dns: bool,
    #[serde(default)]
    pub cleanup_static_ip: bool,
    #[serde(default)]
    pub release_static_ip: bool,
    #[serde(default)]
    pub cleanup_disk_ids: Vec<String>,
    #[serde(default)]
    pub delete_detached_disks: bool,
    #[serde(default)]
    pub force_auto_destroy: bool,
    #[serde(default)]
    pub withdraw_dns: bool,
    #[serde(default)]
    pub reason: Option<String>,
}

#[derive(Clone, Debug, Deserialize)]
pub struct CreateMaintenanceLockHttpRequest {
    pub instance_id: String,
    pub lock_type: MaintenanceLockKind,
    #[serde(default)]
    pub reason: String,
    #[serde(default)]
    pub expires_at: Option<DateTime<Utc>>,
}

#[derive(Clone, Debug, Serialize)]
pub struct UnmonitorResponseDto {
    pub mode: DestroyMode,
    pub cloud_instance_retained: bool,
    pub instance: InstanceEntity,
}

#[derive(Clone, Debug, Serialize)]
pub struct DestroyOrUnmonitorResponseDto {
    pub mode: DestroyMode,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub destroy_result: Option<DestroyInstanceOutcome>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub unmonitor_result: Option<UnmonitorResponseDto>,
}

#[derive(Clone, Debug, Serialize)]
pub struct DestructionStateResponseDto {
    pub instance_id: InstanceId,
    pub latest_execution: Option<DestructionExecutionRecord>,
}

fn parse_disk_ids(raw: &[String], request_id: &RequestId) -> Result<Vec<DiskId>, ApiError> {
    raw.iter()
        .map(|s| parse_uuid_param(s, "cleanup_disk_ids", request_id).map(DiskId))
        .collect()
}

async fn get_destroy_precheck(
    auth: AuthContext,
    ExtractedRequestId(request_id): ExtractedRequestId,
    deps_ext: Option<Extension<Arc<D03HttpDeps>>>,
    c12_ext: Option<Extension<C12CommandDeps>>,
    Path(id_raw): Path<String>,
) -> Result<Response, ApiError> {
    let (deps, _) = require_deps(deps_ext, c12_ext, &request_id)?;
    let instance_id = InstanceId(parse_uuid_param(&id_raw, "id", &request_id)?);

    let report: DestroyPrecheckReport = deps
        .service
        .precheck(&auth.principal, instance_id)
        .await
        .map_err(|e| ApiError::new(e, request_id.clone()))?;

    let mut resp = (StatusCode::OK, Json(report)).into_response();
    set_request_id_header(resp.headers_mut(), &request_id);
    Ok(resp)
}

async fn get_destruction_state(
    auth: AuthContext,
    ExtractedRequestId(request_id): ExtractedRequestId,
    deps_ext: Option<Extension<Arc<D03HttpDeps>>>,
    c12_ext: Option<Extension<C12CommandDeps>>,
    Path(id_raw): Path<String>,
) -> Result<Response, ApiError> {
    let (deps, _) = require_deps(deps_ext, c12_ext, &request_id)?;
    let instance_id = InstanceId(parse_uuid_param(&id_raw, "id", &request_id)?);
    let _ = deps
        .service
        .precheck(&auth.principal, instance_id)
        .await
        .map_err(|e| ApiError::new(e, request_id.clone()))?;

    let latest = deps
        .repo
        .find_latest_destruction_for_instance(&auth.principal, instance_id)
        .await
        .map_err(|e| ApiError::new(e, request_id.clone()))?;

    let mut resp = (
        StatusCode::OK,
        Json(DestructionStateResponseDto {
            instance_id,
            latest_execution: latest,
        }),
    )
        .into_response();
    set_request_id_header(resp.headers_mut(), &request_id);
    Ok(resp)
}

#[allow(clippy::too_many_arguments)]
async fn destroy_or_unmonitor_instance(
    auth: AuthContext,
    ExtractedRequestId(request_id): ExtractedRequestId,
    OptionalIdempotencyKey(idem_key): OptionalIdempotencyKey,
    OptionalConfirmationToken(confirmation_token): OptionalConfirmationToken,
    deps_ext: Option<Extension<Arc<D03HttpDeps>>>,
    c12_ext: Option<Extension<C12CommandDeps>>,
    Path(id_raw): Path<String>,
    Query(query): Query<DestroyModeQuery>,
    method: Method,
    body_bytes: Bytes,
) -> Result<Response, ApiError> {
    let (deps, bus) = require_deps(deps_ext, c12_ext, &request_id)?;
    let instance_id = InstanceId(parse_uuid_param(&id_raw, "id", &request_id)?);
    let body: DestroyInstanceHttpRequest = parse_optional_json(&body_bytes, &request_id)?;
    let mode = query.mode.or(body.mode).unwrap_or(DestroyMode::Destroy);
    let disk_ids = parse_disk_ids(&body.cleanup_disk_ids, &request_id)?;

    let digest_payload = json!({
        "instance_id": instance_id.0.to_string(),
        "mode": mode,
        "expected_generation": body.expected_generation,
        "expected_arn": body.expected_arn,
        "snapshot_before_destroy": body.snapshot_before_destroy,
        "snapshot_name": body.snapshot_name,
        "cleanup_dns": body.cleanup_dns,
        "cleanup_static_ip": body.cleanup_static_ip,
        "release_static_ip": body.release_static_ip,
        "cleanup_disk_ids": body.cleanup_disk_ids,
        "delete_detached_disks": body.delete_detached_disks,
        "force_auto_destroy": body.force_auto_destroy,
    });
    let request_digest = compute_digest(
        &method,
        &format!("/api/v1/instances/{}/destroy", instance_id.0),
        &digest_payload,
        &request_id,
    )?;

    let accepted_scopes = match mode {
        DestroyMode::Destroy => vec!["instances:destroy", "instances:write", "*"],
        DestroyMode::Unmonitor => vec!["admin", "*"],
    };

    let spec = SyncCommandSpec {
        principal: auth.principal.clone(),
        request_id: request_id.clone(),
        idempotency_key: idem_key,
        action: "instance.destroy_or_unmonitor".to_string(),
        request_digest,
        cloud_account_id: None,
        beneficiary_user_id: None,
        region: None,
        source_ip: auth.source_ip,
        bypass_maintenance_gate: false,
        allow_readonly_self_service: false,
        accepted_api_scopes: accepted_scopes,
        audit_action: None,
    };

    let svc = Arc::clone(&deps.service);
    let principal = auth.principal;
    let req_id_for_op = request_id.clone();

    let outcome = bus
        .execute_sync_command(spec, move || async move {
            match mode {
                DestroyMode::Unmonitor => {
                    let inst = svc
                        .unmonitor_instance(UnmonitorInstanceCommand {
                            principal,
                            instance_id,
                            request_id: req_id_for_op,
                            expected_generation: body.expected_generation,
                            withdraw_dns: body.cleanup_dns,
                            reason: body.reason,
                        })
                        .await?;
                    Ok((
                        StatusCode::OK.as_u16(),
                        DestroyOrUnmonitorResponseDto {
                            mode: DestroyMode::Unmonitor,
                            destroy_result: None,
                            unmonitor_result: Some(UnmonitorResponseDto {
                                mode: DestroyMode::Unmonitor,
                                cloud_instance_retained: true,
                                instance: inst,
                            }),
                        },
                    ))
                }
                DestroyMode::Destroy => {
                    let res = svc
                        .destroy_instance(DestroyInstanceCommand {
                            principal,
                            instance_id,
                            request_id: req_id_for_op,
                            expected_generation: body.expected_generation,
                            expected_arn: body.expected_arn,
                            snapshot_before_destroy: body.snapshot_before_destroy,
                            snapshot_name: body.snapshot_name,
                            snapshot_retention_days: body.snapshot_retention_days,
                            cleanup_dns: body.cleanup_dns,
                            cleanup_static_ip: body.cleanup_static_ip,
                            release_static_ip: body.release_static_ip,
                            cleanup_disk_ids: disk_ids,
                            delete_detached_disks: body.delete_detached_disks,
                            force_auto_destroy: body.force_auto_destroy,
                            reason: body.reason,
                            confirmation_token,
                            policy_id: None,
                            policy_version: None,
                            trigger_source: TriggerSource::Api,
                            decrement_quota_slot: true,
                        })
                        .await?;
                    Ok((
                        StatusCode::OK.as_u16(),
                        DestroyOrUnmonitorResponseDto {
                            mode: DestroyMode::Destroy,
                            destroy_result: Some(res),
                            unmonitor_result: None,
                        },
                    ))
                }
            }
        })
        .await
        .map_err(|e| ApiError::new(e, request_id.clone()))?;

    Ok(sync_outcome_to_response(outcome, &request_id))
}

async fn unmonitor_instance(
    auth: AuthContext,
    ExtractedRequestId(request_id): ExtractedRequestId,
    OptionalIdempotencyKey(idem_key): OptionalIdempotencyKey,
    deps_ext: Option<Extension<Arc<D03HttpDeps>>>,
    c12_ext: Option<Extension<C12CommandDeps>>,
    Path(id_raw): Path<String>,
    body_bytes: Bytes,
) -> Result<Response, ApiError> {
    let (deps, bus) = require_deps(deps_ext, c12_ext, &request_id)?;
    let instance_id = InstanceId(parse_uuid_param(&id_raw, "id", &request_id)?);
    let body: UnmonitorHttpRequest = parse_optional_json(&body_bytes, &request_id)?;

    let request_digest = compute_digest(
        &Method::POST,
        &format!("/api/v1/instances/{}/unmonitor", instance_id.0),
        &json!({
            "instance_id": instance_id.0.to_string(),
            "expected_generation": body.expected_generation,
            "withdraw_dns": body.withdraw_dns,
            "reason": body.reason,
        }),
        &request_id,
    )?;

    let spec = SyncCommandSpec {
        principal: auth.principal.clone(),
        request_id: request_id.clone(),
        idempotency_key: idem_key,
        action: "instance.unmonitor".to_string(),
        request_digest,
        cloud_account_id: None,
        beneficiary_user_id: None,
        region: None,
        source_ip: auth.source_ip,
        bypass_maintenance_gate: false,
        allow_readonly_self_service: false,
        accepted_api_scopes: vec!["admin", "*"],
        audit_action: None,
    };

    let svc = Arc::clone(&deps.service);
    let principal = auth.principal;
    let req_id_for_op = request_id.clone();

    let outcome = bus
        .execute_sync_command(spec, move || async move {
            let inst = svc
                .unmonitor_instance(UnmonitorInstanceCommand {
                    principal,
                    instance_id,
                    request_id: req_id_for_op,
                    expected_generation: body.expected_generation,
                    withdraw_dns: body.withdraw_dns,
                    reason: body.reason,
                })
                .await?;
            Ok((
                StatusCode::OK.as_u16(),
                UnmonitorResponseDto {
                    mode: DestroyMode::Unmonitor,
                    cloud_instance_retained: true,
                    instance: inst,
                },
            ))
        })
        .await
        .map_err(|e| ApiError::new(e, request_id.clone()))?;

    Ok(sync_outcome_to_response(outcome, &request_id))
}

async fn re_monitor_instance(
    auth: AuthContext,
    ExtractedRequestId(request_id): ExtractedRequestId,
    OptionalIdempotencyKey(idem_key): OptionalIdempotencyKey,
    deps_ext: Option<Extension<Arc<D03HttpDeps>>>,
    c12_ext: Option<Extension<C12CommandDeps>>,
    Path(id_raw): Path<String>,
) -> Result<Response, ApiError> {
    let (deps, bus) = require_deps(deps_ext, c12_ext, &request_id)?;
    let instance_id = InstanceId(parse_uuid_param(&id_raw, "id", &request_id)?);
    let request_digest = compute_digest(
        &Method::POST,
        &format!("/api/v1/instances/{}/re-monitor", instance_id.0),
        &json!({ "instance_id": instance_id.0.to_string() }),
        &request_id,
    )?;

    let spec = SyncCommandSpec {
        principal: auth.principal.clone(),
        request_id: request_id.clone(),
        idempotency_key: idem_key,
        action: "instance.re_monitor".to_string(),
        request_digest,
        cloud_account_id: None,
        beneficiary_user_id: None,
        region: None,
        source_ip: auth.source_ip,
        bypass_maintenance_gate: false,
        allow_readonly_self_service: false,
        accepted_api_scopes: vec!["admin", "*"],
        audit_action: None,
    };

    let svc = Arc::clone(&deps.service);
    let principal = auth.principal;
    let req_id_for_op = request_id.clone();

    let outcome = bus
        .execute_sync_command(spec, move || async move {
            let inst = svc
                .re_monitor_instance(ReMonitorInstanceCommand {
                    principal,
                    instance_id,
                    request_id: req_id_for_op,
                })
                .await?;
            Ok((StatusCode::OK.as_u16(), inst))
        })
        .await
        .map_err(|e| ApiError::new(e, request_id.clone()))?;

    Ok(sync_outcome_to_response(outcome, &request_id))
}

#[allow(clippy::too_many_arguments)]
async fn update_protection(
    auth: AuthContext,
    ExtractedRequestId(request_id): ExtractedRequestId,
    OptionalIdempotencyKey(idem_key): OptionalIdempotencyKey,
    OptionalConfirmationToken(confirmation_token): OptionalConfirmationToken,
    deps_ext: Option<Extension<Arc<D03HttpDeps>>>,
    c12_ext: Option<Extension<C12CommandDeps>>,
    Path(id_raw): Path<String>,
    Json(body): Json<ProtectionPatchHttpRequest>,
) -> Result<Response, ApiError> {
    let (deps, bus) = require_deps(deps_ext, c12_ext, &request_id)?;
    let instance_id = InstanceId(parse_uuid_param(&id_raw, "id", &request_id)?);
    let destroy_protected = body.protection_locked.or(body.destroy_protected);

    let request_digest = compute_digest(
        &Method::PATCH,
        &format!("/api/v1/instances/{}/protection", instance_id.0),
        &json!({
            "instance_id": instance_id.0.to_string(),
            "protection_locked": destroy_protected,
            "auto_destroy_authorized": body.auto_destroy_authorized,
            "expected_version": body.expected_version,
        }),
        &request_id,
    )?;

    let spec = SyncCommandSpec {
        principal: auth.principal.clone(),
        request_id: request_id.clone(),
        idempotency_key: idem_key,
        action: "instance.protection_update".to_string(),
        request_digest,
        cloud_account_id: None,
        beneficiary_user_id: None,
        region: None,
        source_ip: auth.source_ip,
        bypass_maintenance_gate: false,
        allow_readonly_self_service: false,
        accepted_api_scopes: vec!["admin", "*"],
        audit_action: None,
    };

    let svc = Arc::clone(&deps.service);
    let principal = auth.principal;
    let req_id_for_op = request_id.clone();

    let outcome = bus
        .execute_sync_command(spec, move || async move {
            let inst = svc
                .update_protection_flags(UpdateProtectionFlagsCommand {
                    principal,
                    instance_id,
                    request_id: req_id_for_op,
                    destroy_protected,
                    auto_destroy_authorized: body.auto_destroy_authorized,
                    expected_version: body.expected_version,
                    confirmation_token,
                })
                .await?;
            Ok((StatusCode::OK.as_u16(), inst))
        })
        .await
        .map_err(|e| ApiError::new(e, request_id.clone()))?;

    Ok(sync_outcome_to_response(outcome, &request_id))
}

async fn retry_cleanup(
    auth: AuthContext,
    ExtractedRequestId(request_id): ExtractedRequestId,
    OptionalIdempotencyKey(idem_key): OptionalIdempotencyKey,
    deps_ext: Option<Extension<Arc<D03HttpDeps>>>,
    c12_ext: Option<Extension<C12CommandDeps>>,
    Path(id_raw): Path<String>,
) -> Result<Response, ApiError> {
    let (deps, bus) = require_deps(deps_ext, c12_ext, &request_id)?;
    let instance_id = InstanceId(parse_uuid_param(&id_raw, "id", &request_id)?);

    let request_digest = compute_digest(
        &Method::POST,
        &format!("/api/v1/instances/{}/cleanup-retry", instance_id.0),
        &json!({ "instance_id": instance_id.0.to_string() }),
        &request_id,
    )?;

    let spec = SyncCommandSpec {
        principal: auth.principal.clone(),
        request_id: request_id.clone(),
        idempotency_key: idem_key,
        action: "instance.cleanup_retry".to_string(),
        request_digest,
        cloud_account_id: None,
        beneficiary_user_id: None,
        region: None,
        source_ip: auth.source_ip,
        bypass_maintenance_gate: false,
        allow_readonly_self_service: false,
        accepted_api_scopes: vec!["instances:destroy", "instances:write", "*"],
        audit_action: None,
    };

    let svc = Arc::clone(&deps.service);
    let principal = auth.principal;
    let req_id_for_op = request_id.clone();

    let outcome = bus
        .execute_sync_command(spec, move || async move {
            let res = svc
                .retry_failed_cleanup(&principal, instance_id, req_id_for_op)
                .await?;
            Ok((StatusCode::OK.as_u16(), res))
        })
        .await
        .map_err(|e| ApiError::new(e, request_id.clone()))?;

    Ok(sync_outcome_to_response(outcome, &request_id))
}

async fn batch_destroy(
    auth: AuthContext,
    ExtractedRequestId(request_id): ExtractedRequestId,
    OptionalIdempotencyKey(idem_key): OptionalIdempotencyKey,
    OptionalConfirmationToken(confirmation_token): OptionalConfirmationToken,
    deps_ext: Option<Extension<Arc<D03HttpDeps>>>,
    c12_ext: Option<Extension<C12CommandDeps>>,
    Json(body): Json<BatchDestroyHttpRequest>,
) -> Result<Response, ApiError> {
    let (deps, bus) = require_deps(deps_ext, c12_ext, &request_id)?;

    let mut instance_ids = Vec::with_capacity(body.instance_ids.len());
    for raw in &body.instance_ids {
        instance_ids.push(InstanceId(parse_uuid_param(
            raw,
            "instance_ids",
            &request_id,
        )?));
    }
    let mut expected_generations = BTreeMap::new();
    for (k, v) in &body.expected_generations {
        let id = InstanceId(parse_uuid_param(k, "expected_generations", &request_id)?);
        expected_generations.insert(id, *v);
    }

    let request_digest = compute_digest(
        &Method::POST,
        "/api/v1/batches/destroy",
        &json!({
            "instance_ids": body.instance_ids,
            "expected_generations": body.expected_generations,
            "snapshot_before_destroy": body.snapshot_before_destroy,
            "cleanup_dns": body.cleanup_dns,
            "cleanup_static_ip": body.cleanup_static_ip,
            "release_static_ip": body.release_static_ip,
            "force_auto_destroy": body.force_auto_destroy,
        }),
        &request_id,
    )?;

    let spec = SyncCommandSpec {
        principal: auth.principal.clone(),
        request_id: request_id.clone(),
        idempotency_key: idem_key,
        action: "batch.destroy".to_string(),
        request_digest,
        cloud_account_id: None,
        beneficiary_user_id: None,
        region: None,
        source_ip: auth.source_ip,
        bypass_maintenance_gate: false,
        allow_readonly_self_service: false,
        accepted_api_scopes: vec!["instances:destroy", "instances:write", "*"],
        audit_action: None,
    };

    let svc = Arc::clone(&deps.service);
    let principal = auth.principal;
    let req_id_for_op = request_id.clone();

    let outcome = bus
        .execute_sync_command(spec, move || async move {
            let res: BatchDestroyOutcome = svc
                .batch_destroy(BatchDestroyCommand {
                    principal,
                    request_id: req_id_for_op,
                    instance_ids,
                    expected_generations,
                    snapshot_before_destroy: body.snapshot_before_destroy,
                    snapshot_retention_days: body.snapshot_retention_days,
                    cleanup_dns: body.cleanup_dns,
                    cleanup_static_ip: body.cleanup_static_ip,
                    release_static_ip: body.release_static_ip,
                    force_auto_destroy: body.force_auto_destroy,
                    reason: body.reason,
                    confirmation_token,
                })
                .await?;
            Ok((StatusCode::OK.as_u16(), res))
        })
        .await
        .map_err(|e| ApiError::new(e, request_id.clone()))?;

    Ok(sync_outcome_to_response(outcome, &request_id))
}

/// Unified action handler for `POST /instances/{id}/actions` (`standalone_openapi_router_with_deps`).
#[allow(clippy::too_many_arguments)]
async fn execute_instance_action_d03(
    auth: AuthContext,
    ExtractedRequestId(request_id): ExtractedRequestId,
    OptionalIdempotencyKey(idem_key): OptionalIdempotencyKey,
    OptionalConfirmationToken(confirmation_token): OptionalConfirmationToken,
    deps_ext: Option<Extension<Arc<D03HttpDeps>>>,
    c12_ext: Option<Extension<C12CommandDeps>>,
    Path(id_raw): Path<String>,
    Json(body): Json<InstanceActionDispatchRequest>,
) -> Result<Response, ApiError> {
    let (deps, bus) = require_deps(deps_ext, c12_ext, &request_id)?;
    let instance_id = InstanceId(parse_uuid_param(&id_raw, "id", &request_id)?);
    let disk_ids = parse_disk_ids(&body.cleanup_disk_ids, &request_id)?;
    let action_norm = body.action.trim().to_string();

    let accepted_scopes = match action_norm.as_str() {
        "destroy" => vec!["instances:destroy", "instances:write", "*"],
        "remove_monitoring" | "re_monitor" => vec!["admin", "*"],
        _ => {
            return Err(ApiError::new(
                CoreError::new(
                    ErrorCode::ValidationError,
                    format!("D03 action handler does not handle action '{action_norm}'"),
                ),
                request_id,
            ));
        }
    };

    let request_digest = compute_digest(
        &Method::POST,
        &format!("/api/v1/instances/{}/actions", instance_id.0),
        &json!({
            "instance_id": instance_id.0.to_string(),
            "action": action_norm,
            "expected_generation": body.expected_generation,
            "snapshot_before_destroy": body.snapshot_before_destroy,
            "cleanup_dns": body.cleanup_dns,
            "cleanup_static_ip": body.cleanup_static_ip,
            "release_static_ip": body.release_static_ip,
            "cleanup_disk_ids": body.cleanup_disk_ids,
            "force_auto_destroy": body.force_auto_destroy,
            "withdraw_dns": body.withdraw_dns,
        }),
        &request_id,
    )?;

    let spec = SyncCommandSpec {
        principal: auth.principal.clone(),
        request_id: request_id.clone(),
        idempotency_key: idem_key,
        action: format!("instance.action.{action_norm}"),
        request_digest,
        cloud_account_id: None,
        beneficiary_user_id: None,
        region: None,
        source_ip: auth.source_ip,
        bypass_maintenance_gate: false,
        allow_readonly_self_service: false,
        accepted_api_scopes: accepted_scopes,
        audit_action: None,
    };

    let svc = Arc::clone(&deps.service);
    let principal = auth.principal;
    let req_id_for_op = request_id.clone();

    let outcome = bus
        .execute_sync_command(spec, move || async move {
            match action_norm.as_str() {
                "destroy" => {
                    let res = svc
                        .destroy_instance(DestroyInstanceCommand {
                            principal,
                            instance_id,
                            request_id: req_id_for_op,
                            expected_generation: body.expected_generation,
                            expected_arn: body.expected_arn,
                            snapshot_before_destroy: body.snapshot_before_destroy,
                            snapshot_name: body.snapshot_name,
                            snapshot_retention_days: body.snapshot_retention_days,
                            cleanup_dns: body.cleanup_dns,
                            cleanup_static_ip: body.cleanup_static_ip,
                            release_static_ip: body.release_static_ip,
                            cleanup_disk_ids: disk_ids,
                            delete_detached_disks: body.delete_detached_disks,
                            force_auto_destroy: body.force_auto_destroy,
                            reason: body.reason,
                            confirmation_token,
                            policy_id: None,
                            policy_version: None,
                            trigger_source: TriggerSource::Api,
                            decrement_quota_slot: true,
                        })
                        .await?;
                    Ok((
                        StatusCode::OK.as_u16(),
                        DestroyOrUnmonitorResponseDto {
                            mode: DestroyMode::Destroy,
                            destroy_result: Some(res),
                            unmonitor_result: None,
                        },
                    ))
                }
                "remove_monitoring" => {
                    let inst = svc
                        .unmonitor_instance(UnmonitorInstanceCommand {
                            principal,
                            instance_id,
                            request_id: req_id_for_op,
                            expected_generation: body.expected_generation,
                            withdraw_dns: body.withdraw_dns,
                            reason: body.reason,
                        })
                        .await?;
                    Ok((
                        StatusCode::OK.as_u16(),
                        DestroyOrUnmonitorResponseDto {
                            mode: DestroyMode::Unmonitor,
                            destroy_result: None,
                            unmonitor_result: Some(UnmonitorResponseDto {
                                mode: DestroyMode::Unmonitor,
                                cloud_instance_retained: true,
                                instance: inst,
                            }),
                        },
                    ))
                }
                "re_monitor" => {
                    let inst = svc
                        .re_monitor_instance(ReMonitorInstanceCommand {
                            principal,
                            instance_id,
                            request_id: req_id_for_op,
                        })
                        .await?;
                    Ok((
                        StatusCode::OK.as_u16(),
                        DestroyOrUnmonitorResponseDto {
                            mode: DestroyMode::Unmonitor,
                            destroy_result: None,
                            unmonitor_result: Some(UnmonitorResponseDto {
                                mode: DestroyMode::Unmonitor,
                                cloud_instance_retained: true,
                                instance: inst,
                            }),
                        },
                    ))
                }
                _ => Err(CoreError::new(
                    ErrorCode::ValidationError,
                    "unsupported action",
                )),
            }
        })
        .await
        .map_err(|e| ApiError::new(e, request_id.clone()))?;

    Ok(sync_outcome_to_response(outcome, &request_id))
}

async fn list_maintenance_locks(
    auth: AuthContext,
    ExtractedRequestId(request_id): ExtractedRequestId,
    deps_ext: Option<Extension<Arc<D03HttpDeps>>>,
    c12_ext: Option<Extension<C12CommandDeps>>,
) -> Result<Response, ApiError> {
    let (deps, _) = require_deps(deps_ext, c12_ext, &request_id)?;
    let locks: Vec<MaintenanceLockEntity> = deps
        .repo
        .list_active_locks(&auth.principal, None)
        .await
        .map_err(|e| ApiError::new(e, request_id.clone()))?;

    let mut resp = (StatusCode::OK, Json(json!({ "items": locks }))).into_response();
    set_request_id_header(resp.headers_mut(), &request_id);
    Ok(resp)
}

async fn create_maintenance_lock(
    auth: AuthContext,
    ExtractedRequestId(request_id): ExtractedRequestId,
    deps_ext: Option<Extension<Arc<D03HttpDeps>>>,
    c12_ext: Option<Extension<C12CommandDeps>>,
    Json(body): Json<CreateMaintenanceLockHttpRequest>,
) -> Result<Response, ApiError> {
    auth.require_can_mutate()
        .map_err(|e| ApiError::new(e, request_id.clone()))?;
    let (deps, _) = require_deps(deps_ext, c12_ext, &request_id)?;
    let instance_id = InstanceId(parse_uuid_param(
        &body.instance_id,
        "instance_id",
        &request_id,
    )?);

    let lock = deps
        .repo
        .create_maintenance_lock(
            &auth.principal,
            CreateMaintenanceLockInput {
                instance_id,
                lock_type: body.lock_type,
                reason: body.reason,
                expires_at: body.expires_at,
                request_id: Some(request_id.0.clone()),
                now: deps.clock.now_utc(),
            },
        )
        .await
        .map_err(|e| ApiError::new(e, request_id.clone()))?;

    let mut resp = (StatusCode::CREATED, Json(lock)).into_response();
    set_request_id_header(resp.headers_mut(), &request_id);
    Ok(resp)
}

async fn release_maintenance_lock(
    auth: AuthContext,
    ExtractedRequestId(request_id): ExtractedRequestId,
    deps_ext: Option<Extension<Arc<D03HttpDeps>>>,
    c12_ext: Option<Extension<C12CommandDeps>>,
    Path(id_raw): Path<String>,
) -> Result<Response, ApiError> {
    auth.require_can_mutate()
        .map_err(|e| ApiError::new(e, request_id.clone()))?;
    let (deps, _) = require_deps(deps_ext, c12_ext, &request_id)?;
    let lock_id = MaintenanceLockId(parse_uuid_param(&id_raw, "id", &request_id)?);

    let lock = deps
        .repo
        .release_maintenance_lock(
            &auth.principal,
            lock_id,
            Some(request_id.0.clone()),
            deps.clock.now_utc(),
        )
        .await
        .map_err(|e| ApiError::new(e, request_id.clone()))?;

    let mut resp = (StatusCode::OK, Json(lock)).into_response();
    set_request_id_header(resp.headers_mut(), &request_id);
    Ok(resp)
}

/// Pre-mounted non-overlapping D03 routes assembled in `crates/cp-http/src/routes/mod.rs`.
pub fn router() -> Router<AppState> {
    Router::new()
        .route(
            "/instances/{id}/destroy-precheck",
            get(get_destroy_precheck),
        )
        .route(
            "/instances/{id}/destruction-state",
            get(get_destruction_state),
        )
        .route(
            "/instances/{id}/destroy",
            delete(destroy_or_unmonitor_instance).post(destroy_or_unmonitor_instance),
        )
        .route("/instances/{id}/unmonitor", post(unmonitor_instance))
        .route("/instances/{id}/re-monitor", post(re_monitor_instance))
        .route(
            "/instances/{id}/protection",
            patch(update_protection).post(update_protection),
        )
        .route("/instances/{id}/cleanup-retry", post(retry_cleanup))
        .route("/batches/destroy", post(batch_destroy))
}

/// Convenience helper attaching [`D03HttpDeps`] as an Axum [`Extension`].
pub fn router_with_deps(deps: Arc<D03HttpDeps>) -> Router<AppState> {
    router().layer(Extension(deps))
}

/// Standalone OpenAPI route surface (including `DELETE /instances/{id}?mode=destroy|unmonitor`,
/// `PATCH /instances/{id}`, `POST /instances/{id}/actions`, and `/maintenance-locks*`) for D03
/// integration tests and Stage D integrator wiring (`fragments/D03/wiring.md`).
pub fn standalone_openapi_router_with_deps(deps: Arc<D03HttpDeps>) -> Router<AppState> {
    router()
        .route(
            "/instances/{id}",
            delete(destroy_or_unmonitor_instance).patch(update_protection),
        )
        .route("/instances/{id}/actions", post(execute_instance_action_d03))
        .route(
            "/maintenance-locks",
            get(list_maintenance_locks).post(create_maintenance_lock),
        )
        .route(
            "/maintenance-locks/{id}/release",
            post(release_maintenance_lock),
        )
        .layer(Extension(deps))
}

/// Verify [`DestructionState`] contract visibility at compile time.
pub fn _d03_contract_marker(_s: DestructionState) {}
