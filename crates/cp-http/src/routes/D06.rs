//! Task D06 (`CF-05`, `BAK-01`): Compute snapshots, snapshot policies, retention cleanup,
//! snapshot restore, and attached disks HTTP routes (`/api/v1/snapshots*`, `/api/v1/snapshot-policies*`, `/api/v1/disks*`).

use crate::common::{
    canonical_request_digest, compute_target_scope_digest, digest_str_to_bytes,
    set_request_id_header, ApiError, AppState, AuthContext, ExtractedRequestId,
    OptionalConfirmationToken, OptionalIdempotencyKey, PaginationParams,
    X_IDEMPOTENCY_REPLAYED_HEADER,
};
use crate::routes::c02::{C02HttpDeps, ConfirmationVerifier, DbConfirmationVerifier};
use crate::routes::c12::{sync_outcome_to_response, C12CommandDeps};
use axum::extract::{Extension, Path, Query};
use axum::http::header::CONTENT_TYPE;
use axum::http::{HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, patch, post};
use axum::{Json, Router};
use chrono::{DateTime, Utc};
use cp_core::{
    CommandBus, CommandEnvelope, CoreError, DiskId, EnqueueJobRequest, ErrorCode, InstanceId,
    IpAddressType, JobPriorityLane, JobQueue, JobState, Money, PaginationMeta, RequestId,
    ResourceGenerationRef, ResourceKind, Role, SnapshotEntity, SnapshotId, SnapshotPolicyEntity,
    SnapshotPolicyId, SshKeyId, TriggerSource,
};
use cp_db::db::DbContext;
use cp_db::repos::c02::C02Repo;
use cp_db::repos::c06::C06Repo;
use cp_db::repos::d01::D01Repo;
use cp_db::repos::d06::{
    estimate_snapshot_monthly_cost, CreateSnapshotRecordInput, D06Repo, DiskRecord,
    UpdateSnapshotPolicyInput,
};
use cp_domain::authz::{C02AuthzService, RevocationBroadcaster};
use cp_domain::compute::snapshots::{
    compute_next_policy_run_at, validate_snapshot_name, validate_snapshot_policy_params,
};
use cp_jobs::commands::{PgCommandBus, SyncCommandSpec};
use cp_jobs::jobs::PgJobQueue;
use serde::{Deserialize, Serialize};
use serde_json::json;
use uuid::Uuid;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SnapshotItemDto {
    pub id: String,
    pub owner_user_id: Option<String>,
    pub account_id: String,
    pub region: String,
    pub name: String,
    pub source_instance_id: Option<String>,
    pub size_gb: Option<i32>,
    pub state: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub estimated_monthly_cost: Option<Money>,
    pub created_at: DateTime<Utc>,
}

impl From<SnapshotEntity> for SnapshotItemDto {
    fn from(s: SnapshotEntity) -> Self {
        let estimated_monthly_cost = estimate_snapshot_monthly_cost(s.size_gb);
        Self {
            id: s.id.0.to_string(),
            owner_user_id: s.tenant_user_id.map(|u| u.0.to_string()),
            account_id: s.cloud_account_id.0.to_string(),
            region: s.region,
            name: s.cloud_name,
            source_instance_id: s.source_instance_id.map(|i| i.0.to_string()),
            size_gb: s.size_gb,
            state: s.state,
            estimated_monthly_cost,
            created_at: s.created_at,
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SnapshotPolicyDto {
    pub id: String,
    pub instance_id: String,
    pub cron_expr: String,
    pub timezone: String,
    pub retain_count: i32,
    pub retain_days: i32,
    pub enabled: bool,
}

impl From<SnapshotPolicyEntity> for SnapshotPolicyDto {
    fn from(p: SnapshotPolicyEntity) -> Self {
        Self {
            id: p.id.0.to_string(),
            instance_id: p.instance_id.0.to_string(),
            cron_expr: p.cron_expr,
            timezone: p.timezone,
            retain_count: p.retain_count,
            retain_days: p.retain_days,
            enabled: p.enabled,
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DiskItemDto {
    pub id: String,
    pub owner_user_id: Option<String>,
    pub account_id: String,
    pub region: String,
    pub name: String,
    pub size_gb: i32,
    pub state: String,
    pub attached_instance_id: Option<String>,
    pub is_system_disk: bool,
}

impl From<DiskRecord> for DiskItemDto {
    fn from(rec: DiskRecord) -> Self {
        let d = rec.entity;
        Self {
            id: d.id.0.to_string(),
            owner_user_id: d.tenant_user_id.map(|u| u.0.to_string()),
            account_id: d.cloud_account_id.0.to_string(),
            region: d.region,
            name: d.cloud_name,
            size_gb: d.size_gb,
            state: d.state,
            attached_instance_id: d.attached_instance_id.map(|i| i.0.to_string()),
            is_system_disk: rec.is_system_disk,
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PaginatedListResponse<T> {
    pub items: Vec<T>,
    pub pagination: PaginationMeta,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AsyncAcceptedDto {
    pub job_id: Option<String>,
    pub batch_id: Option<String>,
    pub status: JobState,
    pub status_url: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub snapshot_id: Option<String>,
}

#[derive(Clone, Debug, Default, Deserialize)]
pub struct SnapshotListFilterQuery {
    pub instance_id: Option<String>,
}

#[derive(Clone, Debug, Deserialize)]
pub struct CreateSnapshotRequest {
    pub instance_id: String,
    pub name: String,
}

#[derive(Clone, Debug, Deserialize)]
pub struct RestoreSnapshotRequest {
    pub name_prefix: String,
    pub bundle_id: String,
    pub availability_zone: Option<String>,
    pub ssh_key_id: Option<String>,
    #[serde(default = "default_ip_address_type")]
    pub ip_address_type: IpAddressType,
}

const fn default_ip_address_type() -> IpAddressType {
    IpAddressType::Dualstack
}

#[derive(Clone, Debug, Deserialize)]
pub struct CreateSnapshotPolicyRequest {
    pub instance_id: String,
    pub cron_expr: String,
    #[serde(default = "default_utc_timezone")]
    pub timezone: String,
    pub retain_count: i32,
    pub retain_days: i32,
    #[serde(default = "default_true")]
    pub enabled: bool,
}

fn default_utc_timezone() -> String {
    "UTC".to_string()
}

const fn default_true() -> bool {
    true
}

#[derive(Clone, Debug, Deserialize)]
pub struct UpdateSnapshotPolicyRequest {
    pub instance_id: Option<String>,
    pub cron_expr: Option<String>,
    pub timezone: Option<String>,
    pub retain_count: Option<i32>,
    pub retain_days: Option<i32>,
    pub enabled: Option<bool>,
}

#[derive(Clone, Debug, Deserialize)]
pub struct AttachDiskRequest {
    pub target_instance_id: String,
}

fn repo_from_bus(bus: &PgCommandBus) -> D06Repo {
    D06Repo::new(bus.app_pool().clone()).with_system_pool(bus.system_pool().clone())
}

fn require_read_access(auth: &AuthContext) -> Result<(), ApiError> {
    auth.require_role(&[Role::SuperAdmin, Role::Member, Role::Readonly])
        .map_err(|e| ApiError::new(e, auth.request_id.clone()))?;
    if !auth.principal.has_scope("snapshots:read")
        && !auth.principal.has_scope("instances:read")
        && !auth.principal.has_scope("*")
    {
        return Err(ApiError::new(
            CoreError::new(
                ErrorCode::Forbidden,
                "API token missing required read scope (snapshots:read or instances:read)",
            ),
            auth.request_id.clone(),
        ));
    }
    Ok(())
}

fn parse_uuid(raw: &str, field: &str, request_id: &RequestId) -> Result<Uuid, ApiError> {
    Uuid::parse_str(raw.trim()).map_err(|_| {
        ApiError::new(
            CoreError::new(ErrorCode::ValidationError, format!("invalid {field} UUID"))
                .with_detail(field, "must be a valid UUID"),
            request_id.clone(),
        )
    })
}

fn compute_req_digest(
    action: &str,
    target: &str,
    val: &serde_json::Value,
    request_id: &RequestId,
) -> Result<Vec<u8>, ApiError> {
    let hex = canonical_request_digest(action, Some(target), val)
        .map_err(|e| ApiError::new(e, request_id.clone()))?;
    digest_str_to_bytes(&hex).map_err(|e| ApiError::new(e, request_id.clone()))
}

fn json_with_request_id<T: Serialize>(
    status: StatusCode,
    value: &T,
    request_id: &RequestId,
) -> Response {
    let body = serde_json::to_vec(value).unwrap_or_else(|_| b"{}".to_vec());
    let mut resp = (status, [(CONTENT_TYPE, "application/json")], body).into_response();
    set_request_id_header(resp.headers_mut(), request_id);
    resp
}

fn async_accepted_response(
    status: StatusCode,
    dto: &AsyncAcceptedDto,
    replayed: bool,
    request_id: &RequestId,
) -> Response {
    let mut resp = json_with_request_id(status, dto, request_id);
    if replayed {
        resp.headers_mut().insert(
            X_IDEMPOTENCY_REPLAYED_HEADER.clone(),
            HeaderValue::from_static("true"),
        );
    }
    resp
}

async fn list_snapshots(
    auth: AuthContext,
    pagination: PaginationParams,
    Query(filter): Query<SnapshotListFilterQuery>,
    Extension(c12): Extension<C12CommandDeps>,
) -> Result<Response, ApiError> {
    require_read_access(&auth)?;
    let instance_id = filter
        .instance_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| parse_uuid(s, "instance_id", &auth.request_id).map(InstanceId))
        .transpose()?;

    let repo = repo_from_bus(&c12.bus);
    let page_req = pagination.to_page_request();
    let (items, meta) = repo
        .list_snapshots(&auth.principal, &page_req, instance_id)
        .await
        .map_err(|e| ApiError::new(e, auth.request_id.clone()))?;

    let dtos: Vec<SnapshotItemDto> = items.into_iter().map(SnapshotItemDto::from).collect();
    let body = PaginatedListResponse {
        items: dtos,
        pagination: meta,
    };
    Ok(json_with_request_id(
        StatusCode::OK,
        &body,
        &auth.request_id,
    ))
}

async fn get_snapshot(
    auth: AuthContext,
    Path(raw_id): Path<String>,
    Extension(c12): Extension<C12CommandDeps>,
) -> Result<Response, ApiError> {
    require_read_access(&auth)?;
    let snap_id = SnapshotId(parse_uuid(&raw_id, "id", &auth.request_id)?);
    let repo = repo_from_bus(&c12.bus);
    let snap = repo
        .find_snapshot_by_id(&auth.principal, snap_id)
        .await
        .map_err(|e| ApiError::new(e, auth.request_id.clone()))?
        .ok_or_else(|| {
            ApiError::new(
                CoreError::new(ErrorCode::NotFound, "snapshot not found"),
                auth.request_id.clone(),
            )
        })?;
    Ok(json_with_request_id(
        StatusCode::OK,
        &SnapshotItemDto::from(snap),
        &auth.request_id,
    ))
}

async fn create_snapshot(
    auth: AuthContext,
    ExtractedRequestId(request_id): ExtractedRequestId,
    OptionalIdempotencyKey(idem_key): OptionalIdempotencyKey,
    Extension(c12): Extension<C12CommandDeps>,
    Json(body): Json<CreateSnapshotRequest>,
) -> Result<Response, ApiError> {
    auth.require_can_mutate()
        .map_err(|e| ApiError::new(e, request_id.clone()))?;

    let inst_id = InstanceId(parse_uuid(&body.instance_id, "instance_id", &request_id)?);
    let snap_name =
        validate_snapshot_name(&body.name).map_err(|e| ApiError::new(e, request_id.clone()))?;

    let repo = repo_from_bus(&c12.bus);
    let inst = repo
        .load_instance_for_snapshot(&auth.principal, inst_id)
        .await
        .map_err(|e| ApiError::new(e, request_id.clone()))?
        .ok_or_else(|| {
            ApiError::new(
                CoreError::new(ErrorCode::NotFound, "instance not found"),
                request_id.clone(),
            )
        })?;

    if matches!(inst.lifecycle_state.as_str(), "deleting" | "deleted") || inst.deleted_at.is_some()
    {
        return Err(ApiError::new(
            CoreError::new(
                ErrorCode::ResourceConflict,
                "cannot snapshot a deleting or deleted instance",
            ),
            request_id,
        ));
    }

    let now = c12.bus.clock().now_utc();
    let is_replay_candidate = match idem_key {
        Some(ref key) => repo
            .has_terminal_idempotency(auth.principal.user_id, "create_snapshot", &key.0, now)
            .await
            .map_err(|e| ApiError::new(e, request_id.clone()))?,
        None => false,
    };

    if !is_replay_candidate
        && repo
            .find_snapshot_by_name(
                &auth.principal,
                inst.cloud_account_id,
                &inst.region,
                &snap_name,
            )
            .await
            .map_err(|e| ApiError::new(e, request_id.clone()))?
            .is_some()
    {
        return Err(ApiError::new(
            CoreError::new(
                ErrorCode::ResourceConflict,
                format!(
                    "active snapshot '{snap_name}' already exists in region {}",
                    inst.region
                ),
            ),
            request_id,
        ));
    }

    let cred_id = repo
        .resolve_default_credential_id(inst.cloud_account_id)
        .await
        .map_err(|e| ApiError::new(e, request_id.clone()))?;

    let mut payload = json!({
        "instance_id": inst.id.0,
        "snapshot_name": snap_name,
        "region": inst.region,
        "cloud_account_id": inst.cloud_account_id.0,
    });
    if let Some(cid) = cred_id {
        payload["credential_id"] = json!(cid.0);
    }

    let envelope = CommandEnvelope {
        principal: auth.principal.clone(),
        request_id: request_id.clone(),
        idempotency_key: idem_key,
        confirmation_token: None,
        action: "create_snapshot".to_string(),
        target_resources: vec![ResourceGenerationRef {
            resource_type: ResourceKind::Instance,
            resource_id: inst.id.0.to_string(),
            generation: inst.resource_generation,
        }],
        payload,
    };

    let outcome = c12
        .bus
        .dispatch(envelope)
        .await
        .map_err(|e| ApiError::new(e, request_id.clone()))?;

    let snapshot_id = if !outcome.replayed {
        let existing = repo
            .find_snapshot_by_name(
                &auth.principal,
                inst.cloud_account_id,
                &inst.region,
                &snap_name,
            )
            .await
            .map_err(|e| ApiError::new(e, request_id.clone()))?;
        if let Some(s) = existing {
            Some(s.id.0.to_string())
        } else {
            let rec = repo
                .create_snapshot_record(
                    DbContext::for_principal(&auth.principal),
                    false,
                    CreateSnapshotRecordInput {
                        tenant_user_id: inst.tenant_user_id,
                        cloud_account_id: inst.cloud_account_id,
                        region: inst.region,
                        source_instance_id: Some(inst.id),
                        source_resource_generation: Some(inst.resource_generation),
                        cloud_name: snap_name,
                        arn: None,
                        size_gb: None,
                        state: "pending".to_string(),
                        is_pre_destroy: false,
                        retention_days: None,
                        expires_at: None,
                        created_at: now,
                    },
                )
                .await
                .map_err(|e| ApiError::new(e, request_id.clone()))?;
            Some(rec.id.0.to_string())
        }
    } else {
        repo.find_snapshot_by_name(
            &auth.principal,
            inst.cloud_account_id,
            &inst.region,
            &snap_name,
        )
        .await
        .ok()
        .flatten()
        .map(|s| s.id.0.to_string())
    };

    let job_id_str = outcome.job_id.map(|j| j.0.to_string());
    let status_url = job_id_str
        .as_deref()
        .map(|id| format!("/api/v1/jobs/{id}"))
        .unwrap_or_else(|| "/api/v1/snapshots".to_string());

    let dto = AsyncAcceptedDto {
        job_id: job_id_str,
        batch_id: outcome.batch_id.map(|b| b.0.to_string()),
        status: JobState::Queued,
        status_url,
        message: Some("snapshot creation enqueued".to_string()),
        snapshot_id,
    };

    Ok(async_accepted_response(
        StatusCode::ACCEPTED,
        &dto,
        outcome.replayed,
        &request_id,
    ))
}

async fn delete_snapshot(
    auth: AuthContext,
    ExtractedRequestId(request_id): ExtractedRequestId,
    OptionalIdempotencyKey(idem_key): OptionalIdempotencyKey,
    Path(raw_id): Path<String>,
    Extension(c12): Extension<C12CommandDeps>,
) -> Result<Response, ApiError> {
    auth.require_can_mutate()
        .map_err(|e| ApiError::new(e, request_id.clone()))?;

    let snap_id = SnapshotId(parse_uuid(&raw_id, "id", &request_id)?);
    let repo = repo_from_bus(&c12.bus);

    let snap = repo
        .find_snapshot_by_id_including_deleted(&auth.principal, snap_id)
        .await
        .map_err(|e| ApiError::new(e, request_id.clone()))?
        .ok_or_else(|| {
            ApiError::new(
                CoreError::new(ErrorCode::NotFound, "snapshot not found"),
                request_id.clone(),
            )
        })?;

    let now = c12.bus.clock().now_utc();
    let is_replay_candidate = match idem_key {
        Some(ref key) => repo
            .has_terminal_idempotency(auth.principal.user_id, "delete_snapshot", &key.0, now)
            .await
            .map_err(|e| ApiError::new(e, request_id.clone()))?,
        None => false,
    };

    if !is_replay_candidate {
        if snap.state == "deleted" {
            return Err(ApiError::new(
                CoreError::new(ErrorCode::NotFound, "snapshot not found"),
                request_id,
            ));
        }
        if snap.state == "deleting" {
            return Err(ApiError::new(
                CoreError::new(ErrorCode::ResourceConflict, "snapshot is already deleting"),
                request_id,
            ));
        }
    }

    let active_source = match snap.source_instance_id {
        Some(inst_id) => repo
            .load_instance_for_snapshot(&auth.principal, inst_id)
            .await
            .map_err(|e| ApiError::new(e, request_id.clone()))?,
        None => None,
    };

    let cred_id = repo
        .resolve_default_credential_id(snap.cloud_account_id)
        .await
        .map_err(|e| ApiError::new(e, request_id.clone()))?;

    if let Some(inst) = active_source {
        let mut payload = json!({
            "instance_id": inst.id.0,
            "snapshot_id": snap.id.0,
            "snapshot_name": snap.cloud_name,
            "region": snap.region,
            "cloud_account_id": snap.cloud_account_id.0,
        });
        if let Some(cid) = cred_id {
            payload["credential_id"] = json!(cid.0);
        }

        let envelope = CommandEnvelope {
            principal: auth.principal.clone(),
            request_id: request_id.clone(),
            idempotency_key: idem_key,
            confirmation_token: None,
            action: "delete_snapshot".to_string(),
            target_resources: vec![ResourceGenerationRef {
                resource_type: ResourceKind::Instance,
                resource_id: inst.id.0.to_string(),
                generation: inst.resource_generation,
            }],
            payload,
        };

        let outcome = c12
            .bus
            .dispatch(envelope)
            .await
            .map_err(|e| ApiError::new(e, request_id.clone()))?;

        if !outcome.replayed {
            let _ = repo
                .mark_snapshot_deleting_rls(&auth.principal, snap.id)
                .await;
        }

        let job_id_str = outcome.job_id.map(|j| j.0.to_string());
        let status_url = job_id_str
            .as_deref()
            .map(|id| format!("/api/v1/jobs/{id}"))
            .unwrap_or_else(|| "/api/v1/snapshots".to_string());

        let dto = AsyncAcceptedDto {
            job_id: job_id_str,
            batch_id: outcome.batch_id.map(|b| b.0.to_string()),
            status: JobState::Queued,
            status_url,
            message: Some("snapshot deletion enqueued".to_string()),
            snapshot_id: Some(snap.id.0.to_string()),
        };

        return Ok(async_accepted_response(
            StatusCode::ACCEPTED,
            &dto,
            outcome.replayed,
            &request_id,
        ));
    }

    // Source instance is missing or already tombstoned: route via unified C12 SyncCommandSpec
    // and enqueue deletion job through C06/PgJobQueue.
    let req_digest = compute_req_digest(
        "delete_snapshot",
        &snap.id.0.to_string(),
        &json!({ "snapshot_id": snap.id.0, "snapshot_name": snap.cloud_name }),
        &request_id,
    )?;

    let spec = SyncCommandSpec {
        principal: auth.principal.clone(),
        request_id: request_id.clone(),
        idempotency_key: idem_key,
        action: "delete_snapshot".to_string(),
        request_digest: req_digest,
        cloud_account_id: Some(snap.cloud_account_id),
        beneficiary_user_id: snap.tenant_user_id,
        region: Some(snap.region.clone()),
        source_ip: auth.source_ip,
        bypass_maintenance_gate: false,
        allow_readonly_self_service: false,
        accepted_api_scopes: vec!["snapshots:write", "instances:write", "*"],
        audit_action: Some("command.delete_snapshot".to_string()),
    };

    let principal = auth.principal.clone();
    let app_pool = c12.bus.app_pool().clone();
    let sys_pool = c12.bus.system_pool().clone();
    let req_id_str = request_id.0.clone();

    let outcome = c12
        .bus
        .execute_sync_command(spec, move || async move {
            let deleted_snap = repo.mark_snapshot_deleting_rls(&principal, snap.id).await?;
            let queue = PgJobQueue::new(C06Repo::with_pools(app_pool, sys_pool));
            let mut input_ref = json!({
                "snapshot_id": deleted_snap.id.0,
                "snapshot_name": deleted_snap.cloud_name,
                "region": deleted_snap.region,
                "cloud_account_id": deleted_snap.cloud_account_id.0,
            });
            if let Some(cid) = cred_id {
                input_ref["credential_id"] = json!(cid.0);
            }
            let job = queue
                .enqueue(EnqueueJobRequest {
                    batch_id: None,
                    tenant_user_id: deleted_snap.tenant_user_id.or(Some(principal.user_id)),
                    actor_user_id: Some(principal.user_id),
                    cloud_account_id: Some(deleted_snap.cloud_account_id),
                    instance_id: None,
                    target_resource_generation: None,
                    policy_version: None,
                    action_type: "delete_snapshot".to_string(),
                    trigger_source: TriggerSource::Api,
                    dedupe_key: None,
                    priority_lane: JobPriorityLane::Interactive,
                    priority: 100,
                    max_attempts: 4,
                    deadline_at: None,
                    input_ref,
                    request_id: Some(req_id_str),
                })
                .await?;
            let job_id_str = job.id.0.to_string();
            Ok((
                StatusCode::ACCEPTED.as_u16(),
                AsyncAcceptedDto {
                    job_id: Some(job_id_str.clone()),
                    batch_id: None,
                    status: JobState::Queued,
                    status_url: format!("/api/v1/jobs/{job_id_str}"),
                    message: Some("snapshot deletion enqueued".to_string()),
                    snapshot_id: Some(deleted_snap.id.0.to_string()),
                },
            ))
        })
        .await
        .map_err(|e| ApiError::new(e, request_id.clone()))?;

    Ok(sync_outcome_to_response(outcome, &request_id))
}

async fn restore_snapshot(
    auth: AuthContext,
    ExtractedRequestId(request_id): ExtractedRequestId,
    OptionalIdempotencyKey(idem_key): OptionalIdempotencyKey,
    Path(raw_id): Path<String>,
    Extension(c12): Extension<C12CommandDeps>,
    Json(body): Json<RestoreSnapshotRequest>,
) -> Result<Response, ApiError> {
    auth.require_can_mutate()
        .map_err(|e| ApiError::new(e, request_id.clone()))?;

    let snap_id = SnapshotId(parse_uuid(&raw_id, "id", &request_id)?);
    let name_prefix = validate_snapshot_name(&body.name_prefix)
        .map_err(|e| ApiError::new(e, request_id.clone()))?;
    if body.bundle_id.trim().is_empty() {
        return Err(ApiError::new(
            CoreError::new(ErrorCode::ValidationError, "bundle_id must not be empty")
                .with_detail("bundle_id", "required"),
            request_id,
        ));
    }

    let repo = repo_from_bus(&c12.bus);
    let snap = repo
        .find_snapshot_by_id(&auth.principal, snap_id)
        .await
        .map_err(|e| ApiError::new(e, request_id.clone()))?
        .ok_or_else(|| {
            ApiError::new(
                CoreError::new(ErrorCode::NotFound, "snapshot not found"),
                request_id.clone(),
            )
        })?;

    // Strict same-owner only (even super_admin cannot restore another user's snapshot across owners).
    let snap_owner = snap.tenant_user_id.ok_or_else(|| {
        ApiError::new(
            CoreError::new(
                ErrorCode::Forbidden,
                "unassigned snapshot cannot be restored without claiming ownership",
            ),
            request_id.clone(),
        )
    })?;
    if snap_owner != auth.principal.user_id {
        return Err(ApiError::new(
            CoreError::new(
                ErrorCode::Forbidden,
                "cross-user snapshot restore is forbidden",
            ),
            request_id,
        ));
    }

    if snap.state != "available" {
        return Err(ApiError::new(
            CoreError::new(
                ErrorCode::ResourceConflict,
                format!(
                    "snapshot must be 'available' to restore (current: '{}')",
                    snap.state
                ),
            ),
            request_id,
        ));
    }

    let source_inst = match snap.source_instance_id {
        Some(inst_id) => repo
            .load_instance_by_id_system(inst_id)
            .await
            .map_err(|e| ApiError::new(e, request_id.clone()))?,
        None => None,
    };

    let blueprint_id = source_inst
        .as_ref()
        .map(|i| i.blueprint_id.clone())
        .unwrap_or_else(|| "ubuntu_24_04".to_string());
    let availability_zone = body
        .availability_zone
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string)
        .or_else(|| {
            source_inst
                .as_ref()
                .map(|i| i.availability_zone.clone())
                .filter(|az| !az.is_empty())
        })
        .unwrap_or_else(|| format!("{}a", snap.region));

    let key_pair_name = match body
        .ssh_key_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(raw_key_id) => {
            let ssh_id = SshKeyId(parse_uuid(raw_key_id, "ssh_key_id", &request_id)?);
            let (_, key_name, key_region) = repo
                .load_ssh_key_for_restore(&auth.principal, ssh_id)
                .await
                .map_err(|e| ApiError::new(e, request_id.clone()))?
                .ok_or_else(|| {
                    ApiError::new(
                        CoreError::new(ErrorCode::NotFound, "ssh_key not found"),
                        request_id.clone(),
                    )
                })?;
            if key_region != snap.region {
                return Err(ApiError::new(
                    CoreError::new(
                        ErrorCode::ValidationError,
                        "ssh_key region does not match snapshot region",
                    ),
                    request_id,
                ));
            }
            Some(key_name)
        }
        None => None,
    };

    let cred_id = repo
        .resolve_default_credential_id(snap.cloud_account_id)
        .await
        .map_err(|e| ApiError::new(e, request_id.clone()))?;

    let suffix = match idem_key {
        Some(ref key) => {
            let dig = canonical_request_digest(
                "restore_cloud_name",
                Some(&snap.id.0.to_string()),
                &json!({ "idempotency_key": key.0.trim() }),
            )
            .map_err(|e| ApiError::new(e, request_id.clone()))?;
            let hex_part = dig.rsplit(':').next().unwrap_or(&dig);
            let short: String = hex_part
                .chars()
                .filter(|c| c.is_ascii_hexdigit())
                .take(8)
                .collect();
            if short.len() == 8 {
                short
            } else {
                Uuid::new_v4().simple().to_string()[..8].to_string()
            }
        }
        None => Uuid::new_v4().simple().to_string()[..8].to_string(),
    };

    let d01_repo = D01Repo::new(c12.bus.app_pool().clone());
    let bundle_meta = d01_repo
        .lookup_bundle_catalog_for_restore(&auth.principal, &snap.region, body.bundle_id.trim())
        .await
        .ok()
        .flatten();

    let mut payload = json!({
        "cloud_account_id": snap.cloud_account_id.0,
        "region": snap.region,
        "bundle_id": body.bundle_id.trim(),
        "blueprint_id": blueprint_id,
        "snapshot_id": snap.id.0,
        "snapshot_name": snap.cloud_name,
        "name_prefix": name_prefix,
        "display_alias": name_prefix,
        "cloud_name": format!("{name_prefix}-{suffix}"),
        "availability_zone": availability_zone,
        "ip_address_type": body.ip_address_type,
        "owner_user_id": snap_owner.0,
    });
    if let Some((eq_key, price_opt)) = bundle_meta {
        if let Some(eq) = eq_key {
            payload["equivalence_group_key"] = json!(eq);
        }
        if let Some(price) = price_opt {
            payload["unit_monthly_price_minor"] = json!(price.amount_minor);
            payload["unit_monthly_price_scale"] = json!(price.scale);
            payload["unit_monthly_price_currency"] = json!(price.currency.as_str());
        }
    }
    if let Some(kp) = key_pair_name {
        payload["key_pair_name"] = json!(kp);
    }
    if let Some(cid) = cred_id {
        payload["credential_id"] = json!(cid.0);
    }

    let envelope = CommandEnvelope {
        principal: auth.principal.clone(),
        request_id: request_id.clone(),
        idempotency_key: idem_key,
        confirmation_token: None,
        action: "restore_snapshot".to_string(),
        target_resources: vec![ResourceGenerationRef {
            resource_type: ResourceKind::Backup,
            resource_id: snap.id.0.to_string(),
            generation: 1,
        }],
        payload,
    };

    let outcome = c12
        .bus
        .dispatch(envelope)
        .await
        .map_err(|e| ApiError::new(e, request_id.clone()))?;

    let job_id_str = outcome.job_id.map(|j| j.0.to_string());
    let status_url = job_id_str
        .as_deref()
        .map(|id| format!("/api/v1/jobs/{id}"))
        .unwrap_or_else(|| "/api/v1/instances".to_string());

    let dto = AsyncAcceptedDto {
        job_id: job_id_str,
        batch_id: outcome.batch_id.map(|b| b.0.to_string()),
        status: JobState::Queued,
        status_url,
        message: Some("snapshot restore enqueued".to_string()),
        snapshot_id: Some(snap.id.0.to_string()),
    };

    Ok(async_accepted_response(
        StatusCode::ACCEPTED,
        &dto,
        outcome.replayed,
        &request_id,
    ))
}

async fn list_snapshot_policies(
    auth: AuthContext,
    pagination: PaginationParams,
    Extension(c12): Extension<C12CommandDeps>,
) -> Result<Response, ApiError> {
    require_read_access(&auth)?;
    let repo = repo_from_bus(&c12.bus);
    let page_req = pagination.to_page_request();
    let (items, meta) = repo
        .list_policies(&auth.principal, &page_req)
        .await
        .map_err(|e| ApiError::new(e, auth.request_id.clone()))?;

    let dtos: Vec<SnapshotPolicyDto> = items.into_iter().map(SnapshotPolicyDto::from).collect();
    let body = PaginatedListResponse {
        items: dtos,
        pagination: meta,
    };
    Ok(json_with_request_id(
        StatusCode::OK,
        &body,
        &auth.request_id,
    ))
}

async fn create_snapshot_policy(
    auth: AuthContext,
    ExtractedRequestId(request_id): ExtractedRequestId,
    OptionalIdempotencyKey(idem_key): OptionalIdempotencyKey,
    Extension(c12): Extension<C12CommandDeps>,
    Json(body): Json<CreateSnapshotPolicyRequest>,
) -> Result<Response, ApiError> {
    auth.require_can_mutate()
        .map_err(|e| ApiError::new(e, request_id.clone()))?;

    let instance_id = InstanceId(parse_uuid(&body.instance_id, "instance_id", &request_id)?);
    let (cron, tz) = validate_snapshot_policy_params(
        &body.cron_expr,
        &body.timezone,
        body.retain_count,
        body.retain_days,
    )
    .map_err(|e| ApiError::new(e, request_id.clone()))?;

    let now = c12.bus.clock().now_utc();
    let next_run_at = if body.enabled {
        Some(
            compute_next_policy_run_at(cron.as_str(), tz.name(), now)
                .map_err(|e| ApiError::new(e, request_id.clone()))?,
        )
    } else {
        None
    };

    let req_digest = compute_req_digest(
        "create_snapshot_policy",
        &instance_id.0.to_string(),
        &json!({
            "instance_id": instance_id.0,
            "cron_expr": cron.as_str(),
            "timezone": tz.name(),
            "retain_count": body.retain_count,
            "retain_days": body.retain_days,
            "enabled": body.enabled,
        }),
        &request_id,
    )?;

    let repo = repo_from_bus(&c12.bus);
    let inst = repo
        .load_instance_for_snapshot(&auth.principal, instance_id)
        .await
        .map_err(|e| ApiError::new(e, request_id.clone()))?
        .ok_or_else(|| {
            ApiError::new(
                CoreError::new(ErrorCode::NotFound, "instance not found"),
                request_id.clone(),
            )
        })?;

    let spec = SyncCommandSpec {
        principal: auth.principal.clone(),
        request_id: request_id.clone(),
        idempotency_key: idem_key,
        action: "create_snapshot_policy".to_string(),
        request_digest: req_digest,
        cloud_account_id: Some(inst.cloud_account_id),
        beneficiary_user_id: inst.tenant_user_id,
        region: Some(inst.region),
        source_ip: auth.source_ip,
        bypass_maintenance_gate: false,
        allow_readonly_self_service: false,
        accepted_api_scopes: vec!["snapshots:write", "instances:write", "*"],
        audit_action: Some("snapshot_policy.create".to_string()),
    };

    let principal = auth.principal.clone();
    let cron_expr = cron.as_str().to_string();
    let timezone = tz.name().to_string();
    let retain_count = body.retain_count;
    let retain_days = body.retain_days;
    let enabled = body.enabled;

    let outcome = c12
        .bus
        .execute_sync_command(spec, move || async move {
            let created = repo
                .create_policy(
                    &principal,
                    cp_db::repos::d06::CreateSnapshotPolicyInput {
                        instance_id,
                        cron_expr,
                        timezone,
                        retain_count,
                        retain_days,
                        enabled,
                        next_run_at,
                    },
                )
                .await?;
            Ok((
                StatusCode::CREATED.as_u16(),
                SnapshotPolicyDto::from(created),
            ))
        })
        .await
        .map_err(|e| ApiError::new(e, request_id.clone()))?;

    Ok(sync_outcome_to_response(outcome, &request_id))
}

async fn update_snapshot_policy(
    auth: AuthContext,
    ExtractedRequestId(request_id): ExtractedRequestId,
    OptionalIdempotencyKey(idem_key): OptionalIdempotencyKey,
    Path(raw_id): Path<String>,
    Extension(c12): Extension<C12CommandDeps>,
    Json(body): Json<UpdateSnapshotPolicyRequest>,
) -> Result<Response, ApiError> {
    auth.require_can_mutate()
        .map_err(|e| ApiError::new(e, request_id.clone()))?;

    let policy_id = SnapshotPolicyId(parse_uuid(&raw_id, "id", &request_id)?);
    let repo = repo_from_bus(&c12.bus);

    let existing = repo
        .find_policy_by_id(&auth.principal, policy_id)
        .await
        .map_err(|e| ApiError::new(e, request_id.clone()))?
        .ok_or_else(|| {
            ApiError::new(
                CoreError::new(ErrorCode::NotFound, "snapshot policy not found"),
                request_id.clone(),
            )
        })?;

    if let Some(ref inst_str) = body.instance_id {
        let req_inst_id = InstanceId(parse_uuid(inst_str, "instance_id", &request_id)?);
        if req_inst_id != existing.instance_id {
            return Err(ApiError::new(
                CoreError::new(
                    ErrorCode::ValidationError,
                    "cannot reassign snapshot policy to a different instance_id",
                ),
                request_id,
            ));
        }
    }

    let cron_expr = body.cron_expr.unwrap_or_else(|| existing.cron_expr.clone());
    let timezone = body.timezone.unwrap_or_else(|| existing.timezone.clone());
    let retain_count = body.retain_count.unwrap_or(existing.retain_count);
    let retain_days = body.retain_days.unwrap_or(existing.retain_days);
    let enabled = body.enabled.unwrap_or(existing.enabled);

    let (cron, tz) =
        validate_snapshot_policy_params(&cron_expr, &timezone, retain_count, retain_days)
            .map_err(|e| ApiError::new(e, request_id.clone()))?;

    let now = c12.bus.clock().now_utc();
    let next_run_at = if enabled {
        Some(
            compute_next_policy_run_at(cron.as_str(), tz.name(), now)
                .map_err(|e| ApiError::new(e, request_id.clone()))?,
        )
    } else {
        None
    };

    let req_digest = compute_req_digest(
        "update_snapshot_policy",
        &policy_id.0.to_string(),
        &json!({
            "cron_expr": cron.as_str(),
            "timezone": tz.name(),
            "retain_count": retain_count,
            "retain_days": retain_days,
            "enabled": enabled,
        }),
        &request_id,
    )?;

    let spec = SyncCommandSpec {
        principal: auth.principal.clone(),
        request_id: request_id.clone(),
        idempotency_key: idem_key,
        action: "update_snapshot_policy".to_string(),
        request_digest: req_digest,
        cloud_account_id: Some(existing.cloud_account_id),
        beneficiary_user_id: Some(existing.tenant_user_id),
        region: None,
        source_ip: auth.source_ip,
        bypass_maintenance_gate: false,
        allow_readonly_self_service: false,
        accepted_api_scopes: vec!["snapshots:write", "instances:write", "*"],
        audit_action: Some("snapshot_policy.update".to_string()),
    };

    let principal = auth.principal.clone();
    let cron_str = cron.as_str().to_string();
    let tz_str = tz.name().to_string();

    let outcome = c12
        .bus
        .execute_sync_command(spec, move || async move {
            let updated = repo
                .update_policy(
                    &principal,
                    policy_id,
                    UpdateSnapshotPolicyInput {
                        cron_expr: Some(cron_str),
                        timezone: Some(tz_str),
                        retain_count: Some(retain_count),
                        retain_days: Some(retain_days),
                        enabled: Some(enabled),
                        next_run_at: Some(next_run_at),
                    },
                )
                .await?
                .ok_or_else(|| CoreError::new(ErrorCode::NotFound, "snapshot policy not found"))?;
            Ok((StatusCode::OK.as_u16(), SnapshotPolicyDto::from(updated)))
        })
        .await
        .map_err(|e| ApiError::new(e, request_id.clone()))?;

    Ok(sync_outcome_to_response(outcome, &request_id))
}

async fn delete_snapshot_policy(
    auth: AuthContext,
    ExtractedRequestId(request_id): ExtractedRequestId,
    OptionalIdempotencyKey(idem_key): OptionalIdempotencyKey,
    Path(raw_id): Path<String>,
    Extension(c12): Extension<C12CommandDeps>,
) -> Result<Response, ApiError> {
    auth.require_can_mutate()
        .map_err(|e| ApiError::new(e, request_id.clone()))?;

    let policy_id = SnapshotPolicyId(parse_uuid(&raw_id, "id", &request_id)?);
    let repo = repo_from_bus(&c12.bus);

    let existing = repo
        .find_policy_by_id(&auth.principal, policy_id)
        .await
        .map_err(|e| ApiError::new(e, request_id.clone()))?;

    let req_digest = compute_req_digest(
        "delete_snapshot_policy",
        &policy_id.0.to_string(),
        &json!({ "policy_id": policy_id.0 }),
        &request_id,
    )?;

    let spec = SyncCommandSpec {
        principal: auth.principal.clone(),
        request_id: request_id.clone(),
        idempotency_key: idem_key,
        action: "delete_snapshot_policy".to_string(),
        request_digest: req_digest,
        cloud_account_id: existing.as_ref().map(|p| p.cloud_account_id),
        beneficiary_user_id: existing.as_ref().map(|p| p.tenant_user_id),
        region: None,
        source_ip: auth.source_ip,
        bypass_maintenance_gate: false,
        allow_readonly_self_service: false,
        accepted_api_scopes: vec!["snapshots:write", "instances:write", "*"],
        audit_action: Some("snapshot_policy.delete".to_string()),
    };

    let principal = auth.principal.clone();
    let outcome = c12
        .bus
        .execute_sync_command(spec, move || async move {
            let deleted = repo.delete_policy(&principal, policy_id).await?;
            if !deleted {
                return Err(CoreError::new(
                    ErrorCode::NotFound,
                    "snapshot policy not found",
                ));
            }
            Ok((StatusCode::OK.as_u16(), json!({ "deleted": true })))
        })
        .await
        .map_err(|e| ApiError::new(e, request_id.clone()))?;

    Ok(sync_outcome_to_response(outcome, &request_id))
}

async fn list_disks(
    auth: AuthContext,
    pagination: PaginationParams,
    Extension(c12): Extension<C12CommandDeps>,
) -> Result<Response, ApiError> {
    require_read_access(&auth)?;
    let repo = repo_from_bus(&c12.bus);
    let page_req = pagination.to_page_request();
    let (items, meta) = repo
        .list_disks(&auth.principal, &page_req)
        .await
        .map_err(|e| ApiError::new(e, auth.request_id.clone()))?;
    let dtos: Vec<DiskItemDto> = items.into_iter().map(DiskItemDto::from).collect();
    let body = PaginatedListResponse {
        items: dtos,
        pagination: meta,
    };
    Ok(json_with_request_id(
        StatusCode::OK,
        &body,
        &auth.request_id,
    ))
}

async fn attach_disk(
    auth: AuthContext,
    ExtractedRequestId(request_id): ExtractedRequestId,
    OptionalIdempotencyKey(idem_key): OptionalIdempotencyKey,
    Path(raw_id): Path<String>,
    Extension(c12): Extension<C12CommandDeps>,
    Json(body): Json<AttachDiskRequest>,
) -> Result<Response, ApiError> {
    auth.require_can_mutate()
        .map_err(|e| ApiError::new(e, request_id.clone()))?;

    let disk_id = DiskId(parse_uuid(&raw_id, "id", &request_id)?);
    let target_instance_id = InstanceId(parse_uuid(
        &body.target_instance_id,
        "target_instance_id",
        &request_id,
    )?);

    let repo = repo_from_bus(&c12.bus);
    let disk = repo
        .find_disk_by_id(&auth.principal, disk_id)
        .await
        .map_err(|e| ApiError::new(e, request_id.clone()))?
        .ok_or_else(|| {
            ApiError::new(
                CoreError::new(ErrorCode::NotFound, "disk not found"),
                request_id.clone(),
            )
        })?;

    let req_digest = compute_req_digest(
        "attach_disk",
        &disk_id.0.to_string(),
        &json!({ "target_instance_id": target_instance_id.0 }),
        &request_id,
    )?;

    let spec = SyncCommandSpec {
        principal: auth.principal.clone(),
        request_id: request_id.clone(),
        idempotency_key: idem_key,
        action: "attach_disk".to_string(),
        request_digest: req_digest,
        cloud_account_id: Some(disk.cloud_account_id),
        beneficiary_user_id: disk.tenant_user_id,
        region: Some(disk.region),
        source_ip: auth.source_ip,
        bypass_maintenance_gate: false,
        allow_readonly_self_service: false,
        accepted_api_scopes: vec!["snapshots:write", "instances:write", "*"],
        audit_action: Some("disk.attach".to_string()),
    };

    let principal = auth.principal.clone();
    let outcome = c12
        .bus
        .execute_sync_command(spec, move || async move {
            let updated = repo
                .attach_disk(&principal, disk_id, target_instance_id)
                .await?;
            Ok((
                StatusCode::ACCEPTED.as_u16(),
                AsyncAcceptedDto {
                    job_id: None,
                    batch_id: None,
                    status: JobState::Succeeded,
                    status_url: format!("/api/v1/disks/{}", updated.id.0),
                    message: Some("disk attached".to_string()),
                    snapshot_id: None,
                },
            ))
        })
        .await
        .map_err(|e| ApiError::new(e, request_id.clone()))?;

    Ok(sync_outcome_to_response(outcome, &request_id))
}

async fn detach_disk(
    auth: AuthContext,
    ExtractedRequestId(request_id): ExtractedRequestId,
    OptionalIdempotencyKey(idem_key): OptionalIdempotencyKey,
    Path(raw_id): Path<String>,
    Extension(c12): Extension<C12CommandDeps>,
) -> Result<Response, ApiError> {
    auth.require_can_mutate()
        .map_err(|e| ApiError::new(e, request_id.clone()))?;

    let disk_id = DiskId(parse_uuid(&raw_id, "id", &request_id)?);
    let repo = repo_from_bus(&c12.bus);
    let disk = repo
        .find_disk_by_id(&auth.principal, disk_id)
        .await
        .map_err(|e| ApiError::new(e, request_id.clone()))?
        .ok_or_else(|| {
            ApiError::new(
                CoreError::new(ErrorCode::NotFound, "disk not found"),
                request_id.clone(),
            )
        })?;

    let req_digest = compute_req_digest(
        "detach_disk",
        &disk_id.0.to_string(),
        &json!({ "disk_id": disk_id.0 }),
        &request_id,
    )?;

    let spec = SyncCommandSpec {
        principal: auth.principal.clone(),
        request_id: request_id.clone(),
        idempotency_key: idem_key,
        action: "detach_disk".to_string(),
        request_digest: req_digest,
        cloud_account_id: Some(disk.cloud_account_id),
        beneficiary_user_id: disk.tenant_user_id,
        region: Some(disk.region),
        source_ip: auth.source_ip,
        bypass_maintenance_gate: false,
        allow_readonly_self_service: false,
        accepted_api_scopes: vec!["snapshots:write", "instances:write", "*"],
        audit_action: Some("disk.detach".to_string()),
    };

    let principal = auth.principal.clone();
    let outcome = c12
        .bus
        .execute_sync_command(spec, move || async move {
            let updated = repo.detach_disk(&principal, disk_id).await?;
            Ok((
                StatusCode::ACCEPTED.as_u16(),
                AsyncAcceptedDto {
                    job_id: None,
                    batch_id: None,
                    status: JobState::Succeeded,
                    status_url: format!("/api/v1/disks/{}", updated.id.0),
                    message: Some("disk detached".to_string()),
                    snapshot_id: None,
                },
            ))
        })
        .await
        .map_err(|e| ApiError::new(e, request_id.clone()))?;

    Ok(sync_outcome_to_response(outcome, &request_id))
}

async fn delete_disk(
    auth: AuthContext,
    ExtractedRequestId(request_id): ExtractedRequestId,
    OptionalIdempotencyKey(idem_key): OptionalIdempotencyKey,
    OptionalConfirmationToken(confirm_token): OptionalConfirmationToken,
    Path(raw_id): Path<String>,
    Extension(c12): Extension<C12CommandDeps>,
    maybe_c02: Option<Extension<C02HttpDeps>>,
) -> Result<Response, ApiError> {
    auth.require_can_mutate()
        .map_err(|e| ApiError::new(e, request_id.clone()))?;

    let disk_id = DiskId(parse_uuid(&raw_id, "id", &request_id)?);
    let repo = repo_from_bus(&c12.bus);
    let disk = repo
        .find_disk_by_id(&auth.principal, disk_id)
        .await
        .map_err(|e| ApiError::new(e, request_id.clone()))?;

    let target_scope_str = compute_target_scope_digest(&[ResourceGenerationRef {
        resource_type: ResourceKind::Backup,
        resource_id: disk_id.0.to_string(),
        generation: 1,
    }])
    .map_err(|e| ApiError::new(e, request_id.clone()))?;
    let target_digest =
        digest_str_to_bytes(&target_scope_str).map_err(|e| ApiError::new(e, request_id.clone()))?;
    let params_digest = compute_req_digest(
        "delete_disk",
        &disk_id.0.to_string(),
        &json!({ "disk_id": disk_id.0 }),
        &request_id,
    )?;

    let now = c12.bus.clock().now_utc();
    let spec = SyncCommandSpec {
        principal: auth.principal.clone(),
        request_id: request_id.clone(),
        idempotency_key: idem_key,
        action: "delete_disk".to_string(),
        request_digest: params_digest.clone(),
        cloud_account_id: disk.as_ref().map(|d| d.cloud_account_id),
        beneficiary_user_id: disk.as_ref().and_then(|d| d.tenant_user_id),
        region: disk.as_ref().map(|d| d.region.clone()),
        source_ip: auth.source_ip,
        bypass_maintenance_gate: false,
        allow_readonly_self_service: false,
        accepted_api_scopes: vec!["snapshots:write", "instances:write", "*"],
        audit_action: Some("disk.delete".to_string()),
    };

    let principal = auth.principal.clone();
    let app_pool = c12.bus.app_pool().clone();
    let sys_pool = c12.bus.system_pool().clone();
    let outcome = c12
        .bus
        .execute_sync_command(spec, move || async move {
            let _existing_disk = repo
                .find_disk_by_id(&principal, disk_id)
                .await?
                .ok_or_else(|| CoreError::new(ErrorCode::NotFound, "disk not found"))?;
            let raw_token = confirm_token.ok_or_else(|| {
                CoreError::new(
                    ErrorCode::ConfirmationRequired,
                    "X-Confirmation-Token header is required to delete disk",
                )
            })?;
            if let Some(Extension(c02)) = maybe_c02 {
                c02.confirmations
                    .verify_and_consume(
                        &principal,
                        &raw_token,
                        "delete_disk",
                        &target_digest,
                        &params_digest,
                    )
                    .await?;
            } else {
                let c02_repo = C02Repo::new(app_pool).with_system_pool(sys_pool);
                let authz = C02AuthzService::new(c02_repo, RevocationBroadcaster::default());
                let verifier = DbConfirmationVerifier::new(authz);
                verifier
                    .verify_and_consume(
                        &principal,
                        &raw_token,
                        "delete_disk",
                        &target_digest,
                        &params_digest,
                    )
                    .await?;
            }

            let deleted = repo.delete_disk(&principal, disk_id, now).await?;
            Ok((
                StatusCode::ACCEPTED.as_u16(),
                AsyncAcceptedDto {
                    job_id: None,
                    batch_id: None,
                    status: JobState::Succeeded,
                    status_url: format!("/api/v1/disks/{}", deleted.id.0),
                    message: Some("disk deleted".to_string()),
                    snapshot_id: None,
                },
            ))
        })
        .await
        .map_err(|e| ApiError::new(e, request_id.clone()))?;

    Ok(sync_outcome_to_response(outcome, &request_id))
}

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/snapshots", get(list_snapshots).post(create_snapshot))
        .route("/snapshots/{id}", get(get_snapshot).delete(delete_snapshot))
        .route("/snapshots/{id}/restore", post(restore_snapshot))
        .route(
            "/snapshot-policies",
            get(list_snapshot_policies).post(create_snapshot_policy),
        )
        .route(
            "/snapshot-policies/{id}",
            patch(update_snapshot_policy).delete(delete_snapshot_policy),
        )
}

/// Standalone attached-disk HTTP router for isolated D06 tests (production `/api/v1/disks*`
/// routes are mounted by `d05::router()`).
pub fn standalone_disk_router() -> Router<AppState> {
    Router::new()
        .route("/disks", get(list_disks))
        .route("/disks/{id}/attach", post(attach_disk))
        .route("/disks/{id}/detach", post(detach_disk))
        .route("/disks/{id}", delete(delete_disk))
}
