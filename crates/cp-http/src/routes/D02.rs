//! Task D02: Compute instances HTTP routes (`VM-02`, `VM-03`).
//!
//! Routes mounted under `/api/v1`:
//! - `GET    /instances`
//! - `GET    /instances/{id}`
//! - `PATCH  /instances/{id}`
//! - `DELETE /instances/{id}` (`mode=unmonitor` vs `mode=destroy` distinction)
//! - `POST   /instances/{id}/actions`
//! - `POST   /instances/{id}/start`
//! - `POST   /instances/{id}/stop`
//! - `POST   /instances/{id}/reboot`
//! - `POST   /instances/{id}/sync`
//! - `POST   /instances/batch/preview`
//! - `POST   /instances/batch/start`
//! - `POST   /instances/batch/stop`
//! - `POST   /instances/batch/reboot`

use crate::common::{
    canonical_request_digest, compute_target_scope_digest, digest_str_to_bytes,
    require_recent_reauth, set_request_id_header, ApiError, AppState, AuthContext,
    ExtractedRequestId, OptionalConfirmationToken, OptionalIdempotencyKey, PaginatedResponse,
    PaginationParams, X_IDEMPOTENCY_REPLAYED_HEADER,
};
use crate::routes::c12::sync_outcome_to_response;
use axum::{
    extract::{Extension, Path, Query},
    http::{HeaderValue, StatusCode},
    response::{IntoResponse, Response},
    routing::{get, post},
    Json, Router,
};
use chrono::{DateTime, Utc};
use cp_core::vectors::canonical_params_digest;
use cp_core::{
    AccountId, AuthIdentityType, Clock, CoreError, ErrorCode, ErrorDetail, InstanceActiveLockType,
    InstanceId, InstancePlatform, IpAddressType, JobPriorityLane, JobState, LightsailClient,
    RequestId, ResourceGenerationRef, ResourceKind, UserId,
};
use cp_db::db::DbPools;
use cp_db::repos::c02::C02Repo;
use cp_db::repos::c06::{evaluate_target_eligibility, C06Repo};
use cp_db::repos::d02::{
    power_state_from_str, power_state_to_str, D02Repo, InstanceDetailRecord, InstanceListFilter,
    InstanceSortField, InstanceSummaryRecord, UnmonitorResult, UpdateInstanceMetadataInput,
};
use cp_domain::authz::{C02AuthzService, RevocationBroadcaster};
use cp_domain::compute::actions::ComputeActionsService;
use cp_jobs::commands::{BatchActionCommand, InstanceActionCommand, PgCommandBus, SyncCommandSpec};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::Arc;
use uuid::Uuid;

/// Shared D02 HTTP service dependency wired via `axum::Extension<Arc<D02HttpService>>`.
#[derive(Clone)]
pub struct D02HttpService {
    pub repo: D02Repo,
    pub c06_repo: C06Repo,
    pub actions: ComputeActionsService,
    pub bus: Arc<PgCommandBus>,
    pub c02_authz: C02AuthzService,
}

impl std::fmt::Debug for D02HttpService {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("D02HttpService")
            .field("actions", &self.actions)
            .finish()
    }
}

impl D02HttpService {
    #[must_use]
    pub fn from_pools(
        pools: &DbPools,
        lightsail: Arc<dyn LightsailClient>,
        clock: Arc<dyn Clock>,
    ) -> Self {
        let repo = D02Repo::from_pools(pools);
        let c02_repo = C02Repo::new(pools.app.clone()).with_system_pool(pools.system.clone());
        let c06_repo = C06Repo::with_pools(pools.app.clone(), pools.system.clone());
        let c02_authz = C02AuthzService::new(c02_repo.clone(), RevocationBroadcaster::default());
        let actions = ComputeActionsService::new(repo.clone(), c02_repo, lightsail, clock);
        let bus = Arc::new(PgCommandBus::from_pools(pools));
        Self {
            repo,
            c06_repo,
            actions,
            bus,
            c02_authz,
        }
    }

    #[must_use]
    pub fn with_bus(mut self, bus: Arc<PgCommandBus>) -> Self {
        self.bus = bus;
        self
    }

    #[must_use]
    pub fn with_actions(mut self, actions: ComputeActionsService) -> Self {
        self.actions = actions;
        self
    }
}

fn require_svc(
    ext: Option<Extension<Arc<D02HttpService>>>,
    request_id: &RequestId,
) -> Result<Arc<D02HttpService>, ApiError> {
    ext.map(|Extension(s)| s).ok_or_else(|| {
        ApiError::new(
            CoreError::new(ErrorCode::InternalError, "D02 service is not initialized"),
            request_id.clone(),
        )
    })
}

fn require_api_scope(
    auth: &AuthContext,
    accepted: &[&str],
    request_id: &RequestId,
) -> Result<(), ApiError> {
    if auth.principal.identity_type != AuthIdentityType::ApiToken {
        return Ok(());
    }
    if accepted.iter().any(|s| auth.principal.has_scope(s)) {
        Ok(())
    } else {
        Err(ApiError::new(
            CoreError::new(
                ErrorCode::Forbidden,
                format!(
                    "Missing required API token scope (accepted: {})",
                    accepted.join(", ")
                ),
            ),
            request_id.clone(),
        ))
    }
}

fn parse_uuid(raw: &str, field: &str, request_id: &RequestId) -> Result<Uuid, ApiError> {
    Uuid::parse_str(raw.trim()).map_err(|_| {
        ApiError::validation(
            request_id.clone(),
            format!("invalid {field} UUID"),
            vec![ErrorDetail {
                field: field.to_string(),
                reason: "must be a valid UUID".to_string(),
                code: Some("INVALID_UUID".to_string()),
            }],
        )
    })
}

fn platform_str(p: InstancePlatform) -> &'static str {
    match p {
        InstancePlatform::Linux => "linux",
        InstancePlatform::Windows => "windows",
    }
}

fn ip_type_str(t: IpAddressType) -> &'static str {
    match t {
        IpAddressType::Dualstack => "dualstack",
        IpAddressType::Ipv4 => "ipv4",
        IpAddressType::Ipv6 => "ipv6",
    }
}

fn active_lock_type_str(l: InstanceActiveLockType) -> &'static str {
    match l {
        InstanceActiveLockType::Breaker => "breaker",
        InstanceActiveLockType::Maintenance => "maintenance",
        InstanceActiveLockType::ManualStop => "manual_stop",
        InstanceActiveLockType::Protection => "protection",
        InstanceActiveLockType::DeletionCountdown => "deletion_countdown",
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct InstanceSummaryDto {
    pub id: String,
    pub generation: i64,
    pub account_id: String,
    pub account_alias: String,
    pub owner_user_id: String,
    pub owner_username: Option<String>,
    pub region: String,
    pub availability_zone: String,
    pub cloud_name: String,
    pub cloud_arn: String,
    pub alias: String,
    pub platform: String,
    pub blueprint_id: String,
    pub bundle_id: String,
    pub state: String,
    pub public_ipv4: Option<String>,
    pub private_ipv4: Option<String>,
    pub ipv6_addresses: Vec<String>,
    pub ip_address_type: String,
    pub is_static_ip: bool,
    pub protection_locked: bool,
    pub auto_destroy_authorized: bool,
    pub active_lock_types: Vec<String>,
    pub monitored: bool,
    pub traffic_used_bytes: Option<i64>,
    pub traffic_quota_bytes: Option<i64>,
    pub expires_at: Option<DateTime<Utc>>,
    pub tags: BTreeMap<String, String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub notes: Option<String>,
    pub last_synced_at: Option<DateTime<Utc>>,
}

impl From<InstanceSummaryRecord> for InstanceSummaryDto {
    fn from(r: InstanceSummaryRecord) -> Self {
        let e = r.entity;
        Self {
            id: e.id.0.to_string(),
            generation: e.resource_generation,
            account_id: e.cloud_account_id.0.to_string(),
            account_alias: r.account_alias,
            owner_user_id: e
                .tenant_user_id
                .map_or_else(String::new, |u| u.0.to_string()),
            owner_username: r.owner_username,
            region: e.region,
            availability_zone: e.availability_zone,
            cloud_name: e.cloud_name,
            cloud_arn: e.arn.unwrap_or_default(),
            alias: e.display_alias,
            platform: platform_str(e.platform).to_string(),
            blueprint_id: e.blueprint_id,
            bundle_id: e.bundle_id,
            state: power_state_to_str(e.power_state).to_string(),
            public_ipv4: e.public_ipv4.map(|ip| ip.to_string()),
            private_ipv4: e.private_ipv4.map(|ip| ip.to_string()),
            ipv6_addresses: e
                .ipv6_addresses
                .into_iter()
                .map(|ip| ip.to_string())
                .collect(),
            ip_address_type: ip_type_str(e.ip_address_type).to_string(),
            is_static_ip: e.is_static_ip,
            protection_locked: e.destroy_protected,
            auto_destroy_authorized: e.auto_destroy_authorized,
            active_lock_types: r
                .active_lock_types
                .into_iter()
                .map(|l| active_lock_type_str(l).to_string())
                .collect(),
            monitored: !e.monitoring_excluded,
            traffic_used_bytes: r.traffic_used_bytes,
            traffic_quota_bytes: r.traffic_quota_bytes,
            expires_at: r.expires_at,
            tags: e.tags,
            notes: r.notes,
            last_synced_at: e.last_synced_at.or(Some(r.updated_at)),
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct InstanceJobSummaryDto {
    pub id: String,
    pub batch_id: Option<String>,
    pub job_type: String,
    pub target_type: Option<String>,
    pub target_id: Option<String>,
    pub target_generation: Option<i64>,
    pub status: JobState,
    pub attempt_count: i32,
    pub max_attempts: i32,
    pub cloud_operation_id: Option<String>,
    pub error_code: Option<String>,
    pub error_message: Option<String>,
    pub next_retry_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
    pub finished_at: Option<DateTime<Utc>>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct InstanceDetailDto {
    #[serde(flatten)]
    pub summary: InstanceSummaryDto,
    pub cpu_count: i32,
    pub ram_size_gb: f64,
    pub disk_size_gb: i32,
    pub created_at_cloud: Option<DateTime<Utc>>,
    pub ssh_key_name: Option<String>,
    pub static_ip_id: Option<String>,
    pub dns_binding_ids: Vec<String>,
    pub recent_jobs: Vec<InstanceJobSummaryDto>,
}

impl From<InstanceDetailRecord> for InstanceDetailDto {
    fn from(d: InstanceDetailRecord) -> Self {
        let created_at_cloud = d.summary.entity.cloud_created_at;
        let summary = InstanceSummaryDto::from(d.summary);
        let recent_jobs = d
            .recent_jobs
            .into_iter()
            .map(|j| InstanceJobSummaryDto {
                id: j.id.0.to_string(),
                batch_id: j.batch_id.map(|b| b.0.to_string()),
                job_type: j.job_type,
                target_type: j.target_type,
                target_id: j.target_id,
                target_generation: j.target_generation,
                status: j.status,
                attempt_count: j.attempt_count,
                max_attempts: j.max_attempts,
                cloud_operation_id: j.cloud_operation_id,
                error_code: j.error_code,
                error_message: j.error_message,
                next_retry_at: j.next_retry_at,
                created_at: j.created_at,
                updated_at: j.updated_at,
                finished_at: j.finished_at,
            })
            .collect();
        Self {
            summary,
            cpu_count: d.cpu_count,
            ram_size_gb: d.ram_size_gb,
            disk_size_gb: d.disk_size_gb,
            created_at_cloud,
            ssh_key_name: d.ssh_key_name,
            static_ip_id: d.static_ip_id.map(|s| s.0.to_string()),
            dns_binding_ids: d
                .dns_binding_ids
                .into_iter()
                .map(|id| id.0.to_string())
                .collect(),
            recent_jobs,
        }
    }
}

#[derive(Clone, Debug, Default, Deserialize)]
pub struct ListInstancesQuery {
    pub account_id: Option<String>,
    pub region: Option<String>,
    pub state: Option<String>,
    pub ip: Option<String>,
    pub q: Option<String>,
    pub owner_user_id: Option<String>,
    pub monitored: Option<bool>,
    pub tag: Option<String>,
    pub expires_before: Option<DateTime<Utc>>,
    pub expires_after: Option<DateTime<Utc>>,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
pub struct PatchInstanceRequestDto {
    pub alias: Option<String>,
    pub tags: Option<BTreeMap<String, String>>,
    #[serde(default, deserialize_with = "deserialize_double_option_string")]
    pub notes: Option<Option<String>>,
    pub protection_locked: Option<bool>,
    pub auto_destroy_authorized: Option<bool>,
    pub expected_generation: Option<i64>,
}

fn deserialize_double_option_string<'de, D>(
    deserializer: D,
) -> Result<Option<Option<String>>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    Ok(Some(Option::<String>::deserialize(deserializer)?))
}

#[derive(Clone, Debug, Default, Deserialize)]
pub struct DeleteInstanceQuery {
    pub mode: Option<String>,
    pub expected_generation: Option<i64>,
    pub reason: Option<String>,
    pub snapshot_before_destroy: Option<bool>,
    pub cleanup_dns: Option<bool>,
    pub cleanup_static_ip: Option<bool>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct UnmonitorResponseDto {
    pub unmonitored: bool,
    pub aws_instance_retained: bool,
    pub instance: InstanceSummaryDto,
    pub cancelled_countdowns: u64,
    pub paused_schedules: u64,
    pub disabled_snapshot_policies: u64,
}

impl From<UnmonitorResult> for UnmonitorResponseDto {
    fn from(r: UnmonitorResult) -> Self {
        Self {
            unmonitored: true,
            aws_instance_retained: true,
            instance: InstanceSummaryDto::from(r.instance),
            cancelled_countdowns: r.cancelled_countdowns,
            paused_schedules: r.paused_schedules,
            disabled_snapshot_policies: r.disabled_snapshot_policies,
        }
    }
}

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
pub struct PowerActionBodyDto {
    pub expected_generation: Option<i64>,
    pub reason: Option<String>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct InstanceActionRequestDto {
    pub action: String,
    pub expected_generation: Option<i64>,
    pub snapshot_name: Option<String>,
    #[serde(default)]
    pub snapshot_before_destroy: bool,
    #[serde(default = "default_true")]
    pub cleanup_dns: bool,
    #[serde(default)]
    pub cleanup_static_ip: bool,
    #[serde(default)]
    pub cleanup_disk_ids: Vec<String>,
    pub policy_id: Option<String>,
    pub reason: Option<String>,
}

const fn default_true() -> bool {
    true
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct BatchPowerRequestDto {
    pub instance_ids: Vec<String>,
    #[serde(default)]
    pub sequential: bool,
    #[serde(default)]
    pub expected_generations: HashMap<String, i64>,
    pub reason: Option<String>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct BatchPowerPreviewRequestDto {
    pub action: String,
    pub instance_ids: Vec<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct BatchTargetPreviewDto {
    pub instance_id: String,
    pub alias: String,
    pub eligible: bool,
    pub ineligible_reason: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct BatchPreviewResponseDto {
    pub action: String,
    pub total_count: usize,
    pub eligible_count: usize,
    pub targets: Vec<BatchTargetPreviewDto>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AsyncAcceptedDto {
    pub job_id: Option<String>,
    pub batch_id: Option<String>,
    pub status: JobState,
    pub status_url: String,
    pub message: Option<String>,
}

/// `GET /api/v1/instances`
async fn list_instances(
    auth: AuthContext,
    ExtractedRequestId(request_id): ExtractedRequestId,
    pagination: PaginationParams,
    Query(q): Query<ListInstancesQuery>,
    svc_ext: Option<Extension<Arc<D02HttpService>>>,
) -> Result<Response, ApiError> {
    require_api_scope(
        &auth,
        &["instances:read", "instances:write", "*"],
        &request_id,
    )?;
    let svc = require_svc(svc_ext, &request_id)?;

    // Validate sort_by early against allowlist
    let sort_field = InstanceSortField::parse(pagination.sort_by.as_deref())
        .map_err(|e| ApiError::new(e, request_id.clone()))?;
    let _ = pagination
        .resolve_sort(
            &[
                "created_at",
                "alias",
                "state",
                "region",
                "traffic_used_bytes",
                "expires_at",
            ],
            "created_at",
            "id",
        )
        .map_err(|e| ApiError::new(e, request_id.clone()))?;
    let _ = sort_field;

    let account_id = q
        .account_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|raw| parse_uuid(raw, "account_id", &request_id).map(AccountId))
        .transpose()?;

    let owner_user_id = q
        .owner_user_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|raw| parse_uuid(raw, "owner_user_id", &request_id).map(UserId))
        .transpose()?;

    let power_state = q
        .state
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| {
            power_state_from_str(s).map_err(|_| {
                ApiError::validation(
                    request_id.clone(),
                    "invalid state query filter",
                    vec![ErrorDetail {
                        field: "state".to_string(),
                        reason: "unsupported instance power state".to_string(),
                        code: Some("INVALID_ENUM".to_string()),
                    }],
                )
            })
        })
        .transpose()?;

    let tags = if let Some(ref raw_tag) = q.tag {
        let trimmed = raw_tag.trim();
        if trimmed.is_empty() {
            None
        } else if let Some((k, v)) = trimmed.split_once(':') {
            let mut map = BTreeMap::new();
            map.insert(k.to_string(), v.to_string());
            Some(map)
        } else {
            return Err(ApiError::validation(
                request_id.clone(),
                "invalid tag filter; expected key:value",
                vec![ErrorDetail {
                    field: "tag".to_string(),
                    reason: "must be formatted as key:value".to_string(),
                    code: Some("INVALID_QUERY".to_string()),
                }],
            ));
        }
    } else {
        None
    };

    let filter = InstanceListFilter {
        account_id,
        region: q.region,
        power_state,
        ip: q.ip,
        q: q.q,
        owner_user_id,
        tags,
        expires_before: q.expires_before,
        expires_after: q.expires_after,
        monitored: q.monitored,
    };

    let page_req = pagination.to_page_request();
    let (rows, meta) = svc
        .repo
        .list_instances_filtered(&auth.principal, &filter, &page_req)
        .await
        .map_err(|e| ApiError::new(e, request_id.clone()))?;

    let items: Vec<InstanceSummaryDto> = rows.into_iter().map(Into::into).collect();
    let body = PaginatedResponse::new(items, meta);
    let mut resp = (StatusCode::OK, Json(body)).into_response();
    set_request_id_header(resp.headers_mut(), &request_id);
    Ok(resp)
}

/// `GET /api/v1/instances/{id}`
async fn get_instance(
    auth: AuthContext,
    ExtractedRequestId(request_id): ExtractedRequestId,
    Path(id_raw): Path<String>,
    svc_ext: Option<Extension<Arc<D02HttpService>>>,
) -> Result<Response, ApiError> {
    require_api_scope(
        &auth,
        &["instances:read", "instances:write", "*"],
        &request_id,
    )?;
    let svc = require_svc(svc_ext, &request_id)?;
    let instance_id = InstanceId(parse_uuid(&id_raw, "id", &request_id)?);

    let detail = svc
        .repo
        .get_instance_detail(&auth.principal, instance_id)
        .await
        .map_err(|e| ApiError::new(e, request_id.clone()))?
        .ok_or_else(|| ApiError::not_found(request_id.clone(), "Resource not found"))?;

    let mut resp = (StatusCode::OK, Json(InstanceDetailDto::from(detail))).into_response();
    set_request_id_header(resp.headers_mut(), &request_id);
    Ok(resp)
}

/// `PATCH /api/v1/instances/{id}`
async fn patch_instance(
    auth: AuthContext,
    ExtractedRequestId(request_id): ExtractedRequestId,
    OptionalIdempotencyKey(idem_key): OptionalIdempotencyKey,
    OptionalConfirmationToken(confirm_token): OptionalConfirmationToken,
    Path(id_raw): Path<String>,
    svc_ext: Option<Extension<Arc<D02HttpService>>>,
    Json(body): Json<PatchInstanceRequestDto>,
) -> Result<Response, ApiError> {
    auth.require_can_mutate()
        .map_err(|e| ApiError::new(e, request_id.clone()))?;
    require_api_scope(&auth, &["instances:write", "*"], &request_id)?;
    let svc = require_svc(svc_ext, &request_id)?;
    let instance_id = InstanceId(parse_uuid(&id_raw, "id", &request_id)?);

    let needs_confirmation =
        body.protection_locked == Some(false) || body.auto_destroy_authorized == Some(true);

    let params_val = json!({
        "instance_id": instance_id.0.to_string(),
        "alias": body.alias,
        "tags": body.tags,
        "notes": body.notes,
        "protection_locked": body.protection_locked,
        "auto_destroy_authorized": body.auto_destroy_authorized,
        "expected_generation": body.expected_generation,
    });
    let req_dig = canonical_request_digest(
        "instance.patch",
        Some(&instance_id.0.to_string()),
        &params_val,
    )
    .map_err(|e| ApiError::new(e, request_id.clone()))?;
    let request_digest =
        digest_str_to_bytes(&req_dig).map_err(|e| ApiError::new(e, request_id.clone()))?;

    let principal = auth.principal.clone();
    let req_id_clone = request_id.clone();
    let svc_clone = Arc::clone(&svc);
    let body_clone = body.clone();
    let confirm_clone = confirm_token.clone();

    let spec = SyncCommandSpec {
        principal: principal.clone(),
        request_id: request_id.clone(),
        idempotency_key: idem_key,
        action: "instance.patch".to_string(),
        request_digest,
        cloud_account_id: None,
        beneficiary_user_id: None,
        region: None,
        source_ip: auth.source_ip,
        bypass_maintenance_gate: false,
        allow_readonly_self_service: false,
        accepted_api_scopes: vec!["instances:write", "*"],
        audit_action: None,
    };

    let outcome = svc
        .bus
        .execute_sync_command(spec, move || async move {
            if needs_confirmation {
                require_recent_reauth(&principal, Utc::now())?;
                let raw_tok = confirm_clone.as_deref().ok_or_else(|| {
                    CoreError::new(
                        ErrorCode::ConfirmationRequired,
                        "X-Confirmation-Token header is required to unlock protection or enable auto-destroy",
                    )
                })?;
                let snap = svc_clone
                    .repo
                    .load_instance_authz_snapshot(&principal, instance_id)
                    .await?
                    .ok_or_else(|| CoreError::new(ErrorCode::NotFound, "Resource not found"))?;
                let target_ref = ResourceGenerationRef {
                    resource_type: ResourceKind::Instance,
                    resource_id: instance_id.0.to_string(),
                    generation: snap.entity.resource_generation,
                };
                let scope_str = compute_target_scope_digest(&[target_ref])?;
                let scope_bytes = digest_str_to_bytes(&scope_str)?;
                let p_str = canonical_params_digest(&params_val)?;
                let p_bytes = digest_str_to_bytes(&p_str)?;
                svc_clone
                    .c02_authz
                    .verify_and_consume_confirmation(
                        &principal,
                        raw_tok,
                        "instance.patch",
                        &scope_bytes,
                        &p_bytes,
                    )
                    .await?;
            }

            let input = UpdateInstanceMetadataInput {
                alias: body_clone.alias,
                tags: body_clone.tags,
                notes: body_clone.notes,
                protection_locked: body_clone.protection_locked,
                auto_destroy_authorized: body_clone.auto_destroy_authorized,
                expected_generation: body_clone.expected_generation,
                request_id: Some(req_id_clone.0),
            };
            let updated = svc_clone
                .actions
                .update_instance_metadata(&principal, instance_id, &input)
                .await?;
            Ok((StatusCode::OK.as_u16(), InstanceDetailDto::from(updated)))
        })
        .await
        .map_err(|e| ApiError::new(e, request_id.clone()))?;

    Ok(sync_outcome_to_response(outcome, &request_id))
}

/// `DELETE /api/v1/instances/{id}` (`mode=unmonitor` vs `mode=destroy`).
async fn delete_instance(
    auth: AuthContext,
    ExtractedRequestId(request_id): ExtractedRequestId,
    OptionalIdempotencyKey(idem_key): OptionalIdempotencyKey,
    OptionalConfirmationToken(confirm_token): OptionalConfirmationToken,
    Path(id_raw): Path<String>,
    Query(q): Query<DeleteInstanceQuery>,
    svc_ext: Option<Extension<Arc<D02HttpService>>>,
) -> Result<Response, ApiError> {
    auth.require_can_mutate()
        .map_err(|e| ApiError::new(e, request_id.clone()))?;
    let svc = require_svc(svc_ext, &request_id)?;
    let instance_id = InstanceId(parse_uuid(&id_raw, "id", &request_id)?);

    let mode = q
        .mode
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("unmonitor");

    match mode {
        "unmonitor" | "remove_monitoring" => {
            require_api_scope(&auth, &["instances:write", "*"], &request_id)?;
            let params_val = json!({
                "instance_id": instance_id.0.to_string(),
                "mode": "unmonitor",
                "expected_generation": q.expected_generation,
                "reason": q.reason,
            });
            let req_dig = canonical_request_digest(
                "instance.unmonitor",
                Some(&instance_id.0.to_string()),
                &params_val,
            )
            .map_err(|e| ApiError::new(e, request_id.clone()))?;
            let request_digest =
                digest_str_to_bytes(&req_dig).map_err(|e| ApiError::new(e, request_id.clone()))?;

            let principal = auth.principal.clone();
            let svc_clone = Arc::clone(&svc);
            let req_id_clone = request_id.clone();
            let exp_gen = q.expected_generation;
            let reason = q.reason.clone();

            let spec = SyncCommandSpec {
                principal: principal.clone(),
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
                accepted_api_scopes: vec!["instances:write", "*"],
                audit_action: None,
            };

            let outcome = svc
                .bus
                .execute_sync_command(spec, move || async move {
                    let res = svc_clone
                        .actions
                        .unmonitor_instance(
                            &principal,
                            instance_id,
                            exp_gen,
                            reason.as_deref(),
                            req_id_clone,
                        )
                        .await?;
                    Ok((StatusCode::OK.as_u16(), UnmonitorResponseDto::from(res)))
                })
                .await
                .map_err(|e| ApiError::new(e, request_id.clone()))?;

            Ok(sync_outcome_to_response(outcome, &request_id))
        }
        "destroy" => {
            require_api_scope(
                &auth,
                &["instances:destroy", "instances:write", "*"],
                &request_id,
            )?;
            let expected_generation = match q.expected_generation {
                Some(g) => g,
                None => svc
                    .repo
                    .load_instance_authz_snapshot(&auth.principal, instance_id)
                    .await
                    .map_err(|e| ApiError::new(e, request_id.clone()))?
                    .map(|s| s.entity.resource_generation)
                    .unwrap_or(1),
            };
            let params = json!({
                "snapshot_before_destroy": q.snapshot_before_destroy.unwrap_or(false),
                "cleanup_dns": q.cleanup_dns.unwrap_or(true),
                "cleanup_static_ip": q.cleanup_static_ip.unwrap_or(false),
                "reason": q.reason,
            });
            dispatch_power_command(
                &svc,
                auth,
                request_id,
                idem_key,
                confirm_token,
                instance_id,
                "destroy",
                expected_generation,
                JobPriorityLane::ProtectionCritical,
                params,
            )
            .await
        }
        other => Err(ApiError::validation(
            request_id,
            format!("invalid DELETE mode '{other}'"),
            vec![ErrorDetail {
                field: "mode".to_string(),
                reason: "must be 'unmonitor' or 'destroy'".to_string(),
                code: Some("INVALID_ENUM".to_string()),
            }],
        )),
    }
}

/// `POST /api/v1/instances/{id}/start`
async fn start_instance(
    auth: AuthContext,
    ExtractedRequestId(request_id): ExtractedRequestId,
    OptionalIdempotencyKey(idem_key): OptionalIdempotencyKey,
    Path(id_raw): Path<String>,
    svc_ext: Option<Extension<Arc<D02HttpService>>>,
    body_opt: Option<Json<PowerActionBodyDto>>,
) -> Result<Response, ApiError> {
    let body = body_opt.map(|Json(b)| b).unwrap_or_default();
    handle_single_power_route(
        auth,
        request_id,
        idem_key,
        id_raw,
        "start",
        body.expected_generation,
        body.reason,
        svc_ext,
    )
    .await
}

/// `POST /api/v1/instances/{id}/stop`
async fn stop_instance(
    auth: AuthContext,
    ExtractedRequestId(request_id): ExtractedRequestId,
    OptionalIdempotencyKey(idem_key): OptionalIdempotencyKey,
    Path(id_raw): Path<String>,
    svc_ext: Option<Extension<Arc<D02HttpService>>>,
    body_opt: Option<Json<PowerActionBodyDto>>,
) -> Result<Response, ApiError> {
    let body = body_opt.map(|Json(b)| b).unwrap_or_default();
    handle_single_power_route(
        auth,
        request_id,
        idem_key,
        id_raw,
        "stop",
        body.expected_generation,
        body.reason,
        svc_ext,
    )
    .await
}

/// `POST /api/v1/instances/{id}/reboot`
async fn reboot_instance(
    auth: AuthContext,
    ExtractedRequestId(request_id): ExtractedRequestId,
    OptionalIdempotencyKey(idem_key): OptionalIdempotencyKey,
    Path(id_raw): Path<String>,
    svc_ext: Option<Extension<Arc<D02HttpService>>>,
    body_opt: Option<Json<PowerActionBodyDto>>,
) -> Result<Response, ApiError> {
    let body = body_opt.map(|Json(b)| b).unwrap_or_default();
    handle_single_power_route(
        auth,
        request_id,
        idem_key,
        id_raw,
        "reboot",
        body.expected_generation,
        body.reason,
        svc_ext,
    )
    .await
}

/// `POST /api/v1/instances/{id}/sync`
async fn sync_instance(
    auth: AuthContext,
    ExtractedRequestId(request_id): ExtractedRequestId,
    OptionalIdempotencyKey(idem_key): OptionalIdempotencyKey,
    Path(id_raw): Path<String>,
    svc_ext: Option<Extension<Arc<D02HttpService>>>,
    body_opt: Option<Json<PowerActionBodyDto>>,
) -> Result<Response, ApiError> {
    auth.require_can_mutate()
        .map_err(|e| ApiError::new(e, request_id.clone()))?;
    require_api_scope(&auth, &["instances:write", "*"], &request_id)?;
    let svc = require_svc(svc_ext, &request_id)?;
    let instance_id = InstanceId(parse_uuid(&id_raw, "id", &request_id)?);
    let body = body_opt.map(|Json(b)| b).unwrap_or_default();

    let params_val = json!({
        "instance_id": instance_id.0.to_string(),
        "action": "sync",
        "expected_generation": body.expected_generation,
    });
    let req_dig = canonical_request_digest(
        "instance.sync",
        Some(&instance_id.0.to_string()),
        &params_val,
    )
    .map_err(|e| ApiError::new(e, request_id.clone()))?;
    let request_digest =
        digest_str_to_bytes(&req_dig).map_err(|e| ApiError::new(e, request_id.clone()))?;

    let principal = auth.principal.clone();
    let svc_clone = Arc::clone(&svc);
    let req_id_clone = request_id.clone();
    let exp_gen = body.expected_generation;

    let spec = SyncCommandSpec {
        principal: principal.clone(),
        request_id: request_id.clone(),
        idempotency_key: idem_key,
        action: "instance.sync".to_string(),
        request_digest,
        cloud_account_id: None,
        beneficiary_user_id: None,
        region: None,
        source_ip: auth.source_ip,
        bypass_maintenance_gate: false,
        allow_readonly_self_service: false,
        accepted_api_scopes: vec!["instances:write", "*"],
        audit_action: Some("instance.sync".to_string()),
    };

    let outcome = svc
        .bus
        .execute_sync_command(spec, move || async move {
            let detail = svc_clone
                .actions
                .sync_instance(&principal, instance_id, exp_gen, req_id_clone)
                .await?;
            Ok((StatusCode::OK.as_u16(), InstanceDetailDto::from(detail)))
        })
        .await
        .map_err(|e| ApiError::new(e, request_id.clone()))?;

    Ok(sync_outcome_to_response(outcome, &request_id))
}

/// `POST /api/v1/instances/{id}/actions` (unified OpenAPI `executeInstanceAction`).
async fn execute_instance_action(
    auth: AuthContext,
    ExtractedRequestId(request_id): ExtractedRequestId,
    OptionalIdempotencyKey(idem_key): OptionalIdempotencyKey,
    OptionalConfirmationToken(confirm_token): OptionalConfirmationToken,
    Path(id_raw): Path<String>,
    svc_ext: Option<Extension<Arc<D02HttpService>>>,
    Json(body): Json<InstanceActionRequestDto>,
) -> Result<Response, ApiError> {
    auth.require_can_mutate()
        .map_err(|e| ApiError::new(e, request_id.clone()))?;
    let svc = require_svc(svc_ext, &request_id)?;
    let instance_id = InstanceId(parse_uuid(&id_raw, "id", &request_id)?);

    match body.action.trim() {
        "start" | "stop" | "reboot" => {
            handle_single_power_route(
                auth,
                request_id,
                idem_key,
                id_raw,
                body.action.trim(),
                body.expected_generation,
                body.reason,
                Some(Extension(svc)),
            )
            .await
        }
        "refresh" => {
            require_api_scope(&auth, &["instances:write", "*"], &request_id)?;
            let params_val = json!({
                "instance_id": instance_id.0.to_string(),
                "action": "refresh",
                "expected_generation": body.expected_generation,
            });
            let req_dig = canonical_request_digest(
                "instance.refresh",
                Some(&instance_id.0.to_string()),
                &params_val,
            )
            .map_err(|e| ApiError::new(e, request_id.clone()))?;
            let request_digest =
                digest_str_to_bytes(&req_dig).map_err(|e| ApiError::new(e, request_id.clone()))?;

            let principal = auth.principal.clone();
            let svc_clone = Arc::clone(&svc);
            let req_id_clone = request_id.clone();
            let exp_gen = body.expected_generation;

            let spec = SyncCommandSpec {
                principal: principal.clone(),
                request_id: request_id.clone(),
                idempotency_key: idem_key,
                action: "instance.refresh".to_string(),
                request_digest,
                cloud_account_id: None,
                beneficiary_user_id: None,
                region: None,
                source_ip: auth.source_ip,
                bypass_maintenance_gate: false,
                allow_readonly_self_service: false,
                accepted_api_scopes: vec!["instances:write", "*"],
                audit_action: Some("instance.refresh".to_string()),
            };

            let outcome = svc
                .bus
                .execute_sync_command(spec, move || async move {
                    let detail = svc_clone
                        .actions
                        .sync_instance(&principal, instance_id, exp_gen, req_id_clone)
                        .await?;
                    Ok((
                        StatusCode::ACCEPTED.as_u16(),
                        AsyncAcceptedDto {
                            job_id: None,
                            batch_id: None,
                            status: JobState::Succeeded,
                            status_url: format!("/api/v1/instances/{}", detail.summary.entity.id.0),
                            message: Some(
                                "Instance state refreshed from AWS Lightsail".to_string(),
                            ),
                        },
                    ))
                })
                .await
                .map_err(|e| ApiError::new(e, request_id.clone()))?;

            Ok(sync_outcome_to_response(outcome, &request_id))
        }
        "remove_monitoring" => {
            require_api_scope(&auth, &["instances:write", "*"], &request_id)?;
            let params_val = json!({
                "instance_id": instance_id.0.to_string(),
                "action": "remove_monitoring",
                "expected_generation": body.expected_generation,
                "reason": body.reason,
            });
            let req_dig = canonical_request_digest(
                "instance.remove_monitoring",
                Some(&instance_id.0.to_string()),
                &params_val,
            )
            .map_err(|e| ApiError::new(e, request_id.clone()))?;
            let request_digest =
                digest_str_to_bytes(&req_dig).map_err(|e| ApiError::new(e, request_id.clone()))?;

            let principal = auth.principal.clone();
            let svc_clone = Arc::clone(&svc);
            let req_id_clone = request_id.clone();
            let exp_gen = body.expected_generation;
            let reason = body.reason.clone();

            let spec = SyncCommandSpec {
                principal: principal.clone(),
                request_id: request_id.clone(),
                idempotency_key: idem_key,
                action: "instance.remove_monitoring".to_string(),
                request_digest,
                cloud_account_id: None,
                beneficiary_user_id: None,
                region: None,
                source_ip: auth.source_ip,
                bypass_maintenance_gate: false,
                allow_readonly_self_service: false,
                accepted_api_scopes: vec!["instances:write", "*"],
                audit_action: None,
            };

            let outcome = svc
                .bus
                .execute_sync_command(spec, move || async move {
                    let _ = svc_clone
                        .actions
                        .unmonitor_instance(
                            &principal,
                            instance_id,
                            exp_gen,
                            reason.as_deref(),
                            req_id_clone,
                        )
                        .await?;
                    Ok((
                        StatusCode::ACCEPTED.as_u16(),
                        AsyncAcceptedDto {
                            job_id: None,
                            batch_id: None,
                            status: JobState::Succeeded,
                            status_url: format!("/api/v1/instances/{}", instance_id.0),
                            message: Some(
                                "Instance removed from monitoring (AWS instance preserved)"
                                    .to_string(),
                            ),
                        },
                    ))
                })
                .await
                .map_err(|e| ApiError::new(e, request_id.clone()))?;

            Ok(sync_outcome_to_response(outcome, &request_id))
        }
        "re_monitor" => {
            require_api_scope(&auth, &["instances:write", "*"], &request_id)?;
            let params_val = json!({
                "instance_id": instance_id.0.to_string(),
                "action": "re_monitor",
                "expected_generation": body.expected_generation,
            });
            let req_dig = canonical_request_digest(
                "instance.re_monitor",
                Some(&instance_id.0.to_string()),
                &params_val,
            )
            .map_err(|e| ApiError::new(e, request_id.clone()))?;
            let request_digest =
                digest_str_to_bytes(&req_dig).map_err(|e| ApiError::new(e, request_id.clone()))?;

            let principal = auth.principal.clone();
            let svc_clone = Arc::clone(&svc);
            let req_id_clone = request_id.clone();
            let exp_gen = body.expected_generation;

            let spec = SyncCommandSpec {
                principal: principal.clone(),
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
                accepted_api_scopes: vec!["instances:write", "*"],
                audit_action: None,
            };

            let outcome = svc
                .bus
                .execute_sync_command(spec, move || async move {
                    let _ = svc_clone
                        .actions
                        .re_monitor_instance(&principal, instance_id, exp_gen, req_id_clone)
                        .await?;
                    Ok((
                        StatusCode::ACCEPTED.as_u16(),
                        AsyncAcceptedDto {
                            job_id: None,
                            batch_id: None,
                            status: JobState::Succeeded,
                            status_url: format!("/api/v1/instances/{}", instance_id.0),
                            message: Some("Instance monitoring re-enabled".to_string()),
                        },
                    ))
                })
                .await
                .map_err(|e| ApiError::new(e, request_id.clone()))?;

            Ok(sync_outcome_to_response(outcome, &request_id))
        }
        "destroy" => {
            require_api_scope(
                &auth,
                &["instances:destroy", "instances:write", "*"],
                &request_id,
            )?;
            let expected_generation = match body.expected_generation {
                Some(g) => g,
                None => svc
                    .repo
                    .load_instance_authz_snapshot(&auth.principal, instance_id)
                    .await
                    .map_err(|e| ApiError::new(e, request_id.clone()))?
                    .map(|s| s.entity.resource_generation)
                    .unwrap_or(1),
            };
            let params = json!({
                "snapshot_before_destroy": body.snapshot_before_destroy,
                "cleanup_dns": body.cleanup_dns,
                "cleanup_static_ip": body.cleanup_static_ip,
                "cleanup_disk_ids": body.cleanup_disk_ids,
                "reason": body.reason,
            });
            dispatch_power_command(
                &svc,
                auth,
                request_id,
                idem_key,
                confirm_token,
                instance_id,
                "destroy",
                expected_generation,
                JobPriorityLane::ProtectionCritical,
                params,
            )
            .await
        }
        "rotate_ip" | "snapshot" => {
            let expected_generation = match body.expected_generation {
                Some(g) => g,
                None => svc
                    .repo
                    .load_instance_authz_snapshot(&auth.principal, instance_id)
                    .await
                    .map_err(|e| ApiError::new(e, request_id.clone()))?
                    .map(|s| s.entity.resource_generation)
                    .unwrap_or(1),
            };
            let mut params = serde_json::Map::new();
            if let Some(sname) = body.snapshot_name {
                params.insert("snapshot_name".to_string(), json!(sname));
            }
            if let Some(reason) = body.reason {
                params.insert("reason".to_string(), json!(reason));
            }
            dispatch_power_command(
                &svc,
                auth,
                request_id,
                idem_key,
                confirm_token,
                instance_id,
                body.action.trim(),
                expected_generation,
                JobPriorityLane::Interactive,
                Value::Object(params),
            )
            .await
        }
        other => Err(ApiError::validation(
            request_id,
            format!("unsupported instance action '{other}'"),
            vec![ErrorDetail {
                field: "action".to_string(),
                reason: "unsupported InstanceActionType".to_string(),
                code: Some("INVALID_ENUM".to_string()),
            }],
        )),
    }
}

#[allow(clippy::too_many_arguments)]
async fn handle_single_power_route(
    auth: AuthContext,
    request_id: RequestId,
    idem_key: Option<cp_core::IdempotencyKey>,
    id_raw: String,
    action: &str,
    expected_generation: Option<i64>,
    reason: Option<String>,
    svc_ext: Option<Extension<Arc<D02HttpService>>>,
) -> Result<Response, ApiError> {
    auth.require_can_mutate()
        .map_err(|e| ApiError::new(e, request_id.clone()))?;
    require_api_scope(&auth, &["instances:write", "*"], &request_id)?;
    let svc = require_svc(svc_ext, &request_id)?;
    let instance_id = InstanceId(parse_uuid(&id_raw, "id", &request_id)?);

    // Check MaintenanceLock & existence under Forced RLS before queueing (allows replay to succeed if already queued,
    // while PgCommandBus handles idempotency & atomic C02 grant/breaker/lock enforcement).
    let snap = svc
        .repo
        .load_instance_authz_snapshot(&auth.principal, instance_id)
        .await
        .map_err(|e| ApiError::new(e, request_id.clone()))?;

    let effective_gen = match (expected_generation, snap.as_ref()) {
        (Some(g), _) => g,
        (None, Some(s)) => s.entity.resource_generation,
        (None, None) => 1,
    };

    let mut params = serde_json::Map::new();
    if let Some(r) = reason {
        params.insert("reason".to_string(), json!(r));
    }

    dispatch_power_command(
        &svc,
        auth,
        request_id,
        idem_key,
        None,
        instance_id,
        action,
        effective_gen,
        JobPriorityLane::Interactive,
        Value::Object(params),
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn dispatch_power_command(
    svc: &D02HttpService,
    auth: AuthContext,
    request_id: RequestId,
    idem_key: Option<cp_core::IdempotencyKey>,
    confirm_token: Option<String>,
    instance_id: InstanceId,
    action: &str,
    expected_generation: i64,
    priority_lane: JobPriorityLane,
    params: Value,
) -> Result<Response, ApiError> {
    if action == "stop" {
        if let Some(snap) = svc
            .repo
            .load_instance_authz_snapshot(&auth.principal, instance_id)
            .await
            .map_err(|e| ApiError::new(e, request_id.clone()))?
        {
            if snap.has_active_maintenance_lock {
                // Allow replay if same key was already committed; otherwise reject MaintenanceLock!
                if let Some(ref k) = idem_key {
                    let mut check_payload = match params.as_object() {
                        Some(m) => m.clone(),
                        None => serde_json::Map::new(),
                    };
                    check_payload.insert("instance_id".to_string(), json!(instance_id.0));
                    check_payload.insert("priority_lane".to_string(), json!("interactive"));
                    let target_ref = ResourceGenerationRef {
                        resource_type: ResourceKind::Instance,
                        resource_id: instance_id.0.to_string(),
                        generation: expected_generation,
                    };
                    let dig = canonical_params_digest(&json!({
                        "action": action,
                        "target_resources": [target_ref],
                        "payload": Value::Object(check_payload),
                    }))
                    .and_then(|s| digest_str_to_bytes(&s))
                    .map_err(|e| ApiError::new(e, request_id.clone()))?;
                    let idem_in = cp_db::repos::c06::PgIdempotencyInput {
                        actor_user_id: auth.principal.user_id,
                        action_type: action,
                        key: &k.0,
                        request_digest: &dig,
                        now: Utc::now(),
                    };
                    match svc
                        .c06_repo
                        .check_idempotency_readonly(&idem_in)
                        .await
                        .map_err(|e| ApiError::new(e, request_id.clone()))?
                    {
                        cp_db::repos::c06::PgIdempotencyAcquire::Replay {
                            http_status,
                            response_body,
                        } => {
                            let status =
                                StatusCode::from_u16(u16::try_from(http_status).unwrap_or(202))
                                    .unwrap_or(StatusCode::ACCEPTED);
                            let mut resp = (status, Json(response_body)).into_response();
                            resp.headers_mut().insert(
                                X_IDEMPOTENCY_REPLAYED_HEADER.clone(),
                                HeaderValue::from_static("true"),
                            );
                            set_request_id_header(resp.headers_mut(), &request_id);
                            return Ok(resp);
                        }
                        cp_db::repos::c06::PgIdempotencyAcquire::Proceed => {}
                    }
                }
                return Err(ApiError::new(
                    CoreError::new(
                        ErrorCode::ResourceConflict,
                        "Instance stop is blocked by active maintenance lock",
                    ),
                    request_id,
                ));
            }
        }
    }

    let outcome = svc
        .bus
        .dispatch_instance_action(InstanceActionCommand {
            principal: auth.principal,
            request_id: request_id.clone(),
            idempotency_key: idem_key,
            confirmation_token: confirm_token,
            source_ip: auth.source_ip,
            action: action.to_string(),
            instance_id,
            expected_generation,
            expected_arn: None,
            dedupe_key: None,
            priority_lane,
            notification: None,
            params,
        })
        .await
        .map_err(|e| ApiError::new(e, request_id.clone()))?;

    let job_id_str = outcome.job_id.map(|j| j.0.to_string());
    let status_url = job_id_str
        .as_deref()
        .map(|jid| format!("/api/v1/jobs/{jid}"))
        .unwrap_or_else(|| format!("/api/v1/instances/{}", instance_id.0));

    let body = if outcome.replayed {
        // Keep the canonical AsyncAccepted shape
        if outcome.body.get("status_url").is_some() {
            outcome.body
        } else {
            serde_json::to_value(AsyncAcceptedDto {
                job_id: job_id_str,
                batch_id: outcome.batch_id.map(|b| b.0.to_string()),
                status: JobState::Queued,
                status_url,
                message: Some(format!("Action '{action}' accepted")),
            })
            .unwrap_or(outcome.body)
        }
    } else {
        serde_json::to_value(AsyncAcceptedDto {
            job_id: job_id_str,
            batch_id: outcome.batch_id.map(|b| b.0.to_string()),
            status: JobState::Queued,
            status_url,
            message: Some(format!("Action '{action}' accepted")),
        })
        .unwrap_or(outcome.body)
    };

    let status = StatusCode::from_u16(outcome.status_code).unwrap_or(StatusCode::ACCEPTED);
    let mut resp = (status, Json(body)).into_response();
    if outcome.replayed {
        resp.headers_mut().insert(
            X_IDEMPOTENCY_REPLAYED_HEADER.clone(),
            HeaderValue::from_static("true"),
        );
    }
    set_request_id_header(resp.headers_mut(), &request_id);
    Ok(resp)
}

fn parse_batch_ids(
    raw_ids: &[String],
    request_id: &RequestId,
) -> Result<Vec<InstanceId>, ApiError> {
    if raw_ids.is_empty() || raw_ids.len() > 200 {
        return Err(ApiError::validation(
            request_id.clone(),
            "instance_ids must contain between 1 and 200 entries",
            vec![ErrorDetail {
                field: "instance_ids".to_string(),
                reason: "must contain 1..=200 instance IDs".to_string(),
                code: Some("OUT_OF_RANGE".to_string()),
            }],
        ));
    }
    let mut seen = HashSet::with_capacity(raw_ids.len());
    let mut ids = Vec::with_capacity(raw_ids.len());
    for raw in raw_ids {
        let id = InstanceId(parse_uuid(raw, "instance_ids", request_id)?);
        if seen.insert(id) {
            ids.push(id);
        }
    }
    Ok(ids)
}

/// `POST /api/v1/instances/batch/preview`
async fn preview_batch_power(
    auth: AuthContext,
    ExtractedRequestId(request_id): ExtractedRequestId,
    svc_ext: Option<Extension<Arc<D02HttpService>>>,
    Json(body): Json<BatchPowerPreviewRequestDto>,
) -> Result<Response, ApiError> {
    auth.require_can_mutate()
        .map_err(|e| ApiError::new(e, request_id.clone()))?;
    require_api_scope(&auth, &["instances:write", "*"], &request_id)?;
    let svc = require_svc(svc_ext, &request_id)?;
    let action = body.action.trim();
    if !matches!(action, "start" | "stop" | "reboot") {
        return Err(ApiError::validation(
            request_id,
            "batch preview action must be start, stop, or reboot",
            vec![ErrorDetail {
                field: "action".to_string(),
                reason: "must be start, stop, or reboot".to_string(),
                code: Some("INVALID_ENUM".to_string()),
            }],
        ));
    }
    let instance_ids = parse_batch_ids(&body.instance_ids, &request_id)?;
    let resolved = svc
        .c06_repo
        .resolve_batch_targets(&auth.principal, action, &instance_ids)
        .await
        .map_err(|e| ApiError::new(e, request_id.clone()))?;

    let mut eligible_count = 0usize;
    let mut targets = Vec::with_capacity(resolved.len());
    for t in &resolved {
        let (mut eligible, mut reason_opt) = evaluate_target_eligibility(action, t);
        if eligible && action == "stop" && (t.manual_lock || t.has_active_maintenance_lock) {
            eligible = false;
            reason_opt = Some((
                ErrorCode::ResourceConflict,
                "instance has manual_lock or active maintenance lock enabled".to_string(),
            ));
        }
        if eligible {
            eligible_count += 1;
        }
        targets.push(BatchTargetPreviewDto {
            instance_id: t.id.0.to_string(),
            alias: t.display_alias.clone(),
            eligible,
            ineligible_reason: reason_opt.map(|(_, msg)| msg),
        });
    }

    let mut resp = (
        StatusCode::OK,
        Json(BatchPreviewResponseDto {
            action: action.to_string(),
            total_count: targets.len(),
            eligible_count,
            targets,
        }),
    )
        .into_response();
    set_request_id_header(resp.headers_mut(), &request_id);
    Ok(resp)
}

/// `POST /api/v1/instances/batch/start`
async fn batch_start_instances(
    auth: AuthContext,
    ExtractedRequestId(request_id): ExtractedRequestId,
    OptionalIdempotencyKey(idem_key): OptionalIdempotencyKey,
    svc_ext: Option<Extension<Arc<D02HttpService>>>,
    Json(body): Json<BatchPowerRequestDto>,
) -> Result<Response, ApiError> {
    handle_batch_power_route(auth, request_id, idem_key, "start", body, svc_ext).await
}

/// `POST /api/v1/instances/batch/stop`
async fn batch_stop_instances(
    auth: AuthContext,
    ExtractedRequestId(request_id): ExtractedRequestId,
    OptionalIdempotencyKey(idem_key): OptionalIdempotencyKey,
    svc_ext: Option<Extension<Arc<D02HttpService>>>,
    Json(body): Json<BatchPowerRequestDto>,
) -> Result<Response, ApiError> {
    handle_batch_power_route(auth, request_id, idem_key, "stop", body, svc_ext).await
}

/// `POST /api/v1/instances/batch/reboot`
async fn batch_reboot_instances(
    auth: AuthContext,
    ExtractedRequestId(request_id): ExtractedRequestId,
    OptionalIdempotencyKey(idem_key): OptionalIdempotencyKey,
    svc_ext: Option<Extension<Arc<D02HttpService>>>,
    Json(body): Json<BatchPowerRequestDto>,
) -> Result<Response, ApiError> {
    handle_batch_power_route(auth, request_id, idem_key, "reboot", body, svc_ext).await
}

async fn handle_batch_power_route(
    auth: AuthContext,
    request_id: RequestId,
    idem_key: Option<cp_core::IdempotencyKey>,
    action: &str,
    body: BatchPowerRequestDto,
    svc_ext: Option<Extension<Arc<D02HttpService>>>,
) -> Result<Response, ApiError> {
    auth.require_can_mutate()
        .map_err(|e| ApiError::new(e, request_id.clone()))?;
    require_api_scope(&auth, &["instances:write", "*"], &request_id)?;
    let svc = require_svc(svc_ext, &request_id)?;
    let instance_ids = parse_batch_ids(&body.instance_ids, &request_id)?;

    let mut targets = Vec::with_capacity(instance_ids.len());
    let mut maint_locked_id: Option<InstanceId> = None;
    for id in &instance_ids {
        let exp_opt = body.expected_generations.get(&id.0.to_string()).copied();
        let snap_opt = if action == "stop" || exp_opt.is_none() {
            svc.repo
                .load_instance_authz_snapshot(&auth.principal, *id)
                .await
                .map_err(|e| ApiError::new(e, request_id.clone()))?
        } else {
            None
        };
        if action == "stop" {
            if let Some(ref snap) = snap_opt {
                if (snap.has_active_maintenance_lock || snap.entity.manual_lock)
                    && maint_locked_id.is_none()
                {
                    maint_locked_id = Some(*id);
                }
            }
        }
        let gen_num = match (exp_opt, snap_opt.as_ref()) {
            (Some(exp), _) => exp,
            (None, Some(snap)) => snap.entity.resource_generation,
            // Let PgCommandBus enforce 404 zero-existence-oracle uniformly across the whole batch
            (None, None) => 0,
        };
        targets.push(ResourceGenerationRef {
            resource_type: ResourceKind::Instance,
            resource_id: id.0.to_string(),
            generation: gen_num,
        });
    }

    let mut params = serde_json::Map::new();
    if let Some(ref r) = body.reason {
        params.insert("reason".to_string(), json!(r));
    }

    if let Some(locked_id) = maint_locked_id {
        if let Some(ref k) = idem_key {
            let mut check_payload = params.clone();
            check_payload.insert("action".to_string(), json!(action));
            check_payload.insert("sequential".to_string(), json!(body.sequential));
            let ids_uuid: Vec<Uuid> = instance_ids.iter().map(|i| i.0).collect();
            check_payload.insert("instance_ids".to_string(), json!(ids_uuid));
            let mut sorted_targets = targets.clone();
            sorted_targets.sort_by(|a, b| {
                let ka = serde_json::to_string(&a.resource_type).unwrap_or_default();
                let kb = serde_json::to_string(&b.resource_type).unwrap_or_default();
                ka.cmp(&kb)
                    .then_with(|| a.resource_id.cmp(&b.resource_id))
                    .then_with(|| a.generation.cmp(&b.generation))
            });
            let dig = canonical_params_digest(&json!({
                "action": "batch",
                "target_resources": sorted_targets,
                "payload": Value::Object(check_payload),
            }))
            .and_then(|s| digest_str_to_bytes(&s))
            .map_err(|e| ApiError::new(e, request_id.clone()))?;
            let idem_in = cp_db::repos::c06::PgIdempotencyInput {
                actor_user_id: auth.principal.user_id,
                action_type: "batch",
                key: &k.0,
                request_digest: &dig,
                now: Utc::now(),
            };
            if let cp_db::repos::c06::PgIdempotencyAcquire::Replay {
                http_status,
                response_body,
            } = svc
                .c06_repo
                .check_idempotency_readonly(&idem_in)
                .await
                .map_err(|e| ApiError::new(e, request_id.clone()))?
            {
                let status = StatusCode::from_u16(u16::try_from(http_status).unwrap_or(202))
                    .unwrap_or(StatusCode::ACCEPTED);
                let mut resp = (status, Json(response_body)).into_response();
                resp.headers_mut().insert(
                    X_IDEMPOTENCY_REPLAYED_HEADER.clone(),
                    HeaderValue::from_static("true"),
                );
                set_request_id_header(resp.headers_mut(), &request_id);
                return Ok(resp);
            }
        }
        return Err(ApiError::new(
            CoreError::new(
                ErrorCode::ResourceConflict,
                format!(
                    "batch stop rejected: instance {} has an active maintenance lock",
                    locked_id.0
                ),
            ),
            request_id,
        ));
    }

    let outcome = svc
        .bus
        .dispatch_batch_action(BatchActionCommand {
            principal: auth.principal,
            request_id: request_id.clone(),
            idempotency_key: idem_key,
            confirmation_token: None,
            source_ip: auth.source_ip,
            action: action.to_string(),
            targets,
            sequential: body.sequential,
            notification: None,
            params: Value::Object(params),
        })
        .await
        .map_err(|e| ApiError::new(e, request_id.clone()))?;

    let batch_id_str = outcome.batch_id.map(|b| b.0.to_string());
    let status_url = batch_id_str
        .as_deref()
        .map(|bid| format!("/api/v1/batches/{bid}"))
        .unwrap_or_else(|| "/api/v1/batches".to_string());

    let resp_body = serde_json::to_value(AsyncAcceptedDto {
        job_id: outcome.job_id.map(|j| j.0.to_string()),
        batch_id: batch_id_str,
        status: JobState::Queued,
        status_url,
        message: Some(format!("Batch '{action}' queued")),
    })
    .unwrap_or(outcome.body);

    let status = StatusCode::from_u16(outcome.status_code).unwrap_or(StatusCode::ACCEPTED);
    let mut resp = (status, Json(resp_body)).into_response();
    if outcome.replayed {
        resp.headers_mut().insert(
            X_IDEMPOTENCY_REPLAYED_HEADER.clone(),
            HeaderValue::from_static("true"),
        );
    }
    set_request_id_header(resp.headers_mut(), &request_id);
    Ok(resp)
}

/// Pre-mounted D02 router under `/api/v1`.
pub fn router() -> Router<AppState> {
    Router::new()
        .route("/instances", get(list_instances))
        .route("/instances/batch/preview", post(preview_batch_power))
        .route("/instances/batch/start", post(batch_start_instances))
        .route("/instances/batch/stop", post(batch_stop_instances))
        .route("/instances/batch/reboot", post(batch_reboot_instances))
        .route(
            "/instances/{id}",
            get(get_instance)
                .patch(patch_instance)
                .delete(delete_instance),
        )
        .route("/instances/{id}/actions", post(execute_instance_action))
        .route("/instances/{id}/start", post(start_instance))
        .route("/instances/{id}/stop", post(stop_instance))
        .route("/instances/{id}/reboot", post(reboot_instance))
        .route("/instances/{id}/sync", post(sync_instance))
}

/// Convenience builder attaching [`D02HttpService`] as an Axum [`Extension`].
pub fn router_with_service(service: Arc<D02HttpService>) -> Router<AppState> {
    router().layer(Extension(service))
}
