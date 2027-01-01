//! Task D29: IP rotation policies, manual IP rotation, IP history, rotation runs,
//! sequential batch rotation, and DNS-only retry HTTP routes (`CF-03`, `DNS-02`, `JOB-03`).
//!
//! Routes mounted under `/api/v1` (zero overlap with `C01`–`D28`):
//! - `GET/POST          /ip-rotation-policies`
//! - `GET/PATCH/DELETE  /ip-rotation-policies/{id}`
//! - `POST              /instances/{id}/rotate-ip`
//! - `POST              /instances/{id}/rotate-ip/retry-dns`
//! - `GET               /instances/{id}/ip-history`
//! - `GET               /instances/{id}/ip-rotation-runs`
//! - `POST              /ip-rotation-batches`
//! - `GET               /ip-rotation-batches/{id}`

use crate::common::{
    canonical_request_digest, compute_target_scope_digest, digest_str_to_bytes,
    set_request_id_header, ApiError, AppState, AuthContext, ExtractedRequestId,
    OptionalIdempotencyKey, PaginatedResponse, PaginationParams, X_IDEMPOTENCY_REPLAYED_HEADER,
};
use crate::routes::c12::sync_outcome_to_response;
use axum::{
    extract::{rejection::JsonRejection, Extension, Path, Query},
    http::{HeaderValue, StatusCode},
    response::{IntoResponse, Response},
    routing::{get, post},
    Json, Router,
};
use chrono::{DateTime, NaiveTime, Utc};
use cp_core::vectors::canonical_params_digest;
use cp_core::{
    AuthIdentityType, Clock, CoreError, ErrorCode, ErrorDetail, InstanceId, InstancePowerState,
    IpRotationBatchId, IpRotationBatchItemStatus, IpRotationBatchStatus, IpRotationMode,
    IpRotationPhase, IpRotationPolicyId, JobPriorityLane, JobState, LightsailClient, RequestId,
    ResourceGenerationRef, ResourceKind, Role, DEFAULT_IP_ROTATION_COOLDOWN_SECONDS,
};
use cp_db::db::DbPools;
use cp_db::repos::c02::C02Repo;
use cp_db::repos::c06::{C06Repo, PgIdempotencyAcquire, PgIdempotencyInput};
use cp_db::repos::d10::D10Repo;
use cp_db::repos::d29::{
    D29Repo, InstanceIpHistoryListItem, IpHistorySortBy, IpRotationBatchItemRecord,
    IpRotationBatchRecord, IpRotationPolicyRecord, IpRotationRunRecord,
    UpdateIpRotationPolicyInput, UpsertIpRotationPolicyInput,
};
use cp_domain::authz::{C02AuthzService, RevocationBroadcaster};
use cp_domain::compute::rotate::{
    compute_policy_next_run, format_maintenance_window, parse_maintenance_window,
    validate_policy_spec, DnsBindingRotationResult, IpRotationService, PolicyScheduleSpec,
    RotationTriggerKind,
};
use cp_jobs::commands::{InstanceActionCommand, PgCommandBus, SyncCommandSpec};
use cp_providers::dns::core::DnsOrchestrator;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::HashSet;
use std::sync::Arc;
use uuid::Uuid;

pub const ACTION_IP_ROTATION_POLICY_CREATE: &str = "ip_rotation_policy.create";
pub const ACTION_IP_ROTATION_POLICY_UPDATE: &str = "ip_rotation_policy.update";
pub const ACTION_IP_ROTATION_POLICY_DELETE: &str = "ip_rotation_policy.delete";
pub const ACTION_IP_ROTATION_BATCH_CREATE: &str = "ip_rotation_batch.create";
pub const ACTION_IP_ROTATION_DNS_RETRY: &str = "ip_rotation.retry_dns";

/// Shared HTTP dependencies for Task D29 routes, injected via `axum::Extension<Arc<D29HttpServices>>`.
#[derive(Clone)]
pub struct D29HttpServices {
    pub repo: D29Repo,
    pub c06_repo: C06Repo,
    pub rotation: Arc<IpRotationService>,
    pub authz: Arc<C02AuthzService>,
    pub bus: Arc<PgCommandBus>,
}

impl std::fmt::Debug for D29HttpServices {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("D29HttpServices")
            .field("rotation", &self.rotation)
            .finish()
    }
}

impl D29HttpServices {
    #[must_use]
    pub fn new(
        repo: D29Repo,
        c06_repo: C06Repo,
        rotation: Arc<IpRotationService>,
        authz: Arc<C02AuthzService>,
        bus: Arc<PgCommandBus>,
    ) -> Self {
        Self {
            repo,
            c06_repo,
            rotation,
            authz,
            bus,
        }
    }

    #[must_use]
    pub fn from_pools(
        pools: &DbPools,
        lightsail: Arc<dyn LightsailClient>,
        dns_orchestrator: Arc<DnsOrchestrator>,
        clock: Arc<dyn Clock>,
    ) -> Self {
        let repo = D29Repo::from_pools(pools);
        let c02_repo = C02Repo::new(pools.app.clone()).with_system_pool(pools.system.clone());
        let c06_repo = C06Repo::with_pools(pools.app.clone(), pools.system.clone());
        let d10_repo = D10Repo::new(pools.app.clone()).with_system_pool(pools.system.clone());
        let authz = Arc::new(C02AuthzService::new(
            c02_repo.clone(),
            RevocationBroadcaster::default(),
        ));
        let rotation = Arc::new(
            IpRotationService::new(
                repo.clone(),
                c02_repo,
                lightsail,
                dns_orchestrator,
                Arc::clone(&clock),
            )
            .with_d10_repo(d10_repo),
        );
        let bus = Arc::new(PgCommandBus::from_pools(pools).with_clock(clock));
        Self {
            repo,
            c06_repo,
            rotation,
            authz,
            bus,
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
pub struct IpRotationPolicyDto {
    pub id: String,
    pub name: String,
    pub instance_ids: Vec<String>,
    pub interval_mode: IpRotationMode,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub every_n_hours: Option<i32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub time_of_day: Option<NaiveTime>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub day_of_week: Option<i16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cron_expr: Option<String>,
    pub timezone: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub maintenance_window: Option<String>,
    pub sequential_batch: bool,
    pub cooldown_seconds: i32,
    pub daily_limit: i32,
    pub enabled: bool,
    pub policy_version: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub next_run_at: Option<DateTime<Utc>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_rotated_at: Option<DateTime<Utc>>,
    pub updated_at: DateTime<Utc>,
}

impl IpRotationPolicyDto {
    fn from_record(
        rec: &IpRotationPolicyRecord,
        instance_ids_override: Option<Vec<String>>,
    ) -> Self {
        let short = rec.id.0.simple().to_string();
        let name = format!("ip-rotation-{}", &short[..8]);
        Self {
            id: rec.id.0.to_string(),
            name,
            instance_ids: instance_ids_override
                .unwrap_or_else(|| vec![rec.instance_id.0.to_string()]),
            interval_mode: rec.interval_mode,
            every_n_hours: rec.interval_hours,
            time_of_day: rec.time_of_day,
            day_of_week: rec.day_of_week,
            cron_expr: rec.cron_expr.clone(),
            timezone: rec.iana_timezone.clone(),
            maintenance_window: format_maintenance_window(
                rec.maintenance_window_start,
                rec.maintenance_window_end,
            ),
            sequential_batch: true,
            cooldown_seconds: rec.cooldown_seconds,
            daily_limit: rec.daily_limit,
            enabled: rec.is_enabled,
            policy_version: rec.policy_version,
            next_run_at: rec.next_run_at,
            last_rotated_at: rec.last_rotated_at,
            updated_at: rec.updated_at,
        }
    }
}

#[derive(Clone, Debug, Deserialize)]
pub struct ListPoliciesQuery {
    #[serde(default)]
    pub instance_id: Option<String>,
}

#[derive(Clone, Debug, Deserialize)]
pub struct CreateIpRotationPolicyHttpRequest {
    #[serde(default)]
    pub id: Option<String>,
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub instance_ids: Vec<String>,
    #[serde(default)]
    pub instance_id: Option<String>,
    pub interval_mode: IpRotationMode,
    #[serde(default, alias = "interval_hours")]
    pub every_n_hours: Option<i32>,
    #[serde(default)]
    pub time_of_day: Option<NaiveTime>,
    #[serde(default)]
    pub day_of_week: Option<i16>,
    #[serde(default)]
    pub cron_expr: Option<String>,
    #[serde(default = "default_utc_tz", alias = "iana_timezone")]
    pub timezone: String,
    #[serde(default)]
    pub maintenance_window: Option<String>,
    #[serde(default)]
    pub maintenance_window_start: Option<NaiveTime>,
    #[serde(default)]
    pub maintenance_window_end: Option<NaiveTime>,
    #[serde(default = "default_true")]
    pub sequential_batch: bool,
    #[serde(default = "default_cooldown")]
    pub cooldown_seconds: i32,
    #[serde(default = "default_daily_limit")]
    pub daily_limit: i32,
    #[serde(default = "default_true", alias = "is_enabled")]
    pub enabled: bool,
}

#[derive(Clone, Debug, Deserialize)]
pub struct UpdateIpRotationPolicyHttpRequest {
    #[serde(default)]
    pub interval_mode: Option<IpRotationMode>,
    #[serde(default, alias = "interval_hours")]
    pub every_n_hours: Option<Option<i32>>,
    #[serde(default)]
    pub time_of_day: Option<Option<NaiveTime>>,
    #[serde(default)]
    pub day_of_week: Option<Option<i16>>,
    #[serde(default)]
    pub cron_expr: Option<Option<String>>,
    #[serde(default, alias = "iana_timezone")]
    pub timezone: Option<String>,
    #[serde(default)]
    pub maintenance_window: Option<Option<String>>,
    #[serde(default)]
    pub cooldown_seconds: Option<i32>,
    #[serde(default)]
    pub daily_limit: Option<i32>,
    #[serde(default, alias = "is_enabled")]
    pub enabled: Option<bool>,
    #[serde(default)]
    pub expected_version: Option<i64>,
}

#[derive(Clone, Debug, Default, Deserialize)]
pub struct RotateIpHttpRequest {
    #[serde(default)]
    pub expected_generation: Option<i64>,
    #[serde(default)]
    pub reason: Option<String>,
    #[serde(default)]
    pub override_cooldown_seconds: Option<i32>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AsyncAcceptedDto {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub job_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub batch_id: Option<String>,
    pub status: JobState,
    pub status_url: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct IpHistoryItemDto {
    pub id: String,
    pub instance_id: String,
    pub old_ipv4: Option<String>,
    pub new_ipv4: Option<String>,
    pub changed: bool,
    pub actor_user_id: Option<String>,
    pub reason: String,
    pub result: String,
    pub dns_sync_status: Option<String>,
    pub started_at: DateTime<Utc>,
    pub finished_at: Option<DateTime<Utc>>,
}

impl From<InstanceIpHistoryListItem> for IpHistoryItemDto {
    fn from(item: InstanceIpHistoryListItem) -> Self {
        let r = item.history;
        let result = match item.run_phase {
            Some(IpRotationPhase::PausedForLock) => "aborted_by_lock",
            Some(IpRotationPhase::Failed) => "failed",
            _ if r.ip_changed => "succeeded",
            _ => "unchanged",
        }
        .to_string();

        Self {
            id: r.id.to_string(),
            instance_id: r.instance_id.0.to_string(),
            old_ipv4: r.old_public_ipv4.map(|ip| ip.to_string()),
            new_ipv4: r.new_public_ipv4.map(|ip| ip.to_string()),
            changed: r.ip_changed,
            actor_user_id: r.actor_user_id.map(|u| u.0.to_string()),
            reason: r.change_reason,
            result,
            dns_sync_status: item.dns_sync_status,
            started_at: item.started_at,
            finished_at: item.finished_at,
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct IpRotationRunDto {
    pub id: String,
    pub job_id: String,
    pub instance_id: String,
    pub resource_generation: i64,
    pub trigger_reason: String,
    pub phase: IpRotationPhase,
    pub old_power_state: InstancePowerState,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub old_public_ipv4: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub new_public_ipv4: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ip_changed: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dns_sync_status: Option<String>,
    pub started_at: DateTime<Utc>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub finished_at: Option<DateTime<Utc>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error_message: Option<String>,
}

impl From<IpRotationRunRecord> for IpRotationRunDto {
    fn from(r: IpRotationRunRecord) -> Self {
        Self {
            id: r.id.to_string(),
            job_id: r.job_id.0.to_string(),
            instance_id: r.instance_id.0.to_string(),
            resource_generation: r.resource_generation,
            trigger_reason: r.trigger_reason,
            phase: r.phase,
            old_power_state: r.old_power_state,
            old_public_ipv4: r.old_public_ipv4.map(|ip| ip.to_string()),
            new_public_ipv4: r.new_public_ipv4.map(|ip| ip.to_string()),
            ip_changed: r.ip_changed,
            dns_sync_status: r.dns_sync_status,
            started_at: r.started_at,
            finished_at: r.finished_at,
            error_message: r.error_message,
        }
    }
}

#[derive(Clone, Debug, Deserialize)]
pub struct CreateIpRotationBatchHttpRequest {
    pub instance_ids: Vec<String>,
    #[serde(default)]
    pub cooldown_between_items_sec: i32,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct IpRotationBatchItemDto {
    pub id: String,
    pub instance_id: String,
    pub sequence_no: i32,
    pub status: IpRotationBatchItemStatus,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub job_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error_message: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct IpRotationBatchDto {
    pub id: String,
    pub status: IpRotationBatchStatus,
    pub total_items: i32,
    pub current_sequence_no: i32,
    pub cooldown_between_items_sec: i32,
    pub items: Vec<IpRotationBatchItemDto>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

impl IpRotationBatchDto {
    fn from_parts(batch: IpRotationBatchRecord, items: Vec<IpRotationBatchItemRecord>) -> Self {
        Self {
            id: batch.id.0.to_string(),
            status: batch.status,
            total_items: batch.total_items,
            current_sequence_no: batch.current_sequence_no,
            cooldown_between_items_sec: batch.cooldown_between_items_sec,
            items: items
                .into_iter()
                .map(|i| IpRotationBatchItemDto {
                    id: i.id.0.to_string(),
                    instance_id: i.instance_id.0.to_string(),
                    sequence_no: i.sequence_no,
                    status: i.status,
                    job_id: i.job_id.map(|j| j.0.to_string()),
                    error_message: i.error_message,
                })
                .collect(),
            created_at: batch.created_at,
            updated_at: batch.updated_at,
        }
    }
}

#[derive(Clone, Debug, Serialize)]
pub struct RetryDnsResponseDto {
    pub instance_id: String,
    pub results: Vec<DnsBindingRotationResult>,
}

fn default_utc_tz() -> String {
    "UTC".to_string()
}

const fn default_true() -> bool {
    true
}

const fn default_cooldown() -> i32 {
    DEFAULT_IP_ROTATION_COOLDOWN_SECONDS
}

const fn default_daily_limit() -> i32 {
    5
}

// ============================================================================
// Router
// ============================================================================

/// Mount all D29 IP rotation routes under `/api/v1`.
pub fn router() -> Router<AppState> {
    Router::new()
        .route(
            "/ip-rotation-policies",
            get(list_ip_rotation_policies).post(create_ip_rotation_policy),
        )
        .route(
            "/ip-rotation-policies/{id}",
            get(get_ip_rotation_policy)
                .patch(update_ip_rotation_policy)
                .delete(delete_ip_rotation_policy),
        )
        .route("/instances/{id}/rotate-ip", post(rotate_instance_ip))
        .route(
            "/instances/{id}/rotate-ip/retry-dns",
            post(retry_instance_rotation_dns),
        )
        .route("/instances/{id}/ip-history", get(list_instance_ip_history))
        .route(
            "/instances/{id}/ip-rotation-runs",
            get(list_instance_rotation_runs),
        )
        .route("/ip-rotation-batches", post(create_ip_rotation_batch))
        .route("/ip-rotation-batches/{id}", get(get_ip_rotation_batch))
}

pub fn router_with_services(services: Arc<D29HttpServices>) -> Router<AppState> {
    router().layer(Extension(services))
}

// ============================================================================
// Handlers
// ============================================================================

async fn list_ip_rotation_policies(
    auth: AuthContext,
    ExtractedRequestId(request_id): ExtractedRequestId,
    pagination: PaginationParams,
    Query(query): Query<ListPoliciesQuery>,
    maybe_svc: Option<Extension<Arc<D29HttpServices>>>,
) -> Result<Response, ApiError> {
    auth.require_role(&[Role::SuperAdmin, Role::Member, Role::Readonly])
        .map_err(|e| ApiError::new(e, request_id.clone()))?;
    require_read_scope(&auth, &request_id)?;
    let svc = require_services(maybe_svc, &request_id)?;

    let instance_filter = match query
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

    let page = pagination.to_page_request();
    let (records, meta) = svc
        .repo
        .list_policies(&auth.principal, instance_filter, &page)
        .await
        .map_err(|e| map_d29_err(e, request_id.clone()))?;

    let items: Vec<IpRotationPolicyDto> = records
        .iter()
        .map(|r| IpRotationPolicyDto::from_record(r, None))
        .collect();

    Ok(json_with_request_id(
        StatusCode::OK,
        PaginatedResponse {
            items,
            pagination: meta,
        },
        &request_id,
    ))
}

async fn get_ip_rotation_policy(
    auth: AuthContext,
    ExtractedRequestId(request_id): ExtractedRequestId,
    Path(id_raw): Path<String>,
    maybe_svc: Option<Extension<Arc<D29HttpServices>>>,
) -> Result<Response, ApiError> {
    auth.require_role(&[Role::SuperAdmin, Role::Member, Role::Readonly])
        .map_err(|e| ApiError::new(e, request_id.clone()))?;
    require_read_scope(&auth, &request_id)?;
    let svc = require_services(maybe_svc, &request_id)?;

    let policy_id = IpRotationPolicyId(parse_uuid_param(&id_raw, "id", &request_id)?);
    let rec = svc
        .repo
        .get_policy(&auth.principal, policy_id)
        .await
        .map_err(|e| map_d29_err(e, request_id.clone()))?
        .ok_or_else(|| ApiError::not_found(request_id.clone(), "IP rotation policy not found"))?;

    Ok(json_with_request_id(
        StatusCode::OK,
        IpRotationPolicyDto::from_record(&rec, None),
        &request_id,
    ))
}

async fn create_ip_rotation_policy(
    auth: AuthContext,
    ExtractedRequestId(request_id): ExtractedRequestId,
    OptionalIdempotencyKey(idem_key): OptionalIdempotencyKey,
    maybe_svc: Option<Extension<Arc<D29HttpServices>>>,
    body_res: Result<Json<Value>, JsonRejection>,
) -> Result<Response, ApiError> {
    auth.require_can_mutate()
        .map_err(|e| ApiError::new(e, request_id.clone()))?;
    require_write_scope(&auth, &request_id)?;
    let svc = require_services(maybe_svc, &request_id)?;

    let (raw_body, req): (Value, CreateIpRotationPolicyHttpRequest) =
        parse_json_body(body_res, &request_id)?;

    let mut raw_ids = req.instance_ids.clone();
    if raw_ids.is_empty() {
        if let Some(single) = req.instance_id.as_deref() {
            raw_ids.push(single.to_string());
        }
    }
    let instance_ids = parse_instance_ids(&raw_ids, &request_id)?;

    let (mw_start, mw_end) = match (
        req.maintenance_window.as_deref(),
        req.maintenance_window_start,
        req.maintenance_window_end,
    ) {
        (Some(mw_str), _, _) if !mw_str.trim().is_empty() => {
            let (s, e) =
                parse_maintenance_window(mw_str).map_err(|e| map_d29_err(e, request_id.clone()))?;
            (Some(s), Some(e))
        }
        (_, Some(s), Some(e)) => (Some(s), Some(e)),
        (_, None, None) => (None, None),
        _ => {
            return Err(ApiError::validation(
                request_id,
                "maintenance_window must include both start and end times",
                vec![ErrorDetail {
                    field: "maintenance_window".to_string(),
                    reason: "incomplete maintenance_window".to_string(),
                    code: Some("INVALID_MAINTENANCE_WINDOW".to_string()),
                }],
            ))
        }
    };

    let spec = PolicyScheduleSpec {
        is_enabled: req.enabled,
        interval_mode: req.interval_mode,
        interval_hours: req.every_n_hours,
        time_of_day: req.time_of_day,
        day_of_week: req.day_of_week,
        cron_expr: req.cron_expr.clone(),
        iana_timezone: req.timezone.clone(),
        maintenance_window_start: mw_start,
        maintenance_window_end: mw_end,
        cooldown_seconds: req.cooldown_seconds,
        daily_limit: req.daily_limit,
    };
    validate_policy_spec(&spec).map_err(|e| map_d29_err(e, request_id.clone()))?;

    let now = svc.rotation.clock().now_utc();
    let sample_entity = cp_core::IpRotationPolicyEntity {
        id: IpRotationPolicyId(Uuid::nil()),
        instance_id: instance_ids[0],
        tenant_user_id: auth.principal.user_id,
        cloud_account_id: cp_core::AccountId(Uuid::nil()),
        resource_generation: 1,
        is_enabled: req.enabled,
        interval_mode: req.interval_mode,
        interval_hours: req.every_n_hours,
        time_of_day: req.time_of_day,
        day_of_week: req.day_of_week,
        cron_expr: req.cron_expr.clone(),
        iana_timezone: req.timezone.clone(),
        maintenance_window_start: mw_start,
        maintenance_window_end: mw_end,
        cooldown_seconds: req.cooldown_seconds,
        daily_limit: req.daily_limit,
        policy_version: 1,
        next_run_at: None,
        last_rotated_at: None,
    };
    let next_run_at = compute_policy_next_run(&sample_entity, now)
        .map_err(|e| map_d29_err(e, request_id.clone()))?;

    let inputs: Vec<UpsertIpRotationPolicyInput> = instance_ids
        .iter()
        .map(|&iid| UpsertIpRotationPolicyInput {
            instance_id: iid,
            is_enabled: req.enabled,
            interval_mode: req.interval_mode,
            interval_hours: req.every_n_hours,
            time_of_day: req.time_of_day,
            day_of_week: req.day_of_week,
            cron_expr: req.cron_expr.clone(),
            iana_timezone: req.timezone.clone(),
            maintenance_window_start: mw_start,
            maintenance_window_end: mw_end,
            cooldown_seconds: req.cooldown_seconds,
            daily_limit: req.daily_limit,
            next_run_at,
        })
        .collect();

    let scope_refs: Vec<ResourceGenerationRef> = instance_ids
        .iter()
        .map(|i| ResourceGenerationRef {
            resource_type: ResourceKind::Instance,
            resource_id: i.0.to_string(),
            generation: 0,
        })
        .collect();
    let scope_digest = compute_target_scope_digest(&scope_refs)
        .map_err(|e| ApiError::new(e, request_id.clone()))?;
    let digest_str = canonical_request_digest(
        ACTION_IP_ROTATION_POLICY_CREATE,
        Some(&scope_digest),
        &raw_body,
    )
    .map_err(|e| ApiError::new(e, request_id.clone()))?;
    let request_digest =
        digest_str_to_bytes(&digest_str).map_err(|e| ApiError::new(e, request_id.clone()))?;

    let spec = SyncCommandSpec {
        principal: auth.principal.clone(),
        request_id: request_id.clone(),
        idempotency_key: idem_key,
        action: ACTION_IP_ROTATION_POLICY_CREATE.to_string(),
        request_digest,
        cloud_account_id: None,
        beneficiary_user_id: Some(auth.principal.user_id),
        region: None,
        source_ip: auth.source_ip,
        bypass_maintenance_gate: false,
        allow_readonly_self_service: false,
        accepted_api_scopes: vec!["automation:write", "automation", "instances:write", "*"],
        audit_action: Some(ACTION_IP_ROTATION_POLICY_CREATE.to_string()),
    };

    let principal = auth.principal.clone();
    let repo = svc.repo.clone();
    let all_instance_ids: Vec<String> = instance_ids.iter().map(|i| i.0.to_string()).collect();

    let outcome = svc
        .bus
        .execute_sync_command(spec, move || async move {
            let created = repo.upsert_policies_atomic(&principal, &inputs).await?;
            let primary = created
                .first()
                .ok_or_else(|| CoreError::new(ErrorCode::InternalError, "no policy created"))?;
            let dto = IpRotationPolicyDto::from_record(primary, Some(all_instance_ids));
            Ok((StatusCode::CREATED.as_u16(), dto))
        })
        .await
        .map_err(|e| map_d29_err(e, request_id.clone()))?;

    Ok(sync_outcome_to_response(outcome, &request_id))
}

async fn update_ip_rotation_policy(
    auth: AuthContext,
    ExtractedRequestId(request_id): ExtractedRequestId,
    OptionalIdempotencyKey(idem_key): OptionalIdempotencyKey,
    Path(id_raw): Path<String>,
    maybe_svc: Option<Extension<Arc<D29HttpServices>>>,
    body_res: Result<Json<Value>, JsonRejection>,
) -> Result<Response, ApiError> {
    auth.require_can_mutate()
        .map_err(|e| ApiError::new(e, request_id.clone()))?;
    require_write_scope(&auth, &request_id)?;
    let svc = require_services(maybe_svc, &request_id)?;

    let policy_id = IpRotationPolicyId(parse_uuid_param(&id_raw, "id", &request_id)?);
    let (raw_body, req): (Value, UpdateIpRotationPolicyHttpRequest) =
        parse_json_body(body_res, &request_id)?;

    let mw_update = match req.maintenance_window {
        Some(Some(ref raw)) if !raw.trim().is_empty() => {
            let (s, e) =
                parse_maintenance_window(raw).map_err(|e| map_d29_err(e, request_id.clone()))?;
            (Some(Some(s)), Some(Some(e)))
        }
        Some(Some(_)) | Some(None) => (Some(None), Some(None)),
        None => (None, None),
    };

    let existing = svc
        .repo
        .get_policy(&auth.principal, policy_id)
        .await
        .map_err(|e| map_d29_err(e, request_id.clone()))?
        .ok_or_else(|| ApiError::not_found(request_id.clone(), "IP rotation policy not found"))?;

    let merged_spec = PolicyScheduleSpec {
        is_enabled: req.enabled.unwrap_or(existing.is_enabled),
        interval_mode: req.interval_mode.unwrap_or(existing.interval_mode),
        interval_hours: req.every_n_hours.unwrap_or(existing.interval_hours),
        time_of_day: req.time_of_day.unwrap_or(existing.time_of_day),
        day_of_week: req.day_of_week.unwrap_or(existing.day_of_week),
        cron_expr: req.cron_expr.clone().unwrap_or(existing.cron_expr.clone()),
        iana_timezone: req
            .timezone
            .clone()
            .unwrap_or(existing.iana_timezone.clone()),
        maintenance_window_start: mw_update.0.unwrap_or(existing.maintenance_window_start),
        maintenance_window_end: mw_update.1.unwrap_or(existing.maintenance_window_end),
        cooldown_seconds: req.cooldown_seconds.unwrap_or(existing.cooldown_seconds),
        daily_limit: req.daily_limit.unwrap_or(existing.daily_limit),
    };
    validate_policy_spec(&merged_spec).map_err(|e| map_d29_err(e, request_id.clone()))?;

    let now = svc.rotation.clock().now_utc();
    let next_run_at = compute_policy_next_run(
        &cp_core::IpRotationPolicyEntity {
            id: existing.id,
            instance_id: existing.instance_id,
            tenant_user_id: existing.tenant_user_id,
            cloud_account_id: existing.cloud_account_id,
            resource_generation: existing.resource_generation,
            is_enabled: merged_spec.is_enabled,
            interval_mode: merged_spec.interval_mode,
            interval_hours: merged_spec.interval_hours,
            time_of_day: merged_spec.time_of_day,
            day_of_week: merged_spec.day_of_week,
            cron_expr: merged_spec.cron_expr.clone(),
            iana_timezone: merged_spec.iana_timezone.clone(),
            maintenance_window_start: merged_spec.maintenance_window_start,
            maintenance_window_end: merged_spec.maintenance_window_end,
            cooldown_seconds: merged_spec.cooldown_seconds,
            daily_limit: merged_spec.daily_limit,
            policy_version: existing.policy_version,
            next_run_at: existing.next_run_at,
            last_rotated_at: existing.last_rotated_at,
        },
        now,
    )
    .map_err(|e| map_d29_err(e, request_id.clone()))?;

    let update_input = UpdateIpRotationPolicyInput {
        is_enabled: req.enabled,
        interval_mode: req.interval_mode,
        interval_hours: req.every_n_hours,
        time_of_day: req.time_of_day,
        day_of_week: req.day_of_week,
        cron_expr: req.cron_expr,
        iana_timezone: req.timezone,
        maintenance_window_start: mw_update.0,
        maintenance_window_end: mw_update.1,
        cooldown_seconds: req.cooldown_seconds,
        daily_limit: req.daily_limit,
        next_run_at: Some(next_run_at),
        expected_version: req.expected_version,
    };

    let digest_str = canonical_request_digest(
        ACTION_IP_ROTATION_POLICY_UPDATE,
        Some(&policy_id.0.to_string()),
        &raw_body,
    )
    .map_err(|e| ApiError::new(e, request_id.clone()))?;
    let request_digest =
        digest_str_to_bytes(&digest_str).map_err(|e| ApiError::new(e, request_id.clone()))?;

    let spec = SyncCommandSpec {
        principal: auth.principal.clone(),
        request_id: request_id.clone(),
        idempotency_key: idem_key,
        action: ACTION_IP_ROTATION_POLICY_UPDATE.to_string(),
        request_digest,
        cloud_account_id: Some(existing.cloud_account_id),
        beneficiary_user_id: Some(existing.tenant_user_id),
        region: None,
        source_ip: auth.source_ip,
        bypass_maintenance_gate: false,
        allow_readonly_self_service: false,
        accepted_api_scopes: vec!["automation:write", "automation", "instances:write", "*"],
        audit_action: Some(ACTION_IP_ROTATION_POLICY_UPDATE.to_string()),
    };

    let principal = auth.principal.clone();
    let repo = svc.repo.clone();
    let outcome = svc
        .bus
        .execute_sync_command(spec, move || async move {
            let updated = repo
                .update_policy(&principal, policy_id, update_input)
                .await?
                .ok_or_else(|| {
                    CoreError::new(ErrorCode::NotFound, "IP rotation policy not found")
                })?;
            Ok((
                StatusCode::OK.as_u16(),
                IpRotationPolicyDto::from_record(&updated, None),
            ))
        })
        .await
        .map_err(|e| map_d29_err(e, request_id.clone()))?;

    Ok(sync_outcome_to_response(outcome, &request_id))
}

async fn delete_ip_rotation_policy(
    auth: AuthContext,
    ExtractedRequestId(request_id): ExtractedRequestId,
    OptionalIdempotencyKey(idem_key): OptionalIdempotencyKey,
    Path(id_raw): Path<String>,
    maybe_svc: Option<Extension<Arc<D29HttpServices>>>,
) -> Result<Response, ApiError> {
    auth.require_can_mutate()
        .map_err(|e| ApiError::new(e, request_id.clone()))?;
    require_write_scope(&auth, &request_id)?;
    let svc = require_services(maybe_svc, &request_id)?;

    let policy_id = IpRotationPolicyId(parse_uuid_param(&id_raw, "id", &request_id)?);

    let digest_str = canonical_request_digest(
        ACTION_IP_ROTATION_POLICY_DELETE,
        Some(&policy_id.0.to_string()),
        &json!({}),
    )
    .map_err(|e| ApiError::new(e, request_id.clone()))?;
    let request_digest =
        digest_str_to_bytes(&digest_str).map_err(|e| ApiError::new(e, request_id.clone()))?;

    let spec = SyncCommandSpec {
        principal: auth.principal.clone(),
        request_id: request_id.clone(),
        idempotency_key: idem_key,
        action: ACTION_IP_ROTATION_POLICY_DELETE.to_string(),
        request_digest,
        cloud_account_id: None,
        beneficiary_user_id: None,
        region: None,
        source_ip: auth.source_ip,
        bypass_maintenance_gate: false,
        allow_readonly_self_service: false,
        accepted_api_scopes: vec!["automation:write", "automation", "instances:write", "*"],
        audit_action: Some(ACTION_IP_ROTATION_POLICY_DELETE.to_string()),
    };

    let principal = auth.principal.clone();
    let repo = svc.repo.clone();
    let outcome = svc
        .bus
        .execute_sync_command(spec, move || async move {
            let deleted = repo.delete_policy(&principal, policy_id).await?;
            if !deleted {
                return Err(CoreError::new(
                    ErrorCode::NotFound,
                    "IP rotation policy not found",
                ));
            }
            Ok((StatusCode::OK.as_u16(), json!({ "deleted": true })))
        })
        .await
        .map_err(|e| map_d29_err(e, request_id.clone()))?;

    Ok(sync_outcome_to_response(outcome, &request_id))
}

async fn rotate_instance_ip(
    auth: AuthContext,
    ExtractedRequestId(request_id): ExtractedRequestId,
    OptionalIdempotencyKey(idem_key): OptionalIdempotencyKey,
    Path(id_raw): Path<String>,
    maybe_svc: Option<Extension<Arc<D29HttpServices>>>,
    maybe_body: Option<Json<RotateIpHttpRequest>>,
) -> Result<Response, ApiError> {
    auth.require_can_mutate()
        .map_err(|e| ApiError::new(e, request_id.clone()))?;
    require_write_scope(&auth, &request_id)?;
    let svc = require_services(maybe_svc, &request_id)?;

    let instance_id = InstanceId(parse_uuid_param(&id_raw, "id", &request_id)?);
    let body = maybe_body.map(|Json(b)| b).unwrap_or_default();

    let mut params = serde_json::Map::new();
    if let Some(ref reason) = body.reason {
        params.insert("reason".to_string(), json!(reason));
    }
    if let Some(cooldown) = body.override_cooldown_seconds {
        params.insert("override_cooldown_seconds".to_string(), json!(cooldown));
    }
    let params_val = Value::Object(params);

    // Load authz + preflight snapshot (returns 404 for missing/cross-tenant, 403 for missing grant,
    // 422 for static IP / IPv6-only, 409 for non-running / locks / cooldown / daily / concurrency).
    // First check readonly idempotency replay so valid replays succeed cleanly even if state changed.
    let preflight_ctx = svc
        .rotation
        .preflight_check_for_principal(
            &auth.principal,
            instance_id,
            body.expected_generation,
            RotationTriggerKind::Manual,
            body.override_cooldown_seconds,
        )
        .await;

    let effective_gen = match (&preflight_ctx, body.expected_generation) {
        (Ok(ctx), _) => ctx.instance.resource_generation,
        (Err(_), Some(g)) => g,
        (Err(_), None) => svc
            .repo
            .load_rotation_preflight_context_principal(
                &auth.principal,
                instance_id,
                svc.rotation.clock().now_utc(),
            )
            .await
            .ok()
            .flatten()
            .map(|c| c.instance.resource_generation)
            .unwrap_or(1),
    };

    if let Some(ref k) = idem_key {
        let mut check_payload = match params_val.as_object() {
            Some(m) => m.clone(),
            None => serde_json::Map::new(),
        };
        check_payload.insert("instance_id".to_string(), json!(instance_id.0));
        check_payload.insert("priority_lane".to_string(), json!("interactive"));
        let target_ref = ResourceGenerationRef {
            resource_type: ResourceKind::Instance,
            resource_id: instance_id.0.to_string(),
            generation: effective_gen,
        };
        let dig = canonical_params_digest(&json!({
            "action": "rotate_ip",
            "target_resources": [target_ref],
            "payload": Value::Object(check_payload),
        }))
        .and_then(|s| digest_str_to_bytes(&s))
        .map_err(|e| ApiError::new(e, request_id.clone()))?;

        let idem_in = PgIdempotencyInput {
            actor_user_id: auth.principal.user_id,
            action_type: "rotate_ip",
            key: &k.0,
            request_digest: &dig,
            now: svc.rotation.clock().now_utc(),
        };
        match svc
            .c06_repo
            .check_idempotency_readonly(&idem_in)
            .await
            .map_err(|e| ApiError::new(e, request_id.clone()))?
        {
            PgIdempotencyAcquire::Replay {
                http_status,
                response_body,
            } => {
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
            PgIdempotencyAcquire::Proceed => {}
        }
    }

    preflight_ctx.map_err(|e| map_d29_err(e, request_id.clone()))?;

    let outcome = svc
        .bus
        .dispatch_instance_action(InstanceActionCommand {
            principal: auth.principal,
            request_id: request_id.clone(),
            idempotency_key: idem_key,
            confirmation_token: None,
            source_ip: auth.source_ip,
            action: "rotate_ip".to_string(),
            instance_id,
            expected_generation: effective_gen,
            expected_arn: None,
            dedupe_key: None,
            priority_lane: JobPriorityLane::Interactive,
            notification: None,
            params: params_val,
        })
        .await
        .map_err(|e| map_d29_err(e, request_id.clone()))?;

    let job_id_str = outcome.job_id.map(|j| j.0.to_string());
    let status_url = job_id_str
        .as_deref()
        .map(|jid| format!("/api/v1/jobs/{jid}"))
        .unwrap_or_else(|| format!("/api/v1/instances/{}", instance_id.0));

    let resp_body = serde_json::to_value(AsyncAcceptedDto {
        job_id: job_id_str,
        batch_id: outcome.batch_id.map(|b| b.0.to_string()),
        status: JobState::Queued,
        status_url,
        message: Some("IP rotation job queued".to_string()),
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

async fn retry_instance_rotation_dns(
    auth: AuthContext,
    ExtractedRequestId(request_id): ExtractedRequestId,
    OptionalIdempotencyKey(idem_key): OptionalIdempotencyKey,
    Path(id_raw): Path<String>,
    maybe_svc: Option<Extension<Arc<D29HttpServices>>>,
) -> Result<Response, ApiError> {
    auth.require_can_mutate()
        .map_err(|e| ApiError::new(e, request_id.clone()))?;
    require_write_scope(&auth, &request_id)?;
    let svc = require_services(maybe_svc, &request_id)?;
    let instance_id = InstanceId(parse_uuid_param(&id_raw, "id", &request_id)?);

    let digest_str = canonical_request_digest(
        ACTION_IP_ROTATION_DNS_RETRY,
        Some(&instance_id.0.to_string()),
        &json!({}),
    )
    .map_err(|e| ApiError::new(e, request_id.clone()))?;
    let request_digest =
        digest_str_to_bytes(&digest_str).map_err(|e| ApiError::new(e, request_id.clone()))?;

    let spec = SyncCommandSpec {
        principal: auth.principal.clone(),
        request_id: request_id.clone(),
        idempotency_key: idem_key,
        action: ACTION_IP_ROTATION_DNS_RETRY.to_string(),
        request_digest,
        cloud_account_id: None,
        beneficiary_user_id: None,
        region: None,
        source_ip: auth.source_ip,
        bypass_maintenance_gate: false,
        allow_readonly_self_service: false,
        accepted_api_scopes: vec!["automation:write", "automation", "instances:write", "*"],
        audit_action: Some(ACTION_IP_ROTATION_DNS_RETRY.to_string()),
    };

    let principal = auth.principal.clone();
    let rotation = Arc::clone(&svc.rotation);
    let req_id_clone = request_id.clone();

    let outcome = svc
        .bus
        .execute_sync_command(spec, move || async move {
            let results = rotation
                .retry_pending_dns_sync(&principal, instance_id, req_id_clone)
                .await?;
            Ok((
                StatusCode::OK.as_u16(),
                RetryDnsResponseDto {
                    instance_id: instance_id.0.to_string(),
                    results,
                },
            ))
        })
        .await
        .map_err(|e| map_d29_err(e, request_id.clone()))?;

    Ok(sync_outcome_to_response(outcome, &request_id))
}

async fn list_instance_ip_history(
    auth: AuthContext,
    ExtractedRequestId(request_id): ExtractedRequestId,
    pagination: PaginationParams,
    Path(id_raw): Path<String>,
    maybe_svc: Option<Extension<Arc<D29HttpServices>>>,
) -> Result<Response, ApiError> {
    auth.require_role(&[Role::SuperAdmin, Role::Member, Role::Readonly])
        .map_err(|e| ApiError::new(e, request_id.clone()))?;
    require_read_scope(&auth, &request_id)?;
    let svc = require_services(maybe_svc, &request_id)?;

    let instance_id = InstanceId(parse_uuid_param(&id_raw, "id", &request_id)?);
    let _ = svc
        .repo
        .load_rotation_preflight_context_principal(
            &auth.principal,
            instance_id,
            svc.rotation.clock().now_utc(),
        )
        .await
        .map_err(|e| map_d29_err(e, request_id.clone()))?
        .ok_or_else(|| ApiError::not_found(request_id.clone(), "Instance not found"))?;

    let page = pagination.to_page_request();
    let sort_by = IpHistorySortBy::parse(page.sort_by.as_deref())
        .map_err(|e| map_d29_err(e, request_id.clone()))?;
    let (rows, meta) = svc
        .repo
        .list_instance_ip_history_page(&auth.principal, instance_id, sort_by, &page)
        .await
        .map_err(|e| map_d29_err(e, request_id.clone()))?;
    let items: Vec<IpHistoryItemDto> = rows.into_iter().map(Into::into).collect();
    Ok(json_with_request_id(
        StatusCode::OK,
        PaginatedResponse {
            items,
            pagination: meta,
        },
        &request_id,
    ))
}

async fn list_instance_rotation_runs(
    auth: AuthContext,
    ExtractedRequestId(request_id): ExtractedRequestId,
    Path(id_raw): Path<String>,
    maybe_svc: Option<Extension<Arc<D29HttpServices>>>,
) -> Result<Response, ApiError> {
    auth.require_role(&[Role::SuperAdmin, Role::Member, Role::Readonly])
        .map_err(|e| ApiError::new(e, request_id.clone()))?;
    require_read_scope(&auth, &request_id)?;
    let svc = require_services(maybe_svc, &request_id)?;

    let instance_id = InstanceId(parse_uuid_param(&id_raw, "id", &request_id)?);
    let _ = svc
        .repo
        .load_rotation_preflight_context_principal(
            &auth.principal,
            instance_id,
            svc.rotation.clock().now_utc(),
        )
        .await
        .map_err(|e| map_d29_err(e, request_id.clone()))?
        .ok_or_else(|| ApiError::not_found(request_id.clone(), "Instance not found"))?;

    let rows = svc
        .repo
        .list_instance_rotation_runs(&auth.principal, instance_id, 50)
        .await
        .map_err(|e| map_d29_err(e, request_id.clone()))?;
    let items: Vec<IpRotationRunDto> = rows.into_iter().map(Into::into).collect();
    Ok(json_with_request_id(
        StatusCode::OK,
        json!({ "items": items }),
        &request_id,
    ))
}

async fn create_ip_rotation_batch(
    auth: AuthContext,
    ExtractedRequestId(request_id): ExtractedRequestId,
    OptionalIdempotencyKey(idem_key): OptionalIdempotencyKey,
    maybe_svc: Option<Extension<Arc<D29HttpServices>>>,
    body_res: Result<Json<Value>, JsonRejection>,
) -> Result<Response, ApiError> {
    auth.require_can_mutate()
        .map_err(|e| ApiError::new(e, request_id.clone()))?;
    require_write_scope(&auth, &request_id)?;
    let svc = require_services(maybe_svc, &request_id)?;

    let (raw_body, req): (Value, CreateIpRotationBatchHttpRequest) =
        parse_json_body(body_res, &request_id)?;
    let instance_ids = parse_instance_ids(&req.instance_ids, &request_id)?;

    let scope_refs: Vec<ResourceGenerationRef> = instance_ids
        .iter()
        .map(|i| ResourceGenerationRef {
            resource_type: ResourceKind::Instance,
            resource_id: i.0.to_string(),
            generation: 0,
        })
        .collect();
    let scope_digest = compute_target_scope_digest(&scope_refs)
        .map_err(|e| ApiError::new(e, request_id.clone()))?;
    let digest_str = canonical_request_digest(
        ACTION_IP_ROTATION_BATCH_CREATE,
        Some(&scope_digest),
        &raw_body,
    )
    .map_err(|e| ApiError::new(e, request_id.clone()))?;
    let request_digest =
        digest_str_to_bytes(&digest_str).map_err(|e| ApiError::new(e, request_id.clone()))?;

    let spec = SyncCommandSpec {
        principal: auth.principal.clone(),
        request_id: request_id.clone(),
        idempotency_key: idem_key,
        action: ACTION_IP_ROTATION_BATCH_CREATE.to_string(),
        request_digest,
        cloud_account_id: None,
        beneficiary_user_id: Some(auth.principal.user_id),
        region: None,
        source_ip: auth.source_ip,
        bypass_maintenance_gate: false,
        allow_readonly_self_service: false,
        accepted_api_scopes: vec!["automation:write", "automation", "instances:write", "*"],
        audit_action: Some(ACTION_IP_ROTATION_BATCH_CREATE.to_string()),
    };

    let principal = auth.principal.clone();
    let repo = svc.repo.clone();
    let cooldown_sec = req.cooldown_between_items_sec;
    let outcome = svc
        .bus
        .execute_sync_command(spec, move || async move {
            let (batch, items) = repo
                .create_rotation_batch(&principal, &instance_ids, cooldown_sec)
                .await?;
            Ok((
                StatusCode::CREATED.as_u16(),
                IpRotationBatchDto::from_parts(batch, items),
            ))
        })
        .await
        .map_err(|e| map_d29_err(e, request_id.clone()))?;

    Ok(sync_outcome_to_response(outcome, &request_id))
}

async fn get_ip_rotation_batch(
    auth: AuthContext,
    ExtractedRequestId(request_id): ExtractedRequestId,
    Path(id_raw): Path<String>,
    maybe_svc: Option<Extension<Arc<D29HttpServices>>>,
) -> Result<Response, ApiError> {
    auth.require_role(&[Role::SuperAdmin, Role::Member, Role::Readonly])
        .map_err(|e| ApiError::new(e, request_id.clone()))?;
    require_read_scope(&auth, &request_id)?;
    let svc = require_services(maybe_svc, &request_id)?;

    let batch_id = IpRotationBatchId(parse_uuid_param(&id_raw, "id", &request_id)?);
    let (batch, items) = svc
        .repo
        .get_rotation_batch(&auth.principal, batch_id)
        .await
        .map_err(|e| map_d29_err(e, request_id.clone()))?
        .ok_or_else(|| ApiError::not_found(request_id.clone(), "IP rotation batch not found"))?;

    Ok(json_with_request_id(
        StatusCode::OK,
        IpRotationBatchDto::from_parts(batch, items),
        &request_id,
    ))
}

// ============================================================================
// Helpers
// ============================================================================

fn require_services(
    ext: Option<Extension<Arc<D29HttpServices>>>,
    request_id: &RequestId,
) -> Result<Arc<D29HttpServices>, ApiError> {
    ext.map(|Extension(s)| s).ok_or_else(|| {
        ApiError::service_unavailable(
            request_id.clone(),
            "D29 IP rotation services are not configured",
        )
    })
}

fn require_read_scope(auth: &AuthContext, request_id: &RequestId) -> Result<(), ApiError> {
    if auth.principal.identity_type != AuthIdentityType::ApiToken {
        return Ok(());
    }
    let accepted = [
        "automation:read",
        "automation:write",
        "automation",
        "instances:read",
        "instances:write",
        "*",
    ];
    if accepted.iter().any(|s| auth.principal.has_scope(s)) {
        Ok(())
    } else {
        Err(ApiError::new(
            CoreError::new(
                ErrorCode::Forbidden,
                "missing required API token scope for reading IP rotation resources",
            ),
            request_id.clone(),
        ))
    }
}

fn require_write_scope(auth: &AuthContext, request_id: &RequestId) -> Result<(), ApiError> {
    if auth.principal.identity_type != AuthIdentityType::ApiToken {
        return Ok(());
    }
    let accepted = ["automation:write", "automation", "instances:write", "*"];
    if accepted.iter().any(|s| auth.principal.has_scope(s)) {
        Ok(())
    } else {
        Err(ApiError::new(
            CoreError::new(
                ErrorCode::Forbidden,
                "missing required API token scope for mutating IP rotation resources",
            ),
            request_id.clone(),
        ))
    }
}

fn parse_json_body<T: serde::de::DeserializeOwned>(
    res: Result<Json<Value>, JsonRejection>,
    req_id: &RequestId,
) -> Result<(Value, T), ApiError> {
    let Json(raw) = res.map_err(|rej| {
        ApiError::validation(
            req_id.clone(),
            format!("invalid JSON body: {rej}"),
            vec![ErrorDetail {
                field: "body".to_string(),
                reason: "malformed or unparseable JSON".to_string(),
                code: Some("INVALID_JSON".to_string()),
            }],
        )
    })?;
    let parsed: T = serde_json::from_value(raw.clone()).map_err(|e| {
        ApiError::validation(
            req_id.clone(),
            format!("invalid request payload: {e}"),
            vec![ErrorDetail {
                field: "body".to_string(),
                reason: e.to_string(),
                code: Some("INVALID_PAYLOAD".to_string()),
            }],
        )
    })?;
    Ok((raw, parsed))
}

fn parse_uuid_param(raw: &str, field: &str, request_id: &RequestId) -> Result<Uuid, ApiError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 128 {
        return Err(ApiError::validation(
            request_id.clone(),
            format!("invalid {field}"),
            vec![ErrorDetail {
                field: field.to_string(),
                reason: "invalid UUID length".to_string(),
                code: Some("INVALID_UUID".to_string()),
            }],
        ));
    }
    Uuid::parse_str(trimmed).map_err(|_| {
        ApiError::not_found(request_id.clone(), format!("{field} '{trimmed}' not found"))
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
                reason: "minItems = 1".to_string(),
                code: Some("EMPTY_INSTANCE_IDS".to_string()),
            }],
        ));
    }
    let mut seen = HashSet::with_capacity(raw_ids.len());
    let mut out = Vec::with_capacity(raw_ids.len());
    for raw in raw_ids {
        let uuid = Uuid::parse_str(raw.trim()).map_err(|_| {
            ApiError::validation(
                request_id.clone(),
                format!("invalid instance UUID: {raw}"),
                vec![ErrorDetail {
                    field: "instance_ids".to_string(),
                    reason: "each entry must be a valid UUID".to_string(),
                    code: Some("INVALID_UUID".to_string()),
                }],
            )
        })?;
        let iid = InstanceId(uuid);
        if seen.insert(iid) {
            out.push(iid);
        }
    }
    Ok(out)
}

fn json_with_request_id<T: Serialize>(
    status: StatusCode,
    payload: T,
    request_id: &RequestId,
) -> Response {
    let mut resp = (status, Json(payload)).into_response();
    set_request_id_header(resp.headers_mut(), request_id);
    resp
}

fn map_d29_err(err: CoreError, request_id: RequestId) -> ApiError {
    const SPECIFIC_CODES: &[&str] = &[
        "STATIC_IP_ATTACHED",
        "IPV6_ONLY_UNSUPPORTED",
        "INSTANCE_NOT_RUNNING",
        "BREAKER_LOCKED",
        "MANUAL_STOP_LOCKED",
        "MAINTENANCE_LOCKED",
        "COOLDOWN_ACTIVE",
        "DAILY_LIMIT_EXCEEDED",
        "CONCURRENCY_LIMIT_REACHED",
        "OUTSIDE_MAINTENANCE_WINDOW",
        "VERSION_CONFLICT",
    ];
    for detail in &err.details {
        if let Some(ref c) = detail.code {
            if SPECIFIC_CODES.contains(&c.as_str()) {
                return ApiError::new(err.clone(), request_id).with_code(c.clone());
            }
        }
        if SPECIFIC_CODES.contains(&detail.reason.as_str()) {
            return ApiError::new(err.clone(), request_id).with_code(detail.reason.clone());
        }
    }
    if err.code == ErrorCode::BreakerLocked {
        return ApiError::new(err, request_id)
            .with_status(StatusCode::CONFLICT)
            .with_code("BREAKER_LOCKED");
    }
    ApiError::new(err, request_id)
}
