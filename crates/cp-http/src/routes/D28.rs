//! Task D28: Traffic protection rules, shared-pool auto-destroy grants, circuit-breaker locks,
//! safe unlock, and cross-month controlled start HTTP routes (`TRF-02`, `TRF-03`, `NET-03`).

use crate::common::{
    canonical_params_digest_str, canonical_request_digest, compute_target_scope_digest,
    digest_str_to_bytes, require_recent_reauth, set_request_id_header, ApiError, AppState,
    AuthContext, ExtractedRequestId, OptionalConfirmationToken, OptionalIdempotencyKey,
    PaginationParams,
};
use crate::routes::c12::{sync_outcome_to_response, C12CommandDeps};
use axum::{
    extract::{Extension, Path, Query},
    http::StatusCode,
    response::{IntoResponse, Response},
    routing::{get, post, put},
    Json, Router,
};
use chrono::{DateTime, Utc};
use cp_core::{
    AccountId, AuthIdentityType, AuthPrincipal, BreakerLockId, BreakerLockStatus, Clock, CoreError,
    CoreResult, ErrorCode, InstanceId, JobState, PaginationMeta, RequestId, Role, SortDir,
    TrafficPoolAutoDestroyGrantEntity, TrafficRuleActionMode, TrafficRuleId, TrafficScopeType,
    TrafficSelectionOrder, TrafficTierThresholdKind, UserId,
};
use cp_db::{
    db::DbPools,
    repos::c02::C02Repo,
    repos::d28::{
        BreakerLockRecord, D28Repo, TrafficRuleRecord, TrafficRuleTierInput,
        UpsertTrafficRuleInput, EMERGENCY_CHANNEL_MISSING_CODE,
    },
};
use cp_domain::authz::{C02AuthzService, RevocationBroadcaster};
use cp_domain::policies::traffic::{
    SafeUnlockRequest, TrafficPolicyService, DEFAULT_COUNTDOWN_MINUTES, DEFAULT_STALE_AFTER_SECONDS,
};
use cp_jobs::commands::{PgCommandBus, SyncCommandSpec};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::sync::Arc;
use uuid::Uuid;

pub const ACTION_TRAFFIC_RULE_CREATE: &str = "traffic_rule.create";
pub const ACTION_TRAFFIC_RULE_UPDATE: &str = "traffic_rule.update";
pub const ACTION_TRAFFIC_RULE_DELETE: &str = "traffic_rule.delete";
pub const ACTION_POOL_AUTO_DESTROY_GRANT: &str = "traffic_pool.auto_destroy_grant";
pub const ACTION_BREAKER_UNLOCK: &str = "traffic_breaker.unlock";
pub const ACTION_CONTROLLED_START: &str = "traffic_breaker.controlled_start";

/// Runtime services injected via Axum `Extension<Arc<D28HttpServices>>`.
#[derive(Clone)]
pub struct D28HttpServices {
    pub policy: Arc<TrafficPolicyService>,
    pub authz: Arc<C02AuthzService>,
    pub bus: Arc<PgCommandBus>,
}

impl std::fmt::Debug for D28HttpServices {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("D28HttpServices").finish()
    }
}

impl D28HttpServices {
    #[must_use]
    pub fn new(
        policy: Arc<TrafficPolicyService>,
        authz: Arc<C02AuthzService>,
        bus: Arc<PgCommandBus>,
    ) -> Self {
        Self { policy, authz, bus }
    }

    #[must_use]
    pub fn from_pools(pools: &DbPools, clock: Arc<dyn Clock>) -> Self {
        let repo = D28Repo::with_pools(pools.app.clone(), pools.system.clone());
        let policy = Arc::new(TrafficPolicyService::new(repo, Arc::clone(&clock)));
        let c02_repo = C02Repo::new(pools.app.clone()).with_system_pool(pools.system.clone());
        let authz = Arc::new(C02AuthzService::new(
            c02_repo,
            RevocationBroadcaster::default(),
        ));
        let bus = Arc::new(PgCommandBus::from_pools(pools).with_clock(clock));
        Self { policy, authz, bus }
    }

    #[must_use]
    pub fn with_bus(mut self, bus: Arc<PgCommandBus>) -> Self {
        self.bus = bus;
        self
    }

    #[must_use]
    pub fn with_authz(mut self, authz: Arc<C02AuthzService>) -> Self {
        self.authz = authz;
        self
    }
}

// ============================================================================
// OpenAPI & Route DTOs
// ============================================================================

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct TrafficThresholdTierDto {
    pub tier_order: i16,
    pub threshold_kind: TrafficTierThresholdKind,
    pub threshold_value: i64,
    #[serde(default)]
    pub reserve_bytes: i64,
    pub action_mode: TrafficRuleActionMode,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub delay_after_stop_minutes: Option<i32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cooldown_seconds: Option<i32>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct TrafficRuleDto {
    pub id: String,
    pub scope_type: TrafficScopeType,
    pub scope_id: String,
    pub enabled: bool,
    pub version: i64,
    pub tiers: Vec<TrafficThresholdTierDto>,
    pub auto_destroy_enabled: bool,
    pub countdown_minutes: i32,
    pub max_affected_instances: Option<i32>,
    pub selection_order: Option<TrafficSelectionOrder>,
    pub excluded_instance_ids: Vec<String>,
    pub accelerate_collection: bool,
    pub block_create_on_exceed: bool,
    pub authorized_instance_ids: Vec<String>,
    pub action_mode: TrafficRuleActionMode,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub control_limit_bytes: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub admin_ceiling_bytes: Option<i64>,
    pub reserve_bytes: i64,
    pub consecutive_required: i16,
    pub stale_after_seconds: i32,
}

impl TrafficRuleDto {
    #[must_use]
    pub fn from_record(rec: TrafficRuleRecord) -> Self {
        let auto_destroy_enabled = rec.auto_destroy_enabled();
        let e = rec.entity;
        let scope_id = match e.scope_type {
            TrafficScopeType::Instance => e
                .instance_id
                .map_or_else(|| e.id.0.to_string(), |i| i.0.to_string()),
            TrafficScopeType::User => e
                .tenant_user_id
                .map_or_else(|| e.id.0.to_string(), |u| u.0.to_string()),
            TrafficScopeType::SharedPool => rec.pool_ledger_id.map_or_else(
                || {
                    format!(
                        "{}:{}:{}",
                        e.cloud_account_id.map_or(Uuid::nil(), |a| a.0),
                        e.region.as_deref().unwrap_or(""),
                        e.equivalence_group_key.as_deref().unwrap_or("")
                    )
                },
                |pid| pid.to_string(),
            ),
        };
        let primary_action_mode = e
            .tiers
            .iter()
            .rev()
            .find(|t| t.enabled)
            .or_else(|| e.tiers.last())
            .map_or(TrafficRuleActionMode::NotifyOnly, |t| t.action_mode);
        let delay_mins = e.post_stop_destroy_delay_sec.map(|s| s / 60);

        let tiers = e
            .tiers
            .into_iter()
            .map(|t| TrafficThresholdTierDto {
                tier_order: t.tier_order,
                threshold_kind: t.threshold_kind,
                threshold_value: t.threshold_value,
                reserve_bytes: e.reserve_bytes,
                action_mode: t.action_mode,
                enabled: t.enabled,
                delay_after_stop_minutes: if t.action_mode
                    == TrafficRuleActionMode::StopThenDelayDestroy
                {
                    delay_mins
                } else {
                    None
                },
                cooldown_seconds: None,
            })
            .collect();

        Self {
            id: e.id.0.to_string(),
            scope_type: e.scope_type,
            scope_id,
            enabled: e.enabled,
            version: e.policy_version,
            tiers,
            auto_destroy_enabled,
            countdown_minutes: e.countdown_minutes,
            max_affected_instances: e.max_affected_instances,
            selection_order: e.selection_order,
            excluded_instance_ids: e
                .excluded_instance_ids
                .into_iter()
                .map(|i| i.0.to_string())
                .collect(),
            accelerate_collection: e.accelerate_collection,
            block_create_on_exceed: e.block_create_on_exceed,
            authorized_instance_ids: rec
                .authorized_instance_ids
                .into_iter()
                .map(|i| i.0.to_string())
                .collect(),
            action_mode: primary_action_mode,
            control_limit_bytes: e.control_limit_bytes,
            admin_ceiling_bytes: e.admin_ceiling_bytes,
            reserve_bytes: e.reserve_bytes,
            consecutive_required: e.consecutive_required,
            stale_after_seconds: e.stale_after_seconds,
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CreateTrafficRuleRequestDto {
    pub scope_type: TrafficScopeType,
    pub scope_id: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
    pub tiers: Vec<TrafficThresholdTierDto>,
    #[serde(default)]
    pub auto_destroy_enabled: bool,
    #[serde(default = "default_countdown_minutes")]
    pub countdown_minutes: i32,
    pub max_affected_instances: Option<i32>,
    pub selection_order: Option<TrafficSelectionOrder>,
    #[serde(default)]
    pub excluded_instance_ids: Vec<String>,
    #[serde(default)]
    pub accelerate_collection: bool,
    #[serde(default)]
    pub block_create_on_exceed: bool,
    #[serde(default)]
    pub authorized_instance_ids: Vec<String>,
    pub action_mode: Option<TrafficRuleActionMode>,
    pub control_limit_bytes: Option<i64>,
    pub admin_ceiling_bytes: Option<i64>,
    #[serde(default)]
    pub reserve_bytes: i64,
    pub consecutive_required: Option<i16>,
    pub stale_after_seconds: Option<i32>,
    pub snapshot_before_destroy: Option<bool>,
    pub post_stop_destroy_delay_sec: Option<i32>,
    pub cloud_account_id: Option<String>,
    pub region: Option<String>,
    pub equivalence_group_key: Option<String>,
}

#[derive(Clone, Debug, Default, Deserialize)]
pub struct ListRulesQuery {
    pub scope_type: Option<TrafficScopeType>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ListTrafficRulesResponse {
    pub items: Vec<TrafficRuleDto>,
    pub pagination: PaginationMeta,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PoolAutoDestroyGrantDto {
    pub id: String,
    pub traffic_rule_id: String,
    pub instance_id: String,
    pub tenant_user_id: String,
    pub cloud_account_id: String,
    pub resource_generation: i64,
    pub authorized: bool,
    pub authorized_by_user_id: String,
    pub authorized_at: DateTime<Utc>,
    pub revoked_at: Option<DateTime<Utc>>,
}

impl From<TrafficPoolAutoDestroyGrantEntity> for PoolAutoDestroyGrantDto {
    fn from(g: TrafficPoolAutoDestroyGrantEntity) -> Self {
        Self {
            id: g.id.0.to_string(),
            traffic_rule_id: g.traffic_rule_id.0.to_string(),
            instance_id: g.instance_id.0.to_string(),
            tenant_user_id: g.tenant_user_id.0.to_string(),
            cloud_account_id: g.cloud_account_id.0.to_string(),
            resource_generation: g.resource_generation,
            authorized: g.authorized,
            authorized_by_user_id: g.authorized_by_user_id.0.to_string(),
            authorized_at: g.authorized_at,
            revoked_at: g.revoked_at,
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SetPoolAutoDestroyGrantRequestDto {
    pub instance_id: Option<String>,
    #[serde(default = "default_true")]
    pub authorized: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ListPoolGrantsResponse {
    pub rule_id: String,
    pub items: Vec<PoolAutoDestroyGrantDto>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct BreakerLockDto {
    pub id: String,
    pub instance_id: String,
    pub rule_id: String,
    pub period: String,
    pub reason: String,
    pub evidence_used_bytes: i64,
    pub evidence_threshold_bytes: i64,
    pub status: BreakerLockStatus,
    pub locked_at: DateTime<Utc>,
    pub released_at: Option<DateTime<Utc>>,
}

impl From<BreakerLockRecord> for BreakerLockDto {
    fn from(b: BreakerLockRecord) -> Self {
        let period = b.billing_period_month.format("%Y-%m").to_string();
        let rule_id = b.rule_id_str();
        let reason = b.reason_str();
        let evidence_used_bytes = b.evidence_used_bytes();
        let evidence_threshold_bytes = b.evidence_threshold_bytes();
        let locked_at = b.tripped_at.unwrap_or(b.created_at);
        Self {
            id: b.id.0.to_string(),
            instance_id: b
                .instance_id
                .map_or_else(|| "pool".to_string(), |i| i.0.to_string()),
            rule_id,
            period,
            reason,
            evidence_used_bytes,
            evidence_threshold_bytes,
            status: b.lock_status,
            locked_at,
            released_at: b.released_at,
        }
    }
}

#[derive(Clone, Debug, Default, Deserialize)]
pub struct ListBreakersQuery {
    pub status: Option<BreakerLockStatus>,
    pub instance_id: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ListBreakerLocksResponse {
    pub items: Vec<BreakerLockDto>,
    pub pagination: PaginationMeta,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
pub struct ReleaseBreakerRequestDto {
    #[serde(default)]
    pub reason: Option<String>,
    #[serde(default)]
    pub new_control_limit_bytes: Option<i64>,
    #[serde(default)]
    pub threshold_adjusted: bool,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
pub struct ControlledStartRequestDto {
    #[serde(default)]
    pub reason: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ControlledStartAcceptedDto {
    pub job_id: Option<String>,
    pub batch_id: Option<String>,
    pub status: JobState,
    pub status_url: String,
    pub message: Option<String>,
    pub permit_id: String,
    pub breaker_lock_id: String,
    pub lock_status: BreakerLockStatus,
}

const fn default_true() -> bool {
    true
}

const fn default_countdown_minutes() -> i32 {
    DEFAULT_COUNTDOWN_MINUTES
}

// ============================================================================
// Router
// ============================================================================

/// Mount all D28 traffic protection rules, pool auto-destroy grants, and breaker routes under `/api/v1`.
pub fn router() -> Router<AppState> {
    Router::new()
        .route(
            "/traffic/rules",
            get(list_traffic_rules).post(create_traffic_rule),
        )
        .route(
            "/traffic/rules/{id}",
            get(get_traffic_rule)
                .patch(update_traffic_rule)
                .delete(delete_traffic_rule),
        )
        .route(
            "/traffic/pools/{id}/auto-destroy-grants",
            get(list_pool_auto_destroy_grants)
                .post(upsert_pool_auto_destroy_grant)
                .put(upsert_pool_auto_destroy_grant),
        )
        .route(
            "/traffic/pools/{id}/auto-destroy-grants/{instance_id}",
            put(upsert_pool_auto_destroy_grant_for_instance).delete(revoke_pool_auto_destroy_grant),
        )
        .route("/traffic/breaker-locks", get(list_breaker_locks))
        .route("/traffic/breaker-locks/{id}", get(get_breaker_lock))
        .route(
            "/traffic/breaker-locks/{id}/release",
            post(release_breaker_lock),
        )
        .route(
            "/traffic/breaker-locks/{id}/controlled-start",
            post(issue_controlled_start),
        )
        .route("/traffic/breakers", get(list_breaker_locks))
        .route("/traffic/breakers/{id}", get(get_breaker_lock))
        .route("/traffic/breakers/{id}/unlock", post(release_breaker_lock))
        .route("/traffic/breakers/{id}/release", post(release_breaker_lock))
        .route(
            "/traffic/breakers/{id}/controlled-start",
            post(issue_controlled_start),
        )
}

pub fn router_with_services(services: Arc<D28HttpServices>) -> Router<AppState> {
    router().layer(Extension(services))
}

// ============================================================================
// Handlers
// ============================================================================

async fn list_traffic_rules(
    auth: AuthContext,
    ExtractedRequestId(request_id): ExtractedRequestId,
    pagination: PaginationParams,
    Query(query): Query<ListRulesQuery>,
    maybe_svc: Option<Extension<Arc<D28HttpServices>>>,
) -> Result<Response, ApiError> {
    auth.require_role(&[Role::SuperAdmin, Role::Member, Role::Readonly])
        .map_err(|e| ApiError::new(e, request_id.clone()))?;
    require_api_scope(&auth, &["traffic:read", "read", "admin", "*"], &request_id)?;
    let svc = require_services(maybe_svc, &request_id)?;

    let resolved = pagination
        .resolve_sort(&["id", "scope_type"], "id", "id")
        .map_err(|e| ApiError::new(e, request_id.clone()))?;
    let page = pagination.to_page_request();

    let (items, meta) = svc
        .policy
        .repo()
        .list_rules(
            &auth.principal,
            query.scope_type,
            &resolved.sort_by,
            match resolved.sort_dir {
                SortDir::Asc => "asc",
                SortDir::Desc => "desc",
            },
            page.cursor.as_deref(),
            page.limit,
        )
        .await
        .map_err(|e| map_d28_err(e, request_id.clone()))?;

    let dtos: Vec<TrafficRuleDto> = items.into_iter().map(TrafficRuleDto::from_record).collect();
    Ok(json_with_request_id(
        StatusCode::OK,
        ListTrafficRulesResponse {
            items: dtos,
            pagination: meta,
        },
        &request_id,
    ))
}

async fn get_traffic_rule(
    auth: AuthContext,
    ExtractedRequestId(request_id): ExtractedRequestId,
    Path(id): Path<String>,
    maybe_svc: Option<Extension<Arc<D28HttpServices>>>,
) -> Result<Response, ApiError> {
    auth.require_role(&[Role::SuperAdmin, Role::Member, Role::Readonly])
        .map_err(|e| ApiError::new(e, request_id.clone()))?;
    require_api_scope(&auth, &["traffic:read", "read", "admin", "*"], &request_id)?;
    let svc = require_services(maybe_svc, &request_id)?;
    let rule_id = TrafficRuleId(parse_uuid_param(
        &id,
        "id",
        "Traffic rule not found",
        &request_id,
    )?);

    let rec = svc
        .policy
        .repo()
        .get_rule(&auth.principal, rule_id)
        .await
        .map_err(|e| map_d28_err(e, request_id.clone()))?
        .ok_or_else(|| ApiError::not_found(request_id.clone(), "Traffic rule not found"))?;

    Ok(json_with_request_id(
        StatusCode::OK,
        TrafficRuleDto::from_record(rec),
        &request_id,
    ))
}

async fn create_traffic_rule(
    auth: AuthContext,
    ExtractedRequestId(request_id): ExtractedRequestId,
    OptionalIdempotencyKey(idem_key): OptionalIdempotencyKey,
    OptionalConfirmationToken(confirm_token): OptionalConfirmationToken,
    maybe_svc: Option<Extension<Arc<D28HttpServices>>>,
    maybe_c12: Option<Extension<C12CommandDeps>>,
    Json(raw_body): Json<Value>,
) -> Result<Response, ApiError> {
    auth.require_can_mutate()
        .map_err(|e| ApiError::new(e, request_id.clone()))?;
    require_api_scope(&auth, &["traffic:write", "admin", "*"], &request_id)?;
    let body: CreateTrafficRuleRequestDto =
        serde_json::from_value(raw_body.clone()).map_err(|e| {
            ApiError::validation(
                request_id.clone(),
                format!("Invalid CreateTrafficRuleRequest: {e}"),
                vec![],
            )
        })?;
    if body.scope_type == TrafficScopeType::SharedPool && !auth.principal.role.is_super_admin() {
        return Err(ApiError::forbidden(
            request_id,
            "FORBIDDEN",
            "only super_admin may configure shared_pool traffic rules",
        ));
    }
    let svc = require_services(maybe_svc, &request_id)?;
    let bus = resolve_bus(&svc, maybe_c12);

    let params_val = raw_body;
    let req_dig = canonical_request_digest(ACTION_TRAFFIC_RULE_CREATE, None, &params_val)
        .map_err(|e| ApiError::new(e, request_id.clone()))?;
    let request_digest =
        digest_str_to_bytes(&req_dig).map_err(|e| ApiError::new(e, request_id.clone()))?;

    let input = build_upsert_input(&svc, &auth.principal, &body, &request_id).await?;
    let needs_confirm = body.auto_destroy_enabled || input_has_auto_destroy(&input);

    let principal = auth.principal.clone();
    let req_id_clone = request_id.clone();
    let svc_clone = Arc::clone(&svc);
    let source_ip = auth.source_ip;
    let confirm_clone = confirm_token.clone();

    let spec = SyncCommandSpec {
        principal: principal.clone(),
        request_id: request_id.clone(),
        idempotency_key: idem_key,
        action: ACTION_TRAFFIC_RULE_CREATE.to_string(),
        request_digest,
        cloud_account_id: input.cloud_account_id,
        beneficiary_user_id: input.tenant_user_id,
        region: input.region.clone(),
        source_ip,
        bypass_maintenance_gate: false,
        allow_readonly_self_service: false,
        accepted_api_scopes: vec!["traffic:write", "admin", "*"],
        audit_action: None,
    };

    let outcome = bus
        .execute_sync_command(spec, move || async move {
            if needs_confirm {
                verify_confirmation(
                    &svc_clone,
                    &principal,
                    confirm_clone.as_deref(),
                    ACTION_TRAFFIC_RULE_CREATE,
                    &params_val,
                )
                .await?;
            }
            let created = svc_clone
                .policy
                .create_rule(&principal, &input, None, Some(&req_id_clone.0), source_ip)
                .await?;
            Ok((
                StatusCode::CREATED.as_u16(),
                TrafficRuleDto::from_record(created),
            ))
        })
        .await
        .map_err(|e| map_d28_err(e, request_id.clone()))?;

    Ok(sync_outcome_to_response(outcome, &request_id))
}

#[allow(clippy::too_many_arguments)]
async fn update_traffic_rule(
    auth: AuthContext,
    ExtractedRequestId(request_id): ExtractedRequestId,
    OptionalIdempotencyKey(idem_key): OptionalIdempotencyKey,
    OptionalConfirmationToken(confirm_token): OptionalConfirmationToken,
    Path(id): Path<String>,
    maybe_svc: Option<Extension<Arc<D28HttpServices>>>,
    maybe_c12: Option<Extension<C12CommandDeps>>,
    Json(raw_body): Json<Value>,
) -> Result<Response, ApiError> {
    auth.require_can_mutate()
        .map_err(|e| ApiError::new(e, request_id.clone()))?;
    require_api_scope(&auth, &["traffic:write", "admin", "*"], &request_id)?;
    let body: CreateTrafficRuleRequestDto =
        serde_json::from_value(raw_body.clone()).map_err(|e| {
            ApiError::validation(
                request_id.clone(),
                format!("Invalid CreateTrafficRuleRequest: {e}"),
                vec![],
            )
        })?;
    if body.scope_type == TrafficScopeType::SharedPool && !auth.principal.role.is_super_admin() {
        return Err(ApiError::forbidden(
            request_id,
            "FORBIDDEN",
            "only super_admin may update shared_pool traffic rules",
        ));
    }
    let svc = require_services(maybe_svc, &request_id)?;
    let bus = resolve_bus(&svc, maybe_c12);
    let rule_id = TrafficRuleId(parse_uuid_param(
        &id,
        "id",
        "Traffic rule not found",
        &request_id,
    )?);

    let params_val = json!({
        "id": rule_id.0.to_string(),
        "body": raw_body,
    });
    let req_dig = canonical_request_digest(
        ACTION_TRAFFIC_RULE_UPDATE,
        Some(&rule_id.0.to_string()),
        &params_val,
    )
    .map_err(|e| ApiError::new(e, request_id.clone()))?;
    let request_digest =
        digest_str_to_bytes(&req_dig).map_err(|e| ApiError::new(e, request_id.clone()))?;

    let input = build_upsert_input(&svc, &auth.principal, &body, &request_id).await?;
    let needs_confirm = body.auto_destroy_enabled || input_has_auto_destroy(&input);

    let principal = auth.principal.clone();
    let req_id_clone = request_id.clone();
    let svc_clone = Arc::clone(&svc);
    let source_ip = auth.source_ip;
    let confirm_clone = confirm_token.clone();

    let spec = SyncCommandSpec {
        principal: principal.clone(),
        request_id: request_id.clone(),
        idempotency_key: idem_key,
        action: ACTION_TRAFFIC_RULE_UPDATE.to_string(),
        request_digest,
        cloud_account_id: input.cloud_account_id,
        beneficiary_user_id: input.tenant_user_id,
        region: input.region.clone(),
        source_ip,
        bypass_maintenance_gate: false,
        allow_readonly_self_service: false,
        accepted_api_scopes: vec!["traffic:write", "admin", "*"],
        audit_action: None,
    };

    let outcome = bus
        .execute_sync_command(spec, move || async move {
            if needs_confirm {
                verify_confirmation(
                    &svc_clone,
                    &principal,
                    confirm_clone.as_deref(),
                    ACTION_TRAFFIC_RULE_UPDATE,
                    &params_val,
                )
                .await?;
            }
            let updated = svc_clone
                .policy
                .update_rule(
                    &principal,
                    rule_id,
                    &input,
                    None,
                    Some(&req_id_clone.0),
                    source_ip,
                )
                .await?
                .ok_or_else(|| CoreError::new(ErrorCode::NotFound, "Traffic rule not found"))?;
            Ok((
                StatusCode::OK.as_u16(),
                TrafficRuleDto::from_record(updated),
            ))
        })
        .await
        .map_err(|e| map_d28_err(e, request_id.clone()))?;

    Ok(sync_outcome_to_response(outcome, &request_id))
}

async fn delete_traffic_rule(
    auth: AuthContext,
    ExtractedRequestId(request_id): ExtractedRequestId,
    OptionalIdempotencyKey(idem_key): OptionalIdempotencyKey,
    Path(id): Path<String>,
    maybe_svc: Option<Extension<Arc<D28HttpServices>>>,
    maybe_c12: Option<Extension<C12CommandDeps>>,
) -> Result<Response, ApiError> {
    auth.require_can_mutate()
        .map_err(|e| ApiError::new(e, request_id.clone()))?;
    require_api_scope(&auth, &["traffic:write", "admin", "*"], &request_id)?;
    let svc = require_services(maybe_svc, &request_id)?;
    let bus = resolve_bus(&svc, maybe_c12);
    let rule_id = TrafficRuleId(parse_uuid_param(
        &id,
        "id",
        "Traffic rule not found",
        &request_id,
    )?);

    let params_val = json!({ "id": rule_id.0.to_string() });
    let req_dig = canonical_request_digest(
        ACTION_TRAFFIC_RULE_DELETE,
        Some(&rule_id.0.to_string()),
        &params_val,
    )
    .map_err(|e| ApiError::new(e, request_id.clone()))?;
    let request_digest =
        digest_str_to_bytes(&req_dig).map_err(|e| ApiError::new(e, request_id.clone()))?;

    let principal = auth.principal.clone();
    let req_id_clone = request_id.clone();
    let svc_clone = Arc::clone(&svc);
    let source_ip = auth.source_ip;

    let spec = SyncCommandSpec {
        principal: principal.clone(),
        request_id: request_id.clone(),
        idempotency_key: idem_key,
        action: ACTION_TRAFFIC_RULE_DELETE.to_string(),
        request_digest,
        cloud_account_id: None,
        beneficiary_user_id: None,
        region: None,
        source_ip,
        bypass_maintenance_gate: false,
        allow_readonly_self_service: false,
        accepted_api_scopes: vec!["traffic:write", "admin", "*"],
        audit_action: None,
    };

    let outcome = bus
        .execute_sync_command(spec, move || async move {
            let deleted = svc_clone
                .policy
                .delete_rule(&principal, rule_id, Some(&req_id_clone.0), source_ip)
                .await?;
            if !deleted {
                return Err(CoreError::new(
                    ErrorCode::NotFound,
                    "Traffic rule not found",
                ));
            }
            Ok((StatusCode::OK.as_u16(), json!({ "deleted": true })))
        })
        .await
        .map_err(|e| map_d28_err(e, request_id.clone()))?;

    Ok(sync_outcome_to_response(outcome, &request_id))
}

async fn list_pool_auto_destroy_grants(
    auth: AuthContext,
    ExtractedRequestId(request_id): ExtractedRequestId,
    Path(id): Path<String>,
    maybe_svc: Option<Extension<Arc<D28HttpServices>>>,
) -> Result<Response, ApiError> {
    auth.require_role(&[Role::SuperAdmin, Role::Member, Role::Readonly])
        .map_err(|e| ApiError::new(e, request_id.clone()))?;
    require_api_scope(&auth, &["traffic:read", "read", "admin", "*"], &request_id)?;
    let svc = require_services(maybe_svc, &request_id)?;

    let (rule, grants) = svc
        .policy
        .repo()
        .list_pool_auto_destroy_grants(&auth.principal, &id)
        .await
        .map_err(|e| map_d28_err(e, request_id.clone()))?
        .ok_or_else(|| {
            ApiError::not_found(request_id.clone(), "Shared pool traffic rule not found")
        })?;

    let items: Vec<PoolAutoDestroyGrantDto> = grants
        .into_iter()
        .map(PoolAutoDestroyGrantDto::from)
        .collect();
    Ok(json_with_request_id(
        StatusCode::OK,
        ListPoolGrantsResponse {
            rule_id: rule.entity.id.0.to_string(),
            items,
        },
        &request_id,
    ))
}

#[allow(clippy::too_many_arguments)]
async fn upsert_pool_auto_destroy_grant(
    auth: AuthContext,
    ExtractedRequestId(request_id): ExtractedRequestId,
    OptionalIdempotencyKey(idem_key): OptionalIdempotencyKey,
    OptionalConfirmationToken(confirm_token): OptionalConfirmationToken,
    Path(id): Path<String>,
    maybe_svc: Option<Extension<Arc<D28HttpServices>>>,
    maybe_c12: Option<Extension<C12CommandDeps>>,
    Json(body): Json<SetPoolAutoDestroyGrantRequestDto>,
) -> Result<Response, ApiError> {
    let raw_inst = body.instance_id.as_deref().ok_or_else(|| {
        ApiError::validation(
            request_id.clone(),
            "instance_id is required in request body",
            vec![],
        )
    })?;
    handle_pool_auto_destroy_grant(
        auth,
        request_id,
        idem_key,
        confirm_token,
        id,
        raw_inst.to_string(),
        body.authorized,
        maybe_svc,
        maybe_c12,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn upsert_pool_auto_destroy_grant_for_instance(
    auth: AuthContext,
    ExtractedRequestId(request_id): ExtractedRequestId,
    OptionalIdempotencyKey(idem_key): OptionalIdempotencyKey,
    OptionalConfirmationToken(confirm_token): OptionalConfirmationToken,
    Path((id, instance_id)): Path<(String, String)>,
    maybe_svc: Option<Extension<Arc<D28HttpServices>>>,
    maybe_c12: Option<Extension<C12CommandDeps>>,
    maybe_body: Option<Json<SetPoolAutoDestroyGrantRequestDto>>,
) -> Result<Response, ApiError> {
    let authorized = maybe_body.is_none_or(|Json(b)| b.authorized);
    handle_pool_auto_destroy_grant(
        auth,
        request_id,
        idem_key,
        confirm_token,
        id,
        instance_id,
        authorized,
        maybe_svc,
        maybe_c12,
    )
    .await
}

async fn revoke_pool_auto_destroy_grant(
    auth: AuthContext,
    ExtractedRequestId(request_id): ExtractedRequestId,
    OptionalIdempotencyKey(idem_key): OptionalIdempotencyKey,
    OptionalConfirmationToken(confirm_token): OptionalConfirmationToken,
    Path((id, instance_id)): Path<(String, String)>,
    maybe_svc: Option<Extension<Arc<D28HttpServices>>>,
    maybe_c12: Option<Extension<C12CommandDeps>>,
) -> Result<Response, ApiError> {
    handle_pool_auto_destroy_grant(
        auth,
        request_id,
        idem_key,
        confirm_token,
        id,
        instance_id,
        false,
        maybe_svc,
        maybe_c12,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn handle_pool_auto_destroy_grant(
    auth: AuthContext,
    request_id: RequestId,
    idem_key: Option<cp_core::IdempotencyKey>,
    confirm_token: Option<String>,
    pool_or_rule_id: String,
    instance_id_raw: String,
    authorized: bool,
    maybe_svc: Option<Extension<Arc<D28HttpServices>>>,
    maybe_c12: Option<Extension<C12CommandDeps>>,
) -> Result<Response, ApiError> {
    auth.require_super_admin()
        .map_err(|e| ApiError::new(e, request_id.clone()))?;
    require_api_scope(&auth, &["traffic:write", "admin", "*"], &request_id)?;
    let svc = require_services(maybe_svc, &request_id)?;
    let bus = resolve_bus(&svc, maybe_c12);
    let inst_uuid = parse_uuid_param(
        &instance_id_raw,
        "instance_id",
        "Target instance not found",
        &request_id,
    )?;
    let inst_id = InstanceId(inst_uuid);

    let params_val = json!({
        "pool_or_rule_id": pool_or_rule_id,
        "instance_id": inst_id.0.to_string(),
        "authorized": authorized,
    });
    let req_dig = canonical_request_digest(
        ACTION_POOL_AUTO_DESTROY_GRANT,
        Some(&inst_id.0.to_string()),
        &params_val,
    )
    .map_err(|e| ApiError::new(e, request_id.clone()))?;
    let request_digest =
        digest_str_to_bytes(&req_dig).map_err(|e| ApiError::new(e, request_id.clone()))?;

    let principal = auth.principal.clone();
    let req_id_clone = request_id.clone();
    let svc_clone = Arc::clone(&svc);
    let source_ip = auth.source_ip;
    let confirm_clone = confirm_token.clone();

    let spec = SyncCommandSpec {
        principal: principal.clone(),
        request_id: request_id.clone(),
        idempotency_key: idem_key,
        action: ACTION_POOL_AUTO_DESTROY_GRANT.to_string(),
        request_digest,
        cloud_account_id: None,
        beneficiary_user_id: None,
        region: None,
        source_ip,
        bypass_maintenance_gate: false,
        allow_readonly_self_service: false,
        accepted_api_scopes: vec!["traffic:write", "admin", "*"],
        audit_action: None,
    };

    let outcome = bus
        .execute_sync_command(spec, move || async move {
            verify_confirmation(
                &svc_clone,
                &principal,
                confirm_clone.as_deref(),
                ACTION_POOL_AUTO_DESTROY_GRANT,
                &params_val,
            )
            .await?;

            let now = svc_clone.policy.clock().now_utc();
            let grant = svc_clone
                .policy
                .repo()
                .set_pool_auto_destroy_grant(
                    &principal,
                    &pool_or_rule_id,
                    inst_id,
                    authorized,
                    Some(&req_id_clone.0),
                    source_ip,
                    now,
                )
                .await?;
            Ok((
                StatusCode::OK.as_u16(),
                PoolAutoDestroyGrantDto::from(grant),
            ))
        })
        .await
        .map_err(|e| map_d28_err(e, request_id.clone()))?;

    Ok(sync_outcome_to_response(outcome, &request_id))
}

async fn list_breaker_locks(
    auth: AuthContext,
    ExtractedRequestId(request_id): ExtractedRequestId,
    pagination: PaginationParams,
    Query(query): Query<ListBreakersQuery>,
    maybe_svc: Option<Extension<Arc<D28HttpServices>>>,
) -> Result<Response, ApiError> {
    auth.require_role(&[Role::SuperAdmin, Role::Member, Role::Readonly])
        .map_err(|e| ApiError::new(e, request_id.clone()))?;
    require_api_scope(&auth, &["traffic:read", "read", "admin", "*"], &request_id)?;
    let svc = require_services(maybe_svc, &request_id)?;

    let resolved = pagination
        .resolve_sort(&["locked_at"], "locked_at", "id")
        .map_err(|e| ApiError::new(e, request_id.clone()))?;
    let page = pagination.to_page_request();
    let inst_filter = match query.instance_id.as_deref() {
        Some(raw) if !raw.trim().is_empty() => Some(InstanceId(parse_uuid_param(
            raw,
            "instance_id",
            "Instance not found",
            &request_id,
        )?)),
        _ => None,
    };

    let (items, meta) = svc
        .policy
        .repo()
        .list_breaker_locks(
            &auth.principal,
            query.status,
            inst_filter,
            match resolved.sort_dir {
                SortDir::Asc => "asc",
                SortDir::Desc => "desc",
            },
            page.cursor.as_deref(),
            page.limit,
        )
        .await
        .map_err(|e| map_d28_err(e, request_id.clone()))?;

    let dtos: Vec<BreakerLockDto> = items.into_iter().map(BreakerLockDto::from).collect();
    Ok(json_with_request_id(
        StatusCode::OK,
        ListBreakerLocksResponse {
            items: dtos,
            pagination: meta,
        },
        &request_id,
    ))
}

async fn get_breaker_lock(
    auth: AuthContext,
    ExtractedRequestId(request_id): ExtractedRequestId,
    Path(id): Path<String>,
    maybe_svc: Option<Extension<Arc<D28HttpServices>>>,
) -> Result<Response, ApiError> {
    auth.require_role(&[Role::SuperAdmin, Role::Member, Role::Readonly])
        .map_err(|e| ApiError::new(e, request_id.clone()))?;
    require_api_scope(&auth, &["traffic:read", "read", "admin", "*"], &request_id)?;
    let svc = require_services(maybe_svc, &request_id)?;
    let lock_id = BreakerLockId(parse_uuid_param(
        &id,
        "id",
        "Breaker lock not found",
        &request_id,
    )?);

    let lock = svc
        .policy
        .repo()
        .get_breaker_lock(&auth.principal, lock_id)
        .await
        .map_err(|e| map_d28_err(e, request_id.clone()))?
        .ok_or_else(|| ApiError::not_found(request_id.clone(), "Breaker lock not found"))?;

    Ok(json_with_request_id(
        StatusCode::OK,
        BreakerLockDto::from(lock),
        &request_id,
    ))
}

#[allow(clippy::too_many_arguments)]
async fn release_breaker_lock(
    auth: AuthContext,
    ExtractedRequestId(request_id): ExtractedRequestId,
    OptionalIdempotencyKey(idem_key): OptionalIdempotencyKey,
    OptionalConfirmationToken(confirm_token): OptionalConfirmationToken,
    Path(id): Path<String>,
    maybe_svc: Option<Extension<Arc<D28HttpServices>>>,
    maybe_c12: Option<Extension<C12CommandDeps>>,
    maybe_body: Option<Json<ReleaseBreakerRequestDto>>,
) -> Result<Response, ApiError> {
    auth.require_can_mutate()
        .map_err(|e| ApiError::new(e, request_id.clone()))?;
    require_api_scope(&auth, &["traffic:write", "admin", "*"], &request_id)?;
    let svc = require_services(maybe_svc, &request_id)?;
    let bus = resolve_bus(&svc, maybe_c12);
    let lock_id = BreakerLockId(parse_uuid_param(
        &id,
        "id",
        "Breaker lock not found",
        &request_id,
    )?);
    let body = maybe_body.map(|Json(b)| b).unwrap_or_default();

    let params_val = json!({
        "id": lock_id.0.to_string(),
        "reason": body.reason,
        "new_control_limit_bytes": body.new_control_limit_bytes,
        "threshold_adjusted": body.threshold_adjusted,
    });
    let req_dig = canonical_request_digest(
        ACTION_BREAKER_UNLOCK,
        Some(&lock_id.0.to_string()),
        &params_val,
    )
    .map_err(|e| ApiError::new(e, request_id.clone()))?;
    let request_digest =
        digest_str_to_bytes(&req_dig).map_err(|e| ApiError::new(e, request_id.clone()))?;

    let principal = auth.principal.clone();
    let req_id_clone = request_id.clone();
    let svc_clone = Arc::clone(&svc);
    let source_ip = auth.source_ip;
    let confirm_clone = confirm_token.clone();

    let spec = SyncCommandSpec {
        principal: principal.clone(),
        request_id: request_id.clone(),
        idempotency_key: idem_key,
        action: ACTION_BREAKER_UNLOCK.to_string(),
        request_digest,
        cloud_account_id: None,
        beneficiary_user_id: None,
        region: None,
        source_ip,
        bypass_maintenance_gate: false,
        allow_readonly_self_service: false,
        accepted_api_scopes: vec!["traffic:write", "admin", "*"],
        audit_action: None,
    };

    let outcome = bus
        .execute_sync_command(spec, move || async move {
            verify_confirmation(
                &svc_clone,
                &principal,
                confirm_clone.as_deref(),
                ACTION_BREAKER_UNLOCK,
                &params_val,
            )
            .await?;

            let unlocked = svc_clone
                .policy
                .safe_unlock_breaker(
                    &principal,
                    lock_id,
                    &SafeUnlockRequest {
                        reason: body.reason.unwrap_or_default(),
                        new_control_limit_bytes: body.new_control_limit_bytes,
                        threshold_adjusted: body.threshold_adjusted,
                        request_id: Some(req_id_clone.0),
                        source_ip,
                    },
                )
                .await?;
            Ok((StatusCode::OK.as_u16(), BreakerLockDto::from(unlocked)))
        })
        .await
        .map_err(|e| map_d28_err(e, request_id.clone()))?;

    Ok(sync_outcome_to_response(outcome, &request_id))
}

#[allow(clippy::too_many_arguments)]
async fn issue_controlled_start(
    auth: AuthContext,
    ExtractedRequestId(request_id): ExtractedRequestId,
    OptionalIdempotencyKey(idem_key): OptionalIdempotencyKey,
    OptionalConfirmationToken(confirm_token): OptionalConfirmationToken,
    Path(id): Path<String>,
    maybe_svc: Option<Extension<Arc<D28HttpServices>>>,
    maybe_c12: Option<Extension<C12CommandDeps>>,
    maybe_body: Option<Json<ControlledStartRequestDto>>,
) -> Result<Response, ApiError> {
    auth.require_super_admin()
        .map_err(|e| ApiError::new(e, request_id.clone()))?;
    require_api_scope(&auth, &["traffic:write", "admin", "*"], &request_id)?;
    let svc = require_services(maybe_svc, &request_id)?;
    let bus = resolve_bus(&svc, maybe_c12);
    let lock_id = BreakerLockId(parse_uuid_param(
        &id,
        "id",
        "Breaker lock not found",
        &request_id,
    )?);
    let body = maybe_body.map(|Json(b)| b).unwrap_or_default();

    let params_val = json!({
        "id": lock_id.0.to_string(),
        "reason": body.reason,
    });
    let req_dig = canonical_request_digest(
        ACTION_CONTROLLED_START,
        Some(&lock_id.0.to_string()),
        &params_val,
    )
    .map_err(|e| ApiError::new(e, request_id.clone()))?;
    let request_digest =
        digest_str_to_bytes(&req_dig).map_err(|e| ApiError::new(e, request_id.clone()))?;

    let principal = auth.principal.clone();
    let req_id_clone = request_id.clone();
    let svc_clone = Arc::clone(&svc);
    let source_ip = auth.source_ip;
    let confirm_clone = confirm_token.clone();

    let spec = SyncCommandSpec {
        principal: principal.clone(),
        request_id: request_id.clone(),
        idempotency_key: idem_key,
        action: ACTION_CONTROLLED_START.to_string(),
        request_digest,
        cloud_account_id: None,
        beneficiary_user_id: None,
        region: None,
        source_ip,
        bypass_maintenance_gate: false,
        allow_readonly_self_service: false,
        accepted_api_scopes: vec!["traffic:write", "admin", "*"],
        audit_action: None,
    };

    let outcome = bus
        .execute_sync_command(spec, move || async move {
            verify_confirmation(
                &svc_clone,
                &principal,
                confirm_clone.as_deref(),
                ACTION_CONTROLLED_START,
                &params_val,
            )
            .await?;

            let res = svc_clone
                .policy
                .issue_controlled_start(
                    &principal,
                    lock_id,
                    body.reason.as_deref().unwrap_or(""),
                    Some(&req_id_clone.0),
                    source_ip,
                )
                .await?;
            Ok((
                StatusCode::ACCEPTED.as_u16(),
                ControlledStartAcceptedDto {
                    job_id: Some(res.job_id.0.to_string()),
                    batch_id: None,
                    status: JobState::Queued,
                    status_url: format!("/api/v1/jobs/{}", res.job_id.0),
                    message: Some(
                        "Controlled start permit issued; 15-minute sample monitoring armed"
                            .to_string(),
                    ),
                    permit_id: res.permit.permit_id.to_string(),
                    breaker_lock_id: res.breaker.id.0.to_string(),
                    lock_status: res.breaker.lock_status,
                },
            ))
        })
        .await
        .map_err(|e| map_d28_err(e, request_id.clone()))?;

    Ok(sync_outcome_to_response(outcome, &request_id))
}

// ============================================================================
// Internal Helpers
// ============================================================================

fn require_services(
    maybe: Option<Extension<Arc<D28HttpServices>>>,
    request_id: &RequestId,
) -> Result<Arc<D28HttpServices>, ApiError> {
    maybe.map(|Extension(s)| s).ok_or_else(|| {
        ApiError::service_unavailable(
            request_id.clone(),
            "Traffic protection policy service is not configured",
        )
    })
}

fn resolve_bus(
    svc: &Arc<D28HttpServices>,
    maybe_c12: Option<Extension<C12CommandDeps>>,
) -> Arc<PgCommandBus> {
    maybe_c12
        .map(|Extension(c12)| c12.bus)
        .unwrap_or_else(|| Arc::clone(&svc.bus))
}

fn require_api_scope(
    auth: &AuthContext,
    accepted: &[&str],
    request_id: &RequestId,
) -> Result<(), ApiError> {
    if auth.principal.identity_type == AuthIdentityType::ApiToken
        && !accepted.iter().any(|s| auth.principal.has_scope(s))
    {
        return Err(ApiError::forbidden(
            request_id.clone(),
            "FORBIDDEN",
            format!("Missing required API token scope ({})", accepted.join(", ")),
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
        return Err(ApiError::validation(
            request_id.clone(),
            format!("Invalid {field_name} parameter"),
            vec![],
        ));
    }
    Uuid::parse_str(trimmed).map_err(|_| ApiError::not_found(request_id.clone(), not_found_msg))
}

async fn verify_confirmation(
    svc: &Arc<D28HttpServices>,
    principal: &AuthPrincipal,
    raw_token: Option<&str>,
    action_type: &str,
    params_val: &Value,
) -> CoreResult<()> {
    let now = svc.policy.clock().now_utc();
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
    svc.authz
        .verify_and_consume_confirmation(principal, raw_tok, action_type, &scope_bytes, &p_bytes)
        .await
}

async fn build_upsert_input(
    svc: &Arc<D28HttpServices>,
    principal: &AuthPrincipal,
    body: &CreateTrafficRuleRequestDto,
    request_id: &RequestId,
) -> Result<UpsertTrafficRuleInput, ApiError> {
    let (tenant_user_id, cloud_account_id, instance_id, region, equivalence_group_key) =
        match body.scope_type {
            TrafficScopeType::Instance => {
                let iid = Uuid::parse_str(body.scope_id.trim()).map_err(|_| {
                    ApiError::validation(
                        request_id.clone(),
                        "scope_id must be a valid instance UUID for instance scope",
                        vec![],
                    )
                })?;
                (None, None, Some(InstanceId(iid)), None, None)
            }
            TrafficScopeType::User => {
                let uid = if body.scope_id.trim().eq_ignore_ascii_case("me") {
                    principal.user_id.0
                } else {
                    Uuid::parse_str(body.scope_id.trim()).map_err(|_| {
                        ApiError::validation(
                            request_id.clone(),
                            "scope_id must be a valid user UUID for user scope",
                            vec![],
                        )
                    })?
                };
                (Some(UserId(uid)), None, None, None, None)
            }
            TrafficScopeType::SharedPool => {
                if let (Some(acct_raw), Some(reg), Some(eq)) = (
                    body.cloud_account_id.as_deref(),
                    body.region.as_deref(),
                    body.equivalence_group_key.as_deref(),
                ) {
                    let acct = Uuid::parse_str(acct_raw.trim()).map_err(|_| {
                        ApiError::validation(
                            request_id.clone(),
                            "cloud_account_id must be a valid UUID",
                            vec![],
                        )
                    })?;
                    (
                        None,
                        Some(AccountId(acct)),
                        None,
                        Some(reg.trim().to_string()),
                        Some(eq.trim().to_string()),
                    )
                } else if let Some(pool) = svc
                    .policy
                    .repo()
                    .resolve_shared_pool_by_id_or_key(principal, &body.scope_id)
                    .await
                    .map_err(|e| map_d28_err(e, request_id.clone()))?
                {
                    (
                        None,
                        Some(pool.cloud_account_id),
                        None,
                        Some(pool.region),
                        Some(pool.equivalence_group_key),
                    )
                } else {
                    let parts: Vec<&str> = body.scope_id.splitn(3, ':').collect();
                    if parts.len() == 3 {
                        let acct = Uuid::parse_str(parts[0].trim()).map_err(|_| {
                            ApiError::validation(
                                request_id.clone(),
                                "invalid shared_pool scope_id",
                                vec![],
                            )
                        })?;
                        (
                            None,
                            Some(AccountId(acct)),
                            None,
                            Some(parts[1].trim().to_string()),
                            Some(parts[2].trim().to_string()),
                        )
                    } else {
                        return Err(ApiError::not_found(
                            request_id.clone(),
                            "Shared traffic pool not found",
                        ));
                    }
                }
            }
        };

    let mut excluded_instance_ids = Vec::with_capacity(body.excluded_instance_ids.len());
    for raw in &body.excluded_instance_ids {
        let uuid = Uuid::parse_str(raw.trim()).map_err(|_| {
            ApiError::validation(
                request_id.clone(),
                "excluded_instance_ids must contain valid UUIDs",
                vec![],
            )
        })?;
        excluded_instance_ids.push(InstanceId(uuid));
    }

    let mut authorized_instance_ids = Vec::with_capacity(body.authorized_instance_ids.len());
    for raw in &body.authorized_instance_ids {
        let uuid = Uuid::parse_str(raw.trim()).map_err(|_| {
            ApiError::validation(
                request_id.clone(),
                "authorized_instance_ids must contain valid UUIDs",
                vec![],
            )
        })?;
        authorized_instance_ids.push(InstanceId(uuid));
    }

    let mut delay_sec = body.post_stop_destroy_delay_sec;
    let tiers: Vec<TrafficRuleTierInput> = body
        .tiers
        .iter()
        .map(|t| {
            if delay_sec.is_none() {
                if let Some(mins) = t.delay_after_stop_minutes {
                    delay_sec = Some(mins.saturating_mul(60));
                }
            }
            TrafficRuleTierInput {
                tier_order: t.tier_order,
                threshold_kind: t.threshold_kind,
                threshold_value: t.threshold_value,
                action_mode: t.action_mode,
                enabled: t.enabled,
                reserve_bytes: Some(t.reserve_bytes),
                delay_after_stop_minutes: t.delay_after_stop_minutes,
                cooldown_seconds: t.cooldown_seconds,
            }
        })
        .collect();

    let snapshot_before_destroy = body.snapshot_before_destroy.unwrap_or_else(|| {
        body.action_mode == Some(TrafficRuleActionMode::SnapshotThenDestroy)
            || tiers
                .iter()
                .any(|t| t.enabled && t.action_mode == TrafficRuleActionMode::SnapshotThenDestroy)
    });

    Ok(UpsertTrafficRuleInput {
        scope_type: body.scope_type,
        tenant_user_id,
        cloud_account_id,
        instance_id,
        region,
        equivalence_group_key,
        control_limit_bytes: body.control_limit_bytes,
        admin_ceiling_bytes: body.admin_ceiling_bytes,
        reserve_bytes: body.reserve_bytes,
        accelerate_collection: body.accelerate_collection,
        block_create_on_exceed: body.block_create_on_exceed,
        max_affected_instances: body.max_affected_instances,
        selection_order: body.selection_order,
        excluded_instance_ids,
        countdown_minutes: body.countdown_minutes,
        snapshot_before_destroy,
        post_stop_destroy_delay_sec: delay_sec,
        consecutive_required: body.consecutive_required.unwrap_or(3),
        stale_after_seconds: body
            .stale_after_seconds
            .unwrap_or(DEFAULT_STALE_AFTER_SECONDS),
        enabled: body.enabled,
        tiers,
        authorized_instance_ids,
    })
}

fn input_has_auto_destroy(input: &UpsertTrafficRuleInput) -> bool {
    input.tiers.iter().any(|t| {
        t.enabled
            && matches!(
                t.action_mode,
                TrafficRuleActionMode::DestroyNotify
                    | TrafficRuleActionMode::SnapshotThenDestroy
                    | TrafficRuleActionMode::StopThenDelayDestroy
            )
    })
}

fn map_d28_err(err: CoreError, request_id: RequestId) -> ApiError {
    if err
        .details
        .iter()
        .any(|d| d.code.as_deref() == Some(EMERGENCY_CHANNEL_MISSING_CODE))
    {
        return ApiError::conflict(request_id, EMERGENCY_CHANNEL_MISSING_CODE, err.message);
    }
    ApiError::new(err, request_id)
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
