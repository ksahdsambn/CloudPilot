//! Task C05: Account region sync, service quotas, unassigned resources, and forced-RLS search routes.

use crate::common::{
    async_trait, require_recent_reauth, ApiError, AppState, AuthContext, ExtractedRequestId,
    KeysetCursor, OptionalIdempotencyKey, PaginatedResponse, PaginationParams,
};
use crate::common::{canonical_request_digest, digest_str_to_bytes};
use crate::routes::c12::{sync_outcome_to_response, C12CommandDeps};
use crate::routes::d31::D31HttpDeps;
use axum::{
    extract::{Extension, Path, Query},
    http::StatusCode,
    response::{IntoResponse, Response},
    routing::{get, post},
    Json, Router,
};
use chrono::{DateTime, Utc};
use cp_core::{AccountId, CloudCallContext, CoreError, CoreResult, JobState, Role, UserId};
use cp_db::{
    db::DbContext,
    repos::c05::{
        AccountRegionRecord, AccountServiceQuotaRecord, C05Repo, ClaimedInstanceRecord,
        DiskSyncItem, InstanceVerificationOutcome, RegionSyncInput, SearchItemRecord,
        ServiceQuotaSyncItem, SnapshotSyncItem, StaticIpSyncItem, UnassignedResourceRecord,
    },
};
use cp_jobs::commands::SyncCommandSpec;
use cp_providers::aws::inventory::{
    InventorySyncConfig, InventorySyncEngine, LightsailInventoryProvider, RegionInventoryOutcome,
    SyncTriggerKind,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::sync::Arc;
use uuid::Uuid;

/// Optional async dispatcher hook for `/api/v1/accounts/{id}/sync` and region retries.
#[async_trait]
pub trait AccountSyncDispatcher: Send + Sync {
    async fn dispatch_sync(
        &self,
        account_id: AccountId,
        regions: Vec<String>,
        full_reconcile: bool,
        trigger: SyncTriggerKind,
    ) -> CoreResult<()>;
}

/// Runtime state extension for Task C05 routes.
#[derive(Clone)]
pub struct C05RouteState {
    pub repo: C05Repo,
    pub dispatcher: Option<Arc<dyn AccountSyncDispatcher>>,
}

impl C05RouteState {
    #[must_use]
    pub fn new(repo: C05Repo) -> Self {
        Self {
            repo,
            dispatcher: None,
        }
    }

    #[must_use]
    pub fn with_dispatcher(mut self, dispatcher: Arc<dyn AccountSyncDispatcher>) -> Self {
        self.dispatcher = Some(dispatcher);
        self
    }
}

/// Convert a [`RegionInventoryOutcome`] from `cp-providers` into a [`RegionSyncInput`] for `cp-db`.
#[must_use]
pub fn to_region_sync_input(outcome: &RegionInventoryOutcome) -> RegionSyncInput {
    RegionSyncInput {
        region: outcome.region.clone(),
        availability_zones: outcome.availability_zones.clone(),
        sync_status: outcome.status.as_db_str().to_string(),
        attempt_at: outcome.attempt_at,
        succeeded_at: outcome.succeeded_at,
        error_code: outcome.error.as_ref().map(|e| e.error_code.clone()),
        error_message: outcome.error.as_ref().map(|e| e.message.clone()),
        bundles: outcome.bundles.clone(),
        bundles_complete: outcome.bundles_complete,
        blueprints: outcome.blueprints.clone(),
        blueprints_complete: outcome.blueprints_complete,
        instances: outcome.instances.clone(),
        instances_complete: outcome.instances_complete,
        static_ips: outcome
            .static_ips
            .iter()
            .map(|s| StaticIpSyncItem {
                name: s.name.clone(),
                arn: s.arn.clone(),
                region: s.region.clone(),
                ip_address: s.ip_address,
                attached_to: s.attached_to.clone(),
                is_attached: s.is_attached,
            })
            .collect(),
        static_ips_complete: outcome.static_ips_complete,
        disks: outcome
            .disks
            .iter()
            .map(|d| DiskSyncItem {
                name: d.name.clone(),
                arn: d.arn.clone(),
                region: d.region.clone(),
                size_gb: d.size_gb,
                iops: d.iops,
                state: d.state.clone(),
                attached_to: d.attached_to.clone(),
                is_auto_snapshot: d.is_auto_snapshot,
            })
            .collect(),
        disks_complete: outcome.disks_complete,
        snapshots: outcome
            .snapshots
            .iter()
            .map(|sn| SnapshotSyncItem {
                name: sn.name.clone(),
                arn: sn.arn.clone(),
                region: sn.region.clone(),
                from_instance_name: sn.from_instance_name.clone(),
                size_gb: sn.size_gb,
                state: sn.state.clone(),
                created_at: sn.created_at,
            })
            .collect(),
        snapshots_complete: outcome.snapshots_complete,
        service_quotas: outcome
            .service_quotas
            .iter()
            .map(|q| ServiceQuotaSyncItem {
                quota_code: q.quota_code.clone(),
                quota_name: q.quota_name.clone(),
                limit_value: q.limit_value,
                used_value: q.used_value,
                is_unknown: q.is_unknown,
                fetched_at: q.fetched_at,
            })
            .collect(),
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AccountReconciliationReport {
    pub account_id: AccountId,
    pub regions_swept: usize,
    pub regions_succeeded: usize,
    pub regions_failed: usize,
    pub upserted_instances: usize,
    pub suspected_missing_flagged: usize,
    pub archived_instances: usize,
}

/// End-to-end multi-region sweep + DB reconciliation + Phase-2 single-instance `GetInstance` verification.
pub async fn sync_and_reconcile_account<P>(
    repo: &C05Repo,
    provider: Arc<P>,
    base_ctx: &CloudCallContext,
    cfg: &InventorySyncConfig,
    now: DateTime<Utc>,
) -> CoreResult<AccountReconciliationReport>
where
    P: LightsailInventoryProvider + 'static,
{
    let engine = InventorySyncEngine::new(Arc::clone(&provider));
    let discovery = engine.sweep_account(base_ctx, cfg, now).await?;

    let mut regions_succeeded = 0usize;
    let mut regions_failed = 0usize;
    let mut upserted_instances = 0usize;
    let mut suspected_missing_flagged = 0usize;
    let mut archived_instances = 0usize;

    for outcome in &discovery.region_outcomes {
        if outcome.instances_complete {
            regions_succeeded += 1;
        } else {
            regions_failed += 1;
        }

        let input = to_region_sync_input(outcome);
        let summary = repo
            .reconcile_region_as_scanner(base_ctx.account_id, &base_ctx.aws_account_id.0, &input)
            .await?;
        upserted_instances += summary.upserted_instances;
        suspected_missing_flagged += summary.suspected_missing.len();

        // Phase 2 Missing-Item Protocol: single-instance GetInstance verification before archiving.
        for missing in summary.suspected_missing {
            let mut inst_ctx = base_ctx.clone();
            inst_ctx.region = missing.region.clone();
            let verify_outcome = match provider
                .get_instance_single(&inst_ctx, &missing.cloud_name)
                .await
            {
                Ok(Some(info)) => InstanceVerificationOutcome::Exists(Box::new(info)),
                Ok(None) => InstanceVerificationOutcome::ConfirmedNotFound,
                Err(err) => InstanceVerificationOutcome::VerificationFailed {
                    error_code: format!("{:?}", err.code),
                    message: err.message,
                },
            };
            if repo
                .apply_suspected_missing_verification(
                    base_ctx.account_id,
                    &missing.region,
                    missing.instance_id,
                    &verify_outcome,
                    now,
                )
                .await?
            {
                archived_instances += 1;
            }
        }
    }

    Ok(AccountReconciliationReport {
        account_id: base_ctx.account_id,
        regions_swept: discovery.region_outcomes.len(),
        regions_succeeded,
        regions_failed,
        upserted_instances,
        suspected_missing_flagged,
        archived_instances,
    })
}

#[derive(Debug, Deserialize, Default)]
pub struct AccountSyncRequest {
    #[serde(default)]
    pub regions: Vec<String>,
    #[serde(default)]
    pub full_reconcile: bool,
}

#[derive(Debug, Serialize)]
pub struct AsyncAcceptedResponse {
    pub job_id: Option<String>,
    pub batch_id: Option<String>,
    pub status: JobState,
    pub status_url: String,
    pub message: Option<String>,
    pub coalesced: bool,
}

#[derive(Debug, Serialize)]
pub struct AccountRegionInfoResponse {
    pub region: String,
    pub display_name: String,
    pub availability_zones: Vec<String>,
    pub instance_count: i64,
    pub instance_quota: Option<i64>,
    pub static_ip_count: i64,
    pub static_ip_quota: Option<i64>,
    pub last_synced_at: Option<DateTime<Utc>>,
    pub sync_status: String,
}

impl From<AccountRegionRecord> for AccountRegionInfoResponse {
    fn from(r: AccountRegionRecord) -> Self {
        Self {
            region: r.region,
            display_name: r.display_name,
            availability_zones: r.availability_zones,
            instance_count: r.instance_count,
            instance_quota: r.instance_quota,
            static_ip_count: r.static_ip_count,
            static_ip_quota: r.static_ip_quota,
            last_synced_at: r.last_synced_at,
            sync_status: r.sync_status,
        }
    }
}

#[derive(Debug, Serialize)]
pub struct AccountQuotaItemResponse {
    pub region: String,
    pub quota_code: String,
    pub quota_name: String,
    pub limit_value: Option<f64>,
    pub used_value: Option<f64>,
    pub is_unknown: bool,
    pub status: &'static str,
    pub fetched_at: DateTime<Utc>,
}

impl From<AccountServiceQuotaRecord> for AccountQuotaItemResponse {
    fn from(q: AccountServiceQuotaRecord) -> Self {
        Self {
            region: q.region,
            quota_code: q.quota_code,
            quota_name: q.quota_name,
            limit_value: q.limit_value,
            used_value: q.used_value,
            is_unknown: q.is_unknown,
            status: if q.is_unknown { "unknown" } else { "known" },
            fetched_at: q.fetched_at,
        }
    }
}

#[derive(Debug, Serialize)]
pub struct AccountQuotasResponse {
    pub account_id: String,
    pub quotas: Vec<AccountQuotaItemResponse>,
}

#[derive(Debug, Deserialize)]
pub struct QuotasQuery {
    pub region: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct RegionSyncProgressResponse {
    pub region: String,
    pub status: String,
    pub last_success_at: Option<DateTime<Utc>>,
    pub failure_reason: Option<String>,
    pub last_error: Option<String>,
    pub retryable: bool,
    pub discovered_instances: i64,
    pub suspected_missing_count: i32,
}

#[derive(Debug, Serialize)]
pub struct AccountSyncStatusResponse {
    pub account_id: String,
    pub overall_status: String,
    pub last_full_sync_at: Option<DateTime<Utc>>,
    pub regions: Vec<RegionSyncProgressResponse>,
}

#[derive(Debug, Deserialize)]
pub struct UnassignedListQuery {
    pub limit: Option<String>,
    pub cursor: Option<String>,
    pub offset: Option<String>,
    pub sort_by: Option<String>,
    pub sort_dir: Option<String>,
    pub account_id: Option<String>,
    pub region: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct UnassignedResourceResponse {
    pub id: String,
    pub account_id: String,
    pub account_alias: String,
    pub region: String,
    pub resource_type: String,
    pub cloud_name: String,
    pub cloud_arn: String,
    pub bundle_id: Option<String>,
    pub state: String,
    pub ipv4: Option<String>,
    pub ipv6: Option<String>,
    pub tags: BTreeMap<String, String>,
    pub discovered_at: DateTime<Utc>,
}

impl From<UnassignedResourceRecord> for UnassignedResourceResponse {
    fn from(r: UnassignedResourceRecord) -> Self {
        Self {
            id: r.id.to_string(),
            account_id: r.account_id.to_string(),
            account_alias: r.account_alias,
            region: r.region,
            resource_type: r.resource_type,
            cloud_name: r.cloud_name,
            cloud_arn: r.cloud_arn,
            bundle_id: r.bundle_id,
            state: r.state,
            ipv4: r.ipv4,
            ipv6: r.ipv6,
            tags: r.tags,
            discovered_at: r.discovered_at,
        }
    }
}

#[derive(Debug, Deserialize)]
pub struct ClaimUnassignedRequest {
    pub owner_user_id: String,
    pub alias: Option<String>,
    #[serde(default = "default_true")]
    pub protection_locked: bool,
    #[allow(dead_code)]
    pub traffic_rule_id: Option<String>,
}

const fn default_true() -> bool {
    true
}

#[derive(Debug, Serialize)]
pub struct InstanceSummaryResponse {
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
    pub last_synced_at: Option<DateTime<Utc>>,
}

impl From<ClaimedInstanceRecord> for InstanceSummaryResponse {
    fn from(c: ClaimedInstanceRecord) -> Self {
        let mut active_lock_types = Vec::new();
        if c.destroy_protected {
            active_lock_types.push("protection".to_string());
        }
        Self {
            id: c.id.to_string(),
            generation: c.resource_generation,
            account_id: c.cloud_account_id.to_string(),
            account_alias: c.account_alias,
            owner_user_id: c.tenant_user_id.to_string(),
            owner_username: Some(c.owner_username),
            region: c.region,
            availability_zone: c.availability_zone,
            cloud_name: c.cloud_name,
            cloud_arn: c.cloud_arn,
            alias: c.display_alias,
            platform: c.platform,
            blueprint_id: c.blueprint_id,
            bundle_id: c.bundle_id,
            state: c.power_state,
            public_ipv4: c.public_ipv4,
            private_ipv4: c.private_ipv4,
            ipv6_addresses: c.ipv6_addresses,
            ip_address_type: c.ip_address_type,
            is_static_ip: c.is_static_ip,
            protection_locked: c.destroy_protected,
            auto_destroy_authorized: c.auto_destroy_authorized,
            active_lock_types,
            monitored: !c.monitoring_excluded,
            last_synced_at: c.last_synced_at,
        }
    }
}

#[derive(Debug, Deserialize)]
pub struct GlobalSearchQuery {
    pub q: Option<String>,
    pub limit: Option<i64>,
}

#[derive(Debug, Serialize)]
pub struct SearchResponse {
    pub query: String,
    pub results: Vec<cp_db::repos::c05::SearchItemRecord>,
    pub unassigned_resources: Vec<UnassignedResourceResponse>,
}

fn require_state(
    ext: Option<Extension<Arc<C05RouteState>>>,
    request_id: &cp_core::RequestId,
) -> Result<Arc<C05RouteState>, ApiError> {
    ext.map(|Extension(s)| s).ok_or_else(|| {
        ApiError::service_unavailable(request_id.clone(), "C05 inventory service is not wired")
    })
}

fn parse_uuid_id(
    raw: &str,
    field: &str,
    request_id: &cp_core::RequestId,
) -> Result<Uuid, ApiError> {
    Uuid::parse_str(raw.trim()).map_err(|_| {
        ApiError::validation(
            request_id.clone(),
            format!("invalid {field} UUID"),
            vec![cp_core::ErrorDetail {
                field: field.to_string(),
                reason: format!("{field} must be a valid UUID"),
                code: Some("INVALID_UUID".to_string()),
            }],
        )
    })
}

fn ensure_super_admin(auth: &AuthContext, request_id: &cp_core::RequestId) -> Result<(), ApiError> {
    if auth.principal.role != Role::SuperAdmin {
        return Err(ApiError::forbidden(
            request_id.clone(),
            "FORBIDDEN",
            "super_admin role required",
        ));
    }
    Ok(())
}

/// `GET /api/v1/accounts/{id}/regions`
async fn list_account_regions(
    auth: AuthContext,
    ExtractedRequestId(request_id): ExtractedRequestId,
    Path(id): Path<String>,
    state: Option<Extension<Arc<C05RouteState>>>,
) -> Result<impl IntoResponse, ApiError> {
    let st = require_state(state, &request_id)?;
    let account_id = AccountId::from_uuid(parse_uuid_id(&id, "id", &request_id)?);
    let ctx = DbContext::for_principal(&auth.principal);
    let regions = st
        .repo
        .list_account_regions(&ctx, account_id)
        .await
        .map_err(|e| ApiError::new(e, request_id.clone()))?;
    let resp: Vec<AccountRegionInfoResponse> = regions.into_iter().map(Into::into).collect();
    Ok((StatusCode::OK, Json(resp)))
}

/// `GET /api/v1/accounts/{id}/quotas`
async fn list_account_quotas(
    auth: AuthContext,
    ExtractedRequestId(request_id): ExtractedRequestId,
    Path(id): Path<String>,
    Query(query): Query<QuotasQuery>,
    state: Option<Extension<Arc<C05RouteState>>>,
) -> Result<impl IntoResponse, ApiError> {
    let st = require_state(state, &request_id)?;
    let account_id = AccountId::from_uuid(parse_uuid_id(&id, "id", &request_id)?);
    let ctx = DbContext::for_principal(&auth.principal);
    let quotas = st
        .repo
        .list_account_quotas(&ctx, account_id, query.region.as_deref())
        .await
        .map_err(|e| ApiError::new(e, request_id.clone()))?;
    Ok((
        StatusCode::OK,
        Json(AccountQuotasResponse {
            account_id: account_id.to_string(),
            quotas: quotas.into_iter().map(Into::into).collect(),
        }),
    ))
}

/// `POST /api/v1/accounts/{id}/sync`
async fn sync_account(
    auth: AuthContext,
    ExtractedRequestId(request_id): ExtractedRequestId,
    OptionalIdempotencyKey(idem_key): OptionalIdempotencyKey,
    Path(id): Path<String>,
    state: Option<Extension<Arc<C05RouteState>>>,
    maybe_c12: Option<Extension<C12CommandDeps>>,
    body: Option<Json<AccountSyncRequest>>,
) -> Result<Response, ApiError> {
    ensure_super_admin(&auth, &request_id)?;
    let st = require_state(state, &request_id)?;
    let account_id = AccountId::from_uuid(parse_uuid_id(&id, "id", &request_id)?);
    let req = body.map(|Json(b)| b).unwrap_or_default();

    let run_op = |st: Arc<C05RouteState>,
                  auth: AuthContext,
                  request_id: cp_core::RequestId,
                  req: AccountSyncRequest| async move {
        let ctx = DbContext::for_principal(&auth.principal);
        let enqueued = st
            .repo
            .enqueue_account_sync_job(
                &ctx,
                account_id,
                auth.principal.user_id,
                &req.regions,
                req.full_reconcile,
                &request_id.0,
            )
            .await?;

        if !enqueued.coalesced {
            if let Some(dispatcher) = &st.dispatcher {
                let trigger = if req.regions.is_empty() {
                    SyncTriggerKind::ManualRefresh
                } else {
                    SyncTriggerKind::RegionRetry
                };
                dispatcher
                    .dispatch_sync(account_id, req.regions, req.full_reconcile, trigger)
                    .await?;
            }
        }

        let job_id_str = enqueued.job_id.to_string();
        Ok((
            StatusCode::ACCEPTED.as_u16(),
            AsyncAcceptedResponse {
                job_id: Some(job_id_str.clone()),
                batch_id: None,
                status: JobState::Queued,
                status_url: format!("/api/v1/jobs/{job_id_str}"),
                message: Some(if enqueued.coalesced {
                    "coalesced onto active account sync job".to_string()
                } else {
                    "account sync job enqueued".to_string()
                }),
                coalesced: enqueued.coalesced,
            },
        ))
    };

    if let Some(Extension(c12)) = maybe_c12 {
        let params_val = serde_json::json!({
            "regions": req.regions,
            "full_reconcile": req.full_reconcile,
        });
        let req_dig =
            canonical_request_digest("account.sync", Some(&account_id.0.to_string()), &params_val)
                .map_err(|e| ApiError::new(e, request_id.clone()))?;
        let request_digest =
            digest_str_to_bytes(&req_dig).map_err(|e| ApiError::new(e, request_id.clone()))?;
        let spec = SyncCommandSpec {
            principal: auth.principal.clone(),
            request_id: request_id.clone(),
            idempotency_key: idem_key,
            action: "account.sync".to_string(),
            request_digest,
            cloud_account_id: Some(account_id),
            beneficiary_user_id: None,
            region: None,
            source_ip: auth.source_ip,
            bypass_maintenance_gate: false,
            allow_readonly_self_service: false,
            accepted_api_scopes: vec!["accounts:write", "admin", "*"],
            audit_action: None,
        };
        let req_id_op = request_id.clone();
        let outcome = c12
            .bus
            .execute_sync_command(spec, move || run_op(st, auth, req_id_op, req))
            .await
            .map_err(|e| ApiError::new(e, request_id.clone()))?;
        return Ok(sync_outcome_to_response(outcome, &request_id));
    }

    let (_, resp_body) = run_op(st, auth, request_id.clone(), req)
        .await
        .map_err(|e| ApiError::new(e, request_id.clone()))?;
    Ok((StatusCode::ACCEPTED, Json(resp_body)).into_response())
}

/// `POST /api/v1/accounts/{id}/regions/{region}/retry`
async fn retry_account_region(
    auth: AuthContext,
    ExtractedRequestId(request_id): ExtractedRequestId,
    OptionalIdempotencyKey(idem_key): OptionalIdempotencyKey,
    Path((id, region)): Path<(String, String)>,
    state: Option<Extension<Arc<C05RouteState>>>,
    maybe_c12: Option<Extension<C12CommandDeps>>,
) -> Result<Response, ApiError> {
    ensure_super_admin(&auth, &request_id)?;
    let st = require_state(state, &request_id)?;
    let account_id = AccountId::from_uuid(parse_uuid_id(&id, "id", &request_id)?);
    let region_trimmed = region.trim().to_string();
    if region_trimmed.is_empty() {
        return Err(ApiError::validation(
            request_id,
            "region must not be empty",
            vec![],
        ));
    }
    let regions = vec![region_trimmed.clone()];
    let run_op = |st: Arc<C05RouteState>,
                  auth: AuthContext,
                  request_id: cp_core::RequestId,
                  regions: Vec<String>| async move {
        let ctx = DbContext::for_principal(&auth.principal);
        let enqueued = st
            .repo
            .enqueue_account_sync_job(
                &ctx,
                account_id,
                auth.principal.user_id,
                &regions,
                false,
                &request_id.0,
            )
            .await?;

        if !enqueued.coalesced {
            if let Some(dispatcher) = &st.dispatcher {
                dispatcher
                    .dispatch_sync(account_id, regions, false, SyncTriggerKind::RegionRetry)
                    .await?;
            }
        }

        let job_id_str = enqueued.job_id.to_string();
        Ok((
            StatusCode::ACCEPTED.as_u16(),
            AsyncAcceptedResponse {
                job_id: Some(job_id_str.clone()),
                batch_id: None,
                status: JobState::Queued,
                status_url: format!("/api/v1/jobs/{job_id_str}"),
                message: Some("per-region retry sync enqueued".to_string()),
                coalesced: enqueued.coalesced,
            },
        ))
    };

    if let Some(Extension(c12)) = maybe_c12 {
        let target = format!("{}:{}", account_id.0, region_trimmed);
        let req_dig = canonical_request_digest(
            "account.region_retry",
            Some(&target),
            &serde_json::json!({ "region": region_trimmed }),
        )
        .map_err(|e| ApiError::new(e, request_id.clone()))?;
        let request_digest =
            digest_str_to_bytes(&req_dig).map_err(|e| ApiError::new(e, request_id.clone()))?;
        let spec = SyncCommandSpec {
            principal: auth.principal.clone(),
            request_id: request_id.clone(),
            idempotency_key: idem_key,
            action: "account.region_retry".to_string(),
            request_digest,
            cloud_account_id: Some(account_id),
            beneficiary_user_id: None,
            region: Some(region_trimmed),
            source_ip: auth.source_ip,
            bypass_maintenance_gate: false,
            allow_readonly_self_service: false,
            accepted_api_scopes: vec!["accounts:write", "admin", "*"],
            audit_action: None,
        };
        let req_id_op = request_id.clone();
        let outcome = c12
            .bus
            .execute_sync_command(spec, move || run_op(st, auth, req_id_op, regions))
            .await
            .map_err(|e| ApiError::new(e, request_id.clone()))?;
        return Ok(sync_outcome_to_response(outcome, &request_id));
    }

    let (_, resp_body) = run_op(st, auth, request_id.clone(), regions)
        .await
        .map_err(|e| ApiError::new(e, request_id.clone()))?;
    Ok((StatusCode::ACCEPTED, Json(resp_body)).into_response())
}

/// `GET /api/v1/accounts/{id}/sync-status`
async fn get_account_sync_status(
    auth: AuthContext,
    ExtractedRequestId(request_id): ExtractedRequestId,
    Path(id): Path<String>,
    state: Option<Extension<Arc<C05RouteState>>>,
) -> Result<impl IntoResponse, ApiError> {
    ensure_super_admin(&auth, &request_id)?;
    let st = require_state(state, &request_id)?;
    let account_id = AccountId::from_uuid(parse_uuid_id(&id, "id", &request_id)?);
    let ctx = DbContext::for_principal(&auth.principal);
    let status = st
        .repo
        .get_account_sync_status(&ctx, account_id)
        .await
        .map_err(|e| ApiError::new(e, request_id.clone()))?;

    Ok((
        StatusCode::OK,
        Json(AccountSyncStatusResponse {
            account_id: status.account_id.to_string(),
            overall_status: status.overall_status,
            last_full_sync_at: status.last_full_sync_at,
            regions: status
                .regions
                .into_iter()
                .map(|r| RegionSyncProgressResponse {
                    region: r.region,
                    status: r.status,
                    last_success_at: r.last_success_at,
                    last_error: r.failure_reason.clone(),
                    failure_reason: r.failure_reason,
                    retryable: r.retryable,
                    discovered_instances: r.discovered_instances,
                    suspected_missing_count: r.suspected_missing_count,
                })
                .collect(),
        }),
    ))
}

/// `GET /api/v1/accounts/{id}/unassigned`
async fn list_account_unassigned(
    auth: AuthContext,
    ExtractedRequestId(request_id): ExtractedRequestId,
    Path(id): Path<String>,
    Query(query): Query<UnassignedListQuery>,
    state: Option<Extension<Arc<C05RouteState>>>,
) -> Result<impl IntoResponse, ApiError> {
    ensure_super_admin(&auth, &request_id)?;
    let st = require_state(state, &request_id)?;
    let account_id = AccountId::from_uuid(parse_uuid_id(&id, "id", &request_id)?);
    let raw_pag = crate::common::RawPaginationQuery {
        limit: query.limit.clone(),
        cursor: query.cursor.clone(),
        offset: query.offset.clone(),
        sort_by: query.sort_by.clone(),
        sort_dir: query.sort_dir.clone(),
    };
    let params =
        PaginationParams::from_raw(&raw_pag).map_err(|e| ApiError::new(e, request_id.clone()))?;
    let sort = params
        .resolve_sort(
            &["discovered_at", "region", "cloud_name"],
            "discovered_at",
            "id",
        )
        .map_err(|e| ApiError::new(e, request_id.clone()))?;
    let offset = params
        .resolve_offset()
        .map_err(|e| ApiError::new(e, request_id.clone()))?;

    let ctx = DbContext::for_principal(&auth.principal);
    let rows = st
        .repo
        .list_unassigned_resources_sorted(
            &ctx,
            Some(account_id),
            query.region.as_deref(),
            i64::from(params.limit) + 1,
            i64::try_from(offset).unwrap_or(i64::MAX),
            &sort.sort_by,
            sort.sort_dir,
        )
        .await
        .map_err(|e| ApiError::new(e, request_id.clone()))?;

    let items: Vec<UnassignedResourceResponse> = rows.into_iter().map(Into::into).collect();
    let next_offset = offset.saturating_add(u64::from(params.limit));
    let paginated = PaginatedResponse::from_keyset_rows(items, &params, &sort, None, |_| {
        KeysetCursor::from_offset(next_offset)
    })
    .map_err(|e| ApiError::new(e, request_id.clone()))?;
    Ok((StatusCode::OK, Json(paginated)))
}

/// `GET /api/v1/unassigned-resources`
async fn list_unassigned_resources(
    auth: AuthContext,
    ExtractedRequestId(request_id): ExtractedRequestId,
    Query(query): Query<UnassignedListQuery>,
    state: Option<Extension<Arc<C05RouteState>>>,
) -> Result<impl IntoResponse, ApiError> {
    ensure_super_admin(&auth, &request_id)?;
    let st = require_state(state, &request_id)?;
    let account_id = match query.account_id.as_deref() {
        Some(raw) if !raw.trim().is_empty() => Some(AccountId::from_uuid(parse_uuid_id(
            raw,
            "account_id",
            &request_id,
        )?)),
        _ => None,
    };

    let raw_pag = crate::common::RawPaginationQuery {
        limit: query.limit.clone(),
        cursor: query.cursor.clone(),
        offset: query.offset.clone(),
        sort_by: query.sort_by.clone(),
        sort_dir: query.sort_dir.clone(),
    };
    let params =
        PaginationParams::from_raw(&raw_pag).map_err(|e| ApiError::new(e, request_id.clone()))?;
    let sort = params
        .resolve_sort(
            &["discovered_at", "region", "cloud_name"],
            "discovered_at",
            "id",
        )
        .map_err(|e| ApiError::new(e, request_id.clone()))?;
    let offset = params
        .resolve_offset()
        .map_err(|e| ApiError::new(e, request_id.clone()))?;

    let ctx = DbContext::for_principal(&auth.principal);
    let rows = st
        .repo
        .list_unassigned_resources_sorted(
            &ctx,
            account_id,
            query.region.as_deref(),
            i64::from(params.limit) + 1,
            i64::try_from(offset).unwrap_or(i64::MAX),
            &sort.sort_by,
            sort.sort_dir,
        )
        .await
        .map_err(|e| ApiError::new(e, request_id.clone()))?;

    let items: Vec<UnassignedResourceResponse> = rows.into_iter().map(Into::into).collect();
    let next_offset = offset.saturating_add(u64::from(params.limit));
    let paginated = PaginatedResponse::from_keyset_rows(items, &params, &sort, None, |_| {
        KeysetCursor::from_offset(next_offset)
    })
    .map_err(|e| ApiError::new(e, request_id.clone()))?;
    Ok((StatusCode::OK, Json(paginated)))
}

/// `POST /api/v1/unassigned-resources/{id}/claim`
async fn claim_unassigned_resource(
    auth: AuthContext,
    ExtractedRequestId(request_id): ExtractedRequestId,
    OptionalIdempotencyKey(idem_key): OptionalIdempotencyKey,
    Path(id): Path<String>,
    state: Option<Extension<Arc<C05RouteState>>>,
    maybe_c12: Option<Extension<C12CommandDeps>>,
    Json(body): Json<ClaimUnassignedRequest>,
) -> Result<Response, ApiError> {
    ensure_super_admin(&auth, &request_id)?;
    require_recent_reauth(&auth.principal, Utc::now())
        .map_err(|e| ApiError::new(e, request_id.clone()))?;
    let st = require_state(state, &request_id)?;
    let resource_id = parse_uuid_id(&id, "id", &request_id)?;
    let owner_user_id = UserId::from_uuid(parse_uuid_id(
        &body.owner_user_id,
        "owner_user_id",
        &request_id,
    )?);

    if let Some(Extension(c12)) = maybe_c12 {
        let params_val = serde_json::json!({
            "owner_user_id": owner_user_id.0,
            "alias": body.alias,
            "protection_locked": body.protection_locked,
            "traffic_rule_id": body.traffic_rule_id,
        });
        let req_dig = canonical_request_digest(
            "unassigned.claim",
            Some(&resource_id.to_string()),
            &params_val,
        )
        .map_err(|e| ApiError::new(e, request_id.clone()))?;
        let request_digest =
            digest_str_to_bytes(&req_dig).map_err(|e| ApiError::new(e, request_id.clone()))?;
        let principal = auth.principal.clone();
        let req_id_str = request_id.0.clone();
        let spec = SyncCommandSpec {
            principal: principal.clone(),
            request_id: request_id.clone(),
            idempotency_key: idem_key,
            action: "unassigned.claim".to_string(),
            request_digest,
            cloud_account_id: None,
            beneficiary_user_id: Some(owner_user_id),
            region: None,
            source_ip: auth.source_ip,
            bypass_maintenance_gate: false,
            allow_readonly_self_service: false,
            accepted_api_scopes: vec!["instances:write", "accounts:write", "admin", "*"],
            audit_action: None,
        };
        let outcome = c12
            .bus
            .execute_sync_command(spec, move || async move {
                let ctx = DbContext::for_principal(&principal);
                let claimed = st
                    .repo
                    .claim_unassigned_resource(
                        &ctx,
                        resource_id,
                        owner_user_id,
                        body.alias.as_deref(),
                        body.protection_locked,
                        principal.user_id,
                        &req_id_str,
                    )
                    .await?;
                Ok((
                    StatusCode::OK.as_u16(),
                    InstanceSummaryResponse::from(claimed),
                ))
            })
            .await
            .map_err(|e| ApiError::new(e, request_id.clone()))?;
        return Ok(sync_outcome_to_response(outcome, &request_id));
    }

    let ctx = DbContext::for_principal(&auth.principal);
    let claimed = st
        .repo
        .claim_unassigned_resource(
            &ctx,
            resource_id,
            owner_user_id,
            body.alias.as_deref(),
            body.protection_locked,
            auth.principal.user_id,
            &request_id.0,
        )
        .await
        .map_err(|e| ApiError::new(e, request_id.clone()))?;

    Ok((StatusCode::OK, Json(InstanceSummaryResponse::from(claimed))).into_response())
}

/// `GET /api/v1/search`
async fn global_search(
    auth: AuthContext,
    ExtractedRequestId(request_id): ExtractedRequestId,
    Query(query): Query<GlobalSearchQuery>,
    state: Option<Extension<Arc<C05RouteState>>>,
    d31_deps: Option<Extension<Arc<D31HttpDeps>>>,
) -> Result<impl IntoResponse, ApiError> {
    let st = require_state(state, &request_id)?;
    let raw_q = query.q.unwrap_or_default();
    let trimmed = raw_q.trim();
    if trimmed.is_empty() || trimmed.len() > 128 {
        return Err(ApiError::validation(
            request_id,
            "query parameter q must be between 1 and 128 characters",
            vec![cp_core::ErrorDetail {
                field: "q".to_string(),
                reason: "q is required and must be 1..=128 characters".to_string(),
                code: Some("INVALID_QUERY".to_string()),
            }],
        ));
    }

    let limit = query.limit.unwrap_or(20);
    if !(1..=50).contains(&limit) {
        return Err(ApiError::validation(
            request_id,
            "limit must be between 1 and 50",
            vec![cp_core::ErrorDetail {
                field: "limit".to_string(),
                reason: "limit must be between 1 and 50".to_string(),
                code: Some("INVALID_LIMIT".to_string()),
            }],
        ));
    }

    let ctx = DbContext::for_principal(&auth.principal);
    let found = st
        .repo
        .search_global(&ctx, trimmed, limit)
        .await
        .map_err(|e| ApiError::new(e, request_id.clone()))?;

    let results = if let Some(Extension(d31)) = d31_deps {
        let d31_found = d31
            .service
            .repo()
            .search_global(&ctx, trimmed, limit)
            .await
            .map_err(|e| ApiError::new(e, request_id.clone()))?;
        d31_found
            .results
            .into_iter()
            .map(|item| SearchItemRecord {
                kind: item.kind,
                id: item.id,
                title: item.title,
                subtitle: item.subtitle,
                route: item.route,
                ownership_status: item.ownership_status,
            })
            .collect()
    } else {
        found.results
    };

    // Defense in depth on top of PostgreSQL Forced RLS: non-admin never receives unassigned resources.
    let unassigned_resources = if auth.principal.role == Role::SuperAdmin {
        found
            .unassigned_resources
            .into_iter()
            .map(Into::into)
            .collect()
    } else {
        Vec::new()
    };

    Ok((
        StatusCode::OK,
        Json(SearchResponse {
            query: found.query,
            results,
            unassigned_resources,
        }),
    ))
}

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/accounts/{id}/regions", get(list_account_regions))
        .route("/accounts/{id}/quotas", get(list_account_quotas))
        .route("/accounts/{id}/sync", post(sync_account))
        .route("/accounts/{id}/sync-status", get(get_account_sync_status))
        .route(
            "/accounts/{id}/regions/{region}/retry",
            post(retry_account_region),
        )
        .route("/accounts/{id}/unassigned", get(list_account_unassigned))
        .route("/unassigned-resources", get(list_unassigned_resources))
        .route(
            "/unassigned-resources/{id}/claim",
            post(claim_unassigned_resource),
        )
        .route("/search", get(global_search))
}

/// Convenience builder for tests/wiring that attaches `C05RouteState` as an Axum `Extension`.
pub fn router_with_state(c05_state: C05RouteState) -> Router<AppState> {
    router().layer(Extension(Arc::new(c05_state)))
}

#[allow(dead_code)]
fn _c05_core_error_marker(_err: CoreError) {}
