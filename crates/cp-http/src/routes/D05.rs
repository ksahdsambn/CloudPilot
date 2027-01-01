//! Task D05: Compute networking HTTP routes (`CF-05` / `VM-04`).
//!
//! Routes per `design/http/openapi.yaml`:
//! - `GET /api/v1/static-ips`
//! - `POST /api/v1/static-ips`
//! - `GET /api/v1/static-ips/{id}`
//! - `DELETE /api/v1/static-ips/{id}`
//! - `POST /api/v1/static-ips/{id}/attach`
//! - `POST /api/v1/static-ips/{id}/detach`
//! - `POST /api/v1/static-ips/{id}/migrate`
//! - `GET /api/v1/disks`
//! - `POST /api/v1/disks`
//! - `GET /api/v1/disks/{id}`
//! - `POST /api/v1/disks/{id}/attach`
//! - `POST /api/v1/disks/{id}/detach`
//! - `DELETE /api/v1/disks/{id}`
//! - `GET /api/v1/instances/{id}/firewall`
//! - `PUT /api/v1/instances/{id}/firewall`
//! - `GET /api/v1/firewall-templates`
//! - `POST /api/v1/firewall-templates`
//! - `PATCH /api/v1/firewall-templates/{id}`
//! - `DELETE /api/v1/firewall-templates/{id}`
//!
//! Wired with `C01`/`C11` auth (`AuthContext`), `C02` RBAC/grants (`C02AuthzService`),
//! 5-minute re-auth + single-use `X-Confirmation-Token` where required,
//! `Idempotency-Key` + `PgCommandBus` (`C12CommandDeps`).

use crate::common::{
    canonical_request_digest, compute_target_scope_digest, digest_str_to_bytes,
    set_request_id_header, ApiError, AppState, AuthContext, ConfirmationToken,
    OptionalConfirmationToken, OptionalIdempotencyKey, PaginatedResponse, PaginationParams,
};
use crate::routes::c12::{sync_outcome_to_response, C12CommandDeps};
use axum::extract::rejection::JsonRejection;
use axum::extract::{Extension, Path, Query};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, patch, post};
use axum::{Json, Router};
use chrono::{DateTime, Utc};
use cp_core::{
    AccountId, CoreError, DiskId, ErrorCode, InstanceId, JobState, PaginationMeta, RequestId,
    ResourceGenerationRef, ResourceKind, Role, StaticIpId, UserId,
};
use cp_db::repos::d05::{
    DiskRecord, DnsBindingHint, FirewallRuleInput, FirewallTemplateRecord, StaticIpRecord,
};
use cp_domain::authz::{C02AuthzService, PrincipalAuthzState};
use cp_domain::compute::network::{
    default_host_private_network_deny_template, AllocateStaticIpInput, ComputeNetworkService,
    CreateDiskInput, DiskActionOutcome, FirewallUpdateOutcome, HostPrivateFirewallTemplate,
    InstanceFirewallState, StaticIpActionOutcome, StaticIpMigrateOutcome,
    HOST_PRIVATE_NETWORK_BOUNDARY_NOTICE,
};
use cp_jobs::commands::SyncCommandSpec;
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::sync::Arc;
use uuid::Uuid;

#[derive(Clone)]
pub struct D05RouteState {
    pub service: Arc<ComputeNetworkService>,
    pub c02_authz: C02AuthzService,
}

impl std::fmt::Debug for D05RouteState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("D05RouteState").finish()
    }
}

impl D05RouteState {
    #[must_use]
    pub fn new(service: Arc<ComputeNetworkService>, c02_authz: C02AuthzService) -> Self {
        Self { service, c02_authz }
    }
}

#[derive(Clone, Debug, Default, Deserialize)]
pub struct NetworkListFilterQuery {
    pub account_id: Option<String>,
    pub region: Option<String>,
}

#[derive(Clone, Debug, Default, Deserialize)]
pub struct ForceDetachQuery {
    #[serde(default)]
    pub force_detach: bool,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct CreateStaticIpHttpRequest {
    pub account_id: String,
    pub region: String,
    pub name: String,
    #[serde(default)]
    pub attach_instance_id: Option<String>,
    #[serde(default)]
    pub owner_user_id: Option<String>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct TargetInstanceHttpRequest {
    pub target_instance_id: String,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct AttachDiskHttpRequest {
    pub target_instance_id: String,
    #[serde(default)]
    pub disk_path: Option<String>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct CreateDiskHttpRequest {
    pub account_id: String,
    pub region: String,
    #[serde(default)]
    pub availability_zone: Option<String>,
    pub name: String,
    pub size_gb: i32,
    #[serde(default)]
    pub is_auto_snapshot: bool,
    #[serde(default)]
    pub attach_instance_id: Option<String>,
    #[serde(default)]
    pub owner_user_id: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct StaticIpItemDto {
    pub id: String,
    pub owner_user_id: String,
    pub account_id: String,
    pub region: String,
    pub name: String,
    pub ip_address: String,
    pub is_attached: bool,
    pub attached_instance_id: Option<String>,
    pub idle_cost_warning: bool,
    pub lifecycle_state: String,
    pub dns_binding_hints: Vec<DnsBindingHint>,
    pub created_at: DateTime<Utc>,
}

impl From<StaticIpRecord> for StaticIpItemDto {
    fn from(r: StaticIpRecord) -> Self {
        Self {
            id: r.id.0.to_string(),
            owner_user_id: r
                .tenant_user_id
                .map(|u| u.0.to_string())
                .unwrap_or_default(),
            account_id: r.cloud_account_id.0.to_string(),
            region: r.region,
            name: r.cloud_name,
            ip_address: r.ip_address.to_string(),
            is_attached: r.attached_instance_id.is_some(),
            attached_instance_id: r.attached_instance_id.map(|i| i.0.to_string()),
            idle_cost_warning: r.is_idle,
            lifecycle_state: r.lifecycle_state,
            dns_binding_hints: r.dns_binding_hints,
            created_at: r.created_at,
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DiskItemDto {
    pub id: String,
    pub owner_user_id: String,
    pub account_id: String,
    pub region: String,
    pub name: String,
    pub size_gb: i32,
    pub state: String,
    pub attached_instance_id: Option<String>,
    pub is_system_disk: bool,
    pub orphan_cost_warning: bool,
    pub is_auto_snapshot: bool,
    pub created_at: DateTime<Utc>,
}

impl From<DiskRecord> for DiskItemDto {
    fn from(r: DiskRecord) -> Self {
        Self {
            id: r.id.0.to_string(),
            owner_user_id: r
                .tenant_user_id
                .map(|u| u.0.to_string())
                .unwrap_or_default(),
            account_id: r.cloud_account_id.0.to_string(),
            region: r.region,
            name: r.cloud_name,
            size_gb: r.size_gb,
            state: r.state,
            attached_instance_id: r.attached_instance_id.map(|i| i.0.to_string()),
            is_system_disk: r.is_system_disk,
            orphan_cost_warning: r.orphan_cost_warning,
            is_auto_snapshot: r.is_auto_snapshot,
            created_at: r.created_at,
        }
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct UpdateFirewallHttpRequest {
    pub rules: Vec<FirewallRuleInput>,
    pub expected_version: i64,
    #[serde(default = "default_true")]
    pub preserve_unselected: bool,
}

const fn default_true() -> bool {
    true
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct CreateFirewallTemplateHttpRequest {
    pub name: String,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default)]
    pub is_host_firewall_template: bool,
    pub rules: Vec<FirewallRuleInput>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct FirewallTemplateDto {
    pub id: String,
    pub name: String,
    pub description: Option<String>,
    pub is_system_preset: bool,
    pub is_host_firewall_template: bool,
    pub rules: Vec<FirewallRuleInput>,
    pub created_at: DateTime<Utc>,
}

impl From<FirewallTemplateRecord> for FirewallTemplateDto {
    fn from(r: FirewallTemplateRecord) -> Self {
        Self {
            id: r.id.to_string(),
            name: r.name,
            description: if r.description.is_empty() {
                None
            } else {
                Some(r.description)
            },
            is_system_preset: r.is_system_preset,
            is_host_firewall_template: r.is_host_firewall_template,
            rules: r.rules,
            created_at: r.created_at,
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct FirewallTemplatesPageDto {
    pub items: Vec<FirewallTemplateDto>,
    pub pagination: PaginationMeta,
    pub private_network_notice: String,
    pub host_private_network_template: HostPrivateFirewallTemplate,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct InstanceFirewallStateDto {
    pub instance_id: String,
    pub rules: Vec<FirewallRuleInput>,
    pub verified_at: DateTime<Utc>,
    pub version: i64,
    pub sync_state: String,
    pub private_network_notice: String,
}

impl From<InstanceFirewallState> for InstanceFirewallStateDto {
    fn from(s: InstanceFirewallState) -> Self {
        Self {
            instance_id: s.instance_id.0.to_string(),
            rules: s.rules,
            verified_at: s.verified_at,
            version: s.version,
            sync_state: s.sync_state,
            private_network_notice: s.private_network_notice,
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct FirewallUpdateAcceptedDto {
    pub job_id: Option<String>,
    pub batch_id: Option<String>,
    pub status: JobState,
    pub status_url: String,
    pub message: Option<String>,
    pub version: i64,
    pub rules: Vec<FirewallRuleInput>,
    pub verified_at: DateTime<Utc>,
    pub preserved_unselected_count: usize,
    pub reconciled_after_timeout: bool,
    pub private_network_notice: String,
}

impl From<FirewallUpdateOutcome> for FirewallUpdateAcceptedDto {
    fn from(o: FirewallUpdateOutcome) -> Self {
        Self {
            job_id: None,
            batch_id: None,
            status: JobState::Succeeded,
            status_url: format!("/api/v1/instances/{}/firewall", o.instance_id.0),
            message: Some("Firewall rules updated and verified via AWS read-back".to_string()),
            version: o.version,
            rules: o.rules,
            verified_at: o.verified_at,
            preserved_unselected_count: o.preserved_unselected_count,
            reconciled_after_timeout: o.reconciled_after_timeout,
            private_network_notice: o.private_network_notice,
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct NetworkAsyncAcceptedDto {
    pub job_id: Option<String>,
    pub batch_id: Option<String>,
    pub status: JobState,
    pub status_url: String,
    pub message: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub static_ip: Option<StaticIpItemDto>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub disk: Option<DiskItemDto>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub idle_cost_warning: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub orphan_cost_warning: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reconciled_after_timeout: Option<bool>,
}

impl From<StaticIpActionOutcome> for NetworkAsyncAcceptedDto {
    fn from(o: StaticIpActionOutcome) -> Self {
        let id = o.static_ip.id.0;
        let dto = StaticIpItemDto::from(o.static_ip);
        Self {
            job_id: None,
            batch_id: None,
            status: JobState::Succeeded,
            status_url: format!("/api/v1/static-ips/{id}"),
            message: Some(o.message),
            static_ip: Some(dto),
            disk: None,
            idle_cost_warning: Some(o.idle_cost_warning),
            orphan_cost_warning: None,
            reconciled_after_timeout: Some(o.reconciled_after_timeout),
        }
    }
}

impl From<StaticIpMigrateOutcome> for NetworkAsyncAcceptedDto {
    fn from(o: StaticIpMigrateOutcome) -> Self {
        let id = o.static_ip.id.0;
        let dto = StaticIpItemDto::from(o.static_ip);
        Self {
            job_id: None,
            batch_id: None,
            status: JobState::Succeeded,
            status_url: format!("/api/v1/static-ips/{id}"),
            message: Some(o.message),
            static_ip: Some(dto),
            disk: None,
            idle_cost_warning: Some(false),
            orphan_cost_warning: None,
            reconciled_after_timeout: Some(o.reconciled_after_timeout),
        }
    }
}

impl From<DiskActionOutcome> for NetworkAsyncAcceptedDto {
    fn from(o: DiskActionOutcome) -> Self {
        let id = o.disk.id.0;
        let dto = DiskItemDto::from(o.disk);
        Self {
            job_id: None,
            batch_id: None,
            status: JobState::Succeeded,
            status_url: format!("/api/v1/disks/{id}"),
            message: Some(o.message),
            static_ip: None,
            disk: Some(dto),
            idle_cost_warning: None,
            orphan_cost_warning: Some(o.orphan_cost_warning),
            reconciled_after_timeout: Some(o.reconciled_after_timeout),
        }
    }
}

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/static-ips", get(list_static_ips).post(allocate_static_ip))
        .route(
            "/static-ips/{id}",
            get(get_static_ip).delete(release_static_ip),
        )
        .route("/static-ips/{id}/attach", post(attach_static_ip))
        .route("/static-ips/{id}/detach", post(detach_static_ip))
        .route("/static-ips/{id}/migrate", post(migrate_static_ip))
        .route("/disks", get(list_disks).post(create_disk))
        .route("/disks/{id}", get(get_disk).delete(delete_disk))
        .route("/disks/{id}/attach", post(attach_disk))
        .route("/disks/{id}/detach", post(detach_disk))
        .route(
            "/instances/{id}/firewall",
            get(get_instance_firewall).put(update_instance_firewall),
        )
        .route(
            "/firewall-templates",
            get(list_firewall_templates).post(create_firewall_template),
        )
        .route(
            "/firewall-templates/{id}",
            patch(update_firewall_template).delete(delete_firewall_template),
        )
}

fn require_state(
    ext: Option<Extension<Arc<D05RouteState>>>,
    request_id: &RequestId,
) -> Result<Arc<D05RouteState>, ApiError> {
    ext.map(|Extension(s)| s).ok_or_else(|| {
        ApiError::new(
            CoreError::new(
                ErrorCode::MaintenanceMode,
                "D05 compute networking dependencies are not configured",
            ),
            request_id.clone(),
        )
    })
}

fn parse_uuid_not_found(raw: &str, request_id: &RequestId) -> Result<Uuid, ApiError> {
    Uuid::parse_str(raw.trim()).map_err(|_| {
        ApiError::new(
            CoreError::new(ErrorCode::NotFound, "The requested resource was not found"),
            request_id.clone(),
        )
    })
}

fn parse_uuid_validation(raw: &str, field: &str, request_id: &RequestId) -> Result<Uuid, ApiError> {
    Uuid::parse_str(raw.trim()).map_err(|_| {
        ApiError::new(
            CoreError::new(
                ErrorCode::ValidationError,
                format!("Invalid UUID for {field}"),
            )
            .with_detail(field, "must be a valid UUID"),
            request_id.clone(),
        )
    })
}

fn parse_json<T>(
    body: Result<Json<T>, JsonRejection>,
    request_id: &RequestId,
) -> Result<T, ApiError> {
    match body {
        Ok(Json(val)) => Ok(val),
        Err(rej) => Err(ApiError::from_json_rejection(rej, request_id.clone())),
    }
}

fn with_json<T: Serialize>(status: StatusCode, body: &T, request_id: &RequestId) -> Response {
    let mut resp = (status, Json(body)).into_response();
    set_request_id_header(resp.headers_mut(), request_id);
    resp
}

fn check_api_token_network_scope(auth: &AuthContext) -> Result<(), ApiError> {
    if auth.principal.identity_type == cp_core::AuthIdentityType::ApiToken {
        let ok = auth.principal.has_scope("network:write")
            || auth.principal.has_scope("instances:write")
            || auth.principal.has_scope("*");
        if !ok {
            return Err(ApiError::new(
                CoreError::new(
                    ErrorCode::Forbidden,
                    "missing required API token scope (accepted: network:write, instances:write, *)",
                ),
                auth.request_id.clone(),
            ));
        }
    }
    Ok(())
}

async fn list_static_ips(
    auth: AuthContext,
    ext: Option<Extension<Arc<D05RouteState>>>,
    pagination: PaginationParams,
    Query(filter): Query<NetworkListFilterQuery>,
) -> Result<Response, ApiError> {
    auth.require_role(&[Role::SuperAdmin, Role::Member, Role::Readonly])
        .map_err(|e| ApiError::new(e, auth.request_id.clone()))?;
    let st = require_state(ext, &auth.request_id)?;

    let account_id = filter
        .account_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| parse_uuid_validation(s, "account_id", &auth.request_id).map(AccountId))
        .transpose()?;

    let page_req = pagination.to_page_request();
    let (records, meta) = st
        .service
        .list_static_ips(
            &auth.principal,
            &page_req,
            account_id,
            filter.region.as_deref(),
        )
        .await
        .map_err(|e| ApiError::new(e, auth.request_id.clone()))?;

    let items: Vec<StaticIpItemDto> = records.into_iter().map(StaticIpItemDto::from).collect();
    let payload = PaginatedResponse {
        items,
        pagination: meta,
    };
    Ok(with_json(StatusCode::OK, &payload, &auth.request_id))
}

async fn get_static_ip(
    auth: AuthContext,
    ext: Option<Extension<Arc<D05RouteState>>>,
    Path(id_raw): Path<String>,
) -> Result<Response, ApiError> {
    auth.require_role(&[Role::SuperAdmin, Role::Member, Role::Readonly])
        .map_err(|e| ApiError::new(e, auth.request_id.clone()))?;
    let st = require_state(ext, &auth.request_id)?;
    let sip_id = StaticIpId(parse_uuid_not_found(&id_raw, &auth.request_id)?);

    let rec = st
        .service
        .get_static_ip(&auth.principal, sip_id)
        .await
        .map_err(|e| ApiError::new(e, auth.request_id.clone()))?;

    Ok(with_json(
        StatusCode::OK,
        &StaticIpItemDto::from(rec),
        &auth.request_id,
    ))
}

async fn allocate_static_ip(
    auth: AuthContext,
    ext: Option<Extension<Arc<D05RouteState>>>,
    maybe_c12: Option<Extension<C12CommandDeps>>,
    OptionalIdempotencyKey(idem_key): OptionalIdempotencyKey,
    body: Result<Json<CreateStaticIpHttpRequest>, JsonRejection>,
) -> Result<Response, ApiError> {
    auth.require_role(&[Role::SuperAdmin, Role::Member])
        .map_err(|e| ApiError::new(e, auth.request_id.clone()))?;
    auth.require_can_mutate()
        .map_err(|e| ApiError::new(e, auth.request_id.clone()))?;
    check_api_token_network_scope(&auth)?;

    let st = require_state(ext, &auth.request_id)?;
    let req = parse_json(body, &auth.request_id)?;
    let account_id = AccountId(parse_uuid_validation(
        &req.account_id,
        "account_id",
        &auth.request_id,
    )?);
    let attach_instance_id = req
        .attach_instance_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| parse_uuid_validation(s, "attach_instance_id", &auth.request_id).map(InstanceId))
        .transpose()?;
    let owner_user_id = req
        .owner_user_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| parse_uuid_validation(s, "owner_user_id", &auth.request_id).map(UserId))
        .transpose()?;

    let digest_str = canonical_request_digest(
        "static_ip.allocate",
        Some(&req.account_id),
        &json!({
            "account_id": account_id.0,
            "region": req.region.trim(),
            "name": req.name.trim(),
            "attach_instance_id": attach_instance_id.map(|i| i.0),
            "owner_user_id": owner_user_id.map(|u| u.0),
        }),
    )
    .map_err(|e| ApiError::new(e, auth.request_id.clone()))?;
    let request_digest =
        digest_str_to_bytes(&digest_str).map_err(|e| ApiError::new(e, auth.request_id.clone()))?;

    let input = AllocateStaticIpInput {
        account_id,
        region: req.region.clone(),
        name: req.name,
        attach_instance_id,
        owner_user_id,
    };
    let principal_state = PrincipalAuthzState::from(&auth.principal);
    let req_id = auth.request_id.clone();

    if let Some(Extension(c12)) = maybe_c12 {
        let spec = SyncCommandSpec {
            principal: auth.principal.clone(),
            request_id: req_id.clone(),
            idempotency_key: idem_key,
            action: "static_ip.allocate".to_string(),
            request_digest,
            cloud_account_id: Some(account_id),
            beneficiary_user_id: owner_user_id,
            region: Some(req.region),
            source_ip: auth.source_ip,
            bypass_maintenance_gate: false,
            allow_readonly_self_service: false,
            accepted_api_scopes: vec!["network:write", "instances:write", "*"],
            audit_action: Some("static_ip.allocate".to_string()),
        };
        let req_id_inner = req_id.clone();
        let outcome = c12
            .bus
            .execute_sync_command(spec, move || async move {
                let res = st
                    .service
                    .allocate_static_ip(&principal_state, input, &req_id_inner)
                    .await?;
                Ok((
                    StatusCode::ACCEPTED.as_u16(),
                    NetworkAsyncAcceptedDto::from(res),
                ))
            })
            .await
            .map_err(|e| ApiError::new(e, req_id.clone()))?;
        return Ok(sync_outcome_to_response(outcome, &req_id));
    }

    let res = st
        .service
        .allocate_static_ip(&principal_state, input, &req_id)
        .await
        .map_err(|e| ApiError::new(e, req_id.clone()))?;
    Ok(with_json(
        StatusCode::ACCEPTED,
        &NetworkAsyncAcceptedDto::from(res),
        &req_id,
    ))
}

async fn attach_static_ip(
    auth: AuthContext,
    ext: Option<Extension<Arc<D05RouteState>>>,
    maybe_c12: Option<Extension<C12CommandDeps>>,
    OptionalIdempotencyKey(idem_key): OptionalIdempotencyKey,
    Path(id_raw): Path<String>,
    body: Result<Json<TargetInstanceHttpRequest>, JsonRejection>,
) -> Result<Response, ApiError> {
    auth.require_role(&[Role::SuperAdmin, Role::Member])
        .map_err(|e| ApiError::new(e, auth.request_id.clone()))?;
    auth.require_can_mutate()
        .map_err(|e| ApiError::new(e, auth.request_id.clone()))?;
    check_api_token_network_scope(&auth)?;

    let st = require_state(ext, &auth.request_id)?;
    let sip_id = StaticIpId(parse_uuid_not_found(&id_raw, &auth.request_id)?);
    let req = parse_json(body, &auth.request_id)?;
    let target_instance_id = InstanceId(parse_uuid_validation(
        &req.target_instance_id,
        "target_instance_id",
        &auth.request_id,
    )?);

    let target_str = sip_id.0.to_string();
    let digest_str = canonical_request_digest(
        "static_ip.attach",
        Some(&target_str),
        &json!({ "target_instance_id": target_instance_id.0 }),
    )
    .map_err(|e| ApiError::new(e, auth.request_id.clone()))?;
    let request_digest =
        digest_str_to_bytes(&digest_str).map_err(|e| ApiError::new(e, auth.request_id.clone()))?;

    let principal_state = PrincipalAuthzState::from(&auth.principal);
    let req_id = auth.request_id.clone();

    if let Some(Extension(c12)) = maybe_c12 {
        let spec = SyncCommandSpec {
            principal: auth.principal.clone(),
            request_id: req_id.clone(),
            idempotency_key: idem_key,
            action: "static_ip.attach".to_string(),
            request_digest,
            cloud_account_id: None,
            beneficiary_user_id: None,
            region: None,
            source_ip: auth.source_ip,
            bypass_maintenance_gate: false,
            allow_readonly_self_service: false,
            accepted_api_scopes: vec!["network:write", "instances:write", "*"],
            audit_action: Some("static_ip.attach".to_string()),
        };
        let req_id_inner = req_id.clone();
        let outcome = c12
            .bus
            .execute_sync_command(spec, move || async move {
                let res = st
                    .service
                    .attach_static_ip(&principal_state, sip_id, target_instance_id, &req_id_inner)
                    .await?;
                Ok((
                    StatusCode::ACCEPTED.as_u16(),
                    NetworkAsyncAcceptedDto::from(res),
                ))
            })
            .await
            .map_err(|e| ApiError::new(e, req_id.clone()))?;
        return Ok(sync_outcome_to_response(outcome, &req_id));
    }

    let res = st
        .service
        .attach_static_ip(&principal_state, sip_id, target_instance_id, &req_id)
        .await
        .map_err(|e| ApiError::new(e, req_id.clone()))?;
    Ok(with_json(
        StatusCode::ACCEPTED,
        &NetworkAsyncAcceptedDto::from(res),
        &req_id,
    ))
}

async fn detach_static_ip(
    auth: AuthContext,
    ext: Option<Extension<Arc<D05RouteState>>>,
    maybe_c12: Option<Extension<C12CommandDeps>>,
    OptionalIdempotencyKey(idem_key): OptionalIdempotencyKey,
    Path(id_raw): Path<String>,
) -> Result<Response, ApiError> {
    auth.require_role(&[Role::SuperAdmin, Role::Member])
        .map_err(|e| ApiError::new(e, auth.request_id.clone()))?;
    auth.require_can_mutate()
        .map_err(|e| ApiError::new(e, auth.request_id.clone()))?;
    check_api_token_network_scope(&auth)?;

    let st = require_state(ext, &auth.request_id)?;
    let sip_id = StaticIpId(parse_uuid_not_found(&id_raw, &auth.request_id)?);

    let target_str = sip_id.0.to_string();
    let digest_str = canonical_request_digest("static_ip.detach", Some(&target_str), &json!({}))
        .map_err(|e| ApiError::new(e, auth.request_id.clone()))?;
    let request_digest =
        digest_str_to_bytes(&digest_str).map_err(|e| ApiError::new(e, auth.request_id.clone()))?;

    let principal_state = PrincipalAuthzState::from(&auth.principal);
    let req_id = auth.request_id.clone();

    if let Some(Extension(c12)) = maybe_c12 {
        let spec = SyncCommandSpec {
            principal: auth.principal.clone(),
            request_id: req_id.clone(),
            idempotency_key: idem_key,
            action: "static_ip.detach".to_string(),
            request_digest,
            cloud_account_id: None,
            beneficiary_user_id: None,
            region: None,
            source_ip: auth.source_ip,
            bypass_maintenance_gate: false,
            allow_readonly_self_service: false,
            accepted_api_scopes: vec!["network:write", "instances:write", "*"],
            audit_action: Some("static_ip.detach".to_string()),
        };
        let req_id_inner = req_id.clone();
        let outcome = c12
            .bus
            .execute_sync_command(spec, move || async move {
                let res = st
                    .service
                    .detach_static_ip(&principal_state, sip_id, &req_id_inner)
                    .await?;
                Ok((
                    StatusCode::ACCEPTED.as_u16(),
                    NetworkAsyncAcceptedDto::from(res),
                ))
            })
            .await
            .map_err(|e| ApiError::new(e, req_id.clone()))?;
        return Ok(sync_outcome_to_response(outcome, &req_id));
    }

    let res = st
        .service
        .detach_static_ip(&principal_state, sip_id, &req_id)
        .await
        .map_err(|e| ApiError::new(e, req_id.clone()))?;
    Ok(with_json(
        StatusCode::ACCEPTED,
        &NetworkAsyncAcceptedDto::from(res),
        &req_id,
    ))
}

async fn migrate_static_ip(
    auth: AuthContext,
    ext: Option<Extension<Arc<D05RouteState>>>,
    maybe_c12: Option<Extension<C12CommandDeps>>,
    OptionalIdempotencyKey(idem_key): OptionalIdempotencyKey,
    Path(id_raw): Path<String>,
    body: Result<Json<TargetInstanceHttpRequest>, JsonRejection>,
) -> Result<Response, ApiError> {
    auth.require_role(&[Role::SuperAdmin, Role::Member])
        .map_err(|e| ApiError::new(e, auth.request_id.clone()))?;
    auth.require_can_mutate()
        .map_err(|e| ApiError::new(e, auth.request_id.clone()))?;
    check_api_token_network_scope(&auth)?;

    let st = require_state(ext, &auth.request_id)?;
    let sip_id = StaticIpId(parse_uuid_not_found(&id_raw, &auth.request_id)?);
    let req = parse_json(body, &auth.request_id)?;
    let target_instance_id = InstanceId(parse_uuid_validation(
        &req.target_instance_id,
        "target_instance_id",
        &auth.request_id,
    )?);

    let target_str = sip_id.0.to_string();
    let digest_str = canonical_request_digest(
        "static_ip.migrate",
        Some(&target_str),
        &json!({ "target_instance_id": target_instance_id.0 }),
    )
    .map_err(|e| ApiError::new(e, auth.request_id.clone()))?;
    let request_digest =
        digest_str_to_bytes(&digest_str).map_err(|e| ApiError::new(e, auth.request_id.clone()))?;

    let principal_state = PrincipalAuthzState::from(&auth.principal);
    let req_id = auth.request_id.clone();

    if let Some(Extension(c12)) = maybe_c12 {
        let spec = SyncCommandSpec {
            principal: auth.principal.clone(),
            request_id: req_id.clone(),
            idempotency_key: idem_key,
            action: "static_ip.migrate".to_string(),
            request_digest,
            cloud_account_id: None,
            beneficiary_user_id: None,
            region: None,
            source_ip: auth.source_ip,
            bypass_maintenance_gate: false,
            allow_readonly_self_service: false,
            accepted_api_scopes: vec!["network:write", "instances:write", "*"],
            audit_action: Some("static_ip.migrate".to_string()),
        };
        let req_id_inner = req_id.clone();
        let outcome = c12
            .bus
            .execute_sync_command(spec, move || async move {
                let res = st
                    .service
                    .migrate_static_ip(&principal_state, sip_id, target_instance_id, &req_id_inner)
                    .await?;
                Ok((
                    StatusCode::ACCEPTED.as_u16(),
                    NetworkAsyncAcceptedDto::from(res),
                ))
            })
            .await
            .map_err(|e| ApiError::new(e, req_id.clone()))?;
        return Ok(sync_outcome_to_response(outcome, &req_id));
    }

    let res = st
        .service
        .migrate_static_ip(&principal_state, sip_id, target_instance_id, &req_id)
        .await
        .map_err(|e| ApiError::new(e, req_id.clone()))?;
    Ok(with_json(
        StatusCode::ACCEPTED,
        &NetworkAsyncAcceptedDto::from(res),
        &req_id,
    ))
}

async fn release_static_ip(
    auth: AuthContext,
    ext: Option<Extension<Arc<D05RouteState>>>,
    maybe_c12: Option<Extension<C12CommandDeps>>,
    OptionalIdempotencyKey(idem_key): OptionalIdempotencyKey,
    OptionalConfirmationToken(confirm_token): OptionalConfirmationToken,
    Query(query): Query<ForceDetachQuery>,
    Path(id_raw): Path<String>,
) -> Result<Response, ApiError> {
    auth.require_role(&[Role::SuperAdmin, Role::Member])
        .map_err(|e| ApiError::new(e, auth.request_id.clone()))?;
    auth.require_can_mutate()
        .map_err(|e| ApiError::new(e, auth.request_id.clone()))?;
    check_api_token_network_scope(&auth)?;

    let st = require_state(ext, &auth.request_id)?;
    let sip_id = StaticIpId(parse_uuid_not_found(&id_raw, &auth.request_id)?);

    let force_detach = query.force_detach;
    if force_detach {
        auth.require_recent_reauth(Utc::now())
            .map_err(|e| ApiError::new(e, auth.request_id.clone()))?;
        if confirm_token.is_none() {
            return Err(ApiError::new(
                CoreError::new(
                    ErrorCode::ConfirmationRequired,
                    "X-Confirmation-Token is required when force_detach=true",
                ),
                auth.request_id.clone(),
            ));
        }
    }

    let target_str = sip_id.0.to_string();
    let digest_str = canonical_request_digest(
        "static_ip.release",
        Some(&target_str),
        &json!({ "force_detach": force_detach }),
    )
    .map_err(|e| ApiError::new(e, auth.request_id.clone()))?;
    let request_digest =
        digest_str_to_bytes(&digest_str).map_err(|e| ApiError::new(e, auth.request_id.clone()))?;

    let scope_refs = vec![ResourceGenerationRef {
        resource_type: ResourceKind::Instance,
        resource_id: sip_id.0.to_string(),
        generation: 1,
    }];
    let scope_digest_str = compute_target_scope_digest(&scope_refs)
        .map_err(|e| ApiError::new(e, auth.request_id.clone()))?;
    let scope_digest = digest_str_to_bytes(&scope_digest_str)
        .map_err(|e| ApiError::new(e, auth.request_id.clone()))?;

    let principal_state = PrincipalAuthzState::from(&auth.principal);
    let req_id = auth.request_id.clone();

    if let Some(Extension(c12)) = maybe_c12 {
        let spec = SyncCommandSpec {
            principal: auth.principal.clone(),
            request_id: req_id.clone(),
            idempotency_key: idem_key,
            action: "static_ip.release".to_string(),
            request_digest: request_digest.clone(),
            cloud_account_id: None,
            beneficiary_user_id: None,
            region: None,
            source_ip: auth.source_ip,
            bypass_maintenance_gate: false,
            allow_readonly_self_service: false,
            accepted_api_scopes: vec!["network:write", "instances:write", "*"],
            audit_action: Some("static_ip.release".to_string()),
        };
        let req_id_inner = req_id.clone();
        let outcome = c12
            .bus
            .execute_sync_command(spec, move || async move {
                st.service
                    .preflight_release_static_ip(&principal_state, sip_id, force_detach)
                    .await?;
                if force_detach {
                    let token = confirm_token.ok_or_else(|| {
                        CoreError::new(
                            ErrorCode::ConfirmationRequired,
                            "X-Confirmation-Token is required for force_detach",
                        )
                    })?;
                    st.c02_authz
                        .verify_and_consume_confirmation(
                            &principal_state.principal,
                            &token,
                            "static_ip.release",
                            &scope_digest,
                            &request_digest,
                        )
                        .await?;
                }
                let res = st
                    .service
                    .release_static_ip(&principal_state, sip_id, force_detach, &req_id_inner)
                    .await?;
                Ok((
                    StatusCode::ACCEPTED.as_u16(),
                    NetworkAsyncAcceptedDto::from(res),
                ))
            })
            .await
            .map_err(|e| ApiError::new(e, req_id.clone()))?;
        return Ok(sync_outcome_to_response(outcome, &req_id));
    }

    st.service
        .preflight_release_static_ip(&principal_state, sip_id, force_detach)
        .await
        .map_err(|e| ApiError::new(e, req_id.clone()))?;
    if force_detach {
        let token = confirm_token.ok_or_else(|| {
            ApiError::new(
                CoreError::new(
                    ErrorCode::ConfirmationRequired,
                    "X-Confirmation-Token is required for force_detach",
                ),
                req_id.clone(),
            )
        })?;
        st.c02_authz
            .verify_and_consume_confirmation(
                &principal_state.principal,
                &token,
                "static_ip.release",
                &scope_digest,
                &request_digest,
            )
            .await
            .map_err(|e| ApiError::new(e, req_id.clone()))?;
    }
    let res = st
        .service
        .release_static_ip(&principal_state, sip_id, force_detach, &req_id)
        .await
        .map_err(|e| ApiError::new(e, req_id.clone()))?;
    Ok(with_json(
        StatusCode::ACCEPTED,
        &NetworkAsyncAcceptedDto::from(res),
        &req_id,
    ))
}

async fn list_disks(
    auth: AuthContext,
    ext: Option<Extension<Arc<D05RouteState>>>,
    pagination: PaginationParams,
    Query(filter): Query<NetworkListFilterQuery>,
) -> Result<Response, ApiError> {
    auth.require_role(&[Role::SuperAdmin, Role::Member, Role::Readonly])
        .map_err(|e| ApiError::new(e, auth.request_id.clone()))?;
    let st = require_state(ext, &auth.request_id)?;

    let account_id = filter
        .account_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| parse_uuid_validation(s, "account_id", &auth.request_id).map(AccountId))
        .transpose()?;

    let mut page_req = pagination.to_page_request();
    if page_req.sort_by.is_none() {
        page_req.sort_by = Some("id".to_string());
    }
    let (records, meta) = st
        .service
        .list_disks(
            &auth.principal,
            &page_req,
            account_id,
            filter.region.as_deref(),
        )
        .await
        .map_err(|e| ApiError::new(e, auth.request_id.clone()))?;

    let items: Vec<DiskItemDto> = records.into_iter().map(DiskItemDto::from).collect();
    let payload = PaginatedResponse {
        items,
        pagination: meta,
    };
    Ok(with_json(StatusCode::OK, &payload, &auth.request_id))
}

async fn get_disk(
    auth: AuthContext,
    ext: Option<Extension<Arc<D05RouteState>>>,
    Path(id_raw): Path<String>,
) -> Result<Response, ApiError> {
    auth.require_role(&[Role::SuperAdmin, Role::Member, Role::Readonly])
        .map_err(|e| ApiError::new(e, auth.request_id.clone()))?;
    let st = require_state(ext, &auth.request_id)?;
    let disk_id = DiskId(parse_uuid_not_found(&id_raw, &auth.request_id)?);

    let rec = st
        .service
        .get_disk(&auth.principal, disk_id)
        .await
        .map_err(|e| ApiError::new(e, auth.request_id.clone()))?;

    Ok(with_json(
        StatusCode::OK,
        &DiskItemDto::from(rec),
        &auth.request_id,
    ))
}

async fn create_disk(
    auth: AuthContext,
    ext: Option<Extension<Arc<D05RouteState>>>,
    maybe_c12: Option<Extension<C12CommandDeps>>,
    OptionalIdempotencyKey(idem_key): OptionalIdempotencyKey,
    body: Result<Json<CreateDiskHttpRequest>, JsonRejection>,
) -> Result<Response, ApiError> {
    auth.require_role(&[Role::SuperAdmin, Role::Member])
        .map_err(|e| ApiError::new(e, auth.request_id.clone()))?;
    auth.require_can_mutate()
        .map_err(|e| ApiError::new(e, auth.request_id.clone()))?;
    check_api_token_network_scope(&auth)?;

    let st = require_state(ext, &auth.request_id)?;
    let req = parse_json(body, &auth.request_id)?;
    let account_id = AccountId(parse_uuid_validation(
        &req.account_id,
        "account_id",
        &auth.request_id,
    )?);
    let attach_instance_id = req
        .attach_instance_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| parse_uuid_validation(s, "attach_instance_id", &auth.request_id).map(InstanceId))
        .transpose()?;
    let owner_user_id = req
        .owner_user_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| parse_uuid_validation(s, "owner_user_id", &auth.request_id).map(UserId))
        .transpose()?;

    let digest_str = canonical_request_digest(
        "disk.create",
        Some(&req.account_id),
        &json!({
            "account_id": account_id.0,
            "region": req.region.trim(),
            "availability_zone": req.availability_zone.as_deref().map(str::trim),
            "name": req.name.trim(),
            "size_gb": req.size_gb,
            "is_auto_snapshot": req.is_auto_snapshot,
            "attach_instance_id": attach_instance_id.map(|i| i.0),
            "owner_user_id": owner_user_id.map(|u| u.0),
        }),
    )
    .map_err(|e| ApiError::new(e, auth.request_id.clone()))?;
    let request_digest =
        digest_str_to_bytes(&digest_str).map_err(|e| ApiError::new(e, auth.request_id.clone()))?;

    let input = CreateDiskInput {
        account_id,
        region: req.region.clone(),
        availability_zone: req.availability_zone,
        name: req.name,
        size_gb: req.size_gb,
        is_auto_snapshot: req.is_auto_snapshot,
        attach_instance_id,
        owner_user_id,
    };
    let principal_state = PrincipalAuthzState::from(&auth.principal);
    let req_id = auth.request_id.clone();

    if let Some(Extension(c12)) = maybe_c12 {
        let spec = SyncCommandSpec {
            principal: auth.principal.clone(),
            request_id: req_id.clone(),
            idempotency_key: idem_key,
            action: "disk.create".to_string(),
            request_digest,
            cloud_account_id: Some(account_id),
            beneficiary_user_id: owner_user_id,
            region: Some(req.region),
            source_ip: auth.source_ip,
            bypass_maintenance_gate: false,
            allow_readonly_self_service: false,
            accepted_api_scopes: vec!["network:write", "instances:write", "*"],
            audit_action: Some("disk.create".to_string()),
        };
        let req_id_inner = req_id.clone();
        let outcome = c12
            .bus
            .execute_sync_command(spec, move || async move {
                let res = st
                    .service
                    .create_disk(&principal_state, input, &req_id_inner)
                    .await?;
                Ok((
                    StatusCode::ACCEPTED.as_u16(),
                    NetworkAsyncAcceptedDto::from(res),
                ))
            })
            .await
            .map_err(|e| ApiError::new(e, req_id.clone()))?;
        return Ok(sync_outcome_to_response(outcome, &req_id));
    }

    let res = st
        .service
        .create_disk(&principal_state, input, &req_id)
        .await
        .map_err(|e| ApiError::new(e, req_id.clone()))?;
    Ok(with_json(
        StatusCode::ACCEPTED,
        &NetworkAsyncAcceptedDto::from(res),
        &req_id,
    ))
}

async fn attach_disk(
    auth: AuthContext,
    ext: Option<Extension<Arc<D05RouteState>>>,
    maybe_c12: Option<Extension<C12CommandDeps>>,
    OptionalIdempotencyKey(idem_key): OptionalIdempotencyKey,
    Path(id_raw): Path<String>,
    body: Result<Json<AttachDiskHttpRequest>, JsonRejection>,
) -> Result<Response, ApiError> {
    auth.require_role(&[Role::SuperAdmin, Role::Member])
        .map_err(|e| ApiError::new(e, auth.request_id.clone()))?;
    auth.require_can_mutate()
        .map_err(|e| ApiError::new(e, auth.request_id.clone()))?;
    check_api_token_network_scope(&auth)?;

    let st = require_state(ext, &auth.request_id)?;
    let disk_id = DiskId(parse_uuid_not_found(&id_raw, &auth.request_id)?);
    let req = parse_json(body, &auth.request_id)?;
    let target_instance_id = InstanceId(parse_uuid_validation(
        &req.target_instance_id,
        "target_instance_id",
        &auth.request_id,
    )?);

    let target_str = disk_id.0.to_string();
    let digest_str = canonical_request_digest(
        "disk.attach",
        Some(&target_str),
        &json!({
            "target_instance_id": target_instance_id.0,
            "disk_path": req.disk_path,
        }),
    )
    .map_err(|e| ApiError::new(e, auth.request_id.clone()))?;
    let request_digest =
        digest_str_to_bytes(&digest_str).map_err(|e| ApiError::new(e, auth.request_id.clone()))?;

    let principal_state = PrincipalAuthzState::from(&auth.principal);
    let req_id = auth.request_id.clone();

    if let Some(Extension(c12)) = maybe_c12 {
        let spec = SyncCommandSpec {
            principal: auth.principal.clone(),
            request_id: req_id.clone(),
            idempotency_key: idem_key,
            action: "disk.attach".to_string(),
            request_digest,
            cloud_account_id: None,
            beneficiary_user_id: None,
            region: None,
            source_ip: auth.source_ip,
            bypass_maintenance_gate: false,
            allow_readonly_self_service: false,
            accepted_api_scopes: vec!["network:write", "instances:write", "*"],
            audit_action: Some("disk.attach".to_string()),
        };
        let req_id_inner = req_id.clone();
        let disk_path = req.disk_path.clone();
        let outcome = c12
            .bus
            .execute_sync_command(spec, move || async move {
                let res = st
                    .service
                    .attach_disk(
                        &principal_state,
                        disk_id,
                        target_instance_id,
                        disk_path.as_deref(),
                        &req_id_inner,
                    )
                    .await?;
                Ok((
                    StatusCode::ACCEPTED.as_u16(),
                    NetworkAsyncAcceptedDto::from(res),
                ))
            })
            .await
            .map_err(|e| ApiError::new(e, req_id.clone()))?;
        return Ok(sync_outcome_to_response(outcome, &req_id));
    }

    let res = st
        .service
        .attach_disk(
            &principal_state,
            disk_id,
            target_instance_id,
            req.disk_path.as_deref(),
            &req_id,
        )
        .await
        .map_err(|e| ApiError::new(e, req_id.clone()))?;
    Ok(with_json(
        StatusCode::ACCEPTED,
        &NetworkAsyncAcceptedDto::from(res),
        &req_id,
    ))
}

async fn detach_disk(
    auth: AuthContext,
    ext: Option<Extension<Arc<D05RouteState>>>,
    maybe_c12: Option<Extension<C12CommandDeps>>,
    OptionalIdempotencyKey(idem_key): OptionalIdempotencyKey,
    Path(id_raw): Path<String>,
) -> Result<Response, ApiError> {
    auth.require_role(&[Role::SuperAdmin, Role::Member])
        .map_err(|e| ApiError::new(e, auth.request_id.clone()))?;
    auth.require_can_mutate()
        .map_err(|e| ApiError::new(e, auth.request_id.clone()))?;
    check_api_token_network_scope(&auth)?;

    let st = require_state(ext, &auth.request_id)?;
    let disk_id = DiskId(parse_uuid_not_found(&id_raw, &auth.request_id)?);

    let target_str = disk_id.0.to_string();
    let digest_str = canonical_request_digest("disk.detach", Some(&target_str), &json!({}))
        .map_err(|e| ApiError::new(e, auth.request_id.clone()))?;
    let request_digest =
        digest_str_to_bytes(&digest_str).map_err(|e| ApiError::new(e, auth.request_id.clone()))?;

    let principal_state = PrincipalAuthzState::from(&auth.principal);
    let req_id = auth.request_id.clone();

    if let Some(Extension(c12)) = maybe_c12 {
        let spec = SyncCommandSpec {
            principal: auth.principal.clone(),
            request_id: req_id.clone(),
            idempotency_key: idem_key,
            action: "disk.detach".to_string(),
            request_digest,
            cloud_account_id: None,
            beneficiary_user_id: None,
            region: None,
            source_ip: auth.source_ip,
            bypass_maintenance_gate: false,
            allow_readonly_self_service: false,
            accepted_api_scopes: vec!["network:write", "instances:write", "*"],
            audit_action: Some("disk.detach".to_string()),
        };
        let req_id_inner = req_id.clone();
        let outcome = c12
            .bus
            .execute_sync_command(spec, move || async move {
                let res = st
                    .service
                    .detach_disk(&principal_state, disk_id, &req_id_inner)
                    .await?;
                Ok((
                    StatusCode::ACCEPTED.as_u16(),
                    NetworkAsyncAcceptedDto::from(res),
                ))
            })
            .await
            .map_err(|e| ApiError::new(e, req_id.clone()))?;
        return Ok(sync_outcome_to_response(outcome, &req_id));
    }

    let res = st
        .service
        .detach_disk(&principal_state, disk_id, &req_id)
        .await
        .map_err(|e| ApiError::new(e, req_id.clone()))?;
    Ok(with_json(
        StatusCode::ACCEPTED,
        &NetworkAsyncAcceptedDto::from(res),
        &req_id,
    ))
}

async fn delete_disk(
    auth: AuthContext,
    ConfirmationToken(confirm_token): ConfirmationToken,
    OptionalIdempotencyKey(idem_key): OptionalIdempotencyKey,
    ext: Option<Extension<Arc<D05RouteState>>>,
    maybe_c12: Option<Extension<C12CommandDeps>>,
    Query(query): Query<ForceDetachQuery>,
    Path(id_raw): Path<String>,
) -> Result<Response, ApiError> {
    auth.require_role(&[Role::SuperAdmin, Role::Member])
        .map_err(|e| ApiError::new(e, auth.request_id.clone()))?;
    auth.require_can_mutate()
        .map_err(|e| ApiError::new(e, auth.request_id.clone()))?;
    check_api_token_network_scope(&auth)?;
    auth.require_recent_reauth(Utc::now())
        .map_err(|e| ApiError::new(e, auth.request_id.clone()))?;

    let st = require_state(ext, &auth.request_id)?;
    let disk_id = DiskId(parse_uuid_not_found(&id_raw, &auth.request_id)?);
    let force_detach = query.force_detach;

    let target_str = disk_id.0.to_string();
    let digest_str = canonical_request_digest(
        "disk.delete",
        Some(&target_str),
        &json!({ "force_detach": force_detach }),
    )
    .map_err(|e| ApiError::new(e, auth.request_id.clone()))?;
    let request_digest =
        digest_str_to_bytes(&digest_str).map_err(|e| ApiError::new(e, auth.request_id.clone()))?;

    let scope_refs = vec![ResourceGenerationRef {
        resource_type: ResourceKind::Instance,
        resource_id: disk_id.0.to_string(),
        generation: 1,
    }];
    let scope_digest_str = compute_target_scope_digest(&scope_refs)
        .map_err(|e| ApiError::new(e, auth.request_id.clone()))?;
    let scope_digest = digest_str_to_bytes(&scope_digest_str)
        .map_err(|e| ApiError::new(e, auth.request_id.clone()))?;

    let principal_state = PrincipalAuthzState::from(&auth.principal);
    let req_id = auth.request_id.clone();

    if let Some(Extension(c12)) = maybe_c12 {
        let spec = SyncCommandSpec {
            principal: auth.principal.clone(),
            request_id: req_id.clone(),
            idempotency_key: idem_key,
            action: "disk.delete".to_string(),
            request_digest: request_digest.clone(),
            cloud_account_id: None,
            beneficiary_user_id: None,
            region: None,
            source_ip: auth.source_ip,
            bypass_maintenance_gate: false,
            allow_readonly_self_service: false,
            accepted_api_scopes: vec!["network:write", "instances:write", "*"],
            audit_action: Some("disk.delete".to_string()),
        };
        let req_id_inner = req_id.clone();
        let outcome = c12
            .bus
            .execute_sync_command(spec, move || async move {
                st.service
                    .preflight_delete_disk(&principal_state, disk_id, force_detach)
                    .await?;
                st.c02_authz
                    .verify_and_consume_confirmation(
                        &principal_state.principal,
                        &confirm_token,
                        "disk.delete",
                        &scope_digest,
                        &request_digest,
                    )
                    .await?;
                let res = st
                    .service
                    .delete_disk(&principal_state, disk_id, force_detach, &req_id_inner)
                    .await?;
                Ok((
                    StatusCode::ACCEPTED.as_u16(),
                    NetworkAsyncAcceptedDto::from(res),
                ))
            })
            .await
            .map_err(|e| ApiError::new(e, req_id.clone()))?;
        return Ok(sync_outcome_to_response(outcome, &req_id));
    }

    st.service
        .preflight_delete_disk(&principal_state, disk_id, force_detach)
        .await
        .map_err(|e| ApiError::new(e, req_id.clone()))?;
    st.c02_authz
        .verify_and_consume_confirmation(
            &principal_state.principal,
            &confirm_token,
            "disk.delete",
            &scope_digest,
            &request_digest,
        )
        .await
        .map_err(|e| ApiError::new(e, req_id.clone()))?;
    let res = st
        .service
        .delete_disk(&principal_state, disk_id, force_detach, &req_id)
        .await
        .map_err(|e| ApiError::new(e, req_id.clone()))?;
    Ok(with_json(
        StatusCode::ACCEPTED,
        &NetworkAsyncAcceptedDto::from(res),
        &req_id,
    ))
}

async fn get_instance_firewall(
    auth: AuthContext,
    ext: Option<Extension<Arc<D05RouteState>>>,
    Path(id_raw): Path<String>,
) -> Result<Response, ApiError> {
    auth.require_role(&[Role::SuperAdmin, Role::Member, Role::Readonly])
        .map_err(|e| ApiError::new(e, auth.request_id.clone()))?;
    let st = require_state(ext, &auth.request_id)?;
    let instance_id = InstanceId(parse_uuid_not_found(&id_raw, &auth.request_id)?);

    let state = st
        .service
        .get_instance_firewall(&auth.principal, instance_id, &auth.request_id)
        .await
        .map_err(|e| ApiError::new(e, auth.request_id.clone()))?;

    Ok(with_json(
        StatusCode::OK,
        &InstanceFirewallStateDto::from(state),
        &auth.request_id,
    ))
}

async fn update_instance_firewall(
    auth: AuthContext,
    ext: Option<Extension<Arc<D05RouteState>>>,
    maybe_c12: Option<Extension<C12CommandDeps>>,
    OptionalIdempotencyKey(idem_key): OptionalIdempotencyKey,
    Path(id_raw): Path<String>,
    body: Result<Json<UpdateFirewallHttpRequest>, JsonRejection>,
) -> Result<Response, ApiError> {
    auth.require_role(&[Role::SuperAdmin, Role::Member])
        .map_err(|e| ApiError::new(e, auth.request_id.clone()))?;
    auth.require_can_mutate()
        .map_err(|e| ApiError::new(e, auth.request_id.clone()))?;
    check_api_token_network_scope(&auth)?;

    let st = require_state(ext, &auth.request_id)?;
    let instance_id = InstanceId(parse_uuid_not_found(&id_raw, &auth.request_id)?);
    let req = parse_json(body, &auth.request_id)?;

    let target_str = instance_id.0.to_string();
    let digest_str = canonical_request_digest(
        "firewall.update",
        Some(&target_str),
        &json!({
            "expected_version": req.expected_version,
            "preserve_unselected": req.preserve_unselected,
            "rules": req.rules,
        }),
    )
    .map_err(|e| ApiError::new(e, auth.request_id.clone()))?;
    let request_digest =
        digest_str_to_bytes(&digest_str).map_err(|e| ApiError::new(e, auth.request_id.clone()))?;

    let principal_state = PrincipalAuthzState::from(&auth.principal);
    let req_id = auth.request_id.clone();

    if let Some(Extension(c12)) = maybe_c12 {
        let spec = SyncCommandSpec {
            principal: auth.principal.clone(),
            request_id: req_id.clone(),
            idempotency_key: idem_key,
            action: "firewall.update".to_string(),
            request_digest,
            cloud_account_id: None,
            beneficiary_user_id: None,
            region: None,
            source_ip: auth.source_ip,
            bypass_maintenance_gate: false,
            allow_readonly_self_service: false,
            accepted_api_scopes: vec!["network:write", "instances:write", "*"],
            audit_action: Some("firewall.update".to_string()),
        };
        let req_id_inner = req_id.clone();
        let outcome = c12
            .bus
            .execute_sync_command(spec, move || async move {
                let res = st
                    .service
                    .update_instance_firewall(
                        &principal_state,
                        instance_id,
                        req.expected_version,
                        req.rules,
                        req.preserve_unselected,
                        &req_id_inner,
                    )
                    .await?;
                Ok((
                    StatusCode::ACCEPTED.as_u16(),
                    FirewallUpdateAcceptedDto::from(res),
                ))
            })
            .await
            .map_err(|e| ApiError::new(e, req_id.clone()))?;
        return Ok(sync_outcome_to_response(outcome, &req_id));
    }

    let res = st
        .service
        .update_instance_firewall(
            &principal_state,
            instance_id,
            req.expected_version,
            req.rules,
            req.preserve_unselected,
            &req_id,
        )
        .await
        .map_err(|e| ApiError::new(e, req_id.clone()))?;
    Ok(with_json(
        StatusCode::ACCEPTED,
        &FirewallUpdateAcceptedDto::from(res),
        &req_id,
    ))
}

async fn list_firewall_templates(
    auth: AuthContext,
    ext: Option<Extension<Arc<D05RouteState>>>,
    pagination: PaginationParams,
) -> Result<Response, ApiError> {
    auth.require_role(&[Role::SuperAdmin, Role::Member, Role::Readonly])
        .map_err(|e| ApiError::new(e, auth.request_id.clone()))?;
    let st = require_state(ext, &auth.request_id)?;
    let page_req = pagination.to_page_request();

    let (records, meta) = st
        .service
        .list_firewall_templates(&auth.principal, &page_req)
        .await
        .map_err(|e| ApiError::new(e, auth.request_id.clone()))?;

    let items: Vec<FirewallTemplateDto> =
        records.into_iter().map(FirewallTemplateDto::from).collect();
    let payload = FirewallTemplatesPageDto {
        items,
        pagination: meta,
        private_network_notice: HOST_PRIVATE_NETWORK_BOUNDARY_NOTICE.to_string(),
        host_private_network_template: default_host_private_network_deny_template(),
    };
    Ok(with_json(StatusCode::OK, &payload, &auth.request_id))
}

async fn create_firewall_template(
    auth: AuthContext,
    ext: Option<Extension<Arc<D05RouteState>>>,
    maybe_c12: Option<Extension<C12CommandDeps>>,
    OptionalIdempotencyKey(idem_key): OptionalIdempotencyKey,
    body: Result<Json<CreateFirewallTemplateHttpRequest>, JsonRejection>,
) -> Result<Response, ApiError> {
    auth.require_role(&[Role::SuperAdmin, Role::Member])
        .map_err(|e| ApiError::new(e, auth.request_id.clone()))?;
    auth.require_can_mutate()
        .map_err(|e| ApiError::new(e, auth.request_id.clone()))?;
    check_api_token_network_scope(&auth)?;

    let st = require_state(ext, &auth.request_id)?;
    let req = parse_json(body, &auth.request_id)?;

    let digest_str = canonical_request_digest(
        "firewall_template.create",
        None,
        &json!({
            "name": req.name.trim(),
            "description": req.description,
            "is_host_firewall_template": req.is_host_firewall_template,
            "rules": req.rules,
        }),
    )
    .map_err(|e| ApiError::new(e, auth.request_id.clone()))?;
    let request_digest =
        digest_str_to_bytes(&digest_str).map_err(|e| ApiError::new(e, auth.request_id.clone()))?;

    let principal_state = PrincipalAuthzState::from(&auth.principal);
    let req_id = auth.request_id.clone();

    if let Some(Extension(c12)) = maybe_c12 {
        let spec = SyncCommandSpec {
            principal: auth.principal.clone(),
            request_id: req_id.clone(),
            idempotency_key: idem_key,
            action: "firewall_template.create".to_string(),
            request_digest,
            cloud_account_id: None,
            beneficiary_user_id: None,
            region: None,
            source_ip: auth.source_ip,
            bypass_maintenance_gate: false,
            allow_readonly_self_service: false,
            accepted_api_scopes: vec!["network:write", "instances:write", "*"],
            audit_action: Some("firewall_template.create".to_string()),
        };
        let outcome = c12
            .bus
            .execute_sync_command(spec, move || async move {
                let rec = st
                    .service
                    .create_firewall_template(
                        &principal_state,
                        req.name,
                        req.description,
                        req.is_host_firewall_template,
                        req.rules,
                    )
                    .await?;
                Ok((StatusCode::CREATED.as_u16(), FirewallTemplateDto::from(rec)))
            })
            .await
            .map_err(|e| ApiError::new(e, req_id.clone()))?;
        return Ok(sync_outcome_to_response(outcome, &req_id));
    }

    let rec = st
        .service
        .create_firewall_template(
            &principal_state,
            req.name,
            req.description,
            req.is_host_firewall_template,
            req.rules,
        )
        .await
        .map_err(|e| ApiError::new(e, req_id.clone()))?;
    Ok(with_json(
        StatusCode::CREATED,
        &FirewallTemplateDto::from(rec),
        &req_id,
    ))
}

async fn update_firewall_template(
    auth: AuthContext,
    ext: Option<Extension<Arc<D05RouteState>>>,
    maybe_c12: Option<Extension<C12CommandDeps>>,
    OptionalIdempotencyKey(idem_key): OptionalIdempotencyKey,
    Path(id_raw): Path<String>,
    body: Result<Json<CreateFirewallTemplateHttpRequest>, JsonRejection>,
) -> Result<Response, ApiError> {
    auth.require_role(&[Role::SuperAdmin, Role::Member])
        .map_err(|e| ApiError::new(e, auth.request_id.clone()))?;
    auth.require_can_mutate()
        .map_err(|e| ApiError::new(e, auth.request_id.clone()))?;
    check_api_token_network_scope(&auth)?;

    let st = require_state(ext, &auth.request_id)?;
    let template_id = parse_uuid_not_found(&id_raw, &auth.request_id)?;
    let req = parse_json(body, &auth.request_id)?;

    let target_str = template_id.to_string();
    let digest_str = canonical_request_digest(
        "firewall_template.update",
        Some(&target_str),
        &json!({
            "name": req.name.trim(),
            "description": req.description,
            "rules": req.rules,
        }),
    )
    .map_err(|e| ApiError::new(e, auth.request_id.clone()))?;
    let request_digest =
        digest_str_to_bytes(&digest_str).map_err(|e| ApiError::new(e, auth.request_id.clone()))?;

    let principal_state = PrincipalAuthzState::from(&auth.principal);
    let req_id = auth.request_id.clone();

    if let Some(Extension(c12)) = maybe_c12 {
        let spec = SyncCommandSpec {
            principal: auth.principal.clone(),
            request_id: req_id.clone(),
            idempotency_key: idem_key,
            action: "firewall_template.update".to_string(),
            request_digest,
            cloud_account_id: None,
            beneficiary_user_id: None,
            region: None,
            source_ip: auth.source_ip,
            bypass_maintenance_gate: false,
            allow_readonly_self_service: false,
            accepted_api_scopes: vec!["network:write", "instances:write", "*"],
            audit_action: Some("firewall_template.update".to_string()),
        };
        let outcome = c12
            .bus
            .execute_sync_command(spec, move || async move {
                let rec = st
                    .service
                    .update_firewall_template(
                        &principal_state,
                        template_id,
                        req.name,
                        req.description,
                        req.rules,
                    )
                    .await?;
                Ok((StatusCode::OK.as_u16(), FirewallTemplateDto::from(rec)))
            })
            .await
            .map_err(|e| ApiError::new(e, req_id.clone()))?;
        return Ok(sync_outcome_to_response(outcome, &req_id));
    }

    let rec = st
        .service
        .update_firewall_template(
            &principal_state,
            template_id,
            req.name,
            req.description,
            req.rules,
        )
        .await
        .map_err(|e| ApiError::new(e, req_id.clone()))?;
    Ok(with_json(
        StatusCode::OK,
        &FirewallTemplateDto::from(rec),
        &req_id,
    ))
}

async fn delete_firewall_template(
    auth: AuthContext,
    ext: Option<Extension<Arc<D05RouteState>>>,
    maybe_c12: Option<Extension<C12CommandDeps>>,
    OptionalIdempotencyKey(idem_key): OptionalIdempotencyKey,
    Path(id_raw): Path<String>,
) -> Result<Response, ApiError> {
    auth.require_role(&[Role::SuperAdmin, Role::Member])
        .map_err(|e| ApiError::new(e, auth.request_id.clone()))?;
    auth.require_can_mutate()
        .map_err(|e| ApiError::new(e, auth.request_id.clone()))?;
    check_api_token_network_scope(&auth)?;

    let st = require_state(ext, &auth.request_id)?;
    let template_id = parse_uuid_not_found(&id_raw, &auth.request_id)?;

    let target_str = template_id.to_string();
    let digest_str =
        canonical_request_digest("firewall_template.delete", Some(&target_str), &json!({}))
            .map_err(|e| ApiError::new(e, auth.request_id.clone()))?;
    let request_digest =
        digest_str_to_bytes(&digest_str).map_err(|e| ApiError::new(e, auth.request_id.clone()))?;

    let principal_state = PrincipalAuthzState::from(&auth.principal);
    let req_id = auth.request_id.clone();

    if let Some(Extension(c12)) = maybe_c12 {
        let spec = SyncCommandSpec {
            principal: auth.principal.clone(),
            request_id: req_id.clone(),
            idempotency_key: idem_key,
            action: "firewall_template.delete".to_string(),
            request_digest,
            cloud_account_id: None,
            beneficiary_user_id: None,
            region: None,
            source_ip: auth.source_ip,
            bypass_maintenance_gate: false,
            allow_readonly_self_service: false,
            accepted_api_scopes: vec!["network:write", "instances:write", "*"],
            audit_action: Some("firewall_template.delete".to_string()),
        };
        let outcome = c12
            .bus
            .execute_sync_command(spec, move || async move {
                let deleted = st
                    .service
                    .delete_firewall_template(&principal_state, template_id)
                    .await?;
                Ok((StatusCode::OK.as_u16(), json!({ "deleted": deleted })))
            })
            .await
            .map_err(|e| ApiError::new(e, req_id.clone()))?;
        return Ok(sync_outcome_to_response(outcome, &req_id));
    }

    let deleted = st
        .service
        .delete_firewall_template(&principal_state, template_id)
        .await
        .map_err(|e| ApiError::new(e, req_id.clone()))?;
    Ok(with_json(
        StatusCode::OK,
        &json!({ "deleted": deleted }),
        &req_id,
    ))
}
