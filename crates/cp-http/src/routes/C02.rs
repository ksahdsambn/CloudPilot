//! Task C02: Mode B account grants, unassigned resource listing/claim, and HTTP authz guards.

use crate::common::{
    async_trait, canonical_request_digest, compute_target_scope_digest, digest_str_to_bytes,
    set_request_id_header, ApiError, AppState, AuthContext, ConfirmationToken,
    IdempotencyCompletion, IdempotencyRecordStatus, IdempotencyReplayEnvelope,
    IdempotencyResolution, IdempotencyStore, InMemoryIdempotencyStore, KeysetCursor,
    OptionalIdempotencyKey, PaginatedResponse, PaginationParams,
};
use crate::routes::c12::{sync_outcome_to_response, C12CommandDeps};
use axum::{
    extract::{Extension, Path, Query},
    http::{HeaderValue, StatusCode},
    response::{IntoResponse, Response},
    routing::{get, post, put},
    Json, Router,
};
use chrono::{DateTime, Utc};
use cp_core::{
    AccountId, AuthPrincipal, CoreError, CoreResult, ErrorCode, IdempotencyKey, InstanceId,
    PaginationMeta, ResourceGenerationRef, ResourceKind, UserId,
};
use cp_db::repos::c02::{
    AccountGrantRecord, C02Repo, ClaimUnassignedInput, ClaimedResourceRecord,
    ConfirmationCheckInput, IdempotencyDbCheck, IdempotencyDbOutcome, PutAccountGrantInput,
    RevokeAccountGrantInput, UnassignedFilter, UnassignedResourceRecord, UnassignedSortField,
};
use cp_domain::authz::{
    default_actions_for_can_create, sha256_bytes, validate_allowed_actions, AuthzAction,
    AuthzDecision, C02AuthzService, PrincipalAuthzState, RevocationBroadcaster,
};
use cp_jobs::commands::{PgCommandBus, SyncCommandSpec};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::sync::Arc;
use uuid::Uuid;

#[async_trait]
pub trait ConfirmationVerifier: Send + Sync {
    async fn verify_and_consume(
        &self,
        principal: &AuthPrincipal,
        raw_token: &str,
        action_type: &str,
        target_scope_digest: &[u8],
        params_digest: &[u8],
    ) -> CoreResult<()>;
}

#[derive(Clone, Debug)]
pub struct DbConfirmationVerifier {
    authz: C02AuthzService,
}

impl DbConfirmationVerifier {
    #[must_use]
    pub fn new(authz: C02AuthzService) -> Self {
        Self { authz }
    }
}

#[async_trait]
impl ConfirmationVerifier for DbConfirmationVerifier {
    async fn verify_and_consume(
        &self,
        principal: &AuthPrincipal,
        raw_token: &str,
        action_type: &str,
        target_scope_digest: &[u8],
        params_digest: &[u8],
    ) -> CoreResult<()> {
        self.authz
            .verify_and_consume_confirmation(
                principal,
                raw_token,
                action_type,
                target_scope_digest,
                params_digest,
            )
            .await
    }
}

/// Shared dependencies injected via Axum `Extension(C02HttpDeps)` for C02 routes.
#[derive(Clone)]
pub struct C02HttpDeps {
    pub authz: C02AuthzService,
    pub broadcaster: RevocationBroadcaster,
    pub confirmations: Arc<dyn ConfirmationVerifier>,
    pub idempotency: Arc<dyn IdempotencyStore>,
    custom_confirmations: bool,
    custom_idempotency: bool,
}

impl std::fmt::Debug for C02HttpDeps {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("C02HttpDeps")
            .field("authz", &self.authz)
            .finish()
    }
}

impl C02HttpDeps {
    #[must_use]
    pub fn from_repo(repo: C02Repo) -> Self {
        let broadcaster = RevocationBroadcaster::default();
        Self::new(repo, broadcaster)
    }

    #[must_use]
    pub fn new(repo: C02Repo, broadcaster: RevocationBroadcaster) -> Self {
        let authz = C02AuthzService::new(repo, broadcaster.clone());
        let confirmations: Arc<dyn ConfirmationVerifier> =
            Arc::new(DbConfirmationVerifier::new(authz.clone()));
        let idempotency: Arc<dyn IdempotencyStore> = Arc::new(InMemoryIdempotencyStore::new());
        Self {
            authz,
            broadcaster,
            confirmations,
            idempotency,
            custom_confirmations: false,
            custom_idempotency: false,
        }
    }

    #[must_use]
    pub fn with_confirmation_verifier(mut self, verifier: Arc<dyn ConfirmationVerifier>) -> Self {
        self.confirmations = verifier;
        self.custom_confirmations = true;
        self
    }

    #[must_use]
    pub fn with_idempotency_store(mut self, store: Arc<dyn IdempotencyStore>) -> Self {
        self.idempotency = store;
        self.custom_idempotency = true;
        self
    }
}

/// Pre-mounted C02 router under `/api/v1`.
///
/// Unassigned resource routes (`/unassigned-resources*`) are mounted in `c05::router()` for
/// `build_router()` assembly to avoid overlapping route registration; standalone C02 router
/// consumers can use [`router_with_deps`].
pub fn router() -> Router<AppState> {
    Router::new()
        .route("/accounts/{id}/grants", get(list_account_grants))
        .route(
            "/accounts/{id}/grants/{user_id}",
            put(put_account_grant).delete(revoke_account_grant),
        )
}

/// Convenience router with [`C02HttpDeps`] pre-attached as an Axum `Extension` layer.
pub fn router_with_deps(deps: C02HttpDeps) -> Router<AppState> {
    router()
        .route("/unassigned-resources", get(list_unassigned_resources))
        .route(
            "/unassigned-resources/{id}/claim",
            post(claim_unassigned_resource),
        )
        .layer(Extension(deps))
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AccountGrantDto {
    pub account_id: String,
    pub user_id: String,
    pub allowed_regions: Vec<String>,
    pub can_create: bool,
    pub allowed_actions: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub allowed_bundles: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub allowed_blueprints: Option<Vec<String>>,
    pub allow_all_regions: bool,
    pub status: String,
    pub grant_version: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<DateTime<Utc>>,
    pub updated_at: DateTime<Utc>,
}

impl From<AccountGrantRecord> for AccountGrantDto {
    fn from(rec: AccountGrantRecord) -> Self {
        let can_create = rec.allowed_actions.iter().any(|a| a == "create");
        let allow_all_regions = rec.allowed_regions.is_none();
        let status = match rec.status {
            cp_core::GrantStatus::Active => "active",
            cp_core::GrantStatus::Revoked => "revoked",
            cp_core::GrantStatus::Frozen => "frozen",
        }
        .to_string();
        Self {
            account_id: rec.account_id.0.to_string(),
            user_id: rec.user_id.0.to_string(),
            allowed_regions: rec.allowed_regions.unwrap_or_default(),
            can_create,
            allowed_actions: rec.allowed_actions,
            allowed_bundles: rec.allowed_bundles,
            allowed_blueprints: rec.allowed_blueprints,
            allow_all_regions,
            status,
            grant_version: rec.grant_version,
            expires_at: rec.expires_at,
            updated_at: rec.updated_at,
        }
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct PutAccountGrantHttpRequest {
    pub allowed_regions: Vec<String>,
    pub can_create: bool,
    #[serde(default)]
    pub allow_all_regions: bool,
    #[serde(default)]
    pub allowed_actions: Option<Vec<String>>,
    #[serde(default)]
    pub allowed_bundles: Option<Vec<String>>,
    #[serde(default)]
    pub allowed_blueprints: Option<Vec<String>>,
    #[serde(default)]
    pub expires_at: Option<DateTime<Utc>>,
}

#[derive(Clone, Debug, Default, Deserialize)]
pub struct UnassignedQueryFilter {
    pub account_id: Option<String>,
    pub region: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct UnassignedResourceDto {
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
    pub discovered_at: DateTime<Utc>,
}

impl From<UnassignedResourceRecord> for UnassignedResourceDto {
    fn from(r: UnassignedResourceRecord) -> Self {
        Self {
            id: r.id.to_string(),
            account_id: r.account_id.0.to_string(),
            account_alias: r.account_alias,
            region: r.region,
            resource_type: r.resource_type.as_str().to_string(),
            cloud_name: r.cloud_name,
            cloud_arn: r.cloud_arn,
            bundle_id: r.bundle_id,
            state: r.state,
            ipv4: r.ipv4,
            discovered_at: r.discovered_at,
        }
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct ClaimUnassignedHttpRequest {
    pub owner_user_id: String,
    #[serde(default)]
    pub alias: Option<String>,
    #[serde(default = "default_protection_locked")]
    pub protection_locked: bool,
    #[serde(default)]
    pub traffic_rule_id: Option<String>,
}

const fn default_protection_locked() -> bool {
    true
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ClaimedInstanceSummaryDto {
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

impl From<ClaimedResourceRecord> for ClaimedInstanceSummaryDto {
    fn from(r: ClaimedResourceRecord) -> Self {
        let mut active_lock_types = Vec::new();
        if r.protection_locked {
            active_lock_types.push("protection".to_string());
        }
        let platform = match r.platform {
            Some(cp_core::InstancePlatform::Windows) => "windows",
            _ => "linux",
        }
        .to_string();
        let ip_address_type = match r.ip_address_type {
            Some(cp_core::IpAddressType::Ipv4) => "ipv4",
            Some(cp_core::IpAddressType::Ipv6) => "ipv6",
            _ => "dualstack",
        }
        .to_string();
        Self {
            id: r.resource_id.to_string(),
            generation: r.generation,
            account_id: r.account_id.0.to_string(),
            account_alias: r.account_alias,
            owner_user_id: r.owner_user_id.0.to_string(),
            owner_username: r.owner_username,
            region: r.region,
            availability_zone: r.availability_zone,
            cloud_name: r.cloud_name,
            cloud_arn: r.cloud_arn,
            alias: r.alias,
            platform,
            blueprint_id: r.blueprint_id.unwrap_or_default(),
            bundle_id: r.bundle_id.unwrap_or_default(),
            state: r.state,
            public_ipv4: r.public_ipv4,
            private_ipv4: r.private_ipv4,
            ipv6_addresses: r.ipv6_addresses,
            ip_address_type,
            is_static_ip: r.is_static_ip,
            protection_locked: r.protection_locked,
            auto_destroy_authorized: r.auto_destroy_authorized,
            active_lock_types,
            monitored: r.monitored,
            last_synced_at: r.last_synced_at,
        }
    }
}

fn require_deps(
    ext: Option<Extension<C02HttpDeps>>,
    request_id: &cp_core::RequestId,
) -> Result<C02HttpDeps, ApiError> {
    ext.map(|Extension(d)| d).ok_or_else(|| {
        ApiError::new(
            CoreError::new(
                ErrorCode::MaintenanceMode,
                "C02 authorization dependencies are not configured",
            ),
            request_id.clone(),
        )
    })
}

fn parse_uuid_not_found(raw: &str, request_id: &cp_core::RequestId) -> Result<Uuid, ApiError> {
    Uuid::parse_str(raw.trim()).map_err(|_| {
        ApiError::new(
            CoreError::new(ErrorCode::NotFound, "The requested resource was not found"),
            request_id.clone(),
        )
    })
}

fn parse_uuid_validation(
    raw: &str,
    field: &str,
    request_id: &cp_core::RequestId,
) -> Result<Uuid, ApiError> {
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

fn with_request_id_json<T: Serialize>(
    status: StatusCode,
    body: &T,
    request_id: &cp_core::RequestId,
) -> Response {
    let mut resp = (status, Json(body)).into_response();
    set_request_id_header(resp.headers_mut(), request_id);
    resp
}

async fn list_account_grants(
    auth: AuthContext,
    deps: Option<Extension<C02HttpDeps>>,
    Path(account_id_raw): Path<String>,
) -> Result<Response, ApiError> {
    auth.require_super_admin()
        .map_err(|e| ApiError::new(e, auth.request_id.clone()))?;
    let deps = require_deps(deps, &auth.request_id)?;
    let account_id = AccountId(parse_uuid_not_found(&account_id_raw, &auth.request_id)?);

    let grants = deps
        .authz
        .repo()
        .list_account_grants(&auth.principal, account_id)
        .await
        .map_err(|e| ApiError::new(e, auth.request_id.clone()))?;

    let dtos: Vec<AccountGrantDto> = grants.into_iter().map(AccountGrantDto::from).collect();
    Ok(with_request_id_json(
        StatusCode::OK,
        &dtos,
        &auth.request_id,
    ))
}

fn db_replay_to_response(
    http_status: u16,
    body: serde_json::Value,
    key: IdempotencyKey,
    request_id: cp_core::RequestId,
) -> Response {
    IdempotencyReplayEnvelope {
        status_code: StatusCode::from_u16(http_status).unwrap_or(StatusCode::OK),
        body,
        idempotency_key: key,
        request_id,
    }
    .into_response()
}

async fn put_account_grant(
    auth: AuthContext,
    ConfirmationToken(confirm_token): ConfirmationToken,
    OptionalIdempotencyKey(idem_key): OptionalIdempotencyKey,
    deps: Option<Extension<C02HttpDeps>>,
    maybe_c12: Option<Extension<C12CommandDeps>>,
    Path((account_id_raw, user_id_raw)): Path<(String, String)>,
    Json(body): Json<PutAccountGrantHttpRequest>,
) -> Result<Response, ApiError> {
    auth.require_super_admin()
        .map_err(|e| ApiError::new(e, auth.request_id.clone()))?;
    let now = Utc::now();
    auth.require_recent_reauth(now)
        .map_err(|e| ApiError::new(e, auth.request_id.clone()))?;
    let deps = require_deps(deps, &auth.request_id)?;

    let account_id = AccountId(parse_uuid_not_found(&account_id_raw, &auth.request_id)?);
    let user_id = UserId(parse_uuid_not_found(&user_id_raw, &auth.request_id)?);

    let allowed_actions = match body.allowed_actions {
        Some(ref actions) => validate_allowed_actions(actions)
            .map_err(|e| ApiError::new(e, auth.request_id.clone()))?,
        None => default_actions_for_can_create(body.can_create),
    };

    // Default-deny: empty `allowed_regions: []` MUST store `Some(vec![])` (denies all regions)
    // unless `allow_all_regions: true` is explicitly requested.
    let allowed_regions = if body.allow_all_regions && body.allowed_regions.is_empty() {
        None
    } else {
        Some(body.allowed_regions)
    };

    let target_str = format!("{}/{}", account_id.0, user_id.0);
    let params_val = json!({
        "allowed_regions": allowed_regions.as_ref().cloned().unwrap_or_default(),
        "can_create": body.can_create,
        "allowed_actions": allowed_actions,
        "allowed_bundles": body.allowed_bundles,
        "allowed_blueprints": body.allowed_blueprints,
        "expires_at": body.expires_at,
    });
    let request_digest =
        canonical_request_digest("put_account_grant", Some(&target_str), &params_val)
            .map_err(|e| ApiError::new(e, auth.request_id.clone()))?;
    let params_digest = digest_str_to_bytes(&request_digest)
        .map_err(|e| ApiError::new(e, auth.request_id.clone()))?;

    let scope_refs = vec![
        ResourceGenerationRef {
            resource_type: ResourceKind::Account,
            resource_id: account_id.0.to_string(),
            generation: 1,
        },
        ResourceGenerationRef {
            resource_type: ResourceKind::User,
            resource_id: user_id.0.to_string(),
            generation: 1,
        },
    ];
    let scope_digest_str = compute_target_scope_digest(&scope_refs)
        .map_err(|e| ApiError::new(e, auth.request_id.clone()))?;
    let scope_digest = digest_str_to_bytes(&scope_digest_str)
        .map_err(|e| ApiError::new(e, auth.request_id.clone()))?;

    let input = PutAccountGrantInput {
        account_id,
        user_id,
        allowed_actions,
        allowed_regions,
        allowed_bundles: body.allowed_bundles,
        allowed_blueprints: body.allowed_blueprints,
        expires_at: body.expires_at,
        request_id: Some(auth.request_id.0.clone()),
    };

    if let Some(Extension(c12)) = maybe_c12 {
        let bus: Arc<PgCommandBus> = c12.bus;
        let principal = auth.principal.clone();
        let req_id = auth.request_id.clone();
        let spec = SyncCommandSpec {
            principal: principal.clone(),
            request_id: req_id.clone(),
            idempotency_key: idem_key,
            action: "put_account_grant".to_string(),
            request_digest: params_digest.clone(),
            cloud_account_id: Some(account_id),
            beneficiary_user_id: Some(user_id),
            region: None,
            source_ip: auth.source_ip,
            bypass_maintenance_gate: false,
            allow_readonly_self_service: false,
            accepted_api_scopes: vec!["accounts:write", "admin", "*"],
            audit_action: None,
        };
        let outcome = bus
            .execute_sync_command(spec, move || async move {
                let token_hash = sha256_bytes(confirm_token.as_bytes());
                let conf_db = ConfirmationCheckInput {
                    token_hash: &token_hash,
                    action_type: "put_account_grant",
                    target_scope_digest: &scope_digest,
                    params_digest: &params_digest,
                };
                match deps
                    .authz
                    .put_account_grant_atomic(&principal, input, None, Some(conf_db))
                    .await?
                {
                    IdempotencyDbOutcome::Executed(record) => {
                        Ok((StatusCode::OK.as_u16(), AccountGrantDto::from(record)))
                    }
                    IdempotencyDbOutcome::Replayed { .. } => Err(CoreError::new(
                        ErrorCode::InternalError,
                        "unexpected inner idempotency replay",
                    )),
                }
            })
            .await
            .map_err(|e| ApiError::new(e, req_id.clone()))?;
        return Ok(sync_outcome_to_response(outcome, &req_id));
    }

    if !deps.custom_idempotency && !deps.custom_confirmations {
        let token_hash = sha256_bytes(confirm_token.as_bytes());
        let idem_db = idem_key.as_ref().map(|k| IdempotencyDbCheck {
            action_type: "put_account_grant",
            key: &k.0,
            request_digest: &params_digest,
        });
        let conf_db = ConfirmationCheckInput {
            token_hash: &token_hash,
            action_type: "put_account_grant",
            target_scope_digest: &scope_digest,
            params_digest: &params_digest,
        };
        match deps
            .authz
            .put_account_grant_atomic(&auth.principal, input, idem_db, Some(conf_db))
            .await
            .map_err(|e| ApiError::new(e, auth.request_id.clone()))?
        {
            IdempotencyDbOutcome::Replayed { http_status, body } => {
                let key = idem_key.expect("replayed requires key");
                return Ok(db_replay_to_response(
                    http_status,
                    body,
                    key,
                    auth.request_id,
                ));
            }
            IdempotencyDbOutcome::Executed(record) => {
                let dto = AccountGrantDto::from(record);
                return Ok(with_request_id_json(StatusCode::OK, &dto, &auth.request_id));
            }
        }
    }

    // Custom verifier/store path: validate confirmation BEFORE acquiring idempotency so errors never wedge keys
    deps.confirmations
        .verify_and_consume(
            &auth.principal,
            &confirm_token,
            "put_account_grant",
            &scope_digest,
            &params_digest,
        )
        .await
        .map_err(|e| ApiError::new(e, auth.request_id.clone()))?;

    if let Some(ref key) = idem_key {
        if let IdempotencyResolution::Replay(replay) = deps
            .idempotency
            .check_or_acquire(
                auth.principal.user_id,
                "put_account_grant",
                key,
                &request_digest,
                auth.request_id.clone(),
                now,
            )
            .await?
        {
            return Ok(replay.into_response());
        }
    }

    let record = deps
        .authz
        .put_account_grant(&auth.principal, input)
        .await
        .map_err(|e| ApiError::new(e, auth.request_id.clone()))?;
    let dto = AccountGrantDto::from(record);
    let body_json = serde_json::to_value(&dto).unwrap_or_else(|_| json!({}));

    if let Some(ref key) = idem_key {
        let _ = deps
            .idempotency
            .record_response(
                auth.principal.user_id,
                "put_account_grant",
                key,
                IdempotencyCompletion {
                    http_status: StatusCode::OK,
                    response_body: body_json,
                    status: IdempotencyRecordStatus::Terminal,
                    job_id: None,
                    batch_id: None,
                    now: Utc::now(),
                },
            )
            .await;
    }

    Ok(with_request_id_json(StatusCode::OK, &dto, &auth.request_id))
}

async fn revoke_account_grant(
    auth: AuthContext,
    ConfirmationToken(confirm_token): ConfirmationToken,
    OptionalIdempotencyKey(idem_key): OptionalIdempotencyKey,
    deps: Option<Extension<C02HttpDeps>>,
    maybe_c12: Option<Extension<C12CommandDeps>>,
    Path((account_id_raw, user_id_raw)): Path<(String, String)>,
) -> Result<Response, ApiError> {
    auth.require_super_admin()
        .map_err(|e| ApiError::new(e, auth.request_id.clone()))?;
    let now = Utc::now();
    auth.require_recent_reauth(now)
        .map_err(|e| ApiError::new(e, auth.request_id.clone()))?;
    let deps = require_deps(deps, &auth.request_id)?;

    let account_id = AccountId(parse_uuid_not_found(&account_id_raw, &auth.request_id)?);
    let user_id = UserId(parse_uuid_not_found(&user_id_raw, &auth.request_id)?);

    let target_str = format!("{}/{}", account_id.0, user_id.0);
    let request_digest =
        canonical_request_digest("revoke_account_grant", Some(&target_str), &json!({}))
            .map_err(|e| ApiError::new(e, auth.request_id.clone()))?;
    let params_digest = digest_str_to_bytes(&request_digest)
        .map_err(|e| ApiError::new(e, auth.request_id.clone()))?;

    let scope_refs = vec![
        ResourceGenerationRef {
            resource_type: ResourceKind::Account,
            resource_id: account_id.0.to_string(),
            generation: 1,
        },
        ResourceGenerationRef {
            resource_type: ResourceKind::User,
            resource_id: user_id.0.to_string(),
            generation: 1,
        },
    ];
    let scope_digest_str = compute_target_scope_digest(&scope_refs)
        .map_err(|e| ApiError::new(e, auth.request_id.clone()))?;
    let scope_digest = digest_str_to_bytes(&scope_digest_str)
        .map_err(|e| ApiError::new(e, auth.request_id.clone()))?;

    if let Some(Extension(c12)) = maybe_c12 {
        let bus: Arc<PgCommandBus> = c12.bus;
        let principal = auth.principal.clone();
        let req_id = auth.request_id.clone();
        let spec = SyncCommandSpec {
            principal: principal.clone(),
            request_id: req_id.clone(),
            idempotency_key: idem_key,
            action: "revoke_account_grant".to_string(),
            request_digest: params_digest.clone(),
            cloud_account_id: Some(account_id),
            beneficiary_user_id: Some(user_id),
            region: None,
            source_ip: auth.source_ip,
            bypass_maintenance_gate: false,
            allow_readonly_self_service: false,
            accepted_api_scopes: vec!["accounts:write", "admin", "*"],
            audit_action: None,
        };
        let req_id_str = req_id.0.clone();
        let outcome = bus
            .execute_sync_command(spec, move || async move {
                let token_hash = sha256_bytes(confirm_token.as_bytes());
                let conf_db = ConfirmationCheckInput {
                    token_hash: &token_hash,
                    action_type: "revoke_account_grant",
                    target_scope_digest: &scope_digest,
                    params_digest: &params_digest,
                };
                match deps
                    .authz
                    .revoke_account_grant_atomic(
                        &principal,
                        &RevokeAccountGrantInput {
                            account_id,
                            user_id,
                            reason: "Account grant revoked by super_admin".to_string(),
                            request_id: Some(req_id_str),
                        },
                        None,
                        Some(conf_db),
                    )
                    .await?
                {
                    IdempotencyDbOutcome::Executed(outcome) => Ok((
                        StatusCode::OK.as_u16(),
                        json!({
                            "revoked": true,
                            "grant_version": outcome.grant_version,
                            "cancelled_jobs": outcome.cancelled_jobs,
                        }),
                    )),
                    IdempotencyDbOutcome::Replayed { .. } => Err(CoreError::new(
                        ErrorCode::InternalError,
                        "unexpected inner idempotency replay",
                    )),
                }
            })
            .await
            .map_err(|e| ApiError::new(e, req_id.clone()))?;
        return Ok(sync_outcome_to_response(outcome, &req_id));
    }

    if !deps.custom_idempotency && !deps.custom_confirmations {
        let token_hash = sha256_bytes(confirm_token.as_bytes());
        let idem_db = idem_key.as_ref().map(|k| IdempotencyDbCheck {
            action_type: "revoke_account_grant",
            key: &k.0,
            request_digest: &params_digest,
        });
        let conf_db = ConfirmationCheckInput {
            token_hash: &token_hash,
            action_type: "revoke_account_grant",
            target_scope_digest: &scope_digest,
            params_digest: &params_digest,
        };
        match deps
            .authz
            .revoke_account_grant_atomic(
                &auth.principal,
                &RevokeAccountGrantInput {
                    account_id,
                    user_id,
                    reason: "Account grant revoked by super_admin".to_string(),
                    request_id: Some(auth.request_id.0.clone()),
                },
                idem_db,
                Some(conf_db),
            )
            .await
            .map_err(|e| ApiError::new(e, auth.request_id.clone()))?
        {
            IdempotencyDbOutcome::Replayed { http_status, body } => {
                let key = idem_key.expect("replayed requires key");
                return Ok(db_replay_to_response(
                    http_status,
                    body,
                    key,
                    auth.request_id,
                ));
            }
            IdempotencyDbOutcome::Executed(outcome) => {
                let resp_json = json!({
                    "revoked": true,
                    "grant_version": outcome.grant_version,
                    "cancelled_jobs": outcome.cancelled_jobs,
                });
                return Ok(with_request_id_json(
                    StatusCode::OK,
                    &resp_json,
                    &auth.request_id,
                ));
            }
        }
    }

    deps.confirmations
        .verify_and_consume(
            &auth.principal,
            &confirm_token,
            "revoke_account_grant",
            &scope_digest,
            &params_digest,
        )
        .await
        .map_err(|e| ApiError::new(e, auth.request_id.clone()))?;

    if let Some(ref key) = idem_key {
        if let IdempotencyResolution::Replay(replay) = deps
            .idempotency
            .check_or_acquire(
                auth.principal.user_id,
                "revoke_account_grant",
                key,
                &request_digest,
                auth.request_id.clone(),
                now,
            )
            .await?
        {
            return Ok(replay.into_response());
        }
    }

    let outcome = deps
        .authz
        .revoke_account_grant(
            &auth.principal,
            account_id,
            user_id,
            "Account grant revoked by super_admin",
            Some(&auth.request_id.0),
        )
        .await
        .map_err(|e| ApiError::new(e, auth.request_id.clone()))?;

    let resp_json = json!({
        "revoked": true,
        "grant_version": outcome.grant_version,
        "cancelled_jobs": outcome.cancelled_jobs,
    });

    if let Some(ref key) = idem_key {
        let _ = deps
            .idempotency
            .record_response(
                auth.principal.user_id,
                "revoke_account_grant",
                key,
                IdempotencyCompletion {
                    http_status: StatusCode::OK,
                    response_body: resp_json.clone(),
                    status: IdempotencyRecordStatus::Terminal,
                    job_id: None,
                    batch_id: None,
                    now: Utc::now(),
                },
            )
            .await;
    }

    Ok(with_request_id_json(
        StatusCode::OK,
        &resp_json,
        &auth.request_id,
    ))
}

async fn list_unassigned_resources(
    auth: AuthContext,
    pagination: PaginationParams,
    Query(query): Query<UnassignedQueryFilter>,
    deps: Option<Extension<C02HttpDeps>>,
) -> Result<Response, ApiError> {
    auth.require_super_admin()
        .map_err(|e| ApiError::new(e, auth.request_id.clone()))?;
    let deps = require_deps(deps, &auth.request_id)?;

    let sort = pagination
        .resolve_sort(
            &["discovered_at", "region", "cloud_name"],
            "discovered_at",
            "id",
        )
        .map_err(|e| ApiError::new(e, auth.request_id.clone()))?;
    let sort_field = match sort.sort_by.as_str() {
        "region" => UnassignedSortField::Region,
        "cloud_name" => UnassignedSortField::CloudName,
        _ => UnassignedSortField::DiscoveredAt,
    };

    let offset = pagination
        .resolve_offset()
        .map_err(|e| ApiError::new(e, auth.request_id.clone()))?;

    let account_id = query
        .account_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|raw| parse_uuid_validation(raw, "account_id", &auth.request_id).map(AccountId))
        .transpose()?;

    let region = query
        .region
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string);

    let page = deps
        .authz
        .repo()
        .list_unassigned_resources(
            &auth.principal,
            &UnassignedFilter { account_id, region },
            pagination.limit,
            offset,
            sort_field,
            sort.sort_dir,
        )
        .await
        .map_err(|e| ApiError::new(e, auth.request_id.clone()))?;

    let next_cursor = if page.has_more {
        let next_offset = offset.saturating_add(page.items.len() as u64);
        Some(
            KeysetCursor::from_offset(next_offset)
                .encode()
                .map_err(|e| ApiError::new(e, auth.request_id.clone()))?,
        )
    } else {
        None
    };

    let items: Vec<UnassignedResourceDto> = page
        .items
        .into_iter()
        .map(UnassignedResourceDto::from)
        .collect();

    let envelope = PaginatedResponse::new(
        items,
        PaginationMeta {
            limit: pagination.limit,
            next_cursor,
            has_more: page.has_more,
            total_count: Some(page.total_count),
            sort_by: sort.sort_by,
            sort_dir: sort.sort_dir,
        },
    );

    Ok(with_request_id_json(
        StatusCode::OK,
        &envelope,
        &auth.request_id,
    ))
}

async fn claim_unassigned_resource(
    auth: AuthContext,
    OptionalIdempotencyKey(idem_key): OptionalIdempotencyKey,
    deps: Option<Extension<C02HttpDeps>>,
    Path(resource_id_raw): Path<String>,
    Json(body): Json<ClaimUnassignedHttpRequest>,
) -> Result<Response, ApiError> {
    auth.require_super_admin()
        .map_err(|e| ApiError::new(e, auth.request_id.clone()))?;
    let now = Utc::now();
    auth.require_recent_reauth(now)
        .map_err(|e| ApiError::new(e, auth.request_id.clone()))?;
    let deps = require_deps(deps, &auth.request_id)?;

    let resource_id = parse_uuid_not_found(&resource_id_raw, &auth.request_id)?;
    let owner_user_id = UserId(parse_uuid_validation(
        &body.owner_user_id,
        "owner_user_id",
        &auth.request_id,
    )?);
    let traffic_rule_id = body
        .traffic_rule_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|raw| parse_uuid_validation(raw, "traffic_rule_id", &auth.request_id))
        .transpose()?;

    let request_digest = canonical_request_digest(
        "claim_unassigned_resource",
        Some(&resource_id.to_string()),
        &json!({
            "owner_user_id": owner_user_id.0,
            "alias": body.alias,
            "protection_locked": body.protection_locked,
            "traffic_rule_id": traffic_rule_id,
        }),
    )
    .map_err(|e| ApiError::new(e, auth.request_id.clone()))?;
    let params_digest = digest_str_to_bytes(&request_digest)
        .map_err(|e| ApiError::new(e, auth.request_id.clone()))?;

    let input = ClaimUnassignedInput {
        resource_id,
        owner_user_id,
        alias: body.alias,
        protection_locked: body.protection_locked,
        traffic_rule_id,
        request_id: Some(auth.request_id.0.clone()),
    };

    if !deps.custom_idempotency {
        let idem_db = idem_key.as_ref().map(|k| IdempotencyDbCheck {
            action_type: "claim_unassigned_resource",
            key: &k.0,
            request_digest: &params_digest,
        });
        match deps
            .authz
            .claim_unassigned_atomic(&auth.principal, input, idem_db)
            .await
            .map_err(|e| ApiError::new(e, auth.request_id.clone()))?
        {
            IdempotencyDbOutcome::Replayed { http_status, body } => {
                let key = idem_key.expect("replayed requires key");
                return Ok(db_replay_to_response(
                    http_status,
                    body,
                    key,
                    auth.request_id,
                ));
            }
            IdempotencyDbOutcome::Executed(claimed) => {
                let dto = ClaimedInstanceSummaryDto::from(claimed);
                return Ok(with_request_id_json(StatusCode::OK, &dto, &auth.request_id));
            }
        }
    }

    if let Some(ref key) = idem_key {
        if let IdempotencyResolution::Replay(replay) = deps
            .idempotency
            .check_or_acquire(
                auth.principal.user_id,
                "claim_unassigned_resource",
                key,
                &request_digest,
                auth.request_id.clone(),
                now,
            )
            .await?
        {
            return Ok(replay.into_response());
        }
    }

    let claimed = deps
        .authz
        .claim_unassigned_resource(&auth.principal, input)
        .await
        .map_err(|e| ApiError::new(e, auth.request_id.clone()))?;

    let dto = ClaimedInstanceSummaryDto::from(claimed);
    let body_json = serde_json::to_value(&dto).unwrap_or_else(|_| json!({}));

    if let Some(ref key) = idem_key {
        let _ = deps
            .idempotency
            .record_response(
                auth.principal.user_id,
                "claim_unassigned_resource",
                key,
                IdempotencyCompletion {
                    http_status: StatusCode::OK,
                    response_body: body_json,
                    status: IdempotencyRecordStatus::Terminal,
                    job_id: None,
                    batch_id: None,
                    now: Utc::now(),
                },
            )
            .await;
    }

    Ok(with_request_id_json(StatusCode::OK, &dto, &auth.request_id))
}

/// Reusable HTTP-layer Mode B authorization guard for single-instance endpoints (`D01`, `C12`, `C13`).
pub async fn authorize_http_instance_action(
    deps: &C02HttpDeps,
    auth: &AuthContext,
    instance_id: InstanceId,
    action: AuthzAction,
) -> Result<AuthzDecision, ApiError> {
    let state = PrincipalAuthzState::from(&auth.principal);
    deps.authz
        .authorize_instance_action(&state, instance_id, action, Utc::now())
        .await
        .map_err(|e| ApiError::new(e, auth.request_id.clone()))
}

/// Reusable HTTP-layer atomic pre-enqueue batch authorization guard (`ID-02`).
pub async fn authorize_http_instance_batch(
    deps: &C02HttpDeps,
    auth: &AuthContext,
    items: &[(InstanceId, AuthzAction)],
) -> Result<Vec<AuthzDecision>, ApiError> {
    let state = PrincipalAuthzState::from(&auth.principal);
    deps.authz
        .authorize_instance_batch(&state, items, Utc::now())
        .await
        .map_err(|e| ApiError::new(e, auth.request_id.clone()))
}

pub fn _c02_http_header_check() -> HeaderValue {
    HeaderValue::from_static("true")
}
