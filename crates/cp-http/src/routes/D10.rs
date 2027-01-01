//! Task D10: DNS & DDNS HTTP API route handlers (`DNS-01`, `DNS-02`, `API-01`).
//!
//! Endpoints (mounted under `/api/v1` by `routes::build_router`):
//! - `GET/POST /dns/providers`
//! - `GET/PATCH/DELETE /dns/providers/{id}`
//! - `POST /dns/providers/{id}/test`
//! - `GET/POST /dns/zones`
//! - `GET/PATCH/DELETE /dns/zones/{id}`
//! - `GET /dns/zones/{id}/grants`
//! - `PUT/DELETE /dns/zones/{id}/grants/{user_id}`
//! - `GET/POST /dns/bindings`
//! - `GET/PATCH/DELETE /dns/bindings/{id}`
//! - `GET /dns/bindings/{id}/diff`
//! - `POST /dns/bindings/{id}/sync`
//! - `POST /dns/bindings/{id}/resolve-conflict`

use crate::common::{
    canonical_params_digest_str, canonical_request_digest, compute_target_scope_digest,
    digest_str_to_bytes, require_recent_reauth, set_request_id_header, ApiError, AppState,
    AuthContext, ConfirmationToken, OptionalIdempotencyKey, PaginatedResponse, PaginationParams,
    RawPaginationQuery, X_IDEMPOTENCY_REPLAYED_HEADER,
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
    AuditEntryPoint, AuditLogEntry, AuditOutcome, AuthIdentityType, AuthPrincipal, Clock,
    CoreError, CoreResult, DnsBindingId, DnsBindingStatus, DnsPropagationStatus, DnsProvider,
    DnsProviderId, DnsProviderKind, DnsRecordMode, DnsRecordType, DnsSyncState, EgressPurpose,
    EgressValidator, ErrorCode, GrantStatus, InstanceId, JobState, PageRequest, RequestId,
    ResourceGenerationRef, ResourceKind, SecretCipher, UserId,
};
use cp_db::repos::d10::{
    CreateDnsBindingDbInput, CreateDnsProviderDbInput, CreateDnsZoneDbInput, D10Repo,
    DnsBindingContextSnapshot, DnsBindingRecord, DnsBindingSyncStateUpdate, DnsIdempotencyOutcome,
    DnsManagedRecordRow, DnsProviderRecord, DnsZoneGrantRecord, DnsZoneRecord,
    PutDnsZoneGrantDbInput, UpdateDnsBindingDbInput, UpdateDnsProviderDbInput,
    UpdateDnsZoneDbInput, UpsertManagedRecordInput,
};
use cp_domain::authz::sha256_bytes;
use cp_jobs::commands::SyncCommandSpec;
use cp_providers::aws::credentials::SystemClock;
use cp_providers::dns::core::{
    normalize_and_validate_fqdn, normalize_and_validate_zone_name, validate_instance_ips_for_mode,
    validate_ttl, verify_zone_grant, ConflictResolutionMode, DnsOperation, DnsOrchestrator,
    DnsProviderFactory, DnsProviderRegistry, DnsRetryPolicy, DualstackMissingIpPolicy,
    InMemoryDnsProviderRegistry, InspectDiffRequest, ManagedRecordExpectation,
    ReconcileBindingRequest, WithdrawBindingRequest, ZoneGrantPolicy, DEFAULT_DNS_TTL,
};
use cp_providers::egress::PolicyEgressValidator;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, HashMap};
use std::net::IpAddr;
use std::sync::Arc;
use uuid::Uuid;

pub const ACTION_CREATE_DNS_PROVIDER: &str = "create_dns_provider";
pub const ACTION_UPDATE_DNS_PROVIDER: &str = "update_dns_provider";
pub const ACTION_DELETE_DNS_PROVIDER: &str = "delete_dns_provider";
pub const ACTION_TEST_DNS_PROVIDER: &str = "test_dns_provider";
pub const ACTION_CREATE_DNS_ZONE: &str = "create_dns_zone";
pub const ACTION_UPDATE_DNS_ZONE: &str = "update_dns_zone";
pub const ACTION_DELETE_DNS_ZONE: &str = "delete_dns_zone";
pub const ACTION_PUT_DNS_ZONE_GRANT: &str = "put_dns_zone_grant";
pub const ACTION_DELETE_DNS_ZONE_GRANT: &str = "delete_dns_zone_grant";
pub const ACTION_CREATE_DNS_BINDING: &str = "create_dns_binding";
pub const ACTION_UPDATE_DNS_BINDING: &str = "update_dns_binding";
pub const ACTION_DELETE_DNS_BINDING: &str = "delete_dns_binding";
pub const ACTION_SYNC_DNS_BINDING: &str = "sync_dns_binding";
pub const ACTION_RESOLVE_DNS_CONFLICT: &str = "resolve_dns_conflict";

const DNS_SECRET_AAD: &[u8] = b"dns_provider:credentials:v1";

/// Shared HTTP dependencies for Task D10 routes, injected via `axum::Extension<D10HttpDeps>`.
#[derive(Clone)]
pub struct D10HttpDeps {
    pub repo: D10Repo,
    pub orchestrator: Arc<DnsOrchestrator>,
    pub registry: Arc<InMemoryDnsProviderRegistry>,
    pub custom_registry: Option<Arc<dyn DnsProviderRegistry>>,
    pub factories: HashMap<DnsProviderKind, Arc<dyn DnsProviderFactory>>,
    pub cipher: Arc<dyn SecretCipher>,
    pub egress_validator: Arc<dyn EgressValidator>,
    pub clock: Arc<dyn Clock>,
    pub dualstack_policy: DualstackMissingIpPolicy,
    pub rollback_on_partial_failure: bool,
    pub preserve_shared_recordset: bool,
}

impl std::fmt::Debug for D10HttpDeps {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("D10HttpDeps")
            .field("orchestrator", &self.orchestrator)
            .field("registry", &self.registry)
            .field("fail_closed_egress", &true)
            .field("dualstack_policy", &self.dualstack_policy)
            .field(
                "rollback_on_partial_failure",
                &self.rollback_on_partial_failure,
            )
            .finish()
    }
}

impl D10HttpDeps {
    #[must_use]
    pub fn new(repo: D10Repo, cipher: Arc<dyn SecretCipher>) -> Self {
        let registry = Arc::new(InMemoryDnsProviderRegistry::new());
        let orchestrator = Arc::new(DnsOrchestrator::with_registry(registry.clone()));
        Self {
            repo,
            orchestrator,
            registry,
            custom_registry: None,
            factories: HashMap::new(),
            cipher,
            egress_validator: Arc::new(PolicyEgressValidator::default()),
            clock: Arc::new(SystemClock),
            dualstack_policy: DualstackMissingIpPolicy::Reject422,
            rollback_on_partial_failure: false,
            preserve_shared_recordset: true,
        }
    }

    #[must_use]
    pub fn with_registry(mut self, registry: Arc<InMemoryDnsProviderRegistry>) -> Self {
        self.orchestrator = Arc::new(DnsOrchestrator::with_registry(registry.clone()));
        self.registry = registry;
        self
    }

    #[must_use]
    pub fn with_custom_registry(mut self, registry: Arc<dyn DnsProviderRegistry>) -> Self {
        self.orchestrator = Arc::new(DnsOrchestrator::with_registry(registry.clone()));
        self.custom_registry = Some(registry);
        self
    }

    #[must_use]
    pub fn with_factory(mut self, factory: Arc<dyn DnsProviderFactory>) -> Self {
        self.factories.insert(factory.kind(), factory);
        self
    }

    #[must_use]
    pub fn with_egress_validator(mut self, validator: Arc<dyn EgressValidator>) -> Self {
        self.egress_validator = validator;
        self
    }

    #[must_use]
    pub fn with_clock(mut self, clock: Arc<dyn Clock>) -> Self {
        self.clock = clock;
        self
    }

    #[must_use]
    pub const fn with_dualstack_policy(mut self, policy: DualstackMissingIpPolicy) -> Self {
        self.dualstack_policy = policy;
        self
    }

    #[must_use]
    pub const fn with_rollback_on_partial_failure(mut self, rollback: bool) -> Self {
        self.rollback_on_partial_failure = rollback;
        self
    }

    #[must_use]
    pub const fn with_preserve_shared_recordset(mut self, preserve: bool) -> Self {
        self.preserve_shared_recordset = preserve;
        self
    }

    async fn resolve_adapter(
        &self,
        principal: &AuthPrincipal,
        provider_id: DnsProviderId,
    ) -> CoreResult<Option<Arc<dyn DnsProvider>>> {
        if let Some(ref reg) = self.custom_registry {
            if let Ok(p) = reg.resolve_provider(provider_id).await {
                return Ok(Some(p));
            }
        }
        if let Ok(p) = self.registry.resolve_provider(provider_id).await {
            return Ok(Some(p));
        }

        let Some(secret_rec) = self
            .repo
            .get_provider_with_secrets(principal, provider_id)
            .await?
        else {
            return Ok(None);
        };
        let Some(factory) = self.factories.get(&secret_rec.provider.provider_type) else {
            return Ok(None);
        };
        let plaintext = self
            .cipher
            .decrypt(DNS_SECRET_AAD, &secret_rec.encrypted_secrets)?;
        let creds: BTreeMap<String, String> = serde_json::from_slice(&plaintext).map_err(|_| {
            CoreError::new(
                ErrorCode::EncryptionError,
                "failed to deserialize decrypted DNS provider credentials",
            )
        })?;
        let provider = factory
            .build_provider(
                secret_rec.provider.endpoint_url.as_deref(),
                &secret_rec.provider.config_json,
                &creds,
            )
            .await?;
        self.registry.register(provider_id, provider.clone());
        Ok(Some(provider))
    }
}

/// OpenAPI `/api/v1/dns/*` router.
pub fn router() -> Router<AppState> {
    Router::new()
        .route(
            "/dns/providers",
            get(list_dns_providers).post(create_dns_provider),
        )
        .route(
            "/dns/providers/{id}",
            get(get_dns_provider)
                .patch(update_dns_provider)
                .delete(delete_dns_provider),
        )
        .route("/dns/providers/{id}/test", post(test_dns_provider))
        .route("/dns/zones", get(list_dns_zones).post(create_dns_zone))
        .route(
            "/dns/zones/{id}",
            get(get_dns_zone)
                .patch(update_dns_zone)
                .delete(delete_dns_zone),
        )
        .route("/dns/zones/{id}/grants", get(list_dns_zone_grants))
        .route(
            "/dns/zones/{id}/grants/{user_id}",
            put(put_dns_zone_grant).delete(delete_dns_zone_grant),
        )
        .route(
            "/dns/bindings",
            get(list_dns_bindings).post(create_dns_binding),
        )
        .route(
            "/dns/bindings/{id}",
            get(get_dns_binding)
                .patch(update_dns_binding)
                .delete(delete_dns_binding),
        )
        .route("/dns/bindings/{id}/diff", get(get_dns_binding_diff))
        .route("/dns/bindings/{id}/sync", post(sync_dns_binding))
        .route(
            "/dns/bindings/{id}/resolve-conflict",
            post(resolve_dns_conflict),
        )
}

/// Convenience helper for standalone route tests.
pub fn router_with_deps(deps: D10HttpDeps) -> Router<AppState> {
    router().layer(Extension(deps))
}

// =============================================================================
// DTOs matching `design/http/openapi.yaml`
// =============================================================================

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DnsProviderDto {
    pub id: String,
    pub name: String,
    pub kind: DnsProviderKind,
    pub enabled: bool,
    pub endpoint_url: Option<String>,
    pub masked_config: BTreeMap<String, String>,
    pub last_tested_at: Option<DateTime<Utc>>,
    pub last_test_ok: Option<bool>,
}

impl DnsProviderDto {
    fn from_record(rec: &DnsProviderRecord, include_admin_details: bool) -> Self {
        Self {
            id: rec.id.0.to_string(),
            name: rec.name.clone(),
            kind: rec.provider_type,
            enabled: rec.is_enabled(),
            endpoint_url: if include_admin_details {
                rec.endpoint_url.clone()
            } else {
                None
            },
            masked_config: if include_admin_details {
                rec.masked_config.clone()
            } else {
                BTreeMap::new()
            },
            last_tested_at: rec.last_verified_at,
            last_test_ok: rec.last_test_ok,
        }
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct CreateDnsProviderRequest {
    pub name: String,
    pub kind: DnsProviderKind,
    #[serde(default)]
    pub endpoint_url: Option<String>,
    pub credentials: BTreeMap<String, String>,
    #[serde(default = "default_true")]
    pub enabled: bool,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct UpdateDnsProviderRequest {
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub kind: Option<DnsProviderKind>,
    #[serde(default)]
    pub endpoint_url: Option<Option<String>>,
    #[serde(default)]
    pub credentials: Option<BTreeMap<String, String>>,
    #[serde(default)]
    pub enabled: Option<bool>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DnsZoneDto {
    pub id: String,
    pub provider_id: String,
    pub zone_name: String,
    pub allowed_suffixes: Vec<String>,
    pub max_records: Option<i32>,
    pub enabled: bool,
}

impl From<&DnsZoneRecord> for DnsZoneDto {
    fn from(z: &DnsZoneRecord) -> Self {
        Self {
            id: z.id.to_string(),
            provider_id: z.provider_id.0.to_string(),
            zone_name: z.zone_name.clone(),
            allowed_suffixes: z.allowed_suffixes.clone(),
            max_records: z.max_records,
            enabled: z.enabled,
        }
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct CreateDnsZoneRequest {
    pub provider_id: String,
    pub zone_name: String,
    #[serde(default)]
    pub allowed_suffixes: Vec<String>,
    #[serde(default)]
    pub max_records: Option<i32>,
    #[serde(default = "default_true")]
    pub enabled: bool,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct UpdateDnsZoneRequest {
    #[serde(default)]
    pub provider_id: Option<String>,
    #[serde(default)]
    pub zone_name: Option<String>,
    #[serde(default)]
    pub allowed_suffixes: Option<Vec<String>>,
    #[serde(default)]
    pub max_records: Option<Option<i32>>,
    #[serde(default)]
    pub enabled: Option<bool>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DnsZoneGrantDto {
    pub zone_id: String,
    pub user_id: String,
    pub allowed_suffixes: Vec<String>,
    pub max_records: i32,
    pub allowed_operations: Vec<String>,
}

impl From<&DnsZoneGrantRecord> for DnsZoneGrantDto {
    fn from(g: &DnsZoneGrantRecord) -> Self {
        Self {
            zone_id: g.zone_id.to_string(),
            user_id: g.tenant_user_id.0.to_string(),
            allowed_suffixes: g.allowed_subdomain_suffixes.clone(),
            max_records: g.max_records,
            allowed_operations: g.allowed_operations.clone(),
        }
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct PutDnsZoneGrantRequest {
    #[serde(default)]
    pub zone_id: Option<String>,
    #[serde(default)]
    pub user_id: Option<String>,
    #[serde(default)]
    pub allowed_suffixes: Vec<String>,
    pub max_records: i32,
    pub allowed_operations: Vec<String>,
    #[serde(default = "default_grant_status")]
    pub status: GrantStatus,
}

const fn default_grant_status() -> GrantStatus {
    GrantStatus::Active
}

const fn default_true() -> bool {
    true
}

const fn default_ttl() -> i32 {
    DEFAULT_DNS_TTL
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DnsBindingDto {
    pub id: String,
    pub owner_user_id: String,
    pub zone_id: String,
    pub instance_id: String,
    pub fqdn: String,
    pub record_mode: DnsRecordMode,
    pub ttl: i32,
    pub dns_group: Option<String>,
    pub cloudflare_proxied: bool,
    pub version: i64,
    pub a_status: Option<String>,
    pub aaaa_status: Option<String>,
    pub sync_status: DnsBindingStatus,
    pub propagation_status: DnsPropagationStatus,
    pub last_synced_at: Option<DateTime<Utc>>,
    pub status: DnsBindingStatus,
}

impl From<&DnsBindingRecord> for DnsBindingDto {
    fn from(b: &DnsBindingRecord) -> Self {
        Self {
            id: b.id.0.to_string(),
            owner_user_id: b.tenant_user_id.0.to_string(),
            zone_id: b.zone_id.to_string(),
            instance_id: b.instance_id.0.to_string(),
            fqdn: b.fqdn.clone(),
            record_mode: b.record_mode,
            ttl: b.ttl,
            dns_group: if b.dns_group.is_empty() {
                None
            } else {
                Some(b.dns_group.clone())
            },
            cloudflare_proxied: b.proxied,
            version: b.binding_version,
            a_status: map_api_stack_status(b.last_a_status.as_deref(), b.status),
            aaaa_status: map_api_stack_status(b.last_aaaa_status.as_deref(), b.status),
            sync_status: b.status,
            propagation_status: b.propagation_status,
            last_synced_at: b.last_api_readback_at,
            status: b.status,
        }
    }
}

fn map_api_stack_status(raw: Option<&str>, binding_status: DnsBindingStatus) -> Option<String> {
    match raw {
        None | Some("skipped") => Some("none".to_string()),
        Some("synced") => Some("synced".to_string()),
        Some("withdrawn") => Some("withdrawn".to_string()),
        Some("failed") => {
            if binding_status == DnsBindingStatus::Conflict {
                Some("conflict".to_string())
            } else {
                Some("failed".to_string())
            }
        }
        Some("pending") => {
            if binding_status == DnsBindingStatus::Conflict {
                Some("conflict".to_string())
            } else {
                Some("none".to_string())
            }
        }
        Some(other) => Some(other.to_string()),
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct CreateDnsBindingRequest {
    pub zone_id: String,
    pub instance_id: String,
    pub fqdn: String,
    pub record_mode: DnsRecordMode,
    #[serde(default = "default_ttl")]
    pub ttl: i32,
    #[serde(default)]
    pub dns_group: Option<String>,
    #[serde(default)]
    pub cloudflare_proxied: bool,
    #[serde(default = "default_true")]
    pub auto_withdraw_on_stop: bool,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct UpdateDnsBindingRequest {
    #[serde(default)]
    pub zone_id: Option<String>,
    #[serde(default)]
    pub instance_id: Option<String>,
    #[serde(default)]
    pub fqdn: Option<String>,
    #[serde(default)]
    pub record_mode: Option<DnsRecordMode>,
    #[serde(default)]
    pub ttl: Option<i32>,
    #[serde(default)]
    pub dns_group: Option<String>,
    #[serde(default)]
    pub cloudflare_proxied: Option<bool>,
    #[serde(default)]
    pub auto_withdraw_on_stop: Option<bool>,
    #[serde(default)]
    pub version: Option<i64>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DnsDiffRecordDto {
    pub record_type: String,
    pub expected_values: Vec<String>,
    pub remote_values: Vec<String>,
    pub in_sync: bool,
    pub api_readback_ok: bool,
    pub dns_propagated: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DnsDiffResponseDto {
    pub binding_id: String,
    pub fqdn: String,
    pub has_conflict: bool,
    pub conflict_reason: Option<String>,
    pub records: Vec<DnsDiffRecordDto>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AsyncAcceptedDto {
    pub job_id: Option<String>,
    pub batch_id: Option<String>,
    pub status: JobState,
    pub status_url: String,
    pub message: Option<String>,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ConflictResolutionChoice {
    MarkSucceeded,
    MarkFailed,
    ReconcileFromCloud,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct ResolveDnsConflictRequest {
    pub resolution: ConflictResolutionChoice,
    pub note: String,
}

// =============================================================================
// Route Handlers
// =============================================================================

async fn list_dns_providers(
    auth: AuthContext,
    crate::common::ExtractedRequestId(request_id): crate::common::ExtractedRequestId,
    deps: Option<Extension<D10HttpDeps>>,
    Query(raw_query): Query<RawPaginationQuery>,
) -> Result<Response, ApiError> {
    auth.require_scope("dns:read")
        .or_else(|_| auth.require_scope("dns"))
        .map_err(|e| map_api_error(e, &request_id))?;

    let deps = require_deps(deps, &request_id)?;
    let params =
        PaginationParams::from_raw(&raw_query).map_err(|e| map_api_error(e, &request_id))?;

    if let Some(ref sb) = params.sort_by {
        if !matches!(sb.as_str(), "name" | "kind") {
            return Err(ApiError::validation(
                request_id,
                "invalid sort_by for DNS providers",
                vec![cp_core::ErrorDetail {
                    field: "sort_by".to_string(),
                    reason: "must be name or kind".to_string(),
                    code: Some("INVALID_SORT_BY".to_string()),
                }],
            ));
        }
    }

    let is_admin = auth.principal.role.is_super_admin();
    let page_req = PageRequest {
        limit: params.limit,
        cursor: params.cursor,
        sort_by: params.sort_by,
        sort_dir: Some(params.sort_dir),
    };
    let (records, meta) = deps
        .repo
        .list_providers(&auth.principal, &page_req, !is_admin)
        .await
        .map_err(|e| map_api_error(e, &request_id))?;

    let items: Vec<DnsProviderDto> = records
        .iter()
        .map(|r| DnsProviderDto::from_record(r, is_admin))
        .collect();
    let mut resp = Json(PaginatedResponse::new(items, meta)).into_response();
    set_request_id_header(resp.headers_mut(), &request_id);
    Ok(resp)
}

async fn create_dns_provider(
    auth: AuthContext,
    crate::common::ExtractedRequestId(request_id): crate::common::ExtractedRequestId,
    OptionalIdempotencyKey(idempotency_key): OptionalIdempotencyKey,
    deps: Option<Extension<D10HttpDeps>>,
    c12: Option<Extension<C12CommandDeps>>,
    Json(raw_body): Json<Value>,
) -> Result<Response, ApiError> {
    auth.require_super_admin()
        .map_err(|e| map_api_error(e, &request_id))?;
    auth.require_scope("dns:admin")
        .or_else(|_| auth.require_scope("dns:write"))
        .or_else(|_| auth.require_scope("admin"))
        .map_err(|e| map_api_error(e, &request_id))?;

    let deps = require_deps(deps, &request_id)?;
    require_recent_reauth(&auth.principal, deps.clock.now_utc())
        .map_err(|e| map_api_error(e, &request_id))?;

    let req: CreateDnsProviderRequest = parse_json_body(&raw_body, &request_id)?;

    validate_provider_endpoint(
        req.kind,
        req.endpoint_url.as_deref(),
        deps.egress_validator.as_ref(),
    )
    .await
    .map_err(|e| map_api_error(e, &request_id))?;

    let req_digest_str = canonical_request_digest(ACTION_CREATE_DNS_PROVIDER, None, &raw_body)
        .map_err(|e| map_api_error(e, &request_id))?;
    let req_digest =
        digest_str_to_bytes(&req_digest_str).map_err(|e| map_api_error(e, &request_id))?;

    let principal = auth.principal.clone();
    let source_ip = auth.source_ip;
    let req_id_clone = request_id.clone();

    execute_sync_with_fallback(
        &deps.clone(),
        c12.map(|Extension(d)| d),
        &auth,
        &request_id,
        idempotency_key,
        ACTION_CREATE_DNS_PROVIDER,
        req_digest,
        None,
        &["dns:admin", "dns:write", "admin", "*"],
        StatusCode::CREATED,
        move || async move {
            let masked_config = mask_credentials_map(&req.credentials);
            let plaintext = serde_json::to_vec(&req.credentials).map_err(|e| {
                CoreError::new(
                    ErrorCode::ValidationError,
                    format!("invalid provider credentials: {e}"),
                )
            })?;
            let encrypted = deps.cipher.encrypt(DNS_SECRET_AAD, &plaintext)?;
            let created = deps
                .repo
                .create_provider(
                    &principal,
                    CreateDnsProviderDbInput {
                        owner_user_id: Some(principal.user_id),
                        is_admin_managed: true,
                        provider_type: req.kind,
                        name: req.name,
                        endpoint_url: req.endpoint_url,
                        masked_config,
                        extra_config: json!({}),
                        encrypted_secrets: encrypted,
                        enabled: req.enabled,
                    },
                )
                .await?;
            let dto = DnsProviderDto::from_record(&created, true);
            record_dns_audit(
                &deps.repo,
                &principal,
                source_ip,
                &req_id_clone,
                ACTION_CREATE_DNS_PROVIDER,
                None,
                Some(json!({ "provider_id": dto.id, "kind": dto.kind, "name": dto.name })),
                AuditOutcome::Succeeded,
                None,
            )
            .await;
            Ok((StatusCode::CREATED.as_u16(), dto))
        },
    )
    .await
}

async fn get_dns_provider(
    auth: AuthContext,
    crate::common::ExtractedRequestId(request_id): crate::common::ExtractedRequestId,
    deps: Option<Extension<D10HttpDeps>>,
    Path(id_str): Path<String>,
) -> Result<Response, ApiError> {
    auth.require_super_admin()
        .map_err(|e| map_api_error(e, &request_id))?;
    auth.require_scope("dns:read")
        .or_else(|_| auth.require_scope("dns"))
        .or_else(|_| auth.require_scope("admin"))
        .map_err(|e| map_api_error(e, &request_id))?;

    let deps = require_deps(deps, &request_id)?;
    let provider_id = parse_provider_id(&id_str).map_err(|e| map_api_error(e, &request_id))?;
    let rec = deps
        .repo
        .get_provider(&auth.principal, provider_id)
        .await
        .map_err(|e| map_api_error(e, &request_id))?
        .ok_or_else(|| ApiError::not_found(request_id.clone(), "DNS provider not found"))?;

    let mut resp = Json(DnsProviderDto::from_record(&rec, true)).into_response();
    set_request_id_header(resp.headers_mut(), &request_id);
    Ok(resp)
}

async fn update_dns_provider(
    auth: AuthContext,
    crate::common::ExtractedRequestId(request_id): crate::common::ExtractedRequestId,
    OptionalIdempotencyKey(idempotency_key): OptionalIdempotencyKey,
    deps: Option<Extension<D10HttpDeps>>,
    c12: Option<Extension<C12CommandDeps>>,
    Path(id_str): Path<String>,
    Json(req): Json<UpdateDnsProviderRequest>,
) -> Result<Response, ApiError> {
    auth.require_super_admin()
        .map_err(|e| map_api_error(e, &request_id))?;
    auth.require_scope("dns:admin")
        .or_else(|_| auth.require_scope("dns:write"))
        .or_else(|_| auth.require_scope("admin"))
        .map_err(|e| map_api_error(e, &request_id))?;

    let deps = require_deps(deps, &request_id)?;
    require_recent_reauth(&auth.principal, deps.clock.now_utc())
        .map_err(|e| map_api_error(e, &request_id))?;

    let provider_id = parse_provider_id(&id_str).map_err(|e| map_api_error(e, &request_id))?;
    let existing = deps
        .repo
        .get_provider(&auth.principal, provider_id)
        .await
        .map_err(|e| map_api_error(e, &request_id))?
        .ok_or_else(|| ApiError::not_found(request_id.clone(), "DNS provider not found"))?;

    let effective_kind = req.kind.unwrap_or(existing.provider_type);
    let effective_endpoint = match &req.endpoint_url {
        Some(ep) => ep.as_deref(),
        None => existing.endpoint_url.as_deref(),
    };
    validate_provider_endpoint(
        effective_kind,
        effective_endpoint,
        deps.egress_validator.as_ref(),
    )
    .await
    .map_err(|e| map_api_error(e, &request_id))?;

    let raw_body = serde_json::to_value(&req).map_err(|e| {
        ApiError::from_core(
            CoreError::new(ErrorCode::ValidationError, e.to_string()),
            request_id.clone(),
        )
    })?;
    let req_digest_str = canonical_request_digest(
        ACTION_UPDATE_DNS_PROVIDER,
        Some(&provider_id.0.to_string()),
        &raw_body,
    )
    .map_err(|e| map_api_error(e, &request_id))?;
    let req_digest =
        digest_str_to_bytes(&req_digest_str).map_err(|e| map_api_error(e, &request_id))?;

    let principal = auth.principal.clone();
    let source_ip = auth.source_ip;
    let req_id_clone = request_id.clone();

    execute_sync_with_fallback(
        &deps.clone(),
        c12.map(|Extension(d)| d),
        &auth,
        &request_id,
        idempotency_key,
        ACTION_UPDATE_DNS_PROVIDER,
        req_digest,
        None,
        &["dns:admin", "dns:write", "admin", "*"],
        StatusCode::OK,
        move || async move {
            let (masked_config, encrypted_secrets) = match req.credentials {
                Some(creds) => {
                    let masked = mask_credentials_map(&creds);
                    let plaintext = serde_json::to_vec(&creds).map_err(|e| {
                        CoreError::new(
                            ErrorCode::ValidationError,
                            format!("invalid credentials: {e}"),
                        )
                    })?;
                    let enc = deps.cipher.encrypt(DNS_SECRET_AAD, &plaintext)?;
                    (Some(masked), Some(enc))
                }
                None => (None, None),
            };

            let updated = deps
                .repo
                .update_provider(
                    &principal,
                    provider_id,
                    UpdateDnsProviderDbInput {
                        name: req.name,
                        provider_type: req.kind,
                        endpoint_url: req.endpoint_url,
                        masked_config,
                        extra_config: None,
                        encrypted_secrets,
                        enabled: req.enabled,
                    },
                )
                .await?
                .ok_or_else(|| CoreError::new(ErrorCode::NotFound, "DNS provider not found"))?;

            let dto = DnsProviderDto::from_record(&updated, true);
            record_dns_audit(
                &deps.repo,
                &principal,
                source_ip,
                &req_id_clone,
                ACTION_UPDATE_DNS_PROVIDER,
                None,
                Some(json!({ "provider_id": dto.id, "enabled": dto.enabled })),
                AuditOutcome::Succeeded,
                None,
            )
            .await;
            Ok((StatusCode::OK.as_u16(), dto))
        },
    )
    .await
}

async fn delete_dns_provider(
    auth: AuthContext,
    crate::common::ExtractedRequestId(request_id): crate::common::ExtractedRequestId,
    OptionalIdempotencyKey(idempotency_key): OptionalIdempotencyKey,
    deps: Option<Extension<D10HttpDeps>>,
    c12: Option<Extension<C12CommandDeps>>,
    Path(id_str): Path<String>,
) -> Result<Response, ApiError> {
    auth.require_super_admin()
        .map_err(|e| map_api_error(e, &request_id))?;
    auth.require_scope("dns:admin")
        .or_else(|_| auth.require_scope("dns:write"))
        .or_else(|_| auth.require_scope("admin"))
        .map_err(|e| map_api_error(e, &request_id))?;

    let deps = require_deps(deps, &request_id)?;
    require_recent_reauth(&auth.principal, deps.clock.now_utc())
        .map_err(|e| map_api_error(e, &request_id))?;

    let provider_id = parse_provider_id(&id_str).map_err(|e| map_api_error(e, &request_id))?;
    let req_digest_str = canonical_request_digest(
        ACTION_DELETE_DNS_PROVIDER,
        Some(&provider_id.0.to_string()),
        &json!({}),
    )
    .map_err(|e| map_api_error(e, &request_id))?;
    let req_digest =
        digest_str_to_bytes(&req_digest_str).map_err(|e| map_api_error(e, &request_id))?;

    let principal = auth.principal.clone();
    let source_ip = auth.source_ip;
    let req_id_clone = request_id.clone();

    execute_sync_with_fallback(
        &deps.clone(),
        c12.map(|Extension(d)| d),
        &auth,
        &request_id,
        idempotency_key,
        ACTION_DELETE_DNS_PROVIDER,
        req_digest,
        None,
        &["dns:admin", "dns:write", "admin", "*"],
        StatusCode::OK,
        move || async move {
            let deleted = deps.repo.delete_provider(&principal, provider_id).await?;
            if !deleted {
                return Err(CoreError::new(
                    ErrorCode::NotFound,
                    "DNS provider not found",
                ));
            }
            deps.registry.unregister(provider_id);
            record_dns_audit(
                &deps.repo,
                &principal,
                source_ip,
                &req_id_clone,
                ACTION_DELETE_DNS_PROVIDER,
                Some(json!({ "provider_id": provider_id.0 })),
                Some(json!({ "deleted": true })),
                AuditOutcome::Succeeded,
                None,
            )
            .await;
            Ok((StatusCode::OK.as_u16(), json!({ "deleted": true })))
        },
    )
    .await
}

async fn test_dns_provider(
    auth: AuthContext,
    crate::common::ExtractedRequestId(request_id): crate::common::ExtractedRequestId,
    OptionalIdempotencyKey(idempotency_key): OptionalIdempotencyKey,
    deps: Option<Extension<D10HttpDeps>>,
    c12: Option<Extension<C12CommandDeps>>,
    Path(id_str): Path<String>,
) -> Result<Response, ApiError> {
    auth.require_super_admin()
        .map_err(|e| map_api_error(e, &request_id))?;
    auth.require_scope("dns:admin")
        .or_else(|_| auth.require_scope("dns:write"))
        .or_else(|_| auth.require_scope("admin"))
        .map_err(|e| map_api_error(e, &request_id))?;

    let deps = require_deps(deps, &request_id)?;
    let provider_id = parse_provider_id(&id_str).map_err(|e| map_api_error(e, &request_id))?;
    let req_digest_str = canonical_request_digest(
        ACTION_TEST_DNS_PROVIDER,
        Some(&provider_id.0.to_string()),
        &json!({}),
    )
    .map_err(|e| map_api_error(e, &request_id))?;
    let req_digest =
        digest_str_to_bytes(&req_digest_str).map_err(|e| map_api_error(e, &request_id))?;

    let principal = auth.principal.clone();

    execute_sync_with_fallback(
        &deps.clone(),
        c12.map(|Extension(d)| d),
        &auth,
        &request_id,
        idempotency_key,
        ACTION_TEST_DNS_PROVIDER,
        req_digest,
        None,
        &["dns:admin", "dns:write", "admin", "*"],
        StatusCode::OK,
        move || async move {
            let Some(rec) = deps.repo.get_provider(&principal, provider_id).await? else {
                return Err(CoreError::new(
                    ErrorCode::NotFound,
                    "DNS provider not found",
                ));
            };
            let adapter = deps.resolve_adapter(&principal, provider_id).await?;
            let (ok, err_msg) = match adapter {
                Some(p) => match deps.orchestrator.test_provider_connection(p.as_ref()).await {
                    Ok(()) => (true, None),
                    Err(e) => (false, Some(e.message)),
                },
                None => (
                    false,
                    Some(format!(
                        "no runtime adapter registered for provider '{}'",
                        rec.name
                    )),
                ),
            };
            let _ = deps
                .repo
                .update_provider_test_result(&principal, provider_id, ok, err_msg.as_deref())
                .await;
            Ok((
                StatusCode::OK.as_u16(),
                json!({
                    "ok": ok,
                    "error": err_msg,
                }),
            ))
        },
    )
    .await
}

async fn list_dns_zones(
    auth: AuthContext,
    crate::common::ExtractedRequestId(request_id): crate::common::ExtractedRequestId,
    deps: Option<Extension<D10HttpDeps>>,
    Query(raw_query): Query<RawPaginationQuery>,
) -> Result<Response, ApiError> {
    auth.require_scope("dns:read")
        .or_else(|_| auth.require_scope("dns"))
        .map_err(|e| map_api_error(e, &request_id))?;

    let deps = require_deps(deps, &request_id)?;
    let params =
        PaginationParams::from_raw(&raw_query).map_err(|e| map_api_error(e, &request_id))?;
    if let Some(ref sb) = params.sort_by {
        if sb != "zone_name" {
            return Err(ApiError::validation(
                request_id,
                "invalid sort_by for DNS zones",
                vec![cp_core::ErrorDetail {
                    field: "sort_by".to_string(),
                    reason: "must be zone_name".to_string(),
                    code: Some("INVALID_SORT_BY".to_string()),
                }],
            ));
        }
    }

    let page_req = PageRequest {
        limit: params.limit,
        cursor: params.cursor,
        sort_by: params.sort_by,
        sort_dir: Some(params.sort_dir),
    };
    let (zones, meta) = deps
        .repo
        .list_dns_zones(&auth.principal, &page_req)
        .await
        .map_err(|e| map_api_error(e, &request_id))?;
    let items: Vec<DnsZoneDto> = zones.iter().map(DnsZoneDto::from).collect();
    let mut resp = Json(PaginatedResponse::new(items, meta)).into_response();
    set_request_id_header(resp.headers_mut(), &request_id);
    Ok(resp)
}

async fn create_dns_zone(
    auth: AuthContext,
    crate::common::ExtractedRequestId(request_id): crate::common::ExtractedRequestId,
    OptionalIdempotencyKey(idempotency_key): OptionalIdempotencyKey,
    deps: Option<Extension<D10HttpDeps>>,
    c12: Option<Extension<C12CommandDeps>>,
    Json(req): Json<CreateDnsZoneRequest>,
) -> Result<Response, ApiError> {
    auth.require_super_admin()
        .map_err(|e| map_api_error(e, &request_id))?;
    auth.require_scope("dns:admin")
        .or_else(|_| auth.require_scope("dns:write"))
        .or_else(|_| auth.require_scope("admin"))
        .map_err(|e| map_api_error(e, &request_id))?;

    let deps = require_deps(deps, &request_id)?;
    let provider_id =
        parse_provider_id(&req.provider_id).map_err(|e| map_api_error(e, &request_id))?;
    let norm_zone = normalize_and_validate_zone_name(&req.zone_name)
        .map_err(|e| map_api_error(e, &request_id))?;

    let raw_body = serde_json::to_value(&req).map_err(|e| {
        ApiError::from_core(
            CoreError::new(ErrorCode::ValidationError, e.to_string()),
            request_id.clone(),
        )
    })?;
    let req_digest_str = canonical_request_digest(ACTION_CREATE_DNS_ZONE, None, &raw_body)
        .map_err(|e| map_api_error(e, &request_id))?;
    let req_digest =
        digest_str_to_bytes(&req_digest_str).map_err(|e| map_api_error(e, &request_id))?;

    let principal = auth.principal.clone();
    execute_sync_with_fallback(
        &deps.clone(),
        c12.map(|Extension(d)| d),
        &auth,
        &request_id,
        idempotency_key,
        ACTION_CREATE_DNS_ZONE,
        req_digest,
        None,
        &["dns:admin", "dns:write", "admin", "*"],
        StatusCode::CREATED,
        move || async move {
            let zone = deps
                .repo
                .create_dns_zone(
                    &principal,
                    CreateDnsZoneDbInput {
                        provider_id,
                        zone_name: norm_zone,
                        allowed_suffixes: req.allowed_suffixes,
                        max_records: req.max_records,
                        enabled: req.enabled,
                    },
                )
                .await?;
            Ok((StatusCode::CREATED.as_u16(), DnsZoneDto::from(&zone)))
        },
    )
    .await
}

async fn get_dns_zone(
    auth: AuthContext,
    crate::common::ExtractedRequestId(request_id): crate::common::ExtractedRequestId,
    deps: Option<Extension<D10HttpDeps>>,
    Path(id_str): Path<String>,
) -> Result<Response, ApiError> {
    auth.require_scope("dns:read")
        .or_else(|_| auth.require_scope("dns"))
        .map_err(|e| map_api_error(e, &request_id))?;
    let deps = require_deps(deps, &request_id)?;
    let zone_id = parse_uuid_id(&id_str, "zone_id").map_err(|e| map_api_error(e, &request_id))?;
    let zone = deps
        .repo
        .get_dns_zone(&auth.principal, zone_id)
        .await
        .map_err(|e| map_api_error(e, &request_id))?
        .ok_or_else(|| ApiError::not_found(request_id.clone(), "DNS zone not found"))?;
    let mut resp = Json(DnsZoneDto::from(&zone)).into_response();
    set_request_id_header(resp.headers_mut(), &request_id);
    Ok(resp)
}

async fn update_dns_zone(
    auth: AuthContext,
    crate::common::ExtractedRequestId(request_id): crate::common::ExtractedRequestId,
    OptionalIdempotencyKey(idempotency_key): OptionalIdempotencyKey,
    deps: Option<Extension<D10HttpDeps>>,
    c12: Option<Extension<C12CommandDeps>>,
    Path(id_str): Path<String>,
    Json(req): Json<UpdateDnsZoneRequest>,
) -> Result<Response, ApiError> {
    auth.require_super_admin()
        .map_err(|e| map_api_error(e, &request_id))?;
    auth.require_scope("dns:admin")
        .or_else(|_| auth.require_scope("dns:write"))
        .or_else(|_| auth.require_scope("admin"))
        .map_err(|e| map_api_error(e, &request_id))?;

    let deps = require_deps(deps, &request_id)?;
    let zone_id = parse_uuid_id(&id_str, "zone_id").map_err(|e| map_api_error(e, &request_id))?;
    let norm_zone_opt = match req.zone_name.as_deref() {
        Some(raw) => {
            Some(normalize_and_validate_zone_name(raw).map_err(|e| map_api_error(e, &request_id))?)
        }
        None => None,
    };

    let raw_body = serde_json::to_value(&req).map_err(|e| {
        ApiError::from_core(
            CoreError::new(ErrorCode::ValidationError, e.to_string()),
            request_id.clone(),
        )
    })?;
    let req_digest_str = canonical_request_digest(
        ACTION_UPDATE_DNS_ZONE,
        Some(&zone_id.to_string()),
        &raw_body,
    )
    .map_err(|e| map_api_error(e, &request_id))?;
    let req_digest =
        digest_str_to_bytes(&req_digest_str).map_err(|e| map_api_error(e, &request_id))?;

    let principal = auth.principal.clone();
    execute_sync_with_fallback(
        &deps.clone(),
        c12.map(|Extension(d)| d),
        &auth,
        &request_id,
        idempotency_key,
        ACTION_UPDATE_DNS_ZONE,
        req_digest,
        None,
        &["dns:admin", "dns:write", "admin", "*"],
        StatusCode::OK,
        move || async move {
            let updated = deps
                .repo
                .update_dns_zone(
                    &principal,
                    zone_id,
                    UpdateDnsZoneDbInput {
                        zone_name: norm_zone_opt,
                        allowed_suffixes: req.allowed_suffixes,
                        max_records: req.max_records,
                        enabled: req.enabled,
                    },
                )
                .await?
                .ok_or_else(|| CoreError::new(ErrorCode::NotFound, "DNS zone not found"))?;
            Ok((StatusCode::OK.as_u16(), DnsZoneDto::from(&updated)))
        },
    )
    .await
}

async fn delete_dns_zone(
    auth: AuthContext,
    crate::common::ExtractedRequestId(request_id): crate::common::ExtractedRequestId,
    OptionalIdempotencyKey(idempotency_key): OptionalIdempotencyKey,
    deps: Option<Extension<D10HttpDeps>>,
    c12: Option<Extension<C12CommandDeps>>,
    Path(id_str): Path<String>,
) -> Result<Response, ApiError> {
    auth.require_super_admin()
        .map_err(|e| map_api_error(e, &request_id))?;
    auth.require_scope("dns:admin")
        .or_else(|_| auth.require_scope("dns:write"))
        .or_else(|_| auth.require_scope("admin"))
        .map_err(|e| map_api_error(e, &request_id))?;

    let deps = require_deps(deps, &request_id)?;
    let zone_id = parse_uuid_id(&id_str, "zone_id").map_err(|e| map_api_error(e, &request_id))?;

    let req_digest_str = canonical_request_digest(
        ACTION_DELETE_DNS_ZONE,
        Some(&zone_id.to_string()),
        &json!({}),
    )
    .map_err(|e| map_api_error(e, &request_id))?;
    let req_digest =
        digest_str_to_bytes(&req_digest_str).map_err(|e| map_api_error(e, &request_id))?;

    let principal = auth.principal.clone();
    execute_sync_with_fallback(
        &deps.clone(),
        c12.map(|Extension(d)| d),
        &auth,
        &request_id,
        idempotency_key,
        ACTION_DELETE_DNS_ZONE,
        req_digest,
        None,
        &["dns:admin", "dns:write", "admin", "*"],
        StatusCode::OK,
        move || async move {
            let deleted = deps.repo.delete_dns_zone(&principal, zone_id).await?;
            if !deleted {
                return Err(CoreError::new(ErrorCode::NotFound, "DNS zone not found"));
            }
            Ok((StatusCode::OK.as_u16(), json!({ "deleted": true })))
        },
    )
    .await
}

async fn list_dns_zone_grants(
    auth: AuthContext,
    crate::common::ExtractedRequestId(request_id): crate::common::ExtractedRequestId,
    deps: Option<Extension<D10HttpDeps>>,
    Path(id_str): Path<String>,
) -> Result<Response, ApiError> {
    auth.require_super_admin()
        .map_err(|e| map_api_error(e, &request_id))?;
    auth.require_scope("dns:read")
        .or_else(|_| auth.require_scope("dns"))
        .or_else(|_| auth.require_scope("admin"))
        .map_err(|e| map_api_error(e, &request_id))?;

    let deps = require_deps(deps, &request_id)?;
    let zone_id = parse_uuid_id(&id_str, "zone_id").map_err(|e| map_api_error(e, &request_id))?;
    let grants = deps
        .repo
        .list_zone_grants(&auth.principal, zone_id)
        .await
        .map_err(|e| map_api_error(e, &request_id))?
        .ok_or_else(|| ApiError::not_found(request_id.clone(), "DNS zone not found"))?;
    let items: Vec<DnsZoneGrantDto> = grants.iter().map(DnsZoneGrantDto::from).collect();
    let mut resp = Json(items).into_response();
    set_request_id_header(resp.headers_mut(), &request_id);
    Ok(resp)
}

#[allow(clippy::too_many_arguments)]
async fn put_dns_zone_grant(
    auth: AuthContext,
    crate::common::ExtractedRequestId(request_id): crate::common::ExtractedRequestId,
    OptionalIdempotencyKey(idempotency_key): OptionalIdempotencyKey,
    ConfirmationToken(confirmation_token): ConfirmationToken,
    deps: Option<Extension<D10HttpDeps>>,
    c12: Option<Extension<C12CommandDeps>>,
    Path((id_str, user_id_str)): Path<(String, String)>,
    Json(raw_body): Json<Value>,
) -> Result<Response, ApiError> {
    auth.require_super_admin()
        .map_err(|e| map_api_error(e, &request_id))?;
    auth.require_scope("dns:admin")
        .or_else(|_| auth.require_scope("dns:write"))
        .or_else(|_| auth.require_scope("admin"))
        .map_err(|e| map_api_error(e, &request_id))?;

    let deps = require_deps(deps, &request_id)?;
    require_recent_reauth(&auth.principal, deps.clock.now_utc())
        .map_err(|e| map_api_error(e, &request_id))?;

    let zone_id = parse_uuid_id(&id_str, "zone_id").map_err(|e| map_api_error(e, &request_id))?;
    let target_user_id =
        UserId(parse_uuid_id(&user_id_str, "user_id").map_err(|e| map_api_error(e, &request_id))?);

    let req: PutDnsZoneGrantRequest = parse_json_body(&raw_body, &request_id)?;
    let target_scope = format!("{zone_id}:{}", target_user_id.0);
    let req_digest_str =
        canonical_request_digest(ACTION_PUT_DNS_ZONE_GRANT, Some(&target_scope), &raw_body)
            .map_err(|e| map_api_error(e, &request_id))?;
    let req_digest =
        digest_str_to_bytes(&req_digest_str).map_err(|e| map_api_error(e, &request_id))?;

    let scope_digest_str = compute_target_scope_digest(&[ResourceGenerationRef {
        resource_type: ResourceKind::User,
        resource_id: target_user_id.0.to_string(),
        generation: 1,
    }])
    .map_err(|e| map_api_error(e, &request_id))?;
    let scope_digest =
        digest_str_to_bytes(&scope_digest_str).map_err(|e| map_api_error(e, &request_id))?;
    let params_digest_str =
        canonical_params_digest_str(&raw_body).map_err(|e| map_api_error(e, &request_id))?;
    let params_digest =
        digest_str_to_bytes(&params_digest_str).map_err(|e| map_api_error(e, &request_id))?;
    let token_sha256 = sha256_bytes(confirmation_token.as_bytes());

    let principal = auth.principal.clone();
    let source_ip = auth.source_ip;
    let req_id_clone = request_id.clone();

    execute_sync_with_fallback(
        &deps.clone(),
        c12.map(|Extension(d)| d),
        &auth,
        &request_id,
        idempotency_key,
        ACTION_PUT_DNS_ZONE_GRANT,
        req_digest,
        Some(target_user_id),
        &["dns:admin", "dns:write", "admin", "*"],
        StatusCode::OK,
        move || async move {
            deps.repo
                .consume_confirmation_token(
                    &principal,
                    &token_sha256,
                    ACTION_PUT_DNS_ZONE_GRANT,
                    &scope_digest,
                    &params_digest,
                )
                .await?;
            let grant = deps
                .repo
                .put_zone_grant(
                    &principal,
                    zone_id,
                    target_user_id,
                    PutDnsZoneGrantDbInput {
                        allowed_subdomain_suffixes: req.allowed_suffixes,
                        max_records: req.max_records,
                        allowed_operations: req.allowed_operations,
                        status: req.status,
                    },
                )
                .await?;
            let dto = DnsZoneGrantDto::from(&grant);
            record_dns_audit(
                &deps.repo,
                &principal,
                source_ip,
                &req_id_clone,
                ACTION_PUT_DNS_ZONE_GRANT,
                None,
                Some(json!({ "zone_id": dto.zone_id, "user_id": dto.user_id, "max_records": dto.max_records })),
                AuditOutcome::Succeeded,
                None,
            )
            .await;
            Ok((StatusCode::OK.as_u16(), dto))
        },
    )
    .await
}

async fn delete_dns_zone_grant(
    auth: AuthContext,
    crate::common::ExtractedRequestId(request_id): crate::common::ExtractedRequestId,
    OptionalIdempotencyKey(idempotency_key): OptionalIdempotencyKey,
    ConfirmationToken(confirmation_token): ConfirmationToken,
    deps: Option<Extension<D10HttpDeps>>,
    c12: Option<Extension<C12CommandDeps>>,
    Path((id_str, user_id_str)): Path<(String, String)>,
) -> Result<Response, ApiError> {
    auth.require_super_admin()
        .map_err(|e| map_api_error(e, &request_id))?;
    auth.require_scope("dns:admin")
        .or_else(|_| auth.require_scope("dns:write"))
        .or_else(|_| auth.require_scope("admin"))
        .map_err(|e| map_api_error(e, &request_id))?;

    let deps = require_deps(deps, &request_id)?;
    require_recent_reauth(&auth.principal, deps.clock.now_utc())
        .map_err(|e| map_api_error(e, &request_id))?;

    let zone_id = parse_uuid_id(&id_str, "zone_id").map_err(|e| map_api_error(e, &request_id))?;
    let target_user_id =
        UserId(parse_uuid_id(&user_id_str, "user_id").map_err(|e| map_api_error(e, &request_id))?);

    let raw_body = json!({});
    let target_scope = format!("{zone_id}:{}", target_user_id.0);
    let req_digest_str =
        canonical_request_digest(ACTION_DELETE_DNS_ZONE_GRANT, Some(&target_scope), &raw_body)
            .map_err(|e| map_api_error(e, &request_id))?;
    let req_digest =
        digest_str_to_bytes(&req_digest_str).map_err(|e| map_api_error(e, &request_id))?;

    let scope_digest_str = compute_target_scope_digest(&[ResourceGenerationRef {
        resource_type: ResourceKind::User,
        resource_id: target_user_id.0.to_string(),
        generation: 1,
    }])
    .map_err(|e| map_api_error(e, &request_id))?;
    let scope_digest =
        digest_str_to_bytes(&scope_digest_str).map_err(|e| map_api_error(e, &request_id))?;
    let params_digest_str =
        canonical_params_digest_str(&raw_body).map_err(|e| map_api_error(e, &request_id))?;
    let params_digest =
        digest_str_to_bytes(&params_digest_str).map_err(|e| map_api_error(e, &request_id))?;
    let token_sha256 = sha256_bytes(confirmation_token.as_bytes());

    let principal = auth.principal.clone();
    let source_ip = auth.source_ip;
    let req_id_clone = request_id.clone();

    execute_sync_with_fallback(
        &deps.clone(),
        c12.map(|Extension(d)| d),
        &auth,
        &request_id,
        idempotency_key,
        ACTION_DELETE_DNS_ZONE_GRANT,
        req_digest,
        Some(target_user_id),
        &["dns:admin", "dns:write", "admin", "*"],
        StatusCode::OK,
        move || async move {
            deps.repo
                .consume_confirmation_token(
                    &principal,
                    &token_sha256,
                    ACTION_DELETE_DNS_ZONE_GRANT,
                    &scope_digest,
                    &params_digest,
                )
                .await?;
            let revoked = deps
                .repo
                .delete_zone_grant(&principal, zone_id, target_user_id)
                .await?;
            if !revoked {
                return Err(CoreError::new(
                    ErrorCode::NotFound,
                    "DNS zone grant not found",
                ));
            }
            record_dns_audit(
                &deps.repo,
                &principal,
                source_ip,
                &req_id_clone,
                ACTION_DELETE_DNS_ZONE_GRANT,
                Some(json!({ "zone_id": zone_id, "user_id": target_user_id.0 })),
                Some(json!({ "revoked": true })),
                AuditOutcome::Succeeded,
                None,
            )
            .await;
            Ok((StatusCode::OK.as_u16(), json!({ "revoked": true })))
        },
    )
    .await
}

async fn list_dns_bindings(
    auth: AuthContext,
    crate::common::ExtractedRequestId(request_id): crate::common::ExtractedRequestId,
    deps: Option<Extension<D10HttpDeps>>,
    Query(raw_query): Query<RawPaginationQuery>,
) -> Result<Response, ApiError> {
    auth.require_scope("dns:read")
        .or_else(|_| auth.require_scope("dns"))
        .map_err(|e| map_api_error(e, &request_id))?;

    let deps = require_deps(deps, &request_id)?;
    let params =
        PaginationParams::from_raw(&raw_query).map_err(|e| map_api_error(e, &request_id))?;
    if let Some(ref sb) = params.sort_by {
        if !matches!(sb.as_str(), "fqdn" | "last_synced_at") {
            return Err(ApiError::validation(
                request_id,
                "invalid sort_by for DNS bindings",
                vec![cp_core::ErrorDetail {
                    field: "sort_by".to_string(),
                    reason: "must be fqdn or last_synced_at".to_string(),
                    code: Some("INVALID_SORT_BY".to_string()),
                }],
            ));
        }
    }

    let page_req = PageRequest {
        limit: params.limit,
        cursor: params.cursor,
        sort_by: params.sort_by,
        sort_dir: Some(params.sort_dir),
    };
    let (records, meta) = deps
        .repo
        .list_dns_bindings(&auth.principal, &page_req)
        .await
        .map_err(|e| map_api_error(e, &request_id))?;
    let items: Vec<DnsBindingDto> = records.iter().map(DnsBindingDto::from).collect();
    let mut resp = Json(PaginatedResponse::new(items, meta)).into_response();
    set_request_id_header(resp.headers_mut(), &request_id);
    Ok(resp)
}

async fn create_dns_binding(
    auth: AuthContext,
    crate::common::ExtractedRequestId(request_id): crate::common::ExtractedRequestId,
    OptionalIdempotencyKey(idempotency_key): OptionalIdempotencyKey,
    deps: Option<Extension<D10HttpDeps>>,
    c12: Option<Extension<C12CommandDeps>>,
    Json(req): Json<CreateDnsBindingRequest>,
) -> Result<Response, ApiError> {
    auth.require_can_mutate()
        .map_err(|e| map_api_error(e, &request_id))?;
    auth.require_scope("dns:write")
        .or_else(|_| auth.require_scope("dns"))
        .map_err(|e| map_api_error(e, &request_id))?;

    let deps = require_deps(deps, &request_id)?;
    let zone_id =
        parse_uuid_id(&req.zone_id, "zone_id").map_err(|e| map_api_error(e, &request_id))?;
    let instance_id = InstanceId(
        parse_uuid_id(&req.instance_id, "instance_id")
            .map_err(|e| map_api_error(e, &request_id))?,
    );
    let norm_fqdn =
        normalize_and_validate_fqdn(&req.fqdn).map_err(|e| map_api_error(e, &request_id))?;
    let valid_ttl = validate_ttl(req.ttl).map_err(|e| map_api_error(e, &request_id))?;

    let raw_body = serde_json::to_value(&req).map_err(|e| {
        ApiError::from_core(
            CoreError::new(ErrorCode::ValidationError, e.to_string()),
            request_id.clone(),
        )
    })?;
    let req_digest_str = canonical_request_digest(ACTION_CREATE_DNS_BINDING, None, &raw_body)
        .map_err(|e| map_api_error(e, &request_id))?;
    let req_digest =
        digest_str_to_bytes(&req_digest_str).map_err(|e| map_api_error(e, &request_id))?;

    let principal = auth.principal.clone();
    let source_ip = auth.source_ip;
    let req_id_clone = request_id.clone();

    execute_sync_with_fallback(
        &deps.clone(),
        c12.map(|Extension(d)| d),
        &auth,
        &request_id,
        idempotency_key,
        ACTION_CREATE_DNS_BINDING,
        req_digest,
        None,
        &["dns:write", "dns", "*"],
        StatusCode::CREATED,
        move || async move {
            // Load instance IPs first to validate single/dualstack requirements before inserting
            let instance = deps
                .repo
                .load_instance_for_binding(&principal, instance_id)
                .await?
                .ok_or_else(|| CoreError::new(ErrorCode::NotFound, "instance not found"))?;

            if !principal.role.is_super_admin() && instance.tenant_user_id != principal.user_id {
                return Err(CoreError::new(ErrorCode::NotFound, "instance not found"));
            }

            let _ = validate_instance_ips_for_mode(
                req.record_mode,
                instance.public_ipv4,
                &instance.ipv6_addresses,
                deps.dualstack_policy,
            )?;

            let fqdn_for_validator = norm_fqdn.clone();
            let mut binding = deps
                .repo
                .create_binding(
                    &principal,
                    CreateDnsBindingDbInput {
                        zone_id,
                        instance_id,
                        fqdn: norm_fqdn.clone(),
                        record_mode: req.record_mode,
                        ttl: valid_ttl,
                        dns_group: req.dns_group.unwrap_or_default(),
                        proxied: req.cloudflare_proxied,
                        naming_template: None,
                        sync_on_events: true,
                        withdraw_on_stop_or_delete: req.auto_withdraw_on_stop,
                    },
                    move |zone, grant, active_grant_cnt, active_zone_cnt| {
                        let policy = ZoneGrantPolicy {
                            zone_name: zone.zone_name.clone(),
                            zone_enabled: zone.enabled,
                            zone_allowed_suffixes: zone.allowed_suffixes.clone(),
                            zone_max_records: zone.max_records,
                            grant_status: grant.status,
                            grant_allowed_suffixes: grant.allowed_subdomain_suffixes.clone(),
                            grant_max_records: grant.max_records,
                            allowed_operations: grant.allowed_operations.clone(),
                        };
                        verify_zone_grant(
                            &policy,
                            &fqdn_for_validator,
                            DnsOperation::Create,
                            active_grant_cnt,
                            active_zone_cnt,
                        )
                    },
                )
                .await?;

            // Attempt immediate initial reconciliation if a provider adapter is available
            if let Some(adapter) = deps
                .resolve_adapter(&principal, binding.dns_provider_id)
                .await?
            {
                let outcome = deps
                    .orchestrator
                    .reconcile_binding(
                        adapter.as_ref(),
                        &ReconcileBindingRequest {
                            zone: binding.zone_name.clone(),
                            fqdn: binding.fqdn.clone(),
                            record_mode: binding.record_mode,
                            ttl: binding.ttl,
                            proxied: binding.proxied,
                            ipv4: instance.public_ipv4,
                            ipv6_addresses: instance.ipv6_addresses.clone(),
                            managed_records: Vec::new(),
                            expected_version: None,
                            dualstack_policy: deps.dualstack_policy,
                            rollback_on_partial_failure: deps.rollback_on_partial_failure,
                            conflict_resolution: ConflictResolutionMode::StrictReject,
                            preserve_shared_recordset: false,
                            retry_policy: DnsRetryPolicy::default(),
                        },
                    )
                    .await?;

                if outcome.binding_status == DnsBindingStatus::Conflict {
                    // Clean up the newly created binding if initial remote conflict is detected
                    let _ = deps.repo.soft_delete_binding(&principal, binding.id).await;
                    let reason = outcome
                        .last_error
                        .unwrap_or_else(|| "remote DNS record conflict detected".to_string());
                    return Err(CoreError::new(ErrorCode::ResourceConflict, reason)
                        .with_detail("fqdn", "DNS_CONFLICT_DETECTED"));
                }

                binding =
                    persist_reconcile_outcome(&deps.repo, &principal, &binding, &outcome).await?;
            }

            let dto = DnsBindingDto::from(&binding);
            record_dns_audit(
                &deps.repo,
                &principal,
                source_ip,
                &req_id_clone,
                ACTION_CREATE_DNS_BINDING,
                None,
                Some(json!({ "binding_id": dto.id, "fqdn": dto.fqdn, "status": dto.status })),
                AuditOutcome::Succeeded,
                None,
            )
            .await;
            Ok((StatusCode::CREATED.as_u16(), dto))
        },
    )
    .await
}

async fn get_dns_binding(
    auth: AuthContext,
    crate::common::ExtractedRequestId(request_id): crate::common::ExtractedRequestId,
    deps: Option<Extension<D10HttpDeps>>,
    Path(id_str): Path<String>,
) -> Result<Response, ApiError> {
    auth.require_scope("dns:read")
        .or_else(|_| auth.require_scope("dns"))
        .map_err(|e| map_api_error(e, &request_id))?;

    let deps = require_deps(deps, &request_id)?;
    let binding_id = DnsBindingId(
        parse_uuid_id(&id_str, "binding_id").map_err(|e| map_api_error(e, &request_id))?,
    );
    let rec = deps
        .repo
        .find_binding_detail_by_id(&auth.principal, binding_id)
        .await
        .map_err(|e| map_api_error(e, &request_id))?
        .ok_or_else(|| ApiError::not_found(request_id.clone(), "DNS binding not found"))?;
    let mut resp = Json(DnsBindingDto::from(&rec)).into_response();
    set_request_id_header(resp.headers_mut(), &request_id);
    Ok(resp)
}

async fn update_dns_binding(
    auth: AuthContext,
    crate::common::ExtractedRequestId(request_id): crate::common::ExtractedRequestId,
    OptionalIdempotencyKey(idempotency_key): OptionalIdempotencyKey,
    deps: Option<Extension<D10HttpDeps>>,
    c12: Option<Extension<C12CommandDeps>>,
    Path(id_str): Path<String>,
    Json(req): Json<UpdateDnsBindingRequest>,
) -> Result<Response, ApiError> {
    auth.require_can_mutate()
        .map_err(|e| map_api_error(e, &request_id))?;
    auth.require_scope("dns:write")
        .or_else(|_| auth.require_scope("dns"))
        .map_err(|e| map_api_error(e, &request_id))?;

    let deps = require_deps(deps, &request_id)?;
    let binding_id = DnsBindingId(
        parse_uuid_id(&id_str, "binding_id").map_err(|e| map_api_error(e, &request_id))?,
    );

    let norm_fqdn_opt = match req.fqdn.as_deref() {
        Some(raw) => {
            Some(normalize_and_validate_fqdn(raw).map_err(|e| map_api_error(e, &request_id))?)
        }
        None => None,
    };
    let valid_ttl_opt = match req.ttl {
        Some(ttl) => Some(validate_ttl(ttl).map_err(|e| map_api_error(e, &request_id))?),
        None => None,
    };

    let raw_body = serde_json::to_value(&req).map_err(|e| {
        ApiError::from_core(
            CoreError::new(ErrorCode::ValidationError, e.to_string()),
            request_id.clone(),
        )
    })?;
    let req_digest_str = canonical_request_digest(
        ACTION_UPDATE_DNS_BINDING,
        Some(&binding_id.0.to_string()),
        &raw_body,
    )
    .map_err(|e| map_api_error(e, &request_id))?;
    let req_digest =
        digest_str_to_bytes(&req_digest_str).map_err(|e| map_api_error(e, &request_id))?;

    let principal = auth.principal.clone();
    execute_sync_with_fallback(
        &deps.clone(),
        c12.map(|Extension(d)| d),
        &auth,
        &request_id,
        idempotency_key,
        ACTION_UPDATE_DNS_BINDING,
        req_digest,
        None,
        &["dns:write", "dns", "*"],
        StatusCode::OK,
        move || async move {
            let updated = deps
                .repo
                .update_binding(
                    &principal,
                    binding_id,
                    UpdateDnsBindingDbInput {
                        fqdn: norm_fqdn_opt,
                        record_mode: req.record_mode,
                        ttl: valid_ttl_opt,
                        dns_group: req.dns_group,
                        proxied: req.cloudflare_proxied,
                        withdraw_on_stop_or_delete: req.auto_withdraw_on_stop,
                        expected_version: req.version,
                    },
                    |zone, grant, fqdn| {
                        let policy = ZoneGrantPolicy {
                            zone_name: zone.zone_name.clone(),
                            zone_enabled: zone.enabled,
                            zone_allowed_suffixes: zone.allowed_suffixes.clone(),
                            zone_max_records: zone.max_records,
                            grant_status: grant.status,
                            grant_allowed_suffixes: grant.allowed_subdomain_suffixes.clone(),
                            grant_max_records: grant.max_records,
                            allowed_operations: grant.allowed_operations.clone(),
                        };
                        verify_zone_grant(&policy, fqdn, DnsOperation::Update, 0, 0)
                    },
                )
                .await?
                .ok_or_else(|| CoreError::new(ErrorCode::NotFound, "DNS binding not found"))?;
            Ok((StatusCode::OK.as_u16(), DnsBindingDto::from(&updated)))
        },
    )
    .await
}

async fn delete_dns_binding(
    auth: AuthContext,
    crate::common::ExtractedRequestId(request_id): crate::common::ExtractedRequestId,
    OptionalIdempotencyKey(idempotency_key): OptionalIdempotencyKey,
    deps: Option<Extension<D10HttpDeps>>,
    c12: Option<Extension<C12CommandDeps>>,
    Path(id_str): Path<String>,
) -> Result<Response, ApiError> {
    auth.require_can_mutate()
        .map_err(|e| map_api_error(e, &request_id))?;
    auth.require_scope("dns:write")
        .or_else(|_| auth.require_scope("dns"))
        .map_err(|e| map_api_error(e, &request_id))?;

    let deps = require_deps(deps, &request_id)?;
    let binding_id = DnsBindingId(
        parse_uuid_id(&id_str, "binding_id").map_err(|e| map_api_error(e, &request_id))?,
    );

    let req_digest_str = canonical_request_digest(
        ACTION_DELETE_DNS_BINDING,
        Some(&binding_id.0.to_string()),
        &json!({}),
    )
    .map_err(|e| map_api_error(e, &request_id))?;
    let req_digest =
        digest_str_to_bytes(&req_digest_str).map_err(|e| map_api_error(e, &request_id))?;

    let principal = auth.principal.clone();
    let source_ip = auth.source_ip;
    let req_id_clone = request_id.clone();

    execute_sync_with_fallback(
        &deps.clone(),
        c12.map(|Extension(d)| d),
        &auth,
        &request_id,
        idempotency_key,
        ACTION_DELETE_DNS_BINDING,
        req_digest,
        None,
        &["dns:write", "dns", "*"],
        StatusCode::ACCEPTED,
        move || async move {
            let ctx = deps
                .repo
                .load_binding_context(&principal, binding_id)
                .await?
                .ok_or_else(|| CoreError::new(ErrorCode::NotFound, "DNS binding not found"))?;

            let policy = ZoneGrantPolicy {
                zone_name: ctx.zone.zone_name.clone(),
                zone_enabled: ctx.zone.enabled,
                zone_allowed_suffixes: ctx.zone.allowed_suffixes.clone(),
                zone_max_records: ctx.zone.max_records,
                grant_status: ctx.grant.status,
                grant_allowed_suffixes: ctx.grant.allowed_subdomain_suffixes.clone(),
                grant_max_records: ctx.grant.max_records,
                allowed_operations: ctx.grant.allowed_operations.clone(),
            };
            verify_zone_grant(&policy, &ctx.binding.fqdn, DnsOperation::Delete, 0, 0)?;

            if let Some(adapter) = deps
                .resolve_adapter(&principal, ctx.binding.dns_provider_id)
                .await?
            {
                let managed = to_managed_expectations(&ctx.managed_records);
                let _ = deps
                    .orchestrator
                    .withdraw_binding(
                        adapter.as_ref(),
                        &WithdrawBindingRequest {
                            zone: ctx.zone.zone_name.clone(),
                            fqdn: ctx.binding.fqdn.clone(),
                            record_mode: ctx.binding.record_mode,
                            managed_records: managed,
                            preserve_shared_recordset: deps.preserve_shared_recordset,
                            expected_version: None,
                            retry_policy: DnsRetryPolicy::default(),
                        },
                    )
                    .await;
            }

            let deleted = deps
                .repo
                .soft_delete_binding(&principal, binding_id)
                .await?;
            if !deleted {
                return Err(CoreError::new(ErrorCode::NotFound, "DNS binding not found"));
            }

            record_dns_audit(
                &deps.repo,
                &principal,
                source_ip,
                &req_id_clone,
                ACTION_DELETE_DNS_BINDING,
                Some(json!({ "binding_id": binding_id.0, "fqdn": ctx.binding.fqdn })),
                Some(json!({ "withdrawn": true })),
                AuditOutcome::Succeeded,
                None,
            )
            .await;

            let accepted = AsyncAcceptedDto {
                job_id: None,
                batch_id: None,
                status: JobState::Succeeded,
                status_url: format!("/api/v1/dns/bindings/{}", binding_id.0),
                message: Some("managed DNS records withdrawn and binding deleted".to_string()),
            };
            Ok((StatusCode::ACCEPTED.as_u16(), accepted))
        },
    )
    .await
}

async fn get_dns_binding_diff(
    auth: AuthContext,
    crate::common::ExtractedRequestId(request_id): crate::common::ExtractedRequestId,
    deps: Option<Extension<D10HttpDeps>>,
    Path(id_str): Path<String>,
) -> Result<Response, ApiError> {
    auth.require_scope("dns:read")
        .or_else(|_| auth.require_scope("dns"))
        .map_err(|e| map_api_error(e, &request_id))?;

    let deps = require_deps(deps, &request_id)?;
    let binding_id = DnsBindingId(
        parse_uuid_id(&id_str, "binding_id").map_err(|e| map_api_error(e, &request_id))?,
    );
    let ctx = deps
        .repo
        .load_binding_context(&auth.principal, binding_id)
        .await
        .map_err(|e| map_api_error(e, &request_id))?
        .ok_or_else(|| ApiError::not_found(request_id.clone(), "DNS binding not found"))?;

    let managed = to_managed_expectations(&ctx.managed_records);
    let diff = if let Some(adapter) = deps
        .resolve_adapter(&auth.principal, ctx.binding.dns_provider_id)
        .await
        .map_err(|e| map_api_error(e, &request_id))?
    {
        let report = deps
            .orchestrator
            .inspect_diff(
                adapter.as_ref(),
                &InspectDiffRequest {
                    zone: ctx.zone.zone_name.clone(),
                    fqdn: ctx.binding.fqdn.clone(),
                    record_mode: ctx.binding.record_mode,
                    ipv4: ctx.instance.public_ipv4,
                    ipv6_addresses: ctx.instance.ipv6_addresses.clone(),
                    managed_records: managed,
                },
            )
            .await
            .map_err(|e| map_api_error(e, &request_id))?;

        DnsDiffResponseDto {
            binding_id: ctx.binding.id.0.to_string(),
            fqdn: report.fqdn,
            has_conflict: report.has_conflict,
            conflict_reason: report.conflict_reason,
            records: report
                .records
                .into_iter()
                .map(|r| DnsDiffRecordDto {
                    record_type: r.record_type,
                    expected_values: r.expected_values,
                    remote_values: r.remote_values,
                    in_sync: r.in_sync,
                    api_readback_ok: r.api_readback_ok,
                    dns_propagated: r.dns_propagated,
                })
                .collect(),
        }
    } else {
        build_stored_diff(&ctx)
    };

    let mut resp = Json(diff).into_response();
    set_request_id_header(resp.headers_mut(), &request_id);
    Ok(resp)
}

async fn sync_dns_binding(
    auth: AuthContext,
    crate::common::ExtractedRequestId(request_id): crate::common::ExtractedRequestId,
    OptionalIdempotencyKey(idempotency_key): OptionalIdempotencyKey,
    deps: Option<Extension<D10HttpDeps>>,
    c12: Option<Extension<C12CommandDeps>>,
    Path(id_str): Path<String>,
) -> Result<Response, ApiError> {
    auth.require_can_mutate()
        .map_err(|e| map_api_error(e, &request_id))?;
    auth.require_scope("dns:write")
        .or_else(|_| auth.require_scope("dns"))
        .map_err(|e| map_api_error(e, &request_id))?;

    let deps = require_deps(deps, &request_id)?;
    let binding_id = DnsBindingId(
        parse_uuid_id(&id_str, "binding_id").map_err(|e| map_api_error(e, &request_id))?,
    );

    let req_digest_str = canonical_request_digest(
        ACTION_SYNC_DNS_BINDING,
        Some(&binding_id.0.to_string()),
        &json!({}),
    )
    .map_err(|e| map_api_error(e, &request_id))?;
    let req_digest =
        digest_str_to_bytes(&req_digest_str).map_err(|e| map_api_error(e, &request_id))?;

    let principal = auth.principal.clone();
    execute_sync_with_fallback(
        &deps.clone(),
        c12.map(|Extension(d)| d),
        &auth,
        &request_id,
        idempotency_key,
        ACTION_SYNC_DNS_BINDING,
        req_digest,
        None,
        &["dns:write", "dns", "*"],
        StatusCode::ACCEPTED,
        move || async move {
            let ctx = deps
                .repo
                .load_binding_context(&principal, binding_id)
                .await?
                .ok_or_else(|| CoreError::new(ErrorCode::NotFound, "DNS binding not found"))?;

            let policy = ZoneGrantPolicy {
                zone_name: ctx.zone.zone_name.clone(),
                zone_enabled: ctx.zone.enabled,
                zone_allowed_suffixes: ctx.zone.allowed_suffixes.clone(),
                zone_max_records: ctx.zone.max_records,
                grant_status: ctx.grant.status,
                grant_allowed_suffixes: ctx.grant.allowed_subdomain_suffixes.clone(),
                grant_max_records: ctx.grant.max_records,
                allowed_operations: ctx.grant.allowed_operations.clone(),
            };
            verify_zone_grant(&policy, &ctx.binding.fqdn, DnsOperation::Update, 0, 0)?;

            let adapter = deps
                .resolve_adapter(&principal, ctx.binding.dns_provider_id)
                .await?
                .ok_or_else(|| {
                    CoreError::new(
                        ErrorCode::NotFound,
                        "no runtime DNS adapter registered for binding provider",
                    )
                })?;

            let outcome = deps
                .orchestrator
                .reconcile_binding(
                    adapter.as_ref(),
                    &ReconcileBindingRequest {
                        zone: ctx.zone.zone_name.clone(),
                        fqdn: ctx.binding.fqdn.clone(),
                        record_mode: ctx.binding.record_mode,
                        ttl: ctx.binding.ttl,
                        proxied: ctx.binding.proxied,
                        ipv4: ctx.instance.public_ipv4,
                        ipv6_addresses: ctx.instance.ipv6_addresses.clone(),
                        managed_records: to_managed_expectations(&ctx.managed_records),
                        expected_version: None,
                        dualstack_policy: deps.dualstack_policy,
                        rollback_on_partial_failure: deps.rollback_on_partial_failure,
                        conflict_resolution: ConflictResolutionMode::StrictReject,
                        preserve_shared_recordset: deps.preserve_shared_recordset,
                        retry_policy: DnsRetryPolicy::default(),
                    },
                )
                .await?;

            let updated =
                persist_reconcile_outcome(&deps.repo, &principal, &ctx.binding, &outcome).await?;
            if updated.status == DnsBindingStatus::Conflict {
                return Err(CoreError::new(
                    ErrorCode::ResourceConflict,
                    updated
                        .last_error
                        .unwrap_or_else(|| "DNS conflict detected during sync".to_string()),
                )
                .with_detail("fqdn", "DNS_CONFLICT_DETECTED"));
            }

            let job_status = match updated.status {
                DnsBindingStatus::Synced | DnsBindingStatus::Active => JobState::Succeeded,
                _ => JobState::Failed,
            };
            Ok((
                StatusCode::ACCEPTED.as_u16(),
                AsyncAcceptedDto {
                    job_id: None,
                    batch_id: None,
                    status: job_status,
                    status_url: format!("/api/v1/dns/bindings/{}", binding_id.0),
                    message: updated.last_error,
                },
            ))
        },
    )
    .await
}

async fn resolve_dns_conflict(
    auth: AuthContext,
    crate::common::ExtractedRequestId(request_id): crate::common::ExtractedRequestId,
    OptionalIdempotencyKey(idempotency_key): OptionalIdempotencyKey,
    deps: Option<Extension<D10HttpDeps>>,
    c12: Option<Extension<C12CommandDeps>>,
    Path(id_str): Path<String>,
    Json(req): Json<ResolveDnsConflictRequest>,
) -> Result<Response, ApiError> {
    auth.require_can_mutate()
        .map_err(|e| map_api_error(e, &request_id))?;
    auth.require_scope("dns:write")
        .or_else(|_| auth.require_scope("dns"))
        .map_err(|e| map_api_error(e, &request_id))?;

    let trimmed_note = req.note.trim();
    if trimmed_note.is_empty() || trimmed_note.len() > 500 {
        return Err(ApiError::validation(
            request_id,
            "resolution note must be 1..=500 characters",
            vec![cp_core::ErrorDetail {
                field: "note".to_string(),
                reason: "must be 1..=500 characters".to_string(),
                code: Some("INVALID_NOTE".to_string()),
            }],
        ));
    }

    let deps = require_deps(deps, &request_id)?;
    let binding_id = DnsBindingId(
        parse_uuid_id(&id_str, "binding_id").map_err(|e| map_api_error(e, &request_id))?,
    );

    let raw_body = serde_json::to_value(&req).map_err(|e| {
        ApiError::from_core(
            CoreError::new(ErrorCode::ValidationError, e.to_string()),
            request_id.clone(),
        )
    })?;
    let req_digest_str = canonical_request_digest(
        ACTION_RESOLVE_DNS_CONFLICT,
        Some(&binding_id.0.to_string()),
        &raw_body,
    )
    .map_err(|e| map_api_error(e, &request_id))?;
    let req_digest =
        digest_str_to_bytes(&req_digest_str).map_err(|e| map_api_error(e, &request_id))?;

    let principal = auth.principal.clone();
    let note_owned = trimmed_note.to_string();
    execute_sync_with_fallback(
        &deps.clone(),
        c12.map(|Extension(d)| d),
        &auth,
        &request_id,
        idempotency_key,
        ACTION_RESOLVE_DNS_CONFLICT,
        req_digest,
        None,
        &["dns:write", "dns", "*"],
        StatusCode::ACCEPTED,
        move || async move {
            let ctx = deps
                .repo
                .load_binding_context(&principal, binding_id)
                .await?
                .ok_or_else(|| CoreError::new(ErrorCode::NotFound, "DNS binding not found"))?;

            let policy = ZoneGrantPolicy {
                zone_name: ctx.zone.zone_name.clone(),
                zone_enabled: ctx.zone.enabled,
                zone_allowed_suffixes: ctx.zone.allowed_suffixes.clone(),
                zone_max_records: ctx.zone.max_records,
                grant_status: ctx.grant.status,
                grant_allowed_suffixes: ctx.grant.allowed_subdomain_suffixes.clone(),
                grant_max_records: ctx.grant.max_records,
                allowed_operations: ctx.grant.allowed_operations.clone(),
            };
            verify_zone_grant(&policy, &ctx.binding.fqdn, DnsOperation::Update, 0, 0)?;

            let final_status = match req.resolution {
                ConflictResolutionChoice::MarkFailed => {
                    deps.repo
                        .update_binding_sync_state(
                            &principal,
                            binding_id,
                            DnsBindingSyncStateUpdate {
                                status: DnsBindingStatus::Error,
                                last_a_status: ctx.binding.last_a_status.clone(),
                                last_aaaa_status: ctx.binding.last_aaaa_status.clone(),
                                last_api_readback_at: None,
                                last_dns_propagated_at: None,
                                conflict_diff: None,
                                last_error: Some(format!("conflict marked failed: {note_owned}")),
                            },
                        )
                        .await?;
                    JobState::Succeeded
                }
                ConflictResolutionChoice::ReconcileFromCloud => {
                    let adapter = deps
                        .resolve_adapter(&principal, ctx.binding.dns_provider_id)
                        .await?
                        .ok_or_else(|| {
                            CoreError::new(
                                ErrorCode::NotFound,
                                "no runtime DNS adapter registered for binding provider",
                            )
                        })?;
                    let outcome = deps
                        .orchestrator
                        .reconcile_binding(
                            adapter.as_ref(),
                            &ReconcileBindingRequest {
                                zone: ctx.zone.zone_name.clone(),
                                fqdn: ctx.binding.fqdn.clone(),
                                record_mode: ctx.binding.record_mode,
                                ttl: ctx.binding.ttl,
                                proxied: ctx.binding.proxied,
                                ipv4: ctx.instance.public_ipv4,
                                ipv6_addresses: ctx.instance.ipv6_addresses.clone(),
                                managed_records: to_managed_expectations(&ctx.managed_records),
                                expected_version: None,
                                dualstack_policy: deps.dualstack_policy,
                                rollback_on_partial_failure: deps.rollback_on_partial_failure,
                                conflict_resolution: ConflictResolutionMode::AdoptExisting,
                                preserve_shared_recordset: deps.preserve_shared_recordset,
                                retry_policy: DnsRetryPolicy::default(),
                            },
                        )
                        .await?;
                    persist_reconcile_outcome(&deps.repo, &principal, &ctx.binding, &outcome)
                        .await?;
                    JobState::Succeeded
                }
                ConflictResolutionChoice::MarkSucceeded => {
                    let adapter = deps
                        .resolve_adapter(&principal, ctx.binding.dns_provider_id)
                        .await?
                        .ok_or_else(|| {
                            CoreError::new(
                                ErrorCode::NotFound,
                                "no runtime DNS adapter registered for binding provider",
                            )
                        })?;
                    let outcome = deps
                        .orchestrator
                        .reconcile_binding(
                            adapter.as_ref(),
                            &ReconcileBindingRequest {
                                zone: ctx.zone.zone_name.clone(),
                                fqdn: ctx.binding.fqdn.clone(),
                                record_mode: ctx.binding.record_mode,
                                ttl: ctx.binding.ttl,
                                proxied: ctx.binding.proxied,
                                ipv4: ctx.instance.public_ipv4,
                                ipv6_addresses: ctx.instance.ipv6_addresses.clone(),
                                managed_records: to_managed_expectations(&ctx.managed_records),
                                expected_version: None,
                                dualstack_policy: deps.dualstack_policy,
                                rollback_on_partial_failure: deps.rollback_on_partial_failure,
                                conflict_resolution: ConflictResolutionMode::OverwriteRemote,
                                preserve_shared_recordset: false,
                                retry_policy: DnsRetryPolicy::default(),
                            },
                        )
                        .await?;
                    persist_reconcile_outcome(&deps.repo, &principal, &ctx.binding, &outcome)
                        .await?;
                    JobState::Succeeded
                }
            };

            Ok((
                StatusCode::ACCEPTED.as_u16(),
                AsyncAcceptedDto {
                    job_id: None,
                    batch_id: None,
                    status: final_status,
                    status_url: format!("/api/v1/dns/bindings/{}", binding_id.0),
                    message: Some(format!("DNS conflict resolved: {note_owned}")),
                },
            ))
        },
    )
    .await
}

// =============================================================================
// Internal Route Helpers
// =============================================================================

#[allow(clippy::too_many_arguments)]
async fn execute_sync_with_fallback<T, F, Fut>(
    deps: &D10HttpDeps,
    c12: Option<C12CommandDeps>,
    auth: &AuthContext,
    request_id: &RequestId,
    idempotency_key: Option<cp_core::IdempotencyKey>,
    action: &str,
    request_digest: Vec<u8>,
    beneficiary_user_id: Option<UserId>,
    accepted_api_scopes: &[&'static str],
    default_status: StatusCode,
    op: F,
) -> Result<Response, ApiError>
where
    T: Serialize + Send,
    F: FnOnce() -> Fut + Send,
    Fut: std::future::Future<Output = CoreResult<(u16, T)>> + Send,
{
    if let Some(c12_deps) = c12 {
        let spec = SyncCommandSpec {
            principal: auth.principal.clone(),
            request_id: request_id.clone(),
            idempotency_key,
            action: action.to_string(),
            request_digest,
            cloud_account_id: None,
            beneficiary_user_id,
            region: None,
            source_ip: auth.source_ip,
            bypass_maintenance_gate: false,
            allow_readonly_self_service: false,
            accepted_api_scopes: accepted_api_scopes.to_vec(),
            audit_action: None,
        };
        let outcome = c12_deps
            .bus
            .execute_sync_command(spec, op)
            .await
            .map_err(|e| map_api_error(e, request_id))?;
        return Ok(sync_outcome_to_response(outcome, request_id));
    }

    if let Some(ref idem_key) = idempotency_key {
        match deps
            .repo
            .check_or_start_idempotency(&auth.principal, action, &idem_key.0, &request_digest)
            .await
            .map_err(|e| map_api_error(e, request_id))?
        {
            DnsIdempotencyOutcome::Replay {
                http_status,
                response_body,
            } => {
                let status = StatusCode::from_u16(u16::try_from(http_status).unwrap_or(200))
                    .unwrap_or(default_status);
                let mut resp = (status, Json(response_body)).into_response();
                resp.headers_mut().insert(
                    X_IDEMPOTENCY_REPLAYED_HEADER.clone(),
                    HeaderValue::from_static("true"),
                );
                set_request_id_header(resp.headers_mut(), request_id);
                return Ok(resp);
            }
            DnsIdempotencyOutcome::InProgress => {
                return Err(ApiError::conflict(
                    request_id.clone(),
                    "RESOURCE_CONFLICT",
                    "An identical DNS request is currently in progress",
                ));
            }
            DnsIdempotencyOutcome::ProceedNew => {}
        }
    }

    match op().await {
        Ok((status_u16, value)) => {
            let status = StatusCode::from_u16(status_u16).unwrap_or(default_status);
            let body_val = serde_json::to_value(&value).map_err(|e| {
                map_api_error(
                    CoreError::new(ErrorCode::InternalError, e.to_string()),
                    request_id,
                )
            })?;
            if let Some(ref idem_key) = idempotency_key {
                deps.repo
                    .complete_idempotency(
                        &auth.principal,
                        action,
                        &idem_key.0,
                        i32::from(status.as_u16()),
                        &body_val,
                    )
                    .await
                    .map_err(|e| map_api_error(e, request_id))?;
            }
            let mut resp = (status, Json(body_val)).into_response();
            set_request_id_header(resp.headers_mut(), request_id);
            Ok(resp)
        }
        Err(err) => {
            if let Some(ref idem_key) = idempotency_key {
                let _ = deps
                    .repo
                    .abort_in_progress_idempotency(&auth.principal, action, &idem_key.0)
                    .await;
            }
            Err(map_api_error(err, request_id))
        }
    }
}

async fn persist_reconcile_outcome(
    repo: &D10Repo,
    principal: &AuthPrincipal,
    binding: &DnsBindingRecord,
    outcome: &cp_providers::dns::core::ReconcileBindingOutcome,
) -> CoreResult<DnsBindingRecord> {
    let now = Utc::now();
    if let Some(ref ao) = outcome.a_outcome {
        let exp = ao
            .expected_values
            .first()
            .and_then(|s| s.parse::<IpAddr>().ok());
        let known = if ao.status == DnsSyncState::Synced {
            ao.remote_values
                .first()
                .and_then(|s| s.parse::<IpAddr>().ok())
                .or(exp)
        } else {
            None
        };
        repo.upsert_managed_record(
            principal,
            UpsertManagedRecordInput {
                dns_binding_id: binding.id,
                tenant_user_id: binding.tenant_user_id,
                record_type: DnsRecordType::A,
                fqdn: binding.fqdn.clone(),
                provider_record_id: ao.provider_record_id.clone(),
                member_key: "primary".to_string(),
                expected_value: exp,
                last_known_value: known,
                is_managed: true,
                sync_state: ao.status,
                last_readback_at: if ao.api_readback_ok { Some(now) } else { None },
            },
        )
        .await?;
    }
    if let Some(ref a6) = outcome.aaaa_outcome {
        let exp = a6
            .expected_values
            .first()
            .and_then(|s| s.parse::<IpAddr>().ok());
        let known = if a6.status == DnsSyncState::Synced {
            a6.remote_values
                .first()
                .and_then(|s| s.parse::<IpAddr>().ok())
                .or(exp)
        } else {
            None
        };
        repo.upsert_managed_record(
            principal,
            UpsertManagedRecordInput {
                dns_binding_id: binding.id,
                tenant_user_id: binding.tenant_user_id,
                record_type: DnsRecordType::AAAA,
                fqdn: binding.fqdn.clone(),
                provider_record_id: a6.provider_record_id.clone(),
                member_key: "primary".to_string(),
                expected_value: exp,
                last_known_value: known,
                is_managed: true,
                sync_state: a6.status,
                last_readback_at: if a6.api_readback_ok { Some(now) } else { None },
            },
        )
        .await?;
    }

    let a_db = outcome
        .a_outcome
        .as_ref()
        .map(|o| sync_state_to_binding_col(o.status));
    let aaaa_db = outcome
        .aaaa_outcome
        .as_ref()
        .map(|o| sync_state_to_binding_col(o.status));
    let readback_at = if outcome
        .a_outcome
        .as_ref()
        .is_some_and(|o| o.api_readback_ok)
        || outcome
            .aaaa_outcome
            .as_ref()
            .is_some_and(|o| o.api_readback_ok)
    {
        Some(now)
    } else {
        None
    };
    let propagated_at = if outcome.propagation_status == DnsPropagationStatus::Verified {
        Some(now)
    } else {
        None
    };

    repo.update_binding_sync_state(
        principal,
        binding.id,
        DnsBindingSyncStateUpdate {
            status: outcome.binding_status,
            last_a_status: a_db.map(ToString::to_string),
            last_aaaa_status: aaaa_db.map(ToString::to_string),
            last_api_readback_at: readback_at,
            last_dns_propagated_at: propagated_at,
            conflict_diff: outcome.conflict_diff.clone(),
            last_error: outcome.last_error.clone(),
        },
    )
    .await?
    .ok_or_else(|| CoreError::new(ErrorCode::NotFound, "DNS binding not found"))
}

const fn sync_state_to_binding_col(state: DnsSyncState) -> &'static str {
    match state {
        DnsSyncState::Synced => "synced",
        DnsSyncState::Pending => "pending",
        DnsSyncState::Withdrawn => "withdrawn",
        DnsSyncState::Failed | DnsSyncState::ConflictExternal => "failed",
    }
}

fn to_managed_expectations(rows: &[DnsManagedRecordRow]) -> Vec<ManagedRecordExpectation> {
    rows.iter()
        .map(|r| ManagedRecordExpectation {
            record_type: r.record_type,
            provider_record_id: r.provider_record_id.clone(),
            expected_value: r.expected_value,
            last_known_value: r.last_known_value,
            is_managed: r.is_managed,
        })
        .collect()
}

fn build_stored_diff(ctx: &DnsBindingContextSnapshot) -> DnsDiffResponseDto {
    let mut records = Vec::new();
    if matches!(
        ctx.binding.record_mode,
        DnsRecordMode::AOnly | DnsRecordMode::Dualstack
    ) {
        let expected: Vec<String> = ctx
            .instance
            .public_ipv4
            .filter(IpAddr::is_ipv4)
            .map(|ip| vec![ip.to_string()])
            .unwrap_or_default();
        let remote: Vec<String> = ctx
            .managed_records
            .iter()
            .filter(|r| r.record_type == DnsRecordType::A)
            .filter_map(|r| r.last_known_value.map(|ip| ip.to_string()))
            .collect();
        let in_sync = !expected.is_empty() && expected.iter().all(|v| remote.contains(v));
        records.push(DnsDiffRecordDto {
            record_type: "A".to_string(),
            expected_values: expected,
            remote_values: remote,
            in_sync,
            api_readback_ok: ctx.binding.last_api_readback_at.is_some(),
            dns_propagated: ctx.binding.last_dns_propagated_at.is_some(),
        });
    }
    if matches!(
        ctx.binding.record_mode,
        DnsRecordMode::AaaaOnly | DnsRecordMode::Dualstack
    ) {
        let expected: Vec<String> = ctx
            .instance
            .ipv6_addresses
            .iter()
            .find(|ip| ip.is_ipv6())
            .map(|ip| vec![ip.to_string()])
            .unwrap_or_default();
        let remote: Vec<String> = ctx
            .managed_records
            .iter()
            .filter(|r| r.record_type == DnsRecordType::AAAA)
            .filter_map(|r| r.last_known_value.map(|ip| ip.to_string()))
            .collect();
        let in_sync = !expected.is_empty() && expected.iter().all(|v| remote.contains(v));
        records.push(DnsDiffRecordDto {
            record_type: "AAAA".to_string(),
            expected_values: expected,
            remote_values: remote,
            in_sync,
            api_readback_ok: ctx.binding.last_api_readback_at.is_some(),
            dns_propagated: ctx.binding.last_dns_propagated_at.is_some(),
        });
    }

    DnsDiffResponseDto {
        binding_id: ctx.binding.id.0.to_string(),
        fqdn: ctx.binding.fqdn.clone(),
        has_conflict: ctx.binding.status == DnsBindingStatus::Conflict,
        conflict_reason: ctx.binding.last_error.clone(),
        records,
    }
}

async fn validate_provider_endpoint(
    kind: DnsProviderKind,
    endpoint_url: Option<&str>,
    egress_validator: &dyn EgressValidator,
) -> CoreResult<()> {
    if kind == DnsProviderKind::CustomWebhook {
        let url = endpoint_url
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                CoreError::new(
                    ErrorCode::ValidationError,
                    "custom_webhook DNS provider requires endpoint_url",
                )
                .with_detail("endpoint_url", "required for custom_webhook")
            })?;
        egress_validator
            .validate_url(url, EgressPurpose::DnsWebhook)
            .await?;
    } else if let Some(url) = endpoint_url.map(str::trim).filter(|s| !s.is_empty()) {
        egress_validator
            .validate_url(url, EgressPurpose::PublicProviderApi)
            .await?;
    }
    Ok(())
}

fn mask_credentials_map(creds: &BTreeMap<String, String>) -> BTreeMap<String, String> {
    creds
        .iter()
        .map(|(k, v)| (k.clone(), mask_secret_value(v)))
        .collect()
}

fn mask_secret_value(raw: &str) -> String {
    let len = raw.chars().count();
    if len <= 8 {
        "[REDACTED]".to_string()
    } else {
        let prefix: String = raw.chars().take(2).collect();
        let suffix: String = raw.chars().skip(len - 2).collect();
        format!("{prefix}****{suffix}")
    }
}

#[allow(clippy::too_many_arguments)]
async fn record_dns_audit(
    repo: &D10Repo,
    principal: &AuthPrincipal,
    source_ip: Option<std::net::IpAddr>,
    request_id: &RequestId,
    action: &str,
    before_state: Option<Value>,
    after_state: Option<Value>,
    outcome: AuditOutcome,
    error_code: Option<String>,
) {
    let entry_point = match principal.identity_type {
        AuthIdentityType::ApiToken => AuditEntryPoint::ApiToken,
        AuthIdentityType::Cli => AuditEntryPoint::Cli,
        AuthIdentityType::Scheduler => AuditEntryPoint::Scheduler,
        AuthIdentityType::System => AuditEntryPoint::Worker,
        AuthIdentityType::Session => AuditEntryPoint::Ui,
    };
    let _ = repo
        .append_audit_entry(
            principal,
            &AuditLogEntry {
                occurred_at: Utc::now(),
                actor_user_id: Some(principal.user_id),
                beneficiary_user_id: Some(principal.user_id),
                auth_identity_type: principal.identity_type,
                source_ip,
                entry_point,
                cloud_account_id: None,
                region: None,
                instance_id: None,
                resource_generation: None,
                action: action.to_string(),
                policy_id: None,
                threshold_evidence: None,
                before_state,
                after_state,
                request_id: Some(request_id.0.clone()),
                aws_request_id: None,
                job_id: None,
                attempt_count: 1,
                duration_ms: None,
                outcome,
                error_code,
            },
        )
        .await;
}

fn parse_json_body<T: serde::de::DeserializeOwned>(
    raw: &Value,
    request_id: &RequestId,
) -> Result<T, ApiError> {
    serde_json::from_value(raw.clone()).map_err(|e| {
        ApiError::validation(
            request_id.clone(),
            format!("invalid request payload: {e}"),
            vec![cp_core::ErrorDetail {
                field: "body".to_string(),
                reason: e.to_string(),
                code: Some("INVALID_PAYLOAD".to_string()),
            }],
        )
    })
}

fn require_deps(
    deps: Option<Extension<D10HttpDeps>>,
    request_id: &RequestId,
) -> Result<D10HttpDeps, ApiError> {
    deps.map(|Extension(d)| d).ok_or_else(|| {
        ApiError::service_unavailable(request_id.clone(), "DNS service is not configured")
    })
}

fn parse_provider_id(raw: &str) -> CoreResult<DnsProviderId> {
    parse_uuid_id(raw, "provider_id").map(DnsProviderId)
}

fn parse_uuid_id(raw: &str, field: &str) -> CoreResult<Uuid> {
    Uuid::parse_str(raw.trim()).map_err(|_| {
        CoreError::new(
            ErrorCode::ValidationError,
            format!("invalid UUID for {field}"),
        )
        .with_detail(field, "invalid UUID")
    })
}

fn map_api_error(err: CoreError, request_id: &RequestId) -> ApiError {
    if err
        .details
        .iter()
        .any(|d| d.reason == "DNS_ZONE_UNAUTHORIZED")
    {
        return ApiError::new(err, request_id.clone()).with_code("DNS_ZONE_UNAUTHORIZED");
    }
    if err
        .details
        .iter()
        .any(|d| d.reason == "DNS_CONFLICT_DETECTED")
    {
        return ApiError::new(err, request_id.clone()).with_code("DNS_CONFLICT_DETECTED");
    }
    if err.details.iter().any(|d| d.reason == "VERSION_CONFLICT") {
        return ApiError::new(err, request_id.clone()).with_code("VERSION_CONFLICT");
    }
    if err
        .details
        .iter()
        .any(|d| d.reason == "QUOTA_EXCEEDED_DDNS")
    {
        return ApiError::new(err, request_id.clone()).with_code("QUOTA_EXCEEDED_DDNS");
    }
    if err.code == ErrorCode::EgressBlocked {
        return ApiError::new(err, request_id.clone())
            .with_status(StatusCode::UNPROCESSABLE_ENTITY)
            .with_code("EGRESS_TARGET_BLOCKED");
    }
    ApiError::new(err, request_id.clone())
}
