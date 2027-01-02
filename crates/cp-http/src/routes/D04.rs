//! Task D04: Compute Access & Security HTTP routes (`VM-01`, `VM-04`, `ID-02`):
//! - `/api/v1/ssh-keys*` (list, generate/import, get, patch, delete, one-time private download, bind)
//! - `/api/v1/instances/{id}/access*` (get non-plaintext SSH/RDP metadata, post reveal-rdp with reauth + confirmation)
//!
//! Note: `/api/v1/firewall-templates*` and `/api/v1/instances/{id}/firewall` are owned by `D05`
//! (`compute/network`) and intentionally excluded from `D04::router()` to prevent route collisions.

use crate::common::{
    axum::{
        extract::{rejection::JsonRejection, Extension, Path, Query},
        http::{
            header::{CACHE_CONTROL, CONTENT_TYPE},
            HeaderValue, StatusCode,
        },
        response::{IntoResponse, Response},
        routing::{get, post},
        Json, Router,
    },
    canonical_request_digest, compute_target_scope_digest, digest_str_to_bytes,
    extract_presented_credential, set_request_id_header, ApiError, AppState, AuthContext,
    ConfirmationToken, ExtractedIdempotencyKey, ExtractedRequestId, OptionalIdempotencyKey,
    PaginatedResponse, PaginationParams, RawPaginationQuery,
};
use crate::routes::c04::C04Service;
use crate::routes::c06::C06HttpService;
use crate::routes::c12::{sync_outcome_to_response, C12CommandDeps};
use chrono::{DateTime, Utc};
use cp_core::{
    AccountId, AuditEntryPoint, AuditLogEntry, AuditOutcome, AuditRepo, AuthIdentityType, Clock,
    CoreError, ErrorCode, InstanceId, InstancePlatform, LightsailClient, RequestId,
    ResourceGenerationRef, ResourceKind, SecretCipher, SshKeyId,
};
use cp_db::repos::c07::C07Repo;
use cp_db::repos::d04::{D04Repo, SshKeyListFilter, SshKeyRecord};
use cp_domain::access::decode_sha256_digest_bytes;
use cp_domain::authz::forbid_credential_leak_to_member;
use cp_domain::compute::access::{
    build_linux_ssh_command, decrypt_one_time_private_key, encrypt_one_time_private_key,
    fetch_windows_rdp_plaintext_ephemeral, generate_cloud_key_name, infer_linux_ssh_username,
    parse_and_validate_ssh_public_key, resolve_windows_rdp_access_metadata,
    sync_create_key_pair_on_lightsail, sync_delete_key_pair_on_lightsail, validate_ssh_key_name,
};
use cp_jobs::commands::{PgCommandBus, SyncCommandSpec};
use cp_jobs::jobs::hash_confirmation_token;
use cp_providers::aws::credentials::SystemClock;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::sync::Arc;
use uuid::Uuid;

/// Shared D04 HTTP dependencies (wireable directly via [`router_with_deps`] or resolved
/// automatically from C12/C04/C06 extensions in the assembled `/api/v1` router).
#[derive(Clone)]
pub struct D04HttpDeps {
    pub repo: D04Repo,
    pub command_bus: Arc<PgCommandBus>,
    pub cipher: Arc<dyn SecretCipher>,
    pub lightsail: Option<Arc<dyn LightsailClient>>,
    pub clock: Arc<dyn Clock>,
}

impl std::fmt::Debug for D04HttpDeps {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("D04HttpDeps")
            .field("has_lightsail", &self.lightsail.is_some())
            .finish()
    }
}

impl D04HttpDeps {
    #[must_use]
    pub fn new(
        repo: D04Repo,
        command_bus: Arc<PgCommandBus>,
        cipher: Arc<dyn SecretCipher>,
    ) -> Self {
        Self {
            repo,
            command_bus,
            cipher,
            lightsail: None,
            clock: Arc::new(SystemClock),
        }
    }

    #[must_use]
    pub fn with_lightsail(mut self, lightsail: Arc<dyn LightsailClient>) -> Self {
        self.lightsail = Some(lightsail);
        self
    }

    #[must_use]
    pub fn with_clock(mut self, clock: Arc<dyn Clock>) -> Self {
        self.clock = clock;
        self
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SshKeyItemDto {
    pub id: String,
    pub owner_user_id: String,
    pub region: String,
    pub name: String,
    pub fingerprint: String,
    pub is_default: bool,
    pub private_download_available: bool,
    pub referenced_instance_count: i64,
    pub created_at: DateTime<Utc>,
}

impl From<SshKeyRecord> for SshKeyItemDto {
    fn from(r: SshKeyRecord) -> Self {
        Self {
            id: r.id.0.to_string(),
            owner_user_id: r.tenant_user_id.0.to_string(),
            region: r.region,
            name: r.key_name,
            fingerprint: r.fingerprint,
            is_default: r.is_default,
            private_download_available: r.private_download_available,
            referenced_instance_count: r.referenced_instance_count,
            created_at: r.created_at,
        }
    }
}

#[derive(Clone, Debug, Deserialize)]
pub struct ListSshKeysQuery {
    #[serde(flatten)]
    pub pagination: RawPaginationQuery,
    pub region: Option<String>,
}

#[derive(Clone, Debug, Deserialize)]
pub struct CreateSshKeyRequestDto {
    pub region: String,
    pub name: String,
    pub mode: String,
    #[serde(default)]
    pub public_key: Option<String>,
    #[serde(default)]
    pub is_default: bool,
    #[serde(default)]
    pub account_id: Option<String>,
}

#[derive(Clone, Debug, Deserialize)]
pub struct UpdateSshKeyRequestDto {
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub is_default: Option<bool>,
}

#[derive(Clone, Debug, Deserialize)]
pub struct DeleteSshKeyQuery {
    #[serde(default)]
    pub force: bool,
}

#[derive(Clone, Debug, Deserialize)]
pub struct BindSshKeyRequestDto {
    pub instance_id: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct InstanceAccessDetailsDto {
    pub instance_id: String,
    pub platform: InstancePlatform,
    pub username: String,
    pub ssh_command: Option<String>,
    pub rdp_host: Option<String>,
    pub rdp_port: Option<i32>,
    pub password_status: Option<String>,
    pub encrypted_password_data: Option<String>,
    pub decrypt_instructions: Option<String>,
}

#[derive(Clone, Debug, Default, Deserialize)]
pub struct RevealRdpPasswordRequestDto {
    #[serde(default)]
    pub expected_generation: Option<i64>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RevealRdpPasswordResponseDto {
    pub instance_id: String,
    pub instance_generation: i64,
    pub username: String,
    pub rdp_host: Option<String>,
    pub rdp_port: Option<i32>,
    pub plaintext_password: String,
    pub retrieved_at: DateTime<Utc>,
}

/// Mount all D04 routes under `/api/v1` (SSH keys & instance SSH/RDP access only; firewall routes owned by D05).
pub fn router() -> Router<AppState> {
    Router::new()
        .route("/ssh-keys", get(list_ssh_keys).post(create_ssh_key))
        .route(
            "/ssh-keys/{id}",
            get(get_ssh_key)
                .patch(update_ssh_key)
                .delete(delete_ssh_key),
        )
        .route(
            "/ssh-keys/{id}/download-private",
            post(download_ssh_private_key),
        )
        .route("/ssh-keys/{id}/bind", post(bind_ssh_key))
        .route("/instances/{id}/access", get(get_instance_access))
        .route(
            "/instances/{id}/access/reveal-rdp",
            post(reveal_instance_rdp),
        )
}

/// Convenience builder for integration tests & runtime wiring that attaches [`D04HttpDeps`].
pub fn router_with_deps(deps: D04HttpDeps) -> Router<AppState> {
    router().layer(Extension(Arc::new(deps)))
}

#[allow(clippy::result_large_err)]
fn resolve_deps(
    maybe_d04: Option<Extension<Arc<D04HttpDeps>>>,
    maybe_c12: Option<Extension<C12CommandDeps>>,
    maybe_c04: Option<Extension<Arc<C04Service>>>,
    maybe_c06: Option<Extension<Arc<C06HttpService>>>,
    request_id: &RequestId,
) -> Result<Arc<D04HttpDeps>, ApiError> {
    if let Some(Extension(deps)) = maybe_d04 {
        return Ok(deps);
    }

    let c12 = maybe_c12.map(|Extension(d)| d).ok_or_else(|| {
        ApiError::new(
            CoreError::new(
                ErrorCode::InternalError,
                "D04 dependencies (D04HttpDeps or C12CommandDeps) not mounted",
            ),
            request_id.clone(),
        )
    })?;
    let c04 = maybe_c04.map(|Extension(s)| s).ok_or_else(|| {
        ApiError::new(
            CoreError::new(
                ErrorCode::InternalError,
                "SecretCipher service (D04HttpDeps or C04Service) not mounted",
            ),
            request_id.clone(),
        )
    })?;

    let repo =
        D04Repo::new(c12.bus.app_pool().clone()).with_system_pool(c12.bus.system_pool().clone());
    let mut deps = D04HttpDeps::new(repo, Arc::clone(&c12.bus), Arc::clone(&c04.cipher))
        .with_clock(Arc::clone(c12.bus.clock()));
    if let Some(Extension(c06)) = maybe_c06 {
        if let Some(ref ls) = c06.lightsail {
            deps = deps.with_lightsail(Arc::clone(ls));
        }
    }
    Ok(Arc::new(deps))
}

#[allow(clippy::result_large_err)]
fn parse_json_body<T>(
    body: Result<Json<T>, JsonRejection>,
    request_id: &RequestId,
) -> Result<T, ApiError> {
    match body {
        Ok(Json(val)) => Ok(val),
        Err(rej) => Err(ApiError::new(
            CoreError::new(
                ErrorCode::ValidationError,
                format!("Invalid JSON request body: {}", rej.body_text()),
            ),
            request_id.clone(),
        )),
    }
}

#[allow(clippy::result_large_err)]
fn parse_uuid_param(raw: &str, field: &str, request_id: &RequestId) -> Result<Uuid, ApiError> {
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

#[allow(clippy::result_large_err)]
fn require_read_scope(
    auth: &AuthContext,
    scopes: &[&str],
    request_id: &RequestId,
) -> Result<(), ApiError> {
    if auth.principal.identity_type == AuthIdentityType::Session {
        return Ok(());
    }
    if scopes.iter().any(|s| auth.principal.has_scope(s)) {
        return Ok(());
    }
    Err(ApiError::new(
        CoreError::new(
            ErrorCode::Forbidden,
            format!(
                "Missing required API token scope (accepted: {})",
                scopes.join(", ")
            ),
        ),
        request_id.clone(),
    ))
}

#[allow(clippy::too_many_arguments, clippy::result_large_err)]
fn build_sync_spec(
    auth: &AuthContext,
    request_id: &RequestId,
    idem_key: Option<cp_core::IdempotencyKey>,
    action: &str,
    target_id: Option<&str>,
    digest_params: &Value,
    accepted_api_scopes: Vec<&'static str>,
    audit_action: Option<&str>,
    cloud_account_id: Option<AccountId>,
    region: Option<String>,
) -> Result<SyncCommandSpec, ApiError> {
    let req_dig = canonical_request_digest(action, target_id, digest_params)
        .map_err(|e| ApiError::new(e, request_id.clone()))?;
    let request_digest =
        digest_str_to_bytes(&req_dig).map_err(|e| ApiError::new(e, request_id.clone()))?;

    Ok(SyncCommandSpec {
        principal: auth.principal.clone(),
        request_id: request_id.clone(),
        idempotency_key: idem_key,
        action: action.to_string(),
        request_digest,
        source_ip: auth.source_ip,
        cloud_account_id,
        region,
        beneficiary_user_id: Some(auth.principal.user_id),
        bypass_maintenance_gate: false,
        allow_readonly_self_service: false,
        accepted_api_scopes,
        audit_action: audit_action.map(ToString::to_string),
    })
}

/// `GET /api/v1/ssh-keys`
async fn list_ssh_keys(
    auth: AuthContext,
    ExtractedRequestId(request_id): ExtractedRequestId,
    Query(raw_q): Query<ListSshKeysQuery>,
    maybe_d04: Option<Extension<Arc<D04HttpDeps>>>,
    maybe_c12: Option<Extension<C12CommandDeps>>,
    maybe_c04: Option<Extension<Arc<C04Service>>>,
    maybe_c06: Option<Extension<Arc<C06HttpService>>>,
) -> Result<impl IntoResponse, ApiError> {
    require_read_scope(
        &auth,
        &[
            "instances:read",
            "ssh_keys:read",
            "instances:write",
            "read",
            "*",
        ],
        &request_id,
    )?;
    let deps = resolve_deps(maybe_d04, maybe_c12, maybe_c04, maybe_c06, &request_id)?;
    let pagination = PaginationParams::from_raw(&raw_q.pagination)
        .map_err(|e| ApiError::new(e, request_id.clone()))?;
    let offset = pagination
        .resolve_offset()
        .map_err(|e| ApiError::new(e, request_id.clone()))?;
    let page = pagination.to_page_request();
    let filter = SshKeyListFilter {
        region: raw_q
            .region
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty()),
        page,
        offset: Some(offset),
    };

    let (items, meta) = deps
        .repo
        .list_ssh_keys(&auth.principal, &filter)
        .await
        .map_err(|e| ApiError::new(e, request_id.clone()))?;

    let dtos: Vec<SshKeyItemDto> = items.into_iter().map(Into::into).collect();
    Ok((
        StatusCode::OK,
        Json(PaginatedResponse {
            items: dtos,
            pagination: meta,
        }),
    ))
}

/// `POST /api/v1/ssh-keys`
#[allow(clippy::too_many_arguments)]
async fn create_ssh_key(
    auth: AuthContext,
    ExtractedRequestId(request_id): ExtractedRequestId,
    OptionalIdempotencyKey(idem_key): OptionalIdempotencyKey,
    maybe_d04: Option<Extension<Arc<D04HttpDeps>>>,
    maybe_c12: Option<Extension<C12CommandDeps>>,
    maybe_c04: Option<Extension<Arc<C04Service>>>,
    maybe_c06: Option<Extension<Arc<C06HttpService>>>,
    body: Result<Json<CreateSshKeyRequestDto>, JsonRejection>,
) -> Result<Response, ApiError> {
    auth.require_can_mutate()
        .map_err(|e| ApiError::new(e, request_id.clone()))?;
    let deps = resolve_deps(maybe_d04, maybe_c12, maybe_c04, maybe_c06, &request_id)?;
    let req = parse_json_body(body, &request_id)?;

    let region = req.region.trim().to_string();
    if region.is_empty() {
        return Err(ApiError::new(
            CoreError::new(ErrorCode::ValidationError, "region is required")
                .with_detail("region", "must not be empty"),
            request_id,
        ));
    }
    let key_name =
        validate_ssh_key_name(&req.name).map_err(|e| ApiError::new(e, request_id.clone()))?;
    let mode = req.mode.trim().to_ascii_lowercase();
    if mode != "generate" && mode != "import" {
        return Err(ApiError::new(
            CoreError::new(
                ErrorCode::ValidationError,
                "mode must be 'generate' or 'import'",
            )
            .with_detail("mode", "must be 'generate' or 'import'"),
            request_id,
        ));
    }

    let requested_account_id = match req
        .account_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(raw) => Some(AccountId(parse_uuid_param(raw, "account_id", &request_id)?)),
        None => None,
    };

    let digest_params = json!({
        "region": &region,
        "name": &key_name,
        "mode": &mode,
        "public_key": &req.public_key,
        "is_default": req.is_default,
        "account_id": requested_account_id.map(|a| a.0.to_string()),
    });
    let spec = build_sync_spec(
        &auth,
        &request_id,
        idem_key,
        "ssh_key.create",
        None,
        &digest_params,
        vec!["instances:write", "ssh_keys:write", "write", "*"],
        Some("ssh_key.create"),
        requested_account_id,
        Some(region.clone()),
    )?;

    let deps_c = Arc::clone(&deps);
    let auth_c = auth.clone();
    let req_id_c = request_id.clone();

    let outcome = deps
        .command_bus
        .execute_sync_command(spec, move || async move {
            let account_id = deps_c
                .repo
                .resolve_ssh_key_account(&auth_c.principal, requested_account_id, &region)
                .await?;
            let key_id = SshKeyId::new_v4();
            let cloud_key_name =
                generate_cloud_key_name(auth_c.principal.user_id, &key_name, key_id);

            let (fingerprint, public_key, encrypted_one_time_privkey) = if mode == "import" {
                let raw_pub = req.public_key.as_deref().ok_or_else(|| {
                    CoreError::new(
                        ErrorCode::ValidationError,
                        "public_key is required when mode='import'",
                    )
                    .with_detail("public_key", "required for import mode")
                })?;
                let validated = parse_and_validate_ssh_public_key(raw_pub)?;
                (
                    validated.fingerprint_sha256,
                    validated.normalized_public_key,
                    None,
                )
            } else {
                let ls = deps_c.lightsail.as_deref().ok_or_else(|| {
                    CoreError::new(
                        ErrorCode::InternalError,
                        "LightsailClient is not configured for SSH keypair generation",
                    )
                })?;
                let cloud_ctx = deps_c
                    .repo
                    .resolve_cloud_call_context(&auth_c.principal, account_id, &region, &req_id_c)
                    .await?;
                let synced = sync_create_key_pair_on_lightsail(
                    ls,
                    &cloud_ctx,
                    &cloud_key_name,
                    auth_c.principal.user_id,
                    key_id,
                )
                .await?;

                let encrypted_priv = match synced.private_key_pem {
                    Some(ref pem) => Some(encrypt_one_time_private_key(
                        deps_c.cipher.as_ref(),
                        key_id,
                        auth_c.principal.user_id,
                        &region,
                        pem,
                    )?),
                    None => None,
                };
                (
                    synced.fingerprint,
                    synced.public_key_placeholder,
                    encrypted_priv,
                )
            };

            let created = deps_c
                .repo
                .create_ssh_key(
                    &auth_c.principal,
                    &cp_db::repos::d04::CreateSshKeyInput {
                        id: key_id,
                        tenant_user_id: auth_c.principal.user_id,
                        cloud_account_id: account_id,
                        region,
                        key_name,
                        cloud_key_name,
                        fingerprint,
                        public_key,
                        encrypted_one_time_privkey,
                        is_default: req.is_default,
                    },
                )
                .await?;

            Ok((StatusCode::CREATED.as_u16(), SshKeyItemDto::from(created)))
        })
        .await
        .map_err(|e| ApiError::new(e, request_id.clone()))?;

    Ok(sync_outcome_to_response(outcome, &request_id))
}

/// `GET /api/v1/ssh-keys/{id}`
async fn get_ssh_key(
    auth: AuthContext,
    ExtractedRequestId(request_id): ExtractedRequestId,
    Path(id): Path<String>,
    maybe_d04: Option<Extension<Arc<D04HttpDeps>>>,
    maybe_c12: Option<Extension<C12CommandDeps>>,
    maybe_c04: Option<Extension<Arc<C04Service>>>,
    maybe_c06: Option<Extension<Arc<C06HttpService>>>,
) -> Result<impl IntoResponse, ApiError> {
    require_read_scope(
        &auth,
        &[
            "instances:read",
            "ssh_keys:read",
            "instances:write",
            "read",
            "*",
        ],
        &request_id,
    )?;
    let deps = resolve_deps(maybe_d04, maybe_c12, maybe_c04, maybe_c06, &request_id)?;
    let key_id = SshKeyId(parse_uuid_param(&id, "id", &request_id)?);

    let key = deps
        .repo
        .get_ssh_key(&auth.principal, key_id)
        .await
        .map_err(|e| ApiError::new(e, request_id.clone()))?
        .ok_or_else(|| {
            ApiError::new(
                CoreError::new(ErrorCode::NotFound, "SSH key not found"),
                request_id.clone(),
            )
        })?;

    Ok((StatusCode::OK, Json(SshKeyItemDto::from(key))))
}

/// `PATCH /api/v1/ssh-keys/{id}`
#[allow(clippy::too_many_arguments)]
async fn update_ssh_key(
    auth: AuthContext,
    ExtractedRequestId(request_id): ExtractedRequestId,
    OptionalIdempotencyKey(idem_key): OptionalIdempotencyKey,
    Path(id): Path<String>,
    maybe_d04: Option<Extension<Arc<D04HttpDeps>>>,
    maybe_c12: Option<Extension<C12CommandDeps>>,
    maybe_c04: Option<Extension<Arc<C04Service>>>,
    maybe_c06: Option<Extension<Arc<C06HttpService>>>,
    body: Result<Json<UpdateSshKeyRequestDto>, JsonRejection>,
) -> Result<Response, ApiError> {
    auth.require_can_mutate()
        .map_err(|e| ApiError::new(e, request_id.clone()))?;
    let deps = resolve_deps(maybe_d04, maybe_c12, maybe_c04, maybe_c06, &request_id)?;
    let key_id = SshKeyId(parse_uuid_param(&id, "id", &request_id)?);
    let req = parse_json_body(body, &request_id)?;

    let validated_name = match req.name {
        Some(ref raw) => {
            Some(validate_ssh_key_name(raw).map_err(|e| ApiError::new(e, request_id.clone()))?)
        }
        None => None,
    };

    if validated_name.is_none() && req.is_default.is_none() {
        return Err(ApiError::new(
            CoreError::new(
                ErrorCode::ValidationError,
                "At least one of name or is_default must be provided",
            ),
            request_id,
        ));
    }

    let digest_params = json!({
        "name": &validated_name,
        "is_default": req.is_default,
    });
    let id_str = key_id.0.to_string();
    let spec = build_sync_spec(
        &auth,
        &request_id,
        idem_key,
        "ssh_key.update",
        Some(&id_str),
        &digest_params,
        vec!["instances:write", "ssh_keys:write", "write", "*"],
        Some("ssh_key.update"),
        None,
        None,
    )?;

    let deps_c = Arc::clone(&deps);
    let auth_c = auth.clone();
    let outcome = deps
        .command_bus
        .execute_sync_command(spec, move || async move {
            let updated = deps_c
                .repo
                .update_ssh_key(
                    &auth_c.principal,
                    key_id,
                    validated_name.as_deref(),
                    req.is_default,
                )
                .await?;
            Ok((StatusCode::OK.as_u16(), SshKeyItemDto::from(updated)))
        })
        .await
        .map_err(|e| ApiError::new(e, request_id.clone()))?;

    Ok(sync_outcome_to_response(outcome, &request_id))
}

/// `DELETE /api/v1/ssh-keys/{id}`
#[allow(clippy::too_many_arguments)]
async fn delete_ssh_key(
    auth: AuthContext,
    ExtractedRequestId(request_id): ExtractedRequestId,
    OptionalIdempotencyKey(idem_key): OptionalIdempotencyKey,
    Path(id): Path<String>,
    Query(q): Query<DeleteSshKeyQuery>,
    maybe_d04: Option<Extension<Arc<D04HttpDeps>>>,
    maybe_c12: Option<Extension<C12CommandDeps>>,
    maybe_c04: Option<Extension<Arc<C04Service>>>,
    maybe_c06: Option<Extension<Arc<C06HttpService>>>,
) -> Result<Response, ApiError> {
    auth.require_can_mutate()
        .map_err(|e| ApiError::new(e, request_id.clone()))?;
    let deps = resolve_deps(maybe_d04, maybe_c12, maybe_c04, maybe_c06, &request_id)?;
    let key_id = SshKeyId(parse_uuid_param(&id, "id", &request_id)?);

    let id_str = key_id.0.to_string();
    let spec = build_sync_spec(
        &auth,
        &request_id,
        idem_key,
        "ssh_key.delete",
        Some(&id_str),
        &json!({ "force": q.force }),
        vec!["instances:write", "ssh_keys:write", "write", "*"],
        Some("ssh_key.delete"),
        None,
        None,
    )?;

    let deps_c = Arc::clone(&deps);
    let auth_c = auth.clone();
    let req_id_c = request_id.clone();

    let outcome = deps
        .command_bus
        .execute_sync_command(spec, move || async move {
            let deleted = deps_c
                .repo
                .soft_delete_ssh_key(&auth_c.principal, key_id, q.force)
                .await?;
            if let Some(ref ls) = deps_c.lightsail {
                if let Ok(cloud_ctx) = deps_c
                    .repo
                    .resolve_cloud_call_context(
                        &auth_c.principal,
                        deleted.cloud_account_id,
                        &deleted.region,
                        &req_id_c,
                    )
                    .await
                {
                    let _ = sync_delete_key_pair_on_lightsail(
                        ls.as_ref(),
                        &cloud_ctx,
                        &deleted.cloud_key_name,
                    )
                    .await;
                }
            }
            Ok((StatusCode::OK.as_u16(), json!({ "deleted": true })))
        })
        .await
        .map_err(|e| ApiError::new(e, request_id.clone()))?;

    Ok(sync_outcome_to_response(outcome, &request_id))
}

/// `POST /api/v1/ssh-keys/{id}/download-private`
///
/// Strictly one-time download permitted ONLY to the key creator. Immediately purges
/// `encrypted_one_time_privkey` from PostgreSQL and never caches the PEM in `idempotency_keys`.
#[allow(clippy::too_many_arguments)]
async fn download_ssh_private_key(
    auth: AuthContext,
    ExtractedRequestId(request_id): ExtractedRequestId,
    OptionalIdempotencyKey(_idem_key): OptionalIdempotencyKey,
    Path(id): Path<String>,
    maybe_d04: Option<Extension<Arc<D04HttpDeps>>>,
    maybe_c12: Option<Extension<C12CommandDeps>>,
    maybe_c04: Option<Extension<Arc<C04Service>>>,
    maybe_c06: Option<Extension<Arc<C06HttpService>>>,
) -> Result<Response, ApiError> {
    auth.require_can_mutate()
        .map_err(|e| ApiError::new(e, request_id.clone()))?;
    require_read_scope(
        &auth,
        &["instances:write", "ssh_keys:write", "write", "*"],
        &request_id,
    )?;
    let deps = resolve_deps(maybe_d04, maybe_c12, maybe_c04, maybe_c06, &request_id)?;
    let key_id = SshKeyId(parse_uuid_param(&id, "id", &request_id)?);

    cp_jobs::operations::ensure_mutations_allowed(deps.command_bus.c09_repo())
        .await
        .map_err(|e| ApiError::new(e, request_id.clone()))?;

    let now = deps.clock.now_utc();
    let consumed = deps
        .repo
        .consume_one_time_private_key(&auth.principal, key_id, now)
        .await
        .map_err(|e| ApiError::new(e, request_id.clone()))?;

    let pem = decrypt_one_time_private_key(
        deps.cipher.as_ref(),
        consumed.id,
        consumed.tenant_user_id,
        &consumed.region,
        &consumed.encrypted_payload,
    )
    .map_err(|e| ApiError::new(e, request_id.clone()))?;

    let c07 = C07Repo::new(deps.command_bus.app_pool().clone())
        .with_system_pool(deps.command_bus.system_pool().clone());
    let _ = c07
        .append_audit(&AuditLogEntry {
            occurred_at: now,
            actor_user_id: Some(auth.principal.user_id),
            beneficiary_user_id: Some(consumed.tenant_user_id),
            auth_identity_type: auth.principal.identity_type,
            source_ip: auth.source_ip,
            entry_point: if auth.principal.identity_type == AuthIdentityType::ApiToken {
                AuditEntryPoint::ApiToken
            } else {
                AuditEntryPoint::Ui
            },
            cloud_account_id: Some(consumed.cloud_account_id),
            region: Some(consumed.region.clone()),
            instance_id: None,
            resource_generation: None,
            action: "ssh_key.download_private".to_string(),
            policy_id: None,
            threshold_evidence: None,
            before_state: None,
            after_state: Some(json!({
                "ssh_key_id": consumed.id.0,
                "key_name": consumed.key_name,
                "downloaded": true,
            })),
            request_id: Some(request_id.0.clone()),
            aws_request_id: None,
            job_id: None,
            attempt_count: 1,
            duration_ms: None,
            outcome: AuditOutcome::Succeeded,
            error_code: None,
        })
        .await;

    let mut resp = (
        StatusCode::OK,
        [
            (
                CONTENT_TYPE,
                HeaderValue::from_static("application/x-pem-file"),
            ),
            (CACHE_CONTROL, HeaderValue::from_static("no-store")),
        ],
        pem.as_bytes().to_vec(),
    )
        .into_response();
    set_request_id_header(resp.headers_mut(), &request_id);
    Ok(resp)
}

/// `POST /api/v1/ssh-keys/{id}/bind`
#[allow(clippy::too_many_arguments)]
async fn bind_ssh_key(
    auth: AuthContext,
    ExtractedRequestId(request_id): ExtractedRequestId,
    OptionalIdempotencyKey(idem_key): OptionalIdempotencyKey,
    Path(id): Path<String>,
    maybe_d04: Option<Extension<Arc<D04HttpDeps>>>,
    maybe_c12: Option<Extension<C12CommandDeps>>,
    maybe_c04: Option<Extension<Arc<C04Service>>>,
    maybe_c06: Option<Extension<Arc<C06HttpService>>>,
    body: Result<Json<BindSshKeyRequestDto>, JsonRejection>,
) -> Result<Response, ApiError> {
    auth.require_can_mutate()
        .map_err(|e| ApiError::new(e, request_id.clone()))?;
    let deps = resolve_deps(maybe_d04, maybe_c12, maybe_c04, maybe_c06, &request_id)?;
    let key_id = SshKeyId(parse_uuid_param(&id, "id", &request_id)?);
    let req = parse_json_body(body, &request_id)?;
    let instance_id = InstanceId(parse_uuid_param(
        &req.instance_id,
        "instance_id",
        &request_id,
    )?);

    let id_str = key_id.0.to_string();
    let spec = build_sync_spec(
        &auth,
        &request_id,
        idem_key,
        "ssh_key.bind",
        Some(&id_str),
        &json!({ "instance_id": instance_id.0.to_string() }),
        vec!["instances:write", "ssh_keys:write", "write", "*"],
        Some("ssh_key.bind"),
        None,
        None,
    )?;

    let deps_c = Arc::clone(&deps);
    let auth_c = auth.clone();
    let outcome = deps
        .command_bus
        .execute_sync_command(spec, move || async move {
            let updated = deps_c
                .repo
                .bind_ssh_key_to_instance(&auth_c.principal, key_id, instance_id)
                .await?;
            Ok((StatusCode::OK.as_u16(), SshKeyItemDto::from(updated)))
        })
        .await
        .map_err(|e| ApiError::new(e, request_id.clone()))?;

    Ok(sync_outcome_to_response(outcome, &request_id))
}

/// `GET /api/v1/instances/{id}/access`
async fn get_instance_access(
    auth: AuthContext,
    ExtractedRequestId(request_id): ExtractedRequestId,
    Path(id): Path<String>,
    maybe_d04: Option<Extension<Arc<D04HttpDeps>>>,
    maybe_c12: Option<Extension<C12CommandDeps>>,
    maybe_c04: Option<Extension<Arc<C04Service>>>,
    maybe_c06: Option<Extension<Arc<C06HttpService>>>,
) -> Result<impl IntoResponse, ApiError> {
    auth.require_can_mutate()
        .map_err(|e| ApiError::new(e, request_id.clone()))?;
    require_read_scope(
        &auth,
        &[
            "instances:read",
            "instances:write",
            "ssh_keys:read",
            "read",
            "*",
        ],
        &request_id,
    )?;
    let deps = resolve_deps(maybe_d04, maybe_c12, maybe_c04, maybe_c06, &request_id)?;
    let instance_id = InstanceId(parse_uuid_param(&id, "id", &request_id)?);

    let rec = deps
        .repo
        .get_instance_access(&auth.principal, instance_id)
        .await
        .map_err(|e| ApiError::new(e, request_id.clone()))?
        .ok_or_else(|| {
            ApiError::new(
                CoreError::new(ErrorCode::NotFound, "Instance not found"),
                request_id.clone(),
            )
        })?;

    forbid_credential_leak_to_member(&auth.principal, None, rec.instance.tenant_user_id)
        .map_err(|e| ApiError::new(e, request_id.clone()))?;

    if rec.instance.platform == InstancePlatform::Linux {
        let username = infer_linux_ssh_username(&rec.instance.blueprint_id).to_string();
        let ssh_command =
            build_linux_ssh_command(&username, &rec.instance, rec.key_pair_name.as_deref());
        return Ok((
            StatusCode::OK,
            Json(InstanceAccessDetailsDto {
                instance_id: rec.instance.id.0.to_string(),
                platform: InstancePlatform::Linux,
                username,
                ssh_command,
                rdp_host: None,
                rdp_port: None,
                password_status: None,
                encrypted_password_data: None,
                decrypt_instructions: None,
            }),
        ));
    }

    let cloud_ctx = if deps.lightsail.is_some() {
        Some(
            deps.repo
                .resolve_cloud_call_context(
                    &auth.principal,
                    rec.instance.cloud_account_id,
                    &rec.instance.region,
                    &request_id,
                )
                .await
                .map_err(|e| ApiError::new(e, request_id.clone()))?,
        )
    } else {
        None
    };

    let meta = resolve_windows_rdp_access_metadata(
        deps.lightsail.as_deref(),
        cloud_ctx.as_ref(),
        &rec.instance,
        rec.key_pair_name.as_deref(),
    )
    .await
    .map_err(|e| ApiError::new(e, request_id.clone()))?;

    Ok((
        StatusCode::OK,
        Json(InstanceAccessDetailsDto {
            instance_id: rec.instance.id.0.to_string(),
            platform: InstancePlatform::Windows,
            username: meta.username,
            ssh_command: None,
            rdp_host: meta.rdp_host,
            rdp_port: meta.rdp_port,
            password_status: Some(meta.password_status),
            encrypted_password_data: meta.encrypted_password_data,
            decrypt_instructions: meta.decrypt_instructions,
        }),
    ))
}

/// `POST /api/v1/instances/{id}/access/reveal-rdp`
///
/// Requires: `super_admin` or `member` (own instance), 5-min recent re-auth,
/// single-use `X-Confirmation-Token`, and `Idempotency-Key`. Returns `Cache-Control: no-store`.
#[allow(clippy::too_many_arguments)]
async fn reveal_instance_rdp(
    auth: AuthContext,
    ExtractedRequestId(request_id): ExtractedRequestId,
    ExtractedIdempotencyKey(_idem_key): ExtractedIdempotencyKey,
    ConfirmationToken(conf_token): ConfirmationToken,
    Path(id): Path<String>,
    maybe_d04: Option<Extension<Arc<D04HttpDeps>>>,
    maybe_c12: Option<Extension<C12CommandDeps>>,
    maybe_c04: Option<Extension<Arc<C04Service>>>,
    maybe_c06: Option<Extension<Arc<C06HttpService>>>,
    raw_body: String,
) -> Result<Response, ApiError> {
    auth.require_can_mutate()
        .map_err(|e| ApiError::new(e, request_id.clone()))?;
    require_read_scope(&auth, &["instances:write", "write", "*"], &request_id)?;
    let deps = resolve_deps(maybe_d04, maybe_c12, maybe_c04, maybe_c06, &request_id)?;
    let now = deps.clock.now_utc();
    auth.require_recent_reauth(now)
        .map_err(|e| ApiError::new(e, request_id.clone()))?;

    cp_jobs::operations::ensure_mutations_allowed(deps.command_bus.c09_repo())
        .await
        .map_err(|e| ApiError::new(e, request_id.clone()))?;

    let instance_id = InstanceId(parse_uuid_param(&id, "id", &request_id)?);
    let req: RevealRdpPasswordRequestDto = if raw_body.trim().is_empty() {
        RevealRdpPasswordRequestDto::default()
    } else {
        serde_json::from_str(&raw_body).map_err(|e| {
            ApiError::new(
                CoreError::new(
                    ErrorCode::ValidationError,
                    format!("Invalid JSON request body: {e}"),
                ),
                request_id.clone(),
            )
        })?
    };

    let access_preview = deps
        .repo
        .get_instance_access(&auth.principal, instance_id)
        .await
        .map_err(|e| ApiError::new(e, request_id.clone()))?
        .ok_or_else(|| {
            ApiError::new(
                CoreError::new(ErrorCode::NotFound, "Instance not found"),
                request_id.clone(),
            )
        })?;

    forbid_credential_leak_to_member(
        &auth.principal,
        None,
        access_preview.instance.tenant_user_id,
    )
    .map_err(|e| ApiError::new(e, request_id.clone()))?;

    let target_ref = ResourceGenerationRef {
        resource_type: ResourceKind::Instance,
        resource_id: access_preview.instance.id.0.to_string(),
        generation: access_preview.instance.resource_generation,
    };
    let scope_str = compute_target_scope_digest(&[target_ref])
        .map_err(|e| ApiError::new(e, request_id.clone()))?;
    let scope_bytes =
        decode_sha256_digest_bytes(&scope_str).map_err(|e| ApiError::new(e, request_id.clone()))?;
    let params_str = cp_core::vectors::canonical_params_digest(&json!({
        "expected_generation": req.expected_generation,
    }))
    .map_err(|e| ApiError::new(e, request_id.clone()))?;
    let params_bytes = decode_sha256_digest_bytes(&params_str)
        .map_err(|e| ApiError::new(e, request_id.clone()))?;
    let token_hash = hash_confirmation_token(&conf_token);

    let rec = deps
        .repo
        .authorize_and_consume_rdp_reveal(
            &auth.principal,
            instance_id,
            &token_hash,
            "reveal_rdp",
            &scope_bytes,
            &params_bytes,
            req.expected_generation,
            now,
        )
        .await
        .map_err(|e| ApiError::new(e, request_id.clone()))?;

    let ls = deps.lightsail.as_deref().ok_or_else(|| {
        ApiError::new(
            CoreError::new(
                ErrorCode::InternalError,
                "LightsailClient is not configured for RDP credential retrieval",
            ),
            request_id.clone(),
        )
    })?;
    let cloud_ctx = deps
        .repo
        .resolve_cloud_call_context(
            &auth.principal,
            rec.instance.cloud_account_id,
            &rec.instance.region,
            &request_id,
        )
        .await
        .map_err(|e| ApiError::new(e, request_id.clone()))?;

    let (username, rdp_host, rdp_port, plaintext_pw, retrieved_at) =
        fetch_windows_rdp_plaintext_ephemeral(ls, &cloud_ctx, &rec.instance, now)
            .await
            .map_err(|e| ApiError::new(e, request_id.clone()))?;

    let c07 = C07Repo::new(deps.command_bus.app_pool().clone())
        .with_system_pool(deps.command_bus.system_pool().clone());
    let _ = c07
        .append_audit(&AuditLogEntry {
            occurred_at: retrieved_at,
            actor_user_id: Some(auth.principal.user_id),
            beneficiary_user_id: rec.instance.tenant_user_id,
            auth_identity_type: auth.principal.identity_type,
            source_ip: auth.source_ip,
            entry_point: if auth.principal.identity_type == AuthIdentityType::ApiToken {
                AuditEntryPoint::ApiToken
            } else {
                AuditEntryPoint::Ui
            },
            cloud_account_id: Some(rec.instance.cloud_account_id),
            region: Some(rec.instance.region.clone()),
            instance_id: Some(rec.instance.id),
            resource_generation: Some(rec.instance.resource_generation),
            action: "instance.reveal_rdp".to_string(),
            policy_id: None,
            threshold_evidence: None,
            before_state: None,
            after_state: Some(json!({
                "instance_id": rec.instance.id.0,
                "revealed": true,
            })),
            request_id: Some(request_id.0.clone()),
            aws_request_id: None,
            job_id: None,
            attempt_count: 1,
            duration_ms: None,
            outcome: AuditOutcome::Succeeded,
            error_code: None,
        })
        .await;

    let dto = RevealRdpPasswordResponseDto {
        instance_id: rec.instance.id.0.to_string(),
        instance_generation: rec.instance.resource_generation,
        username,
        rdp_host,
        rdp_port,
        plaintext_password: plaintext_pw.to_string(),
        retrieved_at,
    };
    let mut resp = (
        StatusCode::OK,
        [(CACHE_CONTROL, HeaderValue::from_static("no-store"))],
        Json(dto),
    )
        .into_response();
    set_request_id_header(resp.headers_mut(), &request_id);
    Ok(resp)
}

#[allow(dead_code)]
fn _keep_auth_helpers_used(_h: &axum::http::HeaderMap) {
    let _ = extract_presented_credential(_h);
}
