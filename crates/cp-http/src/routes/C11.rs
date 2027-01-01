//! Task C11: API tokens and 5-minute high-risk confirmation token routes.

use crate::common::{
    async_trait, canonical_request_digest, default_idempotency_expiry, digest_str_to_bytes,
    extract_or_generate_request_id, extract_presented_credential, resolve_idempotency_record,
    set_request_id_header, ApiError, AppState, AuthAuthenticator, AuthContext, AuthRequestMetadata,
    AuthenticatedSession, IdempotencyRecord, IdempotencyRecordStatus, IdempotencyResolution,
    KeysetCursor, OptionalIdempotencyKey, PaginatedResponse, PaginationParams, PresentedCredential,
    ResolvedSort, X_IDEMPOTENCY_REPLAYED_HEADER,
};
use axum::{
    body::Body,
    extract::{rejection::JsonRejection, Extension, FromRequestParts, Path, Request},
    http::{
        header::{CACHE_CONTROL, USER_AGENT},
        request::Parts,
        HeaderMap, HeaderValue, StatusCode,
    },
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::{delete, get, post},
    Json, Router,
};
use chrono::{DateTime, Utc};
use cp_core::{
    AuthIdentityType, AuthPrincipal, CoreError, CoreResult, ErrorCode, IdempotencyKey, RequestId,
    ResourceGenerationRef, Role, UserId,
};
use cp_db::repos::c11::{
    ApiTokenCursorKey, ApiTokenSortBy, DbIdempotencyResolution, ListApiTokensParams,
};
use cp_domain::access::{
    AccessRequestMeta, AccessService, ApiTokenSummary, CreateApiTokenInput, IssueConfirmationInput,
    IssuedApiToken, IssuedConfirmation,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Arc;
use tokio::sync::Mutex;
use uuid::Uuid;

const MAX_READONLY_FALLBACK_RECORDS: usize = 4096;

#[derive(Debug, Default)]
struct ReadonlyIdempotencyFallback {
    records: Mutex<HashMap<(UserId, String, String), IdempotencyRecord>>,
}

impl ReadonlyIdempotencyFallback {
    fn new() -> Self {
        Self::default()
    }

    async fn check_or_acquire(
        &self,
        actor_user_id: UserId,
        action_type: &str,
        key: &IdempotencyKey,
        request_digest: &str,
        request_id: RequestId,
        now: DateTime<Utc>,
    ) -> Result<IdempotencyResolution, ApiError> {
        let mut guard = self.records.lock().await;
        guard.retain(|_, v| v.expires_at > now);

        let map_key = (actor_user_id, action_type.to_string(), key.0.clone());
        let resolution = resolve_idempotency_record(
            guard.get(&map_key),
            actor_user_id,
            action_type,
            request_digest,
            request_id,
            now,
        )?;

        if matches!(resolution, IdempotencyResolution::Proceed) {
            if guard.len() >= MAX_READONLY_FALLBACK_RECORDS {
                if let Some(oldest_key) = guard
                    .iter()
                    .min_by_key(|(_, v)| v.created_at)
                    .map(|(k, _)| k.clone())
                {
                    guard.remove(&oldest_key);
                }
            }
            guard.insert(
                map_key,
                IdempotencyRecord {
                    actor_user_id,
                    action_type: action_type.to_string(),
                    idempotency_key: key.clone(),
                    request_digest: request_digest.to_string(),
                    status: IdempotencyRecordStatus::InProgress,
                    http_status: None,
                    response_body: None,
                    job_id: None,
                    batch_id: None,
                    terminal_at: None,
                    expires_at: default_idempotency_expiry(now),
                    created_at: now,
                },
            );
        }

        Ok(resolution)
    }

    async fn complete(
        &self,
        actor_user_id: UserId,
        action_type: &str,
        key: &IdempotencyKey,
        status: StatusCode,
        body: Value,
        now: DateTime<Utc>,
    ) {
        let mut guard = self.records.lock().await;
        let map_key = (actor_user_id, action_type.to_string(), key.0.clone());
        if let Some(rec) = guard.get_mut(&map_key) {
            rec.status = IdempotencyRecordStatus::Terminal;
            rec.http_status = Some(status.as_u16());
            rec.response_body = Some(body);
            rec.terminal_at = Some(now);
            rec.expires_at = default_idempotency_expiry(now);
        }
    }

    async fn abort(&self, actor_user_id: UserId, action_type: &str, key: &IdempotencyKey) {
        let mut guard = self.records.lock().await;
        let map_key = (actor_user_id, action_type.to_string(), key.0.clone());
        if matches!(
            guard.get(&map_key),
            Some(rec) if rec.status == IdempotencyRecordStatus::InProgress
        ) {
            guard.remove(&map_key);
        }
    }
}

/// Shared HTTP state injected via `Extension<Arc<C11HttpState>>` for C11 endpoints and middleware.
#[derive(Clone)]
pub struct C11HttpState {
    pub service: Arc<AccessService>,
    readonly_idem_fallback: Arc<ReadonlyIdempotencyFallback>,
}

impl std::fmt::Debug for C11HttpState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("C11HttpState")
            .field("service", &self.service)
            .finish()
    }
}

impl C11HttpState {
    #[must_use]
    pub fn new(service: Arc<AccessService>) -> Self {
        Self {
            service,
            readonly_idem_fallback: Arc::new(ReadonlyIdempotencyFallback::new()),
        }
    }

    #[must_use]
    pub fn authenticator(&self) -> Arc<C11Authenticator> {
        Arc::new(C11Authenticator::new(Arc::clone(&self.service)))
    }
}

/// [`AuthAuthenticator`] implementation authenticating `Bearer` API tokens via [`AccessService`]
/// (with SHA-256 lookup, `token_version`/expiry/revocation enforcement, `last_used_at`/`last_used_ip`
/// updates, and role+grant scope intersection), optionally delegating cookie sessions to `C01Authenticator`.
#[derive(Clone)]
pub struct C11Authenticator {
    service: Arc<AccessService>,
    session_fallback: Option<Arc<dyn AuthAuthenticator>>,
}

impl C11Authenticator {
    #[must_use]
    pub fn new(service: Arc<AccessService>) -> Self {
        Self {
            service,
            session_fallback: None,
        }
    }

    #[must_use]
    pub fn with_session_fallback(mut self, fallback: Arc<dyn AuthAuthenticator>) -> Self {
        self.session_fallback = Some(fallback);
        self
    }
}

#[async_trait]
impl AuthAuthenticator for C11Authenticator {
    async fn authenticate(
        &self,
        credential: &PresentedCredential,
        meta: &AuthRequestMetadata,
    ) -> CoreResult<AuthenticatedSession> {
        match credential {
            PresentedCredential::BearerToken(raw_token) => {
                let access_meta = AccessRequestMeta {
                    request_id: Some(meta.request_id.0.clone()),
                    source_ip: meta.source_ip,
                };
                let authed = self
                    .service
                    .authenticate_api_token(raw_token, &access_meta)
                    .await?;
                Ok(AuthenticatedSession {
                    principal: authed.principal,
                    csrf_token: None,
                })
            }
            PresentedCredential::SessionCookie { .. } => {
                if let Some(ref fallback) = self.session_fallback {
                    fallback.authenticate(credential, meta).await
                } else {
                    Err(CoreError::new(
                        ErrorCode::Unauthorized,
                        "session cookie authentication is not configured on C11Authenticator",
                    ))
                }
            }
        }
    }
}

#[derive(Clone, Copy, Debug)]
struct ApiTokenRateLimitChecked;

/// Middleware that authenticates `Authorization: Bearer <api_token>` requests once per request,
/// enforces the token's per-minute sliding-window rate limit (`429 RATE_LIMITED` + `Retry-After`),
/// caps effective `AuthPrincipal.scopes` by current role & grants, updates `last_used_at`/`last_used_ip`,
/// and caches `AuthContext` in request extensions so downstream handlers do not re-authenticate.
pub async fn api_token_rate_limit_middleware(mut req: Request<Body>, next: Next) -> Response {
    if req.extensions().get::<ApiTokenRateLimitChecked>().is_some() {
        return next.run(req).await;
    }

    let Some(c11_state) = req.extensions().get::<Arc<C11HttpState>>().cloned() else {
        return next.run(req).await;
    };

    let Some(PresentedCredential::BearerToken(raw_token)) =
        extract_presented_credential(req.headers())
    else {
        return next.run(req).await;
    };

    let req_id = req
        .extensions()
        .get::<RequestId>()
        .cloned()
        .unwrap_or_else(|| extract_or_generate_request_id(req.headers()));
    let source_ip = extract_ip(req.headers());
    let user_agent = req
        .headers()
        .get(USER_AGENT)
        .and_then(|v| v.to_str().ok())
        .map(ToString::to_string);

    let meta = AccessRequestMeta {
        request_id: Some(req_id.0.clone()),
        source_ip,
    };

    match c11_state
        .service
        .authenticate_api_token_with_rate_limit(&raw_token, &meta)
        .await
    {
        Ok(authed) => {
            let ctx = AuthContext {
                principal: authed.principal,
                request_id: req_id,
                source_ip,
                user_agent,
                authenticated_at: c11_state.service.clock().now_utc(),
            };
            req.extensions_mut().insert(ApiTokenRateLimitChecked);
            req.extensions_mut().insert(ctx);
            next.run(req).await
        }
        Err(err) => map_core_err(err, req_id).into_response(),
    }
}

struct C11Svc(Arc<C11HttpState>);

impl<S> FromRequestParts<S> for C11Svc
where
    S: Send + Sync,
{
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, _state: &S) -> Result<Self, Self::Rejection> {
        let req_id = parts
            .extensions
            .get::<RequestId>()
            .cloned()
            .unwrap_or_else(|| extract_or_generate_request_id(&parts.headers));

        parts
            .extensions
            .get::<Arc<C11HttpState>>()
            .cloned()
            .map(C11Svc)
            .ok_or_else(|| {
                ApiError::new(
                    CoreError::new(
                        ErrorCode::InternalError,
                        "C11HttpState extension is not configured on router",
                    ),
                    req_id,
                )
            })
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ApiTokenItemDto {
    pub id: String,
    pub name: String,
    pub prefix: String,
    pub scopes: Vec<String>,
    pub rate_limit_per_min: i32,
    pub expires_at: DateTime<Utc>,
    pub last_used_at: Option<DateTime<Utc>>,
    pub revoked: bool,
    pub created_at: DateTime<Utc>,
}

impl From<ApiTokenSummary> for ApiTokenItemDto {
    fn from(s: ApiTokenSummary) -> Self {
        Self {
            id: s.id.to_string(),
            name: s.name,
            prefix: s.prefix,
            scopes: s.scopes,
            rate_limit_per_min: s.rate_limit_per_min,
            expires_at: s.expires_at,
            last_used_at: s.last_used_at,
            revoked: s.revoked,
            created_at: s.created_at,
        }
    }
}

#[derive(Clone, Debug, Deserialize)]
pub struct CreateApiTokenRequestDto {
    pub name: String,
    pub scopes: Vec<String>,
    pub expires_at: DateTime<Utc>,
    #[serde(default)]
    pub rate_limit_per_min: Option<i32>,
}

#[derive(Clone, Debug, Serialize)]
pub struct CreateApiTokenResponseDto {
    pub token: ApiTokenItemDto,
    pub plaintext_secret: String,
}

impl From<IssuedApiToken> for CreateApiTokenResponseDto {
    fn from(issued: IssuedApiToken) -> Self {
        Self {
            token: issued.token.into(),
            plaintext_secret: issued.plaintext_secret.to_string(),
        }
    }
}

#[derive(Clone, Debug, Deserialize)]
pub struct ConfirmationIssueRequestDto {
    pub action: String,
    pub resources: Vec<ResourceGenerationRef>,
    pub params_digest: String,
}

#[derive(Clone, Debug, Serialize)]
pub struct ConfirmationIssueResponseDto {
    pub confirmation_token: String,
    pub principal_id: String,
    pub expires_at: DateTime<Utc>,
    pub single_use: bool,
    pub bound_action: String,
    pub bound_resources: Vec<ResourceGenerationRef>,
    pub params_digest: String,
}

impl From<IssuedConfirmation> for ConfirmationIssueResponseDto {
    fn from(c: IssuedConfirmation) -> Self {
        Self {
            confirmation_token: c.confirmation_token.to_string(),
            principal_id: c.principal_id.0.to_string(),
            expires_at: c.expires_at,
            single_use: c.single_use,
            bound_action: c.bound_action,
            bound_resources: c.bound_resources,
            params_digest: c.params_digest,
        }
    }
}

/// Mount all C11 routes under `/api/v1`:
/// - `GET /api/v1/api-tokens`
/// - `POST /api/v1/api-tokens`
/// - `DELETE /api/v1/api-tokens/{id}` (revoke)
/// - `POST /api/v1/api-tokens/{id}/rotate`
/// - `POST /api/v1/api-tokens/{id}/revoke`
/// - `POST /api/v1/auth/confirmations`
pub fn router() -> Router<AppState> {
    Router::new()
        .route("/api-tokens", get(list_api_tokens).post(create_api_token))
        .route("/api-tokens/{id}", delete(revoke_api_token_delete))
        .route("/api-tokens/{id}/rotate", post(rotate_api_token))
        .route("/api-tokens/{id}/revoke", post(revoke_api_token_post))
        .route("/auth/confirmations", post(issue_confirmation_token))
        .layer(middleware::from_fn(api_token_rate_limit_middleware))
}

pub fn router_with_state(c11_state: Arc<C11HttpState>) -> Router<AppState> {
    router().layer(Extension(c11_state))
}

async fn list_api_tokens(
    C11Svc(state): C11Svc,
    auth: AuthContext,
    pagination: PaginationParams,
) -> Result<Response, ApiError> {
    let req_id = auth.request_id.clone();
    ensure_mfa_satisfied(&auth, &req_id)?;
    require_token_read_scope(&auth, &req_id)?;

    let sort_by = ApiTokenSortBy::parse(pagination.sort_by.as_deref())
        .map_err(|e| map_core_err(e, req_id.clone()))?;
    let resolved_sort = ResolvedSort {
        sort_by: sort_by.as_str().to_string(),
        sort_dir: pagination.sort_dir,
        tie_breaker: "id".to_string(),
    };

    let cursor_key = match pagination.decode_keyset_cursor() {
        Ok(Some(c)) => Some(parse_token_cursor(sort_by, &c, &req_id)?),
        Ok(None) => None,
        Err(e) => return Err(map_core_err(e, req_id)),
    };

    let summaries = state
        .service
        .list_api_tokens(
            &auth.principal,
            &ListApiTokensParams {
                limit: pagination.limit,
                sort_by,
                sort_dir: pagination.sort_dir,
                cursor: cursor_key,
            },
        )
        .await
        .map_err(|e| map_core_err(e, req_id.clone()))?;

    let items: Vec<ApiTokenItemDto> = summaries.into_iter().map(ApiTokenItemDto::from).collect();
    let page =
        PaginatedResponse::from_keyset_rows(items, &pagination, &resolved_sort, None, |it| {
            let sort_val = match sort_by {
                ApiTokenSortBy::CreatedAt => serde_json::json!(it.created_at),
                ApiTokenSortBy::ExpiresAt => serde_json::json!(it.expires_at),
                ApiTokenSortBy::Name => serde_json::json!(it.name),
            };
            KeysetCursor::new(sort_val, it.id.clone())
        })
        .map_err(|e| map_core_err(e, req_id.clone()))?;

    Ok(json_response(StatusCode::OK, page, &req_id))
}

async fn create_api_token(
    C11Svc(state): C11Svc,
    auth: AuthContext,
    OptionalIdempotencyKey(idem_key): OptionalIdempotencyKey,
    headers: HeaderMap,
    body: Result<Json<CreateApiTokenRequestDto>, JsonRejection>,
) -> Result<Response, ApiError> {
    let req_id = auth.request_id.clone();
    ensure_mfa_satisfied(&auth, &req_id)?;
    require_token_write_scope(&auth, &req_id)?;

    let payload = parse_json_body(body, &req_id)?;
    let meta = extract_meta(&headers, &req_id);

    let action_key = "api_token.create";
    let req_digest_str = canonical_request_digest(
        action_key,
        None,
        &json!({
            "name": payload.name.trim(),
            "scopes": payload.scopes,
            "expires_at": payload.expires_at,
            "rate_limit_per_min": payload.rate_limit_per_min,
        }),
    )
    .map_err(|e| map_core_err(e, req_id.clone()))?;

    if let Some(ref key) = idem_key {
        if let Some(replay) = begin_idempotency_guard(
            &state,
            &auth.principal,
            action_key,
            key,
            &req_digest_str,
            &req_id,
        )
        .await?
        {
            return Ok(replay);
        }
    }

    let issued_res = state
        .service
        .create_api_token(
            &auth.principal,
            CreateApiTokenInput {
                name: payload.name,
                scopes: payload.scopes,
                expires_at: payload.expires_at,
                rate_limit_per_min: payload.rate_limit_per_min,
            },
            &meta,
        )
        .await;

    let issued = match issued_res {
        Ok(ok) => ok,
        Err(err) => {
            if let Some(ref key) = idem_key {
                abort_idempotency_guard(&state, &auth.principal, action_key, key).await;
            }
            return Err(map_core_err(err, req_id));
        }
    };

    let dto = CreateApiTokenResponseDto::from(issued);
    if let Some(ref key) = idem_key {
        // NEVER persist plaintext_secret into idempotency_keys.response_body.
        let sanitized_body = json!({
            "token": dto.token,
            "plaintext_secret": "[REDACTED_ALREADY_ISSUED]",
        });
        complete_idempotency_guard(
            &state,
            &auth.principal,
            action_key,
            key,
            &req_digest_str,
            StatusCode::CREATED,
            &sanitized_body,
            &req_id,
        )
        .await?;
    }

    Ok(no_store_json_response(StatusCode::CREATED, dto, &req_id))
}

async fn rotate_api_token(
    C11Svc(state): C11Svc,
    auth: AuthContext,
    OptionalIdempotencyKey(idem_key): OptionalIdempotencyKey,
    Path(raw_id): Path<String>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let req_id = auth.request_id.clone();
    ensure_mfa_satisfied(&auth, &req_id)?;
    require_token_write_scope(&auth, &req_id)?;

    let token_id = parse_uuid_or_not_found(&raw_id, &req_id)?;
    let meta = extract_meta(&headers, &req_id);
    let action_key = "api_token.rotate";
    let req_digest_str =
        canonical_request_digest(action_key, Some(&token_id.to_string()), &json!({}))
            .map_err(|e| map_core_err(e, req_id.clone()))?;

    if let Some(ref key) = idem_key {
        if let Some(replay) = begin_idempotency_guard(
            &state,
            &auth.principal,
            action_key,
            key,
            &req_digest_str,
            &req_id,
        )
        .await?
        {
            return Ok(replay);
        }
    }

    let rotated = match state
        .service
        .rotate_api_token(&auth.principal, token_id, &meta)
        .await
    {
        Ok(ok) => ok,
        Err(err) => {
            if let Some(ref key) = idem_key {
                abort_idempotency_guard(&state, &auth.principal, action_key, key).await;
            }
            return Err(map_core_err(err, req_id));
        }
    };

    let dto = CreateApiTokenResponseDto::from(rotated);
    if let Some(ref key) = idem_key {
        let sanitized_body = json!({
            "token": dto.token,
            "plaintext_secret": "[REDACTED_ALREADY_ISSUED]",
        });
        complete_idempotency_guard(
            &state,
            &auth.principal,
            action_key,
            key,
            &req_digest_str,
            StatusCode::OK,
            &sanitized_body,
            &req_id,
        )
        .await?;
    }

    Ok(no_store_json_response(StatusCode::OK, dto, &req_id))
}

async fn revoke_api_token_delete(
    state: C11Svc,
    auth: AuthContext,
    idem: OptionalIdempotencyKey,
    path: Path<String>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    revoke_api_token_inner(state, auth, idem, path, headers).await
}

async fn revoke_api_token_post(
    state: C11Svc,
    auth: AuthContext,
    idem: OptionalIdempotencyKey,
    path: Path<String>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    revoke_api_token_inner(state, auth, idem, path, headers).await
}

async fn revoke_api_token_inner(
    C11Svc(state): C11Svc,
    auth: AuthContext,
    OptionalIdempotencyKey(idem_key): OptionalIdempotencyKey,
    Path(raw_id): Path<String>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let req_id = auth.request_id.clone();
    ensure_mfa_satisfied(&auth, &req_id)?;
    require_token_write_scope(&auth, &req_id)?;

    let token_id = parse_uuid_or_not_found(&raw_id, &req_id)?;
    let meta = extract_meta(&headers, &req_id);
    let action_key = "api_token.revoke";
    let req_digest_str =
        canonical_request_digest(action_key, Some(&token_id.to_string()), &json!({}))
            .map_err(|e| map_core_err(e, req_id.clone()))?;

    if let Some(ref key) = idem_key {
        if let Some(replay) = begin_idempotency_guard(
            &state,
            &auth.principal,
            action_key,
            key,
            &req_digest_str,
            &req_id,
        )
        .await?
        {
            return Ok(replay);
        }
    }

    let revoked = match state
        .service
        .revoke_api_token(&auth.principal, token_id, "user_revoked", &meta)
        .await
    {
        Ok(ok) => ok,
        Err(err) => {
            if let Some(ref key) = idem_key {
                abort_idempotency_guard(&state, &auth.principal, action_key, key).await;
            }
            return Err(map_core_err(err, req_id));
        }
    };

    let dto = ApiTokenItemDto::from(revoked);
    if let Some(ref key) = idem_key {
        let body_val = serde_json::to_value(&dto).unwrap_or(Value::Null);
        complete_idempotency_guard(
            &state,
            &auth.principal,
            action_key,
            key,
            &req_digest_str,
            StatusCode::OK,
            &body_val,
            &req_id,
        )
        .await?;
    }

    Ok(json_response(StatusCode::OK, dto, &req_id))
}

async fn issue_confirmation_token(
    C11Svc(state): C11Svc,
    auth: AuthContext,
    OptionalIdempotencyKey(idem_key): OptionalIdempotencyKey,
    headers: HeaderMap,
    body: Result<Json<ConfirmationIssueRequestDto>, JsonRejection>,
) -> Result<Response, ApiError> {
    let req_id = auth.request_id.clone();
    ensure_mfa_satisfied(&auth, &req_id)?;
    auth.require_role(&[Role::SuperAdmin, Role::Member])
        .map_err(|e| map_core_err(e, req_id.clone()))?;

    let payload = parse_json_body(body, &req_id)?;
    let meta = extract_meta(&headers, &req_id);
    let action_key = "auth.confirmation.issue";
    let req_digest_str = canonical_request_digest(
        action_key,
        None,
        &json!({
            "action": payload.action.trim(),
            "resources": payload.resources,
            "params_digest": payload.params_digest.trim(),
        }),
    )
    .map_err(|e| map_core_err(e, req_id.clone()))?;

    if let Some(ref key) = idem_key {
        if let Some(replay) = begin_idempotency_guard(
            &state,
            &auth.principal,
            action_key,
            key,
            &req_digest_str,
            &req_id,
        )
        .await?
        {
            return Ok(replay);
        }
    }

    let issued = match state
        .service
        .issue_confirmation(
            &auth.principal,
            IssueConfirmationInput {
                action: payload.action,
                resources: payload.resources,
                params_digest: payload.params_digest,
            },
            &meta,
        )
        .await
    {
        Ok(ok) => ok,
        Err(err) => {
            if let Some(ref key) = idem_key {
                abort_idempotency_guard(&state, &auth.principal, action_key, key).await;
            }
            return Err(map_core_err(err, req_id));
        }
    };

    let dto = ConfirmationIssueResponseDto::from(issued);
    if let Some(ref key) = idem_key {
        // NEVER persist confirmation_token plaintext into idempotency_keys.response_body.
        let sanitized_body = json!({
            "confirmation_token": "[REDACTED_ALREADY_ISSUED]",
            "principal_id": dto.principal_id,
            "expires_at": dto.expires_at,
            "single_use": dto.single_use,
            "bound_action": dto.bound_action,
            "bound_resources": dto.bound_resources,
            "params_digest": dto.params_digest,
        });
        complete_idempotency_guard(
            &state,
            &auth.principal,
            action_key,
            key,
            &req_digest_str,
            StatusCode::CREATED,
            &sanitized_body,
            &req_id,
        )
        .await?;
    }

    Ok(no_store_json_response(StatusCode::CREATED, dto, &req_id))
}

fn ensure_mfa_satisfied(auth: &AuthContext, req_id: &RequestId) -> Result<(), ApiError> {
    if !auth.principal.mfa_verified {
        return Err(ApiError::new(
            CoreError::new(
                ErrorCode::MfaRequired,
                "Super administrator must enroll TOTP or Passkey MFA before accessing this endpoint",
            ),
            req_id.clone(),
        )
        .with_status(StatusCode::FORBIDDEN)
        .with_code("MFA_ENROLLMENT_REQUIRED"));
    }
    Ok(())
}

fn require_token_read_scope(auth: &AuthContext, req_id: &RequestId) -> Result<(), ApiError> {
    if auth.principal.identity_type != AuthIdentityType::ApiToken {
        return Ok(());
    }
    let allowed = auth.principal.has_scope("tokens:read")
        || auth.principal.has_scope("tokens:write")
        || auth.principal.has_scope("read")
        || auth.principal.has_scope("write")
        || auth.principal.has_scope("admin");
    if allowed {
        Ok(())
    } else {
        Err(ApiError::new(
            CoreError::new(
                ErrorCode::Forbidden,
                "API token lacks required scope (tokens:read or read)",
            ),
            req_id.clone(),
        ))
    }
}

fn require_token_write_scope(auth: &AuthContext, req_id: &RequestId) -> Result<(), ApiError> {
    if auth.principal.identity_type != AuthIdentityType::ApiToken {
        return Ok(());
    }
    let allowed = auth.principal.has_scope("tokens:write")
        || auth.principal.has_scope("write")
        || auth.principal.has_scope("admin");
    if allowed {
        Ok(())
    } else {
        Err(ApiError::new(
            CoreError::new(
                ErrorCode::Forbidden,
                "API token lacks required scope (tokens:write or write)",
            ),
            req_id.clone(),
        ))
    }
}

fn parse_uuid_or_not_found(raw: &str, req_id: &RequestId) -> Result<Uuid, ApiError> {
    Uuid::parse_str(raw.trim())
        .map_err(|_| ApiError::not_found(req_id.clone(), "API token not found"))
}

fn parse_token_cursor(
    sort_by: ApiTokenSortBy,
    cursor: &KeysetCursor,
    req_id: &RequestId,
) -> Result<ApiTokenCursorKey, ApiError> {
    let tie_id = Uuid::parse_str(cursor.tie_id.trim()).map_err(|_| {
        ApiError::validation(
            req_id.clone(),
            "invalid pagination cursor tie_id",
            Vec::new(),
        )
    })?;

    match sort_by {
        ApiTokenSortBy::CreatedAt => {
            let s = cursor.sort_value.as_str().ok_or_else(|| {
                ApiError::validation(
                    req_id.clone(),
                    "invalid created_at cursor value",
                    Vec::new(),
                )
            })?;
            let ts = DateTime::parse_from_rfc3339(s)
                .map(|dt| dt.with_timezone(&Utc))
                .map_err(|_| {
                    ApiError::validation(
                        req_id.clone(),
                        "invalid RFC3339 timestamp in cursor",
                        Vec::new(),
                    )
                })?;
            Ok(ApiTokenCursorKey::CreatedAt(ts, tie_id))
        }
        ApiTokenSortBy::ExpiresAt => {
            let s = cursor.sort_value.as_str().ok_or_else(|| {
                ApiError::validation(
                    req_id.clone(),
                    "invalid expires_at cursor value",
                    Vec::new(),
                )
            })?;
            let ts = DateTime::parse_from_rfc3339(s)
                .map(|dt| dt.with_timezone(&Utc))
                .map_err(|_| {
                    ApiError::validation(
                        req_id.clone(),
                        "invalid RFC3339 timestamp in cursor",
                        Vec::new(),
                    )
                })?;
            Ok(ApiTokenCursorKey::ExpiresAt(ts, tie_id))
        }
        ApiTokenSortBy::Name => {
            let name = cursor
                .sort_value
                .as_str()
                .ok_or_else(|| {
                    ApiError::validation(req_id.clone(), "invalid name cursor value", Vec::new())
                })?
                .to_string();
            Ok(ApiTokenCursorKey::Name(name, tie_id))
        }
    }
}

async fn begin_idempotency_guard(
    state: &C11HttpState,
    principal: &AuthPrincipal,
    action_key: &str,
    idem_key: &IdempotencyKey,
    req_digest_str: &str,
    req_id: &RequestId,
) -> Result<Option<Response>, ApiError> {
    let now = state.service.clock().now_utc();
    if principal.role == Role::Readonly && !state.service.repo().has_system_pool() {
        let res = state
            .readonly_idem_fallback
            .check_or_acquire(
                principal.user_id,
                action_key,
                idem_key,
                req_digest_str,
                req_id.clone(),
                now,
            )
            .await?;
        return match res {
            IdempotencyResolution::Proceed => Ok(None),
            IdempotencyResolution::Replay(env) => {
                let mut resp = env.into_response();
                resp.headers_mut()
                    .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
                Ok(Some(resp))
            }
        };
    }

    let digest_bytes =
        digest_str_to_bytes(req_digest_str).map_err(|e| map_core_err(e, req_id.clone()))?;
    match state
        .service
        .repo()
        .begin_idempotency(principal, action_key, &idem_key.0, &digest_bytes, now)
        .await
        .map_err(|e| map_core_err(e, req_id.clone()))?
    {
        DbIdempotencyResolution::ProceedNew => Ok(None),
        DbIdempotencyResolution::Replay {
            http_status,
            response_body,
        } => {
            let status = StatusCode::from_u16(http_status).unwrap_or(StatusCode::OK);
            let mut resp = (status, Json(response_body)).into_response();
            set_request_id_header(resp.headers_mut(), req_id);
            resp.headers_mut().insert(
                X_IDEMPOTENCY_REPLAYED_HEADER,
                HeaderValue::from_static("true"),
            );
            resp.headers_mut()
                .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
            Ok(Some(resp))
        }
        DbIdempotencyResolution::ConflictDigestMismatch => Err(ApiError::conflict(
            req_id.clone(),
            "IDEMPOTENCY_KEY_CONFLICT",
            "Idempotency-Key already used with different request parameters",
        )),
        DbIdempotencyResolution::ConflictInProgress => Err(ApiError::conflict(
            req_id.clone(),
            "IDEMPOTENCY_KEY_CONFLICT",
            "request with this Idempotency-Key is already in progress",
        )),
    }
}

#[allow(clippy::too_many_arguments)]
async fn complete_idempotency_guard(
    state: &C11HttpState,
    principal: &AuthPrincipal,
    action_key: &str,
    idem_key: &IdempotencyKey,
    req_digest_str: &str,
    status: StatusCode,
    body: &Value,
    req_id: &RequestId,
) -> Result<(), ApiError> {
    let now = state.service.clock().now_utc();
    if principal.role == Role::Readonly && !state.service.repo().has_system_pool() {
        let _ = req_digest_str;
        state
            .readonly_idem_fallback
            .complete(
                principal.user_id,
                action_key,
                idem_key,
                status,
                body.clone(),
                now,
            )
            .await;
        return Ok(());
    }

    state
        .service
        .repo()
        .complete_idempotency(
            principal,
            action_key,
            &idem_key.0,
            status.as_u16(),
            body,
            now,
        )
        .await
        .map_err(|e| map_core_err(e, req_id.clone()))
}

async fn abort_idempotency_guard(
    state: &C11HttpState,
    principal: &AuthPrincipal,
    action_key: &str,
    idem_key: &IdempotencyKey,
) {
    if principal.role == Role::Readonly && !state.service.repo().has_system_pool() {
        state
            .readonly_idem_fallback
            .abort(principal.user_id, action_key, idem_key)
            .await;
        return;
    }
    let _ = state
        .service
        .repo()
        .abort_idempotency(principal, action_key, &idem_key.0)
        .await;
}

fn map_core_err(err: CoreError, request_id: RequestId) -> ApiError {
    if err.code == ErrorCode::RateLimited {
        let retry_secs = err
            .details
            .iter()
            .find(|d| d.field == "retry_after_secs")
            .and_then(|d| d.reason.parse::<u64>().ok())
            .unwrap_or(60);
        return ApiError::rate_limited(request_id, retry_secs, err.message);
    }
    ApiError::new(err, request_id)
}

fn parse_json_body<T>(
    res: Result<Json<T>, JsonRejection>,
    req_id: &RequestId,
) -> Result<T, ApiError> {
    match res {
        Ok(Json(val)) => Ok(val),
        Err(rej) => Err(ApiError::validation(
            req_id.clone(),
            format!("invalid JSON request body: {rej}"),
            Vec::new(),
        )),
    }
}

fn extract_ip(headers: &HeaderMap) -> Option<IpAddr> {
    if let Some(xff) = headers.get("x-forwarded-for").and_then(|v| v.to_str().ok()) {
        if let Some(first) = xff.split(',').next().map(str::trim) {
            if let Ok(ip) = first.parse::<IpAddr>() {
                return Some(ip);
            }
        }
    }
    headers
        .get("x-real-ip")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.trim().parse::<IpAddr>().ok())
}

fn extract_meta(headers: &HeaderMap, req_id: &RequestId) -> AccessRequestMeta {
    AccessRequestMeta {
        request_id: Some(req_id.0.clone()),
        source_ip: extract_ip(headers),
    }
}

fn json_response<T: Serialize>(status: StatusCode, body: T, req_id: &RequestId) -> Response {
    let mut resp = (status, Json(body)).into_response();
    set_request_id_header(resp.headers_mut(), req_id);
    resp
}

fn no_store_json_response<T: Serialize>(
    status: StatusCode,
    body: T,
    req_id: &RequestId,
) -> Response {
    let mut resp = json_response(status, body, req_id);
    resp.headers_mut()
        .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    resp
}
