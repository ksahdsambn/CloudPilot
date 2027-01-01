//! Task C01: Bootstrap, login, MFA, passkeys, sessions, invites, password reset, and user management routes.

use crate::common::{
    canonical_request_digest, compute_target_scope_digest, digest_str_to_bytes,
    extract_or_generate_request_id, set_request_id_header, ApiError, AppState, AuthAuthenticator,
    AuthContext, AuthRequestMetadata, AuthenticatedSession, ConfirmationToken, ExtractedRequestId,
    OptionalIdempotencyKey, PaginatedResponse, PaginationParams, PresentedCredential,
    SESSION_COOKIE_NAME, X_REQUEST_ID_HEADER,
};
use crate::routes::c12::{sync_outcome_to_response, C12CommandDeps};
use async_trait::async_trait;
use axum::{
    body::Body,
    extract::{
        rejection::{JsonRejection, QueryRejection},
        FromRequestParts, Path, Query, Request, State,
    },
    http::{
        header::{CACHE_CONTROL, SET_COOKIE, USER_AGENT},
        request::Parts,
        HeaderMap, HeaderValue, StatusCode,
    },
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::{delete, get, patch, post},
    Extension, Json, Router,
};
use cp_core::IdempotencyKey;
use cp_core::{
    vectors::canonical_params_digest, CoreError, CoreResult, ErrorCode, PageRequest, RequestId,
    ResourceGenerationRef, ResourceKind, Role, SessionId, UserId,
};
use cp_db::repos::c01::ListUsersQuery;
use cp_domain::identity::{
    AcceptInvitationRequestDto, BootstrapRequestDto, ChangePasswordRequestDto, CookieSameSite,
    CreateInvitationRequestDto, CreateUserRequestDto, IdentityConfig, IdentityService,
    IssuedSessionMaterial, LoginRequestDto, MfaVerifyRequestDto, PasskeyVerifyRequestDto,
    PasswordResetConfirmDto, PasswordResetRequestDto, ReauthRequestDto, RequestMeta,
    TotpConfirmRequestDto, UpdateUserRequestDto, UserPreferencesPatchDto,
};
use cp_jobs::commands::{PgCommandBus, SyncCommandSpec};
use serde::Deserialize;
use serde_json::{json, Value};
use std::net::IpAddr;
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc,
};
use uuid::Uuid;

#[derive(Clone)]
pub struct C01HttpState {
    pub service: Arc<IdentityService>,
    bootstrapped: Arc<AtomicBool>,
}

impl std::fmt::Debug for C01HttpState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("C01HttpState")
            .field("bootstrapped", &self.bootstrapped.load(Ordering::Relaxed))
            .finish()
    }
}

impl C01HttpState {
    #[must_use]
    pub fn new(service: Arc<IdentityService>) -> Self {
        Self {
            service,
            bootstrapped: Arc::new(AtomicBool::new(false)),
        }
    }

    #[must_use]
    pub fn with_bootstrapped_flag(mut self, flag: Arc<AtomicBool>) -> Self {
        self.bootstrapped = flag;
        self
    }

    #[must_use]
    pub fn authenticator(&self) -> Arc<dyn AuthAuthenticator> {
        Arc::new(C01Authenticator::new(Arc::clone(&self.service)))
    }

    #[must_use]
    pub fn is_bootstrapped(&self) -> bool {
        self.bootstrapped.load(Ordering::Acquire)
    }

    pub fn mark_bootstrapped(&self) {
        self.bootstrapped.store(true, Ordering::Release);
    }
}

#[derive(Clone)]
pub struct C01Authenticator {
    service: Arc<IdentityService>,
}

impl C01Authenticator {
    #[must_use]
    pub fn new(service: Arc<IdentityService>) -> Self {
        Self { service }
    }
}

#[async_trait]
impl AuthAuthenticator for C01Authenticator {
    async fn authenticate(
        &self,
        credential: &PresentedCredential,
        meta: &AuthRequestMetadata,
    ) -> CoreResult<AuthenticatedSession> {
        let req_meta = RequestMeta {
            request_id: Some(meta.request_id.0.clone()),
            source_ip: meta.source_ip,
            user_agent: meta.user_agent.clone().unwrap_or_default(),
        };
        match credential {
            PresentedCredential::SessionCookie { session_token, .. } => {
                let (principal, csrf_token) = self
                    .service
                    .authenticate_session_token(session_token, &req_meta)
                    .await?;
                Ok(AuthenticatedSession {
                    principal,
                    csrf_token: Some(csrf_token),
                })
            }
            PresentedCredential::BearerToken(raw_token) => {
                let principal = self
                    .service
                    .authenticate_api_token(raw_token, &req_meta)
                    .await?;
                Ok(AuthenticatedSession {
                    principal,
                    csrf_token: None,
                })
            }
        }
    }
}

struct C01Svc(Arc<C01HttpState>);

impl<S> FromRequestParts<S> for C01Svc
where
    S: Send + Sync,
{
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, _state: &S) -> Result<Self, Self::Rejection> {
        let request_id = parts
            .extensions
            .get::<RequestId>()
            .cloned()
            .unwrap_or_else(|| extract_or_generate_request_id(&parts.headers));

        parts
            .extensions
            .get::<Arc<C01HttpState>>()
            .cloned()
            .map(Self)
            .ok_or_else(|| ApiError::internal(request_id))
    }
}

/// Uninitialized bootstrap gate middleware: before the first `super_admin` exists,
/// ONLY health/readiness and bootstrap endpoints are accessible.
pub async fn bootstrap_gate_middleware(req: Request<Body>, next: Next) -> Response {
    let Some(c01_state) = req.extensions().get::<Arc<C01HttpState>>().cloned() else {
        return next.run(req).await;
    };

    if c01_state.is_bootstrapped() {
        return next.run(req).await;
    }

    let path = req.uri().path();
    let allowed = is_pre_bootstrap_allowed_path(path);
    if allowed {
        return next.run(req).await;
    }

    match c01_state.service.get_bootstrap_status().await {
        Ok(st) if st.bootstrapped => {
            c01_state.mark_bootstrapped();
            next.run(req).await
        }
        Ok(_) => {
            let req_id = req
                .extensions()
                .get::<RequestId>()
                .cloned()
                .unwrap_or_else(|| extract_or_generate_request_id(req.headers()));
            ApiError::new(
                CoreError::new(
                    ErrorCode::NotBootstrapped,
                    "CloudPilot is not initialized yet; complete first-admin bootstrap",
                ),
                req_id,
            )
            .into_response()
        }
        Err(err) => {
            let req_id = req
                .extensions()
                .get::<RequestId>()
                .cloned()
                .unwrap_or_else(|| extract_or_generate_request_id(req.headers()));
            ApiError::new(err, req_id).into_response()
        }
    }
}

fn is_pre_bootstrap_allowed_path(path: &str) -> bool {
    matches!(
        path,
        "/healthz"
            | "/readyz"
            | "/api/v1/system/health/live"
            | "/api/v1/system/health/ready"
            | "/system/health/live"
            | "/system/health/ready"
            | "/api/v1/auth/bootstrap"
            | "/api/v1/auth/bootstrap/status"
            | "/auth/bootstrap"
            | "/auth/bootstrap/status"
    )
}

/// Optional global middleware for C13/runtime wiring to enforce mandatory `super_admin` MFA
/// enrollment across all non-enrollment endpoints.
pub async fn mfa_enforcement_middleware(
    State(app_state): State<AppState>,
    req: Request<Body>,
    next: Next,
) -> Response {
    let path = req.uri().path();
    if is_mfa_enrollment_exempt_path(path) {
        return next.run(req).await;
    }

    let req_id = req
        .extensions()
        .get::<RequestId>()
        .cloned()
        .unwrap_or_else(|| extract_or_generate_request_id(req.headers()));

    if let Some(auth) = req.extensions().get::<AuthContext>() {
        if let Err(err) = ensure_mfa_satisfied(auth, &req_id) {
            return err.into_response();
        }
        return next.run(req).await;
    }

    if let Some(cred) = crate::common::extract_presented_credential(req.headers()) {
        if let Some(ref authenticator) = app_state.authenticator {
            let meta = AuthRequestMetadata {
                request_id: req_id.clone(),
                source_ip: extract_ip(req.headers()),
                user_agent: req
                    .headers()
                    .get(USER_AGENT)
                    .and_then(|v| v.to_str().ok())
                    .map(ToString::to_string),
            };
            if let Ok(sess) = authenticator.authenticate(&cred, &meta).await {
                if !sess.principal.mfa_verified {
                    return ApiError::new(
                        CoreError::new(
                            ErrorCode::MfaRequired,
                            "Super administrator must enroll TOTP or Passkey MFA before accessing this resource",
                        ),
                        req_id,
                    )
                    .with_status(StatusCode::FORBIDDEN)
                    .with_code("MFA_ENROLLMENT_REQUIRED")
                    .into_response();
                }
            }
        }
    }

    next.run(req).await
}

fn is_mfa_enrollment_exempt_path(path: &str) -> bool {
    is_pre_bootstrap_allowed_path(path)
        || matches!(
            path,
            "/api/v1/auth/login"
                | "/auth/login"
                | "/api/v1/auth/mfa/verify"
                | "/auth/mfa/verify"
                | "/api/v1/auth/passkey/login/options"
                | "/auth/passkey/login/options"
                | "/api/v1/auth/passkey/login/verify"
                | "/auth/passkey/login/verify"
                | "/api/v1/auth/logout"
                | "/auth/logout"
                | "/api/v1/auth/me"
                | "/auth/me"
                | "/api/v1/auth/mfa/totp/setup"
                | "/auth/mfa/totp/setup"
                | "/api/v1/auth/mfa/totp/confirm"
                | "/auth/mfa/totp/confirm"
                | "/api/v1/auth/passkeys/register/options"
                | "/auth/passkeys/register/options"
                | "/api/v1/auth/passkeys/register/verify"
                | "/auth/passkeys/register/verify"
                | "/api/v1/auth/password/reset-request"
                | "/auth/password/reset-request"
                | "/api/v1/auth/password/reset-confirm"
                | "/auth/password/reset-confirm"
                | "/api/v1/invitations/accept"
                | "/invitations/accept"
        )
}

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/auth/bootstrap/status", get(get_bootstrap_status))
        .route("/auth/bootstrap", post(bootstrap_admin))
        .route("/auth/login", post(login))
        .route("/auth/mfa/verify", post(verify_mfa_login))
        .route("/auth/passkey/login/options", post(passkey_login_options))
        .route("/auth/passkey/login/verify", post(passkey_login_verify))
        .route("/auth/logout", post(logout))
        .route("/auth/password/reset-request", post(request_password_reset))
        .route("/auth/password/reset-confirm", post(confirm_password_reset))
        .route("/auth/me", get(get_current_user))
        .route("/auth/me/preferences", patch(update_my_preferences))
        .route("/auth/me/password", post(change_my_password))
        .route("/auth/reauth", post(reauthenticate))
        .route("/auth/mfa/totp/setup", post(setup_totp))
        .route("/auth/mfa/totp/confirm", post(confirm_totp))
        .route("/auth/mfa/totp", delete(disable_totp))
        .route(
            "/auth/mfa/recovery-codes/regenerate",
            post(regenerate_recovery_codes),
        )
        .route("/auth/passkeys", get(list_passkeys))
        .route(
            "/auth/passkeys/register/options",
            post(passkey_register_options),
        )
        .route(
            "/auth/passkeys/register/verify",
            post(passkey_register_verify),
        )
        .route("/auth/passkeys/{id}", delete(delete_passkey))
        .route("/auth/sessions", get(list_my_sessions))
        .route("/auth/sessions/revoke-all", post(revoke_all_other_sessions))
        .route("/auth/sessions/{id}", delete(revoke_session))
        .route("/users", get(list_users).post(create_user))
        .route("/users/{id}", get(get_user).patch(update_user))
        .route("/users/{id}/disable", post(disable_user))
        .route("/users/{id}/enable", post(enable_user))
        .route("/users/{id}/force-logout", post(force_logout_user))
        .route(
            "/users/{id}/password-reset",
            post(admin_reset_user_password),
        )
        .route(
            "/invitations",
            get(list_invitations).post(create_invitation),
        )
        .route("/invitations/{id}/revoke", post(revoke_invitation))
        .route("/invitations/accept", post(accept_invitation))
        .layer(middleware::from_fn(bootstrap_gate_middleware))
}

pub fn router_with_state(c01_state: Arc<C01HttpState>) -> Router<AppState> {
    router().layer(Extension(c01_state))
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

fn extract_meta(headers: &HeaderMap, req_id: &RequestId) -> RequestMeta {
    RequestMeta {
        request_id: Some(req_id.0.clone()),
        source_ip: extract_ip(headers),
        user_agent: headers
            .get(USER_AGENT)
            .and_then(|v| v.to_str().ok())
            .unwrap_or_default()
            .to_string(),
    }
}

fn build_session_cookie_header(token: &str, max_age_secs: i64, cfg: &IdentityConfig) -> String {
    let secure_attr = if cfg.cookie_secure { "; Secure" } else { "" };
    let same_site = match cfg.cookie_same_site {
        CookieSameSite::Lax => "Lax",
        CookieSameSite::Strict => "Strict",
    };
    format!(
        "{SESSION_COOKIE_NAME}={token}; Path=/; Max-Age={max_age_secs}; HttpOnly{secure_attr}; SameSite={same_site}"
    )
}

fn build_clear_session_cookie_header(cfg: &IdentityConfig) -> String {
    let secure_attr = if cfg.cookie_secure { "; Secure" } else { "" };
    let same_site = match cfg.cookie_same_site {
        CookieSameSite::Lax => "Lax",
        CookieSameSite::Strict => "Strict",
    };
    format!(
        "{SESSION_COOKIE_NAME}=; Path=/; Max-Age=0; HttpOnly{secure_attr}; SameSite={same_site}"
    )
}

fn attach_session_cookie(
    headers: &mut HeaderMap,
    issued: Option<&IssuedSessionMaterial>,
    cfg: &IdentityConfig,
) {
    if let Some(mat) = issued {
        let cookie_val =
            build_session_cookie_header(mat.session_token.as_str(), cfg.session_ttl_secs, cfg);
        if let Ok(hv) = HeaderValue::from_str(&cookie_val) {
            headers.append(SET_COOKIE, hv);
        }
    }
}

fn json_response<T: serde::Serialize>(status: StatusCode, body: T, req_id: &RequestId) -> Response {
    let mut resp = (status, Json(body)).into_response();
    set_request_id_header(resp.headers_mut(), req_id);
    resp
}

fn no_store_json_response<T: serde::Serialize>(
    status: StatusCode,
    body: T,
    req_id: &RequestId,
) -> Response {
    let mut resp = json_response(status, body, req_id);
    resp.headers_mut().insert(
        CACHE_CONTROL,
        HeaderValue::from_static("no-store, no-cache, must-revalidate"),
    );
    resp
}

fn parse_uuid_param(raw: &str, req_id: &RequestId, label: &str) -> Result<Uuid, ApiError> {
    Uuid::parse_str(raw.trim()).map_err(|_| {
        ApiError::validation(
            req_id.clone(),
            format!("invalid {label} UUID identifier"),
            Vec::new(),
        )
    })
}

async fn get_bootstrap_status(
    C01Svc(state): C01Svc,
    ExtractedRequestId(req_id): ExtractedRequestId,
) -> Result<Response, ApiError> {
    let status = state
        .service
        .get_bootstrap_status()
        .await
        .map_err(|e| map_core_err(e, req_id.clone()))?;
    if status.bootstrapped {
        state.mark_bootstrapped();
    }
    Ok(json_response(StatusCode::OK, status, &req_id))
}

fn resolve_c01_bus(
    maybe_c12: Option<Extension<C12CommandDeps>>,
    state: &C01HttpState,
) -> Option<Arc<PgCommandBus>> {
    if let Some(Extension(c12)) = maybe_c12 {
        return Some(c12.bus);
    }
    state.service.repo().system_pool().map(|sys| {
        Arc::new(PgCommandBus::new(
            state.service.repo().pool().clone(),
            sys.clone(),
        ))
    })
}

#[allow(clippy::too_many_arguments)]
async fn run_c01_bus_mutation<T, F, Fut>(
    maybe_c12: Option<Extension<C12CommandDeps>>,
    state: &C01HttpState,
    auth: &AuthContext,
    idem_key: Option<IdempotencyKey>,
    action: &str,
    target: Option<&str>,
    digest_params: &Value,
    beneficiary_user_id: Option<UserId>,
    bypass_maintenance_gate: bool,
    allow_readonly_self_service: bool,
    accepted_api_scopes: Vec<&'static str>,
    no_store: bool,
    op: F,
) -> Result<Response, ApiError>
where
    T: serde::Serialize + Send,
    F: FnOnce() -> Fut + Send,
    Fut: std::future::Future<Output = CoreResult<(u16, T)>> + Send,
{
    let req_id = auth.request_id.clone();
    let Some(bus) = resolve_c01_bus(maybe_c12, state) else {
        let (status, val) = op().await.map_err(|e| map_core_err(e, req_id.clone()))?;
        let st = StatusCode::from_u16(status).unwrap_or(StatusCode::OK);
        return Ok(if no_store {
            no_store_json_response(st, val, &req_id)
        } else {
            json_response(st, val, &req_id)
        });
    };

    let digest_str = canonical_request_digest(action, target, digest_params)
        .map_err(|e| map_core_err(e, req_id.clone()))?;
    let request_digest =
        digest_str_to_bytes(&digest_str).map_err(|e| map_core_err(e, req_id.clone()))?;

    let spec = SyncCommandSpec {
        principal: auth.principal.clone(),
        request_id: req_id.clone(),
        idempotency_key: idem_key,
        action: action.to_string(),
        request_digest,
        cloud_account_id: None,
        beneficiary_user_id,
        region: None,
        source_ip: auth.source_ip,
        bypass_maintenance_gate,
        allow_readonly_self_service,
        accepted_api_scopes,
        audit_action: None,
    };

    let outcome = bus
        .execute_sync_command(spec, op)
        .await
        .map_err(|e| map_core_err(e, req_id.clone()))?;
    let mut resp = sync_outcome_to_response(outcome, &req_id);
    if no_store {
        resp.headers_mut().insert(
            CACHE_CONTROL,
            HeaderValue::from_static("no-store, no-cache, must-revalidate"),
        );
    }
    Ok(resp)
}

async fn bootstrap_admin(
    C01Svc(state): C01Svc,
    ExtractedRequestId(req_id): ExtractedRequestId,
    OptionalIdempotencyKey(_idem): OptionalIdempotencyKey,
    headers: HeaderMap,
    body: Result<Json<BootstrapRequestDto>, JsonRejection>,
) -> Result<Response, ApiError> {
    let payload = parse_json_body(body, &req_id)?;
    let meta = extract_meta(&headers, &req_id);
    let outcome = state
        .service
        .bootstrap_first_admin_with_session(&payload, &meta)
        .await
        .map_err(|e| map_core_err(e, req_id.clone()))?;
    state.mark_bootstrapped();
    let mut resp = no_store_json_response(StatusCode::CREATED, outcome.response, &req_id);
    attach_session_cookie(
        resp.headers_mut(),
        outcome.issued_session.as_ref(),
        state.service.config(),
    );
    Ok(resp)
}

async fn login(
    C01Svc(state): C01Svc,
    ExtractedRequestId(req_id): ExtractedRequestId,
    headers: HeaderMap,
    body: Result<Json<LoginRequestDto>, JsonRejection>,
) -> Result<Response, ApiError> {
    let payload = parse_json_body(body, &req_id)?;
    let meta = extract_meta(&headers, &req_id);
    let outcome = state
        .service
        .login(&payload, &meta)
        .await
        .map_err(|e| map_core_err(e, req_id.clone()))?;
    let mut resp = no_store_json_response(StatusCode::OK, outcome.response, &req_id);
    attach_session_cookie(
        resp.headers_mut(),
        outcome.issued_session.as_ref(),
        state.service.config(),
    );
    Ok(resp)
}

async fn verify_mfa_login(
    C01Svc(state): C01Svc,
    ExtractedRequestId(req_id): ExtractedRequestId,
    OptionalIdempotencyKey(_idem): OptionalIdempotencyKey,
    headers: HeaderMap,
    body: Result<Json<MfaVerifyRequestDto>, JsonRejection>,
) -> Result<Response, ApiError> {
    let payload = parse_json_body(body, &req_id)?;
    let meta = extract_meta(&headers, &req_id);
    let outcome = state
        .service
        .verify_mfa_login(&payload, &meta)
        .await
        .map_err(|e| map_core_err(e, req_id.clone()))?;
    let mut resp = no_store_json_response(StatusCode::OK, outcome.response, &req_id);
    attach_session_cookie(
        resp.headers_mut(),
        outcome.issued_session.as_ref(),
        state.service.config(),
    );
    Ok(resp)
}

#[derive(Debug, Default, Deserialize)]
struct PasskeyLoginOptionsQuery {
    identifier: Option<String>,
}

async fn passkey_login_options(
    C01Svc(state): C01Svc,
    ExtractedRequestId(req_id): ExtractedRequestId,
    OptionalIdempotencyKey(_idem): OptionalIdempotencyKey,
    Query(query): Query<PasskeyLoginOptionsQuery>,
) -> Result<Response, ApiError> {
    let opts = state
        .service
        .passkey_login_options(query.identifier.as_deref())
        .await
        .map_err(|e| map_core_err(e, req_id.clone()))?;
    Ok(no_store_json_response(StatusCode::OK, opts, &req_id))
}

async fn passkey_login_verify(
    C01Svc(state): C01Svc,
    ExtractedRequestId(req_id): ExtractedRequestId,
    OptionalIdempotencyKey(_idem): OptionalIdempotencyKey,
    headers: HeaderMap,
    body: Result<Json<PasskeyVerifyRequestDto>, JsonRejection>,
) -> Result<Response, ApiError> {
    let payload = parse_json_body(body, &req_id)?;
    let meta = extract_meta(&headers, &req_id);
    let outcome = state
        .service
        .passkey_login_verify(&payload, &meta)
        .await
        .map_err(|e| map_core_err(e, req_id.clone()))?;
    let mut resp = no_store_json_response(StatusCode::OK, outcome.response, &req_id);
    attach_session_cookie(
        resp.headers_mut(),
        outcome.issued_session.as_ref(),
        state.service.config(),
    );
    Ok(resp)
}

async fn logout(
    C01Svc(state): C01Svc,
    maybe_c12: Option<Extension<C12CommandDeps>>,
    auth: AuthContext,
) -> Result<Response, ApiError> {
    let svc = Arc::clone(&state.service);
    let principal = auth.principal.clone();
    let mut resp = run_c01_bus_mutation(
        maybe_c12,
        &state,
        &auth,
        None,
        "auth.logout",
        None,
        &json!({}),
        Some(auth.principal.user_id),
        true,
        true,
        vec![],
        false,
        move || async move {
            svc.logout(&principal).await?;
            Ok((StatusCode::OK.as_u16(), json!({ "ok": true })))
        },
    )
    .await?;
    let clear_val = build_clear_session_cookie_header(state.service.config());
    if let Ok(hv) = HeaderValue::from_str(&clear_val) {
        resp.headers_mut().append(SET_COOKIE, hv);
    }
    Ok(resp)
}

async fn request_password_reset(
    C01Svc(state): C01Svc,
    ExtractedRequestId(req_id): ExtractedRequestId,
    OptionalIdempotencyKey(_idem): OptionalIdempotencyKey,
    headers: HeaderMap,
    body: Result<Json<PasswordResetRequestDto>, JsonRejection>,
) -> Result<Response, ApiError> {
    let payload = parse_json_body(body, &req_id)?;
    let meta = extract_meta(&headers, &req_id);
    let _issued = state
        .service
        .request_password_reset(&payload, &meta)
        .await
        .map_err(|e| map_core_err(e, req_id.clone()))?;
    Ok(json_response(
        StatusCode::ACCEPTED,
        json!({ "accepted": true }),
        &req_id,
    ))
}

async fn confirm_password_reset(
    C01Svc(state): C01Svc,
    ExtractedRequestId(req_id): ExtractedRequestId,
    OptionalIdempotencyKey(_idem): OptionalIdempotencyKey,
    headers: HeaderMap,
    body: Result<Json<PasswordResetConfirmDto>, JsonRejection>,
) -> Result<Response, ApiError> {
    let payload = parse_json_body(body, &req_id)?;
    let meta = extract_meta(&headers, &req_id);
    state
        .service
        .confirm_password_reset(&payload, &meta)
        .await
        .map_err(|e| map_core_err(e, req_id.clone()))?;
    Ok(json_response(
        StatusCode::OK,
        json!({ "ok": true }),
        &req_id,
    ))
}

async fn get_current_user(
    C01Svc(state): C01Svc,
    auth: AuthContext,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let req_id = auth.request_id.clone();
    let mut profile = state
        .service
        .get_current_user(&auth.principal)
        .await
        .map_err(|e| map_core_err(e, req_id.clone()))?;
    if auth.principal.identity_type == cp_core::AuthIdentityType::Session {
        if let Some(PresentedCredential::SessionCookie { session_token, .. }) =
            crate::common::extract_presented_credential(&headers)
        {
            let req_meta = extract_meta(&headers, &req_id);
            if let Ok((_, csrf_token)) = state
                .service
                .authenticate_session_token(&session_token, &req_meta)
                .await
            {
                profile.csrf_token = Some(csrf_token);
            }
        }
    }
    Ok(no_store_json_response(StatusCode::OK, profile, &req_id))
}

async fn update_my_preferences(
    C01Svc(state): C01Svc,
    maybe_c12: Option<Extension<C12CommandDeps>>,
    auth: AuthContext,
    OptionalIdempotencyKey(idem): OptionalIdempotencyKey,
    body: Result<Json<UserPreferencesPatchDto>, JsonRejection>,
) -> Result<Response, ApiError> {
    let req_id = auth.request_id.clone();
    ensure_mfa_satisfied(&auth, &req_id)?;
    let payload = parse_json_body(body, &req_id)?;
    let digest_params = json!({
        "display_name": payload.display_name,
        "timezone": payload.timezone,
    });
    let svc = Arc::clone(&state.service);
    let principal = auth.principal.clone();
    run_c01_bus_mutation(
        maybe_c12,
        &state,
        &auth,
        idem,
        "auth.me.preferences",
        None,
        &digest_params,
        Some(auth.principal.user_id),
        false,
        true,
        vec![],
        false,
        move || async move {
            let profile = svc.update_my_preferences(&principal, &payload).await?;
            Ok((StatusCode::OK.as_u16(), profile))
        },
    )
    .await
}

async fn change_my_password(
    C01Svc(state): C01Svc,
    maybe_c12: Option<Extension<C12CommandDeps>>,
    auth: AuthContext,
    OptionalIdempotencyKey(idem): OptionalIdempotencyKey,
    body: Result<Json<ChangePasswordRequestDto>, JsonRejection>,
) -> Result<Response, ApiError> {
    let req_id = auth.request_id.clone();
    ensure_mfa_satisfied(&auth, &req_id)?;
    let payload = parse_json_body(body, &req_id)?;
    let svc = Arc::clone(&state.service);
    let principal = auth.principal.clone();
    run_c01_bus_mutation(
        maybe_c12,
        &state,
        &auth,
        idem,
        "auth.me.password",
        None,
        &json!({ "has_password_change": true }),
        Some(auth.principal.user_id),
        false,
        true,
        vec![],
        false,
        move || async move {
            svc.change_my_password(&principal, &payload).await?;
            Ok((StatusCode::OK.as_u16(), json!({ "ok": true })))
        },
    )
    .await
}

async fn reauthenticate(
    C01Svc(state): C01Svc,
    maybe_c12: Option<Extension<C12CommandDeps>>,
    auth: AuthContext,
    OptionalIdempotencyKey(idem): OptionalIdempotencyKey,
    headers: HeaderMap,
    body: Result<Json<ReauthRequestDto>, JsonRejection>,
) -> Result<Response, ApiError> {
    let req_id = auth.request_id.clone();
    ensure_mfa_satisfied(&auth, &req_id)?;
    let payload = parse_json_body(body, &req_id)?;
    let meta = extract_meta(&headers, &req_id);
    let svc = Arc::clone(&state.service);
    let principal = auth.principal.clone();
    run_c01_bus_mutation(
        maybe_c12,
        &state,
        &auth,
        idem,
        "auth.reauth",
        None,
        &json!({ "has_reauth": true }),
        Some(auth.principal.user_id),
        true,
        true,
        vec![],
        false,
        move || async move {
            let resp = svc.reauthenticate(&principal, &payload, &meta).await?;
            Ok((StatusCode::OK.as_u16(), resp))
        },
    )
    .await
}

async fn setup_totp(
    C01Svc(state): C01Svc,
    maybe_c12: Option<Extension<C12CommandDeps>>,
    auth: AuthContext,
    OptionalIdempotencyKey(idem): OptionalIdempotencyKey,
) -> Result<Response, ApiError> {
    let svc = Arc::clone(&state.service);
    let principal = auth.principal.clone();
    run_c01_bus_mutation(
        maybe_c12,
        &state,
        &auth,
        idem,
        "auth.mfa.totp.setup",
        None,
        &json!({}),
        Some(auth.principal.user_id),
        true,
        true,
        vec![],
        true,
        move || async move {
            let res = svc.setup_totp(&principal).await?;
            Ok((StatusCode::OK.as_u16(), res))
        },
    )
    .await
}

async fn confirm_totp(
    C01Svc(state): C01Svc,
    maybe_c12: Option<Extension<C12CommandDeps>>,
    auth: AuthContext,
    OptionalIdempotencyKey(idem): OptionalIdempotencyKey,
    body: Result<Json<TotpConfirmRequestDto>, JsonRejection>,
) -> Result<Response, ApiError> {
    let req_id = auth.request_id.clone();
    let payload = parse_json_body(body, &req_id)?;
    let svc = Arc::clone(&state.service);
    let principal = auth.principal.clone();
    run_c01_bus_mutation(
        maybe_c12,
        &state,
        &auth,
        idem,
        "auth.mfa.totp.confirm",
        None,
        &json!({ "has_setup_token": !payload.setup_token.is_empty() }),
        Some(auth.principal.user_id),
        true,
        true,
        vec![],
        false,
        move || async move {
            svc.confirm_totp(&principal, &payload).await?;
            Ok((StatusCode::OK.as_u16(), json!({ "totp_enabled": true })))
        },
    )
    .await
}

async fn disable_totp(
    C01Svc(state): C01Svc,
    maybe_c12: Option<Extension<C12CommandDeps>>,
    auth: AuthContext,
    OptionalIdempotencyKey(idem): OptionalIdempotencyKey,
) -> Result<Response, ApiError> {
    let req_id = auth.request_id.clone();
    ensure_mfa_satisfied(&auth, &req_id)?;
    auth.require_recent_reauth(state.service.clock().now_utc())
        .map_err(|e| map_core_err(e, req_id.clone()))?;
    let svc = Arc::clone(&state.service);
    let principal = auth.principal.clone();
    run_c01_bus_mutation(
        maybe_c12,
        &state,
        &auth,
        idem,
        "auth.mfa.totp.disable",
        None,
        &json!({}),
        Some(auth.principal.user_id),
        false,
        true,
        vec![],
        false,
        move || async move {
            svc.disable_totp(&principal).await?;
            Ok((StatusCode::OK.as_u16(), json!({ "totp_enabled": false })))
        },
    )
    .await
}

async fn regenerate_recovery_codes(
    C01Svc(state): C01Svc,
    maybe_c12: Option<Extension<C12CommandDeps>>,
    auth: AuthContext,
    OptionalIdempotencyKey(idem): OptionalIdempotencyKey,
) -> Result<Response, ApiError> {
    let req_id = auth.request_id.clone();
    ensure_mfa_satisfied(&auth, &req_id)?;
    auth.require_recent_reauth(state.service.clock().now_utc())
        .map_err(|e| map_core_err(e, req_id.clone()))?;
    let svc = Arc::clone(&state.service);
    let principal = auth.principal.clone();
    run_c01_bus_mutation(
        maybe_c12,
        &state,
        &auth,
        idem,
        "auth.mfa.recovery_codes.regenerate",
        None,
        &json!({}),
        Some(auth.principal.user_id),
        false,
        true,
        vec![],
        true,
        move || async move {
            let res = svc.regenerate_recovery_codes(&principal).await?;
            Ok((StatusCode::OK.as_u16(), res))
        },
    )
    .await
}

async fn list_passkeys(C01Svc(state): C01Svc, auth: AuthContext) -> Result<Response, ApiError> {
    let req_id = auth.request_id.clone();
    let list = state
        .service
        .list_passkeys(&auth.principal)
        .await
        .map_err(|e| map_core_err(e, req_id.clone()))?;
    Ok(json_response(StatusCode::OK, list, &req_id))
}

async fn passkey_register_options(
    C01Svc(state): C01Svc,
    maybe_c12: Option<Extension<C12CommandDeps>>,
    auth: AuthContext,
    OptionalIdempotencyKey(idem): OptionalIdempotencyKey,
) -> Result<Response, ApiError> {
    let svc = Arc::clone(&state.service);
    let principal = auth.principal.clone();
    run_c01_bus_mutation(
        maybe_c12,
        &state,
        &auth,
        idem,
        "auth.passkeys.register.options",
        None,
        &json!({}),
        Some(auth.principal.user_id),
        true,
        true,
        vec![],
        true,
        move || async move {
            let res = svc.passkey_register_options(&principal).await?;
            Ok((StatusCode::OK.as_u16(), res))
        },
    )
    .await
}

async fn passkey_register_verify(
    C01Svc(state): C01Svc,
    maybe_c12: Option<Extension<C12CommandDeps>>,
    auth: AuthContext,
    OptionalIdempotencyKey(idem): OptionalIdempotencyKey,
    body: Result<Json<PasskeyVerifyRequestDto>, JsonRejection>,
) -> Result<Response, ApiError> {
    let req_id = auth.request_id.clone();
    let payload = parse_json_body(body, &req_id)?;
    let digest_params = json!({
        "challenge_id": payload.challenge_id,
        "label": payload.label,
    });
    let svc = Arc::clone(&state.service);
    let principal = auth.principal.clone();
    run_c01_bus_mutation(
        maybe_c12,
        &state,
        &auth,
        idem,
        "auth.passkeys.register.verify",
        None,
        &digest_params,
        Some(auth.principal.user_id),
        true,
        true,
        vec![],
        false,
        move || async move {
            let item = svc.passkey_register_verify(&principal, &payload).await?;
            Ok((StatusCode::CREATED.as_u16(), item))
        },
    )
    .await
}

async fn delete_passkey(
    C01Svc(state): C01Svc,
    maybe_c12: Option<Extension<C12CommandDeps>>,
    auth: AuthContext,
    OptionalIdempotencyKey(idem): OptionalIdempotencyKey,
    Path(id_raw): Path<String>,
) -> Result<Response, ApiError> {
    let req_id = auth.request_id.clone();
    ensure_mfa_satisfied(&auth, &req_id)?;
    auth.require_recent_reauth(state.service.clock().now_utc())
        .map_err(|e| map_core_err(e, req_id.clone()))?;
    let passkey_id = parse_uuid_param(&id_raw, &req_id, "passkey")?;
    let svc = Arc::clone(&state.service);
    let principal = auth.principal.clone();
    let target = passkey_id.to_string();
    run_c01_bus_mutation(
        maybe_c12,
        &state,
        &auth,
        idem,
        "auth.passkeys.delete",
        Some(&target),
        &json!({}),
        Some(auth.principal.user_id),
        false,
        true,
        vec![],
        false,
        move || async move {
            svc.delete_passkey(&principal, passkey_id).await?;
            Ok((StatusCode::OK.as_u16(), json!({ "deleted": true })))
        },
    )
    .await
}

async fn list_my_sessions(C01Svc(state): C01Svc, auth: AuthContext) -> Result<Response, ApiError> {
    let req_id = auth.request_id.clone();
    ensure_mfa_satisfied(&auth, &req_id)?;
    let list = state
        .service
        .list_my_sessions(&auth.principal)
        .await
        .map_err(|e| map_core_err(e, req_id.clone()))?;
    Ok(json_response(StatusCode::OK, list, &req_id))
}

async fn revoke_session(
    C01Svc(state): C01Svc,
    maybe_c12: Option<Extension<C12CommandDeps>>,
    auth: AuthContext,
    OptionalIdempotencyKey(idem): OptionalIdempotencyKey,
    Path(id_raw): Path<String>,
) -> Result<Response, ApiError> {
    let req_id = auth.request_id.clone();
    ensure_mfa_satisfied(&auth, &req_id)?;
    let session_uuid = parse_uuid_param(&id_raw, &req_id, "session")?;
    let svc = Arc::clone(&state.service);
    let principal = auth.principal.clone();
    let target = session_uuid.to_string();
    run_c01_bus_mutation(
        maybe_c12,
        &state,
        &auth,
        idem,
        "auth.sessions.revoke",
        Some(&target),
        &json!({}),
        Some(auth.principal.user_id),
        false,
        true,
        vec![],
        false,
        move || async move {
            svc.revoke_my_session(&principal, SessionId(session_uuid))
                .await?;
            Ok((StatusCode::OK.as_u16(), json!({ "revoked": true })))
        },
    )
    .await
}

async fn revoke_all_other_sessions(
    C01Svc(state): C01Svc,
    maybe_c12: Option<Extension<C12CommandDeps>>,
    auth: AuthContext,
    OptionalIdempotencyKey(idem): OptionalIdempotencyKey,
) -> Result<Response, ApiError> {
    let req_id = auth.request_id.clone();
    ensure_mfa_satisfied(&auth, &req_id)?;
    let svc = Arc::clone(&state.service);
    let principal = auth.principal.clone();
    run_c01_bus_mutation(
        maybe_c12,
        &state,
        &auth,
        idem,
        "auth.sessions.revoke_all",
        None,
        &json!({}),
        Some(auth.principal.user_id),
        false,
        true,
        vec![],
        false,
        move || async move {
            let count = svc.revoke_all_other_sessions(&principal).await?;
            Ok((StatusCode::OK.as_u16(), json!({ "revoked_count": count })))
        },
    )
    .await
}

#[derive(Debug, Default, Deserialize)]
struct ListUsersFilterQuery {
    role: Option<Role>,
    disabled: Option<bool>,
}

async fn list_users(
    C01Svc(state): C01Svc,
    auth: AuthContext,
    page: PaginationParams,
    filter_res: Result<Query<ListUsersFilterQuery>, QueryRejection>,
) -> Result<Response, ApiError> {
    let req_id = auth.request_id.clone();
    auth.require_super_admin()
        .map_err(|e| map_core_err(e, req_id.clone()))?;
    ensure_mfa_satisfied(&auth, &req_id)?;

    let filter = match filter_res {
        Ok(Query(f)) => f,
        Err(rej) => {
            return Err(ApiError::validation(
                req_id,
                format!("invalid user list query parameters: {rej}"),
                Vec::new(),
            ))
        }
    };

    let (items, pagination) = state
        .service
        .list_users(
            &auth.principal,
            ListUsersQuery {
                page: PageRequest {
                    limit: page.limit,
                    cursor: page.cursor,
                    sort_by: page.sort_by,
                    sort_dir: Some(page.sort_dir),
                },
                role: filter.role,
                disabled: filter.disabled,
            },
        )
        .await
        .map_err(|e| map_core_err(e, req_id.clone()))?;

    let body = PaginatedResponse { items, pagination };
    Ok(json_response(StatusCode::OK, body, &req_id))
}

async fn create_user(
    C01Svc(state): C01Svc,
    maybe_c12: Option<Extension<C12CommandDeps>>,
    auth: AuthContext,
    OptionalIdempotencyKey(idem): OptionalIdempotencyKey,
    headers: HeaderMap,
    body: Result<Json<CreateUserRequestDto>, JsonRejection>,
) -> Result<Response, ApiError> {
    let req_id = auth.request_id.clone();
    auth.require_super_admin()
        .map_err(|e| map_core_err(e, req_id.clone()))?;
    ensure_mfa_satisfied(&auth, &req_id)?;
    let payload = parse_json_body(body, &req_id)?;
    let meta = extract_meta(&headers, &req_id);
    let digest_params = json!({
        "username": payload.username,
        "email": payload.email,
        "role": payload.role,
        "display_name": payload.display_name,
        "timezone": payload.timezone,
        "expires_at": payload.expires_at,
    });
    let svc = Arc::clone(&state.service);
    let principal = auth.principal.clone();
    run_c01_bus_mutation(
        maybe_c12,
        &state,
        &auth,
        idem,
        "user.create",
        None,
        &digest_params,
        None,
        false,
        false,
        vec!["users:write", "admin", "*"],
        false,
        move || async move {
            let created = svc.create_user(&principal, &payload, &meta).await?;
            Ok((StatusCode::CREATED.as_u16(), created))
        },
    )
    .await
}

async fn get_user(
    C01Svc(state): C01Svc,
    auth: AuthContext,
    Path(id_raw): Path<String>,
) -> Result<Response, ApiError> {
    let req_id = auth.request_id.clone();
    auth.require_super_admin()
        .map_err(|e| map_core_err(e, req_id.clone()))?;
    ensure_mfa_satisfied(&auth, &req_id)?;
    let uid = parse_uuid_param(&id_raw, &req_id, "user")?;
    let user = state
        .service
        .get_user(&auth.principal, UserId(uid))
        .await
        .map_err(|e| map_core_err(e, req_id.clone()))?;
    Ok(json_response(StatusCode::OK, user, &req_id))
}

#[allow(clippy::too_many_arguments)]
async fn update_user(
    C01Svc(state): C01Svc,
    maybe_c12: Option<Extension<C12CommandDeps>>,
    auth: AuthContext,
    OptionalIdempotencyKey(idem): OptionalIdempotencyKey,
    ConfirmationToken(confirm_token): ConfirmationToken,
    headers: HeaderMap,
    Path(id_raw): Path<String>,
    body: Result<Json<Value>, JsonRejection>,
) -> Result<Response, ApiError> {
    let req_id = auth.request_id.clone();
    auth.require_super_admin()
        .map_err(|e| map_core_err(e, req_id.clone()))?;
    ensure_mfa_satisfied(&auth, &req_id)?;
    auth.require_recent_reauth(state.service.clock().now_utc())
        .map_err(|e| map_core_err(e, req_id.clone()))?;

    let uid = parse_uuid_param(&id_raw, &req_id, "user")?;
    let raw_val = parse_json_body(body, &req_id)?;
    let payload: UpdateUserRequestDto = serde_json::from_value(raw_val.clone()).map_err(|e| {
        ApiError::validation(
            req_id.clone(),
            format!("invalid UpdateUserRequest: {e}"),
            Vec::new(),
        )
    })?;

    let scope_digest_str = compute_target_scope_digest(&[ResourceGenerationRef {
        resource_type: ResourceKind::User,
        resource_id: uid.to_string(),
        generation: 1,
    }])
    .map_err(|e| map_core_err(e, req_id.clone()))?;
    let params_digest_str =
        canonical_params_digest(&raw_val).map_err(|e| map_core_err(e, req_id.clone()))?;
    let scope_bytes =
        digest_str_to_bytes(&scope_digest_str).map_err(|e| map_core_err(e, req_id.clone()))?;
    let params_bytes =
        digest_str_to_bytes(&params_digest_str).map_err(|e| map_core_err(e, req_id.clone()))?;

    let meta = extract_meta(&headers, &req_id);
    let svc = Arc::clone(&state.service);
    let principal = auth.principal.clone();
    let target = uid.to_string();
    run_c01_bus_mutation(
        maybe_c12,
        &state,
        &auth,
        idem,
        "user.update",
        Some(&target),
        &raw_val,
        Some(UserId(uid)),
        false,
        false,
        vec!["users:write", "admin", "*"],
        false,
        move || async move {
            svc.consume_confirmation_for_user_action(
                &principal,
                &confirm_token,
                "user.update",
                &scope_bytes,
                &params_bytes,
            )
            .await?;
            let updated = svc
                .update_user(&principal, UserId(uid), &payload, &meta)
                .await?;
            Ok((StatusCode::OK.as_u16(), updated))
        },
    )
    .await
}

async fn disable_user(
    C01Svc(state): C01Svc,
    maybe_c12: Option<Extension<C12CommandDeps>>,
    auth: AuthContext,
    OptionalIdempotencyKey(idem): OptionalIdempotencyKey,
    ConfirmationToken(confirm_token): ConfirmationToken,
    headers: HeaderMap,
    Path(id_raw): Path<String>,
) -> Result<Response, ApiError> {
    let req_id = auth.request_id.clone();
    auth.require_super_admin()
        .map_err(|e| map_core_err(e, req_id.clone()))?;
    ensure_mfa_satisfied(&auth, &req_id)?;
    auth.require_recent_reauth(state.service.clock().now_utc())
        .map_err(|e| map_core_err(e, req_id.clone()))?;

    let uid = parse_uuid_param(&id_raw, &req_id, "user")?;
    let scope_digest_str = compute_target_scope_digest(&[ResourceGenerationRef {
        resource_type: ResourceKind::User,
        resource_id: uid.to_string(),
        generation: 1,
    }])
    .map_err(|e| map_core_err(e, req_id.clone()))?;
    let params_digest_str =
        canonical_params_digest(&json!({})).map_err(|e| map_core_err(e, req_id.clone()))?;
    let scope_bytes =
        digest_str_to_bytes(&scope_digest_str).map_err(|e| map_core_err(e, req_id.clone()))?;
    let params_bytes =
        digest_str_to_bytes(&params_digest_str).map_err(|e| map_core_err(e, req_id.clone()))?;

    let meta = extract_meta(&headers, &req_id);
    let svc = Arc::clone(&state.service);
    let principal = auth.principal.clone();
    let target = uid.to_string();
    let notice_slot = Arc::new(std::sync::Mutex::new(None::<String>));
    let notice_capture = Arc::clone(&notice_slot);

    let mut resp = run_c01_bus_mutation(
        maybe_c12,
        &state,
        &auth,
        idem,
        "user.disable",
        Some(&target),
        &json!({}),
        Some(UserId(uid)),
        false,
        false,
        vec!["users:write", "admin", "*"],
        false,
        move || async move {
            svc.consume_confirmation_for_user_action(
                &principal,
                &confirm_token,
                "user.disable",
                &scope_bytes,
                &params_bytes,
            )
            .await?;
            let outcome = svc
                .disable_user(&principal, UserId(uid), "disabled_by_admin", &meta)
                .await?;
            if let Ok(mut guard) = notice_capture.lock() {
                *guard = outcome.billing_notice;
            }
            Ok((StatusCode::OK.as_u16(), outcome.user))
        },
    )
    .await?;

    if let Ok(guard) = notice_slot.lock() {
        if let Some(ref notice) = *guard {
            if let Ok(hv) = HeaderValue::from_str(notice) {
                resp.headers_mut().insert("x-billing-notice", hv);
            }
        }
    }
    resp.headers_mut().insert(
        X_REQUEST_ID_HEADER,
        HeaderValue::from_str(&req_id.0).unwrap_or_else(|_| HeaderValue::from_static("req_err")),
    );
    Ok(resp)
}

#[allow(dead_code)]
async fn verify_user_confirmation_token(
    state: &C01HttpState,
    auth: &AuthContext,
    raw_token: &str,
    action_type: &str,
    target_user_id: Uuid,
    params: &Value,
    req_id: &RequestId,
) -> Result<(), ApiError> {
    let scope_digest_str = compute_target_scope_digest(&[ResourceGenerationRef {
        resource_type: ResourceKind::User,
        resource_id: target_user_id.to_string(),
        generation: 1,
    }])
    .map_err(|e| map_core_err(e, req_id.clone()))?;
    let params_digest_str =
        canonical_params_digest(params).map_err(|e| map_core_err(e, req_id.clone()))?;
    let scope_bytes =
        digest_str_to_bytes(&scope_digest_str).map_err(|e| map_core_err(e, req_id.clone()))?;
    let params_bytes =
        digest_str_to_bytes(&params_digest_str).map_err(|e| map_core_err(e, req_id.clone()))?;

    state
        .service
        .consume_confirmation_for_user_action(
            &auth.principal,
            raw_token,
            action_type,
            &scope_bytes,
            &params_bytes,
        )
        .await
        .map_err(|e| map_core_err(e, req_id.clone()))
}

async fn enable_user(
    C01Svc(state): C01Svc,
    maybe_c12: Option<Extension<C12CommandDeps>>,
    auth: AuthContext,
    OptionalIdempotencyKey(idem): OptionalIdempotencyKey,
    headers: HeaderMap,
    Path(id_raw): Path<String>,
) -> Result<Response, ApiError> {
    let req_id = auth.request_id.clone();
    auth.require_super_admin()
        .map_err(|e| map_core_err(e, req_id.clone()))?;
    ensure_mfa_satisfied(&auth, &req_id)?;
    let uid = parse_uuid_param(&id_raw, &req_id, "user")?;
    let meta = extract_meta(&headers, &req_id);
    let svc = Arc::clone(&state.service);
    let principal = auth.principal.clone();
    let target = uid.to_string();
    run_c01_bus_mutation(
        maybe_c12,
        &state,
        &auth,
        idem,
        "user.enable",
        Some(&target),
        &json!({}),
        Some(UserId(uid)),
        false,
        false,
        vec!["users:write", "admin", "*"],
        false,
        move || async move {
            let user = svc.enable_user(&principal, UserId(uid), &meta).await?;
            Ok((StatusCode::OK.as_u16(), user))
        },
    )
    .await
}

async fn force_logout_user(
    C01Svc(state): C01Svc,
    maybe_c12: Option<Extension<C12CommandDeps>>,
    auth: AuthContext,
    OptionalIdempotencyKey(idem): OptionalIdempotencyKey,
    headers: HeaderMap,
    Path(id_raw): Path<String>,
) -> Result<Response, ApiError> {
    let req_id = auth.request_id.clone();
    auth.require_super_admin()
        .map_err(|e| map_core_err(e, req_id.clone()))?;
    ensure_mfa_satisfied(&auth, &req_id)?;
    let uid = parse_uuid_param(&id_raw, &req_id, "user")?;
    let meta = extract_meta(&headers, &req_id);
    let svc = Arc::clone(&state.service);
    let principal = auth.principal.clone();
    let target = uid.to_string();
    run_c01_bus_mutation(
        maybe_c12,
        &state,
        &auth,
        idem,
        "user.force_logout",
        Some(&target),
        &json!({}),
        Some(UserId(uid)),
        false,
        false,
        vec!["users:write", "admin", "*"],
        false,
        move || async move {
            let revoked_sessions = svc
                .force_logout_user(&principal, UserId(uid), &meta)
                .await?;
            Ok((
                StatusCode::OK.as_u16(),
                json!({ "revoked_sessions": revoked_sessions }),
            ))
        },
    )
    .await
}

async fn admin_reset_user_password(
    C01Svc(state): C01Svc,
    maybe_c12: Option<Extension<C12CommandDeps>>,
    auth: AuthContext,
    OptionalIdempotencyKey(idem): OptionalIdempotencyKey,
    headers: HeaderMap,
    Path(id_raw): Path<String>,
) -> Result<Response, ApiError> {
    let req_id = auth.request_id.clone();
    auth.require_super_admin()
        .map_err(|e| map_core_err(e, req_id.clone()))?;
    ensure_mfa_satisfied(&auth, &req_id)?;
    let uid = parse_uuid_param(&id_raw, &req_id, "user")?;
    let meta = extract_meta(&headers, &req_id);
    let svc = Arc::clone(&state.service);
    let principal = auth.principal.clone();
    let target = uid.to_string();
    run_c01_bus_mutation(
        maybe_c12,
        &state,
        &auth,
        idem,
        "user.password_reset",
        Some(&target),
        &json!({}),
        Some(UserId(uid)),
        false,
        false,
        vec!["users:write", "admin", "*"],
        true,
        move || async move {
            let issued = svc
                .admin_issue_password_reset(&principal, UserId(uid), &meta)
                .await?;
            Ok((StatusCode::CREATED.as_u16(), issued))
        },
    )
    .await
}

async fn list_invitations(
    C01Svc(state): C01Svc,
    auth: AuthContext,
    page: PaginationParams,
) -> Result<Response, ApiError> {
    let req_id = auth.request_id.clone();
    auth.require_super_admin()
        .map_err(|e| map_core_err(e, req_id.clone()))?;
    ensure_mfa_satisfied(&auth, &req_id)?;

    let (items, pagination) = state
        .service
        .list_invitations(
            &auth.principal,
            &PageRequest {
                limit: page.limit,
                cursor: page.cursor,
                sort_by: page.sort_by,
                sort_dir: Some(page.sort_dir),
            },
        )
        .await
        .map_err(|e| map_core_err(e, req_id.clone()))?;

    let body = PaginatedResponse { items, pagination };
    Ok(json_response(StatusCode::OK, body, &req_id))
}

async fn create_invitation(
    C01Svc(state): C01Svc,
    maybe_c12: Option<Extension<C12CommandDeps>>,
    auth: AuthContext,
    OptionalIdempotencyKey(idem): OptionalIdempotencyKey,
    headers: HeaderMap,
    body: Result<Json<CreateInvitationRequestDto>, JsonRejection>,
) -> Result<Response, ApiError> {
    let req_id = auth.request_id.clone();
    auth.require_super_admin()
        .map_err(|e| map_core_err(e, req_id.clone()))?;
    ensure_mfa_satisfied(&auth, &req_id)?;
    let payload = parse_json_body(body, &req_id)?;
    let meta = extract_meta(&headers, &req_id);
    let digest_params = json!({
        "email": payload.email,
        "role": payload.role,
        "user_expires_at": payload.user_expires_at,
    });
    let svc = Arc::clone(&state.service);
    let principal = auth.principal.clone();
    run_c01_bus_mutation(
        maybe_c12,
        &state,
        &auth,
        idem,
        "invitation.create",
        None,
        &digest_params,
        None,
        false,
        false,
        vec!["users:write", "admin", "*"],
        true,
        move || async move {
            let created = svc.create_invitation(&principal, &payload, &meta).await?;
            Ok((StatusCode::CREATED.as_u16(), created))
        },
    )
    .await
}

async fn revoke_invitation(
    C01Svc(state): C01Svc,
    maybe_c12: Option<Extension<C12CommandDeps>>,
    auth: AuthContext,
    OptionalIdempotencyKey(idem): OptionalIdempotencyKey,
    Path(id_raw): Path<String>,
) -> Result<Response, ApiError> {
    let req_id = auth.request_id.clone();
    auth.require_super_admin()
        .map_err(|e| map_core_err(e, req_id.clone()))?;
    ensure_mfa_satisfied(&auth, &req_id)?;
    let invite_id = parse_uuid_param(&id_raw, &req_id, "invitation")?;
    let svc = Arc::clone(&state.service);
    let principal = auth.principal.clone();
    let target = invite_id.to_string();
    run_c01_bus_mutation(
        maybe_c12,
        &state,
        &auth,
        idem,
        "invitation.revoke",
        Some(&target),
        &json!({}),
        None,
        false,
        false,
        vec!["users:write", "admin", "*"],
        false,
        move || async move {
            let inv = svc.revoke_invitation(&principal, invite_id).await?;
            Ok((StatusCode::OK.as_u16(), inv))
        },
    )
    .await
}

async fn accept_invitation(
    C01Svc(state): C01Svc,
    ExtractedRequestId(req_id): ExtractedRequestId,
    OptionalIdempotencyKey(_idem): OptionalIdempotencyKey,
    headers: HeaderMap,
    body: Result<Json<AcceptInvitationRequestDto>, JsonRejection>,
) -> Result<Response, ApiError> {
    let payload = parse_json_body(body, &req_id)?;
    let meta = extract_meta(&headers, &req_id);
    let user = state
        .service
        .accept_invitation(&payload, &meta)
        .await
        .map_err(|e| map_core_err(e, req_id.clone()))?;
    Ok(json_response(StatusCode::CREATED, user, &req_id))
}
