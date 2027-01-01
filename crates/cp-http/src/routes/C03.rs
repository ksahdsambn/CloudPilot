//! Task C03: User quota config and real-time quota counter/reservation routes (`ID-03`).
//!
//! Endpoints (mounted under `/api/v1` by `routes::build_router`):
//! - `GET /users/{id}/quotas` (`super_admin`)
//! - `PUT /users/{id}/quotas` (`super_admin` + 5m re-auth + `X-Confirmation-Token` + `Idempotency-Key`)
//! - `GET /me/quotas` (`super_admin`, `member`, `readonly`)

use crate::common::{
    async_trait,
    auth::{compute_target_scope_digest, AuthContext, ConfirmationToken},
    canonical_params_digest_str, canonical_request_digest, digest_str_to_bytes, ApiError, AppState,
    ExtractedRequestId, OptionalIdempotencyKey, X_IDEMPOTENCY_REPLAYED_HEADER,
};
use crate::routes::c12::{sync_outcome_to_response, C12CommandDeps};
use axum::{
    extract::Path,
    http::{HeaderValue, StatusCode},
    response::{IntoResponse, Response},
    routing::get,
    Extension, Json, Router,
};
use chrono::{DateTime, Utc};
use cp_core::{
    AuthPrincipal, CoreError, CoreResult, ErrorCode, ResourceGenerationRef, ResourceKind, Role,
    UserId,
};
use cp_db::repos::c03::{C03Repo, DbIdempotencyOutcome, PgPool};
use cp_domain::quotas::{QuotaReservationService, UpdateUserQuotaCommand, UserQuotaSummaryDto};
use cp_jobs::commands::SyncCommandSpec;
use serde_json::Value;
use std::sync::Arc;
use uuid::Uuid;

pub const UPDATE_USER_QUOTAS_ACTION: &str = "update_user_quotas";

/// Pluggable confirmation token verifier for `PUT /api/v1/users/{id}/quotas`.
#[async_trait]
pub trait QuotaConfirmationVerifier: Send + Sync {
    async fn verify_and_consume(
        &self,
        principal: &AuthPrincipal,
        raw_token: &str,
        action_type: &str,
        target_scope_digest: &[u8],
        params_digest: &[u8],
        now: DateTime<Utc>,
    ) -> CoreResult<()>;
}

/// Default PostgreSQL-backed confirmation token verifier using `reauth_confirmations`.
#[derive(Clone, Debug)]
pub struct PgQuotaConfirmationVerifier {
    service: Arc<QuotaReservationService>,
}

impl PgQuotaConfirmationVerifier {
    #[must_use]
    pub fn new(service: Arc<QuotaReservationService>) -> Self {
        Self { service }
    }
}

#[async_trait]
impl QuotaConfirmationVerifier for PgQuotaConfirmationVerifier {
    async fn verify_and_consume(
        &self,
        principal: &AuthPrincipal,
        raw_token: &str,
        action_type: &str,
        target_scope_digest: &[u8],
        params_digest: &[u8],
        _now: DateTime<Utc>,
    ) -> CoreResult<()> {
        self.service
            .verify_and_consume_confirmation_token(
                principal,
                raw_token,
                action_type,
                target_scope_digest,
                params_digest,
            )
            .await
    }
}

/// Runtime dependencies injected into C03 routes via Axum `Extension`.
#[derive(Clone)]
pub struct QuotaHttpDeps {
    pub service: Arc<QuotaReservationService>,
    pub confirmation_verifier: Arc<dyn QuotaConfirmationVerifier>,
}

impl std::fmt::Debug for QuotaHttpDeps {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("QuotaHttpDeps")
            .field("service", &self.service)
            .finish()
    }
}

impl QuotaHttpDeps {
    #[must_use]
    pub fn from_pool(pool: PgPool) -> Self {
        Self::from_repo(C03Repo::new(pool))
    }

    #[must_use]
    pub fn from_repo(repo: C03Repo) -> Self {
        let service = Arc::new(QuotaReservationService::new(repo));
        let confirmation_verifier =
            Arc::new(PgQuotaConfirmationVerifier::new(Arc::clone(&service)));
        Self {
            service,
            confirmation_verifier,
        }
    }

    #[must_use]
    pub fn from_service(service: Arc<QuotaReservationService>) -> Self {
        let confirmation_verifier =
            Arc::new(PgQuotaConfirmationVerifier::new(Arc::clone(&service)));
        Self {
            service,
            confirmation_verifier,
        }
    }

    #[must_use]
    pub fn with_confirmation_verifier(
        mut self,
        verifier: Arc<dyn QuotaConfirmationVerifier>,
    ) -> Self {
        self.confirmation_verifier = verifier;
        self
    }
}

pub fn router() -> Router<AppState> {
    Router::new()
        .route(
            "/users/{id}/quotas",
            get(get_user_quotas).put(update_user_quotas),
        )
        .route("/me/quotas", get(get_my_quotas))
}

pub fn router_with_deps(deps: QuotaHttpDeps) -> Router<AppState> {
    router().layer(Extension(deps))
}

fn require_deps(
    maybe_deps: Option<Extension<QuotaHttpDeps>>,
    request_id: &cp_core::RequestId,
) -> Result<QuotaHttpDeps, ApiError> {
    maybe_deps.map(|Extension(d)| d).ok_or_else(|| {
        ApiError::new(
            CoreError::new(
                ErrorCode::MaintenanceMode,
                "Quota service dependencies are not configured on router",
            ),
            request_id.clone(),
        )
        .with_status(StatusCode::SERVICE_UNAVAILABLE)
    })
}

fn parse_target_user_id(raw: &str, request_id: &cp_core::RequestId) -> Result<UserId, ApiError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 128 {
        return Err(ApiError::new(
            CoreError::new(ErrorCode::ValidationError, "Invalid user id parameter"),
            request_id.clone(),
        ));
    }
    Uuid::parse_str(trimmed)
        .map(UserId::from)
        .map_err(|_| ApiError::not_found(request_id.clone(), "User not found"))
}

async fn get_user_quotas(
    auth: AuthContext,
    ExtractedRequestId(request_id): ExtractedRequestId,
    Path(id): Path<String>,
    maybe_deps: Option<Extension<QuotaHttpDeps>>,
) -> Result<Json<UserQuotaSummaryDto>, ApiError> {
    auth.require_super_admin()
        .map_err(|e| ApiError::new(e, request_id.clone()))?;
    let deps = require_deps(maybe_deps, &request_id)?;
    let target_user_id = parse_target_user_id(&id, &request_id)?;

    let summary = deps
        .service
        .get_user_quota_summary(&auth.principal, target_user_id)
        .await
        .map_err(|e| ApiError::new(e, request_id.clone()))?
        .ok_or_else(|| ApiError::not_found(request_id, "User not found"))?;

    Ok(Json(summary))
}

async fn get_my_quotas(
    auth: AuthContext,
    ExtractedRequestId(request_id): ExtractedRequestId,
    maybe_deps: Option<Extension<QuotaHttpDeps>>,
) -> Result<Json<UserQuotaSummaryDto>, ApiError> {
    auth.require_role(&[Role::SuperAdmin, Role::Member, Role::Readonly])
        .map_err(|e| ApiError::new(e, request_id.clone()))?;
    let deps = require_deps(maybe_deps, &request_id)?;

    let summary = deps
        .service
        .get_user_quota_summary(&auth.principal, auth.principal.user_id)
        .await
        .map_err(|e| ApiError::new(e, request_id.clone()))?
        .ok_or_else(|| ApiError::not_found(request_id, "User not found"))?;

    Ok(Json(summary))
}

#[allow(clippy::too_many_arguments)]
async fn update_user_quotas(
    auth: AuthContext,
    ExtractedRequestId(request_id): ExtractedRequestId,
    ConfirmationToken(confirmation_token): ConfirmationToken,
    OptionalIdempotencyKey(idempotency_key): OptionalIdempotencyKey,
    Path(id): Path<String>,
    maybe_deps: Option<Extension<QuotaHttpDeps>>,
    maybe_c12: Option<Extension<C12CommandDeps>>,
    Json(raw_body): Json<Value>,
) -> Result<Response, ApiError> {
    auth.require_super_admin()
        .map_err(|e| ApiError::new(e, request_id.clone()))?;
    let deps = require_deps(maybe_deps, &request_id)?;
    let now = deps.service.now_utc();

    auth.require_recent_reauth(now)
        .map_err(|e| ApiError::new(e, request_id.clone()))?;

    let target_user_id = parse_target_user_id(&id, &request_id)?;

    let cmd: UpdateUserQuotaCommand = serde_json::from_value(raw_body.clone()).map_err(|e| {
        ApiError::new(
            CoreError::new(
                ErrorCode::ValidationError,
                format!("Invalid UpdateUserQuotaRequest payload: {e}"),
            ),
            request_id.clone(),
        )
    })?;

    let params_digest_str =
        canonical_params_digest_str(&raw_body).map_err(|e| ApiError::new(e, request_id.clone()))?;
    let params_digest_bytes = digest_str_to_bytes(&params_digest_str)
        .map_err(|e| ApiError::new(e, request_id.clone()))?;

    let scope_digest_str = compute_target_scope_digest(&[ResourceGenerationRef {
        resource_type: ResourceKind::User,
        resource_id: target_user_id.0.to_string(),
        generation: 1,
    }])
    .map_err(|e| ApiError::new(e, request_id.clone()))?;
    let scope_digest_bytes =
        digest_str_to_bytes(&scope_digest_str).map_err(|e| ApiError::new(e, request_id.clone()))?;

    if let Some(Extension(c12)) = maybe_c12 {
        let req_digest_str = canonical_request_digest(
            UPDATE_USER_QUOTAS_ACTION,
            Some(&target_user_id.0.to_string()),
            &raw_body,
        )
        .map_err(|e| ApiError::new(e, request_id.clone()))?;
        let req_digest_bytes = digest_str_to_bytes(&req_digest_str)
            .map_err(|e| ApiError::new(e, request_id.clone()))?;
        let principal = auth.principal.clone();
        let req_id_str = request_id.0.clone();
        let spec = SyncCommandSpec {
            principal: principal.clone(),
            request_id: request_id.clone(),
            idempotency_key,
            action: UPDATE_USER_QUOTAS_ACTION.to_string(),
            request_digest: req_digest_bytes,
            cloud_account_id: None,
            beneficiary_user_id: Some(target_user_id),
            region: None,
            source_ip: auth.source_ip,
            bypass_maintenance_gate: false,
            allow_readonly_self_service: false,
            accepted_api_scopes: vec!["quotas:write", "admin", "*"],
            audit_action: None,
        };
        let outcome = c12
            .bus
            .execute_sync_command(spec, move || async move {
                deps.confirmation_verifier
                    .verify_and_consume(
                        &principal,
                        &confirmation_token,
                        UPDATE_USER_QUOTAS_ACTION,
                        &scope_digest_bytes,
                        &params_digest_bytes,
                        now,
                    )
                    .await?;
                let summary = deps
                    .service
                    .update_user_quotas(&principal, target_user_id, cmd, &req_id_str)
                    .await?;
                Ok((StatusCode::OK.as_u16(), summary))
            })
            .await
            .map_err(|e| ApiError::new(e, request_id.clone()))?;
        return Ok(sync_outcome_to_response(outcome, &request_id));
    }

    if let Some(ref idem_key) = idempotency_key {
        let req_digest_str = canonical_request_digest(
            UPDATE_USER_QUOTAS_ACTION,
            Some(&target_user_id.0.to_string()),
            &raw_body,
        )
        .map_err(|e| ApiError::new(e, request_id.clone()))?;
        let req_digest_bytes = digest_str_to_bytes(&req_digest_str)
            .map_err(|e| ApiError::new(e, request_id.clone()))?;

        match deps
            .service
            .check_or_start_idempotency(
                &auth.principal,
                UPDATE_USER_QUOTAS_ACTION,
                &idem_key.0,
                &req_digest_bytes,
            )
            .await
            .map_err(|e| ApiError::new(e, request_id.clone()))?
        {
            DbIdempotencyOutcome::Replay {
                http_status,
                response_body,
            } => {
                let status = StatusCode::from_u16(u16::try_from(http_status).unwrap_or(200))
                    .unwrap_or(StatusCode::OK);
                let mut resp = (status, Json(response_body)).into_response();
                resp.headers_mut().insert(
                    X_IDEMPOTENCY_REPLAYED_HEADER,
                    HeaderValue::from_static("true"),
                );
                return Ok(resp);
            }
            DbIdempotencyOutcome::InProgress => {
                return Err(ApiError::new(
                    CoreError::new(
                        ErrorCode::ResourceConflict,
                        "An identical quota update request is already in progress",
                    ),
                    request_id,
                ));
            }
            DbIdempotencyOutcome::ProceedNew => {}
        }
    }

    let exec_result: Result<UserQuotaSummaryDto, CoreError> = async {
        deps.confirmation_verifier
            .verify_and_consume(
                &auth.principal,
                &confirmation_token,
                UPDATE_USER_QUOTAS_ACTION,
                &scope_digest_bytes,
                &params_digest_bytes,
                now,
            )
            .await?;

        deps.service
            .update_user_quotas(&auth.principal, target_user_id, cmd, &request_id.0)
            .await
    }
    .await;

    match exec_result {
        Ok(summary) => {
            if let Some(ref idem_key) = idempotency_key {
                let body_val = serde_json::to_value(&summary).map_err(|e| {
                    ApiError::new(
                        CoreError::new(ErrorCode::InternalError, e.to_string()),
                        request_id.clone(),
                    )
                })?;
                deps.service
                    .complete_idempotency(
                        &auth.principal,
                        UPDATE_USER_QUOTAS_ACTION,
                        &idem_key.0,
                        200,
                        &body_val,
                    )
                    .await
                    .map_err(|e| ApiError::new(e, request_id.clone()))?;
            }
            Ok((StatusCode::OK, Json(summary)).into_response())
        }
        Err(err) => {
            if let Some(ref idem_key) = idempotency_key {
                let _ = deps
                    .service
                    .abort_in_progress_idempotency(
                        &auth.principal,
                        UPDATE_USER_QUOTAS_ACTION,
                        &idem_key.0,
                    )
                    .await;
            }
            Err(ApiError::new(err, request_id))
        }
    }
}
