//! Task D22: `/api/v1/cost/*` HTTP routes (`COST-01`, `COST-02`).
//!
//! Endpoints (mounted under `/api/v1` by `routes::build_router`):
//! - `GET    /cost/summary`
//! - `GET    /cost/credits`
//! - `GET    /cost/budgets`
//! - `POST   /cost/budgets`
//! - `GET    /cost/budgets/{id}`
//! - `PATCH  /cost/budgets/{id}`
//! - `DELETE /cost/budgets/{id}`
//! - `POST   /cost/refresh`

use crate::common::{
    async_trait, canonical_request_digest, digest_str_to_bytes, set_request_id_header, ApiError,
    AppState, AuthContext, KeysetCursor, OptionalIdempotencyKey, PaginatedResponse,
    PaginationParams, X_IDEMPOTENCY_REPLAYED_HEADER,
};
use crate::routes::c04::{C04Service, ResolvedCloudCredential};
use crate::routes::c12::{sync_outcome_to_response, C12CommandDeps};
use axum::{
    body::Bytes,
    extract::{Extension, Path, Query},
    http::{header::CONTENT_TYPE, HeaderValue, StatusCode},
    response::{IntoResponse, Response},
    routing::{get, post},
    Json, Router,
};
use chrono::{DateTime, Datelike, NaiveDate, Utc};
use cp_core::{
    AccountId, AuthPrincipal, Clock, CloudCallContext, CoreError, CoreResult, Currency, ErrorCode,
    JobState, Money, PaginationMeta, RequestId, Role, SortDir,
};
use cp_db::repos::d22::{
    CostAccountSyncTarget, CostBudgetRecord, CostIdempotencyResolution, CostSummaryFilter, D22Repo,
    UpsertCreditBalanceInput, UpsertPanelBudgetInput,
};
use cp_jobs::commands::SyncCommandSpec;
use cp_providers::aws::credentials::SystemClock;
use cp_providers::cost::{
    evaluate_budget_thresholds, evaluate_credit_alerts, sync_account_cost_and_credits,
    AwsCostClients, BudgetEvaluationInput, CostClientBundle,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::sync::Arc;
use uuid::Uuid;

pub const DEFAULT_COST_REFRESH_COOLDOWN_SECS: i64 = 300;
pub const DEFAULT_CREDIT_EXPIRY_WARN_DAYS: i32 = 14;

/// Pluggable cost client resolver supporting both `SimAwsSuite` (tests) and C04 live credentials.
#[async_trait]
pub trait CostClientsResolver: Send + Sync {
    async fn resolve_clients(
        &self,
        principal: &AuthPrincipal,
        target: &CostAccountSyncTarget,
        request_id: &RequestId,
    ) -> CoreResult<CostClientBundle>;
}

/// Static [`CostClientsResolver`] backed by a single [`CostClientBundle`] (e.g. `SimAwsSuite`).
#[derive(Clone, Debug)]
pub struct StaticCostClientsResolver {
    pub bundle: CostClientBundle,
}

impl StaticCostClientsResolver {
    #[must_use]
    pub fn new(bundle: CostClientBundle) -> Self {
        Self { bundle }
    }
}

#[async_trait]
impl CostClientsResolver for StaticCostClientsResolver {
    async fn resolve_clients(
        &self,
        _principal: &AuthPrincipal,
        _target: &CostAccountSyncTarget,
        _request_id: &RequestId,
    ) -> CoreResult<CostClientBundle> {
        Ok(self.bundle.clone())
    }
}

/// Live [`CostClientsResolver`] using [`C04Service`] decrypted/assumed-role credentials.
#[derive(Clone, Debug)]
pub struct C04LiveCostClientsResolver {
    pub c04: Arc<C04Service>,
}

impl C04LiveCostClientsResolver {
    #[must_use]
    pub fn new(c04: Arc<C04Service>) -> Self {
        Self { c04 }
    }
}

#[async_trait]
impl CostClientsResolver for C04LiveCostClientsResolver {
    async fn resolve_clients(
        &self,
        principal: &AuthPrincipal,
        target: &CostAccountSyncTarget,
        request_id: &RequestId,
    ) -> CoreResult<CostClientBundle> {
        let cred_id = target.active_credential_id.ok_or_else(|| {
            CoreError::new(
                ErrorCode::ProviderAccessDenied,
                format!(
                    "cloud account {} has no active credential binding",
                    target.cloud_account_id
                ),
            )
        })?;

        let resolved = self
            .c04
            .resolve_runtime_session(
                principal,
                target.cloud_account_id,
                cred_id,
                request_id.clone(),
            )
            .await?;

        let clients = match resolved {
            ResolvedCloudCredential::AccessKey {
                access_key_id,
                secret_access_key,
                ..
            } => AwsCostClients::from_access_key(&access_key_id, &secret_access_key).await,
            ResolvedCloudCredential::AssumedSession { session, .. } => {
                AwsCostClients::from_assumed_session(&session).await
            }
        };

        Ok(clients.into_bundle())
    }
}

/// Runtime services injected into D22 routes via Axum `Extension<Arc<D22HttpServices>>`.
#[derive(Clone)]
pub struct D22HttpServices {
    pub repo: D22Repo,
    pub clock: Arc<dyn Clock>,
    pub clients_resolver: Option<Arc<dyn CostClientsResolver>>,
    pub refresh_cooldown_secs: i64,
    pub credit_low_balance_threshold: Option<Money>,
    pub credit_expiry_warn_days: i32,
}

impl std::fmt::Debug for D22HttpServices {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("D22HttpServices")
            .field("has_clients_resolver", &self.clients_resolver.is_some())
            .field("refresh_cooldown_secs", &self.refresh_cooldown_secs)
            .field("credit_expiry_warn_days", &self.credit_expiry_warn_days)
            .finish()
    }
}

impl D22HttpServices {
    #[must_use]
    pub fn new(repo: D22Repo) -> Self {
        Self {
            repo,
            clock: Arc::new(SystemClock),
            clients_resolver: None,
            refresh_cooldown_secs: DEFAULT_COST_REFRESH_COOLDOWN_SECS,
            credit_low_balance_threshold: Money::new(
                5_000_000,
                Money::DEFAULT_SCALE,
                Currency::USD,
            )
            .ok(),
            credit_expiry_warn_days: DEFAULT_CREDIT_EXPIRY_WARN_DAYS,
        }
    }

    #[must_use]
    pub fn with_clock(mut self, clock: Arc<dyn Clock>) -> Self {
        self.clock = clock;
        self
    }

    #[must_use]
    pub fn with_clients_resolver(mut self, resolver: Arc<dyn CostClientsResolver>) -> Self {
        self.clients_resolver = Some(resolver);
        self
    }

    #[must_use]
    pub fn with_c04_service(mut self, c04: Arc<C04Service>) -> Self {
        self.clients_resolver = Some(Arc::new(C04LiveCostClientsResolver::new(c04)));
        self
    }

    #[must_use]
    pub fn with_refresh_cooldown_secs(mut self, secs: i64) -> Self {
        self.refresh_cooldown_secs = secs.max(0);
        self
    }

    #[must_use]
    pub fn with_credit_low_balance_threshold(mut self, threshold: Option<Money>) -> Self {
        self.credit_low_balance_threshold = threshold;
        self
    }

    #[must_use]
    pub fn with_credit_expiry_warn_days(mut self, days: i32) -> Self {
        self.credit_expiry_warn_days = days.max(0);
        self
    }
}

/// Mount all D22 `/cost/*` routes under `/api/v1`.
pub fn router() -> Router<AppState> {
    Router::new()
        .route("/cost/summary", get(get_cost_summary))
        .route("/cost/credits", get(get_credits))
        .route("/cost/budgets", get(list_budgets).post(create_budget))
        .route(
            "/cost/budgets/{id}",
            get(get_budget).patch(update_budget).delete(delete_budget),
        )
        .route("/cost/refresh", post(refresh_cost_data))
}

/// Convenience helper attaching [`D22HttpServices`] directly as an Axum `Extension`.
pub fn router_with_services(services: Arc<D22HttpServices>) -> Router<AppState> {
    router().layer(Extension(services))
}

#[derive(Debug, Deserialize)]
struct CostSummaryQuery {
    account_id: Option<String>,
    region: Option<String>,
    period: Option<String>,
}

#[derive(Debug, Deserialize)]
struct CreateOrUpdateBudgetBody {
    name: String,
    scope_type: String,
    scope_id: Option<String>,
    limit_amount: Money,
    #[serde(default)]
    alert_percentages: Vec<i32>,
    #[serde(default)]
    pause_create_on_exceeded: bool,
}

#[derive(Debug, Deserialize, Default)]
struct RefreshCostBody {
    account_id: Option<String>,
}

#[derive(Debug, Serialize)]
struct AsyncAcceptedDto {
    job_id: Option<String>,
    batch_id: Option<String>,
    status: JobState,
    status_url: String,
    message: Option<String>,
}

fn require_services(
    services: Option<Extension<Arc<D22HttpServices>>>,
    request_id: &RequestId,
) -> Result<Arc<D22HttpServices>, ApiError> {
    match services {
        Some(Extension(svc)) => Ok(svc),
        None => Err(ApiError::new(
            CoreError::new(
                ErrorCode::InternalError,
                "D22 cost service is not configured",
            ),
            request_id.clone(),
        )),
    }
}

fn require_read_scope(auth: &AuthContext) -> Result<(), ApiError> {
    if auth.principal.has_scope("cost:read") || auth.principal.has_scope("read") {
        Ok(())
    } else {
        Err(ApiError::new(
            CoreError::new(
                ErrorCode::Forbidden,
                "API token missing required cost:read scope",
            ),
            auth.request_id.clone(),
        ))
    }
}

fn require_write_scope(auth: &AuthContext) -> Result<(), ApiError> {
    if auth.principal.role == Role::Readonly {
        return Err(ApiError::new(
            CoreError::new(
                ErrorCode::Forbidden,
                "readonly users cannot mutate cost budgets or trigger refresh",
            ),
            auth.request_id.clone(),
        ));
    }
    if auth.principal.has_scope("cost:write")
        || auth.principal.has_scope("write")
        || auth.principal.has_scope("admin")
    {
        Ok(())
    } else {
        Err(ApiError::new(
            CoreError::new(
                ErrorCode::Forbidden,
                "API token missing required cost:write scope",
            ),
            auth.request_id.clone(),
        ))
    }
}

fn parse_period_month(raw: Option<&str>, now: DateTime<Utc>) -> Result<NaiveDate, CoreError> {
    let today = now.date_naive();
    let cur_month = NaiveDate::from_ymd_opt(today.year(), today.month(), 1).unwrap_or(today);
    let Some(s) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(cur_month);
    };
    if s.eq_ignore_ascii_case("current_month") {
        return Ok(cur_month);
    }
    if s.eq_ignore_ascii_case("last_month") {
        let (y, m) = if cur_month.month() == 1 {
            (cur_month.year() - 1, 12)
        } else {
            (cur_month.year(), cur_month.month() - 1)
        };
        return Ok(NaiveDate::from_ymd_opt(y, m, 1).unwrap_or(cur_month));
    }
    if s.len() == 7 {
        let with_day = format!("{s}-01");
        if let Ok(d) = NaiveDate::parse_from_str(&with_day, "%Y-%m-%d") {
            return Ok(d);
        }
    }
    if let Ok(d) = NaiveDate::parse_from_str(s, "%Y-%m-%d") {
        return Ok(NaiveDate::from_ymd_opt(d.year(), d.month(), 1).unwrap_or(d));
    }
    Err(CoreError::new(
        ErrorCode::ValidationError,
        format!("invalid period '{s}'; expected YYYY-MM, YYYY-MM-DD, current_month, or last_month"),
    )
    .with_detail("period", "invalid format"))
}

fn parse_optional_account_id(raw: Option<&str>) -> Result<Option<AccountId>, CoreError> {
    match raw.map(str::trim).filter(|s| !s.is_empty()) {
        Some(s) => {
            let uuid = Uuid::parse_str(s).map_err(|_| {
                CoreError::new(
                    ErrorCode::ValidationError,
                    "account_id must be a valid UUID",
                )
                .with_detail("account_id", "invalid UUID")
            })?;
            Ok(Some(AccountId(uuid)))
        }
        None => Ok(None),
    }
}

fn parse_optional_scope_uuid(raw: Option<&str>) -> Result<Option<Uuid>, CoreError> {
    match raw.map(str::trim).filter(|s| !s.is_empty()) {
        Some(s) => {
            let uuid = Uuid::parse_str(s).map_err(|_| {
                CoreError::new(ErrorCode::ValidationError, "scope_id must be a valid UUID")
                    .with_detail("scope_id", "invalid UUID")
            })?;
            Ok(Some(uuid))
        }
        None => Ok(None),
    }
}

async fn get_cost_summary(
    auth: AuthContext,
    services: Option<Extension<Arc<D22HttpServices>>>,
    Query(q): Query<CostSummaryQuery>,
) -> Result<Response, ApiError> {
    require_read_scope(&auth)?;
    let svc = require_services(services, &auth.request_id)?;
    let now = svc.clock.now_utc();
    let period_month = parse_period_month(q.period.as_deref(), now)
        .map_err(|e| ApiError::new(e, auth.request_id.clone()))?;
    let account_id = parse_optional_account_id(q.account_id.as_deref())
        .map_err(|e| ApiError::new(e, auth.request_id.clone()))?;
    let region = q
        .region
        .map(|r| r.trim().to_string())
        .filter(|r| !r.is_empty());

    let summary = svc
        .repo
        .query_cost_summary(
            &auth.principal,
            &CostSummaryFilter {
                account_id,
                region,
                period_month,
            },
        )
        .await
        .map_err(|e| ApiError::new(e, auth.request_id.clone()))?;

    let mut resp = (StatusCode::OK, Json(summary)).into_response();
    set_request_id_header(resp.headers_mut(), &auth.request_id);
    Ok(resp)
}

async fn get_credits(
    auth: AuthContext,
    services: Option<Extension<Arc<D22HttpServices>>>,
) -> Result<Response, ApiError> {
    require_read_scope(&auth)?;
    let svc = require_services(services, &auth.request_id)?;
    let view = svc
        .repo
        .query_credits_summary(&auth.principal)
        .await
        .map_err(|e| ApiError::new(e, auth.request_id.clone()))?;

    let mut resp = (StatusCode::OK, Json(view)).into_response();
    set_request_id_header(resp.headers_mut(), &auth.request_id);
    Ok(resp)
}

async fn list_budgets(
    auth: AuthContext,
    services: Option<Extension<Arc<D22HttpServices>>>,
    Query(raw_q): Query<crate::common::RawPaginationQuery>,
) -> Result<Response, ApiError> {
    require_read_scope(&auth)?;
    let svc = require_services(services, &auth.request_id)?;
    let pagination = PaginationParams::from_raw(&raw_q)
        .map_err(|e| ApiError::new(e, auth.request_id.clone()))?;
    if let Some(ref sb) = pagination.sort_by {
        if sb != "name" {
            return Err(ApiError::new(
                CoreError::new(ErrorCode::ValidationError, "sort_by must be 'name'")
                    .with_detail("sort_by", "unsupported sort field"),
                auth.request_id.clone(),
            ));
        }
    }

    let mut all = svc
        .repo
        .list_budgets(&auth.principal)
        .await
        .map_err(|e| ApiError::new(e, auth.request_id.clone()))?;

    let desc = pagination.sort_dir == SortDir::Desc;
    all.sort_by(|a, b| {
        let ord = a
            .name
            .to_lowercase()
            .cmp(&b.name.to_lowercase())
            .then_with(|| a.id.cmp(&b.id));
        if desc {
            ord.reverse()
        } else {
            ord
        }
    });
    let total_count = i64::try_from(all.len()).ok();

    if let Some(ref cur) = pagination.cursor {
        let decoded =
            KeysetCursor::decode(cur).map_err(|e| ApiError::new(e, auth.request_id.clone()))?;
        if let Some(pos) = all.iter().position(|item| item.id == decoded.tie_id) {
            all = all.into_iter().skip(pos + 1).collect();
        }
    }

    let limit = pagination.limit as usize;
    let has_more = all.len() > limit;
    let items: Vec<CostBudgetRecord> = all.into_iter().take(limit).collect();
    let next_cursor = if has_more {
        items
            .last()
            .and_then(|last| KeysetCursor::new(json!(last.name), &last.id).encode().ok())
    } else {
        None
    };

    let body = PaginatedResponse {
        items,
        pagination: PaginationMeta {
            limit: pagination.limit,
            next_cursor,
            has_more,
            total_count,
            sort_by: "name".to_string(),
            sort_dir: pagination.sort_dir,
        },
    };
    let mut resp = (StatusCode::OK, Json(body)).into_response();
    set_request_id_header(resp.headers_mut(), &auth.request_id);
    Ok(resp)
}

async fn get_budget(
    auth: AuthContext,
    services: Option<Extension<Arc<D22HttpServices>>>,
    Path(id): Path<String>,
) -> Result<Response, ApiError> {
    require_read_scope(&auth)?;
    let svc = require_services(services, &auth.request_id)?;
    let budget_uuid = Uuid::parse_str(id.trim()).map_err(|_| {
        ApiError::new(
            CoreError::new(ErrorCode::NotFound, "budget not found"),
            auth.request_id.clone(),
        )
    })?;

    let budget = svc
        .repo
        .get_budget(&auth.principal, budget_uuid)
        .await
        .map_err(|e| ApiError::new(e, auth.request_id.clone()))?
        .ok_or_else(|| {
            ApiError::new(
                CoreError::new(ErrorCode::NotFound, "budget not found"),
                auth.request_id.clone(),
            )
        })?;

    let mut resp = (StatusCode::OK, Json(budget)).into_response();
    set_request_id_header(resp.headers_mut(), &auth.request_id);
    Ok(resp)
}

async fn evaluate_single_budget_alerts(
    svc: &D22HttpServices,
    principal: &AuthPrincipal,
    budget: &CostBudgetRecord,
    request_id: &RequestId,
) -> CoreResult<()> {
    let budget_uuid = match Uuid::parse_str(&budget.id) {
        Ok(u) => u,
        Err(_) => return Ok(()),
    };
    let tenant_user_id = if budget.scope_type == "user" {
        budget
            .scope_id
            .as_deref()
            .and_then(|s| Uuid::parse_str(s).ok())
            .map(cp_core::UserId)
    } else {
        None
    };
    let cloud_account_id = if budget.scope_type == "account" {
        budget
            .scope_id
            .as_deref()
            .and_then(|s| Uuid::parse_str(s).ok())
            .map(AccountId)
    } else {
        None
    };
    let alert_pcts: Vec<u32> = budget
        .alert_percentages
        .iter()
        .filter_map(|&p| u32::try_from(p).ok())
        .collect();

    let eval = evaluate_budget_thresholds(&BudgetEvaluationInput {
        budget_id: budget.id.clone(),
        budget_name: budget.name.clone(),
        scope_type: budget.scope_type.clone(),
        tenant_user_id,
        cloud_account_id,
        billing_period_month: budget.billing_period_month,
        currency: budget.limit_amount.currency,
        limit: budget.limit_amount,
        mtd_actual_spend: Some(budget.actual_spend),
        committed_estimate_spend: budget.committed_estimate,
        forecast_spend: budget.forecast_spend,
        alert_percentages: alert_pcts,
        pause_create_on_exceed: budget.pause_create_on_exceeded,
    })?;

    for trig in eval.triggers {
        let payload = json!({
            "event": "cost.budget_threshold",
            "budget_id": trig.budget_id,
            "budget_name": trig.budget_name,
            "scope_type": trig.scope_type,
            "billing_period_month": trig.billing_period_month,
            "metric_kind": trig.metric_kind,
            "threshold_percent": trig.threshold_percent,
            "utilization_bps": trig.utilization_bps,
            "measured_spend": trig.measured_spend,
            "limit": trig.limit,
        });
        svc.repo
            .dispatch_deduped_cost_alert(
                Some(principal),
                &trig.dedupe_key,
                "cost.budget_threshold",
                trig.severity,
                Some(budget_uuid),
                trig.tenant_user_id,
                trig.cloud_account_id,
                payload,
                Some(request_id),
            )
            .await?;
    }

    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn run_sync_with_idempotency<T, F, Fut>(
    svc: &D22HttpServices,
    maybe_c12: Option<Extension<C12CommandDeps>>,
    auth: &AuthContext,
    idem_key: OptionalIdempotencyKey,
    action: &str,
    request_digest: Vec<u8>,
    cloud_account_id: Option<AccountId>,
    op: F,
) -> Result<Response, ApiError>
where
    T: Serialize + Send,
    F: FnOnce() -> Fut + Send + 'static,
    Fut: std::future::Future<Output = CoreResult<(u16, T)>> + Send,
{
    if let Some(Extension(c12)) = maybe_c12 {
        let spec = SyncCommandSpec {
            principal: auth.principal.clone(),
            request_id: auth.request_id.clone(),
            idempotency_key: idem_key.0,
            action: action.to_string(),
            request_digest,
            cloud_account_id,
            beneficiary_user_id: None,
            region: None,
            source_ip: auth.source_ip,
            bypass_maintenance_gate: false,
            allow_readonly_self_service: false,
            accepted_api_scopes: vec!["cost:write", "write", "admin", "*"],
            audit_action: None,
        };
        let outcome = c12
            .bus
            .execute_sync_command(spec, op)
            .await
            .map_err(|e| ApiError::new(e, auth.request_id.clone()))?;
        return Ok(sync_outcome_to_response(outcome, &auth.request_id));
    }

    let idem_str = idem_key.0.as_ref().map(|k| k.0.clone());
    if let Some(ref key) = idem_str {
        match svc
            .repo
            .begin_idempotency(&auth.principal, action, key, &request_digest)
            .await
            .map_err(|e| ApiError::new(e, auth.request_id.clone()))?
        {
            CostIdempotencyResolution::ProceedNew => {}
            CostIdempotencyResolution::Replay {
                http_status,
                response_body,
            } => {
                let status = StatusCode::from_u16(http_status).unwrap_or(StatusCode::OK);
                let body_bytes =
                    serde_json::to_vec(&response_body).unwrap_or_else(|_| b"{}".to_vec());
                let mut resp =
                    (status, [(CONTENT_TYPE, "application/json")], body_bytes).into_response();
                resp.headers_mut().insert(
                    X_IDEMPOTENCY_REPLAYED_HEADER.clone(),
                    HeaderValue::from_static("true"),
                );
                set_request_id_header(resp.headers_mut(), &auth.request_id);
                return Ok(resp);
            }
            CostIdempotencyResolution::ConflictDigestMismatch => {
                return Err(ApiError::new(
                    CoreError::new(
                        ErrorCode::IdempotencyKeyConflict,
                        "Idempotency-Key reused with different request parameters",
                    ),
                    auth.request_id.clone(),
                ));
            }
            CostIdempotencyResolution::ConflictInProgress => {
                return Err(ApiError::new(
                    CoreError::new(
                        ErrorCode::IdempotencyKeyConflict,
                        "Idempotency-Key request is currently in progress",
                    ),
                    auth.request_id.clone(),
                ));
            }
        }
    }

    let res = op().await;
    match res {
        Ok((status_code, val)) => {
            let body_json = serde_json::to_value(&val).unwrap_or(Value::Null);
            if let Some(ref key) = idem_str {
                let _ = svc
                    .repo
                    .complete_idempotency(&auth.principal, action, key, status_code, &body_json)
                    .await;
            }
            let status = StatusCode::from_u16(status_code).unwrap_or(StatusCode::OK);
            let mut resp = (status, Json(val)).into_response();
            set_request_id_header(resp.headers_mut(), &auth.request_id);
            Ok(resp)
        }
        Err(err) => {
            if let Some(ref key) = idem_str {
                let _ = svc
                    .repo
                    .fail_idempotency(&auth.principal, action, key)
                    .await;
            }
            Err(ApiError::new(err, auth.request_id.clone()))
        }
    }
}

async fn create_budget(
    auth: AuthContext,
    services: Option<Extension<Arc<D22HttpServices>>>,
    maybe_c12: Option<Extension<C12CommandDeps>>,
    idem_key: OptionalIdempotencyKey,
    Json(body): Json<CreateOrUpdateBudgetBody>,
) -> Result<Response, ApiError> {
    require_write_scope(&auth)?;
    let svc = require_services(services, &auth.request_id)?;

    let scope_uuid = parse_optional_scope_uuid(body.scope_id.as_deref())
        .map_err(|e| ApiError::new(e, auth.request_id.clone()))?;
    let now = svc.clock.now_utc();
    let month = NaiveDate::from_ymd_opt(now.date_naive().year(), now.date_naive().month(), 1)
        .unwrap_or_else(|| now.date_naive());

    let digest_str = canonical_request_digest(
        "POST",
        Some("/api/v1/cost/budgets"),
        &json!({
            "name": body.name,
            "scope_type": body.scope_type,
            "scope_id": body.scope_id,
            "limit_amount": body.limit_amount,
            "alert_percentages": body.alert_percentages,
            "pause_create_on_exceeded": body.pause_create_on_exceeded,
        }),
    )
    .map_err(|e| ApiError::new(e, auth.request_id.clone()))?;
    let request_digest =
        digest_str_to_bytes(&digest_str).map_err(|e| ApiError::new(e, auth.request_id.clone()))?;

    let input = UpsertPanelBudgetInput {
        name: body.name,
        scope_type: body.scope_type,
        scope_id: scope_uuid,
        billing_period_month: month,
        limit_amount: body.limit_amount,
        alert_percentages: body.alert_percentages,
        pause_create_on_exceeded: body.pause_create_on_exceeded,
        credit_expiry_warn_days: svc.credit_expiry_warn_days,
    };
    let cloud_acc = if input.scope_type == "account" {
        scope_uuid.map(AccountId)
    } else {
        None
    };

    let svc_cl = Arc::clone(&svc);
    let principal = auth.principal.clone();
    let req_id = auth.request_id.clone();
    let source_ip = auth.source_ip;

    run_sync_with_idempotency(
        &svc,
        maybe_c12,
        &auth,
        idem_key,
        "cost.budget.create",
        request_digest,
        cloud_acc,
        move || async move {
            let created = svc_cl
                .repo
                .create_budget(&principal, &req_id, source_ip, &input)
                .await?;
            let _ = evaluate_single_budget_alerts(&svc_cl, &principal, &created, &req_id).await;
            Ok((StatusCode::CREATED.as_u16(), created))
        },
    )
    .await
}

async fn update_budget(
    auth: AuthContext,
    services: Option<Extension<Arc<D22HttpServices>>>,
    maybe_c12: Option<Extension<C12CommandDeps>>,
    idem_key: OptionalIdempotencyKey,
    Path(id): Path<String>,
    Json(body): Json<CreateOrUpdateBudgetBody>,
) -> Result<Response, ApiError> {
    require_write_scope(&auth)?;
    let svc = require_services(services, &auth.request_id)?;

    let budget_uuid = Uuid::parse_str(id.trim()).map_err(|_| {
        ApiError::new(
            CoreError::new(ErrorCode::NotFound, "budget not found"),
            auth.request_id.clone(),
        )
    })?;
    let scope_uuid = parse_optional_scope_uuid(body.scope_id.as_deref())
        .map_err(|e| ApiError::new(e, auth.request_id.clone()))?;
    let now = svc.clock.now_utc();
    let month = NaiveDate::from_ymd_opt(now.date_naive().year(), now.date_naive().month(), 1)
        .unwrap_or_else(|| now.date_naive());

    let digest_str = canonical_request_digest(
        "PATCH",
        Some(&format!("/api/v1/cost/budgets/{id}")),
        &json!({
            "name": body.name,
            "scope_type": body.scope_type,
            "scope_id": body.scope_id,
            "limit_amount": body.limit_amount,
            "alert_percentages": body.alert_percentages,
            "pause_create_on_exceeded": body.pause_create_on_exceeded,
        }),
    )
    .map_err(|e| ApiError::new(e, auth.request_id.clone()))?;
    let request_digest =
        digest_str_to_bytes(&digest_str).map_err(|e| ApiError::new(e, auth.request_id.clone()))?;

    let input = UpsertPanelBudgetInput {
        name: body.name,
        scope_type: body.scope_type,
        scope_id: scope_uuid,
        billing_period_month: month,
        limit_amount: body.limit_amount,
        alert_percentages: body.alert_percentages,
        pause_create_on_exceeded: body.pause_create_on_exceeded,
        credit_expiry_warn_days: svc.credit_expiry_warn_days,
    };

    let svc_cl = Arc::clone(&svc);
    let principal = auth.principal.clone();
    let req_id = auth.request_id.clone();
    let source_ip = auth.source_ip;

    run_sync_with_idempotency(
        &svc,
        maybe_c12,
        &auth,
        idem_key,
        "cost.budget.update",
        request_digest,
        None,
        move || async move {
            let updated = svc_cl
                .repo
                .update_budget(&principal, budget_uuid, &req_id, source_ip, &input)
                .await?
                .ok_or_else(|| CoreError::new(ErrorCode::NotFound, "budget not found"))?;
            let _ = evaluate_single_budget_alerts(&svc_cl, &principal, &updated, &req_id).await;
            Ok((StatusCode::OK.as_u16(), updated))
        },
    )
    .await
}

async fn delete_budget(
    auth: AuthContext,
    services: Option<Extension<Arc<D22HttpServices>>>,
    maybe_c12: Option<Extension<C12CommandDeps>>,
    idem_key: OptionalIdempotencyKey,
    Path(id): Path<String>,
) -> Result<Response, ApiError> {
    require_write_scope(&auth)?;
    let svc = require_services(services, &auth.request_id)?;

    let budget_uuid = Uuid::parse_str(id.trim()).map_err(|_| {
        ApiError::new(
            CoreError::new(ErrorCode::NotFound, "budget not found"),
            auth.request_id.clone(),
        )
    })?;

    let digest_str = canonical_request_digest(
        "DELETE",
        Some(&format!("/api/v1/cost/budgets/{id}")),
        &json!({"id": id}),
    )
    .map_err(|e| ApiError::new(e, auth.request_id.clone()))?;
    let request_digest =
        digest_str_to_bytes(&digest_str).map_err(|e| ApiError::new(e, auth.request_id.clone()))?;

    let svc_cl = Arc::clone(&svc);
    let principal = auth.principal.clone();
    let req_id = auth.request_id.clone();
    let source_ip = auth.source_ip;

    run_sync_with_idempotency(
        &svc,
        maybe_c12,
        &auth,
        idem_key,
        "cost.budget.delete",
        request_digest,
        None,
        move || async move {
            let deleted = svc_cl
                .repo
                .delete_budget(&principal, budget_uuid, &req_id, source_ip)
                .await?;
            if !deleted {
                return Err(CoreError::new(ErrorCode::NotFound, "budget not found"));
            }
            Ok((StatusCode::OK.as_u16(), json!({ "deleted": true })))
        },
    )
    .await
}

async fn refresh_cost_data(
    auth: AuthContext,
    services: Option<Extension<Arc<D22HttpServices>>>,
    maybe_c12: Option<Extension<C12CommandDeps>>,
    idem_key: OptionalIdempotencyKey,
    raw_body: Bytes,
) -> Result<Response, ApiError> {
    if auth.principal.role != Role::SuperAdmin {
        return Err(ApiError::new(
            CoreError::new(
                ErrorCode::Forbidden,
                "manual cost refresh requires super_admin role",
            ),
            auth.request_id.clone(),
        ));
    }
    require_write_scope(&auth)?;
    let svc = require_services(services, &auth.request_id)?;

    let parsed_body: RefreshCostBody = if raw_body.is_empty() {
        RefreshCostBody::default()
    } else {
        serde_json::from_slice(&raw_body).map_err(|e| {
            ApiError::new(
                CoreError::new(
                    ErrorCode::ValidationError,
                    format!("invalid JSON body: {e}"),
                ),
                auth.request_id.clone(),
            )
        })?
    };

    let account_filter = parse_optional_account_id(parsed_body.account_id.as_deref())
        .map_err(|e| ApiError::new(e, auth.request_id.clone()))?;

    let digest_str = canonical_request_digest(
        "POST",
        Some("/api/v1/cost/refresh"),
        &json!({ "account_id": account_filter.map(|a| a.0) }),
    )
    .map_err(|e| ApiError::new(e, auth.request_id.clone()))?;
    let request_digest =
        digest_str_to_bytes(&digest_str).map_err(|e| ApiError::new(e, auth.request_id.clone()))?;

    let svc_cl = Arc::clone(&svc);
    let principal = auth.principal.clone();
    let req_id = auth.request_id.clone();

    run_sync_with_idempotency(
        &svc,
        maybe_c12,
        &auth,
        idem_key,
        "cost.refresh",
        request_digest,
        account_filter,
        move || async move {
            let now = svc_cl.clock.now_utc();
            if svc_cl.refresh_cooldown_secs > 0 {
                if let Some(last_ts) = svc_cl.repo.last_cost_refresh_at(&principal).await? {
                    let elapsed = (now - last_ts).num_seconds();
                    if elapsed < svc_cl.refresh_cooldown_secs {
                        let retry_after = (svc_cl.refresh_cooldown_secs - elapsed).max(1) as u64;
                        return Err(CoreError::new(
                            ErrorCode::RateLimited,
                            format!(
                                "manual cost refresh is cooling down; retry in {retry_after}s (each ce:GetCostAndUsage call costs $0.01)"
                            ),
                        ));
                    }
                }
            }

            let job_id = svc_cl
                .repo
                .create_cost_refresh_job(&principal, &req_id, account_filter)
                .await?;

            let mut synced_accounts = 0usize;
            let mut alerts_triggered = 0usize;
            let mut final_state = JobState::Queued;
            let mut sync_notes = Vec::new();

            if let Some(ref resolver) = svc_cl.clients_resolver {
                let targets = svc_cl
                    .repo
                    .list_enabled_accounts_for_sync(Some(&principal), account_filter)
                    .await?;
                let month = NaiveDate::from_ymd_opt(now.date_naive().year(), now.date_naive().month(), 1)
                    .unwrap_or_else(|| now.date_naive());

                for target in targets {
                    let ctx = CloudCallContext {
                        account_id: target.cloud_account_id,
                        aws_account_id: target.aws_account_id.clone(),
                        region: "us-east-1".to_string(),
                        credential_id: target.active_credential_id.unwrap_or_else(|| cp_core::CredentialId(Uuid::nil())),
                        credential_version: 1,
                        request_id: req_id.clone(),
                    };
                    let bundle = match resolver.resolve_clients(&principal, &target, &req_id).await {
                        Ok(b) => b,
                        Err(err) => {
                            sync_notes.push(format!("{}: {}", target.aws_account_id.0, err.message));
                            continue;
                        }
                    };
                    let sync_out = sync_account_cost_and_credits(
                        &bundle,
                        &ctx,
                        target.payer_account_id.clone(),
                        target.lightsail_monthly_estimate,
                        now,
                    )
                    .await;

                    svc_cl
                        .repo
                        .upsert_cost_snapshots(Some(&principal), &sync_out.snapshots)
                        .await?;

                    let credit_inputs: Vec<UpsertCreditBalanceInput> = sync_out
                        .credits
                        .iter()
                        .cloned()
                        .map(|c| UpsertCreditBalanceInput {
                            credit: c,
                            applicable_products: vec!["Amazon Lightsail".to_string()],
                        })
                        .collect();
                    svc_cl
                        .repo
                        .upsert_credit_balances(Some(&principal), &credit_inputs)
                        .await?;

                    svc_cl
                        .repo
                        .upsert_aws_budgets_cache(
                            Some(&principal),
                            target.cloud_account_id,
                            Some(&sync_out.payer_account_id),
                            &sync_out.aws_budgets,
                            month,
                            now,
                        )
                        .await?;

                    let credit_alerts = evaluate_credit_alerts(
                        &sync_out.credits,
                        now,
                        svc_cl.credit_expiry_warn_days,
                        svc_cl.credit_low_balance_threshold.as_ref(),
                    );
                    for ca in credit_alerts {
                        let ev_type = match ca.kind {
                            cp_providers::cost::CreditAlertKind::Expired => "cost.credit_expired",
                            cp_providers::cost::CreditAlertKind::ExpiringSoon => "cost.credit_expiring",
                            cp_providers::cost::CreditAlertKind::LowBalance => "cost.credit_low_balance",
                        };
                        let payload = json!({
                            "event": ev_type,
                            "payer_account_id": ca.payer_account_id.0,
                            "credit_source_id": ca.credit_source_id,
                            "credit_name": ca.credit_name,
                            "remaining_amount": ca.remaining_amount,
                            "expires_at": ca.expires_at,
                            "message": ca.message,
                        });
                        if svc_cl
                            .repo
                            .dispatch_deduped_cost_alert(
                                Some(&principal),
                                &ca.dedupe_key,
                                ev_type,
                                ca.severity,
                                None,
                                None,
                                Some(ca.cloud_account_id),
                                payload,
                                Some(&req_id),
                            )
                            .await?
                            .is_some()
                        {
                            alerts_triggered += 1;
                        }
                    }

                    sync_notes.extend(sync_out.notes);
                    synced_accounts += 1;
                }

                // Re-evaluate all panel budgets against freshly synced spend
                let budgets = svc_cl.repo.list_budgets(&principal).await?;
                for b in &budgets {
                    if b.source == "panel" {
                        let _ = evaluate_single_budget_alerts(&svc_cl, &principal, b, &req_id).await;
                    }
                }
                final_state = JobState::Succeeded;
            }

            svc_cl
                .repo
                .finish_cost_refresh_job(
                    &principal,
                    job_id,
                    final_state,
                    json!({
                        "synced_accounts": synced_accounts,
                        "alerts_triggered": alerts_triggered,
                        "notes": sync_notes,
                    }),
                    None,
                )
                .await?;

            let job_id_str = job_id.to_string();
            Ok((
                StatusCode::ACCEPTED.as_u16(),
                AsyncAcceptedDto {
                    job_id: Some(job_id_str.clone()),
                    batch_id: None,
                    status: final_state,
                    status_url: format!("/api/v1/jobs/{job_id_str}"),
                    message: Some(format!(
                        "Cost Explorer / Billing refresh completed for {synced_accounts} account(s) (ce:GetCostAndUsage incurs $0.01 per paginated request)."
                    )),
                },
            ))
        },
    )
    .await
}
