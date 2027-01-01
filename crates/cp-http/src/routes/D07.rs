//! Task D07: Traffic metering query, bucket pagination, CSV/JSON export, and coalesced refresh HTTP routes (`NET-01`).

use crate::common::{
    async_trait, canonical_request_digest, digest_str_to_bytes, ApiError, AppState, AuthContext,
    ExtractedRequestId, KeysetCursor, OptionalIdempotencyKey, PaginatedResponse, PaginationParams,
    RawPaginationQuery,
};
use crate::routes::c02::C02HttpDeps;
use crate::routes::c12::{sync_outcome_to_response, C12CommandDeps};
use axum::{
    extract::{Extension, Path, Query},
    http::{header, HeaderValue, StatusCode},
    response::{IntoResponse, Response},
    routing::{get, post},
    Json, Router,
};
use chrono::{DateTime, Duration, SecondsFormat, Utc};
use cp_core::{
    AuthIdentityType, BucketStatus, Clock, CoreResult, ErrorDetail, GrantRepo, InstanceId, JobId,
    JobState, PaginationMeta, RequestId, Role,
};
use cp_db::{
    db::DbContext,
    repos::d07::{
        BucketCursor, BucketGranularity, D07Repo, TrafficBucketRow, DEFAULT_STALE_AFTER_SECS,
    },
};
use cp_domain::authz::{AuthzAction, C02AuthzService, PrincipalAuthzState};
use cp_domain::metering::collect::{
    evaluate_staleness, resolve_instance_quota_summary, TrafficCollector,
};
use cp_domain::metering::core::{
    billing_period_bounds, checked_usage_basis_points, METRIC_PERIOD_300S_SECS,
};
use cp_jobs::commands::SyncCommandSpec;
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use uuid::Uuid;

#[derive(Clone, Debug, Default)]
struct SystemClock;

impl Clock for SystemClock {
    fn now_utc(&self) -> DateTime<Utc> {
        Utc::now()
    }
}

/// Async/sync refresh dispatcher hook for `POST /api/v1/traffic/instances/{id}/refresh`.
#[async_trait]
pub trait TrafficRefreshDispatcher: Send + Sync {
    async fn dispatch_refresh(&self, instance_id: InstanceId, job_id: JobId) -> CoreResult<()>;
}

/// In-process dispatcher executing `TrafficCollector` and updating the job status.
#[derive(Clone)]
pub struct InlineTrafficRefreshDispatcher {
    collector: Arc<TrafficCollector>,
}

impl std::fmt::Debug for InlineTrafficRefreshDispatcher {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("InlineTrafficRefreshDispatcher").finish()
    }
}

impl InlineTrafficRefreshDispatcher {
    #[must_use]
    pub fn new(collector: Arc<TrafficCollector>) -> Self {
        Self { collector }
    }
}

#[async_trait]
impl TrafficRefreshDispatcher for InlineTrafficRefreshDispatcher {
    async fn dispatch_refresh(&self, instance_id: InstanceId, job_id: JobId) -> CoreResult<()> {
        let now = self.collector.clock().now_utc();
        match self.collector.collect_instance_by_id(instance_id).await {
            Ok(outcome) => {
                let succeeded = outcome.error.is_none();
                let err_code = if succeeded {
                    None
                } else {
                    Some("COLLECTION_ERROR")
                };
                self.collector
                    .repo()
                    .complete_traffic_refresh_job(
                        job_id,
                        succeeded,
                        err_code,
                        outcome.error.as_deref(),
                        now,
                    )
                    .await?;
                Ok(())
            }
            Err(err) => {
                let _ = self
                    .collector
                    .repo()
                    .complete_traffic_refresh_job(
                        job_id,
                        false,
                        Some("COLLECTION_FAILED"),
                        Some(&err.message),
                        now,
                    )
                    .await;
                Err(err)
            }
        }
    }
}

/// Runtime state extension for Task D07 traffic routes.
#[derive(Clone)]
pub struct D07HttpState {
    pub repo: D07Repo,
    pub clock: Arc<dyn Clock>,
    pub authz: Option<C02AuthzService>,
    pub dispatcher: Option<Arc<dyn TrafficRefreshDispatcher>>,
}

impl std::fmt::Debug for D07HttpState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("D07HttpState")
            .field("has_authz", &self.authz.is_some())
            .field("has_dispatcher", &self.dispatcher.is_some())
            .finish()
    }
}

impl D07HttpState {
    #[must_use]
    pub fn new(repo: D07Repo) -> Self {
        Self {
            repo,
            clock: Arc::new(SystemClock),
            authz: None,
            dispatcher: None,
        }
    }

    #[must_use]
    pub fn with_clock(mut self, clock: Arc<dyn Clock>) -> Self {
        self.clock = clock;
        self
    }

    #[must_use]
    pub fn with_authz(mut self, authz: C02AuthzService) -> Self {
        self.authz = Some(authz);
        self
    }

    #[must_use]
    pub fn with_dispatcher(mut self, dispatcher: Arc<dyn TrafficRefreshDispatcher>) -> Self {
        self.dispatcher = Some(dispatcher);
        self
    }

    #[must_use]
    pub fn with_collector(mut self, collector: Arc<TrafficCollector>) -> Self {
        self.clock = Arc::clone(collector.clock());
        self.dispatcher = Some(Arc::new(InlineTrafficRefreshDispatcher::new(collector)));
        self
    }
}

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/traffic/instances/{id}", get(get_instance_traffic))
        .route(
            "/traffic/instances/{id}/buckets",
            get(get_instance_traffic_buckets),
        )
        .route(
            "/traffic/instances/{id}/export",
            get(export_instance_traffic),
        )
        .route(
            "/traffic/instances/{id}/refresh",
            post(refresh_instance_traffic),
        )
}

/// Convenience builder for tests/wiring that attaches `D07HttpState` as an Axum `Extension`.
pub fn router_with_state(state: Arc<D07HttpState>) -> Router<AppState> {
    router().layer(Extension(state))
}

#[derive(Debug, Default, Deserialize)]
pub struct SummaryQueryRaw {
    pub preset: Option<String>,
    pub start: Option<String>,
    pub end: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
pub struct BucketsQueryRaw {
    pub granularity: Option<String>,
    pub start: Option<String>,
    pub end: Option<String>,
    pub limit: Option<String>,
    pub cursor: Option<String>,
    pub offset: Option<String>,
    pub sort_by: Option<String>,
    pub sort_dir: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
pub struct ExportQueryRaw {
    pub format: Option<String>,
    pub start: Option<String>,
    pub end: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct InstanceTrafficSummaryResponse {
    pub instance_id: String,
    pub period_start: DateTime<Utc>,
    pub period_end: DateTime<Utc>,
    pub network_in_bytes: i64,
    pub network_out_bytes: i64,
    pub total_bytes: i64,
    pub quota_bytes: Option<i64>,
    pub remaining_bytes: Option<i64>,
    pub utilization_basis_points: Option<i64>,
    pub quota_source: String,
    pub control_definition_note: String,
    pub completeness: String,
    pub stale: bool,
    pub gap_count: i64,
    pub last_collected_at: Option<DateTime<Utc>>,
    pub coverage_end_at: Option<DateTime<Utc>>,
    pub next_collection_at: Option<DateTime<Utc>>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct TrafficBucketResponse {
    pub bucket_start: DateTime<Utc>,
    pub bucket_end: DateTime<Utc>,
    pub granularity_seconds: i32,
    pub network_in_bytes: Option<i64>,
    pub network_out_bytes: Option<i64>,
    pub total_bytes: Option<i64>,
    pub status: BucketStatus,
}

impl From<TrafficBucketRow> for TrafficBucketResponse {
    fn from(r: TrafficBucketRow) -> Self {
        Self {
            bucket_start: r.bucket_start,
            bucket_end: r.bucket_end,
            granularity_seconds: r.granularity_seconds,
            network_in_bytes: r.network_in_bytes,
            network_out_bytes: r.network_out_bytes,
            total_bytes: r.total_bytes,
            status: r.status,
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct TrafficAsyncAcceptedResponse {
    pub job_id: Option<String>,
    pub batch_id: Option<String>,
    pub status: JobState,
    pub status_url: String,
    pub message: Option<String>,
}

fn require_state(
    ext: Option<Extension<Arc<D07HttpState>>>,
    request_id: &RequestId,
) -> Result<Arc<D07HttpState>, ApiError> {
    ext.map(|Extension(s)| s).ok_or_else(|| {
        ApiError::service_unavailable(request_id.clone(), "D07 traffic service is not wired")
    })
}

fn parse_instance_id(raw: &str, request_id: &RequestId) -> Result<InstanceId, ApiError> {
    let uuid = Uuid::parse_str(raw.trim()).map_err(|_| {
        ApiError::validation(
            request_id.clone(),
            "invalid instance id UUID",
            vec![ErrorDetail {
                field: "id".to_string(),
                reason: "id must be a valid UUID".to_string(),
                code: Some("INVALID_UUID".to_string()),
            }],
        )
    })?;
    Ok(InstanceId::from_uuid(uuid))
}

fn require_read_scope(auth: &AuthContext) -> Result<(), ApiError> {
    if auth.principal.identity_type == AuthIdentityType::ApiToken
        && !(auth.principal.has_scope("traffic:read")
            || auth.principal.has_scope("instances:read")
            || auth.principal.has_scope("read"))
    {
        return Err(ApiError::forbidden(
            auth.request_id.clone(),
            "FORBIDDEN",
            "Missing required API token scope: traffic:read",
        ));
    }
    Ok(())
}

fn require_write_scope(auth: &AuthContext) -> Result<(), ApiError> {
    if auth.principal.identity_type == AuthIdentityType::ApiToken
        && !(auth.principal.has_scope("traffic:write")
            || auth.principal.has_scope("instances:write")
            || auth.principal.has_scope("write")
            || auth.principal.has_scope("admin"))
    {
        return Err(ApiError::forbidden(
            auth.request_id.clone(),
            "FORBIDDEN",
            "Missing required API token scope: traffic:write",
        ));
    }
    Ok(())
}

fn parse_rfc3339_param(
    raw: &str,
    field: &str,
    request_id: &RequestId,
) -> Result<DateTime<Utc>, ApiError> {
    DateTime::parse_from_rfc3339(raw.trim())
        .map(|dt| dt.with_timezone(&Utc))
        .map_err(|_| {
            ApiError::validation(
                request_id.clone(),
                format!("invalid {field} RFC3339 timestamp"),
                vec![ErrorDetail {
                    field: field.to_string(),
                    reason: format!("{field} must be a valid RFC3339 date-time"),
                    code: Some("INVALID_DATETIME".to_string()),
                }],
            )
        })
}

fn resolve_summary_range(
    raw: &SummaryQueryRaw,
    now_utc: DateTime<Utc>,
    request_id: &RequestId,
) -> Result<(DateTime<Utc>, DateTime<Utc>), ApiError> {
    let preset = raw.preset.as_deref().map(str::trim).unwrap_or("this_month");
    match preset {
        "this_month" => {
            let period = billing_period_bounds(now_utc);
            Ok((period.start_utc, period.end_utc))
        }
        "last_24h" => Ok((now_utc - Duration::hours(24), now_utc)),
        "last_30d" => Ok((now_utc - Duration::days(30), now_utc)),
        "custom" => {
            let start_raw = raw
                .start
                .as_deref()
                .filter(|s| !s.trim().is_empty())
                .ok_or_else(|| {
                    ApiError::validation(
                        request_id.clone(),
                        "start is required for custom preset",
                        vec![ErrorDetail {
                            field: "start".to_string(),
                            reason: "start timestamp is required when preset=custom".to_string(),
                            code: Some("REQUIRED".to_string()),
                        }],
                    )
                })?;
            let end_raw = raw
                .end
                .as_deref()
                .filter(|s| !s.trim().is_empty())
                .ok_or_else(|| {
                    ApiError::validation(
                        request_id.clone(),
                        "end is required for custom preset",
                        vec![ErrorDetail {
                            field: "end".to_string(),
                            reason: "end timestamp is required when preset=custom".to_string(),
                            code: Some("REQUIRED".to_string()),
                        }],
                    )
                })?;
            let start = parse_rfc3339_param(start_raw, "start", request_id)?;
            let end = parse_rfc3339_param(end_raw, "end", request_id)?;
            if end <= start {
                return Err(ApiError::validation(
                    request_id.clone(),
                    "end must be strictly after start",
                    vec![ErrorDetail {
                        field: "end".to_string(),
                        reason: "end must be strictly greater than start".to_string(),
                        code: Some("INVALID_RANGE".to_string()),
                    }],
                ));
            }
            Ok((start, end))
        }
        other => Err(ApiError::validation(
            request_id.clone(),
            format!("invalid preset: {other}"),
            vec![ErrorDetail {
                field: "preset".to_string(),
                reason: "preset must be one of: this_month, last_24h, last_30d, custom".to_string(),
                code: Some("INVALID_ENUM".to_string()),
            }],
        )),
    }
}

fn resolve_optional_range(
    start_opt: Option<&str>,
    end_opt: Option<&str>,
    default_start: DateTime<Utc>,
    default_end: DateTime<Utc>,
    request_id: &RequestId,
) -> Result<(DateTime<Utc>, DateTime<Utc>), ApiError> {
    let start = match start_opt.map(str::trim).filter(|s| !s.is_empty()) {
        Some(s) => parse_rfc3339_param(s, "start", request_id)?,
        None => default_start,
    };
    let end = match end_opt.map(str::trim).filter(|s| !s.is_empty()) {
        Some(e) => parse_rfc3339_param(e, "end", request_id)?,
        None => default_end,
    };
    if end <= start {
        return Err(ApiError::validation(
            request_id.clone(),
            "end must be strictly after start",
            vec![ErrorDetail {
                field: "end".to_string(),
                reason: "end must be strictly greater than start".to_string(),
                code: Some("INVALID_RANGE".to_string()),
            }],
        ));
    }
    Ok((start, end))
}

async fn enforce_c02_read_authz(
    authz: Option<&C02AuthzService>,
    auth: &AuthContext,
    instance_id: InstanceId,
    now_utc: DateTime<Utc>,
    request_id: &RequestId,
) -> Result<(), ApiError> {
    let Some(svc) = authz else {
        return Ok(());
    };
    let principal_state = PrincipalAuthzState::from(&auth.principal);
    svc.authorize_instance_action(
        &principal_state,
        instance_id,
        AuthzAction::ReadResource,
        now_utc,
    )
    .await
    .map_err(|e| ApiError::new(e, request_id.clone()))?;
    Ok(())
}

async fn enforce_c02_refresh_authz(
    authz: Option<&C02AuthzService>,
    auth: &AuthContext,
    instance_id: InstanceId,
    now_utc: DateTime<Utc>,
    request_id: &RequestId,
) -> Result<(), ApiError> {
    let Some(svc) = authz else {
        return Ok(());
    };
    let principal_state = PrincipalAuthzState::from(&auth.principal);
    let decision = svc
        .authorize_instance_action(
            &principal_state,
            instance_id,
            AuthzAction::ReadResource,
            now_utc,
        )
        .await
        .map_err(|e| ApiError::new(e, request_id.clone()))?;

    if auth.principal.role == Role::Member {
        if let Some(account_id) = decision.cloud_account_id {
            let grant = svc
                .repo()
                .find_active_grant(&auth.principal, auth.principal.user_id, account_id)
                .await
                .map_err(|e| ApiError::new(e, request_id.clone()))?;
            let valid_grant = grant.is_some_and(|g| {
                g.status == cp_core::GrantStatus::Active
                    && g.expires_at.is_none_or(|exp| exp > now_utc)
            });
            if !valid_grant {
                return Err(ApiError::forbidden(
                    request_id.clone(),
                    "FORBIDDEN",
                    "Active account grant is required to refresh traffic metrics",
                ));
            }
        }
    }
    Ok(())
}

/// `GET /api/v1/traffic/instances/{id}`
async fn get_instance_traffic(
    auth: AuthContext,
    ExtractedRequestId(request_id): ExtractedRequestId,
    Path(id): Path<String>,
    Query(query): Query<SummaryQueryRaw>,
    state: Option<Extension<Arc<D07HttpState>>>,
    c02_deps: Option<Extension<C02HttpDeps>>,
) -> Result<impl IntoResponse, ApiError> {
    auth.require_role(&[Role::SuperAdmin, Role::Member, Role::Readonly])
        .map_err(|e| ApiError::new(e, request_id.clone()))?;
    require_read_scope(&auth)?;

    let st = require_state(state, &request_id)?;
    let instance_id = parse_instance_id(&id, &request_id)?;
    let now_utc = st.clock.now_utc();
    let (period_start, period_end) = resolve_summary_range(&query, now_utc, &request_id)?;

    let authz_svc = st
        .authz
        .as_ref()
        .or_else(|| c02_deps.as_ref().map(|Extension(d)| &d.authz));
    enforce_c02_read_authz(authz_svc, &auth, instance_id, now_utc, &request_id).await?;

    let ctx = DbContext::for_principal(&auth.principal);
    let summary = st
        .repo
        .query_instance_traffic_summary(&ctx, instance_id, period_start, period_end)
        .await
        .map_err(|e| ApiError::new(e, request_id.clone()))?
        .ok_or_else(|| {
            ApiError::not_found(
                request_id.clone(),
                format!("instance {} not found", instance_id.0),
            )
        })?;

    let (quota_bytes, quota_source) = resolve_instance_quota_summary(
        &summary.region,
        &summary.bundle_id,
        summary.catalog_monthly_transfer_bytes,
        summary.catalog_fetched_at,
        summary.user_control_limit_bytes,
        now_utc,
    )
    .map_err(|e| ApiError::new(e, request_id.clone()))?;

    let remaining_bytes = quota_bytes.map(|q| (q - summary.total_bytes).max(0));
    let utilization_basis_points = checked_usage_basis_points(
        summary.total_bytes.max(0) as u64,
        quota_bytes.filter(|q| *q > 0).map(|q| q as u64),
    )
    .map_err(|e| ApiError::new(e, request_id.clone()))?
    .and_then(|v| i64::try_from(v).ok());

    let completeness = if summary.valid_bucket_count == 0 {
        "missing"
    } else if summary.gap_count > 0 {
        "partial"
    } else if summary.used_coarse_backfill {
        "estimated"
    } else {
        "complete"
    };

    let stale_after_secs =
        i64::from(summary.stale_after_seconds.max(300)).max(DEFAULT_STALE_AFTER_SECS.min(300));
    let stale = evaluate_staleness(
        summary.coverage_end_at,
        summary.checkpoint.as_ref(),
        summary.instance_created_at,
        summary.gap_count > 0,
        now_utc,
        stale_after_secs,
    );

    let last_collected_at = summary
        .checkpoint
        .as_ref()
        .and_then(|c| c.last_collected_at)
        .or(summary.latest_bucket_collected_at);
    let next_collection_at = summary
        .checkpoint
        .as_ref()
        .and_then(|c| c.next_collection_at)
        .or_else(|| last_collected_at.map(|ts| ts + Duration::seconds(METRIC_PERIOD_300S_SECS)));

    Ok((
        StatusCode::OK,
        Json(InstanceTrafficSummaryResponse {
            instance_id: summary.instance_id.to_string(),
            period_start: summary.period_start,
            period_end: summary.period_end,
            network_in_bytes: summary.network_in_bytes,
            network_out_bytes: summary.network_out_bytes,
            total_bytes: summary.total_bytes,
            quota_bytes,
            remaining_bytes,
            utilization_basis_points,
            quota_source: quota_source.as_str().to_string(),
            control_definition_note:
                "Control usage equals NetworkIn + NetworkOut across all NICs in UTC [start, end); AWS billing may exclude uncharged paths."
                    .to_string(),
            completeness: completeness.to_string(),
            stale,
            gap_count: summary.gap_count,
            last_collected_at,
            coverage_end_at: summary.coverage_end_at,
            next_collection_at,
        }),
    ))
}

/// `GET /api/v1/traffic/instances/{id}/buckets`
async fn get_instance_traffic_buckets(
    auth: AuthContext,
    ExtractedRequestId(request_id): ExtractedRequestId,
    Path(id): Path<String>,
    Query(raw): Query<BucketsQueryRaw>,
    state: Option<Extension<Arc<D07HttpState>>>,
    c02_deps: Option<Extension<C02HttpDeps>>,
) -> Result<impl IntoResponse, ApiError> {
    auth.require_role(&[Role::SuperAdmin, Role::Member, Role::Readonly])
        .map_err(|e| ApiError::new(e, request_id.clone()))?;
    require_read_scope(&auth)?;

    let st = require_state(state, &request_id)?;
    let instance_id = parse_instance_id(&id, &request_id)?;
    let now_utc = st.clock.now_utc();

    let granularity = match raw
        .granularity
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("hourly")
    {
        "300s" => BucketGranularity::Seconds300,
        "hourly" => BucketGranularity::Hourly,
        "daily" => BucketGranularity::Daily,
        other => {
            return Err(ApiError::validation(
                request_id,
                format!("invalid granularity: {other}"),
                vec![ErrorDetail {
                    field: "granularity".to_string(),
                    reason: "granularity must be one of: 300s, hourly, daily".to_string(),
                    code: Some("INVALID_ENUM".to_string()),
                }],
            ));
        }
    };

    let raw_page = RawPaginationQuery {
        limit: raw.limit.clone(),
        cursor: raw.cursor.clone(),
        offset: raw.offset.clone(),
        sort_by: raw.sort_by.clone(),
        sort_dir: raw.sort_dir.clone(),
    };
    let page_params =
        PaginationParams::from_raw(&raw_page).map_err(|e| ApiError::new(e, request_id.clone()))?;
    let sort = page_params
        .resolve_sort(&["bucket_start"], "bucket_start", "id")
        .map_err(|e| ApiError::new(e, request_id.clone()))?;

    let decoded_cursor = match page_params
        .decode_keyset_cursor()
        .map_err(|e| ApiError::new(e, request_id.clone()))?
    {
        Some(kc) => {
            let ts_str = kc.sort_value.as_str().ok_or_else(|| {
                ApiError::validation(
                    request_id.clone(),
                    "invalid pagination cursor",
                    vec![ErrorDetail {
                        field: "cursor".to_string(),
                        reason: "cursor sort_value must be an RFC3339 timestamp".to_string(),
                        code: Some("INVALID_CURSOR".to_string()),
                    }],
                )
            })?;
            let bucket_start = DateTime::parse_from_rfc3339(ts_str)
                .map(|dt| dt.with_timezone(&Utc))
                .map_err(|_| {
                    ApiError::validation(
                        request_id.clone(),
                        "invalid pagination cursor",
                        vec![ErrorDetail {
                            field: "cursor".to_string(),
                            reason: "cursor timestamp is not valid RFC3339".to_string(),
                            code: Some("INVALID_CURSOR".to_string()),
                        }],
                    )
                })?;
            let tie_id = kc.tie_id.parse::<i64>().map_err(|_| {
                ApiError::validation(
                    request_id.clone(),
                    "invalid pagination cursor",
                    vec![ErrorDetail {
                        field: "cursor".to_string(),
                        reason: "cursor tie_id must be an integer".to_string(),
                        code: Some("INVALID_CURSOR".to_string()),
                    }],
                )
            })?;
            Some(BucketCursor {
                bucket_start,
                id: tie_id,
            })
        }
        None => None,
    };

    let (default_start, default_end) = match granularity {
        BucketGranularity::Seconds300 => (now_utc - Duration::hours(24), now_utc),
        BucketGranularity::Hourly => (now_utc - Duration::days(30), now_utc),
        BucketGranularity::Daily => {
            let period = billing_period_bounds(now_utc);
            (period.start_utc, period.end_utc)
        }
    };
    let (start, end) = resolve_optional_range(
        raw.start.as_deref(),
        raw.end.as_deref(),
        default_start,
        default_end,
        &request_id,
    )?;

    let authz_svc = st
        .authz
        .as_ref()
        .or_else(|| c02_deps.as_ref().map(|Extension(d)| &d.authz));
    enforce_c02_read_authz(authz_svc, &auth, instance_id, now_utc, &request_id).await?;

    let ctx = DbContext::for_principal(&auth.principal);
    let (items, next_cursor, has_more, total_count) = st
        .repo
        .query_instance_buckets(
            &ctx,
            instance_id,
            granularity,
            start,
            end,
            page_params.limit,
            decoded_cursor.as_ref(),
            sort.sort_dir,
        )
        .await
        .map_err(|e| ApiError::new(e, request_id.clone()))?
        .ok_or_else(|| {
            ApiError::not_found(
                request_id.clone(),
                format!("instance {} not found", instance_id.0),
            )
        })?;

    let encoded_cursor = next_cursor
        .map(|c| {
            KeysetCursor::new(
                serde_json::json!(c.bucket_start.to_rfc3339()),
                c.id.to_string(),
            )
            .encode()
        })
        .transpose()
        .map_err(|e| ApiError::new(e, request_id.clone()))?;

    let dto_items: Vec<TrafficBucketResponse> = items.into_iter().map(Into::into).collect();
    let resp = PaginatedResponse::new(
        dto_items,
        PaginationMeta {
            limit: page_params.limit,
            next_cursor: encoded_cursor,
            has_more,
            total_count: Some(total_count),
            sort_by: sort.sort_by,
            sort_dir: sort.sort_dir,
        },
    );

    Ok((StatusCode::OK, Json(resp)))
}

/// `GET /api/v1/traffic/instances/{id}/export`
async fn export_instance_traffic(
    auth: AuthContext,
    ExtractedRequestId(request_id): ExtractedRequestId,
    Path(id): Path<String>,
    Query(raw): Query<ExportQueryRaw>,
    state: Option<Extension<Arc<D07HttpState>>>,
    c02_deps: Option<Extension<C02HttpDeps>>,
) -> Result<Response, ApiError> {
    auth.require_role(&[Role::SuperAdmin, Role::Member, Role::Readonly])
        .map_err(|e| ApiError::new(e, request_id.clone()))?;
    require_read_scope(&auth)?;

    let st = require_state(state, &request_id)?;
    let instance_id = parse_instance_id(&id, &request_id)?;
    let now_utc = st.clock.now_utc();

    let format = match raw
        .format
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("csv")
    {
        "csv" => "csv",
        "json" => "json",
        other => {
            return Err(ApiError::validation(
                request_id,
                format!("invalid export format: {other}"),
                vec![ErrorDetail {
                    field: "format".to_string(),
                    reason: "format must be 'csv' or 'json'".to_string(),
                    code: Some("INVALID_ENUM".to_string()),
                }],
            ));
        }
    };

    let period = billing_period_bounds(now_utc);
    let (start, end) = resolve_optional_range(
        raw.start.as_deref(),
        raw.end.as_deref(),
        period.start_utc,
        period.end_utc,
        &request_id,
    )?;

    let authz_svc = st
        .authz
        .as_ref()
        .or_else(|| c02_deps.as_ref().map(|Extension(d)| &d.authz));
    enforce_c02_read_authz(authz_svc, &auth, instance_id, now_utc, &request_id).await?;

    let ctx = DbContext::for_principal(&auth.principal);
    let rows = st
        .repo
        .export_instance_buckets(&ctx, instance_id, start, end)
        .await
        .map_err(|e| ApiError::new(e, request_id.clone()))?
        .ok_or_else(|| {
            ApiError::not_found(
                request_id.clone(),
                format!("instance {} not found", instance_id.0),
            )
        })?;

    let dto_items: Vec<TrafficBucketResponse> = rows.into_iter().map(Into::into).collect();
    if format == "json" {
        return Ok((StatusCode::OK, Json(dto_items)).into_response());
    }

    let mut csv_out = String::from(
        "bucket_start,bucket_end,granularity_seconds,network_in_bytes,network_out_bytes,total_bytes,status\n",
    );
    for b in dto_items {
        let in_cell = b
            .network_in_bytes
            .map(|v| v.to_string())
            .unwrap_or_default();
        let out_cell = b
            .network_out_bytes
            .map(|v| v.to_string())
            .unwrap_or_default();
        let tot_cell = b.total_bytes.map(|v| v.to_string()).unwrap_or_default();
        let status_cell = serde_json::to_value(b.status)
            .ok()
            .and_then(|v| v.as_str().map(str::to_string))
            .unwrap_or_else(|| "missing".to_string());
        csv_out.push_str(&format!(
            "{},{},{},{},{},{},{}\n",
            b.bucket_start.to_rfc3339_opts(SecondsFormat::Secs, true),
            b.bucket_end.to_rfc3339_opts(SecondsFormat::Secs, true),
            b.granularity_seconds,
            in_cell,
            out_cell,
            tot_cell,
            status_cell
        ));
    }

    let mut resp = (StatusCode::OK, csv_out).into_response();
    resp.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/csv; charset=utf-8"),
    );
    let disp = format!("attachment; filename=\"traffic-{}.csv\"", instance_id.0);
    if let Ok(hv) = HeaderValue::from_str(&disp) {
        resp.headers_mut().insert(header::CONTENT_DISPOSITION, hv);
    }
    Ok(resp)
}

/// `POST /api/v1/traffic/instances/{id}/refresh`
async fn refresh_instance_traffic(
    auth: AuthContext,
    ExtractedRequestId(request_id): ExtractedRequestId,
    OptionalIdempotencyKey(idem_key): OptionalIdempotencyKey,
    Path(id): Path<String>,
    state: Option<Extension<Arc<D07HttpState>>>,
    c02_deps: Option<Extension<C02HttpDeps>>,
    maybe_c12: Option<Extension<C12CommandDeps>>,
) -> Result<Response, ApiError> {
    auth.require_role(&[Role::SuperAdmin, Role::Member])
        .map_err(|e| ApiError::new(e, request_id.clone()))?;
    auth.require_can_mutate()
        .map_err(|e| ApiError::new(e, request_id.clone()))?;
    require_write_scope(&auth)?;

    let st = require_state(state, &request_id)?;
    let instance_id = parse_instance_id(&id, &request_id)?;
    let now_utc = st.clock.now_utc();

    let authz_svc = st
        .authz
        .as_ref()
        .or_else(|| c02_deps.as_ref().map(|Extension(d)| &d.authz));
    enforce_c02_refresh_authz(authz_svc, &auth, instance_id, now_utc, &request_id).await?;

    let run_op = |st: Arc<D07HttpState>, auth: AuthContext, request_id: RequestId| async move {
        let ctx = DbContext::for_principal(&auth.principal);
        let enqueued = st
            .repo
            .enqueue_or_coalesce_traffic_refresh(
                &ctx,
                instance_id,
                auth.principal.user_id,
                &request_id.0,
            )
            .await?;

        if !enqueued.coalesced {
            if let Some(dispatcher) = &st.dispatcher {
                dispatcher
                    .dispatch_refresh(instance_id, enqueued.job_id)
                    .await?;
            }
        }

        let job_id_str = enqueued.job_id.to_string();
        Ok((
            StatusCode::ACCEPTED.as_u16(),
            TrafficAsyncAcceptedResponse {
                job_id: Some(job_id_str.clone()),
                batch_id: None,
                status: enqueued.status,
                status_url: format!("/api/v1/jobs/{job_id_str}"),
                message: Some(if enqueued.coalesced {
                    "coalesced onto active traffic refresh job".to_string()
                } else {
                    "traffic refresh job enqueued".to_string()
                }),
            },
        ))
    };

    if let Some(Extension(c12)) = maybe_c12 {
        let params_val = serde_json::json!({ "instance_id": instance_id.0 });
        let req_dig = canonical_request_digest(
            "traffic.refresh",
            Some(&instance_id.0.to_string()),
            &params_val,
        )
        .map_err(|e| ApiError::new(e, request_id.clone()))?;
        let request_digest =
            digest_str_to_bytes(&req_dig).map_err(|e| ApiError::new(e, request_id.clone()))?;
        let spec = SyncCommandSpec {
            principal: auth.principal.clone(),
            request_id: request_id.clone(),
            idempotency_key: idem_key,
            action: "traffic.refresh".to_string(),
            request_digest,
            cloud_account_id: None,
            beneficiary_user_id: None,
            region: None,
            source_ip: auth.source_ip,
            bypass_maintenance_gate: false,
            allow_readonly_self_service: false,
            accepted_api_scopes: vec!["traffic:write", "instances:write", "write", "admin", "*"],
            audit_action: None,
        };
        let req_id_op = request_id.clone();
        let outcome = c12
            .bus
            .execute_sync_command(spec, move || run_op(st, auth, req_id_op))
            .await
            .map_err(|e| ApiError::new(e, request_id.clone()))?;
        return Ok(sync_outcome_to_response(outcome, &request_id));
    }

    let (_, resp_body) = run_op(st, auth, request_id.clone())
        .await
        .map_err(|e| ApiError::new(e, request_id.clone()))?;
    Ok((StatusCode::ACCEPTED, Json(resp_body)).into_response())
}
