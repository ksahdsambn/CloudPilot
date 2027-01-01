//! Task C07: Audit logs, cloud API logs, login logs, system logs, and export routes (`LOG-01`).
//!
//! All endpoints enforce authentication via `AuthContext`, forced-RLS database isolation,
//! strict pre-export secret/script redaction, and OpenAPI keyset pagination (`limit` 1..=200,
//! default 50, stable `(occurred_at, id)` tie-breaker).

use crate::common::{
    canonical_request_digest, set_request_id_header, ApiError, AppState, AuthContext,
    ExtractedRequestId, IdempotencyCompletion, IdempotencyRecordStatus, IdempotencyResolution,
    IdempotencyStore, InMemoryIdempotencyStore, KeysetCursor, OptionalIdempotencyKey,
    PaginatedResponse, PaginationParams,
};
use axum::body::Body;
use axum::extract::{
    rejection::{JsonRejection, PathRejection, QueryRejection},
    Extension, Path, Query,
};
use axum::http::{
    header::{CONTENT_DISPOSITION, CONTENT_TYPE},
    HeaderValue, StatusCode,
};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use bytes::Bytes;
use chrono::{DateTime, Utc};
use cp_core::{
    AccountId, AuditOutcome, AuthIdentityType, AuthPrincipal, CoreError, ErrorCode, ErrorDetail,
    InstanceId, JobId, JobStatus, RequestId, SortDir,
};
use cp_db::db::DbContext;
use cp_db::repos::c07::{
    AuditLogFilter, C07Repo, CloudApiLogFilter, LoginLogFilter, TimelineCursor,
};
use cp_domain::audit::{
    format_audit_csv_row, parse_export_filters, redact_audit_row, render_redacted_export,
    AuditLogItem, AuditService, CloudApiLogItem, ExportFormat, LogExportJob, LogExportStore,
    LogKind, LoginLogItem, StoredLogExport, SystemLogItem, SystemLogLevel, SystemLogStore,
    AUDIT_CSV_HEADER, EXPORT_BATCH_SIZE,
};
use futures::stream;
use serde::Deserialize;
use serde_json::Value;
use std::sync::Arc;
use uuid::Uuid;

/// Shared C07 route backend injected via Axum `Extension<Arc<C07HttpContext>>`.
#[derive(Clone, Debug)]
pub struct C07HttpContext {
    pub audit_service: AuditService,
    pub system_logs: SystemLogStore,
    pub export_store: LogExportStore,
    pub idempotency_store: Arc<InMemoryIdempotencyStore>,
}

impl C07HttpContext {
    #[must_use]
    pub fn from_repo(repo: C07Repo) -> Self {
        Self {
            audit_service: AuditService::new(repo),
            system_logs: SystemLogStore::new(),
            export_store: LogExportStore::new(),
            idempotency_store: Arc::new(InMemoryIdempotencyStore::new()),
        }
    }

    #[must_use]
    pub fn new(
        audit_service: AuditService,
        system_logs: SystemLogStore,
        export_store: LogExportStore,
    ) -> Self {
        Self {
            audit_service,
            system_logs,
            export_store,
            idempotency_store: Arc::new(InMemoryIdempotencyStore::new()),
        }
    }
}

/// Pre-mounted C07 router (`/logs/*` nested under `/api/v1`).
pub fn router() -> Router<AppState> {
    Router::new()
        .route("/logs/audit", get(list_audit_logs))
        .route("/logs/audit/export", get(stream_audit_export))
        .route("/logs/cloud-api", get(list_cloud_api_logs))
        .route("/logs/logins", get(list_login_logs))
        .route("/logs/system", get(list_system_logs))
        .route("/logs/exports", post(create_log_export))
        .route("/logs/exports/{id}", get(get_log_export))
        .route("/logs/exports/{id}/download", get(download_log_export))
}

/// Convenience builder that attaches a [`C07HttpContext`] extension layer to [`router`].
pub fn router_with_context(ctx: Arc<C07HttpContext>) -> Router<AppState> {
    router().layer(Extension(ctx))
}

// ============================================================================
// Query & Request DTOs
// ============================================================================

#[derive(Clone, Debug, Default, Deserialize)]
pub struct AuditLogsQuery {
    pub action: Option<String>,
    pub resource_id: Option<String>,
    pub request_id: Option<String>,
    pub aws_request_id: Option<String>,
    pub job_id: Option<String>,
    pub result: Option<String>,
    pub start: Option<String>,
    pub end: Option<String>,
    pub format: Option<String>,
}

#[derive(Clone, Debug, Default, Deserialize)]
pub struct CloudApiLogsQuery {
    pub account_id: Option<String>,
    pub throttled: Option<String>,
    pub request_id: Option<String>,
    pub job_id: Option<String>,
    pub aws_request_id: Option<String>,
    pub start: Option<String>,
    pub end: Option<String>,
}

#[derive(Clone, Debug, Default, Deserialize)]
pub struct SystemLogsQuery {
    pub level: Option<String>,
    pub start: Option<String>,
    pub end: Option<String>,
}

#[derive(Clone, Debug, Deserialize)]
pub struct CreateLogExportRequest {
    pub log_kind: LogKind,
    pub format: ExportFormat,
    #[serde(default)]
    pub start: Option<DateTime<Utc>>,
    #[serde(default)]
    pub end: Option<DateTime<Utc>>,
    #[serde(default)]
    pub filters: Option<Value>,
}

// ============================================================================
// Helpers: Context, Cursor, Filter Parsing & Scope Enforcement
// ============================================================================

fn require_c07_ctx(
    maybe_ctx: Option<Extension<Arc<C07HttpContext>>>,
    request_id: &RequestId,
) -> Result<Arc<C07HttpContext>, ApiError> {
    maybe_ctx.map(|Extension(ctx)| ctx).ok_or_else(|| {
        ApiError::service_unavailable(
            request_id.clone(),
            "Audit logging service is not configured",
        )
    })
}

fn require_log_read_scope(auth: &AuthContext) -> Result<(), ApiError> {
    if auth.principal.identity_type == AuthIdentityType::ApiToken
        && !(auth.principal.has_scope("logs:read")
            || auth.principal.has_scope("audit:read")
            || auth.principal.has_scope("read"))
    {
        return Err(ApiError::forbidden(
            auth.request_id.clone(),
            "FORBIDDEN",
            "Missing required API token scope: logs:read",
        ));
    }
    Ok(())
}

fn require_log_export_scope(auth: &AuthContext) -> Result<(), ApiError> {
    if auth.principal.identity_type == AuthIdentityType::ApiToken
        && !(auth.principal.has_scope("logs:export")
            || auth.principal.has_scope("audit:export")
            || auth.principal.has_scope("logs:read")
            || auth.principal.has_scope("audit:read")
            || auth.principal.has_scope("read"))
    {
        return Err(ApiError::forbidden(
            auth.request_id.clone(),
            "FORBIDDEN",
            "Missing required API token scope: logs:export",
        ));
    }
    Ok(())
}

fn decode_timeline_cursor(
    params: &PaginationParams,
    request_id: &RequestId,
) -> Result<Option<TimelineCursor>, ApiError> {
    let Some(kc) = params
        .decode_keyset_cursor()
        .map_err(|e| ApiError::new(e, request_id.clone()))?
    else {
        return Ok(None);
    };
    let ts_str = kc.sort_value.as_str().ok_or_else(|| {
        ApiError::validation(
            request_id.clone(),
            "Invalid pagination cursor",
            vec![ErrorDetail {
                field: "cursor".to_string(),
                reason: "cursor timestamp must be an RFC3339 string".to_string(),
                code: Some("INVALID_CURSOR".to_string()),
            }],
        )
    })?;
    let occurred_at = DateTime::parse_from_rfc3339(ts_str)
        .map(|dt| dt.with_timezone(&Utc))
        .map_err(|_| {
            ApiError::validation(
                request_id.clone(),
                "Invalid pagination cursor",
                vec![ErrorDetail {
                    field: "cursor".to_string(),
                    reason: "cursor timestamp is not valid RFC3339".to_string(),
                    code: Some("INVALID_CURSOR".to_string()),
                }],
            )
        })?;
    let id = kc.tie_id.parse::<i64>().map_err(|_| {
        ApiError::validation(
            request_id.clone(),
            "Invalid pagination cursor",
            vec![ErrorDetail {
                field: "cursor".to_string(),
                reason: "cursor tie-breaker id must be an integer".to_string(),
                code: Some("INVALID_CURSOR".to_string()),
            }],
        )
    })?;
    Ok(Some(TimelineCursor { occurred_at, id }))
}

fn parse_optional_uuid(
    raw: Option<&str>,
    field: &str,
    request_id: &RequestId,
) -> Result<Option<Uuid>, ApiError> {
    let Some(trimmed) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    Uuid::parse_str(trimmed).map(Some).map_err(|_| {
        ApiError::validation(
            request_id.clone(),
            format!("Invalid {field}"),
            vec![ErrorDetail {
                field: field.to_string(),
                reason: format!("{field} must be a valid UUID"),
                code: Some("INVALID_UUID".to_string()),
            }],
        )
    })
}

fn parse_optional_datetime(
    raw: Option<&str>,
    field: &str,
    request_id: &RequestId,
) -> Result<Option<DateTime<Utc>>, ApiError> {
    let Some(trimmed) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    DateTime::parse_from_rfc3339(trimmed)
        .map(|dt| Some(dt.with_timezone(&Utc)))
        .map_err(|_| {
            ApiError::validation(
                request_id.clone(),
                format!("Invalid {field}"),
                vec![ErrorDetail {
                    field: field.to_string(),
                    reason: format!("{field} must be a valid RFC3339 timestamp"),
                    code: Some("INVALID_DATETIME".to_string()),
                }],
            )
        })
}

fn parse_optional_bool(
    raw: Option<&str>,
    field: &str,
    request_id: &RequestId,
) -> Result<Option<bool>, ApiError> {
    let Some(trimmed) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    match trimmed {
        "true" | "1" => Ok(Some(true)),
        "false" | "0" => Ok(Some(false)),
        _ => Err(ApiError::validation(
            request_id.clone(),
            format!("Invalid {field}"),
            vec![ErrorDetail {
                field: field.to_string(),
                reason: format!("{field} must be 'true' or 'false'"),
                code: Some("INVALID_BOOLEAN".to_string()),
            }],
        )),
    }
}

fn parse_audit_outcomes(
    raw: Option<&str>,
    request_id: &RequestId,
) -> Result<Option<Vec<AuditOutcome>>, ApiError> {
    let Some(trimmed) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    match trimmed {
        "succeeded" => Ok(Some(vec![AuditOutcome::Succeeded])),
        "denied" => Ok(Some(vec![AuditOutcome::Denied])),
        "failed" => Ok(Some(vec![AuditOutcome::Failed, AuditOutcome::Cancelled])),
        "cancelled" => Ok(Some(vec![AuditOutcome::Cancelled])),
        "intent" => Ok(Some(vec![AuditOutcome::Intent])),
        "unknown" | "unknown_outcome" => Ok(Some(vec![
            AuditOutcome::Intent,
            AuditOutcome::UnknownOutcome,
        ])),
        _ => Err(ApiError::validation(
            request_id.clone(),
            "Invalid result filter",
            vec![ErrorDetail {
                field: "result".to_string(),
                reason:
                    "result must be one of: succeeded, denied, failed, cancelled, intent, unknown"
                        .to_string(),
                code: Some("INVALID_ENUM".to_string()),
            }],
        )),
    }
}

fn build_audit_filter(
    q: &AuditLogsQuery,
    limit: u32,
    sort_dir: SortDir,
    cursor: Option<TimelineCursor>,
    request_id: &RequestId,
) -> Result<AuditLogFilter, ApiError> {
    let resource_id = parse_optional_uuid(q.resource_id.as_deref(), "resource_id", request_id)?
        .map(InstanceId::from);
    let job_id = parse_optional_uuid(q.job_id.as_deref(), "job_id", request_id)?.map(JobId::from);
    let outcomes = parse_audit_outcomes(q.result.as_deref(), request_id)?;
    let start = parse_optional_datetime(q.start.as_deref(), "start", request_id)?;
    let end = parse_optional_datetime(q.end.as_deref(), "end", request_id)?;

    if let (Some(s), Some(e)) = (start, end) {
        if s > e {
            return Err(ApiError::validation(
                request_id.clone(),
                "Invalid time range",
                vec![ErrorDetail {
                    field: "start".to_string(),
                    reason: "start must be <= end".to_string(),
                    code: Some("INVALID_RANGE".to_string()),
                }],
            ));
        }
    }

    Ok(AuditLogFilter {
        action: q
            .action
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string),
        resource_id,
        request_id: q
            .request_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string),
        aws_request_id: q
            .aws_request_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string),
        job_id,
        outcomes,
        actor_user_id: None,
        beneficiary_user_id: None,
        start,
        end,
        limit,
        sort_dir,
        cursor,
    })
}

// ============================================================================
// Route Handlers
// ============================================================================

async fn list_audit_logs(
    auth: AuthContext,
    ExtractedRequestId(req_id): ExtractedRequestId,
    params: PaginationParams,
    query: Result<Query<AuditLogsQuery>, QueryRejection>,
    maybe_ctx: Option<Extension<Arc<C07HttpContext>>>,
) -> Result<Response, ApiError> {
    require_log_read_scope(&auth)?;
    let ctx = require_c07_ctx(maybe_ctx, &req_id)?;
    let Query(q) = query.map_err(|rej| ApiError::from_query_rejection(rej, req_id.clone()))?;

    let sort = params
        .resolve_sort(&["occurred_at"], "occurred_at", "id")
        .map_err(|e| ApiError::new(e, req_id.clone()))?;
    let cursor = decode_timeline_cursor(&params, &req_id)?;
    let filter = build_audit_filter(&q, params.limit, sort.sort_dir, cursor, &req_id)?;

    let rows = ctx
        .audit_service
        .query_audit_logs(&auth.principal, &filter)
        .await
        .map_err(|e| ApiError::new(e, req_id.clone()))?;

    let items: Vec<AuditLogItem> = rows.iter().map(AuditLogItem::from).collect();
    let page = PaginatedResponse::from_keyset_rows(items, &params, &sort, None, |item| {
        KeysetCursor::new(
            Value::String(item.occurred_at.to_rfc3339()),
            item.id.clone(),
        )
    })
    .map_err(|e| ApiError::new(e, req_id.clone()))?;

    let mut resp = Json(page).into_response();
    set_request_id_header(resp.headers_mut(), &req_id);
    Ok(resp)
}

async fn stream_audit_export(
    auth: AuthContext,
    ExtractedRequestId(req_id): ExtractedRequestId,
    query: Result<Query<AuditLogsQuery>, QueryRejection>,
    maybe_ctx: Option<Extension<Arc<C07HttpContext>>>,
) -> Result<Response, ApiError> {
    require_log_export_scope(&auth)?;
    let ctx = require_c07_ctx(maybe_ctx, &req_id)?;
    let Query(q) = query.map_err(|rej| ApiError::from_query_rejection(rej, req_id.clone()))?;

    let format = match q.format.as_deref() {
        Some(raw) => ExportFormat::parse(raw).map_err(|e| ApiError::new(e, req_id.clone()))?,
        None => ExportFormat::Csv,
    };
    let base_filter = build_audit_filter(&q, EXPORT_BATCH_SIZE, SortDir::Desc, None, &req_id)?;
    let principal: AuthPrincipal = auth.principal.clone();
    let repo: C07Repo = ctx.audit_service.repo().clone();

    enum StreamStage {
        Header,
        Batch {
            cursor: Option<TimelineCursor>,
            first_json_item: bool,
        },
        Done,
    }

    let s = stream::unfold(StreamStage::Header, move |stage| {
        let principal = principal.clone();
        let repo = repo.clone();
        let base_filter = base_filter.clone();
        async move {
            match stage {
                StreamStage::Done => None,
                StreamStage::Header => {
                    let header_bytes = match format {
                        ExportFormat::Csv => Bytes::from_static(AUDIT_CSV_HEADER.as_bytes()),
                        ExportFormat::Json => Bytes::from_static(b"["),
                        ExportFormat::Jsonl => Bytes::new(),
                    };
                    Some((
                        Ok::<Bytes, std::io::Error>(header_bytes),
                        StreamStage::Batch {
                            cursor: None,
                            first_json_item: true,
                        },
                    ))
                }
                StreamStage::Batch {
                    cursor,
                    mut first_json_item,
                } => {
                    let mut filter = base_filter;
                    filter.cursor = cursor;
                    filter.limit = EXPORT_BATCH_SIZE.min(200);
                    match repo
                        .query_audit_logs(DbContext::for_principal(&principal), &filter)
                        .await
                    {
                        Ok(mut rows) => {
                            let limit = filter.limit as usize;
                            let has_more = rows.len() > limit;
                            if has_more {
                                rows.truncate(limit);
                            }
                            let next_cursor = if has_more {
                                rows.last().map(|r| TimelineCursor {
                                    occurred_at: r.occurred_at,
                                    id: r.id,
                                })
                            } else {
                                None
                            };

                            let mut out = Vec::new();
                            for raw_row in &rows {
                                let row = redact_audit_row(raw_row);
                                match format {
                                    ExportFormat::Csv => {
                                        out.extend_from_slice(
                                            format_audit_csv_row(&row).as_bytes(),
                                        );
                                    }
                                    ExportFormat::Jsonl => {
                                        let item = AuditLogItem::from(&row);
                                        if let Ok(line) = serde_json::to_vec(&item) {
                                            out.extend_from_slice(&line);
                                            out.push(b'\n');
                                        }
                                    }
                                    ExportFormat::Json => {
                                        if !first_json_item {
                                            out.push(b',');
                                        }
                                        first_json_item = false;
                                        let item = AuditLogItem::from(&row);
                                        if let Ok(line) = serde_json::to_vec(&item) {
                                            out.extend_from_slice(&line);
                                        }
                                    }
                                }
                            }

                            if !has_more {
                                if format == ExportFormat::Json {
                                    out.push(b']');
                                }
                                Some((Ok(Bytes::from(out)), StreamStage::Done))
                            } else {
                                Some((
                                    Ok(Bytes::from(out)),
                                    StreamStage::Batch {
                                        cursor: next_cursor,
                                        first_json_item,
                                    },
                                ))
                            }
                        }
                        Err(err) => {
                            Some((Err(std::io::Error::other(err.message)), StreamStage::Done))
                        }
                    }
                }
            }
        }
    });

    let mut resp = Response::new(Body::from_stream(s));
    *resp.status_mut() = StatusCode::OK;
    if let Ok(ct) = HeaderValue::from_str(format.content_type()) {
        resp.headers_mut().insert(CONTENT_TYPE, ct);
    }
    let disp = format!("attachment; filename=\"audit-logs.{}\"", format.file_ext());
    if let Ok(cd) = HeaderValue::from_str(&disp) {
        resp.headers_mut().insert(CONTENT_DISPOSITION, cd);
    }
    set_request_id_header(resp.headers_mut(), &req_id);
    Ok(resp)
}

async fn list_cloud_api_logs(
    auth: AuthContext,
    ExtractedRequestId(req_id): ExtractedRequestId,
    params: PaginationParams,
    query: Result<Query<CloudApiLogsQuery>, QueryRejection>,
    maybe_ctx: Option<Extension<Arc<C07HttpContext>>>,
) -> Result<Response, ApiError> {
    auth.require_super_admin()
        .map_err(|e| ApiError::new(e, req_id.clone()))?;
    require_log_read_scope(&auth)?;
    let ctx = require_c07_ctx(maybe_ctx, &req_id)?;
    let Query(q) = query.map_err(|rej| ApiError::from_query_rejection(rej, req_id.clone()))?;

    let sort = params
        .resolve_sort(&["occurred_at"], "occurred_at", "id")
        .map_err(|e| ApiError::new(e, req_id.clone()))?;
    let cursor = decode_timeline_cursor(&params, &req_id)?;

    let account_id =
        parse_optional_uuid(q.account_id.as_deref(), "account_id", &req_id)?.map(AccountId::from);
    let throttled = parse_optional_bool(q.throttled.as_deref(), "throttled", &req_id)?;
    let job_id = parse_optional_uuid(q.job_id.as_deref(), "job_id", &req_id)?.map(JobId::from);
    let start = parse_optional_datetime(q.start.as_deref(), "start", &req_id)?;
    let end = parse_optional_datetime(q.end.as_deref(), "end", &req_id)?;

    let filter = CloudApiLogFilter {
        account_id,
        throttled,
        request_id: q
            .request_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string),
        job_id,
        aws_request_id: q
            .aws_request_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string),
        service_name: None,
        operation: None,
        start,
        end,
        limit: params.limit,
        sort_dir: sort.sort_dir,
        cursor,
    };

    let rows = ctx
        .audit_service
        .query_cloud_api_logs(&auth.principal, &filter)
        .await
        .map_err(|e| ApiError::new(e, req_id.clone()))?;

    let items: Vec<CloudApiLogItem> = rows.iter().map(CloudApiLogItem::from).collect();
    let page = PaginatedResponse::from_keyset_rows(items, &params, &sort, None, |item| {
        KeysetCursor::new(
            Value::String(item.occurred_at.to_rfc3339()),
            item.id.clone(),
        )
    })
    .map_err(|e| ApiError::new(e, req_id.clone()))?;

    let mut resp = Json(page).into_response();
    set_request_id_header(resp.headers_mut(), &req_id);
    Ok(resp)
}

async fn list_login_logs(
    auth: AuthContext,
    ExtractedRequestId(req_id): ExtractedRequestId,
    params: PaginationParams,
    maybe_ctx: Option<Extension<Arc<C07HttpContext>>>,
) -> Result<Response, ApiError> {
    require_log_read_scope(&auth)?;
    let ctx = require_c07_ctx(maybe_ctx, &req_id)?;

    let sort = params
        .resolve_sort(&["occurred_at"], "occurred_at", "id")
        .map_err(|e| ApiError::new(e, req_id.clone()))?;
    let cursor = decode_timeline_cursor(&params, &req_id)?;

    let filter = LoginLogFilter {
        limit: params.limit,
        sort_dir: sort.sort_dir,
        cursor,
        ..LoginLogFilter::default()
    };

    let rows = ctx
        .audit_service
        .query_login_logs(&auth.principal, &filter)
        .await
        .map_err(|e| ApiError::new(e, req_id.clone()))?;

    let items: Vec<LoginLogItem> = rows.iter().map(LoginLogItem::from).collect();
    let page = PaginatedResponse::from_keyset_rows(items, &params, &sort, None, |item| {
        KeysetCursor::new(
            Value::String(item.occurred_at.to_rfc3339()),
            item.id.clone(),
        )
    })
    .map_err(|e| ApiError::new(e, req_id.clone()))?;

    let mut resp = Json(page).into_response();
    set_request_id_header(resp.headers_mut(), &req_id);
    Ok(resp)
}

async fn list_system_logs(
    auth: AuthContext,
    ExtractedRequestId(req_id): ExtractedRequestId,
    params: PaginationParams,
    query: Result<Query<SystemLogsQuery>, QueryRejection>,
    maybe_ctx: Option<Extension<Arc<C07HttpContext>>>,
) -> Result<Response, ApiError> {
    auth.require_super_admin()
        .map_err(|e| ApiError::new(e, req_id.clone()))?;
    require_log_read_scope(&auth)?;
    let ctx = require_c07_ctx(maybe_ctx, &req_id)?;
    let Query(q) = query.map_err(|rej| ApiError::from_query_rejection(rej, req_id.clone()))?;

    let sort = params
        .resolve_sort(&["occurred_at"], "occurred_at", "id")
        .map_err(|e| ApiError::new(e, req_id.clone()))?;
    let cursor = decode_timeline_cursor(&params, &req_id)?;

    let level = q
        .level
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(SystemLogLevel::parse)
        .transpose()
        .map_err(|e| ApiError::new(e, req_id.clone()))?;
    let start = parse_optional_datetime(q.start.as_deref(), "start", &req_id)?;
    let end = parse_optional_datetime(q.end.as_deref(), "end", &req_id)?;

    let items = ctx
        .system_logs
        .query(level, start, end, sort.sort_dir, cursor, params.limit);

    let page =
        PaginatedResponse::from_keyset_rows(items, &params, &sort, None, |item: &SystemLogItem| {
            KeysetCursor::new(
                Value::String(item.occurred_at.to_rfc3339()),
                item.id.clone(),
            )
        })
        .map_err(|e| ApiError::new(e, req_id.clone()))?;

    let mut resp = Json(page).into_response();
    set_request_id_header(resp.headers_mut(), &req_id);
    Ok(resp)
}

async fn create_log_export(
    auth: AuthContext,
    ExtractedRequestId(req_id): ExtractedRequestId,
    OptionalIdempotencyKey(idem_key): OptionalIdempotencyKey,
    maybe_ctx: Option<Extension<Arc<C07HttpContext>>>,
    payload: Result<Json<CreateLogExportRequest>, JsonRejection>,
) -> Result<Response, ApiError> {
    require_log_export_scope(&auth)?;
    let ctx = require_c07_ctx(maybe_ctx, &req_id)?;
    let Json(body) = payload.map_err(|rej| ApiError::from_json_rejection(rej, req_id.clone()))?;

    if matches!(body.log_kind, LogKind::CloudApi | LogKind::System)
        && !auth.principal.role.is_super_admin()
    {
        return Err(ApiError::forbidden(
            req_id,
            "FORBIDDEN",
            "Only super_admin can export cloud_api or system logs",
        ));
    }

    if let (Some(s), Some(e)) = (body.start, body.end) {
        if s > e {
            return Err(ApiError::validation(
                req_id,
                "Invalid time range",
                vec![ErrorDetail {
                    field: "start".to_string(),
                    reason: "start must be <= end".to_string(),
                    code: Some("INVALID_RANGE".to_string()),
                }],
            ));
        }
    }

    // Validate filters before acquiring an idempotency record so 422 requests never leave in-progress keys.
    parse_export_filters(body.log_kind, body.start, body.end, body.filters.as_ref())
        .map_err(|e| ApiError::new(e, req_id.clone()))?;

    let digest_payload = serde_json::json!({
        "log_kind": body.log_kind,
        "format": body.format,
        "start": body.start,
        "end": body.end,
        "filters": body.filters,
    });
    let request_digest = canonical_request_digest("logs.export.create", None, &digest_payload)
        .map_err(|e| ApiError::new(e, req_id.clone()))?;

    let now = Utc::now();
    if let Some(ref key) = idem_key {
        match ctx
            .idempotency_store
            .check_or_acquire(
                auth.principal.user_id,
                "logs.export.create",
                key,
                &request_digest,
                req_id.clone(),
                now,
            )
            .await?
        {
            IdempotencyResolution::Proceed => {}
            IdempotencyResolution::Replay(replay) => return Ok(replay.into_response()),
        }
    }

    let payload_bytes = render_redacted_export(
        &ctx.audit_service,
        &ctx.system_logs,
        &auth.principal,
        body.log_kind,
        body.format,
        body.start,
        body.end,
        body.filters.as_ref(),
    )
    .await
    .map_err(|e| ApiError::new(e, req_id.clone()))?;

    let export_id = LogExportStore::generate_id();
    let job = LogExportJob {
        id: export_id.clone(),
        log_kind: body.log_kind,
        format: body.format,
        status: JobStatus::Succeeded,
        download_url: Some(format!("/api/v1/logs/exports/{export_id}/download")),
        created_at: now,
    };

    ctx.export_store.insert(StoredLogExport {
        owner_user_id: auth.principal.user_id,
        job: job.clone(),
        payload: payload_bytes,
    });

    if let Some(ref key) = idem_key {
        let resp_val = serde_json::to_value(&job).map_err(|e| {
            ApiError::new(
                CoreError::new(ErrorCode::InternalError, e.to_string()),
                req_id.clone(),
            )
        })?;
        ctx.idempotency_store
            .record_response(
                auth.principal.user_id,
                "logs.export.create",
                key,
                IdempotencyCompletion {
                    http_status: StatusCode::ACCEPTED,
                    response_body: resp_val,
                    status: IdempotencyRecordStatus::Terminal,
                    job_id: None,
                    batch_id: None,
                    now: Utc::now(),
                },
            )
            .await
            .map_err(|e| ApiError::new(e, req_id.clone()))?;
    }

    let mut resp = (StatusCode::ACCEPTED, Json(job)).into_response();
    set_request_id_header(resp.headers_mut(), &req_id);
    Ok(resp)
}

async fn get_log_export(
    auth: AuthContext,
    ExtractedRequestId(req_id): ExtractedRequestId,
    export_id: Result<Path<String>, PathRejection>,
    maybe_ctx: Option<Extension<Arc<C07HttpContext>>>,
) -> Result<Response, ApiError> {
    require_log_export_scope(&auth)?;
    let ctx = require_c07_ctx(maybe_ctx, &req_id)?;
    let Path(id) = export_id.map_err(|rej| ApiError::from_path_rejection(rej, req_id.clone()))?;

    let stored = ctx
        .export_store
        .get_visible(&id, auth.principal.user_id, auth.principal.role)
        .ok_or_else(|| ApiError::not_found(req_id.clone(), "Log export job not found"))?;

    let mut resp = Json(stored.job).into_response();
    set_request_id_header(resp.headers_mut(), &req_id);
    Ok(resp)
}

async fn download_log_export(
    auth: AuthContext,
    ExtractedRequestId(req_id): ExtractedRequestId,
    export_id: Result<Path<String>, PathRejection>,
    maybe_ctx: Option<Extension<Arc<C07HttpContext>>>,
) -> Result<Response, ApiError> {
    require_log_export_scope(&auth)?;
    let ctx = require_c07_ctx(maybe_ctx, &req_id)?;
    let Path(id) = export_id.map_err(|rej| ApiError::from_path_rejection(rej, req_id.clone()))?;

    let stored = ctx
        .export_store
        .get_visible(&id, auth.principal.user_id, auth.principal.role)
        .ok_or_else(|| ApiError::not_found(req_id.clone(), "Log export job not found"))?;

    let mut resp = Response::new(Body::from(stored.payload));
    *resp.status_mut() = StatusCode::OK;
    if let Ok(ct) = HeaderValue::from_str(stored.job.format.content_type()) {
        resp.headers_mut().insert(CONTENT_TYPE, ct);
    }
    let disp = format!(
        "attachment; filename=\"{}.{}\"",
        stored.job.id,
        stored.job.format.file_ext()
    );
    if let Ok(cd) = HeaderValue::from_str(&disp) {
        resp.headers_mut().insert(CONTENT_DISPOSITION, cd);
    }
    set_request_id_header(resp.headers_mut(), &req_id);
    Ok(resp)
}
