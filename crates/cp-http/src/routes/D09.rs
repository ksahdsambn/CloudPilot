//! Task D09 (`SCH-01`, `JOB-02`): Schedule, expiration, preview, extend, pause/resume,
//! and run-now HTTP routes (`/api/v1/schedules*`).

use crate::common::{
    canonical_request_digest, compute_target_scope_digest, digest_str_to_bytes,
    set_request_id_header, ApiError, AppState, AuthContext, KeysetCursor,
    OptionalConfirmationToken, OptionalIdempotencyKey, PaginationParams,
    X_IDEMPOTENCY_REPLAYED_HEADER,
};
use crate::routes::c12::{dispatch_http_command, C12CommandDeps};
use axum::{
    extract::{rejection::JsonRejection, Extension, Path},
    http::{header::CONTENT_TYPE, HeaderValue, StatusCode},
    response::{IntoResponse, Response},
    routing::{get, post},
    Json, Router,
};
use chrono::{DateTime, Utc};
use cp_core::vectors::canonical_params_digest;
use cp_core::{
    AuthIdentityType, Clock, CoreError, CoreResult, ErrorCode, InstanceId, PaginationMeta,
    RequestId, ResourceGenerationRef, ResourceKind, ScheduleActionKind, ScheduleId, ScheduleKind,
};
use cp_db::repos::d09::{
    CreateScheduleDbItem, D09Repo, ExtendScheduleDbInput, ScheduleConfirmationCheck,
    ScheduleIdemInput, ScheduleIdemOutcome, ScheduleInstanceContext, ScheduleRecord,
    ScheduleSortBy, UpdateScheduleDbInput,
};
use cp_domain::schedule::cron::validate_iana_timezone;
use cp_domain::schedule::rules::{
    compute_schedule_initial_next_run, evaluate_schedule_lock_priority, instance_generation_refs,
    lock_snapshot_for_action, preview_next_5_for_record, preview_schedule_spec,
    schedule_action_to_job_action, validate_schedule_spec, ScheduleSpecInput,
    SCHEDULE_EXPIRE_DESTROY_CONFIRM_ACTION,
};
use cp_jobs::commands::PgCommandBus;
use cp_jobs::jobs::hash_confirmation_token;
use cp_providers::aws::credentials::SystemClock;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::HashSet;
use std::sync::Arc;
use uuid::Uuid;

/// Shared dependencies injected via `Extension(D09HttpDeps)` on the `/api/v1` router.
#[derive(Clone)]
pub struct D09HttpDeps {
    pub repo: D09Repo,
    pub clock: Arc<dyn Clock>,
    pub command_bus: Option<Arc<PgCommandBus>>,
}

impl std::fmt::Debug for D09HttpDeps {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("D09HttpDeps")
            .field("has_command_bus", &self.command_bus.is_some())
            .finish()
    }
}

impl D09HttpDeps {
    #[must_use]
    pub fn new(repo: D09Repo) -> Self {
        Self {
            repo,
            clock: Arc::new(SystemClock),
            command_bus: None,
        }
    }

    #[must_use]
    pub fn with_clock(mut self, clock: Arc<dyn Clock>) -> Self {
        self.clock = clock;
        self
    }

    #[must_use]
    pub fn with_command_bus(mut self, bus: Arc<PgCommandBus>) -> Self {
        self.command_bus = Some(bus);
        self
    }
}

/// Mount all D09 schedule routes under `/api/v1`.
pub fn router() -> Router<AppState> {
    Router::new()
        .route("/schedules", get(list_schedules).post(create_schedule))
        .route("/schedules/preview", post(preview_schedule))
        .route(
            "/schedules/{id}",
            get(get_schedule)
                .patch(update_schedule)
                .delete(delete_schedule),
        )
        .route("/schedules/{id}/pause", post(pause_schedule))
        .route("/schedules/{id}/resume", post(resume_schedule))
        .route("/schedules/{id}/run-now", post(run_schedule_now))
        .route("/schedules/{id}/extend", post(extend_schedule_expiration))
}

pub fn router_with_deps(deps: D09HttpDeps) -> Router<AppState> {
    router().layer(Extension(deps))
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ScheduleRuleDto {
    pub id: String,
    pub name: String,
    pub kind: ScheduleKind,
    pub action: ScheduleActionKind,
    pub cron_expr: Option<String>,
    pub run_at: Option<DateTime<Utc>>,
    pub duration_minutes: Option<i64>,
    pub timezone: String,
    pub enabled: bool,
    pub version: i64,
    pub target_instance_ids: Vec<String>,
    pub missed_window_seconds: i32,
    pub last_result: Option<String>,
    pub next_runs_utc: Vec<DateTime<Utc>>,
    pub next_runs_local: Vec<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ScheduleListResponseDto {
    pub items: Vec<ScheduleRuleDto>,
    pub pagination: PaginationMeta,
}

#[derive(Clone, Debug, Deserialize)]
pub struct CreateScheduleHttpRequest {
    pub name: String,
    pub kind: ScheduleKind,
    pub action: ScheduleActionKind,
    #[serde(default)]
    pub cron_expr: Option<String>,
    #[serde(default)]
    pub run_at: Option<DateTime<Utc>>,
    #[serde(default)]
    pub duration_minutes: Option<i64>,
    #[serde(default = "default_utc_tz")]
    pub timezone: String,
    pub target_instance_ids: Vec<String>,
    #[serde(default)]
    pub remind_before_minutes: Option<Vec<i32>>,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub misfire_window_seconds: Option<i32>,
    #[serde(default)]
    pub expected_version: Option<i64>,
}

fn default_utc_tz() -> String {
    "UTC".to_string()
}

const fn default_true() -> bool {
    true
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SchedulePreviewResponseDto {
    pub timezone: String,
    pub next_runs_utc: Vec<DateTime<Utc>>,
    pub next_runs_local: Vec<String>,
    pub dst_notes: Vec<String>,
}

#[derive(Clone, Debug, Deserialize)]
pub struct ExtendScheduleHttpRequest {
    pub extend_minutes: i64,
    pub expected_version: i64,
    #[serde(default)]
    pub reason: Option<String>,
}

fn require_deps(
    ext: Option<Extension<D09HttpDeps>>,
    request_id: &RequestId,
) -> Result<D09HttpDeps, ApiError> {
    ext.map(|Extension(d)| d).ok_or_else(|| {
        ApiError::new(
            CoreError::new(
                ErrorCode::InternalError,
                "D09 schedule dependencies are not configured",
            ),
            request_id.clone(),
        )
    })
}

fn parse_json_body<T: serde::de::DeserializeOwned>(
    res: Result<Json<Value>, JsonRejection>,
    req_id: &RequestId,
) -> Result<(Value, T), ApiError> {
    let Json(raw) = res.map_err(|rej| {
        ApiError::new(
            CoreError::new(
                ErrorCode::ValidationError,
                format!("invalid JSON body: {rej}"),
            )
            .with_detail("body", "malformed or unparseable JSON"),
            req_id.clone(),
        )
    })?;
    let parsed: T = serde_json::from_value(raw.clone()).map_err(|e| {
        ApiError::new(
            CoreError::new(
                ErrorCode::ValidationError,
                format!("invalid schedule payload: {e}"),
            )
            .with_detail("body", e.to_string()),
            req_id.clone(),
        )
    })?;
    Ok((raw, parsed))
}

fn parse_schedule_id(raw: &str, request_id: &RequestId) -> Result<ScheduleId, ApiError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 128 {
        return Err(ApiError::new(
            CoreError::new(ErrorCode::ValidationError, "invalid schedule id"),
            request_id.clone(),
        ));
    }
    Uuid::parse_str(trimmed).map(ScheduleId).map_err(|_| {
        ApiError::not_found(request_id.clone(), format!("schedule {trimmed} not found"))
    })
}

fn parse_instance_ids(
    raw_ids: &[String],
    request_id: &RequestId,
) -> Result<Vec<InstanceId>, ApiError> {
    if raw_ids.is_empty() {
        return Err(ApiError::new(
            CoreError::new(
                ErrorCode::ValidationError,
                "target_instance_ids must contain at least one instance ID",
            )
            .with_detail("target_instance_ids", "minItems = 1"),
            request_id.clone(),
        ));
    }
    let mut seen = HashSet::with_capacity(raw_ids.len());
    let mut out = Vec::with_capacity(raw_ids.len());
    for raw in raw_ids {
        let uuid = Uuid::parse_str(raw.trim()).map_err(|_| {
            ApiError::new(
                CoreError::new(
                    ErrorCode::ValidationError,
                    format!("invalid target instance UUID: {raw}"),
                )
                .with_detail("target_instance_ids", "each entry must be a valid UUID"),
                request_id.clone(),
            )
        })?;
        let id = InstanceId(uuid);
        if seen.insert(id) {
            out.push(id);
        }
    }
    Ok(out)
}

fn require_schedule_read_scope(auth: &AuthContext) -> CoreResult<()> {
    if auth.principal.identity_type != AuthIdentityType::ApiToken {
        return Ok(());
    }
    let accepted = [
        "schedules:read",
        "schedules:write",
        "instances:read",
        "instances:write",
        "*",
    ];
    if accepted.iter().any(|s| auth.principal.has_scope(s)) {
        Ok(())
    } else {
        Err(CoreError::new(
            ErrorCode::Forbidden,
            "missing required API token scope for reading schedules",
        ))
    }
}

fn require_schedule_write_scope(
    auth: &AuthContext,
    action: Option<ScheduleActionKind>,
) -> CoreResult<()> {
    auth.require_can_mutate()?;
    if auth.principal.identity_type != AuthIdentityType::ApiToken {
        return Ok(());
    }
    let has_write = ["schedules:write", "instances:write", "*"]
        .iter()
        .any(|s| auth.principal.has_scope(s));
    if !has_write {
        return Err(CoreError::new(
            ErrorCode::Forbidden,
            "missing required API token scope for mutating schedules",
        ));
    }
    if action == Some(ScheduleActionKind::ExpireDestroy)
        && !["instances:destroy", "schedules:write", "*"]
            .iter()
            .any(|s| auth.principal.has_scope(s))
    {
        return Err(CoreError::new(
            ErrorCode::Forbidden,
            "missing required API token scope for expire_destroy schedule",
        ));
    }
    Ok(())
}

fn build_schedule_rule_dto(
    rec: &ScheduleRecord,
    target_instance_ids: Option<Vec<String>>,
    now_utc: DateTime<Utc>,
    anchor_created_at: Option<DateTime<Utc>>,
    is_instance_running: bool,
) -> CoreResult<ScheduleRuleDto> {
    let preview = preview_next_5_for_record(rec, now_utc, anchor_created_at, is_instance_running)?;
    let run_at = rec.expires_at.or(rec.run_at_utc);
    let duration_minutes = rec.duration_seconds.map(|s| (s + 59) / 60);
    Ok(ScheduleRuleDto {
        id: rec.id.0.to_string(),
        name: rec.name.clone(),
        kind: rec.schedule_kind,
        action: rec.action_kind,
        cron_expr: rec.cron_expr.clone(),
        run_at,
        duration_minutes,
        timezone: rec.iana_timezone.clone(),
        enabled: !rec.is_paused,
        version: rec.schedule_version,
        target_instance_ids: target_instance_ids
            .unwrap_or_else(|| vec![rec.instance_id.0.to_string()]),
        missed_window_seconds: rec.misfire_window_seconds,
        last_result: rec.last_result_status.clone(),
        next_runs_utc: preview.next_runs_utc,
        next_runs_local: preview.next_runs_local,
    })
}

fn idem_outcome_to_response<T: serde::Serialize>(
    outcome: ScheduleIdemOutcome<T>,
    status_on_exec: StatusCode,
    mapper: impl FnOnce(T) -> Value,
    request_id: &RequestId,
) -> Response {
    match outcome {
        ScheduleIdemOutcome::Replayed {
            http_status,
            response_body,
        } => {
            let status = StatusCode::from_u16(http_status).unwrap_or(status_on_exec);
            let bytes = serde_json::to_vec(&response_body).unwrap_or_else(|_| b"{}".to_vec());
            let mut resp = (status, [(CONTENT_TYPE, "application/json")], bytes).into_response();
            resp.headers_mut().insert(
                X_IDEMPOTENCY_REPLAYED_HEADER.clone(),
                HeaderValue::from_static("true"),
            );
            set_request_id_header(resp.headers_mut(), request_id);
            resp
        }
        ScheduleIdemOutcome::Executed(val) => {
            let body = mapper(val);
            let bytes = serde_json::to_vec(&body).unwrap_or_else(|_| b"{}".to_vec());
            let mut resp =
                (status_on_exec, [(CONTENT_TYPE, "application/json")], bytes).into_response();
            set_request_id_header(resp.headers_mut(), request_id);
            resp
        }
    }
}

fn map_schedule_records_dto(
    records: &[ScheduleRecord],
    now_utc: DateTime<Utc>,
) -> CoreResult<ScheduleRuleDto> {
    let first = records
        .first()
        .ok_or_else(|| CoreError::new(ErrorCode::InternalError, "empty schedule record slice"))?;
    let target_ids: Vec<String> = records
        .iter()
        .map(|r| r.instance_id.0.to_string())
        .collect();
    build_schedule_rule_dto(first, Some(target_ids), now_utc, None, true)
}

async fn validate_contexts_and_build_items(
    deps: &D09HttpDeps,
    auth: &AuthContext,
    parsed: &CreateScheduleHttpRequest,
    instance_ids: &[InstanceId],
    now_utc: DateTime<Utc>,
) -> Result<(Vec<CreateScheduleDbItem>, Vec<ScheduleInstanceContext>), ApiError> {
    let spec_input = ScheduleSpecInput {
        name: &parsed.name,
        kind: parsed.kind,
        action: parsed.action,
        cron_expr: parsed.cron_expr.as_deref(),
        iana_timezone: &parsed.timezone,
        run_at_utc: parsed.run_at,
        duration_minutes: parsed.duration_minutes,
        misfire_window_seconds: parsed.misfire_window_seconds,
        remind_before_minutes: parsed.remind_before_minutes.as_deref(),
        enabled: parsed.enabled,
    };
    let validated = validate_schedule_spec(&spec_input)
        .map_err(|e| ApiError::new(e, auth.request_id.clone()))?;

    let contexts = deps
        .repo
        .load_instance_contexts_for_principal(&auth.principal, instance_ids, now_utc)
        .await
        .map_err(|e| ApiError::new(e, auth.request_id.clone()))?;

    if contexts.len() != instance_ids.len() {
        return Err(ApiError::not_found(
            auth.request_id.clone(),
            "one or more target instances were not found",
        ));
    }

    let mut items = Vec::with_capacity(contexts.len());
    for ctx in &contexts {
        let Some(owner_id) = ctx.tenant_user_id else {
            return Err(ApiError::new(
                CoreError::new(
                    ErrorCode::ResourceConflict,
                    "unassigned instances must be claimed before attaching schedules",
                ),
                auth.request_id.clone(),
            ));
        };
        if !auth.principal.role.is_super_admin() && owner_id != auth.principal.user_id {
            return Err(ApiError::not_found(
                auth.request_id.clone(),
                "target instance not found",
            ));
        }

        let lock_snap = lock_snapshot_for_action(ctx, validated.action);
        let lock_eval = evaluate_schedule_lock_priority(validated.action, &lock_snap, now_utc);
        if !lock_eval.allowed {
            let code = lock_eval.error_code.unwrap_or(ErrorCode::Forbidden);
            let reason = lock_eval
                .reason
                .unwrap_or_else(|| "blocked by lock or policy".to_string());
            return Err(ApiError::new(
                CoreError::new(code, reason),
                auth.request_id.clone(),
            ));
        }

        let anchor = ctx.cloud_created_at.unwrap_or(ctx.instance_created_at);
        let is_running = ctx.power_state == cp_core::InstancePowerState::Running;
        let next_run_at =
            compute_schedule_initial_next_run(&validated, now_utc, Some(anchor), 0, is_running)
                .map_err(|e| ApiError::new(e, auth.request_id.clone()))?;

        items.push(CreateScheduleDbItem {
            instance_id: ctx.instance_id,
            tenant_user_id: owner_id,
            cloud_account_id: ctx.cloud_account_id,
            resource_generation: ctx.resource_generation,
            name: validated.name.clone(),
            schedule_kind: validated.kind,
            action_kind: validated.action,
            cron_expr: validated.cron_expr.clone(),
            iana_timezone: validated.iana_timezone.clone(),
            run_at_utc: validated.run_at_utc,
            duration_seconds: validated.duration_seconds,
            expires_at: validated.expires_at,
            misfire_window_seconds: validated.misfire_window_seconds,
            notify_before_seconds: validated.notify_before_seconds,
            is_paused: validated.is_paused,
            next_run_at,
        });
    }

    Ok((items, contexts))
}

async fn list_schedules(
    auth: AuthContext,
    pagination: PaginationParams,
    deps: Option<Extension<D09HttpDeps>>,
) -> Result<Response, ApiError> {
    require_schedule_read_scope(&auth).map_err(|e| ApiError::new(e, auth.request_id.clone()))?;
    let deps = require_deps(deps, &auth.request_id)?;
    let now_utc = deps.clock.now_utc();

    let sort_by = ScheduleSortBy::parse(pagination.sort_by.as_deref())
        .map_err(|e| ApiError::new(e, auth.request_id.clone()))?;
    let cursor = match pagination.decode_keyset_cursor() {
        Ok(Some(c)) => {
            let tie_id = Uuid::parse_str(c.tie_id.trim()).map_err(|_| {
                ApiError::new(
                    CoreError::new(
                        ErrorCode::ValidationError,
                        "invalid pagination cursor tie_id",
                    ),
                    auth.request_id.clone(),
                )
            })?;
            match sort_by {
                ScheduleSortBy::CreatedAt => {
                    let ts_str = c.sort_value.as_str().ok_or_else(|| {
                        ApiError::new(
                            CoreError::new(ErrorCode::ValidationError, "invalid cursor timestamp"),
                            auth.request_id.clone(),
                        )
                    })?;
                    let ts = DateTime::parse_from_rfc3339(ts_str)
                        .map(|dt| dt.with_timezone(&Utc))
                        .map_err(|_| {
                            ApiError::new(
                                CoreError::new(
                                    ErrorCode::ValidationError,
                                    "invalid cursor timestamp format",
                                ),
                                auth.request_id.clone(),
                            )
                        })?;
                    Some((ts, String::new(), tie_id))
                }
                ScheduleSortBy::Name => {
                    let name_val = c.sort_value.as_str().ok_or_else(|| {
                        ApiError::new(
                            CoreError::new(ErrorCode::ValidationError, "invalid cursor name"),
                            auth.request_id.clone(),
                        )
                    })?;
                    Some((now_utc, name_val.to_string(), tie_id))
                }
            }
        }
        Ok(None) => None,
        Err(e) => return Err(ApiError::new(e, auth.request_id.clone())),
    };

    let (records, has_more, total_count) = deps
        .repo
        .list_schedules(
            &auth.principal,
            pagination.limit,
            cursor,
            sort_by,
            pagination.sort_dir,
        )
        .await
        .map_err(|e| ApiError::new(e, auth.request_id.clone()))?;

    let next_cursor = if has_more {
        records
            .last()
            .map(|r| {
                let kc = match sort_by {
                    ScheduleSortBy::CreatedAt => KeysetCursor::new(
                        Value::String(r.created_at.to_rfc3339()),
                        r.id.0.to_string(),
                    ),
                    ScheduleSortBy::Name => {
                        KeysetCursor::new(Value::String(r.name.clone()), r.id.0.to_string())
                    }
                };
                kc.encode()
            })
            .transpose()
            .map_err(|e| ApiError::new(e, auth.request_id.clone()))?
    } else {
        None
    };

    let mut items = Vec::with_capacity(records.len());
    for rec in &records {
        let dto = build_schedule_rule_dto(rec, None, now_utc, None, true)
            .map_err(|e| ApiError::new(e, auth.request_id.clone()))?;
        items.push(dto);
    }

    let body = ScheduleListResponseDto {
        items,
        pagination: PaginationMeta {
            limit: pagination.limit,
            next_cursor,
            has_more,
            total_count: Some(total_count),
            sort_by: sort_by.as_str().to_string(),
            sort_dir: pagination.sort_dir,
        },
    };
    let mut resp = (StatusCode::OK, Json(body)).into_response();
    set_request_id_header(resp.headers_mut(), &auth.request_id);
    Ok(resp)
}

async fn get_schedule(
    auth: AuthContext,
    deps: Option<Extension<D09HttpDeps>>,
    Path(id_raw): Path<String>,
) -> Result<Response, ApiError> {
    require_schedule_read_scope(&auth).map_err(|e| ApiError::new(e, auth.request_id.clone()))?;
    let deps = require_deps(deps, &auth.request_id)?;
    let sched_id = parse_schedule_id(&id_raw, &auth.request_id)?;
    let now_utc = deps.clock.now_utc();

    let Some(rec) = deps
        .repo
        .get_schedule(&auth.principal, sched_id)
        .await
        .map_err(|e| ApiError::new(e, auth.request_id.clone()))?
    else {
        return Err(ApiError::not_found(
            auth.request_id.clone(),
            format!("schedule {sched_id} not found"),
        ));
    };

    let ctxs = deps
        .repo
        .load_instance_contexts_for_principal(&auth.principal, &[rec.instance_id], now_utc)
        .await
        .map_err(|e| ApiError::new(e, auth.request_id.clone()))?;
    let (anchor, is_running) = ctxs
        .first()
        .map(|c| {
            (
                Some(c.cloud_created_at.unwrap_or(c.instance_created_at)),
                c.power_state == cp_core::InstancePowerState::Running,
            )
        })
        .unwrap_or((None, true));

    let dto = build_schedule_rule_dto(&rec, None, now_utc, anchor, is_running)
        .map_err(|e| ApiError::new(e, auth.request_id.clone()))?;
    let mut resp = (StatusCode::OK, Json(dto)).into_response();
    set_request_id_header(resp.headers_mut(), &auth.request_id);
    Ok(resp)
}

async fn preview_schedule(
    auth: AuthContext,
    OptionalIdempotencyKey(_idem_key): OptionalIdempotencyKey,
    deps: Option<Extension<D09HttpDeps>>,
    body_res: Result<Json<Value>, JsonRejection>,
) -> Result<Response, ApiError> {
    require_schedule_read_scope(&auth).map_err(|e| ApiError::new(e, auth.request_id.clone()))?;
    let (_raw, parsed): (Value, CreateScheduleHttpRequest) =
        parse_json_body(body_res, &auth.request_id)?;
    let _ = parse_instance_ids(&parsed.target_instance_ids, &auth.request_id)?;

    let now_utc = deps
        .map(|Extension(d)| d.clock.now_utc())
        .unwrap_or_else(Utc::now);

    let spec_input = ScheduleSpecInput {
        name: &parsed.name,
        kind: parsed.kind,
        action: parsed.action,
        cron_expr: parsed.cron_expr.as_deref(),
        iana_timezone: &parsed.timezone,
        run_at_utc: parsed.run_at,
        duration_minutes: parsed.duration_minutes,
        misfire_window_seconds: parsed.misfire_window_seconds,
        remind_before_minutes: parsed.remind_before_minutes.as_deref(),
        enabled: parsed.enabled,
    };

    let preview = preview_schedule_spec(&spec_input, now_utc, Some(now_utc), 0)
        .map_err(|e| ApiError::new(e, auth.request_id.clone()))?;

    let dto = SchedulePreviewResponseDto {
        timezone: preview.timezone,
        next_runs_utc: preview.next_runs_utc,
        next_runs_local: preview.next_runs_local,
        dst_notes: preview.dst_notes,
    };
    let mut resp = (StatusCode::OK, Json(dto)).into_response();
    set_request_id_header(resp.headers_mut(), &auth.request_id);
    Ok(resp)
}

async fn create_schedule(
    auth: AuthContext,
    OptionalConfirmationToken(confirm_token): OptionalConfirmationToken,
    OptionalIdempotencyKey(idem_key): OptionalIdempotencyKey,
    deps: Option<Extension<D09HttpDeps>>,
    body_res: Result<Json<Value>, JsonRejection>,
) -> Result<Response, ApiError> {
    let (raw_body, parsed): (Value, CreateScheduleHttpRequest) =
        parse_json_body(body_res, &auth.request_id)?;
    require_schedule_write_scope(&auth, Some(parsed.action))
        .map_err(|e| ApiError::new(e, auth.request_id.clone()))?;

    let deps = require_deps(deps, &auth.request_id)?;
    let now_utc = deps.clock.now_utc();
    let instance_ids = parse_instance_ids(&parsed.target_instance_ids, &auth.request_id)?;

    let (items, contexts) =
        validate_contexts_and_build_items(&deps, &auth, &parsed, &instance_ids, now_utc).await?;

    let conf_material: Option<(Vec<u8>, Vec<u8>, Vec<u8>)> =
        if parsed.action == ScheduleActionKind::ExpireDestroy {
            auth.require_recent_reauth(now_utc)
                .map_err(|e| ApiError::new(e, auth.request_id.clone()))?;
            let raw_tok = confirm_token
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    ApiError::new(
                        CoreError::new(
                            ErrorCode::ConfirmationRequired,
                            "X-Confirmation-Token header is required for expire_destroy schedules",
                        ),
                        auth.request_id.clone(),
                    )
                })?;

            let gen_pairs: Vec<(InstanceId, i64)> = contexts
                .iter()
                .map(|c| (c.instance_id, c.resource_generation))
                .collect();
            let refs = instance_generation_refs(&gen_pairs);
            let scope_str = compute_target_scope_digest(&refs)
                .map_err(|e| ApiError::new(e, auth.request_id.clone()))?;
            let scope_bytes = digest_str_to_bytes(&scope_str)
                .map_err(|e| ApiError::new(e, auth.request_id.clone()))?;
            let params_str = canonical_params_digest(&raw_body)
                .map_err(|e| ApiError::new(e, auth.request_id.clone()))?;
            let params_bytes = digest_str_to_bytes(&params_str)
                .map_err(|e| ApiError::new(e, auth.request_id.clone()))?;
            let token_hash = hash_confirmation_token(raw_tok);
            Some((token_hash, scope_bytes, params_bytes))
        } else {
            None
        };

    let accepted_conf_actions = [SCHEDULE_EXPIRE_DESTROY_CONFIRM_ACTION, "expire_destroy"];
    let conf_check = conf_material
        .as_ref()
        .map(|(th, sc, pr)| ScheduleConfirmationCheck {
            token_hash: th.as_slice(),
            accepted_actions: &accepted_conf_actions,
            target_scope_digest: sc.as_slice(),
            params_digest: pr.as_slice(),
        });

    let req_digest_str = canonical_request_digest("POST", Some("/api/v1/schedules"), &raw_body)
        .map_err(|e| ApiError::new(e, auth.request_id.clone()))?;
    let req_digest_bytes = digest_str_to_bytes(&req_digest_str)
        .map_err(|e| ApiError::new(e, auth.request_id.clone()))?;
    let idem_input = idem_key.as_ref().map(|k| ScheduleIdemInput {
        action_type: "schedule.create",
        key: k.0.trim(),
        request_digest: req_digest_bytes.as_slice(),
    });

    let outcome = deps
        .repo
        .create_schedules_atomic(
            &auth.principal,
            &items,
            conf_check.as_ref(),
            idem_input.as_ref(),
            |recs| {
                let dto = map_schedule_records_dto(recs, now_utc)?;
                let val = serde_json::to_value(&dto).map_err(|e| {
                    CoreError::new(ErrorCode::InternalError, format!("serialize dto: {e}"))
                })?;
                Ok((201, val))
            },
            Some(&auth.request_id.0),
            auth.source_ip,
            now_utc,
        )
        .await
        .map_err(|e| ApiError::new(e, auth.request_id.clone()))?;

    let resp = match outcome {
        ScheduleIdemOutcome::Replayed { .. } => idem_outcome_to_response(
            outcome,
            StatusCode::CREATED,
            |_| Value::Null,
            &auth.request_id,
        ),
        ScheduleIdemOutcome::Executed(recs) => {
            let dto = map_schedule_records_dto(&recs, now_utc)
                .map_err(|e| ApiError::new(e, auth.request_id.clone()))?;
            let val = serde_json::to_value(&dto).unwrap_or(Value::Null);
            idem_outcome_to_response(
                ScheduleIdemOutcome::Executed(val),
                StatusCode::CREATED,
                |v| v,
                &auth.request_id,
            )
        }
    };
    Ok(resp)
}

async fn update_schedule(
    auth: AuthContext,
    OptionalConfirmationToken(confirm_token): OptionalConfirmationToken,
    OptionalIdempotencyKey(idem_key): OptionalIdempotencyKey,
    deps: Option<Extension<D09HttpDeps>>,
    Path(id_raw): Path<String>,
    body_res: Result<Json<Value>, JsonRejection>,
) -> Result<Response, ApiError> {
    let sched_id = parse_schedule_id(&id_raw, &auth.request_id)?;
    let (raw_body, parsed): (Value, CreateScheduleHttpRequest) =
        parse_json_body(body_res, &auth.request_id)?;
    require_schedule_write_scope(&auth, Some(parsed.action))
        .map_err(|e| ApiError::new(e, auth.request_id.clone()))?;

    let deps = require_deps(deps, &auth.request_id)?;
    let now_utc = deps.clock.now_utc();
    let instance_ids = parse_instance_ids(&parsed.target_instance_ids, &auth.request_id)?;

    let (items, contexts) =
        validate_contexts_and_build_items(&deps, &auth, &parsed, &instance_ids, now_utc).await?;
    let primary_item = items.into_iter().next().ok_or_else(|| {
        ApiError::new(
            CoreError::new(ErrorCode::ValidationError, "target instance is required"),
            auth.request_id.clone(),
        )
    })?;

    let conf_material: Option<(Vec<u8>, Vec<u8>, Vec<u8>)> =
        if parsed.action == ScheduleActionKind::ExpireDestroy {
            auth.require_recent_reauth(now_utc)
                .map_err(|e| ApiError::new(e, auth.request_id.clone()))?;
            let raw_tok = confirm_token
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    ApiError::new(
                        CoreError::new(
                            ErrorCode::ConfirmationRequired,
                            "X-Confirmation-Token header is required for expire_destroy schedules",
                        ),
                        auth.request_id.clone(),
                    )
                })?;

            let gen_pairs: Vec<(InstanceId, i64)> = contexts
                .iter()
                .map(|c| (c.instance_id, c.resource_generation))
                .collect();
            let refs = instance_generation_refs(&gen_pairs);
            let scope_str = compute_target_scope_digest(&refs)
                .map_err(|e| ApiError::new(e, auth.request_id.clone()))?;
            let scope_bytes = digest_str_to_bytes(&scope_str)
                .map_err(|e| ApiError::new(e, auth.request_id.clone()))?;
            let params_str = canonical_params_digest(&raw_body)
                .map_err(|e| ApiError::new(e, auth.request_id.clone()))?;
            let params_bytes = digest_str_to_bytes(&params_str)
                .map_err(|e| ApiError::new(e, auth.request_id.clone()))?;
            let token_hash = hash_confirmation_token(raw_tok);
            Some((token_hash, scope_bytes, params_bytes))
        } else {
            None
        };

    let accepted_conf_actions = [SCHEDULE_EXPIRE_DESTROY_CONFIRM_ACTION, "expire_destroy"];
    let conf_check = conf_material
        .as_ref()
        .map(|(th, sc, pr)| ScheduleConfirmationCheck {
            token_hash: th.as_slice(),
            accepted_actions: &accepted_conf_actions,
            target_scope_digest: sc.as_slice(),
            params_digest: pr.as_slice(),
        });

    let path = format!("/api/v1/schedules/{}", sched_id.0);
    let req_digest_str = canonical_request_digest("PATCH", Some(&path), &raw_body)
        .map_err(|e| ApiError::new(e, auth.request_id.clone()))?;
    let req_digest_bytes = digest_str_to_bytes(&req_digest_str)
        .map_err(|e| ApiError::new(e, auth.request_id.clone()))?;
    let idem_input = idem_key.as_ref().map(|k| ScheduleIdemInput {
        action_type: "schedule.update",
        key: k.0.trim(),
        request_digest: req_digest_bytes.as_slice(),
    });

    let update_input = UpdateScheduleDbInput {
        schedule_id: sched_id,
        expected_version: parsed.expected_version,
        name: primary_item.name,
        schedule_kind: primary_item.schedule_kind,
        action_kind: primary_item.action_kind,
        cron_expr: primary_item.cron_expr,
        iana_timezone: primary_item.iana_timezone,
        run_at_utc: primary_item.run_at_utc,
        duration_seconds: primary_item.duration_seconds,
        expires_at: primary_item.expires_at,
        misfire_window_seconds: primary_item.misfire_window_seconds,
        notify_before_seconds: primary_item.notify_before_seconds,
        is_paused: primary_item.is_paused,
        next_run_at: primary_item.next_run_at,
    };

    let outcome = deps
        .repo
        .update_schedule_atomic(
            &auth.principal,
            &update_input,
            conf_check.as_ref(),
            idem_input.as_ref(),
            |rec| {
                let dto = build_schedule_rule_dto(rec, None, now_utc, None, true)?;
                let val = serde_json::to_value(&dto).map_err(|e| {
                    CoreError::new(ErrorCode::InternalError, format!("serialize dto: {e}"))
                })?;
                Ok((200, val))
            },
            Some(&auth.request_id.0),
            auth.source_ip,
            now_utc,
        )
        .await
        .map_err(|e| ApiError::new(e, auth.request_id.clone()))?;

    let resp = match outcome {
        ScheduleIdemOutcome::Replayed { .. } => {
            idem_outcome_to_response(outcome, StatusCode::OK, |_| Value::Null, &auth.request_id)
        }
        ScheduleIdemOutcome::Executed(rec) => {
            let dto = build_schedule_rule_dto(&rec, None, now_utc, None, true)
                .map_err(|e| ApiError::new(e, auth.request_id.clone()))?;
            let val = serde_json::to_value(&dto).unwrap_or(Value::Null);
            idem_outcome_to_response(
                ScheduleIdemOutcome::Executed(val),
                StatusCode::OK,
                |v| v,
                &auth.request_id,
            )
        }
    };
    Ok(resp)
}

async fn delete_schedule(
    auth: AuthContext,
    OptionalIdempotencyKey(idem_key): OptionalIdempotencyKey,
    deps: Option<Extension<D09HttpDeps>>,
    Path(id_raw): Path<String>,
) -> Result<Response, ApiError> {
    require_schedule_write_scope(&auth, None)
        .map_err(|e| ApiError::new(e, auth.request_id.clone()))?;
    let deps = require_deps(deps, &auth.request_id)?;
    let sched_id = parse_schedule_id(&id_raw, &auth.request_id)?;
    let now_utc = deps.clock.now_utc();

    let path = format!("/api/v1/schedules/{}", sched_id.0);
    let req_digest_str =
        canonical_request_digest("DELETE", Some(&path), &json!({ "id": sched_id.0 }))
            .map_err(|e| ApiError::new(e, auth.request_id.clone()))?;
    let req_digest_bytes = digest_str_to_bytes(&req_digest_str)
        .map_err(|e| ApiError::new(e, auth.request_id.clone()))?;
    let idem_input = idem_key.as_ref().map(|k| ScheduleIdemInput {
        action_type: "schedule.delete",
        key: k.0.trim(),
        request_digest: req_digest_bytes.as_slice(),
    });

    let outcome = deps
        .repo
        .delete_schedule_atomic(
            &auth.principal,
            sched_id,
            idem_input.as_ref(),
            Some(&auth.request_id.0),
            auth.source_ip,
            now_utc,
        )
        .await
        .map_err(|e| ApiError::new(e, auth.request_id.clone()))?;

    let resp = match outcome {
        ScheduleIdemOutcome::Replayed { .. } => {
            idem_outcome_to_response(outcome, StatusCode::OK, |_| Value::Null, &auth.request_id)
        }
        ScheduleIdemOutcome::Executed(deleted) => idem_outcome_to_response(
            ScheduleIdemOutcome::Executed(json!({ "deleted": deleted })),
            StatusCode::OK,
            |v| v,
            &auth.request_id,
        ),
    };
    Ok(resp)
}

async fn pause_schedule(
    auth: AuthContext,
    OptionalIdempotencyKey(idem_key): OptionalIdempotencyKey,
    deps: Option<Extension<D09HttpDeps>>,
    Path(id_raw): Path<String>,
) -> Result<Response, ApiError> {
    require_schedule_write_scope(&auth, None)
        .map_err(|e| ApiError::new(e, auth.request_id.clone()))?;
    let deps = require_deps(deps, &auth.request_id)?;
    let sched_id = parse_schedule_id(&id_raw, &auth.request_id)?;
    let now_utc = deps.clock.now_utc();

    let path = format!("/api/v1/schedules/{}/pause", sched_id.0);
    let req_digest_str =
        canonical_request_digest("POST", Some(&path), &json!({ "id": sched_id.0 }))
            .map_err(|e| ApiError::new(e, auth.request_id.clone()))?;
    let req_digest_bytes = digest_str_to_bytes(&req_digest_str)
        .map_err(|e| ApiError::new(e, auth.request_id.clone()))?;
    let idem_input = idem_key.as_ref().map(|k| ScheduleIdemInput {
        action_type: "schedule.pause",
        key: k.0.trim(),
        request_digest: req_digest_bytes.as_slice(),
    });

    let outcome = deps
        .repo
        .pause_schedule_atomic(
            &auth.principal,
            sched_id,
            idem_input.as_ref(),
            |rec| {
                let dto = build_schedule_rule_dto(rec, None, now_utc, None, true)?;
                serde_json::to_value(&dto)
                    .map(|v| (200, v))
                    .map_err(|e| CoreError::new(ErrorCode::InternalError, e.to_string()))
            },
            Some(&auth.request_id.0),
            auth.source_ip,
            now_utc,
        )
        .await
        .map_err(|e| ApiError::new(e, auth.request_id.clone()))?;

    let resp = match outcome {
        ScheduleIdemOutcome::Replayed { .. } => {
            idem_outcome_to_response(outcome, StatusCode::OK, |_| Value::Null, &auth.request_id)
        }
        ScheduleIdemOutcome::Executed(rec) => {
            let dto = build_schedule_rule_dto(&rec, None, now_utc, None, true)
                .map_err(|e| ApiError::new(e, auth.request_id.clone()))?;
            let val = serde_json::to_value(&dto).unwrap_or(Value::Null);
            idem_outcome_to_response(
                ScheduleIdemOutcome::Executed(val),
                StatusCode::OK,
                |v| v,
                &auth.request_id,
            )
        }
    };
    Ok(resp)
}

async fn resume_schedule(
    auth: AuthContext,
    OptionalIdempotencyKey(idem_key): OptionalIdempotencyKey,
    deps: Option<Extension<D09HttpDeps>>,
    Path(id_raw): Path<String>,
) -> Result<Response, ApiError> {
    require_schedule_write_scope(&auth, None)
        .map_err(|e| ApiError::new(e, auth.request_id.clone()))?;
    let deps = require_deps(deps, &auth.request_id)?;
    let sched_id = parse_schedule_id(&id_raw, &auth.request_id)?;
    let now_utc = deps.clock.now_utc();

    let path = format!("/api/v1/schedules/{}/resume", sched_id.0);
    let req_digest_str =
        canonical_request_digest("POST", Some(&path), &json!({ "id": sched_id.0 }))
            .map_err(|e| ApiError::new(e, auth.request_id.clone()))?;
    let req_digest_bytes = digest_str_to_bytes(&req_digest_str)
        .map_err(|e| ApiError::new(e, auth.request_id.clone()))?;
    let idem_input = idem_key.as_ref().map(|k| ScheduleIdemInput {
        action_type: "schedule.resume",
        key: k.0.trim(),
        request_digest: req_digest_bytes.as_slice(),
    });

    let outcome = deps
        .repo
        .resume_schedule_atomic(
            &auth.principal,
            sched_id,
            |rec, inst_ctx| {
                let anchor = inst_ctx.map(|c| c.cloud_created_at.unwrap_or(c.instance_created_at));
                let is_running =
                    inst_ctx.is_some_and(|c| c.power_state == cp_core::InstancePowerState::Running);
                let _tz = validate_iana_timezone(&rec.iana_timezone)?;
                let validated = cp_domain::schedule::rules::ValidatedScheduleSpec {
                    name: rec.name.clone(),
                    kind: rec.schedule_kind,
                    action: rec.action_kind,
                    cron_expr: rec.cron_expr.clone(),
                    iana_timezone: rec.iana_timezone.clone(),
                    run_at_utc: rec.run_at_utc,
                    duration_seconds: rec.duration_seconds,
                    expires_at: rec.expires_at,
                    misfire_window_seconds: rec.misfire_window_seconds,
                    notify_before_seconds: rec.notify_before_seconds,
                    is_paused: false,
                };
                compute_schedule_initial_next_run(
                    &validated,
                    now_utc,
                    anchor,
                    rec.accumulated_running_seconds,
                    is_running,
                )
            },
            idem_input.as_ref(),
            |rec| {
                let dto = build_schedule_rule_dto(rec, None, now_utc, None, true)?;
                serde_json::to_value(&dto)
                    .map(|v| (200, v))
                    .map_err(|e| CoreError::new(ErrorCode::InternalError, e.to_string()))
            },
            Some(&auth.request_id.0),
            auth.source_ip,
            now_utc,
        )
        .await
        .map_err(|e| ApiError::new(e, auth.request_id.clone()))?;

    let resp = match outcome {
        ScheduleIdemOutcome::Replayed { .. } => {
            idem_outcome_to_response(outcome, StatusCode::OK, |_| Value::Null, &auth.request_id)
        }
        ScheduleIdemOutcome::Executed(rec) => {
            let dto = build_schedule_rule_dto(&rec, None, now_utc, None, true)
                .map_err(|e| ApiError::new(e, auth.request_id.clone()))?;
            let val = serde_json::to_value(&dto).unwrap_or(Value::Null);
            idem_outcome_to_response(
                ScheduleIdemOutcome::Executed(val),
                StatusCode::OK,
                |v| v,
                &auth.request_id,
            )
        }
    };
    Ok(resp)
}

async fn extend_schedule_expiration(
    auth: AuthContext,
    OptionalIdempotencyKey(idem_key): OptionalIdempotencyKey,
    deps: Option<Extension<D09HttpDeps>>,
    Path(id_raw): Path<String>,
    body_res: Result<Json<Value>, JsonRejection>,
) -> Result<Response, ApiError> {
    require_schedule_write_scope(&auth, None)
        .map_err(|e| ApiError::new(e, auth.request_id.clone()))?;
    let deps = require_deps(deps, &auth.request_id)?;
    let sched_id = parse_schedule_id(&id_raw, &auth.request_id)?;
    let (raw_body, parsed): (Value, ExtendScheduleHttpRequest) =
        parse_json_body(body_res, &auth.request_id)?;
    let now_utc = deps.clock.now_utc();

    let path = format!("/api/v1/schedules/{}/extend", sched_id.0);
    let req_digest_str = canonical_request_digest("POST", Some(&path), &raw_body)
        .map_err(|e| ApiError::new(e, auth.request_id.clone()))?;
    let req_digest_bytes = digest_str_to_bytes(&req_digest_str)
        .map_err(|e| ApiError::new(e, auth.request_id.clone()))?;
    let idem_input = idem_key.as_ref().map(|k| ScheduleIdemInput {
        action_type: "schedule.extend",
        key: k.0.trim(),
        request_digest: req_digest_bytes.as_slice(),
    });

    let extend_input = ExtendScheduleDbInput {
        schedule_id: sched_id,
        expected_version: parsed.expected_version,
        extend_minutes: parsed.extend_minutes,
        reason: parsed.reason,
    };

    let outcome = deps
        .repo
        .extend_schedule_atomic(
            &auth.principal,
            &extend_input,
            idem_input.as_ref(),
            |rec| {
                let dto = build_schedule_rule_dto(rec, None, now_utc, None, true)?;
                serde_json::to_value(&dto)
                    .map(|v| (200, v))
                    .map_err(|e| CoreError::new(ErrorCode::InternalError, e.to_string()))
            },
            Some(&auth.request_id.0),
            auth.source_ip,
            now_utc,
        )
        .await
        .map_err(|e| ApiError::new(e, auth.request_id.clone()))?;

    let resp = match outcome {
        ScheduleIdemOutcome::Replayed { .. } => {
            idem_outcome_to_response(outcome, StatusCode::OK, |_| Value::Null, &auth.request_id)
        }
        ScheduleIdemOutcome::Executed(rec) => {
            let dto = build_schedule_rule_dto(&rec, None, now_utc, None, true)
                .map_err(|e| ApiError::new(e, auth.request_id.clone()))?;
            let val = serde_json::to_value(&dto).unwrap_or(Value::Null);
            idem_outcome_to_response(
                ScheduleIdemOutcome::Executed(val),
                StatusCode::OK,
                |v| v,
                &auth.request_id,
            )
        }
    };
    Ok(resp)
}

async fn run_schedule_now(
    auth: AuthContext,
    OptionalConfirmationToken(confirm_token): OptionalConfirmationToken,
    OptionalIdempotencyKey(idem_key): OptionalIdempotencyKey,
    deps: Option<Extension<D09HttpDeps>>,
    maybe_c12: Option<Extension<C12CommandDeps>>,
    Path(id_raw): Path<String>,
) -> Result<Response, ApiError> {
    let deps = require_deps(deps, &auth.request_id)?;
    let sched_id = parse_schedule_id(&id_raw, &auth.request_id)?;
    let now_utc = deps.clock.now_utc();

    let Some(sched) = deps
        .repo
        .get_schedule(&auth.principal, sched_id)
        .await
        .map_err(|e| ApiError::new(e, auth.request_id.clone()))?
    else {
        return Err(ApiError::not_found(
            auth.request_id.clone(),
            format!("schedule {sched_id} not found"),
        ));
    };

    require_schedule_write_scope(&auth, Some(sched.action_kind))
        .map_err(|e| ApiError::new(e, auth.request_id.clone()))?;

    let ctxs = deps
        .repo
        .load_instance_contexts_for_principal(&auth.principal, &[sched.instance_id], now_utc)
        .await
        .map_err(|e| ApiError::new(e, auth.request_id.clone()))?;
    let Some(ctx) = ctxs.first() else {
        return Err(ApiError::not_found(
            auth.request_id.clone(),
            "target instance not found",
        ));
    };

    let lock_snap = lock_snapshot_for_action(ctx, sched.action_kind);
    let lock_eval = evaluate_schedule_lock_priority(sched.action_kind, &lock_snap, now_utc);
    if !lock_eval.allowed {
        let code = lock_eval.error_code.unwrap_or(ErrorCode::ResourceConflict);
        let reason = lock_eval
            .reason
            .unwrap_or_else(|| "blocked by lock priority".to_string());
        return Err(ApiError::new(
            CoreError::new(code, reason),
            auth.request_id.clone(),
        ));
    }

    if sched.action_kind == ScheduleActionKind::Notify {
        let path = format!("/api/v1/schedules/{}/run-now", sched_id.0);
        let req_digest_str =
            canonical_request_digest("POST", Some(&path), &json!({ "id": sched_id.0 }))
                .map_err(|e| ApiError::new(e, auth.request_id.clone()))?;
        let req_digest_bytes = digest_str_to_bytes(&req_digest_str)
            .map_err(|e| ApiError::new(e, auth.request_id.clone()))?;
        let idem_input = idem_key.as_ref().map(|k| ScheduleIdemInput {
            action_type: "schedule.run_now",
            key: k.0.trim(),
            request_digest: req_digest_bytes.as_slice(),
        });

        let outcome = deps
            .repo
            .enqueue_notify_run_now_atomic(
                &auth.principal,
                &sched,
                idem_input.as_ref(),
                Some(&auth.request_id.0),
                auth.source_ip,
                now_utc,
            )
            .await
            .map_err(|e| ApiError::new(e, auth.request_id.clone()))?;

        return Ok(match outcome {
            ScheduleIdemOutcome::Replayed { .. } => idem_outcome_to_response(
                outcome,
                StatusCode::ACCEPTED,
                |_| Value::Null,
                &auth.request_id,
            ),
            ScheduleIdemOutcome::Executed(jid) => idem_outcome_to_response(
                ScheduleIdemOutcome::Executed(json!({
                    "job_id": jid.0.to_string(),
                    "batch_id": Value::Null,
                    "status": "queued",
                    "status_url": format!("/api/v1/jobs/{}", jid.0),
                    "message": "scheduled notify run enqueued",
                })),
                StatusCode::ACCEPTED,
                |v| v,
                &auth.request_id,
            ),
        });
    }

    let bus = maybe_c12
        .map(|Extension(c12)| c12.bus)
        .or_else(|| deps.command_bus.clone())
        .ok_or_else(|| {
            ApiError::new(
                CoreError::new(
                    ErrorCode::InternalError,
                    "C12 command bus is not configured for schedule run-now",
                ),
                auth.request_id.clone(),
            )
        })?;

    let bus_action = match sched.action_kind {
        ScheduleActionKind::Start => "compute.start",
        ScheduleActionKind::Stop | ScheduleActionKind::ExpireStop => "compute.stop",
        ScheduleActionKind::Reboot => "compute.reboot",
        ScheduleActionKind::RotateIp => "compute.rotate_ip",
        ScheduleActionKind::Snapshot => "compute.snapshot",
        ScheduleActionKind::ExpireDestroy => "compute.destroy",
        ScheduleActionKind::Notify => unreachable!(),
    };

    let target_resources = vec![ResourceGenerationRef {
        resource_type: ResourceKind::Instance,
        resource_id: sched.instance_id.0.to_string(),
        generation: sched.resource_generation,
    }];
    let payload = json!({
        "instance_id": sched.instance_id.0,
        "policy_id": sched.id.0,
        "schedule_version": sched.schedule_version,
        "run_now": true,
        "scheduled_action": schedule_action_to_job_action(sched.action_kind),
    });

    let req_id = auth.request_id.clone();
    let mut resp = dispatch_http_command(
        &bus,
        auth,
        crate::common::ExtractedRequestId(req_id.clone()),
        OptionalIdempotencyKey(idem_key),
        OptionalConfirmationToken(confirm_token),
        bus_action,
        target_resources,
        payload,
    )
    .await?;
    set_request_id_header(resp.headers_mut(), &req_id);
    Ok(resp)
}
