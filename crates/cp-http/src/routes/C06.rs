//! Task C06: Persistent job status, cancel, retry, batch operations,
//! and unknown-outcome resolution routes (`JOB-01`).

use crate::common::{
    compute_target_scope_digest, digest_str_to_bytes, require_recent_reauth, ApiError, AppState,
    AuthContext, OptionalConfirmationToken, OptionalIdempotencyKey, PaginationParams,
    X_IDEMPOTENCY_REPLAYED_HEADER,
};
use axum::extract::{Extension, Path, Query};
use axum::http::header::CONTENT_TYPE;
use axum::http::{HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use chrono::{DateTime, Utc};
use cp_core::vectors::canonical_params_digest;
use cp_core::{
    BatchId, CoreError, ErrorCode, InstanceId, JobId, JobState, LightsailClient, PaginationMeta,
    RequestId, ResourceGenerationRef, ResourceKind,
};
use cp_db::repos::c06::{
    evaluate_target_eligibility, BatchListFilter, C06Repo, ConfirmationVerification,
    IdempotentOutcome, JobBatchDetail, JobBatchRecord, JobListFilter, JobRecord,
    PgIdempotencyAcquire, PgIdempotencyInput,
};
use cp_jobs::jobs::{
    hash_confirmation_token, persist_reconciled_single_instance_if_applicable,
    reconcile_job_read_only_with_started, PgJobQueue, ReconcileOutcome, RetryPolicy,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::sync::Arc;
use uuid::Uuid;

/// Shared C06 HTTP service dependency wired via Axum `Extension<Arc<C06HttpService>>`.
#[derive(Clone)]
pub struct C06HttpService {
    pub repo: C06Repo,
    pub queue: PgJobQueue,
    pub lightsail: Option<Arc<dyn LightsailClient>>,
    pub retry_policy: RetryPolicy,
}

impl std::fmt::Debug for C06HttpService {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("C06HttpService")
            .field("has_lightsail", &self.lightsail.is_some())
            .finish()
    }
}

impl C06HttpService {
    #[must_use]
    pub fn new(repo: C06Repo) -> Self {
        let queue = PgJobQueue::new(repo.clone());
        Self {
            repo,
            queue,
            lightsail: None,
            retry_policy: RetryPolicy::default(),
        }
    }

    #[must_use]
    pub fn with_lightsail(mut self, lightsail: Arc<dyn LightsailClient>) -> Self {
        self.lightsail = Some(lightsail);
        self
    }

    #[must_use]
    pub fn with_retry_policy(mut self, policy: RetryPolicy) -> Self {
        self.retry_policy = policy;
        self
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct JobSummaryDto {
    pub id: String,
    pub batch_id: Option<String>,
    pub job_type: String,
    pub target_type: Option<String>,
    pub target_id: Option<String>,
    pub target_generation: Option<i64>,
    pub status: JobState,
    pub attempt_count: i32,
    pub max_attempts: i32,
    pub cloud_operation_id: Option<String>,
    pub error_code: Option<String>,
    pub error_message: Option<String>,
    pub next_retry_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
    pub finished_at: Option<DateTime<Utc>>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct JobDetailDto {
    #[serde(flatten)]
    pub summary: JobSummaryDto,
    pub actor_user_id: Option<String>,
    pub step_name: Option<String>,
    pub execution_version: i64,
    pub input_refs: Value,
    pub checkpoint: Option<Value>,
    pub cloud_result: Option<Value>,
    pub deadline_at: Option<DateTime<Utc>>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AsyncAcceptedDto {
    pub job_id: Option<String>,
    pub batch_id: Option<String>,
    pub status: JobState,
    pub status_url: String,
    pub message: Option<String>,
}

#[derive(Clone, Debug, Deserialize)]
pub struct BatchRequestDto {
    pub action: String,
    pub instance_ids: Vec<String>,
    #[serde(default)]
    pub params: Option<Value>,
    #[serde(default)]
    pub sequential: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct BatchTargetPreviewDto {
    pub instance_id: String,
    pub alias: String,
    pub eligible: bool,
    pub ineligible_reason: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct BatchPreviewResponseDto {
    pub action: String,
    pub total_count: usize,
    pub eligible_count: usize,
    pub targets: Vec<BatchTargetPreviewDto>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct BatchItemStatusDto {
    pub instance_id: String,
    pub job_id: String,
    pub status: JobState,
    pub error_message: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct BatchSummaryDto {
    pub id: String,
    pub action: String,
    pub actor_user_id: String,
    pub status: String,
    pub total_count: i32,
    pub succeeded_count: i32,
    pub failed_count: i32,
    pub pending_count: i32,
    pub cancelled_count: i32,
    pub created_at: DateTime<Utc>,
    pub finished_at: Option<DateTime<Utc>>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct BatchDetailDto {
    #[serde(flatten)]
    pub summary: BatchSummaryDto,
    pub items: Vec<BatchItemStatusDto>,
}

#[derive(Clone, Debug, Deserialize)]
pub struct ResolveUnknownJobRequestDto {
    pub resolution: String,
    pub note: String,
}

#[derive(Clone, Debug, Default, Deserialize)]
pub struct ListJobsQuery {
    pub status: Option<String>,
    pub job_type: Option<String>,
    pub instance_id: Option<String>,
    pub target_id: Option<String>,
    pub batch_id: Option<String>,
}

#[derive(Clone, Debug, Default, Deserialize)]
pub struct ExportBatchQuery {
    pub format: Option<String>,
}

fn job_record_to_summary(rec: &JobRecord) -> JobSummaryDto {
    let e = &rec.entity;
    JobSummaryDto {
        id: e.id.0.to_string(),
        batch_id: e.batch_id.map(|b| b.0.to_string()),
        job_type: e.action_type.clone(),
        target_type: e.instance_id.map(|_| "instance".to_string()),
        target_id: e.instance_id.map(|i| i.0.to_string()),
        target_generation: e.target_resource_generation,
        status: e.status,
        attempt_count: e.attempt_count,
        max_attempts: e.max_attempts,
        cloud_operation_id: e.cloud_operation_id.clone(),
        error_code: e.last_error_code.clone(),
        error_message: e.last_error_message.clone(),
        next_retry_at: if e.status == JobState::Retrying {
            Some(e.next_run_at)
        } else {
            None
        },
        created_at: e.created_at,
        updated_at: e.updated_at,
        finished_at: rec.finished_at,
    }
}

fn job_record_to_detail(rec: &JobRecord) -> JobDetailDto {
    let e = &rec.entity;
    JobDetailDto {
        summary: job_record_to_summary(rec),
        actor_user_id: e.actor_user_id.map(|u| u.0.to_string()),
        step_name: e.step_name.clone(),
        execution_version: e.execution_version,
        input_refs: e.input_ref.clone(),
        checkpoint: if e.checkpoint.is_null() {
            None
        } else {
            Some(e.checkpoint.clone())
        },
        cloud_result: rec.cloud_result.clone(),
        deadline_at: e.deadline_at,
    }
}

fn batch_record_to_summary(b: &JobBatchRecord) -> BatchSummaryDto {
    BatchSummaryDto {
        id: b.id.0.to_string(),
        action: b.action_type.clone(),
        actor_user_id: b.actor_user_id.0.to_string(),
        status: b.status.clone(),
        total_count: b.total_items,
        succeeded_count: b.succeeded_items,
        failed_count: b.failed_items,
        pending_count: b.pending_items,
        cancelled_count: b.cancelled_items,
        created_at: b.created_at,
        finished_at: b.finished_at,
    }
}

fn batch_detail_to_dto(detail: &JobBatchDetail) -> BatchDetailDto {
    BatchDetailDto {
        summary: batch_record_to_summary(&detail.summary),
        items: detail
            .items
            .iter()
            .map(|item| BatchItemStatusDto {
                instance_id: item
                    .instance_id
                    .map(|i| i.0.to_string())
                    .unwrap_or_default(),
                job_id: item.job_id.0.to_string(),
                status: item.status,
                error_message: item.error_message.clone(),
            })
            .collect(),
    }
}

fn parse_uuid_param(raw: &str, field: &str, request_id: &RequestId) -> Result<Uuid, ApiError> {
    Uuid::parse_str(raw.trim()).map_err(|_| {
        ApiError::new(
            CoreError::new(ErrorCode::ValidationError, format!("invalid {field} UUID"))
                .with_detail(field, "must be a valid UUID"),
            request_id.clone(),
        )
    })
}

fn get_service(
    ext: Option<Extension<Arc<C06HttpService>>>,
    request_id: &RequestId,
) -> Result<Arc<C06HttpService>, ApiError> {
    ext.map(|Extension(s)| s).ok_or_else(|| {
        ApiError::new(
            CoreError::new(ErrorCode::InternalError, "C06 service is not initialized"),
            request_id.clone(),
        )
    })
}

fn parse_offset_cursor(cursor: Option<&str>) -> u64 {
    cursor
        .and_then(|c| c.strip_prefix("offset:"))
        .and_then(|n| n.parse::<u64>().ok())
        .unwrap_or(0)
}

fn parse_job_state_param(raw: &str, request_id: &RequestId) -> Result<JobState, ApiError> {
    match raw.trim() {
        "queued" => Ok(JobState::Queued),
        "running" => Ok(JobState::Running),
        "waiting_cloud" => Ok(JobState::WaitingCloud),
        "waiting_verification" => Ok(JobState::WaitingVerification),
        "retrying" => Ok(JobState::Retrying),
        "succeeded" => Ok(JobState::Succeeded),
        "failed" => Ok(JobState::Failed),
        "cancelled" => Ok(JobState::Cancelled),
        "unknown_outcome" => Ok(JobState::UnknownOutcome),
        _ => Err(ApiError::new(
            CoreError::new(ErrorCode::ValidationError, "invalid status filter")
                .with_detail("status", "unsupported job status value"),
            request_id.clone(),
        )),
    }
}

/// Compute `(target_scope_digest, params_digest)` bytes matching `reauth_confirmations`
/// for destructive batch confirmation tokens (`API-01`).
pub fn compute_batch_confirmation_digests(
    action: &str,
    targets: &[(InstanceId, i64)],
    params: &Value,
    sequential: bool,
) -> cp_core::CoreResult<(Vec<u8>, Vec<u8>)> {
    let refs: Vec<ResourceGenerationRef> = targets
        .iter()
        .map(|(id, gen_num)| ResourceGenerationRef {
            resource_type: ResourceKind::Instance,
            resource_id: id.0.to_string(),
            generation: *gen_num,
        })
        .collect();
    let scope_str = compute_target_scope_digest(&refs)?;
    let scope_bytes = digest_str_to_bytes(&scope_str)?;
    let params_str = canonical_params_digest(&json!({
        "action": action,
        "params": params,
        "sequential": sequential,
    }))?;
    let params_bytes = digest_str_to_bytes(&params_str)?;
    Ok((scope_bytes, params_bytes))
}

fn compute_idem_digest(params_value: &Value, request_id: &RequestId) -> Result<Vec<u8>, ApiError> {
    let digest =
        canonical_params_digest(params_value).map_err(|e| ApiError::new(e, request_id.clone()))?;
    digest_str_to_bytes(&digest).map_err(|e| ApiError::new(e, request_id.clone()))
}

fn replay_response(status_code: i32, body: Value) -> Response {
    let status =
        StatusCode::from_u16(u16::try_from(status_code).unwrap_or(200)).unwrap_or(StatusCode::OK);
    let mut resp = (status, Json(body)).into_response();
    resp.headers_mut().insert(
        X_IDEMPOTENCY_REPLAYED_HEADER,
        HeaderValue::from_static("true"),
    );
    resp
}

async fn list_jobs(
    auth: AuthContext,
    svc_ext: Option<Extension<Arc<C06HttpService>>>,
    pagination: PaginationParams,
    Query(query): Query<ListJobsQuery>,
) -> Result<Json<Value>, ApiError> {
    let svc = get_service(svc_ext, &auth.request_id)?;
    let status = match query.status.as_deref() {
        Some(raw) if !raw.trim().is_empty() => Some(parse_job_state_param(raw, &auth.request_id)?),
        _ => None,
    };
    let raw_target = query
        .target_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let raw_instance = query
        .instance_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    if let (Some(t), Some(i)) = (raw_target, raw_instance) {
        if t != i {
            return Err(ApiError::new(
                CoreError::new(
                    ErrorCode::ValidationError,
                    "target_id and instance_id must match when both are supplied",
                )
                .with_detail("target_id", "conflicts with instance_id"),
                auth.request_id.clone(),
            ));
        }
    }
    let instance_id = match raw_target.or(raw_instance) {
        Some(raw) => Some(InstanceId(parse_uuid_param(
            raw,
            if raw_target.is_some() {
                "target_id"
            } else {
                "instance_id"
            },
            &auth.request_id,
        )?)),
        None => None,
    };
    let batch_id = match query.batch_id.as_deref() {
        Some(raw) if !raw.trim().is_empty() => Some(BatchId(parse_uuid_param(
            raw,
            "batch_id",
            &auth.request_id,
        )?)),
        _ => None,
    };

    let offset = pagination
        .offset
        .unwrap_or_else(|| parse_offset_cursor(pagination.cursor.as_deref()));

    let filter = JobListFilter {
        status,
        action_type: query.job_type.filter(|s| !s.trim().is_empty()),
        instance_id,
        batch_id,
        limit: pagination.limit,
        offset,
        sort_by: pagination.sort_by,
        sort_dir: pagination.sort_dir,
    };

    let (records, meta): (Vec<JobRecord>, PaginationMeta) = svc
        .repo
        .list_jobs_for_principal(&auth.principal, &filter)
        .await
        .map_err(|e| ApiError::new(e, auth.request_id.clone()))?;

    let items: Vec<JobSummaryDto> = records.iter().map(job_record_to_summary).collect();
    Ok(Json(json!({
        "items": items,
        "pagination": meta,
    })))
}

async fn get_job(
    auth: AuthContext,
    svc_ext: Option<Extension<Arc<C06HttpService>>>,
    Path(id_raw): Path<String>,
) -> Result<Json<JobDetailDto>, ApiError> {
    let svc = get_service(svc_ext, &auth.request_id)?;
    let job_id = JobId(parse_uuid_param(&id_raw, "id", &auth.request_id)?);

    let rec = svc
        .repo
        .find_job_for_principal(&auth.principal, job_id)
        .await
        .map_err(|e| ApiError::new(e, auth.request_id.clone()))?
        .ok_or_else(|| ApiError::not_found(auth.request_id.clone(), "Job not found"))?;

    Ok(Json(job_record_to_detail(&rec)))
}

async fn cancel_job(
    auth: AuthContext,
    OptionalIdempotencyKey(idem_key): OptionalIdempotencyKey,
    svc_ext: Option<Extension<Arc<C06HttpService>>>,
    Path(id_raw): Path<String>,
) -> Result<Response, ApiError> {
    auth.require_can_mutate()
        .map_err(|e| ApiError::new(e, auth.request_id.clone()))?;
    let svc = get_service(svc_ext, &auth.request_id)?;
    let job_id = JobId(parse_uuid_param(&id_raw, "id", &auth.request_id)?);

    let idem_payload = json!({ "job_id": job_id.0.to_string(), "op": "cancel_job" });
    let digest = match idem_key {
        Some(_) => Some(compute_idem_digest(&idem_payload, &auth.request_id)?),
        None => None,
    };
    let idem_input = match (idem_key.as_ref(), digest.as_deref()) {
        (Some(k), Some(d)) => Some(PgIdempotencyInput {
            actor_user_id: auth.principal.user_id,
            action_type: "job_cancel",
            key: &k.0,
            request_digest: d,
            now: Utc::now(),
        }),
        _ => None,
    };

    let outcome = svc
        .repo
        .cancel_job_for_principal_idempotent(
            &auth.principal,
            job_id,
            "cancelled via API",
            idem_input,
            |rec| serde_json::to_value(job_record_to_detail(rec)).unwrap_or(Value::Null),
        )
        .await
        .map_err(|e| ApiError::new(e, auth.request_id.clone()))?;

    match outcome {
        IdempotentOutcome::Executed(rec) => {
            Ok((StatusCode::OK, Json(job_record_to_detail(&rec))).into_response())
        }
        IdempotentOutcome::Replayed {
            http_status,
            response_body,
        } => Ok(replay_response(http_status, response_body)),
    }
}

async fn retry_job(
    auth: AuthContext,
    OptionalIdempotencyKey(idem_key): OptionalIdempotencyKey,
    svc_ext: Option<Extension<Arc<C06HttpService>>>,
    Path(id_raw): Path<String>,
) -> Result<Response, ApiError> {
    auth.require_can_mutate()
        .map_err(|e| ApiError::new(e, auth.request_id.clone()))?;
    let svc = get_service(svc_ext, &auth.request_id)?;
    let job_id = JobId(parse_uuid_param(&id_raw, "id", &auth.request_id)?);

    let idem_payload = json!({ "job_id": job_id.0.to_string(), "op": "retry_job" });
    let digest = match idem_key {
        Some(_) => Some(compute_idem_digest(&idem_payload, &auth.request_id)?),
        None => None,
    };
    let idem_input = match (idem_key.as_ref(), digest.as_deref()) {
        (Some(k), Some(d)) => Some(PgIdempotencyInput {
            actor_user_id: auth.principal.user_id,
            action_type: "job_retry",
            key: &k.0,
            request_digest: d,
            now: Utc::now(),
        }),
        _ => None,
    };

    let outcome = svc
        .repo
        .retry_failed_job_for_principal_idempotent(
            &auth.principal,
            job_id,
            Some(auth.request_id.0.clone()),
            idem_input,
            |retried| {
                serde_json::to_value(AsyncAcceptedDto {
                    job_id: Some(retried.entity.id.0.to_string()),
                    batch_id: retried.entity.batch_id.map(|b| b.0.to_string()),
                    status: retried.entity.status,
                    status_url: format!("/api/v1/jobs/{}", retried.entity.id.0),
                    message: Some("Retry job enqueued".to_string()),
                })
                .unwrap_or(Value::Null)
            },
        )
        .await
        .map_err(|e| ApiError::new(e, auth.request_id.clone()))?;

    match outcome {
        IdempotentOutcome::Executed(retried) => {
            let accepted = AsyncAcceptedDto {
                job_id: Some(retried.entity.id.0.to_string()),
                batch_id: retried.entity.batch_id.map(|b| b.0.to_string()),
                status: retried.entity.status,
                status_url: format!("/api/v1/jobs/{}", retried.entity.id.0),
                message: Some("Retry job enqueued".to_string()),
            };
            Ok((StatusCode::ACCEPTED, Json(accepted)).into_response())
        }
        IdempotentOutcome::Replayed {
            http_status,
            response_body,
        } => Ok(replay_response(http_status, response_body)),
    }
}

async fn resolve_unknown_job(
    auth: AuthContext,
    OptionalIdempotencyKey(idem_key): OptionalIdempotencyKey,
    svc_ext: Option<Extension<Arc<C06HttpService>>>,
    Path(id_raw): Path<String>,
    Json(body): Json<ResolveUnknownJobRequestDto>,
) -> Result<Response, ApiError> {
    auth.require_super_admin()
        .map_err(|e| ApiError::new(e, auth.request_id.clone()))?;
    require_recent_reauth(&auth.principal, Utc::now())
        .map_err(|e| ApiError::new(e, auth.request_id.clone()))?;

    let note = body.note.trim();
    if note.is_empty() || note.len() > 500 {
        return Err(ApiError::new(
            CoreError::new(
                ErrorCode::ValidationError,
                "resolution note must be between 1 and 500 characters",
            )
            .with_detail("note", "invalid length"),
            auth.request_id.clone(),
        ));
    }

    if !matches!(
        body.resolution.as_str(),
        "mark_succeeded" | "mark_failed" | "reconcile_from_cloud"
    ) {
        return Err(ApiError::new(
            CoreError::new(ErrorCode::ValidationError, "invalid resolution value").with_detail(
                "resolution",
                "must be mark_succeeded, mark_failed, or reconcile_from_cloud",
            ),
            auth.request_id.clone(),
        ));
    }

    let svc = get_service(svc_ext, &auth.request_id)?;
    let job_id = JobId(parse_uuid_param(&id_raw, "id", &auth.request_id)?);

    let idem_payload = json!({
        "job_id": job_id.0.to_string(),
        "resolution": body.resolution,
        "note": note,
    });
    let digest = match idem_key {
        Some(_) => Some(compute_idem_digest(&idem_payload, &auth.request_id)?),
        None => None,
    };
    let idem_input = match (idem_key.as_ref(), digest.as_deref()) {
        (Some(k), Some(d)) => Some(PgIdempotencyInput {
            actor_user_id: auth.principal.user_id,
            action_type: "job_resolve_unknown",
            key: &k.0,
            request_digest: d,
            now: Utc::now(),
        }),
        _ => None,
    };

    if let Some(ref idem) = idem_input {
        if let PgIdempotencyAcquire::Replay {
            http_status,
            response_body,
        } = svc
            .repo
            .check_idempotency_readonly(idem)
            .await
            .map_err(|e| ApiError::new(e, auth.request_id.clone()))?
        {
            return Ok(replay_response(http_status, response_body));
        }
    }

    let (effective_resolution, reconciled_result) = if body.resolution == "reconcile_from_cloud" {
        let Some(ref lightsail) = svc.lightsail else {
            return Err(ApiError::new(
                CoreError::new(
                    ErrorCode::UnknownOutcome,
                    "cloud client unavailable for live reconciliation",
                ),
                auth.request_id.clone(),
            ));
        };
        let job_rec = svc
            .repo
            .find_job_system(job_id)
            .await
            .map_err(|e| ApiError::new(e, auth.request_id.clone()))?
            .ok_or_else(|| ApiError::not_found(auth.request_id.clone(), "Job not found"))?;
        let target = svc
            .repo
            .get_job_target_context(&job_rec.entity)
            .await
            .map_err(|e| ApiError::new(e, auth.request_id.clone()))?
            .ok_or_else(|| {
                ApiError::new(
                    CoreError::new(ErrorCode::UnknownOutcome, "missing job target context"),
                    auth.request_id.clone(),
                )
            })?;
        match reconcile_job_read_only_with_started(
            &job_rec.entity,
            job_rec.started_at,
            &target,
            lightsail.as_ref(),
            &svc.retry_policy,
        )
        .await
        {
            ReconcileOutcome::ConfirmedSucceeded {
                mut cloud_result, ..
            } => {
                persist_reconciled_single_instance_if_applicable(
                    &PgJobQueue::new(svc.repo.clone()),
                    lightsail.as_ref(),
                    &job_rec.entity,
                    &target,
                    &mut cloud_result,
                )
                .await
                .map_err(|e| ApiError::new(e, auth.request_id.clone()))?;
                ("mark_succeeded", Some(cloud_result))
            }
            ReconcileOutcome::ConfirmedNotApplied { .. } => ("mark_failed", None),
            ReconcileOutcome::Inconclusive { reason } => {
                return Err(ApiError::new(
                    CoreError::new(ErrorCode::UnknownOutcome, reason),
                    auth.request_id.clone(),
                ));
            }
        }
    } else {
        (body.resolution.as_str(), None)
    };

    let outcome = svc
        .repo
        .resolve_unknown_job_for_admin_idempotent(
            &auth.principal,
            job_id,
            effective_resolution,
            note,
            reconciled_result,
            idem_input,
            |updated| serde_json::to_value(job_record_to_detail(updated)).unwrap_or(Value::Null),
        )
        .await
        .map_err(|e| ApiError::new(e, auth.request_id.clone()))?;

    match outcome {
        IdempotentOutcome::Executed(updated) => {
            Ok((StatusCode::OK, Json(job_record_to_detail(&updated))).into_response())
        }
        IdempotentOutcome::Replayed {
            http_status,
            response_body,
        } => Ok(replay_response(http_status, response_body)),
    }
}

fn parse_instance_ids(
    raw_ids: &[String],
    request_id: &RequestId,
) -> Result<Vec<InstanceId>, ApiError> {
    if raw_ids.is_empty() || raw_ids.len() > 200 {
        return Err(ApiError::new(
            CoreError::new(
                ErrorCode::ValidationError,
                "instance_ids must contain between 1 and 200 entries",
            )
            .with_detail("instance_ids", "invalid array length"),
            request_id.clone(),
        ));
    }
    let mut ids = Vec::with_capacity(raw_ids.len());
    for raw in raw_ids {
        ids.push(InstanceId(parse_uuid_param(
            raw,
            "instance_ids",
            request_id,
        )?));
    }
    Ok(ids)
}

async fn preview_batch(
    auth: AuthContext,
    svc_ext: Option<Extension<Arc<C06HttpService>>>,
    Json(body): Json<BatchRequestDto>,
) -> Result<Json<BatchPreviewResponseDto>, ApiError> {
    auth.require_can_mutate()
        .map_err(|e| ApiError::new(e, auth.request_id.clone()))?;
    let svc = get_service(svc_ext, &auth.request_id)?;
    let instance_ids = parse_instance_ids(&body.instance_ids, &auth.request_id)?;

    let resolved = svc
        .repo
        .resolve_batch_targets(&auth.principal, &body.action, &instance_ids)
        .await
        .map_err(|e| ApiError::new(e, auth.request_id.clone()))?;

    let mut eligible_count = 0usize;
    let mut targets = Vec::with_capacity(resolved.len());
    for t in &resolved {
        let (eligible, reason_opt) = evaluate_target_eligibility(&body.action, t);
        if eligible {
            eligible_count += 1;
        }
        targets.push(BatchTargetPreviewDto {
            instance_id: t.id.0.to_string(),
            alias: t.display_alias.clone(),
            eligible,
            ineligible_reason: reason_opt.map(|(_, msg)| msg),
        });
    }

    Ok(Json(BatchPreviewResponseDto {
        action: body.action,
        total_count: targets.len(),
        eligible_count,
        targets,
    }))
}

async fn list_batches(
    auth: AuthContext,
    svc_ext: Option<Extension<Arc<C06HttpService>>>,
    pagination: PaginationParams,
) -> Result<Json<Value>, ApiError> {
    let svc = get_service(svc_ext, &auth.request_id)?;
    let offset = pagination
        .offset
        .unwrap_or_else(|| parse_offset_cursor(pagination.cursor.as_deref()));

    let filter = BatchListFilter {
        limit: pagination.limit,
        offset,
        sort_by: pagination.sort_by,
        sort_dir: pagination.sort_dir,
    };

    let (records, meta) = svc
        .repo
        .list_batches_for_principal(&auth.principal, &filter)
        .await
        .map_err(|e| ApiError::new(e, auth.request_id.clone()))?;

    let items: Vec<BatchSummaryDto> = records.iter().map(batch_record_to_summary).collect();
    Ok(Json(json!({
        "items": items,
        "pagination": meta,
    })))
}

async fn create_batch(
    auth: AuthContext,
    OptionalIdempotencyKey(idem_key): OptionalIdempotencyKey,
    OptionalConfirmationToken(confirm_token): OptionalConfirmationToken,
    svc_ext: Option<Extension<Arc<C06HttpService>>>,
    Json(body): Json<BatchRequestDto>,
) -> Result<Response, ApiError> {
    auth.require_can_mutate()
        .map_err(|e| ApiError::new(e, auth.request_id.clone()))?;
    let svc = get_service(svc_ext, &auth.request_id)?;
    let instance_ids = parse_instance_ids(&body.instance_ids, &auth.request_id)?;
    let params = body.params.unwrap_or_else(|| json!({}));

    let idem_payload = json!({
        "action": body.action,
        "instance_ids": body.instance_ids,
        "params": params,
        "sequential": body.sequential,
    });
    let digest = match idem_key {
        Some(_) => Some(compute_idem_digest(&idem_payload, &auth.request_id)?),
        None => None,
    };
    let idem_input = match (idem_key.as_ref(), digest.as_deref()) {
        (Some(k), Some(d)) => Some(PgIdempotencyInput {
            actor_user_id: auth.principal.user_id,
            action_type: "batch_create",
            key: &k.0,
            request_digest: d,
            now: Utc::now(),
        }),
        _ => None,
    };

    if let Some(ref idem) = idem_input {
        if let PgIdempotencyAcquire::Replay {
            http_status,
            response_body,
        } = svc
            .repo
            .check_idempotency_readonly(idem)
            .await
            .map_err(|e| ApiError::new(e, auth.request_id.clone()))?
        {
            return Ok(replay_response(http_status, response_body));
        }
    }

    let is_destructive = matches!(
        body.action.as_str(),
        "delete" | "destroy" | "delete_instance"
    );
    if is_destructive {
        require_recent_reauth(&auth.principal, Utc::now())
            .map_err(|e| ApiError::new(e, auth.request_id.clone()))?;
        if confirm_token.is_none() {
            return Err(ApiError::new(
                CoreError::new(
                    ErrorCode::ConfirmationRequired,
                    "X-Confirmation-Token header is required for destructive batch operations",
                ),
                auth.request_id.clone(),
            ));
        }
    }

    let targets = svc
        .repo
        .resolve_batch_targets(&auth.principal, &body.action, &instance_ids)
        .await
        .map_err(|e| ApiError::new(e, auth.request_id.clone()))?;

    let (token_hash, scope_bytes, params_bytes) = if is_destructive {
        let raw_tok = confirm_token.as_deref().unwrap_or_default();
        let th = hash_confirmation_token(raw_tok);
        let pairs: Vec<(InstanceId, i64)> = targets
            .iter()
            .map(|t| (t.id, t.resource_generation))
            .collect();
        let (sb, pb) =
            compute_batch_confirmation_digests(&body.action, &pairs, &params, body.sequential)
                .map_err(|e| ApiError::new(e, auth.request_id.clone()))?;
        (Some(th), Some(sb), Some(pb))
    } else {
        (None, None, None)
    };

    let conf = match (
        token_hash.as_deref(),
        scope_bytes.as_deref(),
        params_bytes.as_deref(),
    ) {
        (Some(th), Some(sb), Some(pb)) => Some(ConfirmationVerification {
            token_hash: th,
            action_type: &body.action,
            target_scope_digest: sb,
            params_digest: pb,
        }),
        _ => None,
    };

    let outcome = svc
        .repo
        .create_batch_from_targets_idempotent(
            &auth.principal,
            &body.action,
            &targets,
            &params,
            body.sequential,
            Some(auth.request_id.0.clone()),
            conf,
            idem_input,
            |detail| {
                serde_json::to_value(AsyncAcceptedDto {
                    job_id: None,
                    batch_id: Some(detail.summary.id.0.to_string()),
                    status: JobState::Queued,
                    status_url: format!("/api/v1/batches/{}", detail.summary.id.0),
                    message: Some(format!("Batch with {} items queued", detail.items.len())),
                })
                .unwrap_or(Value::Null)
            },
        )
        .await
        .map_err(|e| ApiError::new(e, auth.request_id.clone()))?;

    match outcome {
        IdempotentOutcome::Executed(detail) => {
            let accepted = AsyncAcceptedDto {
                job_id: None,
                batch_id: Some(detail.summary.id.0.to_string()),
                status: JobState::Queued,
                status_url: format!("/api/v1/batches/{}", detail.summary.id.0),
                message: Some(format!("Batch with {} items queued", detail.items.len())),
            };
            Ok((StatusCode::ACCEPTED, Json(accepted)).into_response())
        }
        IdempotentOutcome::Replayed {
            http_status,
            response_body,
        } => Ok(replay_response(http_status, response_body)),
    }
}

async fn get_batch(
    auth: AuthContext,
    svc_ext: Option<Extension<Arc<C06HttpService>>>,
    Path(id_raw): Path<String>,
) -> Result<Json<BatchDetailDto>, ApiError> {
    let svc = get_service(svc_ext, &auth.request_id)?;
    let batch_id = BatchId(parse_uuid_param(&id_raw, "id", &auth.request_id)?);

    let detail = svc
        .repo
        .get_batch_detail_for_principal(&auth.principal, batch_id)
        .await
        .map_err(|e| ApiError::new(e, auth.request_id.clone()))?
        .ok_or_else(|| ApiError::not_found(auth.request_id.clone(), "Batch not found"))?;

    Ok(Json(batch_detail_to_dto(&detail)))
}

async fn cancel_batch_pending(
    auth: AuthContext,
    OptionalIdempotencyKey(idem_key): OptionalIdempotencyKey,
    svc_ext: Option<Extension<Arc<C06HttpService>>>,
    Path(id_raw): Path<String>,
) -> Result<Response, ApiError> {
    auth.require_can_mutate()
        .map_err(|e| ApiError::new(e, auth.request_id.clone()))?;
    let svc = get_service(svc_ext, &auth.request_id)?;
    let batch_id = BatchId(parse_uuid_param(&id_raw, "id", &auth.request_id)?);

    let idem_payload = json!({ "batch_id": batch_id.0.to_string(), "op": "cancel_pending" });
    let digest = match idem_key {
        Some(_) => Some(compute_idem_digest(&idem_payload, &auth.request_id)?),
        None => None,
    };
    let idem_input = match (idem_key.as_ref(), digest.as_deref()) {
        (Some(k), Some(d)) => Some(PgIdempotencyInput {
            actor_user_id: auth.principal.user_id,
            action_type: "batch_cancel_pending",
            key: &k.0,
            request_digest: d,
            now: Utc::now(),
        }),
        _ => None,
    };

    let outcome = svc
        .repo
        .cancel_batch_pending_for_principal_idempotent(
            &auth.principal,
            batch_id,
            "batch pending cancelled",
            idem_input,
            |detail| serde_json::to_value(batch_detail_to_dto(detail)).unwrap_or(Value::Null),
        )
        .await
        .map_err(|e| ApiError::new(e, auth.request_id.clone()))?;

    match outcome {
        IdempotentOutcome::Executed(detail) => {
            Ok((StatusCode::OK, Json(batch_detail_to_dto(&detail))).into_response())
        }
        IdempotentOutcome::Replayed {
            http_status,
            response_body,
        } => Ok(replay_response(http_status, response_body)),
    }
}

async fn retry_batch_failed(
    auth: AuthContext,
    OptionalIdempotencyKey(idem_key): OptionalIdempotencyKey,
    svc_ext: Option<Extension<Arc<C06HttpService>>>,
    Path(id_raw): Path<String>,
) -> Result<Response, ApiError> {
    auth.require_can_mutate()
        .map_err(|e| ApiError::new(e, auth.request_id.clone()))?;
    let svc = get_service(svc_ext, &auth.request_id)?;
    let batch_id = BatchId(parse_uuid_param(&id_raw, "id", &auth.request_id)?);

    let idem_payload = json!({ "batch_id": batch_id.0.to_string(), "op": "retry_failed" });
    let digest = match idem_key {
        Some(_) => Some(compute_idem_digest(&idem_payload, &auth.request_id)?),
        None => None,
    };
    let idem_input = match (idem_key.as_ref(), digest.as_deref()) {
        (Some(k), Some(d)) => Some(PgIdempotencyInput {
            actor_user_id: auth.principal.user_id,
            action_type: "batch_retry_failed",
            key: &k.0,
            request_digest: d,
            now: Utc::now(),
        }),
        _ => None,
    };

    let outcome = svc
        .repo
        .retry_batch_failed_for_principal_idempotent(
            &auth.principal,
            batch_id,
            Some(auth.request_id.0.clone()),
            idem_input,
            |detail| {
                serde_json::to_value(AsyncAcceptedDto {
                    job_id: None,
                    batch_id: Some(detail.summary.id.0.to_string()),
                    status: JobState::Queued,
                    status_url: format!("/api/v1/batches/{}", detail.summary.id.0),
                    message: Some("Failed batch items re-queued".to_string()),
                })
                .unwrap_or(Value::Null)
            },
        )
        .await
        .map_err(|e| ApiError::new(e, auth.request_id.clone()))?;

    match outcome {
        IdempotentOutcome::Executed(detail) => {
            let accepted = AsyncAcceptedDto {
                job_id: None,
                batch_id: Some(detail.summary.id.0.to_string()),
                status: JobState::Queued,
                status_url: format!("/api/v1/batches/{}", detail.summary.id.0),
                message: Some("Failed batch items re-queued".to_string()),
            };
            Ok((StatusCode::ACCEPTED, Json(accepted)).into_response())
        }
        IdempotentOutcome::Replayed {
            http_status,
            response_body,
        } => Ok(replay_response(http_status, response_body)),
    }
}

async fn export_batch_results(
    auth: AuthContext,
    svc_ext: Option<Extension<Arc<C06HttpService>>>,
    Path(id_raw): Path<String>,
    Query(query): Query<ExportBatchQuery>,
) -> Result<Response, ApiError> {
    let svc = get_service(svc_ext, &auth.request_id)?;
    let batch_id = BatchId(parse_uuid_param(&id_raw, "id", &auth.request_id)?);

    let detail = svc
        .repo
        .get_batch_detail_for_principal(&auth.principal, batch_id)
        .await
        .map_err(|e| ApiError::new(e, auth.request_id.clone()))?
        .ok_or_else(|| ApiError::not_found(auth.request_id.clone(), "Batch not found"))?;

    let dto = batch_detail_to_dto(&detail);
    if query.format.as_deref() == Some("json") {
        return Ok((StatusCode::OK, Json(dto)).into_response());
    }

    let mut csv = String::from("instance_id,job_id,status,error_message\n");
    for item in &dto.items {
        let status_s = serde_json::to_string(&item.status)
            .unwrap_or_else(|_| "\"unknown\"".to_string())
            .trim_matches('"')
            .to_string();
        let err = item
            .error_message
            .as_deref()
            .unwrap_or("")
            .replace('"', "\"\"");
        csv.push_str(&format!(
            "{},{},{},\"{}\"\n",
            item.instance_id, item.job_id, status_s, err
        ));
    }

    let mut resp = (StatusCode::OK, csv).into_response();
    resp.headers_mut().insert(
        CONTENT_TYPE,
        HeaderValue::from_static("text/csv; charset=utf-8"),
    );
    Ok(resp)
}

/// Pre-mounted C06 routes (`/jobs*` and `/batches*`).
pub fn router() -> Router<AppState> {
    Router::new()
        .route("/jobs", get(list_jobs))
        .route("/jobs/{id}", get(get_job))
        .route("/jobs/{id}/cancel", post(cancel_job))
        .route("/jobs/{id}/retry", post(retry_job))
        .route("/jobs/{id}/resolve-unknown", post(resolve_unknown_job))
        .route("/batches/preview", post(preview_batch))
        .route("/batches", get(list_batches).post(create_batch))
        .route("/batches/{id}", get(get_batch))
        .route("/batches/{id}/cancel-pending", post(cancel_batch_pending))
        .route("/batches/{id}/retry-failed", post(retry_batch_failed))
        .route("/batches/{id}/export", get(export_batch_results))
}

/// Convenience helper attaching [`C06HttpService`] as an Axum [`Extension`].
pub fn router_with_service(service: Arc<C06HttpService>) -> Router<AppState> {
    router().layer(Extension(service))
}

/// Nest a `/api/v1` sub-router with [`AppState`] (helper for integration tests).
pub fn axum_nest_api_v1(sub: Router<AppState>, state: AppState) -> Router {
    Router::new().nest("/api/v1", sub).with_state(state)
}

/// Execute a single HTTP request against an Axum [`Router`] (helper for integration tests).
pub async fn send_oneshot(
    router: Router,
    req: axum::http::Request<axum::body::Body>,
) -> Result<axum::http::Response<axum::body::Body>, std::convert::Infallible> {
    use tower::ServiceExt;
    router.oneshot(req).await
}

/// Collect response body bytes (helper for integration tests).
pub async fn read_response_bytes(
    resp: axum::http::Response<axum::body::Body>,
) -> Result<Vec<u8>, axum::Error> {
    let bytes = axum::body::to_bytes(resp.into_body(), 1024 * 1024).await?;
    Ok(bytes.to_vec())
}
