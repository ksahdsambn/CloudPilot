//! Task C06: Persistent job queue, lease fencing, resource mutexes, batches,
//! reconciliation gate, and idempotency repository.

use crate::db::{begin_rls_tx, begin_worker_tx};
use chrono::{DateTime, Utc};
use cp_core::{
    AccountId, AuthPrincipal, BatchId, CoreError, CoreResult, EnqueueJobRequest, ErrorCode,
    InstanceId, JobCheckpointUpdate, JobEntity, JobId, JobPriorityLane, JobState, PaginationMeta,
    ReconciliationState, SortDir, TriggerSource, UserId,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sqlx::postgres::PgRow;
use sqlx::{PgPool, Postgres, QueryBuilder, Row, Transaction};
use std::collections::{HashMap, HashSet};
use uuid::Uuid;

macro_rules! job_cols {
    () => {
        "id, external_id, batch_id, tenant_user_id, actor_user_id, cloud_account_id,
         instance_id, target_resource_generation, policy_version, action_type, trigger_source,
         dedupe_key, status, priority_lane, priority, execution_version, lease_owner,
         lease_expires_at, heartbeat_at, step_name, action_intent_written, action_intent_id,
         attempt_count, max_attempts, next_run_at, deadline_at, input_ref, checkpoint,
         cloud_operation_id, aws_request_id, cloud_result, last_error_code, last_error_message,
         request_id, started_at, finished_at, created_at, updated_at"
    };
}

macro_rules! job_cols_j {
    () => {
        "j.id, j.external_id, j.batch_id, j.tenant_user_id, j.actor_user_id, j.cloud_account_id,
         j.instance_id, j.target_resource_generation, j.policy_version, j.action_type, j.trigger_source,
         j.dedupe_key, j.status, j.priority_lane, j.priority, j.execution_version, j.lease_owner,
         j.lease_expires_at, j.heartbeat_at, j.step_name, j.action_intent_written, j.action_intent_id,
         j.attempt_count, j.max_attempts, j.next_run_at, j.deadline_at, j.input_ref, j.checkpoint,
         j.cloud_operation_id, j.aws_request_id, j.cloud_result, j.last_error_code, j.last_error_message,
         j.request_id, j.started_at, j.finished_at, j.created_at, j.updated_at"
    };
}

/// Allowed `resource_mutex_locks.resource_type` values (`0007_jobs_schedules_ip_rotation.sql`).
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MutexResourceType {
    Instance,
    StaticIp,
    DnsBinding,
    CloudAccountSync,
    BackupRestore,
}

impl MutexResourceType {
    #[must_use]
    pub const fn as_db_str(self) -> &'static str {
        match self {
            Self::Instance => "instance",
            Self::StaticIp => "static_ip",
            Self::DnsBinding => "dns_binding",
            Self::CloudAccountSync => "cloud_account_sync",
            Self::BackupRestore => "backup_restore",
        }
    }

    pub fn from_db_str(raw: &str) -> CoreResult<Self> {
        match raw {
            "instance" => Ok(Self::Instance),
            "static_ip" => Ok(Self::StaticIp),
            "dns_binding" => Ok(Self::DnsBinding),
            "cloud_account_sync" => Ok(Self::CloudAccountSync),
            "backup_restore" => Ok(Self::BackupRestore),
            other => Err(CoreError::new(
                ErrorCode::DatabaseError,
                format!("unknown resource_mutex_locks.resource_type: {other}"),
            )),
        }
    }
}

/// Extended persistent job row including `started_at`, `finished_at`, `heartbeat_at`, and `cloud_result`.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct JobRecord {
    pub entity: JobEntity,
    pub heartbeat_at: Option<DateTime<Utc>>,
    pub cloud_result: Option<Value>,
    pub started_at: Option<DateTime<Utc>>,
    pub finished_at: Option<DateTime<Utc>>,
}

impl From<JobRecord> for JobEntity {
    fn from(value: JobRecord) -> Self {
        value.entity
    }
}

/// Batch execution summary matching `job_batches` and OpenAPI `BatchSummary`.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct JobBatchRecord {
    pub id: BatchId,
    pub external_id: Uuid,
    pub tenant_user_id: UserId,
    pub actor_user_id: UserId,
    pub action_type: String,
    pub total_items: i32,
    pub succeeded_items: i32,
    pub failed_items: i32,
    pub cancelled_items: i32,
    pub pending_items: i32,
    pub status: String,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
    pub finished_at: Option<DateTime<Utc>>,
}

/// Per-item job entry inside a batch (`OpenAPI BatchItemStatus`).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct JobBatchItemRecord {
    pub instance_id: Option<InstanceId>,
    pub job_id: JobId,
    pub status: JobState,
    pub error_message: Option<String>,
}

/// Full batch detail (`OpenAPI BatchDetail`).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct JobBatchDetail {
    pub summary: JobBatchRecord,
    pub items: Vec<JobBatchItemRecord>,
}

/// Target instance metadata evaluated during batch preview / creation.
#[derive(Clone, Debug)]
pub struct BatchTargetInstance {
    pub id: InstanceId,
    pub cloud_account_id: AccountId,
    pub tenant_user_id: Option<UserId>,
    pub resource_generation: i64,
    pub display_alias: String,
    pub cloud_name: String,
    pub region: String,
    pub aws_account_id: String,
    pub arn: Option<String>,
    pub destroy_protected: bool,
    pub manual_lock: bool,
    pub circuit_breaker_locked: bool,
    pub lifecycle_state: String,
    pub has_unknown_job: bool,
    pub has_active_maintenance_lock: bool,
}

/// Full preflight safety state for an instance-targeted job (`LightsailJobExecutor`).
#[derive(Clone, Debug)]
pub struct JobPreflightState {
    pub target: JobTargetContext,
    pub deleted_at: Option<DateTime<Utc>>,
    pub destroy_protected: bool,
    pub manual_lock: bool,
    pub circuit_breaker_locked: bool,
    pub lifecycle_state: String,
    pub has_active_maintenance_lock: bool,
}

/// Confirmation token verification parameters (`reauth_confirmations`).
#[derive(Clone, Debug)]
pub struct ConfirmationVerification<'a> {
    pub token_hash: &'a [u8],
    pub action_type: &'a str,
    pub target_scope_digest: &'a [u8],
    pub params_digest: &'a [u8],
}

/// Transactional idempotency input (`idempotency_keys`).
#[derive(Clone, Debug)]
pub struct PgIdempotencyInput<'a> {
    pub actor_user_id: UserId,
    pub action_type: &'a str,
    pub key: &'a str,
    pub request_digest: &'a [u8],
    pub now: DateTime<Utc>,
}

/// Outcome of an idempotent operation (executed cleanly or replayed from DB).
#[derive(Clone, Debug)]
pub enum IdempotentOutcome<T> {
    Executed(T),
    Replayed {
        http_status: i32,
        response_body: Value,
    },
}

/// Normalize action name to `user_account_grants.allowed_actions` vocabulary.
#[must_use]
pub fn normalize_grant_action(action: &str) -> &str {
    match action {
        "delete" | "destroy" | "delete_instance" => "delete",
        "rotate_ip" => "rotate_ip",
        "stop" | "stop_instance" => "stop",
        "start" | "start_instance" => "start",
        "reboot" | "reboot_instance" => "reboot",
        "create" | "create_instance" => "create",
        other => other,
    }
}

/// Evaluate whether a batch target instance is eligible for `action`.
#[must_use]
pub fn evaluate_target_eligibility(
    action: &str,
    target: &BatchTargetInstance,
) -> (bool, Option<(ErrorCode, String)>) {
    if target.has_unknown_job {
        return (
            false,
            Some((
                ErrorCode::UnknownOutcome,
                "instance has pending unknown_outcome/waiting_verification job".to_string(),
            )),
        );
    }
    if target.lifecycle_state == "deleting" || target.lifecycle_state == "deleted" {
        return (
            false,
            Some((
                ErrorCode::ResourceConflict,
                "instance is deleting or deleted".to_string(),
            )),
        );
    }
    if matches!(action, "delete" | "destroy" | "delete_instance") && target.destroy_protected {
        return (
            false,
            Some((
                ErrorCode::ProtectionLocked,
                "instance has destroy_protected enabled".to_string(),
            )),
        );
    }
    if matches!(action, "start" | "start_instance") && target.circuit_breaker_locked {
        return (
            false,
            Some((
                ErrorCode::BreakerLocked,
                "instance is locked by traffic circuit breaker".to_string(),
            )),
        );
    }
    if matches!(
        action,
        "start"
            | "start_instance"
            | "reboot"
            | "reboot_instance"
            | "delete"
            | "destroy"
            | "delete_instance"
    ) && (target.manual_lock || target.has_active_maintenance_lock)
    {
        return (
            false,
            Some((
                ErrorCode::ResourceConflict,
                "instance has manual_lock or active maintenance lock enabled".to_string(),
            )),
        );
    }
    (true, None)
}

/// Filter criteria for paginated `list_jobs`.
#[derive(Clone, Debug)]
pub struct JobListFilter {
    pub status: Option<JobState>,
    pub action_type: Option<String>,
    pub instance_id: Option<InstanceId>,
    pub batch_id: Option<BatchId>,
    pub limit: u32,
    pub offset: u64,
    pub sort_by: Option<String>,
    pub sort_dir: SortDir,
}

impl Default for JobListFilter {
    fn default() -> Self {
        Self {
            status: None,
            action_type: None,
            instance_id: None,
            batch_id: None,
            limit: 50,
            offset: 0,
            sort_by: None,
            sort_dir: SortDir::Desc,
        }
    }
}

/// Filter criteria for paginated `list_batches`.
#[derive(Clone, Debug)]
pub struct BatchListFilter {
    pub limit: u32,
    pub offset: u64,
    pub sort_by: Option<String>,
    pub sort_dir: SortDir,
}

impl Default for BatchListFilter {
    fn default() -> Self {
        Self {
            limit: 50,
            offset: 0,
            sort_by: None,
            sort_dir: SortDir::Desc,
        }
    }
}

#[derive(Clone, Debug)]
pub enum PgIdempotencyAcquire {
    Proceed,
    Replay {
        http_status: i32,
        response_body: Value,
    },
}

#[derive(Clone, Debug)]
pub struct PgIdempotencyCompletion<'a> {
    pub http_status: i32,
    pub response_body: &'a Value,
    pub job_id: Option<JobId>,
    pub batch_id: Option<BatchId>,
    pub now: DateTime<Utc>,
}

/// Read-only cloud context metadata for a job's target instance/account.
#[derive(Clone, Debug)]
pub struct JobTargetContext {
    pub cloud_account_id: AccountId,
    pub aws_account_id: String,
    pub region: String,
    pub cloud_name: Option<String>,
    pub instance_arn: Option<String>,
    pub resource_generation: Option<i64>,
}

#[must_use]
pub const fn job_state_as_str(state: JobState) -> &'static str {
    match state {
        JobState::Queued => "queued",
        JobState::Running => "running",
        JobState::WaitingCloud => "waiting_cloud",
        JobState::WaitingVerification => "waiting_verification",
        JobState::Retrying => "retrying",
        JobState::Succeeded => "succeeded",
        JobState::Failed => "failed",
        JobState::Cancelled => "cancelled",
        JobState::UnknownOutcome => "unknown_outcome",
    }
}

pub fn job_state_from_str(raw: &str) -> CoreResult<JobState> {
    match raw {
        "queued" => Ok(JobState::Queued),
        "running" => Ok(JobState::Running),
        "waiting_cloud" => Ok(JobState::WaitingCloud),
        "waiting_verification" => Ok(JobState::WaitingVerification),
        "retrying" => Ok(JobState::Retrying),
        "succeeded" => Ok(JobState::Succeeded),
        "failed" => Ok(JobState::Failed),
        "cancelled" => Ok(JobState::Cancelled),
        "unknown_outcome" => Ok(JobState::UnknownOutcome),
        other => Err(CoreError::new(
            ErrorCode::DatabaseError,
            format!("invalid job status in database: {other}"),
        )),
    }
}

#[must_use]
pub const fn priority_lane_as_i16(lane: JobPriorityLane) -> i16 {
    match lane {
        JobPriorityLane::ProtectionCritical => 0,
        JobPriorityLane::Interactive => 1,
        JobPriorityLane::Scheduled => 2,
        JobPriorityLane::BackgroundCollect => 3,
    }
}

pub fn priority_lane_from_i16(val: i16) -> CoreResult<JobPriorityLane> {
    match val {
        0 => Ok(JobPriorityLane::ProtectionCritical),
        1 => Ok(JobPriorityLane::Interactive),
        2 => Ok(JobPriorityLane::Scheduled),
        3 => Ok(JobPriorityLane::BackgroundCollect),
        other => Err(CoreError::new(
            ErrorCode::DatabaseError,
            format!("invalid priority_lane in database: {other}"),
        )),
    }
}

#[must_use]
pub const fn trigger_source_as_str(src: TriggerSource) -> &'static str {
    match src {
        TriggerSource::Api => "api",
        TriggerSource::Ui => "ui",
        TriggerSource::Schedule => "schedule",
        TriggerSource::TrafficPolicy => "traffic_policy",
        TriggerSource::CostPolicy => "cost_policy",
        TriggerSource::SystemSync => "system_sync",
        TriggerSource::Cli => "cli",
    }
}

pub fn trigger_source_from_str(raw: &str) -> CoreResult<TriggerSource> {
    match raw {
        "api" => Ok(TriggerSource::Api),
        "ui" => Ok(TriggerSource::Ui),
        "schedule" => Ok(TriggerSource::Schedule),
        "traffic_policy" => Ok(TriggerSource::TrafficPolicy),
        "cost_policy" => Ok(TriggerSource::CostPolicy),
        "system_sync" => Ok(TriggerSource::SystemSync),
        "cli" => Ok(TriggerSource::Cli),
        other => Err(CoreError::new(
            ErrorCode::DatabaseError,
            format!("invalid trigger_source in database: {other}"),
        )),
    }
}

fn map_db_err(context: &str, err: sqlx::Error) -> CoreError {
    if let sqlx::Error::Database(ref db_err) = err {
        if db_err.code().as_deref() == Some("23505") {
            return CoreError::new(
                ErrorCode::ResourceConflict,
                format!("{context}: unique constraint conflict"),
            );
        }
        if db_err.code().as_deref() == Some("23503") {
            return CoreError::new(
                ErrorCode::ValidationError,
                format!("{context}: foreign key reference invalid"),
            );
        }
        if db_err.code().as_deref() == Some("42501") {
            return CoreError::new(
                ErrorCode::Forbidden,
                format!("{context}: permission denied by database policy"),
            );
        }
    }
    CoreError::new(ErrorCode::DatabaseError, format!("{context}: {err}"))
}

fn row_to_job_record(row: &PgRow) -> CoreResult<JobRecord> {
    let status_raw: String = row
        .try_get("status")
        .map_err(|e| map_db_err("row status", e))?;
    let lane_raw: i16 = row
        .try_get("priority_lane")
        .map_err(|e| map_db_err("row priority_lane", e))?;
    let trig_raw: String = row
        .try_get("trigger_source")
        .map_err(|e| map_db_err("row trigger_source", e))?;

    let entity = JobEntity {
        id: JobId(row.try_get("id").map_err(|e| map_db_err("row id", e))?),
        external_id: row
            .try_get("external_id")
            .map_err(|e| map_db_err("row external_id", e))?,
        batch_id: row
            .try_get::<Option<Uuid>, _>("batch_id")
            .map_err(|e| map_db_err("row batch_id", e))?
            .map(BatchId),
        tenant_user_id: row
            .try_get::<Option<Uuid>, _>("tenant_user_id")
            .map_err(|e| map_db_err("row tenant_user_id", e))?
            .map(UserId),
        actor_user_id: row
            .try_get::<Option<Uuid>, _>("actor_user_id")
            .map_err(|e| map_db_err("row actor_user_id", e))?
            .map(UserId),
        cloud_account_id: row
            .try_get::<Option<Uuid>, _>("cloud_account_id")
            .map_err(|e| map_db_err("row cloud_account_id", e))?
            .map(AccountId),
        instance_id: row
            .try_get::<Option<Uuid>, _>("instance_id")
            .map_err(|e| map_db_err("row instance_id", e))?
            .map(InstanceId),
        target_resource_generation: row
            .try_get("target_resource_generation")
            .map_err(|e| map_db_err("row target_resource_generation", e))?,
        policy_version: row
            .try_get("policy_version")
            .map_err(|e| map_db_err("row policy_version", e))?,
        action_type: row
            .try_get("action_type")
            .map_err(|e| map_db_err("row action_type", e))?,
        trigger_source: trigger_source_from_str(&trig_raw)?,
        dedupe_key: row
            .try_get("dedupe_key")
            .map_err(|e| map_db_err("row dedupe_key", e))?,
        status: job_state_from_str(&status_raw)?,
        priority_lane: priority_lane_from_i16(lane_raw)?,
        priority: row
            .try_get("priority")
            .map_err(|e| map_db_err("row priority", e))?,
        execution_version: row
            .try_get("execution_version")
            .map_err(|e| map_db_err("row execution_version", e))?,
        lease_owner: row
            .try_get("lease_owner")
            .map_err(|e| map_db_err("row lease_owner", e))?,
        lease_expires_at: row
            .try_get("lease_expires_at")
            .map_err(|e| map_db_err("row lease_expires_at", e))?,
        step_name: row
            .try_get("step_name")
            .map_err(|e| map_db_err("row step_name", e))?,
        action_intent_written: row
            .try_get("action_intent_written")
            .map_err(|e| map_db_err("row action_intent_written", e))?,
        action_intent_id: row
            .try_get("action_intent_id")
            .map_err(|e| map_db_err("row action_intent_id", e))?,
        attempt_count: row
            .try_get("attempt_count")
            .map_err(|e| map_db_err("row attempt_count", e))?,
        max_attempts: row
            .try_get("max_attempts")
            .map_err(|e| map_db_err("row max_attempts", e))?,
        next_run_at: row
            .try_get("next_run_at")
            .map_err(|e| map_db_err("row next_run_at", e))?,
        deadline_at: row
            .try_get("deadline_at")
            .map_err(|e| map_db_err("row deadline_at", e))?,
        input_ref: row
            .try_get("input_ref")
            .map_err(|e| map_db_err("row input_ref", e))?,
        checkpoint: row
            .try_get("checkpoint")
            .map_err(|e| map_db_err("row checkpoint", e))?,
        cloud_operation_id: row
            .try_get("cloud_operation_id")
            .map_err(|e| map_db_err("row cloud_operation_id", e))?,
        aws_request_id: row
            .try_get("aws_request_id")
            .map_err(|e| map_db_err("row aws_request_id", e))?,
        last_error_code: row
            .try_get("last_error_code")
            .map_err(|e| map_db_err("row last_error_code", e))?,
        last_error_message: row
            .try_get("last_error_message")
            .map_err(|e| map_db_err("row last_error_message", e))?,
        request_id: row
            .try_get("request_id")
            .map_err(|e| map_db_err("row request_id", e))?,
        created_at: row
            .try_get("created_at")
            .map_err(|e| map_db_err("row created_at", e))?,
        updated_at: row
            .try_get("updated_at")
            .map_err(|e| map_db_err("row updated_at", e))?,
    };

    Ok(JobRecord {
        entity,
        heartbeat_at: row
            .try_get("heartbeat_at")
            .map_err(|e| map_db_err("row heartbeat_at", e))?,
        cloud_result: row
            .try_get("cloud_result")
            .map_err(|e| map_db_err("row cloud_result", e))?,
        started_at: row
            .try_get("started_at")
            .map_err(|e| map_db_err("row started_at", e))?,
        finished_at: row
            .try_get("finished_at")
            .map_err(|e| map_db_err("row finished_at", e))?,
    })
}

fn row_to_batch_record(row: &PgRow) -> CoreResult<JobBatchRecord> {
    let total_items: i32 = row
        .try_get("total_items")
        .map_err(|e| map_db_err("batch total_items", e))?;
    let succeeded_items: i32 = row
        .try_get("succeeded_items")
        .map_err(|e| map_db_err("batch succeeded_items", e))?;
    let failed_items: i32 = row
        .try_get("failed_items")
        .map_err(|e| map_db_err("batch failed_items", e))?;
    let cancelled_items: i32 = row
        .try_get("cancelled_items")
        .map_err(|e| map_db_err("batch cancelled_items", e))?;
    let status: String = row
        .try_get("status")
        .map_err(|e| map_db_err("batch status", e))?;
    let updated_at: DateTime<Utc> = row
        .try_get("updated_at")
        .map_err(|e| map_db_err("batch updated_at", e))?;
    let pending_items = (total_items - succeeded_items - failed_items - cancelled_items).max(0);
    let finished_at = if matches!(
        status.as_str(),
        "succeeded" | "partial_success" | "failed" | "cancelled"
    ) {
        Some(updated_at)
    } else {
        None
    };

    Ok(JobBatchRecord {
        id: BatchId(row.try_get("id").map_err(|e| map_db_err("batch id", e))?),
        external_id: row
            .try_get("external_id")
            .map_err(|e| map_db_err("batch external_id", e))?,
        tenant_user_id: UserId(
            row.try_get("tenant_user_id")
                .map_err(|e| map_db_err("batch tenant_user_id", e))?,
        ),
        actor_user_id: UserId(
            row.try_get("actor_user_id")
                .map_err(|e| map_db_err("batch actor_user_id", e))?,
        ),
        action_type: row
            .try_get("action_type")
            .map_err(|e| map_db_err("batch action_type", e))?,
        total_items,
        succeeded_items,
        failed_items,
        cancelled_items,
        pending_items,
        status,
        created_at: row
            .try_get("created_at")
            .map_err(|e| map_db_err("batch created_at", e))?,
        updated_at,
        finished_at,
    })
}

fn resolve_mutex_target(job: &JobEntity) -> Option<(MutexResourceType, Uuid)> {
    if let Some(mtype_raw) = job
        .input_ref
        .get("mutex_resource_type")
        .and_then(Value::as_str)
    {
        if let Ok(mtype) = MutexResourceType::from_db_str(mtype_raw) {
            if let Some(mid_raw) = job
                .input_ref
                .get("mutex_resource_id")
                .and_then(Value::as_str)
            {
                if let Ok(mid) = Uuid::parse_str(mid_raw) {
                    return Some((mtype, mid));
                }
            }
        }
    }

    if job
        .input_ref
        .get("read_only")
        .and_then(Value::as_bool)
        .unwrap_or(false)
    {
        return None;
    }

    job.instance_id
        .map(|inst| (MutexResourceType::Instance, inst.0))
}

#[derive(Clone, Debug)]
pub struct C06Repo {
    pool: PgPool,
    app_pool: Option<PgPool>,
}

impl C06Repo {
    #[must_use]
    pub fn new(pool: PgPool) -> Self {
        Self {
            pool,
            app_pool: None,
        }
    }

    #[must_use]
    pub fn with_pools(app_pool: PgPool, system_pool: PgPool) -> Self {
        Self {
            pool: system_pool,
            app_pool: Some(app_pool),
        }
    }

    #[must_use]
    pub fn pool(&self) -> &PgPool {
        &self.pool
    }

    #[must_use]
    pub fn app_pool(&self) -> &PgPool {
        self.app_pool.as_ref().unwrap_or(&self.pool)
    }

    async fn recompute_batch_progress_tx(
        tx: &mut Transaction<'_, Postgres>,
        batch_id: BatchId,
    ) -> CoreResult<()> {
        let row = sqlx::query(
            "SELECT
                COUNT(*)::int AS total_cnt,
                COUNT(*) FILTER (WHERE status = 'succeeded')::int AS succeeded_cnt,
                COUNT(*) FILTER (WHERE status IN ('failed', 'unknown_outcome'))::int AS failed_cnt,
                COUNT(*) FILTER (WHERE status = 'cancelled')::int AS cancelled_cnt,
                COUNT(*) FILTER (WHERE status IN ('queued', 'running', 'waiting_cloud', 'waiting_verification', 'retrying'))::int AS active_cnt,
                COUNT(*) FILTER (WHERE status IN ('running', 'waiting_cloud', 'waiting_verification', 'retrying'))::int AS in_flight_cnt
             FROM jobs
             WHERE batch_id = $1",
        )
        .bind(batch_id.0)
        .fetch_one(&mut **tx)
        .await
        .map_err(|e| map_db_err("count batch jobs", e))?;

        let total_cnt: i32 = row.try_get("total_cnt").unwrap_or(0);
        let succeeded_cnt: i32 = row.try_get("succeeded_cnt").unwrap_or(0);
        let failed_cnt: i32 = row.try_get("failed_cnt").unwrap_or(0);
        let cancelled_cnt: i32 = row.try_get("cancelled_cnt").unwrap_or(0);
        let active_cnt: i32 = row.try_get("active_cnt").unwrap_or(0);
        let in_flight_cnt: i32 = row.try_get("in_flight_cnt").unwrap_or(0);

        let batch_status = if total_cnt == 0 {
            "cancelled"
        } else if active_cnt == 0 {
            if succeeded_cnt == total_cnt {
                "succeeded"
            } else if cancelled_cnt == total_cnt {
                "cancelled"
            } else if failed_cnt == total_cnt {
                "failed"
            } else if succeeded_cnt > 0 {
                "partial_success"
            } else {
                "failed"
            }
        } else if in_flight_cnt > 0 || succeeded_cnt > 0 || failed_cnt > 0 || cancelled_cnt > 0 {
            "running"
        } else {
            "queued"
        };

        sqlx::query(
            "UPDATE job_batches
             SET succeeded_items = $2,
                 failed_items = $3,
                 cancelled_items = $4,
                 status = $5,
                 updated_at = now()
             WHERE id = $1",
        )
        .bind(batch_id.0)
        .bind(succeeded_cnt)
        .bind(failed_cnt)
        .bind(cancelled_cnt)
        .bind(batch_status)
        .execute(&mut **tx)
        .await
        .map_err(|e| map_db_err("update job_batches", e))?;

        Ok(())
    }

    async fn insert_job_tx(
        tx: &mut Transaction<'_, Postgres>,
        req: &EnqueueJobRequest,
        scheduled_at: Option<DateTime<Utc>>,
    ) -> CoreResult<JobRecord> {
        let max_attempts = req.max_attempts.max(1);
        let next_run = scheduled_at.unwrap_or_else(Utc::now);

        let row = sqlx::query(concat!(
            "INSERT INTO jobs (
                batch_id, tenant_user_id, actor_user_id, cloud_account_id, instance_id,
                target_resource_generation, policy_version, action_type, trigger_source,
                dedupe_key, status, priority_lane, priority, next_run_at,
                deadline_at, max_attempts, input_ref, request_id
             ) VALUES (
                $1, $2, $3, $4, $5,
                $6, $7, $8, $9,
                $10, 'queued', $11, $12, $13,
                $14, $15, $16, $17
             )
             RETURNING ",
            job_cols!()
        ))
        .bind(req.batch_id.map(|b| b.0))
        .bind(req.tenant_user_id.map(|u| u.0))
        .bind(req.actor_user_id.map(|u| u.0))
        .bind(req.cloud_account_id.map(|a| a.0))
        .bind(req.instance_id.map(|i| i.0))
        .bind(req.target_resource_generation)
        .bind(req.policy_version)
        .bind(&req.action_type)
        .bind(trigger_source_as_str(req.trigger_source))
        .bind(&req.dedupe_key)
        .bind(priority_lane_as_i16(req.priority_lane))
        .bind(req.priority)
        .bind(next_run)
        .bind(req.deadline_at)
        .bind(max_attempts)
        .bind(&req.input_ref)
        .bind(&req.request_id)
        .fetch_one(&mut **tx)
        .await
        .map_err(|e| map_db_err("enqueue job", e))?;

        row_to_job_record(&row)
    }

    pub async fn enqueue_with_schedule(
        &self,
        req: &EnqueueJobRequest,
        scheduled_at: Option<DateTime<Utc>>,
    ) -> CoreResult<JobRecord> {
        let mut tx = begin_worker_tx(&self.pool).await?;
        let rec = Self::insert_job_tx(&mut tx, req, scheduled_at).await?;
        tx.commit()
            .await
            .map_err(|e| map_db_err("commit enqueue_with_schedule", e))?;
        Ok(rec)
    }

    pub async fn enqueue(&self, req: EnqueueJobRequest) -> CoreResult<JobEntity> {
        let scheduled_at = req
            .input_ref
            .get("scheduled_at")
            .and_then(Value::as_str)
            .and_then(|s| DateTime::parse_from_rfc3339(s).ok())
            .map(|dt| dt.with_timezone(&Utc));
        let rec = self.enqueue_with_schedule(&req, scheduled_at).await?;
        Ok(rec.entity)
    }

    /// Atomically claim the highest-priority ready job using `FOR UPDATE SKIP LOCKED`,
    /// obeying `system_reconciliation_state.mutations_paused` (`reconcile_only`),
    /// unknown-outcome resource isolation, and per-resource mutex locks (`resource_mutex_locks`).
    pub async fn claim_next(
        &self,
        worker_id: &str,
        lease_ttl_secs: i64,
    ) -> CoreResult<Option<JobEntity>> {
        let ttl = lease_ttl_secs.clamp(1, 3600);
        for _ in 0..8 {
            let mut tx = begin_worker_tx(&self.pool).await?;

            let paused: bool = sqlx::query_scalar(
                "SELECT COALESCE((SELECT mutations_paused FROM system_reconciliation_state WHERE singleton_id = 1), false)",
            )
            .fetch_one(&mut *tx)
            .await
            .map_err(|e| map_db_err("check mutations_paused", e))?;

            if paused {
                tx.rollback().await.ok();
                return Ok(None);
            }

            let maybe_row = sqlx::query(concat!(
                "WITH candidate AS (
                    SELECT j.id
                    FROM jobs j
                    WHERE j.status IN ('queued', 'retrying')
                      AND j.next_run_at <= now()
                      AND NOT EXISTS (
                          SELECT 1
                          FROM jobs j2
                          WHERE j2.instance_id = j.instance_id
                            AND j2.instance_id IS NOT NULL
                            AND j2.status IN ('unknown_outcome', 'waiting_verification')
                            AND j2.id <> j.id
                      )
                      AND NOT EXISTS (
                          SELECT 1
                          FROM resource_mutex_locks rml
                          WHERE rml.job_id <> j.id
                            AND (
                                (j.instance_id IS NOT NULL AND rml.resource_type = 'instance' AND rml.resource_id = j.instance_id)
                                OR (
                                    j.instance_id IS NULL
                                    AND j.input_ref->>'mutex_resource_type' = rml.resource_type
                                    AND (j.input_ref->>'mutex_resource_id') ~* '^[0-9a-f-]{36}$'
                                    AND (j.input_ref->>'mutex_resource_id')::uuid = rml.resource_id
                                )
                            )
                      )
                    ORDER BY j.priority_lane ASC, j.priority DESC, j.next_run_at ASC, j.created_at ASC
                    FOR UPDATE OF j SKIP LOCKED
                    LIMIT 1
                )
                UPDATE jobs j
                SET status = 'running',
                    execution_version = j.execution_version + 1,
                    attempt_count = j.attempt_count + 1,
                    lease_owner = $1,
                    lease_expires_at = now() + make_interval(secs => $2),
                    heartbeat_at = now(),
                    started_at = COALESCE(j.started_at, now()),
                    updated_at = now()
                FROM candidate
                WHERE j.id = candidate.id
                RETURNING ",
                job_cols_j!()
            ))
            .bind(worker_id)
            .bind(ttl as f64)
            .fetch_optional(&mut *tx)
            .await
            .map_err(|e| map_db_err("claim_next query", e))?;

            let Some(row) = maybe_row else {
                tx.rollback().await.ok();
                return Ok(None);
            };

            let record = row_to_job_record(&row)?;
            let job = record.entity;

            if let Some((res_type, res_id)) = resolve_mutex_target(&job) {
                let inserted = sqlx::query_scalar::<_, Uuid>(
                    "INSERT INTO resource_mutex_locks (
                        resource_type, resource_id, job_id, execution_version, locked_at, lease_expires_at
                     ) VALUES ($1, $2, $3, $4, now(), now() + make_interval(secs => $5))
                     ON CONFLICT (resource_type, resource_id) DO NOTHING
                     RETURNING job_id",
                )
                .bind(res_type.as_db_str())
                .bind(res_id)
                .bind(job.id.0)
                .bind(job.execution_version)
                .bind(ttl as f64)
                .fetch_optional(&mut *tx)
                .await
                .map_err(|e| map_db_err("acquire resource_mutex_locks", e))?;

                if inserted.is_none() {
                    tx.rollback().await.ok();
                    continue;
                }
            }

            if let Some(batch_id) = job.batch_id {
                Self::recompute_batch_progress_tx(&mut tx, batch_id).await?;
            }

            tx.commit()
                .await
                .map_err(|e| map_db_err("commit claim_next", e))?;
            return Ok(Some(job));
        }

        Ok(None)
    }

    pub async fn heartbeat(
        &self,
        job_id: JobId,
        execution_version: i64,
        lease_ttl_secs: i64,
    ) -> CoreResult<bool> {
        let ttl = lease_ttl_secs.clamp(1, 3600);
        let mut tx = begin_worker_tx(&self.pool).await?;

        let updated = sqlx::query_scalar::<_, Uuid>(
            "UPDATE jobs
             SET lease_expires_at = now() + make_interval(secs => $3),
                 heartbeat_at = now(),
                 updated_at = now()
             WHERE id = $1
               AND execution_version = $2
               AND status IN ('running', 'waiting_cloud')
             RETURNING id",
        )
        .bind(job_id.0)
        .bind(execution_version)
        .bind(ttl as f64)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| map_db_err("heartbeat update job", e))?;

        if updated.is_none() {
            tx.rollback().await.ok();
            return Ok(false);
        }

        sqlx::query(
            "UPDATE resource_mutex_locks
             SET lease_expires_at = now() + make_interval(secs => $3)
             WHERE job_id = $1 AND execution_version = $2",
        )
        .bind(job_id.0)
        .bind(execution_version)
        .bind(ttl as f64)
        .execute(&mut *tx)
        .await
        .map_err(|e| map_db_err("heartbeat update mutex", e))?;

        tx.commit()
            .await
            .map_err(|e| map_db_err("commit heartbeat", e))?;
        Ok(true)
    }

    pub async fn checkpoint(
        &self,
        job_id: JobId,
        execution_version: i64,
        update: &JobCheckpointUpdate,
    ) -> CoreResult<()> {
        let mut tx = begin_worker_tx(&self.pool).await?;

        let updated = sqlx::query_scalar::<_, Uuid>(
            "UPDATE jobs
             SET step_name = $3,
                 action_intent_written = jobs.action_intent_written OR $4,
                 action_intent_id = COALESCE($5, action_intent_id),
                 cloud_operation_id = COALESCE($6, cloud_operation_id),
                 aws_request_id = COALESCE($7, aws_request_id),
                 checkpoint = $8,
                 updated_at = now()
             WHERE id = $1
               AND execution_version = $2
               AND status IN ('running', 'waiting_cloud', 'waiting_verification')
             RETURNING id",
        )
        .bind(job_id.0)
        .bind(execution_version)
        .bind(&update.step_name)
        .bind(update.action_intent_written)
        .bind(&update.action_intent_id)
        .bind(&update.cloud_operation_id)
        .bind(&update.aws_request_id)
        .bind(&update.checkpoint)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| map_db_err("checkpoint job", e))?;

        if updated.is_none() {
            tx.rollback().await.ok();
            return Err(CoreError::new(
                ErrorCode::ResourceConflict,
                "stale execution_version or invalid job status during checkpoint",
            ));
        }

        tx.commit()
            .await
            .map_err(|e| map_db_err("commit checkpoint", e))?;
        Ok(())
    }

    pub async fn mark_waiting_cloud(
        &self,
        job_id: JobId,
        execution_version: i64,
        update: &JobCheckpointUpdate,
    ) -> CoreResult<()> {
        let mut tx = begin_worker_tx(&self.pool).await?;

        let updated = sqlx::query_scalar::<_, Uuid>(
            "UPDATE jobs
             SET status = 'waiting_cloud',
                 step_name = $3,
                 action_intent_written = jobs.action_intent_written OR $4,
                 action_intent_id = COALESCE($5, action_intent_id),
                 cloud_operation_id = COALESCE($6, cloud_operation_id),
                 aws_request_id = COALESCE($7, aws_request_id),
                 checkpoint = $8,
                 updated_at = now()
             WHERE id = $1
               AND execution_version = $2
               AND status IN ('running', 'waiting_cloud')
             RETURNING id",
        )
        .bind(job_id.0)
        .bind(execution_version)
        .bind(&update.step_name)
        .bind(update.action_intent_written)
        .bind(&update.action_intent_id)
        .bind(&update.cloud_operation_id)
        .bind(&update.aws_request_id)
        .bind(&update.checkpoint)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| map_db_err("mark_waiting_cloud", e))?;

        if updated.is_none() {
            tx.rollback().await.ok();
            return Err(CoreError::new(
                ErrorCode::ResourceConflict,
                "stale execution_version or invalid job status during waiting_cloud transition",
            ));
        }

        tx.commit()
            .await
            .map_err(|e| map_db_err("commit mark_waiting_cloud", e))?;
        Ok(())
    }

    pub async fn complete_succeeded(
        &self,
        job_id: JobId,
        execution_version: i64,
        result: Option<Value>,
    ) -> CoreResult<()> {
        let mut tx = begin_worker_tx(&self.pool).await?;

        let row = sqlx::query(
            "UPDATE jobs
             SET status = 'succeeded',
                 cloud_result = COALESCE($3, cloud_result),
                 lease_owner = NULL,
                 lease_expires_at = NULL,
                 last_error_code = NULL,
                 last_error_message = NULL,
                 finished_at = now(),
                 updated_at = now()
             WHERE id = $1
               AND execution_version = $2
               AND status IN ('running', 'waiting_cloud', 'waiting_verification')
             RETURNING batch_id",
        )
        .bind(job_id.0)
        .bind(execution_version)
        .bind(result)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| map_db_err("complete_succeeded", e))?;

        let Some(row) = row else {
            tx.rollback().await.ok();
            return Err(CoreError::new(
                ErrorCode::ResourceConflict,
                "stale execution_version or job not in completable state",
            ));
        };

        sqlx::query("DELETE FROM resource_mutex_locks WHERE job_id = $1")
            .bind(job_id.0)
            .execute(&mut *tx)
            .await
            .map_err(|e| map_db_err("release mutex on complete_succeeded", e))?;

        if let Ok(Some(bid)) = row.try_get::<Option<Uuid>, _>("batch_id") {
            Self::recompute_batch_progress_tx(&mut tx, BatchId(bid)).await?;
        }

        tx.commit()
            .await
            .map_err(|e| map_db_err("commit complete_succeeded", e))?;
        Ok(())
    }

    pub async fn fail_or_retry(
        &self,
        job_id: JobId,
        execution_version: i64,
        error_code: &str,
        error_message: &str,
        retry_at: Option<DateTime<Utc>>,
    ) -> CoreResult<()> {
        let mut tx = begin_worker_tx(&self.pool).await?;

        let Some(row) = sqlx::query(concat!(
            "SELECT ",
            job_cols!(),
            " FROM jobs WHERE id = $1 FOR UPDATE"
        ))
        .bind(job_id.0)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| map_db_err("fail_or_retry lock row", e))?
        else {
            tx.rollback().await.ok();
            return Err(CoreError::new(ErrorCode::NotFound, "job not found"));
        };

        let record = row_to_job_record(&row)?;
        let job = record.entity;

        if job.execution_version != execution_version
            || !matches!(
                job.status,
                JobState::Running | JobState::WaitingCloud | JobState::WaitingVerification
            )
        {
            tx.rollback().await.ok();
            return Err(CoreError::new(
                ErrorCode::ResourceConflict,
                "stale execution_version or job not in retryable/failable state",
            ));
        }

        let within_attempts = job.attempt_count < job.max_attempts;
        let within_deadline = match (retry_at, job.deadline_at) {
            (Some(ts), Some(deadline)) => ts < deadline,
            (Some(_), None) => true,
            (None, _) => false,
        };

        let (next_status, next_run_at, finished) =
            if retry_at.is_some() && within_attempts && within_deadline {
                if job.action_intent_written {
                    (
                        JobState::WaitingVerification,
                        retry_at.unwrap_or_else(Utc::now),
                        false,
                    )
                } else {
                    (JobState::Retrying, retry_at.unwrap_or_else(Utc::now), false)
                }
            } else if job.action_intent_written && retry_at.is_some() {
                (JobState::UnknownOutcome, job.next_run_at, false)
            } else {
                (JobState::Failed, job.next_run_at, true)
            };

        sqlx::query(
            "UPDATE jobs
             SET status = $2,
                 next_run_at = $3,
                 last_error_code = $4,
                 last_error_message = $5,
                 lease_owner = NULL,
                 lease_expires_at = NULL,
                 finished_at = CASE WHEN $6 THEN now() ELSE finished_at END,
                 updated_at = now()
             WHERE id = $1 AND execution_version = $7",
        )
        .bind(job_id.0)
        .bind(job_state_as_str(next_status))
        .bind(next_run_at)
        .bind(error_code)
        .bind(error_message)
        .bind(finished)
        .bind(execution_version)
        .execute(&mut *tx)
        .await
        .map_err(|e| map_db_err("fail_or_retry update job", e))?;

        sqlx::query("DELETE FROM resource_mutex_locks WHERE job_id = $1")
            .bind(job_id.0)
            .execute(&mut *tx)
            .await
            .map_err(|e| map_db_err("fail_or_retry release mutex", e))?;

        if let Some(batch_id) = job.batch_id {
            Self::recompute_batch_progress_tx(&mut tx, batch_id).await?;
        }

        tx.commit()
            .await
            .map_err(|e| map_db_err("commit fail_or_retry", e))?;
        Ok(())
    }

    pub async fn mark_unknown_outcome(
        &self,
        job_id: JobId,
        execution_version: i64,
        reason: &str,
    ) -> CoreResult<()> {
        let mut tx = begin_worker_tx(&self.pool).await?;

        let row = sqlx::query(
            "UPDATE jobs
             SET status = 'unknown_outcome',
                 last_error_code = 'UNKNOWN_OUTCOME',
                 last_error_message = $3,
                 lease_owner = NULL,
                 lease_expires_at = NULL,
                 updated_at = now()
             WHERE id = $1
               AND execution_version = $2
               AND status IN ('running', 'waiting_cloud', 'waiting_verification')
             RETURNING batch_id",
        )
        .bind(job_id.0)
        .bind(execution_version)
        .bind(reason)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| map_db_err("mark_unknown_outcome", e))?;

        let Some(row) = row else {
            tx.rollback().await.ok();
            return Err(CoreError::new(
                ErrorCode::ResourceConflict,
                "stale execution_version or invalid job status for unknown_outcome",
            ));
        };

        sqlx::query("DELETE FROM resource_mutex_locks WHERE job_id = $1")
            .bind(job_id.0)
            .execute(&mut *tx)
            .await
            .map_err(|e| map_db_err("release mutex on mark_unknown_outcome", e))?;

        if let Ok(Some(bid)) = row.try_get::<Option<Uuid>, _>("batch_id") {
            Self::recompute_batch_progress_tx(&mut tx, BatchId(bid)).await?;
        }

        tx.commit()
            .await
            .map_err(|e| map_db_err("commit mark_unknown_outcome", e))?;
        Ok(())
    }

    /// Transition a `running` or `waiting_cloud` job into `waiting_verification`
    /// so read-only reconciliation can verify whether an ambiguous cloud call committed.
    pub async fn enter_waiting_verification(
        &self,
        job_id: JobId,
        execution_version: i64,
        step_name: &str,
        error_code: &str,
        reason: &str,
        checkpoint: &Value,
    ) -> CoreResult<i64> {
        let mut tx = begin_worker_tx(&self.pool).await?;

        let row = sqlx::query(
            "UPDATE jobs
             SET status = 'waiting_verification',
                 step_name = $3,
                 checkpoint = $4,
                 last_error_code = $5,
                 last_error_message = $6,
                 execution_version = execution_version + 1,
                 lease_owner = NULL,
                 lease_expires_at = NULL,
                 updated_at = now()
             WHERE id = $1
               AND execution_version = $2
               AND status IN ('running', 'waiting_cloud')
             RETURNING execution_version, batch_id",
        )
        .bind(job_id.0)
        .bind(execution_version)
        .bind(step_name)
        .bind(checkpoint)
        .bind(error_code)
        .bind(reason)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| map_db_err("enter_waiting_verification", e))?;

        let Some(row) = row else {
            tx.rollback().await.ok();
            return Err(CoreError::new(
                ErrorCode::ResourceConflict,
                "stale execution_version or invalid job status for waiting_verification",
            ));
        };

        let new_exec_ver: i64 = row
            .try_get("execution_version")
            .map_err(|e| map_db_err("waiting_verification exec_ver", e))?;

        sqlx::query("DELETE FROM resource_mutex_locks WHERE job_id = $1")
            .bind(job_id.0)
            .execute(&mut *tx)
            .await
            .map_err(|e| map_db_err("release mutex on waiting_verification", e))?;

        if let Ok(Some(bid)) = row.try_get::<Option<Uuid>, _>("batch_id") {
            Self::recompute_batch_progress_tx(&mut tx, BatchId(bid)).await?;
        }

        tx.commit()
            .await
            .map_err(|e| map_db_err("commit enter_waiting_verification", e))?;
        Ok(new_exec_ver)
    }

    pub async fn cancel_pre_intent(&self, job_id: JobId, reason: &str) -> CoreResult<()> {
        let mut tx = begin_worker_tx(&self.pool).await?;
        Self::cancel_pre_intent_tx(&mut tx, job_id, reason).await?;
        tx.commit()
            .await
            .map_err(|e| map_db_err("commit cancel_pre_intent", e))?;
        Ok(())
    }

    async fn cancel_pre_intent_tx(
        tx: &mut Transaction<'_, Postgres>,
        job_id: JobId,
        reason: &str,
    ) -> CoreResult<JobRecord> {
        let Some(row) = sqlx::query(concat!(
            "SELECT ",
            job_cols!(),
            " FROM jobs WHERE id = $1 FOR UPDATE"
        ))
        .bind(job_id.0)
        .fetch_optional(&mut **tx)
        .await
        .map_err(|e| map_db_err("cancel_pre_intent lock row", e))?
        else {
            return Err(CoreError::new(ErrorCode::NotFound, "job not found"));
        };

        let record = row_to_job_record(&row)?;
        let job = &record.entity;

        if job.status.is_terminal() {
            return Err(CoreError::new(
                ErrorCode::ResourceConflict,
                "cannot cancel job that is already in a terminal state",
            ));
        }

        if job.action_intent_written
            || matches!(
                job.status,
                JobState::WaitingCloud | JobState::UnknownOutcome
            )
        {
            return Err(CoreError::new(
                ErrorCode::ResourceConflict,
                "cancel rejected: job has passed irreversible action intent or requires reconciliation",
            ));
        }

        let updated_row = sqlx::query(concat!(
            "UPDATE jobs
             SET status = 'cancelled',
                 execution_version = execution_version + 1,
                 lease_owner = NULL,
                 lease_expires_at = NULL,
                 last_error_code = 'CANCELLED',
                 last_error_message = $2,
                 finished_at = now(),
                 updated_at = now()
             WHERE id = $1
             RETURNING ",
            job_cols!()
        ))
        .bind(job_id.0)
        .bind(reason)
        .fetch_one(&mut **tx)
        .await
        .map_err(|e| map_db_err("cancel_pre_intent update", e))?;

        sqlx::query("DELETE FROM resource_mutex_locks WHERE job_id = $1")
            .bind(job_id.0)
            .execute(&mut **tx)
            .await
            .map_err(|e| map_db_err("cancel_pre_intent delete mutex", e))?;

        let updated_record = row_to_job_record(&updated_row)?;
        if let Some(batch_id) = updated_record.entity.batch_id {
            Self::recompute_batch_progress_tx(tx, batch_id).await?;
        }

        Ok(updated_record)
    }

    pub async fn reclaim_expired_leases(&self) -> CoreResult<u64> {
        let mut tx = begin_worker_tx(&self.pool).await?;

        let expired_rows = sqlx::query(concat!(
            "SELECT ",
            job_cols!(),
            " FROM jobs
             WHERE status IN ('running', 'waiting_cloud')
               AND lease_expires_at IS NOT NULL
               AND lease_expires_at < now()
             FOR UPDATE SKIP LOCKED"
        ))
        .fetch_all(&mut *tx)
        .await
        .map_err(|e| map_db_err("reclaim_expired_leases select", e))?;

        let mut reclaimed: u64 = 0;
        let mut touched_batches: HashSet<BatchId> = HashSet::new();
        let now = Utc::now();

        for row in expired_rows {
            let rec = row_to_job_record(&row)?;
            let job = rec.entity;
            if let Some(bid) = job.batch_id {
                touched_batches.insert(bid);
            }

            let (next_status, err_code, err_msg, finished) = if job.action_intent_written {
                (
                    JobState::WaitingVerification,
                    "LEASE_EXPIRED_POST_INTENT",
                    "worker lease expired after action intent; read-only verification required",
                    false,
                )
            } else {
                let within_attempts = job.attempt_count < job.max_attempts;
                let within_deadline = job.deadline_at.is_none_or(|d| d > now);
                if within_attempts && within_deadline {
                    (
                        JobState::Queued,
                        "LEASE_EXPIRED",
                        "worker lease expired before action intent; re-queued",
                        false,
                    )
                } else {
                    (
                        JobState::Failed,
                        "DEADLINE_EXCEEDED",
                        "worker lease expired after retry or deadline budget exhausted",
                        true,
                    )
                }
            };

            sqlx::query(
                "UPDATE jobs
                 SET status = $2,
                     execution_version = execution_version + 1,
                     lease_owner = NULL,
                     lease_expires_at = NULL,
                     next_run_at = CASE WHEN $2 IN ('queued', 'waiting_verification') THEN now() ELSE next_run_at END,
                     last_error_code = COALESCE(last_error_code, $3),
                     last_error_message = COALESCE(last_error_message, $4),
                     finished_at = CASE WHEN $5 THEN now() ELSE finished_at END,
                     updated_at = now()
                 WHERE id = $1 AND execution_version = $6",
            )
            .bind(job.id.0)
            .bind(job_state_as_str(next_status))
            .bind(err_code)
            .bind(err_msg)
            .bind(finished)
            .bind(job.execution_version)
            .execute(&mut *tx)
            .await
            .map_err(|e| map_db_err("reclaim_expired_leases update job", e))?;

            sqlx::query("DELETE FROM resource_mutex_locks WHERE job_id = $1")
                .bind(job.id.0)
                .execute(&mut *tx)
                .await
                .map_err(|e| map_db_err("reclaim_expired_leases delete mutex", e))?;

            reclaimed += 1;
        }

        sqlx::query(
            "DELETE FROM resource_mutex_locks rml
             WHERE rml.lease_expires_at < now()
                OR EXISTS (
                    SELECT 1 FROM jobs j
                    WHERE j.id = rml.job_id
                      AND j.status IN ('succeeded', 'failed', 'cancelled', 'unknown_outcome', 'queued', 'retrying', 'waiting_verification')
                )",
        )
        .execute(&mut *tx)
        .await
        .map_err(|e| map_db_err("reclaim_expired_leases sweep orphan locks", e))?;

        for bid in touched_batches {
            Self::recompute_batch_progress_tx(&mut tx, bid).await?;
        }

        tx.commit()
            .await
            .map_err(|e| map_db_err("commit reclaim_expired_leases", e))?;
        Ok(reclaimed)
    }

    /// Cleanly persist `step_name` + `checkpoint` and yield lease on worker graceful shutdown.
    pub async fn yield_job_on_shutdown(
        &self,
        job_id: JobId,
        execution_version: i64,
        step_name: &str,
        checkpoint: &Value,
    ) -> CoreResult<JobRecord> {
        let mut tx = begin_worker_tx(&self.pool).await?;

        let Some(row) = sqlx::query(concat!(
            "SELECT ",
            job_cols!(),
            " FROM jobs WHERE id = $1 FOR UPDATE"
        ))
        .bind(job_id.0)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| map_db_err("yield_job_on_shutdown lock", e))?
        else {
            tx.rollback().await.ok();
            return Err(CoreError::new(ErrorCode::NotFound, "job not found"));
        };

        let record = row_to_job_record(&row)?;
        if record.entity.execution_version != execution_version
            || !matches!(
                record.entity.status,
                JobState::Running | JobState::WaitingCloud
            )
        {
            tx.rollback().await.ok();
            return Err(CoreError::new(
                ErrorCode::ResourceConflict,
                "stale execution_version or invalid status during shutdown yield",
            ));
        }

        let (next_status, adjust_attempt) = if record.entity.action_intent_written {
            ("waiting_verification", false)
        } else {
            ("queued", true)
        };

        let updated_row = sqlx::query(concat!(
            "UPDATE jobs
             SET status = $3,
                 step_name = $4,
                 checkpoint = $5,
                 execution_version = execution_version + 1,
                 attempt_count = CASE WHEN $6 THEN GREATEST(attempt_count - 1, 0) ELSE attempt_count END,
                 lease_owner = NULL,
                 lease_expires_at = NULL,
                 next_run_at = LEAST(next_run_at, now()),
                 updated_at = now()
             WHERE id = $1 AND execution_version = $2
             RETURNING ",
            job_cols!()
        ))
        .bind(job_id.0)
        .bind(execution_version)
        .bind(next_status)
        .bind(step_name)
        .bind(checkpoint)
        .bind(adjust_attempt)
        .fetch_one(&mut *tx)
        .await
        .map_err(|e| map_db_err("yield_job_on_shutdown update", e))?;

        sqlx::query("DELETE FROM resource_mutex_locks WHERE job_id = $1")
            .bind(job_id.0)
            .execute(&mut *tx)
            .await
            .map_err(|e| map_db_err("yield_job_on_shutdown delete mutex", e))?;

        let updated = row_to_job_record(&updated_row)?;
        if let Some(bid) = updated.entity.batch_id {
            Self::recompute_batch_progress_tx(&mut tx, bid).await?;
        }

        tx.commit()
            .await
            .map_err(|e| map_db_err("commit yield_job_on_shutdown", e))?;
        Ok(updated)
    }

    pub async fn find_job_for_principal(
        &self,
        principal: &AuthPrincipal,
        id: JobId,
    ) -> CoreResult<Option<JobRecord>> {
        let mut tx = begin_rls_tx(self.app_pool(), principal).await?;
        let row = sqlx::query(concat!("SELECT ", job_cols!(), " FROM jobs WHERE id = $1"))
            .bind(id.0)
            .fetch_optional(&mut *tx)
            .await
            .map_err(|e| map_db_err("find_job_for_principal", e))?;
        tx.commit()
            .await
            .map_err(|e| map_db_err("commit find_job_for_principal", e))?;
        row.as_ref().map(row_to_job_record).transpose()
    }

    pub async fn find_job_system(&self, id: JobId) -> CoreResult<Option<JobRecord>> {
        let mut tx = begin_worker_tx(&self.pool).await?;
        let row = sqlx::query(concat!("SELECT ", job_cols!(), " FROM jobs WHERE id = $1"))
            .bind(id.0)
            .fetch_optional(&mut *tx)
            .await
            .map_err(|e| map_db_err("find_job_system", e))?;
        tx.commit()
            .await
            .map_err(|e| map_db_err("commit find_job_system", e))?;
        row.as_ref().map(row_to_job_record).transpose()
    }

    /// Fetch full instance safety & target metadata for preflight checks in `LightsailJobExecutor`.
    pub async fn get_job_preflight_state(
        &self,
        job: &JobEntity,
    ) -> CoreResult<Option<JobPreflightState>> {
        let mut tx = begin_worker_tx(&self.pool).await?;
        if let Some(inst_id) = job.instance_id {
            let row = sqlx::query(
                "SELECT
                    i.cloud_account_id, i.aws_account_id, i.region, i.cloud_name, i.arn,
                    i.resource_generation, i.deleted_at, i.destroy_protected, i.manual_lock,
                    i.circuit_breaker_locked, i.lifecycle_state,
                    EXISTS (
                        SELECT 1 FROM maintenance_locks ml
                        WHERE ml.instance_id = i.id
                          AND ml.released_at IS NULL
                          AND (ml.expires_at IS NULL OR ml.expires_at > now())
                    ) AS has_active_maintenance_lock
                 FROM instances i
                 WHERE i.id = $1",
            )
            .bind(inst_id.0)
            .fetch_optional(&mut *tx)
            .await
            .map_err(|e| map_db_err("get_job_preflight_state", e))?;
            tx.commit().await.ok();

            if let Some(r) = row {
                let target = JobTargetContext {
                    cloud_account_id: AccountId(
                        r.try_get("cloud_account_id")
                            .map_err(|e| map_db_err("preflight acc", e))?,
                    ),
                    aws_account_id: r
                        .try_get("aws_account_id")
                        .map_err(|e| map_db_err("preflight aws_acc", e))?,
                    region: r
                        .try_get("region")
                        .map_err(|e| map_db_err("preflight region", e))?,
                    cloud_name: r
                        .try_get("cloud_name")
                        .map_err(|e| map_db_err("preflight cname", e))?,
                    instance_arn: r
                        .try_get("arn")
                        .map_err(|e| map_db_err("preflight arn", e))?,
                    resource_generation: r
                        .try_get("resource_generation")
                        .map_err(|e| map_db_err("preflight gen", e))?,
                };
                return Ok(Some(JobPreflightState {
                    target,
                    deleted_at: r
                        .try_get("deleted_at")
                        .map_err(|e| map_db_err("preflight deleted_at", e))?,
                    destroy_protected: r
                        .try_get("destroy_protected")
                        .map_err(|e| map_db_err("preflight destroy_protected", e))?,
                    manual_lock: r
                        .try_get("manual_lock")
                        .map_err(|e| map_db_err("preflight manual_lock", e))?,
                    circuit_breaker_locked: r
                        .try_get("circuit_breaker_locked")
                        .map_err(|e| map_db_err("preflight breaker", e))?,
                    lifecycle_state: r
                        .try_get("lifecycle_state")
                        .map_err(|e| map_db_err("preflight lifecycle", e))?,
                    has_active_maintenance_lock: r
                        .try_get("has_active_maintenance_lock")
                        .map_err(|e| map_db_err("preflight maint_lock", e))?,
                }));
            }
            return Ok(None);
        }
        tx.commit().await.ok();

        let Some(target) = self.get_job_target_context(job).await? else {
            return Ok(None);
        };
        Ok(Some(JobPreflightState {
            target,
            deleted_at: None,
            destroy_protected: false,
            manual_lock: false,
            circuit_breaker_locked: false,
            lifecycle_state: "active".to_string(),
            has_active_maintenance_lock: false,
        }))
    }

    pub async fn get_job_target_context(
        &self,
        job: &JobEntity,
    ) -> CoreResult<Option<JobTargetContext>> {
        let mut tx = begin_worker_tx(&self.pool).await?;

        if let Some(inst_id) = job.instance_id {
            let row = sqlx::query(
                "SELECT cloud_account_id, aws_account_id, region, cloud_name, arn, resource_generation
                 FROM instances
                 WHERE id = $1",
            )
            .bind(inst_id.0)
            .fetch_optional(&mut *tx)
            .await
            .map_err(|e| map_db_err("get_job_target_context instance", e))?;

            if let Some(r) = row {
                tx.commit().await.ok();
                return Ok(Some(JobTargetContext {
                    cloud_account_id: AccountId(
                        r.try_get("cloud_account_id")
                            .map_err(|e| map_db_err("ctx acc", e))?,
                    ),
                    aws_account_id: r
                        .try_get("aws_account_id")
                        .map_err(|e| map_db_err("ctx aws_acc", e))?,
                    region: r
                        .try_get("region")
                        .map_err(|e| map_db_err("ctx region", e))?,
                    cloud_name: r
                        .try_get("cloud_name")
                        .map_err(|e| map_db_err("ctx cname", e))?,
                    instance_arn: r.try_get("arn").map_err(|e| map_db_err("ctx arn", e))?,
                    resource_generation: r
                        .try_get("resource_generation")
                        .map_err(|e| map_db_err("ctx gen", e))?,
                }));
            }
        }

        if let Some(acc_id) = job.cloud_account_id {
            let row = sqlx::query("SELECT id, aws_account_id FROM cloud_accounts WHERE id = $1")
                .bind(acc_id.0)
                .fetch_optional(&mut *tx)
                .await
                .map_err(|e| map_db_err("get_job_target_context account", e))?;

            if let Some(r) = row {
                let region = job
                    .input_ref
                    .get("region")
                    .and_then(Value::as_str)
                    .unwrap_or("us-east-1")
                    .to_string();
                let cloud_name = job
                    .input_ref
                    .get("cloud_name")
                    .and_then(Value::as_str)
                    .map(ToString::to_string);
                let instance_arn = job
                    .input_ref
                    .get("arn")
                    .and_then(Value::as_str)
                    .map(ToString::to_string);
                tx.commit().await.ok();
                return Ok(Some(JobTargetContext {
                    cloud_account_id: AccountId(
                        r.try_get("id").map_err(|e| map_db_err("ctx id", e))?,
                    ),
                    aws_account_id: r
                        .try_get("aws_account_id")
                        .map_err(|e| map_db_err("ctx aws_acc", e))?,
                    region,
                    cloud_name,
                    instance_arn,
                    resource_generation: job.target_resource_generation,
                }));
            }
        }

        tx.commit().await.ok();
        Ok(None)
    }

    pub async fn list_jobs_for_principal(
        &self,
        principal: &AuthPrincipal,
        filter: &JobListFilter,
    ) -> CoreResult<(Vec<JobRecord>, PaginationMeta)> {
        let mut tx = begin_rls_tx(self.app_pool(), principal).await?;

        let limit = filter.limit.clamp(1, 200);
        let fetch_limit = i64::from(limit) + 1;
        let offset = i64::try_from(filter.offset).unwrap_or(0);

        let mut qb =
            QueryBuilder::<Postgres>::new(concat!("SELECT ", job_cols!(), " FROM jobs WHERE 1=1"));
        if let Some(status) = filter.status {
            qb.push(" AND status = ");
            qb.push_bind(job_state_as_str(status));
        }
        if let Some(ref action) = filter.action_type {
            qb.push(" AND action_type = ");
            qb.push_bind(action);
        }
        if let Some(inst_id) = filter.instance_id {
            qb.push(" AND instance_id = ");
            qb.push_bind(inst_id.0);
        }
        if let Some(batch_id) = filter.batch_id {
            qb.push(" AND batch_id = ");
            qb.push_bind(batch_id.0);
        }

        let sort_by = match filter.sort_by.as_deref() {
            Some("updated_at") => "updated_at",
            Some("status") => "status",
            _ => "created_at",
        };
        let order_clause = match (sort_by, filter.sort_dir) {
            ("updated_at", SortDir::Asc) => " ORDER BY updated_at ASC, id ASC LIMIT ",
            ("updated_at", SortDir::Desc) => " ORDER BY updated_at DESC, id DESC LIMIT ",
            ("status", SortDir::Asc) => " ORDER BY status ASC, id ASC LIMIT ",
            ("status", SortDir::Desc) => " ORDER BY status DESC, id DESC LIMIT ",
            (_, SortDir::Asc) => " ORDER BY created_at ASC, id ASC LIMIT ",
            (_, SortDir::Desc) => " ORDER BY created_at DESC, id DESC LIMIT ",
        };

        qb.push(order_clause);
        qb.push_bind(fetch_limit);
        qb.push(" OFFSET ");
        qb.push_bind(offset);

        let rows = qb
            .build()
            .fetch_all(&mut *tx)
            .await
            .map_err(|e| map_db_err("list_jobs_for_principal", e))?;

        let mut items = Vec::with_capacity(rows.len().min(limit as usize));
        let has_more = rows.len() > limit as usize;
        for row in rows.into_iter().take(limit as usize) {
            items.push(row_to_job_record(&row)?);
        }

        tx.commit()
            .await
            .map_err(|e| map_db_err("commit list_jobs_for_principal", e))?;

        let next_cursor = if has_more {
            Some(format!("offset:{}", filter.offset + u64::from(limit)))
        } else {
            None
        };

        Ok((
            items,
            PaginationMeta {
                limit,
                has_more,
                next_cursor,
                total_count: None,
                sort_by: sort_by.to_string(),
                sort_dir: filter.sort_dir,
            },
        ))
    }

    async fn check_idempotency_tx(
        tx: &mut Transaction<'_, Postgres>,
        input: &PgIdempotencyInput<'_>,
    ) -> CoreResult<PgIdempotencyAcquire> {
        sqlx::query(
            "DELETE FROM idempotency_keys
             WHERE actor_user_id = $1 AND action_type = $2 AND idempotency_key = $3
               AND expires_at <= $4",
        )
        .bind(input.actor_user_id.0)
        .bind(input.action_type)
        .bind(input.key)
        .bind(input.now)
        .execute(&mut **tx)
        .await
        .map_err(|e| map_db_err("prune expired idempotency key", e))?;

        let existing = sqlx::query(
            "SELECT request_digest, http_status, response_body
             FROM idempotency_keys
             WHERE actor_user_id = $1 AND action_type = $2 AND idempotency_key = $3
             FOR UPDATE",
        )
        .bind(input.actor_user_id.0)
        .bind(input.action_type)
        .bind(input.key)
        .fetch_optional(&mut **tx)
        .await
        .map_err(|e| map_db_err("select idempotency key", e))?;

        if let Some(row) = existing {
            let stored_digest: Vec<u8> = row
                .try_get("request_digest")
                .map_err(|e| map_db_err("idem digest", e))?;
            if stored_digest != input.request_digest {
                return Err(CoreError::new(
                    ErrorCode::IdempotencyKeyConflict,
                    "Idempotency-Key was already used with different request parameters",
                ));
            }
            let http_status: Option<i32> = row
                .try_get("http_status")
                .map_err(|e| map_db_err("idem http_status", e))?;
            let response_body: Option<Value> = row
                .try_get("response_body")
                .map_err(|e| map_db_err("idem response_body", e))?;

            if let (Some(code), Some(body)) = (http_status, response_body) {
                return Ok(PgIdempotencyAcquire::Replay {
                    http_status: code,
                    response_body: body,
                });
            }

            return Err(CoreError::new(
                ErrorCode::ResourceConflict,
                "A request with this Idempotency-Key is currently in progress",
            ));
        }

        Ok(PgIdempotencyAcquire::Proceed)
    }

    async fn store_terminal_idempotency_tx(
        tx: &mut Transaction<'_, Postgres>,
        input: &PgIdempotencyInput<'_>,
        http_status: i32,
        response_body: &Value,
        job_id: Option<JobId>,
        batch_id: Option<BatchId>,
    ) -> CoreResult<()> {
        let expires_at = input.now + chrono::Duration::hours(24);
        sqlx::query(
            "INSERT INTO idempotency_keys (
                actor_user_id, action_type, idempotency_key, request_digest,
                status, http_status, response_body, job_id, batch_id,
                terminal_at, expires_at
             ) VALUES (
                $1, $2, $3, $4,
                'terminal', $5, $6, $7, $8,
                $9, $10
             )
             ON CONFLICT (actor_user_id, action_type, idempotency_key) DO UPDATE
             SET status = 'terminal',
                 http_status = EXCLUDED.http_status,
                 response_body = EXCLUDED.response_body,
                 job_id = EXCLUDED.job_id,
                 batch_id = EXCLUDED.batch_id,
                 terminal_at = EXCLUDED.terminal_at,
                 expires_at = EXCLUDED.expires_at",
        )
        .bind(input.actor_user_id.0)
        .bind(input.action_type)
        .bind(input.key)
        .bind(input.request_digest)
        .bind(http_status)
        .bind(response_body)
        .bind(job_id.map(|j| j.0))
        .bind(batch_id.map(|b| b.0))
        .bind(input.now)
        .bind(expires_at)
        .execute(&mut **tx)
        .await
        .map_err(|e| map_db_err("store_terminal_idempotency_tx", e))?;
        Ok(())
    }

    pub async fn check_idempotency_readonly(
        &self,
        input: &PgIdempotencyInput<'_>,
    ) -> CoreResult<PgIdempotencyAcquire> {
        let mut tx = begin_worker_tx(&self.pool).await?;
        let res = Self::check_idempotency_tx(&mut tx, input).await;
        tx.rollback().await.ok();
        res
    }

    async fn verify_retry_target_rls(
        &self,
        principal: &AuthPrincipal,
        job: &JobEntity,
    ) -> CoreResult<()> {
        let mut rls_tx = begin_rls_tx(self.app_pool(), principal).await?;

        if let Some(inst_id) = job.instance_id {
            let inst_row = sqlx::query(
                "SELECT cloud_account_id, resource_generation, deleted_at
                 FROM instances
                 WHERE id = $1",
            )
            .bind(inst_id.0)
            .fetch_optional(&mut *rls_tx)
            .await
            .map_err(|e| map_db_err("verify_retry_target check instance", e))?;

            let Some(inst) = inst_row else {
                rls_tx.rollback().await.ok();
                return Err(CoreError::new(
                    ErrorCode::NotFound,
                    "target instance no longer exists or is unauthorized",
                ));
            };
            let deleted_at: Option<DateTime<Utc>> = inst
                .try_get("deleted_at")
                .map_err(|e| map_db_err("retry deleted_at", e))?;
            let current_gen: i64 = inst
                .try_get("resource_generation")
                .map_err(|e| map_db_err("retry resource_generation", e))?;
            let inst_acc = AccountId(
                inst.try_get("cloud_account_id")
                    .map_err(|e| map_db_err("retry cloud_account_id", e))?,
            );

            if deleted_at.is_some() {
                rls_tx.rollback().await.ok();
                return Err(CoreError::new(
                    ErrorCode::ResourceConflict,
                    "cannot retry job for deleted instance",
                ));
            }
            if let Some(target_gen) = job.target_resource_generation {
                if current_gen != target_gen {
                    rls_tx.rollback().await.ok();
                    return Err(CoreError::new(
                        ErrorCode::ResourceConflict,
                        "target instance generation has changed",
                    ));
                }
            }

            if !principal.role.is_super_admin() {
                Self::verify_tenant_grant_in_tx(
                    &mut rls_tx,
                    principal.user_id,
                    inst_acc,
                    &job.action_type,
                )
                .await?;
            }
        } else if !principal.role.is_super_admin() {
            if let Some(acc_id) = job.cloud_account_id {
                Self::verify_tenant_grant_in_tx(
                    &mut rls_tx,
                    principal.user_id,
                    acc_id,
                    &job.action_type,
                )
                .await?;
            }
        }

        rls_tx.commit().await.ok();
        Ok(())
    }

    async fn verify_tenant_grant_in_tx(
        rls_tx: &mut Transaction<'_, Postgres>,
        tenant_user_id: UserId,
        cloud_account_id: AccountId,
        action: &str,
    ) -> CoreResult<()> {
        let grant_row = sqlx::query(
            "SELECT status, allowed_actions, expires_at
             FROM user_account_grants
             WHERE tenant_user_id = $1 AND cloud_account_id = $2",
        )
        .bind(tenant_user_id.0)
        .bind(cloud_account_id.0)
        .fetch_optional(&mut **rls_tx)
        .await
        .map_err(|e| map_db_err("verify_tenant_grant select", e))?;

        let Some(g) = grant_row else {
            return Err(CoreError::new(
                ErrorCode::Forbidden,
                "missing cloud account grant for target resource",
            ));
        };
        let status: String = g
            .try_get("status")
            .map_err(|e| map_db_err("grant status", e))?;
        let expires_at: Option<DateTime<Utc>> = g
            .try_get("expires_at")
            .map_err(|e| map_db_err("grant expires_at", e))?;
        let allowed_actions: Vec<String> = g
            .try_get("allowed_actions")
            .map_err(|e| map_db_err("grant allowed_actions", e))?;

        if status != "active" {
            return Err(CoreError::new(
                ErrorCode::Forbidden,
                "cloud account grant is frozen or revoked",
            ));
        }
        if expires_at.is_some_and(|exp| exp <= Utc::now()) {
            return Err(CoreError::new(
                ErrorCode::Forbidden,
                "cloud account grant has expired",
            ));
        }
        let required_action = normalize_grant_action(action);
        if !allowed_actions
            .iter()
            .any(|a| a == "*" || a == required_action)
        {
            return Err(CoreError::new(
                ErrorCode::Forbidden,
                format!("grant does not permit action '{required_action}'"),
            ));
        }
        Ok(())
    }

    async fn consume_confirmation_token_rls(
        &self,
        principal: &AuthPrincipal,
        conf: &ConfirmationVerification<'_>,
    ) -> CoreResult<()> {
        let mut rls_tx = begin_rls_tx(self.app_pool(), principal).await?;
        let row = sqlx::query(
            "SELECT id, action_type, target_scope_digest, params_digest, expires_at, consumed_at
             FROM reauth_confirmations
             WHERE token_hash = $1 AND user_id = $2
             FOR UPDATE",
        )
        .bind(conf.token_hash)
        .bind(principal.user_id.0)
        .fetch_optional(&mut *rls_tx)
        .await
        .map_err(|e| map_db_err("consume_confirmation_token select", e))?;

        let Some(r) = row else {
            rls_tx.rollback().await.ok();
            return Err(CoreError::new(
                ErrorCode::ConfirmationMismatch,
                "X-Confirmation-Token not found for actor",
            ));
        };

        let id: Uuid = r.try_get("id").map_err(|e| map_db_err("conf id", e))?;
        let action_type: String = r
            .try_get("action_type")
            .map_err(|e| map_db_err("conf action", e))?;
        let scope_digest: Vec<u8> = r
            .try_get("target_scope_digest")
            .map_err(|e| map_db_err("conf scope", e))?;
        let params_digest: Vec<u8> = r
            .try_get("params_digest")
            .map_err(|e| map_db_err("conf params", e))?;
        let expires_at: DateTime<Utc> = r
            .try_get("expires_at")
            .map_err(|e| map_db_err("conf expires", e))?;
        let consumed_at: Option<DateTime<Utc>> = r
            .try_get("consumed_at")
            .map_err(|e| map_db_err("conf consumed", e))?;

        if consumed_at.is_some() {
            rls_tx.rollback().await.ok();
            return Err(CoreError::new(
                ErrorCode::ConfirmationMismatch,
                "X-Confirmation-Token has already been consumed",
            ));
        }
        if expires_at <= Utc::now() {
            rls_tx.rollback().await.ok();
            return Err(CoreError::new(
                ErrorCode::ConfirmationExpired,
                "X-Confirmation-Token has expired",
            ));
        }
        if action_type != conf.action_type
            || scope_digest.as_slice() != conf.target_scope_digest
            || params_digest.as_slice() != conf.params_digest
        {
            rls_tx.rollback().await.ok();
            return Err(CoreError::new(
                ErrorCode::ConfirmationMismatch,
                "X-Confirmation-Token does not match action, target generations, or parameters",
            ));
        }

        let updated = sqlx::query(
            "UPDATE reauth_confirmations
             SET consumed_at = now()
             WHERE id = $1 AND consumed_at IS NULL AND expires_at > now()",
        )
        .bind(id)
        .execute(&mut *rls_tx)
        .await
        .map_err(|e| map_db_err("consume_confirmation_token update", e))?;

        if updated.rows_affected() != 1 {
            rls_tx.rollback().await.ok();
            return Err(CoreError::new(
                ErrorCode::ConfirmationMismatch,
                "X-Confirmation-Token could not be consumed",
            ));
        }

        rls_tx
            .commit()
            .await
            .map_err(|e| map_db_err("commit consume_confirmation_token", e))?;
        Ok(())
    }

    pub async fn cancel_job_for_principal(
        &self,
        principal: &AuthPrincipal,
        job_id: JobId,
        reason: &str,
    ) -> CoreResult<JobRecord> {
        match self
            .cancel_job_for_principal_idempotent(principal, job_id, reason, None, |_| json!({}))
            .await?
        {
            IdempotentOutcome::Executed(rec) => Ok(rec),
            IdempotentOutcome::Replayed { .. } => unreachable!("no idempotency key provided"),
        }
    }

    pub async fn cancel_job_for_principal_idempotent<F>(
        &self,
        principal: &AuthPrincipal,
        job_id: JobId,
        reason: &str,
        idempotency: Option<PgIdempotencyInput<'_>>,
        build_response: F,
    ) -> CoreResult<IdempotentOutcome<JobRecord>>
    where
        F: FnOnce(&JobRecord) -> Value,
    {
        if !principal.role.can_mutate() {
            return Err(CoreError::new(
                ErrorCode::Forbidden,
                "Read-only users cannot cancel jobs",
            ));
        }

        if let Some(ref idem) = idempotency {
            if let PgIdempotencyAcquire::Replay {
                http_status,
                response_body,
            } = self.check_idempotency_readonly(idem).await?
            {
                return Ok(IdempotentOutcome::Replayed {
                    http_status,
                    response_body,
                });
            }
        }

        let mut rls_tx = begin_rls_tx(self.app_pool(), principal).await?;
        let visible = sqlx::query("SELECT id, tenant_user_id FROM jobs WHERE id = $1")
            .bind(job_id.0)
            .fetch_optional(&mut *rls_tx)
            .await
            .map_err(|e| map_db_err("cancel_job_for_principal check rls", e))?;

        let Some(row) = visible else {
            rls_tx.rollback().await.ok();
            return Err(CoreError::new(ErrorCode::NotFound, "job not found"));
        };
        let tenant_user_id: Option<Uuid> = row
            .try_get("tenant_user_id")
            .map_err(|e| map_db_err("cancel_job tenant_user_id", e))?;

        if !principal.role.is_super_admin() && tenant_user_id != Some(principal.user_id.0) {
            rls_tx.rollback().await.ok();
            return Err(CoreError::new(
                ErrorCode::Forbidden,
                "cannot cancel job belonging to another tenant",
            ));
        }
        rls_tx.commit().await.ok();

        let mut tx = begin_worker_tx(&self.pool).await?;
        if let Some(ref idem) = idempotency {
            if let PgIdempotencyAcquire::Replay {
                http_status,
                response_body,
            } = Self::check_idempotency_tx(&mut tx, idem).await?
            {
                tx.commit().await.ok();
                return Ok(IdempotentOutcome::Replayed {
                    http_status,
                    response_body,
                });
            }
        }

        let cancelled = Self::cancel_pre_intent_tx(&mut tx, job_id, reason).await?;

        sqlx::query(
            "INSERT INTO audit_logs (
                actor_user_id, beneficiary_user_id, auth_identity_type, entry_point,
                cloud_account_id, instance_id, resource_generation, action,
                job_id, request_id, outcome, after_state
             ) VALUES (
                $1, $2, 'session', 'worker',
                $3, $4, $5, 'job.cancelled',
                $6, $7, 'cancelled', $8
             )",
        )
        .bind(principal.user_id.0)
        .bind(cancelled.entity.tenant_user_id.map(|u| u.0))
        .bind(cancelled.entity.cloud_account_id.map(|a| a.0))
        .bind(cancelled.entity.instance_id.map(|i| i.0))
        .bind(cancelled.entity.target_resource_generation)
        .bind(cancelled.entity.id.0)
        .bind(&cancelled.entity.request_id)
        .bind(json!({ "status": "cancelled", "reason": reason }))
        .execute(&mut *tx)
        .await
        .map_err(|e| map_db_err("audit cancel_job", e))?;

        if let Some(ref idem) = idempotency {
            let body = build_response(&cancelled);
            Self::store_terminal_idempotency_tx(
                &mut tx,
                idem,
                200,
                &body,
                Some(cancelled.entity.id),
                cancelled.entity.batch_id,
            )
            .await?;
        }

        tx.commit()
            .await
            .map_err(|e| map_db_err("commit cancel_job_for_principal", e))?;
        Ok(IdempotentOutcome::Executed(cancelled))
    }

    pub async fn retry_failed_job_for_principal(
        &self,
        principal: &AuthPrincipal,
        job_id: JobId,
        request_id: Option<String>,
    ) -> CoreResult<JobRecord> {
        match self
            .retry_failed_job_for_principal_idempotent(principal, job_id, request_id, None, |_| {
                json!({})
            })
            .await?
        {
            IdempotentOutcome::Executed(rec) => Ok(rec),
            IdempotentOutcome::Replayed { .. } => unreachable!("no idempotency key provided"),
        }
    }

    pub async fn retry_failed_job_for_principal_idempotent<F>(
        &self,
        principal: &AuthPrincipal,
        job_id: JobId,
        request_id: Option<String>,
        idempotency: Option<PgIdempotencyInput<'_>>,
        build_response: F,
    ) -> CoreResult<IdempotentOutcome<JobRecord>>
    where
        F: FnOnce(&JobRecord) -> Value,
    {
        if !principal.role.can_mutate() {
            return Err(CoreError::new(
                ErrorCode::Forbidden,
                "Read-only users cannot retry jobs",
            ));
        }

        if let Some(ref idem) = idempotency {
            if let PgIdempotencyAcquire::Replay {
                http_status,
                response_body,
            } = self.check_idempotency_readonly(idem).await?
            {
                return Ok(IdempotentOutcome::Replayed {
                    http_status,
                    response_body,
                });
            }
        }

        if self.is_mutations_paused().await? {
            return Err(CoreError::new(
                ErrorCode::MaintenanceMode,
                "System is in reconcile_only mode; mutating job retries are paused",
            ));
        }

        let Some(existing) = self.find_job_for_principal(principal, job_id).await? else {
            return Err(CoreError::new(ErrorCode::NotFound, "job not found"));
        };

        if existing.entity.status != JobState::Failed {
            return Err(CoreError::new(
                ErrorCode::ResourceConflict,
                "only failed jobs can be manually retried",
            ));
        }

        self.verify_retry_target_rls(principal, &existing.entity)
            .await?;

        let mut tx = begin_worker_tx(&self.pool).await?;
        if let Some(ref idem) = idempotency {
            if let PgIdempotencyAcquire::Replay {
                http_status,
                response_body,
            } = Self::check_idempotency_tx(&mut tx, idem).await?
            {
                tx.commit().await.ok();
                return Ok(IdempotentOutcome::Replayed {
                    http_status,
                    response_body,
                });
            }
        }

        let req = EnqueueJobRequest {
            batch_id: existing.entity.batch_id,
            tenant_user_id: existing.entity.tenant_user_id,
            actor_user_id: Some(principal.user_id),
            cloud_account_id: existing.entity.cloud_account_id,
            instance_id: existing.entity.instance_id,
            target_resource_generation: existing.entity.target_resource_generation,
            policy_version: existing.entity.policy_version,
            action_type: existing.entity.action_type.clone(),
            trigger_source: existing.entity.trigger_source,
            dedupe_key: None,
            priority_lane: existing.entity.priority_lane,
            priority: existing.entity.priority,
            max_attempts: existing.entity.max_attempts,
            deadline_at: None,
            input_ref: existing.entity.input_ref.clone(),
            request_id: request_id.or_else(|| existing.entity.request_id.clone()),
        };

        let retried = Self::insert_job_tx(&mut tx, &req, None).await?;
        if let Some(bid) = retried.entity.batch_id {
            Self::recompute_batch_progress_tx(&mut tx, bid).await?;
        }

        if let Some(ref idem) = idempotency {
            let body = build_response(&retried);
            Self::store_terminal_idempotency_tx(
                &mut tx,
                idem,
                202,
                &body,
                Some(retried.entity.id),
                retried.entity.batch_id,
            )
            .await?;
        }

        tx.commit()
            .await
            .map_err(|e| map_db_err("commit retry_failed_job", e))?;
        Ok(IdempotentOutcome::Executed(retried))
    }

    pub async fn resolve_unknown_job_for_admin(
        &self,
        principal: &AuthPrincipal,
        job_id: JobId,
        resolution: &str,
        note: &str,
        reconciled_result: Option<Value>,
    ) -> CoreResult<JobRecord> {
        match self
            .resolve_unknown_job_for_admin_idempotent(
                principal,
                job_id,
                resolution,
                note,
                reconciled_result,
                None,
                |_| json!({}),
            )
            .await?
        {
            IdempotentOutcome::Executed(rec) => Ok(rec),
            IdempotentOutcome::Replayed { .. } => unreachable!("no idempotency key provided"),
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn resolve_unknown_job_for_admin_idempotent<F>(
        &self,
        principal: &AuthPrincipal,
        job_id: JobId,
        resolution: &str,
        note: &str,
        reconciled_result: Option<Value>,
        idempotency: Option<PgIdempotencyInput<'_>>,
        build_response: F,
    ) -> CoreResult<IdempotentOutcome<JobRecord>>
    where
        F: FnOnce(&JobRecord) -> Value,
    {
        if !principal.role.is_super_admin() {
            return Err(CoreError::new(
                ErrorCode::Forbidden,
                "only super_admin can resolve unknown_outcome jobs",
            ));
        }

        let mut tx = begin_worker_tx(&self.pool).await?;
        if let Some(ref idem) = idempotency {
            if let PgIdempotencyAcquire::Replay {
                http_status,
                response_body,
            } = Self::check_idempotency_tx(&mut tx, idem).await?
            {
                tx.commit().await.ok();
                return Ok(IdempotentOutcome::Replayed {
                    http_status,
                    response_body,
                });
            }
        }

        let Some(row) = sqlx::query(concat!(
            "SELECT ",
            job_cols!(),
            " FROM jobs WHERE id = $1 FOR UPDATE"
        ))
        .bind(job_id.0)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| map_db_err("resolve_unknown lock", e))?
        else {
            tx.rollback().await.ok();
            return Err(CoreError::new(ErrorCode::NotFound, "job not found"));
        };

        let existing = row_to_job_record(&row)?;
        if !matches!(
            existing.entity.status,
            JobState::UnknownOutcome | JobState::WaitingVerification
        ) {
            tx.rollback().await.ok();
            return Err(CoreError::new(
                ErrorCode::ResourceConflict,
                "job is not in unknown_outcome or waiting_verification state",
            ));
        }

        let (target_status, err_code, err_msg, audit_outcome) = match resolution {
            "mark_succeeded" => (JobState::Succeeded, None, None, "succeeded"),
            "mark_failed" => (
                JobState::Failed,
                Some("ADMIN_RESOLVED_FAILED"),
                Some(note),
                "failed",
            ),
            other => {
                tx.rollback().await.ok();
                return Err(CoreError::new(
                    ErrorCode::ValidationError,
                    format!("unsupported resolution action: {other}"),
                ));
            }
        };

        let mut checkpoint = existing.entity.checkpoint.clone();
        if let Some(obj) = checkpoint.as_object_mut() {
            obj.insert("admin_resolution".to_string(), json!(resolution));
            obj.insert("admin_note".to_string(), json!(note));
            obj.insert(
                "resolved_by".to_string(),
                json!(principal.user_id.0.to_string()),
            );
        }

        let updated_row = sqlx::query(concat!(
            "UPDATE jobs
             SET status = $2,
                 execution_version = execution_version + 1,
                 lease_owner = NULL,
                 lease_expires_at = NULL,
                 checkpoint = $3,
                 cloud_result = COALESCE($4, cloud_result),
                 last_error_code = $5,
                 last_error_message = $6,
                 finished_at = now(),
                 updated_at = now()
             WHERE id = $1
             RETURNING ",
            job_cols!()
        ))
        .bind(job_id.0)
        .bind(job_state_as_str(target_status))
        .bind(checkpoint)
        .bind(reconciled_result)
        .bind(err_code)
        .bind(err_msg)
        .fetch_one(&mut *tx)
        .await
        .map_err(|e| map_db_err("resolve_unknown update", e))?;

        sqlx::query("DELETE FROM resource_mutex_locks WHERE job_id = $1")
            .bind(job_id.0)
            .execute(&mut *tx)
            .await
            .map_err(|e| map_db_err("resolve_unknown delete mutex", e))?;

        let updated = row_to_job_record(&updated_row)?;
        if let Some(bid) = updated.entity.batch_id {
            Self::recompute_batch_progress_tx(&mut tx, bid).await?;
        }

        sqlx::query(
            "INSERT INTO audit_logs (
                actor_user_id, beneficiary_user_id, auth_identity_type, entry_point,
                cloud_account_id, instance_id, resource_generation, action,
                job_id, outcome, after_state
             ) VALUES (
                $1, $2, 'session', 'ui',
                $3, $4, $5, 'job.resolve_unknown',
                $6, $7, $8
             )",
        )
        .bind(principal.user_id.0)
        .bind(updated.entity.tenant_user_id.map(|u| u.0))
        .bind(updated.entity.cloud_account_id.map(|a| a.0))
        .bind(updated.entity.instance_id.map(|i| i.0))
        .bind(updated.entity.target_resource_generation)
        .bind(updated.entity.id.0)
        .bind(audit_outcome)
        .bind(json!({ "resolution": resolution, "note": note }))
        .execute(&mut *tx)
        .await
        .map_err(|e| map_db_err("audit resolve_unknown", e))?;

        if let Some(ref idem) = idempotency {
            let body = build_response(&updated);
            Self::store_terminal_idempotency_tx(
                &mut tx,
                idem,
                200,
                &body,
                Some(updated.entity.id),
                updated.entity.batch_id,
            )
            .await?;
        }

        tx.commit()
            .await
            .map_err(|e| map_db_err("commit resolve_unknown", e))?;
        Ok(IdempotentOutcome::Executed(updated))
    }

    pub async fn resolve_batch_targets(
        &self,
        principal: &AuthPrincipal,
        action: &str,
        instance_ids: &[InstanceId],
    ) -> CoreResult<Vec<BatchTargetInstance>> {
        if instance_ids.is_empty() || instance_ids.len() > 200 {
            return Err(CoreError::new(
                ErrorCode::ValidationError,
                "batch instance_ids must contain between 1 and 200 unique targets",
            ));
        }

        let mut unique_ids = Vec::with_capacity(instance_ids.len());
        let mut seen = HashSet::new();
        for id in instance_ids {
            if seen.insert(*id) {
                unique_ids.push(id.0);
            }
        }

        let mut rls_tx = begin_rls_tx(self.app_pool(), principal).await?;
        let rows = sqlx::query(
            "SELECT
                i.id, i.cloud_account_id, i.tenant_user_id, i.resource_generation,
                i.display_alias, i.cloud_name, i.region, i.aws_account_id, i.arn,
                i.destroy_protected, i.manual_lock, i.circuit_breaker_locked, i.lifecycle_state,
                EXISTS (
                    SELECT 1 FROM jobs j
                    WHERE j.instance_id = i.id
                      AND j.status IN ('unknown_outcome', 'waiting_verification')
                ) AS has_unknown_job,
                EXISTS (
                    SELECT 1 FROM maintenance_locks ml
                    WHERE ml.instance_id = i.id
                      AND ml.released_at IS NULL
                      AND (ml.expires_at IS NULL OR ml.expires_at > now())
                ) AS has_active_maintenance_lock
             FROM instances i
             WHERE i.id = ANY($1)
               AND i.deleted_at IS NULL",
        )
        .bind(&unique_ids)
        .fetch_all(&mut *rls_tx)
        .await
        .map_err(|e| map_db_err("resolve_batch_targets select", e))?;

        let mut found_map = HashMap::new();
        for r in rows {
            let id = InstanceId(r.try_get("id").map_err(|e| map_db_err("target id", e))?);
            let target = BatchTargetInstance {
                id,
                cloud_account_id: AccountId(
                    r.try_get("cloud_account_id")
                        .map_err(|e| map_db_err("target acc", e))?,
                ),
                tenant_user_id: r
                    .try_get::<Option<Uuid>, _>("tenant_user_id")
                    .map_err(|e| map_db_err("target tenant", e))?
                    .map(UserId),
                resource_generation: r
                    .try_get("resource_generation")
                    .map_err(|e| map_db_err("target gen", e))?,
                display_alias: r
                    .try_get("display_alias")
                    .map_err(|e| map_db_err("target alias", e))?,
                cloud_name: r
                    .try_get("cloud_name")
                    .map_err(|e| map_db_err("target cname", e))?,
                region: r
                    .try_get("region")
                    .map_err(|e| map_db_err("target region", e))?,
                aws_account_id: r
                    .try_get("aws_account_id")
                    .map_err(|e| map_db_err("target aws_acc", e))?,
                arn: r.try_get("arn").map_err(|e| map_db_err("target arn", e))?,
                destroy_protected: r
                    .try_get("destroy_protected")
                    .map_err(|e| map_db_err("target destroy_protected", e))?,
                manual_lock: r
                    .try_get("manual_lock")
                    .map_err(|e| map_db_err("target manual_lock", e))?,
                circuit_breaker_locked: r
                    .try_get("circuit_breaker_locked")
                    .map_err(|e| map_db_err("target breaker", e))?,
                lifecycle_state: r
                    .try_get("lifecycle_state")
                    .map_err(|e| map_db_err("target lifecycle", e))?,
                has_unknown_job: r
                    .try_get("has_unknown_job")
                    .map_err(|e| map_db_err("target unknown_job", e))?,
                has_active_maintenance_lock: r
                    .try_get("has_active_maintenance_lock")
                    .map_err(|e| map_db_err("target maint_lock", e))?,
            };
            found_map.insert(id, target);
        }

        if !principal.role.is_super_admin() {
            let acc_ids: Vec<Uuid> = found_map
                .values()
                .map(|t| t.cloud_account_id.0)
                .collect::<HashSet<_>>()
                .into_iter()
                .collect();

            if !acc_ids.is_empty() {
                let grants = sqlx::query(
                    "SELECT cloud_account_id, status, allowed_actions, expires_at
                     FROM user_account_grants
                     WHERE tenant_user_id = $1
                       AND cloud_account_id = ANY($2)",
                )
                .bind(principal.user_id.0)
                .bind(&acc_ids)
                .fetch_all(&mut *rls_tx)
                .await
                .map_err(|e| map_db_err("resolve_batch_targets grants", e))?;

                let mut grant_map = HashMap::new();
                for g in grants {
                    let cid: Uuid = g
                        .try_get("cloud_account_id")
                        .map_err(|e| map_db_err("g cid", e))?;
                    let st: String = g.try_get("status").map_err(|e| map_db_err("g st", e))?;
                    let exp: Option<DateTime<Utc>> = g
                        .try_get("expires_at")
                        .map_err(|e| map_db_err("g exp", e))?;
                    let acts: Vec<String> = g
                        .try_get("allowed_actions")
                        .map_err(|e| map_db_err("g acts", e))?;
                    grant_map.insert(cid, (st, exp, acts));
                }

                let required_action = normalize_grant_action(action);
                let now = Utc::now();

                for target in found_map.values() {
                    let Some((st, exp, acts)) = grant_map.get(&target.cloud_account_id.0) else {
                        rls_tx.rollback().await.ok();
                        return Err(CoreError::new(
                            ErrorCode::Forbidden,
                            "missing cloud account grant for target instance",
                        ));
                    };
                    if st != "active" {
                        rls_tx.rollback().await.ok();
                        return Err(CoreError::new(
                            ErrorCode::Forbidden,
                            "cloud account grant is frozen or revoked",
                        ));
                    }
                    if exp.is_some_and(|e| e <= now) {
                        rls_tx.rollback().await.ok();
                        return Err(CoreError::new(
                            ErrorCode::Forbidden,
                            "cloud account grant has expired",
                        ));
                    }
                    if !acts.iter().any(|a| a == "*" || a == required_action) {
                        rls_tx.rollback().await.ok();
                        return Err(CoreError::new(
                            ErrorCode::Forbidden,
                            format!("grant does not permit action '{required_action}'"),
                        ));
                    }
                }
            }
        }
        rls_tx.commit().await.ok();

        if found_map.len() < unique_ids.len() {
            let missing_ids: Vec<Uuid> = unique_ids
                .iter()
                .copied()
                .filter(|id| !found_map.contains_key(&InstanceId(*id)))
                .collect();

            let mut sys_tx = begin_worker_tx(&self.pool).await?;
            let existing_count: i64 = sqlx::query_scalar(
                "SELECT COUNT(*) FROM instances WHERE id = ANY($1) AND deleted_at IS NULL",
            )
            .bind(&missing_ids)
            .fetch_one(&mut *sys_tx)
            .await
            .map_err(|e| map_db_err("check missing batch target ownership", e))?;
            sys_tx.commit().await.ok();

            if existing_count > 0 {
                return Err(CoreError::new(
                    ErrorCode::Forbidden,
                    "batch rejected: one or more target instances are unauthorized",
                ));
            }
            return Err(CoreError::new(
                ErrorCode::NotFound,
                "batch rejected: one or more target instances were not found",
            ));
        }

        let mut ordered = Vec::with_capacity(unique_ids.len());
        for raw_id in unique_ids {
            if let Some(t) = found_map.remove(&InstanceId(raw_id)) {
                ordered.push(t);
            }
        }
        Ok(ordered)
    }

    pub async fn create_batch(
        &self,
        principal: &AuthPrincipal,
        action: &str,
        instance_ids: &[InstanceId],
        params: &Value,
        sequential: bool,
        request_id: Option<String>,
    ) -> CoreResult<JobBatchDetail> {
        let targets = self
            .resolve_batch_targets(principal, action, instance_ids)
            .await?;
        match self
            .create_batch_from_targets_idempotent(
                principal,
                action,
                &targets,
                params,
                sequential,
                request_id,
                None,
                None,
                |_| json!({}),
            )
            .await?
        {
            IdempotentOutcome::Executed(detail) => Ok(detail),
            IdempotentOutcome::Replayed { .. } => unreachable!("no idempotency key provided"),
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn create_batch_from_targets_idempotent<F>(
        &self,
        principal: &AuthPrincipal,
        action: &str,
        targets: &[BatchTargetInstance],
        params: &Value,
        sequential: bool,
        request_id: Option<String>,
        confirmation: Option<ConfirmationVerification<'_>>,
        idempotency: Option<PgIdempotencyInput<'_>>,
        build_response: F,
    ) -> CoreResult<IdempotentOutcome<JobBatchDetail>>
    where
        F: FnOnce(&JobBatchDetail) -> Value,
    {
        if !principal.role.can_mutate() {
            return Err(CoreError::new(
                ErrorCode::Forbidden,
                "Read-only users cannot submit batches",
            ));
        }

        if let Some(ref idem) = idempotency {
            if let PgIdempotencyAcquire::Replay {
                http_status,
                response_body,
            } = self.check_idempotency_readonly(idem).await?
            {
                return Ok(IdempotentOutcome::Replayed {
                    http_status,
                    response_body,
                });
            }
        }

        if self.is_mutations_paused().await? {
            return Err(CoreError::new(
                ErrorCode::MaintenanceMode,
                "System is in reconcile_only mode; mutating batch submissions are paused",
            ));
        }

        if targets.is_empty() || targets.len() > 200 {
            return Err(CoreError::new(
                ErrorCode::ValidationError,
                "batch must contain between 1 and 200 targets",
            ));
        }

        // Enforce instance locks & lifecycle eligibility atomically across the whole batch BEFORE
        // consuming confirmation tokens or mutating database state.
        for target in targets {
            let (eligible, reason_opt) = evaluate_target_eligibility(action, target);
            if !eligible {
                let (err_code, reason) = reason_opt.unwrap_or_else(|| {
                    (
                        ErrorCode::ResourceConflict,
                        "target instance is ineligible".to_string(),
                    )
                });
                return Err(CoreError::new(
                    err_code,
                    format!("batch rejected for instance {}: {reason}", target.id.0),
                ));
            }
        }

        if let Some(ref conf) = confirmation {
            self.consume_confirmation_token_rls(principal, conf).await?;
        }

        let total_items = i32::try_from(targets.len()).map_err(|_| {
            CoreError::new(ErrorCode::ValidationError, "batch size exceeds i32 limit")
        })?;

        let mut tx = begin_worker_tx(&self.pool).await?;
        if let Some(ref idem) = idempotency {
            if let PgIdempotencyAcquire::Replay {
                http_status,
                response_body,
            } = Self::check_idempotency_tx(&mut tx, idem).await?
            {
                tx.commit().await.ok();
                return Ok(IdempotentOutcome::Replayed {
                    http_status,
                    response_body,
                });
            }
        }

        let batch_row = sqlx::query(
            "INSERT INTO job_batches (
                tenant_user_id, actor_user_id, action_type, total_items, status
             ) VALUES ($1, $2, $3, $4, 'queued')
             RETURNING id, external_id, tenant_user_id, actor_user_id, action_type,
                       total_items, succeeded_items, failed_items, cancelled_items,
                       status, created_at, updated_at",
        )
        .bind(principal.user_id.0)
        .bind(principal.user_id.0)
        .bind(action)
        .bind(total_items)
        .fetch_one(&mut *tx)
        .await
        .map_err(|e| map_db_err("create_batch insert", e))?;

        let batch = row_to_batch_record(&batch_row)?;
        let mut items = Vec::with_capacity(targets.len());
        let base_time = Utc::now();

        for (idx, target) in targets.iter().enumerate() {
            let mut input_ref = params.clone();
            if !input_ref.is_object() {
                input_ref = json!({});
            }
            if let Some(obj) = input_ref.as_object_mut() {
                obj.insert("cloud_name".to_string(), json!(target.cloud_name));
                obj.insert("region".to_string(), json!(target.region));
                obj.insert("aws_account_id".to_string(), json!(target.aws_account_id));
                if let Some(ref arn) = target.arn {
                    obj.insert("arn".to_string(), json!(arn));
                }
                obj.insert("sequential".to_string(), json!(sequential));
                obj.insert("batch_index".to_string(), json!(idx));
            }

            let scheduled_at = if sequential && idx > 0 {
                Some(base_time + chrono::Duration::milliseconds((idx as i64) * 50))
            } else {
                None
            };

            let req = EnqueueJobRequest {
                batch_id: Some(batch.id),
                tenant_user_id: Some(target.tenant_user_id.unwrap_or(principal.user_id)),
                actor_user_id: Some(principal.user_id),
                cloud_account_id: Some(target.cloud_account_id),
                instance_id: Some(target.id),
                target_resource_generation: Some(target.resource_generation),
                policy_version: None,
                action_type: action.to_string(),
                trigger_source: TriggerSource::Api,
                dedupe_key: None,
                priority_lane: JobPriorityLane::Interactive,
                priority: 100 - (idx as i32).min(99),
                max_attempts: 4,
                deadline_at: None,
                input_ref,
                request_id: request_id.clone(),
            };

            let job_rec = Self::insert_job_tx(&mut tx, &req, scheduled_at).await?;
            items.push(JobBatchItemRecord {
                instance_id: job_rec.entity.instance_id,
                job_id: job_rec.entity.id,
                status: job_rec.entity.status,
                error_message: job_rec.entity.last_error_message,
            });
        }

        let detail = JobBatchDetail {
            summary: batch,
            items,
        };

        if let Some(ref idem) = idempotency {
            let body = build_response(&detail);
            Self::store_terminal_idempotency_tx(
                &mut tx,
                idem,
                202,
                &body,
                None,
                Some(detail.summary.id),
            )
            .await?;
        }

        tx.commit()
            .await
            .map_err(|e| map_db_err("commit create_batch", e))?;

        Ok(IdempotentOutcome::Executed(detail))
    }

    pub async fn list_batches_for_principal(
        &self,
        principal: &AuthPrincipal,
        filter: &BatchListFilter,
    ) -> CoreResult<(Vec<JobBatchRecord>, PaginationMeta)> {
        let mut tx = begin_rls_tx(self.app_pool(), principal).await?;

        let limit = filter.limit.clamp(1, 200);
        let fetch_limit = i64::from(limit) + 1;
        let offset = i64::try_from(filter.offset).unwrap_or(0);

        let sort_by = match filter.sort_by.as_deref() {
            Some("action") => "action",
            _ => "created_at",
        };
        let query_str: &'static str = match (sort_by, filter.sort_dir) {
            ("action", SortDir::Asc) => {
                "SELECT id, external_id, tenant_user_id, actor_user_id, action_type,
                        total_items, succeeded_items, failed_items, cancelled_items,
                        status, created_at, updated_at
                 FROM job_batches
                 ORDER BY action_type ASC, id ASC
                 LIMIT $1 OFFSET $2"
            }
            ("action", SortDir::Desc) => {
                "SELECT id, external_id, tenant_user_id, actor_user_id, action_type,
                        total_items, succeeded_items, failed_items, cancelled_items,
                        status, created_at, updated_at
                 FROM job_batches
                 ORDER BY action_type DESC, id DESC
                 LIMIT $1 OFFSET $2"
            }
            (_, SortDir::Asc) => {
                "SELECT id, external_id, tenant_user_id, actor_user_id, action_type,
                        total_items, succeeded_items, failed_items, cancelled_items,
                        status, created_at, updated_at
                 FROM job_batches
                 ORDER BY created_at ASC, id ASC
                 LIMIT $1 OFFSET $2"
            }
            (_, SortDir::Desc) => {
                "SELECT id, external_id, tenant_user_id, actor_user_id, action_type,
                        total_items, succeeded_items, failed_items, cancelled_items,
                        status, created_at, updated_at
                 FROM job_batches
                 ORDER BY created_at DESC, id DESC
                 LIMIT $1 OFFSET $2"
            }
        };

        let rows = sqlx::query(query_str)
            .bind(fetch_limit)
            .bind(offset)
            .fetch_all(&mut *tx)
            .await
            .map_err(|e| map_db_err("list_batches_for_principal", e))?;

        let mut items = Vec::with_capacity(rows.len().min(limit as usize));
        let has_more = rows.len() > limit as usize;
        for row in rows.into_iter().take(limit as usize) {
            items.push(row_to_batch_record(&row)?);
        }

        tx.commit()
            .await
            .map_err(|e| map_db_err("commit list_batches", e))?;

        let next_cursor = if has_more {
            Some(format!("offset:{}", filter.offset + u64::from(limit)))
        } else {
            None
        };

        Ok((
            items,
            PaginationMeta {
                limit,
                has_more,
                next_cursor,
                total_count: None,
                sort_by: sort_by.to_string(),
                sort_dir: filter.sort_dir,
            },
        ))
    }

    pub async fn get_batch_detail_for_principal(
        &self,
        principal: &AuthPrincipal,
        batch_id: BatchId,
    ) -> CoreResult<Option<JobBatchDetail>> {
        let mut tx = begin_rls_tx(self.app_pool(), principal).await?;

        let batch_row = sqlx::query(
            "SELECT id, external_id, tenant_user_id, actor_user_id, action_type,
                    total_items, succeeded_items, failed_items, cancelled_items,
                    status, created_at, updated_at
             FROM job_batches
             WHERE id = $1",
        )
        .bind(batch_id.0)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| map_db_err("get_batch_detail batch", e))?;

        let Some(batch_row) = batch_row else {
            tx.commit().await.ok();
            return Ok(None);
        };
        let summary = row_to_batch_record(&batch_row)?;

        let item_rows = sqlx::query(
            "SELECT id, instance_id, status, last_error_message
             FROM jobs
             WHERE batch_id = $1
             ORDER BY created_at ASC, id ASC",
        )
        .bind(batch_id.0)
        .fetch_all(&mut *tx)
        .await
        .map_err(|e| map_db_err("get_batch_detail items", e))?;

        let mut items = Vec::with_capacity(item_rows.len());
        for r in item_rows {
            let status_raw: String = r
                .try_get("status")
                .map_err(|e| map_db_err("item status", e))?;
            items.push(JobBatchItemRecord {
                instance_id: r
                    .try_get::<Option<Uuid>, _>("instance_id")
                    .map_err(|e| map_db_err("item instance_id", e))?
                    .map(InstanceId),
                job_id: JobId(r.try_get("id").map_err(|e| map_db_err("item job_id", e))?),
                status: job_state_from_str(&status_raw)?,
                error_message: r
                    .try_get("last_error_message")
                    .map_err(|e| map_db_err("item err_msg", e))?,
            });
        }

        tx.commit()
            .await
            .map_err(|e| map_db_err("commit get_batch_detail", e))?;
        Ok(Some(JobBatchDetail { summary, items }))
    }

    async fn get_batch_detail_in_tx(
        tx: &mut Transaction<'_, Postgres>,
        batch_id: BatchId,
    ) -> CoreResult<Option<JobBatchDetail>> {
        let batch_row = sqlx::query(
            "SELECT id, external_id, tenant_user_id, actor_user_id, action_type,
                    total_items, succeeded_items, failed_items, cancelled_items,
                    status, created_at, updated_at
             FROM job_batches
             WHERE id = $1",
        )
        .bind(batch_id.0)
        .fetch_optional(&mut **tx)
        .await
        .map_err(|e| map_db_err("get_batch_detail_in_tx batch", e))?;

        let Some(batch_row) = batch_row else {
            return Ok(None);
        };
        let summary = row_to_batch_record(&batch_row)?;

        let item_rows = sqlx::query(
            "SELECT id, instance_id, status, last_error_message
             FROM jobs
             WHERE batch_id = $1
             ORDER BY created_at ASC, id ASC",
        )
        .bind(batch_id.0)
        .fetch_all(&mut **tx)
        .await
        .map_err(|e| map_db_err("get_batch_detail_in_tx items", e))?;

        let mut items = Vec::with_capacity(item_rows.len());
        for r in item_rows {
            let status_raw: String = r
                .try_get("status")
                .map_err(|e| map_db_err("item status", e))?;
            items.push(JobBatchItemRecord {
                instance_id: r
                    .try_get::<Option<Uuid>, _>("instance_id")
                    .map_err(|e| map_db_err("item instance_id", e))?
                    .map(InstanceId),
                job_id: JobId(r.try_get("id").map_err(|e| map_db_err("item job_id", e))?),
                status: job_state_from_str(&status_raw)?,
                error_message: r
                    .try_get("last_error_message")
                    .map_err(|e| map_db_err("item err_msg", e))?,
            });
        }

        Ok(Some(JobBatchDetail { summary, items }))
    }

    pub async fn cancel_batch_pending_for_principal(
        &self,
        principal: &AuthPrincipal,
        batch_id: BatchId,
        reason: &str,
    ) -> CoreResult<JobBatchDetail> {
        match self
            .cancel_batch_pending_for_principal_idempotent(
                principal,
                batch_id,
                reason,
                None,
                |_| json!({}),
            )
            .await?
        {
            IdempotentOutcome::Executed(detail) => Ok(detail),
            IdempotentOutcome::Replayed { .. } => unreachable!("no idempotency key provided"),
        }
    }

    pub async fn cancel_batch_pending_for_principal_idempotent<F>(
        &self,
        principal: &AuthPrincipal,
        batch_id: BatchId,
        reason: &str,
        idempotency: Option<PgIdempotencyInput<'_>>,
        build_response: F,
    ) -> CoreResult<IdempotentOutcome<JobBatchDetail>>
    where
        F: FnOnce(&JobBatchDetail) -> Value,
    {
        if !principal.role.can_mutate() {
            return Err(CoreError::new(
                ErrorCode::Forbidden,
                "Read-only users cannot cancel batch items",
            ));
        }

        if let Some(ref idem) = idempotency {
            if let PgIdempotencyAcquire::Replay {
                http_status,
                response_body,
            } = self.check_idempotency_readonly(idem).await?
            {
                return Ok(IdempotentOutcome::Replayed {
                    http_status,
                    response_body,
                });
            }
        }

        let Some(detail) = self
            .get_batch_detail_for_principal(principal, batch_id)
            .await?
        else {
            return Err(CoreError::new(ErrorCode::NotFound, "batch not found"));
        };
        if !principal.role.is_super_admin() && detail.summary.tenant_user_id != principal.user_id {
            return Err(CoreError::new(
                ErrorCode::Forbidden,
                "cannot cancel another tenant's batch",
            ));
        }

        let mut tx = begin_worker_tx(&self.pool).await?;
        if let Some(ref idem) = idempotency {
            if let PgIdempotencyAcquire::Replay {
                http_status,
                response_body,
            } = Self::check_idempotency_tx(&mut tx, idem).await?
            {
                tx.commit().await.ok();
                return Ok(IdempotentOutcome::Replayed {
                    http_status,
                    response_body,
                });
            }
        }

        let pending_ids: Vec<Uuid> = sqlx::query_scalar(
            "SELECT id
             FROM jobs
             WHERE batch_id = $1
               AND status IN ('queued', 'retrying')
             FOR UPDATE",
        )
        .bind(batch_id.0)
        .fetch_all(&mut *tx)
        .await
        .map_err(|e| map_db_err("cancel_batch_pending select", e))?;

        for raw_id in pending_ids {
            let _ = Self::cancel_pre_intent_tx(&mut tx, JobId(raw_id), reason).await?;
        }
        Self::recompute_batch_progress_tx(&mut tx, batch_id).await?;

        let updated = Self::get_batch_detail_in_tx(&mut tx, batch_id)
            .await?
            .ok_or_else(|| CoreError::new(ErrorCode::NotFound, "batch not found"))?;

        if let Some(ref idem) = idempotency {
            let body = build_response(&updated);
            Self::store_terminal_idempotency_tx(&mut tx, idem, 200, &body, None, Some(batch_id))
                .await?;
        }

        tx.commit()
            .await
            .map_err(|e| map_db_err("commit cancel_batch_pending", e))?;

        Ok(IdempotentOutcome::Executed(updated))
    }

    pub async fn retry_batch_failed_for_principal(
        &self,
        principal: &AuthPrincipal,
        batch_id: BatchId,
        request_id: Option<String>,
    ) -> CoreResult<JobBatchDetail> {
        match self
            .retry_batch_failed_for_principal_idempotent(
                principal,
                batch_id,
                request_id,
                None,
                |_| json!({}),
            )
            .await?
        {
            IdempotentOutcome::Executed(detail) => Ok(detail),
            IdempotentOutcome::Replayed { .. } => unreachable!("no idempotency key provided"),
        }
    }

    pub async fn retry_batch_failed_for_principal_idempotent<F>(
        &self,
        principal: &AuthPrincipal,
        batch_id: BatchId,
        request_id: Option<String>,
        idempotency: Option<PgIdempotencyInput<'_>>,
        build_response: F,
    ) -> CoreResult<IdempotentOutcome<JobBatchDetail>>
    where
        F: FnOnce(&JobBatchDetail) -> Value,
    {
        if !principal.role.can_mutate() {
            return Err(CoreError::new(
                ErrorCode::Forbidden,
                "Read-only users cannot retry batch items",
            ));
        }

        if let Some(ref idem) = idempotency {
            if let PgIdempotencyAcquire::Replay {
                http_status,
                response_body,
            } = self.check_idempotency_readonly(idem).await?
            {
                return Ok(IdempotentOutcome::Replayed {
                    http_status,
                    response_body,
                });
            }
        }

        if self.is_mutations_paused().await? {
            return Err(CoreError::new(
                ErrorCode::MaintenanceMode,
                "System is in reconcile_only mode; mutating batch retries are paused",
            ));
        }

        let Some(detail) = self
            .get_batch_detail_for_principal(principal, batch_id)
            .await?
        else {
            return Err(CoreError::new(ErrorCode::NotFound, "batch not found"));
        };
        if !principal.role.is_super_admin() && detail.summary.tenant_user_id != principal.user_id {
            return Err(CoreError::new(
                ErrorCode::Forbidden,
                "cannot retry another tenant's batch",
            ));
        }

        let mut tx = begin_worker_tx(&self.pool).await?;
        if let Some(ref idem) = idempotency {
            if let PgIdempotencyAcquire::Replay {
                http_status,
                response_body,
            } = Self::check_idempotency_tx(&mut tx, idem).await?
            {
                tx.commit().await.ok();
                return Ok(IdempotentOutcome::Replayed {
                    http_status,
                    response_body,
                });
            }
        }

        let failed_rows = sqlx::query(concat!(
            "SELECT ",
            job_cols!(),
            " FROM jobs
             WHERE batch_id = $1
               AND status = 'failed'
             ORDER BY created_at ASC, id ASC
             FOR UPDATE"
        ))
        .bind(batch_id.0)
        .fetch_all(&mut *tx)
        .await
        .map_err(|e| map_db_err("retry_batch_failed select", e))?;

        if failed_rows.is_empty() {
            tx.rollback().await.ok();
            return Err(CoreError::new(
                ErrorCode::ResourceConflict,
                "batch has no failed items to retry",
            ));
        }

        let mut failed_records = Vec::with_capacity(failed_rows.len());
        for row in failed_rows {
            let rec = row_to_job_record(&row)?;
            // Re-verify active grant, instance existence, and target_resource_generation for every failed item.
            self.verify_retry_target_rls(principal, &rec.entity).await?;
            failed_records.push(rec);
        }

        for rec in &failed_records {
            sqlx::query(
                "UPDATE jobs
                 SET status = 'queued',
                     execution_version = execution_version + 1,
                     attempt_count = 0,
                     action_intent_written = false,
                     action_intent_id = NULL,
                     cloud_operation_id = NULL,
                     aws_request_id = NULL,
                     lease_owner = NULL,
                     lease_expires_at = NULL,
                     last_error_code = NULL,
                     last_error_message = NULL,
                     finished_at = NULL,
                     next_run_at = now(),
                     request_id = COALESCE($2, request_id),
                     updated_at = now()
                 WHERE id = $1",
            )
            .bind(rec.entity.id.0)
            .bind(&request_id)
            .execute(&mut *tx)
            .await
            .map_err(|e| map_db_err("retry_batch_failed requeue", e))?;
        }

        Self::recompute_batch_progress_tx(&mut tx, batch_id).await?;
        let updated = Self::get_batch_detail_in_tx(&mut tx, batch_id)
            .await?
            .ok_or_else(|| CoreError::new(ErrorCode::NotFound, "batch not found"))?;

        if let Some(ref idem) = idempotency {
            let body = build_response(&updated);
            Self::store_terminal_idempotency_tx(&mut tx, idem, 202, &body, None, Some(batch_id))
                .await?;
        }

        tx.commit()
            .await
            .map_err(|e| map_db_err("commit retry_batch_failed", e))?;

        Ok(IdempotentOutcome::Executed(updated))
    }

    pub async fn is_mutations_paused(&self) -> CoreResult<bool> {
        let mut tx = begin_worker_tx(&self.pool).await?;
        let paused: bool = sqlx::query_scalar(
            "SELECT COALESCE((SELECT mutations_paused FROM system_reconciliation_state WHERE singleton_id = 1), false)",
        )
        .fetch_one(&mut *tx)
        .await
        .map_err(|e| map_db_err("is_mutations_paused", e))?;
        tx.commit().await.ok();
        Ok(paused)
    }

    pub async fn set_mutations_paused(
        &self,
        paused: bool,
        reason: Option<&str>,
    ) -> CoreResult<ReconciliationState> {
        let mut tx = begin_worker_tx(&self.pool).await?;
        sqlx::query(
            "INSERT INTO system_reconciliation_state (singleton_id, mutations_paused, pause_reason, last_restore_at, updated_at)
             VALUES (1, $1, $2, CASE WHEN $1 THEN now() ELSE NULL END, now())
             ON CONFLICT (singleton_id) DO UPDATE
             SET mutations_paused = EXCLUDED.mutations_paused,
                 pause_reason = EXCLUDED.pause_reason,
                 last_restore_at = CASE WHEN EXCLUDED.mutations_paused THEN COALESCE(system_reconciliation_state.last_restore_at, now()) ELSE system_reconciliation_state.last_restore_at END,
                 last_reconciled_at = CASE WHEN NOT EXCLUDED.mutations_paused THEN now() ELSE system_reconciliation_state.last_reconciled_at END,
                 updated_at = now()",
        )
        .bind(paused)
        .bind(reason)
        .execute(&mut *tx)
        .await
        .map_err(|e| map_db_err("set_mutations_paused", e))?;
        tx.commit()
            .await
            .map_err(|e| map_db_err("commit set_mutations_paused", e))?;
        self.get_reconciliation_state().await
    }

    pub async fn get_reconciliation_state(&self) -> CoreResult<ReconciliationState> {
        let mut tx = begin_worker_tx(&self.pool).await?;
        let row = sqlx::query(
            "SELECT mutations_paused, pause_reason, last_restore_at, last_reconciled_at, updated_at
             FROM system_reconciliation_state
             WHERE singleton_id = 1",
        )
        .fetch_one(&mut *tx)
        .await
        .map_err(|e| map_db_err("get_reconciliation_state", e))?;

        let frozen_grants_count: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM user_account_grants WHERE status = 'frozen'")
                .fetch_one(&mut *tx)
                .await
                .unwrap_or(0);

        let unknown_jobs_count: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM jobs WHERE status IN ('unknown_outcome', 'waiting_verification')",
        )
        .fetch_one(&mut *tx)
        .await
        .unwrap_or(0);

        let reconciling_countdowns_count: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM destruction_countdowns WHERE status IN ('unknown_outcome_reconciling', 'waiting_manual_verification')",
        )
        .fetch_one(&mut *tx)
        .await
        .unwrap_or(0);

        tx.commit().await.ok();

        Ok(ReconciliationState {
            mutations_paused: row
                .try_get("mutations_paused")
                .map_err(|e| map_db_err("recon paused", e))?,
            pause_reason: row
                .try_get("pause_reason")
                .map_err(|e| map_db_err("recon reason", e))?,
            last_restore_at: row
                .try_get("last_restore_at")
                .map_err(|e| map_db_err("recon last_restore_at", e))?,
            last_reconciled_at: row
                .try_get("last_reconciled_at")
                .map_err(|e| map_db_err("recon last_reconciled_at", e))?,
            reconciliation_running: false,
            frozen_grants_count,
            unknown_jobs_count,
            reconciling_countdowns_count,
            updated_at: row
                .try_get("updated_at")
                .map_err(|e| map_db_err("recon updated_at", e))?,
        })
    }

    pub async fn list_jobs_needing_reconciliation(&self) -> CoreResult<Vec<JobRecord>> {
        let mut tx = begin_worker_tx(&self.pool).await?;
        let rows = sqlx::query(concat!(
            "SELECT ",
            job_cols!(),
            " FROM jobs
             WHERE status IN ('running', 'waiting_cloud', 'waiting_verification', 'unknown_outcome')
             ORDER BY priority_lane ASC, created_at ASC"
        ))
        .fetch_all(&mut *tx)
        .await
        .map_err(|e| map_db_err("list_jobs_needing_reconciliation", e))?;
        tx.commit().await.ok();
        rows.iter().map(row_to_job_record).collect()
    }

    pub async fn mark_reconciled_timestamp(&self) -> CoreResult<()> {
        let mut tx = begin_worker_tx(&self.pool).await?;
        sqlx::query(
            "UPDATE system_reconciliation_state
             SET last_reconciled_at = now(), updated_at = now()
             WHERE singleton_id = 1",
        )
        .execute(&mut *tx)
        .await
        .map_err(|e| map_db_err("mark_reconciled_timestamp", e))?;
        tx.commit().await.ok();
        Ok(())
    }
}
