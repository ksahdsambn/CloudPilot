//! Task D09 (`SCH-01`, `JOB-02`): Automation schedules repository.
//!
//! Enforces PostgreSQL 17 Forced RLS (`cp_app` for tenant/admin HTTP operations,
//! `cp_system` with `scheduler` scope for `SKIP LOCKED` scheduler claims),
//! optimistic `schedule_version` CAS on extend/update, run-once idempotency,
//! protection/lock context loading, and pre-redacted `audit_logs` recording.

use crate::db::{begin_rls_tx, begin_scheduler_tx};
use crate::repos::c07::C07Repo;
use async_trait::async_trait;
use chrono::{DateTime, Duration, Utc};
use cp_core::{
    AccountId, AuditEntryPoint, AuditLogEntry, AuditOutcome, AuthIdentityType, AuthPrincipal,
    CoreError, CoreResult, DestructionState, ErrorCode, InstanceId, InstanceLifecycleState,
    InstancePowerState, JobId, Role, ScheduleActionKind, ScheduleId, ScheduleKind, ScheduleRepo,
    SortDir, UserId, UserStatus,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sqlx::{PgPool, Postgres, Row, Transaction};
use std::net::IpAddr;
use uuid::Uuid;

pub const DEFAULT_IDEMPOTENCY_RETENTION_HOURS: i64 = 24;
pub const REAUTH_WINDOW_SECONDS: i64 = 300;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ScheduleSortBy {
    CreatedAt,
    Name,
}

impl ScheduleSortBy {
    pub fn parse(raw: Option<&str>) -> CoreResult<Self> {
        match raw.map(str::trim).filter(|s| !s.is_empty()) {
            None | Some("created_at") => Ok(Self::CreatedAt),
            Some("name") => Ok(Self::Name),
            Some(other) => Err(CoreError::new(
                ErrorCode::ValidationError,
                format!("unsupported sort_by field: {other}"),
            )
            .with_detail("sort_by", "must be one of: created_at, name")),
        }
    }

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::CreatedAt => "created_at",
            Self::Name => "name",
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ScheduleRecord {
    pub id: ScheduleId,
    pub external_id: Uuid,
    pub tenant_user_id: UserId,
    pub cloud_account_id: AccountId,
    pub instance_id: InstanceId,
    pub resource_generation: i64,
    pub name: String,
    pub schedule_kind: ScheduleKind,
    pub action_kind: ScheduleActionKind,
    pub cron_expr: Option<String>,
    pub iana_timezone: String,
    pub run_at_utc: Option<DateTime<Utc>>,
    pub duration_seconds: Option<i64>,
    pub accumulated_running_seconds: i64,
    pub expires_at: Option<DateTime<Utc>>,
    pub misfire_window_seconds: i32,
    pub notify_before_seconds: Option<i32>,
    pub is_paused: bool,
    pub schedule_version: i64,
    pub next_run_at: Option<DateTime<Utc>>,
    pub last_run_at: Option<DateTime<Utc>>,
    pub last_result_status: Option<String>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
    pub deleted_at: Option<DateTime<Utc>>,
}

impl ScheduleRecord {
    #[must_use]
    pub fn to_entity(&self) -> cp_core::AutomationScheduleEntity {
        cp_core::AutomationScheduleEntity {
            id: self.id,
            external_id: self.external_id,
            tenant_user_id: self.tenant_user_id,
            cloud_account_id: self.cloud_account_id,
            instance_id: self.instance_id,
            resource_generation: self.resource_generation,
            name: self.name.clone(),
            schedule_kind: self.schedule_kind,
            action_kind: self.action_kind,
            cron_expr: self.cron_expr.clone(),
            iana_timezone: self.iana_timezone.clone(),
            run_at_utc: self.run_at_utc,
            duration_seconds: self.duration_seconds,
            expires_at: self.expires_at,
            misfire_window_seconds: self.misfire_window_seconds,
            is_paused: self.is_paused,
            schedule_version: self.schedule_version,
            next_run_at: self.next_run_at,
        }
    }
}

#[derive(Clone, Debug)]
pub struct ScheduleInstanceContext {
    pub instance_id: InstanceId,
    pub cloud_account_id: AccountId,
    pub tenant_user_id: Option<UserId>,
    pub region: String,
    pub resource_generation: i64,
    pub instance_created_at: DateTime<Utc>,
    pub cloud_created_at: Option<DateTime<Utc>>,
    pub lifecycle_state: InstanceLifecycleState,
    pub power_state: InstancePowerState,
    pub deleted_at: Option<DateTime<Utc>>,
    pub monitoring_excluded: bool,
    pub destroy_protected: bool,
    pub auto_destroy_authorized: bool,
    pub circuit_breaker_locked: bool,
    pub has_active_breaker_lock: bool,
    pub manual_lock: bool,
    pub manual_lock_expires_at: Option<DateTime<Utc>>,
    pub has_active_manual_stop_lock: bool,
    pub has_active_maintenance_lock: bool,
    pub account_enabled: bool,
    pub owner_user_status: UserStatus,
    pub owner_role: Role,
    pub user_can_destroy: bool,
    pub user_can_auto_destroy: bool,
    pub grant_active: bool,
    pub grant_allowed_actions: Vec<String>,
    pub grant_version: Option<i64>,
}

impl ScheduleInstanceContext {
    #[must_use]
    pub fn grant_allows_schedule_action(&self, action: ScheduleActionKind) -> bool {
        if self.owner_role.is_super_admin() {
            return true;
        }
        if !self.grant_active {
            return false;
        }
        let required = match action {
            ScheduleActionKind::Start => "start",
            ScheduleActionKind::Stop | ScheduleActionKind::ExpireStop => "stop",
            ScheduleActionKind::Reboot => "reboot",
            ScheduleActionKind::RotateIp => "rotate_ip",
            ScheduleActionKind::Snapshot => "snapshot",
            ScheduleActionKind::Notify => return true,
            ScheduleActionKind::ExpireDestroy => "destroy",
        };
        self.grant_allowed_actions
            .iter()
            .any(|a| a == "*" || a == required)
    }
}

#[derive(Clone, Debug)]
pub struct CreateScheduleDbItem {
    pub instance_id: InstanceId,
    pub tenant_user_id: UserId,
    pub cloud_account_id: AccountId,
    pub resource_generation: i64,
    pub name: String,
    pub schedule_kind: ScheduleKind,
    pub action_kind: ScheduleActionKind,
    pub cron_expr: Option<String>,
    pub iana_timezone: String,
    pub run_at_utc: Option<DateTime<Utc>>,
    pub duration_seconds: Option<i64>,
    pub expires_at: Option<DateTime<Utc>>,
    pub misfire_window_seconds: i32,
    pub notify_before_seconds: Option<i32>,
    pub is_paused: bool,
    pub next_run_at: Option<DateTime<Utc>>,
}

#[derive(Clone, Debug)]
pub struct UpdateScheduleDbInput {
    pub schedule_id: ScheduleId,
    pub expected_version: Option<i64>,
    pub name: String,
    pub schedule_kind: ScheduleKind,
    pub action_kind: ScheduleActionKind,
    pub cron_expr: Option<String>,
    pub iana_timezone: String,
    pub run_at_utc: Option<DateTime<Utc>>,
    pub duration_seconds: Option<i64>,
    pub expires_at: Option<DateTime<Utc>>,
    pub misfire_window_seconds: i32,
    pub notify_before_seconds: Option<i32>,
    pub is_paused: bool,
    pub next_run_at: Option<DateTime<Utc>>,
}

#[derive(Clone, Debug)]
pub struct ExtendScheduleDbInput {
    pub schedule_id: ScheduleId,
    pub expected_version: i64,
    pub extend_minutes: i64,
    pub reason: Option<String>,
}

#[derive(Clone, Debug)]
pub struct ScheduleIdemInput<'a> {
    pub action_type: &'a str,
    pub key: &'a str,
    pub request_digest: &'a [u8],
}

#[derive(Clone, Debug)]
pub enum ScheduleIdemOutcome<T> {
    Executed(T),
    Replayed {
        http_status: u16,
        response_body: Value,
    },
}

#[derive(Clone, Debug)]
pub struct ScheduleConfirmationCheck<'a> {
    pub token_hash: &'a [u8],
    pub accepted_actions: &'a [&'a str],
    pub target_scope_digest: &'a [u8],
    pub params_digest: &'a [u8],
}

#[derive(Clone, Debug)]
pub enum ClaimFinalizeAction {
    DispatchJob {
        scheduled_utc: DateTime<Utc>,
        dedupe_key: String,
        job_action_type: String,
        next_run_at: Option<DateTime<Utc>>,
        last_result_status: String,
        priority_lane: i16,
        input_ref: Value,
    },
    GuardedExpireDestroy {
        scheduled_utc: DateTime<Utc>,
        dedupe_key: String,
        destruction_state: DestructionState,
        last_result_status: String,
        reason: String,
    },
    NeedsManualReview {
        scheduled_utc: DateTime<Utc>,
        dedupe_key: String,
        destruction_state: DestructionState,
        last_result_status: String,
        reason: String,
    },
    BlockedByLock {
        next_run_at: Option<DateTime<Utc>>,
        last_result_status: String,
        reason: String,
    },
    SkippedMisfire {
        scheduled_utc: DateTime<Utc>,
        next_run_at: Option<DateTime<Utc>>,
        last_result_status: String,
        reason: String,
    },
    AlreadyExecuted {
        last_result_status: String,
    },
}

#[derive(Clone, Debug)]
pub struct FinalizedClaimResult {
    pub schedule_id: ScheduleId,
    pub job_id: Option<JobId>,
    pub countdown_id: Option<Uuid>,
    pub deduplicated: bool,
    pub outcome_status: String,
}

#[derive(Clone, Debug)]
pub struct D09Repo {
    pool: PgPool,
    app_pool: Option<PgPool>,
}

impl D09Repo {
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

    /// List schedules accessible to `principal` under Forced RLS with stable keyset pagination.
    pub async fn list_schedules(
        &self,
        principal: &AuthPrincipal,
        limit: u32,
        cursor: Option<(DateTime<Utc>, String, Uuid)>,
        sort_by: ScheduleSortBy,
        sort_dir: SortDir,
    ) -> CoreResult<(Vec<ScheduleRecord>, bool, i64)> {
        let clamped_limit = limit.clamp(1, 200);
        let mut tx = begin_rls_tx(self.app_pool(), principal).await?;

        let total_count: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM automation_schedules WHERE deleted_at IS NULL",
        )
        .fetch_one(&mut *tx)
        .await
        .map_err(|e| map_db_err("count automation_schedules", e))?;

        let fetch_limit = i64::from(clamped_limit) + 1;
        macro_rules! sched_cols {
            () => {
                "id, external_id, tenant_user_id, cloud_account_id, instance_id,
                 resource_generation, name, schedule_type, action_type, cron_expr,
                 iana_timezone, run_at_utc, duration_seconds, accumulated_running_seconds,
                 expires_at, misfire_window_seconds, notify_before_seconds, is_paused,
                 schedule_version, next_run_at, last_run_at, last_result_status,
                 created_at, updated_at, deleted_at"
            };
        }

        let rows = match (sort_by, sort_dir) {
            (ScheduleSortBy::CreatedAt, SortDir::Desc) => {
                if let Some((c_ts, _, c_id)) = cursor {
                    sqlx::query(concat!(
                        "SELECT ",
                        sched_cols!(),
                        " FROM automation_schedules
                          WHERE deleted_at IS NULL AND (created_at, id) < ($1, $2)
                          ORDER BY created_at DESC, id DESC LIMIT $3"
                    ))
                    .bind(c_ts)
                    .bind(c_id)
                    .bind(fetch_limit)
                    .fetch_all(&mut *tx)
                    .await
                } else {
                    sqlx::query(concat!(
                        "SELECT ",
                        sched_cols!(),
                        " FROM automation_schedules
                          WHERE deleted_at IS NULL ORDER BY created_at DESC, id DESC LIMIT $1"
                    ))
                    .bind(fetch_limit)
                    .fetch_all(&mut *tx)
                    .await
                }
            }
            (ScheduleSortBy::CreatedAt, SortDir::Asc) => {
                if let Some((c_ts, _, c_id)) = cursor {
                    sqlx::query(concat!(
                        "SELECT ",
                        sched_cols!(),
                        " FROM automation_schedules
                          WHERE deleted_at IS NULL AND (created_at, id) > ($1, $2)
                          ORDER BY created_at ASC, id ASC LIMIT $3"
                    ))
                    .bind(c_ts)
                    .bind(c_id)
                    .bind(fetch_limit)
                    .fetch_all(&mut *tx)
                    .await
                } else {
                    sqlx::query(concat!(
                        "SELECT ",
                        sched_cols!(),
                        " FROM automation_schedules
                          WHERE deleted_at IS NULL ORDER BY created_at ASC, id ASC LIMIT $1"
                    ))
                    .bind(fetch_limit)
                    .fetch_all(&mut *tx)
                    .await
                }
            }
            (ScheduleSortBy::Name, SortDir::Asc) => {
                if let Some((_, c_name, c_id)) = cursor {
                    sqlx::query(concat!(
                        "SELECT ",
                        sched_cols!(),
                        " FROM automation_schedules
                          WHERE deleted_at IS NULL AND (name, id) > ($1, $2)
                          ORDER BY name ASC, id ASC LIMIT $3"
                    ))
                    .bind(c_name)
                    .bind(c_id)
                    .bind(fetch_limit)
                    .fetch_all(&mut *tx)
                    .await
                } else {
                    sqlx::query(concat!(
                        "SELECT ",
                        sched_cols!(),
                        " FROM automation_schedules
                          WHERE deleted_at IS NULL ORDER BY name ASC, id ASC LIMIT $1"
                    ))
                    .bind(fetch_limit)
                    .fetch_all(&mut *tx)
                    .await
                }
            }
            (ScheduleSortBy::Name, SortDir::Desc) => {
                if let Some((_, c_name, c_id)) = cursor {
                    sqlx::query(concat!(
                        "SELECT ",
                        sched_cols!(),
                        " FROM automation_schedules
                          WHERE deleted_at IS NULL AND (name, id) < ($1, $2)
                          ORDER BY name DESC, id DESC LIMIT $3"
                    ))
                    .bind(c_name)
                    .bind(c_id)
                    .bind(fetch_limit)
                    .fetch_all(&mut *tx)
                    .await
                } else {
                    sqlx::query(concat!(
                        "SELECT ",
                        sched_cols!(),
                        " FROM automation_schedules
                          WHERE deleted_at IS NULL ORDER BY name DESC, id DESC LIMIT $1"
                    ))
                    .bind(fetch_limit)
                    .fetch_all(&mut *tx)
                    .await
                }
            }
        }
        .map_err(|e| map_db_err("list automation_schedules", e))?;

        tx.commit()
            .await
            .map_err(|e| map_db_err("commit list automation_schedules", e))?;

        let has_more = rows.len() > clamped_limit as usize;
        let items = rows
            .into_iter()
            .take(clamped_limit as usize)
            .map(|r| parse_schedule_row(&r))
            .collect::<CoreResult<Vec<_>>>()?;

        Ok((items, has_more, total_count))
    }

    /// Fetch a single schedule by ID under Forced RLS (`None` when nonexistent or owned by another tenant).
    pub async fn get_schedule(
        &self,
        principal: &AuthPrincipal,
        id: ScheduleId,
    ) -> CoreResult<Option<ScheduleRecord>> {
        let mut tx = begin_rls_tx(self.app_pool(), principal).await?;
        let row = sqlx::query(
            "SELECT id, external_id, tenant_user_id, cloud_account_id, instance_id,
                    resource_generation, name, schedule_type, action_type, cron_expr,
                    iana_timezone, run_at_utc, duration_seconds, accumulated_running_seconds,
                    expires_at, misfire_window_seconds, notify_before_seconds, is_paused,
                    schedule_version, next_run_at, last_run_at, last_result_status,
                    created_at, updated_at, deleted_at
             FROM automation_schedules
             WHERE id = $1 AND deleted_at IS NULL",
        )
        .bind(id.0)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| map_db_err("get automation_schedule", e))?;

        tx.commit()
            .await
            .map_err(|e| map_db_err("commit get automation_schedule", e))?;

        row.map(|r| parse_schedule_row(&r)).transpose()
    }

    /// Load instance + lock + grant + quota contexts for one or more instances under RLS.
    pub async fn load_instance_contexts_for_principal(
        &self,
        principal: &AuthPrincipal,
        instance_ids: &[InstanceId],
        now: DateTime<Utc>,
    ) -> CoreResult<Vec<ScheduleInstanceContext>> {
        let mut tx = begin_rls_tx(self.app_pool(), principal).await?;
        let mut out = Vec::with_capacity(instance_ids.len());
        for &inst_id in instance_ids {
            if let Some(ctx) = load_instance_context_in_tx(&mut tx, inst_id, now).await? {
                out.push(ctx);
            }
        }
        tx.commit()
            .await
            .map_err(|e| map_db_err("commit load_instance_contexts", e))?;
        Ok(out)
    }

    /// Atomically create one or more schedules inside a single Forced-RLS transaction with
    /// optional confirmation verification (`expire_destroy`), idempotency, and audit logging.
    #[allow(clippy::too_many_arguments)]
    pub async fn create_schedules_atomic(
        &self,
        principal: &AuthPrincipal,
        items: &[CreateScheduleDbItem],
        confirmation: Option<&ScheduleConfirmationCheck<'_>>,
        idempotency: Option<&ScheduleIdemInput<'_>>,
        response_mapper: impl FnOnce(&[ScheduleRecord]) -> CoreResult<(u16, Value)>,
        request_id: Option<&str>,
        source_ip: Option<IpAddr>,
        now: DateTime<Utc>,
    ) -> CoreResult<ScheduleIdemOutcome<Vec<ScheduleRecord>>> {
        if !principal.role.can_mutate() {
            return Err(CoreError::new(
                ErrorCode::Forbidden,
                "readonly users cannot create schedules",
            ));
        }
        if items.is_empty() {
            return Err(CoreError::new(
                ErrorCode::ValidationError,
                "at least one target instance is required",
            ));
        }

        let mut tx = begin_rls_tx(self.app_pool(), principal).await?;

        if let Some(idem) = idempotency {
            if let Some((http_status, response_body)) =
                check_idempotency_in_tx(&mut tx, principal.user_id, idem, now).await?
            {
                tx.rollback().await.ok();
                return Ok(ScheduleIdemOutcome::Replayed {
                    http_status,
                    response_body,
                });
            }
        }

        if let Some(conf) = confirmation {
            verify_reauth_and_consume_confirmation_in_tx(&mut tx, principal, conf, now).await?;
        }

        let mut created = Vec::with_capacity(items.len());
        for item in items {
            let row = sqlx::query(
                "INSERT INTO automation_schedules (
                    tenant_user_id, cloud_account_id, instance_id, resource_generation,
                    name, schedule_type, action_type, cron_expr, iana_timezone,
                    run_at_utc, duration_seconds, expires_at, misfire_window_seconds,
                    notify_before_seconds, is_paused, next_run_at, created_at, updated_at
                 ) VALUES (
                    $1, $2, $3, $4,
                    $5, $6, $7, $8, $9,
                    $10, $11, $12, $13,
                    $14, $15, $16, $17, $17
                 )
                 RETURNING id, external_id, tenant_user_id, cloud_account_id, instance_id,
                           resource_generation, name, schedule_type, action_type, cron_expr,
                           iana_timezone, run_at_utc, duration_seconds, accumulated_running_seconds,
                           expires_at, misfire_window_seconds, notify_before_seconds, is_paused,
                           schedule_version, next_run_at, last_run_at, last_result_status,
                           created_at, updated_at, deleted_at",
            )
            .bind(item.tenant_user_id.0)
            .bind(item.cloud_account_id.0)
            .bind(item.instance_id.0)
            .bind(item.resource_generation)
            .bind(&item.name)
            .bind(schedule_kind_to_db(item.schedule_kind))
            .bind(schedule_action_to_db(item.action_kind))
            .bind(item.cron_expr.as_deref())
            .bind(&item.iana_timezone)
            .bind(item.run_at_utc)
            .bind(item.duration_seconds)
            .bind(item.expires_at)
            .bind(item.misfire_window_seconds)
            .bind(item.notify_before_seconds)
            .bind(item.is_paused)
            .bind(item.next_run_at)
            .bind(now)
            .fetch_one(&mut *tx)
            .await
            .map_err(|e| map_db_err("insert automation_schedule", e))?;

            let rec = parse_schedule_row(&row)?;
            append_schedule_audit_in_tx(
                &mut tx,
                principal,
                &rec,
                "schedule.created",
                None,
                Some(json!({
                    "schedule_id": rec.id.0,
                    "schedule_version": rec.schedule_version,
                    "kind": schedule_kind_to_db(rec.schedule_kind),
                    "action": schedule_action_to_db(rec.action_kind),
                    "timezone": rec.iana_timezone,
                    "next_run_at": rec.next_run_at,
                })),
                AuditOutcome::Succeeded,
                None,
                request_id,
                source_ip,
                now,
            )
            .await?;
            created.push(rec);
        }

        if let Some(idem) = idempotency {
            let (http_status, body) = response_mapper(&created)?;
            store_terminal_idempotency_in_tx(
                &mut tx,
                principal.user_id,
                idem,
                http_status,
                &body,
                now,
            )
            .await?;
        }

        tx.commit()
            .await
            .map_err(|e| map_db_err("commit create_schedules_atomic", e))?;

        Ok(ScheduleIdemOutcome::Executed(created))
    }

    /// Update schedule with version bump (and optional optimistic CAS check), invalidating stale
    /// queued trigger jobs and pre-commit `pure_expiry` destruction countdowns.
    #[allow(clippy::too_many_arguments)]
    pub async fn update_schedule_atomic(
        &self,
        principal: &AuthPrincipal,
        input: &UpdateScheduleDbInput,
        confirmation: Option<&ScheduleConfirmationCheck<'_>>,
        idempotency: Option<&ScheduleIdemInput<'_>>,
        response_mapper: impl FnOnce(&ScheduleRecord) -> CoreResult<(u16, Value)>,
        request_id: Option<&str>,
        source_ip: Option<IpAddr>,
        now: DateTime<Utc>,
    ) -> CoreResult<ScheduleIdemOutcome<ScheduleRecord>> {
        if !principal.role.can_mutate() {
            return Err(CoreError::new(
                ErrorCode::Forbidden,
                "readonly users cannot update schedules",
            ));
        }

        let mut tx = begin_rls_tx(self.app_pool(), principal).await?;

        if let Some(idem) = idempotency {
            if let Some((http_status, response_body)) =
                check_idempotency_in_tx(&mut tx, principal.user_id, idem, now).await?
            {
                tx.rollback().await.ok();
                return Ok(ScheduleIdemOutcome::Replayed {
                    http_status,
                    response_body,
                });
            }
        }

        let Some(existing) = lock_schedule_for_update(&mut tx, input.schedule_id).await? else {
            tx.rollback().await.ok();
            return Err(CoreError::new(
                ErrorCode::NotFound,
                format!("schedule {} not found", input.schedule_id),
            ));
        };

        if let Some(expected_ver) = input.expected_version {
            if existing.schedule_version != expected_ver {
                tx.rollback().await.ok();
                return Err(CoreError::new(
                    ErrorCode::ResourceConflict,
                    format!(
                        "schedule version conflict: expected {}, current {}",
                        expected_ver, existing.schedule_version
                    ),
                ));
            }
        }

        if let Some(conf) = confirmation {
            verify_reauth_and_consume_confirmation_in_tx(&mut tx, principal, conf, now).await?;
        }

        let updated_row = sqlx::query(
            "UPDATE automation_schedules
             SET name = $2,
                 schedule_type = $3,
                 action_type = $4,
                 cron_expr = $5,
                 iana_timezone = $6,
                 run_at_utc = $7,
                 duration_seconds = $8,
                 expires_at = $9,
                 misfire_window_seconds = $10,
                 notify_before_seconds = $11,
                 is_paused = $12,
                 next_run_at = $13,
                 schedule_version = schedule_version + 1,
                 updated_at = $14
             WHERE id = $1 AND deleted_at IS NULL AND schedule_version = $15
             RETURNING id, external_id, tenant_user_id, cloud_account_id, instance_id,
                       resource_generation, name, schedule_type, action_type, cron_expr,
                       iana_timezone, run_at_utc, duration_seconds, accumulated_running_seconds,
                       expires_at, misfire_window_seconds, notify_before_seconds, is_paused,
                       schedule_version, next_run_at, last_run_at, last_result_status,
                       created_at, updated_at, deleted_at",
        )
        .bind(existing.id.0)
        .bind(&input.name)
        .bind(schedule_kind_to_db(input.schedule_kind))
        .bind(schedule_action_to_db(input.action_kind))
        .bind(input.cron_expr.as_deref())
        .bind(&input.iana_timezone)
        .bind(input.run_at_utc)
        .bind(input.duration_seconds)
        .bind(input.expires_at)
        .bind(input.misfire_window_seconds)
        .bind(input.notify_before_seconds)
        .bind(input.is_paused)
        .bind(input.next_run_at)
        .bind(now)
        .bind(existing.schedule_version)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| map_db_err("update automation_schedule", e))?;

        let Some(updated_row) = updated_row else {
            tx.rollback().await.ok();
            return Err(CoreError::new(
                ErrorCode::ResourceConflict,
                "schedule was concurrently modified",
            ));
        };
        let updated = parse_schedule_row(&updated_row)?;

        invalidate_pending_schedule_triggers_in_tx(
            &mut tx,
            updated.id,
            principal.user_id,
            "invalidated by schedule update",
            now,
        )
        .await?;

        append_schedule_audit_in_tx(
            &mut tx,
            principal,
            &updated,
            "schedule.updated",
            Some(json!({
                "schedule_version": existing.schedule_version,
                "action": schedule_action_to_db(existing.action_kind),
                "next_run_at": existing.next_run_at,
            })),
            Some(json!({
                "schedule_version": updated.schedule_version,
                "action": schedule_action_to_db(updated.action_kind),
                "next_run_at": updated.next_run_at,
            })),
            AuditOutcome::Succeeded,
            None,
            request_id,
            source_ip,
            now,
        )
        .await?;

        if let Some(idem) = idempotency {
            let (http_status, body) = response_mapper(&updated)?;
            store_terminal_idempotency_in_tx(
                &mut tx,
                principal.user_id,
                idem,
                http_status,
                &body,
                now,
            )
            .await?;
        }

        tx.commit()
            .await
            .map_err(|e| map_db_err("commit update_schedule_atomic", e))?;

        Ok(ScheduleIdemOutcome::Executed(updated))
    }

    /// Extend expiration deadline using strict optimistic CAS (`expected_version`) and invalidate
    /// any prior pending `pure_expiry` destruction countdowns and stale queued trigger jobs.
    #[allow(clippy::too_many_arguments)]
    pub async fn extend_schedule_atomic(
        &self,
        principal: &AuthPrincipal,
        input: &ExtendScheduleDbInput,
        idempotency: Option<&ScheduleIdemInput<'_>>,
        response_mapper: impl FnOnce(&ScheduleRecord) -> CoreResult<(u16, Value)>,
        request_id: Option<&str>,
        source_ip: Option<IpAddr>,
        now: DateTime<Utc>,
    ) -> CoreResult<ScheduleIdemOutcome<ScheduleRecord>> {
        if !principal.role.can_mutate() {
            return Err(CoreError::new(
                ErrorCode::Forbidden,
                "readonly users cannot extend schedules",
            ));
        }
        if !(5..=10_080).contains(&input.extend_minutes) {
            return Err(CoreError::new(
                ErrorCode::ValidationError,
                "extend_minutes must be between 5 and 10080",
            )
            .with_detail("extend_minutes", "must be in 5..=10080"));
        }
        if input.expected_version < 1 {
            return Err(CoreError::new(
                ErrorCode::ValidationError,
                "expected_version must be >= 1",
            ));
        }

        let mut tx = begin_rls_tx(self.app_pool(), principal).await?;

        if let Some(idem) = idempotency {
            if let Some((http_status, response_body)) =
                check_idempotency_in_tx(&mut tx, principal.user_id, idem, now).await?
            {
                tx.rollback().await.ok();
                return Ok(ScheduleIdemOutcome::Replayed {
                    http_status,
                    response_body,
                });
            }
        }

        let Some(existing) = lock_schedule_for_update(&mut tx, input.schedule_id).await? else {
            tx.rollback().await.ok();
            return Err(CoreError::new(
                ErrorCode::NotFound,
                format!("schedule {} not found", input.schedule_id),
            ));
        };

        if existing.schedule_version != input.expected_version {
            tx.rollback().await.ok();
            return Err(CoreError::new(
                ErrorCode::ResourceConflict,
                format!(
                    "schedule version conflict: expected {}, current {}",
                    input.expected_version, existing.schedule_version
                ),
            ));
        }

        let delta = Duration::minutes(input.extend_minutes);
        let (new_expires_at, new_run_at_utc, new_duration_seconds, new_next_run_at) =
            match existing.schedule_kind {
                ScheduleKind::ExpiresAt => {
                    let base = existing
                        .expires_at
                        .or(existing.run_at_utc)
                        .map(|d| d.max(now))
                        .unwrap_or(now);
                    let extended = base + delta;
                    let next_run = if existing.is_paused {
                        None
                    } else {
                        Some(extended)
                    };
                    (
                        Some(extended),
                        Some(extended),
                        existing.duration_seconds,
                        next_run,
                    )
                }
                ScheduleKind::OneShot => {
                    let base = existing.run_at_utc.map(|d| d.max(now)).unwrap_or(now);
                    let extended = base + delta;
                    let next_run = if existing.is_paused {
                        None
                    } else {
                        Some(extended)
                    };
                    (
                        existing.expires_at.map(|d| d.max(now) + delta),
                        Some(extended),
                        existing.duration_seconds,
                        next_run,
                    )
                }
                ScheduleKind::AfterCreate | ScheduleKind::AfterRuntime => {
                    let add_secs = input.extend_minutes * 60;
                    let base_dur = existing.duration_seconds.unwrap_or(0);
                    let new_dur = base_dur.saturating_add(add_secs);
                    let new_exp = existing.expires_at.map(|d| d.max(now) + delta);
                    let new_next = if existing.is_paused {
                        None
                    } else {
                        existing.next_run_at.map(|d| d.max(now) + delta)
                    };
                    (new_exp, existing.run_at_utc, Some(new_dur), new_next)
                }
                ScheduleKind::Cron | ScheduleKind::Daily | ScheduleKind::Weekly => {
                    if let Some(cur_exp) = existing.expires_at {
                        let extended = cur_exp.max(now) + delta;
                        (
                            Some(extended),
                            existing.run_at_utc,
                            existing.duration_seconds,
                            existing.next_run_at,
                        )
                    } else {
                        tx.rollback().await.ok();
                        return Err(CoreError::new(
                            ErrorCode::ValidationError,
                            "recurring schedule without expires_at cannot be extended",
                        ));
                    }
                }
            };

        let updated_row = sqlx::query(
            "UPDATE automation_schedules
             SET expires_at = $2,
                 run_at_utc = $3,
                 duration_seconds = $4,
                 next_run_at = $5,
                 schedule_version = schedule_version + 1,
                 updated_at = $6
             WHERE id = $1 AND deleted_at IS NULL AND schedule_version = $7
             RETURNING id, external_id, tenant_user_id, cloud_account_id, instance_id,
                       resource_generation, name, schedule_type, action_type, cron_expr,
                       iana_timezone, run_at_utc, duration_seconds, accumulated_running_seconds,
                       expires_at, misfire_window_seconds, notify_before_seconds, is_paused,
                       schedule_version, next_run_at, last_run_at, last_result_status,
                       created_at, updated_at, deleted_at",
        )
        .bind(existing.id.0)
        .bind(new_expires_at)
        .bind(new_run_at_utc)
        .bind(new_duration_seconds)
        .bind(new_next_run_at)
        .bind(now)
        .bind(input.expected_version)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| map_db_err("extend automation_schedule CAS", e))?;

        let Some(updated_row) = updated_row else {
            tx.rollback().await.ok();
            return Err(CoreError::new(
                ErrorCode::ResourceConflict,
                "schedule version conflict during extend CAS",
            ));
        };
        let updated = parse_schedule_row(&updated_row)?;

        let cancel_reason = input
            .reason
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or("extended schedule expiration");
        invalidate_pending_schedule_triggers_in_tx(
            &mut tx,
            updated.id,
            principal.user_id,
            cancel_reason,
            now,
        )
        .await?;

        append_schedule_audit_in_tx(
            &mut tx,
            principal,
            &updated,
            "schedule.extended",
            Some(json!({
                "schedule_version": existing.schedule_version,
                "expires_at": existing.expires_at,
                "run_at_utc": existing.run_at_utc,
                "duration_seconds": existing.duration_seconds,
            })),
            Some(json!({
                "schedule_version": updated.schedule_version,
                "expires_at": updated.expires_at,
                "run_at_utc": updated.run_at_utc,
                "duration_seconds": updated.duration_seconds,
                "extend_minutes": input.extend_minutes,
                "reason": input.reason,
            })),
            AuditOutcome::Succeeded,
            None,
            request_id,
            source_ip,
            now,
        )
        .await?;

        if let Some(idem) = idempotency {
            let (http_status, body) = response_mapper(&updated)?;
            store_terminal_idempotency_in_tx(
                &mut tx,
                principal.user_id,
                idem,
                http_status,
                &body,
                now,
            )
            .await?;
        }

        tx.commit()
            .await
            .map_err(|e| map_db_err("commit extend_schedule_atomic", e))?;

        Ok(ScheduleIdemOutcome::Executed(updated))
    }

    /// Pause a schedule (`is_paused = true`), bumping version and cancelling queued triggers.
    #[allow(clippy::too_many_arguments)]
    pub async fn pause_schedule_atomic(
        &self,
        principal: &AuthPrincipal,
        schedule_id: ScheduleId,
        idempotency: Option<&ScheduleIdemInput<'_>>,
        response_mapper: impl FnOnce(&ScheduleRecord) -> CoreResult<(u16, Value)>,
        request_id: Option<&str>,
        source_ip: Option<IpAddr>,
        now: DateTime<Utc>,
    ) -> CoreResult<ScheduleIdemOutcome<ScheduleRecord>> {
        if !principal.role.can_mutate() {
            return Err(CoreError::new(
                ErrorCode::Forbidden,
                "readonly users cannot pause schedules",
            ));
        }

        let mut tx = begin_rls_tx(self.app_pool(), principal).await?;
        if let Some(idem) = idempotency {
            if let Some((http_status, response_body)) =
                check_idempotency_in_tx(&mut tx, principal.user_id, idem, now).await?
            {
                tx.rollback().await.ok();
                return Ok(ScheduleIdemOutcome::Replayed {
                    http_status,
                    response_body,
                });
            }
        }

        let Some(existing) = lock_schedule_for_update(&mut tx, schedule_id).await? else {
            tx.rollback().await.ok();
            return Err(CoreError::new(
                ErrorCode::NotFound,
                format!("schedule {schedule_id} not found"),
            ));
        };

        let row = sqlx::query(
            "UPDATE automation_schedules
             SET is_paused = true,
                 schedule_version = schedule_version + 1,
                 updated_at = $2
             WHERE id = $1 AND deleted_at IS NULL
             RETURNING id, external_id, tenant_user_id, cloud_account_id, instance_id,
                       resource_generation, name, schedule_type, action_type, cron_expr,
                       iana_timezone, run_at_utc, duration_seconds, accumulated_running_seconds,
                       expires_at, misfire_window_seconds, notify_before_seconds, is_paused,
                       schedule_version, next_run_at, last_run_at, last_result_status,
                       created_at, updated_at, deleted_at",
        )
        .bind(existing.id.0)
        .bind(now)
        .fetch_one(&mut *tx)
        .await
        .map_err(|e| map_db_err("pause automation_schedule", e))?;

        let updated = parse_schedule_row(&row)?;
        invalidate_pending_schedule_triggers_in_tx(
            &mut tx,
            updated.id,
            principal.user_id,
            "schedule paused",
            now,
        )
        .await?;

        append_schedule_audit_in_tx(
            &mut tx,
            principal,
            &updated,
            "schedule.paused",
            Some(json!({ "is_paused": existing.is_paused })),
            Some(json!({ "is_paused": updated.is_paused, "schedule_version": updated.schedule_version })),
            AuditOutcome::Succeeded,
            None,
            request_id,
            source_ip,
            now,
        )
        .await?;

        if let Some(idem) = idempotency {
            let (http_status, body) = response_mapper(&updated)?;
            store_terminal_idempotency_in_tx(
                &mut tx,
                principal.user_id,
                idem,
                http_status,
                &body,
                now,
            )
            .await?;
        }

        tx.commit()
            .await
            .map_err(|e| map_db_err("commit pause_schedule_atomic", e))?;

        Ok(ScheduleIdemOutcome::Executed(updated))
    }

    /// Resume a paused schedule, setting `is_paused = false` and updating `next_run_at`.
    #[allow(clippy::too_many_arguments)]
    pub async fn resume_schedule_atomic(
        &self,
        principal: &AuthPrincipal,
        schedule_id: ScheduleId,
        next_run_calculator: impl FnOnce(
            &ScheduleRecord,
            Option<&ScheduleInstanceContext>,
        ) -> CoreResult<Option<DateTime<Utc>>>,
        idempotency: Option<&ScheduleIdemInput<'_>>,
        response_mapper: impl FnOnce(&ScheduleRecord) -> CoreResult<(u16, Value)>,
        request_id: Option<&str>,
        source_ip: Option<IpAddr>,
        now: DateTime<Utc>,
    ) -> CoreResult<ScheduleIdemOutcome<ScheduleRecord>> {
        if !principal.role.can_mutate() {
            return Err(CoreError::new(
                ErrorCode::Forbidden,
                "readonly users cannot resume schedules",
            ));
        }

        let mut tx = begin_rls_tx(self.app_pool(), principal).await?;
        if let Some(idem) = idempotency {
            if let Some((http_status, response_body)) =
                check_idempotency_in_tx(&mut tx, principal.user_id, idem, now).await?
            {
                tx.rollback().await.ok();
                return Ok(ScheduleIdemOutcome::Replayed {
                    http_status,
                    response_body,
                });
            }
        }

        let Some(existing) = lock_schedule_for_update(&mut tx, schedule_id).await? else {
            tx.rollback().await.ok();
            return Err(CoreError::new(
                ErrorCode::NotFound,
                format!("schedule {schedule_id} not found"),
            ));
        };

        let inst_ctx = load_instance_context_in_tx(&mut tx, existing.instance_id, now).await?;
        let recomputed_next = next_run_calculator(&existing, inst_ctx.as_ref())?;

        let row = sqlx::query(
            "UPDATE automation_schedules
             SET is_paused = false,
                 next_run_at = $2,
                 schedule_version = schedule_version + 1,
                 updated_at = $3
             WHERE id = $1 AND deleted_at IS NULL
             RETURNING id, external_id, tenant_user_id, cloud_account_id, instance_id,
                       resource_generation, name, schedule_type, action_type, cron_expr,
                       iana_timezone, run_at_utc, duration_seconds, accumulated_running_seconds,
                       expires_at, misfire_window_seconds, notify_before_seconds, is_paused,
                       schedule_version, next_run_at, last_run_at, last_result_status,
                       created_at, updated_at, deleted_at",
        )
        .bind(existing.id.0)
        .bind(recomputed_next)
        .bind(now)
        .fetch_one(&mut *tx)
        .await
        .map_err(|e| map_db_err("resume automation_schedule", e))?;

        let updated = parse_schedule_row(&row)?;
        append_schedule_audit_in_tx(
            &mut tx,
            principal,
            &updated,
            "schedule.resumed",
            Some(json!({ "is_paused": existing.is_paused })),
            Some(json!({
                "is_paused": updated.is_paused,
                "next_run_at": updated.next_run_at,
                "schedule_version": updated.schedule_version,
            })),
            AuditOutcome::Succeeded,
            None,
            request_id,
            source_ip,
            now,
        )
        .await?;

        if let Some(idem) = idempotency {
            let (http_status, body) = response_mapper(&updated)?;
            store_terminal_idempotency_in_tx(
                &mut tx,
                principal.user_id,
                idem,
                http_status,
                &body,
                now,
            )
            .await?;
        }

        tx.commit()
            .await
            .map_err(|e| map_db_err("commit resume_schedule_atomic", e))?;

        Ok(ScheduleIdemOutcome::Executed(updated))
    }

    /// Soft-delete a schedule and cancel all pending queued runs and pre-commit expiry countdowns.
    pub async fn delete_schedule_atomic(
        &self,
        principal: &AuthPrincipal,
        schedule_id: ScheduleId,
        idempotency: Option<&ScheduleIdemInput<'_>>,
        request_id: Option<&str>,
        source_ip: Option<IpAddr>,
        now: DateTime<Utc>,
    ) -> CoreResult<ScheduleIdemOutcome<bool>> {
        if !principal.role.can_mutate() {
            return Err(CoreError::new(
                ErrorCode::Forbidden,
                "readonly users cannot delete schedules",
            ));
        }

        let mut tx = begin_rls_tx(self.app_pool(), principal).await?;
        if let Some(idem) = idempotency {
            if let Some((http_status, response_body)) =
                check_idempotency_in_tx(&mut tx, principal.user_id, idem, now).await?
            {
                tx.rollback().await.ok();
                return Ok(ScheduleIdemOutcome::Replayed {
                    http_status,
                    response_body,
                });
            }
        }

        let Some(existing) = lock_schedule_for_update(&mut tx, schedule_id).await? else {
            tx.rollback().await.ok();
            return Err(CoreError::new(
                ErrorCode::NotFound,
                format!("schedule {schedule_id} not found"),
            ));
        };

        sqlx::query(
            "UPDATE automation_schedules
             SET deleted_at = $2,
                 is_paused = true,
                 next_run_at = NULL,
                 schedule_version = schedule_version + 1,
                 updated_at = $2
             WHERE id = $1 AND deleted_at IS NULL",
        )
        .bind(existing.id.0)
        .bind(now)
        .execute(&mut *tx)
        .await
        .map_err(|e| map_db_err("soft-delete automation_schedule", e))?;

        invalidate_pending_schedule_triggers_in_tx(
            &mut tx,
            existing.id,
            principal.user_id,
            "schedule deleted",
            now,
        )
        .await?;

        append_schedule_audit_in_tx(
            &mut tx,
            principal,
            &existing,
            "schedule.deleted",
            Some(json!({ "schedule_version": existing.schedule_version })),
            Some(json!({ "deleted_at": now })),
            AuditOutcome::Succeeded,
            None,
            request_id,
            source_ip,
            now,
        )
        .await?;

        if let Some(idem) = idempotency {
            let body = json!({ "deleted": true });
            store_terminal_idempotency_in_tx(&mut tx, principal.user_id, idem, 200, &body, now)
                .await?;
        }

        tx.commit()
            .await
            .map_err(|e| map_db_err("commit delete_schedule_atomic", e))?;

        Ok(ScheduleIdemOutcome::Executed(true))
    }

    /// Enqueue a `notify` job for `POST /api/v1/schedules/{id}/run-now` when `action == Notify`.
    pub async fn enqueue_notify_run_now_atomic(
        &self,
        principal: &AuthPrincipal,
        schedule: &ScheduleRecord,
        idempotency: Option<&ScheduleIdemInput<'_>>,
        request_id: Option<&str>,
        source_ip: Option<IpAddr>,
        now: DateTime<Utc>,
    ) -> CoreResult<ScheduleIdemOutcome<JobId>> {
        if !principal.role.can_mutate() {
            return Err(CoreError::new(
                ErrorCode::Forbidden,
                "readonly users cannot execute schedules",
            ));
        }
        let mut tx = begin_rls_tx(self.app_pool(), principal).await?;
        if let Some(idem) = idempotency {
            if let Some((http_status, response_body)) =
                check_idempotency_in_tx(&mut tx, principal.user_id, idem, now).await?
            {
                tx.rollback().await.ok();
                return Ok(ScheduleIdemOutcome::Replayed {
                    http_status,
                    response_body,
                });
            }
        }

        let job_id: Uuid = sqlx::query_scalar(
            "INSERT INTO jobs (
                tenant_user_id, actor_user_id, cloud_account_id, instance_id,
                target_resource_generation, policy_version, action_type, trigger_source,
                status, priority_lane, priority, next_run_at, max_attempts,
                input_ref, request_id
             ) VALUES (
                $1, $2, $3, $4,
                $5, $6, 'notify', 'schedule',
                'queued', 2, 100, $7, 4,
                $8, $9
             )
             RETURNING id",
        )
        .bind(schedule.tenant_user_id.0)
        .bind(principal.user_id.0)
        .bind(schedule.cloud_account_id.0)
        .bind(schedule.instance_id.0)
        .bind(schedule.resource_generation)
        .bind(schedule.schedule_version)
        .bind(now)
        .bind(json!({
            "policy_id": schedule.id.0,
            "schedule_version": schedule.schedule_version,
            "schedule_name": schedule.name,
            "run_now": true,
        }))
        .bind(request_id)
        .fetch_one(&mut *tx)
        .await
        .map_err(|e| map_db_err("insert notify run_now job", e))?;

        let jid = JobId(job_id);
        let body = json!({
            "job_id": jid.0.to_string(),
            "batch_id": Value::Null,
            "status": "queued",
            "status_url": format!("/api/v1/jobs/{}", jid.0),
            "message": "scheduled notify run enqueued",
        });

        append_schedule_audit_in_tx(
            &mut tx,
            principal,
            schedule,
            "schedule.run_now",
            None,
            Some(json!({ "job_id": jid.0, "action": "notify" })),
            AuditOutcome::Intent,
            None,
            request_id,
            source_ip,
            now,
        )
        .await?;

        if let Some(idem) = idempotency {
            store_terminal_idempotency_in_tx(&mut tx, principal.user_id, idem, 202, &body, now)
                .await?;
        }

        tx.commit()
            .await
            .map_err(|e| map_db_err("commit enqueue_notify_run_now", e))?;

        Ok(ScheduleIdemOutcome::Executed(jid))
    }

    /// Claim due schedules inside an explicit scheduler transaction (`FOR UPDATE SKIP LOCKED`)
    /// so concurrent scheduler workers never block or double-claim the same schedule.
    pub async fn claim_due_in_tx(
        tx: &mut Transaction<'_, Postgres>,
        now: DateTime<Utc>,
        limit: u32,
    ) -> CoreResult<Vec<(ScheduleRecord, Option<ScheduleInstanceContext>)>> {
        let bounded = i64::from(limit.clamp(1, 500));
        let rows = sqlx::query(
            "SELECT id, external_id, tenant_user_id, cloud_account_id, instance_id,
                    resource_generation, name, schedule_type, action_type, cron_expr,
                    iana_timezone, run_at_utc, duration_seconds, accumulated_running_seconds,
                    expires_at, misfire_window_seconds, notify_before_seconds, is_paused,
                    schedule_version, next_run_at, last_run_at, last_result_status,
                    created_at, updated_at, deleted_at
             FROM automation_schedules
             WHERE deleted_at IS NULL
               AND is_paused = false
               AND next_run_at IS NOT NULL
               AND next_run_at <= $1
             ORDER BY next_run_at ASC, id ASC
             FOR UPDATE SKIP LOCKED
             LIMIT $2",
        )
        .bind(now)
        .bind(bounded)
        .fetch_all(&mut **tx)
        .await
        .map_err(|e| map_db_err("claim due automation_schedules SKIP LOCKED", e))?;

        let mut out = Vec::with_capacity(rows.len());
        for row in rows {
            let sched = parse_schedule_row(&row)?;
            let ctx = load_instance_context_in_tx(tx, sched.instance_id, now).await?;
            out.push((sched, ctx));
        }
        Ok(out)
    }

    /// Persist the decision of a claimed schedule inside the SAME `SKIP LOCKED` transaction,
    /// guaranteeing run-once idempotency via `dedupe_key` and `last_run_at` advancement.
    pub async fn finalize_claimed_schedule_in_tx(
        tx: &mut Transaction<'_, Postgres>,
        schedule: &ScheduleRecord,
        decision: &ClaimFinalizeAction,
        now: DateTime<Utc>,
    ) -> CoreResult<FinalizedClaimResult> {
        let system_principal = AuthPrincipal {
            user_id: schedule.tenant_user_id,
            external_id: Uuid::nil(),
            username: "scheduler".to_string(),
            role: Role::SuperAdmin,
            status: UserStatus::Active,
            token_version: 1,
            identity_type: AuthIdentityType::Scheduler,
            session_id: None,
            api_token_id: None,
            scopes: vec!["*".to_string()],
            iana_timezone: "UTC".to_string(),
            mfa_verified: true,
            last_reauth_at: None,
        };

        match decision {
            ClaimFinalizeAction::DispatchJob {
                scheduled_utc,
                dedupe_key,
                job_action_type,
                next_run_at,
                last_result_status,
                priority_lane,
                input_ref,
            } => {
                let already_exists: bool =
                    sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM jobs WHERE dedupe_key = $1)")
                        .bind(dedupe_key)
                        .fetch_one(&mut **tx)
                        .await
                        .map_err(|e| map_db_err("check schedule dedupe_key in jobs", e))?;

                if already_exists
                    || schedule
                        .last_run_at
                        .is_some_and(|last| last >= *scheduled_utc)
                {
                    sqlx::query(
                        "UPDATE automation_schedules
                         SET next_run_at = $2,
                             last_result_status = 'deduplicated',
                             updated_at = $3
                         WHERE id = $1",
                    )
                    .bind(schedule.id.0)
                    .bind(*next_run_at)
                    .bind(now)
                    .execute(&mut **tx)
                    .await
                    .map_err(|e| map_db_err("update deduplicated schedule", e))?;

                    return Ok(FinalizedClaimResult {
                        schedule_id: schedule.id,
                        job_id: None,
                        countdown_id: None,
                        deduplicated: true,
                        outcome_status: "deduplicated".to_string(),
                    });
                }

                let job_id: Uuid = sqlx::query_scalar(
                    "INSERT INTO jobs (
                        tenant_user_id, actor_user_id, cloud_account_id, instance_id,
                        target_resource_generation, policy_version, action_type, trigger_source,
                        dedupe_key, status, priority_lane, priority, next_run_at, max_attempts,
                        input_ref
                     ) VALUES (
                        $1, $1, $2, $3,
                        $4, $5, $6, 'schedule',
                        $7, 'queued', $8, 100, $9, 4,
                        $10
                     )
                     RETURNING id",
                )
                .bind(schedule.tenant_user_id.0)
                .bind(schedule.cloud_account_id.0)
                .bind(schedule.instance_id.0)
                .bind(schedule.resource_generation)
                .bind(schedule.schedule_version)
                .bind(job_action_type)
                .bind(dedupe_key)
                .bind(*priority_lane)
                .bind(now)
                .bind(input_ref)
                .fetch_one(&mut **tx)
                .await
                .map_err(|e| map_db_err("insert scheduled job", e))?;

                sqlx::query(
                    "UPDATE automation_schedules
                     SET last_run_at = $2,
                         next_run_at = $3,
                         last_result_status = $4,
                         updated_at = $5
                     WHERE id = $1",
                )
                .bind(schedule.id.0)
                .bind(*scheduled_utc)
                .bind(*next_run_at)
                .bind(last_result_status)
                .bind(now)
                .execute(&mut **tx)
                .await
                .map_err(|e| map_db_err("advance claimed schedule", e))?;

                append_schedule_audit_in_tx(
                    tx,
                    &system_principal,
                    schedule,
                    "schedule.triggered",
                    None,
                    Some(json!({
                        "job_id": job_id,
                        "dedupe_key": dedupe_key,
                        "scheduled_utc": scheduled_utc,
                        "next_run_at": next_run_at,
                    })),
                    AuditOutcome::Intent,
                    None,
                    None,
                    None,
                    now,
                )
                .await?;

                Ok(FinalizedClaimResult {
                    schedule_id: schedule.id,
                    job_id: Some(JobId(job_id)),
                    countdown_id: None,
                    deduplicated: false,
                    outcome_status: last_result_status.clone(),
                })
            }
            ClaimFinalizeAction::GuardedExpireDestroy {
                scheduled_utc,
                dedupe_key,
                destruction_state,
                last_result_status,
                reason,
            }
            | ClaimFinalizeAction::NeedsManualReview {
                scheduled_utc,
                dedupe_key,
                destruction_state,
                last_result_status,
                reason,
            } => {
                let existing_dc: Option<Uuid> = sqlx::query_scalar(
                    "SELECT id FROM destruction_countdowns
                     WHERE instance_id = $1 AND resource_generation = $2
                       AND status IN (
                           'pending_pre_notice', 'countdown_waiting', 'pre_commit_verifying',
                           'snapshotting_prereq', 'committing', 'deleting_cloud',
                           'cleaning_up_dependents', 'waiting_manual_verification',
                           'unknown_outcome_reconciling'
                       )
                     LIMIT 1",
                )
                .bind(schedule.instance_id.0)
                .bind(schedule.resource_generation)
                .fetch_optional(&mut **tx)
                .await
                .map_err(|e| map_db_err("check existing destruction_countdown", e))?;

                let status_str = destruction_state_to_db(*destruction_state);
                let countdown_id = if let Some(dc_id) = existing_dc {
                    dc_id
                } else {
                    sqlx::query_scalar(
                        "INSERT INTO destruction_countdowns (
                            instance_id, tenant_user_id, cloud_account_id, resource_generation,
                            trigger_path, policy_id, policy_version, schedule_version, status,
                            evidence_payload
                         ) VALUES (
                            $1, $2, $3, $4,
                            'pure_expiry', $5, $6, $6, $7,
                            $8
                         )
                         RETURNING id",
                    )
                    .bind(schedule.instance_id.0)
                    .bind(schedule.tenant_user_id.0)
                    .bind(schedule.cloud_account_id.0)
                    .bind(schedule.resource_generation)
                    .bind(schedule.id.0)
                    .bind(schedule.schedule_version)
                    .bind(status_str)
                    .bind(json!({
                        "dedupe_key": dedupe_key,
                        "scheduled_utc": scheduled_utc,
                        "reason": reason,
                    }))
                    .fetch_one(&mut **tx)
                    .await
                    .map_err(|e| map_db_err("insert pure_expiry destruction_countdown", e))?
                };

                sqlx::query(
                    "UPDATE automation_schedules
                     SET last_run_at = $2,
                         next_run_at = NULL,
                         last_result_status = $3,
                         updated_at = $4
                     WHERE id = $1",
                )
                .bind(schedule.id.0)
                .bind(*scheduled_utc)
                .bind(last_result_status)
                .bind(now)
                .execute(&mut **tx)
                .await
                .map_err(|e| map_db_err("update expire_destroy schedule", e))?;

                append_schedule_audit_in_tx(
                    tx,
                    &system_principal,
                    schedule,
                    "schedule.expire_destroy_staged",
                    None,
                    Some(json!({
                        "countdown_id": countdown_id,
                        "destruction_state": status_str,
                        "reason": reason,
                    })),
                    AuditOutcome::Intent,
                    None,
                    None,
                    None,
                    now,
                )
                .await?;

                Ok(FinalizedClaimResult {
                    schedule_id: schedule.id,
                    job_id: None,
                    countdown_id: Some(countdown_id),
                    deduplicated: existing_dc.is_some(),
                    outcome_status: last_result_status.clone(),
                })
            }
            ClaimFinalizeAction::BlockedByLock {
                next_run_at,
                last_result_status,
                reason,
            } => {
                sqlx::query(
                    "UPDATE automation_schedules
                     SET next_run_at = $2,
                         last_result_status = $3,
                         updated_at = $4
                     WHERE id = $1",
                )
                .bind(schedule.id.0)
                .bind(*next_run_at)
                .bind(last_result_status)
                .bind(now)
                .execute(&mut **tx)
                .await
                .map_err(|e| map_db_err("update blocked schedule", e))?;

                append_schedule_audit_in_tx(
                    tx,
                    &system_principal,
                    schedule,
                    "schedule.blocked_by_lock",
                    None,
                    Some(json!({
                        "reason": reason,
                        "next_run_at": next_run_at,
                    })),
                    AuditOutcome::Denied,
                    Some("LOCK_BLOCKED"),
                    None,
                    None,
                    now,
                )
                .await?;

                Ok(FinalizedClaimResult {
                    schedule_id: schedule.id,
                    job_id: None,
                    countdown_id: None,
                    deduplicated: false,
                    outcome_status: last_result_status.clone(),
                })
            }
            ClaimFinalizeAction::SkippedMisfire {
                scheduled_utc,
                next_run_at,
                last_result_status,
                reason,
            } => {
                sqlx::query(
                    "UPDATE automation_schedules
                     SET last_run_at = $2,
                         next_run_at = $3,
                         last_result_status = $4,
                         updated_at = $5
                     WHERE id = $1",
                )
                .bind(schedule.id.0)
                .bind(*scheduled_utc)
                .bind(*next_run_at)
                .bind(last_result_status)
                .bind(now)
                .execute(&mut **tx)
                .await
                .map_err(|e| map_db_err("update skipped misfire schedule", e))?;

                append_schedule_audit_in_tx(
                    tx,
                    &system_principal,
                    schedule,
                    "schedule.misfire_skipped",
                    None,
                    Some(json!({
                        "scheduled_utc": scheduled_utc,
                        "next_run_at": next_run_at,
                        "reason": reason,
                    })),
                    AuditOutcome::Cancelled,
                    Some("MISFIRE_WINDOW_EXCEEDED"),
                    None,
                    None,
                    now,
                )
                .await?;

                Ok(FinalizedClaimResult {
                    schedule_id: schedule.id,
                    job_id: None,
                    countdown_id: None,
                    deduplicated: false,
                    outcome_status: last_result_status.clone(),
                })
            }
            ClaimFinalizeAction::AlreadyExecuted { last_result_status } => {
                Ok(FinalizedClaimResult {
                    schedule_id: schedule.id,
                    job_id: None,
                    countdown_id: None,
                    deduplicated: true,
                    outcome_status: last_result_status.clone(),
                })
            }
        }
    }

    /// Update accumulated running seconds for active `after_runtime` schedules on an instance.
    pub async fn update_after_runtime_progress(
        &self,
        instance_id: InstanceId,
        added_running_seconds: i64,
        missing_state_gap: bool,
        now: DateTime<Utc>,
    ) -> CoreResult<Vec<ScheduleRecord>> {
        let mut tx = begin_scheduler_tx(self.pool()).await?;

        let rows = sqlx::query(
            "SELECT id, external_id, tenant_user_id, cloud_account_id, instance_id,
                    resource_generation, name, schedule_type, action_type, cron_expr,
                    iana_timezone, run_at_utc, duration_seconds, accumulated_running_seconds,
                    expires_at, misfire_window_seconds, notify_before_seconds, is_paused,
                    schedule_version, next_run_at, last_run_at, last_result_status,
                    created_at, updated_at, deleted_at
             FROM automation_schedules
             WHERE instance_id = $1
               AND schedule_type = 'after_runtime'
               AND deleted_at IS NULL
               AND is_paused = false
               AND last_run_at IS NULL
             FOR UPDATE",
        )
        .bind(instance_id.0)
        .fetch_all(&mut *tx)
        .await
        .map_err(|e| map_db_err("select after_runtime schedules", e))?;

        let mut updated = Vec::with_capacity(rows.len());
        for row in rows {
            let sched = parse_schedule_row(&row)?;
            let target_secs = sched.duration_seconds.unwrap_or(0);
            if missing_state_gap {
                let u_row = sqlx::query(
                    "UPDATE automation_schedules
                     SET next_run_at = NULL,
                         last_result_status = 'needs_verification_missing_state',
                         updated_at = $2
                     WHERE id = $1
                     RETURNING id, external_id, tenant_user_id, cloud_account_id, instance_id,
                               resource_generation, name, schedule_type, action_type, cron_expr,
                               iana_timezone, run_at_utc, duration_seconds, accumulated_running_seconds,
                               expires_at, misfire_window_seconds, notify_before_seconds, is_paused,
                               schedule_version, next_run_at, last_run_at, last_result_status,
                               created_at, updated_at, deleted_at",
                )
                .bind(sched.id.0)
                .bind(now)
                .fetch_one(&mut *tx)
                .await
                .map_err(|e| map_db_err("mark after_runtime needs_verification", e))?;
                updated.push(parse_schedule_row(&u_row)?);
            } else {
                let new_acc = sched
                    .accumulated_running_seconds
                    .saturating_add(added_running_seconds.max(0));
                let next_run = if target_secs > 0 && new_acc >= target_secs {
                    Some(now)
                } else {
                    None
                };
                let u_row = sqlx::query(
                    "UPDATE automation_schedules
                     SET accumulated_running_seconds = $2,
                         next_run_at = $3,
                         updated_at = $4
                     WHERE id = $1
                     RETURNING id, external_id, tenant_user_id, cloud_account_id, instance_id,
                               resource_generation, name, schedule_type, action_type, cron_expr,
                               iana_timezone, run_at_utc, duration_seconds, accumulated_running_seconds,
                               expires_at, misfire_window_seconds, notify_before_seconds, is_paused,
                               schedule_version, next_run_at, last_run_at, last_result_status,
                               created_at, updated_at, deleted_at",
                )
                .bind(sched.id.0)
                .bind(new_acc)
                .bind(next_run)
                .bind(now)
                .fetch_one(&mut *tx)
                .await
                .map_err(|e| map_db_err("update after_runtime accumulated_running_seconds", e))?;
                updated.push(parse_schedule_row(&u_row)?);
            }
        }

        tx.commit()
            .await
            .map_err(|e| map_db_err("commit update_after_runtime_progress", e))?;
        Ok(updated)
    }

    /// List active schedules whose pre-expiration reminder window (`expires_at - notify_before_seconds <= now`)
    /// has been entered and not yet fired.
    pub async fn list_due_expiry_reminders(
        &self,
        now: DateTime<Utc>,
        limit: u32,
    ) -> CoreResult<Vec<ScheduleRecord>> {
        let mut tx = begin_scheduler_tx(self.pool()).await?;
        let rows = sqlx::query(
            "SELECT id, external_id, tenant_user_id, cloud_account_id, instance_id,
                    resource_generation, name, schedule_type, action_type, cron_expr,
                    iana_timezone, run_at_utc, duration_seconds, accumulated_running_seconds,
                    expires_at, misfire_window_seconds, notify_before_seconds, is_paused,
                    schedule_version, next_run_at, last_run_at, last_result_status,
                    created_at, updated_at, deleted_at
             FROM automation_schedules
             WHERE deleted_at IS NULL
               AND is_paused = false
               AND expires_at IS NOT NULL
               AND notify_before_seconds IS NOT NULL
               AND notify_before_seconds > 0
               AND last_run_at IS NULL
               AND (expires_at - make_interval(secs => notify_before_seconds)) <= $1
               AND expires_at > $1
             ORDER BY expires_at ASC, id ASC
             LIMIT $2",
        )
        .bind(now)
        .bind(i64::from(limit.clamp(1, 500)))
        .fetch_all(&mut *tx)
        .await
        .map_err(|e| map_db_err("list due expiry reminders", e))?;

        tx.commit()
            .await
            .map_err(|e| map_db_err("commit list_due_expiry_reminders", e))?;

        rows.into_iter().map(|r| parse_schedule_row(&r)).collect()
    }
}

#[async_trait]
impl ScheduleRepo for D09Repo {
    async fn list_due_schedules(
        &self,
        now: DateTime<Utc>,
        limit: u32,
    ) -> CoreResult<Vec<cp_core::AutomationScheduleEntity>> {
        let mut tx = begin_scheduler_tx(self.pool()).await?;
        let bounded = i64::from(limit.clamp(1, 500));
        let rows = sqlx::query(
            "SELECT id, external_id, tenant_user_id, cloud_account_id, instance_id,
                    resource_generation, name, schedule_type, action_type, cron_expr,
                    iana_timezone, run_at_utc, duration_seconds, accumulated_running_seconds,
                    expires_at, misfire_window_seconds, notify_before_seconds, is_paused,
                    schedule_version, next_run_at, last_run_at, last_result_status,
                    created_at, updated_at, deleted_at
             FROM automation_schedules
             WHERE deleted_at IS NULL
               AND is_paused = false
               AND next_run_at IS NOT NULL
               AND next_run_at <= $1
             ORDER BY next_run_at ASC, id ASC
             LIMIT $2",
        )
        .bind(now)
        .bind(bounded)
        .fetch_all(&mut *tx)
        .await
        .map_err(|e| map_db_err("ScheduleRepo::list_due_schedules", e))?;

        tx.commit()
            .await
            .map_err(|e| map_db_err("commit list_due_schedules", e))?;

        rows.into_iter()
            .map(|r| parse_schedule_row(&r).map(|rec| rec.to_entity()))
            .collect()
    }
}

async fn lock_schedule_for_update(
    tx: &mut Transaction<'_, Postgres>,
    schedule_id: ScheduleId,
) -> CoreResult<Option<ScheduleRecord>> {
    let row = sqlx::query(
        "SELECT id, external_id, tenant_user_id, cloud_account_id, instance_id,
                resource_generation, name, schedule_type, action_type, cron_expr,
                iana_timezone, run_at_utc, duration_seconds, accumulated_running_seconds,
                expires_at, misfire_window_seconds, notify_before_seconds, is_paused,
                schedule_version, next_run_at, last_run_at, last_result_status,
                created_at, updated_at, deleted_at
         FROM automation_schedules
         WHERE id = $1 AND deleted_at IS NULL
         FOR UPDATE",
    )
    .bind(schedule_id.0)
    .fetch_optional(&mut **tx)
    .await
    .map_err(|e| map_db_err("lock automation_schedule for update", e))?;

    row.map(|r| parse_schedule_row(&r)).transpose()
}

async fn invalidate_pending_schedule_triggers_in_tx(
    tx: &mut Transaction<'_, Postgres>,
    schedule_id: ScheduleId,
    actor_user_id: UserId,
    reason: &str,
    now: DateTime<Utc>,
) -> CoreResult<()> {
    sqlx::query(
        "UPDATE jobs
         SET status = 'cancelled',
             last_error_code = 'SCHEDULE_UPDATED',
             last_error_message = $2,
             finished_at = $3,
             updated_at = $3
         WHERE input_ref->>'policy_id' = $1::text
           AND status IN ('queued', 'retrying')",
    )
    .bind(schedule_id.0)
    .bind(reason)
    .bind(now)
    .execute(&mut **tx)
    .await
    .map_err(|e| map_db_err("cancel stale scheduled jobs", e))?;

    sqlx::query(
        "UPDATE destruction_countdowns
         SET status = 'cancelled',
             cancelled_at = $3,
             cancelled_by_user_id = $2,
             cancel_reason = $4,
             version = version + 1,
             updated_at = $3
         WHERE policy_id = $1
           AND trigger_path = 'pure_expiry'
           AND status IN ('pending_pre_notice', 'countdown_waiting', 'pre_commit_verifying', 'waiting_manual_verification')",
    )
    .bind(schedule_id.0)
    .bind(actor_user_id.0)
    .bind(now)
    .bind(reason)
    .execute(&mut **tx)
    .await
    .map_err(|e| map_db_err("cancel stale pure_expiry destruction_countdowns", e))?;

    Ok(())
}

async fn load_instance_context_in_tx(
    tx: &mut Transaction<'_, Postgres>,
    instance_id: InstanceId,
    now: DateTime<Utc>,
) -> CoreResult<Option<ScheduleInstanceContext>> {
    let row = sqlx::query(
        "SELECT i.id, i.cloud_account_id, i.tenant_user_id, i.region, i.resource_generation,
                i.created_at AS instance_created_at, i.cloud_created_at,
                i.lifecycle_state, i.power_state, i.deleted_at,
                i.monitoring_excluded, i.destroy_protected, i.auto_destroy_authorized,
                i.circuit_breaker_locked, i.manual_lock, i.manual_lock_expires_at,
                ca.is_enabled AS account_enabled,
                u.status AS owner_user_status,
                u.role AS owner_role,
                COALESCE(uq.can_destroy, false) AS user_can_destroy,
                COALESCE(uq.can_auto_destroy, false) AS user_can_auto_destroy,
                g.status AS grant_status,
                g.expires_at AS grant_expires_at,
                g.allowed_actions AS grant_allowed_actions,
                g.grant_version AS grant_version,
                EXISTS (
                    SELECT 1 FROM circuit_breaker_locks cbl
                    WHERE cbl.instance_id = i.id
                      AND cbl.lock_status IN ('active', 're_stopping', 'controlled_start_pending', 'controlled_start_monitoring')
                ) AS has_active_breaker_lock,
                EXISTS (
                    SELECT 1 FROM maintenance_locks ml
                    WHERE ml.instance_id = i.id
                      AND ml.lock_type = 'manual_stop'
                      AND ml.released_at IS NULL
                      AND (ml.expires_at IS NULL OR ml.expires_at > $2)
                ) AS has_active_manual_stop_lock,
                EXISTS (
                    SELECT 1 FROM maintenance_locks ml
                    WHERE ml.instance_id = i.id
                      AND ml.lock_type = 'maintenance'
                      AND ml.released_at IS NULL
                      AND (ml.expires_at IS NULL OR ml.expires_at > $2)
                ) AS has_active_maintenance_lock
         FROM instances i
         JOIN cloud_accounts ca ON ca.id = i.cloud_account_id
         LEFT JOIN users u ON u.id = i.tenant_user_id
         LEFT JOIN user_quotas uq ON uq.tenant_user_id = i.tenant_user_id
         LEFT JOIN user_account_grants g
           ON g.tenant_user_id = i.tenant_user_id
          AND g.cloud_account_id = i.cloud_account_id
         WHERE i.id = $1",
    )
    .bind(instance_id.0)
    .bind(now)
    .fetch_optional(&mut **tx)
    .await
    .map_err(|e| map_db_err("load schedule instance context", e))?;

    let Some(r) = row else {
        return Ok(None);
    };

    let grant_status: Option<String> = r
        .try_get("grant_status")
        .map_err(|e| map_db_err("grant_status", e))?;
    let grant_expires: Option<DateTime<Utc>> = r
        .try_get("grant_expires_at")
        .map_err(|e| map_db_err("grant_expires_at", e))?;
    let grant_active =
        grant_status.as_deref() == Some("active") && grant_expires.is_none_or(|exp| exp > now);

    let owner_status_raw: Option<String> = r
        .try_get("owner_user_status")
        .map_err(|e| map_db_err("owner_user_status", e))?;
    let owner_user_status = match owner_status_raw.as_deref() {
        Some("active") => UserStatus::Active,
        Some("disabled") => UserStatus::Disabled,
        Some("expired") => UserStatus::Expired,
        _ => UserStatus::Disabled,
    };

    let owner_role_raw: Option<String> = r
        .try_get("owner_role")
        .map_err(|e| map_db_err("owner_role", e))?;
    let owner_role = match owner_role_raw.as_deref() {
        Some("super_admin") => Role::SuperAdmin,
        Some("readonly") => Role::Readonly,
        _ => Role::Member,
    };

    let grant_allowed_actions: Vec<String> = r
        .try_get::<Option<Vec<String>>, _>("grant_allowed_actions")
        .map_err(|e| map_db_err("grant_allowed_actions", e))?
        .unwrap_or_default();

    Ok(Some(ScheduleInstanceContext {
        instance_id: InstanceId(r.try_get("id").map_err(|e| map_db_err("id", e))?),
        cloud_account_id: AccountId(
            r.try_get("cloud_account_id")
                .map_err(|e| map_db_err("cloud_account_id", e))?,
        ),
        tenant_user_id: r
            .try_get::<Option<Uuid>, _>("tenant_user_id")
            .map_err(|e| map_db_err("tenant_user_id", e))?
            .map(UserId),
        region: r.try_get("region").map_err(|e| map_db_err("region", e))?,
        resource_generation: r
            .try_get("resource_generation")
            .map_err(|e| map_db_err("resource_generation", e))?,
        instance_created_at: r
            .try_get("instance_created_at")
            .map_err(|e| map_db_err("instance_created_at", e))?,
        cloud_created_at: r
            .try_get("cloud_created_at")
            .map_err(|e| map_db_err("cloud_created_at", e))?,
        lifecycle_state: parse_lifecycle_state(
            r.try_get::<String, _>("lifecycle_state")
                .map_err(|e| map_db_err("lifecycle_state", e))?
                .as_str(),
        )?,
        power_state: parse_power_state(
            r.try_get::<String, _>("power_state")
                .map_err(|e| map_db_err("power_state", e))?
                .as_str(),
        )?,
        deleted_at: r
            .try_get("deleted_at")
            .map_err(|e| map_db_err("deleted_at", e))?,
        monitoring_excluded: r
            .try_get("monitoring_excluded")
            .map_err(|e| map_db_err("monitoring_excluded", e))?,
        destroy_protected: r
            .try_get("destroy_protected")
            .map_err(|e| map_db_err("destroy_protected", e))?,
        auto_destroy_authorized: r
            .try_get("auto_destroy_authorized")
            .map_err(|e| map_db_err("auto_destroy_authorized", e))?,
        circuit_breaker_locked: r
            .try_get("circuit_breaker_locked")
            .map_err(|e| map_db_err("circuit_breaker_locked", e))?,
        has_active_breaker_lock: r
            .try_get("has_active_breaker_lock")
            .map_err(|e| map_db_err("has_active_breaker_lock", e))?,
        manual_lock: r
            .try_get("manual_lock")
            .map_err(|e| map_db_err("manual_lock", e))?,
        manual_lock_expires_at: r
            .try_get("manual_lock_expires_at")
            .map_err(|e| map_db_err("manual_lock_expires_at", e))?,
        has_active_manual_stop_lock: r
            .try_get("has_active_manual_stop_lock")
            .map_err(|e| map_db_err("has_active_manual_stop_lock", e))?,
        has_active_maintenance_lock: r
            .try_get("has_active_maintenance_lock")
            .map_err(|e| map_db_err("has_active_maintenance_lock", e))?,
        account_enabled: r
            .try_get("account_enabled")
            .map_err(|e| map_db_err("account_enabled", e))?,
        owner_user_status,
        owner_role,
        user_can_destroy: r
            .try_get("user_can_destroy")
            .map_err(|e| map_db_err("user_can_destroy", e))?,
        user_can_auto_destroy: r
            .try_get("user_can_auto_destroy")
            .map_err(|e| map_db_err("user_can_auto_destroy", e))?,
        grant_active,
        grant_allowed_actions,
        grant_version: r
            .try_get("grant_version")
            .map_err(|e| map_db_err("grant_version", e))?,
    }))
}

async fn check_idempotency_in_tx(
    tx: &mut Transaction<'_, Postgres>,
    actor_user_id: UserId,
    idem: &ScheduleIdemInput<'_>,
    now: DateTime<Utc>,
) -> CoreResult<Option<(u16, Value)>> {
    sqlx::query(
        "DELETE FROM idempotency_keys
         WHERE actor_user_id = $1 AND action_type = $2 AND idempotency_key = $3
           AND expires_at <= $4",
    )
    .bind(actor_user_id.0)
    .bind(idem.action_type)
    .bind(idem.key)
    .bind(now)
    .execute(&mut **tx)
    .await
    .map_err(|e| map_db_err("prune expired idempotency key", e))?;

    let existing = sqlx::query(
        "SELECT request_digest, status, http_status, response_body
         FROM idempotency_keys
         WHERE actor_user_id = $1 AND action_type = $2 AND idempotency_key = $3
         FOR UPDATE",
    )
    .bind(actor_user_id.0)
    .bind(idem.action_type)
    .bind(idem.key)
    .fetch_optional(&mut **tx)
    .await
    .map_err(|e| map_db_err("select idempotency key", e))?;

    if let Some(row) = existing {
        let stored_digest: Vec<u8> = row
            .try_get("request_digest")
            .map_err(|e| map_db_err("idem request_digest", e))?;
        if stored_digest.as_slice() != idem.request_digest {
            return Err(CoreError::new(
                ErrorCode::IdempotencyKeyConflict,
                "Idempotency-Key was reused with a different request payload",
            ));
        }
        let status: String = row
            .try_get("status")
            .map_err(|e| map_db_err("idem status", e))?;
        if status == "terminal" {
            let http_status: Option<i32> = row
                .try_get("http_status")
                .map_err(|e| map_db_err("idem http_status", e))?;
            let response_body: Option<Value> = row
                .try_get("response_body")
                .map_err(|e| map_db_err("idem response_body", e))?;
            return Ok(Some((
                http_status.unwrap_or(200) as u16,
                response_body.unwrap_or_else(|| json!({})),
            )));
        }
        return Err(CoreError::new(
            ErrorCode::IdempotencyKeyConflict,
            "an identical request with this Idempotency-Key is currently in progress",
        ));
    }

    let expires_at = now + Duration::hours(DEFAULT_IDEMPOTENCY_RETENTION_HOURS);
    sqlx::query(
        "INSERT INTO idempotency_keys (
            actor_user_id, action_type, idempotency_key, request_digest, status, expires_at, created_at
         ) VALUES ($1, $2, $3, $4, 'in_progress', $5, $6)",
    )
    .bind(actor_user_id.0)
    .bind(idem.action_type)
    .bind(idem.key)
    .bind(idem.request_digest)
    .bind(expires_at)
    .bind(now)
    .execute(&mut **tx)
    .await
    .map_err(|e| map_db_err("insert in_progress idempotency key", e))?;

    Ok(None)
}

async fn store_terminal_idempotency_in_tx(
    tx: &mut Transaction<'_, Postgres>,
    actor_user_id: UserId,
    idem: &ScheduleIdemInput<'_>,
    http_status: u16,
    response_body: &Value,
    now: DateTime<Utc>,
) -> CoreResult<()> {
    let expires_at = now + Duration::hours(DEFAULT_IDEMPOTENCY_RETENTION_HOURS);
    sqlx::query(
        "UPDATE idempotency_keys
         SET status = 'terminal',
             http_status = $4,
             response_body = $5,
             terminal_at = $6,
             expires_at = GREATEST(expires_at, $7)
         WHERE actor_user_id = $1 AND action_type = $2 AND idempotency_key = $3",
    )
    .bind(actor_user_id.0)
    .bind(idem.action_type)
    .bind(idem.key)
    .bind(i32::from(http_status))
    .bind(response_body)
    .bind(now)
    .bind(expires_at)
    .execute(&mut **tx)
    .await
    .map_err(|e| map_db_err("store terminal idempotency key", e))?;

    Ok(())
}

async fn verify_reauth_and_consume_confirmation_in_tx(
    tx: &mut Transaction<'_, Postgres>,
    principal: &AuthPrincipal,
    conf: &ScheduleConfirmationCheck<'_>,
    now: DateTime<Utc>,
) -> CoreResult<()> {
    let last_reauth: Option<DateTime<Utc>> = if let Some(sess_id) = principal.session_id {
        let sess_row = sqlx::query(
            "SELECT last_reauth_at, revoked_at, expires_at
             FROM user_sessions
             WHERE id = $1 AND user_id = $2",
        )
        .bind(sess_id.0)
        .bind(principal.user_id.0)
        .fetch_optional(&mut **tx)
        .await
        .map_err(|e| map_db_err("query user_sessions for reauth", e))?;

        match sess_row {
            Some(r) => {
                let revoked: Option<DateTime<Utc>> = r
                    .try_get("revoked_at")
                    .map_err(|e| map_db_err("sess revoked_at", e))?;
                let exp: DateTime<Utc> = r
                    .try_get("expires_at")
                    .map_err(|e| map_db_err("sess expires_at", e))?;
                if revoked.is_some() || exp <= now {
                    return Err(CoreError::new(
                        ErrorCode::Unauthorized,
                        "session expired or revoked",
                    ));
                }
                r.try_get("last_reauth_at")
                    .map_err(|e| map_db_err("sess last_reauth_at", e))?
            }
            None => principal.last_reauth_at,
        }
    } else {
        principal.last_reauth_at
    };

    let Some(reauth_ts) = last_reauth else {
        return Err(CoreError::new(
            ErrorCode::ReauthRequired,
            "recent re-authentication within 5 minutes is required for expire_destroy",
        ));
    };
    let age_secs = (now - reauth_ts).num_seconds();
    if !(-5..=REAUTH_WINDOW_SECONDS).contains(&age_secs) {
        return Err(CoreError::new(
            ErrorCode::ReauthRequired,
            "re-authentication has expired; please re-authenticate within 5 minutes",
        ));
    }

    let row = sqlx::query(
        "SELECT id, user_id, action_type, target_scope_digest, params_digest, expires_at, consumed_at
         FROM reauth_confirmations
         WHERE token_hash = $1
         FOR UPDATE",
    )
    .bind(conf.token_hash)
    .fetch_optional(&mut **tx)
    .await
    .map_err(|e| map_db_err("select reauth_confirmations", e))?
    .ok_or_else(|| {
        CoreError::new(
            ErrorCode::ConfirmationMismatch,
            "confirmation token is invalid or not found",
        )
    })?;

    let owner_id: Uuid = row
        .try_get("user_id")
        .map_err(|e| map_db_err("conf user_id", e))?;
    if owner_id != principal.user_id.0 {
        return Err(CoreError::new(
            ErrorCode::ConfirmationMismatch,
            "confirmation token does not belong to current principal",
        ));
    }
    let consumed_at: Option<DateTime<Utc>> = row
        .try_get("consumed_at")
        .map_err(|e| map_db_err("conf consumed_at", e))?;
    if consumed_at.is_some() {
        return Err(CoreError::new(
            ErrorCode::ConfirmationMismatch,
            "confirmation token has already been consumed",
        ));
    }
    let expires_at: DateTime<Utc> = row
        .try_get("expires_at")
        .map_err(|e| map_db_err("conf expires_at", e))?;
    if expires_at <= now {
        return Err(CoreError::new(
            ErrorCode::ConfirmationExpired,
            "confirmation token has expired",
        ));
    }

    let stored_action: String = row
        .try_get("action_type")
        .map_err(|e| map_db_err("conf action_type", e))?;
    let stored_scope: Vec<u8> = row
        .try_get("target_scope_digest")
        .map_err(|e| map_db_err("conf target_scope_digest", e))?;
    let stored_params: Vec<u8> = row
        .try_get("params_digest")
        .map_err(|e| map_db_err("conf params_digest", e))?;

    if !conf.accepted_actions.contains(&stored_action.as_str())
        || stored_scope.as_slice() != conf.target_scope_digest
        || stored_params.as_slice() != conf.params_digest
    {
        return Err(CoreError::new(
            ErrorCode::ConfirmationMismatch,
            "confirmation token action, target scope, or parameters digest mismatch",
        ));
    }

    let conf_id: Uuid = row.try_get("id").map_err(|e| map_db_err("conf id", e))?;
    sqlx::query("UPDATE reauth_confirmations SET consumed_at = $2 WHERE id = $1")
        .bind(conf_id)
        .bind(now)
        .execute(&mut **tx)
        .await
        .map_err(|e| map_db_err("consume reauth_confirmation", e))?;

    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn append_schedule_audit_in_tx(
    tx: &mut Transaction<'_, Postgres>,
    principal: &AuthPrincipal,
    schedule: &ScheduleRecord,
    action: &str,
    before_state: Option<Value>,
    after_state: Option<Value>,
    outcome: AuditOutcome,
    error_code: Option<&str>,
    request_id: Option<&str>,
    source_ip: Option<IpAddr>,
    now: DateTime<Utc>,
) -> CoreResult<()> {
    let entry_point = match principal.identity_type {
        AuthIdentityType::Session => AuditEntryPoint::Ui,
        AuthIdentityType::ApiToken => AuditEntryPoint::ApiToken,
        AuthIdentityType::Scheduler => AuditEntryPoint::Scheduler,
        AuthIdentityType::System => AuditEntryPoint::Worker,
        AuthIdentityType::Cli => AuditEntryPoint::Cli,
    };
    let entry = AuditLogEntry {
        occurred_at: now,
        actor_user_id: Some(principal.user_id),
        beneficiary_user_id: Some(schedule.tenant_user_id),
        auth_identity_type: principal.identity_type,
        source_ip,
        entry_point,
        cloud_account_id: Some(schedule.cloud_account_id),
        region: None,
        instance_id: Some(schedule.instance_id),
        resource_generation: Some(schedule.resource_generation),
        action: action.to_string(),
        policy_id: Some(schedule.id.0),
        threshold_evidence: None,
        before_state,
        after_state,
        request_id: request_id.map(ToString::to_string),
        aws_request_id: None,
        job_id: None,
        attempt_count: 1,
        duration_ms: None,
        outcome,
        error_code: error_code.map(ToString::to_string),
    };
    C07Repo::append_audit_in_tx(tx, &entry).await?;
    Ok(())
}

fn parse_schedule_row(r: &sqlx::postgres::PgRow) -> CoreResult<ScheduleRecord> {
    let schedule_type: String = r
        .try_get("schedule_type")
        .map_err(|e| map_db_err("schedule_type", e))?;
    let action_type: String = r
        .try_get("action_type")
        .map_err(|e| map_db_err("action_type", e))?;

    Ok(ScheduleRecord {
        id: ScheduleId(r.try_get("id").map_err(|e| map_db_err("id", e))?),
        external_id: r
            .try_get("external_id")
            .map_err(|e| map_db_err("external_id", e))?,
        tenant_user_id: UserId(
            r.try_get("tenant_user_id")
                .map_err(|e| map_db_err("tenant_user_id", e))?,
        ),
        cloud_account_id: AccountId(
            r.try_get("cloud_account_id")
                .map_err(|e| map_db_err("cloud_account_id", e))?,
        ),
        instance_id: InstanceId(
            r.try_get("instance_id")
                .map_err(|e| map_db_err("instance_id", e))?,
        ),
        resource_generation: r
            .try_get("resource_generation")
            .map_err(|e| map_db_err("resource_generation", e))?,
        name: r.try_get("name").map_err(|e| map_db_err("name", e))?,
        schedule_kind: schedule_kind_from_db(&schedule_type)?,
        action_kind: schedule_action_from_db(&action_type)?,
        cron_expr: r
            .try_get("cron_expr")
            .map_err(|e| map_db_err("cron_expr", e))?,
        iana_timezone: r
            .try_get("iana_timezone")
            .map_err(|e| map_db_err("iana_timezone", e))?,
        run_at_utc: r
            .try_get("run_at_utc")
            .map_err(|e| map_db_err("run_at_utc", e))?,
        duration_seconds: r
            .try_get("duration_seconds")
            .map_err(|e| map_db_err("duration_seconds", e))?,
        accumulated_running_seconds: r
            .try_get("accumulated_running_seconds")
            .map_err(|e| map_db_err("accumulated_running_seconds", e))?,
        expires_at: r
            .try_get("expires_at")
            .map_err(|e| map_db_err("expires_at", e))?,
        misfire_window_seconds: r
            .try_get("misfire_window_seconds")
            .map_err(|e| map_db_err("misfire_window_seconds", e))?,
        notify_before_seconds: r
            .try_get("notify_before_seconds")
            .map_err(|e| map_db_err("notify_before_seconds", e))?,
        is_paused: r
            .try_get("is_paused")
            .map_err(|e| map_db_err("is_paused", e))?,
        schedule_version: r
            .try_get("schedule_version")
            .map_err(|e| map_db_err("schedule_version", e))?,
        next_run_at: r
            .try_get("next_run_at")
            .map_err(|e| map_db_err("next_run_at", e))?,
        last_run_at: r
            .try_get("last_run_at")
            .map_err(|e| map_db_err("last_run_at", e))?,
        last_result_status: r
            .try_get("last_result_status")
            .map_err(|e| map_db_err("last_result_status", e))?,
        created_at: r
            .try_get("created_at")
            .map_err(|e| map_db_err("created_at", e))?,
        updated_at: r
            .try_get("updated_at")
            .map_err(|e| map_db_err("updated_at", e))?,
        deleted_at: r
            .try_get("deleted_at")
            .map_err(|e| map_db_err("deleted_at", e))?,
    })
}

#[must_use]
pub const fn schedule_kind_to_db(kind: ScheduleKind) -> &'static str {
    match kind {
        ScheduleKind::OneShot => "one_shot",
        ScheduleKind::Daily => "daily",
        ScheduleKind::Weekly => "weekly",
        ScheduleKind::Cron => "cron",
        ScheduleKind::AfterCreate => "after_create",
        ScheduleKind::AfterRuntime => "after_runtime",
        ScheduleKind::ExpiresAt => "expires_at",
    }
}

pub fn schedule_kind_from_db(raw: &str) -> CoreResult<ScheduleKind> {
    match raw {
        "one_shot" => Ok(ScheduleKind::OneShot),
        "daily" => Ok(ScheduleKind::Daily),
        "weekly" => Ok(ScheduleKind::Weekly),
        "cron" => Ok(ScheduleKind::Cron),
        "after_create" => Ok(ScheduleKind::AfterCreate),
        "after_runtime" => Ok(ScheduleKind::AfterRuntime),
        "expires_at" => Ok(ScheduleKind::ExpiresAt),
        other => Err(CoreError::new(
            ErrorCode::DatabaseError,
            format!("unexpected schedule_type in database: {other}"),
        )),
    }
}

#[must_use]
pub const fn schedule_action_to_db(action: ScheduleActionKind) -> &'static str {
    match action {
        ScheduleActionKind::Start => "start",
        ScheduleActionKind::Stop => "stop",
        ScheduleActionKind::Reboot => "reboot",
        ScheduleActionKind::RotateIp => "rotate_ip",
        ScheduleActionKind::Snapshot => "snapshot",
        ScheduleActionKind::Notify => "notify",
        ScheduleActionKind::ExpireStop => "expire_stop",
        ScheduleActionKind::ExpireDestroy => "expire_destroy",
    }
}

pub fn schedule_action_from_db(raw: &str) -> CoreResult<ScheduleActionKind> {
    match raw {
        "start" => Ok(ScheduleActionKind::Start),
        "stop" => Ok(ScheduleActionKind::Stop),
        "reboot" => Ok(ScheduleActionKind::Reboot),
        "rotate_ip" => Ok(ScheduleActionKind::RotateIp),
        "snapshot" => Ok(ScheduleActionKind::Snapshot),
        "notify" => Ok(ScheduleActionKind::Notify),
        "expire_stop" => Ok(ScheduleActionKind::ExpireStop),
        "expire_destroy" => Ok(ScheduleActionKind::ExpireDestroy),
        other => Err(CoreError::new(
            ErrorCode::DatabaseError,
            format!("unexpected action_type in database: {other}"),
        )),
    }
}

const fn destruction_state_to_db(state: DestructionState) -> &'static str {
    match state {
        DestructionState::PendingPreNotice => "pending_pre_notice",
        DestructionState::CountdownWaiting => "countdown_waiting",
        DestructionState::PreCommitVerifying => "pre_commit_verifying",
        DestructionState::SnapshottingPrereq => "snapshotting_prereq",
        DestructionState::Committing => "committing",
        DestructionState::DeletingCloud => "deleting_cloud",
        DestructionState::CleaningUpDependents => "cleaning_up_dependents",
        DestructionState::Completed => "completed",
        DestructionState::Cancelled => "cancelled",
        DestructionState::SnapshotFailedAborted => "snapshot_failed_aborted",
        DestructionState::WaitingManualVerification => "waiting_manual_verification",
        DestructionState::UnknownOutcomeReconciling => "unknown_outcome_reconciling",
    }
}

fn parse_lifecycle_state(raw: &str) -> CoreResult<InstanceLifecycleState> {
    match raw {
        "creating" => Ok(InstanceLifecycleState::Creating),
        "active" => Ok(InstanceLifecycleState::Active),
        "unmonitored" => Ok(InstanceLifecycleState::Unmonitored),
        "suspected_missing" => Ok(InstanceLifecycleState::SuspectedMissing),
        "archived_missing" => Ok(InstanceLifecycleState::ArchivedMissing),
        "deleting" => Ok(InstanceLifecycleState::Deleting),
        "deleted" => Ok(InstanceLifecycleState::Deleted),
        "transferring" => Ok(InstanceLifecycleState::Transferring),
        other => Err(CoreError::new(
            ErrorCode::DatabaseError,
            format!("unexpected lifecycle_state in database: {other}"),
        )),
    }
}

fn parse_power_state(raw: &str) -> CoreResult<InstancePowerState> {
    match raw {
        "pending" => Ok(InstancePowerState::Pending),
        "running" => Ok(InstancePowerState::Running),
        "stopping" => Ok(InstancePowerState::Stopping),
        "stopped" => Ok(InstancePowerState::Stopped),
        "rebooting" => Ok(InstancePowerState::Rebooting),
        "deleting" => Ok(InstancePowerState::Deleting),
        "deleted" => Ok(InstancePowerState::Deleted),
        "unmonitored" => Ok(InstancePowerState::Unmonitored),
        "unknown" => Ok(InstancePowerState::Unknown),
        other => Err(CoreError::new(
            ErrorCode::DatabaseError,
            format!("unexpected power_state in database: {other}"),
        )),
    }
}

fn map_db_err(context: &str, err: sqlx::Error) -> CoreError {
    if let sqlx::Error::Database(ref db_err) = err {
        if db_err.code().as_deref() == Some("42501") {
            return CoreError::new(
                ErrorCode::Forbidden,
                format!("{context}: permission denied by database policy"),
            );
        }
        if db_err.code().as_deref() == Some("23505") {
            return CoreError::new(
                ErrorCode::ResourceConflict,
                format!("{context}: unique constraint conflict"),
            );
        }
    }
    CoreError::new(ErrorCode::DatabaseError, format!("{context}: {err}"))
}
