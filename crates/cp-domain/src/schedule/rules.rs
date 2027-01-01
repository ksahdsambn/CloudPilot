//! Task D09 (`SCH-01`, `JOB-02`): Schedule & expiration rules, 5-tier lock priority checks,
//! runtime-duration accumulation, misfire & expiry-destroy guardrails, and next-5 preview.

use crate::schedule::cron::{
    compute_expiry_reminder_at, compute_initial_next_run, compute_next_run_after_execution,
    compute_next_runs_for_spec, evaluate_misfire, reconstruct_trigger_key, resolve_recurring_cron,
    validate_iana_timezone, MisfireDecision, MisfireEvaluation, NextFirePreview,
    ScheduleTriggerSpec, DEFAULT_MISFIRE_WINDOW_SECONDS,
};
use chrono::{DateTime, Duration, Utc};
use cp_core::{
    AccountId, CoreError, CoreResult, DestructionState, ErrorCode, InstanceId,
    InstanceLifecycleState, InstancePowerState, LockKind, LockPriorityLevel, ScheduleActionKind,
    ScheduleId, ScheduleKind, UserId, UserStatus,
};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

pub const MIN_EXTEND_MINUTES: i64 = 5;
pub const MAX_EXTEND_MINUTES: i64 = 10_080;
pub const MAX_SCHEDULE_NAME_LEN: usize = 128;

/// Contract compile check retained from Stage GA freeze.
pub fn _check_schedule_contract(_kind: ScheduleKind) {}

/// Validated domain specification for creating or previewing a schedule rule.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ValidatedScheduleSpec {
    pub name: String,
    pub kind: ScheduleKind,
    pub action: ScheduleActionKind,
    pub cron_expr: Option<String>,
    pub iana_timezone: String,
    pub run_at_utc: Option<DateTime<Utc>>,
    pub duration_seconds: Option<i64>,
    pub expires_at: Option<DateTime<Utc>>,
    pub misfire_window_seconds: i32,
    pub notify_before_seconds: Option<i32>,
    pub is_paused: bool,
}

/// Raw schedule specification input from API or domain callers.
#[derive(Clone, Debug)]
pub struct ScheduleSpecInput<'a> {
    pub name: &'a str,
    pub kind: ScheduleKind,
    pub action: ScheduleActionKind,
    pub cron_expr: Option<&'a str>,
    pub iana_timezone: &'a str,
    pub run_at_utc: Option<DateTime<Utc>>,
    pub duration_minutes: Option<i64>,
    pub misfire_window_seconds: Option<i32>,
    pub remind_before_minutes: Option<&'a [i32]>,
    pub enabled: bool,
}

/// Validate a schedule creation/update/preview specification against `JOB-02` & OpenAPI rules.
pub fn validate_schedule_spec(input: &ScheduleSpecInput<'_>) -> CoreResult<ValidatedScheduleSpec> {
    let name = input.name.trim();
    if name.is_empty() || name.len() > MAX_SCHEDULE_NAME_LEN {
        return Err(CoreError::new(
            ErrorCode::ValidationError,
            format!("schedule name must be between 1 and {MAX_SCHEDULE_NAME_LEN} characters"),
        )
        .with_detail("name", "must be 1..=128 non-whitespace characters"));
    }

    let tz = validate_iana_timezone(input.iana_timezone)?;
    let misfire_window_seconds = input
        .misfire_window_seconds
        .unwrap_or(DEFAULT_MISFIRE_WINDOW_SECONDS as i32);
    if misfire_window_seconds < 0 {
        return Err(CoreError::new(
            ErrorCode::ValidationError,
            "misfire_window_seconds must be >= 0",
        )
        .with_detail("misfire_window_seconds", "must be >= 0"));
    }

    let notify_before_seconds = if let Some(mins) = input.remind_before_minutes {
        let mut max_mins: Option<i32> = None;
        for &m in mins {
            if m < 0 {
                return Err(CoreError::new(
                    ErrorCode::ValidationError,
                    "remind_before_minutes entries must be >= 0",
                )
                .with_detail("remind_before_minutes", "entries must be non-negative"));
            }
            max_mins = Some(max_mins.map_or(m, |cur| cur.max(m)));
        }
        max_mins.and_then(|m| m.checked_mul(60))
    } else {
        None
    };

    let duration_seconds = match input.duration_minutes {
        Some(mins) => {
            if mins < 1 {
                return Err(CoreError::new(
                    ErrorCode::ValidationError,
                    "duration_minutes must be >= 1",
                )
                .with_detail("duration_minutes", "minimum is 1 minute"));
            }
            Some(mins.checked_mul(60).ok_or_else(|| {
                CoreError::new(ErrorCode::ValidationError, "duration_minutes overflow")
            })?)
        }
        None => None,
    };

    let mut normalized_cron: Option<String> = None;
    let mut expires_at: Option<DateTime<Utc>> = None;
    let mut run_at_utc = input.run_at_utc;

    match input.kind {
        ScheduleKind::Cron => {
            let cron = resolve_recurring_cron(ScheduleKind::Cron, input.cron_expr, None, tz)?;
            normalized_cron = Some(cron.as_str().to_string());
        }
        ScheduleKind::Daily => {
            let cron =
                resolve_recurring_cron(ScheduleKind::Daily, input.cron_expr, input.run_at_utc, tz)?;
            normalized_cron = Some(cron.as_str().to_string());
        }
        ScheduleKind::Weekly => {
            let cron = resolve_recurring_cron(
                ScheduleKind::Weekly,
                input.cron_expr,
                input.run_at_utc,
                tz,
            )?;
            normalized_cron = Some(cron.as_str().to_string());
        }
        ScheduleKind::OneShot => {
            if run_at_utc.is_none() {
                return Err(CoreError::new(
                    ErrorCode::ValidationError,
                    "run_at is required for one_shot schedules",
                )
                .with_detail("run_at", "required for one_shot"));
            }
        }
        ScheduleKind::AfterCreate | ScheduleKind::AfterRuntime => {
            if duration_seconds.is_none() {
                return Err(CoreError::new(
                    ErrorCode::ValidationError,
                    "duration_minutes is required for duration-based schedules",
                )
                .with_detail(
                    "duration_minutes",
                    "required for after_create/after_runtime",
                ));
            }
        }
        ScheduleKind::ExpiresAt => {
            let exp = run_at_utc.ok_or_else(|| {
                CoreError::new(
                    ErrorCode::ValidationError,
                    "run_at (expiration timestamp) is required for expires_at schedules",
                )
                .with_detail("run_at", "required for expires_at")
            })?;
            expires_at = Some(exp);
            run_at_utc = Some(exp);
        }
    }

    if matches!(
        input.action,
        ScheduleActionKind::ExpireStop | ScheduleActionKind::ExpireDestroy
    ) && expires_at.is_none()
    {
        expires_at = run_at_utc;
    }

    Ok(ValidatedScheduleSpec {
        name: name.to_string(),
        kind: input.kind,
        action: input.action,
        cron_expr: normalized_cron,
        iana_timezone: tz.name().to_string(),
        run_at_utc,
        duration_seconds,
        expires_at,
        misfire_window_seconds,
        notify_before_seconds,
        is_paused: !input.enabled,
    })
}

/// Preview the next 5 executions (or fewer for single-shot/expiry rules) in UTC and IANA local
/// time (`POST /api/v1/schedules/preview`).
pub fn preview_schedule_spec(
    input: &ScheduleSpecInput<'_>,
    now_utc: DateTime<Utc>,
    anchor_created_at: Option<DateTime<Utc>>,
    accumulated_running_seconds: i64,
) -> CoreResult<NextFirePreview> {
    let validated = validate_schedule_spec(input)?;
    let spec = ScheduleTriggerSpec {
        kind: validated.kind,
        cron_expr: validated.cron_expr.as_deref(),
        iana_timezone: &validated.iana_timezone,
        run_at_utc: validated.run_at_utc,
        duration_seconds: validated.duration_seconds,
        accumulated_running_seconds,
        expires_at: validated.expires_at,
        anchor_created_at,
        is_instance_running: true,
        missing_runtime_state: false,
        is_preview: true,
    };
    compute_next_runs_for_spec(&spec, now_utc, 5)
}

/// Snapshot of instance, lock, account, and user state used to evaluate 5-tier lock priority
/// (`JOB-02`, `destruction_and_locks.md` §1).
#[derive(Clone, Debug)]
pub struct ScheduleLockSnapshot {
    pub instance_id: InstanceId,
    pub cloud_account_id: AccountId,
    pub tenant_user_id: Option<UserId>,
    pub resource_generation: i64,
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
    pub user_status: UserStatus,
    pub user_can_destroy: bool,
    pub user_can_auto_destroy: bool,
    pub grant_active: bool,
    pub grant_allows_action: bool,
    pub is_super_admin_owner: bool,
}

/// Result of evaluating 5-tier lock priority for a scheduled action.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScheduleLockEvaluation {
    pub allowed: bool,
    pub blocking_tier: Option<LockPriorityLevel>,
    pub blocking_lock: Option<LockKind>,
    pub error_code: Option<ErrorCode>,
    pub reason: Option<String>,
}

impl ScheduleLockEvaluation {
    #[must_use]
    pub const fn allow() -> Self {
        Self {
            allowed: true,
            blocking_tier: None,
            blocking_lock: None,
            error_code: None,
            reason: None,
        }
    }

    #[must_use]
    pub fn block(
        tier: LockPriorityLevel,
        lock: LockKind,
        code: ErrorCode,
        reason: impl Into<String>,
    ) -> Self {
        Self {
            allowed: false,
            blocking_tier: Some(tier),
            blocking_lock: Some(lock),
            error_code: Some(code),
            reason: Some(reason.into()),
        }
    }
}

/// Evaluate the 5-tier lock priority hierarchy (`JOB-02`, `destruction_and_locks.md`):
///
/// 1. Tier 1 (Highest): Resource terminal/unmonitored/transferring OR account/user disabled/revoked
/// 2. Tier 2: Protection lock (blocks `expire_destroy`) & Traffic/Budget breaker lock (blocks `start`, `reboot`, `rotate_ip`)
/// 3. Tier 3: Manual stop lock & Maintenance lock (blocks `start`, `reboot`, `rotate_ip`, and maintenance blocks `expire_destroy`/`snapshot`)
/// 4. Tier 4: Scheduled Start/Stop/Expiry
/// 5. Tier 5 (Lowest): Auto IP Rotation
#[must_use]
pub fn evaluate_schedule_lock_priority(
    action: ScheduleActionKind,
    snap: &ScheduleLockSnapshot,
    now_utc: DateTime<Utc>,
) -> ScheduleLockEvaluation {
    // Tier 1: Resource terminal state or disabled account/user/grant
    let is_terminal = snap.deleted_at.is_some()
        || matches!(
            snap.lifecycle_state,
            InstanceLifecycleState::Deleting
                | InstanceLifecycleState::Deleted
                | InstanceLifecycleState::ArchivedMissing
                | InstanceLifecycleState::Unmonitored
                | InstanceLifecycleState::SuspectedMissing
                | InstanceLifecycleState::Transferring
        )
        || matches!(
            snap.power_state,
            InstancePowerState::Deleting
                | InstancePowerState::Deleted
                | InstancePowerState::Unmonitored
        )
        || snap.monitoring_excluded;

    if is_terminal {
        return ScheduleLockEvaluation::block(
            LockPriorityLevel::TerminalOrDisabled,
            LockKind::ResourceTerminalOrDisabled,
            ErrorCode::ResourceConflict,
            "target instance is in a terminal, unmonitored, or transferring state",
        );
    }

    if !snap.account_enabled {
        return ScheduleLockEvaluation::block(
            LockPriorityLevel::TerminalOrDisabled,
            LockKind::ResourceTerminalOrDisabled,
            ErrorCode::Forbidden,
            "target cloud account is disabled",
        );
    }

    if snap.user_status != UserStatus::Active {
        return ScheduleLockEvaluation::block(
            LockPriorityLevel::TerminalOrDisabled,
            LockKind::ResourceTerminalOrDisabled,
            ErrorCode::Forbidden,
            "owner user account is disabled or expired",
        );
    }

    if !snap.is_super_admin_owner && (!snap.grant_active || !snap.grant_allows_action) {
        return ScheduleLockEvaluation::block(
            LockPriorityLevel::TerminalOrDisabled,
            LockKind::ResourceTerminalOrDisabled,
            ErrorCode::Forbidden,
            "owner does not hold an active account grant for this scheduled action",
        );
    }

    // Tier 2: Protection lock & Traffic/Budget circuit breaker lock
    if action == ScheduleActionKind::ExpireDestroy {
        if snap.destroy_protected {
            return ScheduleLockEvaluation::block(
                LockPriorityLevel::ProtectionOrTrafficBudgetLock,
                LockKind::ProtectionLock,
                ErrorCode::ProtectionLocked,
                "instance has destroy protection enabled (destroy_protected = true)",
            );
        }
        if !snap.auto_destroy_authorized {
            return ScheduleLockEvaluation::block(
                LockPriorityLevel::ProtectionOrTrafficBudgetLock,
                LockKind::ProtectionLock,
                ErrorCode::Forbidden,
                "instance is not explicitly authorized for auto-destruction (auto_destroy_authorized = false)",
            );
        }
        if !snap.is_super_admin_owner && (!snap.user_can_destroy || !snap.user_can_auto_destroy) {
            return ScheduleLockEvaluation::block(
                LockPriorityLevel::ProtectionOrTrafficBudgetLock,
                LockKind::ProtectionLock,
                ErrorCode::Forbidden,
                "user quota prohibits auto-destruction",
            );
        }
    }

    let breaker_active = snap.circuit_breaker_locked || snap.has_active_breaker_lock;
    if breaker_active
        && matches!(
            action,
            ScheduleActionKind::Start | ScheduleActionKind::Reboot | ScheduleActionKind::RotateIp
        )
    {
        return ScheduleLockEvaluation::block(
            LockPriorityLevel::ProtectionOrTrafficBudgetLock,
            LockKind::TrafficBreakerLock,
            ErrorCode::BreakerLocked,
            "instance is blocked by an active traffic/budget circuit-breaker lock",
        );
    }

    // Tier 3: Manual stop lock & Maintenance lock
    let manual_stop_active = snap.has_active_manual_stop_lock
        || (snap.manual_lock && snap.manual_lock_expires_at.is_none_or(|exp| exp > now_utc));

    if manual_stop_active
        && matches!(
            action,
            ScheduleActionKind::Start | ScheduleActionKind::Reboot | ScheduleActionKind::RotateIp
        )
    {
        return ScheduleLockEvaluation::block(
            LockPriorityLevel::ManualStopOrMaintenanceLock,
            LockKind::ManualStopLock,
            ErrorCode::ResourceConflict,
            "instance has an active manual stop lock",
        );
    }

    if snap.has_active_maintenance_lock
        && matches!(
            action,
            ScheduleActionKind::Start
                | ScheduleActionKind::Reboot
                | ScheduleActionKind::RotateIp
                | ScheduleActionKind::Snapshot
                | ScheduleActionKind::ExpireDestroy
        )
    {
        return ScheduleLockEvaluation::block(
            LockPriorityLevel::ManualStopOrMaintenanceLock,
            LockKind::MaintenanceLock,
            ErrorCode::ResourceConflict,
            "instance has an active maintenance lock",
        );
    }

    ScheduleLockEvaluation::allow()
}

/// Outcome of accumulating a running-time interval for `after_runtime` schedules (`JOB-02`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuntimeAccumulationResult {
    pub previous_seconds: i64,
    pub added_seconds: i64,
    pub new_accumulated_seconds: i64,
    pub threshold_seconds: i64,
    pub threshold_reached: bool,
    pub needs_verification: bool,
    pub note: String,
}

/// Accumulate actual running duration (`JOB-02`):
/// - Accumulates ONLY when `power_state == InstancePowerState::Running` and `!missing_state_gap`.
/// - Missing state gaps halt accumulation and flag `needs_verification = true`.
pub fn accumulate_runtime_interval(
    previous_seconds: i64,
    threshold_seconds: i64,
    interval_start: DateTime<Utc>,
    interval_end: DateTime<Utc>,
    power_state: InstancePowerState,
    missing_state_gap: bool,
) -> CoreResult<RuntimeAccumulationResult> {
    if threshold_seconds <= 0 {
        return Err(CoreError::new(
            ErrorCode::ValidationError,
            "threshold_seconds must be positive",
        ));
    }
    if interval_end < interval_start {
        return Err(CoreError::new(
            ErrorCode::ValidationError,
            "interval_end must not precede interval_start",
        ));
    }
    let prev = previous_seconds.max(0);

    if missing_state_gap {
        return Ok(RuntimeAccumulationResult {
            previous_seconds: prev,
            added_seconds: 0,
            new_accumulated_seconds: prev,
            threshold_seconds,
            threshold_reached: prev >= threshold_seconds,
            needs_verification: true,
            note: "missing runtime state gap detected; manual or cloud verification required"
                .to_string(),
        });
    }

    let added = if power_state == InstancePowerState::Running {
        (interval_end - interval_start).num_seconds().max(0)
    } else {
        0
    };
    let new_total = prev.saturating_add(added);
    let threshold_reached = new_total >= threshold_seconds;
    let note = if added > 0 {
        format!("accumulated {added}s of running time (total {new_total}s / {threshold_seconds}s)")
    } else {
        format!("instance in state {power_state:?}; 0s accumulated")
    };

    Ok(RuntimeAccumulationResult {
        previous_seconds: prev,
        added_seconds: added,
        new_accumulated_seconds: new_total,
        threshold_seconds,
        threshold_reached,
        needs_verification: false,
        note,
    })
}

/// Unified decision for claiming a due schedule (`SKIP LOCKED` scheduler pass).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DueScheduleClaimDecision {
    NotDue,
    AlreadyExecuted {
        dedupe_key: String,
    },
    BlockedByLock {
        lock_eval: ScheduleLockEvaluation,
        next_run_at: Option<DateTime<Utc>>,
    },
    DispatchAction {
        scheduled_utc: DateTime<Utc>,
        dedupe_key: String,
        next_run_at: Option<DateTime<Utc>>,
        misfire: MisfireEvaluation,
    },
    GuardedExpireDestroy {
        scheduled_utc: DateTime<Utc>,
        dedupe_key: String,
        destruction_state: DestructionState,
        misfire: MisfireEvaluation,
    },
    NeedsManualReview {
        scheduled_utc: DateTime<Utc>,
        dedupe_key: String,
        destruction_state: DestructionState,
        misfire: MisfireEvaluation,
    },
    SkippedMisfire {
        scheduled_utc: DateTime<Utc>,
        dedupe_key: String,
        next_run_at: Option<DateTime<Utc>>,
        misfire: MisfireEvaluation,
    },
}

/// Input parameters for [`evaluate_due_schedule_claim`].
#[derive(Clone, Debug)]
pub struct DueScheduleClaimInput<'a> {
    pub schedule_id: ScheduleId,
    pub schedule_version: i64,
    pub instance_id: InstanceId,
    pub kind: ScheduleKind,
    pub action: ScheduleActionKind,
    pub cron_expr: Option<&'a str>,
    pub iana_timezone: &'a str,
    pub run_at_utc: Option<DateTime<Utc>>,
    pub duration_seconds: Option<i64>,
    pub accumulated_running_seconds: i64,
    pub expires_at: Option<DateTime<Utc>>,
    pub misfire_window_seconds: i32,
    pub next_run_at: Option<DateTime<Utc>>,
    pub last_run_at: Option<DateTime<Utc>>,
    pub now_utc: DateTime<Utc>,
    pub locks: &'a ScheduleLockSnapshot,
}

/// Evaluate what the scheduler should do for a claimed `automation_schedules` row (`JOB-02`).
pub fn evaluate_due_schedule_claim(
    input: &DueScheduleClaimInput<'_>,
) -> CoreResult<DueScheduleClaimDecision> {
    let Some(scheduled_utc) = input.next_run_at else {
        return Ok(DueScheduleClaimDecision::NotDue);
    };

    if input.now_utc < scheduled_utc {
        return Ok(DueScheduleClaimDecision::NotDue);
    }

    let trigger_key = reconstruct_trigger_key(
        input.schedule_id,
        input.schedule_version,
        input.instance_id,
        scheduled_utc,
    );
    let dedupe_key = trigger_key.to_dedupe_key();

    if input.last_run_at.is_some_and(|last| last >= scheduled_utc) {
        return Ok(DueScheduleClaimDecision::AlreadyExecuted { dedupe_key });
    }

    let trigger_spec = ScheduleTriggerSpec {
        kind: input.kind,
        cron_expr: input.cron_expr,
        iana_timezone: input.iana_timezone,
        run_at_utc: input.run_at_utc,
        duration_seconds: input.duration_seconds,
        accumulated_running_seconds: input.accumulated_running_seconds,
        expires_at: input.expires_at,
        anchor_created_at: None,
        is_instance_running: input.locks.power_state == InstancePowerState::Running,
        missing_runtime_state: false,
        is_preview: false,
    };

    let next_run_after = compute_next_run_after_execution(&trigger_spec, input.now_utc)?;

    // Enforce 5-tier lock priority hierarchy before any action or misfire dispatch.
    let lock_eval = evaluate_schedule_lock_priority(input.action, input.locks, input.now_utc);
    if !lock_eval.allowed {
        return Ok(DueScheduleClaimDecision::BlockedByLock {
            lock_eval,
            next_run_at: next_run_after,
        });
    }

    let misfire = evaluate_misfire(
        input.action,
        scheduled_utc,
        input.now_utc,
        Some(i64::from(input.misfire_window_seconds)),
        input.last_run_at,
    );

    match misfire.decision {
        MisfireDecision::NotDue => Ok(DueScheduleClaimDecision::NotDue),
        MisfireDecision::AlreadyExecuted => {
            Ok(DueScheduleClaimDecision::AlreadyExecuted { dedupe_key })
        }
        MisfireDecision::CoalesceExecuteOne => Ok(DueScheduleClaimDecision::DispatchAction {
            scheduled_utc,
            dedupe_key,
            next_run_at: next_run_after,
            misfire,
        }),
        MisfireDecision::ProceedWithinWindow => {
            Ok(DueScheduleClaimDecision::GuardedExpireDestroy {
                scheduled_utc,
                dedupe_key,
                destruction_state: misfire
                    .destruction_state
                    .unwrap_or(DestructionState::PendingPreNotice),
                misfire,
            })
        }
        MisfireDecision::NeedsManualReview => Ok(DueScheduleClaimDecision::NeedsManualReview {
            scheduled_utc,
            dedupe_key,
            destruction_state: misfire
                .destruction_state
                .unwrap_or(DestructionState::WaitingManualVerification),
            misfire,
        }),
        MisfireDecision::SkipAndAlert => Ok(DueScheduleClaimDecision::SkippedMisfire {
            scheduled_utc,
            dedupe_key,
            next_run_at: next_run_after,
            misfire,
        }),
    }
}

/// Compute reminder timestamp and updated expiration deadline for `extendScheduleExpiration`.
pub fn compute_extended_deadline(
    current_deadline: Option<DateTime<Utc>>,
    extend_minutes: i64,
    now_utc: DateTime<Utc>,
) -> CoreResult<DateTime<Utc>> {
    if !(MIN_EXTEND_MINUTES..=MAX_EXTEND_MINUTES).contains(&extend_minutes) {
        return Err(CoreError::new(
            ErrorCode::ValidationError,
            format!("extend_minutes must be between {MIN_EXTEND_MINUTES} and {MAX_EXTEND_MINUTES}"),
        )
        .with_detail(
            "extend_minutes",
            format!("must be in {MIN_EXTEND_MINUTES}..={MAX_EXTEND_MINUTES}"),
        ));
    }
    let base = current_deadline
        .map(|cur| cur.max(now_utc))
        .unwrap_or(now_utc);
    Ok(base + Duration::minutes(extend_minutes))
}

/// Re-export initial next run calculation for repository/HTTP use.
pub fn compute_schedule_initial_next_run(
    validated: &ValidatedScheduleSpec,
    now_utc: DateTime<Utc>,
    anchor_created_at: Option<DateTime<Utc>>,
    accumulated_running_seconds: i64,
    is_instance_running: bool,
) -> CoreResult<Option<DateTime<Utc>>> {
    let spec = ScheduleTriggerSpec {
        kind: validated.kind,
        cron_expr: validated.cron_expr.as_deref(),
        iana_timezone: &validated.iana_timezone,
        run_at_utc: validated.run_at_utc,
        duration_seconds: validated.duration_seconds,
        accumulated_running_seconds,
        expires_at: validated.expires_at,
        anchor_created_at,
        is_instance_running,
        missing_runtime_state: false,
        is_preview: false,
    };
    compute_initial_next_run(&spec, now_utc, validated.is_paused)
}

/// Re-export reminder timestamp helper.
#[must_use]
pub fn schedule_reminder_at(
    expires_at: Option<DateTime<Utc>>,
    notify_before_seconds: Option<i32>,
) -> Option<DateTime<Utc>> {
    compute_expiry_reminder_at(expires_at, notify_before_seconds)
}

/// Canonical helper to map a [`ScheduleActionKind`] to its `jobs.action_type` string.
#[must_use]
pub const fn schedule_action_to_job_action(action: ScheduleActionKind) -> &'static str {
    match action {
        ScheduleActionKind::Start => "start_instance",
        ScheduleActionKind::Stop | ScheduleActionKind::ExpireStop => "stop_instance",
        ScheduleActionKind::Reboot => "reboot_instance",
        ScheduleActionKind::RotateIp => "rotate_ip",
        ScheduleActionKind::Snapshot => "create_snapshot",
        ScheduleActionKind::Notify => "notify",
        ScheduleActionKind::ExpireDestroy => "delete_instance",
    }
}

/// Canonical confirmation action identifier for `expire_destroy` rules (`C11` confirmation binding).
pub const SCHEDULE_EXPIRE_DESTROY_CONFIRM_ACTION: &str = "schedule.expire_destroy";

/// Helper to build a deterministic `ResourceGenerationRef` list for confirmation digest binding.
#[must_use]
pub fn instance_generation_refs(
    instances: &[(InstanceId, i64)],
) -> Vec<cp_core::ResourceGenerationRef> {
    instances
        .iter()
        .map(|(id, gen_id)| cp_core::ResourceGenerationRef {
            resource_type: cp_core::ResourceKind::Instance,
            resource_id: id.0.to_string(),
            generation: *gen_id,
        })
        .collect()
}

/// Helper to produce a dummy UUID nil-safe check for schedule policy correlation.
#[must_use]
pub const fn schedule_id_uuid(id: ScheduleId) -> Uuid {
    id.0
}

use cp_db::db::begin_scheduler_tx;
use cp_db::repos::d09::{
    ClaimFinalizeAction, D09Repo, FinalizedClaimResult, ScheduleInstanceContext, ScheduleRecord,
};

/// Convert a DB [`ScheduleInstanceContext`] into a domain [`ScheduleLockSnapshot`].
#[must_use]
pub fn lock_snapshot_from_context(ctx: &ScheduleInstanceContext) -> ScheduleLockSnapshot {
    ScheduleLockSnapshot {
        instance_id: ctx.instance_id,
        cloud_account_id: ctx.cloud_account_id,
        tenant_user_id: ctx.tenant_user_id,
        resource_generation: ctx.resource_generation,
        lifecycle_state: ctx.lifecycle_state,
        power_state: ctx.power_state,
        deleted_at: ctx.deleted_at,
        monitoring_excluded: ctx.monitoring_excluded,
        destroy_protected: ctx.destroy_protected,
        auto_destroy_authorized: ctx.auto_destroy_authorized,
        circuit_breaker_locked: ctx.circuit_breaker_locked,
        has_active_breaker_lock: ctx.has_active_breaker_lock,
        manual_lock: ctx.manual_lock,
        manual_lock_expires_at: ctx.manual_lock_expires_at,
        has_active_manual_stop_lock: ctx.has_active_manual_stop_lock,
        has_active_maintenance_lock: ctx.has_active_maintenance_lock,
        account_enabled: ctx.account_enabled,
        user_status: ctx.owner_user_status,
        user_can_destroy: ctx.user_can_destroy,
        user_can_auto_destroy: ctx.user_can_auto_destroy,
        grant_active: ctx.grant_active,
        grant_allows_action: true,
        is_super_admin_owner: ctx.owner_role.is_super_admin(),
    }
}

/// Convert a DB [`ScheduleInstanceContext`] into a [`ScheduleLockSnapshot`] scoped to a specific
/// [`ScheduleActionKind`], checking the owner's Mode B account grant allowlist.
#[must_use]
pub fn lock_snapshot_for_action(
    ctx: &ScheduleInstanceContext,
    action: ScheduleActionKind,
) -> ScheduleLockSnapshot {
    let mut snap = lock_snapshot_from_context(ctx);
    snap.grant_allows_action = ctx.grant_allows_schedule_action(action);
    snap
}

/// Compute up to 5 next execution timestamps (UTC + localized IANA) for a persisted [`ScheduleRecord`].
pub fn preview_next_5_for_record(
    rec: &ScheduleRecord,
    now_utc: DateTime<Utc>,
    anchor_created_at: Option<DateTime<Utc>>,
    is_instance_running: bool,
) -> CoreResult<NextFirePreview> {
    if rec.is_paused || rec.deleted_at.is_some() {
        let tz = validate_iana_timezone(&rec.iana_timezone)?;
        return Ok(NextFirePreview {
            timezone: tz.name().to_string(),
            occurrences: Vec::new(),
            next_runs_utc: Vec::new(),
            next_runs_local: Vec::new(),
            dst_notes: if rec.is_paused {
                vec!["schedule is currently paused".to_string()]
            } else {
                Vec::new()
            },
        });
    }

    let spec = ScheduleTriggerSpec {
        kind: rec.schedule_kind,
        cron_expr: rec.cron_expr.as_deref(),
        iana_timezone: &rec.iana_timezone,
        run_at_utc: rec.run_at_utc,
        duration_seconds: rec.duration_seconds,
        accumulated_running_seconds: rec.accumulated_running_seconds,
        expires_at: rec.expires_at,
        anchor_created_at,
        is_instance_running,
        missing_runtime_state: false,
        is_preview: false,
    };

    // For single-shot / duration / expiry rules that already fired, return empty runs.
    if rec.last_run_at.is_some()
        && matches!(
            rec.schedule_kind,
            ScheduleKind::OneShot
                | ScheduleKind::AfterCreate
                | ScheduleKind::AfterRuntime
                | ScheduleKind::ExpiresAt
        )
    {
        let tz = validate_iana_timezone(&rec.iana_timezone)?;
        return Ok(NextFirePreview {
            timezone: tz.name().to_string(),
            occurrences: Vec::new(),
            next_runs_utc: Vec::new(),
            next_runs_local: Vec::new(),
            dst_notes: Vec::new(),
        });
    }

    compute_next_runs_for_spec(&spec, now_utc, 5)
}

/// Evaluate a single claimed `(ScheduleRecord, Option<ScheduleInstanceContext>)` pair and
/// finalize it inside the active `SKIP LOCKED` scheduler transaction.
pub async fn process_claimed_schedule_in_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    sched: &ScheduleRecord,
    ctx_opt: Option<&ScheduleInstanceContext>,
    now_utc: DateTime<Utc>,
) -> CoreResult<FinalizedClaimResult> {
    let finalize_action = match ctx_opt {
        None => ClaimFinalizeAction::BlockedByLock {
            next_run_at: None,
            last_result_status: "blocked_by_lock:instance_missing".to_string(),
            reason: "target instance not found".to_string(),
        },
        Some(ctx) => {
            let lock_snap = lock_snapshot_for_action(ctx, sched.action_kind);
            let claim_input = DueScheduleClaimInput {
                schedule_id: sched.id,
                schedule_version: sched.schedule_version,
                instance_id: sched.instance_id,
                kind: sched.schedule_kind,
                action: sched.action_kind,
                cron_expr: sched.cron_expr.as_deref(),
                iana_timezone: &sched.iana_timezone,
                run_at_utc: sched.run_at_utc,
                duration_seconds: sched.duration_seconds,
                accumulated_running_seconds: sched.accumulated_running_seconds,
                expires_at: sched.expires_at,
                misfire_window_seconds: sched.misfire_window_seconds,
                next_run_at: sched.next_run_at,
                last_run_at: sched.last_run_at,
                now_utc,
                locks: &lock_snap,
            };

            match evaluate_due_schedule_claim(&claim_input)? {
                DueScheduleClaimDecision::NotDue => ClaimFinalizeAction::AlreadyExecuted {
                    last_result_status: "not_due".to_string(),
                },
                DueScheduleClaimDecision::AlreadyExecuted { .. } => {
                    ClaimFinalizeAction::AlreadyExecuted {
                        last_result_status: "deduplicated".to_string(),
                    }
                }
                DueScheduleClaimDecision::BlockedByLock {
                    lock_eval,
                    next_run_at,
                } => ClaimFinalizeAction::BlockedByLock {
                    next_run_at,
                    last_result_status: format!(
                        "blocked_by_lock:{}",
                        lock_eval
                            .error_code
                            .map(|c| c.as_str())
                            .unwrap_or("LOCK_BLOCKED")
                    ),
                    reason: lock_eval
                        .reason
                        .unwrap_or_else(|| "blocked by lock priority".to_string()),
                },
                DueScheduleClaimDecision::DispatchAction {
                    scheduled_utc,
                    dedupe_key,
                    next_run_at,
                    misfire,
                } => {
                    let priority_lane = match sched.action_kind {
                        ScheduleActionKind::ExpireStop | ScheduleActionKind::Stop => 1,
                        _ => 2,
                    };
                    ClaimFinalizeAction::DispatchJob {
                        scheduled_utc,
                        dedupe_key,
                        job_action_type: schedule_action_to_job_action(sched.action_kind)
                            .to_string(),
                        next_run_at,
                        last_result_status: if misfire.missed_occurrences_coalesced > 1 {
                            "dispatched_coalesced".to_string()
                        } else {
                            "dispatched".to_string()
                        },
                        priority_lane,
                        input_ref: serde_json::json!({
                            "policy_id": sched.id.0,
                            "schedule_version": sched.schedule_version,
                            "schedule_name": sched.name,
                            "scheduled_utc": scheduled_utc,
                            "expected_grant_version": ctx.grant_version,
                            "misfire_coalesced": misfire.missed_occurrences_coalesced,
                        }),
                    }
                }
                DueScheduleClaimDecision::GuardedExpireDestroy {
                    scheduled_utc,
                    dedupe_key,
                    destruction_state,
                    misfire,
                } => ClaimFinalizeAction::GuardedExpireDestroy {
                    scheduled_utc,
                    dedupe_key,
                    destruction_state,
                    last_result_status: "guarded_pre_notice".to_string(),
                    reason: misfire.reason,
                },
                DueScheduleClaimDecision::NeedsManualReview {
                    scheduled_utc,
                    dedupe_key,
                    destruction_state,
                    misfire,
                } => ClaimFinalizeAction::NeedsManualReview {
                    scheduled_utc,
                    dedupe_key,
                    destruction_state,
                    last_result_status: "needs_manual_review".to_string(),
                    reason: misfire.reason,
                },
                DueScheduleClaimDecision::SkippedMisfire {
                    scheduled_utc,
                    next_run_at,
                    misfire,
                    ..
                } => ClaimFinalizeAction::SkippedMisfire {
                    scheduled_utc,
                    next_run_at,
                    last_result_status: "skipped_misfire".to_string(),
                    reason: misfire.reason,
                },
            }
        }
    };

    D09Repo::finalize_claimed_schedule_in_tx(tx, sched, &finalize_action, now_utc).await
}

/// Execute a full `SKIP LOCKED` scheduler claim-and-dispatch pass at `now_utc`.
pub async fn claim_and_dispatch_due_schedules(
    repo: &D09Repo,
    now_utc: DateTime<Utc>,
    limit: u32,
) -> CoreResult<Vec<FinalizedClaimResult>> {
    let mut tx = begin_scheduler_tx(repo.pool()).await?;
    let claimed = D09Repo::claim_due_in_tx(&mut tx, now_utc, limit).await?;
    let mut results = Vec::with_capacity(claimed.len());
    for (sched, ctx_opt) in &claimed {
        let res = process_claimed_schedule_in_tx(&mut tx, sched, ctx_opt.as_ref(), now_utc).await?;
        results.push(res);
    }
    tx.commit().await.map_err(|e| {
        CoreError::new(
            ErrorCode::DatabaseError,
            format!("commit claim_and_dispatch_due_schedules: {e}"),
        )
    })?;
    Ok(results)
}

/// Record a running-time interval into active `after_runtime` schedules for `instance_id` (`JOB-02`).
pub async fn record_instance_runtime_interval(
    repo: &D09Repo,
    instance_id: InstanceId,
    interval_start: DateTime<Utc>,
    interval_end: DateTime<Utc>,
    power_state: InstancePowerState,
    missing_state_gap: bool,
    now_utc: DateTime<Utc>,
) -> CoreResult<Vec<ScheduleRecord>> {
    if interval_end < interval_start {
        return Err(CoreError::new(
            ErrorCode::ValidationError,
            "interval_end must not precede interval_start",
        ));
    }
    let added_secs = if !missing_state_gap && power_state == InstancePowerState::Running {
        (interval_end - interval_start).num_seconds().max(0)
    } else {
        0
    };
    repo.update_after_runtime_progress(instance_id, added_secs, missing_state_gap, now_utc)
        .await
}
