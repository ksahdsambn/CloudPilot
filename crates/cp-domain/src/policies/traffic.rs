//! Task D28: Multi-Tier Traffic Protection Rules Engine (`TRF-02`, `TRF-03`, `NET-03`).
//!
//! Consumes `D07` bucket freshness/missingness and `D08` shared-pool ledger completeness
//! (`PoolLedgerCompleteness::can_trigger_auto_destroy`) with exact `u128` cross-multiplication,
//! validates strictly ascending tiers & stop-then-higher-destroy traps, enforces emergency
//! notification channel prerequisites (`EMERGENCY_CHANNEL_MISSING`), respects cooldown windows,
//! trips circuit-breaker locks with Priority-0 `BreakerEmergencyForceStop` jobs, and handles
//! safe unlock + admin cross-month `controlled_start` with 15-minute monitoring.

use crate::metering::collect::evaluate_staleness;
use crate::metering::core::math::{basis_points_threshold_reached_u128, BASIS_POINTS_DENOMINATOR};
use crate::metering::core::units::{
    aws_plan_tb_to_bytes, gb_to_bytes, gib_to_bytes, tb_to_bytes, tib_to_bytes, unit_to_bytes_i64,
};
use crate::metering::core::window::billing_period_bounds;
use crate::metering::ledger::PoolLedgerCompleteness;
use chrono::{DateTime, Utc};
use cp_core::{
    AccountId, AuthIdentityType, AuthPrincipal, BreakerLockId, BreakerLockStatus, Clock, CoreError,
    CoreResult, ErrorCode, InstanceId, JobId, JobPriorityLane, NotificationSeverity, Role,
    TrafficMetricBucket, TrafficRuleActionMode, TrafficRuleId, TrafficScopeType,
    TrafficSelectionOrder, TrafficTierThresholdKind, TrafficUnit, UserId, UserStatus,
};
use cp_db::repos::d28::{
    emergency_channel_missing_error, BreakerLockRecord, ControlledStartOutcome,
    ControlledStartRecord, ControlledStartRequest, D28Repo, RecordThresholdEventInput,
    TrafficRuleRecord, TrafficRuleTierInput, TripBreakerInput, UpsertTrafficRuleInput,
    SAFETY_POLICY_BREAKER_FORCE_STOP,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::HashSet;
use std::net::IpAddr;
use std::sync::Arc;
use uuid::Uuid;

pub use cp_db::repos::d28::EMERGENCY_CHANNEL_MISSING_CODE;

pub const DEFAULT_COUNTDOWN_MINUTES: i32 = 30;
pub const MAX_COUNTDOWN_MINUTES: i32 = 10_080;
pub const DEFAULT_CONSECUTIVE_REQUIRED: i16 = 3;
pub const MIN_STALE_AFTER_SECONDS: i32 = 300;
pub const DEFAULT_STALE_AFTER_SECONDS: i32 = 900;
pub const CONTROLLED_START_WINDOW_SECONDS: i64 = 900;

/// Built-in recommended tier template (`NET-03` §1):
/// 70%, 85%, 90% notify enabled; 95% stop disabled by default until explicitly selected.
#[must_use]
pub fn default_recommended_tiers() -> Vec<TrafficRuleTierInput> {
    vec![
        TrafficRuleTierInput {
            tier_order: 1,
            threshold_kind: TrafficTierThresholdKind::PercentBps,
            threshold_value: 7_000,
            action_mode: TrafficRuleActionMode::NotifyOnly,
            enabled: true,
            reserve_bytes: None,
            delay_after_stop_minutes: None,
            cooldown_seconds: None,
        },
        TrafficRuleTierInput {
            tier_order: 2,
            threshold_kind: TrafficTierThresholdKind::PercentBps,
            threshold_value: 8_500,
            action_mode: TrafficRuleActionMode::NotifyOnly,
            enabled: true,
            reserve_bytes: None,
            delay_after_stop_minutes: None,
            cooldown_seconds: None,
        },
        TrafficRuleTierInput {
            tier_order: 3,
            threshold_kind: TrafficTierThresholdKind::PercentBps,
            threshold_value: 9_000,
            action_mode: TrafficRuleActionMode::NotifyOnly,
            enabled: true,
            reserve_bytes: None,
            delay_after_stop_minutes: None,
            cooldown_seconds: None,
        },
        TrafficRuleTierInput {
            tier_order: 4,
            threshold_kind: TrafficTierThresholdKind::PercentBps,
            threshold_value: 9_500,
            action_mode: TrafficRuleActionMode::Stop,
            enabled: false,
            reserve_bytes: None,
            delay_after_stop_minutes: None,
            cooldown_seconds: None,
        },
    ]
}

/// Convert explicit decimal/binary traffic units to exact `i64` bytes (`NET-03` §1).
pub fn convert_threshold_to_bytes(value: u64, unit: TrafficUnit) -> CoreResult<i64> {
    if value == 0 {
        return Err(CoreError::new(
            ErrorCode::ValidationError,
            "absolute traffic threshold must be positive",
        ));
    }
    unit_to_bytes_i64(value, unit)
}

/// Re-export exact SI/IEC/AWS plan conversion helpers for callers.
pub fn convert_units_bytes(value: u64, unit: TrafficUnit) -> CoreResult<i64> {
    match unit {
        TrafficUnit::GB => gb_to_bytes(value),
        TrafficUnit::TB => tb_to_bytes(value),
        TrafficUnit::GiB => gib_to_bytes(value),
        TrafficUnit::TiB => tib_to_bytes(value),
        other => unit_to_bytes_i64(value, other),
    }
}

pub fn convert_aws_plan_tb_bytes(tb: u64) -> CoreResult<i64> {
    aws_plan_tb_to_bytes(tb)
}

/// Exact `u128` threshold evaluation (`NET-03` §1).
/// - `PercentBps`: `used * 10_000 >= (quota - reserve) * bps` (returns `Ok(None)` if quota unknown).
/// - `AbsoluteBytes`: `used >= threshold_bytes`.
pub fn evaluate_tier_breached_u128(
    used_bytes: u128,
    quota_bytes: Option<u128>,
    reserve_bytes: u128,
    kind: TrafficTierThresholdKind,
    threshold_value: i64,
) -> CoreResult<Option<bool>> {
    if threshold_value <= 0 {
        return Err(CoreError::new(
            ErrorCode::ValidationError,
            "threshold_value must be positive",
        ));
    }
    match kind {
        TrafficTierThresholdKind::PercentBps => {
            let bps = u32::try_from(threshold_value).map_err(|_| {
                CoreError::new(ErrorCode::ValidationError, "basis_points out of range")
            })?;
            basis_points_threshold_reached_u128(used_bytes, quota_bytes, reserve_bytes, bps)
        }
        TrafficTierThresholdKind::AbsoluteBytes => {
            Ok(Some(used_bytes >= (threshold_value as u128)))
        }
    }
}

/// Effective byte threshold for comparison when quota is known.
fn effective_threshold_bytes_u128(
    kind: TrafficTierThresholdKind,
    threshold_value: i64,
    quota_bytes: Option<u128>,
    reserve_bytes: u128,
) -> CoreResult<Option<u128>> {
    if threshold_value <= 0 {
        return Err(CoreError::new(
            ErrorCode::ValidationError,
            "threshold_value must be positive",
        ));
    }
    match kind {
        TrafficTierThresholdKind::AbsoluteBytes => Ok(Some(threshold_value as u128)),
        TrafficTierThresholdKind::PercentBps => {
            let Some(quota) = quota_bytes else {
                return Ok(None);
            };
            if quota == 0 || reserve_bytes >= quota {
                return Err(CoreError::new(
                    ErrorCode::ValidationError,
                    "quota_bytes must be strictly greater than reserve_bytes",
                ));
            }
            let eff = quota - reserve_bytes;
            let bps = u128::from(threshold_value as u64);
            let prod = eff.checked_mul(bps).ok_or_else(|| {
                CoreError::new(
                    ErrorCode::ValidationError,
                    "effective threshold calculation overflow",
                )
            })?;
            // Smallest integer `used` such that `used * 10000 >= (quota - reserve) * bps`
            Ok(Some(prod.div_ceil(BASIS_POINTS_DENOMINATOR)))
        }
    }
}

/// Validates a multi-tier traffic rule input (`NET-03` §§1, 2, 6):
/// - Non-empty tiers, unique ascending `tier_order >= 1`, positive thresholds, `1..=10000` bps
/// - `0 <= reserve_bytes < quota_bytes` when quota is known
/// - Strictly ascending thresholds across tiers
/// - Rejects stop-then-higher-destroy traps (`Stop` followed by `DestroyNotify`/`SnapshotThenDestroy`)
/// - Enforces `selection_order` + `max_affected_instances` for mutating `User`/`SharedPool` rules
pub fn validate_traffic_rule_input(
    input: &UpsertTrafficRuleInput,
    quota_hint_bytes: Option<i64>,
) -> CoreResult<()> {
    if input.tiers.is_empty() {
        return Err(CoreError::new(
            ErrorCode::ValidationError,
            "traffic rule must include at least one threshold tier",
        ));
    }
    if input.reserve_bytes < 0 {
        return Err(CoreError::new(
            ErrorCode::ValidationError,
            "reserve_bytes must be non-negative",
        ));
    }
    if !(1..=MAX_COUNTDOWN_MINUTES).contains(&input.countdown_minutes) {
        return Err(CoreError::new(
            ErrorCode::ValidationError,
            format!("countdown_minutes must be between 1 and {MAX_COUNTDOWN_MINUTES}"),
        ));
    }
    if input.consecutive_required < 1 {
        return Err(CoreError::new(
            ErrorCode::ValidationError,
            "consecutive_required must be >= 1",
        ));
    }
    if input.stale_after_seconds < MIN_STALE_AFTER_SECONDS {
        return Err(CoreError::new(
            ErrorCode::ValidationError,
            format!("stale_after_seconds must be >= {MIN_STALE_AFTER_SECONDS}"),
        ));
    }
    if let Some(delay) = input.post_stop_destroy_delay_sec {
        if delay < 0 {
            return Err(CoreError::new(
                ErrorCode::ValidationError,
                "post_stop_destroy_delay_sec must be non-negative",
            ));
        }
    }
    if let Some(limit) = input.control_limit_bytes {
        if limit <= 0 {
            return Err(CoreError::new(
                ErrorCode::ValidationError,
                "control_limit_bytes must be positive when specified",
            ));
        }
        if let Some(ceil) = input.admin_ceiling_bytes {
            if limit > ceil {
                return Err(CoreError::new(
                    ErrorCode::Forbidden,
                    "control_limit_bytes cannot exceed admin_ceiling_bytes",
                ));
            }
        }
    }
    if let Some(ceil) = input.admin_ceiling_bytes {
        if ceil <= 0 {
            return Err(CoreError::new(
                ErrorCode::ValidationError,
                "admin_ceiling_bytes must be positive when specified",
            ));
        }
    }

    let known_quota_u128 = input
        .control_limit_bytes
        .or(quota_hint_bytes)
        .filter(|q| *q > 0)
        .map(|q| q as u128);
    if let Some(q) = known_quota_u128 {
        if (input.reserve_bytes as u128) >= q {
            return Err(CoreError::new(
                ErrorCode::ValidationError,
                "reserve_bytes must be strictly less than quota_bytes",
            ));
        }
    }

    let mut seen_orders = HashSet::new();
    let mut sorted_tiers = input.tiers.clone();
    sorted_tiers.sort_by_key(|t| t.tier_order);

    for tier in &sorted_tiers {
        if tier.tier_order < 1 {
            return Err(CoreError::new(
                ErrorCode::ValidationError,
                "tier_order must be >= 1",
            ));
        }
        if !seen_orders.insert(tier.tier_order) {
            return Err(CoreError::new(
                ErrorCode::ValidationError,
                format!("duplicate tier_order: {}", tier.tier_order),
            ));
        }
        if tier.threshold_value <= 0 {
            return Err(CoreError::new(
                ErrorCode::ValidationError,
                "tier threshold_value must be positive",
            ));
        }
        if tier.threshold_kind == TrafficTierThresholdKind::PercentBps
            && !(1..=10_000).contains(&tier.threshold_value)
        {
            return Err(CoreError::new(
                ErrorCode::ValidationError,
                "percent_bps threshold_value must be between 1 and 10000",
            ));
        }
        if let Some(r) = tier.reserve_bytes {
            if r < 0 {
                return Err(CoreError::new(
                    ErrorCode::ValidationError,
                    "tier reserve_bytes must be non-negative",
                ));
            }
            if let Some(q) = known_quota_u128 {
                if (r as u128) >= q {
                    return Err(CoreError::new(
                        ErrorCode::ValidationError,
                        "tier reserve_bytes must be strictly less than quota_bytes",
                    ));
                }
            }
        }
    }

    // Strict ascending check (pair-wise across adjacent tiers in sorted tier_order).
    for pair in sorted_tiers.windows(2) {
        let a = &pair[0];
        let b = &pair[1];
        if a.threshold_kind == b.threshold_kind {
            if a.threshold_value >= b.threshold_value {
                return Err(CoreError::new(
                    ErrorCode::ValidationError,
                    format!(
                        "tier thresholds must be strictly ascending: tier {} ({}) >= tier {} ({})",
                        a.tier_order, a.threshold_value, b.tier_order, b.threshold_value
                    ),
                ));
            }
        } else {
            let eff_a = effective_threshold_bytes_u128(
                a.threshold_kind,
                a.threshold_value,
                known_quota_u128,
                a.reserve_bytes.unwrap_or(input.reserve_bytes) as u128,
            )?;
            let eff_b = effective_threshold_bytes_u128(
                b.threshold_kind,
                b.threshold_value,
                known_quota_u128,
                b.reserve_bytes.unwrap_or(input.reserve_bytes) as u128,
            )?;
            if let (Some(va), Some(vb)) = (eff_a, eff_b) {
                if va >= vb {
                    return Err(CoreError::new(
                        ErrorCode::ValidationError,
                        format!(
                            "mixed-unit tier thresholds must be strictly ascending: tier {} ({va} B) >= tier {} ({vb} B)",
                            a.tier_order, b.tier_order
                        ),
                    ));
                }
            }
        }
    }

    // Stop-then-higher-destroy trap rejection (`NET-03` §6):
    // Once a lower `stop` tier stops the instance, traffic stops growing and a higher-threshold
    // `destroy_notify` / `snapshot_then_destroy` tier can never trigger. Require `stop_then_delay_destroy`.
    let first_stop_idx = sorted_tiers
        .iter()
        .position(|t| t.enabled && t.action_mode == TrafficRuleActionMode::Stop);
    if let Some(stop_idx) = first_stop_idx {
        for later in &sorted_tiers[(stop_idx + 1)..] {
            if later.enabled
                && matches!(
                    later.action_mode,
                    TrafficRuleActionMode::DestroyNotify
                        | TrafficRuleActionMode::SnapshotThenDestroy
                )
            {
                return Err(CoreError::new(
                    ErrorCode::ValidationError,
                    "stop-then-higher-destroy trap rejected: a higher destroy threshold after a stop tier cannot trigger once stopped; use stop_then_delay_destroy instead",
                ));
            }
        }
    }

    // User / SharedPool scope controls (`NET-03` §2): mutating actions require selection_order + max_affected_instances.
    let has_mutating_tier = sorted_tiers.iter().any(|t| {
        t.enabled
            && matches!(
                t.action_mode,
                TrafficRuleActionMode::Stop
                    | TrafficRuleActionMode::DestroyNotify
                    | TrafficRuleActionMode::SnapshotThenDestroy
                    | TrafficRuleActionMode::StopThenDelayDestroy
            )
    });
    if matches!(
        input.scope_type,
        TrafficScopeType::SharedPool | TrafficScopeType::User
    ) && has_mutating_tier
    {
        if input.selection_order.is_none() {
            return Err(CoreError::new(
                ErrorCode::ValidationError,
                "user and shared_pool mutating rules require selection_order",
            ));
        }
        if !input.max_affected_instances.is_some_and(|n| n >= 1) {
            return Err(CoreError::new(
                ErrorCode::ValidationError,
                "user and shared_pool mutating rules require max_affected_instances >= 1",
            ));
        }
    }

    Ok(())
}

/// Candidate instance for shared-pool / user target selection (`NET-03` §2).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PoolTargetCandidate {
    pub instance_id: InstanceId,
    pub used_bytes: u64,
    pub created_at: DateTime<Utc>,
    pub auto_destroy_authorized: bool,
    pub pool_grant_authorized: bool,
    pub destroy_protected: bool,
    pub is_terminal: bool,
}

/// Deterministically selects affected instances respecting exclusions, selection order,
/// `max_affected_instances`, and dual-gate auto-destroy authorization (`NET-03` §§2, 7).
#[must_use]
pub fn select_scope_targets(
    rule: &TrafficRuleRecord,
    candidates: &[PoolTargetCandidate],
    for_auto_destroy: bool,
) -> Vec<InstanceId> {
    let excluded: HashSet<InstanceId> = rule.entity.excluded_instance_ids.iter().copied().collect();
    let mut filtered: Vec<&PoolTargetCandidate> = candidates
        .iter()
        .filter(|c| !c.is_terminal && !excluded.contains(&c.instance_id))
        .filter(|c| {
            if !for_auto_destroy {
                return true;
            }
            if c.destroy_protected || !c.auto_destroy_authorized {
                return false;
            }
            if rule.entity.scope_type == TrafficScopeType::SharedPool {
                c.pool_grant_authorized
            } else {
                true
            }
        })
        .collect();

    match rule
        .entity
        .selection_order
        .unwrap_or(TrafficSelectionOrder::HighestUsage)
    {
        TrafficSelectionOrder::HighestUsage => {
            filtered.sort_by(|a, b| {
                b.used_bytes
                    .cmp(&a.used_bytes)
                    .then_with(|| a.instance_id.0.cmp(&b.instance_id.0))
            });
        }
        TrafficSelectionOrder::LowestUsage => {
            filtered.sort_by(|a, b| {
                a.used_bytes
                    .cmp(&b.used_bytes)
                    .then_with(|| a.instance_id.0.cmp(&b.instance_id.0))
            });
        }
        TrafficSelectionOrder::NewestFirst => {
            filtered.sort_by(|a, b| {
                b.created_at
                    .cmp(&a.created_at)
                    .then_with(|| a.instance_id.0.cmp(&b.instance_id.0))
            });
        }
        TrafficSelectionOrder::OldestFirst => {
            filtered.sort_by(|a, b| {
                a.created_at
                    .cmp(&b.created_at)
                    .then_with(|| a.instance_id.0.cmp(&b.instance_id.0))
            });
        }
    }

    let cap = rule
        .entity
        .max_affected_instances
        .map(|n| n.max(0) as usize)
        .unwrap_or(usize::MAX);
    filtered
        .into_iter()
        .take(cap)
        .map(|c| c.instance_id)
        .collect()
}

/// Evaluation input combining `D07` bucket freshness + `D08` ledger completeness.
#[derive(Clone, Debug)]
pub struct PolicyEvaluationContext {
    pub scope_type: TrafficScopeType,
    pub scope_id: String,
    pub instance_id: Option<InstanceId>,
    pub tenant_user_id: Option<UserId>,
    pub cloud_account_id: AccountId,
    pub resource_generation: Option<i64>,
    pub used_bytes: u64,
    pub quota_bytes: Option<u64>,
    pub ledger_completeness: PoolLedgerCompleteness,
    pub unverified_bytes: i64,
    pub latest_bucket: Option<TrafficMetricBucket>,
    pub previous_confirmed_bucket_end: Option<DateTime<Utc>>,
    pub previous_consecutive_confirmations: i16,
    pub instance_created_at: DateTime<Utc>,
    pub has_collection_gaps: bool,
    pub auto_destroy_authorized: bool,
    pub pool_grant_authorized: bool,
    pub destroy_protected: bool,
    pub manual_lock: bool,
    pub enable_rotate_ip_on_warn_or_stop: bool,
    pub cooldown_seconds: i64,
    pub request_id: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TrafficEvaluatedAction {
    Notify {
        tier_orders: Vec<i16>,
        severity: NotificationSeverity,
        merged: bool,
    },
    Throttle {
        tier_order: i16,
        accelerate_collection: bool,
        block_create_on_exceed: bool,
    },
    Stop {
        tier_order: i16,
        safety_policy: String,
        priority_lane: JobPriorityLane,
        breaker_lock_id: Uuid,
        job_id: Option<Uuid>,
    },
    RotateIp {
        tier_order: i16,
        priority_lane: JobPriorityLane,
    },
    DestroyCountdown {
        tier_order: i16,
        action_mode: TrafficRuleActionMode,
        snapshot_before_destroy: bool,
        post_stop_delay_sec: Option<i32>,
        countdown_minutes: i32,
        consecutive_confirmations: i16,
    },
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PolicyEvaluationOutcome {
    pub stale: bool,
    pub valid_new_sample: bool,
    pub duplicate_bucket_ignored: bool,
    pub consecutive_confirmations: i16,
    pub last_confirmed_bucket_end: Option<DateTime<Utc>>,
    pub can_auto_destroy: bool,
    pub auto_destroy_blocked_reason: Option<String>,
    pub cooldown_suppressed_tiers: Vec<i16>,
    pub deduplicated_tiers: Vec<i16>,
    pub triggered_actions: Vec<TrafficEvaluatedAction>,
}

#[derive(Clone, Debug)]
pub struct SafeUnlockRequest {
    pub reason: String,
    pub new_control_limit_bytes: Option<i64>,
    pub threshold_adjusted: bool,
    pub request_id: Option<String>,
    pub source_ip: Option<IpAddr>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ControlledStartEvalResult {
    VerifiedCleared {
        breaker: BreakerLockRecord,
    },
    MonitoringPending {
        deadline_at: DateTime<Utc>,
    },
    ReStoppedThresholdBreached {
        breaker: BreakerLockRecord,
        job_id: Option<JobId>,
    },
    ReStoppedTimeoutMissingSample {
        breaker: BreakerLockRecord,
        job_id: Option<JobId>,
    },
}

#[derive(Clone)]
pub struct TrafficPolicyService {
    repo: D28Repo,
    clock: Arc<dyn Clock>,
}

impl std::fmt::Debug for TrafficPolicyService {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TrafficPolicyService").finish()
    }
}

impl TrafficPolicyService {
    #[must_use]
    pub fn new(repo: D28Repo, clock: Arc<dyn Clock>) -> Self {
        Self { repo, clock }
    }

    #[must_use]
    pub fn repo(&self) -> &D28Repo {
        &self.repo
    }

    #[must_use]
    pub fn clock(&self) -> &Arc<dyn Clock> {
        &self.clock
    }

    pub async fn create_rule(
        &self,
        principal: &AuthPrincipal,
        input: &UpsertTrafficRuleInput,
        quota_hint_bytes: Option<i64>,
        request_id: Option<&str>,
        source_ip: Option<IpAddr>,
    ) -> CoreResult<TrafficRuleRecord> {
        validate_traffic_rule_input(input, quota_hint_bytes)?;
        self.repo
            .create_rule(
                principal,
                input,
                request_id,
                source_ip,
                self.clock.now_utc(),
            )
            .await
    }

    pub async fn update_rule(
        &self,
        principal: &AuthPrincipal,
        id: TrafficRuleId,
        input: &UpsertTrafficRuleInput,
        quota_hint_bytes: Option<i64>,
        request_id: Option<&str>,
        source_ip: Option<IpAddr>,
    ) -> CoreResult<Option<TrafficRuleRecord>> {
        validate_traffic_rule_input(input, quota_hint_bytes)?;
        self.repo
            .update_rule(
                principal,
                id,
                input,
                request_id,
                source_ip,
                self.clock.now_utc(),
            )
            .await
    }

    pub async fn delete_rule(
        &self,
        principal: &AuthPrincipal,
        id: TrafficRuleId,
        request_id: Option<&str>,
        source_ip: Option<IpAddr>,
    ) -> CoreResult<bool> {
        self.repo
            .delete_rule(principal, id, request_id, source_ip, self.clock.now_utc())
            .await
    }

    /// Evaluates all tiers of a traffic rule against `D07` freshness/missingness + `D08` ledger,
    /// enforcing cooldown windows, deduplication, merged alerts, `BreakerEmergencyForceStop`, and
    /// dual-gated `DestroyCountdown` (`TRF-02`, `TRF-03`, `NET-03`).
    pub async fn evaluate_policy(
        &self,
        rule: &TrafficRuleRecord,
        ctx: &PolicyEvaluationContext,
    ) -> CoreResult<PolicyEvaluationOutcome> {
        let now = self.clock.now_utc();
        let period = billing_period_bounds(now);
        let period_month = period.start_utc.date_naive();
        let effective_quota_u64 = rule
            .entity
            .control_limit_bytes
            .filter(|v| *v > 0)
            .map(|v| v as u64)
            .or(ctx.quota_bytes);
        let effective_quota_u128 = effective_quota_u64.map(u128::from);

        let coverage_end = ctx.latest_bucket.as_ref().map(|b| b.bucket_end);
        let stale = evaluate_staleness(
            coverage_end,
            None,
            ctx.instance_created_at,
            ctx.has_collection_gaps,
            now,
            i64::from(rule.entity.stale_after_seconds),
        );

        let mut valid_new_sample = false;
        let mut duplicate_bucket_ignored = false;
        let mut consecutive_confirmations = ctx.previous_consecutive_confirmations;
        let mut last_confirmed_bucket_end = ctx.previous_confirmed_bucket_end;

        let mut sorted_tiers = rule.entity.tiers.clone();
        sorted_tiers.sort_by_key(|t| t.tier_order);

        let mut breached_tiers = Vec::new();
        for tier in &sorted_tiers {
            if !tier.enabled {
                continue;
            }
            let reached = evaluate_tier_breached_u128(
                u128::from(ctx.used_bytes),
                effective_quota_u128,
                u128::from(rule.entity.reserve_bytes.max(0) as u64),
                tier.threshold_kind,
                tier.threshold_value,
            )?;
            if reached == Some(true) {
                breached_tiers.push(tier.clone());
            }
        }

        let has_stop_or_destroy_breach = breached_tiers
            .iter()
            .any(|t| !matches!(t.action_mode, TrafficRuleActionMode::NotifyOnly));

        // Update streak strictly from complete `Valid` non-duplicate consecutive buckets (`NET-03` §4).
        if let Some(ref bucket) = ctx.latest_bucket {
            if !stale && bucket.is_complete_valid() {
                if ctx.previous_confirmed_bucket_end == Some(bucket.bucket_end) {
                    duplicate_bucket_ignored = true;
                } else {
                    valid_new_sample = true;
                    last_confirmed_bucket_end = Some(bucket.bucket_end);
                    if has_stop_or_destroy_breach {
                        let is_consecutive = match ctx.previous_confirmed_bucket_end {
                            None => true,
                            Some(prev_end) => bucket.bucket_start == prev_end,
                        };
                        if is_consecutive {
                            consecutive_confirmations = consecutive_confirmations.saturating_add(1);
                        } else {
                            consecutive_confirmations = 1;
                        }
                    } else {
                        consecutive_confirmations = 0;
                    }
                }
            } else {
                // Missing/partial/stale bucket never advances streak!
                if !bucket.is_complete_valid() {
                    consecutive_confirmations = 0;
                }
            }
        }

        // Check D08 ledger completeness + unverified bytes + emergency channel for auto-destroy.
        let mut can_auto_destroy = ctx.ledger_completeness.can_trigger_auto_destroy()
            && ctx.unverified_bytes == 0
            && !stale;
        let mut auto_destroy_blocked_reason =
            if !ctx.ledger_completeness.can_trigger_auto_destroy() || ctx.unverified_bytes > 0 {
                Some("ledger_incomplete_or_estimated".to_string())
            } else if stale {
                Some("metrics_stale".to_string())
            } else if ctx.destroy_protected {
                can_auto_destroy = false;
                Some("protection_locked".to_string())
            } else if !ctx.auto_destroy_authorized {
                can_auto_destroy = false;
                Some("auto_destroy_not_authorized".to_string())
            } else if rule.entity.scope_type == TrafficScopeType::SharedPool
                && !ctx.pool_grant_authorized
            {
                can_auto_destroy = false;
                Some("pool_auto_destroy_grant_missing".to_string())
            } else {
                None
            };

        let mut triggered_actions = Vec::new();
        let mut cooldown_suppressed_tiers = Vec::new();
        let mut deduplicated_tiers = Vec::new();

        if !rule.entity.enabled || breached_tiers.is_empty() {
            return Ok(PolicyEvaluationOutcome {
                stale,
                valid_new_sample,
                duplicate_bucket_ignored,
                consecutive_confirmations,
                last_confirmed_bucket_end,
                can_auto_destroy,
                auto_destroy_blocked_reason,
                cooldown_suppressed_tiers,
                deduplicated_tiers,
                triggered_actions,
            });
        }

        // 1. Evaluate NotifyOnly tiers (merge multiple crossed notify tiers into a single alert!).
        let mut notify_orders_to_emit = Vec::new();
        for tier in breached_tiers
            .iter()
            .filter(|t| t.action_mode == TrafficRuleActionMode::NotifyOnly)
        {
            let level_key = if tier.tier_order >= 3 {
                "critical"
            } else {
                "warn"
            };
            let tier_level = format!("{level_key}_t{}", tier.tier_order);
            let gate = self
                .check_and_record_cooldown_event(
                    ctx,
                    rule,
                    period_month,
                    if level_key == "critical" {
                        "critical"
                    } else {
                        "warn"
                    },
                    &tier_level,
                    tier.threshold_value,
                    effective_quota_u64,
                    now,
                )
                .await?;
            match gate {
                CooldownGate::Triggered => notify_orders_to_emit.push(tier.tier_order),
                CooldownGate::InCooldown => cooldown_suppressed_tiers.push(tier.tier_order),
                CooldownGate::Deduplicated => deduplicated_tiers.push(tier.tier_order),
            }
        }
        if !notify_orders_to_emit.is_empty() {
            let severity = if notify_orders_to_emit.len() > 1
                || notify_orders_to_emit.iter().any(|&o| o >= 3)
            {
                NotificationSeverity::High
            } else {
                NotificationSeverity::Warning
            };
            let merged = notify_orders_to_emit.len() > 1;
            triggered_actions.push(TrafficEvaluatedAction::Notify {
                tier_orders: notify_orders_to_emit,
                severity,
                merged,
            });
        }

        // 2. Throttle signal (`accelerate_collection` / `block_create_on_exceed`) when any tier breaches.
        if (rule.entity.accelerate_collection || rule.entity.block_create_on_exceed)
            && !breached_tiers.is_empty()
        {
            let top_order = breached_tiers.last().map_or(1, |t| t.tier_order);
            triggered_actions.push(TrafficEvaluatedAction::Throttle {
                tier_order: top_order,
                accelerate_collection: rule.entity.accelerate_collection,
                block_create_on_exceed: rule.entity.block_create_on_exceed,
            });
        }

        // 3. Optional IP rotation trigger when enabled and no Tier 1-3 locks block it.
        if ctx.enable_rotate_ip_on_warn_or_stop
            && !ctx.manual_lock
            && breached_tiers
                .iter()
                .any(|t| t.action_mode == TrafficRuleActionMode::NotifyOnly)
        {
            let tier_order = breached_tiers[0].tier_order;
            if matches!(
                self.check_and_record_cooldown_event(
                    ctx,
                    rule,
                    period_month,
                    "warn",
                    &format!("rotate_ip_t{tier_order}"),
                    breached_tiers[0].threshold_value,
                    effective_quota_u64,
                    now,
                )
                .await?,
                CooldownGate::Triggered
            ) {
                triggered_actions.push(TrafficEvaluatedAction::RotateIp {
                    tier_order,
                    priority_lane: JobPriorityLane::Scheduled,
                });
            }
        }

        // 4. Stop tiers -> trip circuit_breaker_locks + enqueue Priority-0 BreakerEmergencyForceStop!
        for tier in breached_tiers
            .iter()
            .filter(|t| t.action_mode == TrafficRuleActionMode::Stop)
        {
            // Do not trip stop on stale/missing data if consecutive_required > 0 without valid data.
            if stale && ctx.latest_bucket.is_some() {
                continue;
            }
            let gate = self
                .check_and_record_cooldown_event(
                    ctx,
                    rule,
                    period_month,
                    "breaker_trip",
                    &format!("breaker_trip_t{}", tier.tier_order),
                    tier.threshold_value,
                    effective_quota_u64,
                    now,
                )
                .await?;
            match gate {
                CooldownGate::Triggered => {
                    let thr_bytes = effective_threshold_bytes_u128(
                        tier.threshold_kind,
                        tier.threshold_value,
                        effective_quota_u128,
                        rule.entity.reserve_bytes.max(0) as u128,
                    )?
                    .and_then(|v| i64::try_from(v).ok())
                    .unwrap_or(tier.threshold_value);

                    let (breaker, job_id) = self
                        .repo
                        .trip_breaker_lock(&TripBreakerInput {
                            scope_type: match rule.entity.scope_type {
                                TrafficScopeType::Instance => "instance".to_string(),
                                TrafficScopeType::User => "user_monthly".to_string(),
                                TrafficScopeType::SharedPool => "shared_pool".to_string(),
                            },
                            instance_id: ctx.instance_id,
                            tenant_user_id: ctx.tenant_user_id,
                            cloud_account_id: ctx.cloud_account_id,
                            resource_generation: ctx.resource_generation,
                            billing_period_month: period_month,
                            consecutive_confirmations,
                            last_confirmed_bucket_end,
                            evidence_sealed: json!({
                                "rule_id": rule.entity.id.0,
                                "tier_order": tier.tier_order,
                                "reason": "traffic_stop_threshold_breached",
                                "used_bytes": ctx.used_bytes,
                                "threshold_bytes": thr_bytes,
                                "quota_bytes": effective_quota_u64,
                                "policy_version": rule.entity.policy_version,
                            }),
                            tripped_at: now,
                            enqueue_force_stop: ctx.instance_id.is_some(),
                            rule_id: Some(rule.entity.id),
                            policy_version: Some(rule.entity.policy_version),
                            request_id: ctx.request_id.clone(),
                        })
                        .await?;

                    triggered_actions.push(TrafficEvaluatedAction::Stop {
                        tier_order: tier.tier_order,
                        safety_policy: SAFETY_POLICY_BREAKER_FORCE_STOP.to_string(),
                        priority_lane: JobPriorityLane::ProtectionCritical,
                        breaker_lock_id: breaker.id.0,
                        job_id: job_id.map(|j| j.0),
                    });
                }
                CooldownGate::InCooldown => cooldown_suppressed_tiers.push(tier.tier_order),
                CooldownGate::Deduplicated => deduplicated_tiers.push(tier.tier_order),
            }
        }

        // 5. Auto-Destroy tiers (`DestroyNotify`, `SnapshotThenDestroy`, `StopThenDelayDestroy`).
        for tier in breached_tiers.iter().filter(|t| {
            matches!(
                t.action_mode,
                TrafficRuleActionMode::DestroyNotify
                    | TrafficRuleActionMode::SnapshotThenDestroy
                    | TrafficRuleActionMode::StopThenDelayDestroy
            )
        }) {
            if !can_auto_destroy {
                continue;
            }
            // Enforce consecutive valid distinct samples (`NET-03` §4, default 3).
            if consecutive_confirmations < rule.entity.consecutive_required {
                auto_destroy_blocked_reason = Some(format!(
                    "insufficient_consecutive_valid_samples:{}/{}",
                    consecutive_confirmations, rule.entity.consecutive_required
                ));
                can_auto_destroy = false;
                continue;
            }

            // Enforce emergency critical notification channel right before countdown trigger.
            let channel_owner = match rule.entity.scope_type {
                TrafficScopeType::SharedPool => None,
                TrafficScopeType::Instance | TrafficScopeType::User => ctx.tenant_user_id,
            };
            if !self
                .repo
                .has_enabled_critical_channel(channel_owner)
                .await?
            {
                return Err(emergency_channel_missing_error());
            }

            let db_level = if tier.action_mode == TrafficRuleActionMode::StopThenDelayDestroy {
                "post_stop_destroy"
            } else {
                "critical"
            };
            let gate = self
                .check_and_record_cooldown_event(
                    ctx,
                    rule,
                    period_month,
                    db_level,
                    &format!("destroy_t{}", tier.tier_order),
                    tier.threshold_value,
                    effective_quota_u64,
                    now,
                )
                .await?;
            match gate {
                CooldownGate::Triggered => {
                    triggered_actions.push(TrafficEvaluatedAction::DestroyCountdown {
                        tier_order: tier.tier_order,
                        action_mode: tier.action_mode,
                        snapshot_before_destroy: rule.entity.snapshot_before_destroy
                            || tier.action_mode == TrafficRuleActionMode::SnapshotThenDestroy,
                        post_stop_delay_sec: rule.entity.post_stop_destroy_delay_sec,
                        countdown_minutes: rule.entity.countdown_minutes,
                        consecutive_confirmations,
                    });
                }
                CooldownGate::InCooldown => cooldown_suppressed_tiers.push(tier.tier_order),
                CooldownGate::Deduplicated => deduplicated_tiers.push(tier.tier_order),
            }
        }

        Ok(PolicyEvaluationOutcome {
            stale,
            valid_new_sample,
            duplicate_bucket_ignored,
            consecutive_confirmations,
            last_confirmed_bucket_end,
            can_auto_destroy,
            auto_destroy_blocked_reason,
            cooldown_suppressed_tiers,
            deduplicated_tiers,
            triggered_actions,
        })
    }

    #[allow(clippy::too_many_arguments)]
    async fn check_and_record_cooldown_event(
        &self,
        ctx: &PolicyEvaluationContext,
        rule: &TrafficRuleRecord,
        billing_month: chrono::NaiveDate,
        db_rule_level: &str,
        logical_key: &str,
        threshold_value: i64,
        quota_bytes: Option<u64>,
        now: DateTime<Utc>,
    ) -> CoreResult<CooldownGate> {
        let scope_id = format!("{}:{logical_key}", ctx.scope_id);
        let scope_type_db = match ctx.scope_type {
            TrafficScopeType::Instance => "instance",
            TrafficScopeType::User => "user",
            TrafficScopeType::SharedPool => "shared_pool",
        };

        let latest = self
            .repo
            .get_latest_threshold_event(scope_type_db, &scope_id, billing_month, db_rule_level)
            .await?;

        let next_gen = if let Some(prev) = latest {
            if ctx.cooldown_seconds <= 0 {
                // One-shot per period + policy_version when no cooldown window is configured.
                if prev.policy_version == rule.entity.policy_version {
                    return Ok(CooldownGate::Deduplicated);
                }
                prev.event_generation + 1
            } else {
                let elapsed = (now - prev.created_at).num_seconds();
                if elapsed < ctx.cooldown_seconds {
                    return Ok(CooldownGate::InCooldown);
                }
                prev.event_generation + 1
            }
        } else {
            1
        };

        let inserted = self
            .repo
            .record_threshold_event_if_new(&RecordThresholdEventInput {
                scope_type: scope_type_db.to_string(),
                scope_id,
                tenant_user_id: ctx.tenant_user_id,
                cloud_account_id: Some(ctx.cloud_account_id),
                billing_period_month: billing_month,
                rule_level: db_rule_level.to_string(),
                event_generation: next_gen,
                policy_version: rule.entity.policy_version,
                measured_bytes: i64::try_from(ctx.used_bytes).ok(),
                limit_bytes: quota_bytes
                    .and_then(|q| i64::try_from(q).ok())
                    .or(Some(threshold_value)),
                evidence_json: json!({
                    "rule_id": rule.entity.id.0,
                    "logical_key": logical_key,
                    "cooldown_seconds": ctx.cooldown_seconds,
                    "triggered_at": now,
                }),
                triggered_at: now,
            })
            .await?;

        if inserted.is_some() {
            Ok(CooldownGate::Triggered)
        } else {
            Ok(CooldownGate::Deduplicated)
        }
    }

    /// Detects external cloud `running` state on an `Active` breaker lock and transitions to
    /// `ReStopping` + Priority-0 `stop_instance` (`TB-02`).
    pub async fn handle_external_start_observed(
        &self,
        lock_id: BreakerLockId,
    ) -> CoreResult<Option<(BreakerLockRecord, Option<JobId>)>> {
        let Some(lock) = self.repo.get_breaker_lock_system(lock_id).await? else {
            return Ok(None);
        };
        if lock.lock_status != BreakerLockStatus::Active {
            return Ok(None);
        }
        let Some(inst_id) = lock.instance_id else {
            return Ok(None);
        };
        let Some(inst) = self.repo.get_instance_policy_context(inst_id).await? else {
            return Ok(None);
        };
        if inst.power_state != "running" {
            return Ok(None);
        }

        let res = self
            .repo
            .transition_to_re_stopping(
                lock_id,
                lock.version,
                "external_start_detected_while_breaker_active",
                "traffic_breaker.external_start_restopped",
                self.clock.now_utc(),
            )
            .await?;
        Ok(Some(res))
    }

    /// Safely unlocks a circuit-breaker lock (`NET-03` §3, `TB-03`, `TB-04`):
    /// Requires EITHER:
    /// 1. New UTC billing period with a complete `Valid` non-stale sample below threshold, OR
    /// 2. Authorized threshold increase (respecting `admin_ceiling_bytes`) + valid non-stale sample below new threshold.
    ///
    /// Preserves any independent Tier-3 `manual_lock` / `maintenance_locks`.
    pub async fn safe_unlock_breaker(
        &self,
        principal: &AuthPrincipal,
        lock_id: BreakerLockId,
        req: &SafeUnlockRequest,
    ) -> CoreResult<BreakerLockRecord> {
        let now = self.clock.now_utc();
        let current_period = billing_period_bounds(now);

        let lock = self
            .repo
            .get_breaker_lock(principal, lock_id)
            .await?
            .ok_or_else(|| CoreError::new(ErrorCode::NotFound, "Breaker lock not found"))?;

        if !principal.role.is_super_admin() && lock.tenant_user_id != Some(principal.user_id) {
            return Err(CoreError::new(
                ErrorCode::Forbidden,
                "cannot release breaker lock owned by another user",
            ));
        }

        if matches!(
            lock.lock_status,
            BreakerLockStatus::Released | BreakerLockStatus::Clear
        ) {
            return Err(CoreError::new(
                ErrorCode::ResourceConflict,
                "breaker lock is already released or clear",
            ));
        }

        let inst_id = lock.instance_id.ok_or_else(|| {
            CoreError::new(
                ErrorCode::ValidationError,
                "breaker unlock requires an instance-bound lock",
            )
        })?;
        let inst = self
            .repo
            .get_instance_policy_context(inst_id)
            .await?
            .ok_or_else(|| CoreError::new(ErrorCode::NotFound, "Target instance not found"))?;

        // Resolve associated rule if recorded in evidence_sealed.
        let rule = lock
            .evidence_sealed
            .get("rule_id")
            .and_then(|v| v.as_str())
            .and_then(|s| Uuid::parse_str(s).ok())
            .map(TrafficRuleId);
        let rule_rec = if let Some(rid) = rule {
            self.repo.get_rule_system(rid).await?
        } else {
            None
        };

        // Check admin ceiling non-relaxation if threshold adjustment is claimed.
        if let Some(new_limit) = req.new_control_limit_bytes {
            if new_limit <= 0 {
                return Err(CoreError::new(
                    ErrorCode::ValidationError,
                    "new_control_limit_bytes must be positive",
                ));
            }
            if let Some(ref rr) = rule_rec {
                if let Some(ceil) = rr.entity.admin_ceiling_bytes {
                    if new_limit > ceil && !principal.role.is_super_admin() {
                        return Err(CoreError::new(
                            ErrorCode::Forbidden,
                            "cannot unlock breaker by raising control_limit_bytes above admin_ceiling_bytes",
                        ));
                    }
                }
            }
        }

        let current_month = current_period.start_utc.date_naive();
        let cross_month = current_month > lock.billing_period_month;
        let stale_after = rule_rec
            .as_ref()
            .map_or(i64::from(DEFAULT_STALE_AFTER_SECONDS), |r| {
                i64::from(r.entity.stale_after_seconds)
            });

        let summary = self
            .repo
            .get_monthly_valid_traffic_summary(inst_id, inst.resource_generation, current_month)
            .await?;

        let Some(summary) = summary else {
            return Err(CoreError::new(
                ErrorCode::ResourceConflict,
                "cannot release breaker lock without a complete valid sample in the current UTC billing period (use controlled-start for cross-month stopped instances)",
            ));
        };

        let is_stale = (now - summary.latest_bucket_end).num_seconds() > stale_after;
        if is_stale {
            return Err(CoreError::new(
                ErrorCode::ResourceConflict,
                "cannot release breaker lock while latest valid traffic sample is stale",
            ));
        }

        let cumulative_used = summary
            .cumulative_known_bytes
            .max(summary.cumulative_valid_bytes)
            .max(0) as u64;
        let effective_used = if cross_month {
            cumulative_used
        } else {
            cumulative_used.max(lock.evidence_used_bytes().max(0) as u64)
        };

        let old_tripped_threshold = lock.evidence_threshold_bytes().max(0) as u64;
        let sealed_quota = lock
            .evidence_sealed
            .get("quota_bytes")
            .and_then(Value::as_i64);
        let sealed_policy_version = lock
            .evidence_sealed
            .get("policy_version")
            .and_then(Value::as_i64);

        let effective_threshold = if let Some(new_limit) = req.new_control_limit_bytes {
            if let Some(ref rr) = rule_rec {
                resolve_rule_stop_threshold_bytes(rr, Some(new_limit), sealed_quota)?
                    .or(Some(new_limit as u64))
            } else {
                Some(new_limit as u64)
            }
        } else if let Some(ref rr) = rule_rec {
            resolve_rule_stop_threshold_bytes(rr, None, sealed_quota)?.or({
                if old_tripped_threshold > 0 {
                    Some(old_tripped_threshold)
                } else {
                    None
                }
            })
        } else if old_tripped_threshold > 0 {
            Some(old_tripped_threshold)
        } else {
            None
        };

        if !cross_month {
            if !req.threshold_adjusted && req.new_control_limit_bytes.is_none() {
                return Err(CoreError::new(
                    ErrorCode::ResourceConflict,
                    "same-month breaker unlock requires an authorized threshold increase and refreshed valid sample",
                ));
            }
            let Some(new_thr) = effective_threshold else {
                return Err(CoreError::new(
                    ErrorCode::ResourceConflict,
                    "same-month breaker unlock requires a verifiable raised stop threshold",
                ));
            };
            let increased_vs_tripped = old_tripped_threshold > 0 && new_thr > old_tripped_threshold;
            let increased_via_policy_version = req.new_control_limit_bytes.is_none()
                && old_tripped_threshold == 0
                && rule_rec.as_ref().is_some_and(|rr| {
                    sealed_policy_version.is_some_and(|pv| rr.entity.policy_version > pv)
                });
            if !increased_vs_tripped && !increased_via_policy_version {
                return Err(CoreError::new(
                    ErrorCode::ResourceConflict,
                    "same-month breaker unlock rejected: stop threshold has not been raised above the tripped threshold",
                ));
            }
        }

        if let Some(thr) = effective_threshold {
            if effective_used >= thr {
                return Err(CoreError::new(
                    ErrorCode::ResourceConflict,
                    "cannot release breaker lock because cumulative monthly traffic still meets or exceeds stop threshold",
                ));
            }
        }

        let reason = if req.reason.trim().is_empty() {
            if cross_month {
                "new_billing_period_valid_sample_verified".to_string()
            } else {
                "threshold_increased_and_refreshed_sample_verified".to_string()
            }
        } else {
            req.reason.trim().to_string()
        };

        self.repo
            .release_breaker_lock(
                principal,
                lock_id,
                BreakerLockStatus::Released,
                &reason,
                req.request_id.as_deref(),
                req.source_ip,
                now,
            )
            .await
    }

    /// Issues an admin-only cross-month `controlled_start` permit (`Active` -> `ControlledStartPending`)
    /// when a stopped instance lacks valid new-month samples (`NET-03` §3, `TB-05`).
    pub async fn issue_controlled_start(
        &self,
        principal: &AuthPrincipal,
        lock_id: BreakerLockId,
        reason: &str,
        request_id: Option<&str>,
        source_ip: Option<IpAddr>,
    ) -> CoreResult<ControlledStartOutcome> {
        if !principal.role.is_super_admin() {
            return Err(CoreError::new(
                ErrorCode::Forbidden,
                "only super_admin may issue controlled_start permits",
            ));
        }
        let now = self.clock.now_utc();
        let current_period = billing_period_bounds(now);
        let current_month = current_period.start_utc.date_naive();

        let lock = self
            .repo
            .get_breaker_lock_system(lock_id)
            .await?
            .ok_or_else(|| CoreError::new(ErrorCode::NotFound, "Breaker lock not found"))?;
        let inst_id = lock.instance_id.ok_or_else(|| {
            CoreError::new(
                ErrorCode::ValidationError,
                "controlled_start requires an instance-bound breaker lock",
            )
        })?;
        let inst = self
            .repo
            .get_instance_policy_context(inst_id)
            .await?
            .ok_or_else(|| CoreError::new(ErrorCode::NotFound, "Target instance not found"))?;

        // Ensure no valid new-month sample already arrived (otherwise use safe unlock or reject).
        if let Some(summary) = self
            .repo
            .get_monthly_valid_traffic_summary(inst_id, inst.resource_generation, current_month)
            .await?
        {
            let used = summary
                .cumulative_known_bytes
                .max(summary.cumulative_valid_bytes);
            let thr = lock.evidence_threshold_bytes();
            if thr > 0 && used >= thr {
                return Err(CoreError::new(
                    ErrorCode::ResourceConflict,
                    "new billing period already has a valid sample exceeding threshold",
                ));
            }
            return Err(CoreError::new(
                ErrorCode::ResourceConflict,
                "new billing period already has a valid sample; use normal breaker release",
            ));
        }

        self.repo
            .issue_controlled_start(
                principal,
                lock_id,
                &ControlledStartRequest {
                    reason: if reason.trim().is_empty() {
                        "cross_month_controlled_start_permit".to_string()
                    } else {
                        reason.trim().to_string()
                    },
                    target_billing_month: current_month,
                    request_id: request_id.map(ToString::to_string),
                    source_ip,
                },
                now,
            )
            .await
    }

    pub async fn activate_controlled_start_monitoring(
        &self,
        lock_id: BreakerLockId,
        permit_id: Uuid,
    ) -> CoreResult<BreakerLockRecord> {
        self.repo
            .activate_controlled_start_monitoring(lock_id, permit_id, self.clock.now_utc())
            .await
    }

    /// Evaluates the 15-minute (`900s`) `ControlledStartMonitoring` window (`TB-07`, `TB-08`):
    /// - Valid complete new-month sample below threshold before deadline -> `Clear` (breaker unlocked)
    /// - Valid sample breaching threshold OR deadline elapsed with missing/partial/stale sample ->
    ///   `ReStopping` + Priority-0 `stop_instance` (`breaker_emergency_force_stop`).
    pub async fn evaluate_controlled_start_window(
        &self,
        lock_id: BreakerLockId,
        current_month_used_bytes: u64,
        stop_threshold_bytes: Option<u64>,
    ) -> CoreResult<ControlledStartEvalResult> {
        let now = self.clock.now_utc();
        let lock = self
            .repo
            .get_breaker_lock_system(lock_id)
            .await?
            .ok_or_else(|| CoreError::new(ErrorCode::NotFound, "Breaker lock not found"))?;

        if lock.lock_status != BreakerLockStatus::ControlledStartMonitoring {
            return Err(CoreError::new(
                ErrorCode::ResourceConflict,
                "breaker lock is not in controlled_start_monitoring state",
            ));
        }
        let permit: ControlledStartRecord = lock.controlled_start_record().ok_or_else(|| {
            CoreError::new(
                ErrorCode::ResourceConflict,
                "missing controlled_start permit metadata",
            )
        })?;
        let deadline = permit.check_deadline_at.ok_or_else(|| {
            CoreError::new(
                ErrorCode::ResourceConflict,
                "controlled_start monitoring deadline missing",
            )
        })?;

        let summary = self
            .repo
            .get_monthly_valid_traffic_summary(
                permit.instance_id,
                permit.resource_generation,
                permit.target_billing_month,
            )
            .await?;

        if let Some(summary) = summary {
            let bucket_after_start = permit
                .started_at
                .is_none_or(|st| summary.latest_bucket_end >= st);
            if bucket_after_start {
                let effective_used = current_month_used_bytes.max(
                    summary
                        .cumulative_known_bytes
                        .max(summary.cumulative_valid_bytes)
                        .max(0) as u64,
                );
                if let Some(thr) = stop_threshold_bytes {
                    if effective_used >= thr {
                        let (breaker, job_id) = self
                            .repo
                            .transition_to_re_stopping(
                                lock_id,
                                lock.version,
                                "controlled_start_new_sample_breached_threshold",
                                "traffic_breaker.controlled_start_failed_restop",
                                now,
                            )
                            .await?;
                        return Ok(ControlledStartEvalResult::ReStoppedThresholdBreached {
                            breaker,
                            job_id,
                        });
                    }
                }

                if now <= deadline {
                    let system_actor = AuthPrincipal {
                        user_id: permit.issued_by_user_id,
                        external_id: Uuid::nil(),
                        username: "system-breaker-monitor".to_string(),
                        role: Role::SuperAdmin,
                        status: UserStatus::Active,
                        token_version: 1,
                        identity_type: AuthIdentityType::System,
                        session_id: None,
                        api_token_id: None,
                        scopes: vec!["*".to_string()],
                        iana_timezone: "UTC".to_string(),
                        mfa_verified: true,
                        last_reauth_at: Some(now),
                    };
                    let cleared = self
                        .repo
                        .release_breaker_lock(
                            &system_actor,
                            lock_id,
                            BreakerLockStatus::Clear,
                            "controlled_start_verified_cleared",
                            None,
                            None,
                            now,
                        )
                        .await?;
                    return Ok(ControlledStartEvalResult::VerifiedCleared { breaker: cleared });
                }
            }
        }

        if now > deadline {
            let (breaker, job_id) = self
                .repo
                .transition_to_re_stopping(
                    lock_id,
                    lock.version,
                    "controlled_start_15m_timeout_missing_valid_sample",
                    "traffic_breaker.controlled_start_failed_restop",
                    now,
                )
                .await?;
            return Ok(ControlledStartEvalResult::ReStoppedTimeoutMissingSample {
                breaker,
                job_id,
            });
        }

        Ok(ControlledStartEvalResult::MonitoringPending {
            deadline_at: deadline,
        })
    }
}

fn resolve_rule_stop_threshold_bytes(
    rule: &TrafficRuleRecord,
    quota_override: Option<i64>,
    sealed_quota: Option<i64>,
) -> CoreResult<Option<u64>> {
    let mut tiers = rule.entity.tiers.clone();
    tiers.sort_by_key(|t| t.tier_order);
    let stop_tier = tiers
        .iter()
        .find(|t| t.enabled && t.action_mode == TrafficRuleActionMode::Stop)
        .or_else(|| {
            tiers
                .iter()
                .find(|t| t.enabled && t.action_mode == TrafficRuleActionMode::StopThenDelayDestroy)
        });
    let Some(tier) = stop_tier else {
        return Ok(None);
    };
    let quota_u128 = quota_override
        .or(rule.entity.control_limit_bytes)
        .or(sealed_quota)
        .filter(|q| *q > 0)
        .map(|q| q as u128);
    let reserve_u128 = rule.entity.reserve_bytes.max(0) as u128;
    let bytes = effective_threshold_bytes_u128(
        tier.threshold_kind,
        tier.threshold_value,
        quota_u128,
        reserve_u128,
    )?;
    Ok(bytes.and_then(|v| u64::try_from(v).ok()))
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum CooldownGate {
    Triggered,
    InCooldown,
    Deduplicated,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_tier(
        tier_order: i16,
        kind: TrafficTierThresholdKind,
        value: i64,
        action_mode: TrafficRuleActionMode,
        enabled: bool,
    ) -> TrafficRuleTierInput {
        TrafficRuleTierInput {
            tier_order,
            threshold_kind: kind,
            threshold_value: value,
            action_mode,
            enabled,
            reserve_bytes: None,
            delay_after_stop_minutes: None,
            cooldown_seconds: None,
        }
    }

    fn base_rule_input(tiers: Vec<TrafficRuleTierInput>) -> UpsertTrafficRuleInput {
        UpsertTrafficRuleInput {
            scope_type: TrafficScopeType::Instance,
            tenant_user_id: Some(UserId(Uuid::new_v4())),
            cloud_account_id: Some(AccountId(Uuid::new_v4())),
            instance_id: Some(InstanceId(Uuid::new_v4())),
            region: None,
            equivalence_group_key: None,
            control_limit_bytes: Some(1_000_000_000_000),
            admin_ceiling_bytes: None,
            reserve_bytes: 0,
            accelerate_collection: false,
            block_create_on_exceed: false,
            max_affected_instances: None,
            selection_order: None,
            excluded_instance_ids: Vec::new(),
            countdown_minutes: 30,
            snapshot_before_destroy: false,
            post_stop_destroy_delay_sec: None,
            consecutive_required: 3,
            stale_after_seconds: 900,
            enabled: true,
            tiers,
            authorized_instance_ids: Vec::new(),
        }
    }

    #[test]
    fn default_template_only_enables_notify_tiers() {
        let tiers = default_recommended_tiers();
        assert_eq!(tiers.len(), 4);
        assert!(tiers[0].enabled && tiers[0].threshold_value == 7000);
        assert!(tiers[1].enabled && tiers[1].threshold_value == 8500);
        assert!(tiers[2].enabled && tiers[2].threshold_value == 9000);
        assert!(!tiers[3].enabled && tiers[3].action_mode == TrafficRuleActionMode::Stop);
    }

    #[test]
    fn rejects_descending_and_stop_then_higher_destroy_trap() {
        let desc = base_rule_input(vec![
            sample_tier(
                1,
                TrafficTierThresholdKind::PercentBps,
                8500,
                TrafficRuleActionMode::NotifyOnly,
                true,
            ),
            sample_tier(
                2,
                TrafficTierThresholdKind::PercentBps,
                8000,
                TrafficRuleActionMode::Stop,
                true,
            ),
        ]);
        assert!(validate_traffic_rule_input(&desc, None).is_err());

        let trap = base_rule_input(vec![
            sample_tier(
                1,
                TrafficTierThresholdKind::PercentBps,
                9000,
                TrafficRuleActionMode::Stop,
                true,
            ),
            sample_tier(
                2,
                TrafficTierThresholdKind::PercentBps,
                9500,
                TrafficRuleActionMode::DestroyNotify,
                true,
            ),
        ]);
        assert!(validate_traffic_rule_input(&trap, None).is_err());

        let valid_delay = base_rule_input(vec![
            sample_tier(
                1,
                TrafficTierThresholdKind::PercentBps,
                9000,
                TrafficRuleActionMode::Stop,
                true,
            ),
            sample_tier(
                2,
                TrafficTierThresholdKind::PercentBps,
                9500,
                TrafficRuleActionMode::StopThenDelayDestroy,
                true,
            ),
        ]);
        assert!(validate_traffic_rule_input(&valid_delay, None).is_ok());
    }

    #[test]
    fn exact_u128_cross_multiplication_one_byte_boundary() {
        // 1 TiB = 1_099_511_627_776 B; 9000 bps (90%) = 989_560_464_998.4 -> 989_560_464_999 B exact
        let tib = tib_to_bytes(1).unwrap() as u128;
        assert_eq!(
            evaluate_tier_breached_u128(
                989_560_464_998,
                Some(tib),
                0,
                TrafficTierThresholdKind::PercentBps,
                9000
            )
            .unwrap(),
            Some(false)
        );
        assert_eq!(
            evaluate_tier_breached_u128(
                989_560_464_999,
                Some(tib),
                0,
                TrafficTierThresholdKind::PercentBps,
                9000
            )
            .unwrap(),
            Some(true)
        );
    }
}
