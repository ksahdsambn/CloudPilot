//! Task D08: Instance, user, and shared-pool equivalence-group traffic ledger,
//! pool reconciliation, half-allowance single-application invariant, burn-rate forecast,
//! and UTC billing-period cross-month reset (`TRF-01`, `TRF-02`, `NET-01`, `NET-02`).

use chrono::{DateTime, Duration, NaiveDate, Utc};
use cp_core::{
    AccountId, AuthPrincipal, BucketStatus, Clock, CoreError, CoreResult, ErrorCode, InstanceId,
    PageRequest, PaginationMeta, UserId,
};
use cp_db::repos::d08::{
    D08Repo, GlobalTrafficLedgerRecord, InstanceLedgerRecord, SharedPoolEventType,
    SharedPoolLedgerEventRecord, SharedPoolListFilter, SharedPoolRow, UpsertSharedPoolInput,
    UserTrafficLedgerRecord,
};
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use uuid::Uuid;

pub use crate::metering::core::math::{
    basis_points_threshold_reached, basis_points_threshold_reached_u128,
    checked_usage_basis_points, BASIS_POINTS_DENOMINATOR,
};
pub use crate::metering::core::quota::{
    effective_bundle_quota_bytes, is_half_allowance_region, normalize_bundle_equivalence_group,
    resolve_bundle_quota_with_fallback, BundleQuotaResolution, QuotaSource, QuotaSourceKind,
    StaticBundleTableMetadata, HALF_ALLOWANCE_REGIONS,
};
pub use crate::metering::core::window::{billing_period_bounds, BillingPeriod};

pub fn _check_metering_contract(_status: BucketStatus) {}

/// Completeness classification for shared-pool and user traffic ledgers (`NET-02`).
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PoolLedgerCompleteness {
    Complete,
    Estimated,
    Incomplete,
}

impl PoolLedgerCompleteness {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Complete => "complete",
            Self::Estimated => "estimated",
            Self::Incomplete => "incomplete",
        }
    }

    pub fn parse(raw: &str) -> CoreResult<Self> {
        match raw.trim() {
            "complete" => Ok(Self::Complete),
            "estimated" => Ok(Self::Estimated),
            "incomplete" => Ok(Self::Incomplete),
            other => Err(CoreError::new(
                ErrorCode::ValidationError,
                format!("invalid pool ledger completeness: {other}"),
            )),
        }
    }

    /// Auto-destruction MUST be blocked unless the ledger is complete and verified (`NET-02`).
    #[must_use]
    pub const fn can_trigger_auto_destroy(self) -> bool {
        matches!(self, Self::Complete)
    }
}

/// Pure integer traffic burn-rate and end-of-month forecast (`TRF-02`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrafficForecast {
    pub period: String,
    pub elapsed_seconds: u64,
    pub remaining_seconds: u64,
    pub burn_rate_bytes_per_hour: u64,
    pub burn_rate_bytes_per_day: u64,
    pub projected_month_end_bytes: u64,
    pub projected_overage_bytes: Option<u64>,
    pub utilization_basis_points: Option<u64>,
    pub estimated_exhaustion_at: Option<DateTime<Utc>>,
}

/// Compute burn rate and UTC month-end projection using exact `u128` integer arithmetic.
pub fn compute_traffic_forecast(
    used_bytes: u128,
    allowance_bytes: Option<u128>,
    period: &BillingPeriod,
    now: DateTime<Utc>,
) -> CoreResult<TrafficForecast> {
    let clamped_now = now.clamp(period.start_utc, period.end_utc);
    let elapsed_secs = (clamped_now - period.start_utc).num_seconds().max(0) as u64;
    let total_secs = (period.end_utc - period.start_utc).num_seconds().max(1) as u64;
    let remaining_secs = total_secs.saturating_sub(elapsed_secs);

    let (burn_rate_per_hour, burn_rate_per_day, projected_month_end) = if elapsed_secs == 0 {
        (0_u64, 0_u64, u64::try_from(used_bytes).unwrap_or(u64::MAX))
    } else {
        let elapsed_u128 = u128::from(elapsed_secs);
        let per_hour = used_bytes.saturating_mul(3_600) / elapsed_u128;
        let per_day = used_bytes.saturating_mul(86_400) / elapsed_u128;
        let projected = used_bytes.saturating_mul(u128::from(total_secs)) / elapsed_u128;
        (
            u64::try_from(per_hour).unwrap_or(u64::MAX),
            u64::try_from(per_day).unwrap_or(u64::MAX),
            u64::try_from(projected).unwrap_or(u64::MAX),
        )
    };

    let projected_overage_bytes = allowance_bytes.map(|allowance| {
        u128::from(projected_month_end)
            .saturating_sub(allowance)
            .min(u128::from(u64::MAX)) as u64
    });

    let used_u64 = u64::try_from(used_bytes).unwrap_or(u64::MAX);
    let allowance_u64 = allowance_bytes.and_then(|a| u64::try_from(a).ok());
    let utilization_basis_points = checked_usage_basis_points(used_u64, allowance_u64)?;

    let estimated_exhaustion_at = match allowance_bytes {
        Some(allowance) if used_bytes >= allowance => Some(clamped_now),
        Some(allowance) if used_bytes > 0 && elapsed_secs > 0 => {
            let rem_bytes = allowance - used_bytes;
            let secs_to_exhaust = rem_bytes.saturating_mul(u128::from(elapsed_secs)) / used_bytes;
            i64::try_from(secs_to_exhaust)
                .ok()
                .and_then(|s| clamped_now.checked_add_signed(Duration::seconds(s)))
                .filter(|ts| *ts <= period.end_utc)
        }
        _ => None,
    };

    Ok(TrafficForecast {
        period: period.key.clone(),
        elapsed_seconds: elapsed_secs,
        remaining_seconds: remaining_secs,
        burn_rate_bytes_per_hour: burn_rate_per_hour,
        burn_rate_bytes_per_day: burn_rate_per_day,
        projected_month_end_bytes: projected_month_end,
        projected_overage_bytes,
        utilization_basis_points,
        estimated_exhaustion_at,
    })
}

/// Resolve a single instance slot's monthly transfer allowance in bytes,
/// strictly enforcing the anti-double-halving invariant across all 6 half-allowance regions.
pub fn resolve_slot_allowance_bytes(
    source: &QuotaSource,
    region: &str,
    now: DateTime<Utc>,
) -> CoreResult<Option<BundleQuotaResolution>> {
    let resolved = effective_bundle_quota_bytes(source, region, now)?;
    if let Some(ref res) = resolved {
        // Defense-in-depth invariant check: AWS API sources MUST NEVER be region-halved again.
        if matches!(
            res.source_kind,
            QuotaSourceKind::AwsGetBundles | QuotaSourceKind::AwsGetInstances
        ) && res.region_halved_applied
        {
            return Err(CoreError::new(
                ErrorCode::InternalError,
                "invariant violation: double-halving attempted on AWS API quota source",
            ));
        }
    }
    Ok(resolved)
}

/// Pure reconciliation state for a `(cloud_account_id, region, equivalence_group, billing_month)` pool.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PoolReconciliationState {
    pub active_instance_count: i32,
    pub deleted_instance_count: i32,
    pub peak_concurrent_instances: i32,
    pub consumed_in_bytes: u64,
    pub consumed_out_bytes: u64,
    pub billable_overage_out_bytes: u64,
    pub unverified_bytes: u64,
    pub per_slot_allowance_bytes: Option<u64>,
    pub region_halved_applied: bool,
    pub has_incomplete_history: bool,
}

#[derive(Clone, Debug)]
pub struct PoolEventStepInput {
    pub event_type: SharedPoolEventType,
    pub delta_active_instances: i32,
    pub delta_deleted_instances: i32,
    pub delta_in_bytes: u64,
    pub delta_out_bytes: u64,
    pub delta_unverified_bytes: i64,
    pub per_slot_allowance_bytes: Option<u64>,
    pub region_halved_applied: bool,
    pub has_incomplete_history: bool,
    pub note: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PoolReconciliationOutcome {
    pub next_state: PoolReconciliationState,
    pub pool_allowance_bytes: Option<u64>,
    pub net_used_bytes: u64,
    pub remaining_allowance_bytes: Option<u64>,
    pub delta_allowance_bytes: i64,
    pub delta_used_bytes: i64,
    pub utilization_basis_points: Option<u64>,
    pub completeness: PoolLedgerCompleteness,
    pub overage_incurred: bool,
    pub calculation_basis: String,
}

/// Pure deterministic pool reconciliation step (`TRF-01`, `TRF-02`, `NET-02`).
///
/// Enforces:
/// - Peak concurrent slot pooling (delete + recreate does NOT reset usage or double-count slots).
/// - Irreversible accrued outbound overage (new instances cannot offset previously incurred overage).
/// - Inbound overage is free; only excess outbound bytes beyond remaining allowance accrue overage.
/// - Incomplete or unknown-quota ledgers yield `completeness != Complete` (blocking auto-destroy).
pub fn reconcile_pool_step(
    prior: &PoolReconciliationState,
    step: &PoolEventStepInput,
) -> CoreResult<PoolReconciliationOutcome> {
    let active_after = prior
        .active_instance_count
        .checked_add(step.delta_active_instances)
        .ok_or_else(|| {
            CoreError::new(ErrorCode::ValidationError, "active instance count overflow")
        })?;
    if active_after < 0 {
        return Err(CoreError::new(
            ErrorCode::ValidationError,
            "active_instance_count cannot become negative",
        ));
    }
    let deleted_after = prior
        .deleted_instance_count
        .checked_add(step.delta_deleted_instances)
        .ok_or_else(|| {
            CoreError::new(
                ErrorCode::ValidationError,
                "deleted instance count overflow",
            )
        })?;
    if deleted_after < 0 {
        return Err(CoreError::new(
            ErrorCode::ValidationError,
            "deleted_instance_count cannot become negative",
        ));
    }

    let peak_after = prior.peak_concurrent_instances.max(active_after);
    let slot_allowance = step
        .per_slot_allowance_bytes
        .or(prior.per_slot_allowance_bytes);

    let prior_allowance: Option<u64> = prior
        .per_slot_allowance_bytes
        .and_then(|s| u128::from(s).checked_mul(prior.peak_concurrent_instances.max(0) as u128))
        .and_then(|v| u64::try_from(v).ok());

    let pool_allowance_bytes: Option<u64> = match slot_allowance {
        Some(slot) => {
            let total = u128::from(slot)
                .checked_mul(peak_after.max(0) as u128)
                .ok_or_else(|| {
                    CoreError::new(ErrorCode::ValidationError, "pool allowance u128 overflow")
                })?;
            Some(u64::try_from(total).map_err(|_| {
                CoreError::new(
                    ErrorCode::ValidationError,
                    "pool allowance exceeds u64::MAX",
                )
            })?)
        }
        None => None,
    };

    let prior_used = prior
        .consumed_in_bytes
        .checked_add(prior.consumed_out_bytes)
        .ok_or_else(|| CoreError::new(ErrorCode::ValidationError, "prior used bytes overflow"))?;

    let next_in = prior
        .consumed_in_bytes
        .checked_add(step.delta_in_bytes)
        .ok_or_else(|| CoreError::new(ErrorCode::ValidationError, "consumed_in_bytes overflow"))?;
    let next_out = prior
        .consumed_out_bytes
        .checked_add(step.delta_out_bytes)
        .ok_or_else(|| CoreError::new(ErrorCode::ValidationError, "consumed_out_bytes overflow"))?;
    let net_used_bytes = next_in
        .checked_add(next_out)
        .ok_or_else(|| CoreError::new(ErrorCode::ValidationError, "net_used_bytes overflow"))?;

    // Compute new billable overage OUT against the pool limit *at the moment traffic occurred*
    // (before any future scale-out, and never subtracting prior accrued overage).
    let added_overage_out = if let Some(limit_now) = pool_allowance_bytes {
        let rem_before = limit_now.saturating_sub(prior_used);
        let rem_after_in = rem_before.saturating_sub(step.delta_in_bytes);
        step.delta_out_bytes.saturating_sub(rem_after_in)
    } else {
        0
    };

    let next_overage_out = prior
        .billable_overage_out_bytes
        .checked_add(added_overage_out)
        .ok_or_else(|| {
            CoreError::new(
                ErrorCode::ValidationError,
                "billable_overage_out_bytes overflow",
            )
        })?;

    let next_unverified = if step.delta_unverified_bytes >= 0 {
        prior
            .unverified_bytes
            .saturating_add(step.delta_unverified_bytes as u64)
    } else {
        prior
            .unverified_bytes
            .saturating_sub(step.delta_unverified_bytes.unsigned_abs())
    };

    let remaining_allowance_bytes = pool_allowance_bytes.map(|a| a.saturating_sub(net_used_bytes));
    let utilization_basis_points =
        checked_usage_basis_points(net_used_bytes, pool_allowance_bytes)?;

    let incomplete_history = prior.has_incomplete_history || step.has_incomplete_history;
    let completeness = if pool_allowance_bytes.is_none() || incomplete_history {
        PoolLedgerCompleteness::Incomplete
    } else if next_unverified > 0 {
        PoolLedgerCompleteness::Estimated
    } else {
        PoolLedgerCompleteness::Complete
    };

    let delta_allowance_bytes = match (pool_allowance_bytes, prior_allowance) {
        (Some(after), Some(before)) => {
            i64::try_from(i128::from(after) - i128::from(before)).unwrap_or(i64::MAX)
        }
        (Some(after), None) => i64::try_from(after).unwrap_or(i64::MAX),
        _ => 0,
    };

    let delta_used_bytes =
        i64::try_from(u128::from(step.delta_in_bytes) + u128::from(step.delta_out_bytes))
            .unwrap_or(i64::MAX);

    let region_halved = step.region_halved_applied || prior.region_halved_applied;
    let calculation_basis = format!(
        "coexisting_peak_slots={peak_after};active={active_after};deleted={deleted_after};slot_allowance_bytes={};region_halved={region_halved};overage_out_bytes={next_overage_out};completeness={}",
        slot_allowance.map_or_else(|| "unknown".to_string(), |v| v.to_string()),
        completeness.as_str(),
    );

    Ok(PoolReconciliationOutcome {
        next_state: PoolReconciliationState {
            active_instance_count: active_after,
            deleted_instance_count: deleted_after,
            peak_concurrent_instances: peak_after,
            consumed_in_bytes: next_in,
            consumed_out_bytes: next_out,
            billable_overage_out_bytes: next_overage_out,
            unverified_bytes: next_unverified,
            per_slot_allowance_bytes: slot_allowance,
            region_halved_applied: region_halved,
            has_incomplete_history: incomplete_history,
        },
        pool_allowance_bytes,
        net_used_bytes,
        remaining_allowance_bytes,
        delta_allowance_bytes,
        delta_used_bytes,
        utilization_basis_points,
        completeness,
        overage_incurred: next_overage_out > 0,
        calculation_basis,
    })
}

/// User traffic summary DTO matching OpenAPI `UserTrafficSummary`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct UserTrafficSummaryDto {
    pub user_id: String,
    pub period: String,
    pub total_bytes: i64,
    pub budget_bytes: Option<i64>,
    pub remaining_bytes: Option<i64>,
    pub completeness: String,
    pub network_in_bytes: i64,
    pub network_out_bytes: i64,
    pub active_instance_count: i64,
    pub pending_verification_count: i64,
    pub utilization_basis_points: Option<u64>,
    pub forecast: Option<TrafficForecast>,
}

/// Shared traffic pool DTO matching OpenAPI `SharedTrafficPool`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SharedTrafficPoolDto {
    pub id: String,
    pub account_id: String,
    pub account_alias: String,
    pub region: String,
    pub bundle_equivalence_group: String,
    pub period: String,
    pub total_allowance_bytes: i64,
    pub used_bytes: i64,
    pub remaining_bytes: i64,
    pub completeness: String,
    pub calculation_basis: String,
    pub pending_verification_bytes: i64,
    pub is_quota_known: bool,
    pub consumed_in_bytes: i64,
    pub consumed_out_bytes: i64,
    pub billable_overage_out_bytes: i64,
    pub overage_incurred: bool,
    pub active_instance_count: i32,
    pub deleted_instance_count: i32,
    pub peak_concurrent_instances: i32,
    pub utilization_basis_points: Option<u64>,
    pub can_auto_destroy: bool,
    pub forecast: Option<TrafficForecast>,
}

/// Shared pool ledger event DTO matching OpenAPI `SharedPoolLedgerEvent`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SharedPoolLedgerEventDto {
    pub id: String,
    pub pool_id: String,
    pub instance_id: Option<String>,
    pub event_type: String,
    pub delta_allowance_bytes: i64,
    pub delta_used_bytes: i64,
    pub note: Option<String>,
    pub occurred_at: DateTime<Utc>,
}

/// Global / account level overview DTO (`TRF-01`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GlobalTrafficOverviewDto {
    pub period: String,
    pub pool_count: i64,
    pub total_allowance_bytes: i64,
    pub total_consumed_in_bytes: i64,
    pub total_consumed_out_bytes: i64,
    pub total_consumed_bytes: i64,
    pub total_remaining_bytes: i64,
    pub total_billable_overage_out_bytes: i64,
    pub total_unverified_bytes: i64,
    pub has_unknown_quota_pools: bool,
    pub utilization_basis_points: Option<u64>,
}

#[derive(Clone, Debug)]
pub struct ApplyPoolEventCommand {
    pub cloud_account_id: AccountId,
    pub region: String,
    pub bundle_id_or_group: String,
    pub event_type: SharedPoolEventType,
    pub instance_id: Option<InstanceId>,
    pub resource_generation: Option<i64>,
    pub delta_active_instances: i32,
    pub delta_deleted_instances: i32,
    pub delta_in_bytes: u64,
    pub delta_out_bytes: u64,
    pub delta_unverified_bytes: i64,
    pub quota_source: Option<QuotaSource>,
    pub has_incomplete_history: bool,
    pub note: Option<String>,
}

/// Domain service orchestrating 3-level traffic ledger reconciliation, forecasts,
/// billing-period UTC rollover, and forced-RLS queries.
#[derive(Clone)]
pub struct TrafficLedgerService {
    repo: D08Repo,
    clock: Arc<dyn Clock>,
}

impl std::fmt::Debug for TrafficLedgerService {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TrafficLedgerService").finish()
    }
}

impl TrafficLedgerService {
    #[must_use]
    pub fn new(repo: D08Repo, clock: Arc<dyn Clock>) -> Self {
        Self { repo, clock }
    }

    #[must_use]
    pub fn repo(&self) -> &D08Repo {
        &self.repo
    }

    #[must_use]
    pub fn clock(&self) -> &Arc<dyn Clock> {
        &self.clock
    }

    #[must_use]
    pub fn current_billing_period(&self) -> BillingPeriod {
        billing_period_bounds(self.clock.now_utc())
    }

    /// Parse `YYYY-MM` period query parameter or return the current UTC billing period.
    pub fn resolve_billing_period(&self, period: Option<&str>) -> CoreResult<BillingPeriod> {
        let Some(raw) = period.map(str::trim).filter(|s| !s.is_empty()) else {
            return Ok(self.current_billing_period());
        };
        parse_billing_period_str(raw)
    }

    /// Apply a lifecycle/bucket event to a regional shared pool for the current UTC billing period
    /// (`self.clock.now_utc()`), automatically handling cross-month resets and anti-double-halving.
    pub async fn apply_pool_event(
        &self,
        principal: Option<&AuthPrincipal>,
        cmd: &ApplyPoolEventCommand,
    ) -> CoreResult<SharedTrafficPoolDto> {
        let now = self.clock.now_utc();
        let period = billing_period_bounds(now);
        let eq_group = normalize_bundle_equivalence_group(&cmd.bundle_id_or_group);

        let resolution = match cmd.quota_source {
            Some(ref src) => resolve_slot_allowance_bytes(src, &cmd.region, now)?,
            None => None,
        };
        let per_slot_bytes = resolution
            .as_ref()
            .and_then(|r| u64::try_from(r.monthly_bytes).ok());
        let region_halved = resolution.as_ref().is_some_and(|r| r.region_halved_applied);

        if let Some(slot_bytes) = per_slot_bytes {
            let i64_slot = i64::try_from(slot_bytes).unwrap_or(i64::MAX);
            self.repo
                .ensure_bundle_equivalence_group(
                    &eq_group,
                    &format!("Equivalence group {eq_group}"),
                    1,
                    512,
                    20,
                    i64_slot,
                )
                .await?;
        }

        // Load existing pool state for THIS UTC billing month (if missing, starts fresh at 0).
        let existing_opt = match principal {
            Some(p) => {
                self.repo
                    .get_shared_pool_by_key(
                        p,
                        cmd.cloud_account_id,
                        &cmd.region,
                        &eq_group,
                        period.month,
                    )
                    .await?
            }
            None => {
                self.repo
                    .get_shared_pool_by_key_system(
                        cmd.cloud_account_id,
                        &cmd.region,
                        &eq_group,
                        period.month,
                    )
                    .await?
            }
        };

        let prior_state = match existing_opt {
            Some(ref row) => {
                let peak = row
                    .peak_concurrent_instances
                    .max(row.ledger.active_instance_count);
                let inferred_slot = if peak > 0 {
                    row.ledger
                        .pool_limit_bytes
                        .and_then(|lim| u64::try_from(lim).ok())
                        .map(|lim| lim / (peak as u64))
                } else {
                    None
                };
                PoolReconciliationState {
                    active_instance_count: row.ledger.active_instance_count,
                    deleted_instance_count: row.ledger.deleted_instance_count,
                    peak_concurrent_instances: peak,
                    consumed_in_bytes: u64::try_from(row.ledger.consumed_in_bytes.max(0))
                        .unwrap_or(0),
                    consumed_out_bytes: u64::try_from(row.ledger.consumed_out_bytes.max(0))
                        .unwrap_or(0),
                    billable_overage_out_bytes: u64::try_from(
                        row.ledger.billable_overage_out_bytes.max(0),
                    )
                    .unwrap_or(0),
                    unverified_bytes: u64::try_from(row.ledger.unverified_bytes.max(0))
                        .unwrap_or(0),
                    per_slot_allowance_bytes: inferred_slot,
                    region_halved_applied: region_halved,
                    has_incomplete_history: row.completeness == "incomplete",
                }
            }
            None => PoolReconciliationState::default(),
        };

        let step = PoolEventStepInput {
            event_type: cmd.event_type,
            delta_active_instances: cmd.delta_active_instances,
            delta_deleted_instances: cmd.delta_deleted_instances,
            delta_in_bytes: cmd.delta_in_bytes,
            delta_out_bytes: cmd.delta_out_bytes,
            delta_unverified_bytes: cmd.delta_unverified_bytes,
            per_slot_allowance_bytes: per_slot_bytes,
            region_halved_applied: region_halved,
            has_incomplete_history: cmd.has_incomplete_history,
            note: cmd.note.clone(),
        };

        let outcome = reconcile_pool_step(&prior_state, &step)?;

        let upsert_input = UpsertSharedPoolInput {
            cloud_account_id: cmd.cloud_account_id,
            region: cmd.region.clone(),
            equivalence_group_key: eq_group,
            billing_period_month: period.month,
            pool_limit_bytes: outcome
                .pool_allowance_bytes
                .map(|v| i64::try_from(v).unwrap_or(i64::MAX)),
            is_quota_known: outcome.pool_allowance_bytes.is_some(),
            active_instance_count: outcome.next_state.active_instance_count,
            deleted_instance_count: outcome.next_state.deleted_instance_count,
            peak_concurrent_instances: outcome.next_state.peak_concurrent_instances,
            consumed_in_bytes: i64::try_from(outcome.next_state.consumed_in_bytes)
                .unwrap_or(i64::MAX),
            consumed_out_bytes: i64::try_from(outcome.next_state.consumed_out_bytes)
                .unwrap_or(i64::MAX),
            billable_overage_out_bytes: i64::try_from(
                outcome.next_state.billable_overage_out_bytes,
            )
            .unwrap_or(i64::MAX),
            unverified_bytes: i64::try_from(outcome.next_state.unverified_bytes)
                .unwrap_or(i64::MAX),
            event_type: cmd.event_type,
            instance_id: cmd.instance_id,
            resource_generation: cmd.resource_generation,
            delta_allowance_bytes: outcome.delta_allowance_bytes,
            delta_used_bytes: outcome.delta_used_bytes,
            note: cmd.note.clone(),
            calculation_basis: outcome.calculation_basis,
            completeness: outcome.completeness.as_str().to_string(),
            actor_user_id: principal.map(|p| p.user_id),
            occurred_at: now,
        };

        let saved = self
            .repo
            .upsert_shared_pool_and_event(principal, &upsert_input)
            .await?;
        self.to_shared_pool_dto(&saved)
    }

    /// Initialize / reset pool ledger for the current UTC billing month (`self.clock.now_utc()`),
    /// preserving active instances while resetting consumed & overage counters to 0.
    pub async fn rollover_pool_to_current_month(
        &self,
        cloud_account_id: AccountId,
        region: &str,
        bundle_id_or_group: &str,
        quota_source: Option<&QuotaSource>,
    ) -> CoreResult<SharedTrafficPoolDto> {
        let now = self.clock.now_utc();
        let period = billing_period_bounds(now);
        let eq_group = normalize_bundle_equivalence_group(bundle_id_or_group);

        let resolution = match quota_source {
            Some(src) => resolve_slot_allowance_bytes(src, region, now)?,
            None => None,
        };
        let per_slot_i64 = resolution.as_ref().map(|r| r.monthly_bytes);
        let region_halved = resolution.as_ref().is_some_and(|r| r.region_halved_applied);

        if let Some(slot) = per_slot_i64 {
            self.repo
                .ensure_bundle_equivalence_group(
                    &eq_group,
                    &format!("Equivalence group {eq_group}"),
                    1,
                    512,
                    20,
                    slot,
                )
                .await?;
        }

        let basis = format!(
            "utc_rollover={};region={region};region_halved={region_halved};slot_allowance_bytes={}",
            period.key,
            per_slot_i64.map_or_else(|| "unknown".to_string(), |v| v.to_string()),
        );

        let row = self
            .repo
            .ensure_pool_for_billing_month(
                cloud_account_id,
                region,
                &eq_group,
                period.month,
                per_slot_i64,
                &basis,
                now,
            )
            .await?;
        self.to_shared_pool_dto(&row)
    }

    pub async fn get_user_traffic_summary(
        &self,
        principal: &AuthPrincipal,
        target_user_id: UserId,
        period_str: Option<&str>,
    ) -> CoreResult<Option<UserTrafficSummaryDto>> {
        let period = self.resolve_billing_period(period_str)?;
        let Some(rec) = self
            .repo
            .get_user_traffic_summary(principal, target_user_id, period.month)
            .await?
        else {
            return Ok(None);
        };
        let dto = self.to_user_summary_dto(&rec, &period)?;
        Ok(Some(dto))
    }

    pub async fn list_shared_pools(
        &self,
        principal: &AuthPrincipal,
        account_filter: Option<String>,
        period_str: Option<&str>,
        page: &PageRequest,
    ) -> CoreResult<(Vec<SharedTrafficPoolDto>, PaginationMeta)> {
        let month = match period_str.map(str::trim).filter(|s| !s.is_empty()) {
            Some(raw) => Some(parse_billing_period_str(raw)?.month),
            None => None,
        };
        let filter = SharedPoolListFilter {
            account_filter,
            billing_period_month: month,
        };
        let (rows, meta) = self
            .repo
            .list_shared_pools(principal, &filter, page)
            .await?;
        let mut dtos = Vec::with_capacity(rows.len());
        for row in &rows {
            dtos.push(self.to_shared_pool_dto(row)?);
        }
        Ok((dtos, meta))
    }

    pub async fn get_shared_pool(
        &self,
        principal: &AuthPrincipal,
        pool_id: Uuid,
    ) -> CoreResult<Option<SharedTrafficPoolDto>> {
        let Some(row) = self.repo.get_shared_pool_by_id(principal, pool_id).await? else {
            return Ok(None);
        };
        Ok(Some(self.to_shared_pool_dto(&row)?))
    }

    pub async fn list_shared_pool_ledger(
        &self,
        principal: &AuthPrincipal,
        pool_id: Uuid,
        page: &PageRequest,
    ) -> CoreResult<Option<(Vec<SharedPoolLedgerEventDto>, PaginationMeta)>> {
        let Some((events, meta)) = self
            .repo
            .list_shared_pool_ledger_events(principal, pool_id, page)
            .await?
        else {
            return Ok(None);
        };
        let dtos = events
            .into_iter()
            .map(to_shared_pool_ledger_event_dto)
            .collect();
        Ok(Some((dtos, meta)))
    }

    pub async fn get_instance_ledger_summary(
        &self,
        principal: &AuthPrincipal,
        instance_id: InstanceId,
        period_str: Option<&str>,
    ) -> CoreResult<Option<InstanceLedgerRecord>> {
        let period = self.resolve_billing_period(period_str)?;
        self.repo
            .get_instance_ledger_summary(principal, instance_id, period.month)
            .await
    }

    pub async fn get_global_overview(
        &self,
        principal: &AuthPrincipal,
        account_id: Option<AccountId>,
        period_str: Option<&str>,
    ) -> CoreResult<GlobalTrafficOverviewDto> {
        let period = self.resolve_billing_period(period_str)?;
        let rec = self
            .repo
            .get_global_account_traffic_summary(principal, account_id, period.month)
            .await?;
        to_global_overview_dto(&rec, &period)
    }

    fn to_user_summary_dto(
        &self,
        rec: &UserTrafficLedgerRecord,
        period: &BillingPeriod,
    ) -> CoreResult<UserTrafficSummaryDto> {
        // Effective personal budget respects admin ceiling if both rule and ceiling exist.
        let budget_bytes = match (
            rec.rule_control_limit_bytes,
            rec.rule_admin_ceiling_bytes,
            rec.user_quota_bytes,
        ) {
            (Some(ctrl), Some(ceil), _) => Some(ctrl.min(ceil)),
            (Some(ctrl), None, Some(uq)) => Some(ctrl.min(uq)),
            (Some(ctrl), None, None) => Some(ctrl),
            (None, Some(ceil), Some(uq)) => Some(ceil.min(uq)),
            (None, Some(ceil), None) => Some(ceil),
            (None, None, uq) => uq,
        };

        let remaining_bytes = budget_bytes.map(|b| (b - rec.total_bytes).max(0));
        let completeness = if rec.pending_verification_count > 0 {
            "estimated"
        } else if rec.gap_buckets > 0 {
            "partial"
        } else {
            "complete"
        };

        let used_u64 = u64::try_from(rec.total_bytes.max(0)).unwrap_or(0);
        let budget_u64 = budget_bytes.and_then(|b| u64::try_from(b).ok());
        let utilization_basis_points = checked_usage_basis_points(used_u64, budget_u64)?;

        let forecast = compute_traffic_forecast(
            u128::from(used_u64),
            budget_u64.map(u128::from),
            period,
            self.clock.now_utc(),
        )?;

        Ok(UserTrafficSummaryDto {
            user_id: rec.user_id.0.to_string(),
            period: period.key.clone(),
            total_bytes: rec.total_bytes,
            budget_bytes,
            remaining_bytes,
            completeness: completeness.to_string(),
            network_in_bytes: rec.bytes_in,
            network_out_bytes: rec.bytes_out,
            active_instance_count: rec.active_instance_count,
            pending_verification_count: rec.pending_verification_count,
            utilization_basis_points,
            forecast: Some(forecast),
        })
    }

    fn to_shared_pool_dto(&self, row: &SharedPoolRow) -> CoreResult<SharedTrafficPoolDto> {
        let total_allowance = row.ledger.pool_limit_bytes.unwrap_or(0);
        let used_bytes = row
            .ledger
            .consumed_in_bytes
            .checked_add(row.ledger.consumed_out_bytes)
            .ok_or_else(|| {
                CoreError::new(ErrorCode::ValidationError, "pool used_bytes overflow")
            })?;
        let remaining_bytes = if row.ledger.is_quota_known {
            (total_allowance - used_bytes).max(0)
        } else {
            0
        };

        let completeness_enum = PoolLedgerCompleteness::parse(&row.completeness)
            .unwrap_or(PoolLedgerCompleteness::Incomplete);
        let can_auto_destroy =
            completeness_enum.can_trigger_auto_destroy() && row.ledger.is_quota_known;

        let used_u64 = u64::try_from(used_bytes.max(0)).unwrap_or(0);
        let allowance_u64 = if row.ledger.is_quota_known {
            row.ledger
                .pool_limit_bytes
                .and_then(|v| u64::try_from(v).ok())
        } else {
            None
        };
        let utilization_basis_points = checked_usage_basis_points(used_u64, allowance_u64)?;

        let period_start = DateTime::<Utc>::from_naive_utc_and_offset(
            row.ledger
                .billing_period_month
                .and_hms_opt(0, 0, 0)
                .expect("midnight valid"),
            Utc,
        );
        let period = billing_period_bounds(period_start);
        let forecast = compute_traffic_forecast(
            u128::from(used_u64),
            allowance_u64.map(u128::from),
            &period,
            self.clock.now_utc(),
        )?;

        Ok(SharedTrafficPoolDto {
            id: row.ledger.id.to_string(),
            account_id: row.ledger.cloud_account_id.0.to_string(),
            account_alias: row.account_alias.clone(),
            region: row.ledger.region.clone(),
            bundle_equivalence_group: row.ledger.equivalence_group_key.clone(),
            period: period.key,
            total_allowance_bytes: total_allowance,
            used_bytes,
            remaining_bytes,
            completeness: completeness_enum.as_str().to_string(),
            calculation_basis: row.calculation_basis.clone(),
            pending_verification_bytes: row.pending_verification_bytes,
            is_quota_known: row.ledger.is_quota_known,
            consumed_in_bytes: row.ledger.consumed_in_bytes,
            consumed_out_bytes: row.ledger.consumed_out_bytes,
            billable_overage_out_bytes: row.ledger.billable_overage_out_bytes,
            overage_incurred: row.ledger.billable_overage_out_bytes > 0,
            active_instance_count: row.ledger.active_instance_count,
            deleted_instance_count: row.ledger.deleted_instance_count,
            peak_concurrent_instances: row.peak_concurrent_instances,
            utilization_basis_points,
            can_auto_destroy,
            forecast: Some(forecast),
        })
    }
}

fn to_shared_pool_ledger_event_dto(rec: SharedPoolLedgerEventRecord) -> SharedPoolLedgerEventDto {
    SharedPoolLedgerEventDto {
        id: rec.id.to_string(),
        pool_id: rec.pool_id.to_string(),
        instance_id: rec.instance_id.map(|i| i.0.to_string()),
        event_type: rec.event_type.as_str().to_string(),
        delta_allowance_bytes: rec.delta_allowance_bytes,
        delta_used_bytes: rec.delta_used_bytes,
        note: rec.note,
        occurred_at: rec.occurred_at,
    }
}

fn to_global_overview_dto(
    rec: &GlobalTrafficLedgerRecord,
    period: &BillingPeriod,
) -> CoreResult<GlobalTrafficOverviewDto> {
    let remaining = (rec.total_allowance_bytes - rec.total_consumed_bytes).max(0);
    let used_u64 = u64::try_from(rec.total_consumed_bytes.max(0)).unwrap_or(0);
    let allowance_u64 = if !rec.has_unknown_quota_pools && rec.total_allowance_bytes > 0 {
        u64::try_from(rec.total_allowance_bytes).ok()
    } else {
        None
    };
    let utilization_basis_points = checked_usage_basis_points(used_u64, allowance_u64)?;

    Ok(GlobalTrafficOverviewDto {
        period: period.key.clone(),
        pool_count: rec.pool_count,
        total_allowance_bytes: rec.total_allowance_bytes,
        total_consumed_in_bytes: rec.total_consumed_in_bytes,
        total_consumed_out_bytes: rec.total_consumed_out_bytes,
        total_consumed_bytes: rec.total_consumed_bytes,
        total_remaining_bytes: remaining,
        total_billable_overage_out_bytes: rec.total_billable_overage_out_bytes,
        total_unverified_bytes: rec.total_unverified_bytes,
        has_unknown_quota_pools: rec.has_unknown_quota_pools,
        utilization_basis_points,
    })
}

/// Strictly parses `YYYY-MM` into a UTC `BillingPeriod`.
pub fn parse_billing_period_str(raw: &str) -> CoreResult<BillingPeriod> {
    let trimmed = raw.trim();
    let bytes = trimmed.as_bytes();
    if bytes.len() != 7 || bytes[4] != b'-' {
        return Err(CoreError::new(
            ErrorCode::ValidationError,
            format!("period must match YYYY-MM, got '{trimmed}'"),
        )
        .with_detail("period", "expected format YYYY-MM"));
    }
    let year: i32 = trimmed[0..4].parse().map_err(|_| {
        CoreError::new(
            ErrorCode::ValidationError,
            format!("invalid year in period '{trimmed}'"),
        )
        .with_detail("period", "invalid year")
    })?;
    let month: u32 = trimmed[5..7].parse().map_err(|_| {
        CoreError::new(
            ErrorCode::ValidationError,
            format!("invalid month in period '{trimmed}'"),
        )
        .with_detail("period", "invalid month")
    })?;
    if !(1..=12).contains(&month) {
        return Err(CoreError::new(
            ErrorCode::ValidationError,
            format!("month must be 01..=12 in period '{trimmed}'"),
        )
        .with_detail("period", "month out of range"));
    }
    let date = NaiveDate::from_ymd_opt(year, month, 1).ok_or_else(|| {
        CoreError::new(
            ErrorCode::ValidationError,
            format!("invalid period date '{trimmed}'"),
        )
    })?;
    let dt = DateTime::<Utc>::from_naive_utc_and_offset(
        date.and_hms_opt(0, 0, 0).expect("midnight valid"),
        Utc,
    );
    Ok(billing_period_bounds(dt))
}
