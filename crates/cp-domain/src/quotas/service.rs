//! `QuotaReservationService`, UTC daily/monthly boundary math, and per-currency cost deduplication.

use crate::quotas::types::{
    CurrencyBudgetSummary, PartialReservationResolution, QuotaActionType, QuotaError,
    QuotaMetricDto, QuotaRejection, QuotaReservationOutcome, QuotaReservationRequest,
    QuotaViolationCode, UpdateUserQuotaCommand, UserQuotaSummaryDto,
};
use chrono::{DateTime, Datelike, NaiveDate, TimeZone, Utc};
use cp_core::{
    AuthPrincipal, Clock, CoreError, CoreResult, Currency, ErrorCode, Money, QuotaRepo,
    QuotaReservationId, UserId, UserQuota, UserQuotaCounter,
};
use cp_db::repos::c03::{
    utc_month_start, C03Repo, CurrencyCostAggregateRow, InsertQuotaReservationParams,
    PauseBudgetCheckRow, QuotaSummarySnapshot, ReservationResolutionInput,
};
use rust_decimal::Decimal;
use sha2::{Digest, Sha256};
use std::sync::Arc;

#[must_use]
pub fn sha256_bytes(input: &[u8]) -> Vec<u8> {
    Sha256::digest(input).to_vec()
}

#[derive(Clone, Copy, Debug, Default)]
pub struct SystemClock;

impl Clock for SystemClock {
    fn now_utc(&self) -> DateTime<Utc> {
        Utc::now()
    }
}

#[must_use]
pub fn next_utc_midnight(now: DateTime<Utc>) -> DateTime<Utc> {
    let next_date = now.date_naive().succ_opt().expect("valid next UTC date");
    Utc.from_utc_datetime(&next_date.and_hms_opt(0, 0, 0).expect("00:00:00"))
}

#[must_use]
pub fn next_utc_month_start(now: DateTime<Utc>) -> DateTime<Utc> {
    let d = now.date_naive();
    let (year, month) = if d.month() == 12 {
        (d.year() + 1, 1)
    } else {
        (d.year(), d.month() + 1)
    };
    let next_month = NaiveDate::from_ymd_opt(year, month, 1).expect("valid next UTC month");
    Utc.from_utc_datetime(&next_month.and_hms_opt(0, 0, 0).expect("00:00:00"))
}

fn is_allowed_in_list(list: &Option<Vec<String>>, value: &str) -> bool {
    match list {
        None => true,
        Some(items) => items.iter().any(|entry| entry == "*" || entry == value),
    }
}

fn display_allowlist(list: Option<&Vec<String>>) -> Vec<String> {
    match list {
        None => vec!["*".to_string()],
        Some(items) => items.clone(),
    }
}

/// Deduplicate already-billed AWS spend against committed estimated spend in a single currency.
///
/// Guarantees:
/// - Delayed AWS billed spend (`billed_cost`) and unbilled committed estimates
///   (`committed_estimated_cost`) are computed separately and never double-counted.
/// - Never mixes or aggregates amounts across different currencies.
#[must_use]
pub fn compute_deduplicated_currency_spend(
    agg: &CurrencyCostAggregateRow,
    counter_committed_for_currency_month: Option<Decimal>,
    counter_reserved_for_currency_month: Option<Decimal>,
) -> (Decimal, Decimal, Decimal) {
    let billed_cost = agg
        .cost_budget_incurred
        .unwrap_or(Decimal::ZERO)
        .max(agg.alloc_billed)
        .max(Decimal::ZERO);

    let effective_counter_committed = counter_committed_for_currency_month
        .unwrap_or(agg.reservations_committed)
        .max(Decimal::ZERO);
    let effective_reserved = counter_reserved_for_currency_month
        .unwrap_or(agg.reservations_reserved)
        .max(Decimal::ZERO);

    let committed_estimated_cost = if agg.alloc_estimated_total > Decimal::ZERO {
        let already_billed_in_alloc =
            (agg.alloc_estimated_total - agg.alloc_unbilled_estimated).max(Decimal::ZERO);
        let counter_unbilled =
            (effective_counter_committed - already_billed_in_alloc).max(Decimal::ZERO);
        agg.alloc_unbilled_estimated.max(counter_unbilled)
    } else if agg.cost_budget_incurred.is_some()
        && agg.cost_budget_committed_estimate > Decimal::ZERO
    {
        let cb_total =
            agg.cost_budget_incurred.unwrap_or(Decimal::ZERO) + agg.cost_budget_committed_estimate;
        let extra_counter = (effective_counter_committed - cb_total).max(Decimal::ZERO);
        agg.cost_budget_committed_estimate + extra_counter
    } else {
        effective_counter_committed
    };

    (billed_cost, committed_estimated_cost, effective_reserved)
}

/// Enforce `user_quotas.monthly_cost_limit` and any `cost_budgets` rows with
/// `pause_create_on_exceed = true` across `user`, `account`, and `global` scopes.
#[allow(clippy::too_many_arguments)]
pub fn check_monthly_budget_and_pause_policies(
    quota: &UserQuota,
    counter: &UserQuotaCounter,
    month_utc: NaiveDate,
    currency_aggregates: &[CurrencyCostAggregateRow],
    primary_aggregate: &CurrencyCostAggregateRow,
    pause_budgets: &[PauseBudgetCheckRow],
    requested_cost: Decimal,
    resolved_currency: Currency,
    next_month_utc: DateTime<Utc>,
) -> Result<(), QuotaError> {
    if requested_cost > Decimal::ZERO {
        let quota_currency = quota
            .monthly_cost_limit
            .map(|m| m.currency)
            .or_else(|| quota.max_bundle_price.map(|m| m.currency))
            .unwrap_or(counter.budget_currency);

        if resolved_currency == quota_currency {
            if let Some(budget_limit) = quota.monthly_cost_limit.map(|m| m.to_decimal()) {
                let counter_matches = counter.budget_month == month_utc
                    && counter.budget_currency == resolved_currency;
                let counter_committed =
                    counter_matches.then(|| counter.monthly_cost_committed.to_decimal());
                let counter_reserved =
                    counter_matches.then(|| counter.monthly_cost_reserved.to_decimal());

                let (billed, committed_est, reserved_cost) = compute_deduplicated_currency_spend(
                    primary_aggregate,
                    counter_committed,
                    counter_reserved,
                );
                let total_used = billed + committed_est;

                if total_used + reserved_cost + requested_cost > budget_limit {
                    return Err(QuotaError::rejected(QuotaRejection {
                        code: QuotaViolationCode::QuotaExceededBudget,
                        dimension: "monthly_budget".to_string(),
                        limit: Some(format!("{budget_limit} {resolved_currency}")),
                        used: Some(format!("{total_used} {resolved_currency}")),
                        reserved: Some(format!("{reserved_cost} {resolved_currency}")),
                        requested: Some(format!("{requested_cost} {resolved_currency}")),
                        reset_at_utc: Some(next_month_utc),
                        message: format!(
                            "Monthly budget exceeded ({resolved_currency}): limit={budget_limit}, billed={billed}, committed_estimated={committed_est}, reserved={reserved_cost}, requested={requested_cost}, resets_at={}",
                            next_month_utc.to_rfc3339()
                        ),
                    }));
                }
            }
        } else if primary_aggregate.cost_budget_pause_limit.is_none() {
            if let Some(configured_limit) = quota.monthly_cost_limit {
                return Err(QuotaError::rejected(QuotaRejection {
                    code: QuotaViolationCode::QuotaExceededBudget,
                    dimension: "monthly_budget".to_string(),
                    limit: Some(format!(
                        "{} {}",
                        configured_limit.to_decimal(),
                        configured_limit.currency
                    )),
                    used: None,
                    reserved: None,
                    requested: Some(format!("{requested_cost} {resolved_currency}")),
                    reset_at_utc: Some(next_month_utc),
                    message: format!(
                        "Requested currency {resolved_currency} does not match configured monthly budget currency {}",
                        configured_limit.currency
                    ),
                }));
            }
        }
    }

    for agg in currency_aggregates {
        let Some(pause_limit) = agg.cost_budget_pause_limit else {
            continue;
        };
        let counter_matches =
            counter.budget_month == month_utc && counter.budget_currency == agg.currency;
        let counter_committed =
            counter_matches.then(|| counter.monthly_cost_committed.to_decimal());
        let counter_reserved = counter_matches.then(|| counter.monthly_cost_reserved.to_decimal());

        let (billed, committed_est, reserved_cost) =
            compute_deduplicated_currency_spend(agg, counter_committed, counter_reserved);
        let total_used = billed + committed_est;
        let req_add = if agg.currency == resolved_currency {
            requested_cost
        } else {
            Decimal::ZERO
        };

        if (req_add > Decimal::ZERO && total_used + reserved_cost + req_add > pause_limit)
            || (pause_limit > Decimal::ZERO && total_used + reserved_cost >= pause_limit)
        {
            return Err(QuotaError::rejected(QuotaRejection {
                code: QuotaViolationCode::QuotaExceededBudget,
                dimension: "monthly_budget".to_string(),
                limit: Some(format!("{pause_limit} {}", agg.currency)),
                used: Some(format!("{total_used} {}", agg.currency)),
                reserved: Some(format!("{reserved_cost} {}", agg.currency)),
                requested: Some(format!("{req_add} {}", agg.currency)),
                reset_at_utc: Some(next_month_utc),
                message: format!(
                    "Monthly cost budget (user, {}) exceeded with pause_create_on_exceed enabled: limit={pause_limit}, billed={billed}, committed_estimated={committed_est}, reserved={reserved_cost}, requested={req_add}, resets_at={}",
                    agg.currency,
                    next_month_utc.to_rfc3339()
                ),
            }));
        }
    }

    for pb in pause_budgets {
        let total_used = pb.actual_spend + pb.committed_estimate;
        let reserved_cost = pb.reservations_reserved;
        let req_add = if pb.currency == resolved_currency {
            requested_cost
        } else {
            Decimal::ZERO
        };

        if (req_add > Decimal::ZERO && total_used + reserved_cost + req_add > pb.monthly_limit)
            || (pb.monthly_limit > Decimal::ZERO && total_used + reserved_cost >= pb.monthly_limit)
        {
            return Err(QuotaError::rejected(QuotaRejection {
                code: QuotaViolationCode::QuotaExceededBudget,
                dimension: "monthly_budget".to_string(),
                limit: Some(format!("{} {}", pb.monthly_limit, pb.currency)),
                used: Some(format!("{total_used} {}", pb.currency)),
                reserved: Some(format!("{reserved_cost} {}", pb.currency)),
                requested: Some(format!("{req_add} {}", pb.currency)),
                reset_at_utc: Some(next_month_utc),
                message: format!(
                    "Monthly cost budget ({}, {}) exceeded with pause_create_on_exceed enabled: limit={}, used={total_used}, reserved={reserved_cost}, requested={req_add}, resets_at={}",
                    pb.scope_type,
                    pb.currency,
                    pb.monthly_limit,
                    next_month_utc.to_rfc3339()
                ),
            }));
        }
    }

    Ok(())
}

pub fn build_quota_summary(snap: &QuotaSummarySnapshot) -> CoreResult<UserQuotaSummaryDto> {
    let now = snap.now;
    let today_utc = now.date_naive();
    let month_utc = utc_month_start(today_utc);
    let next_day_utc = next_utc_midnight(now);
    let next_month_utc = next_utc_month_start(now);

    let quota = snap.quota.as_ref();
    let counter = snap.counter.as_ref();

    let max_instances = quota.map_or(0, |q| q.max_instances) as i64;
    let inst_used = counter.map_or(0, |c| c.active_instances_count) as i64;
    let inst_reserved = counter.map_or(0, |c| c.reserved_instances_count) as i64;
    let instances = QuotaMetricDto {
        limit: Some(max_instances),
        used: inst_used,
        reserved: inst_reserved,
        remaining: Some((max_instances - inst_used - inst_reserved).max(0)),
        reset_at: None,
    };

    let max_daily_creates = quota.map_or(0, |q| q.max_daily_creates) as i64;
    let (dc_used, dc_reserved) = match counter {
        Some(c) if c.daily_create_utc_date == today_utc => {
            (c.daily_creates_used as i64, c.daily_creates_reserved as i64)
        }
        _ => (0, snap.today_daily_creates_reserved as i64),
    };
    let daily_creates = QuotaMetricDto {
        limit: Some(max_daily_creates),
        used: dc_used,
        reserved: dc_reserved,
        remaining: Some((max_daily_creates - dc_used - dc_reserved).max(0)),
        reset_at: Some(next_day_utc),
    };

    let traffic_limit = quota.and_then(|q| q.monthly_traffic_bytes);
    let traffic_used = snap.monthly_traffic_used_bytes.max(0);
    let monthly_traffic_bytes = QuotaMetricDto {
        limit: traffic_limit,
        used: traffic_used,
        reserved: 0,
        remaining: traffic_limit.map(|l| (l - traffic_used).max(0)),
        reset_at: Some(next_month_utc),
    };

    let max_daily_ip_rotations = quota.map_or(0, |q| q.max_daily_ip_rotations) as i64;
    let (ip_used, ip_reserved) = match counter {
        Some(c) if c.daily_ip_rot_utc_date == today_utc => (
            c.daily_ip_rotations_used as i64,
            c.daily_ip_rotations_reserved as i64,
        ),
        _ => (0, snap.today_daily_ip_rotations_reserved as i64),
    };
    let daily_ip_rotations = QuotaMetricDto {
        limit: Some(max_daily_ip_rotations),
        used: ip_used,
        reserved: ip_reserved,
        remaining: Some((max_daily_ip_rotations - ip_used - ip_reserved).max(0)),
        reset_at: Some(next_day_utc),
    };

    let max_ddns = quota.map_or(0, |q| q.max_ddns_bindings) as i64;
    let ddns_used = counter.map_or(0, |c| c.ddns_bindings_used) as i64;
    let ddns_reserved = counter.map_or(0, |c| c.ddns_bindings_reserved) as i64;
    let ddns_records = QuotaMetricDto {
        limit: Some(max_ddns),
        used: ddns_used,
        reserved: ddns_reserved,
        remaining: Some((max_ddns - ddns_used - ddns_reserved).max(0)),
        reset_at: None,
    };

    let primary_currency = quota
        .and_then(|q| {
            q.monthly_cost_limit
                .map(|m| m.currency)
                .or_else(|| q.max_bundle_price.map(|m| m.currency))
        })
        .or_else(|| counter.map(|c| c.budget_currency))
        .unwrap_or(Currency::USD);

    let mut currency_budgets = Vec::with_capacity(snap.currency_aggregates.len());
    for agg in &snap.currency_aggregates {
        let counter_matches = counter
            .is_some_and(|c| c.budget_month == month_utc && c.budget_currency == agg.currency);
        let counter_committed = counter_matches.then(|| {
            counter
                .expect("checked")
                .monthly_cost_committed
                .to_decimal()
        });
        let counter_reserved =
            counter_matches.then(|| counter.expect("checked").monthly_cost_reserved.to_decimal());

        let (billed_dec, committed_est_dec, reserved_dec) =
            compute_deduplicated_currency_spend(agg, counter_committed, counter_reserved);
        let total_used_dec = billed_dec + committed_est_dec;

        let limit_dec = if agg.currency == primary_currency {
            quota
                .and_then(|q| q.monthly_cost_limit.map(|m| m.to_decimal()))
                .or(agg.cost_budget_limit)
        } else {
            agg.cost_budget_limit
        };

        let remaining_dec =
            limit_dec.map(|limit| (limit - total_used_dec - reserved_dec).max(Decimal::ZERO));

        currency_budgets.push(CurrencyBudgetSummary {
            currency: agg.currency,
            monthly_limit: limit_dec
                .map(|l| Money::from_decimal(l, agg.currency))
                .transpose()?,
            billed_cost: Money::from_decimal(billed_dec, agg.currency)?,
            committed_estimated_cost: Money::from_decimal(committed_est_dec, agg.currency)?,
            reserved_cost: Money::from_decimal(reserved_dec, agg.currency)?,
            total_used_cost: Money::from_decimal(total_used_dec, agg.currency)?,
            remaining_cost: remaining_dec
                .map(|r| Money::from_decimal(r, agg.currency))
                .transpose()?,
            resets_at_utc: next_month_utc,
        });
    }

    let primary_budget = currency_budgets
        .iter()
        .find(|b| b.currency == primary_currency);

    let (allowed_regions, allowed_bundles, allowed_blueprints) = match quota {
        Some(q) => (
            display_allowlist(q.allowed_regions.as_ref()),
            display_allowlist(q.allowed_bundles.as_ref()),
            display_allowlist(q.allowed_blueprints.as_ref()),
        ),
        None => (Vec::new(), Vec::new(), Vec::new()),
    };

    let user_id_str = quota
        .map(|q| q.tenant_user_id.0.to_string())
        .or_else(|| counter.map(|c| c.tenant_user_id.0.to_string()))
        .unwrap_or_default();

    Ok(UserQuotaSummaryDto {
        user_id: user_id_str,
        allowed_account_ids: snap
            .active_account_ids
            .iter()
            .map(|a| a.0.to_string())
            .collect(),
        allowed_regions,
        allowed_bundles,
        allowed_blueprints,
        instances,
        daily_creates,
        monthly_traffic_bytes,
        daily_ip_rotations,
        ddns_records,
        monthly_budget: quota.and_then(|q| q.monthly_cost_limit),
        monthly_budget_used: primary_budget.map(|b| b.total_used_cost),
        monthly_budget_reserved: primary_budget.map(|b| b.reserved_cost),
        max_instance_price: quota.and_then(|q| q.max_bundle_price),
        allow_destroy: quota.is_some_and(|q| q.can_destroy),
        allow_auto_destroy: quota.is_some_and(|q| q.can_auto_destroy),
        valid_until: quota.and_then(|q| q.valid_until).or(snap.user_expires_at),
        monthly_budget_billed: primary_budget.map(|b| b.billed_cost),
        monthly_budget_committed_estimate: primary_budget.map(|b| b.committed_estimated_cost),
        monthly_budget_remaining: primary_budget.and_then(|b| b.remaining_cost),
        monthly_budget_reset_at: Some(next_month_utc),
        currency_budgets,
    })
}

/// Unified transactional quota validation, atomic reservation, partial release,
/// reconciling_unknown hold, and confirmation service (`ID-03`).
#[derive(Clone)]
pub struct QuotaReservationService {
    repo: C03Repo,
    clock: Arc<dyn Clock>,
}

impl std::fmt::Debug for QuotaReservationService {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("QuotaReservationService")
            .field("repo", &self.repo)
            .finish()
    }
}

impl QuotaReservationService {
    #[must_use]
    pub fn new(repo: C03Repo) -> Self {
        Self {
            repo,
            clock: Arc::new(SystemClock),
        }
    }

    #[must_use]
    pub fn with_clock(repo: C03Repo, clock: Arc<dyn Clock>) -> Self {
        Self { repo, clock }
    }

    #[must_use]
    pub fn repo(&self) -> &C03Repo {
        &self.repo
    }

    #[must_use]
    pub fn now_utc(&self) -> DateTime<Utc> {
        self.clock.now_utc()
    }

    pub async fn get_user_quota_summary(
        &self,
        principal: &AuthPrincipal,
        target_user_id: UserId,
    ) -> CoreResult<Option<UserQuotaSummaryDto>> {
        let now = self.clock.now_utc();
        let Some(snap) = self
            .repo
            .get_quota_summary_snapshot(principal, target_user_id, now)
            .await?
        else {
            return Ok(None);
        };
        let mut dto = build_quota_summary(&snap)?;
        if dto.user_id.is_empty() {
            dto.user_id = target_user_id.0.to_string();
        }
        Ok(Some(dto))
    }

    pub async fn update_user_quotas(
        &self,
        principal: &AuthPrincipal,
        target_user_id: UserId,
        cmd: UpdateUserQuotaCommand,
        request_id: &str,
    ) -> CoreResult<UserQuotaSummaryDto> {
        let params = cmd.into_db_params()?;
        let now = self.clock.now_utc();
        let snap = self
            .repo
            .upsert_user_quota_and_grants(principal, target_user_id, &params, now, request_id)
            .await?;
        let mut dto = build_quota_summary(&snap)?;
        if dto.user_id.is_empty() {
            dto.user_id = target_user_id.0.to_string();
        }
        Ok(dto)
    }

    /// Unified atomic quota check & reservation for create, clone, snapshot-restore, batch,
    /// IP rotation, and DDNS bindings.
    pub async fn reserve(
        &self,
        principal: &AuthPrincipal,
        req: QuotaReservationRequest,
    ) -> Result<QuotaReservationOutcome, QuotaError> {
        if req.idempotency_key.trim().is_empty() {
            return Err(QuotaError::Core(CoreError::new(
                ErrorCode::ValidationError,
                "idempotency_key must not be empty",
            )));
        }

        let (instances_delta, daily_creates_delta, daily_ip_rotations_delta, ddns_bindings_delta) =
            match req.action_type {
                QuotaActionType::CreateInstance
                | QuotaActionType::RestoreSnapshot
                | QuotaActionType::CloneInstance => {
                    if req.items.is_empty() {
                        return Err(QuotaError::Core(CoreError::new(
                            ErrorCode::ValidationError,
                            "instance quota reservation requires at least one item",
                        )));
                    }
                    let mut total: i32 = 0;
                    for item in &req.items {
                        if item.count == 0 {
                            return Err(QuotaError::Core(CoreError::new(
                                ErrorCode::ValidationError,
                                "item count must be positive",
                            )));
                        }
                        let c = i32::try_from(item.count).map_err(|_| {
                            QuotaError::Core(CoreError::new(
                                ErrorCode::ValidationError,
                                "item count overflows i32",
                            ))
                        })?;
                        total = total.checked_add(c).ok_or_else(|| {
                            QuotaError::Core(CoreError::new(
                                ErrorCode::ValidationError,
                                "total instance count overflows i32",
                            ))
                        })?;
                    }
                    (total, total, 0, 0)
                }
                QuotaActionType::RotateIp => {
                    let c = i32::try_from(req.delta_count.max(1)).map_err(|_| {
                        QuotaError::Core(CoreError::new(
                            ErrorCode::ValidationError,
                            "rotate_ip count overflows i32",
                        ))
                    })?;
                    (0, 0, c, 0)
                }
                QuotaActionType::BindDdns => {
                    let c = i32::try_from(req.delta_count.max(1)).map_err(|_| {
                        QuotaError::Core(CoreError::new(
                            ErrorCode::ValidationError,
                            "bind_ddns count overflows i32",
                        ))
                    })?;
                    (0, 0, 0, c)
                }
            };

        // Determine request currency and total estimated cost across items.
        let mut req_currency: Option<Currency> = req.currency_override;
        let mut total_cost_dec = Decimal::ZERO;
        for item in &req.items {
            if let Some(price) = item.unit_monthly_price {
                if price.amount_minor < 0 {
                    return Err(QuotaError::Core(CoreError::new(
                        ErrorCode::ValidationError,
                        "unit_monthly_price must be non-negative",
                    )));
                }
                match req_currency {
                    Some(c) if c != price.currency => {
                        return Err(QuotaError::Core(CoreError::new(
                            ErrorCode::ValidationError,
                            "all items in a single quota reservation must share one currency",
                        )));
                    }
                    None => req_currency = Some(price.currency),
                    _ => {}
                }
                total_cost_dec += price.to_decimal() * Decimal::from(item.count);
            }
        }
        let resolved_currency = req_currency.unwrap_or(Currency::USD);

        let now = self.clock.now_utc();
        let next_day_utc = next_utc_midnight(now);
        let next_month_utc = next_utc_month_start(now);

        let ltx = self
            .repo
            .begin_locked_reservation_tx(
                principal,
                req.tenant_user_id,
                req.cloud_account_id,
                req.action_type.as_db_str(),
                &req.idempotency_key,
                resolved_currency,
                now,
            )
            .await?;

        // Idempotent replay check under lock.
        if let Some(existing) = &ltx.existing_reservation {
            if existing.cloud_account_id == req.cloud_account_id
                && existing.instances_delta == instances_delta
                && existing.daily_creates_delta == daily_creates_delta
                && existing.daily_ip_rotations_delta == daily_ip_rotations_delta
                && existing.ddns_bindings_delta == ddns_bindings_delta
                && existing.cost_delta == total_cost_dec
                && existing.cost_currency == resolved_currency
            {
                let row = existing.clone();
                ltx.tx
                    .commit()
                    .await
                    .map_err(|e| CoreError::new(ErrorCode::DatabaseError, e.to_string()))?;
                return QuotaReservationOutcome::from_row(row, true).map_err(QuotaError::Core);
            }
            return Err(QuotaError::Core(CoreError::new(
                ErrorCode::IdempotencyKeyConflict,
                "Quota reservation Idempotency-Key reused with different parameters",
            )));
        }

        // 1. User status & expiry check (`users`).
        let subject = ltx.subject.as_ref().ok_or_else(|| {
            QuotaError::Core(CoreError::new(ErrorCode::NotFound, "Target user not found"))
        })?;
        if subject.deleted_at.is_some() {
            return Err(QuotaError::Core(CoreError::new(
                ErrorCode::NotFound,
                "Target user not found",
            )));
        }
        if subject.status == "expired" || subject.expires_at.is_some_and(|exp| exp <= now) {
            return Err(QuotaError::rejected(QuotaRejection {
                code: QuotaViolationCode::UserExpired,
                dimension: "expires_at".to_string(),
                limit: subject.expires_at.map(|d| d.to_rfc3339()),
                used: Some(now.to_rfc3339()),
                reserved: None,
                requested: None,
                reset_at_utc: None,
                message: "User account validity has expired".to_string(),
            }));
        }
        if subject.status == "disabled" {
            return Err(QuotaError::rejected(QuotaRejection {
                code: QuotaViolationCode::UserDisabled,
                dimension: "status".to_string(),
                limit: None,
                used: None,
                reserved: None,
                requested: None,
                reset_at_utc: None,
                message: "User account is disabled".to_string(),
            }));
        }

        // 2. Load `user_quotas` (no row = default-deny).
        let quota = match &ltx.quota {
            Some(q) => q,
            None => {
                if req.cloud_account_id.is_some() && ltx.grant.is_none() {
                    return Err(QuotaError::rejected(QuotaRejection {
                        code: QuotaViolationCode::QuotaExceededAccount,
                        dimension: "allowed_account_ids".to_string(),
                        limit: Some("[]".to_string()),
                        used: None,
                        reserved: None,
                        requested: req.cloud_account_id.map(|a| a.0.to_string()),
                        reset_at_utc: None,
                        message: "No user quota or account grant configured".to_string(),
                    }));
                }
                let (code, dim) = match req.action_type {
                    QuotaActionType::RotateIp => (
                        QuotaViolationCode::QuotaExceededIpRotation,
                        "daily_ip_rotations",
                    ),
                    QuotaActionType::BindDdns => {
                        (QuotaViolationCode::QuotaExceededDdns, "ddns_records")
                    }
                    _ => (QuotaViolationCode::QuotaExceededInstanceCount, "instances"),
                };
                return Err(QuotaError::rejected(QuotaRejection {
                    code,
                    dimension: dim.to_string(),
                    limit: Some("0".to_string()),
                    used: Some("0".to_string()),
                    reserved: Some("0".to_string()),
                    requested: Some(req.delta_count.max(1).to_string()),
                    reset_at_utc: None,
                    message: "No user quota configured (default deny)".to_string(),
                }));
            }
        };

        // 3. Quota validity expiry check (`user_quotas.valid_until`).
        if let Some(valid_until) = quota.valid_until {
            if valid_until <= now {
                return Err(QuotaError::rejected(QuotaRejection {
                    code: QuotaViolationCode::UserExpired,
                    dimension: "valid_until".to_string(),
                    limit: Some(valid_until.to_rfc3339()),
                    used: Some(now.to_rfc3339()),
                    reserved: None,
                    requested: None,
                    reset_at_utc: None,
                    message: format!("User quota expired at {}", valid_until.to_rfc3339()),
                }));
            }
        }

        // 4. Account grant check (when `cloud_account_id` is supplied).
        if let Some(account_id) = req.cloud_account_id {
            let valid_grant = ltx
                .grant
                .as_ref()
                .is_some_and(|g| g.status == "active" && g.expires_at.is_none_or(|exp| exp > now));
            if !valid_grant {
                return Err(QuotaError::rejected(QuotaRejection {
                    code: QuotaViolationCode::QuotaExceededAccount,
                    dimension: "allowed_account_ids".to_string(),
                    limit: None,
                    used: None,
                    reserved: None,
                    requested: Some(account_id.0.to_string()),
                    reset_at_utc: None,
                    message: format!(
                        "Cloud account {} is not granted or grant expired/revoked",
                        account_id.0
                    ),
                }));
            }
        }

        // 5. Per-item dimension checks: region, bundle, blueprint, single-instance price.
        for item in &req.items {
            if !is_allowed_in_list(&quota.allowed_regions, &item.region)
                || ltx
                    .grant
                    .as_ref()
                    .is_some_and(|g| !is_allowed_in_list(&g.allowed_regions, &item.region))
            {
                return Err(QuotaError::rejected(QuotaRejection {
                    code: QuotaViolationCode::QuotaExceededRegion,
                    dimension: "allowed_regions".to_string(),
                    limit: Some(format!("{:?}", quota.allowed_regions)),
                    used: None,
                    reserved: None,
                    requested: Some(item.region.clone()),
                    reset_at_utc: None,
                    message: format!("Region '{}' is not in user's allowed regions", item.region),
                }));
            }

            if !is_allowed_in_list(&quota.allowed_bundles, &item.bundle_id)
                || ltx
                    .grant
                    .as_ref()
                    .is_some_and(|g| !is_allowed_in_list(&g.allowed_bundles, &item.bundle_id))
            {
                return Err(QuotaError::rejected(QuotaRejection {
                    code: QuotaViolationCode::QuotaExceededBundle,
                    dimension: "allowed_bundles".to_string(),
                    limit: Some(format!("{:?}", quota.allowed_bundles)),
                    used: None,
                    reserved: None,
                    requested: Some(item.bundle_id.clone()),
                    reset_at_utc: None,
                    message: format!(
                        "Bundle '{}' is not in user's allowed bundles",
                        item.bundle_id
                    ),
                }));
            }

            if !is_allowed_in_list(&quota.allowed_blueprints, &item.blueprint_id)
                || ltx
                    .grant
                    .as_ref()
                    .is_some_and(|g| !is_allowed_in_list(&g.allowed_blueprints, &item.blueprint_id))
            {
                return Err(QuotaError::rejected(QuotaRejection {
                    code: QuotaViolationCode::QuotaExceededBlueprint,
                    dimension: "allowed_blueprints".to_string(),
                    limit: Some(format!("{:?}", quota.allowed_blueprints)),
                    used: None,
                    reserved: None,
                    requested: Some(item.blueprint_id.clone()),
                    reset_at_utc: None,
                    message: format!(
                        "Blueprint '{}' is not in user's allowed blueprints",
                        item.blueprint_id
                    ),
                }));
            }

            if let Some(max_price) = quota.max_bundle_price {
                if let Some(unit_price) = item.unit_monthly_price {
                    if unit_price.currency != max_price.currency {
                        return Err(QuotaError::rejected(QuotaRejection {
                            code: QuotaViolationCode::QuotaExceededPrice,
                            dimension: "max_instance_price".to_string(),
                            limit: Some(format!(
                                "{} {}",
                                max_price.to_decimal(),
                                max_price.currency
                            )),
                            used: None,
                            reserved: None,
                            requested: Some(format!(
                                "{} {}",
                                unit_price.to_decimal(),
                                unit_price.currency
                            )),
                            reset_at_utc: None,
                            message: format!(
                                "Instance currency {} does not match configured limit currency {}",
                                unit_price.currency, max_price.currency
                            ),
                        }));
                    }
                    if unit_price.to_decimal() > max_price.to_decimal() {
                        return Err(QuotaError::rejected(QuotaRejection {
                            code: QuotaViolationCode::QuotaExceededPrice,
                            dimension: "max_instance_price".to_string(),
                            limit: Some(format!(
                                "{} {}",
                                max_price.to_decimal(),
                                max_price.currency
                            )),
                            used: None,
                            reserved: None,
                            requested: Some(format!(
                                "{} {}",
                                unit_price.to_decimal(),
                                unit_price.currency
                            )),
                            reset_at_utc: None,
                            message: format!(
                                "Single-instance monthly price {} {} exceeds limit {} {}",
                                unit_price.to_decimal(),
                                unit_price.currency,
                                max_price.to_decimal(),
                                max_price.currency
                            ),
                        }));
                    }
                }
            }
        }

        // 6. Aggregate numeric capacity checks (using locked `user_quota_counters`).
        if instances_delta > 0 {
            let used = ltx.counter.active_instances_count;
            let reserved = ltx.counter.reserved_instances_count;
            if used + reserved + instances_delta > quota.max_instances {
                return Err(QuotaError::rejected(QuotaRejection {
                    code: QuotaViolationCode::QuotaExceededInstanceCount,
                    dimension: "instances".to_string(),
                    limit: Some(quota.max_instances.to_string()),
                    used: Some(used.to_string()),
                    reserved: Some(reserved.to_string()),
                    requested: Some(instances_delta.to_string()),
                    reset_at_utc: None,
                    message: format!(
                        "Instance quota exceeded: limit={}, used={}, reserved={}, requested={}",
                        quota.max_instances, used, reserved, instances_delta
                    ),
                }));
            }
        }

        if daily_creates_delta > 0 {
            let used = ltx.counter.daily_creates_used;
            let reserved = ltx.counter.daily_creates_reserved;
            if used + reserved + daily_creates_delta > quota.max_daily_creates {
                return Err(QuotaError::rejected(QuotaRejection {
                    code: QuotaViolationCode::QuotaExceededDailyCreates,
                    dimension: "daily_creates".to_string(),
                    limit: Some(quota.max_daily_creates.to_string()),
                    used: Some(used.to_string()),
                    reserved: Some(reserved.to_string()),
                    requested: Some(daily_creates_delta.to_string()),
                    reset_at_utc: Some(next_day_utc),
                    message: format!(
                        "Daily create quota exceeded: limit={}, used={}, reserved={}, requested={}, resets_at={}",
                        quota.max_daily_creates,
                        used,
                        reserved,
                        daily_creates_delta,
                        next_day_utc.to_rfc3339()
                    ),
                }));
            }
        }

        if req.action_type.is_instance_creation() {
            if let Some(traffic_limit) = quota.monthly_traffic_bytes {
                if ltx.monthly_traffic_used_bytes >= traffic_limit {
                    return Err(QuotaError::rejected(QuotaRejection {
                        code: QuotaViolationCode::QuotaExceededTraffic,
                        dimension: "monthly_traffic_bytes".to_string(),
                        limit: Some(traffic_limit.to_string()),
                        used: Some(ltx.monthly_traffic_used_bytes.to_string()),
                        reserved: Some("0".to_string()),
                        requested: Some("1".to_string()),
                        reset_at_utc: Some(next_month_utc),
                        message: format!(
                            "Monthly traffic quota exceeded: limit={} bytes, used={} bytes, resets_at={}",
                            traffic_limit,
                            ltx.monthly_traffic_used_bytes,
                            next_month_utc.to_rfc3339()
                        ),
                    }));
                }
            }
        }

        // Monthly cost budget and pause-create budget enforcement.
        if req.action_type.is_instance_creation() {
            check_monthly_budget_and_pause_policies(
                quota,
                &ltx.counter,
                ltx.month_utc,
                &ltx.currency_aggregates,
                &ltx.currency_aggregate,
                &ltx.pause_budgets,
                total_cost_dec,
                resolved_currency,
                next_month_utc,
            )?;
        }

        if daily_ip_rotations_delta > 0 {
            let used = ltx.counter.daily_ip_rotations_used;
            let reserved = ltx.counter.daily_ip_rotations_reserved;
            if used + reserved + daily_ip_rotations_delta > quota.max_daily_ip_rotations {
                return Err(QuotaError::rejected(QuotaRejection {
                    code: QuotaViolationCode::QuotaExceededIpRotation,
                    dimension: "daily_ip_rotations".to_string(),
                    limit: Some(quota.max_daily_ip_rotations.to_string()),
                    used: Some(used.to_string()),
                    reserved: Some(reserved.to_string()),
                    requested: Some(daily_ip_rotations_delta.to_string()),
                    reset_at_utc: Some(next_day_utc),
                    message: format!(
                        "Daily IP rotation quota exceeded: limit={}, used={}, reserved={}, requested={}, resets_at={}",
                        quota.max_daily_ip_rotations,
                        used,
                        reserved,
                        daily_ip_rotations_delta,
                        next_day_utc.to_rfc3339()
                    ),
                }));
            }
        }

        if ddns_bindings_delta > 0 {
            let used = ltx.counter.ddns_bindings_used;
            let reserved = ltx.counter.ddns_bindings_reserved;
            if used + reserved + ddns_bindings_delta > quota.max_ddns_bindings {
                return Err(QuotaError::rejected(QuotaRejection {
                    code: QuotaViolationCode::QuotaExceededDdns,
                    dimension: "ddns_records".to_string(),
                    limit: Some(quota.max_ddns_bindings.to_string()),
                    used: Some(used.to_string()),
                    reserved: Some(reserved.to_string()),
                    requested: Some(ddns_bindings_delta.to_string()),
                    reset_at_utc: None,
                    message: format!(
                        "DDNS binding quota exceeded: limit={}, used={}, reserved={}, requested={}",
                        quota.max_ddns_bindings, used, reserved, ddns_bindings_delta
                    ),
                }));
            }
        }

        let insert_params = InsertQuotaReservationParams {
            tenant_user_id: req.tenant_user_id,
            cloud_account_id: req.cloud_account_id,
            idempotency_key: req.idempotency_key,
            action_type: req.action_type.as_db_str().to_string(),
            instances_delta,
            daily_creates_delta,
            daily_ip_rotations_delta,
            ddns_bindings_delta,
            cost_delta: total_cost_dec,
            cost_currency: resolved_currency,
            quota_date_utc: ltx.today_utc,
            quota_month_utc: ltx.month_utc,
        };

        let row = self
            .repo
            .commit_locked_reservation(ltx, &insert_params)
            .await
            .map_err(QuotaError::Core)?;

        QuotaReservationOutcome::from_row(row, false).map_err(QuotaError::Core)
    }

    pub async fn reserve_core(
        &self,
        principal: &AuthPrincipal,
        req: QuotaReservationRequest,
    ) -> CoreResult<QuotaReservationOutcome> {
        self.reserve(principal, req).await.map_err(CoreError::from)
    }

    pub async fn commit(
        &self,
        principal: &AuthPrincipal,
        reservation_id: QuotaReservationId,
    ) -> CoreResult<QuotaReservationOutcome> {
        let now = self.clock.now_utc();
        let row = self
            .repo
            .resolve_reservation(
                principal,
                reservation_id,
                ReservationResolutionInput::CommitAll,
                now,
            )
            .await?;
        QuotaReservationOutcome::from_row(row, false)
    }

    pub async fn release(
        &self,
        principal: &AuthPrincipal,
        reservation_id: QuotaReservationId,
    ) -> CoreResult<QuotaReservationOutcome> {
        let now = self.clock.now_utc();
        let row = self
            .repo
            .resolve_reservation(
                principal,
                reservation_id,
                ReservationResolutionInput::ReleaseAll,
                now,
            )
            .await?;
        QuotaReservationOutcome::from_row(row, false)
    }

    /// Hold a reservation in `reconciling_unknown` (`accepted_unknown` / `waiting_verification`)
    /// until cloud reconciliation confirms presence or absence.
    pub async fn mark_reconciling_unknown(
        &self,
        principal: &AuthPrincipal,
        reservation_id: QuotaReservationId,
    ) -> CoreResult<QuotaReservationOutcome> {
        let row = self
            .repo
            .mark_reservation_reconciling_unknown(principal, reservation_id)
            .await?;
        QuotaReservationOutcome::from_row(row, false)
    }

    /// Release only the failed portion, commit any succeeded portion, and retain any unknown
    /// portion in `reconciling_unknown`.
    pub async fn resolve_partial(
        &self,
        principal: &AuthPrincipal,
        reservation_id: QuotaReservationId,
        resolution: PartialReservationResolution,
    ) -> CoreResult<QuotaReservationOutcome> {
        let now = self.clock.now_utc();
        let row = self
            .repo
            .resolve_reservation(
                principal,
                reservation_id,
                ReservationResolutionInput::Partial {
                    succeeded_instances: resolution.succeeded_instances,
                    failed_instances: resolution.failed_instances,
                    unknown_instances: resolution.unknown_instances,
                    succeeded_daily_creates: resolution.succeeded_daily_creates,
                    failed_daily_creates: resolution.failed_daily_creates,
                    unknown_daily_creates: resolution.unknown_daily_creates,
                    succeeded_daily_ip_rotations: resolution.succeeded_daily_ip_rotations,
                    failed_daily_ip_rotations: resolution.failed_daily_ip_rotations,
                    unknown_daily_ip_rotations: resolution.unknown_daily_ip_rotations,
                    succeeded_ddns_bindings: resolution.succeeded_ddns_bindings,
                    failed_ddns_bindings: resolution.failed_ddns_bindings,
                    unknown_ddns_bindings: resolution.unknown_ddns_bindings,
                    succeeded_cost: resolution.succeeded_cost,
                    failed_cost: resolution.failed_cost,
                    unknown_cost: resolution.unknown_cost,
                },
                now,
            )
            .await?;
        QuotaReservationOutcome::from_row(row, false)
    }

    pub async fn reconcile_unknown_confirmed_exists(
        &self,
        principal: &AuthPrincipal,
        reservation_id: QuotaReservationId,
    ) -> CoreResult<QuotaReservationOutcome> {
        self.commit(principal, reservation_id).await
    }

    pub async fn reconcile_unknown_confirmed_absent(
        &self,
        principal: &AuthPrincipal,
        reservation_id: QuotaReservationId,
    ) -> CoreResult<QuotaReservationOutcome> {
        self.release(principal, reservation_id).await
    }

    /// Release instance slot(s) only after confirmed cloud deletion.
    /// Daily create quota is NEVER refunded!
    pub async fn confirm_instance_deleted(
        &self,
        principal: &AuthPrincipal,
        target_user_id: UserId,
        count: u32,
    ) -> CoreResult<UserQuotaCounter> {
        let count_i32 = i32::try_from(count)
            .map_err(|_| CoreError::new(ErrorCode::ValidationError, "count overflows i32"))?;
        self.repo
            .confirm_instance_deleted(principal, target_user_id, count_i32, self.clock.now_utc())
            .await
    }

    pub async fn release_ddns_binding(
        &self,
        principal: &AuthPrincipal,
        target_user_id: UserId,
        count: u32,
    ) -> CoreResult<UserQuotaCounter> {
        let count_i32 = i32::try_from(count)
            .map_err(|_| CoreError::new(ErrorCode::ValidationError, "count overflows i32"))?;
        self.repo
            .release_ddns_binding(principal, target_user_id, count_i32, self.clock.now_utc())
            .await
    }

    pub async fn check_destroy_permission(
        &self,
        principal: &AuthPrincipal,
        target_user_id: UserId,
        auto_destroy: bool,
    ) -> Result<(), QuotaError> {
        let now = self.clock.now_utc();
        let snap = self
            .repo
            .get_quota_summary_snapshot(principal, target_user_id, now)
            .await?
            .ok_or_else(|| {
                QuotaError::Core(CoreError::new(ErrorCode::NotFound, "Target user not found"))
            })?;

        if snap.user_status == "expired"
            || snap.user_expires_at.is_some_and(|exp| exp <= now)
            || snap
                .quota
                .as_ref()
                .and_then(|q| q.valid_until)
                .is_some_and(|exp| exp <= now)
        {
            return Err(QuotaError::rejected(QuotaRejection {
                code: QuotaViolationCode::UserExpired,
                dimension: "valid_until".to_string(),
                limit: None,
                used: None,
                reserved: None,
                requested: None,
                reset_at_utc: None,
                message: "User account or quota validity has expired".to_string(),
            }));
        }

        let quota: Option<&UserQuota> = snap.quota.as_ref();
        if !quota.is_some_and(|q| q.can_destroy) {
            return Err(QuotaError::rejected(QuotaRejection {
                code: QuotaViolationCode::QuotaDestroyForbidden,
                dimension: "allow_destroy".to_string(),
                limit: Some("false".to_string()),
                used: None,
                reserved: None,
                requested: Some("true".to_string()),
                reset_at_utc: None,
                message: "User does not have instance destroy permission".to_string(),
            }));
        }

        if auto_destroy && !quota.is_some_and(|q| q.can_auto_destroy) {
            return Err(QuotaError::rejected(QuotaRejection {
                code: QuotaViolationCode::QuotaAutoDestroyForbidden,
                dimension: "allow_auto_destroy".to_string(),
                limit: Some("false".to_string()),
                used: None,
                reserved: None,
                requested: Some("true".to_string()),
                reset_at_utc: None,
                message: "User does not have automatic instance destruction permission".to_string(),
            }));
        }

        Ok(())
    }

    pub async fn get_raw_quota(
        &self,
        principal: &AuthPrincipal,
        target_user_id: UserId,
    ) -> CoreResult<Option<UserQuota>> {
        self.repo.get_user_quota(principal, target_user_id).await
    }

    pub async fn get_raw_counters(
        &self,
        principal: &AuthPrincipal,
        target_user_id: UserId,
    ) -> CoreResult<Option<UserQuotaCounter>> {
        self.repo.get_user_counters(principal, target_user_id).await
    }

    pub async fn verify_and_consume_confirmation_token(
        &self,
        principal: &AuthPrincipal,
        raw_token: &str,
        action_type: &str,
        target_scope_digest: &[u8],
        params_digest: &[u8],
    ) -> CoreResult<()> {
        let token_hash = Sha256::digest(raw_token.as_bytes());
        self.repo
            .verify_and_consume_confirmation_token(
                principal,
                token_hash.as_slice(),
                action_type,
                target_scope_digest,
                params_digest,
                self.clock.now_utc(),
            )
            .await
    }

    pub async fn check_or_start_idempotency(
        &self,
        principal: &AuthPrincipal,
        action_type: &str,
        idempotency_key: &str,
        request_digest: &[u8],
    ) -> CoreResult<cp_db::repos::c03::DbIdempotencyOutcome> {
        self.repo
            .check_or_start_idempotency(
                principal,
                action_type,
                idempotency_key,
                request_digest,
                self.clock.now_utc(),
            )
            .await
    }

    pub async fn complete_idempotency(
        &self,
        principal: &AuthPrincipal,
        action_type: &str,
        idempotency_key: &str,
        http_status: i32,
        response_body: &serde_json::Value,
    ) -> CoreResult<()> {
        self.repo
            .complete_idempotency(
                principal,
                action_type,
                idempotency_key,
                http_status,
                response_body,
                self.clock.now_utc(),
            )
            .await
    }

    pub async fn abort_in_progress_idempotency(
        &self,
        principal: &AuthPrincipal,
        action_type: &str,
        idempotency_key: &str,
    ) -> CoreResult<()> {
        self.repo
            .abort_in_progress_idempotency(principal, action_type, idempotency_key)
            .await
    }
}
