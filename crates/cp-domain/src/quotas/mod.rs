//! Task C03: User multi-dimensional quotas, UTC daily/monthly resets, atomic reservation,
//! per-currency budget deduplication, and 20-way concurrency guard (`ID-03`).

pub mod service;
pub mod types;

pub use service::{
    build_quota_summary, check_monthly_budget_and_pause_policies,
    compute_deduplicated_currency_spend, next_utc_midnight, next_utc_month_start, sha256_bytes,
    QuotaReservationService, SystemClock,
};
pub use types::{
    CurrencyBudgetSummary, PartialReservationResolution, QuotaActionType, QuotaError,
    QuotaMetricDto, QuotaRejection, QuotaReservationItem, QuotaReservationOutcome,
    QuotaReservationRequest, QuotaReservationStatus, QuotaViolationCode, UpdateUserQuotaCommand,
    UserQuotaSummaryDto,
};

use cp_core::CoreResult;

pub fn quotas_module_ready() -> CoreResult<()> {
    Ok(())
}
