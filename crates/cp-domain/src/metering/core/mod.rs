//! Task B03: Ported CloudFuse quota/allowance math, UTC billing months, bidirectional 300s/hourly/daily
//! pairing, non-overlapping backfill reconciliation, and checked integer threshold math (`CF-01`, `NET-01`..`NET-03`).

pub mod math;
pub mod pairing;
pub mod quota;
pub mod units;
pub mod window;

pub use math::{
    basis_points_threshold_reached, basis_points_threshold_reached_u128,
    checked_usage_basis_points, evaluate_threshold_tier, usage_percent, BASIS_POINTS_DENOMINATOR,
};
pub use pairing::{
    pair_daily_windows, pair_daily_windows_strict, pair_hourly_windows, pair_hourly_windows_strict,
    pair_metric_points_300s, parse_lightsail_datapoints, parse_metric_points, parse_timestamp,
    reconcile_non_overlapping_windows, select_coarse_backfill_windows, value_as_f64,
    BackfillGranularity, BackfillWindowRequest, LegacyHourlyEntry, LegacyLedgerEntry, MetricPoint,
    PairedMetricWindow, PairedWindowSeries, ReconciledSeries,
};
pub use quota::{
    bundle_monthly_gb, bundle_monthly_tb, effective_bundle_quota_bytes, is_half_allowance_region,
    lightsail_bundle_monthly_bytes, normalize_bundle_equivalence_group, parse_allocated_gb_value,
    resolve_bundle_quota_with_fallback, BundleQuotaResolution, QuotaSource, QuotaSourceKind,
    StaticBundleTableMetadata, HALF_ALLOWANCE_REGIONS, KNOWN_LIGHTSAIL_REGIONS,
    STATIC_BUNDLE_TABLE_VERSION,
};
pub use units::{
    aws_plan_tb_to_bytes, f64_bytes_to_i64, gb_to_bytes, gb_to_bytes_u128, gib_to_bytes,
    gib_to_bytes_u128, tb_to_bytes, tb_to_bytes_u128, tib_to_bytes, tib_to_bytes_u128,
    unit_factor_u128, unit_to_bytes_i64, unit_to_bytes_u128, AWS_PLAN_GB_PER_TB, BINARY_GIB_BYTES,
    BINARY_KIB_BYTES, BINARY_MIB_BYTES, BINARY_TIB_BYTES, DECIMAL_GB_BYTES, DECIMAL_KB_BYTES,
    DECIMAL_MB_BYTES, DECIMAL_TB_BYTES,
};
pub use window::{
    amz_date, billing_period, billing_period_bounds, bucket_300s_bounds, bucket_300s_from_start,
    civil_from_days, days_from_civil, hourly_window_start, utc_day, utc_day_to_ms,
    validate_aligned_single_month_range, BillingPeriod, Bucket300sBounds, DAILY_METRIC_PERIOD_SECS,
    DEFAULT_STALE_AFTER_SECS, HOURLY_METRIC_PERIOD_SECS, HOURLY_WINDOW_HOURS,
    METRIC_PERIOD_300S_SECS, RETENTION_300S_DAYS, RETENTION_HOURLY_DAYS,
};

use cp_core::BucketStatus;

pub fn _check_metering_contract(_status: BucketStatus) {}

#[cfg(test)]
mod tests;
