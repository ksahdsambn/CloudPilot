//! UTC billing periods, day/hour/300s boundaries, and single-month half-open `[start, end)` validation
//! (`CF-01`, `NET-01`).

use chrono::{DateTime, Duration, NaiveDate, Utc};
use cp_core::{CoreError, CoreResult, ErrorCode};
use serde::{Deserialize, Serialize};

pub const DAILY_METRIC_PERIOD_SECS: i64 = 86_400;
pub const HOURLY_METRIC_PERIOD_SECS: i64 = 3_600;
pub const METRIC_PERIOD_300S_SECS: i64 = 300;
pub const HOURLY_WINDOW_HOURS: i64 = 24;
pub const RETENTION_300S_DAYS: i64 = 63;
pub const RETENTION_HOURLY_DAYS: i64 = 455;
pub const DEFAULT_STALE_AFTER_SECS: i64 = 15 * 60;

const MS_PER_DAY: i64 = 86_400_000;

/// UTC natural month billing period (`[start, end)` left-closed right-open).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BillingPeriod {
    pub key: String,
    pub month: NaiveDate,
    pub start_ms: i64,
    pub end_ms: i64,
    pub start_utc: DateTime<Utc>,
    pub end_utc: DateTime<Utc>,
    pub label: String,
}

impl BillingPeriod {
    #[must_use]
    pub fn contains_ms(&self, at_ms: i64) -> bool {
        (self.start_ms..self.end_ms).contains(&at_ms)
    }

    #[must_use]
    pub fn contains(&self, at: DateTime<Utc>) -> bool {
        at >= self.start_utc && at < self.end_utc
    }
}

/// Howard Hinnant's civil-from-days algorithm (ported verbatim from CloudFuse `lightsail.rs`).
#[must_use]
pub fn civil_from_days(days: i64) -> (i32, u32, u32) {
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    ((y + i64::from(m <= 2)) as i32, m, d)
}

/// Howard Hinnant's days-from-civil algorithm (ported verbatim from CloudFuse `lightsail.rs`).
#[must_use]
pub fn days_from_civil(year: i32, month: u32, day: u32) -> i64 {
    let y = if month <= 2 { year - 1 } else { year } as i64;
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = (y - era * 400) as u64;
    let mp = if month > 2 { month - 3 } else { month + 9 } as u64;
    let doy = (153 * mp + 2) / 5 + u64::from(day) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe as i64 - 719_468
}

/// Computes the UTC natural month billing period containing `at_ms`.
#[must_use]
pub fn billing_period(at_ms: i64) -> BillingPeriod {
    let days = at_ms.div_euclid(MS_PER_DAY);
    let (year, month, _) = civil_from_days(days);
    let start_ms = days_from_civil(year, month, 1) * MS_PER_DAY;
    let (next_year, next_month) = if month == 12 {
        (year + 1, 1)
    } else {
        (year, month + 1)
    };
    let end_ms = days_from_civil(next_year, next_month, 1) * MS_PER_DAY;
    let month_date = NaiveDate::from_ymd_opt(year, month, 1)
        .unwrap_or_else(|| NaiveDate::from_ymd_opt(1970, 1, 1).expect("epoch"));
    let start_utc = DateTime::<Utc>::from_timestamp_millis(start_ms)
        .unwrap_or_else(|| DateTime::<Utc>::from_timestamp_millis(0).expect("epoch"));
    let end_utc = DateTime::<Utc>::from_timestamp_millis(end_ms)
        .unwrap_or_else(|| DateTime::<Utc>::from_timestamp_millis(0).expect("epoch"));
    BillingPeriod {
        key: format!("{year:04}-{month:02}"),
        month: month_date,
        start_ms,
        end_ms,
        start_utc,
        end_utc,
        label: format!("{year} 年 {month} 月（UTC）"),
    }
}

/// Computes the UTC natural month billing period bounds containing `at`.
#[must_use]
pub fn billing_period_bounds(at: DateTime<Utc>) -> BillingPeriod {
    billing_period(at.timestamp_millis())
}

/// Computes the 24-hour backfill start timestamp (aligned to UTC hour, clamped to `period_start_secs`).
#[must_use]
pub fn hourly_window_start(now_secs: i64, period_start_secs: i64) -> i64 {
    let current_hour = now_secs.div_euclid(HOURLY_METRIC_PERIOD_SECS) * HOURLY_METRIC_PERIOD_SECS;
    (current_hour - HOURLY_WINDOW_HOURS * HOURLY_METRIC_PERIOD_SECS).max(period_start_secs)
}

/// Formats Unix milliseconds as UTC date string `YYYY-MM-DD`.
#[must_use]
pub fn utc_day(ms: i64) -> String {
    let days = ms.div_euclid(MS_PER_DAY);
    let (year, month, day) = civil_from_days(days);
    format!("{year:04}-{month:02}-{day:02}")
}

/// Parses strict `YYYY-MM-DD` UTC calendar date to midnight UTC milliseconds.
/// Rejects invalid calendar dates such as `2026-02-30` or malformed strings.
#[must_use]
pub fn utc_day_to_ms(day: &str) -> Option<i64> {
    let trimmed = day.trim();
    let mut parts = trimmed.split('-');
    let year_str = parts.next()?;
    let month_str = parts.next()?;
    let day_str = parts.next()?;
    if parts.next().is_some() || month_str.len() != 2 || day_str.len() != 2 {
        return None;
    }
    let year: i32 = year_str.parse().ok()?;
    let month: u32 = month_str.parse().ok()?;
    let day_num: u32 = day_str.parse().ok()?;
    // Strict calendar date validation (prevents overflow like Feb 30 wrapping to March)
    let _ = NaiveDate::from_ymd_opt(year, month, day_num)?;
    Some(days_from_civil(year, month, day_num) * MS_PER_DAY)
}

/// Formats Unix milliseconds as AWS SigV4 timestamp `YYYYMMDDTHHMMSSZ`.
#[must_use]
pub fn amz_date(ms: i64) -> String {
    DateTime::<Utc>::from_timestamp_millis(ms)
        .unwrap_or_else(|| DateTime::<Utc>::from_timestamp_millis(0).expect("epoch"))
        .format("%Y%m%dT%H%M%SZ")
        .to_string()
}

/// Validated `[start, end)` left-closed right-open 300-second bucket strictly within one UTC month.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Bucket300sBounds {
    pub start: DateTime<Utc>,
    pub end: DateTime<Utc>,
    pub billing_period_month: NaiveDate,
}

/// Validates a `[start, end)` 300-second bucket strictly within a single UTC billing month.
///
/// Rejects:
/// - Non-zero subsecond nanoseconds
/// - Unaligned timestamps (`epoch_sec % 300 != 0`)
/// - Non-300s intervals (`end - start != 300s`, including reversed or empty intervals)
/// - Cross-month intervals where `start` and `end - 1ns` belong to different UTC months
pub fn bucket_300s_bounds(
    start: DateTime<Utc>,
    end: DateTime<Utc>,
) -> CoreResult<Bucket300sBounds> {
    if start.timestamp_subsec_nanos() != 0 || end.timestamp_subsec_nanos() != 0 {
        return Err(CoreError::new(
            ErrorCode::ValidationError,
            "300s bucket bounds must have zero subsecond nanoseconds",
        ));
    }
    if start.timestamp().rem_euclid(METRIC_PERIOD_300S_SECS) != 0
        || end.timestamp().rem_euclid(METRIC_PERIOD_300S_SECS) != 0
    {
        return Err(CoreError::new(
            ErrorCode::ValidationError,
            "300s bucket bounds must align to 300-second UTC boundaries",
        ));
    }
    if end <= start || (end - start).num_seconds() != METRIC_PERIOD_300S_SECS {
        return Err(CoreError::new(
            ErrorCode::ValidationError,
            "300s bucket must be a left-closed right-open [start, end) interval of exactly 300 seconds",
        ));
    }
    let start_period = billing_period_bounds(start);
    let end_inclusive_period = billing_period_bounds(end - Duration::nanoseconds(1));
    if start_period.month != end_inclusive_period.month {
        return Err(CoreError::new(
            ErrorCode::ValidationError,
            format!(
                "300s bucket [{start}, {end}) crosses UTC billing month boundary ({} -> {})",
                start_period.key, end_inclusive_period.key
            ),
        ));
    }
    Ok(Bucket300sBounds {
        start,
        end,
        billing_period_month: start_period.month,
    })
}

/// Constructs validated `[start, start + 300s)` bounds from an aligned start timestamp.
pub fn bucket_300s_from_start(start: DateTime<Utc>) -> CoreResult<Bucket300sBounds> {
    bucket_300s_bounds(start, start + Duration::seconds(METRIC_PERIOD_300S_SECS))
}

/// Validates an arbitrary `[start, end)` range aligned to `period_secs` within a single UTC month.
pub fn validate_aligned_single_month_range(
    start: DateTime<Utc>,
    end: DateTime<Utc>,
    period_secs: i64,
) -> CoreResult<NaiveDate> {
    if period_secs <= 0 {
        return Err(CoreError::new(
            ErrorCode::ValidationError,
            "metric period_secs must be positive",
        ));
    }
    if start.timestamp_subsec_nanos() != 0 || end.timestamp_subsec_nanos() != 0 {
        return Err(CoreError::new(
            ErrorCode::ValidationError,
            "window bounds must have zero subsecond nanoseconds",
        ));
    }
    if start.timestamp().rem_euclid(period_secs) != 0
        || end.timestamp().rem_euclid(period_secs) != 0
    {
        return Err(CoreError::new(
            ErrorCode::ValidationError,
            format!("window bounds must align to {period_secs}-second UTC boundaries"),
        ));
    }
    if end <= start {
        return Err(CoreError::new(
            ErrorCode::ValidationError,
            "window end must be strictly greater than window start",
        ));
    }
    let span_secs = (end - start).num_seconds();
    if span_secs % period_secs != 0 {
        return Err(CoreError::new(
            ErrorCode::ValidationError,
            "window duration must be an integer multiple of period_secs",
        ));
    }
    let start_period = billing_period_bounds(start);
    let end_inclusive_period = billing_period_bounds(end - Duration::nanoseconds(1));
    if start_period.month != end_inclusive_period.month {
        return Err(CoreError::new(
            ErrorCode::ValidationError,
            format!(
                "window [{start}, {end}) crosses UTC billing month boundary ({} -> {})",
                start_period.key, end_inclusive_period.key
            ),
        ));
    }
    Ok(start_period.month)
}
