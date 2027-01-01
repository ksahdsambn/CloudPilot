//! Strict 1:1 `NetworkIn` + `NetworkOut` pairing across 300s / 3600s / 86400s windows,
//! explicit missing/partial/negative_anomaly/stale flagging, and non-overlapping coarse backfill
//! reconciliation (`CF-01`, `NET-01`).

use crate::metering::core::units::f64_bytes_to_i64;
use crate::metering::core::window::{
    bucket_300s_bounds, utc_day, validate_aligned_single_month_range, DAILY_METRIC_PERIOD_SECS,
    DEFAULT_STALE_AFTER_SECS, HOURLY_METRIC_PERIOD_SECS, METRIC_PERIOD_300S_SECS,
    RETENTION_300S_DAYS, RETENTION_HOURLY_DAYS,
};
use chrono::{DateTime, Duration, NaiveDate, Utc};
use cp_core::{
    AccountId, BucketStatus, CoreError, CoreResult, ErrorCode, InstanceId,
    LightsailMetricDatapoint, TrafficMetricBucket, UserId,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;

/// Upstream-compatible metric datapoint (`timestamp` in Unix seconds, `sum` in Bytes).
#[derive(Clone, Debug, PartialEq)]
pub struct MetricPoint {
    pub timestamp: i64,
    pub sum: f64,
}

impl From<&MetricPoint> for LightsailMetricDatapoint {
    fn from(pt: &MetricPoint) -> Self {
        let timestamp = DateTime::<Utc>::from_timestamp(pt.timestamp, 0)
            .unwrap_or_else(|| DateTime::<Utc>::from_timestamp(0, 0).expect("epoch"));
        Self {
            timestamp,
            sum: Some(pt.sum),
            unit: "Bytes".to_string(),
        }
    }
}

/// Upstream-compatible daily ledger entry for differential regression verification.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LegacyLedgerEntry {
    pub hour_mask: i64,
    pub day: String,
    pub in_bytes: i64,
    pub out_bytes: i64,
}

/// Upstream-compatible hourly entry for differential regression verification.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LegacyHourlyEntry {
    pub hour_ms: i64,
    pub bytes: i64,
}

/// Paired bidirectional traffic window at 300s, 3600s, or 86400s granularity.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PairedMetricWindow {
    pub bucket_start: DateTime<Utc>,
    pub bucket_end: DateTime<Utc>,
    pub period_seconds: i32,
    pub billing_period_month: NaiveDate,
    pub bytes_in: Option<i64>,
    pub bytes_out: Option<i64>,
    pub status: BucketStatus,
    pub is_stale: bool,
}

impl PairedMetricWindow {
    #[must_use]
    pub fn total_bytes(&self) -> Option<i64> {
        if self.status != BucketStatus::Valid {
            return None;
        }
        match (self.bytes_in, self.bytes_out) {
            (Some(i), Some(o)) if i >= 0 && o >= 0 => i.checked_add(o),
            _ => None,
        }
    }

    #[must_use]
    pub fn to_traffic_metric_bucket(
        &self,
        instance_id: InstanceId,
        tenant_user_id: Option<UserId>,
        cloud_account_id: AccountId,
        resource_generation: i64,
        source: impl Into<String>,
        revision: i32,
    ) -> TrafficMetricBucket {
        TrafficMetricBucket {
            instance_id,
            tenant_user_id,
            cloud_account_id,
            resource_generation,
            billing_period_month: self.billing_period_month,
            bucket_start: self.bucket_start,
            bucket_end: self.bucket_end,
            bytes_in: self.bytes_in,
            bytes_out: self.bytes_out,
            data_quality: self.status,
            source: source.into(),
            revision,
        }
    }
}

/// Aggregated result of pairing `NetworkIn` and `NetworkOut` over `[window_start, window_end)`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PairedWindowSeries {
    pub buckets: Vec<PairedMetricWindow>,
    pub period_seconds: i32,
    pub billing_period_month: NaiveDate,
    pub latest_complete_bucket_end: Option<DateTime<Utc>>,
    pub lag_seconds: Option<i64>,
    pub is_stale: bool,
    pub valid_count: usize,
    pub missing_count: usize,
    pub partial_count: usize,
    pub negative_anomaly_count: usize,
    pub total_valid_in_bytes: i64,
    pub total_valid_out_bytes: i64,
}

impl PairedWindowSeries {
    #[must_use]
    pub fn has_gaps_or_anomalies(&self) -> bool {
        self.missing_count > 0 || self.partial_count > 0 || self.negative_anomaly_count > 0
    }
}

/// Parses AWS Lightsail `GetInstanceMetricData` JSON payload strictly (ported from `lightsail.rs::parse_metric_points`).
pub fn parse_metric_points(value: &Value) -> CoreResult<Vec<MetricPoint>> {
    let invalid = || {
        CoreError::new(
            ErrorCode::ValidationError,
            "missing or invalid metricData payload",
        )
    };
    let items = value["metricData"].as_array().ok_or_else(invalid)?;
    items
        .iter()
        .map(|item| {
            let timestamp = parse_timestamp(&item["timestamp"]).ok_or_else(invalid)?;
            let sum = value_as_f64(&item["sum"])
                .filter(|v| v.is_finite() && *v >= 0.0)
                .ok_or_else(invalid)?;
            if item.get("unit").is_some_and(|unit| unit != "Bytes") {
                return Err(invalid());
            }
            Ok(MetricPoint { timestamp, sum })
        })
        .collect()
}

/// Parses AWS Lightsail `GetInstanceMetricData` JSON payload into `LightsailMetricDatapoint`s while
/// preserving missing (`null`) and negative sums so pairing can flag `Missing`/`NegativeAnomaly`.
pub fn parse_lightsail_datapoints(value: &Value) -> CoreResult<Vec<LightsailMetricDatapoint>> {
    let invalid = || {
        CoreError::new(
            ErrorCode::ValidationError,
            "missing or invalid metricData payload",
        )
    };
    let items = value["metricData"].as_array().ok_or_else(invalid)?;
    items
        .iter()
        .map(|item| {
            let ts_secs = parse_timestamp(&item["timestamp"]).ok_or_else(invalid)?;
            let timestamp = DateTime::<Utc>::from_timestamp(ts_secs, 0).ok_or_else(invalid)?;
            let unit = match item.get("unit") {
                Some(Value::String(u)) => u.clone(),
                Some(Value::Null) | None => "Bytes".to_string(),
                Some(_) => return Err(invalid()),
            };
            if unit != "Bytes" {
                return Err(invalid());
            }
            let sum = match item.get("sum") {
                None | Some(Value::Null) => None,
                Some(raw) => Some(value_as_f64(raw).ok_or_else(invalid)?),
            };
            Ok(LightsailMetricDatapoint {
                timestamp,
                sum,
                unit,
            })
        })
        .collect()
}

#[must_use]
pub fn parse_timestamp(value: &Value) -> Option<i64> {
    if let Some(number) = value_as_f64(value) {
        if !number.is_finite() {
            return None;
        }
        let seconds = if number > 1e12 {
            number / 1000.0
        } else {
            number
        };
        return Some(seconds as i64);
    }
    let text = value.as_str()?.trim();
    DateTime::parse_from_rfc3339(text)
        .ok()
        .map(|dt| dt.timestamp())
        .or_else(|| {
            chrono::NaiveDateTime::parse_from_str(text, "%Y-%m-%dT%H:%M:%SZ")
                .ok()
                .map(|naive| naive.and_utc().timestamp())
        })
}

#[must_use]
pub fn value_as_f64(value: &Value) -> Option<f64> {
    value
        .as_f64()
        .or_else(|| value.as_str().and_then(|s| s.trim().parse::<f64>().ok()))
}

fn index_datapoints(
    points: &[LightsailMetricDatapoint],
    window_start: DateTime<Utc>,
    window_end: DateTime<Utc>,
    period_secs: i64,
    side: &str,
) -> CoreResult<BTreeMap<DateTime<Utc>, Option<f64>>> {
    let mut map = BTreeMap::new();
    for dp in points {
        if dp.timestamp < window_start || dp.timestamp >= window_end {
            continue;
        }
        if !dp.unit.is_empty() && dp.unit != "Bytes" {
            return Err(CoreError::new(
                ErrorCode::ValidationError,
                format!("{side} datapoint unit must be Bytes, got {}", dp.unit),
            ));
        }
        if dp.timestamp.timestamp_subsec_nanos() != 0
            || dp.timestamp.timestamp().rem_euclid(period_secs) != 0
        {
            return Err(CoreError::new(
                ErrorCode::ValidationError,
                format!(
                    "{side} datapoint timestamp {} is not aligned to {period_secs}s",
                    dp.timestamp
                ),
            ));
        }
        if map.insert(dp.timestamp, dp.sum).is_some() {
            return Err(CoreError::new(
                ErrorCode::ValidationError,
                format!("duplicate {side} datapoint at {}", dp.timestamp),
            ));
        }
    }
    Ok(map)
}

fn pair_windows_with_period(
    incoming: &[LightsailMetricDatapoint],
    outgoing: &[LightsailMetricDatapoint],
    window_start: DateTime<Utc>,
    window_end: DateTime<Utc>,
    period_secs: i64,
    now_utc: DateTime<Utc>,
    stale_after_seconds: i64,
) -> CoreResult<PairedWindowSeries> {
    if stale_after_seconds < 0 {
        return Err(CoreError::new(
            ErrorCode::ValidationError,
            "stale_after_seconds must be non-negative",
        ));
    }
    let billing_month = validate_aligned_single_month_range(window_start, window_end, period_secs)?;
    let period_i32 = i32::try_from(period_secs)
        .map_err(|_| CoreError::new(ErrorCode::ValidationError, "period_secs overflows i32"))?;

    let in_map = index_datapoints(incoming, window_start, window_end, period_secs, "NetworkIn")?;
    let out_map = index_datapoints(
        outgoing,
        window_start,
        window_end,
        period_secs,
        "NetworkOut",
    )?;

    let step = Duration::seconds(period_secs);
    let mut cursor = window_start;
    let mut buckets = Vec::new();
    let mut valid_count = 0usize;
    let mut missing_count = 0usize;
    let mut partial_count = 0usize;
    let mut negative_anomaly_count = 0usize;
    let mut total_valid_in_bytes: i64 = 0;
    let mut total_valid_out_bytes: i64 = 0;
    let mut latest_complete_bucket_end: Option<DateTime<Utc>> = None;

    while cursor < window_end {
        let bucket_end = cursor + step;
        if period_secs == METRIC_PERIOD_300S_SECS {
            let _ = bucket_300s_bounds(cursor, bucket_end)?;
        }
        let in_sum = in_map.get(&cursor).copied().flatten();
        let out_sum = out_map.get(&cursor).copied().flatten();

        let in_anom = in_sum.is_some_and(|v| !v.is_finite() || v < 0.0);
        let out_anom = out_sum.is_some_and(|v| !v.is_finite() || v < 0.0);

        let (bytes_in, bytes_out, status) = if in_anom || out_anom {
            negative_anomaly_count += 1;
            let bi = match in_sum {
                Some(v) if v.is_finite() && v >= 0.0 => Some(f64_bytes_to_i64(v)?),
                _ => None,
            };
            let bo = match out_sum {
                Some(v) if v.is_finite() && v >= 0.0 => Some(f64_bytes_to_i64(v)?),
                _ => None,
            };
            (bi, bo, BucketStatus::NegativeAnomaly)
        } else {
            match (in_sum, out_sum) {
                (Some(i), Some(o)) => {
                    let bi = f64_bytes_to_i64(i)?;
                    let bo = f64_bytes_to_i64(o)?;
                    total_valid_in_bytes =
                        total_valid_in_bytes.checked_add(bi).ok_or_else(|| {
                            CoreError::new(
                                ErrorCode::ValidationError,
                                "total_valid_in_bytes overflow",
                            )
                        })?;
                    total_valid_out_bytes =
                        total_valid_out_bytes.checked_add(bo).ok_or_else(|| {
                            CoreError::new(
                                ErrorCode::ValidationError,
                                "total_valid_out_bytes overflow",
                            )
                        })?;
                    valid_count += 1;
                    if bucket_end <= now_utc {
                        latest_complete_bucket_end = Some(bucket_end);
                    }
                    (Some(bi), Some(bo), BucketStatus::Valid)
                }
                (Some(i), None) => {
                    partial_count += 1;
                    (Some(f64_bytes_to_i64(i)?), None, BucketStatus::Partial)
                }
                (None, Some(o)) => {
                    partial_count += 1;
                    (None, Some(f64_bytes_to_i64(o)?), BucketStatus::Partial)
                }
                (None, None) => {
                    missing_count += 1;
                    (None, None, BucketStatus::Missing)
                }
            }
        };

        let bucket_is_stale = status != BucketStatus::Valid
            && bucket_end <= now_utc
            && (now_utc - bucket_end).num_seconds() > stale_after_seconds;

        buckets.push(PairedMetricWindow {
            bucket_start: cursor,
            bucket_end,
            period_seconds: period_i32,
            billing_period_month: billing_month,
            bytes_in,
            bytes_out,
            status,
            is_stale: bucket_is_stale,
        });
        cursor = bucket_end;
    }

    let (lag_seconds, is_stale) = match latest_complete_bucket_end {
        Some(latest_end) => {
            let lag = (now_utc - latest_end).num_seconds();
            (Some(lag), lag > stale_after_seconds)
        }
        None => {
            let stale = if window_start + step <= now_utc {
                (now_utc - (window_start + step)).num_seconds() > stale_after_seconds
            } else {
                false
            };
            (None, stale)
        }
    };

    Ok(PairedWindowSeries {
        buckets,
        period_seconds: period_i32,
        billing_period_month: billing_month,
        latest_complete_bucket_end,
        lag_seconds,
        is_stale,
        valid_count,
        missing_count,
        partial_count,
        negative_anomaly_count,
        total_valid_in_bytes,
        total_valid_out_bytes,
    })
}

/// Strict 1:1 `NetworkIn` + `NetworkOut` pairing at 300-second granularity (`NET-01`).
/// Uses `DEFAULT_STALE_AFTER_SECS` (`900s` = 15 minutes) when `stale_after_seconds` is `None`.
pub fn pair_metric_points_300s(
    incoming: &[LightsailMetricDatapoint],
    outgoing: &[LightsailMetricDatapoint],
    window_start: DateTime<Utc>,
    window_end: DateTime<Utc>,
    now_utc: DateTime<Utc>,
    stale_after_seconds: Option<i64>,
) -> CoreResult<PairedWindowSeries> {
    pair_windows_with_period(
        incoming,
        outgoing,
        window_start,
        window_end,
        METRIC_PERIOD_300S_SECS,
        now_utc,
        stale_after_seconds.unwrap_or(DEFAULT_STALE_AFTER_SECS),
    )
}

/// Strict 1:1 `NetworkIn` + `NetworkOut` pairing at 3600-second (hourly) granularity (`NET-01`).
pub fn pair_hourly_windows(
    incoming: &[LightsailMetricDatapoint],
    outgoing: &[LightsailMetricDatapoint],
    window_start: DateTime<Utc>,
    window_end: DateTime<Utc>,
    now_utc: DateTime<Utc>,
    stale_after_seconds: Option<i64>,
) -> CoreResult<PairedWindowSeries> {
    pair_windows_with_period(
        incoming,
        outgoing,
        window_start,
        window_end,
        HOURLY_METRIC_PERIOD_SECS,
        now_utc,
        stale_after_seconds.unwrap_or(DEFAULT_STALE_AFTER_SECS),
    )
}

/// Strict 1:1 `NetworkIn` + `NetworkOut` pairing at 86400-second (daily) granularity (`NET-01`).
pub fn pair_daily_windows(
    incoming: &[LightsailMetricDatapoint],
    outgoing: &[LightsailMetricDatapoint],
    window_start: DateTime<Utc>,
    window_end: DateTime<Utc>,
    now_utc: DateTime<Utc>,
    stale_after_seconds: Option<i64>,
) -> CoreResult<PairedWindowSeries> {
    pair_windows_with_period(
        incoming,
        outgoing,
        window_start,
        window_end,
        DAILY_METRIC_PERIOD_SECS,
        now_utc,
        stale_after_seconds.unwrap_or(DEFAULT_STALE_AFTER_SECS),
    )
}

/// Upstream CloudFuse `paired_daily_days` strict parity helper for differential fixtures.
/// Rejects any unmatched or duplicate timestamp inside `[start_secs, end_secs)`.
pub fn pair_daily_windows_strict(
    incoming: &[MetricPoint],
    outgoing: &[MetricPoint],
    start_secs: i64,
    end_secs: i64,
) -> CoreResult<Vec<LegacyLedgerEntry>> {
    let incomplete = || {
        CoreError::new(
            ErrorCode::ValidationError,
            "incomplete daily NetworkIn/NetworkOut pairing",
        )
    };
    let mut by_ts = BTreeMap::new();
    for point in incoming {
        if (start_secs..end_secs).contains(&point.timestamp) {
            if !point.sum.is_finite() || point.sum < 0.0 {
                return Err(incomplete());
            }
            if by_ts.insert(point.timestamp, point.sum).is_some() {
                return Err(incomplete());
            }
        }
    }
    let mut days = BTreeMap::<i64, (f64, f64)>::new();
    for point in outgoing {
        if (start_secs..end_secs).contains(&point.timestamp) {
            if !point.sum.is_finite() || point.sum < 0.0 {
                return Err(incomplete());
            }
            let input = by_ts.remove(&point.timestamp).ok_or_else(incomplete)?;
            let totals = days
                .entry(point.timestamp.div_euclid(DAILY_METRIC_PERIOD_SECS))
                .or_default();
            totals.0 += input;
            totals.1 += point.sum;
        }
    }
    if !by_ts.is_empty() {
        return Err(incomplete());
    }
    days.into_iter()
        .map(|(day, (input, output))| {
            Ok(LegacyLedgerEntry {
                hour_mask: 1,
                day: utc_day(day * DAILY_METRIC_PERIOD_SECS * 1_000),
                in_bytes: f64_bytes_to_i64(input)?,
                out_bytes: f64_bytes_to_i64(output)?,
            })
        })
        .collect()
}

/// Upstream CloudFuse `paired_hours` strict parity helper for differential fixtures.
/// Rejects any unmatched or duplicate timestamp inside `[start_secs, end_secs)`.
pub fn pair_hourly_windows_strict(
    incoming: &[MetricPoint],
    outgoing: &[MetricPoint],
    start_secs: i64,
    end_secs: i64,
) -> CoreResult<Vec<LegacyHourlyEntry>> {
    let incomplete = || {
        CoreError::new(
            ErrorCode::ValidationError,
            "incomplete hourly NetworkIn/NetworkOut pairing",
        )
    };
    let mut by_ts = BTreeMap::new();
    for point in incoming {
        if (start_secs..end_secs).contains(&point.timestamp) {
            if !point.sum.is_finite() || point.sum < 0.0 {
                return Err(incomplete());
            }
            if by_ts.insert(point.timestamp, point.sum).is_some() {
                return Err(incomplete());
            }
        }
    }
    let mut hours = BTreeMap::<i64, f64>::new();
    for point in outgoing {
        if (start_secs..end_secs).contains(&point.timestamp) {
            if !point.sum.is_finite() || point.sum < 0.0 {
                return Err(incomplete());
            }
            let input = by_ts.remove(&point.timestamp).ok_or_else(incomplete)?;
            let bucket =
                point.timestamp.div_euclid(HOURLY_METRIC_PERIOD_SECS) * HOURLY_METRIC_PERIOD_SECS;
            *hours.entry(bucket).or_default() += input + point.sum;
        }
    }
    if !by_ts.is_empty() {
        return Err(incomplete());
    }
    hours
        .into_iter()
        .map(|(hour_secs, total)| {
            Ok(LegacyHourlyEntry {
                hour_ms: hour_secs * 1_000,
                bytes: f64_bytes_to_i64(total)?,
            })
        })
        .collect()
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BackfillGranularity {
    Seconds300,
    Hourly,
    Daily,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackfillWindowRequest {
    pub start: DateTime<Utc>,
    pub end: DateTime<Utc>,
    pub period_seconds: i32,
    pub granularity: BackfillGranularity,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReconciledSeries {
    pub buckets: Vec<PairedMetricWindow>,
    pub total_in_bytes: i64,
    pub total_out_bytes: i64,
    pub total_bytes: i64,
    pub selected_300s_count: usize,
    pub selected_hourly_count: usize,
    pub selected_daily_count: usize,
    pub excluded_overlap_count: usize,
}

fn interval_overlaps_any(
    occupied: &[(DateTime<Utc>, DateTime<Utc>)],
    start: DateTime<Utc>,
    end: DateTime<Utc>,
) -> bool {
    occupied.iter().any(|&(s, e)| start < e && s < end)
}

fn insert_occupied(
    occupied: &mut Vec<(DateTime<Utc>, DateTime<Utc>)>,
    start: DateTime<Utc>,
    end: DateTime<Utc>,
) {
    occupied.push((start, end));
    occupied.sort_by_key(|&(s, e)| (s, e));
    let mut merged: Vec<(DateTime<Utc>, DateTime<Utc>)> = Vec::with_capacity(occupied.len());
    for (s, e) in occupied.drain(..) {
        if let Some(last) = merged.last_mut() {
            if s <= last.1 {
                if e > last.1 {
                    last.1 = e;
                }
                continue;
            }
        }
        merged.push((s, e));
    }
    *occupied = merged;
}

/// Reconciles multi-granularity fact buckets (`300s`, `3600s`, `86400s`) into a strictly
/// non-overlapping sequence (`NET-01`, `lightsail_rules.md` §3.2).
///
/// Guarantees:
/// - Never double-counts overlapping intervals (e.g., `86400s` day + `3600s` hours or `3600s` + `300s`).
/// - Finest non-missing granularity wins (`300s` > `3600s` > `86400s`).
/// - `Missing` placeholders are superseded if a valid/non-missing coarser backfill covers them,
///   otherwise preserved as gaps with `None` bytes.
pub fn reconcile_non_overlapping_windows(
    buckets: &[PairedMetricWindow],
) -> CoreResult<ReconciledSeries> {
    let mut tier_300s = Vec::new();
    let mut tier_hourly = Vec::new();
    let mut tier_daily = Vec::new();
    let mut missing_placeholders = Vec::new();

    for b in buckets {
        let period_secs = i64::from(b.period_seconds);
        if !matches!(
            period_secs,
            METRIC_PERIOD_300S_SECS | HOURLY_METRIC_PERIOD_SECS | DAILY_METRIC_PERIOD_SECS
        ) {
            return Err(CoreError::new(
                ErrorCode::ValidationError,
                format!("unsupported bucket period_seconds: {}", b.period_seconds),
            ));
        }
        let month = validate_aligned_single_month_range(b.bucket_start, b.bucket_end, period_secs)?;
        if (b.bucket_end - b.bucket_start).num_seconds() != period_secs
            || month != b.billing_period_month
        {
            return Err(CoreError::new(
                ErrorCode::ValidationError,
                "bucket duration or billing_period_month mismatch in reconcile_non_overlapping_windows",
            ));
        }
        if b.status == BucketStatus::Missing {
            missing_placeholders.push(b.clone());
        } else {
            match period_secs {
                METRIC_PERIOD_300S_SECS => tier_300s.push(b.clone()),
                HOURLY_METRIC_PERIOD_SECS => tier_hourly.push(b.clone()),
                DAILY_METRIC_PERIOD_SECS => tier_daily.push(b.clone()),
                _ => unreachable!(),
            }
        }
    }

    tier_300s.sort_by_key(|b| b.bucket_start);
    tier_hourly.sort_by_key(|b| b.bucket_start);
    tier_daily.sort_by_key(|b| b.bucket_start);
    missing_placeholders.sort_by_key(|b| (b.period_seconds, b.bucket_start));

    let mut occupied: Vec<(DateTime<Utc>, DateTime<Utc>)> = Vec::new();
    let mut selected: Vec<PairedMetricWindow> = Vec::new();
    let mut selected_300s_count = 0usize;
    let mut selected_hourly_count = 0usize;
    let mut selected_daily_count = 0usize;
    let mut excluded_overlap_count = 0usize;

    for (tier, counter) in [
        (tier_300s, &mut selected_300s_count),
        (tier_hourly, &mut selected_hourly_count),
        (tier_daily, &mut selected_daily_count),
    ] {
        for b in tier {
            if interval_overlaps_any(&occupied, b.bucket_start, b.bucket_end) {
                excluded_overlap_count += 1;
                continue;
            }
            insert_occupied(&mut occupied, b.bucket_start, b.bucket_end);
            selected.push(b);
            *counter += 1;
        }
    }

    for b in missing_placeholders {
        if interval_overlaps_any(&occupied, b.bucket_start, b.bucket_end) {
            excluded_overlap_count += 1;
            continue;
        }
        insert_occupied(&mut occupied, b.bucket_start, b.bucket_end);
        selected.push(b);
    }

    selected.sort_by_key(|b| b.bucket_start);

    let mut total_in_bytes: i64 = 0;
    let mut total_out_bytes: i64 = 0;
    for b in &selected {
        if b.status == BucketStatus::Valid {
            if let (Some(i), Some(o)) = (b.bytes_in, b.bytes_out) {
                total_in_bytes = total_in_bytes.checked_add(i).ok_or_else(|| {
                    CoreError::new(ErrorCode::ValidationError, "reconciled bytes_in overflow")
                })?;
                total_out_bytes = total_out_bytes.checked_add(o).ok_or_else(|| {
                    CoreError::new(ErrorCode::ValidationError, "reconciled bytes_out overflow")
                })?;
            }
        }
    }
    let total_bytes = total_in_bytes.checked_add(total_out_bytes).ok_or_else(|| {
        CoreError::new(
            ErrorCode::ValidationError,
            "reconciled total_bytes overflow",
        )
    })?;

    Ok(ReconciledSeries {
        buckets: selected,
        total_in_bytes,
        total_out_bytes,
        total_bytes,
        selected_300s_count,
        selected_hourly_count,
        selected_daily_count,
        excluded_overlap_count,
    })
}

/// Computes non-overlapping coarse backfill requests for uncovered sub-intervals within `[range_start, range_end)`,
/// respecting AWS Lightsail retention cutoffs (63 days for `300s`, 455 days for `3600s`, daily beyond).
pub fn select_coarse_backfill_windows(
    range_start: DateTime<Utc>,
    range_end: DateTime<Utc>,
    occupied_intervals: &[(DateTime<Utc>, DateTime<Utc>)],
    now_utc: DateTime<Utc>,
) -> CoreResult<Vec<BackfillWindowRequest>> {
    let _month =
        validate_aligned_single_month_range(range_start, range_end, METRIC_PERIOD_300S_SECS)?;

    let mut normalized_occupied: Vec<(DateTime<Utc>, DateTime<Utc>)> = Vec::new();
    for &(s, e) in occupied_intervals {
        if e > range_start && s < range_end {
            insert_occupied(
                &mut normalized_occupied,
                s.max(range_start),
                e.min(range_end),
            );
        }
    }

    let mut gaps = Vec::new();
    let mut cursor = range_start;
    for (s, e) in normalized_occupied {
        if cursor < s {
            gaps.push((cursor, s));
        }
        if e > cursor {
            cursor = e;
        }
    }
    if cursor < range_end {
        gaps.push((cursor, range_end));
    }

    // Align retention cutoffs upward to the coarser side's period boundary (3600s for 300s/Hourly,
    // 86400s for Hourly/Daily). Because 86400 % 3600 == 0 and 3600 % 300 == 0, every cutoff
    // falls on an exact shared boundary with zero subsecond nanoseconds, preventing unaligned
    // 300s requests and eliminating any dropped sliver between adjacent granularities.
    let cutoff_300s = align_ceil(
        now_utc - Duration::days(RETENTION_300S_DAYS),
        HOURLY_METRIC_PERIOD_SECS,
    );
    let cutoff_hourly = align_ceil(
        now_utc - Duration::days(RETENTION_HOURLY_DAYS),
        DAILY_METRIC_PERIOD_SECS,
    );

    let mut requests = Vec::new();
    for (gap_start, gap_end) in gaps {
        let mut pts = vec![gap_start, gap_end];
        if cutoff_hourly > gap_start && cutoff_hourly < gap_end {
            pts.push(cutoff_hourly);
        }
        if cutoff_300s > gap_start && cutoff_300s < gap_end {
            pts.push(cutoff_300s);
        }
        pts.sort();
        pts.dedup();

        for win in pts.windows(2) {
            let (seg_start, seg_end) = (win[0], win[1]);
            if seg_start >= seg_end {
                continue;
            }
            if seg_start >= cutoff_300s {
                let s_start = align_ceil(seg_start, METRIC_PERIOD_300S_SECS);
                let s_end = align_floor(seg_end, METRIC_PERIOD_300S_SECS);
                if s_start < s_end {
                    let _ = validate_aligned_single_month_range(
                        s_start,
                        s_end,
                        METRIC_PERIOD_300S_SECS,
                    )?;
                    requests.push(BackfillWindowRequest {
                        start: s_start,
                        end: s_end,
                        period_seconds: METRIC_PERIOD_300S_SECS as i32,
                        granularity: BackfillGranularity::Seconds300,
                    });
                }
            } else if seg_start >= cutoff_hourly {
                let h_start = align_ceil(seg_start, HOURLY_METRIC_PERIOD_SECS);
                let h_end = align_floor(seg_end, HOURLY_METRIC_PERIOD_SECS);
                if h_start < h_end {
                    requests.push(BackfillWindowRequest {
                        start: h_start,
                        end: h_end,
                        period_seconds: HOURLY_METRIC_PERIOD_SECS as i32,
                        granularity: BackfillGranularity::Hourly,
                    });
                }
            } else {
                let d_start = align_ceil(seg_start, DAILY_METRIC_PERIOD_SECS);
                let d_end = align_floor(seg_end, DAILY_METRIC_PERIOD_SECS);
                if d_start < d_end {
                    requests.push(BackfillWindowRequest {
                        start: d_start,
                        end: d_end,
                        period_seconds: DAILY_METRIC_PERIOD_SECS as i32,
                        granularity: BackfillGranularity::Daily,
                    });
                }
            }
        }
    }

    Ok(requests)
}

fn align_floor(dt: DateTime<Utc>, period_secs: i64) -> DateTime<Utc> {
    let ts = dt.timestamp().div_euclid(period_secs) * period_secs;
    DateTime::<Utc>::from_timestamp(ts, 0).unwrap_or(dt)
}

fn align_ceil(dt: DateTime<Utc>, period_secs: i64) -> DateTime<Utc> {
    let secs = dt.timestamp();
    let rem = secs.rem_euclid(period_secs);
    let ts = if rem == 0 && dt.timestamp_subsec_nanos() == 0 {
        secs
    } else {
        secs - rem + period_secs
    };
    DateTime::<Utc>::from_timestamp(ts, 0).unwrap_or(dt)
}
