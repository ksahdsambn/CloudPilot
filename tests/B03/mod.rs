//! Stage B task B03 integration test suite (`CF-01`, `NET-01`..`NET-03`).
//!
//! Includes:
//! 1. All applicable unit tests ported from CloudFuse (`src/provider/quota.rs` & `src/provider/lightsail.rs`).
//! 2. Differential regression fixtures comparing verbatim upstream algorithms vs CloudPilot `metering::core`.
//! 3. Corrected edge-case tests: anti-double-halving, cross-month bucket rejection, missing != 0,
//!    negative anomaly flagging, staleness (>15m), non-overlapping coarse backfill, checked u128 bps math,
//!    unit conversions, and property tests.

use chrono::{DateTime, Duration, NaiveDate, TimeZone, Utc};
use cp_core::vectors::TRAFFIC_REGRESSION_VECTORS;
use cp_core::{
    AccountId, BucketStatus, InstanceId, LightsailMetricDatapoint, TrafficThresholdAction,
    TrafficThresholdMode, TrafficThresholdTier, TrafficUnit,
};
use cp_domain::metering::core::*;
use proptest::prelude::*;
use serde_json::json;

fn utc(y: i32, m: u32, d: u32, hh: u32, mm: u32, ss: u32) -> DateTime<Utc> {
    Utc.with_ymd_and_hms(y, m, d, hh, mm, ss)
        .single()
        .expect("valid UTC datetime")
}

fn dp(ts: DateTime<Utc>, sum: Option<f64>) -> LightsailMetricDatapoint {
    LightsailMetricDatapoint {
        timestamp: ts,
        sum,
        unit: "Bytes".to_string(),
    }
}

// ===========================================================================
// 0. Baseline contract stub smoke tests
// ===========================================================================

#[test]
fn b03_contract_stub_compiles() {
    let req_id = cp_core::RequestId::new();
    assert!(req_id.0.starts_with("req_"));
    _check_metering_contract(BucketStatus::Valid);
}

#[test]
fn b03_dev_deps_smoke() {
    let tmp = tempfile::tempdir().expect("tempdir");
    assert!(tmp.path().exists());
    let _ = proptest::test_runner::Config::default();
}

// ===========================================================================
// 1. Ported CloudFuse `quota.rs` unit tests
// ===========================================================================

#[test]
fn upstream_quota_known_bundles_map_to_gb() {
    assert_eq!(
        lightsail_bundle_monthly_bytes("nano_3_0", "us-east-1"),
        Some(1_024_000_000_000)
    );
    assert_eq!(
        lightsail_bundle_monthly_bytes("medium_3_0", "eu-west-1"),
        Some(4_096_000_000_000)
    );
    assert_eq!(
        lightsail_bundle_monthly_bytes("2xlarge_2_0", "us-west-2"),
        Some(7_168_000_000_000)
    );
}

#[test]
fn upstream_quota_bundle_lookup_is_case_insensitive_and_trimmed() {
    assert_eq!(
        lightsail_bundle_monthly_bytes("  NANO_3_0 ", "us-east-1"),
        Some(1_024_000_000_000)
    );
}

#[test]
fn upstream_quota_half_allowance_regions_are_halved() {
    for region in [
        "ap-south-1",
        "ap-southeast-2",
        "ap-southeast-3",
        "ap-southeast-5",
        "ap-east-1",
        "sa-east-1",
    ] {
        assert!(
            is_half_allowance_region(region),
            "{region} must be half-allowance"
        );
        assert_eq!(
            lightsail_bundle_monthly_bytes("nano_3_0", region),
            Some(512_000_000_000),
            "{region} nano static fallback should be 0.5 TB (512 GB)"
        );
    }
    for region in [
        "us-east-1",
        "eu-central-1",
        "ap-northeast-1",
        "ap-southeast-1",
    ] {
        assert!(!is_half_allowance_region(region));
        assert_eq!(
            lightsail_bundle_monthly_bytes("nano_3_0", region),
            Some(1_024_000_000_000)
        );
    }
}

#[test]
fn upstream_quota_unknown_bundle_returns_none() {
    assert_eq!(
        lightsail_bundle_monthly_bytes("mystery_9_9", "us-east-1"),
        None
    );
    assert_eq!(lightsail_bundle_monthly_bytes("", "us-east-1"), None);
}

#[test]
fn upstream_quota_usage_percent_distinguishes_unknown_quota() {
    assert_eq!(usage_percent(500, None), None);
    assert_eq!(usage_percent(500, Some(0)), None);
    assert_eq!(usage_percent(500, Some(-1)), None);
    assert_eq!(usage_percent(500, Some(1000)), Some(50.0));
    assert_eq!(usage_percent(0, Some(1000)), Some(0.0));
    assert_eq!(usage_percent(1200, Some(1000)), Some(120.0));
}

// ===========================================================================
// 2. Ported CloudFuse `lightsail.rs` metering & window unit tests
// ===========================================================================

#[test]
fn upstream_lightsail_billing_period_is_utc_month() {
    // 2026-12-01T00:00:00Z == 1796083200000
    let start = 1_796_083_200_000;
    let period = billing_period(start);
    assert_eq!(period.key, "2026-12");
    assert_eq!(period.start_ms, start);
    assert!(period.contains_ms(start));
    assert!(!period.contains_ms(start - 1));
    assert_eq!(billing_period(start - 1).key, "2026-11");
    assert!(period.label.contains("UTC"));
}

#[test]
fn upstream_lightsail_utc_day_boundaries() {
    assert_eq!(utc_day(1_796_860_800_000), "2026-12-10");
    assert_eq!(utc_day(1_796_860_799_999), "2026-12-09");
    assert_eq!(utc_day(0), "1970-01-01");

    assert_eq!(utc_day_to_ms("2026-12-10"), Some(1_796_860_800_000));
    assert_eq!(utc_day_to_ms("1970-01-01"), Some(0));
    // Hardened calendar validation rejects impossible dates & malformed inputs
    assert_eq!(utc_day_to_ms("2026-02-30"), None);
    assert_eq!(utc_day_to_ms("2026-13-01"), None);
    assert_eq!(utc_day_to_ms("2026-1-1"), None);
}

#[test]
fn upstream_lightsail_amz_date_format() {
    assert_eq!(amz_date(0), "19700101T000000Z");
    assert_eq!(amz_date(1_797_000_000_000), "20261211T144000Z");
}

#[test]
fn upstream_lightsail_parse_metric_points_reads_flat_sum_from_real_response() {
    let value = json!({
        "metricName": "NetworkOut",
        "metricData": [
            { "timestamp": 1_796_860_800i64, "unit": "Bytes", "sum": 1024.0,
              "average": 1.0, "maximum": 2.0, "minimum": 0.0 },
            { "timestamp": "2026-12-10T01:00:00Z", "unit": "Bytes", "sum": 2048 },
            { "timestamp": "2026-12-10T02:00:00Z", "unit": "Bytes", "sum": 0 }
        ]
    });
    let points = parse_metric_points(&value).unwrap();
    assert_eq!(points.len(), 3);
    assert_eq!(points[0].sum, 1024.0);
    assert_eq!(points[1].sum, 2048.0);
    assert_eq!(points[1].timestamp, 1_796_864_400);
    assert_eq!(points[2].sum, 0.0);
}

#[test]
fn upstream_lightsail_parse_metric_points_handles_empty_and_garbage() {
    assert!(parse_metric_points(&json!({})).is_err());
    assert!(parse_metric_points(&json!({"metricData":[]}))
        .unwrap()
        .is_empty());
    for bad in [
        json!({"timestamp":1}),
        json!({"timestamp":"x","sum":5}),
        json!({"timestamp":1,"sum":-1}),
        json!({"timestamp":1,"sum":10,"unit":"Count"}),
    ] {
        assert!(parse_metric_points(&json!({"metricData":[bad]})).is_err());
    }
}

#[test]
fn upstream_lightsail_paired_daily_and_hourly_buckets_reject_missing_metrics() {
    let daily_in = vec![
        MetricPoint {
            timestamp: 0,
            sum: 100.0,
        },
        MetricPoint {
            timestamp: 86_400,
            sum: 200.0,
        },
    ];
    let daily_out = vec![
        MetricPoint {
            timestamp: 86_400,
            sum: 300.0,
        },
        MetricPoint {
            timestamp: 0,
            sum: 50.0,
        },
    ];
    let days = pair_daily_windows_strict(&daily_in, &daily_out, 0, 172_800).unwrap();
    assert_eq!(days.len(), 2);
    assert_eq!(days[0].day, "1970-01-01");
    assert_eq!(
        (days[0].in_bytes, days[0].out_bytes, days[0].hour_mask),
        (100, 50, 1)
    );
    assert_eq!(days[1].day, "1970-01-02");
    assert_eq!((days[1].in_bytes, days[1].out_bytes), (200, 300));
    assert!(pair_daily_windows_strict(&daily_in, &[], 0, 172_800).is_err());
    assert!(pair_daily_windows_strict(&daily_in[1..], &daily_in, 0, 172_800).is_err());

    let hours_in = vec![
        MetricPoint {
            timestamp: 3_600,
            sum: 10.0,
        },
        MetricPoint {
            timestamp: 7_200,
            sum: 25.0,
        },
    ];
    let hours_out = vec![
        MetricPoint {
            timestamp: 7_200,
            sum: 15.0,
        },
        MetricPoint {
            timestamp: 3_600,
            sum: 20.0,
        },
    ];
    let hours = pair_hourly_windows_strict(&hours_in, &hours_out, 0, 10_800).unwrap();
    assert_eq!(hours.len(), 2);
    assert_eq!((hours[0].hour_ms, hours[0].bytes), (3_600_000, 30));
    assert_eq!((hours[1].hour_ms, hours[1].bytes), (7_200_000, 40));
    assert!(pair_hourly_windows_strict(&hours_in, &[], 0, 10_800).is_err());
}

#[test]
fn upstream_lightsail_hourly_window_stays_within_24h_and_current_period() {
    assert_eq!(DAILY_METRIC_PERIOD_SECS, 86_400);
    assert_eq!(HOURLY_METRIC_PERIOD_SECS, 3_600);

    // 2026-12-17T10:35:00Z -> 24h ago is 2026-12-16T10:00:00Z
    let now_secs = 1_797_503_700;
    let period = billing_period(now_secs * 1000);
    let period_start_secs = period.start_ms / 1000;
    let start = hourly_window_start(now_secs, period_start_secs);
    assert_eq!(start % 3_600, 0);
    assert_eq!(now_secs.div_euclid(3_600) * 3_600 - start, 24 * 3_600);

    // First day of month at 05:20 UTC -> clamped at period_start_secs
    let early_secs = period_start_secs + 5 * 3_600 + 1_200;
    assert_eq!(
        hourly_window_start(early_secs, period_start_secs),
        period_start_secs
    );
}

#[test]
fn upstream_lightsail_parse_allocated_gb_handles_valid_and_invalid() {
    assert_eq!(
        parse_allocated_gb_value(&json!("500")),
        Some(500_000_000_000)
    );
    assert_eq!(
        parse_allocated_gb_value(&json!(1024)),
        Some(1_024_000_000_000)
    );
    for bad in [json!(0), json!(-1), json!("abc"), json!(null)] {
        assert_eq!(parse_allocated_gb_value(&bad), None);
    }
}

#[test]
fn upstream_lightsail_bundle_quota_respects_region_halving() {
    let normal = lightsail_bundle_monthly_bytes("medium_3_0", "us-east-1").unwrap();
    let halved = lightsail_bundle_monthly_bytes("medium_3_0", "ap-south-1").unwrap();
    assert_eq!(normal, halved * 2);
}

// ===========================================================================
// 3. Differential Regression Fixtures (CloudFuse Reference vs CloudPilot)
// ===========================================================================

/// Verbatim reference implementation extracted from CloudFuse `3f2c97d1385a3899900b094575c923213d20c66e`.
mod cloudfuse_ref {
    use std::collections::BTreeMap;

    pub fn is_half_allowance_region(region: &str) -> bool {
        matches!(
            region.trim().to_ascii_lowercase().as_str(),
            "ap-south-1"
                | "ap-southeast-2"
                | "ap-southeast-3"
                | "ap-southeast-5"
                | "ap-east-1"
                | "sa-east-1"
        )
    }

    pub fn bundle_monthly_gb(bundle_id: &str) -> Option<f64> {
        let id = bundle_id.trim().to_ascii_lowercase();
        let tb = match id.as_str() {
            "nano_1_0" | "nano_2_0" | "nano_3_0" | "nano_ipv6_3_0" => 1.0,
            "micro_1_0" | "micro_2_0" | "micro_3_0" | "micro_ipv6_3_0" => 2.0,
            "small_1_0" | "small_2_0" | "small_3_0" | "small_ipv6_3_0" => 3.0,
            "medium_1_0" | "medium_2_0" | "medium_3_0" | "medium_ipv6_3_0" => 4.0,
            "large_1_0" | "large_2_0" | "large_3_0" | "large_ipv6_3_0" => 5.0,
            "xlarge_1_0" | "xlarge_2_0" | "xlarge_3_0" | "xlarge_ipv6_3_0" => 6.0,
            "2xlarge_1_0" | "2xlarge_2_0" | "2xlarge_3_0" | "2xlarge_ipv6_3_0" => 7.0,
            "nano_win_1_0" | "nano_win_2_0" | "nano_win_3_0" => 1.0,
            "micro_win_1_0" | "micro_win_2_0" | "micro_win_3_0" => 2.0,
            "small_win_1_0" | "small_win_2_0" | "small_win_3_0" => 3.0,
            "medium_win_1_0" | "medium_win_2_0" | "medium_win_3_0" => 4.0,
            "large_win_1_0" | "large_win_2_0" | "large_win_3_0" => 5.0,
            "xlarge_win_1_0" | "xlarge_win_2_0" | "xlarge_win_3_0" => 6.0,
            "2xlarge_win_1_0" | "2xlarge_win_2_0" | "2xlarge_win_3_0" => 7.0,
            _ => return None,
        };
        Some(tb * 1024.0)
    }

    pub fn lightsail_bundle_monthly_bytes(bundle_id: &str, region: &str) -> Option<i64> {
        let gb = bundle_monthly_gb(bundle_id)?;
        let gb = if is_half_allowance_region(region) {
            gb / 2.0
        } else {
            gb
        };
        Some((gb * 1_000_000_000.0) as i64)
    }

    pub fn civil_from_days(days: i64) -> (i32, u32, u32) {
        let z = days + 719_468;
        let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
        let doe = (z - era * 146_097) as u64;
        let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
        let y = yoe as i64 + era * 400;
        let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
        let mp = (5 * doy + 2) / 153;
        let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
        let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
        ((y + i64::from(m <= 2)) as i32, m, d)
    }

    pub fn days_from_civil(year: i32, month: u32, day: u32) -> i64 {
        let y = if month <= 2 { year - 1 } else { year } as i64;
        let era = if y >= 0 { y } else { y - 399 } / 400;
        let yoe = (y - era * 400) as u64;
        let mp = if month > 2 { month - 3 } else { month + 9 } as u64;
        let doy = (153 * mp + 2) / 5 + day as u64 - 1;
        let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
        era * 146_097 + doe as i64 - 719_468
    }

    pub fn billing_period(at_ms: i64) -> (String, i64, i64) {
        let days = at_ms.div_euclid(86_400_000);
        let (year, month, _) = civil_from_days(days);
        let start = days_from_civil(year, month, 1) * 86_400_000;
        let (next_year, next_month) = if month == 12 {
            (year + 1, 1)
        } else {
            (year, month + 1)
        };
        let end = days_from_civil(next_year, next_month, 1) * 86_400_000;
        (format!("{year:04}-{month:02}"), start, end)
    }

    pub fn paired_daily_days(
        incoming: &[(i64, f64)],
        outgoing: &[(i64, f64)],
        start: i64,
        end: i64,
    ) -> Result<Vec<(String, i64, i64)>, ()> {
        let mut by_ts = BTreeMap::new();
        for &(ts, sum) in incoming {
            if (start..end).contains(&ts) && by_ts.insert(ts, sum).is_some() {
                return Err(());
            }
        }
        let mut days = BTreeMap::<i64, (f64, f64)>::new();
        for &(ts, sum) in outgoing {
            if (start..end).contains(&ts) {
                let input = by_ts.remove(&ts).ok_or(())?;
                let totals = days.entry(ts.div_euclid(86_400)).or_default();
                totals.0 += input;
                totals.1 += sum;
            }
        }
        if !by_ts.is_empty() {
            return Err(());
        }
        Ok(days
            .into_iter()
            .map(|(day, (i, o))| {
                let (y, m, d) = civil_from_days(day);
                (
                    format!("{y:04}-{m:02}-{d:02}"),
                    i.round() as i64,
                    o.round() as i64,
                )
            })
            .collect())
    }

    pub fn paired_hours(
        incoming: &[(i64, f64)],
        outgoing: &[(i64, f64)],
        start: i64,
        end: i64,
    ) -> Result<Vec<(i64, i64)>, ()> {
        let mut by_ts = BTreeMap::new();
        for &(ts, sum) in incoming {
            if (start..end).contains(&ts) && by_ts.insert(ts, sum).is_some() {
                return Err(());
            }
        }
        let mut hours = BTreeMap::<i64, f64>::new();
        for &(ts, sum) in outgoing {
            if (start..end).contains(&ts) {
                let input = by_ts.remove(&ts).ok_or(())?;
                let bucket = ts.div_euclid(3_600) * 3_600;
                *hours.entry(bucket).or_default() += input + sum;
            }
        }
        if !by_ts.is_empty() {
            return Err(());
        }
        Ok(hours
            .into_iter()
            .map(|(h, total)| (h * 1000, total.round() as i64))
            .collect())
    }
}

#[test]
fn differential_quota_all_bundles_and_regions() {
    let bundles = [
        "nano_1_0",
        "nano_2_0",
        "nano_3_0",
        "nano_ipv6_3_0",
        "micro_1_0",
        "micro_2_0",
        "micro_3_0",
        "micro_ipv6_3_0",
        "small_1_0",
        "small_2_0",
        "small_3_0",
        "small_ipv6_3_0",
        "medium_1_0",
        "medium_2_0",
        "medium_3_0",
        "medium_ipv6_3_0",
        "large_1_0",
        "large_2_0",
        "large_3_0",
        "large_ipv6_3_0",
        "xlarge_1_0",
        "xlarge_2_0",
        "xlarge_3_0",
        "xlarge_ipv6_3_0",
        "2xlarge_1_0",
        "2xlarge_2_0",
        "2xlarge_3_0",
        "2xlarge_ipv6_3_0",
        "nano_win_3_0",
        "micro_win_3_0",
        "small_win_3_0",
        "medium_win_3_0",
        "large_win_3_0",
        "xlarge_win_3_0",
        "2xlarge_win_3_0",
        "unknown_9_9",
    ];
    let now = utc(2026, 6, 1, 0, 0, 0);
    let meta = StaticBundleTableMetadata::default_v1();

    for (region, _) in KNOWN_LIGHTSAIL_REGIONS {
        assert_eq!(
            is_half_allowance_region(region),
            cloudfuse_ref::is_half_allowance_region(region)
        );
        for bundle in bundles {
            let upstream = cloudfuse_ref::lightsail_bundle_monthly_bytes(bundle, region);
            let cp_direct = lightsail_bundle_monthly_bytes(bundle, region);
            assert_eq!(cp_direct, upstream, "bundle={bundle} region={region}");

            let src = QuotaSource::StaticFallback {
                bundle_id: bundle.to_string(),
                table_version: meta.version.clone(),
                valid_until: meta.valid_until,
            };
            let resolved = effective_bundle_quota_bytes(&src, region, now).unwrap();
            assert_eq!(resolved.map(|r| r.monthly_bytes), upstream);
        }
    }
}

#[test]
fn differential_billing_period_across_months_and_leap_years() {
    let samples = [
        utc(2024, 2, 29, 23, 59, 59),
        utc(2024, 3, 1, 0, 0, 0),
        utc(2025, 2, 28, 12, 0, 0),
        utc(2025, 12, 31, 23, 59, 59),
        utc(2026, 1, 1, 0, 0, 0),
        utc(2026, 1, 31, 23, 55, 0),
    ];
    for dt in samples {
        let ms = dt.timestamp_millis();
        let (up_key, up_start, up_end) = cloudfuse_ref::billing_period(ms);
        let cp = billing_period_bounds(dt);
        assert_eq!(cp.key, up_key);
        assert_eq!(cp.start_ms, up_start);
        assert_eq!(cp.end_ms, up_end);
        assert!(cp.contains(dt));
        assert!(!cp.contains(cp.end_utc));
    }
}

#[test]
fn differential_get_instance_metric_data_daily_and_hourly_byte_exact() {
    let in_json = json!({
        "metricName": "NetworkIn",
        "metricData": [
            { "timestamp": "2026-01-01T00:00:00Z", "unit": "Bytes", "sum": 1_234_567.0 },
            { "timestamp": "2026-01-02T00:00:00Z", "unit": "Bytes", "sum": 0.0 },
            { "timestamp": "2026-01-03T00:00:00Z", "unit": "Bytes", "sum": 9_876_543_210.0 }
        ]
    });
    let out_json = json!({
        "metricName": "NetworkOut",
        "metricData": [
            { "timestamp": "2026-01-03T00:00:00Z", "unit": "Bytes", "sum": 111_222_333.0 },
            { "timestamp": "2026-01-01T00:00:00Z", "unit": "Bytes", "sum": 7_654_321.0 },
            { "timestamp": "2026-01-02T00:00:00Z", "unit": "Bytes", "sum": 0.0 }
        ]
    });

    let start = utc(2026, 1, 1, 0, 0, 0);
    let end = utc(2026, 1, 4, 0, 0, 0);

    let in_pts = parse_metric_points(&in_json).unwrap();
    let out_pts = parse_metric_points(&out_json).unwrap();
    let up_in: Vec<(i64, f64)> = in_pts.iter().map(|p| (p.timestamp, p.sum)).collect();
    let up_out: Vec<(i64, f64)> = out_pts.iter().map(|p| (p.timestamp, p.sum)).collect();

    let up_days =
        cloudfuse_ref::paired_daily_days(&up_in, &up_out, start.timestamp(), end.timestamp())
            .unwrap();
    let cp_strict =
        pair_daily_windows_strict(&in_pts, &out_pts, start.timestamp(), end.timestamp()).unwrap();

    let cp_in_dp: Vec<LightsailMetricDatapoint> = in_pts.iter().map(Into::into).collect();
    let cp_out_dp: Vec<LightsailMetricDatapoint> = out_pts.iter().map(Into::into).collect();
    let cp_modern = pair_daily_windows(&cp_in_dp, &cp_out_dp, start, end, end, None).unwrap();

    assert_eq!(up_days.len(), cp_strict.len());
    assert_eq!(up_days.len(), cp_modern.buckets.len());
    for i in 0..up_days.len() {
        assert_eq!(cp_strict[i].day, up_days[i].0);
        assert_eq!(cp_strict[i].in_bytes, up_days[i].1);
        assert_eq!(cp_strict[i].out_bytes, up_days[i].2);
        assert_eq!(cp_modern.buckets[i].status, BucketStatus::Valid);
        assert_eq!(cp_modern.buckets[i].bytes_in, Some(up_days[i].1));
        assert_eq!(cp_modern.buckets[i].bytes_out, Some(up_days[i].2));
    }

    // Hourly differential comparison
    let h_start = utc(2026, 1, 15, 0, 0, 0);
    let h_end = utc(2026, 1, 15, 3, 0, 0);
    let h_in = vec![
        MetricPoint {
            timestamp: h_start.timestamp(),
            sum: 100.0,
        },
        MetricPoint {
            timestamp: h_start.timestamp() + 3_600,
            sum: 0.0,
        },
        MetricPoint {
            timestamp: h_start.timestamp() + 7_200,
            sum: 500.0,
        },
    ];
    let h_out = vec![
        MetricPoint {
            timestamp: h_start.timestamp() + 7_200,
            sum: 750.0,
        },
        MetricPoint {
            timestamp: h_start.timestamp(),
            sum: 200.0,
        },
        MetricPoint {
            timestamp: h_start.timestamp() + 3_600,
            sum: 0.0,
        },
    ];
    let up_h_in: Vec<(i64, f64)> = h_in.iter().map(|p| (p.timestamp, p.sum)).collect();
    let up_h_out: Vec<(i64, f64)> = h_out.iter().map(|p| (p.timestamp, p.sum)).collect();
    let up_hours =
        cloudfuse_ref::paired_hours(&up_h_in, &up_h_out, h_start.timestamp(), h_end.timestamp())
            .unwrap();
    let cp_h_strict =
        pair_hourly_windows_strict(&h_in, &h_out, h_start.timestamp(), h_end.timestamp()).unwrap();
    let cp_h_in_dp: Vec<LightsailMetricDatapoint> = h_in.iter().map(Into::into).collect();
    let cp_h_out_dp: Vec<LightsailMetricDatapoint> = h_out.iter().map(Into::into).collect();
    let cp_h_modern =
        pair_hourly_windows(&cp_h_in_dp, &cp_h_out_dp, h_start, h_end, h_end, None).unwrap();

    for i in 0..up_hours.len() {
        assert_eq!(cp_h_strict[i].hour_ms, up_hours[i].0);
        assert_eq!(cp_h_strict[i].bytes, up_hours[i].1);
        assert_eq!(
            cp_h_modern.buckets[i].bucket_start.timestamp_millis(),
            up_hours[i].0
        );
        assert_eq!(cp_h_modern.buckets[i].total_bytes(), Some(up_hours[i].1));
    }
}

#[test]
fn differential_aws_traffic_regression_vectors_ex4_ex5_ex6_net02() {
    assert_eq!(TRAFFIC_REGRESSION_VECTORS.len(), 4);
    for vec in TRAFFIC_REGRESSION_VECTORS {
        assert_eq!(
            normalize_bundle_equivalence_group(vec.equivalence_group),
            vec.equivalence_group
        );
        let period = billing_period_bounds(utc(2026, 1, 15, 0, 0, 0));
        assert_eq!(period.key, vec.billing_month);
        let allowance = gb_to_bytes(vec.expected_pool_allowance_gb).unwrap() as u64;
        let used = gb_to_bytes(vec.expected_pool_used_gb).unwrap() as u64;
        let over_100 = basis_points_threshold_reached(used, Some(allowance), 0, 10_000).unwrap();
        assert_eq!(
            over_100,
            Some(used >= allowance),
            "fixture {}",
            vec.fixture_id
        );
    }

    assert_eq!(
        normalize_bundle_equivalence_group("nano_ipv6_3_0"),
        "nano_3_0"
    );
    assert_eq!(normalize_bundle_equivalence_group("nano_3_0"), "nano_3_0");
}

// ===========================================================================
// 4. Corrected Edge-Case Tests (CF-01, NET-01..NET-03)
// ===========================================================================

#[test]
fn anti_double_halving_enforced_for_aws_api_sources() {
    let now = utc(2026, 5, 1, 12, 0, 0);
    let fetched_at = now - Duration::minutes(5);
    let meta = StaticBundleTableMetadata::default_v1();

    for region in HALF_ALLOWANCE_REGIONS {
        let from_bundles = QuotaSource::AwsGetBundles {
            transfer_per_month_gb: 512,
            fetched_at,
            ttl_seconds: 3_600,
        };
        let res_b = effective_bundle_quota_bytes(&from_bundles, region, now)
            .unwrap()
            .unwrap();
        assert_eq!(res_b.monthly_bytes, 512_000_000_000, "region={region}");
        assert!(res_b.is_half_allowance_region);
        assert!(
            !res_b.region_halved_applied,
            "must NEVER double-halve GetBundles"
        );
        assert!(!res_b.is_expired);

        let from_instances = QuotaSource::AwsGetInstances {
            gb_per_month_allocated: 500,
            fetched_at,
        };
        let res_i = effective_bundle_quota_bytes(&from_instances, region, now)
            .unwrap()
            .unwrap();
        assert_eq!(res_i.monthly_bytes, 500_000_000_000, "region={region}");
        assert!(res_i.is_half_allowance_region);
        assert!(
            !res_i.region_halved_applied,
            "must NEVER double-halve GetInstances"
        );

        let from_static = QuotaSource::StaticFallback {
            bundle_id: "nano_3_0".to_string(),
            table_version: meta.version.clone(),
            valid_until: meta.valid_until,
        };
        let res_s = effective_bundle_quota_bytes(&from_static, region, now)
            .unwrap()
            .unwrap();
        assert_eq!(res_s.monthly_bytes, 512_000_000_000);
        assert!(res_s.region_halved_applied);
    }

    let expired_bundles = (500, now - Duration::hours(2), 3_600);
    let fallback = resolve_bundle_quota_with_fallback(
        "ap-east-1",
        Some("nano_3_0"),
        Some((0, now)),
        Some(expired_bundles),
        &meta,
        now,
    )
    .unwrap()
    .unwrap();
    assert_eq!(fallback.source_kind, QuotaSourceKind::StaticFallback);
    assert_eq!(fallback.monthly_bytes, 512_000_000_000);
    assert!(!fallback.is_expired);

    let past_expiry = meta.valid_until + Duration::seconds(1);
    let expired_static = resolve_bundle_quota_with_fallback(
        "ap-east-1",
        Some("nano_3_0"),
        None,
        None,
        &meta,
        past_expiry,
    )
    .unwrap()
    .unwrap();
    assert!(expired_static.is_expired);
}

#[test]
fn equivalence_group_strips_ipv6_infix_and_suffix_cleanly() {
    assert_eq!(normalize_bundle_equivalence_group("nano_3_0"), "nano_3_0");
    assert_eq!(
        normalize_bundle_equivalence_group("nano_ipv6_3_0"),
        "nano_3_0"
    );
    assert_eq!(
        normalize_bundle_equivalence_group("  MICRO_IPV6_3_0 "),
        "micro_3_0"
    );
    assert_eq!(
        normalize_bundle_equivalence_group("2xlarge_ipv6_3_0"),
        "2xlarge_3_0"
    );
    assert_eq!(
        normalize_bundle_equivalence_group("nano_win_ipv6_3_0"),
        "nano_win_3_0"
    );
    assert_eq!(normalize_bundle_equivalence_group("nano_ipv6"), "nano");
    assert_eq!(
        normalize_bundle_equivalence_group("nano_win_3_0"),
        "nano_win_3_0"
    );
}

#[test]
fn cross_month_and_non_300s_buckets_are_rejected() {
    let ok = bucket_300s_bounds(utc(2026, 1, 31, 23, 55, 0), utc(2026, 2, 1, 0, 0, 0)).unwrap();
    assert_eq!(
        ok.billing_period_month,
        NaiveDate::from_ymd_opt(2026, 1, 1).unwrap()
    );

    // Unaligned cross-month: 23:57 -> 00:02
    assert!(bucket_300s_bounds(utc(2026, 1, 31, 23, 57, 0), utc(2026, 2, 1, 0, 2, 0)).is_err());

    // Multi-bucket cross-month: 23:55 -> 00:05 (600s)
    assert!(bucket_300s_bounds(utc(2026, 1, 31, 23, 55, 0), utc(2026, 2, 1, 0, 5, 0)).is_err());

    // Non-300s intervals inside same month
    let t0 = utc(2026, 1, 15, 10, 0, 0);
    assert!(bucket_300s_bounds(t0, t0 + Duration::seconds(60)).is_err());
    assert!(bucket_300s_bounds(t0, t0 + Duration::seconds(600)).is_err());
    assert!(bucket_300s_bounds(t0, t0).is_err());
    assert!(bucket_300s_bounds(t0 + Duration::seconds(300), t0).is_err());

    let t_ns = t0 + Duration::nanoseconds(1);
    assert!(bucket_300s_bounds(t_ns, t_ns + Duration::seconds(300)).is_err());

    assert!(pair_metric_points_300s(
        &[],
        &[],
        utc(2026, 1, 31, 23, 55, 0),
        utc(2026, 2, 1, 0, 5, 0),
        utc(2026, 2, 1, 0, 10, 0),
        None,
    )
    .is_err());
}

#[test]
fn pairing_300s_preserves_zero_flags_missing_partial_negative_and_stale() {
    let t0 = utc(2026, 3, 10, 12, 0, 0);
    let t1 = t0 + Duration::seconds(300);
    let t2 = t1 + Duration::seconds(300);
    let t3 = t2 + Duration::seconds(300);
    let t4 = t3 + Duration::seconds(300);
    let end = t4 + Duration::seconds(300);

    let incoming = vec![
        dp(t0, Some(1_000.0)),
        dp(t1, Some(0.0)),
        dp(t2, Some(500.0)),
        dp(t4, Some(-5.0)),
    ];
    let outgoing = vec![
        dp(t0, Some(2_000.0)),
        dp(t1, Some(0.0)),
        dp(t4, Some(300.0)),
    ];

    let now_fresh = t1 + Duration::seconds(300) + Duration::seconds(900);
    let res_fresh =
        pair_metric_points_300s(&incoming, &outgoing, t0, end, now_fresh, None).unwrap();
    assert_eq!(res_fresh.buckets.len(), 5);
    assert_eq!(res_fresh.valid_count, 2);
    assert_eq!(res_fresh.partial_count, 1);
    assert_eq!(res_fresh.missing_count, 1);
    assert_eq!(res_fresh.negative_anomaly_count, 1);
    assert_eq!(res_fresh.total_valid_in_bytes, 1_000);
    assert_eq!(res_fresh.total_valid_out_bytes, 2_000);
    assert!(!res_fresh.is_stale, "exactly 900s lag is not stale");
    assert!(res_fresh.has_gaps_or_anomalies());

    assert_eq!(res_fresh.buckets[0].status, BucketStatus::Valid);
    assert_eq!(res_fresh.buckets[0].total_bytes(), Some(3_000));

    assert_eq!(res_fresh.buckets[1].status, BucketStatus::Valid);
    assert_eq!(res_fresh.buckets[1].bytes_in, Some(0));
    assert_eq!(res_fresh.buckets[1].bytes_out, Some(0));
    assert_eq!(res_fresh.buckets[1].total_bytes(), Some(0));

    assert_eq!(res_fresh.buckets[2].status, BucketStatus::Partial);
    assert_eq!(res_fresh.buckets[2].bytes_in, Some(500));
    assert_eq!(res_fresh.buckets[2].bytes_out, None);
    assert_eq!(res_fresh.buckets[2].total_bytes(), None);

    assert_eq!(res_fresh.buckets[3].status, BucketStatus::Missing);
    assert_eq!(res_fresh.buckets[3].bytes_in, None);
    assert_eq!(res_fresh.buckets[3].bytes_out, None);
    assert_eq!(res_fresh.buckets[3].total_bytes(), None);

    assert_eq!(res_fresh.buckets[4].status, BucketStatus::NegativeAnomaly);
    assert_eq!(res_fresh.buckets[4].bytes_in, None);
    assert_eq!(res_fresh.buckets[4].bytes_out, Some(300));
    assert_eq!(res_fresh.buckets[4].total_bytes(), None);

    let core_bucket = res_fresh.buckets[3].to_traffic_metric_bucket(
        InstanceId::new_v7(),
        None,
        AccountId::new_v7(),
        1,
        "aws_lightsail_300s",
        1,
    );
    assert!(!core_bucket.is_complete_valid());
    assert_eq!(core_bucket.total_bytes(), None);

    let now_stale = t1 + Duration::seconds(300) + Duration::seconds(901);
    let res_stale =
        pair_metric_points_300s(&incoming, &outgoing, t0, end, now_stale, None).unwrap();
    assert!(res_stale.is_stale);
    assert_eq!(res_stale.lag_seconds, Some(901));
}

#[test]
fn reconcile_non_overlapping_windows_never_double_counts_day_plus_hour_plus_300s() {
    let day1 = utc(2026, 1, 1, 0, 0, 0);
    let day2 = utc(2026, 1, 2, 0, 0, 0);
    let month = NaiveDate::from_ymd_opt(2026, 1, 1).unwrap();

    let candidates = vec![
        PairedMetricWindow {
            bucket_start: day1,
            bucket_end: day2,
            period_seconds: 86_400,
            billing_period_month: month,
            bytes_in: Some(999_000),
            bytes_out: Some(999_000),
            status: BucketStatus::Valid,
            is_stale: false,
        },
        PairedMetricWindow {
            bucket_start: day1,
            bucket_end: day1 + Duration::hours(1),
            period_seconds: 3_600,
            billing_period_month: month,
            bytes_in: Some(25_000),
            bytes_out: Some(25_000),
            status: BucketStatus::Valid,
            is_stale: false,
        },
        PairedMetricWindow {
            bucket_start: day1,
            bucket_end: day1 + Duration::seconds(300),
            period_seconds: 300,
            billing_period_month: month,
            bytes_in: Some(1_000),
            bytes_out: Some(2_000),
            status: BucketStatus::Valid,
            is_stale: false,
        },
        PairedMetricWindow {
            bucket_start: day1 + Duration::hours(1),
            bucket_end: day1 + Duration::hours(2),
            period_seconds: 3_600,
            billing_period_month: month,
            bytes_in: Some(4_000),
            bytes_out: Some(5_000),
            status: BucketStatus::Valid,
            is_stale: false,
        },
        PairedMetricWindow {
            bucket_start: day2,
            bucket_end: day2 + Duration::days(1),
            period_seconds: 86_400,
            billing_period_month: month,
            bytes_in: Some(10_000),
            bytes_out: Some(20_000),
            status: BucketStatus::Valid,
            is_stale: false,
        },
    ];

    let reconciled = reconcile_non_overlapping_windows(&candidates).unwrap();
    assert_eq!(reconciled.selected_300s_count, 1);
    assert_eq!(reconciled.selected_hourly_count, 1);
    assert_eq!(reconciled.selected_daily_count, 1);
    assert_eq!(reconciled.excluded_overlap_count, 2);
    assert_eq!(reconciled.total_in_bytes, 15_000);
    assert_eq!(reconciled.total_out_bytes, 27_000);
    assert_eq!(reconciled.total_bytes, 42_000);

    let now = utc(2026, 4, 15, 0, 0, 0);
    let reqs = select_coarse_backfill_windows(
        utc(2026, 1, 1, 0, 0, 0),
        utc(2026, 1, 1, 3, 0, 0),
        &[(utc(2026, 1, 1, 1, 0, 0), utc(2026, 1, 1, 2, 0, 0))],
        now,
    )
    .unwrap();
    assert_eq!(reqs.len(), 2);
    assert_eq!(reqs[0].granularity, BackfillGranularity::Hourly);
    assert_eq!(reqs[0].start, utc(2026, 1, 1, 0, 0, 0));
    assert_eq!(reqs[0].end, utc(2026, 1, 1, 1, 0, 0));
    assert_eq!(reqs[1].granularity, BackfillGranularity::Hourly);
    assert_eq!(reqs[1].start, utc(2026, 1, 1, 2, 0, 0));
    assert_eq!(reqs[1].end, utc(2026, 1, 1, 3, 0, 0));
}

#[test]
fn checked_integer_basis_points_and_overflow_protection() {
    assert_eq!(
        basis_points_threshold_reached(900_000_000_000, Some(1_000_000_000_000), 0, 9_000).unwrap(),
        Some(true)
    );
    assert_eq!(
        basis_points_threshold_reached(899_999_999_999, Some(1_000_000_000_000), 0, 9_000).unwrap(),
        Some(false)
    );

    assert_eq!(
        basis_points_threshold_reached(810, Some(1000), 100, 9_000).unwrap(),
        Some(true)
    );
    assert_eq!(
        basis_points_threshold_reached(809, Some(1000), 100, 9_000).unwrap(),
        Some(false)
    );

    assert_eq!(
        basis_points_threshold_reached(500, None, 0, 9_000).unwrap(),
        None
    );

    assert!(basis_points_threshold_reached(500, Some(1000), 0, 0).is_err());
    assert!(basis_points_threshold_reached(500, Some(1000), 0, 10_001).is_err());
    assert!(basis_points_threshold_reached(500, Some(1000), 1000, 9_000).is_err());
    assert!(basis_points_threshold_reached(500, Some(1000), 1001, 9_000).is_err());
    assert!(basis_points_threshold_reached(500, Some(0), 0, 9_000).is_err());

    assert!(basis_points_threshold_reached_u128(u128::MAX, Some(1000), 0, 9_000).is_err());
    assert!(basis_points_threshold_reached_u128(100, Some(u128::MAX), 0, 9_000).is_err());

    let tier = TrafficThresholdTier {
        level: 1,
        mode: TrafficThresholdMode::BasisPoints,
        basis_points: Some(8500),
        absolute_bytes: None,
        reserve_bytes: 0,
        action: TrafficThresholdAction::Notify,
        delay_after_stop_minutes: None,
    };
    assert_eq!(
        evaluate_threshold_tier(850, Some(1000), &tier).unwrap(),
        Some(true)
    );
    assert_eq!(
        evaluate_threshold_tier(849, Some(1000), &tier).unwrap(),
        Some(false)
    );
    assert_eq!(evaluate_threshold_tier(850, None, &tier).unwrap(), None);

    assert_eq!(
        checked_usage_basis_points(500, Some(1000)).unwrap(),
        Some(5_000)
    );
    assert_eq!(checked_usage_basis_points(500, None).unwrap(), None);
}

#[test]
fn unit_conversions_gb_tb_gib_tib_exact_and_checked() {
    assert_eq!(gb_to_bytes(1).unwrap(), 1_000_000_000);
    assert_eq!(tb_to_bytes(1).unwrap(), 1_000_000_000_000);
    assert_eq!(gib_to_bytes(1).unwrap(), 1_073_741_824);
    assert_eq!(tib_to_bytes(1).unwrap(), 1_099_511_627_776);
    assert_eq!(aws_plan_tb_to_bytes(1).unwrap(), 1_024_000_000_000);

    assert_eq!(
        unit_to_bytes_u128(4, TrafficUnit::TB).unwrap(),
        4_000_000_000_000
    );
    assert_eq!(
        unit_to_bytes_u128(4, TrafficUnit::TiB).unwrap(),
        4_398_046_511_104
    );
    assert_eq!(
        unit_to_bytes_i64(2, TrafficUnit::GiB).unwrap(),
        2_147_483_648
    );

    assert!(tb_to_bytes(u64::MAX).is_err());
    assert!(tib_to_bytes_u128(u128::MAX).is_err());
}

#[test]
fn select_coarse_backfill_aligns_non_aligned_cutoff_with_nanos_and_leaves_no_sliver() {
    // now_utc is unaligned (14:17:43) AND has subsecond nanoseconds (.789_123_456Z).
    // 63 days prior is 2026-01-01T14:17:43.789123456Z, splitting [2026-01-01T00:00:00Z, 2026-01-02T00:00:00Z).
    let range_start = utc(2026, 1, 1, 0, 0, 0);
    let range_end = utc(2026, 1, 2, 0, 0, 0);
    let now_utc = utc(2026, 3, 5, 14, 17, 43) + Duration::nanoseconds(789_123_456);

    let reqs = select_coarse_backfill_windows(range_start, range_end, &[], now_utc).unwrap();
    assert_eq!(reqs.len(), 2, "must split cleanly into Hourly + Seconds300");

    assert_eq!(reqs[0].granularity, BackfillGranularity::Hourly);
    assert_eq!(reqs[0].start, utc(2026, 1, 1, 0, 0, 0));
    assert_eq!(reqs[0].end, utc(2026, 1, 1, 15, 0, 0));

    assert_eq!(reqs[1].granularity, BackfillGranularity::Seconds300);
    assert_eq!(reqs[1].start, utc(2026, 1, 1, 15, 0, 0));
    assert_eq!(reqs[1].end, utc(2026, 1, 2, 0, 0, 0));

    // Zero dropped sliver and zero overlap between Hourly and Seconds300
    assert_eq!(reqs[0].end, reqs[1].start);

    // Every emitted BackfillWindowRequest must validate cleanly and pair without ValidationError
    for req in &reqs {
        assert!(
            validate_aligned_single_month_range(req.start, req.end, i64::from(req.period_seconds))
                .is_ok(),
            "unaligned or cross-month BackfillWindowRequest: {req:?}"
        );
        match req.granularity {
            BackfillGranularity::Seconds300 => {
                let paired =
                    pair_metric_points_300s(&[], &[], req.start, req.end, now_utc, None).unwrap();
                assert_eq!(paired.buckets.len(), 9 * 12);
            }
            BackfillGranularity::Hourly => {
                let paired =
                    pair_hourly_windows(&[], &[], req.start, req.end, now_utc, None).unwrap();
                assert_eq!(paired.buckets.len(), 15);
            }
            BackfillGranularity::Daily => {
                let _ = pair_daily_windows(&[], &[], req.start, req.end, now_utc, None).unwrap();
            }
        }
    }

    // Also verify 455-day Daily/Hourly split with unaligned now_utc + subsecond nanos
    let far_now = utc(2027, 4, 2, 9, 12, 33) + Duration::nanoseconds(123_456_789);
    let far_start = utc(2026, 1, 1, 0, 0, 0);
    let far_end = utc(2026, 1, 4, 0, 0, 0);
    let far_reqs = select_coarse_backfill_windows(far_start, far_end, &[], far_now).unwrap();
    assert_eq!(far_reqs.len(), 2);
    assert_eq!(far_reqs[0].granularity, BackfillGranularity::Daily);
    assert_eq!(far_reqs[1].granularity, BackfillGranularity::Hourly);
    assert_eq!(far_reqs[0].end, far_reqs[1].start);
    assert_eq!(far_reqs[0].start, far_start);
    assert_eq!(far_reqs[1].end, far_end);
    for req in &far_reqs {
        assert!(validate_aligned_single_month_range(
            req.start,
            req.end,
            i64::from(req.period_seconds)
        )
        .is_ok());
    }
}

// ===========================================================================
// 5. Property Tests
// ===========================================================================

proptest! {
    #[test]
    fn prop_billing_period_contains_origin_and_excludes_end(secs in 0i64..=4_102_444_800i64) {
        let dt = DateTime::<Utc>::from_timestamp(secs, 0).unwrap();
        let p = billing_period_bounds(dt);
        prop_assert!(p.contains(dt));
        prop_assert!(!p.contains(p.end_utc));
        prop_assert!(p.start_utc < p.end_utc);
        prop_assert_eq!(p.start_utc.timestamp() % 86_400, 0);
        prop_assert_eq!(p.end_utc.timestamp() % 86_400, 0);
    }

    #[test]
    fn prop_aligned_300s_bucket_never_crosses_month(slot in 0i64..=10_000_000i64) {
        let start = DateTime::<Utc>::from_timestamp(slot * 300, 0).unwrap();
        let bounds = bucket_300s_from_start(start).unwrap();
        prop_assert_eq!(bounds.end - bounds.start, Duration::seconds(300));
        prop_assert_eq!(billing_period_bounds(bounds.start).month, bounds.billing_period_month);
    }

    #[test]
    fn prop_basis_points_monotonic_in_used_bytes(
        quota in 1u64..=100_000_000_000_000u64,
        reserve_ratio in 0u64..99u64,
        bps in 1u32..=10_000u32,
        used_a in 0u64..=200_000_000_000_000u64,
        delta in 0u64..=10_000_000_000_000u64,
    ) {
        let reserve = (quota / 100) * reserve_ratio;
        if reserve < quota {
            let used_b = used_a.saturating_add(delta);
            let a = basis_points_threshold_reached(used_a, Some(quota), reserve, bps).unwrap().unwrap();
            let b = basis_points_threshold_reached(used_b, Some(quota), reserve, bps).unwrap().unwrap();
            if a {
                prop_assert!(b, "threshold monotonicity violated");
            }
        }
    }
}
