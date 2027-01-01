use super::*;
use chrono::{DateTime, Duration, TimeZone, Utc};
use cp_core::{BucketStatus, LightsailMetricDatapoint, TrafficUnit};
use serde_json::json;

fn utc(y: i32, m: u32, d: u32, hh: u32, mm: u32, ss: u32) -> DateTime<Utc> {
    Utc.with_ymd_and_hms(y, m, d, hh, mm, ss)
        .single()
        .expect("valid UTC datetime")
}

#[test]
fn unit_quota_ported_cases() {
    assert_eq!(
        lightsail_bundle_monthly_bytes("nano_3_0", "us-east-1"),
        Some(1_024_000_000_000)
    );
    assert_eq!(
        lightsail_bundle_monthly_bytes("  NANO_3_0 ", "ap-east-1"),
        Some(512_000_000_000)
    );
    assert_eq!(
        lightsail_bundle_monthly_bytes("unknown_1_0", "us-east-1"),
        None
    );
    assert_eq!(usage_percent(500, None), None);
    assert_eq!(usage_percent(500, Some(1000)), Some(50.0));
}

#[test]
fn unit_anti_double_halving_and_equivalence_group() {
    let now = utc(2026, 2, 1, 0, 0, 0);
    let src = QuotaSource::AwsGetBundles {
        transfer_per_month_gb: 512,
        fetched_at: now - Duration::minutes(1),
        ttl_seconds: 3_600,
    };
    let resolved = effective_bundle_quota_bytes(&src, "ap-southeast-2", now)
        .unwrap()
        .unwrap();
    assert_eq!(resolved.monthly_bytes, 512_000_000_000);
    assert!(!resolved.region_halved_applied);

    assert_eq!(
        normalize_bundle_equivalence_group("nano_ipv6_3_0"),
        "nano_3_0"
    );
    assert_eq!(normalize_bundle_equivalence_group("nano_ipv6"), "nano");
}

#[test]
fn unit_window_bounds_and_pairing_300s() {
    let t0 = utc(2026, 1, 31, 23, 55, 0);
    let t1 = utc(2026, 2, 1, 0, 0, 0);
    assert!(bucket_300s_bounds(t0, t1).is_ok());
    assert!(bucket_300s_bounds(t0, t1 + Duration::seconds(300)).is_err());

    let series = pair_metric_points_300s(
        &[LightsailMetricDatapoint {
            timestamp: t0,
            sum: Some(0.0),
            unit: "Bytes".to_string(),
        }],
        &[LightsailMetricDatapoint {
            timestamp: t0,
            sum: Some(0.0),
            unit: "Bytes".to_string(),
        }],
        t0,
        t1,
        t1,
        None,
    )
    .unwrap();
    assert_eq!(series.buckets.len(), 1);
    assert_eq!(series.buckets[0].status, BucketStatus::Valid);
    assert_eq!(series.buckets[0].total_bytes(), Some(0));
}

#[test]
fn unit_parse_and_math_and_units() {
    let parsed = parse_metric_points(&json!({
        "metricData": [
            {"timestamp": "2026-01-01T00:00:00Z", "unit": "Bytes", "sum": 42}
        ]
    }))
    .unwrap();
    assert_eq!(parsed.len(), 1);
    assert_eq!(parsed[0].sum, 42.0);

    assert_eq!(
        basis_points_threshold_reached(900, Some(1000), 0, 9_000).unwrap(),
        Some(true)
    );
    assert_eq!(
        basis_points_threshold_reached(899, Some(1000), 0, 9_000).unwrap(),
        Some(false)
    );
    assert_eq!(
        unit_to_bytes_i64(1, TrafficUnit::GiB).unwrap(),
        1_073_741_824
    );
    assert_eq!(
        unit_to_bytes_i64(1, TrafficUnit::GB).unwrap(),
        1_000_000_000
    );
}
