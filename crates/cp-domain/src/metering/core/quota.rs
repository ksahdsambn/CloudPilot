//! Lightsail bundle quota resolution, half-allowance region logic, equivalence group
//! normalization, and anti-double-halving enforcement (`CF-01`, `NET-01`, `NET-02`).

use crate::metering::core::units::{aws_plan_tb_to_bytes, gb_to_bytes, DECIMAL_GB_BYTES};
use chrono::{DateTime, Duration, TimeZone, Utc};
use cp_core::{CoreError, CoreResult, ErrorCode};
use serde::{Deserialize, Serialize};
use serde_json::Value;

/// All AWS Lightsail regions ported from upstream `lightsail.rs::KNOWN_REGIONS`.
pub const KNOWN_LIGHTSAIL_REGIONS: &[(&str, &str)] = &[
    ("us-east-1", "美东 · 弗吉尼亚 (us-east-1)"),
    ("us-east-2", "美东 · 俄亥俄 (us-east-2)"),
    ("us-west-2", "美西 · 俄勒冈 (us-west-2)"),
    ("ca-central-1", "加拿大 · 蒙特利尔 (ca-central-1)"),
    ("eu-west-1", "欧洲 · 爱尔兰 (eu-west-1)"),
    ("eu-west-2", "欧洲 · 伦敦 (eu-west-2)"),
    ("eu-west-3", "欧洲 · 巴黎 (eu-west-3)"),
    ("eu-central-1", "欧洲 · 法兰克福 (eu-central-1)"),
    ("eu-south-2", "欧洲 · 西班牙 (eu-south-2)"),
    ("eu-north-1", "欧洲 · 斯德哥尔摩 (eu-north-1)"),
    ("ap-northeast-1", "亚太 · 东京 (ap-northeast-1)"),
    ("ap-northeast-2", "亚太 · 首尔 (ap-northeast-2)"),
    ("ap-southeast-1", "亚太 · 新加坡 (ap-southeast-1)"),
    ("ap-southeast-2", "亚太 · 悉尼 · 半额度 (ap-southeast-2)"),
    ("ap-southeast-3", "亚太 · 雅加达 · 半额度 (ap-southeast-3)"),
    (
        "ap-southeast-5",
        "亚太 · 马来西亚 · 半额度 (ap-southeast-5)",
    ),
    ("ap-south-1", "亚太 · 孟买 · 半额度 (ap-south-1)"),
    ("ap-east-1", "亚太 · 香港 · 半额度 (ap-east-1)"),
    ("sa-east-1", "南美 · 圣保罗 · 半额度 (sa-east-1)"),
];

/// Six AWS Lightsail regions with 50% (half) monthly transfer allowance (`CF-01`, `NET-01`).
pub const HALF_ALLOWANCE_REGIONS: &[&str] = &[
    "ap-south-1",
    "ap-southeast-2",
    "ap-southeast-3",
    "ap-southeast-5",
    "ap-east-1",
    "sa-east-1",
];

pub const STATIC_BUNDLE_TABLE_VERSION: &str = "cloudfuse-3f2c97d-2026.01";

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct StaticBundleTableMetadata {
    pub version: String,
    pub effective_from: DateTime<Utc>,
    pub valid_until: DateTime<Utc>,
    pub tb_gb_multiplier: u64,
}

impl StaticBundleTableMetadata {
    #[must_use]
    pub fn default_v1() -> Self {
        Self {
            version: STATIC_BUNDLE_TABLE_VERSION.to_string(),
            effective_from: Utc
                .with_ymd_and_hms(2026, 1, 1, 0, 0, 0)
                .single()
                .expect("valid timestamp"),
            valid_until: Utc
                .with_ymd_and_hms(2027, 1, 1, 0, 0, 0)
                .single()
                .expect("valid timestamp"),
            tb_gb_multiplier: 1_024,
        }
    }

    #[must_use]
    pub fn is_valid_at(&self, now: DateTime<Utc>) -> bool {
        now >= self.effective_from && now <= self.valid_until
    }
}

/// Returns `true` if `region` is one of the 6 half-allowance AWS Lightsail regions.
/// Trims whitespace and matches ASCII case-insensitively (ported from CloudFuse `quota.rs`).
#[must_use]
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

/// Normalizes dual-stack and IPv6-only bundle IDs into their shared AWS equivalence group (`NET-02`).
///
/// Strips `_ipv6_` infix and trailing `_ipv6` suffix cleanly after trimming and lowercasing:
/// - `nano_3_0` -> `nano_3_0`
/// - `nano_ipv6_3_0` -> `nano_3_0`
/// - `nano_win_ipv6_3_0` -> `nano_win_3_0`
/// - `nano_ipv6` -> `nano`
#[must_use]
pub fn normalize_bundle_equivalence_group(bundle_id: &str) -> String {
    let mut normalized = bundle_id.trim().to_ascii_lowercase();
    while normalized.contains("_ipv6_") {
        normalized = normalized.replace("_ipv6_", "_");
    }
    if let Some(stripped) = normalized.strip_suffix("_ipv6") {
        normalized = stripped.to_string();
    }
    normalized
}

/// Standard-region monthly transfer allowance in TB for known Lightsail bundles.
/// Unknown bundles always return `None` (never guessed).
#[must_use]
pub fn bundle_monthly_tb(bundle_id: &str) -> Option<u64> {
    let id = bundle_id.trim().to_ascii_lowercase();
    match id.as_str() {
        // Linux / Unix bundles (dual-stack _1_0/_2_0/_3_0 and IPv6-only *_ipv6_3_0)
        "nano_1_0" | "nano_2_0" | "nano_3_0" | "nano_ipv6_3_0" => Some(1),
        "micro_1_0" | "micro_2_0" | "micro_3_0" | "micro_ipv6_3_0" => Some(2),
        "small_1_0" | "small_2_0" | "small_3_0" | "small_ipv6_3_0" => Some(3),
        "medium_1_0" | "medium_2_0" | "medium_3_0" | "medium_ipv6_3_0" => Some(4),
        "large_1_0" | "large_2_0" | "large_3_0" | "large_ipv6_3_0" => Some(5),
        "xlarge_1_0" | "xlarge_2_0" | "xlarge_3_0" | "xlarge_ipv6_3_0" => Some(6),
        "2xlarge_1_0" | "2xlarge_2_0" | "2xlarge_3_0" | "2xlarge_ipv6_3_0" => Some(7),
        // Windows bundles (same transfer allowance as equivalent Linux tier)
        "nano_win_1_0" | "nano_win_2_0" | "nano_win_3_0" | "nano_win_ipv6_3_0" => Some(1),
        "micro_win_1_0" | "micro_win_2_0" | "micro_win_3_0" | "micro_win_ipv6_3_0" => Some(2),
        "small_win_1_0" | "small_win_2_0" | "small_win_3_0" | "small_win_ipv6_3_0" => Some(3),
        "medium_win_1_0" | "medium_win_2_0" | "medium_win_3_0" | "medium_win_ipv6_3_0" => Some(4),
        "large_win_1_0" | "large_win_2_0" | "large_win_3_0" | "large_win_ipv6_3_0" => Some(5),
        "xlarge_win_1_0" | "xlarge_win_2_0" | "xlarge_win_3_0" | "xlarge_win_ipv6_3_0" => Some(6),
        "2xlarge_win_1_0" | "2xlarge_win_2_0" | "2xlarge_win_3_0" | "2xlarge_win_ipv6_3_0" => {
            Some(7)
        }
        _ => None,
    }
}

/// Standard-region monthly transfer allowance in GB (`1 TB = 1024 GB`, per AWS `gbPerMonthAllocated`).
#[must_use]
pub fn bundle_monthly_gb(bundle_id: &str) -> Option<u64> {
    bundle_monthly_tb(bundle_id).map(|tb| tb * 1_024)
}

/// Ported static fallback monthly quota in bytes for `(bundle_id, region)`.
/// Applies 0.5x regional halving ONLY to the unadjusted static baseline table; unknown bundles return `None`.
#[must_use]
pub fn lightsail_bundle_monthly_bytes(bundle_id: &str, region: &str) -> Option<i64> {
    let tb = bundle_monthly_tb(bundle_id)?;
    let full_bytes = aws_plan_tb_to_bytes(tb).ok()?;
    if is_half_allowance_region(region) {
        Some(full_bytes / 2)
    } else {
        Some(full_bytes)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum QuotaSourceKind {
    AwsGetBundles,
    AwsGetInstances,
    StaticFallback,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum QuotaSource {
    /// Regional `lightsail:GetBundles` (`transferPerMonthInGb`) — already region-adjusted by AWS.
    /// NEVER apply half-allowance division again.
    AwsGetBundles {
        transfer_per_month_gb: i32,
        fetched_at: DateTime<Utc>,
        ttl_seconds: i64,
    },
    /// Regional `lightsail:GetInstances` (`networking.monthlyTransfer.gbPerMonthAllocated`) —
    /// already region-adjusted by AWS. NEVER apply half-allowance division again.
    AwsGetInstances {
        gb_per_month_allocated: i32,
        fetched_at: DateTime<Utc>,
    },
    /// Unadjusted baseline table fallback (upstream `quota.rs`) with explicit version & validity.
    StaticFallback {
        bundle_id: String,
        table_version: String,
        valid_until: DateTime<Utc>,
    },
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BundleQuotaResolution {
    pub monthly_bytes: i64,
    pub source_kind: QuotaSourceKind,
    pub is_half_allowance_region: bool,
    pub region_halved_applied: bool,
    pub source_version: String,
    pub fetched_at: Option<DateTime<Utc>>,
    pub valid_until: Option<DateTime<Utc>>,
    pub is_expired: bool,
}

/// Resolves effective monthly bundle quota in bytes with explicit `QuotaSource` tracking.
///
/// Anti-double-halving invariant (`CF-01`, `NET-01`):
/// - `QuotaSource::AwsGetBundles` and `QuotaSource::AwsGetInstances` are already region-adjusted
///   by AWS and are **never** halved by `is_half_allowance_region`.
/// - `QuotaSource::StaticFallback` applies `0.5x` exclusively when `is_half_allowance_region(region)` is true.
/// - Non-positive AWS values (`<= 0`) or unknown static bundles return `Ok(None)`.
pub fn effective_bundle_quota_bytes(
    source: &QuotaSource,
    region: &str,
    now: DateTime<Utc>,
) -> CoreResult<Option<BundleQuotaResolution>> {
    let half_region = is_half_allowance_region(region);
    match source {
        QuotaSource::AwsGetBundles {
            transfer_per_month_gb,
            fetched_at,
            ttl_seconds,
        } => {
            if *ttl_seconds <= 0 {
                return Err(CoreError::new(
                    ErrorCode::ValidationError,
                    "AwsGetBundles ttl_seconds must be positive",
                ));
            }
            if *transfer_per_month_gb <= 0 {
                return Ok(None);
            }
            let monthly_bytes = gb_to_bytes(*transfer_per_month_gb as u64)?;
            let valid_until = *fetched_at + Duration::seconds(*ttl_seconds);
            Ok(Some(BundleQuotaResolution {
                monthly_bytes,
                source_kind: QuotaSourceKind::AwsGetBundles,
                is_half_allowance_region: half_region,
                region_halved_applied: false,
                source_version: "aws_get_bundles".to_string(),
                fetched_at: Some(*fetched_at),
                valid_until: Some(valid_until),
                is_expired: now > valid_until,
            }))
        }
        QuotaSource::AwsGetInstances {
            gb_per_month_allocated,
            fetched_at,
        } => {
            if *gb_per_month_allocated <= 0 {
                return Ok(None);
            }
            let monthly_bytes = gb_to_bytes(*gb_per_month_allocated as u64)?;
            Ok(Some(BundleQuotaResolution {
                monthly_bytes,
                source_kind: QuotaSourceKind::AwsGetInstances,
                is_half_allowance_region: half_region,
                region_halved_applied: false,
                source_version: "aws_get_instances".to_string(),
                fetched_at: Some(*fetched_at),
                valid_until: None,
                is_expired: false,
            }))
        }
        QuotaSource::StaticFallback {
            bundle_id,
            table_version,
            valid_until,
        } => {
            let Some(monthly_bytes) = lightsail_bundle_monthly_bytes(bundle_id, region) else {
                return Ok(None);
            };
            Ok(Some(BundleQuotaResolution {
                monthly_bytes,
                source_kind: QuotaSourceKind::StaticFallback,
                is_half_allowance_region: half_region,
                region_halved_applied: half_region,
                source_version: table_version.clone(),
                fetched_at: None,
                valid_until: Some(*valid_until),
                is_expired: now > *valid_until,
            }))
        }
    }
}

/// Resolves bundle quota using priority order:
/// 1. Dynamic `GetInstances` (`gbPerMonthAllocated > 0`, never double-halved)
/// 2. Fresh dynamic `GetBundles` (`transferPerMonthInGb > 0` and not expired, never double-halved)
/// 3. Versioned static fallback table (halved in half-allowance regions)
/// 4. `None` if unknown (never guessed)
pub fn resolve_bundle_quota_with_fallback(
    region: &str,
    bundle_id: Option<&str>,
    aws_get_instances_gb: Option<(i32, DateTime<Utc>)>,
    aws_get_bundles_gb: Option<(i32, DateTime<Utc>, i64)>,
    table_meta: &StaticBundleTableMetadata,
    now: DateTime<Utc>,
) -> CoreResult<Option<BundleQuotaResolution>> {
    if let Some((gb, fetched_at)) = aws_get_instances_gb {
        let src = QuotaSource::AwsGetInstances {
            gb_per_month_allocated: gb,
            fetched_at,
        };
        if let Some(res) = effective_bundle_quota_bytes(&src, region, now)? {
            return Ok(Some(res));
        }
    }
    if let Some((gb, fetched_at, ttl_seconds)) = aws_get_bundles_gb {
        let src = QuotaSource::AwsGetBundles {
            transfer_per_month_gb: gb,
            fetched_at,
            ttl_seconds,
        };
        if let Some(res) = effective_bundle_quota_bytes(&src, region, now)? {
            if !res.is_expired {
                return Ok(Some(res));
            }
        }
    }
    if let Some(bundle_id) = bundle_id {
        let src = QuotaSource::StaticFallback {
            bundle_id: bundle_id.to_string(),
            table_version: table_meta.version.clone(),
            valid_until: table_meta.valid_until,
        };
        return effective_bundle_quota_bytes(&src, region, now);
    }
    Ok(None)
}

/// Parses `networking.monthlyTransfer.gbPerMonthAllocated` from a JSON value (`number` or numeric `string`),
/// rejecting zero, negative, non-finite, or unparseable values (ported from `lightsail.rs::parse_allocated_gb`).
#[must_use]
pub fn parse_allocated_gb_value(value: &Value) -> Option<i64> {
    let gb = value
        .as_f64()
        .or_else(|| value.as_str().and_then(|s| s.trim().parse::<f64>().ok()))
        .filter(|v| v.is_finite() && *v > 0.0)?;
    let bytes = (gb * (DECIMAL_GB_BYTES as f64)).round();
    if bytes <= 0.0 || bytes >= (i64::MAX as f64) {
        return None;
    }
    Some(bytes as i64)
}
