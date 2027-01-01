//! Contract test vectors and pure deterministic helpers (`A05`, `A07`, `CF-01`, `NET-01`..`NET-03`).

use crate::error::{CoreError, CoreResult, ErrorCode};
use crate::states::{TrafficThresholdMode, TrafficThresholdTier, TrafficUnit};
use sha2::{Digest, Sha256};

/// Six AWS Lightsail regions that provide 50% (half) monthly data transfer allowance (`A07` §1.3).
/// IMPORTANT: Never apply 0.5x multiplier to values already returned by regional `GetBundles` or `GetInstances`.
pub const HALF_ALLOWANCE_REGIONS: &[&str] = &[
    "ap-south-1",
    "ap-southeast-2",
    "ap-southeast-3",
    "ap-southeast-5",
    "ap-east-1",
    "sa-east-1",
];

#[must_use]
pub fn is_half_allowance_region(region: &str) -> bool {
    HALF_ALLOWANCE_REGIONS.contains(&region)
}

/// Normalize dual-stack and IPv6-only Lightsail bundle IDs into their shared equivalence group (`A07` §2.2).
/// Examples:
/// - `nano_3_0` and `nano_ipv6_3_0` -> `nano_3_0`
/// - `micro_3_0` and `micro_ipv6_3_0` -> `micro_3_0`
/// - `nano_win_3_0` -> `nano_win_3_0`
#[must_use]
pub fn normalize_bundle_equivalence_group(bundle_id: &str) -> String {
    bundle_id.replace("_ipv6_", "_")
}

/// Convert `TrafficUnit` amount into integer bytes using explicit decimal (SI) or binary (IEC) base (`NET-01`, `NET-03`).
pub fn traffic_unit_to_bytes(value: u64, unit: TrafficUnit) -> CoreResult<u64> {
    let factor: u64 = match unit {
        TrafficUnit::B => 1,
        TrafficUnit::KB => 1_000,
        TrafficUnit::MB => 1_000_000,
        TrafficUnit::GB => 1_000_000_000,
        TrafficUnit::TB => 1_000_000_000_000,
        TrafficUnit::KiB => 1_024,
        TrafficUnit::MiB => 1_048_576,
        TrafficUnit::GiB => 1_073_741_824,
        TrafficUnit::TiB => 1_099_511_627_776,
    };
    value.checked_mul(factor).ok_or_else(|| {
        CoreError::new(
            ErrorCode::ValidationError,
            "traffic byte conversion overflow",
        )
    })
}

/// Exact integer cross-multiplication threshold evaluation (`NET-03`, `A06` §3.1).
/// Never uses floating point; returns `false` if quota is unknown or `reserve >= quota`.
#[must_use]
pub fn evaluate_threshold_breached(
    used_bytes: u64,
    quota_bytes: Option<u64>,
    tier: &TrafficThresholdTier,
) -> bool {
    match tier.mode {
        TrafficThresholdMode::BasisPoints => {
            let (Some(quota), Some(bps)) = (quota_bytes, tier.basis_points) else {
                return false;
            };
            if bps == 0 || bps > 10_000 || tier.reserve_bytes < 0 {
                return false;
            }
            let reserve = tier.reserve_bytes as u64;
            if reserve >= quota {
                return false;
            }
            let effective_quota = u128::from(quota - reserve);
            let lhs = u128::from(used_bytes) * 10_000u128;
            let rhs = effective_quota * u128::from(bps);
            lhs >= rhs
        }
        TrafficThresholdMode::AbsoluteBytes => {
            let Some(abs_bytes) = tier.absolute_bytes else {
                return false;
            };
            if abs_bytes <= 0 {
                return false;
            }
            used_bytes >= (abs_bytes as u64)
        }
    }
}

/// Canonical JSON SHA-256 digest (`"sha256:<hex>"`) matching `design/http/README.md` §1.2.
pub fn canonical_params_digest(value: &serde_json::Value) -> CoreResult<String> {
    fn canonicalize(v: &serde_json::Value) -> serde_json::Value {
        match v {
            serde_json::Value::Object(map) => {
                let mut sorted = serde_json::Map::new();
                let mut keys: Vec<&String> = map.keys().collect();
                keys.sort();
                for k in keys {
                    sorted.insert(k.clone(), canonicalize(&map[k]));
                }
                serde_json::Value::Object(sorted)
            }
            serde_json::Value::Array(arr) => {
                serde_json::Value::Array(arr.iter().map(canonicalize).collect())
            }
            other => other.clone(),
        }
    }
    let canonical = canonicalize(value);
    let serialized = serde_json::to_vec(&canonical).map_err(|e| {
        CoreError::new(
            ErrorCode::InternalError,
            format!("failed to serialize canonical json: {e}"),
        )
    })?;
    let hash = Sha256::digest(&serialized);
    Ok(format!("sha256:{}", hex::encode(hash)))
}

/// Contract version constant for DNS & Notification Webhook JSON schemas (`openapi.yaml`).
pub const WEBHOOK_SCHEMA_VERSION: &str = "1.0";

/// Authoritative regression fixture descriptor (`A07` §4: `EX-4`, `EX-5`, `EX-6`, `REQ-NET02-VERIFY`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TrafficFixtureExpectation {
    pub fixture_id: &'static str,
    pub account_id: &'static str,
    pub region: &'static str,
    pub equivalence_group: &'static str,
    pub billing_month: &'static str,
    pub expected_pool_allowance_gb: u64,
    pub expected_pool_used_gb: u64,
    pub expected_overage_out_gb: u64,
}

pub const TRAFFIC_REGRESSION_VECTORS: &[TrafficFixtureExpectation] = &[
    TrafficFixtureExpectation {
        fixture_id: "EX-4",
        account_id: "111122223333",
        region: "us-west-2",
        equivalence_group: "nano_3_0",
        billing_month: "2026-01",
        expected_pool_allowance_gb: 1_000,
        expected_pool_used_gb: 1_100,
        expected_overage_out_gb: 100,
    },
    TrafficFixtureExpectation {
        fixture_id: "EX-5",
        account_id: "111122223333",
        region: "us-west-2",
        equivalence_group: "nano_3_0",
        billing_month: "2026-01",
        expected_pool_allowance_gb: 3_000,
        expected_pool_used_gb: 3_000,
        expected_overage_out_gb: 0,
    },
    TrafficFixtureExpectation {
        fixture_id: "EX-6",
        account_id: "111122223333",
        region: "us-west-2",
        equivalence_group: "nano_3_0",
        billing_month: "2026-01",
        expected_pool_allowance_gb: 2_000,
        expected_pool_used_gb: 1_100,
        expected_overage_out_gb: 100,
    },
    TrafficFixtureExpectation {
        fixture_id: "REQ-NET02-VERIFY",
        account_id: "111122223333",
        region: "us-east-1",
        equivalence_group: "micro_3_0",
        billing_month: "2026-01",
        expected_pool_allowance_gb: 6_000,
        expected_pool_used_gb: 4_000,
        expected_overage_out_gb: 0,
    },
];

/// Validate an IANA timezone string (`B04`, `JOB-02`).
pub fn parse_iana_timezone(name: &str) -> CoreResult<chrono_tz::Tz> {
    name.parse::<chrono_tz::Tz>().map_err(|_| {
        CoreError::new(
            ErrorCode::ValidationError,
            format!("invalid IANA timezone: {name}"),
        )
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::states::TrafficThresholdAction;

    #[test]
    fn half_allowance_regions_match_spec() {
        assert!(is_half_allowance_region("ap-east-1"));
        assert!(is_half_allowance_region("ap-southeast-2"));
        assert!(!is_half_allowance_region("us-east-1"));
    }

    #[test]
    fn equivalence_group_strips_ipv6_infix() {
        assert_eq!(
            normalize_bundle_equivalence_group("nano_ipv6_3_0"),
            "nano_3_0"
        );
        assert_eq!(normalize_bundle_equivalence_group("nano_3_0"), "nano_3_0");
        assert_eq!(
            normalize_bundle_equivalence_group("nano_win_3_0"),
            "nano_win_3_0"
        );
    }

    #[test]
    fn integer_threshold_basis_points_exact() {
        let tier = TrafficThresholdTier {
            level: 1,
            mode: TrafficThresholdMode::BasisPoints,
            basis_points: Some(9000),
            absolute_bytes: None,
            reserve_bytes: 0,
            action: TrafficThresholdAction::StopNotify,
            delay_after_stop_minutes: None,
        };
        assert!(evaluate_threshold_breached(900, Some(1000), &tier));
        assert!(!evaluate_threshold_breached(899, Some(1000), &tier));
        assert!(!evaluate_threshold_breached(900, None, &tier));
    }

    #[test]
    fn reconciled_enums_serialize_1_to_1() {
        assert_eq!(crate::auth::Role::Member.as_db_str(), "member");
        assert_eq!(
            serde_json::to_string(&crate::auth::Role::Member).unwrap(),
            "\"member\""
        );
        assert_eq!(
            serde_json::to_string(&crate::states::JobState::WaitingVerification).unwrap(),
            "\"waiting_verification\""
        );
        assert_eq!(
            serde_json::to_string(&crate::states::BreakerLockStatus::ControlledStartMonitoring)
                .unwrap(),
            "\"controlled_start_monitoring\""
        );
        assert_eq!(
            serde_json::to_string(&crate::states::DestructionState::UnknownOutcomeReconciling)
                .unwrap(),
            "\"unknown_outcome_reconciling\""
        );
        assert_eq!(
            serde_json::to_string(&crate::money::CostDataStatus::Empty).unwrap(),
            "\"empty\""
        );
        assert_eq!(
            serde_json::to_string(&crate::states::AuditEntryPoint::ApiToken).unwrap(),
            "\"api_token\""
        );
        assert_eq!(
            serde_json::to_string(&crate::auth::PermissionCapability::Lifecycle).unwrap(),
            "\"lifecycle\""
        );
        assert!(crate::domain::validate_assume_role_duration_seconds(3600).is_ok());
        assert!(crate::domain::validate_assume_role_duration_seconds(3601).is_err());
        assert_eq!(crate::domain::DEFAULT_IP_ROTATION_COOLDOWN_SECONDS, 600);
    }
}
