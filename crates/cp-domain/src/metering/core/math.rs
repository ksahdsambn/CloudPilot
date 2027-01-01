//! Checked integer percentage and basis-points threshold arithmetic (`CF-01`, `NET-01`, `NET-03`).

use cp_core::{CoreError, CoreResult, ErrorCode, TrafficThresholdMode, TrafficThresholdTier};

pub const BASIS_POINTS_DENOMINATOR: u128 = 10_000;

/// Evaluates whether `used_bytes * 10_000 >= (quota_bytes - reserve_bytes) * basis_points`
/// using checked `u128` cross-multiplication (`NET-03`).
///
/// - Returns `Ok(None)` when `quota_bytes` is `None` (unknown quota pauses percentage evaluation).
/// - Rejects `basis_points == 0 || basis_points > 10_000` or `reserve_bytes >= quota_bytes` with `ValidationError`.
pub fn basis_points_threshold_reached(
    used_bytes: u64,
    quota_bytes: Option<u64>,
    reserve_bytes: u64,
    basis_points: u32,
) -> CoreResult<Option<bool>> {
    basis_points_threshold_reached_u128(
        u128::from(used_bytes),
        quota_bytes.map(u128::from),
        u128::from(reserve_bytes),
        basis_points,
    )
}

/// Wide-integer (`u128`) checked cross-multiplication `used * 10_000 >= (quota - reserve) * bps`.
pub fn basis_points_threshold_reached_u128(
    used_bytes: u128,
    quota_bytes: Option<u128>,
    reserve_bytes: u128,
    basis_points: u32,
) -> CoreResult<Option<bool>> {
    if basis_points == 0 || basis_points > 10_000 {
        return Err(CoreError::new(
            ErrorCode::ValidationError,
            format!("basis_points must be in 1..=10000, got {basis_points}"),
        ));
    }
    let Some(quota) = quota_bytes else {
        return Ok(None);
    };
    if quota == 0 || reserve_bytes >= quota {
        return Err(CoreError::new(
            ErrorCode::ValidationError,
            "quota_bytes must be positive and strictly greater than reserve_bytes",
        ));
    }
    let effective_quota = quota - reserve_bytes;
    let lhs = used_bytes
        .checked_mul(BASIS_POINTS_DENOMINATOR)
        .ok_or_else(|| {
            CoreError::new(
                ErrorCode::ValidationError,
                "basis-points lhs multiplication overflow",
            )
        })?;
    let rhs = effective_quota
        .checked_mul(u128::from(basis_points))
        .ok_or_else(|| {
            CoreError::new(
                ErrorCode::ValidationError,
                "basis-points rhs multiplication overflow",
            )
        })?;
    Ok(Some(lhs >= rhs))
}

/// Evaluates a `TrafficThresholdTier` using checked integer arithmetic (`NET-03`).
/// Returns `Ok(None)` when mode is `BasisPoints` and `quota_bytes` is `None`.
pub fn evaluate_threshold_tier(
    used_bytes: u64,
    quota_bytes: Option<u64>,
    tier: &TrafficThresholdTier,
) -> CoreResult<Option<bool>> {
    match tier.mode {
        TrafficThresholdMode::BasisPoints => {
            let bps = tier.basis_points.ok_or_else(|| {
                CoreError::new(
                    ErrorCode::ValidationError,
                    "basis_points tier is missing basis_points",
                )
            })?;
            if tier.reserve_bytes < 0 {
                return Err(CoreError::new(
                    ErrorCode::ValidationError,
                    "reserve_bytes must be non-negative",
                ));
            }
            basis_points_threshold_reached(used_bytes, quota_bytes, tier.reserve_bytes as u64, bps)
        }
        TrafficThresholdMode::AbsoluteBytes => {
            let abs_bytes = tier.absolute_bytes.ok_or_else(|| {
                CoreError::new(
                    ErrorCode::ValidationError,
                    "absolute_bytes tier is missing absolute_bytes",
                )
            })?;
            if abs_bytes <= 0 {
                return Err(CoreError::new(
                    ErrorCode::ValidationError,
                    "absolute_bytes threshold must be positive",
                ));
            }
            Ok(Some(used_bytes >= (abs_bytes as u64)))
        }
    }
}

/// Exact integer floor basis points `(used_bytes * 10_000) / quota_bytes` with overflow check.
/// Returns `Ok(None)` if `quota_bytes` is `None` or `<= 0`.
pub fn checked_usage_basis_points(
    used_bytes: u64,
    quota_bytes: Option<u64>,
) -> CoreResult<Option<u64>> {
    let Some(quota) = quota_bytes.filter(|q| *q > 0) else {
        return Ok(None);
    };
    let scaled = u128::from(used_bytes)
        .checked_mul(BASIS_POINTS_DENOMINATOR)
        .ok_or_else(|| {
            CoreError::new(
                ErrorCode::ValidationError,
                "usage basis points multiplication overflow",
            )
        })?;
    let bps = scaled / u128::from(quota);
    u64::try_from(bps).map(Some).map_err(|_| {
        CoreError::new(
            ErrorCode::ValidationError,
            "usage basis points exceeds u64::MAX",
        )
    })
}

/// Display-only percentage helper ported verbatim from CloudFuse `src/provider/quota.rs`.
/// Returns `None` when `quota_bytes` is `None` or non-positive so callers distinguish unknown vs `0%`.
/// NOTE: Never use floating-point `usage_percent` for threshold triggering — use `basis_points_threshold_reached`.
#[must_use]
pub fn usage_percent(used_bytes: i64, quota_bytes: Option<i64>) -> Option<f64> {
    let quota = quota_bytes.filter(|q| *q > 0)?;
    let pct = (used_bytes.max(0) as f64 / quota as f64) * 100.0;
    Some(((pct * 100.0).round() / 100.0).clamp(0.0, 9999.99))
}
