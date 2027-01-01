//! Exact integer byte unit conversions (`GB`/`TB` SI decimal vs `GiB`/`TiB` IEC binary)
//! and AWS Lightsail plan `1 TB = 1024 GB` conversion (`CF-01`, `NET-01`, `NET-03`).

use cp_core::{CoreError, CoreResult, ErrorCode, TrafficUnit};

pub const DECIMAL_KB_BYTES: u128 = 1_000;
pub const DECIMAL_MB_BYTES: u128 = 1_000_000;
pub const DECIMAL_GB_BYTES: u128 = 1_000_000_000;
pub const DECIMAL_TB_BYTES: u128 = 1_000_000_000_000;

pub const BINARY_KIB_BYTES: u128 = 1_024;
pub const BINARY_MIB_BYTES: u128 = 1_048_576;
pub const BINARY_GIB_BYTES: u128 = 1_073_741_824;
pub const BINARY_TIB_BYTES: u128 = 1_099_511_627_776;

/// AWS Lightsail API (`gbPerMonthAllocated` / `transferPerMonthInGb`) expresses each plan TB
/// as `1024 GB` where `1 GB = 10^9 bytes` (e.g. 1 TB = 1024 GB = 1_024_000_000_000 B).
pub const AWS_PLAN_GB_PER_TB: u128 = 1_024;

#[must_use]
pub const fn unit_factor_u128(unit: TrafficUnit) -> u128 {
    match unit {
        TrafficUnit::B => 1,
        TrafficUnit::KB => DECIMAL_KB_BYTES,
        TrafficUnit::MB => DECIMAL_MB_BYTES,
        TrafficUnit::GB => DECIMAL_GB_BYTES,
        TrafficUnit::TB => DECIMAL_TB_BYTES,
        TrafficUnit::KiB => BINARY_KIB_BYTES,
        TrafficUnit::MiB => BINARY_MIB_BYTES,
        TrafficUnit::GiB => BINARY_GIB_BYTES,
        TrafficUnit::TiB => BINARY_TIB_BYTES,
    }
}

pub fn unit_to_bytes_u128(value: u128, unit: TrafficUnit) -> CoreResult<u128> {
    value.checked_mul(unit_factor_u128(unit)).ok_or_else(|| {
        CoreError::new(
            ErrorCode::ValidationError,
            format!("traffic byte conversion overflow for unit {unit:?}"),
        )
    })
}

pub fn unit_to_bytes_i64(value: u64, unit: TrafficUnit) -> CoreResult<i64> {
    let bytes = unit_to_bytes_u128(u128::from(value), unit)?;
    i64::try_from(bytes).map_err(|_| {
        CoreError::new(
            ErrorCode::ValidationError,
            format!("traffic byte conversion exceeds i64::MAX for unit {unit:?}"),
        )
    })
}

pub fn gb_to_bytes_u128(gb: u128) -> CoreResult<u128> {
    unit_to_bytes_u128(gb, TrafficUnit::GB)
}

pub fn tb_to_bytes_u128(tb: u128) -> CoreResult<u128> {
    unit_to_bytes_u128(tb, TrafficUnit::TB)
}

pub fn gib_to_bytes_u128(gib: u128) -> CoreResult<u128> {
    unit_to_bytes_u128(gib, TrafficUnit::GiB)
}

pub fn tib_to_bytes_u128(tib: u128) -> CoreResult<u128> {
    unit_to_bytes_u128(tib, TrafficUnit::TiB)
}

pub fn gb_to_bytes(gb: u64) -> CoreResult<i64> {
    unit_to_bytes_i64(gb, TrafficUnit::GB)
}

pub fn tb_to_bytes(tb: u64) -> CoreResult<i64> {
    unit_to_bytes_i64(tb, TrafficUnit::TB)
}

pub fn gib_to_bytes(gib: u64) -> CoreResult<i64> {
    unit_to_bytes_i64(gib, TrafficUnit::GiB)
}

pub fn tib_to_bytes(tib: u64) -> CoreResult<i64> {
    unit_to_bytes_i64(tib, TrafficUnit::TiB)
}

/// Converts AWS Lightsail plan TB (`1 TB = 1024 GB`, `1 GB = 10^9 bytes`) into exact `i64` bytes.
pub fn aws_plan_tb_to_bytes(tb: u64) -> CoreResult<i64> {
    let gb = u128::from(tb)
        .checked_mul(AWS_PLAN_GB_PER_TB)
        .ok_or_else(|| {
            CoreError::new(
                ErrorCode::ValidationError,
                "AWS plan TB to GB conversion overflow",
            )
        })?;
    let bytes = gb.checked_mul(DECIMAL_GB_BYTES).ok_or_else(|| {
        CoreError::new(
            ErrorCode::ValidationError,
            "AWS plan GB to bytes conversion overflow",
        )
    })?;
    i64::try_from(bytes).map_err(|_| {
        CoreError::new(
            ErrorCode::ValidationError,
            "AWS plan bytes conversion exceeds i64::MAX",
        )
    })
}

/// Converts a finite, non-negative `f64` byte sum into exact rounded `i64` bytes with overflow check.
pub fn f64_bytes_to_i64(value: f64) -> CoreResult<i64> {
    if !value.is_finite() || value < 0.0 {
        return Err(CoreError::new(
            ErrorCode::ValidationError,
            "byte sum must be finite and non-negative",
        ));
    }
    let rounded = value.round();
    if rounded >= (i64::MAX as f64) {
        return Err(CoreError::new(
            ErrorCode::ValidationError,
            "byte sum exceeds i64::MAX",
        ));
    }
    Ok(rounded as i64)
}
