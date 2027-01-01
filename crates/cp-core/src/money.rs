//! Fixed-point currency and money types (`COST-01`, `A04`, `A05`).

use crate::error::{CoreError, ErrorCode};
use rust_decimal::Decimal;
use serde::{Deserialize, Serialize};
use std::fmt;

#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct Currency([u8; 3]);

impl Currency {
    pub const USD: Self = Self(*b"USD");

    pub fn parse(code: &str) -> Result<Self, CoreError> {
        let bytes = code.as_bytes();
        if bytes.len() == 3 && bytes.iter().all(|b| b.is_ascii_uppercase()) {
            Ok(Self([bytes[0], bytes[1], bytes[2]]))
        } else {
            Err(CoreError::new(
                ErrorCode::ValidationError,
                "currency must be a 3-letter uppercase ISO-4217 code",
            ))
        }
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        std::str::from_utf8(&self.0).unwrap_or("USD")
    }
}

impl Default for Currency {
    fn default() -> Self {
        Self::USD
    }
}

impl TryFrom<String> for Currency {
    type Error = CoreError;
    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::parse(&value)
    }
}

impl From<Currency> for String {
    fn from(value: Currency) -> Self {
        value.as_str().to_string()
    }
}

impl fmt::Debug for Currency {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl fmt::Display for Currency {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct Money {
    pub amount_minor: i64,
    pub scale: u8,
    pub currency: Currency,
}

pub type FixedPointMoney = Money;

impl Money {
    pub const DEFAULT_SCALE: u8 = 6;

    pub fn new(amount_minor: i64, scale: u8, currency: Currency) -> Result<Self, CoreError> {
        if scale > 9 {
            return Err(CoreError::new(
                ErrorCode::ValidationError,
                "money scale must be between 0 and 9",
            ));
        }
        Ok(Self {
            amount_minor,
            scale,
            currency,
        })
    }

    pub fn from_decimal(value: Decimal, currency: Currency) -> Result<Self, CoreError> {
        let mut rescaled = value;
        rescaled.rescale(u32::from(Self::DEFAULT_SCALE));
        let mantissa = rescaled.mantissa();
        let amount_minor = i64::try_from(mantissa).map_err(|_| {
            CoreError::new(
                ErrorCode::ValidationError,
                "money value overflows i64 minor units",
            )
        })?;
        Ok(Self {
            amount_minor,
            scale: Self::DEFAULT_SCALE,
            currency,
        })
    }

    #[must_use]
    pub fn to_decimal(&self) -> Decimal {
        Decimal::new(self.amount_minor, u32::from(self.scale))
    }

    pub fn checked_add(&self, other: &Self) -> Result<Self, CoreError> {
        if self.currency != other.currency {
            return Err(CoreError::new(
                ErrorCode::ValidationError,
                "cannot aggregate money across different currencies",
            ));
        }
        if self.scale == other.scale {
            let sum = self
                .amount_minor
                .checked_add(other.amount_minor)
                .ok_or_else(|| {
                    CoreError::new(ErrorCode::ValidationError, "money addition overflow")
                })?;
            return Ok(Self {
                amount_minor: sum,
                scale: self.scale,
                currency: self.currency,
            });
        }
        let sum_dec = self
            .to_decimal()
            .checked_add(other.to_decimal())
            .ok_or_else(|| CoreError::new(ErrorCode::ValidationError, "money addition overflow"))?;
        Self::from_decimal(sum_dec, self.currency)
    }
}

/// Availability state for cloud billing/cost figures (`schema.sql` & OpenAPI `CostDataStatus`).
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CostDataStatus {
    Available,
    Empty,
    PermissionDenied,
    Unavailable,
    Delayed,
}

pub type CostAvailabilityStatus = CostDataStatus;
