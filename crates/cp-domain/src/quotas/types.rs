//! Domain DTOs, error/violation codes, and request/outcome contracts for `ID-03` user quotas.

use chrono::{DateTime, NaiveDate, Utc};
use cp_core::{
    AccountId, CoreError, CoreResult, Currency, ErrorCode, ErrorDetail, Money, QuotaReservationId,
    UserId,
};
use cp_db::repos::c03::{QuotaReservationRow, UpdateUserQuotaDbParams};
use rust_decimal::Decimal;
use serde::{Deserialize, Deserializer, Serialize};
use std::fmt;

/// Deserialize a field that distinguishes omitted (`None`) from explicit `null` (`Some(None)`).
fn deserialize_double_option<'de, T, D>(deserializer: D) -> Result<Option<Option<T>>, D::Error>
where
    T: Deserialize<'de>,
    D: Deserializer<'de>,
{
    Option::<T>::deserialize(deserializer).map(Some)
}

#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum QuotaActionType {
    CreateInstance,
    RestoreSnapshot,
    CloneInstance,
    RotateIp,
    BindDdns,
}

impl QuotaActionType {
    #[must_use]
    pub const fn as_db_str(self) -> &'static str {
        match self {
            Self::CreateInstance => "create_instance",
            Self::RestoreSnapshot => "restore_snapshot",
            Self::CloneInstance => "clone_instance",
            Self::RotateIp => "rotate_ip",
            Self::BindDdns => "bind_ddns",
        }
    }

    #[must_use]
    pub const fn is_instance_creation(self) -> bool {
        matches!(
            self,
            Self::CreateInstance | Self::RestoreSnapshot | Self::CloneInstance
        )
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum QuotaReservationStatus {
    Reserved,
    Committed,
    PartiallyReleased,
    Released,
    ReconcilingUnknown,
}

impl QuotaReservationStatus {
    pub fn from_db_str(raw: &str) -> CoreResult<Self> {
        match raw {
            "reserved" => Ok(Self::Reserved),
            "committed" => Ok(Self::Committed),
            "partially_released" => Ok(Self::PartiallyReleased),
            "released" => Ok(Self::Released),
            "reconciling_unknown" => Ok(Self::ReconcilingUnknown),
            other => Err(CoreError::new(
                ErrorCode::DatabaseError,
                format!("unknown quota reservation status: {other}"),
            )),
        }
    }
}

/// Exact quota rejection code (`ID-03`).
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, Serialize, Deserialize)]
pub enum QuotaViolationCode {
    #[serde(rename = "QUOTA_EXCEEDED_INSTANCE_COUNT")]
    QuotaExceededInstanceCount,
    #[serde(rename = "QUOTA_EXCEEDED_DAILY_CREATES")]
    QuotaExceededDailyCreates,
    #[serde(rename = "QUOTA_EXCEEDED_PRICE")]
    QuotaExceededPrice,
    #[serde(rename = "QUOTA_EXCEEDED_BUDGET")]
    QuotaExceededBudget,
    #[serde(rename = "QUOTA_EXCEEDED_TRAFFIC")]
    QuotaExceededTraffic,
    #[serde(rename = "QUOTA_EXCEEDED_REGION")]
    QuotaExceededRegion,
    #[serde(rename = "QUOTA_EXCEEDED_BUNDLE")]
    QuotaExceededBundle,
    #[serde(rename = "QUOTA_EXCEEDED_BLUEPRINT")]
    QuotaExceededBlueprint,
    #[serde(rename = "QUOTA_EXCEEDED_IP_ROTATION")]
    QuotaExceededIpRotation,
    #[serde(rename = "QUOTA_EXCEEDED_DDNS")]
    QuotaExceededDdns,
    #[serde(rename = "QUOTA_EXCEEDED_ACCOUNT")]
    QuotaExceededAccount,
    #[serde(rename = "QUOTA_DESTROY_FORBIDDEN")]
    QuotaDestroyForbidden,
    #[serde(rename = "QUOTA_AUTO_DESTROY_FORBIDDEN")]
    QuotaAutoDestroyForbidden,
    #[serde(rename = "USER_EXPIRED")]
    UserExpired,
    #[serde(rename = "USER_DISABLED")]
    UserDisabled,
}

impl QuotaViolationCode {
    #[must_use]
    pub const fn as_code_str(self) -> &'static str {
        match self {
            Self::QuotaExceededInstanceCount => "QUOTA_EXCEEDED_INSTANCE_COUNT",
            Self::QuotaExceededDailyCreates => "QUOTA_EXCEEDED_DAILY_CREATES",
            Self::QuotaExceededPrice => "QUOTA_EXCEEDED_PRICE",
            Self::QuotaExceededBudget => "QUOTA_EXCEEDED_BUDGET",
            Self::QuotaExceededTraffic => "QUOTA_EXCEEDED_TRAFFIC",
            Self::QuotaExceededRegion => "QUOTA_EXCEEDED_REGION",
            Self::QuotaExceededBundle => "QUOTA_EXCEEDED_BUNDLE",
            Self::QuotaExceededBlueprint => "QUOTA_EXCEEDED_BLUEPRINT",
            Self::QuotaExceededIpRotation => "QUOTA_EXCEEDED_IP_ROTATION",
            Self::QuotaExceededDdns => "QUOTA_EXCEEDED_DDNS",
            Self::QuotaExceededAccount => "QUOTA_EXCEEDED_ACCOUNT",
            Self::QuotaDestroyForbidden => "QUOTA_DESTROY_FORBIDDEN",
            Self::QuotaAutoDestroyForbidden => "QUOTA_AUTO_DESTROY_FORBIDDEN",
            Self::UserExpired => "USER_EXPIRED",
            Self::UserDisabled => "USER_DISABLED",
        }
    }
}

#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct QuotaRejection {
    pub code: QuotaViolationCode,
    pub dimension: String,
    pub limit: Option<String>,
    pub used: Option<String>,
    pub reserved: Option<String>,
    pub requested: Option<String>,
    pub reset_at_utc: Option<DateTime<Utc>>,
    pub message: String,
}

#[derive(Clone, Debug)]
pub enum QuotaError {
    Rejected(Box<QuotaRejection>),
    Core(CoreError),
}

impl fmt::Display for QuotaError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Rejected(rej) => write!(f, "[{}] {}", rej.code.as_code_str(), rej.message),
            Self::Core(err) => err.fmt(f),
        }
    }
}

impl std::error::Error for QuotaError {}

impl From<CoreError> for QuotaError {
    fn from(err: CoreError) -> Self {
        Self::Core(err)
    }
}

impl QuotaError {
    #[must_use]
    pub fn rejected(rej: QuotaRejection) -> Self {
        Self::Rejected(Box::new(rej))
    }

    #[must_use]
    pub fn violation(&self) -> Option<QuotaViolationCode> {
        match self {
            Self::Rejected(r) => Some(r.code),
            Self::Core(_) => None,
        }
    }

    #[must_use]
    pub fn rejection(&self) -> Option<&QuotaRejection> {
        match self {
            Self::Rejected(r) => Some(r.as_ref()),
            Self::Core(_) => None,
        }
    }
}

impl From<QuotaError> for CoreError {
    fn from(err: QuotaError) -> Self {
        match err {
            QuotaError::Core(c) => c,
            QuotaError::Rejected(rej) => {
                let code = match rej.code {
                    QuotaViolationCode::QuotaDestroyForbidden
                    | QuotaViolationCode::QuotaAutoDestroyForbidden
                    | QuotaViolationCode::QuotaExceededAccount
                    | QuotaViolationCode::UserDisabled
                    | QuotaViolationCode::UserExpired => ErrorCode::Forbidden,
                    _ => ErrorCode::QuotaExceeded,
                };
                let mut core = CoreError::new(
                    code,
                    format!("[{}] {}", rej.code.as_code_str(), rej.message),
                );
                core.details.push(ErrorDetail {
                    field: rej.dimension,
                    reason: rej.message,
                    code: Some(rej.code.as_code_str().to_string()),
                });
                core
            }
        }
    }
}

/// OpenAPI `QuotaMetric` DTO.
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct QuotaMetricDto {
    pub limit: Option<i64>,
    pub used: i64,
    pub reserved: i64,
    pub remaining: Option<i64>,
    pub reset_at: Option<DateTime<Utc>>,
}

/// Per-currency monthly cost breakdown separating delayed billed spend from committed estimated spend.
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct CurrencyBudgetSummary {
    pub currency: Currency,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub monthly_limit: Option<Money>,
    pub billed_cost: Money,
    pub committed_estimated_cost: Money,
    pub reserved_cost: Money,
    pub total_used_cost: Money,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub remaining_cost: Option<Money>,
    pub resets_at_utc: DateTime<Utc>,
}

/// OpenAPI `UserQuota` DTO with per-currency billed vs committed-estimated cost breakdown.
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct UserQuotaSummaryDto {
    pub user_id: String,
    pub allowed_account_ids: Vec<String>,
    pub allowed_regions: Vec<String>,
    pub allowed_bundles: Vec<String>,
    pub allowed_blueprints: Vec<String>,
    pub instances: QuotaMetricDto,
    pub daily_creates: QuotaMetricDto,
    pub monthly_traffic_bytes: QuotaMetricDto,
    pub daily_ip_rotations: QuotaMetricDto,
    pub ddns_records: QuotaMetricDto,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub monthly_budget: Option<Money>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub monthly_budget_used: Option<Money>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub monthly_budget_reserved: Option<Money>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_instance_price: Option<Money>,
    pub allow_destroy: bool,
    pub allow_auto_destroy: bool,
    pub valid_until: Option<DateTime<Utc>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub monthly_budget_billed: Option<Money>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub monthly_budget_committed_estimate: Option<Money>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub monthly_budget_remaining: Option<Money>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub monthly_budget_reset_at: Option<DateTime<Utc>>,
    pub currency_budgets: Vec<CurrencyBudgetSummary>,
}

/// OpenAPI `UpdateUserQuotaRequest` payload.
#[derive(Clone, Default, Debug, Serialize, Deserialize)]
pub struct UpdateUserQuotaCommand {
    #[serde(default)]
    pub allowed_account_ids: Option<Vec<String>>,
    #[serde(default)]
    pub allowed_regions: Option<Vec<String>>,
    #[serde(default)]
    pub allowed_bundles: Option<Vec<String>>,
    #[serde(default)]
    pub allowed_blueprints: Option<Vec<String>>,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    pub max_instances: Option<Option<i32>>,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    pub daily_create_limit: Option<Option<i32>>,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    pub monthly_traffic_bytes_limit: Option<Option<i64>>,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    pub monthly_budget: Option<Option<Money>>,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    pub max_instance_price: Option<Option<Money>>,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    pub daily_ip_rotation_limit: Option<Option<i32>>,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    pub max_ddns_records: Option<Option<i32>>,
    #[serde(default)]
    pub allow_destroy: Option<bool>,
    #[serde(default)]
    pub allow_auto_destroy: Option<bool>,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    pub valid_until: Option<Option<DateTime<Utc>>>,
}

impl UpdateUserQuotaCommand {
    pub fn into_db_params(self) -> CoreResult<UpdateUserQuotaDbParams> {
        let allowed_account_ids = self
            .allowed_account_ids
            .map(|ids| {
                ids.into_iter()
                    .map(|raw| {
                        uuid::Uuid::parse_str(raw.trim())
                            .map(AccountId::from)
                            .map_err(|_| {
                                CoreError::new(
                                    ErrorCode::ValidationError,
                                    format!("invalid account UUID in allowed_account_ids: {raw}"),
                                )
                            })
                    })
                    .collect::<CoreResult<Vec<_>>>()
            })
            .transpose()?;

        fn map_allowlist(input: Option<Vec<String>>) -> Option<Option<Vec<String>>> {
            input.map(|items| {
                if items.iter().any(|s| s.trim() == "*") {
                    None
                } else {
                    Some(
                        items
                            .into_iter()
                            .map(|s| s.trim().to_string())
                            .filter(|s| !s.is_empty())
                            .collect(),
                    )
                }
            })
        }

        let validate_non_neg_i32 =
            |field: &str, v: Option<Option<i32>>| -> CoreResult<Option<i32>> {
                match v {
                    None => Ok(None),
                    Some(None) => Ok(Some(0)),
                    Some(Some(val)) if val < 0 => Err(CoreError::new(
                        ErrorCode::ValidationError,
                        format!("{field} must be >= 0"),
                    )),
                    Some(Some(val)) => Ok(Some(val)),
                }
            };

        let max_instances = validate_non_neg_i32("max_instances", self.max_instances)?;
        let max_daily_creates =
            validate_non_neg_i32("daily_create_limit", self.daily_create_limit)?;
        let max_daily_ip_rotations =
            validate_non_neg_i32("daily_ip_rotation_limit", self.daily_ip_rotation_limit)?;
        let max_ddns_bindings = validate_non_neg_i32("max_ddns_records", self.max_ddns_records)?;

        let monthly_traffic_bytes = match self.monthly_traffic_bytes_limit {
            None => None,
            Some(None) => Some(None),
            Some(Some(v)) if v < 0 => {
                return Err(CoreError::new(
                    ErrorCode::ValidationError,
                    "monthly_traffic_bytes_limit must be >= 0",
                ));
            }
            Some(Some(v)) => Some(Some(v)),
        };

        let validate_money_opt =
            |field: &str, m: Option<Option<Money>>| -> CoreResult<Option<Option<Money>>> {
                match m {
                    None => Ok(None),
                    Some(None) => Ok(Some(None)),
                    Some(Some(money)) => {
                        if money.amount_minor < 0 {
                            return Err(CoreError::new(
                                ErrorCode::ValidationError,
                                format!("{field} must be >= 0"),
                            ));
                        }
                        Ok(Some(Some(money)))
                    }
                }
            };

        let monthly_cost_limit = validate_money_opt("monthly_budget", self.monthly_budget)?;
        let max_bundle_price = validate_money_opt("max_instance_price", self.max_instance_price)?;

        Ok(UpdateUserQuotaDbParams {
            allowed_account_ids,
            allowed_regions: map_allowlist(self.allowed_regions),
            allowed_bundles: map_allowlist(self.allowed_bundles),
            allowed_blueprints: map_allowlist(self.allowed_blueprints),
            max_instances,
            max_daily_creates,
            monthly_traffic_bytes,
            monthly_cost_limit,
            max_bundle_price,
            max_daily_ip_rotations,
            max_ddns_bindings,
            can_destroy: self.allow_destroy,
            can_auto_destroy: self.allow_auto_destroy,
            valid_until: self.valid_until,
        })
    }
}

#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct QuotaReservationItem {
    pub region: String,
    pub bundle_id: String,
    pub blueprint_id: String,
    pub unit_monthly_price: Option<Money>,
    pub count: u32,
}

#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct QuotaReservationRequest {
    pub tenant_user_id: UserId,
    pub cloud_account_id: Option<AccountId>,
    pub idempotency_key: String,
    pub action_type: QuotaActionType,
    pub items: Vec<QuotaReservationItem>,
    pub delta_count: u32,
    pub currency_override: Option<Currency>,
}

impl QuotaReservationRequest {
    #[must_use]
    pub fn for_instance_op(
        action_type: QuotaActionType,
        tenant_user_id: UserId,
        cloud_account_id: AccountId,
        idempotency_key: impl Into<String>,
        items: Vec<QuotaReservationItem>,
    ) -> Self {
        let total: u32 = items.iter().map(|i| i.count).sum();
        Self {
            tenant_user_id,
            cloud_account_id: Some(cloud_account_id),
            idempotency_key: idempotency_key.into(),
            action_type,
            items,
            delta_count: total,
            currency_override: None,
        }
    }

    #[must_use]
    pub fn create_instance(
        tenant_user_id: UserId,
        cloud_account_id: AccountId,
        idempotency_key: impl Into<String>,
        region: impl Into<String>,
        bundle_id: impl Into<String>,
        blueprint_id: impl Into<String>,
        unit_monthly_price: Option<Money>,
    ) -> Self {
        Self::for_instance_op(
            QuotaActionType::CreateInstance,
            tenant_user_id,
            cloud_account_id,
            idempotency_key,
            vec![QuotaReservationItem {
                region: region.into(),
                bundle_id: bundle_id.into(),
                blueprint_id: blueprint_id.into(),
                unit_monthly_price,
                count: 1,
            }],
        )
    }

    #[must_use]
    pub fn clone_instance(
        tenant_user_id: UserId,
        cloud_account_id: AccountId,
        idempotency_key: impl Into<String>,
        region: impl Into<String>,
        bundle_id: impl Into<String>,
        blueprint_id: impl Into<String>,
        unit_monthly_price: Option<Money>,
    ) -> Self {
        Self::for_instance_op(
            QuotaActionType::CloneInstance,
            tenant_user_id,
            cloud_account_id,
            idempotency_key,
            vec![QuotaReservationItem {
                region: region.into(),
                bundle_id: bundle_id.into(),
                blueprint_id: blueprint_id.into(),
                unit_monthly_price,
                count: 1,
            }],
        )
    }

    #[must_use]
    pub fn restore_snapshot(
        tenant_user_id: UserId,
        cloud_account_id: AccountId,
        idempotency_key: impl Into<String>,
        region: impl Into<String>,
        bundle_id: impl Into<String>,
        blueprint_id: impl Into<String>,
        unit_monthly_price: Option<Money>,
    ) -> Self {
        Self::for_instance_op(
            QuotaActionType::RestoreSnapshot,
            tenant_user_id,
            cloud_account_id,
            idempotency_key,
            vec![QuotaReservationItem {
                region: region.into(),
                bundle_id: bundle_id.into(),
                blueprint_id: blueprint_id.into(),
                unit_monthly_price,
                count: 1,
            }],
        )
    }

    #[must_use]
    pub fn rotate_ip(
        tenant_user_id: UserId,
        cloud_account_id: Option<AccountId>,
        idempotency_key: impl Into<String>,
        count: u32,
    ) -> Self {
        Self {
            tenant_user_id,
            cloud_account_id,
            idempotency_key: idempotency_key.into(),
            action_type: QuotaActionType::RotateIp,
            items: Vec::new(),
            delta_count: count,
            currency_override: None,
        }
    }

    #[must_use]
    pub fn bind_ddns(
        tenant_user_id: UserId,
        cloud_account_id: Option<AccountId>,
        idempotency_key: impl Into<String>,
        count: u32,
    ) -> Self {
        Self {
            tenant_user_id,
            cloud_account_id,
            idempotency_key: idempotency_key.into(),
            action_type: QuotaActionType::BindDdns,
            items: Vec::new(),
            delta_count: count,
            currency_override: None,
        }
    }
}

#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct QuotaReservationOutcome {
    pub reservation_id: QuotaReservationId,
    pub tenant_user_id: UserId,
    pub cloud_account_id: Option<AccountId>,
    pub action_type: QuotaActionType,
    pub status: QuotaReservationStatus,
    pub instances_delta: i32,
    pub daily_creates_delta: i32,
    pub daily_ip_rotations_delta: i32,
    pub ddns_bindings_delta: i32,
    pub cost_delta: Money,
    pub quota_date_utc: NaiveDate,
    pub quota_month_utc: NaiveDate,
    pub replayed: bool,
    pub created_at: DateTime<Utc>,
    pub resolved_at: Option<DateTime<Utc>>,
}

impl QuotaReservationOutcome {
    pub fn from_row(row: QuotaReservationRow, replayed: bool) -> CoreResult<Self> {
        let action_type = match row.action_type.as_str() {
            "create_instance" => QuotaActionType::CreateInstance,
            "restore_snapshot" => QuotaActionType::RestoreSnapshot,
            "clone_instance" => QuotaActionType::CloneInstance,
            "rotate_ip" => QuotaActionType::RotateIp,
            "bind_ddns" => QuotaActionType::BindDdns,
            other => {
                return Err(CoreError::new(
                    ErrorCode::DatabaseError,
                    format!("unknown reservation action_type: {other}"),
                ));
            }
        };
        let status = QuotaReservationStatus::from_db_str(&row.status)?;
        let cost_delta = Money::from_decimal(row.cost_delta, row.cost_currency)?;
        Ok(Self {
            reservation_id: row.id,
            tenant_user_id: row.tenant_user_id,
            cloud_account_id: row.cloud_account_id,
            action_type,
            status,
            instances_delta: row.instances_delta,
            daily_creates_delta: row.daily_creates_delta,
            daily_ip_rotations_delta: row.daily_ip_rotations_delta,
            ddns_bindings_delta: row.ddns_bindings_delta,
            cost_delta,
            quota_date_utc: row.quota_date_utc,
            quota_month_utc: row.quota_month_utc,
            replayed,
            created_at: row.created_at,
            resolved_at: row.resolved_at,
        })
    }
}

/// Partial resolution breakdown for batch or multi-unit reservations.
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct PartialReservationResolution {
    pub succeeded_instances: i32,
    pub failed_instances: i32,
    pub unknown_instances: i32,
    pub succeeded_daily_creates: i32,
    pub failed_daily_creates: i32,
    pub unknown_daily_creates: i32,
    pub succeeded_daily_ip_rotations: i32,
    pub failed_daily_ip_rotations: i32,
    pub unknown_daily_ip_rotations: i32,
    pub succeeded_ddns_bindings: i32,
    pub failed_ddns_bindings: i32,
    pub unknown_ddns_bindings: i32,
    pub succeeded_cost: Decimal,
    pub failed_cost: Decimal,
    pub unknown_cost: Decimal,
}

impl PartialReservationResolution {
    /// Helper for instance batch outcomes where each unit has identical unit cost.
    #[must_use]
    pub fn for_instance_batch(
        succeeded: i32,
        failed: i32,
        unknown: i32,
        unit_cost: Decimal,
    ) -> Self {
        Self {
            succeeded_instances: succeeded,
            failed_instances: failed,
            unknown_instances: unknown,
            succeeded_daily_creates: succeeded,
            failed_daily_creates: failed,
            unknown_daily_creates: unknown,
            succeeded_daily_ip_rotations: 0,
            failed_daily_ip_rotations: 0,
            unknown_daily_ip_rotations: 0,
            succeeded_ddns_bindings: 0,
            failed_ddns_bindings: 0,
            unknown_ddns_bindings: 0,
            succeeded_cost: unit_cost * Decimal::from(succeeded),
            failed_cost: unit_cost * Decimal::from(failed),
            unknown_cost: unit_cost * Decimal::from(unknown),
        }
    }

    #[must_use]
    pub fn for_instance_batch_money(
        succeeded: i32,
        failed: i32,
        unknown: i32,
        unit_price: Money,
    ) -> Self {
        Self::for_instance_batch(succeeded, failed, unknown, unit_price.to_decimal())
    }
}
