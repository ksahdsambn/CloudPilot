//! Task D22: AWS Cost Explorer, Billing GetCredits (`aws-sdk-billing`), Budgets,
//! exact fixed-point micro-USD math, Lightsail bundle attribution, and threshold evaluation (`COST-01`, `COST-02`).

use crate::aws::credentials::{
    build_sdk_config_from_credentials, build_workload_sdk_config, read_only_retry_config,
    read_only_timeout_config,
};
use async_trait::async_trait;
use aws_sdk_billing::error::ProvideErrorMetadata as BillingProvideErrorMetadata;
use aws_sdk_billing::operation::RequestId as _;
use aws_sdk_billing::Client as BillingSdkClient;
use aws_sdk_budgets::error::ProvideErrorMetadata as BudgetsProvideErrorMetadata;
use aws_sdk_budgets::Client as BudgetsSdkClient;
use aws_sdk_costexplorer::error::ProvideErrorMetadata as CeProvideErrorMetadata;
use aws_sdk_costexplorer::types::{
    DateInterval, Granularity, GroupDefinition, GroupDefinitionType, Metric,
};
use aws_sdk_costexplorer::Client as CostExplorerSdkClient;
use chrono::{DateTime, Datelike, Duration as ChronoDuration, NaiveDate, TimeZone, Utc};
use cp_core::{
    AccountId, AssumedRoleSession, AwsAccountId, AwsBudgetItem, BillingClient, BillingCreditItem,
    BudgetsClient, CloudCallContext, CoreError, CoreResult, CostDataStatus, CostExplorerClient,
    CostQueryRow, CostSnapshotEntity, CreditBalanceEntity, Currency, ErrorCode, InstanceId, Money,
    NotificationSeverity, UserId,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

/// Global AWS region for Cost Explorer, Billing, and Budgets APIs.
pub const AWS_BILLING_GLOBAL_REGION: &str = "us-east-1";

/// Maximum Cost Explorer pagination pages per query to bound paid API calls ($0.01/request).
pub const MAX_COST_EXPLORER_PAGES: usize = 50;

/// Maximum Budgets pagination pages per query.
pub const MAX_BUDGETS_PAGES: usize = 25;

/// Default estimated Cost Explorer API query cost notice (`COST-01`).
pub const DEFAULT_QUERY_COST_NOTICE: &str =
    "Manual refresh invokes ce:GetCostAndUsage / ce:GetCostForecast ($0.01 per paginated request). billing:GetCredits and budgets:DescribeBudgets are free.";

/// Bundle of live AWS SDK clients for Cost Explorer, Billing, and Budgets.
#[derive(Clone, Debug)]
pub struct AwsCostClients {
    pub cost_explorer: CostExplorerSdkClient,
    pub billing: BillingSdkClient,
    pub budgets: BudgetsSdkClient,
}

impl AwsCostClients {
    /// Construct all three global billing clients from an existing [`aws_config::SdkConfig`].
    #[must_use]
    pub fn from_sdk_config(cfg: &aws_config::SdkConfig) -> Self {
        Self {
            cost_explorer: CostExplorerSdkClient::new(cfg),
            billing: BillingSdkClient::new(cfg),
            budgets: BudgetsSdkClient::new(cfg),
        }
    }

    /// Construct from Mode 1 static Access Key credentials (targeting `us-east-1` global billing APIs).
    pub async fn from_access_key(access_key_id: &str, secret_access_key: &str) -> Self {
        let cfg = build_sdk_config_from_credentials(
            AWS_BILLING_GLOBAL_REGION,
            access_key_id,
            secret_access_key,
            None,
            None,
            read_only_retry_config(),
            read_only_timeout_config(),
        )
        .await;
        Self::from_sdk_config(&cfg)
    }

    /// Construct from Mode 2 temporary STS [`AssumedRoleSession`].
    pub async fn from_assumed_session(session: &AssumedRoleSession) -> Self {
        let cfg = build_sdk_config_from_credentials(
            AWS_BILLING_GLOBAL_REGION,
            &session.access_key_id,
            &session.secret_access_key,
            Some(&session.session_token),
            Some(session.expiration),
            read_only_retry_config(),
            read_only_timeout_config(),
        )
        .await;
        Self::from_sdk_config(&cfg)
    }

    /// Construct using ambient runtime workload IAM credentials.
    pub async fn from_workload_env() -> Self {
        let cfg = build_workload_sdk_config(
            AWS_BILLING_GLOBAL_REGION,
            read_only_retry_config(),
            read_only_timeout_config(),
        )
        .await;
        Self::from_sdk_config(&cfg)
    }

    #[must_use]
    pub fn cost_explorer_client(&self) -> Arc<dyn CostExplorerClient> {
        Arc::new(AwsSdkCostExplorerClient::from_raw_client(
            self.cost_explorer.clone(),
        ))
    }

    #[must_use]
    pub fn billing_client(&self) -> Arc<dyn BillingClient> {
        Arc::new(AwsSdkBillingClient::from_raw_client(self.billing.clone()))
    }

    #[must_use]
    pub fn budgets_client(&self) -> Arc<dyn BudgetsClient> {
        Arc::new(AwsSdkBudgetsClient::from_raw_client(self.budgets.clone()))
    }

    #[must_use]
    pub fn into_bundle(self) -> CostClientBundle {
        CostClientBundle {
            cost_explorer: self.cost_explorer_client(),
            billing: self.billing_client(),
            budgets: self.budgets_client(),
        }
    }
}

/// Trait-object client bundle supporting both [`AwsCostClients`] and `SimAwsSuite`.
#[derive(Clone)]
pub struct CostClientBundle {
    pub cost_explorer: Arc<dyn CostExplorerClient>,
    pub billing: Arc<dyn BillingClient>,
    pub budgets: Arc<dyn BudgetsClient>,
}

impl std::fmt::Debug for CostClientBundle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CostClientBundle").finish()
    }
}

impl CostClientBundle {
    /// Build a [`CostClientBundle`] from a single shared provider implementing all 3 traits (e.g. `SimAwsSuite`).
    #[must_use]
    pub fn from_shared<T>(provider: Arc<T>) -> Self
    where
        T: CostExplorerClient + BillingClient + BudgetsClient + 'static,
    {
        Self {
            cost_explorer: provider.clone(),
            billing: provider.clone(),
            budgets: provider,
        }
    }
}

// =============================================================================
// Exact Integer Micro-USD / Fixed-Point Math (`COST-01`, no floating point)
// =============================================================================

const fn pow10_i128(exp: u8) -> Option<i128> {
    let mut acc: i128 = 1;
    let mut i = 0;
    while i < exp {
        match acc.checked_mul(10) {
            Some(v) => acc = v,
            None => return None,
        }
        i += 1;
    }
    Some(acc)
}

/// Parse an exact decimal string (e.g. `"5.00"`, `"-12.345678"`) into micro-units (`scale = 6`).
/// Rounds half-up beyond the 6th fractional digit using pure integer arithmetic.
pub fn money_from_decimal_str(raw: &str, currency: Currency) -> CoreResult<Money> {
    let s = raw.trim();
    if s.is_empty() {
        return Err(CoreError::new(
            ErrorCode::ValidationError,
            "monetary amount string must not be empty",
        ));
    }

    let (negative, unsigned) = if let Some(rest) = s.strip_prefix('-') {
        (true, rest)
    } else if let Some(rest) = s.strip_prefix('+') {
        (false, rest)
    } else {
        (false, s)
    };

    if unsigned.is_empty() {
        return Err(CoreError::new(
            ErrorCode::ValidationError,
            "invalid monetary amount string",
        ));
    }

    let (int_str, frac_str) = match unsigned.split_once('.') {
        Some((i, f)) => {
            if f.contains('.') {
                return Err(CoreError::new(
                    ErrorCode::ValidationError,
                    "monetary amount contains multiple decimal points",
                ));
            }
            (i, f)
        }
        None => (unsigned, ""),
    };

    if int_str.is_empty() && frac_str.is_empty() {
        return Err(CoreError::new(
            ErrorCode::ValidationError,
            "monetary amount has no digits",
        ));
    }

    if !int_str.bytes().all(|b| b.is_ascii_digit()) || !frac_str.bytes().all(|b| b.is_ascii_digit())
    {
        return Err(CoreError::new(
            ErrorCode::ValidationError,
            format!("invalid numeric characters in monetary amount '{raw}'"),
        ));
    }

    let int_val: i128 = if int_str.is_empty() {
        0
    } else {
        int_str.parse::<i128>().map_err(|_| {
            CoreError::new(ErrorCode::ValidationError, "monetary integer part overflow")
        })?
    };

    let scale_factor = 1_000_000_i128; // 10^6
    let mut frac_micros: i128 = 0;
    let frac_bytes = frac_str.as_bytes();
    for idx in 0..6 {
        let digit = if idx < frac_bytes.len() {
            i128::from(frac_bytes[idx] - b'0')
        } else {
            0
        };
        frac_micros = frac_micros * 10 + digit;
    }

    let round_up = frac_bytes.len() > 6 && frac_bytes[6] >= b'5';
    let mut abs_micros = int_val
        .checked_mul(scale_factor)
        .and_then(|v| v.checked_add(frac_micros))
        .ok_or_else(|| {
            CoreError::new(ErrorCode::ValidationError, "monetary value overflows i128")
        })?;
    if round_up {
        abs_micros = abs_micros.checked_add(1).ok_or_else(|| {
            CoreError::new(ErrorCode::ValidationError, "monetary rounding overflow")
        })?;
    }

    let signed_micros = if negative && abs_micros != 0 {
        -abs_micros
    } else {
        abs_micros
    };

    let amount_minor = i64::try_from(signed_micros).map_err(|_| {
        CoreError::new(
            ErrorCode::ValidationError,
            "monetary value overflows i64 micro-units",
        )
    })?;

    Money::new(amount_minor, Money::DEFAULT_SCALE, currency)
}

/// Format a [`Money`] value as an exact fixed-point decimal string (e.g. `"5.000000"`).
#[must_use]
pub fn money_to_decimal_string(money: &Money) -> String {
    if money.scale == 0 {
        return money.amount_minor.to_string();
    }
    let scale = money.scale;
    let factor = pow10_i128(scale).unwrap_or(1_000_000);
    let abs = i128::from(money.amount_minor).abs();
    let whole = abs / factor;
    let frac = abs % factor;
    let sign = if money.amount_minor < 0 { "-" } else { "" };
    format!("{sign}{whole}.{frac:0width$}", width = usize::from(scale))
}

/// Rescale [`Money`] to `target_scale` (`0..=9`) using exact integer arithmetic.
pub fn rescale_money(money: &Money, target_scale: u8) -> CoreResult<Money> {
    if target_scale > 9 {
        return Err(CoreError::new(
            ErrorCode::ValidationError,
            "target money scale must be <= 9",
        ));
    }
    if money.scale == target_scale {
        return Ok(*money);
    }
    let minor = i128::from(money.amount_minor);
    let rescaled = if target_scale > money.scale {
        let diff = target_scale - money.scale;
        let factor = pow10_i128(diff)
            .ok_or_else(|| CoreError::new(ErrorCode::ValidationError, "scale factor overflow"))?;
        minor
            .checked_mul(factor)
            .ok_or_else(|| CoreError::new(ErrorCode::ValidationError, "money rescale overflow"))?
    } else {
        let diff = money.scale - target_scale;
        let factor = pow10_i128(diff)
            .ok_or_else(|| CoreError::new(ErrorCode::ValidationError, "scale factor overflow"))?;
        let half = factor / 2;
        if minor >= 0 {
            (minor + half) / factor
        } else {
            (minor - half) / factor
        }
    };
    let out = i64::try_from(rescaled).map_err(|_| {
        CoreError::new(
            ErrorCode::ValidationError,
            "rescaled money overflows i64 minor units",
        )
    })?;
    Money::new(out, target_scale, money.currency)
}

fn align_pair_micros(a: &Money, b: &Money) -> CoreResult<(i128, i128, u8)> {
    if a.currency != b.currency {
        return Err(CoreError::new(
            ErrorCode::ValidationError,
            format!("currency mismatch: {} vs {}", a.currency, b.currency),
        ));
    }
    let common_scale = a.scale.max(b.scale).clamp(Money::DEFAULT_SCALE, 9);
    let a_scaled = rescale_money(a, common_scale)?;
    let b_scaled = rescale_money(b, common_scale)?;
    Ok((
        i128::from(a_scaled.amount_minor),
        i128::from(b_scaled.amount_minor),
        common_scale,
    ))
}

/// Exact subtraction `a - b` in matching currency.
pub fn checked_sub_money(a: &Money, b: &Money) -> CoreResult<Money> {
    let (am, bm, scale) = align_pair_micros(a, b)?;
    let diff = am
        .checked_sub(bm)
        .ok_or_else(|| CoreError::new(ErrorCode::ValidationError, "money subtraction overflow"))?;
    let minor = i64::try_from(diff).map_err(|_| {
        CoreError::new(
            ErrorCode::ValidationError,
            "money subtraction overflows i64",
        )
    })?;
    Money::new(minor, scale, a.currency)
}

/// Exact saturating subtraction `max(0, a - b)` in matching currency.
pub fn checked_sub_saturating_zero(a: &Money, b: &Money) -> CoreResult<Money> {
    let diff = checked_sub_money(a, b)?;
    if diff.amount_minor < 0 {
        Money::new(0, diff.scale, diff.currency)
    } else {
        Ok(diff)
    }
}

/// Exact integer multiplication `a * factor`.
pub fn checked_mul_int(a: &Money, factor: i64) -> CoreResult<Money> {
    let prod = i128::from(a.amount_minor)
        .checked_mul(i128::from(factor))
        .ok_or_else(|| {
            CoreError::new(ErrorCode::ValidationError, "money multiplication overflow")
        })?;
    let minor = i64::try_from(prod).map_err(|_| {
        CoreError::new(
            ErrorCode::ValidationError,
            "money multiplication overflows i64",
        )
    })?;
    Money::new(minor, a.scale, a.currency)
}

/// Exact per-currency aggregation of [`Money`] items.
pub fn sum_money_by_currency(items: &[Money]) -> CoreResult<BTreeMap<Currency, Money>> {
    let mut totals: BTreeMap<Currency, Money> = BTreeMap::new();
    for item in items {
        let normalized = rescale_money(item, Money::DEFAULT_SCALE)?;
        if let Some(existing) = totals.get_mut(&normalized.currency) {
            *existing = existing.checked_add(&normalized)?;
        } else {
            totals.insert(normalized.currency, normalized);
        }
    }
    Ok(totals)
}

/// Exact utilization in basis points (`10000 = 100.00%`) using `i128` cross-multiplication.
pub fn utilization_bps(spend: &Money, limit: &Money) -> CoreResult<u32> {
    let (spend_m, limit_m, _) = align_pair_micros(spend, limit)?;
    if limit_m <= 0 {
        return Ok(if spend_m > 0 { u32::MAX } else { 0 });
    }
    if spend_m <= 0 {
        return Ok(0);
    }
    let bps = spend_m
        .checked_mul(10_000)
        .map(|num| num / limit_m)
        .unwrap_or(i128::from(u32::MAX));
    Ok(u32::try_from(bps).unwrap_or(u32::MAX))
}

/// Exact threshold comparison: `spend >= limit * threshold_percent / 100` without floating point.
pub fn threshold_reached(spend: &Money, limit: &Money, threshold_percent: u32) -> CoreResult<bool> {
    let (spend_m, limit_m, _) = align_pair_micros(spend, limit)?;
    if limit_m <= 0 {
        return Ok(spend_m > 0 || threshold_percent == 0);
    }
    if spend_m < 0 {
        return Ok(false);
    }
    let lhs = spend_m
        .checked_mul(100)
        .ok_or_else(|| CoreError::new(ErrorCode::ValidationError, "threshold lhs overflow"))?;
    let rhs = limit_m
        .checked_mul(i128::from(threshold_percent))
        .ok_or_else(|| CoreError::new(ErrorCode::ValidationError, "threshold rhs overflow"))?;
    Ok(lhs >= rhs)
}

// =============================================================================
// Live AWS SDK Adapters (`ce`, `billing`, `budgets`)
// =============================================================================

fn smithy_dt_to_utc(dt: aws_smithy_types::DateTime) -> CoreResult<DateTime<Utc>> {
    let sys = SystemTime::try_from(dt)
        .map_err(|_| CoreError::new(ErrorCode::InternalError, "invalid AWS billing timestamp"))?;
    let dur = sys
        .duration_since(UNIX_EPOCH)
        .map_err(|_| CoreError::new(ErrorCode::InternalError, "AWS timestamp precedes epoch"))?;
    Utc.timestamp_opt(dur.as_secs() as i64, dur.subsec_nanos())
        .single()
        .ok_or_else(|| CoreError::new(ErrorCode::InternalError, "AWS timestamp out of range"))
}

fn parse_currency_or_usd(raw: Option<&str>) -> Currency {
    raw.map(str::trim)
        .filter(|s| s.len() == 3)
        .and_then(|s| Currency::parse(&s.to_ascii_uppercase()).ok())
        .unwrap_or(Currency::USD)
}

fn map_ce_sdk_error<E>(operation: &str, err: aws_sdk_costexplorer::error::SdkError<E>) -> CoreError
where
    E: std::fmt::Debug + CeProvideErrorMetadata,
{
    let aws_code = err.code().unwrap_or("");
    let req_id = err.request_id().map(ToString::to_string);
    let mapped = match aws_code {
        "AccessDenied"
        | "AccessDeniedException"
        | "UnauthorizedOperation"
        | "UnauthenticatedException" => ErrorCode::ProviderAccessDenied,
        "Throttling"
        | "ThrottlingException"
        | "LimitExceededException"
        | "RequestLimitExceeded"
        | "TooManyRequestsException" => ErrorCode::ProviderThrottled,
        "BillExpirationException" | "InvalidNextTokenException" | "ValidationException" => {
            ErrorCode::ValidationError
        }
        _ => match &err {
            aws_sdk_costexplorer::error::SdkError::TimeoutError(_)
            | aws_sdk_costexplorer::error::SdkError::DispatchFailure(_) => {
                ErrorCode::ProviderTimeout
            }
            aws_sdk_costexplorer::error::SdkError::ServiceError(svc) => {
                let status = svc.raw().status().as_u16();
                if status == 401 || status == 403 {
                    ErrorCode::ProviderAccessDenied
                } else if status == 429 {
                    ErrorCode::ProviderThrottled
                } else {
                    ErrorCode::ProviderTimeout
                }
            }
            _ => ErrorCode::ProviderTimeout,
        },
    };
    let msg = format!(
        "AWS Cost Explorer {operation} failed ({aws_code}): {}",
        err.meta().message().unwrap_or("request error")
    );
    let mut out = CoreError::new(mapped, msg);
    if let Some(id) = req_id {
        out = out.with_aws_request_id(id);
    }
    out
}

fn map_billing_sdk_error<E>(operation: &str, err: aws_sdk_billing::error::SdkError<E>) -> CoreError
where
    E: std::fmt::Debug + BillingProvideErrorMetadata,
{
    let aws_code = err.code().unwrap_or("");
    let req_id = err.request_id().map(ToString::to_string);
    let mapped = match aws_code {
        "AccessDenied"
        | "AccessDeniedException"
        | "UnauthorizedOperation"
        | "UnauthenticatedException" => ErrorCode::ProviderAccessDenied,
        "Throttling"
        | "ThrottlingException"
        | "TooManyRequestsException"
        | "RequestLimitExceeded" => ErrorCode::ProviderThrottled,
        "ValidationException" => ErrorCode::ValidationError,
        _ => match &err {
            aws_sdk_billing::error::SdkError::TimeoutError(_)
            | aws_sdk_billing::error::SdkError::DispatchFailure(_) => ErrorCode::ProviderTimeout,
            aws_sdk_billing::error::SdkError::ServiceError(svc) => {
                let status = svc.raw().status().as_u16();
                if status == 401 || status == 403 {
                    ErrorCode::ProviderAccessDenied
                } else if status == 429 {
                    ErrorCode::ProviderThrottled
                } else {
                    ErrorCode::ProviderTimeout
                }
            }
            _ => ErrorCode::ProviderTimeout,
        },
    };
    let msg = format!(
        "AWS Billing {operation} failed ({aws_code}): {}",
        err.meta().message().unwrap_or("request error")
    );
    let mut out = CoreError::new(mapped, msg);
    if let Some(id) = req_id {
        out = out.with_aws_request_id(id);
    }
    out
}

fn map_budgets_sdk_error<E>(operation: &str, err: aws_sdk_budgets::error::SdkError<E>) -> CoreError
where
    E: std::fmt::Debug + BudgetsProvideErrorMetadata,
{
    let aws_code = err.code().unwrap_or("");
    let req_id = err.request_id().map(ToString::to_string);
    let mapped = match aws_code {
        "AccessDenied"
        | "AccessDeniedException"
        | "UnauthorizedOperation"
        | "UnauthenticatedException" => ErrorCode::ProviderAccessDenied,
        "Throttling"
        | "ThrottlingException"
        | "TooManyRequestsException"
        | "RequestLimitExceeded" => ErrorCode::ProviderThrottled,
        "InvalidParameterException" | "InvalidNextTokenException" => ErrorCode::ValidationError,
        _ => match &err {
            aws_sdk_budgets::error::SdkError::TimeoutError(_)
            | aws_sdk_budgets::error::SdkError::DispatchFailure(_) => ErrorCode::ProviderTimeout,
            aws_sdk_budgets::error::SdkError::ServiceError(svc) => {
                let status = svc.raw().status().as_u16();
                if status == 401 || status == 403 {
                    ErrorCode::ProviderAccessDenied
                } else if status == 429 {
                    ErrorCode::ProviderThrottled
                } else {
                    ErrorCode::ProviderTimeout
                }
            }
            _ => ErrorCode::ProviderTimeout,
        },
    };
    let msg = format!(
        "AWS Budgets {operation} failed ({aws_code}): {}",
        err.meta().message().unwrap_or("request error")
    );
    let mut out = CoreError::new(mapped, msg);
    if let Some(id) = req_id {
        out = out.with_aws_request_id(id);
    }
    out
}

/// Live AWS SDK implementation of [`CostExplorerClient`].
#[derive(Clone, Debug)]
pub struct AwsSdkCostExplorerClient {
    client: CostExplorerSdkClient,
}

impl AwsSdkCostExplorerClient {
    #[must_use]
    pub fn from_sdk_config(cfg: &aws_config::SdkConfig) -> Self {
        Self {
            client: CostExplorerSdkClient::new(cfg),
        }
    }

    #[must_use]
    pub fn from_raw_client(client: CostExplorerSdkClient) -> Self {
        Self { client }
    }
}

#[async_trait]
impl CostExplorerClient for AwsSdkCostExplorerClient {
    async fn get_cost_and_usage(
        &self,
        _ctx: &CloudCallContext,
        start: NaiveDate,
        end: NaiveDate,
        granularity: &str,
    ) -> CoreResult<Vec<CostQueryRow>> {
        if end <= start {
            return Err(CoreError::new(
                ErrorCode::ValidationError,
                "Cost Explorer end date must be strictly after start date",
            ));
        }

        let sdk_granularity = match granularity.trim().to_ascii_uppercase().as_str() {
            "DAILY" => Granularity::Daily,
            "MONTHLY" => Granularity::Monthly,
            "HOURLY" => Granularity::Hourly,
            other => {
                return Err(CoreError::new(
                    ErrorCode::ValidationError,
                    format!("unsupported Cost Explorer granularity: {other}"),
                ))
            }
        };

        let interval = DateInterval::builder()
            .start(start.format("%Y-%m-%d").to_string())
            .end(end.format("%Y-%m-%d").to_string())
            .build()
            .map_err(|e| {
                CoreError::new(
                    ErrorCode::ValidationError,
                    format!("invalid Cost Explorer date interval: {e}"),
                )
            })?;

        let group_def = GroupDefinition::builder()
            .r#type(GroupDefinitionType::Dimension)
            .key("SERVICE")
            .build();

        let mut rows = Vec::new();
        let mut next_token: Option<String> = None;

        for _ in 0..MAX_COST_EXPLORER_PAGES {
            let mut req = self
                .client
                .get_cost_and_usage()
                .time_period(interval.clone())
                .granularity(sdk_granularity.clone())
                .metrics("UnblendedCost")
                .group_by(group_def.clone());
            if let Some(tok) = next_token.as_deref() {
                req = req.next_page_token(tok);
            }

            let resp = match req.send().await {
                Ok(r) => r,
                Err(err) => {
                    if err.code() == Some("DataUnavailableException") {
                        return Ok(Vec::new());
                    }
                    return Err(map_ce_sdk_error("GetCostAndUsage", err));
                }
            };

            for rbt in resp.results_by_time() {
                let p_start = rbt
                    .time_period()
                    .and_then(|tp| NaiveDate::parse_from_str(tp.start(), "%Y-%m-%d").ok())
                    .unwrap_or(start);
                let p_end = rbt
                    .time_period()
                    .and_then(|tp| NaiveDate::parse_from_str(tp.end(), "%Y-%m-%d").ok())
                    .unwrap_or(end);

                if !rbt.groups().is_empty() {
                    for grp in rbt.groups() {
                        let service_name = grp
                            .keys()
                            .first()
                            .cloned()
                            .unwrap_or_else(|| "Unknown".to_string());
                        let metric = grp.metrics().and_then(|m| m.get("UnblendedCost"));
                        let (amount, status) = match metric.and_then(|m| m.amount()) {
                            Some(amt_str) => {
                                let cur = parse_currency_or_usd(metric.and_then(|m| m.unit()));
                                (
                                    Some(money_from_decimal_str(amt_str, cur)?),
                                    CostDataStatus::Available,
                                )
                            }
                            None => (None, CostDataStatus::Empty),
                        };
                        rows.push(CostQueryRow {
                            period_start: p_start,
                            period_end: p_end,
                            service_name,
                            amount,
                            status,
                        });
                    }
                } else if let Some(total_map) = rbt.total() {
                    if let Some(metric) = total_map.get("UnblendedCost") {
                        let (amount, status) = match metric.amount() {
                            Some(amt_str) => {
                                let cur = parse_currency_or_usd(metric.unit());
                                (
                                    Some(money_from_decimal_str(amt_str, cur)?),
                                    CostDataStatus::Available,
                                )
                            }
                            None => (None, CostDataStatus::Empty),
                        };
                        rows.push(CostQueryRow {
                            period_start: p_start,
                            period_end: p_end,
                            service_name: "Total".to_string(),
                            amount,
                            status,
                        });
                    }
                }
            }

            match resp.next_page_token() {
                Some(tok) if !tok.is_empty() => next_token = Some(tok.to_string()),
                _ => break,
            }
        }

        Ok(rows)
    }

    async fn get_cost_forecast(
        &self,
        _ctx: &CloudCallContext,
        start: NaiveDate,
        end: NaiveDate,
    ) -> CoreResult<(Option<Money>, CostDataStatus)> {
        if end <= start {
            return Ok((None, CostDataStatus::Empty));
        }

        let interval = DateInterval::builder()
            .start(start.format("%Y-%m-%d").to_string())
            .end(end.format("%Y-%m-%d").to_string())
            .build()
            .map_err(|e| {
                CoreError::new(
                    ErrorCode::ValidationError,
                    format!("invalid Cost Explorer forecast interval: {e}"),
                )
            })?;

        let resp = match self
            .client
            .get_cost_forecast()
            .time_period(interval)
            .metric(Metric::UnblendedCost)
            .granularity(Granularity::Monthly)
            .send()
            .await
        {
            Ok(r) => r,
            Err(err) => {
                if err.code() == Some("DataUnavailableException") {
                    return Ok((None, CostDataStatus::Unavailable));
                }
                return Err(map_ce_sdk_error("GetCostForecast", err));
            }
        };

        if let Some(total) = resp.total() {
            if let Some(amt_str) = total.amount() {
                let cur = parse_currency_or_usd(total.unit());
                let money = money_from_decimal_str(amt_str, cur)?;
                return Ok((Some(money), CostDataStatus::Available));
            }
        }
        Ok((None, CostDataStatus::Empty))
    }
}

/// Live AWS SDK implementation of [`BillingClient`] (`billing:GetCredits`).
#[derive(Clone, Debug)]
pub struct AwsSdkBillingClient {
    client: BillingSdkClient,
}

impl AwsSdkBillingClient {
    #[must_use]
    pub fn from_sdk_config(cfg: &aws_config::SdkConfig) -> Self {
        Self {
            client: BillingSdkClient::new(cfg),
        }
    }

    #[must_use]
    pub fn from_raw_client(client: BillingSdkClient) -> Self {
        Self { client }
    }
}

#[async_trait]
impl BillingClient for AwsSdkBillingClient {
    async fn get_credits(
        &self,
        ctx: &CloudCallContext,
    ) -> CoreResult<(Vec<BillingCreditItem>, CostDataStatus)> {
        let now = Utc::now();
        let start_dt = now - ChronoDuration::days(364);
        let start_smithy = aws_smithy_types::DateTime::from_secs(start_dt.timestamp());
        let end_smithy = aws_smithy_types::DateTime::from_secs(now.timestamp());

        let resp = self
            .client
            .get_credits()
            .account_id(&ctx.aws_account_id.0)
            .payer_account_flag(true)
            .start_date(start_smithy)
            .end_date(end_smithy)
            .send()
            .await
            .map_err(|err| map_billing_sdk_error("GetCredits", err))?;

        let mut items = Vec::with_capacity(resp.credits().len());
        for c in resp.credits() {
            let payer_account_id =
                AwsAccountId::parse(c.account_id()).unwrap_or_else(|_| ctx.aws_account_id.clone());

            let amount_opt = c.remaining_amount().or_else(|| c.estimated_amount());
            let remaining_amount = match amount_opt {
                Some(amt) => {
                    let cur = parse_currency_or_usd(Some(amt.currency_code()));
                    Some(money_from_decimal_str(amt.currency_amount(), cur)?)
                }
                None => None,
            };

            let credit_name = if c.description().trim().is_empty() {
                c.credit_type().to_string()
            } else {
                c.description().to_string()
            };

            let expires_at = c.end_date().copied().map(smithy_dt_to_utc).transpose()?;

            items.push(BillingCreditItem {
                credit_source_id: c.credit_id().to_string(),
                credit_name,
                balance_type: "credit".to_string(),
                remaining_amount,
                payer_account_id,
                expires_at,
            });
        }

        let deduped = deduplicate_credits(&items);
        let status = if deduped.is_empty() {
            CostDataStatus::Empty
        } else {
            CostDataStatus::Available
        };
        Ok((deduped, status))
    }
}

/// Live AWS SDK implementation of [`BudgetsClient`] (`budgets:DescribeBudgets`).
#[derive(Clone, Debug)]
pub struct AwsSdkBudgetsClient {
    client: BudgetsSdkClient,
}

impl AwsSdkBudgetsClient {
    #[must_use]
    pub fn from_sdk_config(cfg: &aws_config::SdkConfig) -> Self {
        Self {
            client: BudgetsSdkClient::new(cfg),
        }
    }

    #[must_use]
    pub fn from_raw_client(client: BudgetsSdkClient) -> Self {
        Self { client }
    }
}

#[async_trait]
impl BudgetsClient for AwsSdkBudgetsClient {
    async fn describe_budgets(
        &self,
        ctx: &CloudCallContext,
    ) -> CoreResult<(Vec<AwsBudgetItem>, CostDataStatus)> {
        let mut items = Vec::new();
        let mut next_token: Option<String> = None;

        for _ in 0..MAX_BUDGETS_PAGES {
            let mut req = self
                .client
                .describe_budgets()
                .account_id(&ctx.aws_account_id.0);
            if let Some(tok) = next_token.as_deref() {
                req = req.next_token(tok);
            }
            let resp = req
                .send()
                .await
                .map_err(|err| map_budgets_sdk_error("DescribeBudgets", err))?;

            for b in resp.budgets() {
                let limit_amount = match b.budget_limit() {
                    Some(spend) => {
                        let cur = Currency::parse(&spend.unit().trim().to_ascii_uppercase())
                            .unwrap_or(Currency::USD);
                        Some(money_from_decimal_str(spend.amount(), cur)?)
                    }
                    None => None,
                };
                let actual_spend = match b.calculated_spend().and_then(|cs| cs.actual_spend()) {
                    Some(spend) => {
                        let cur = Currency::parse(&spend.unit().trim().to_ascii_uppercase())
                            .unwrap_or(Currency::USD);
                        Some(money_from_decimal_str(spend.amount(), cur)?)
                    }
                    None => None,
                };
                let forecasted_spend =
                    match b.calculated_spend().and_then(|cs| cs.forecasted_spend()) {
                        Some(spend) => {
                            let cur = Currency::parse(&spend.unit().trim().to_ascii_uppercase())
                                .unwrap_or(Currency::USD);
                            Some(money_from_decimal_str(spend.amount(), cur)?)
                        }
                        None => None,
                    };

                items.push(AwsBudgetItem {
                    budget_name: b.budget_name().to_string(),
                    limit_amount,
                    actual_spend,
                    forecasted_spend,
                });
            }

            match resp.next_token() {
                Some(tok) if !tok.is_empty() => next_token = Some(tok.to_string()),
                _ => break,
            }
        }

        let status = if items.is_empty() {
            CostDataStatus::Empty
        } else {
            CostDataStatus::Available
        };
        Ok((items, status))
    }
}

// =============================================================================
// Credits Deduplication, FEFO Subtraction & Expiry Alerts (`COST-01`)
// =============================================================================

/// Deduplicate consolidated billing credits per `(payer_account_id, credit_source_id, currency)`.
#[must_use]
pub fn deduplicate_credits(items: &[BillingCreditItem]) -> Vec<BillingCreditItem> {
    let mut seen: BTreeMap<(String, String, Currency), BillingCreditItem> = BTreeMap::new();
    for item in items {
        let cur = item
            .remaining_amount
            .map(|m| m.currency)
            .unwrap_or(Currency::USD);
        let key = (
            item.payer_account_id.0.clone(),
            item.credit_source_id.clone(),
            cur,
        );
        seen.entry(key).or_insert_with(|| item.clone());
    }
    seen.into_values().collect()
}

/// Result of subtracting accrued spend against active non-expired credits.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CreditSubtractionResult {
    pub total_spend: Money,
    pub covered_by_credits: Money,
    pub net_cash_owed: Money,
    pub depleted_credit_ids: Vec<String>,
}

/// Subtract `spend` from eligible non-expired credits in FEFO order (earliest `expires_at` first).
/// Expired credits (`expires_at <= now`) and mismatched currencies are never consumed.
pub fn subtract_spend_from_credits(
    spend: &Money,
    credits: &mut [CreditBalanceEntity],
    now: DateTime<Utc>,
) -> CoreResult<CreditSubtractionResult> {
    let spend_micros = rescale_money(spend, Money::DEFAULT_SCALE)?;
    if spend_micros.amount_minor <= 0 {
        return Ok(CreditSubtractionResult {
            total_spend: spend_micros,
            covered_by_credits: Money::new(0, Money::DEFAULT_SCALE, spend_micros.currency)?,
            net_cash_owed: Money::new(0, Money::DEFAULT_SCALE, spend_micros.currency)?,
            depleted_credit_ids: Vec::new(),
        });
    }

    let mut eligible_indices: Vec<usize> = credits
        .iter()
        .enumerate()
        .filter_map(|(idx, c)| {
            if c.balance_type != "credit" && c.balance_type != "free_tier" {
                return None;
            }
            if let Some(exp) = c.expires_at {
                if exp <= now {
                    return None;
                }
            }
            let rem = c.remaining_amount?;
            if rem.currency != spend_micros.currency || rem.amount_minor <= 0 {
                return None;
            }
            Some(idx)
        })
        .collect();

    eligible_indices.sort_by_key(|&idx| {
        (
            credits[idx].expires_at.is_none(),
            credits[idx].expires_at,
            credits[idx].credit_source_id.clone(),
        )
    });

    let mut remaining_to_cover = spend_micros;
    let mut covered = Money::new(0, Money::DEFAULT_SCALE, spend_micros.currency)?;
    let mut depleted_credit_ids = Vec::new();

    for idx in eligible_indices {
        if remaining_to_cover.amount_minor <= 0 {
            break;
        }
        let Some(avail_raw) = credits[idx].remaining_amount else {
            continue;
        };
        let avail = rescale_money(&avail_raw, Money::DEFAULT_SCALE)?;
        if avail.amount_minor <= 0 {
            continue;
        }
        let consume_minor = remaining_to_cover.amount_minor.min(avail.amount_minor);
        let consume = Money::new(consume_minor, Money::DEFAULT_SCALE, spend_micros.currency)?;
        let new_avail = checked_sub_saturating_zero(&avail, &consume)?;
        credits[idx].remaining_amount = Some(new_avail);
        if new_avail.amount_minor == 0 {
            depleted_credit_ids.push(credits[idx].credit_source_id.clone());
        }
        covered = covered.checked_add(&consume)?;
        remaining_to_cover = checked_sub_saturating_zero(&remaining_to_cover, &consume)?;
    }

    Ok(CreditSubtractionResult {
        total_spend: spend_micros,
        covered_by_credits: covered,
        net_cash_owed: remaining_to_cover,
        depleted_credit_ids,
    })
}

/// Kind of AWS Credit alert.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CreditAlertKind {
    Expired,
    ExpiringSoon,
    LowBalance,
}

impl CreditAlertKind {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Expired => "expired",
            Self::ExpiringSoon => "expiring_soon",
            Self::LowBalance => "low_balance",
        }
    }
}

/// Deduplicated credit alert event produced during evaluation.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CreditAlertEvent {
    pub cloud_account_id: AccountId,
    pub payer_account_id: AwsAccountId,
    pub credit_source_id: String,
    pub credit_name: String,
    pub kind: CreditAlertKind,
    pub remaining_amount: Option<Money>,
    pub expires_at: Option<DateTime<Utc>>,
    pub severity: NotificationSeverity,
    pub dedupe_key: String,
    pub message: String,
}

/// Evaluate credit expiration and low-balance alerts across deduplicated credit entries.
#[must_use]
pub fn evaluate_credit_alerts(
    credits: &[CreditBalanceEntity],
    now: DateTime<Utc>,
    expiry_warn_days: i32,
    low_balance_threshold: Option<&Money>,
) -> Vec<CreditAlertEvent> {
    let mut alerts = Vec::new();
    let warn_window = ChronoDuration::days(i64::from(expiry_warn_days.max(0)));
    let today_str = now.date_naive().format("%Y-%m-%d").to_string();

    for c in credits {
        if c.data_status != CostDataStatus::Available {
            continue;
        }
        let rem_positive = c.remaining_amount.is_some_and(|m| m.amount_minor > 0);
        if let Some(exp) = c.expires_at {
            if exp <= now && rem_positive {
                alerts.push(CreditAlertEvent {
                    cloud_account_id: c.cloud_account_id,
                    payer_account_id: c.payer_account_id.clone(),
                    credit_source_id: c.credit_source_id.clone(),
                    credit_name: c.credit_name.clone(),
                    kind: CreditAlertKind::Expired,
                    remaining_amount: c.remaining_amount,
                    expires_at: Some(exp),
                    severity: NotificationSeverity::High,
                    dedupe_key: format!(
                        "cost_credit:expired:{}:{}:{}",
                        c.payer_account_id.0,
                        c.credit_source_id,
                        exp.date_naive()
                    ),
                    message: format!(
                        "AWS Credit '{}' ({}) expired at {} with unused balance",
                        c.credit_name, c.credit_source_id, exp
                    ),
                });
            } else if exp > now && (exp - now) <= warn_window && rem_positive {
                alerts.push(CreditAlertEvent {
                    cloud_account_id: c.cloud_account_id,
                    payer_account_id: c.payer_account_id.clone(),
                    credit_source_id: c.credit_source_id.clone(),
                    credit_name: c.credit_name.clone(),
                    kind: CreditAlertKind::ExpiringSoon,
                    remaining_amount: c.remaining_amount,
                    expires_at: Some(exp),
                    severity: NotificationSeverity::Warning,
                    dedupe_key: format!(
                        "cost_credit:expiring_soon:{}:{}:{}",
                        c.payer_account_id.0,
                        c.credit_source_id,
                        exp.date_naive()
                    ),
                    message: format!(
                        "AWS Credit '{}' ({}) expires on {} (within {}d window)",
                        c.credit_name,
                        c.credit_source_id,
                        exp.date_naive(),
                        expiry_warn_days
                    ),
                });
            }
        }

        if let (Some(rem), Some(thresh)) = (c.remaining_amount, low_balance_threshold) {
            if rem.currency == thresh.currency {
                let is_expired = c.expires_at.is_some_and(|exp| exp <= now);
                if !is_expired {
                    if let Ok((rm, tm, _)) = align_pair_micros(&rem, thresh) {
                        if rm <= tm {
                            let month_tag = &today_str[..7];
                            alerts.push(CreditAlertEvent {
                                cloud_account_id: c.cloud_account_id,
                                payer_account_id: c.payer_account_id.clone(),
                                credit_source_id: c.credit_source_id.clone(),
                                credit_name: c.credit_name.clone(),
                                kind: CreditAlertKind::LowBalance,
                                remaining_amount: Some(rem),
                                expires_at: c.expires_at,
                                severity: NotificationSeverity::Warning,
                                dedupe_key: format!(
                                    "cost_credit:low_balance:{}:{}:{}",
                                    c.payer_account_id.0, c.credit_source_id, month_tag
                                ),
                                message: format!(
                                    "AWS Credit '{}' ({}) balance {} {} is at or below threshold {} {}",
                                    c.credit_name,
                                    c.credit_source_id,
                                    money_to_decimal_string(&rem),
                                    rem.currency,
                                    money_to_decimal_string(thresh),
                                    thresh.currency
                                ),
                            });
                        }
                    }
                }
            }
        }
    }

    alerts
}

// =============================================================================
// Lightsail Bundle Attribution & Cost Estimation (`COST-01`)
// =============================================================================

/// Input describing an instance's Lightsail bundle pricing for attribution.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LightsailInstanceCostInput {
    pub instance_id: InstanceId,
    pub tenant_user_id: Option<UserId>,
    pub cloud_account_id: AccountId,
    pub resource_generation: i64,
    pub region: String,
    pub bundle_id: String,
    pub catalog_price: Option<Money>,
}

/// Per-user Lightsail attribution output for a billing month.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AttributedUserCost {
    pub tenant_user_id: UserId,
    pub cloud_account_id: AccountId,
    pub instance_id: InstanceId,
    pub resource_generation: i64,
    pub allocated_amount: Option<Money>,
    pub is_estimated: bool,
    pub estimation_basis: String,
    pub unallocated_note: String,
}

/// Aggregate attribution summary comparing attributed spend vs account billed spend.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CostAttributionSummary {
    pub currency: Currency,
    pub allocated_spend: Money,
    pub unallocated_spend: Option<Money>,
    pub scope_note: String,
    pub rows: Vec<AttributedUserCost>,
}

/// Attribute Lightsail bundle costs to instance owners and compute unallocated remainder.
/// Unknown bundle prices are never zero-filled as exact; they are explicitly noted in `estimation_basis`.
pub fn attribute_lightsail_costs(
    currency: Currency,
    instances: &[LightsailInstanceCostInput],
    account_billed_spend: Option<Money>,
) -> CoreResult<CostAttributionSummary> {
    let mut allocated = Money::new(0, Money::DEFAULT_SCALE, currency)?;
    let mut rows = Vec::new();
    let mut missing_price_count = 0usize;
    let mut unassigned_count = 0usize;

    for inst in instances {
        match (inst.tenant_user_id, inst.catalog_price) {
            (Some(uid), Some(price)) if price.currency == currency => {
                let norm = rescale_money(&price, Money::DEFAULT_SCALE)?;
                allocated = allocated.checked_add(&norm)?;
                rows.push(AttributedUserCost {
                    tenant_user_id: uid,
                    cloud_account_id: inst.cloud_account_id,
                    instance_id: inst.instance_id,
                    resource_generation: inst.resource_generation,
                    allocated_amount: Some(norm),
                    is_estimated: true,
                    estimation_basis: format!(
                        "lightsail_catalog_bundle:{}:{}",
                        inst.region, inst.bundle_id
                    ),
                    unallocated_note: String::new(),
                });
            }
            (Some(uid), _) => {
                missing_price_count += 1;
                rows.push(AttributedUserCost {
                    tenant_user_id: uid,
                    cloud_account_id: inst.cloud_account_id,
                    instance_id: inst.instance_id,
                    resource_generation: inst.resource_generation,
                    allocated_amount: None,
                    is_estimated: true,
                    estimation_basis: format!(
                        "catalog_price_unavailable:{}:{}",
                        inst.region, inst.bundle_id
                    ),
                    unallocated_note: "Bundle catalog price unavailable; not coerced to zero"
                        .to_string(),
                });
            }
            (None, _) => {
                unassigned_count += 1;
            }
        }
    }

    let unallocated_spend = match account_billed_spend {
        Some(billed) if billed.currency == currency => {
            Some(checked_sub_saturating_zero(&billed, &allocated)?)
        }
        _ => None,
    };

    let scope_note = format!(
        "Attributed {} Lightsail instance(s) via bundle catalog rates ({} missing catalog price, {} unassigned).",
        rows.len(),
        missing_price_count,
        unassigned_count
    );

    Ok(CostAttributionSummary {
        currency,
        allocated_spend: allocated,
        unallocated_spend,
        scope_note,
        rows,
    })
}

// =============================================================================
// Budget Threshold Evaluation (`COST-01`, `COST-02`)
// =============================================================================

#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BudgetMetricKind {
    Actual,
    Forecast,
}

impl BudgetMetricKind {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Actual => "actual",
            Self::Forecast => "forecast",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BudgetEvaluationInput {
    pub budget_id: String,
    pub budget_name: String,
    pub scope_type: String,
    pub tenant_user_id: Option<UserId>,
    pub cloud_account_id: Option<AccountId>,
    pub billing_period_month: NaiveDate,
    pub currency: Currency,
    pub limit: Money,
    pub mtd_actual_spend: Option<Money>,
    pub committed_estimate_spend: Money,
    pub forecast_spend: Option<Money>,
    pub alert_percentages: Vec<u32>,
    pub pause_create_on_exceed: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BudgetThresholdTrigger {
    pub budget_id: String,
    pub budget_name: String,
    pub scope_type: String,
    pub tenant_user_id: Option<UserId>,
    pub cloud_account_id: Option<AccountId>,
    pub billing_period_month: NaiveDate,
    pub threshold_percent: u32,
    pub metric_kind: BudgetMetricKind,
    pub measured_spend: Money,
    pub limit: Money,
    pub utilization_bps: u32,
    pub severity: NotificationSeverity,
    pub dedupe_key: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BudgetEvaluationResult {
    pub budget_id: String,
    pub effective_actual_spend: Money,
    pub actual_utilization_bps: u32,
    pub forecast_utilization_bps: Option<u32>,
    pub triggers: Vec<BudgetThresholdTrigger>,
    pub should_pause_create: bool,
}

/// Evaluate month-to-date and forecast spend against configured budget thresholds (e.g. `80%`, `100%`, custom).
pub fn evaluate_budget_thresholds(
    input: &BudgetEvaluationInput,
) -> CoreResult<BudgetEvaluationResult> {
    let zero = Money::new(0, Money::DEFAULT_SCALE, input.currency)?;
    let actual_part = match input.mtd_actual_spend {
        Some(m) => rescale_money(&m, Money::DEFAULT_SCALE)?,
        None => zero,
    };
    let committed_part = rescale_money(&input.committed_estimate_spend, Money::DEFAULT_SCALE)?;
    let effective_actual = actual_part.checked_add(&committed_part)?;
    let limit = rescale_money(&input.limit, Money::DEFAULT_SCALE)?;

    let mut pcts: Vec<u32> = if input.alert_percentages.is_empty() {
        vec![80, 100]
    } else {
        input.alert_percentages.clone()
    };
    pcts.sort_unstable();
    pcts.dedup();

    let actual_bps = utilization_bps(&effective_actual, &limit)?;
    let forecast_scaled = input
        .forecast_spend
        .map(|f| rescale_money(&f, Money::DEFAULT_SCALE))
        .transpose()?;
    let forecast_bps = forecast_scaled
        .as_ref()
        .map(|f| utilization_bps(f, &limit))
        .transpose()?;

    let mut triggers = Vec::new();
    for pct in pcts {
        if pct == 0 {
            continue;
        }
        let severity = if pct >= 100 {
            NotificationSeverity::Critical
        } else {
            NotificationSeverity::Warning
        };

        if limit.amount_minor > 0 && threshold_reached(&effective_actual, &limit, pct)? {
            triggers.push(BudgetThresholdTrigger {
                budget_id: input.budget_id.clone(),
                budget_name: input.budget_name.clone(),
                scope_type: input.scope_type.clone(),
                tenant_user_id: input.tenant_user_id,
                cloud_account_id: input.cloud_account_id,
                billing_period_month: input.billing_period_month,
                threshold_percent: pct,
                metric_kind: BudgetMetricKind::Actual,
                measured_spend: effective_actual,
                limit,
                utilization_bps: actual_bps,
                severity,
                dedupe_key: format!(
                    "cost_budget:{}:{}:{}:{}",
                    input.budget_id,
                    input.billing_period_month,
                    BudgetMetricKind::Actual.as_str(),
                    pct
                ),
            });
        }

        if let Some(fc) = forecast_scaled {
            if limit.amount_minor > 0 && threshold_reached(&fc, &limit, pct)? {
                triggers.push(BudgetThresholdTrigger {
                    budget_id: input.budget_id.clone(),
                    budget_name: input.budget_name.clone(),
                    scope_type: input.scope_type.clone(),
                    tenant_user_id: input.tenant_user_id,
                    cloud_account_id: input.cloud_account_id,
                    billing_period_month: input.billing_period_month,
                    threshold_percent: pct,
                    metric_kind: BudgetMetricKind::Forecast,
                    measured_spend: fc,
                    limit,
                    utilization_bps: forecast_bps.unwrap_or(0),
                    severity,
                    dedupe_key: format!(
                        "cost_budget:{}:{}:{}:{}",
                        input.budget_id,
                        input.billing_period_month,
                        BudgetMetricKind::Forecast.as_str(),
                        pct
                    ),
                });
            }
        }
    }

    let should_pause_create =
        input.pause_create_on_exceed && threshold_reached(&effective_actual, &limit, 100)?;

    Ok(BudgetEvaluationResult {
        budget_id: input.budget_id.clone(),
        effective_actual_spend: effective_actual,
        actual_utilization_bps: actual_bps,
        forecast_utilization_bps: forecast_bps,
        triggers,
        should_pause_create,
    })
}

/// `COST-01` safety invariant: delayed, missing, or estimated billing data must NEVER authorize
/// automated resource destruction.
#[must_use]
pub const fn can_execute_cost_based_destruction(_data_status: CostDataStatus) -> bool {
    false
}

// =============================================================================
// Account Sync Orchestrator (works with both SimAwsSuite and live AwsCostClients)
// =============================================================================

/// Output of synchronizing a single cloud account's Cost Explorer, Credits, and AWS Budgets.
#[derive(Clone, Debug)]
pub struct AccountCostSyncOutput {
    pub cloud_account_id: AccountId,
    pub aws_account_id: AwsAccountId,
    pub payer_account_id: AwsAccountId,
    pub snapshots: Vec<CostSnapshotEntity>,
    pub credits: Vec<CreditBalanceEntity>,
    pub aws_budgets: Vec<AwsBudgetItem>,
    pub cost_status: CostDataStatus,
    pub forecast_status: CostDataStatus,
    pub credits_status: CostDataStatus,
    pub budgets_status: CostDataStatus,
    pub notes: Vec<String>,
}

/// UTC start of month for `date`.
#[must_use]
pub fn utc_month_start(date: NaiveDate) -> NaiveDate {
    NaiveDate::from_ymd_opt(date.year(), date.month(), 1).unwrap_or(date)
}

/// First day of the next UTC month.
#[must_use]
pub fn next_utc_month_start(month_start: NaiveDate) -> NaiveDate {
    let (y, m) = if month_start.month() == 12 {
        (month_start.year() + 1, 1)
    } else {
        (month_start.year(), month_start.month() + 1)
    };
    NaiveDate::from_ymd_opt(y, m, 1).unwrap_or(month_start)
}

/// Previous UTC month start.
#[must_use]
pub fn prev_utc_month_start(month_start: NaiveDate) -> NaiveDate {
    let (y, m) = if month_start.month() == 1 {
        (month_start.year() - 1, 12)
    } else {
        (month_start.year(), month_start.month() - 1)
    };
    NaiveDate::from_ymd_opt(y, m, 1).unwrap_or(month_start)
}

/// Sync daily + monthly Cost Explorer spend, forecast, Billing credits, and AWS Budgets for an account.
/// Preserves `PermissionDenied` / `Unavailable` / `Delayed` / `Empty` states without zero-filling.
pub async fn sync_account_cost_and_credits(
    bundle: &CostClientBundle,
    ctx: &CloudCallContext,
    payer_account_id: Option<AwsAccountId>,
    lightsail_fallback_monthly: Option<Money>,
    now: DateTime<Utc>,
) -> AccountCostSyncOutput {
    let today = now.date_naive();
    let cur_month_start = utc_month_start(today);
    let next_month_start = next_utc_month_start(cur_month_start);
    let prev_month_start = prev_utc_month_start(cur_month_start);
    let effective_payer = payer_account_id.unwrap_or_else(|| ctx.aws_account_id.clone());

    let mut snapshots = Vec::new();
    let mut notes = Vec::new();

    // 1. Daily Cost Explorer query (prev_month_start .. today + 1)
    let daily_end = today + ChronoDuration::days(1);
    let mut cost_status = CostDataStatus::Empty;
    let mut saw_ce_lightsail = false;

    match bundle
        .cost_explorer
        .get_cost_and_usage(ctx, prev_month_start, daily_end, "DAILY")
        .await
    {
        Ok(rows) => {
            if !rows.is_empty() {
                cost_status = if rows.iter().any(|r| r.status == CostDataStatus::Delayed) {
                    CostDataStatus::Delayed
                } else {
                    CostDataStatus::Available
                };
            }
            for row in rows {
                if row.service_name.to_ascii_lowercase().contains("lightsail") {
                    saw_ce_lightsail = true;
                }
                snapshots.push(CostSnapshotEntity {
                    cloud_account_id: ctx.account_id,
                    payer_account_id: Some(effective_payer.clone()),
                    region: "global".to_string(),
                    service_name: row.service_name,
                    period_start: row.period_start,
                    period_end: row.period_end,
                    granularity: "daily".to_string(),
                    amount: row.amount,
                    data_status: row.status,
                    cost_source: "cost_explorer".to_string(),
                    fetched_at: now,
                });
            }
        }
        Err(err) => {
            cost_status = map_core_err_to_cost_status(err.code);
            notes.push(format!("ce:GetCostAndUsage(DAILY): {}", err.message));
            snapshots.push(CostSnapshotEntity {
                cloud_account_id: ctx.account_id,
                payer_account_id: Some(effective_payer.clone()),
                region: "global".to_string(),
                service_name: "CostExplorer".to_string(),
                period_start: cur_month_start,
                period_end: next_month_start,
                granularity: "monthly".to_string(),
                amount: None,
                data_status: cost_status,
                cost_source: "cost_explorer".to_string(),
                fetched_at: now,
            });
        }
    }

    // 2. Monthly Cost Explorer query (prev_month_start .. next_month_start)
    if cost_status != CostDataStatus::PermissionDenied {
        match bundle
            .cost_explorer
            .get_cost_and_usage(ctx, prev_month_start, next_month_start, "MONTHLY")
            .await
        {
            Ok(rows) => {
                if !rows.is_empty() && cost_status == CostDataStatus::Empty {
                    cost_status = if rows.iter().any(|r| r.status == CostDataStatus::Delayed) {
                        CostDataStatus::Delayed
                    } else {
                        CostDataStatus::Available
                    };
                }
                for row in rows {
                    if row.service_name.to_ascii_lowercase().contains("lightsail") {
                        saw_ce_lightsail = true;
                    }
                    snapshots.push(CostSnapshotEntity {
                        cloud_account_id: ctx.account_id,
                        payer_account_id: Some(effective_payer.clone()),
                        region: "global".to_string(),
                        service_name: row.service_name,
                        period_start: row.period_start,
                        period_end: row.period_end,
                        granularity: "monthly".to_string(),
                        amount: row.amount,
                        data_status: row.status,
                        cost_source: "cost_explorer".to_string(),
                        fetched_at: now,
                    });
                }
            }
            Err(err) => {
                let st = map_core_err_to_cost_status(err.code);
                if cost_status == CostDataStatus::Empty {
                    cost_status = st;
                }
                notes.push(format!("ce:GetCostAndUsage(MONTHLY): {}", err.message));
            }
        }
    }

    // Lightsail catalog bundle cost fallback when CE lacks Lightsail rows
    if !saw_ce_lightsail {
        if let Some(est) = lightsail_fallback_monthly {
            if est.amount_minor > 0 {
                snapshots.push(CostSnapshotEntity {
                    cloud_account_id: ctx.account_id,
                    payer_account_id: Some(effective_payer.clone()),
                    region: "global".to_string(),
                    service_name: "Amazon Lightsail".to_string(),
                    period_start: cur_month_start,
                    period_end: next_month_start,
                    granularity: "monthly".to_string(),
                    amount: Some(est),
                    data_status: CostDataStatus::Available,
                    cost_source: "lightsail_estimate".to_string(),
                    fetched_at: now,
                });
            }
        }
    }

    // 3. Cost Forecast query (today .. next_month_start)
    let forecast_status = match bundle
        .cost_explorer
        .get_cost_forecast(ctx, today, next_month_start)
        .await
    {
        Ok((amount_opt, status)) => {
            snapshots.push(CostSnapshotEntity {
                cloud_account_id: ctx.account_id,
                payer_account_id: Some(effective_payer.clone()),
                region: "global".to_string(),
                service_name: "TotalForecast".to_string(),
                period_start: cur_month_start,
                period_end: next_month_start,
                granularity: "forecast".to_string(),
                amount: amount_opt,
                data_status: status,
                cost_source: "cost_explorer".to_string(),
                fetched_at: now,
            });
            status
        }
        Err(err) => {
            let st = map_core_err_to_cost_status(err.code);
            notes.push(format!("ce:GetCostForecast: {}", err.message));
            snapshots.push(CostSnapshotEntity {
                cloud_account_id: ctx.account_id,
                payer_account_id: Some(effective_payer.clone()),
                region: "global".to_string(),
                service_name: "TotalForecast".to_string(),
                period_start: cur_month_start,
                period_end: next_month_start,
                granularity: "forecast".to_string(),
                amount: None,
                data_status: st,
                cost_source: "cost_explorer".to_string(),
                fetched_at: now,
            });
            st
        }
    };

    // 4. Billing GetCredits
    let mut credits = Vec::new();
    let credits_status = match bundle.billing.get_credits(ctx).await {
        Ok((raw_items, status)) => {
            let deduped = deduplicate_credits(&raw_items);
            for item in deduped {
                credits.push(CreditBalanceEntity {
                    cloud_account_id: ctx.account_id,
                    payer_account_id: item.payer_account_id,
                    credit_source_id: item.credit_source_id,
                    credit_name: item.credit_name,
                    balance_type: item.balance_type,
                    remaining_amount: item.remaining_amount,
                    is_shared: true,
                    expires_at: item.expires_at,
                    data_status: status,
                    fetched_at: now,
                });
            }
            status
        }
        Err(err) => {
            let st = map_core_err_to_cost_status(err.code);
            notes.push(format!("billing:GetCredits: {}", err.message));
            credits.push(CreditBalanceEntity {
                cloud_account_id: ctx.account_id,
                payer_account_id: effective_payer.clone(),
                credit_source_id: format!("__status_{}", st_str(st)),
                credit_name: "AWS Credits status sentinel".to_string(),
                balance_type: "credit".to_string(),
                remaining_amount: None,
                is_shared: false,
                expires_at: None,
                data_status: st,
                fetched_at: now,
            });
            st
        }
    };

    // 5. AWS Budgets DescribeBudgets
    let mut aws_budgets = Vec::new();
    let budgets_status = match bundle.budgets.describe_budgets(ctx).await {
        Ok((items, status)) => {
            for b in &items {
                if let Some(actual) = b.actual_spend {
                    snapshots.push(CostSnapshotEntity {
                        cloud_account_id: ctx.account_id,
                        payer_account_id: Some(effective_payer.clone()),
                        region: "global".to_string(),
                        service_name: format!("budget:{}", b.budget_name),
                        period_start: cur_month_start,
                        period_end: next_month_start,
                        granularity: "monthly".to_string(),
                        amount: Some(actual),
                        data_status: status,
                        cost_source: "aws_budgets".to_string(),
                        fetched_at: now,
                    });
                }
                if let Some(fc) = b.forecasted_spend {
                    snapshots.push(CostSnapshotEntity {
                        cloud_account_id: ctx.account_id,
                        payer_account_id: Some(effective_payer.clone()),
                        region: "global".to_string(),
                        service_name: format!("budget:{}", b.budget_name),
                        period_start: cur_month_start,
                        period_end: next_month_start,
                        granularity: "forecast".to_string(),
                        amount: Some(fc),
                        data_status: status,
                        cost_source: "aws_budgets".to_string(),
                        fetched_at: now,
                    });
                }
            }
            aws_budgets = items;
            status
        }
        Err(err) => {
            let st = map_core_err_to_cost_status(err.code);
            notes.push(format!("budgets:DescribeBudgets: {}", err.message));
            st
        }
    };

    AccountCostSyncOutput {
        cloud_account_id: ctx.account_id,
        aws_account_id: ctx.aws_account_id.clone(),
        payer_account_id: effective_payer,
        snapshots,
        credits,
        aws_budgets,
        cost_status,
        forecast_status,
        credits_status,
        budgets_status,
        notes,
    }
}

fn map_core_err_to_cost_status(code: ErrorCode) -> CostDataStatus {
    match code {
        ErrorCode::ProviderAccessDenied | ErrorCode::Forbidden | ErrorCode::Unauthorized => {
            CostDataStatus::PermissionDenied
        }
        _ => CostDataStatus::Unavailable,
    }
}

const fn st_str(s: CostDataStatus) -> &'static str {
    match s {
        CostDataStatus::Available => "available",
        CostDataStatus::Empty => "empty",
        CostDataStatus::PermissionDenied => "permission_denied",
        CostDataStatus::Unavailable => "unavailable",
        CostDataStatus::Delayed => "delayed",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn micro_usd_exact_math_avoids_float_drift() {
        let a = money_from_decimal_str("0.10", Currency::USD).unwrap();
        let b = money_from_decimal_str("0.20", Currency::USD).unwrap();
        let sum = a.checked_add(&b).unwrap();
        assert_eq!(sum.amount_minor, 300_000);
        assert_eq!(sum.scale, 6);
        assert_eq!(money_to_decimal_string(&sum), "0.300000");

        let exact_round = money_from_decimal_str("1.2345675", Currency::USD).unwrap();
        assert_eq!(exact_round.amount_minor, 1_234_568);

        let limit = money_from_decimal_str("10.00", Currency::USD).unwrap();
        let spend_79_99 = money_from_decimal_str("7.999999", Currency::USD).unwrap();
        let spend_80_00 = money_from_decimal_str("8.000000", Currency::USD).unwrap();
        assert!(!threshold_reached(&spend_79_99, &limit, 80).unwrap());
        assert!(threshold_reached(&spend_80_00, &limit, 80).unwrap());
        assert_eq!(utilization_bps(&spend_80_00, &limit).unwrap(), 8000);
    }

    #[test]
    fn credits_dedup_fefo_subtraction_and_expiry_skip() {
        let now = Utc::now();
        let payer = AwsAccountId("111122223333".to_string());
        let acc_a = AccountId::new_v4();

        let raw = vec![
            BillingCreditItem {
                credit_source_id: "cred-1".to_string(),
                credit_name: "Promo A".to_string(),
                balance_type: "credit".to_string(),
                remaining_amount: Some(money_from_decimal_str("5.00", Currency::USD).unwrap()),
                payer_account_id: payer.clone(),
                expires_at: Some(now + ChronoDuration::days(10)),
            },
            BillingCreditItem {
                credit_source_id: "cred-1".to_string(),
                credit_name: "Promo A duplicate".to_string(),
                balance_type: "credit".to_string(),
                remaining_amount: Some(money_from_decimal_str("5.00", Currency::USD).unwrap()),
                payer_account_id: payer.clone(),
                expires_at: Some(now + ChronoDuration::days(10)),
            },
        ];
        let deduped = deduplicate_credits(&raw);
        assert_eq!(deduped.len(), 1);

        let mut balances = vec![
            CreditBalanceEntity {
                cloud_account_id: acc_a,
                payer_account_id: payer.clone(),
                credit_source_id: "cred-expired".to_string(),
                credit_name: "Expired".to_string(),
                balance_type: "credit".to_string(),
                remaining_amount: Some(money_from_decimal_str("100.00", Currency::USD).unwrap()),
                is_shared: true,
                expires_at: Some(now - ChronoDuration::hours(1)),
                data_status: CostDataStatus::Available,
                fetched_at: now,
            },
            CreditBalanceEntity {
                cloud_account_id: acc_a,
                payer_account_id: payer.clone(),
                credit_source_id: "cred-soon".to_string(),
                credit_name: "Soon".to_string(),
                balance_type: "credit".to_string(),
                remaining_amount: Some(money_from_decimal_str("3.50", Currency::USD).unwrap()),
                is_shared: true,
                expires_at: Some(now + ChronoDuration::days(5)),
                data_status: CostDataStatus::Available,
                fetched_at: now,
            },
            CreditBalanceEntity {
                cloud_account_id: acc_a,
                payer_account_id: payer,
                credit_source_id: "cred-later".to_string(),
                credit_name: "Later".to_string(),
                balance_type: "credit".to_string(),
                remaining_amount: Some(money_from_decimal_str("10.00", Currency::USD).unwrap()),
                is_shared: true,
                expires_at: Some(now + ChronoDuration::days(30)),
                data_status: CostDataStatus::Available,
                fetched_at: now,
            },
        ];

        let spend = money_from_decimal_str("5.00", Currency::USD).unwrap();
        let res = subtract_spend_from_credits(&spend, &mut balances, now).unwrap();
        assert_eq!(res.covered_by_credits.amount_minor, 5_000_000);
        assert_eq!(res.net_cash_owed.amount_minor, 0);
        assert_eq!(res.depleted_credit_ids, vec!["cred-soon".to_string()]);
        assert_eq!(
            balances[0].remaining_amount.unwrap().amount_minor,
            100_000_000
        );
        assert_eq!(balances[1].remaining_amount.unwrap().amount_minor, 0);
        assert_eq!(
            balances[2].remaining_amount.unwrap().amount_minor,
            8_500_000
        );
    }

    #[test]
    fn budget_threshold_evaluates_mtd_and_forecast() {
        let input = BudgetEvaluationInput {
            budget_id: "budget-1".to_string(),
            budget_name: "Monthly Global".to_string(),
            scope_type: "global".to_string(),
            tenant_user_id: None,
            cloud_account_id: None,
            billing_period_month: NaiveDate::from_ymd_opt(2026, 12, 1).unwrap(),
            currency: Currency::USD,
            limit: money_from_decimal_str("100.00", Currency::USD).unwrap(),
            mtd_actual_spend: Some(money_from_decimal_str("65.00", Currency::USD).unwrap()),
            committed_estimate_spend: money_from_decimal_str("20.00", Currency::USD).unwrap(),
            forecast_spend: Some(money_from_decimal_str("110.00", Currency::USD).unwrap()),
            alert_percentages: vec![80, 100, 120],
            pause_create_on_exceed: true,
        };
        let eval = evaluate_budget_thresholds(&input).unwrap();
        assert_eq!(eval.effective_actual_spend.amount_minor, 85_000_000);
        assert!(!eval.should_pause_create);
        assert_eq!(eval.triggers.len(), 3);
        assert_eq!(eval.triggers[0].threshold_percent, 80);
        assert_eq!(eval.triggers[0].metric_kind, BudgetMetricKind::Actual);
        assert_eq!(eval.triggers[1].threshold_percent, 80);
        assert_eq!(eval.triggers[1].metric_kind, BudgetMetricKind::Forecast);
        assert_eq!(eval.triggers[2].threshold_percent, 100);
        assert_eq!(eval.triggers[2].metric_kind, BudgetMetricKind::Forecast);
        assert!(!can_execute_cost_based_destruction(CostDataStatus::Delayed));
    }
}
