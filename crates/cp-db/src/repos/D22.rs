//! Task D22: Cost snapshots, credit balances, budgets, alert deduping, and member-scoped
//! cost attribution repository (`COST-01`, `COST-02`, Forced RLS).

use async_trait::async_trait;
use chrono::{DateTime, Datelike, Duration as ChronoDuration, NaiveDate, Utc};
use cp_core::{
    AccountId, AuthIdentityType, AuthPrincipal, AwsAccountId, AwsBudgetItem, CoreError, CoreResult,
    CostDataStatus, CostRepo, CostSnapshotEntity, CreditBalanceEntity, Currency, ErrorCode,
    InstanceId, JobId, JobState, Money, NotificationSeverity, RequestId, Role, UserId,
};
use cp_db_helper::*;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sqlx::{PgPool, Postgres, Row, Transaction};
use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;
use uuid::Uuid;

use crate::db::{begin_rls_tx, begin_scanner_tx, begin_worker_tx, DbContext};

mod cp_db_helper {
    use super::*;
    use rust_decimal::Decimal;

    pub fn map_sqlx_error(context: &str, err: sqlx::Error) -> CoreError {
        if let sqlx::Error::Database(db_err) = &err {
            if db_err.code().as_deref() == Some("23505") {
                return CoreError::new(
                    ErrorCode::ResourceConflict,
                    format!("{context}: duplicate record ({})", db_err.message()),
                );
            }
            if db_err.code().as_deref() == Some("23503") {
                return CoreError::new(
                    ErrorCode::ValidationError,
                    format!(
                        "{context}: referenced entity not found ({})",
                        db_err.message()
                    ),
                );
            }
            if db_err.code().as_deref() == Some("42501") {
                return CoreError::new(
                    ErrorCode::Forbidden,
                    format!("{context}: permission denied by RLS/privilege"),
                );
            }
        }
        CoreError::new(ErrorCode::DatabaseError, format!("{context}: {err}"))
    }

    pub fn parse_currency(raw: &str) -> CoreResult<Currency> {
        Currency::parse(raw.trim())
    }

    pub fn decode_money_opt(
        amount: Option<Decimal>,
        currency_raw: &str,
    ) -> CoreResult<Option<Money>> {
        match amount {
            Some(dec) => {
                let cur = parse_currency(currency_raw)?;
                Ok(Some(Money::from_decimal(dec, cur)?))
            }
            None => Ok(None),
        }
    }

    pub fn parse_cost_status(raw: &str) -> CoreResult<CostDataStatus> {
        match raw.trim() {
            "available" => Ok(CostDataStatus::Available),
            "empty" => Ok(CostDataStatus::Empty),
            "permission_denied" => Ok(CostDataStatus::PermissionDenied),
            "unavailable" => Ok(CostDataStatus::Unavailable),
            "delayed" => Ok(CostDataStatus::Delayed),
            other => Err(CoreError::new(
                ErrorCode::DatabaseError,
                format!("unknown cost data_status '{other}'"),
            )),
        }
    }

    pub fn cost_status_str(status: CostDataStatus) -> &'static str {
        match status {
            CostDataStatus::Available => "available",
            CostDataStatus::Empty => "empty",
            CostDataStatus::PermissionDenied => "permission_denied",
            CostDataStatus::Unavailable => "unavailable",
            CostDataStatus::Delayed => "delayed",
        }
    }

    pub fn utc_month_start(date: NaiveDate) -> NaiveDate {
        NaiveDate::from_ymd_opt(date.year(), date.month(), 1).unwrap_or(date)
    }

    pub fn prev_utc_month_start(month_start: NaiveDate) -> NaiveDate {
        let (y, m) = if month_start.month() == 1 {
            (month_start.year() - 1, 12)
        } else {
            (month_start.year(), month_start.month() - 1)
        };
        NaiveDate::from_ymd_opt(y, m, 1).unwrap_or(month_start)
    }

    pub fn next_utc_month_start(month_start: NaiveDate) -> NaiveDate {
        let (y, m) = if month_start.month() == 12 {
            (month_start.year() + 1, 1)
        } else {
            (month_start.year(), month_start.month() + 1)
        };
        NaiveDate::from_ymd_opt(y, m, 1).unwrap_or(month_start)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CostAccountSyncTarget {
    pub cloud_account_id: AccountId,
    pub aws_account_id: AwsAccountId,
    pub payer_account_id: Option<AwsAccountId>,
    pub active_credential_id: Option<cp_core::CredentialId>,
    pub lightsail_monthly_estimate: Option<Money>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CurrencySummaryDto {
    pub currency: String,
    pub current_month_spend: Money,
    pub last_month_spend: Money,
    pub lightsail_spend: Money,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub forecast_spend: Option<Money>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub allocated_spend: Option<Money>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub unallocated_spend: Option<Money>,
    pub scope_note: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DailyCostPointDto {
    pub date: NaiveDate,
    pub amount: Money,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServiceCostBreakdownDto {
    pub cloud_account_id: AccountId,
    pub region: String,
    pub service_name: String,
    pub amount: Option<Money>,
    pub data_status: CostDataStatus,
    pub cost_source: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CostSummaryFilter {
    pub account_id: Option<AccountId>,
    pub region: Option<String>,
    pub period_month: NaiveDate,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CostSummaryView {
    pub period: String,
    pub availability: CostDataStatus,
    pub availability_note: Option<String>,
    pub currency_summaries: Vec<CurrencySummaryDto>,
    pub daily_trend: Vec<DailyCostPointDto>,
    pub updated_at: Option<DateTime<Utc>>,
    pub estimated_query_cost_notice: String,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub breakdowns: Vec<ServiceCostBreakdownDto>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CreditItemDto {
    pub id: String,
    pub source_payer_account_id: String,
    pub credit_name: String,
    pub remaining_amount: Money,
    pub applicable_products: Vec<String>,
    pub expires_at: Option<DateTime<Utc>>,
    pub shared_status: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CreditsView {
    pub availability: CostDataStatus,
    pub availability_note: Option<String>,
    pub credits: Vec<CreditItemDto>,
    pub updated_at: Option<DateTime<Utc>>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CostBudgetRecord {
    pub id: String,
    pub name: String,
    pub source: String,
    pub scope_type: String,
    pub scope_id: Option<String>,
    pub billing_period_month: NaiveDate,
    pub limit_amount: Money,
    pub actual_spend: Money,
    pub committed_estimate: Money,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub forecast_spend: Option<Money>,
    pub alert_percentages: Vec<i32>,
    pub pause_create_on_exceeded: bool,
    pub credit_expiry_warn_days: i32,
    pub version: i64,
    pub updated_at: DateTime<Utc>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UpsertPanelBudgetInput {
    pub name: String,
    pub scope_type: String,
    pub scope_id: Option<Uuid>,
    pub billing_period_month: NaiveDate,
    pub limit_amount: Money,
    pub alert_percentages: Vec<i32>,
    pub pause_create_on_exceeded: bool,
    pub credit_expiry_warn_days: i32,
}

#[derive(Clone, Debug)]
pub struct UpsertCreditBalanceInput {
    pub credit: CreditBalanceEntity,
    pub applicable_products: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UserCostAllocationInput {
    pub tenant_user_id: UserId,
    pub cloud_account_id: AccountId,
    pub instance_id: Option<InstanceId>,
    pub resource_generation: Option<i64>,
    pub billing_period_month: NaiveDate,
    pub allocated_amount: Option<Money>,
    pub currency: Currency,
    pub is_estimated: bool,
    pub estimation_basis: String,
    pub unallocated_note: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DispatchedCostAlert {
    pub dedupe_key: String,
    pub event_type: String,
    pub severity: NotificationSeverity,
    pub budget_id: Option<Uuid>,
    pub tenant_user_id: Option<UserId>,
    pub outbox_enqueued_count: usize,
    pub payload: Value,
}

#[derive(Clone, Debug)]
pub enum CostIdempotencyResolution {
    ProceedNew,
    Replay {
        http_status: u16,
        response_body: Value,
    },
    ConflictDigestMismatch,
    ConflictInProgress,
}

#[derive(Clone, Debug)]
pub struct D22Repo {
    pool: PgPool,
    scanner_pool: PgPool,
    system_pool: PgPool,
}

impl D22Repo {
    #[must_use]
    pub fn new(pool: PgPool) -> Self {
        Self {
            scanner_pool: pool.clone(),
            system_pool: pool.clone(),
            pool,
        }
    }

    #[must_use]
    pub fn with_system_pool(app_pool: PgPool, system_pool: PgPool) -> Self {
        Self {
            scanner_pool: system_pool.clone(),
            system_pool,
            pool: app_pool,
        }
    }

    #[must_use]
    pub fn with_pools(app_pool: PgPool, scanner_pool: PgPool, system_pool: PgPool) -> Self {
        Self {
            pool: app_pool,
            scanner_pool,
            system_pool,
        }
    }

    #[must_use]
    pub fn pool(&self) -> &PgPool {
        &self.pool
    }

    #[must_use]
    pub fn scanner_pool(&self) -> &PgPool {
        &self.scanner_pool
    }

    #[must_use]
    pub fn system_pool(&self) -> &PgPool {
        &self.system_pool
    }

    async fn begin_principal_tx(
        &self,
        principal: &AuthPrincipal,
    ) -> CoreResult<Transaction<'_, Postgres>> {
        begin_rls_tx(&self.pool, DbContext::for_principal(principal)).await
    }

    async fn begin_scanner_or_admin_tx(
        &self,
        principal: Option<&AuthPrincipal>,
    ) -> CoreResult<Transaction<'_, Postgres>> {
        match principal {
            Some(p) if p.role == Role::SuperAdmin => self.begin_principal_tx(p).await,
            Some(_) => Err(CoreError::new(
                ErrorCode::Forbidden,
                "cost write operation requires super_admin or scanner role",
            )),
            None => begin_scanner_tx(&self.scanner_pool).await,
        }
    }

    async fn begin_worker_or_admin_tx(
        &self,
        principal: Option<&AuthPrincipal>,
    ) -> CoreResult<Transaction<'_, Postgres>> {
        match principal {
            Some(p) => self.begin_principal_tx(p).await,
            None => begin_worker_tx(&self.system_pool).await,
        }
    }

    // =========================================================================
    // Snapshot, Credits, and Allocation Cache Persistence
    // =========================================================================

    pub async fn list_enabled_accounts_for_sync(
        &self,
        principal: Option<&AuthPrincipal>,
        account_filter: Option<AccountId>,
    ) -> CoreResult<Vec<CostAccountSyncTarget>> {
        let mut tx = self.begin_scanner_or_admin_tx(principal).await?;
        let rows = sqlx::query(
            "SELECT
                ca.id,
                ca.aws_account_id,
                ca.payer_account_id,
                (
                    SELECT cb.id
                    FROM cloud_credential_bindings cb
                    WHERE cb.cloud_account_id = ca.id
                      AND cb.status = 'active'
                      AND cb.deleted_at IS NULL
                    ORDER BY cb.created_at ASC, cb.id ASC
                    LIMIT 1
                ) AS active_cred_id,
                COALESCE(SUM(CASE WHEN i.deleted_at IS NULL AND i.lifecycle_state <> 'deleted' THEN COALESCE(lcb.price_amount, 0) ELSE 0 END), 0) AS lightsail_est_sum,
                MAX(lcb.currency::text) AS est_currency
             FROM cloud_accounts ca
             LEFT JOIN instances i
               ON i.cloud_account_id = ca.id
              AND i.deleted_at IS NULL
              AND i.lifecycle_state <> 'deleted'
             LEFT JOIN lightsail_catalog_bundles lcb
               ON lcb.region = i.region
              AND lcb.bundle_id = i.bundle_id
             WHERE ca.is_enabled = true
               AND ca.deleted_at IS NULL
               AND ($1::uuid IS NULL OR ca.id = $1)
             GROUP BY ca.id, ca.aws_account_id, ca.payer_account_id
             ORDER BY ca.created_at ASC, ca.id ASC",
        )
        .bind(account_filter.map(|a| a.0))
        .fetch_all(&mut *tx)
        .await
        .map_err(|e| map_sqlx_error("list_enabled_accounts_for_sync", e))?;

        let mut out = Vec::with_capacity(rows.len());
        for row in rows {
            let acc_id = AccountId(
                row.try_get("id")
                    .map_err(|e| map_sqlx_error("decode account id", e))?,
            );
            let aws_raw: String = row
                .try_get("aws_account_id")
                .map_err(|e| map_sqlx_error("decode aws_account_id", e))?;
            let payer_raw: Option<String> = row
                .try_get("payer_account_id")
                .map_err(|e| map_sqlx_error("decode payer_account_id", e))?;
            let cred_uuid: Option<Uuid> = row
                .try_get("active_cred_id")
                .map_err(|e| map_sqlx_error("decode active_cred_id", e))?;
            let est_dec: rust_decimal::Decimal = row
                .try_get("lightsail_est_sum")
                .map_err(|e| map_sqlx_error("decode lightsail_est_sum", e))?;
            let est_cur_raw: Option<String> = row
                .try_get("est_currency")
                .map_err(|e| map_sqlx_error("decode est_currency", e))?;
            let est_money = if est_dec > rust_decimal::Decimal::ZERO {
                let cur = est_cur_raw
                    .as_deref()
                    .and_then(|c| parse_currency(c).ok())
                    .unwrap_or(Currency::USD);
                Some(Money::from_decimal(est_dec, cur)?)
            } else {
                None
            };

            out.push(CostAccountSyncTarget {
                cloud_account_id: acc_id,
                aws_account_id: AwsAccountId(aws_raw),
                payer_account_id: payer_raw.map(AwsAccountId),
                active_credential_id: cred_uuid.map(cp_core::CredentialId),
                lightsail_monthly_estimate: est_money,
            });
        }
        tx.commit()
            .await
            .map_err(|e| map_sqlx_error("commit list_enabled_accounts_for_sync", e))?;
        Ok(out)
    }

    pub async fn upsert_cost_snapshots(
        &self,
        principal: Option<&AuthPrincipal>,
        snapshots: &[CostSnapshotEntity],
    ) -> CoreResult<usize> {
        if snapshots.is_empty() {
            return Ok(0);
        }
        let mut tx = self.begin_scanner_or_admin_tx(principal).await?;
        let mut count = 0usize;
        for snap in snapshots {
            let currency = snap.amount.map(|m| m.currency).unwrap_or(Currency::USD);
            let amount_dec = snap.amount.map(|m| m.to_decimal());
            sqlx::query(
                "INSERT INTO cost_snapshots (
                    cloud_account_id, payer_account_id, region, service_name,
                    period_start, period_end, granularity, amount, currency,
                    data_status, cost_source, fetched_at
                 ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)
                 ON CONFLICT (cloud_account_id, region, service_name, period_start, period_end, granularity, currency, cost_source)
                 DO UPDATE SET
                    payer_account_id = EXCLUDED.payer_account_id,
                    amount = EXCLUDED.amount,
                    data_status = EXCLUDED.data_status,
                    fetched_at = EXCLUDED.fetched_at",
            )
            .bind(snap.cloud_account_id.0)
            .bind(snap.payer_account_id.as_ref().map(|p| p.0.as_str()))
            .bind(&snap.region)
            .bind(&snap.service_name)
            .bind(snap.period_start)
            .bind(snap.period_end)
            .bind(&snap.granularity)
            .bind(amount_dec)
            .bind(currency.as_str())
            .bind(cost_status_str(snap.data_status))
            .bind(&snap.cost_source)
            .bind(snap.fetched_at)
            .execute(&mut *tx)
            .await
            .map_err(|e| map_sqlx_error("upsert cost_snapshots", e))?;
            count += 1;
        }
        tx.commit()
            .await
            .map_err(|e| map_sqlx_error("commit upsert cost_snapshots", e))?;
        Ok(count)
    }

    pub async fn upsert_credit_balances(
        &self,
        principal: Option<&AuthPrincipal>,
        items: &[UpsertCreditBalanceInput],
    ) -> CoreResult<usize> {
        if items.is_empty() {
            return Ok(0);
        }
        let mut tx = self.begin_scanner_or_admin_tx(principal).await?;
        let mut count = 0usize;
        for entry in items {
            let c = &entry.credit;
            let currency = c
                .remaining_amount
                .map(|m| m.currency)
                .unwrap_or(Currency::USD);
            let rem_dec = c.remaining_amount.map(|m| m.to_decimal());
            sqlx::query(
                "INSERT INTO credit_balances (
                    cloud_account_id, payer_account_id, credit_source_id, credit_name,
                    balance_type, remaining_amount, currency, applicable_products,
                    is_shared, expires_at, data_status, fetched_at
                 ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)
                 ON CONFLICT (payer_account_id, credit_source_id, currency)
                 DO UPDATE SET
                    cloud_account_id = EXCLUDED.cloud_account_id,
                    credit_name = EXCLUDED.credit_name,
                    balance_type = EXCLUDED.balance_type,
                    remaining_amount = EXCLUDED.remaining_amount,
                    applicable_products = EXCLUDED.applicable_products,
                    is_shared = EXCLUDED.is_shared,
                    expires_at = EXCLUDED.expires_at,
                    data_status = EXCLUDED.data_status,
                    fetched_at = EXCLUDED.fetched_at",
            )
            .bind(c.cloud_account_id.0)
            .bind(&c.payer_account_id.0)
            .bind(&c.credit_source_id)
            .bind(&c.credit_name)
            .bind(&c.balance_type)
            .bind(rem_dec)
            .bind(currency.as_str())
            .bind(&entry.applicable_products)
            .bind(c.is_shared)
            .bind(c.expires_at)
            .bind(cost_status_str(c.data_status))
            .bind(c.fetched_at)
            .execute(&mut *tx)
            .await
            .map_err(|e| map_sqlx_error("upsert credit_balances", e))?;
            count += 1;
        }
        tx.commit()
            .await
            .map_err(|e| map_sqlx_error("commit upsert credit_balances", e))?;
        Ok(count)
    }

    pub async fn upsert_aws_budgets_cache(
        &self,
        principal: Option<&AuthPrincipal>,
        cloud_account_id: AccountId,
        payer_account_id: Option<&AwsAccountId>,
        budgets: &[AwsBudgetItem],
        period_month: NaiveDate,
        now: DateTime<Utc>,
    ) -> CoreResult<()> {
        if budgets.is_empty() {
            return Ok(());
        }
        let mut tx = self.begin_scanner_or_admin_tx(principal).await?;
        let next_month = next_utc_month_start(period_month);
        for b in budgets {
            let cur = b
                .limit_amount
                .or(b.actual_spend)
                .or(b.forecasted_spend)
                .map(|m| m.currency)
                .unwrap_or(Currency::USD);
            if let Some(limit) = b.limit_amount {
                sqlx::query(
                    "INSERT INTO cost_snapshots (
                        cloud_account_id, payer_account_id, region, service_name,
                        period_start, period_end, granularity, amount, currency,
                        data_status, cost_source, fetched_at
                     ) VALUES ($1, $2, 'limit', $3, $4, $5, 'monthly', $6, $7, 'available', 'aws_budgets', $8)
                     ON CONFLICT (cloud_account_id, region, service_name, period_start, period_end, granularity, currency, cost_source)
                     DO UPDATE SET amount = EXCLUDED.amount, fetched_at = EXCLUDED.fetched_at",
                )
                .bind(cloud_account_id.0)
                .bind(payer_account_id.map(|p| p.0.as_str()))
                .bind(format!("budget:{}", b.budget_name))
                .bind(period_month)
                .bind(next_month)
                .bind(limit.to_decimal())
                .bind(cur.as_str())
                .bind(now)
                .execute(&mut *tx)
                .await
                .map_err(|e| map_sqlx_error("upsert aws budget limit", e))?;
            }
        }
        tx.commit()
            .await
            .map_err(|e| map_sqlx_error("commit upsert_aws_budgets_cache", e))?;
        Ok(())
    }

    pub async fn replace_user_cost_allocations(
        &self,
        principal: Option<&AuthPrincipal>,
        allocations: &[UserCostAllocationInput],
    ) -> CoreResult<usize> {
        let mut tx = self.begin_worker_or_admin_tx(principal).await?;
        let mut keys: BTreeSet<(Uuid, Uuid, NaiveDate, String)> = BTreeSet::new();
        for a in allocations {
            keys.insert((
                a.tenant_user_id.0,
                a.cloud_account_id.0,
                utc_month_start(a.billing_period_month),
                a.currency.as_str().to_string(),
            ));
        }
        for (uid, acc_id, month, cur) in &keys {
            sqlx::query(
                "DELETE FROM user_cost_allocations
                 WHERE tenant_user_id = $1
                   AND cloud_account_id = $2
                   AND billing_period_month = $3
                   AND currency = $4",
            )
            .bind(uid)
            .bind(acc_id)
            .bind(month)
            .bind(cur)
            .execute(&mut *tx)
            .await
            .map_err(|e| map_sqlx_error("clear user_cost_allocations", e))?;
        }
        let mut inserted = 0usize;
        for a in allocations {
            sqlx::query(
                "INSERT INTO user_cost_allocations (
                    tenant_user_id, cloud_account_id, instance_id, resource_generation,
                    billing_period_month, currency, allocated_amount, is_estimated,
                    estimation_basis, unallocated_note, updated_at
                 ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, now())",
            )
            .bind(a.tenant_user_id.0)
            .bind(a.cloud_account_id.0)
            .bind(a.instance_id.map(|i| i.0))
            .bind(a.resource_generation)
            .bind(utc_month_start(a.billing_period_month))
            .bind(a.currency.as_str())
            .bind(a.allocated_amount.map(|m| m.to_decimal()))
            .bind(a.is_estimated)
            .bind(&a.estimation_basis)
            .bind(&a.unallocated_note)
            .execute(&mut *tx)
            .await
            .map_err(|e| map_sqlx_error("insert user_cost_allocations", e))?;
            inserted += 1;
        }
        tx.commit()
            .await
            .map_err(|e| map_sqlx_error("commit replace_user_cost_allocations", e))?;
        Ok(inserted)
    }

    pub async fn last_cost_refresh_at(
        &self,
        principal: &AuthPrincipal,
    ) -> CoreResult<Option<DateTime<Utc>>> {
        let mut tx = self.begin_principal_tx(principal).await?;
        let snap_ts: Option<DateTime<Utc>> =
            sqlx::query_scalar("SELECT MAX(fetched_at) FROM cost_snapshots")
                .fetch_one(&mut *tx)
                .await
                .map_err(|e| map_sqlx_error("last_cost_refresh_at snapshots", e))?;
        let job_ts: Option<DateTime<Utc>> = sqlx::query_scalar(
            "SELECT MAX(created_at) FROM jobs WHERE action_type = 'cost_refresh'",
        )
        .fetch_one(&mut *tx)
        .await
        .map_err(|e| map_sqlx_error("last_cost_refresh_at jobs", e))?;
        tx.commit()
            .await
            .map_err(|e| map_sqlx_error("commit last_cost_refresh_at", e))?;
        Ok(match (snap_ts, job_ts) {
            (Some(a), Some(b)) => Some(a.max(b)),
            (Some(a), None) => Some(a),
            (None, Some(b)) => Some(b),
            (None, None) => None,
        })
    }

    // =========================================================================
    // Cost Summary & Credits Queries (Admin full vs Member/Readonly scoped RLS)
    // =========================================================================

    pub async fn query_cost_summary(
        &self,
        principal: &AuthPrincipal,
        filter: &CostSummaryFilter,
    ) -> CoreResult<CostSummaryView> {
        let month_start = utc_month_start(filter.period_month);
        let prev_month = prev_utc_month_start(month_start);
        let next_month = next_utc_month_start(month_start);
        let period_str = month_start.format("%Y-%m").to_string();

        if principal.role == Role::SuperAdmin {
            return self
                .query_cost_summary_admin(
                    principal,
                    filter,
                    month_start,
                    prev_month,
                    next_month,
                    period_str,
                )
                .await;
        }

        self.query_cost_summary_member(principal, filter, month_start, prev_month, period_str)
            .await
    }

    async fn query_cost_summary_admin(
        &self,
        principal: &AuthPrincipal,
        filter: &CostSummaryFilter,
        month_start: NaiveDate,
        prev_month: NaiveDate,
        next_month: NaiveDate,
        period_str: String,
    ) -> CoreResult<CostSummaryView> {
        let mut tx = self.begin_principal_tx(principal).await?;

        let rows = sqlx::query(
            "SELECT
                cloud_account_id, region, service_name, period_start, period_end,
                granularity, amount, currency::text AS currency_text,
                data_status, cost_source, fetched_at
             FROM cost_snapshots
             WHERE ($1::uuid IS NULL OR cloud_account_id = $1)
               AND ($2::text IS NULL OR region = $2)
               AND period_start >= $3
               AND period_start < $4
             ORDER BY period_start ASC, service_name ASC",
        )
        .bind(filter.account_id.map(|a| a.0))
        .bind(filter.region.as_deref())
        .bind(prev_month)
        .bind(next_month)
        .fetch_all(&mut *tx)
        .await
        .map_err(|e| map_sqlx_error("query_cost_summary_admin snapshots", e))?;

        let alloc_rows = sqlx::query(
            "SELECT currency::text AS currency_text, COALESCE(SUM(allocated_amount), 0) AS total_alloc
             FROM user_cost_allocations
             WHERE billing_period_month = $1
               AND ($2::uuid IS NULL OR cloud_account_id = $2)
             GROUP BY currency::text",
        )
        .bind(month_start)
        .bind(filter.account_id.map(|a| a.0))
        .fetch_all(&mut *tx)
        .await
        .map_err(|e| map_sqlx_error("query_cost_summary_admin allocations", e))?;

        tx.commit()
            .await
            .map_err(|e| map_sqlx_error("commit query_cost_summary_admin", e))?;

        let mut allocated_by_cur: BTreeMap<Currency, Money> = BTreeMap::new();
        for r in alloc_rows {
            let cur_raw: String = r
                .try_get("currency_text")
                .map_err(|e| map_sqlx_error("decode alloc cur", e))?;
            let cur = parse_currency(&cur_raw)?;
            let dec: rust_decimal::Decimal = r
                .try_get("total_alloc")
                .map_err(|e| map_sqlx_error("decode total_alloc", e))?;
            allocated_by_cur.insert(cur, Money::from_decimal(dec, cur)?);
        }

        struct CurAccum {
            cur_month_ce: Money,
            cur_month_daily_fallback: Money,
            has_cur_monthly_ce: bool,
            last_month_ce: Money,
            last_month_daily_fallback: Money,
            has_last_monthly_ce: bool,
            lightsail_ce: Money,
            lightsail_est: Money,
            has_lightsail_ce: bool,
            forecast: Option<Money>,
        }

        let mut by_cur: BTreeMap<Currency, CurAccum> = BTreeMap::new();
        let mut daily_map: BTreeMap<(NaiveDate, Currency), Money> = BTreeMap::new();
        let mut breakdowns = Vec::new();
        let mut updated_at: Option<DateTime<Utc>> = None;
        let mut saw_ce_available = false;
        let mut saw_ce_delayed = false;
        let mut saw_ce_denied = false;
        let mut saw_ce_unavailable = false;
        let mut saw_est_available = false;

        for row in rows {
            let acc_id = AccountId(
                row.try_get("cloud_account_id")
                    .map_err(|e| map_sqlx_error("acc", e))?,
            );
            let region: String = row
                .try_get("region")
                .map_err(|e| map_sqlx_error("region", e))?;
            let service: String = row
                .try_get("service_name")
                .map_err(|e| map_sqlx_error("svc", e))?;
            let p_start: NaiveDate = row
                .try_get("period_start")
                .map_err(|e| map_sqlx_error("ps", e))?;
            let gran: String = row
                .try_get("granularity")
                .map_err(|e| map_sqlx_error("gran", e))?;
            let cur_raw: String = row
                .try_get("currency_text")
                .map_err(|e| map_sqlx_error("cur", e))?;
            let amt_dec: Option<rust_decimal::Decimal> = row
                .try_get("amount")
                .map_err(|e| map_sqlx_error("amt", e))?;
            let st_raw: String = row
                .try_get("data_status")
                .map_err(|e| map_sqlx_error("st", e))?;
            let source: String = row
                .try_get("cost_source")
                .map_err(|e| map_sqlx_error("src", e))?;
            let fetched: DateTime<Utc> = row
                .try_get("fetched_at")
                .map_err(|e| map_sqlx_error("fat", e))?;

            updated_at = Some(updated_at.map_or(fetched, |prev| prev.max(fetched)));
            let status = parse_cost_status(&st_raw)?;
            if source == "cost_explorer" {
                match status {
                    CostDataStatus::Available => saw_ce_available = true,
                    CostDataStatus::Delayed => saw_ce_delayed = true,
                    CostDataStatus::PermissionDenied => saw_ce_denied = true,
                    CostDataStatus::Unavailable => saw_ce_unavailable = true,
                    CostDataStatus::Empty => {}
                }
            } else if source == "lightsail_estimate" && status == CostDataStatus::Available {
                saw_est_available = true;
            }

            let cur = parse_currency(&cur_raw)?;
            let money_opt = decode_money_opt(amt_dec, &cur_raw)?;

            if source == "aws_budgets" {
                continue;
            }

            if p_start >= month_start && gran == "monthly" {
                breakdowns.push(ServiceCostBreakdownDto {
                    cloud_account_id: acc_id,
                    region: region.clone(),
                    service_name: service.clone(),
                    amount: money_opt,
                    data_status: status,
                    cost_source: source.clone(),
                });
            }

            let Some(m) = money_opt else {
                continue;
            };

            let acc = by_cur.entry(cur).or_insert_with(|| CurAccum {
                cur_month_ce: Money::new(0, Money::DEFAULT_SCALE, cur).unwrap(),
                cur_month_daily_fallback: Money::new(0, Money::DEFAULT_SCALE, cur).unwrap(),
                has_cur_monthly_ce: false,
                last_month_ce: Money::new(0, Money::DEFAULT_SCALE, cur).unwrap(),
                last_month_daily_fallback: Money::new(0, Money::DEFAULT_SCALE, cur).unwrap(),
                has_last_monthly_ce: false,
                lightsail_ce: Money::new(0, Money::DEFAULT_SCALE, cur).unwrap(),
                lightsail_est: Money::new(0, Money::DEFAULT_SCALE, cur).unwrap(),
                has_lightsail_ce: false,
                forecast: None,
            });

            if source == "lightsail_estimate" && p_start >= month_start {
                acc.lightsail_est = acc.lightsail_est.checked_add(&m)?;
                continue;
            }

            if source == "cost_explorer" {
                let is_lightsail = service.to_ascii_lowercase().contains("lightsail");
                match gran.as_str() {
                    "daily" => {
                        if p_start >= month_start {
                            let entry = daily_map.entry((p_start, cur)).or_insert_with(|| {
                                Money::new(0, Money::DEFAULT_SCALE, cur).unwrap()
                            });
                            *entry = entry.checked_add(&m)?;
                            acc.cur_month_daily_fallback =
                                acc.cur_month_daily_fallback.checked_add(&m)?;
                            if is_lightsail && !acc.has_cur_monthly_ce {
                                acc.lightsail_ce = acc.lightsail_ce.checked_add(&m)?;
                                acc.has_lightsail_ce = true;
                            }
                        } else if p_start >= prev_month && p_start < month_start {
                            acc.last_month_daily_fallback =
                                acc.last_month_daily_fallback.checked_add(&m)?;
                        }
                    }
                    "monthly" => {
                        if p_start >= month_start {
                            acc.cur_month_ce = acc.cur_month_ce.checked_add(&m)?;
                            acc.has_cur_monthly_ce = true;
                            if is_lightsail {
                                acc.lightsail_ce = acc.lightsail_ce.checked_add(&m)?;
                                acc.has_lightsail_ce = true;
                            }
                        } else if p_start >= prev_month && p_start < month_start {
                            acc.last_month_ce = acc.last_month_ce.checked_add(&m)?;
                            acc.has_last_monthly_ce = true;
                        }
                    }
                    "forecast" if p_start >= month_start => {
                        acc.forecast = Some(match acc.forecast {
                            Some(existing) => existing.checked_add(&m)?,
                            None => m,
                        });
                    }
                    _ => {}
                }
            }
        }

        let (availability, availability_note) = if saw_ce_denied
            && !saw_ce_available
            && !saw_ce_delayed
        {
            (
                CostDataStatus::PermissionDenied,
                Some("Access denied for ce:GetCostAndUsage / ce:GetCostForecast; missing figures are not zero-filled.".to_string()),
            )
        } else if saw_ce_unavailable && !saw_ce_available && !saw_ce_delayed {
            (
                CostDataStatus::Unavailable,
                Some("Cost Explorer data is temporarily unavailable; missing figures are not zero-filled.".to_string()),
            )
        } else if saw_ce_delayed {
            (
                CostDataStatus::Delayed,
                Some("Billing data is delayed; automated resource destruction based on cost estimates is prohibited.".to_string()),
            )
        } else if saw_ce_available || saw_est_available {
            (
                CostDataStatus::Available,
                if saw_ce_denied || saw_ce_unavailable {
                    Some("Partial billing data: some accounts/queries returned permission_denied or unavailable.".to_string())
                } else {
                    None
                },
            )
        } else {
            (
                CostDataStatus::Empty,
                Some("No cost snapshots cached for the selected period yet.".to_string()),
            )
        };

        let mut currency_summaries = Vec::new();
        for (cur, acc) in by_cur {
            let current_month_spend = if acc.has_cur_monthly_ce {
                acc.cur_month_ce
            } else {
                acc.cur_month_daily_fallback
            };
            let last_month_spend = if acc.has_last_monthly_ce {
                acc.last_month_ce
            } else {
                acc.last_month_daily_fallback
            };
            let lightsail_spend = if acc.has_lightsail_ce {
                acc.lightsail_ce
            } else {
                acc.lightsail_est
            };
            let alloc = allocated_by_cur
                .get(&cur)
                .copied()
                .unwrap_or_else(|| Money::new(0, Money::DEFAULT_SCALE, cur).unwrap());
            let unalloc_minor = (current_month_spend.amount_minor - alloc.amount_minor).max(0);
            let unallocated_spend = Money::new(unalloc_minor, Money::DEFAULT_SCALE, cur)?;
            let scope_note = if acc.has_lightsail_ce {
                "Full admin view across granted/synced accounts (Cost Explorer billed + user allocations)."
            } else {
                "Full admin view with Lightsail catalog bundle estimate fallback."
            }
            .to_string();

            currency_summaries.push(CurrencySummaryDto {
                currency: cur.to_string(),
                current_month_spend,
                last_month_spend,
                lightsail_spend,
                forecast_spend: acc.forecast,
                allocated_spend: Some(alloc),
                unallocated_spend: Some(unallocated_spend),
                scope_note,
            });
        }

        let daily_trend = daily_map
            .into_iter()
            .map(|((date, _cur), amount)| DailyCostPointDto { date, amount })
            .collect();

        Ok(CostSummaryView {
            period: period_str,
            availability,
            availability_note,
            currency_summaries,
            daily_trend,
            updated_at,
            estimated_query_cost_notice:
                "Cached daily; manual refresh triggers ce:GetCostAndUsage ($0.01/request)."
                    .to_string(),
            breakdowns,
        })
    }

    async fn query_cost_summary_member(
        &self,
        principal: &AuthPrincipal,
        filter: &CostSummaryFilter,
        month_start: NaiveDate,
        prev_month: NaiveDate,
        period_str: String,
    ) -> CoreResult<CostSummaryView> {
        let mut tx = self.begin_principal_tx(principal).await?;

        // 1. Check granted accounts under Forced RLS (`user_account_grants`)
        let granted_accounts: Vec<Uuid> = sqlx::query_scalar(
            "SELECT cloud_account_id
             FROM user_account_grants
             WHERE tenant_user_id = $1 AND status = 'active'",
        )
        .bind(principal.user_id.0)
        .fetch_all(&mut *tx)
        .await
        .map_err(|e| map_sqlx_error("query_cost_summary_member grants", e))?;

        if let Some(req_acc) = filter.account_id {
            if !granted_accounts.contains(&req_acc.0) {
                tx.commit().await.ok();
                return Ok(CostSummaryView {
                    period: period_str,
                    availability: CostDataStatus::Empty,
                    availability_note: Some(
                        "No active account grant or cost attribution for requested scope."
                            .to_string(),
                    ),
                    currency_summaries: Vec::new(),
                    daily_trend: Vec::new(),
                    updated_at: None,
                    estimated_query_cost_notice:
                        "Member view displays personal attributed spend only.".to_string(),
                    breakdowns: Vec::new(),
                });
            }
        }

        // 2. Query personal `user_cost_allocations` (Forced RLS)
        let alloc_rows = sqlx::query(
            "SELECT
                billing_period_month, currency::text AS currency_text,
                allocated_amount, is_estimated, estimation_basis, unallocated_note, updated_at
             FROM user_cost_allocations
             WHERE tenant_user_id = $1
               AND billing_period_month IN ($2, $3)
               AND ($4::uuid IS NULL OR cloud_account_id = $4)",
        )
        .bind(principal.user_id.0)
        .bind(month_start)
        .bind(prev_month)
        .bind(filter.account_id.map(|a| a.0))
        .fetch_all(&mut *tx)
        .await
        .map_err(|e| map_sqlx_error("query_cost_summary_member allocations", e))?;

        // 3. Query personal `instances` + `lightsail_catalog_bundles` (Forced RLS)
        let inst_rows = sqlx::query(
            "SELECT
                i.cloud_account_id, i.region, i.bundle_id,
                lcb.price_amount, lcb.currency::text AS currency_text, i.updated_at
             FROM instances i
             LEFT JOIN lightsail_catalog_bundles lcb
               ON lcb.region = i.region AND lcb.bundle_id = i.bundle_id
             WHERE i.tenant_user_id = $1
               AND i.deleted_at IS NULL
               AND i.lifecycle_state <> 'deleted'
               AND ($2::uuid IS NULL OR i.cloud_account_id = $2)
               AND ($3::text IS NULL OR i.region = $3)",
        )
        .bind(principal.user_id.0)
        .bind(filter.account_id.map(|a| a.0))
        .bind(filter.region.as_deref())
        .fetch_all(&mut *tx)
        .await
        .map_err(|e| map_sqlx_error("query_cost_summary_member instances", e))?;

        tx.commit()
            .await
            .map_err(|e| map_sqlx_error("commit query_cost_summary_member", e))?;

        let mut cur_month_alloc: BTreeMap<Currency, Money> = BTreeMap::new();
        let mut last_month_alloc: BTreeMap<Currency, Money> = BTreeMap::new();
        let mut lightsail_est: BTreeMap<Currency, Money> = BTreeMap::new();
        let mut bases: BTreeSet<String> = BTreeSet::new();
        let mut unalloc_notes: BTreeSet<String> = BTreeSet::new();
        let mut updated_at: Option<DateTime<Utc>> = None;
        let mut has_unavailable_price = false;

        for row in alloc_rows {
            let month: NaiveDate = row
                .try_get("billing_period_month")
                .map_err(|e| map_sqlx_error("bm", e))?;
            let cur_raw: String = row
                .try_get("currency_text")
                .map_err(|e| map_sqlx_error("cur", e))?;
            let amt_dec: Option<rust_decimal::Decimal> = row
                .try_get("allocated_amount")
                .map_err(|e| map_sqlx_error("amt", e))?;
            let basis: String = row
                .try_get("estimation_basis")
                .map_err(|e| map_sqlx_error("basis", e))?;
            let note: String = row
                .try_get("unallocated_note")
                .map_err(|e| map_sqlx_error("note", e))?;
            let upd: DateTime<Utc> = row
                .try_get("updated_at")
                .map_err(|e| map_sqlx_error("upd", e))?;
            updated_at = Some(updated_at.map_or(upd, |p| p.max(upd)));
            if !basis.is_empty() {
                bases.insert(basis);
            }
            if !note.is_empty() {
                unalloc_notes.insert(note);
            }
            if let Some(m) = decode_money_opt(amt_dec, &cur_raw)? {
                let target = if month == month_start {
                    &mut cur_month_alloc
                } else {
                    &mut last_month_alloc
                };
                let entry = target
                    .entry(m.currency)
                    .or_insert_with(|| Money::new(0, Money::DEFAULT_SCALE, m.currency).unwrap());
                *entry = entry.checked_add(&m)?;
            } else {
                has_unavailable_price = true;
            }
        }

        for row in inst_rows {
            let price_dec: Option<rust_decimal::Decimal> = row
                .try_get("price_amount")
                .map_err(|e| map_sqlx_error("price", e))?;
            let cur_raw: Option<String> = row
                .try_get("currency_text")
                .map_err(|e| map_sqlx_error("cur", e))?;
            let upd: DateTime<Utc> = row
                .try_get("updated_at")
                .map_err(|e| map_sqlx_error("upd", e))?;
            updated_at = Some(updated_at.map_or(upd, |p| p.max(upd)));
            if let (Some(dec), Some(cur_s)) = (price_dec, cur_raw) {
                let cur = parse_currency(&cur_s)?;
                let m = Money::from_decimal(dec, cur)?;
                let entry = lightsail_est
                    .entry(cur)
                    .or_insert_with(|| Money::new(0, Money::DEFAULT_SCALE, cur).unwrap());
                *entry = entry.checked_add(&m)?;
                bases.insert("lightsail_bundle_catalog".to_string());
            } else {
                has_unavailable_price = true;
            }
        }

        let mut all_currencies: BTreeSet<Currency> = BTreeSet::new();
        all_currencies.extend(cur_month_alloc.keys().copied());
        all_currencies.extend(last_month_alloc.keys().copied());
        all_currencies.extend(lightsail_est.keys().copied());

        let mut currency_summaries = Vec::new();
        for cur in all_currencies {
            let zero = Money::new(0, Money::DEFAULT_SCALE, cur)?;
            let ls = lightsail_est.get(&cur).copied().unwrap_or(zero);
            let cur_m = cur_month_alloc.get(&cur).copied().unwrap_or(ls);
            let last_m = last_month_alloc.get(&cur).copied().unwrap_or(zero);
            let basis_str = if bases.is_empty() {
                "member_attributed_usage".to_string()
            } else {
                bases.iter().cloned().collect::<Vec<_>>().join(", ")
            };
            let note_extra = if unalloc_notes.is_empty() {
                "Organization-wide unallocated/shared fees are excluded from member scope."
                    .to_string()
            } else {
                unalloc_notes.iter().cloned().collect::<Vec<_>>().join("; ")
            };

            currency_summaries.push(CurrencySummaryDto {
                currency: cur.to_string(),
                current_month_spend: cur_m,
                last_month_spend: last_m,
                lightsail_spend: ls,
                forecast_spend: None,
                allocated_spend: Some(cur_m),
                unallocated_spend: None,
                scope_note: format!("Member attributed cost ({basis_str}). {note_extra}"),
            });
        }

        let availability = if !currency_summaries.is_empty() {
            CostDataStatus::Available
        } else if has_unavailable_price {
            CostDataStatus::Unavailable
        } else {
            CostDataStatus::Empty
        };

        Ok(CostSummaryView {
            period: period_str,
            availability,
            availability_note: if has_unavailable_price {
                Some("Some owned bundle prices are unavailable; missing prices are not zero-filled.".to_string())
            } else {
                None
            },
            currency_summaries,
            daily_trend: Vec::new(),
            updated_at,
            estimated_query_cost_notice:
                "Member view shows personal attributed cost only; AWS Cost Explorer queries are admin-managed."
                    .to_string(),
            breakdowns: Vec::new(),
        })
    }

    pub async fn query_credits_summary(
        &self,
        principal: &AuthPrincipal,
    ) -> CoreResult<CreditsView> {
        if principal.role != Role::SuperAdmin {
            // Forced RLS blocks `credit_balances` for member/readonly. Surface explicit restricted status without zero-filling.
            return Ok(CreditsView {
                availability: CostDataStatus::PermissionDenied,
                availability_note: Some(
                    "Raw AWS Billing Credits are restricted to super_admin; members only view attributed spend and personal budgets."
                        .to_string(),
                ),
                credits: Vec::new(),
                updated_at: None,
            });
        }

        let mut tx = self.begin_principal_tx(principal).await?;
        let rows = sqlx::query(
            "SELECT
                id, cloud_account_id, payer_account_id, credit_source_id, credit_name,
                balance_type, remaining_amount, currency::text AS currency_text,
                applicable_products, is_shared, expires_at, data_status, fetched_at
             FROM credit_balances
             ORDER BY payer_account_id ASC, expires_at ASC NULLS LAST, credit_source_id ASC",
        )
        .fetch_all(&mut *tx)
        .await
        .map_err(|e| map_sqlx_error("query_credits_summary", e))?;

        tx.commit()
            .await
            .map_err(|e| map_sqlx_error("commit query_credits_summary", e))?;

        let mut credits = Vec::new();
        let mut updated_at: Option<DateTime<Utc>> = None;
        let mut saw_available = false;
        let mut saw_denied = false;
        let mut saw_unavailable = false;

        for row in rows {
            let id: Uuid = row.try_get("id").map_err(|e| map_sqlx_error("id", e))?;
            let payer: String = row
                .try_get("payer_account_id")
                .map_err(|e| map_sqlx_error("payer", e))?;
            let src_id: String = row
                .try_get("credit_source_id")
                .map_err(|e| map_sqlx_error("src_id", e))?;
            let name: String = row
                .try_get("credit_name")
                .map_err(|e| map_sqlx_error("name", e))?;
            let rem_dec: Option<rust_decimal::Decimal> = row
                .try_get("remaining_amount")
                .map_err(|e| map_sqlx_error("rem", e))?;
            let cur_raw: String = row
                .try_get("currency_text")
                .map_err(|e| map_sqlx_error("cur", e))?;
            let products: Vec<String> = row
                .try_get("applicable_products")
                .map_err(|e| map_sqlx_error("prod", e))?;
            let is_shared: bool = row
                .try_get("is_shared")
                .map_err(|e| map_sqlx_error("shared", e))?;
            let expires_at: Option<DateTime<Utc>> = row
                .try_get("expires_at")
                .map_err(|e| map_sqlx_error("exp", e))?;
            let status_raw: String = row
                .try_get("data_status")
                .map_err(|e| map_sqlx_error("status", e))?;
            let fetched_at: DateTime<Utc> = row
                .try_get("fetched_at")
                .map_err(|e| map_sqlx_error("fetched", e))?;

            updated_at = Some(updated_at.map_or(fetched_at, |p| p.max(fetched_at)));
            let status = parse_cost_status(&status_raw)?;
            match status {
                CostDataStatus::Available => saw_available = true,
                CostDataStatus::PermissionDenied => saw_denied = true,
                CostDataStatus::Unavailable | CostDataStatus::Delayed => saw_unavailable = true,
                CostDataStatus::Empty => {}
            }

            if src_id.starts_with("__status_") {
                continue;
            }

            if let Some(rem) = decode_money_opt(rem_dec, &cur_raw)? {
                credits.push(CreditItemDto {
                    id: id.to_string(),
                    source_payer_account_id: payer,
                    credit_name: name,
                    remaining_amount: rem,
                    applicable_products: products,
                    expires_at,
                    shared_status: if is_shared {
                        "shared_consolidated".to_string()
                    } else {
                        "account_only".to_string()
                    },
                });
            }
        }

        let (availability, availability_note) = if !credits.is_empty() {
            (CostDataStatus::Available, None)
        } else if saw_denied {
            (
                CostDataStatus::PermissionDenied,
                Some(
                    "billing:GetCredits returned AccessDenied; credits are not zero-filled."
                        .to_string(),
                ),
            )
        } else if saw_unavailable {
            (
                CostDataStatus::Unavailable,
                Some("billing:GetCredits temporarily unavailable.".to_string()),
            )
        } else if saw_available {
            (CostDataStatus::Available, None)
        } else {
            (
                CostDataStatus::Empty,
                Some("No active AWS Credits reported for payer account(s).".to_string()),
            )
        };

        Ok(CreditsView {
            availability,
            availability_note,
            credits,
            updated_at,
        })
    }

    // =========================================================================
    // Budgets CRUD (`cost_budgets` + persistent metadata + Forced RLS)
    // =========================================================================

    #[allow(clippy::too_many_arguments)]
    async fn resolve_budget_spend_in_tx(
        tx: &mut Transaction<'_, Postgres>,
        scope_type: &str,
        tenant_user_id: Option<Uuid>,
        cloud_account_id: Option<Uuid>,
        month: NaiveDate,
        currency: Currency,
        stored_incurred: Option<rust_decimal::Decimal>,
        stored_committed: rust_decimal::Decimal,
    ) -> CoreResult<(Money, Money, Option<Money>)> {
        let next_m = next_utc_month_start(month);
        let cur_str = currency.as_str();
        let zero = Money::new(0, Money::DEFAULT_SCALE, currency)?;

        match scope_type {
            "user" => {
                let Some(uid) = tenant_user_id else {
                    return Ok((zero, zero, None));
                };
                let alloc_row = sqlx::query(
                    "SELECT
                        COALESCE(SUM(CASE WHEN NOT is_estimated THEN COALESCE(allocated_amount, 0) ELSE 0 END), 0) AS billed,
                        COALESCE(SUM(CASE WHEN is_estimated THEN COALESCE(allocated_amount, 0) ELSE 0 END), 0) AS est
                     FROM user_cost_allocations
                     WHERE tenant_user_id = $1 AND billing_period_month = $2 AND currency = $3",
                )
                .bind(uid)
                .bind(month)
                .bind(cur_str)
                .fetch_one(&mut **tx)
                .await
                .map_err(|e| map_sqlx_error("resolve user budget alloc", e))?;

                let billed_dec: rust_decimal::Decimal =
                    alloc_row.try_get("billed").unwrap_or_default();
                let est_dec: rust_decimal::Decimal = alloc_row.try_get("est").unwrap_or_default();

                let res_dec: rust_decimal::Decimal = sqlx::query_scalar(
                    "SELECT COALESCE(SUM(cost_delta), 0)
                     FROM quota_reservations
                     WHERE tenant_user_id = $1
                       AND quota_month_utc = $2
                       AND cost_currency = $3
                       AND status IN ('committed', 'partially_released', 'reserved', 'reconciling_unknown')",
                )
                .bind(uid)
                .bind(month)
                .bind(cur_str)
                .fetch_one(&mut **tx)
                .await
                .map_err(|e| map_sqlx_error("resolve user budget reservations", e))?;

                let actual_dec = stored_incurred.unwrap_or(billed_dec).max(billed_dec);
                let committed_dec = stored_committed.max(est_dec).max(res_dec);
                Ok((
                    Money::from_decimal(actual_dec, currency)?,
                    Money::from_decimal(committed_dec, currency)?,
                    None,
                ))
            }
            "account" | "global" => {
                let snap_actual: Option<rust_decimal::Decimal> = sqlx::query_scalar(
                    "SELECT SUM(amount)
                     FROM cost_snapshots
                     WHERE cost_source = 'cost_explorer'
                       AND granularity = 'monthly'
                       AND period_start >= $1 AND period_start < $2
                       AND currency = $3
                       AND ($4::uuid IS NULL OR cloud_account_id = $4)",
                )
                .bind(month)
                .bind(next_m)
                .bind(cur_str)
                .bind(cloud_account_id)
                .fetch_one(&mut **tx)
                .await
                .map_err(|e| map_sqlx_error("resolve admin budget actual", e))?;

                let snap_forecast: Option<rust_decimal::Decimal> = sqlx::query_scalar(
                    "SELECT SUM(amount)
                     FROM cost_snapshots
                     WHERE cost_source = 'cost_explorer'
                       AND granularity = 'forecast'
                       AND period_start >= $1 AND period_start < $2
                       AND currency = $3
                       AND ($4::uuid IS NULL OR cloud_account_id = $4)",
                )
                .bind(month)
                .bind(next_m)
                .bind(cur_str)
                .bind(cloud_account_id)
                .fetch_one(&mut **tx)
                .await
                .map_err(|e| map_sqlx_error("resolve admin budget forecast", e))?;

                let res_dec: rust_decimal::Decimal = sqlx::query_scalar(
                    "SELECT COALESCE(SUM(cost_delta), 0)
                     FROM quota_reservations
                     WHERE quota_month_utc = $1
                       AND cost_currency = $2
                       AND ($3::uuid IS NULL OR cloud_account_id = $3)
                       AND status IN ('committed', 'partially_released', 'reserved', 'reconciling_unknown')",
                )
                .bind(month)
                .bind(cur_str)
                .bind(cloud_account_id)
                .fetch_one(&mut **tx)
                .await
                .map_err(|e| map_sqlx_error("resolve admin budget reservations", e))?;

                let actual_dec = snap_actual
                    .or(stored_incurred)
                    .unwrap_or(rust_decimal::Decimal::ZERO);
                let committed_dec = (stored_committed + res_dec).max(rust_decimal::Decimal::ZERO);
                Ok((
                    Money::from_decimal(actual_dec, currency)?,
                    Money::from_decimal(committed_dec, currency)?,
                    snap_forecast
                        .map(|d| Money::from_decimal(d, currency))
                        .transpose()?,
                ))
            }
            _ => Ok((zero, zero, None)),
        }
    }

    fn decode_budget_meta(
        after_state: Option<Value>,
        scope_type: &str,
        currency: Currency,
        warn_bps: i32,
    ) -> (String, Vec<i32>) {
        let default_name = format!("{} Budget ({})", scope_type, currency);
        let default_pct = (warn_bps / 100).clamp(1, 200);
        let default_pcts = if default_pct == 100 {
            vec![100]
        } else {
            vec![default_pct, 100]
        };

        let Some(val) = after_state else {
            return (default_name, default_pcts);
        };
        let name = val
            .get("name")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string)
            .unwrap_or(default_name);
        let pcts: Vec<i32> = val
            .get("alert_percentages")
            .and_then(Value::as_array)
            .map(|arr| {
                let mut v: Vec<i32> = arr
                    .iter()
                    .filter_map(Value::as_i64)
                    .filter_map(|n| i32::try_from(n).ok())
                    .filter(|&n| (1..=200).contains(&n))
                    .collect();
                v.sort_unstable();
                v.dedup();
                v
            })
            .filter(|v| !v.is_empty())
            .unwrap_or(default_pcts);
        (name, pcts)
    }

    pub async fn list_budgets(
        &self,
        principal: &AuthPrincipal,
    ) -> CoreResult<Vec<CostBudgetRecord>> {
        let mut tx = self.begin_principal_tx(principal).await?;
        let rows = sqlx::query(
            "SELECT
                cb.id, cb.scope_type, cb.tenant_user_id, cb.cloud_account_id,
                cb.billing_period_month, cb.currency::text AS currency_text,
                cb.monthly_limit, cb.incurred_amount, cb.committed_estimate_amount,
                cb.warn_threshold_bps, cb.pause_create_on_exceed, cb.credit_expiry_warn_days,
                cb.version, cb.updated_at,
                meta.after_state AS meta_json
             FROM cost_budgets cb
             LEFT JOIN LATERAL (
                SELECT al.after_state
                FROM audit_logs al
                WHERE al.policy_id = cb.id
                  AND al.action IN ('cost.budget.created', 'cost.budget.updated')
                ORDER BY al.id DESC
                LIMIT 1
             ) meta ON true
             ORDER BY cb.billing_period_month DESC, cb.id ASC",
        )
        .fetch_all(&mut *tx)
        .await
        .map_err(|e| map_sqlx_error("list_budgets", e))?;

        let mut items = Vec::with_capacity(rows.len());
        for row in rows {
            let id: Uuid = row.try_get("id").map_err(|e| map_sqlx_error("id", e))?;
            let scope_type: String = row
                .try_get("scope_type")
                .map_err(|e| map_sqlx_error("scope_type", e))?;
            let tenant_user_id: Option<Uuid> = row
                .try_get("tenant_user_id")
                .map_err(|e| map_sqlx_error("tuid", e))?;
            let cloud_account_id: Option<Uuid> = row
                .try_get("cloud_account_id")
                .map_err(|e| map_sqlx_error("caid", e))?;
            let month: NaiveDate = row
                .try_get("billing_period_month")
                .map_err(|e| map_sqlx_error("bm", e))?;
            let cur_raw: String = row
                .try_get("currency_text")
                .map_err(|e| map_sqlx_error("cur", e))?;
            let currency = parse_currency(&cur_raw)?;
            let limit_dec: Option<rust_decimal::Decimal> = row
                .try_get("monthly_limit")
                .map_err(|e| map_sqlx_error("lim", e))?;
            let incurred_dec: Option<rust_decimal::Decimal> = row
                .try_get("incurred_amount")
                .map_err(|e| map_sqlx_error("inc", e))?;
            let committed_dec: rust_decimal::Decimal = row
                .try_get("committed_estimate_amount")
                .map_err(|e| map_sqlx_error("comm", e))?;
            let warn_bps: i32 = row
                .try_get("warn_threshold_bps")
                .map_err(|e| map_sqlx_error("wbps", e))?;
            let pause_create: bool = row
                .try_get("pause_create_on_exceed")
                .map_err(|e| map_sqlx_error("pause", e))?;
            let expiry_days: i32 = row
                .try_get("credit_expiry_warn_days")
                .map_err(|e| map_sqlx_error("expd", e))?;
            let version: i64 = row
                .try_get("version")
                .map_err(|e| map_sqlx_error("ver", e))?;
            let updated_at: DateTime<Utc> = row
                .try_get("updated_at")
                .map_err(|e| map_sqlx_error("upd", e))?;
            let meta_json: Option<Value> = row
                .try_get("meta_json")
                .map_err(|e| map_sqlx_error("meta", e))?;

            let (name, alert_percentages) =
                Self::decode_budget_meta(meta_json, &scope_type, currency, warn_bps);
            let limit_amount =
                Money::from_decimal(limit_dec.unwrap_or(rust_decimal::Decimal::ZERO), currency)?;
            let (actual_spend, committed_estimate, forecast_spend) =
                Self::resolve_budget_spend_in_tx(
                    &mut tx,
                    &scope_type,
                    tenant_user_id,
                    cloud_account_id,
                    month,
                    currency,
                    incurred_dec,
                    committed_dec,
                )
                .await?;

            let scope_id = match scope_type.as_str() {
                "user" => tenant_user_id.map(|u| u.to_string()),
                "account" => cloud_account_id.map(|a| a.to_string()),
                _ => None,
            };

            items.push(CostBudgetRecord {
                id: id.to_string(),
                name,
                source: "panel".to_string(),
                scope_type,
                scope_id,
                billing_period_month: month,
                limit_amount,
                actual_spend,
                committed_estimate,
                forecast_spend,
                alert_percentages,
                pause_create_on_exceeded: pause_create,
                credit_expiry_warn_days: expiry_days,
                version,
                updated_at,
            });
        }

        // Also include synced AWS Budgets (`cost_source = 'aws_budgets'`) for super_admin
        if principal.role == Role::SuperAdmin {
            let aws_rows = sqlx::query(
                "SELECT
                    cs.cloud_account_id,
                    cs.service_name,
                    cs.period_start,
                    cs.currency::text AS currency_text,
                    MAX(CASE WHEN cs.region = 'limit' THEN cs.amount END) AS limit_amt,
                    MAX(CASE WHEN cs.region = 'global' AND cs.granularity = 'monthly' THEN cs.amount END) AS actual_amt,
                    MAX(CASE WHEN cs.region = 'global' AND cs.granularity = 'forecast' THEN cs.amount END) AS forecast_amt,
                    MAX(cs.fetched_at) AS fetched_at
                 FROM cost_snapshots cs
                 WHERE cs.cost_source = 'aws_budgets'
                   AND cs.service_name LIKE 'budget:%'
                 GROUP BY cs.cloud_account_id, cs.service_name, cs.period_start, cs.currency",
            )
            .fetch_all(&mut *tx)
            .await
            .map_err(|e| map_sqlx_error("list_budgets aws_budgets", e))?;

            for row in aws_rows {
                let acc_id: Uuid = row
                    .try_get("cloud_account_id")
                    .map_err(|e| map_sqlx_error("acc", e))?;
                let svc: String = row
                    .try_get("service_name")
                    .map_err(|e| map_sqlx_error("svc", e))?;
                let month: NaiveDate = row
                    .try_get("period_start")
                    .map_err(|e| map_sqlx_error("ps", e))?;
                let cur_raw: String = row
                    .try_get("currency_text")
                    .map_err(|e| map_sqlx_error("cur", e))?;
                let currency = parse_currency(&cur_raw)?;
                let lim_dec: Option<rust_decimal::Decimal> = row
                    .try_get("limit_amt")
                    .map_err(|e| map_sqlx_error("lim", e))?;
                let act_dec: Option<rust_decimal::Decimal> = row
                    .try_get("actual_amt")
                    .map_err(|e| map_sqlx_error("act", e))?;
                let fc_dec: Option<rust_decimal::Decimal> = row
                    .try_get("forecast_amt")
                    .map_err(|e| map_sqlx_error("fc", e))?;
                let fetched_at: DateTime<Utc> = row
                    .try_get("fetched_at")
                    .map_err(|e| map_sqlx_error("fat", e))?;

                let budget_name = svc.strip_prefix("budget:").unwrap_or(&svc).to_string();
                let zero = Money::new(0, Money::DEFAULT_SCALE, currency)?;
                items.push(CostBudgetRecord {
                    id: format!("aws:{acc_id}:{budget_name}"),
                    name: budget_name,
                    source: "aws_budgets".to_string(),
                    scope_type: "account".to_string(),
                    scope_id: Some(acc_id.to_string()),
                    billing_period_month: month,
                    limit_amount: lim_dec
                        .map(|d| Money::from_decimal(d, currency))
                        .transpose()?
                        .unwrap_or(zero),
                    actual_spend: act_dec
                        .map(|d| Money::from_decimal(d, currency))
                        .transpose()?
                        .unwrap_or(zero),
                    committed_estimate: zero,
                    forecast_spend: fc_dec
                        .map(|d| Money::from_decimal(d, currency))
                        .transpose()?,
                    alert_percentages: vec![80, 100],
                    pause_create_on_exceeded: false,
                    credit_expiry_warn_days: 14,
                    version: 1,
                    updated_at: fetched_at,
                });
            }
        }

        tx.commit()
            .await
            .map_err(|e| map_sqlx_error("commit list_budgets", e))?;
        Ok(items)
    }

    pub async fn get_budget(
        &self,
        principal: &AuthPrincipal,
        budget_id: Uuid,
    ) -> CoreResult<Option<CostBudgetRecord>> {
        let mut tx = self.begin_principal_tx(principal).await?;
        let row = sqlx::query(
            "SELECT
                cb.id, cb.scope_type, cb.tenant_user_id, cb.cloud_account_id,
                cb.billing_period_month, cb.currency::text AS currency_text,
                cb.monthly_limit, cb.incurred_amount, cb.committed_estimate_amount,
                cb.warn_threshold_bps, cb.pause_create_on_exceed, cb.credit_expiry_warn_days,
                cb.version, cb.updated_at,
                meta.after_state AS meta_json
             FROM cost_budgets cb
             LEFT JOIN LATERAL (
                SELECT al.after_state
                FROM audit_logs al
                WHERE al.policy_id = cb.id
                  AND al.action IN ('cost.budget.created', 'cost.budget.updated')
                ORDER BY al.id DESC
                LIMIT 1
             ) meta ON true
             WHERE cb.id = $1",
        )
        .bind(budget_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| map_sqlx_error("get_budget", e))?;

        let Some(row) = row else {
            tx.commit().await.ok();
            return Ok(None);
        };

        let scope_type: String = row
            .try_get("scope_type")
            .map_err(|e| map_sqlx_error("scope_type", e))?;
        let tenant_user_id: Option<Uuid> = row
            .try_get("tenant_user_id")
            .map_err(|e| map_sqlx_error("tuid", e))?;
        let cloud_account_id: Option<Uuid> = row
            .try_get("cloud_account_id")
            .map_err(|e| map_sqlx_error("caid", e))?;
        let month: NaiveDate = row
            .try_get("billing_period_month")
            .map_err(|e| map_sqlx_error("bm", e))?;
        let cur_raw: String = row
            .try_get("currency_text")
            .map_err(|e| map_sqlx_error("cur", e))?;
        let currency = parse_currency(&cur_raw)?;
        let limit_dec: Option<rust_decimal::Decimal> = row
            .try_get("monthly_limit")
            .map_err(|e| map_sqlx_error("lim", e))?;
        let incurred_dec: Option<rust_decimal::Decimal> = row
            .try_get("incurred_amount")
            .map_err(|e| map_sqlx_error("inc", e))?;
        let committed_dec: rust_decimal::Decimal = row
            .try_get("committed_estimate_amount")
            .map_err(|e| map_sqlx_error("comm", e))?;
        let warn_bps: i32 = row
            .try_get("warn_threshold_bps")
            .map_err(|e| map_sqlx_error("wbps", e))?;
        let pause_create: bool = row
            .try_get("pause_create_on_exceed")
            .map_err(|e| map_sqlx_error("pause", e))?;
        let expiry_days: i32 = row
            .try_get("credit_expiry_warn_days")
            .map_err(|e| map_sqlx_error("expd", e))?;
        let version: i64 = row
            .try_get("version")
            .map_err(|e| map_sqlx_error("ver", e))?;
        let updated_at: DateTime<Utc> = row
            .try_get("updated_at")
            .map_err(|e| map_sqlx_error("upd", e))?;
        let meta_json: Option<Value> = row
            .try_get("meta_json")
            .map_err(|e| map_sqlx_error("meta", e))?;

        let (name, alert_percentages) =
            Self::decode_budget_meta(meta_json, &scope_type, currency, warn_bps);
        let limit_amount =
            Money::from_decimal(limit_dec.unwrap_or(rust_decimal::Decimal::ZERO), currency)?;
        let (actual_spend, committed_estimate, forecast_spend) = Self::resolve_budget_spend_in_tx(
            &mut tx,
            &scope_type,
            tenant_user_id,
            cloud_account_id,
            month,
            currency,
            incurred_dec,
            committed_dec,
        )
        .await?;

        tx.commit()
            .await
            .map_err(|e| map_sqlx_error("commit get_budget", e))?;

        let scope_id = match scope_type.as_str() {
            "user" => tenant_user_id.map(|u| u.to_string()),
            "account" => cloud_account_id.map(|a| a.to_string()),
            _ => None,
        };

        Ok(Some(CostBudgetRecord {
            id: budget_id.to_string(),
            name,
            source: "panel".to_string(),
            scope_type,
            scope_id,
            billing_period_month: month,
            limit_amount,
            actual_spend,
            committed_estimate,
            forecast_spend,
            alert_percentages,
            pause_create_on_exceeded: pause_create,
            credit_expiry_warn_days: expiry_days,
            version,
            updated_at,
        }))
    }

    pub async fn create_budget(
        &self,
        principal: &AuthPrincipal,
        request_id: &RequestId,
        source_ip: Option<IpAddr>,
        input: &UpsertPanelBudgetInput,
    ) -> CoreResult<CostBudgetRecord> {
        Self::validate_budget_rbac_and_input(principal, input)?;

        let (tenant_user_id, cloud_account_id) = match input.scope_type.as_str() {
            "user" => (Some(input.scope_id.unwrap_or(principal.user_id.0)), None),
            "account" => (None, input.scope_id),
            "global" => (None, None),
            other => {
                return Err(CoreError::new(
                    ErrorCode::ValidationError,
                    format!("invalid budget scope_type '{other}'"),
                ))
            }
        };

        let mut pcts = if input.alert_percentages.is_empty() {
            vec![80, 100]
        } else {
            input.alert_percentages.clone()
        };
        pcts.sort_unstable();
        pcts.dedup();
        let warn_pct = pcts.first().copied().unwrap_or(80).clamp(1, 100);
        let warn_bps = warn_pct * 100;
        let month = utc_month_start(input.billing_period_month);

        let mut tx = self.begin_principal_tx(principal).await?;
        let row = sqlx::query(
            "INSERT INTO cost_budgets (
                scope_type, tenant_user_id, cloud_account_id, billing_period_month,
                currency, monthly_limit, warn_threshold_bps, pause_create_on_exceed,
                credit_expiry_warn_days
             ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
             RETURNING id, version, updated_at",
        )
        .bind(&input.scope_type)
        .bind(tenant_user_id)
        .bind(cloud_account_id)
        .bind(month)
        .bind(input.limit_amount.currency.as_str())
        .bind(input.limit_amount.to_decimal())
        .bind(warn_bps)
        .bind(input.pause_create_on_exceeded)
        .bind(input.credit_expiry_warn_days.max(0))
        .fetch_one(&mut *tx)
        .await
        .map_err(|e| map_sqlx_error("insert cost_budgets", e))?;

        let id: Uuid = row.try_get("id").map_err(|e| map_sqlx_error("id", e))?;
        let version: i64 = row
            .try_get("version")
            .map_err(|e| map_sqlx_error("ver", e))?;
        let updated_at: DateTime<Utc> = row
            .try_get("updated_at")
            .map_err(|e| map_sqlx_error("upd", e))?;

        let after_state = json!({
            "name": input.name,
            "scope_type": input.scope_type,
            "scope_id": tenant_user_id.or(cloud_account_id),
            "currency": input.limit_amount.currency.as_str(),
            "monthly_limit": input.limit_amount.to_decimal().to_string(),
            "alert_percentages": pcts,
            "pause_create_on_exceeded": input.pause_create_on_exceeded,
        });

        Self::insert_audit_in_tx(
            &mut tx,
            principal,
            tenant_user_id.map(UserId),
            cloud_account_id.map(AccountId),
            "cost.budget.created",
            Some(id),
            None,
            None,
            Some(after_state),
            request_id,
            source_ip,
        )
        .await?;

        let (actual_spend, committed_estimate, forecast_spend) = Self::resolve_budget_spend_in_tx(
            &mut tx,
            &input.scope_type,
            tenant_user_id,
            cloud_account_id,
            month,
            input.limit_amount.currency,
            None,
            rust_decimal::Decimal::ZERO,
        )
        .await?;

        tx.commit()
            .await
            .map_err(|e| map_sqlx_error("commit create_budget", e))?;

        Ok(CostBudgetRecord {
            id: id.to_string(),
            name: input.name.clone(),
            source: "panel".to_string(),
            scope_type: input.scope_type.clone(),
            scope_id: tenant_user_id.or(cloud_account_id).map(|u| u.to_string()),
            billing_period_month: month,
            limit_amount: input.limit_amount,
            actual_spend,
            committed_estimate,
            forecast_spend,
            alert_percentages: pcts,
            pause_create_on_exceeded: input.pause_create_on_exceeded,
            credit_expiry_warn_days: input.credit_expiry_warn_days,
            version,
            updated_at,
        })
    }

    pub async fn update_budget(
        &self,
        principal: &AuthPrincipal,
        budget_id: Uuid,
        request_id: &RequestId,
        source_ip: Option<IpAddr>,
        input: &UpsertPanelBudgetInput,
    ) -> CoreResult<Option<CostBudgetRecord>> {
        Self::validate_budget_rbac_and_input(principal, input)?;

        let mut tx = self.begin_principal_tx(principal).await?;
        let existing = sqlx::query(
            "SELECT scope_type, tenant_user_id, cloud_account_id, billing_period_month, currency::text AS currency_text,
                    monthly_limit, incurred_amount, committed_estimate_amount, warn_threshold_bps, pause_create_on_exceed
             FROM cost_budgets
             WHERE id = $1
             FOR UPDATE",
        )
        .bind(budget_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| map_sqlx_error("select budget for update", e))?;

        let Some(existing) = existing else {
            tx.commit().await.ok();
            return Ok(None);
        };

        let existing_scope: String = existing
            .try_get("scope_type")
            .map_err(|e| map_sqlx_error("scope", e))?;
        if existing_scope != input.scope_type {
            return Err(CoreError::new(
                ErrorCode::ValidationError,
                "cannot change budget scope_type on update",
            ));
        }

        let tenant_user_id: Option<Uuid> = existing
            .try_get("tenant_user_id")
            .map_err(|e| map_sqlx_error("tuid", e))?;
        let cloud_account_id: Option<Uuid> = existing
            .try_get("cloud_account_id")
            .map_err(|e| map_sqlx_error("caid", e))?;
        let month: NaiveDate = existing
            .try_get("billing_period_month")
            .map_err(|e| map_sqlx_error("bm", e))?;
        let incurred_dec: Option<rust_decimal::Decimal> = existing
            .try_get("incurred_amount")
            .map_err(|e| map_sqlx_error("inc", e))?;
        let committed_dec: rust_decimal::Decimal = existing
            .try_get("committed_estimate_amount")
            .map_err(|e| map_sqlx_error("comm", e))?;

        let mut pcts = if input.alert_percentages.is_empty() {
            vec![80, 100]
        } else {
            input.alert_percentages.clone()
        };
        pcts.sort_unstable();
        pcts.dedup();
        let warn_pct = pcts.first().copied().unwrap_or(80).clamp(1, 100);
        let warn_bps = warn_pct * 100;

        let updated = sqlx::query(
            "UPDATE cost_budgets
             SET currency = $2,
                 monthly_limit = $3,
                 warn_threshold_bps = $4,
                 pause_create_on_exceed = $5,
                 credit_expiry_warn_days = $6,
                 version = version + 1,
                 updated_at = now()
             WHERE id = $1
             RETURNING version, updated_at",
        )
        .bind(budget_id)
        .bind(input.limit_amount.currency.as_str())
        .bind(input.limit_amount.to_decimal())
        .bind(warn_bps)
        .bind(input.pause_create_on_exceeded)
        .bind(input.credit_expiry_warn_days.max(0))
        .fetch_one(&mut *tx)
        .await
        .map_err(|e| map_sqlx_error("update cost_budgets", e))?;

        let version: i64 = updated
            .try_get("version")
            .map_err(|e| map_sqlx_error("ver", e))?;
        let updated_at: DateTime<Utc> = updated
            .try_get("updated_at")
            .map_err(|e| map_sqlx_error("upd", e))?;

        let after_state = json!({
            "name": input.name,
            "scope_type": existing_scope,
            "scope_id": tenant_user_id.or(cloud_account_id),
            "currency": input.limit_amount.currency.as_str(),
            "monthly_limit": input.limit_amount.to_decimal().to_string(),
            "alert_percentages": pcts,
            "pause_create_on_exceeded": input.pause_create_on_exceeded,
        });

        Self::insert_audit_in_tx(
            &mut tx,
            principal,
            tenant_user_id.map(UserId),
            cloud_account_id.map(AccountId),
            "cost.budget.updated",
            Some(budget_id),
            None,
            None,
            Some(after_state),
            request_id,
            source_ip,
        )
        .await?;

        let (actual_spend, committed_estimate, forecast_spend) = Self::resolve_budget_spend_in_tx(
            &mut tx,
            &existing_scope,
            tenant_user_id,
            cloud_account_id,
            month,
            input.limit_amount.currency,
            incurred_dec,
            committed_dec,
        )
        .await?;

        tx.commit()
            .await
            .map_err(|e| map_sqlx_error("commit update_budget", e))?;

        Ok(Some(CostBudgetRecord {
            id: budget_id.to_string(),
            name: input.name.clone(),
            source: "panel".to_string(),
            scope_type: existing_scope,
            scope_id: tenant_user_id.or(cloud_account_id).map(|u| u.to_string()),
            billing_period_month: month,
            limit_amount: input.limit_amount,
            actual_spend,
            committed_estimate,
            forecast_spend,
            alert_percentages: pcts,
            pause_create_on_exceeded: input.pause_create_on_exceeded,
            credit_expiry_warn_days: input.credit_expiry_warn_days,
            version,
            updated_at,
        }))
    }

    pub async fn delete_budget(
        &self,
        principal: &AuthPrincipal,
        budget_id: Uuid,
        request_id: &RequestId,
        source_ip: Option<IpAddr>,
    ) -> CoreResult<bool> {
        if principal.role == Role::Readonly {
            return Err(CoreError::new(
                ErrorCode::Forbidden,
                "readonly users cannot delete budgets",
            ));
        }

        let mut tx = self.begin_principal_tx(principal).await?;
        let deleted = sqlx::query(
            "DELETE FROM cost_budgets
             WHERE id = $1
             RETURNING scope_type, tenant_user_id, cloud_account_id",
        )
        .bind(budget_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| map_sqlx_error("delete cost_budgets", e))?;

        let Some(row) = deleted else {
            tx.commit().await.ok();
            return Ok(false);
        };

        let tenant_user_id: Option<Uuid> = row
            .try_get("tenant_user_id")
            .map_err(|e| map_sqlx_error("tuid", e))?;
        let cloud_account_id: Option<Uuid> = row
            .try_get("cloud_account_id")
            .map_err(|e| map_sqlx_error("caid", e))?;
        let scope_type: String = row
            .try_get("scope_type")
            .map_err(|e| map_sqlx_error("scope", e))?;

        Self::insert_audit_in_tx(
            &mut tx,
            principal,
            tenant_user_id.map(UserId),
            cloud_account_id.map(AccountId),
            "cost.budget.deleted",
            Some(budget_id),
            None,
            Some(json!({"id": budget_id, "scope_type": scope_type})),
            None,
            request_id,
            source_ip,
        )
        .await?;

        tx.commit()
            .await
            .map_err(|e| map_sqlx_error("commit delete_budget", e))?;
        Ok(true)
    }

    fn validate_budget_rbac_and_input(
        principal: &AuthPrincipal,
        input: &UpsertPanelBudgetInput,
    ) -> CoreResult<()> {
        if principal.role == Role::Readonly {
            return Err(CoreError::new(
                ErrorCode::Forbidden,
                "readonly users cannot create or modify budgets",
            ));
        }

        let name = input.name.trim();
        if name.is_empty() || name.len() > 128 {
            return Err(CoreError::new(
                ErrorCode::ValidationError,
                "budget name must be 1..=128 characters",
            )
            .with_detail("name", "invalid length"));
        }

        if input.limit_amount.amount_minor < 0 {
            return Err(CoreError::new(
                ErrorCode::ValidationError,
                "budget limit_amount must be non-negative",
            )
            .with_detail("limit_amount", "must be >= 0"));
        }

        for &pct in &input.alert_percentages {
            if !(1..=200).contains(&pct) {
                return Err(CoreError::new(
                    ErrorCode::ValidationError,
                    "alert_percentages must be between 1 and 200",
                )
                .with_detail("alert_percentages", "out of range 1..=200"));
            }
        }

        match input.scope_type.as_str() {
            "user" => {
                if principal.role != Role::SuperAdmin {
                    if let Some(target_uid) = input.scope_id {
                        if target_uid != principal.user_id.0 {
                            return Err(CoreError::new(
                                ErrorCode::Forbidden,
                                "members can only manage their own user budget",
                            ));
                        }
                    }
                }
            }
            "account" => {
                if principal.role != Role::SuperAdmin {
                    return Err(CoreError::new(
                        ErrorCode::Forbidden,
                        "only super_admin can create or modify account-scoped budgets",
                    ));
                }
                if input.scope_id.is_none() {
                    return Err(CoreError::new(
                        ErrorCode::ValidationError,
                        "scope_id (cloud_account_id) is required for account-scoped budgets",
                    ));
                }
            }
            "global" => {
                if principal.role != Role::SuperAdmin {
                    return Err(CoreError::new(
                        ErrorCode::Forbidden,
                        "only super_admin can create or modify global budgets",
                    ));
                }
                if input.scope_id.is_some() {
                    return Err(CoreError::new(
                        ErrorCode::ValidationError,
                        "scope_id must be null for global budgets",
                    ));
                }
            }
            other => {
                return Err(CoreError::new(
                    ErrorCode::ValidationError,
                    format!("unsupported budget scope_type '{other}'"),
                ))
            }
        }

        Ok(())
    }

    /// Check whether any active budget with `pause_create_on_exceed = true` has been exceeded for a user.
    pub async fn is_create_paused_by_budget(
        &self,
        principal: &AuthPrincipal,
        now: DateTime<Utc>,
    ) -> CoreResult<Option<String>> {
        let month = utc_month_start(now.date_naive());
        let mut tx = begin_worker_tx(&self.system_pool).await?;
        let is_super_admin = principal.role == Role::SuperAdmin;
        let rows = sqlx::query(
            "SELECT id, scope_type, tenant_user_id, cloud_account_id, currency::text AS currency_text,
                    monthly_limit, incurred_amount, committed_estimate_amount
             FROM cost_budgets
             WHERE billing_period_month = $1
               AND pause_create_on_exceed = true
               AND monthly_limit IS NOT NULL
               AND (
                    scope_type = 'global'
                    OR (scope_type = 'user' AND tenant_user_id = $2)
                    OR (
                        scope_type = 'account'
                        AND (
                            $3
                            OR EXISTS (
                                SELECT 1
                                FROM user_account_grants uag
                                WHERE uag.tenant_user_id = $2
                                  AND uag.cloud_account_id = cost_budgets.cloud_account_id
                                  AND uag.status = 'active'
                                  AND (uag.expires_at IS NULL OR uag.expires_at > $4)
                            )
                        )
                    )
               )",
        )
        .bind(month)
        .bind(principal.user_id.0)
        .bind(is_super_admin)
        .bind(now)
        .fetch_all(&mut *tx)
        .await
        .map_err(|e| map_sqlx_error("is_create_paused_by_budget", e))?;

        for row in rows {
            let id: Uuid = row.try_get("id").map_err(|e| map_sqlx_error("id", e))?;
            let scope_type: String = row
                .try_get("scope_type")
                .map_err(|e| map_sqlx_error("scope", e))?;
            let tuid: Option<Uuid> = row
                .try_get("tenant_user_id")
                .map_err(|e| map_sqlx_error("tuid", e))?;
            let caid: Option<Uuid> = row
                .try_get("cloud_account_id")
                .map_err(|e| map_sqlx_error("caid", e))?;
            let cur_raw: String = row
                .try_get("currency_text")
                .map_err(|e| map_sqlx_error("cur", e))?;
            let cur = parse_currency(&cur_raw)?;
            let lim_dec: rust_decimal::Decimal = row
                .try_get("monthly_limit")
                .map_err(|e| map_sqlx_error("lim", e))?;
            let inc_dec: Option<rust_decimal::Decimal> = row
                .try_get("incurred_amount")
                .map_err(|e| map_sqlx_error("inc", e))?;
            let comm_dec: rust_decimal::Decimal = row
                .try_get("committed_estimate_amount")
                .map_err(|e| map_sqlx_error("comm", e))?;

            let limit = Money::from_decimal(lim_dec, cur)?;
            let (actual, committed, _) = Self::resolve_budget_spend_in_tx(
                &mut tx,
                &scope_type,
                tuid,
                caid,
                month,
                cur,
                inc_dec,
                comm_dec,
            )
            .await?;
            let used = actual.checked_add(&committed)?;
            if used.amount_minor >= limit.amount_minor && limit.amount_minor > 0 {
                tx.commit().await.ok();
                return Ok(Some(format!(
                    "Budget {id} ({scope_type}) exceeded: used {} {} >= limit {} {}",
                    used.to_decimal(),
                    cur,
                    limit.to_decimal(),
                    cur
                )));
            }
        }
        tx.commit().await.ok();
        Ok(None)
    }

    // =========================================================================
    // Transactional Alert Threshold Evaluation & Deduplication (`COST-01`, `COST-02`)
    // =========================================================================

    /// Record a cost budget or credit alert transactionally with strict PG17 deduplication:
    /// - Enqueues into `notification_outbox` for every eligible enabled channel using `ON CONFLICT (dedupe_key) DO NOTHING`.
    /// - Also records a deduplicated `audit_logs` marker (`action = 'cost.alert.triggered'`) serialized by
    ///   `pg_advisory_xact_lock` so repeated evaluations never emit duplicate alerts even when no channels exist.
    #[allow(clippy::too_many_arguments)]
    pub async fn dispatch_deduped_cost_alert(
        &self,
        principal: Option<&AuthPrincipal>,
        dedupe_key: &str,
        event_type: &str,
        severity: NotificationSeverity,
        budget_id: Option<Uuid>,
        tenant_user_id: Option<UserId>,
        cloud_account_id: Option<AccountId>,
        payload: Value,
        request_id: Option<&RequestId>,
    ) -> CoreResult<Option<DispatchedCostAlert>> {
        let mut tx = self.begin_worker_or_admin_tx(principal).await?;

        // Serialize same dedupe_key across concurrent evaluators
        sqlx::query("SELECT pg_advisory_xact_lock(hashtext($1)::bigint)")
            .bind(dedupe_key)
            .execute(&mut *tx)
            .await
            .map_err(|e| map_sqlx_error("acquire alert dedupe advisory lock", e))?;

        let already_recorded: bool = sqlx::query_scalar(
            "SELECT EXISTS(
                SELECT 1 FROM audit_logs
                WHERE action = 'cost.alert.triggered'
                  AND threshold_evidence->>'dedupe_key' = $1
             )",
        )
        .bind(dedupe_key)
        .fetch_one(&mut *tx)
        .await
        .map_err(|e| map_sqlx_error("check existing cost alert dedupe", e))?;

        if already_recorded {
            tx.commit().await.ok();
            return Ok(None);
        }

        // Find enabled notification channels for target scope
        let channels = if let Some(uid) = tenant_user_id {
            sqlx::query(
                "SELECT id, tenant_user_id
                 FROM notification_channels
                 WHERE deleted_at IS NULL
                   AND is_enabled = true
                   AND ((scope = 'user' AND tenant_user_id = $1) OR scope = 'system_fault')",
            )
            .bind(uid.0)
            .fetch_all(&mut *tx)
            .await
            .map_err(|e| map_sqlx_error("list user notification channels for cost alert", e))?
        } else {
            sqlx::query(
                "SELECT id, tenant_user_id
                 FROM notification_channels
                 WHERE deleted_at IS NULL
                   AND is_enabled = true
                   AND scope = 'system_fault'",
            )
            .fetch_all(&mut *tx)
            .await
            .map_err(|e| map_sqlx_error("list system_fault channels for cost alert", e))?
        };

        let sev_str = match severity {
            NotificationSeverity::Info => "info",
            NotificationSeverity::Warning => "warning",
            NotificationSeverity::High => "high",
            NotificationSeverity::Critical => "critical",
        };

        let mut outbox_enqueued_count = 0usize;
        for ch in channels {
            let ch_id: Uuid = ch.try_get("id").map_err(|e| map_sqlx_error("ch id", e))?;
            let ch_tenant: Option<Uuid> = ch
                .try_get("tenant_user_id")
                .map_err(|e| map_sqlx_error("ch tuid", e))?;

            // Under member RLS, member can only insert outbox rows where tenant_user_id = self.
            if let Some(p) = principal {
                if p.role != Role::SuperAdmin && ch_tenant != Some(p.user_id.0) {
                    continue;
                }
            }

            let ch_dedupe_key = format!("{dedupe_key}:{ch_id}");
            let res = sqlx::query(
                "INSERT INTO notification_outbox (
                    tenant_user_id, channel_id, event_type, severity,
                    dedupe_key, payload_redacted, status
                 ) VALUES ($1, $2, $3, $4, $5, $6, 'pending')
                 ON CONFLICT (dedupe_key) DO NOTHING
                 RETURNING id",
            )
            .bind(ch_tenant)
            .bind(ch_id)
            .bind(event_type)
            .bind(sev_str)
            .bind(&ch_dedupe_key)
            .bind(&payload)
            .fetch_optional(&mut *tx)
            .await
            .map_err(|e| map_sqlx_error("insert notification_outbox cost alert", e))?;

            if res.is_some() {
                outbox_enqueued_count += 1;
            }
        }

        let actor_uid = principal.map(|p| p.user_id.0);
        let auth_id_type = match principal.map(|p| p.identity_type) {
            Some(AuthIdentityType::ApiToken) => "api_token",
            Some(AuthIdentityType::Cli) => "cli",
            Some(AuthIdentityType::Scheduler) => "scheduler",
            Some(AuthIdentityType::System) | None => "system",
            Some(AuthIdentityType::Session) => "session",
        };
        let entry_point = match principal.map(|p| p.identity_type) {
            Some(AuthIdentityType::ApiToken) => "api_token",
            Some(AuthIdentityType::Cli) => "cli",
            Some(AuthIdentityType::Scheduler) => "scheduler",
            Some(AuthIdentityType::System) | None => "worker",
            Some(AuthIdentityType::Session) => "ui",
        };

        sqlx::query(
            "INSERT INTO audit_logs (
                actor_user_id, beneficiary_user_id, auth_identity_type, entry_point,
                cloud_account_id, action, policy_id, threshold_evidence,
                after_state, request_id, outcome
             ) VALUES ($1, $2, $3, $4, $5, 'cost.alert.triggered', $6, $7, $8, $9, 'succeeded')",
        )
        .bind(actor_uid)
        .bind(tenant_user_id.map(|u| u.0))
        .bind(auth_id_type)
        .bind(entry_point)
        .bind(cloud_account_id.map(|a| a.0))
        .bind(budget_id)
        .bind(json!({
            "dedupe_key": dedupe_key,
            "event_type": event_type,
            "severity": sev_str,
        }))
        .bind(&payload)
        .bind(request_id.map(|r| r.0.as_str()))
        .execute(&mut *tx)
        .await
        .map_err(|e| map_sqlx_error("insert cost.alert.triggered audit", e))?;

        tx.commit()
            .await
            .map_err(|e| map_sqlx_error("commit dispatch_deduped_cost_alert", e))?;

        Ok(Some(DispatchedCostAlert {
            dedupe_key: dedupe_key.to_string(),
            event_type: event_type.to_string(),
            severity,
            budget_id,
            tenant_user_id,
            outbox_enqueued_count,
            payload,
        }))
    }

    // =========================================================================
    // Jobs & Idempotency Helpers (for `/api/v1/cost/*` routes)
    // =========================================================================

    pub async fn create_cost_refresh_job(
        &self,
        principal: &AuthPrincipal,
        request_id: &RequestId,
        account_id: Option<AccountId>,
    ) -> CoreResult<JobId> {
        let mut tx = self.begin_principal_tx(principal).await?;
        let id: Uuid = sqlx::query_scalar(
            "INSERT INTO jobs (
                actor_user_id, cloud_account_id, action_type, trigger_source,
                status, priority_lane, input_ref, request_id, started_at
             ) VALUES ($1, $2, 'cost_refresh', 'api', 'running', 2, $3, $4, now())
             RETURNING id",
        )
        .bind(principal.user_id.0)
        .bind(account_id.map(|a| a.0))
        .bind(json!({"account_id": account_id.map(|a| a.0)}))
        .bind(&request_id.0)
        .fetch_one(&mut *tx)
        .await
        .map_err(|e| map_sqlx_error("create_cost_refresh_job", e))?;
        tx.commit()
            .await
            .map_err(|e| map_sqlx_error("commit create_cost_refresh_job", e))?;
        Ok(JobId(id))
    }

    pub async fn finish_cost_refresh_job(
        &self,
        principal: &AuthPrincipal,
        job_id: JobId,
        state: JobState,
        result: Value,
        error_msg: Option<&str>,
    ) -> CoreResult<()> {
        let status_str = match state {
            JobState::Succeeded => "succeeded",
            JobState::Failed => "failed",
            JobState::Queued => "queued",
            _ => "succeeded",
        };
        let mut tx = self.begin_principal_tx(principal).await?;
        sqlx::query(
            "UPDATE jobs
             SET status = $2,
                 cloud_result = $3,
                 last_error_message = $4,
                 finished_at = CASE WHEN $2 IN ('succeeded', 'failed') THEN now() ELSE NULL END,
                 updated_at = now()
             WHERE id = $1",
        )
        .bind(job_id.0)
        .bind(status_str)
        .bind(result)
        .bind(error_msg)
        .execute(&mut *tx)
        .await
        .map_err(|e| map_sqlx_error("finish_cost_refresh_job", e))?;
        tx.commit()
            .await
            .map_err(|e| map_sqlx_error("commit finish_cost_refresh_job", e))?;
        Ok(())
    }

    pub async fn begin_idempotency(
        &self,
        principal: &AuthPrincipal,
        action_type: &str,
        idempotency_key: &str,
        request_digest: &[u8],
    ) -> CoreResult<CostIdempotencyResolution> {
        let mut tx = self.begin_principal_tx(principal).await?;
        let now = Utc::now();
        let initial_expiry = now + ChronoDuration::hours(24);

        let inserted = sqlx::query(
            "INSERT INTO idempotency_keys (
                actor_user_id, action_type, idempotency_key, request_digest, status, expires_at
             ) VALUES ($1, $2, $3, $4, 'in_progress', $5)
             ON CONFLICT (actor_user_id, action_type, idempotency_key) DO NOTHING
             RETURNING id",
        )
        .bind(principal.user_id.0)
        .bind(action_type)
        .bind(idempotency_key)
        .bind(request_digest)
        .bind(initial_expiry)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| map_sqlx_error("begin_idempotency insert", e))?;

        if inserted.is_some() {
            tx.commit()
                .await
                .map_err(|e| map_sqlx_error("commit begin_idempotency", e))?;
            return Ok(CostIdempotencyResolution::ProceedNew);
        }

        let existing = sqlx::query(
            "SELECT request_digest, status, http_status, response_body, expires_at
             FROM idempotency_keys
             WHERE actor_user_id = $1 AND action_type = $2 AND idempotency_key = $3",
        )
        .bind(principal.user_id.0)
        .bind(action_type)
        .bind(idempotency_key)
        .fetch_one(&mut *tx)
        .await
        .map_err(|e| map_sqlx_error("begin_idempotency select", e))?;

        let stored_digest: Vec<u8> = existing
            .try_get("request_digest")
            .map_err(|e| map_sqlx_error("dig", e))?;
        let status: String = existing
            .try_get("status")
            .map_err(|e| map_sqlx_error("st", e))?;
        let expires_at: DateTime<Utc> = existing
            .try_get("expires_at")
            .map_err(|e| map_sqlx_error("exp", e))?;

        if expires_at <= now {
            sqlx::query(
                "UPDATE idempotency_keys
                 SET request_digest = $4, status = 'in_progress', http_status = NULL,
                     response_body = NULL, terminal_at = NULL, expires_at = $5
                 WHERE actor_user_id = $1 AND action_type = $2 AND idempotency_key = $3",
            )
            .bind(principal.user_id.0)
            .bind(action_type)
            .bind(idempotency_key)
            .bind(request_digest)
            .bind(initial_expiry)
            .execute(&mut *tx)
            .await
            .map_err(|e| map_sqlx_error("refresh expired idempotency", e))?;
            tx.commit().await.ok();
            return Ok(CostIdempotencyResolution::ProceedNew);
        }

        if stored_digest != request_digest {
            tx.commit().await.ok();
            return Ok(CostIdempotencyResolution::ConflictDigestMismatch);
        }

        if status == "terminal" {
            let http_status: i32 = existing
                .try_get::<Option<i32>, _>("http_status")
                .unwrap_or(Some(200))
                .unwrap_or(200);
            let response_body: Value = existing
                .try_get::<Option<Value>, _>("response_body")
                .unwrap_or(Some(Value::Null))
                .unwrap_or(Value::Null);
            tx.commit().await.ok();
            return Ok(CostIdempotencyResolution::Replay {
                http_status: http_status as u16,
                response_body,
            });
        }

        tx.commit().await.ok();
        Ok(CostIdempotencyResolution::ConflictInProgress)
    }

    pub async fn complete_idempotency(
        &self,
        principal: &AuthPrincipal,
        action_type: &str,
        idempotency_key: &str,
        http_status: u16,
        response_body: &Value,
    ) -> CoreResult<()> {
        let mut tx = self.begin_principal_tx(principal).await?;
        let now = Utc::now();
        let expires_at = now + ChronoDuration::hours(24);
        sqlx::query(
            "UPDATE idempotency_keys
             SET status = 'terminal',
                 http_status = $4,
                 response_body = $5,
                 terminal_at = $6,
                 expires_at = $7
             WHERE actor_user_id = $1 AND action_type = $2 AND idempotency_key = $3",
        )
        .bind(principal.user_id.0)
        .bind(action_type)
        .bind(idempotency_key)
        .bind(i32::from(http_status))
        .bind(response_body)
        .bind(now)
        .bind(expires_at)
        .execute(&mut *tx)
        .await
        .map_err(|e| map_sqlx_error("complete_idempotency", e))?;
        tx.commit()
            .await
            .map_err(|e| map_sqlx_error("commit complete_idempotency", e))?;
        Ok(())
    }

    pub async fn fail_idempotency(
        &self,
        principal: &AuthPrincipal,
        action_type: &str,
        idempotency_key: &str,
    ) -> CoreResult<()> {
        let mut tx = self.begin_principal_tx(principal).await?;
        sqlx::query(
            "DELETE FROM idempotency_keys
             WHERE actor_user_id = $1 AND action_type = $2 AND idempotency_key = $3
               AND status = 'in_progress'",
        )
        .bind(principal.user_id.0)
        .bind(action_type)
        .bind(idempotency_key)
        .execute(&mut *tx)
        .await
        .map_err(|e| map_sqlx_error("fail_idempotency", e))?;
        tx.commit().await.ok();
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    async fn insert_audit_in_tx(
        tx: &mut Transaction<'_, Postgres>,
        principal: &AuthPrincipal,
        beneficiary_user_id: Option<UserId>,
        cloud_account_id: Option<AccountId>,
        action: &str,
        policy_id: Option<Uuid>,
        threshold_evidence: Option<Value>,
        before_state: Option<Value>,
        after_state: Option<Value>,
        request_id: &RequestId,
        source_ip: Option<IpAddr>,
    ) -> CoreResult<()> {
        let (auth_identity_type, entry_point) = match principal.identity_type {
            AuthIdentityType::Session => ("session", "ui"),
            AuthIdentityType::ApiToken => ("api_token", "api_token"),
            AuthIdentityType::Cli => ("cli", "cli"),
            AuthIdentityType::Scheduler => ("scheduler", "scheduler"),
            AuthIdentityType::System => ("system", "worker"),
        };
        let ip_net = source_ip.map(ipnet::IpNet::from);

        sqlx::query(
            "INSERT INTO audit_logs (
                actor_user_id, beneficiary_user_id, auth_identity_type, source_ip, entry_point,
                cloud_account_id, action, policy_id, threshold_evidence, before_state, after_state,
                request_id, outcome
             ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, 'succeeded')",
        )
        .bind(principal.user_id.0)
        .bind(beneficiary_user_id.map(|u| u.0))
        .bind(auth_identity_type)
        .bind(ip_net)
        .bind(entry_point)
        .bind(cloud_account_id.map(|a| a.0))
        .bind(action)
        .bind(policy_id)
        .bind(threshold_evidence)
        .bind(before_state)
        .bind(after_state)
        .bind(&request_id.0)
        .execute(&mut **tx)
        .await
        .map_err(|e| map_sqlx_error("insert audit_logs", e))?;
        Ok(())
    }
}

#[async_trait]
impl CostRepo for D22Repo {
    async fn list_cost_snapshots(
        &self,
        principal: &AuthPrincipal,
        account_id: AccountId,
    ) -> CoreResult<Vec<CostSnapshotEntity>> {
        let mut tx = self.begin_principal_tx(principal).await?;
        let rows = sqlx::query(
            "SELECT
                cloud_account_id, payer_account_id, region, service_name,
                period_start, period_end, granularity, amount, currency::text AS currency_text,
                data_status, cost_source, fetched_at
             FROM cost_snapshots
             WHERE cloud_account_id = $1
             ORDER BY period_start DESC, service_name ASC",
        )
        .bind(account_id.0)
        .fetch_all(&mut *tx)
        .await
        .map_err(|e| map_sqlx_error("list_cost_snapshots", e))?;
        tx.commit()
            .await
            .map_err(|e| map_sqlx_error("commit list_cost_snapshots", e))?;

        let mut out = Vec::with_capacity(rows.len());
        for row in rows {
            let acc = AccountId(
                row.try_get("cloud_account_id")
                    .map_err(|e| map_sqlx_error("acc", e))?,
            );
            let payer: Option<String> = row
                .try_get("payer_account_id")
                .map_err(|e| map_sqlx_error("payer", e))?;
            let region: String = row
                .try_get("region")
                .map_err(|e| map_sqlx_error("region", e))?;
            let service_name: String = row
                .try_get("service_name")
                .map_err(|e| map_sqlx_error("svc", e))?;
            let period_start: NaiveDate = row
                .try_get("period_start")
                .map_err(|e| map_sqlx_error("ps", e))?;
            let period_end: NaiveDate = row
                .try_get("period_end")
                .map_err(|e| map_sqlx_error("pe", e))?;
            let granularity: String = row
                .try_get("granularity")
                .map_err(|e| map_sqlx_error("gran", e))?;
            let amount_dec: Option<rust_decimal::Decimal> = row
                .try_get("amount")
                .map_err(|e| map_sqlx_error("amt", e))?;
            let currency_text: String = row
                .try_get("currency_text")
                .map_err(|e| map_sqlx_error("cur", e))?;
            let data_status_raw: String = row
                .try_get("data_status")
                .map_err(|e| map_sqlx_error("ds", e))?;
            let cost_source: String = row
                .try_get("cost_source")
                .map_err(|e| map_sqlx_error("cs", e))?;
            let fetched_at: DateTime<Utc> = row
                .try_get("fetched_at")
                .map_err(|e| map_sqlx_error("fa", e))?;

            out.push(CostSnapshotEntity {
                cloud_account_id: acc,
                payer_account_id: payer.map(AwsAccountId),
                region,
                service_name,
                period_start,
                period_end,
                granularity,
                amount: decode_money_opt(amount_dec, &currency_text)?,
                data_status: parse_cost_status(&data_status_raw)?,
                cost_source,
                fetched_at,
            });
        }
        Ok(out)
    }

    async fn list_credits(
        &self,
        principal: &AuthPrincipal,
        account_id: AccountId,
    ) -> CoreResult<Vec<CreditBalanceEntity>> {
        let mut tx = self.begin_principal_tx(principal).await?;
        let rows = sqlx::query(
            "SELECT
                cloud_account_id, payer_account_id, credit_source_id, credit_name,
                balance_type, remaining_amount, currency::text AS currency_text,
                is_shared, expires_at, data_status, fetched_at
             FROM credit_balances
             WHERE cloud_account_id = $1
             ORDER BY expires_at ASC NULLS LAST, credit_source_id ASC",
        )
        .bind(account_id.0)
        .fetch_all(&mut *tx)
        .await
        .map_err(|e| map_sqlx_error("list_credits", e))?;
        tx.commit()
            .await
            .map_err(|e| map_sqlx_error("commit list_credits", e))?;

        let mut out = Vec::with_capacity(rows.len());
        for row in rows {
            let acc = AccountId(
                row.try_get("cloud_account_id")
                    .map_err(|e| map_sqlx_error("acc", e))?,
            );
            let payer: String = row
                .try_get("payer_account_id")
                .map_err(|e| map_sqlx_error("payer", e))?;
            let credit_source_id: String = row
                .try_get("credit_source_id")
                .map_err(|e| map_sqlx_error("csid", e))?;
            let credit_name: String = row
                .try_get("credit_name")
                .map_err(|e| map_sqlx_error("cname", e))?;
            let balance_type: String = row
                .try_get("balance_type")
                .map_err(|e| map_sqlx_error("bt", e))?;
            let rem_dec: Option<rust_decimal::Decimal> = row
                .try_get("remaining_amount")
                .map_err(|e| map_sqlx_error("rem", e))?;
            let currency_text: String = row
                .try_get("currency_text")
                .map_err(|e| map_sqlx_error("cur", e))?;
            let is_shared: bool = row
                .try_get("is_shared")
                .map_err(|e| map_sqlx_error("shared", e))?;
            let expires_at: Option<DateTime<Utc>> = row
                .try_get("expires_at")
                .map_err(|e| map_sqlx_error("exp", e))?;
            let data_status_raw: String = row
                .try_get("data_status")
                .map_err(|e| map_sqlx_error("ds", e))?;
            let fetched_at: DateTime<Utc> = row
                .try_get("fetched_at")
                .map_err(|e| map_sqlx_error("fa", e))?;

            out.push(CreditBalanceEntity {
                cloud_account_id: acc,
                payer_account_id: AwsAccountId(payer),
                credit_source_id,
                credit_name,
                balance_type,
                remaining_amount: decode_money_opt(rem_dec, &currency_text)?,
                is_shared,
                expires_at,
                data_status: parse_cost_status(&data_status_raw)?,
                fetched_at,
            });
        }
        Ok(out)
    }
}
