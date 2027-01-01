//! Task C03: User quotas, counters, and reservations repository (`ID-03`).
//!
//! Provides PostgreSQL 17 forced-RLS transactional primitives with row-level locking
//! (`SELECT ... FOR UPDATE`), UTC daily/monthly counter rollover, atomic quota
//! reservations, partial release / reconciling_unknown state transitions, and
//! per-currency cost/budget ledger queries.

use async_trait::async_trait;
use chrono::{DateTime, Datelike, Duration as ChronoDuration, NaiveDate, Utc};
use cp_core::{
    AccountId, AuthIdentityType, AuthPrincipal, CoreError, CoreResult, Currency, ErrorCode, Money,
    QuotaRepo, QuotaReservationId, UserId, UserQuota, UserQuotaCounter,
};
use rust_decimal::Decimal;
use serde::{Deserialize, Serialize};
pub use sqlx::PgPool;
use sqlx::{Postgres, Row, Transaction};
use std::collections::BTreeMap;
use uuid::Uuid;

use crate::db::{begin_rls_tx, begin_worker_tx, DbContext};

#[derive(Clone, Debug)]
pub struct C03Repo {
    pool: PgPool,
    system_pool: Option<PgPool>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UserQuotaSubjectRow {
    pub user_id: UserId,
    pub status: String,
    pub expires_at: Option<DateTime<Utc>>,
    pub deleted_at: Option<DateTime<Utc>>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UserGrantScopeRow {
    pub cloud_account_id: AccountId,
    pub status: String,
    pub expires_at: Option<DateTime<Utc>>,
    pub allowed_actions: Vec<String>,
    pub allowed_regions: Option<Vec<String>>,
    pub allowed_bundles: Option<Vec<String>>,
    pub allowed_blueprints: Option<Vec<String>>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuotaReservationRow {
    pub id: QuotaReservationId,
    pub tenant_user_id: UserId,
    pub cloud_account_id: Option<AccountId>,
    pub idempotency_key: String,
    pub action_type: String,
    pub instances_delta: i32,
    pub daily_creates_delta: i32,
    pub daily_ip_rotations_delta: i32,
    pub ddns_bindings_delta: i32,
    pub cost_delta: Decimal,
    pub cost_currency: Currency,
    pub quota_date_utc: NaiveDate,
    pub quota_month_utc: NaiveDate,
    pub status: String,
    pub created_at: DateTime<Utc>,
    pub resolved_at: Option<DateTime<Utc>>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CurrencyCostAggregateRow {
    pub currency: Currency,
    pub alloc_billed: Decimal,
    pub alloc_estimated_total: Decimal,
    pub alloc_unbilled_estimated: Decimal,
    pub cost_budget_limit: Option<Decimal>,
    pub cost_budget_incurred: Option<Decimal>,
    pub cost_budget_committed_estimate: Decimal,
    pub cost_budget_pause_limit: Option<Decimal>,
    pub reservations_committed: Decimal,
    pub reservations_reserved: Decimal,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PauseBudgetCheckRow {
    pub budget_id: Uuid,
    pub scope_type: String,
    pub currency: Currency,
    pub monthly_limit: Decimal,
    pub actual_spend: Decimal,
    pub committed_estimate: Decimal,
    pub reservations_reserved: Decimal,
}

#[derive(Clone, Debug)]
pub struct QuotaSummarySnapshot {
    pub user_exists: bool,
    pub user_status: String,
    pub user_expires_at: Option<DateTime<Utc>>,
    pub quota: Option<UserQuota>,
    pub counter: Option<UserQuotaCounter>,
    pub active_account_ids: Vec<AccountId>,
    pub today_daily_creates_reserved: i32,
    pub today_daily_ip_rotations_reserved: i32,
    pub monthly_traffic_used_bytes: i64,
    pub currency_aggregates: Vec<CurrencyCostAggregateRow>,
    pub now: DateTime<Utc>,
}

#[derive(Clone, Debug, Default)]
pub struct UpdateUserQuotaDbParams {
    pub allowed_account_ids: Option<Vec<AccountId>>,
    pub allowed_regions: Option<Option<Vec<String>>>,
    pub allowed_bundles: Option<Option<Vec<String>>>,
    pub allowed_blueprints: Option<Option<Vec<String>>>,
    pub max_instances: Option<i32>,
    pub max_daily_creates: Option<i32>,
    pub monthly_traffic_bytes: Option<Option<i64>>,
    pub monthly_cost_limit: Option<Option<Money>>,
    pub max_bundle_price: Option<Option<Money>>,
    pub max_daily_ip_rotations: Option<i32>,
    pub max_ddns_bindings: Option<i32>,
    pub can_destroy: Option<bool>,
    pub can_auto_destroy: Option<bool>,
    pub valid_until: Option<Option<DateTime<Utc>>>,
}

#[derive(Clone, Debug)]
pub struct InsertQuotaReservationParams {
    pub tenant_user_id: UserId,
    pub cloud_account_id: Option<AccountId>,
    pub idempotency_key: String,
    pub action_type: String,
    pub instances_delta: i32,
    pub daily_creates_delta: i32,
    pub daily_ip_rotations_delta: i32,
    pub ddns_bindings_delta: i32,
    pub cost_delta: Decimal,
    pub cost_currency: Currency,
    pub quota_date_utc: NaiveDate,
    pub quota_month_utc: NaiveDate,
}

#[derive(Clone, Debug)]
pub enum ReservationResolutionInput {
    CommitAll,
    ReleaseAll,
    Partial {
        succeeded_instances: i32,
        failed_instances: i32,
        unknown_instances: i32,
        succeeded_daily_creates: i32,
        failed_daily_creates: i32,
        unknown_daily_creates: i32,
        succeeded_daily_ip_rotations: i32,
        failed_daily_ip_rotations: i32,
        unknown_daily_ip_rotations: i32,
        succeeded_ddns_bindings: i32,
        failed_ddns_bindings: i32,
        unknown_ddns_bindings: i32,
        succeeded_cost: Decimal,
        failed_cost: Decimal,
        unknown_cost: Decimal,
    },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DbIdempotencyOutcome {
    ProceedNew,
    Replay {
        http_status: i32,
        response_body: serde_json::Value,
    },
    InProgress,
}

pub struct LockedReservationTx<'a> {
    pub tx: Transaction<'a, Postgres>,
    pub subject: Option<UserQuotaSubjectRow>,
    pub quota: Option<UserQuota>,
    pub counter: UserQuotaCounter,
    pub grant: Option<UserGrantScopeRow>,
    pub existing_reservation: Option<QuotaReservationRow>,
    pub monthly_traffic_used_bytes: i64,
    pub currency_aggregate: CurrencyCostAggregateRow,
    pub currency_aggregates: Vec<CurrencyCostAggregateRow>,
    pub pause_budgets: Vec<PauseBudgetCheckRow>,
    pub today_utc: NaiveDate,
    pub month_utc: NaiveDate,
}

#[must_use]
pub fn db_context_for_principal(principal: &AuthPrincipal) -> DbContext {
    if matches!(
        principal.identity_type,
        AuthIdentityType::System | AuthIdentityType::Scheduler
    ) {
        DbContext::worker_scope()
    } else {
        DbContext::for_principal(principal)
    }
}

#[must_use]
pub fn utc_month_start(date: NaiveDate) -> NaiveDate {
    NaiveDate::from_ymd_opt(date.year(), date.month(), 1).expect("valid UTC month start")
}

fn next_utc_month_start_date(month_start: NaiveDate) -> NaiveDate {
    let (year, month) = if month_start.month() == 12 {
        (month_start.year() + 1, 1)
    } else {
        (month_start.year(), month_start.month() + 1)
    };
    NaiveDate::from_ymd_opt(year, month, 1).expect("valid next UTC month start")
}

fn is_instance_creation_action(action_type: &str) -> bool {
    matches!(
        action_type,
        "create_instance" | "restore_snapshot" | "clone_instance"
    )
}

fn db_err(context: &str, err: sqlx::Error) -> CoreError {
    CoreError::new(ErrorCode::DatabaseError, format!("{context}: {err}"))
}

fn parse_currency(raw: &str) -> CoreResult<Currency> {
    Currency::parse(raw.trim())
}

fn decode_user_quota_row(row: &sqlx::postgres::PgRow) -> CoreResult<UserQuota> {
    let cost_currency_raw: String = row
        .try_get("cost_currency_text")
        .map_err(|e| db_err("decode cost_currency", e))?;
    let cost_currency = parse_currency(&cost_currency_raw)?;

    let monthly_cost_limit: Option<Decimal> = row
        .try_get("monthly_cost_limit")
        .map_err(|e| db_err("decode monthly_cost_limit", e))?;
    let max_bundle_price: Option<Decimal> = row
        .try_get("max_bundle_price")
        .map_err(|e| db_err("decode max_bundle_price", e))?;

    Ok(UserQuota {
        tenant_user_id: UserId::from(
            row.try_get::<Uuid, _>("tenant_user_id")
                .map_err(|e| db_err("decode tenant_user_id", e))?,
        ),
        allowed_regions: row
            .try_get("allowed_regions")
            .map_err(|e| db_err("decode allowed_regions", e))?,
        allowed_bundles: row
            .try_get("allowed_bundles")
            .map_err(|e| db_err("decode allowed_bundles", e))?,
        allowed_blueprints: row
            .try_get("allowed_blueprints")
            .map_err(|e| db_err("decode allowed_blueprints", e))?,
        max_instances: row
            .try_get("max_instances")
            .map_err(|e| db_err("decode max_instances", e))?,
        max_daily_creates: row
            .try_get("max_daily_creates")
            .map_err(|e| db_err("decode max_daily_creates", e))?,
        monthly_traffic_bytes: row
            .try_get("monthly_traffic_bytes")
            .map_err(|e| db_err("decode monthly_traffic_bytes", e))?,
        monthly_cost_limit: monthly_cost_limit
            .map(|d| Money::from_decimal(d, cost_currency))
            .transpose()?,
        max_bundle_price: max_bundle_price
            .map(|d| Money::from_decimal(d, cost_currency))
            .transpose()?,
        max_daily_ip_rotations: row
            .try_get("max_daily_ip_rotations")
            .map_err(|e| db_err("decode max_daily_ip_rotations", e))?,
        max_ddns_bindings: row
            .try_get("max_ddns_bindings")
            .map_err(|e| db_err("decode max_ddns_bindings", e))?,
        can_destroy: row
            .try_get("can_destroy")
            .map_err(|e| db_err("decode can_destroy", e))?,
        can_auto_destroy: row
            .try_get("can_auto_destroy")
            .map_err(|e| db_err("decode can_auto_destroy", e))?,
        valid_until: row
            .try_get("valid_until")
            .map_err(|e| db_err("decode valid_until", e))?,
        version: row
            .try_get("version")
            .map_err(|e| db_err("decode version", e))?,
    })
}

fn decode_user_quota_counter_row(row: &sqlx::postgres::PgRow) -> CoreResult<UserQuotaCounter> {
    let budget_currency_raw: String = row
        .try_get("budget_currency_text")
        .map_err(|e| db_err("decode budget_currency", e))?;
    let budget_currency = parse_currency(&budget_currency_raw)?;
    let committed_dec: Decimal = row
        .try_get("monthly_cost_committed")
        .map_err(|e| db_err("decode monthly_cost_committed", e))?;
    let reserved_dec: Decimal = row
        .try_get("monthly_cost_reserved")
        .map_err(|e| db_err("decode monthly_cost_reserved", e))?;

    Ok(UserQuotaCounter {
        tenant_user_id: UserId::from(
            row.try_get::<Uuid, _>("tenant_user_id")
                .map_err(|e| db_err("decode tenant_user_id", e))?,
        ),
        active_instances_count: row
            .try_get("active_instances_count")
            .map_err(|e| db_err("decode active_instances_count", e))?,
        reserved_instances_count: row
            .try_get("reserved_instances_count")
            .map_err(|e| db_err("decode reserved_instances_count", e))?,
        daily_create_utc_date: row
            .try_get("daily_create_utc_date")
            .map_err(|e| db_err("decode daily_create_utc_date", e))?,
        daily_creates_used: row
            .try_get("daily_creates_used")
            .map_err(|e| db_err("decode daily_creates_used", e))?,
        daily_creates_reserved: row
            .try_get("daily_creates_reserved")
            .map_err(|e| db_err("decode daily_creates_reserved", e))?,
        daily_ip_rot_utc_date: row
            .try_get("daily_ip_rot_utc_date")
            .map_err(|e| db_err("decode daily_ip_rot_utc_date", e))?,
        daily_ip_rotations_used: row
            .try_get("daily_ip_rotations_used")
            .map_err(|e| db_err("decode daily_ip_rotations_used", e))?,
        daily_ip_rotations_reserved: row
            .try_get("daily_ip_rotations_reserved")
            .map_err(|e| db_err("decode daily_ip_rotations_reserved", e))?,
        ddns_bindings_used: row
            .try_get("ddns_bindings_used")
            .map_err(|e| db_err("decode ddns_bindings_used", e))?,
        ddns_bindings_reserved: row
            .try_get("ddns_bindings_reserved")
            .map_err(|e| db_err("decode ddns_bindings_reserved", e))?,
        budget_month: row
            .try_get("budget_month")
            .map_err(|e| db_err("decode budget_month", e))?,
        budget_currency,
        monthly_cost_committed: Money::from_decimal(committed_dec, budget_currency)?,
        monthly_cost_reserved: Money::from_decimal(reserved_dec, budget_currency)?,
    })
}

fn decode_reservation_row(row: &sqlx::postgres::PgRow) -> CoreResult<QuotaReservationRow> {
    let currency_raw: String = row
        .try_get("cost_currency_text")
        .map_err(|e| db_err("decode reservation cost_currency", e))?;
    let cost_currency = parse_currency(&currency_raw)?;
    let cloud_account_id: Option<Uuid> = row
        .try_get("cloud_account_id")
        .map_err(|e| db_err("decode reservation cloud_account_id", e))?;

    Ok(QuotaReservationRow {
        id: QuotaReservationId::from(
            row.try_get::<Uuid, _>("id")
                .map_err(|e| db_err("decode reservation id", e))?,
        ),
        tenant_user_id: UserId::from(
            row.try_get::<Uuid, _>("tenant_user_id")
                .map_err(|e| db_err("decode reservation tenant_user_id", e))?,
        ),
        cloud_account_id: cloud_account_id.map(AccountId::from),
        idempotency_key: row
            .try_get("idempotency_key")
            .map_err(|e| db_err("decode reservation idempotency_key", e))?,
        action_type: row
            .try_get("action_type")
            .map_err(|e| db_err("decode reservation action_type", e))?,
        instances_delta: row
            .try_get("instances_delta")
            .map_err(|e| db_err("decode reservation instances_delta", e))?,
        daily_creates_delta: row
            .try_get("daily_creates_delta")
            .map_err(|e| db_err("decode reservation daily_creates_delta", e))?,
        daily_ip_rotations_delta: row
            .try_get("daily_ip_rotations_delta")
            .map_err(|e| db_err("decode reservation daily_ip_rotations_delta", e))?,
        ddns_bindings_delta: row
            .try_get("ddns_bindings_delta")
            .map_err(|e| db_err("decode reservation ddns_bindings_delta", e))?,
        cost_delta: row
            .try_get("cost_delta")
            .map_err(|e| db_err("decode reservation cost_delta", e))?,
        cost_currency,
        quota_date_utc: row
            .try_get("quota_date_utc")
            .map_err(|e| db_err("decode reservation quota_date_utc", e))?,
        quota_month_utc: row
            .try_get("quota_month_utc")
            .map_err(|e| db_err("decode reservation quota_month_utc", e))?,
        status: row
            .try_get("status")
            .map_err(|e| db_err("decode reservation status", e))?,
        created_at: row
            .try_get("created_at")
            .map_err(|e| db_err("decode reservation created_at", e))?,
        resolved_at: row
            .try_get("resolved_at")
            .map_err(|e| db_err("decode reservation resolved_at", e))?,
    })
}

async fn load_user_quota_in_tx(
    tx: &mut Transaction<'_, Postgres>,
    user_id: UserId,
) -> CoreResult<Option<UserQuota>> {
    let row = sqlx::query(
        "SELECT tenant_user_id, allowed_regions, allowed_bundles, allowed_blueprints, \
                max_instances, max_daily_creates, monthly_traffic_bytes, \
                monthly_cost_limit, cost_currency::text AS cost_currency_text, \
                max_bundle_price, max_daily_ip_rotations, max_ddns_bindings, \
                can_destroy, can_auto_destroy, valid_until, version \
         FROM user_quotas \
         WHERE tenant_user_id = $1",
    )
    .bind(user_id.0)
    .fetch_optional(&mut **tx)
    .await
    .map_err(|e| db_err("query user_quotas", e))?;

    row.as_ref().map(decode_user_quota_row).transpose()
}

async fn load_user_counters_in_tx(
    tx: &mut Transaction<'_, Postgres>,
    user_id: UserId,
    for_update: bool,
) -> CoreResult<Option<UserQuotaCounter>> {
    let sql = if for_update {
        "SELECT tenant_user_id, active_instances_count, reserved_instances_count, \
                daily_create_utc_date, daily_creates_used, daily_creates_reserved, \
                daily_ip_rot_utc_date, daily_ip_rotations_used, daily_ip_rotations_reserved, \
                ddns_bindings_used, ddns_bindings_reserved, \
                budget_month, budget_currency::text AS budget_currency_text, \
                monthly_cost_committed, monthly_cost_reserved \
         FROM user_quota_counters \
         WHERE tenant_user_id = $1 \
         FOR UPDATE"
    } else {
        "SELECT tenant_user_id, active_instances_count, reserved_instances_count, \
                daily_create_utc_date, daily_creates_used, daily_creates_reserved, \
                daily_ip_rot_utc_date, daily_ip_rotations_used, daily_ip_rotations_reserved, \
                ddns_bindings_used, ddns_bindings_reserved, \
                budget_month, budget_currency::text AS budget_currency_text, \
                monthly_cost_committed, monthly_cost_reserved \
         FROM user_quota_counters \
         WHERE tenant_user_id = $1"
    };

    let row = sqlx::query(sql)
        .bind(user_id.0)
        .fetch_optional(&mut **tx)
        .await
        .map_err(|e| db_err("query user_quota_counters", e))?;

    row.as_ref().map(decode_user_quota_counter_row).transpose()
}

async fn ensure_counters_row_and_lock(
    tx: &mut Transaction<'_, Postgres>,
    user_id: UserId,
    today_utc: NaiveDate,
    month_utc: NaiveDate,
    default_currency: Currency,
) -> CoreResult<UserQuotaCounter> {
    sqlx::query(
        "INSERT INTO user_quota_counters ( \
            tenant_user_id, daily_create_utc_date, daily_ip_rot_utc_date, \
            budget_month, budget_currency \
         ) VALUES ($1, $2, $2, $3, $4) \
         ON CONFLICT (tenant_user_id) DO NOTHING",
    )
    .bind(user_id.0)
    .bind(today_utc)
    .bind(month_utc)
    .bind(default_currency.as_str())
    .execute(&mut **tx)
    .await
    .map_err(|e| db_err("ensure user_quota_counters row", e))?;

    load_user_counters_in_tx(tx, user_id, true)
        .await?
        .ok_or_else(|| {
            CoreError::new(
                ErrorCode::DatabaseError,
                "user_quota_counters row missing after insert",
            )
        })
}

async fn load_active_in_flight_daily_reserved(
    tx: &mut Transaction<'_, Postgres>,
    user_id: UserId,
    today_utc: NaiveDate,
) -> CoreResult<(i32, i32)> {
    let row = sqlx::query(
        "SELECT \
            COALESCE(SUM(daily_creates_delta), 0)::integer AS daily_creates_res, \
            COALESCE(SUM(daily_ip_rotations_delta), 0)::integer AS daily_ip_rot_res \
         FROM quota_reservations \
         WHERE tenant_user_id = $1 \
           AND quota_date_utc = $2 \
           AND status IN ('reserved', 'reconciling_unknown')",
    )
    .bind(user_id.0)
    .bind(today_utc)
    .fetch_one(&mut **tx)
    .await
    .map_err(|e| db_err("query in-flight daily reserved", e))?;

    let creates: i32 = row
        .try_get("daily_creates_res")
        .map_err(|e| db_err("decode daily_creates_res", e))?;
    let ip_rots: i32 = row
        .try_get("daily_ip_rot_res")
        .map_err(|e| db_err("decode daily_ip_rot_res", e))?;
    Ok((creates, ip_rots))
}

async fn load_active_in_flight_monthly_cost_reserved(
    tx: &mut Transaction<'_, Postgres>,
    user_id: UserId,
    month_utc: NaiveDate,
    currency: Currency,
) -> CoreResult<Decimal> {
    let row = sqlx::query(
        "SELECT COALESCE(SUM(cost_delta), 0) AS reserved_cost \
         FROM quota_reservations \
         WHERE tenant_user_id = $1 \
           AND quota_month_utc = $2 \
           AND cost_currency = $3 \
           AND status IN ('reserved', 'reconciling_unknown')",
    )
    .bind(user_id.0)
    .bind(month_utc)
    .bind(currency.as_str())
    .fetch_one(&mut **tx)
    .await
    .map_err(|e| db_err("query in-flight monthly cost reserved", e))?;

    row.try_get("reserved_cost")
        .map_err(|e| db_err("decode reserved_cost", e))
}

async fn apply_utc_counter_rollover(
    tx: &mut Transaction<'_, Postgres>,
    counter: &mut UserQuotaCounter,
    today_utc: NaiveDate,
    month_utc: NaiveDate,
    target_currency: Currency,
) -> CoreResult<()> {
    let need_day_create_rollover = counter.daily_create_utc_date < today_utc;
    let need_day_ip_rollover = counter.daily_ip_rot_utc_date < today_utc;
    if need_day_create_rollover || need_day_ip_rollover {
        let (today_creates_res, today_ip_res) =
            load_active_in_flight_daily_reserved(tx, counter.tenant_user_id, today_utc).await?;
        if need_day_create_rollover {
            counter.daily_create_utc_date = today_utc;
            counter.daily_creates_used = 0;
            counter.daily_creates_reserved = today_creates_res;
        }
        if need_day_ip_rollover {
            counter.daily_ip_rot_utc_date = today_utc;
            counter.daily_ip_rotations_used = 0;
            counter.daily_ip_rotations_reserved = today_ip_res;
        }
    }

    if counter.budget_month < month_utc || counter.budget_currency != target_currency {
        let committed_for_target: Decimal = sqlx::query_scalar(
            "SELECT COALESCE(SUM(cost_delta), 0) \
             FROM quota_reservations \
             WHERE tenant_user_id = $1 \
               AND quota_month_utc = $2 \
               AND cost_currency = $3 \
               AND status IN ('committed', 'partially_released')",
        )
        .bind(counter.tenant_user_id.0)
        .bind(month_utc)
        .bind(target_currency.as_str())
        .fetch_one(&mut **tx)
        .await
        .map_err(|e| db_err("query committed cost on month/currency rollover", e))?;

        let reserved_for_target = load_active_in_flight_monthly_cost_reserved(
            tx,
            counter.tenant_user_id,
            month_utc,
            target_currency,
        )
        .await?;

        counter.budget_month = month_utc;
        counter.budget_currency = target_currency;
        counter.monthly_cost_committed =
            Money::from_decimal(committed_for_target, target_currency)?;
        counter.monthly_cost_reserved = Money::from_decimal(reserved_for_target, target_currency)?;
    }

    Ok(())
}

async fn load_monthly_traffic_used_bytes(
    tx: &mut Transaction<'_, Postgres>,
    user_id: UserId,
    month_utc: NaiveDate,
) -> CoreResult<i64> {
    let bytes: i64 = sqlx::query_scalar(
        "SELECT COALESCE(SUM(bytes_total), 0)::bigint \
         FROM traffic_rollups_monthly \
         WHERE tenant_user_id = $1 AND billing_period_month = $2",
    )
    .bind(user_id.0)
    .bind(month_utc)
    .fetch_one(&mut **tx)
    .await
    .map_err(|e| db_err("query traffic_rollups_monthly", e))?;
    Ok(bytes)
}

async fn load_currency_cost_aggregates(
    tx: &mut Transaction<'_, Postgres>,
    user_id: UserId,
    month_utc: NaiveDate,
    primary_currency: Currency,
) -> CoreResult<Vec<CurrencyCostAggregateRow>> {
    let mut map: BTreeMap<Currency, CurrencyCostAggregateRow> = BTreeMap::new();
    let empty_row = |c: Currency| CurrencyCostAggregateRow {
        currency: c,
        alloc_billed: Decimal::ZERO,
        alloc_estimated_total: Decimal::ZERO,
        alloc_unbilled_estimated: Decimal::ZERO,
        cost_budget_limit: None,
        cost_budget_incurred: None,
        cost_budget_committed_estimate: Decimal::ZERO,
        cost_budget_pause_limit: None,
        reservations_committed: Decimal::ZERO,
        reservations_reserved: Decimal::ZERO,
    };
    map.insert(primary_currency, empty_row(primary_currency));

    let alloc_rows = sqlx::query(
        "WITH per_instance AS ( \
            SELECT \
                currency::text AS currency_text, \
                COALESCE(instance_id, id) AS group_key, \
                COALESCE(SUM(CASE WHEN NOT is_estimated THEN COALESCE(allocated_amount, 0) ELSE 0 END), 0) AS inst_billed, \
                COALESCE(SUM(CASE WHEN is_estimated THEN COALESCE(allocated_amount, 0) ELSE 0 END), 0) AS inst_est \
            FROM user_cost_allocations \
            WHERE tenant_user_id = $1 AND billing_period_month = $2 \
            GROUP BY currency::text, COALESCE(instance_id, id) \
         ) \
         SELECT \
            currency_text, \
            COALESCE(SUM(inst_billed), 0) AS alloc_billed, \
            COALESCE(SUM(inst_est), 0) AS alloc_est_total, \
            COALESCE(SUM(GREATEST(0, inst_est - inst_billed)), 0) AS alloc_unbilled_est \
         FROM per_instance \
         GROUP BY currency_text",
    )
    .bind(user_id.0)
    .bind(month_utc)
    .fetch_all(&mut **tx)
    .await
    .map_err(|e| db_err("query user_cost_allocations", e))?;

    for row in alloc_rows {
        let cur_raw: String = row
            .try_get("currency_text")
            .map_err(|e| db_err("decode alloc currency", e))?;
        let cur = parse_currency(&cur_raw)?;
        let entry = map.entry(cur).or_insert_with(|| empty_row(cur));
        entry.alloc_billed = row
            .try_get("alloc_billed")
            .map_err(|e| db_err("decode alloc_billed", e))?;
        entry.alloc_estimated_total = row
            .try_get("alloc_est_total")
            .map_err(|e| db_err("decode alloc_est_total", e))?;
        entry.alloc_unbilled_estimated = row
            .try_get("alloc_unbilled_est")
            .map_err(|e| db_err("decode alloc_unbilled_est", e))?;
    }

    let budget_rows = sqlx::query(
        "SELECT currency::text AS currency_text, monthly_limit, incurred_amount, committed_estimate_amount, \
                pause_create_on_exceed \
         FROM cost_budgets \
         WHERE scope_type = 'user' AND tenant_user_id = $1 AND billing_period_month = $2",
    )
    .bind(user_id.0)
    .bind(month_utc)
    .fetch_all(&mut **tx)
    .await
    .map_err(|e| db_err("query cost_budgets", e))?;

    for row in budget_rows {
        let cur_raw: String = row
            .try_get("currency_text")
            .map_err(|e| db_err("decode cost_budgets currency", e))?;
        let cur = parse_currency(&cur_raw)?;
        let entry = map.entry(cur).or_insert_with(|| empty_row(cur));
        entry.cost_budget_limit = row
            .try_get("monthly_limit")
            .map_err(|e| db_err("decode cost_budgets monthly_limit", e))?;
        entry.cost_budget_incurred = row
            .try_get("incurred_amount")
            .map_err(|e| db_err("decode cost_budgets incurred_amount", e))?;
        entry.cost_budget_committed_estimate = row
            .try_get("committed_estimate_amount")
            .map_err(|e| db_err("decode cost_budgets committed_estimate_amount", e))?;
        let pause_on_exceed: bool = row
            .try_get("pause_create_on_exceed")
            .map_err(|e| db_err("decode cost_budgets pause_create_on_exceed", e))?;
        entry.cost_budget_pause_limit = if pause_on_exceed {
            entry.cost_budget_limit
        } else {
            None
        };
    }

    let res_rows = sqlx::query(
        "SELECT \
            cost_currency::text AS currency_text, \
            COALESCE(SUM(CASE WHEN status IN ('committed', 'partially_released') THEN cost_delta ELSE 0 END), 0) AS res_committed, \
            COALESCE(SUM(CASE WHEN status IN ('reserved', 'reconciling_unknown') THEN cost_delta ELSE 0 END), 0) AS res_reserved \
         FROM quota_reservations \
         WHERE tenant_user_id = $1 AND quota_month_utc = $2 \
         GROUP BY cost_currency::text",
    )
    .bind(user_id.0)
    .bind(month_utc)
    .fetch_all(&mut **tx)
    .await
    .map_err(|e| db_err("query quota_reservations cost aggregates", e))?;

    for row in res_rows {
        let cur_raw: String = row
            .try_get("currency_text")
            .map_err(|e| db_err("decode res currency", e))?;
        let cur = parse_currency(&cur_raw)?;
        let entry = map.entry(cur).or_insert_with(|| empty_row(cur));
        entry.reservations_committed = row
            .try_get("res_committed")
            .map_err(|e| db_err("decode res_committed", e))?;
        entry.reservations_reserved = row
            .try_get("res_reserved")
            .map_err(|e| db_err("decode res_reserved", e))?;
    }

    Ok(map.into_values().collect())
}

async fn persist_counters_in_tx(
    tx: &mut Transaction<'_, Postgres>,
    counter: &UserQuotaCounter,
) -> CoreResult<()> {
    sqlx::query(
        "UPDATE user_quota_counters SET \
            active_instances_count = $2, \
            reserved_instances_count = $3, \
            daily_create_utc_date = $4, \
            daily_creates_used = $5, \
            daily_creates_reserved = $6, \
            daily_ip_rot_utc_date = $7, \
            daily_ip_rotations_used = $8, \
            daily_ip_rotations_reserved = $9, \
            ddns_bindings_used = $10, \
            ddns_bindings_reserved = $11, \
            budget_month = $12, \
            budget_currency = $13, \
            monthly_cost_committed = $14, \
            monthly_cost_reserved = $15, \
            updated_at = now() \
         WHERE tenant_user_id = $1",
    )
    .bind(counter.tenant_user_id.0)
    .bind(counter.active_instances_count)
    .bind(counter.reserved_instances_count)
    .bind(counter.daily_create_utc_date)
    .bind(counter.daily_creates_used)
    .bind(counter.daily_creates_reserved)
    .bind(counter.daily_ip_rot_utc_date)
    .bind(counter.daily_ip_rotations_used)
    .bind(counter.daily_ip_rotations_reserved)
    .bind(counter.ddns_bindings_used)
    .bind(counter.ddns_bindings_reserved)
    .bind(counter.budget_month)
    .bind(counter.budget_currency.as_str())
    .bind(counter.monthly_cost_committed.to_decimal())
    .bind(counter.monthly_cost_reserved.to_decimal())
    .execute(&mut **tx)
    .await
    .map_err(|e| db_err("update user_quota_counters", e))?;

    Ok(())
}

async fn query_pause_budget_ids_in_tx(
    tx: &mut Transaction<'_, Postgres>,
    month_utc: NaiveDate,
    cloud_account_id: Option<AccountId>,
) -> CoreResult<Vec<Uuid>> {
    sqlx::query_scalar(
        "SELECT id \
         FROM cost_budgets \
         WHERE billing_period_month = $1 \
           AND pause_create_on_exceed = true \
           AND monthly_limit IS NOT NULL \
           AND ( \
                scope_type = 'global' \
                OR ($2::uuid IS NOT NULL AND scope_type = 'account' AND cloud_account_id = $2) \
           ) \
         ORDER BY id ASC",
    )
    .bind(month_utc)
    .bind(cloud_account_id.map(|a| a.0))
    .fetch_all(&mut **tx)
    .await
    .map_err(|e| db_err("query active account/global pause budget ids", e))
}

async fn load_pause_budget_rows_in_tx(
    tx: &mut Transaction<'_, Postgres>,
    month_utc: NaiveDate,
    cloud_account_id: Option<AccountId>,
) -> CoreResult<Vec<PauseBudgetCheckRow>> {
    let next_month = next_utc_month_start_date(month_utc);
    let rows = sqlx::query(
        "SELECT id, scope_type, cloud_account_id, currency::text AS currency_text, \
                monthly_limit, incurred_amount, committed_estimate_amount \
         FROM cost_budgets \
         WHERE billing_period_month = $1 \
           AND pause_create_on_exceed = true \
           AND monthly_limit IS NOT NULL \
           AND ( \
                scope_type = 'global' \
                OR ($2::uuid IS NOT NULL AND scope_type = 'account' AND cloud_account_id = $2) \
           ) \
         ORDER BY id ASC",
    )
    .bind(month_utc)
    .bind(cloud_account_id.map(|a| a.0))
    .fetch_all(&mut **tx)
    .await
    .map_err(|e| db_err("query account/global pause budgets", e))?;

    let mut out = Vec::with_capacity(rows.len());
    for row in rows {
        let budget_id: Uuid = row
            .try_get("id")
            .map_err(|e| db_err("decode pause budget id", e))?;
        let scope_type: String = row
            .try_get("scope_type")
            .map_err(|e| db_err("decode pause budget scope_type", e))?;
        let budget_account_id: Option<Uuid> = row
            .try_get("cloud_account_id")
            .map_err(|e| db_err("decode pause budget cloud_account_id", e))?;
        let cur_raw: String = row
            .try_get("currency_text")
            .map_err(|e| db_err("decode pause budget currency", e))?;
        let currency = parse_currency(&cur_raw)?;
        let monthly_limit: Decimal = row
            .try_get("monthly_limit")
            .map_err(|e| db_err("decode pause budget monthly_limit", e))?;
        let stored_incurred: Option<Decimal> = row
            .try_get("incurred_amount")
            .map_err(|e| db_err("decode pause budget incurred_amount", e))?;
        let stored_committed: Decimal = row
            .try_get("committed_estimate_amount")
            .map_err(|e| db_err("decode pause budget committed_estimate_amount", e))?;

        let snap_actual: Option<Decimal> = sqlx::query_scalar(
            "SELECT SUM(amount) \
             FROM cost_snapshots \
             WHERE cost_source = 'cost_explorer' \
               AND granularity = 'monthly' \
               AND period_start >= $1 AND period_start < $2 \
               AND currency = $3 \
               AND ($4::uuid IS NULL OR cloud_account_id = $4)",
        )
        .bind(month_utc)
        .bind(next_month)
        .bind(currency.as_str())
        .bind(budget_account_id)
        .fetch_one(&mut **tx)
        .await
        .map_err(|e| db_err("query pause budget cost_snapshots", e))?;

        let res_row = sqlx::query(
            "SELECT \
                COALESCE(SUM(CASE WHEN status IN ('committed', 'partially_released') THEN cost_delta ELSE 0 END), 0) AS res_committed, \
                COALESCE(SUM(CASE WHEN status IN ('reserved', 'reconciling_unknown') THEN cost_delta ELSE 0 END), 0) AS res_reserved \
             FROM quota_reservations \
             WHERE quota_month_utc = $1 \
               AND cost_currency = $2 \
               AND ($3::uuid IS NULL OR cloud_account_id = $3)",
        )
        .bind(month_utc)
        .bind(currency.as_str())
        .bind(budget_account_id)
        .fetch_one(&mut **tx)
        .await
        .map_err(|e| db_err("query pause budget quota_reservations", e))?;

        let res_committed: Decimal = res_row
            .try_get("res_committed")
            .map_err(|e| db_err("decode pause budget res_committed", e))?;
        let res_reserved: Decimal = res_row
            .try_get("res_reserved")
            .map_err(|e| db_err("decode pause budget res_reserved", e))?;

        let actual_spend = snap_actual
            .or(stored_incurred)
            .unwrap_or(Decimal::ZERO)
            .max(Decimal::ZERO);
        let committed_estimate = (stored_committed + res_committed).max(Decimal::ZERO);
        let reservations_reserved = res_reserved.max(Decimal::ZERO);

        out.push(PauseBudgetCheckRow {
            budget_id,
            scope_type,
            currency,
            monthly_limit,
            actual_spend,
            committed_estimate,
            reservations_reserved,
        });
    }

    Ok(out)
}

impl C03Repo {
    #[must_use]
    pub fn new(pool: PgPool) -> Self {
        Self {
            pool,
            system_pool: None,
        }
    }

    #[must_use]
    pub fn with_system_pool(mut self, system_pool: PgPool) -> Self {
        self.system_pool = Some(system_pool);
        self
    }

    #[must_use]
    pub fn pool(&self) -> &PgPool {
        &self.pool
    }

    #[must_use]
    pub fn system_pool(&self) -> Option<&PgPool> {
        self.system_pool.as_ref()
    }

    /// Fetch full quota + counter + usage + multi-currency cost snapshot inside a single
    /// forced-RLS transaction.
    pub async fn get_quota_summary_snapshot(
        &self,
        principal: &AuthPrincipal,
        target_user_id: UserId,
        now: DateTime<Utc>,
    ) -> CoreResult<Option<QuotaSummarySnapshot>> {
        let mut tx = begin_rls_tx(&self.pool, db_context_for_principal(principal)).await?;
        let snap = Self::load_summary_snapshot_in_tx(&mut tx, target_user_id, now).await?;
        tx.commit()
            .await
            .map_err(|e| db_err("commit summary snapshot tx", e))?;
        Ok(snap)
    }

    async fn load_summary_snapshot_in_tx(
        tx: &mut Transaction<'_, Postgres>,
        target_user_id: UserId,
        now: DateTime<Utc>,
    ) -> CoreResult<Option<QuotaSummarySnapshot>> {
        let user_row =
            sqlx::query("SELECT id, status, expires_at, deleted_at FROM users WHERE id = $1")
                .bind(target_user_id.0)
                .fetch_optional(&mut **tx)
                .await
                .map_err(|e| db_err("query user for quota summary", e))?;

        let Some(user_row) = user_row else {
            return Ok(None);
        };
        let deleted_at: Option<DateTime<Utc>> = user_row
            .try_get("deleted_at")
            .map_err(|e| db_err("decode user deleted_at", e))?;
        if deleted_at.is_some() {
            return Ok(None);
        }

        let user_status: String = user_row
            .try_get("status")
            .map_err(|e| db_err("decode user status", e))?;
        let user_expires_at: Option<DateTime<Utc>> = user_row
            .try_get("expires_at")
            .map_err(|e| db_err("decode user expires_at", e))?;

        let quota = load_user_quota_in_tx(tx, target_user_id).await?;
        let counter = load_user_counters_in_tx(tx, target_user_id, false).await?;

        let grant_rows = sqlx::query(
            "SELECT cloud_account_id \
             FROM user_account_grants \
             WHERE tenant_user_id = $1 \
               AND status = 'active' \
               AND (expires_at IS NULL OR expires_at > $2) \
             ORDER BY cloud_account_id ASC",
        )
        .bind(target_user_id.0)
        .bind(now)
        .fetch_all(&mut **tx)
        .await
        .map_err(|e| db_err("query active account grants", e))?;

        let active_account_ids = grant_rows
            .into_iter()
            .map(|r| {
                r.try_get::<Uuid, _>("cloud_account_id")
                    .map(AccountId::from)
                    .map_err(|e| db_err("decode granted account_id", e))
            })
            .collect::<CoreResult<Vec<_>>>()?;

        let today_utc = now.date_naive();
        let month_utc = utc_month_start(today_utc);
        let (today_daily_creates_reserved, today_daily_ip_rotations_reserved) =
            load_active_in_flight_daily_reserved(tx, target_user_id, today_utc).await?;
        let monthly_traffic_used_bytes =
            load_monthly_traffic_used_bytes(tx, target_user_id, month_utc).await?;

        let primary_currency = quota
            .as_ref()
            .and_then(|q| {
                q.monthly_cost_limit
                    .map(|m| m.currency)
                    .or_else(|| q.max_bundle_price.map(|m| m.currency))
            })
            .or_else(|| counter.as_ref().map(|c| c.budget_currency))
            .unwrap_or(Currency::USD);

        let currency_aggregates =
            load_currency_cost_aggregates(tx, target_user_id, month_utc, primary_currency).await?;

        Ok(Some(QuotaSummarySnapshot {
            user_exists: true,
            user_status,
            user_expires_at,
            quota,
            counter,
            active_account_ids,
            today_daily_creates_reserved,
            today_daily_ip_rotations_reserved,
            monthly_traffic_used_bytes,
            currency_aggregates,
            now,
        }))
    }

    /// Atomically update `user_quotas` (and optionally `user_account_grants`) and append an
    /// audit log entry inside a forced-RLS `super_admin` transaction.
    pub async fn upsert_user_quota_and_grants(
        &self,
        principal: &AuthPrincipal,
        target_user_id: UserId,
        params: &UpdateUserQuotaDbParams,
        now: DateTime<Utc>,
        request_id: &str,
    ) -> CoreResult<QuotaSummarySnapshot> {
        let mut tx = begin_rls_tx(&self.pool, db_context_for_principal(principal)).await?;

        let user_row = sqlx::query("SELECT id, deleted_at FROM users WHERE id = $1 FOR UPDATE")
            .bind(target_user_id.0)
            .fetch_optional(&mut *tx)
            .await
            .map_err(|e| db_err("lock target user for quota update", e))?;

        let Some(user_row) = user_row else {
            return Err(CoreError::new(ErrorCode::NotFound, "Target user not found"));
        };
        let deleted_at: Option<DateTime<Utc>> = user_row
            .try_get("deleted_at")
            .map_err(|e| db_err("decode target user deleted_at", e))?;
        if deleted_at.is_some() {
            return Err(CoreError::new(ErrorCode::NotFound, "Target user not found"));
        }

        let today_utc = now.date_naive();
        let month_utc = utc_month_start(today_utc);

        let before_quota = load_user_quota_in_tx(&mut tx, target_user_id).await?;
        let base_currency = params
            .monthly_cost_limit
            .flatten()
            .map(|m| m.currency)
            .or_else(|| params.max_bundle_price.flatten().map(|m| m.currency))
            .or_else(|| {
                before_quota.as_ref().and_then(|q| {
                    q.monthly_cost_limit
                        .map(|m| m.currency)
                        .or_else(|| q.max_bundle_price.map(|m| m.currency))
                })
            })
            .unwrap_or(Currency::USD);

        // Lock user_quota_counters FIRST in canonical lock order before updating user_quotas.
        let mut counter = ensure_counters_row_and_lock(
            &mut tx,
            target_user_id,
            today_utc,
            month_utc,
            base_currency,
        )
        .await?;

        let existing = before_quota.clone();

        let allowed_regions = match &params.allowed_regions {
            Some(v) => v.clone(),
            None => existing.as_ref().and_then(|q| q.allowed_regions.clone()),
        };
        let allowed_bundles = match &params.allowed_bundles {
            Some(v) => v.clone(),
            None => existing.as_ref().and_then(|q| q.allowed_bundles.clone()),
        };
        let allowed_blueprints = match &params.allowed_blueprints {
            Some(v) => v.clone(),
            None => existing.as_ref().and_then(|q| q.allowed_blueprints.clone()),
        };
        let max_instances = params
            .max_instances
            .unwrap_or_else(|| existing.as_ref().map_or(0, |q| q.max_instances));
        let max_daily_creates = params
            .max_daily_creates
            .unwrap_or_else(|| existing.as_ref().map_or(0, |q| q.max_daily_creates));
        let monthly_traffic_bytes = match params.monthly_traffic_bytes {
            Some(v) => v,
            None => existing.as_ref().and_then(|q| q.monthly_traffic_bytes),
        };
        let monthly_cost_limit_money = match params.monthly_cost_limit {
            Some(v) => v,
            None => existing.as_ref().and_then(|q| q.monthly_cost_limit),
        };
        let max_bundle_price_money = match params.max_bundle_price {
            Some(v) => v,
            None => existing.as_ref().and_then(|q| q.max_bundle_price),
        };
        let cost_currency = monthly_cost_limit_money
            .map(|m| m.currency)
            .or_else(|| max_bundle_price_money.map(|m| m.currency))
            .unwrap_or(base_currency);

        if let (Some(budget), Some(price)) = (monthly_cost_limit_money, max_bundle_price_money) {
            if budget.currency != price.currency {
                return Err(CoreError::new(
                    ErrorCode::ValidationError,
                    "monthly_budget and max_instance_price must use the same currency",
                ));
            }
        }

        let max_daily_ip_rotations = params
            .max_daily_ip_rotations
            .unwrap_or_else(|| existing.as_ref().map_or(0, |q| q.max_daily_ip_rotations));
        let max_ddns_bindings = params
            .max_ddns_bindings
            .unwrap_or_else(|| existing.as_ref().map_or(0, |q| q.max_ddns_bindings));
        let can_destroy = params
            .can_destroy
            .unwrap_or_else(|| existing.as_ref().is_some_and(|q| q.can_destroy));
        let can_auto_destroy = params
            .can_auto_destroy
            .unwrap_or_else(|| existing.as_ref().is_some_and(|q| q.can_auto_destroy));
        let valid_until = match params.valid_until {
            Some(v) => v,
            None => existing.as_ref().and_then(|q| q.valid_until),
        };

        sqlx::query(
            "INSERT INTO user_quotas ( \
                tenant_user_id, allowed_regions, allowed_bundles, allowed_blueprints, \
                max_instances, max_daily_creates, monthly_traffic_bytes, \
                monthly_cost_limit, cost_currency, max_bundle_price, \
                max_daily_ip_rotations, max_ddns_bindings, can_destroy, can_auto_destroy, \
                valid_until, version, updated_by_user_id, updated_at \
             ) VALUES ( \
                $1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, 1, $16, $17 \
             ) \
             ON CONFLICT (tenant_user_id) DO UPDATE SET \
                allowed_regions = EXCLUDED.allowed_regions, \
                allowed_bundles = EXCLUDED.allowed_bundles, \
                allowed_blueprints = EXCLUDED.allowed_blueprints, \
                max_instances = EXCLUDED.max_instances, \
                max_daily_creates = EXCLUDED.max_daily_creates, \
                monthly_traffic_bytes = EXCLUDED.monthly_traffic_bytes, \
                monthly_cost_limit = EXCLUDED.monthly_cost_limit, \
                cost_currency = EXCLUDED.cost_currency, \
                max_bundle_price = EXCLUDED.max_bundle_price, \
                max_daily_ip_rotations = EXCLUDED.max_daily_ip_rotations, \
                max_ddns_bindings = EXCLUDED.max_ddns_bindings, \
                can_destroy = EXCLUDED.can_destroy, \
                can_auto_destroy = EXCLUDED.can_auto_destroy, \
                valid_until = EXCLUDED.valid_until, \
                version = user_quotas.version + 1, \
                updated_by_user_id = EXCLUDED.updated_by_user_id, \
                updated_at = EXCLUDED.updated_at",
        )
        .bind(target_user_id.0)
        .bind(&allowed_regions)
        .bind(&allowed_bundles)
        .bind(&allowed_blueprints)
        .bind(max_instances)
        .bind(max_daily_creates)
        .bind(monthly_traffic_bytes)
        .bind(monthly_cost_limit_money.map(|m| m.to_decimal()))
        .bind(cost_currency.as_str())
        .bind(max_bundle_price_money.map(|m| m.to_decimal()))
        .bind(max_daily_ip_rotations)
        .bind(max_ddns_bindings)
        .bind(can_destroy)
        .bind(can_auto_destroy)
        .bind(valid_until)
        .bind(principal.user_id.0)
        .bind(now)
        .execute(&mut *tx)
        .await
        .map_err(|e| db_err("upsert user_quotas", e))?;

        apply_utc_counter_rollover(&mut tx, &mut counter, today_utc, month_utc, cost_currency)
            .await?;
        persist_counters_in_tx(&mut tx, &counter).await?;

        if let Some(account_ids) = &params.allowed_account_ids {
            let acc_uuids: Vec<Uuid> = account_ids.iter().map(|a| a.0).collect();

            if !acc_uuids.is_empty() {
                let existing_count: i64 = sqlx::query_scalar(
                    "SELECT count(*) FROM cloud_accounts WHERE id = ANY($1) AND deleted_at IS NULL",
                )
                .bind(&acc_uuids)
                .fetch_one(&mut *tx)
                .await
                .map_err(|e| db_err("verify cloud_accounts existence", e))?;

                let unique_count = {
                    let mut uniq = acc_uuids.clone();
                    uniq.sort();
                    uniq.dedup();
                    uniq.len() as i64
                };
                if existing_count != unique_count {
                    return Err(CoreError::new(
                        ErrorCode::ValidationError,
                        "One or more allowed_account_ids do not exist",
                    ));
                }

                for acc_id in &acc_uuids {
                    sqlx::query(
                        "INSERT INTO user_account_grants ( \
                            tenant_user_id, cloud_account_id, allowed_actions, status, \
                            granted_by_user_id, created_at, updated_at \
                         ) VALUES ($1, $2, ARRAY[]::text[], 'active', $3, $4, $4) \
                         ON CONFLICT (tenant_user_id, cloud_account_id) DO UPDATE SET \
                            status = 'active', \
                            revoked_at = NULL, \
                            expires_at = NULL, \
                            grant_version = user_account_grants.grant_version + 1, \
                            granted_by_user_id = EXCLUDED.granted_by_user_id, \
                            updated_at = EXCLUDED.updated_at",
                    )
                    .bind(target_user_id.0)
                    .bind(*acc_id)
                    .bind(principal.user_id.0)
                    .bind(now)
                    .execute(&mut *tx)
                    .await
                    .map_err(|e| db_err("upsert user_account_grants", e))?;
                }
            }

            sqlx::query(
                "UPDATE user_account_grants \
                 SET status = 'revoked', \
                     revoked_at = $3, \
                     grant_version = grant_version + 1, \
                     updated_at = $3 \
                 WHERE tenant_user_id = $1 \
                   AND status = 'active' \
                   AND NOT (cloud_account_id = ANY($2))",
            )
            .bind(target_user_id.0)
            .bind(&acc_uuids)
            .bind(now)
            .execute(&mut *tx)
            .await
            .map_err(|e| db_err("revoke unlisted user_account_grants", e))?;
        }

        let after_quota = load_user_quota_in_tx(&mut tx, target_user_id).await?;
        let entry_point = match principal.identity_type {
            AuthIdentityType::ApiToken => "api_token",
            AuthIdentityType::Cli => "cli",
            AuthIdentityType::Scheduler => "scheduler",
            AuthIdentityType::System => "worker",
            AuthIdentityType::Session => "ui",
        };
        let auth_id_type = match principal.identity_type {
            AuthIdentityType::ApiToken => "api_token",
            AuthIdentityType::Cli => "cli",
            AuthIdentityType::Scheduler => "scheduler",
            AuthIdentityType::System => "system",
            AuthIdentityType::Session => "session",
        };

        sqlx::query(
            "INSERT INTO audit_logs ( \
                actor_user_id, beneficiary_user_id, auth_identity_type, entry_point, \
                action, before_state, after_state, request_id, outcome \
             ) VALUES ($1, $2, $3, $4, 'update_user_quotas', $5, $6, $7, 'succeeded')",
        )
        .bind(principal.user_id.0)
        .bind(target_user_id.0)
        .bind(auth_id_type)
        .bind(entry_point)
        .bind(serde_json::to_value(&before_quota).ok())
        .bind(serde_json::to_value(&after_quota).ok())
        .bind(request_id)
        .execute(&mut *tx)
        .await
        .map_err(|e| db_err("append update_user_quotas audit log", e))?;

        let snap = Self::load_summary_snapshot_in_tx(&mut tx, target_user_id, now)
            .await?
            .ok_or_else(|| CoreError::new(ErrorCode::NotFound, "Target user not found"))?;

        tx.commit()
            .await
            .map_err(|e| db_err("commit update_user_quotas tx", e))?;

        Ok(snap)
    }

    /// Begin a forced-RLS transaction, lock `user_quota_counters FOR UPDATE`, apply any UTC
    /// daily/monthly rollover, and load all authoritative quota/grant/traffic/cost data.
    #[allow(clippy::too_many_arguments)]
    pub async fn begin_locked_reservation_tx<'a>(
        &'a self,
        principal: &AuthPrincipal,
        tenant_user_id: UserId,
        cloud_account_id: Option<AccountId>,
        action_type: &str,
        idempotency_key: &str,
        request_currency: Currency,
        now: DateTime<Utc>,
    ) -> CoreResult<LockedReservationTx<'a>> {
        let mut tx = begin_rls_tx(&self.pool, db_context_for_principal(principal)).await?;

        let today_utc = now.date_naive();
        let month_utc = utc_month_start(today_utc);

        let user_row =
            sqlx::query("SELECT id, status, expires_at, deleted_at FROM users WHERE id = $1")
                .bind(tenant_user_id.0)
                .fetch_optional(&mut *tx)
                .await
                .map_err(|e| db_err("query user in reservation tx", e))?;

        let subject = match user_row {
            Some(row) => Some(UserQuotaSubjectRow {
                user_id: UserId::from(
                    row.try_get::<Uuid, _>("id")
                        .map_err(|e| db_err("decode subject id", e))?,
                ),
                status: row
                    .try_get("status")
                    .map_err(|e| db_err("decode subject status", e))?,
                expires_at: row
                    .try_get("expires_at")
                    .map_err(|e| db_err("decode subject expires_at", e))?,
                deleted_at: row
                    .try_get("deleted_at")
                    .map_err(|e| db_err("decode subject deleted_at", e))?,
            }),
            None => None,
        };

        if subject.is_none() {
            return Err(CoreError::new(
                ErrorCode::NotFound,
                "Target user does not exist",
            ));
        }

        // 1. Acquire exclusive row lock on `user_quota_counters` FIRST (canonical lock order).
        let mut counter = ensure_counters_row_and_lock(
            &mut tx,
            tenant_user_id,
            today_utc,
            month_utc,
            request_currency,
        )
        .await?;

        // 2. Check for an existing reservation under `(tenant_user_id, action_type, idempotency_key)`.
        let existing_res_row = sqlx::query(
            "SELECT id, tenant_user_id, cloud_account_id, idempotency_key, action_type, \
                    instances_delta, daily_creates_delta, daily_ip_rotations_delta, \
                    ddns_bindings_delta, cost_delta, cost_currency::text AS cost_currency_text, \
                    quota_date_utc, quota_month_utc, status, created_at, resolved_at \
             FROM quota_reservations \
             WHERE tenant_user_id = $1 AND action_type = $2 AND idempotency_key = $3 \
             FOR UPDATE",
        )
        .bind(tenant_user_id.0)
        .bind(action_type)
        .bind(idempotency_key)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| db_err("query quota_reservations idempotency", e))?;

        let existing_reservation = existing_res_row
            .as_ref()
            .map(decode_reservation_row)
            .transpose()?;

        // 3. Load `user_quotas` (FOR UPDATE when caller is super_admin; plain SELECT otherwise,
        //    since `user_quota_counters FOR UPDATE` already serializes mutations).
        let quota_sql = if principal.role.is_super_admin()
            && !matches!(
                principal.identity_type,
                AuthIdentityType::System | AuthIdentityType::Scheduler
            ) {
            "SELECT tenant_user_id, allowed_regions, allowed_bundles, allowed_blueprints, \
                    max_instances, max_daily_creates, monthly_traffic_bytes, \
                    monthly_cost_limit, cost_currency::text AS cost_currency_text, \
                    max_bundle_price, max_daily_ip_rotations, max_ddns_bindings, \
                    can_destroy, can_auto_destroy, valid_until, version \
             FROM user_quotas WHERE tenant_user_id = $1 FOR UPDATE"
        } else {
            "SELECT tenant_user_id, allowed_regions, allowed_bundles, allowed_blueprints, \
                    max_instances, max_daily_creates, monthly_traffic_bytes, \
                    monthly_cost_limit, cost_currency::text AS cost_currency_text, \
                    max_bundle_price, max_daily_ip_rotations, max_ddns_bindings, \
                    can_destroy, can_auto_destroy, valid_until, version \
             FROM user_quotas WHERE tenant_user_id = $1"
        };

        let quota = sqlx::query(quota_sql)
            .bind(tenant_user_id.0)
            .fetch_optional(&mut *tx)
            .await
            .map_err(|e| db_err("load user_quotas in reservation tx", e))?
            .as_ref()
            .map(decode_user_quota_row)
            .transpose()?;

        let budget_currency = quota
            .as_ref()
            .and_then(|q| {
                q.monthly_cost_limit
                    .map(|m| m.currency)
                    .or_else(|| q.max_bundle_price.map(|m| m.currency))
            })
            .unwrap_or(request_currency);

        apply_utc_counter_rollover(&mut tx, &mut counter, today_utc, month_utc, budget_currency)
            .await?;

        let grant = if let Some(account_id) = cloud_account_id {
            let row = sqlx::query(
                "SELECT cloud_account_id, status, expires_at, allowed_actions, \
                        allowed_regions, allowed_bundles, allowed_blueprints \
                 FROM user_account_grants \
                 WHERE tenant_user_id = $1 AND cloud_account_id = $2",
            )
            .bind(tenant_user_id.0)
            .bind(account_id.0)
            .fetch_optional(&mut *tx)
            .await
            .map_err(|e| db_err("load user_account_grants in reservation tx", e))?;

            match row {
                Some(r) => Some(UserGrantScopeRow {
                    cloud_account_id: AccountId::from(
                        r.try_get::<Uuid, _>("cloud_account_id")
                            .map_err(|e| db_err("decode grant account_id", e))?,
                    ),
                    status: r
                        .try_get("status")
                        .map_err(|e| db_err("decode grant status", e))?,
                    expires_at: r
                        .try_get("expires_at")
                        .map_err(|e| db_err("decode grant expires_at", e))?,
                    allowed_actions: r
                        .try_get("allowed_actions")
                        .map_err(|e| db_err("decode grant allowed_actions", e))?,
                    allowed_regions: r
                        .try_get("allowed_regions")
                        .map_err(|e| db_err("decode grant allowed_regions", e))?,
                    allowed_bundles: r
                        .try_get("allowed_bundles")
                        .map_err(|e| db_err("decode grant allowed_bundles", e))?,
                    allowed_blueprints: r
                        .try_get("allowed_blueprints")
                        .map_err(|e| db_err("decode grant allowed_blueprints", e))?,
                }),
                None => None,
            }
        } else {
            None
        };

        let monthly_traffic_used_bytes =
            load_monthly_traffic_used_bytes(&mut tx, tenant_user_id, month_utc).await?;

        let aggregates =
            load_currency_cost_aggregates(&mut tx, tenant_user_id, month_utc, request_currency)
                .await?;
        let currency_aggregate = aggregates
            .iter()
            .find(|a| a.currency == request_currency)
            .cloned()
            .unwrap_or(CurrencyCostAggregateRow {
                currency: request_currency,
                alloc_billed: Decimal::ZERO,
                alloc_estimated_total: Decimal::ZERO,
                alloc_unbilled_estimated: Decimal::ZERO,
                cost_budget_limit: None,
                cost_budget_incurred: None,
                cost_budget_committed_estimate: Decimal::ZERO,
                cost_budget_pause_limit: None,
                reservations_committed: Decimal::ZERO,
                reservations_reserved: Decimal::ZERO,
            });

        let pause_budgets = if existing_reservation.is_none()
            && is_instance_creation_action(action_type)
        {
            let can_read_all_in_tx = principal.role.is_super_admin()
                || matches!(
                    principal.identity_type,
                    AuthIdentityType::System | AuthIdentityType::Scheduler
                );

            let budget_ids = if can_read_all_in_tx {
                query_pause_budget_ids_in_tx(&mut tx, month_utc, cloud_account_id).await?
            } else if let Some(sys_pool) = &self.system_pool {
                let mut sys_tx = begin_worker_tx(sys_pool).await?;
                let ids =
                    query_pause_budget_ids_in_tx(&mut sys_tx, month_utc, cloud_account_id).await?;
                sys_tx
                    .commit()
                    .await
                    .map_err(|e| db_err("commit pause budget ids lookup tx", e))?;
                ids
            } else {
                query_pause_budget_ids_in_tx(&mut tx, month_utc, cloud_account_id).await?
            };

            if budget_ids.is_empty() {
                Vec::new()
            } else {
                sqlx::query(
                    "SELECT pg_advisory_xact_lock(k) \
                     FROM ( \
                         SELECT DISTINCT hashtext('c03_pause_budget:' || id::text)::bigint AS k \
                         FROM unnest($1::uuid[]) AS id \
                     ) t \
                     ORDER BY k ASC",
                )
                .bind(&budget_ids)
                .execute(&mut *tx)
                .await
                .map_err(|e| db_err("acquire pause budget advisory locks", e))?;

                if can_read_all_in_tx {
                    load_pause_budget_rows_in_tx(&mut tx, month_utc, cloud_account_id).await?
                } else if let Some(sys_pool) = &self.system_pool {
                    let mut sys_tx = begin_worker_tx(sys_pool).await?;
                    let rows =
                        load_pause_budget_rows_in_tx(&mut sys_tx, month_utc, cloud_account_id)
                            .await?;
                    sys_tx
                        .commit()
                        .await
                        .map_err(|e| db_err("commit pause budget rows lookup tx", e))?;
                    rows
                } else {
                    load_pause_budget_rows_in_tx(&mut tx, month_utc, cloud_account_id).await?
                }
            }
        } else {
            Vec::new()
        };

        Ok(LockedReservationTx {
            tx,
            subject,
            quota,
            counter,
            grant,
            existing_reservation,
            monthly_traffic_used_bytes,
            currency_aggregate,
            currency_aggregates: aggregates,
            pause_budgets,
            today_utc,
            month_utc,
        })
    }

    /// Insert `quota_reservations` row, update `user_quota_counters`, and commit the locked transaction.
    pub async fn commit_locked_reservation<'a>(
        &self,
        mut ltx: LockedReservationTx<'a>,
        params: &InsertQuotaReservationParams,
    ) -> CoreResult<QuotaReservationRow> {
        ltx.counter.reserved_instances_count = ltx
            .counter
            .reserved_instances_count
            .checked_add(params.instances_delta)
            .ok_or_else(|| {
                CoreError::new(
                    ErrorCode::ValidationError,
                    "reserved_instances_count overflow",
                )
            })?;
        ltx.counter.daily_creates_reserved = ltx
            .counter
            .daily_creates_reserved
            .checked_add(params.daily_creates_delta)
            .ok_or_else(|| {
                CoreError::new(
                    ErrorCode::ValidationError,
                    "daily_creates_reserved overflow",
                )
            })?;
        ltx.counter.daily_ip_rotations_reserved = ltx
            .counter
            .daily_ip_rotations_reserved
            .checked_add(params.daily_ip_rotations_delta)
            .ok_or_else(|| {
                CoreError::new(
                    ErrorCode::ValidationError,
                    "daily_ip_rotations_reserved overflow",
                )
            })?;
        ltx.counter.ddns_bindings_reserved = ltx
            .counter
            .ddns_bindings_reserved
            .checked_add(params.ddns_bindings_delta)
            .ok_or_else(|| {
                CoreError::new(
                    ErrorCode::ValidationError,
                    "ddns_bindings_reserved overflow",
                )
            })?;

        if params.cost_currency == ltx.counter.budget_currency
            && params.quota_month_utc == ltx.counter.budget_month
        {
            let new_reserved_dec = ltx
                .counter
                .monthly_cost_reserved
                .to_decimal()
                .checked_add(params.cost_delta)
                .ok_or_else(|| {
                    CoreError::new(ErrorCode::ValidationError, "monthly_cost_reserved overflow")
                })?;
            ltx.counter.monthly_cost_reserved =
                Money::from_decimal(new_reserved_dec, ltx.counter.budget_currency)?;
        }

        let row = sqlx::query(
            "INSERT INTO quota_reservations ( \
                tenant_user_id, cloud_account_id, idempotency_key, action_type, \
                instances_delta, daily_creates_delta, daily_ip_rotations_delta, \
                ddns_bindings_delta, cost_delta, cost_currency, quota_date_utc, quota_month_utc, \
                status \
             ) VALUES ( \
                $1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, 'reserved' \
             ) \
             RETURNING id, tenant_user_id, cloud_account_id, idempotency_key, action_type, \
                       instances_delta, daily_creates_delta, daily_ip_rotations_delta, \
                       ddns_bindings_delta, cost_delta, cost_currency::text AS cost_currency_text, \
                       quota_date_utc, quota_month_utc, status, created_at, resolved_at",
        )
        .bind(params.tenant_user_id.0)
        .bind(params.cloud_account_id.map(|a| a.0))
        .bind(&params.idempotency_key)
        .bind(&params.action_type)
        .bind(params.instances_delta)
        .bind(params.daily_creates_delta)
        .bind(params.daily_ip_rotations_delta)
        .bind(params.ddns_bindings_delta)
        .bind(params.cost_delta)
        .bind(params.cost_currency.as_str())
        .bind(params.quota_date_utc)
        .bind(params.quota_month_utc)
        .fetch_one(&mut *ltx.tx)
        .await
        .map_err(|e| db_err("insert quota_reservations", e))?;

        let reservation = decode_reservation_row(&row)?;
        persist_counters_in_tx(&mut ltx.tx, &ltx.counter).await?;

        ltx.tx
            .commit()
            .await
            .map_err(|e| db_err("commit quota reservation tx", e))?;

        Ok(reservation)
    }

    /// Transition a reservation to `reconciling_unknown` while retaining all reserved slots/budget.
    pub async fn mark_reservation_reconciling_unknown(
        &self,
        principal: &AuthPrincipal,
        reservation_id: QuotaReservationId,
    ) -> CoreResult<QuotaReservationRow> {
        let mut tx = begin_rls_tx(&self.pool, db_context_for_principal(principal)).await?;

        let row = sqlx::query(
            "SELECT id, tenant_user_id, cloud_account_id, idempotency_key, action_type, \
                    instances_delta, daily_creates_delta, daily_ip_rotations_delta, \
                    ddns_bindings_delta, cost_delta, cost_currency::text AS cost_currency_text, \
                    quota_date_utc, quota_month_utc, status, created_at, resolved_at \
             FROM quota_reservations \
             WHERE id = $1 \
             FOR UPDATE",
        )
        .bind(reservation_id.0)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| db_err("lock quota_reservation for unknown outcome", e))?
        .ok_or_else(|| CoreError::new(ErrorCode::NotFound, "Quota reservation not found"))?;

        let res = decode_reservation_row(&row)?;
        if res.status == "reconciling_unknown" {
            tx.commit()
                .await
                .map_err(|e| db_err("commit idempotent reconciling_unknown tx", e))?;
            return Ok(res);
        }
        if res.status != "reserved" {
            return Err(CoreError::new(
                ErrorCode::ResourceConflict,
                format!(
                    "Cannot mark reservation in status '{}' as reconciling_unknown",
                    res.status
                ),
            ));
        }

        let updated_row = sqlx::query(
            "UPDATE quota_reservations SET status = 'reconciling_unknown' \
             WHERE id = $1 \
             RETURNING id, tenant_user_id, cloud_account_id, idempotency_key, action_type, \
                       instances_delta, daily_creates_delta, daily_ip_rotations_delta, \
                       ddns_bindings_delta, cost_delta, cost_currency::text AS cost_currency_text, \
                       quota_date_utc, quota_month_utc, status, created_at, resolved_at",
        )
        .bind(reservation_id.0)
        .fetch_one(&mut *tx)
        .await
        .map_err(|e| db_err("update reservation reconciling_unknown", e))?;

        let updated = decode_reservation_row(&updated_row)?;
        tx.commit()
            .await
            .map_err(|e| db_err("commit reconciling_unknown tx", e))?;
        Ok(updated)
    }

    /// Atomically commit, release, or partially resolve a reservation (locking `user_quota_counters`
    /// first to avoid deadlocks).
    pub async fn resolve_reservation(
        &self,
        principal: &AuthPrincipal,
        reservation_id: QuotaReservationId,
        resolution: ReservationResolutionInput,
        now: DateTime<Utc>,
    ) -> CoreResult<QuotaReservationRow> {
        let mut tx = begin_rls_tx(&self.pool, db_context_for_principal(principal)).await?;

        let owner_user_id: Uuid =
            sqlx::query_scalar("SELECT tenant_user_id FROM quota_reservations WHERE id = $1")
                .bind(reservation_id.0)
                .fetch_optional(&mut *tx)
                .await
                .map_err(|e| db_err("lookup reservation tenant_user_id", e))?
                .ok_or_else(|| {
                    CoreError::new(ErrorCode::NotFound, "Quota reservation not found")
                })?;

        let today_utc = now.date_naive();
        let month_utc = utc_month_start(today_utc);

        let mut counter = ensure_counters_row_and_lock(
            &mut tx,
            UserId::from(owner_user_id),
            today_utc,
            month_utc,
            Currency::USD,
        )
        .await?;

        let res_row = sqlx::query(
            "SELECT id, tenant_user_id, cloud_account_id, idempotency_key, action_type, \
                    instances_delta, daily_creates_delta, daily_ip_rotations_delta, \
                    ddns_bindings_delta, cost_delta, cost_currency::text AS cost_currency_text, \
                    quota_date_utc, quota_month_utc, status, created_at, resolved_at \
             FROM quota_reservations \
             WHERE id = $1 \
             FOR UPDATE",
        )
        .bind(reservation_id.0)
        .fetch_one(&mut *tx)
        .await
        .map_err(|e| db_err("lock quota_reservation for resolution", e))?;

        let res = decode_reservation_row(&res_row)?;

        let counter_currency = counter.budget_currency;
        apply_utc_counter_rollover(
            &mut tx,
            &mut counter,
            today_utc,
            month_utc,
            counter_currency,
        )
        .await?;

        match &resolution {
            ReservationResolutionInput::CommitAll => {
                if res.status == "committed" {
                    persist_counters_in_tx(&mut tx, &counter).await?;
                    tx.commit()
                        .await
                        .map_err(|e| db_err("commit idempotent commit", e))?;
                    return Ok(res);
                }
                if !matches!(res.status.as_str(), "reserved" | "reconciling_unknown") {
                    return Err(CoreError::new(
                        ErrorCode::ResourceConflict,
                        format!("Cannot commit reservation in status '{}'", res.status),
                    ));
                }

                Self::apply_counter_transition(
                    &mut counter,
                    &res,
                    res.instances_delta,
                    res.instances_delta,
                    res.daily_creates_delta,
                    res.daily_creates_delta,
                    res.daily_ip_rotations_delta,
                    res.daily_ip_rotations_delta,
                    res.ddns_bindings_delta,
                    res.ddns_bindings_delta,
                    res.cost_delta,
                    res.cost_delta,
                )?;

                let updated_row = sqlx::query(
                    "UPDATE quota_reservations \
                     SET status = 'committed', resolved_at = $2 \
                     WHERE id = $1 \
                     RETURNING id, tenant_user_id, cloud_account_id, idempotency_key, action_type, \
                               instances_delta, daily_creates_delta, daily_ip_rotations_delta, \
                               ddns_bindings_delta, cost_delta, cost_currency::text AS cost_currency_text, \
                               quota_date_utc, quota_month_utc, status, created_at, resolved_at",
                )
                .bind(reservation_id.0)
                .bind(now)
                .fetch_one(&mut *tx)
                .await
                .map_err(|e| db_err("commit reservation", e))?;

                persist_counters_in_tx(&mut tx, &counter).await?;
                let updated = decode_reservation_row(&updated_row)?;
                tx.commit().await.map_err(|e| db_err("commit tx", e))?;
                Ok(updated)
            }
            ReservationResolutionInput::ReleaseAll => {
                if res.status == "released" {
                    persist_counters_in_tx(&mut tx, &counter).await?;
                    tx.commit()
                        .await
                        .map_err(|e| db_err("commit idempotent release", e))?;
                    return Ok(res);
                }
                if !matches!(res.status.as_str(), "reserved" | "reconciling_unknown") {
                    return Err(CoreError::new(
                        ErrorCode::ResourceConflict,
                        format!("Cannot release reservation in status '{}'", res.status),
                    ));
                }

                Self::apply_counter_transition(
                    &mut counter,
                    &res,
                    0,
                    res.instances_delta,
                    0,
                    res.daily_creates_delta,
                    0,
                    res.daily_ip_rotations_delta,
                    0,
                    res.ddns_bindings_delta,
                    Decimal::ZERO,
                    res.cost_delta,
                )?;

                let updated_row = sqlx::query(
                    "UPDATE quota_reservations \
                     SET status = 'released', resolved_at = $2 \
                     WHERE id = $1 \
                     RETURNING id, tenant_user_id, cloud_account_id, idempotency_key, action_type, \
                               instances_delta, daily_creates_delta, daily_ip_rotations_delta, \
                               ddns_bindings_delta, cost_delta, cost_currency::text AS cost_currency_text, \
                               quota_date_utc, quota_month_utc, status, created_at, resolved_at",
                )
                .bind(reservation_id.0)
                .bind(now)
                .fetch_one(&mut *tx)
                .await
                .map_err(|e| db_err("release reservation", e))?;

                persist_counters_in_tx(&mut tx, &counter).await?;
                let updated = decode_reservation_row(&updated_row)?;
                tx.commit().await.map_err(|e| db_err("commit tx", e))?;
                Ok(updated)
            }
            ReservationResolutionInput::Partial {
                succeeded_instances,
                failed_instances,
                unknown_instances,
                succeeded_daily_creates,
                failed_daily_creates,
                unknown_daily_creates,
                succeeded_daily_ip_rotations,
                failed_daily_ip_rotations,
                unknown_daily_ip_rotations,
                succeeded_ddns_bindings,
                failed_ddns_bindings,
                unknown_ddns_bindings,
                succeeded_cost,
                failed_cost,
                unknown_cost,
            } => {
                if !matches!(res.status.as_str(), "reserved" | "reconciling_unknown") {
                    return Err(CoreError::new(
                        ErrorCode::ResourceConflict,
                        format!(
                            "Cannot partially resolve reservation in status '{}'",
                            res.status
                        ),
                    ));
                }

                if *succeeded_instances < 0
                    || *failed_instances < 0
                    || *unknown_instances < 0
                    || *succeeded_daily_creates < 0
                    || *failed_daily_creates < 0
                    || *unknown_daily_creates < 0
                    || *succeeded_daily_ip_rotations < 0
                    || *failed_daily_ip_rotations < 0
                    || *unknown_daily_ip_rotations < 0
                    || *succeeded_ddns_bindings < 0
                    || *failed_ddns_bindings < 0
                    || *unknown_ddns_bindings < 0
                    || *succeeded_cost < Decimal::ZERO
                    || *failed_cost < Decimal::ZERO
                    || *unknown_cost < Decimal::ZERO
                {
                    return Err(CoreError::new(
                        ErrorCode::ValidationError,
                        "Partial reservation counts and costs must be non-negative",
                    ));
                }

                if succeeded_instances + failed_instances + unknown_instances != res.instances_delta
                    || succeeded_daily_creates + failed_daily_creates + unknown_daily_creates
                        != res.daily_creates_delta
                    || succeeded_daily_ip_rotations
                        + failed_daily_ip_rotations
                        + unknown_daily_ip_rotations
                        != res.daily_ip_rotations_delta
                    || succeeded_ddns_bindings + failed_ddns_bindings + unknown_ddns_bindings
                        != res.ddns_bindings_delta
                    || (*succeeded_cost + *failed_cost + *unknown_cost) != res.cost_delta
                {
                    return Err(CoreError::new(
                        ErrorCode::ValidationError,
                        "Partial resolution totals must equal reserved deltas",
                    ));
                }

                let unreserve_instances = *succeeded_instances + *failed_instances;
                let unreserve_creates = *succeeded_daily_creates + *failed_daily_creates;
                let unreserve_ip = *succeeded_daily_ip_rotations + *failed_daily_ip_rotations;
                let unreserve_ddns = *succeeded_ddns_bindings + *failed_ddns_bindings;
                let unreserve_cost = *succeeded_cost + *failed_cost;

                Self::apply_counter_transition(
                    &mut counter,
                    &res,
                    *succeeded_instances,
                    unreserve_instances,
                    *succeeded_daily_creates,
                    unreserve_creates,
                    *succeeded_daily_ip_rotations,
                    unreserve_ip,
                    *succeeded_ddns_bindings,
                    unreserve_ddns,
                    *succeeded_cost,
                    unreserve_cost,
                )?;

                let has_unknown = *unknown_instances > 0
                    || *unknown_daily_creates > 0
                    || *unknown_daily_ip_rotations > 0
                    || *unknown_ddns_bindings > 0
                    || *unknown_cost > Decimal::ZERO;
                let has_succeeded = *succeeded_instances > 0
                    || *succeeded_daily_creates > 0
                    || *succeeded_daily_ip_rotations > 0
                    || *succeeded_ddns_bindings > 0
                    || *succeeded_cost > Decimal::ZERO;
                let has_failed = *failed_instances > 0
                    || *failed_daily_creates > 0
                    || *failed_daily_ip_rotations > 0
                    || *failed_ddns_bindings > 0
                    || *failed_cost > Decimal::ZERO;

                let (
                    new_status,
                    new_resolved_at,
                    stored_inst,
                    stored_creates,
                    stored_ip,
                    stored_ddns,
                    stored_cost,
                ) = if has_unknown {
                    (
                        "reconciling_unknown",
                        None,
                        *unknown_instances,
                        *unknown_daily_creates,
                        *unknown_daily_ip_rotations,
                        *unknown_ddns_bindings,
                        *unknown_cost,
                    )
                } else if has_succeeded && has_failed {
                    (
                        "partially_released",
                        Some(now),
                        *succeeded_instances,
                        *succeeded_daily_creates,
                        *succeeded_daily_ip_rotations,
                        *succeeded_ddns_bindings,
                        *succeeded_cost,
                    )
                } else if has_succeeded {
                    (
                        "committed",
                        Some(now),
                        *succeeded_instances,
                        *succeeded_daily_creates,
                        *succeeded_daily_ip_rotations,
                        *succeeded_ddns_bindings,
                        *succeeded_cost,
                    )
                } else {
                    (
                        "released",
                        Some(now),
                        res.instances_delta,
                        res.daily_creates_delta,
                        res.daily_ip_rotations_delta,
                        res.ddns_bindings_delta,
                        res.cost_delta,
                    )
                };

                let updated_row = sqlx::query(
                    "UPDATE quota_reservations \
                     SET instances_delta = $2, \
                         daily_creates_delta = $3, \
                         daily_ip_rotations_delta = $4, \
                         ddns_bindings_delta = $5, \
                         cost_delta = $6, \
                         status = $7, \
                         resolved_at = $8 \
                     WHERE id = $1 \
                     RETURNING id, tenant_user_id, cloud_account_id, idempotency_key, action_type, \
                               instances_delta, daily_creates_delta, daily_ip_rotations_delta, \
                               ddns_bindings_delta, cost_delta, cost_currency::text AS cost_currency_text, \
                               quota_date_utc, quota_month_utc, status, created_at, resolved_at",
                )
                .bind(reservation_id.0)
                .bind(stored_inst)
                .bind(stored_creates)
                .bind(stored_ip)
                .bind(stored_ddns)
                .bind(stored_cost)
                .bind(new_status)
                .bind(new_resolved_at)
                .fetch_one(&mut *tx)
                .await
                .map_err(|e| db_err("update partial reservation", e))?;

                persist_counters_in_tx(&mut tx, &counter).await?;
                let updated = decode_reservation_row(&updated_row)?;
                tx.commit()
                    .await
                    .map_err(|e| db_err("commit partial tx", e))?;
                Ok(updated)
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn apply_counter_transition(
        counter: &mut UserQuotaCounter,
        res: &QuotaReservationRow,
        commit_instances: i32,
        unreserve_instances: i32,
        commit_daily_creates: i32,
        unreserve_daily_creates: i32,
        commit_ip_rot: i32,
        unreserve_ip_rot: i32,
        commit_ddns: i32,
        unreserve_ddns: i32,
        commit_cost: Decimal,
        unreserve_cost: Decimal,
    ) -> CoreResult<()> {
        counter.reserved_instances_count =
            (counter.reserved_instances_count - unreserve_instances).max(0);
        counter.active_instances_count = counter
            .active_instances_count
            .checked_add(commit_instances)
            .ok_or_else(|| {
                CoreError::new(
                    ErrorCode::ValidationError,
                    "active_instances_count overflow",
                )
            })?;

        if res.quota_date_utc == counter.daily_create_utc_date {
            counter.daily_creates_reserved =
                (counter.daily_creates_reserved - unreserve_daily_creates).max(0);
            counter.daily_creates_used = counter
                .daily_creates_used
                .checked_add(commit_daily_creates)
                .ok_or_else(|| {
                    CoreError::new(ErrorCode::ValidationError, "daily_creates_used overflow")
                })?;
        }

        if res.quota_date_utc == counter.daily_ip_rot_utc_date {
            counter.daily_ip_rotations_reserved =
                (counter.daily_ip_rotations_reserved - unreserve_ip_rot).max(0);
            counter.daily_ip_rotations_used = counter
                .daily_ip_rotations_used
                .checked_add(commit_ip_rot)
                .ok_or_else(|| {
                    CoreError::new(
                        ErrorCode::ValidationError,
                        "daily_ip_rotations_used overflow",
                    )
                })?;
        }

        counter.ddns_bindings_reserved = (counter.ddns_bindings_reserved - unreserve_ddns).max(0);
        counter.ddns_bindings_used = counter
            .ddns_bindings_used
            .checked_add(commit_ddns)
            .ok_or_else(|| {
                CoreError::new(ErrorCode::ValidationError, "ddns_bindings_used overflow")
            })?;

        if res.quota_month_utc == counter.budget_month
            && res.cost_currency == counter.budget_currency
        {
            let new_res =
                (counter.monthly_cost_reserved.to_decimal() - unreserve_cost).max(Decimal::ZERO);
            let new_comm = counter
                .monthly_cost_committed
                .to_decimal()
                .checked_add(commit_cost)
                .ok_or_else(|| {
                    CoreError::new(
                        ErrorCode::ValidationError,
                        "monthly_cost_committed overflow",
                    )
                })?;
            counter.monthly_cost_reserved = Money::from_decimal(new_res, counter.budget_currency)?;
            counter.monthly_cost_committed =
                Money::from_decimal(new_comm, counter.budget_currency)?;
        }

        Ok(())
    }

    /// Release active instance slot(s) upon confirmed cloud deletion.
    /// IMPORTANT (`ID-03`): NEVER refunds `daily_creates_used`!
    pub async fn confirm_instance_deleted(
        &self,
        principal: &AuthPrincipal,
        target_user_id: UserId,
        count: i32,
        now: DateTime<Utc>,
    ) -> CoreResult<UserQuotaCounter> {
        if count <= 0 {
            return Err(CoreError::new(
                ErrorCode::ValidationError,
                "delete release count must be positive",
            ));
        }
        let mut tx = begin_rls_tx(&self.pool, db_context_for_principal(principal)).await?;
        let today_utc = now.date_naive();
        let month_utc = utc_month_start(today_utc);

        let mut counter = ensure_counters_row_and_lock(
            &mut tx,
            target_user_id,
            today_utc,
            month_utc,
            Currency::USD,
        )
        .await?;
        let counter_currency = counter.budget_currency;
        apply_utc_counter_rollover(
            &mut tx,
            &mut counter,
            today_utc,
            month_utc,
            counter_currency,
        )
        .await?;

        counter.active_instances_count = (counter.active_instances_count - count).max(0);
        persist_counters_in_tx(&mut tx, &counter).await?;
        tx.commit()
            .await
            .map_err(|e| db_err("commit confirm_instance_deleted", e))?;
        Ok(counter)
    }

    /// Release DDNS binding slot(s) when a DDNS binding is withdrawn/deleted.
    pub async fn release_ddns_binding(
        &self,
        principal: &AuthPrincipal,
        target_user_id: UserId,
        count: i32,
        now: DateTime<Utc>,
    ) -> CoreResult<UserQuotaCounter> {
        if count <= 0 {
            return Err(CoreError::new(
                ErrorCode::ValidationError,
                "DDNS release count must be positive",
            ));
        }
        let mut tx = begin_rls_tx(&self.pool, db_context_for_principal(principal)).await?;
        let today_utc = now.date_naive();
        let month_utc = utc_month_start(today_utc);

        let mut counter = ensure_counters_row_and_lock(
            &mut tx,
            target_user_id,
            today_utc,
            month_utc,
            Currency::USD,
        )
        .await?;
        let counter_currency = counter.budget_currency;
        apply_utc_counter_rollover(
            &mut tx,
            &mut counter,
            today_utc,
            month_utc,
            counter_currency,
        )
        .await?;

        counter.ddns_bindings_used = (counter.ddns_bindings_used - count).max(0);
        persist_counters_in_tx(&mut tx, &counter).await?;
        tx.commit()
            .await
            .map_err(|e| db_err("commit release_ddns_binding", e))?;
        Ok(counter)
    }

    /// Verify and atomically consume a single-use `reauth_confirmations` token (`API-01`).
    pub async fn verify_and_consume_confirmation_token(
        &self,
        principal: &AuthPrincipal,
        token_hash: &[u8],
        action_type: &str,
        target_scope_digest: &[u8],
        params_digest: &[u8],
        now: DateTime<Utc>,
    ) -> CoreResult<()> {
        let mut tx = begin_rls_tx(&self.pool, db_context_for_principal(principal)).await?;

        let row = sqlx::query(
            "SELECT id, user_id, action_type, target_scope_digest, params_digest, \
                    expires_at, consumed_at \
             FROM reauth_confirmations \
             WHERE token_hash = $1 \
             FOR UPDATE",
        )
        .bind(token_hash)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| db_err("lookup reauth_confirmations", e))?
        .ok_or_else(|| {
            CoreError::new(
                ErrorCode::ConfirmationMismatch,
                "Invalid confirmation token",
            )
        })?;

        let token_user_id: Uuid = row
            .try_get("user_id")
            .map_err(|e| db_err("decode confirmation user_id", e))?;
        let token_action: String = row
            .try_get("action_type")
            .map_err(|e| db_err("decode confirmation action_type", e))?;
        let stored_scope_digest: Vec<u8> = row
            .try_get("target_scope_digest")
            .map_err(|e| db_err("decode confirmation target_scope_digest", e))?;
        let stored_params_digest: Vec<u8> = row
            .try_get("params_digest")
            .map_err(|e| db_err("decode confirmation params_digest", e))?;
        let expires_at: DateTime<Utc> = row
            .try_get("expires_at")
            .map_err(|e| db_err("decode confirmation expires_at", e))?;
        let consumed_at: Option<DateTime<Utc>> = row
            .try_get("consumed_at")
            .map_err(|e| db_err("decode confirmation consumed_at", e))?;

        if token_user_id != principal.user_id.0 {
            return Err(CoreError::new(
                ErrorCode::ConfirmationMismatch,
                "Confirmation token belongs to another user",
            ));
        }
        if consumed_at.is_some() {
            return Err(CoreError::new(
                ErrorCode::ConfirmationMismatch,
                "Confirmation token has already been consumed",
            ));
        }
        if expires_at <= now {
            return Err(CoreError::new(
                ErrorCode::ConfirmationExpired,
                "Confirmation token has expired",
            ));
        }
        if token_action != action_type
            || stored_scope_digest.as_slice() != target_scope_digest
            || stored_params_digest.as_slice() != params_digest
        {
            return Err(CoreError::new(
                ErrorCode::ConfirmationMismatch,
                "Confirmation token does not match target or parameters",
            ));
        }

        let conf_id: Uuid = row
            .try_get("id")
            .map_err(|e| db_err("decode confirmation id", e))?;
        sqlx::query("UPDATE reauth_confirmations SET consumed_at = $2 WHERE id = $1")
            .bind(conf_id)
            .bind(now)
            .execute(&mut *tx)
            .await
            .map_err(|e| db_err("consume reauth_confirmations", e))?;

        tx.commit()
            .await
            .map_err(|e| db_err("commit confirmation consumption", e))?;
        Ok(())
    }

    /// Check or insert an idempotency record in `idempotency_keys` (`API-01`).
    pub async fn check_or_start_idempotency(
        &self,
        principal: &AuthPrincipal,
        action_type: &str,
        idempotency_key: &str,
        request_digest: &[u8],
        now: DateTime<Utc>,
    ) -> CoreResult<DbIdempotencyOutcome> {
        let mut tx = begin_rls_tx(&self.pool, db_context_for_principal(principal)).await?;
        let expires_at = now + ChronoDuration::hours(24);

        let existing = sqlx::query(
            "SELECT id, request_digest, status, http_status, response_body \
             FROM idempotency_keys \
             WHERE actor_user_id = $1 AND action_type = $2 AND idempotency_key = $3 \
             FOR UPDATE",
        )
        .bind(principal.user_id.0)
        .bind(action_type)
        .bind(idempotency_key)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| db_err("query idempotency_keys", e))?;

        if let Some(row) = existing {
            let stored_digest: Vec<u8> = row
                .try_get("request_digest")
                .map_err(|e| db_err("decode idempotency request_digest", e))?;
            if stored_digest.as_slice() != request_digest {
                return Err(CoreError::new(
                    ErrorCode::IdempotencyKeyConflict,
                    "Idempotency-Key reused with different request parameters",
                ));
            }
            let status: String = row
                .try_get("status")
                .map_err(|e| db_err("decode idempotency status", e))?;
            if status == "terminal" {
                let http_status: i32 = row
                    .try_get::<Option<i32>, _>("http_status")
                    .map_err(|e| db_err("decode idempotency http_status", e))?
                    .unwrap_or(200);
                let response_body: serde_json::Value = row
                    .try_get::<Option<serde_json::Value>, _>("response_body")
                    .map_err(|e| db_err("decode idempotency response_body", e))?
                    .unwrap_or(serde_json::Value::Null);
                tx.commit()
                    .await
                    .map_err(|e| db_err("commit idempotency replay", e))?;
                return Ok(DbIdempotencyOutcome::Replay {
                    http_status,
                    response_body,
                });
            }
            tx.commit()
                .await
                .map_err(|e| db_err("commit idempotency in_progress", e))?;
            return Ok(DbIdempotencyOutcome::InProgress);
        }

        sqlx::query(
            "INSERT INTO idempotency_keys ( \
                actor_user_id, action_type, idempotency_key, request_digest, status, expires_at \
             ) VALUES ($1, $2, $3, $4, 'in_progress', $5)",
        )
        .bind(principal.user_id.0)
        .bind(action_type)
        .bind(idempotency_key)
        .bind(request_digest)
        .bind(expires_at)
        .execute(&mut *tx)
        .await
        .map_err(|e| db_err("insert idempotency_keys", e))?;

        tx.commit()
            .await
            .map_err(|e| db_err("commit idempotency insert", e))?;
        Ok(DbIdempotencyOutcome::ProceedNew)
    }

    pub async fn complete_idempotency(
        &self,
        principal: &AuthPrincipal,
        action_type: &str,
        idempotency_key: &str,
        http_status: i32,
        response_body: &serde_json::Value,
        now: DateTime<Utc>,
    ) -> CoreResult<()> {
        let mut tx = begin_rls_tx(&self.pool, db_context_for_principal(principal)).await?;
        let expires_at = now + ChronoDuration::hours(24);
        sqlx::query(
            "UPDATE idempotency_keys \
             SET status = 'terminal', \
                 http_status = $4, \
                 response_body = $5, \
                 terminal_at = $6, \
                 expires_at = $7 \
             WHERE actor_user_id = $1 AND action_type = $2 AND idempotency_key = $3",
        )
        .bind(principal.user_id.0)
        .bind(action_type)
        .bind(idempotency_key)
        .bind(http_status)
        .bind(response_body)
        .bind(now)
        .bind(expires_at)
        .execute(&mut *tx)
        .await
        .map_err(|e| db_err("complete idempotency_keys", e))?;

        tx.commit()
            .await
            .map_err(|e| db_err("commit idempotency complete", e))?;
        Ok(())
    }

    pub async fn abort_in_progress_idempotency(
        &self,
        principal: &AuthPrincipal,
        action_type: &str,
        idempotency_key: &str,
    ) -> CoreResult<()> {
        let mut tx = begin_rls_tx(&self.pool, db_context_for_principal(principal)).await?;
        sqlx::query(
            "DELETE FROM idempotency_keys \
             WHERE actor_user_id = $1 AND action_type = $2 AND idempotency_key = $3 \
               AND status = 'in_progress'",
        )
        .bind(principal.user_id.0)
        .bind(action_type)
        .bind(idempotency_key)
        .execute(&mut *tx)
        .await
        .map_err(|e| db_err("abort idempotency_keys", e))?;

        tx.commit()
            .await
            .map_err(|e| db_err("commit abort idempotency", e))?;
        Ok(())
    }
}

#[async_trait]
impl QuotaRepo for C03Repo {
    async fn get_user_quota(
        &self,
        principal: &AuthPrincipal,
        user_id: UserId,
    ) -> CoreResult<Option<UserQuota>> {
        let mut tx = begin_rls_tx(&self.pool, db_context_for_principal(principal)).await?;
        let quota = load_user_quota_in_tx(&mut tx, user_id).await?;
        tx.commit()
            .await
            .map_err(|e| db_err("commit get_user_quota", e))?;
        Ok(quota)
    }

    async fn get_user_counters(
        &self,
        principal: &AuthPrincipal,
        user_id: UserId,
    ) -> CoreResult<Option<UserQuotaCounter>> {
        let mut tx = begin_rls_tx(&self.pool, db_context_for_principal(principal)).await?;
        let counter = load_user_counters_in_tx(&mut tx, user_id, false).await?;
        tx.commit()
            .await
            .map_err(|e| db_err("commit get_user_counters", e))?;
        Ok(counter)
    }
}
