//! Task D34: Pre-aggregated overview user and global read models repository (`UI-01`, `COST-01`, `TRF-01..03`).
//!
//! All queries run inside `begin_rls_tx` on `cp_app` under PostgreSQL 17 Forced RLS,
//! strictly bounded (no N+1) and strictly role- and scope-isolated.

use crate::db::begin_rls_tx;
use crate::repos::d22::{
    CostSummaryView, CreditItemDto, CreditsView, CurrencySummaryDto, DailyCostPointDto,
};
use async_trait::async_trait;
use chrono::{DateTime, Datelike, NaiveDate, Utc};
use cp_core::{
    AccountId, AuthPrincipal, BreakerLockId, BreakerLockStatus, Clock, CoreError, CoreResult,
    CostDataStatus, Currency, DestructionCountdownId, DestructionState, DestructionTriggerPath,
    ErrorCode, InstanceId, JobId, JobState, Money, OverviewRepo, OverviewSummary, Role, UserId,
};
use serde::{Deserialize, Serialize};
use sqlx::{PgPool, Postgres, Row, Transaction};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use uuid::Uuid;

pub const MAX_OVERVIEW_TREND_DAYS: i64 = 31;
pub const MAX_OVERVIEW_ALERTS_PER_KIND: i64 = 20;
pub const MAX_OVERVIEW_RECENT_JOBS: i64 = 10;

fn map_sqlx_error(context: &str, err: sqlx::Error) -> CoreError {
    CoreError::new(ErrorCode::DatabaseError, format!("{context}: {err}"))
}

fn parse_currency(raw: &str) -> CoreResult<Currency> {
    Currency::parse(raw.trim())
}

fn decode_money_opt(
    amount: Option<rust_decimal::Decimal>,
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

fn parse_cost_status(raw: &str) -> CoreResult<CostDataStatus> {
    match raw {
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

fn utc_month_start(date: NaiveDate) -> NaiveDate {
    NaiveDate::from_ymd_opt(date.year(), date.month(), 1).unwrap_or(date)
}

fn prev_utc_month_start(month_start: NaiveDate) -> NaiveDate {
    let (y, m) = if month_start.month() == 1 {
        (month_start.year() - 1, 12)
    } else {
        (month_start.year(), month_start.month() - 1)
    };
    NaiveDate::from_ymd_opt(y, m, 1).unwrap_or(month_start)
}

fn next_utc_month_start(month_start: NaiveDate) -> NaiveDate {
    let (y, m) = if month_start.month() == 12 {
        (month_start.year() + 1, 1)
    } else {
        (month_start.year(), month_start.month() + 1)
    };
    NaiveDate::from_ymd_opt(y, m, 1).unwrap_or(month_start)
}

fn parse_job_state(raw: &str) -> CoreResult<JobState> {
    match raw {
        "queued" => Ok(JobState::Queued),
        "running" => Ok(JobState::Running),
        "waiting_cloud" => Ok(JobState::WaitingCloud),
        "waiting_verification" => Ok(JobState::WaitingVerification),
        "retrying" => Ok(JobState::Retrying),
        "succeeded" => Ok(JobState::Succeeded),
        "failed" => Ok(JobState::Failed),
        "cancelled" => Ok(JobState::Cancelled),
        "unknown_outcome" => Ok(JobState::UnknownOutcome),
        other => Err(CoreError::new(
            ErrorCode::DatabaseError,
            format!("unknown job status: {other}"),
        )),
    }
}

fn parse_breaker_status(raw: &str) -> CoreResult<BreakerLockStatus> {
    match raw {
        "clear" => Ok(BreakerLockStatus::Clear),
        "active" => Ok(BreakerLockStatus::Active),
        "re_stopping" => Ok(BreakerLockStatus::ReStopping),
        "controlled_start_pending" => Ok(BreakerLockStatus::ControlledStartPending),
        "controlled_start_monitoring" => Ok(BreakerLockStatus::ControlledStartMonitoring),
        "released" => Ok(BreakerLockStatus::Released),
        other => Err(CoreError::new(
            ErrorCode::DatabaseError,
            format!("unknown breaker lock status: {other}"),
        )),
    }
}

fn parse_destruction_state(raw: &str) -> CoreResult<DestructionState> {
    match raw {
        "pending_pre_notice" => Ok(DestructionState::PendingPreNotice),
        "countdown_waiting" => Ok(DestructionState::CountdownWaiting),
        "pre_commit_verifying" => Ok(DestructionState::PreCommitVerifying),
        "snapshotting_prereq" => Ok(DestructionState::SnapshottingPrereq),
        "committing" => Ok(DestructionState::Committing),
        "deleting_cloud" => Ok(DestructionState::DeletingCloud),
        "cleaning_up_dependents" => Ok(DestructionState::CleaningUpDependents),
        "completed" => Ok(DestructionState::Completed),
        "cancelled" => Ok(DestructionState::Cancelled),
        "snapshot_failed_aborted" => Ok(DestructionState::SnapshotFailedAborted),
        "waiting_manual_verification" => Ok(DestructionState::WaitingManualVerification),
        "unknown_outcome_reconciling" => Ok(DestructionState::UnknownOutcomeReconciling),
        other => Err(CoreError::new(
            ErrorCode::DatabaseError,
            format!("unknown destruction countdown status: {other}"),
        )),
    }
}

fn parse_trigger_path(raw: &str) -> CoreResult<DestructionTriggerPath> {
    match raw {
        "traffic_threshold" => Ok(DestructionTriggerPath::TrafficThreshold),
        "post_stop_delay" => Ok(DestructionTriggerPath::PostStopDelay),
        "pure_expiry" => Ok(DestructionTriggerPath::PureExpiry),
        other => Err(CoreError::new(
            ErrorCode::DatabaseError,
            format!("unknown destruction trigger_path: {other}"),
        )),
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OverviewScope {
    Global,
    Personal,
}

impl OverviewScope {
    #[must_use]
    pub const fn as_api_str(self) -> &'static str {
        match self {
            Self::Global => "global",
            Self::Personal => "personal",
        }
    }

    pub fn parse(raw: Option<&str>) -> CoreResult<Self> {
        match raw.map(str::trim).filter(|s| !s.is_empty()) {
            None | Some("personal") => Ok(Self::Personal),
            Some("global") => Ok(Self::Global),
            Some(other) => Err(CoreError::new(
                ErrorCode::ValidationError,
                format!("invalid overview scope '{other}'; expected 'global' or 'personal'"),
            )
            .with_detail("scope", "must be 'global' or 'personal'")),
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct OverviewInstancesData {
    pub total: i64,
    pub running: i64,
    pub stopped: i64,
    pub error: i64,
    pub unmonitored: i64,
    pub breaker_locked: i64,
    pub maintenance_locked: i64,
    pub pending_destruction: i64,
    pub latest_updated_at: Option<DateTime<Utc>>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OverviewTrafficTrendRow {
    pub date: NaiveDate,
    pub bytes_in: Option<i64>,
    pub bytes_out: Option<i64>,
    pub total_bytes: Option<i64>,
    pub valid_samples: i64,
    pub gap_samples: i64,
    pub stale_samples: i64,
    pub missing_samples: i64,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct OverviewSharedPoolAggregate {
    pub pool_count: i64,
    pub known_quota_pools_count: i64,
    pub total_pool_limit_bytes: Option<i64>,
    pub total_consumed_in_bytes: i64,
    pub total_consumed_out_bytes: i64,
    pub total_billable_overage_out_bytes: i64,
    pub total_unverified_bytes: i64,
    pub has_incomplete_history: bool,
    pub pending_verification_ledger_count: i64,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct OverviewTrafficData {
    pub billing_period_month: NaiveDate,
    pub month_bytes_in: i64,
    pub month_bytes_out: i64,
    pub total_used_bytes: i64,
    pub total_quota_bytes: Option<i64>,
    pub valid_buckets: i64,
    pub gap_buckets: i64,
    pub stale_buckets: i64,
    pub missing_buckets: i64,
    pub pending_buckets: i64,
    pub last_valid_bucket_end: Option<DateTime<Utc>>,
    pub last_collected_at: Option<DateTime<Utc>>,
    pub stale_after_seconds: i64,
    pub trend: Vec<OverviewTrafficTrendRow>,
    pub shared_pools: Option<OverviewSharedPoolAggregate>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OverviewBudgetStatusRow {
    pub id: Uuid,
    pub scope_type: String,
    pub tenant_user_id: Option<UserId>,
    pub cloud_account_id: Option<AccountId>,
    pub name: String,
    pub currency: Currency,
    pub monthly_limit: Option<Money>,
    pub incurred_amount: Option<Money>,
    pub committed_estimate_amount: Money,
    pub warn_threshold_bps: i32,
    pub pause_create_on_exceed: bool,
    pub updated_at: DateTime<Utc>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OverviewBreakerLockItem {
    pub id: BreakerLockId,
    pub scope_type: String,
    pub instance_id: Option<InstanceId>,
    pub instance_alias: Option<String>,
    pub tenant_user_id: Option<UserId>,
    pub cloud_account_id: AccountId,
    pub lock_status: BreakerLockStatus,
    pub reason: String,
    pub tripped_at: Option<DateTime<Utc>>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OverviewCountdownItem {
    pub id: DestructionCountdownId,
    pub instance_id: InstanceId,
    pub instance_alias: Option<String>,
    pub tenant_user_id: UserId,
    pub cloud_account_id: AccountId,
    pub trigger_path: DestructionTriggerPath,
    pub status: DestructionState,
    pub notice_accepted: bool,
    pub snapshot_before_destroy: bool,
    pub scheduled_destroy_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OverviewJobItem {
    pub id: JobId,
    pub batch_id: Option<Uuid>,
    pub job_type: String,
    pub target_type: Option<String>,
    pub target_id: Option<String>,
    pub target_generation: Option<i64>,
    pub status: JobState,
    pub attempt_count: i32,
    pub max_attempts: i32,
    pub cloud_operation_id: Option<String>,
    pub error_code: Option<String>,
    pub error_message: Option<String>,
    pub next_retry_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
    pub finished_at: Option<DateTime<Utc>>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OverviewNotificationAlertItem {
    pub id: Uuid,
    pub category: String,
    pub severity: String,
    pub title: String,
    pub summary: String,
    pub status: String,
    pub created_at: DateTime<Utc>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct OverviewDashboardData {
    pub scope: OverviewScope,
    pub instances: OverviewInstancesData,
    pub traffic: OverviewTrafficData,
    pub cost: CostSummaryView,
    pub credits: Option<CreditsView>,
    pub budgets: Vec<OverviewBudgetStatusRow>,
    pub active_breaker_locks: Vec<OverviewBreakerLockItem>,
    pub active_countdowns: Vec<OverviewCountdownItem>,
    pub failed_notifications: Vec<OverviewNotificationAlertItem>,
    pub recent_jobs: Vec<OverviewJobItem>,
    pub active_jobs_count: i64,
    pub unknown_outcome_jobs_count: i64,
    pub generated_at: DateTime<Utc>,
}

#[derive(Clone, Copy, Debug, Default)]
struct SystemClock;

impl Clock for SystemClock {
    fn now_utc(&self) -> DateTime<Utc> {
        Utc::now()
    }
}

#[derive(Clone)]
pub struct D34Repo {
    pool: PgPool,
    clock: Arc<dyn Clock>,
}

impl std::fmt::Debug for D34Repo {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("D34Repo").field("pool", &self.pool).finish()
    }
}

impl D34Repo {
    #[must_use]
    pub fn new(pool: PgPool) -> Self {
        Self {
            pool,
            clock: Arc::new(SystemClock),
        }
    }

    #[must_use]
    pub fn with_clock(pool: PgPool, clock: Arc<dyn Clock>) -> Self {
        Self { pool, clock }
    }

    #[must_use]
    pub fn with_clock_override(mut self, clock: Arc<dyn Clock>) -> Self {
        self.clock = clock;
        self
    }

    #[must_use]
    pub fn pool(&self) -> &PgPool {
        &self.pool
    }

    #[must_use]
    pub fn clock(&self) -> &Arc<dyn Clock> {
        &self.clock
    }

    /// Aggregate role- and scope-isolated overview data in bounded queries under PG17 Forced RLS.
    pub async fn query_overview(
        &self,
        principal: &AuthPrincipal,
        scope: OverviewScope,
        now: DateTime<Utc>,
    ) -> CoreResult<OverviewDashboardData> {
        if scope == OverviewScope::Global && !principal.role.is_super_admin() {
            return Err(CoreError::new(
                ErrorCode::Forbidden,
                "only super_admin may request global overview scope",
            ));
        }

        let personal_uid: Option<Uuid> = match scope {
            OverviewScope::Global => None,
            OverviewScope::Personal => Some(principal.user_id.0),
        };
        let month_start = utc_month_start(now.date_naive());

        let mut tx = begin_rls_tx(&self.pool, principal).await?;

        let instances = Self::query_instances_in_tx(&mut tx, personal_uid, now).await?;
        let traffic = Self::query_traffic_in_tx(
            &mut tx,
            principal.role.is_super_admin() && scope == OverviewScope::Global,
            personal_uid,
            month_start,
            now,
        )
        .await?;
        let cost =
            Self::query_cost_in_tx(&mut tx, principal, scope, personal_uid, month_start).await?;
        let credits = Self::query_credits_in_tx(&mut tx, principal, scope).await?;
        let budgets =
            Self::query_budgets_in_tx(&mut tx, scope, personal_uid, month_start, &cost).await?;
        let active_breaker_locks = Self::query_active_breakers_in_tx(&mut tx, personal_uid).await?;
        let active_countdowns = Self::query_active_countdowns_in_tx(&mut tx, personal_uid).await?;
        let failed_notifications =
            Self::query_failed_notifications_in_tx(&mut tx, personal_uid).await?;
        let (recent_jobs, active_jobs_count, unknown_outcome_jobs_count) =
            Self::query_jobs_in_tx(&mut tx, personal_uid).await?;

        tx.commit()
            .await
            .map_err(|e| map_sqlx_error("commit overview tx", e))?;

        Ok(OverviewDashboardData {
            scope,
            instances,
            traffic,
            cost,
            credits,
            budgets,
            active_breaker_locks,
            active_countdowns,
            failed_notifications,
            recent_jobs,
            active_jobs_count,
            unknown_outcome_jobs_count,
            generated_at: now,
        })
    }

    async fn query_instances_in_tx(
        tx: &mut Transaction<'_, Postgres>,
        personal_uid: Option<Uuid>,
        now: DateTime<Utc>,
    ) -> CoreResult<OverviewInstancesData> {
        let row = sqlx::query(
            "SELECT
                COUNT(*)::bigint AS total,
                COUNT(*) FILTER (WHERE power_state = 'running')::bigint AS running,
                COUNT(*) FILTER (WHERE power_state = 'stopped')::bigint AS stopped,
                COUNT(*) FILTER (WHERE power_state = 'unknown' OR lifecycle_state = 'suspected_missing')::bigint AS error_cnt,
                COUNT(*) FILTER (WHERE monitoring_excluded = true OR power_state = 'unmonitored' OR lifecycle_state = 'unmonitored')::bigint AS unmonitored_cnt,
                COUNT(*) FILTER (WHERE circuit_breaker_locked = true OR EXISTS (
                    SELECT 1 FROM circuit_breaker_locks cbl
                    WHERE cbl.instance_id = instances.id
                      AND cbl.lock_status IN ('active', 're_stopping', 'controlled_start_pending', 'controlled_start_monitoring')
                ))::bigint AS breaker_locked,
                COUNT(*) FILTER (WHERE manual_lock = true OR EXISTS (
                    SELECT 1 FROM maintenance_locks ml
                    WHERE ml.instance_id = instances.id
                      AND ml.released_at IS NULL
                      AND (ml.expires_at IS NULL OR ml.expires_at > $2)
                ))::bigint AS maintenance_locked,
                MAX(updated_at) AS latest_updated_at
             FROM instances
             WHERE deleted_at IS NULL
               AND lifecycle_state <> 'deleted'
               AND ($1::uuid IS NULL OR tenant_user_id = $1)",
        )
        .bind(personal_uid)
        .bind(now)
        .fetch_one(&mut **tx)
        .await
        .map_err(|e| map_sqlx_error("query overview instances", e))?;

        let pending_destruction: i64 = sqlx::query_scalar(
            "SELECT COUNT(*)::bigint
             FROM destruction_countdowns
             WHERE status IN (
                'pending_pre_notice', 'countdown_waiting', 'pre_commit_verifying',
                'snapshotting_prereq', 'committing', 'deleting_cloud',
                'cleaning_up_dependents', 'waiting_manual_verification',
                'unknown_outcome_reconciling'
             )
               AND ($1::uuid IS NULL OR tenant_user_id = $1)",
        )
        .bind(personal_uid)
        .fetch_one(&mut **tx)
        .await
        .map_err(|e| map_sqlx_error("query overview active countdown count", e))?;

        Ok(OverviewInstancesData {
            total: row.get("total"),
            running: row.get("running"),
            stopped: row.get("stopped"),
            error: row.get("error_cnt"),
            unmonitored: row.get("unmonitored_cnt"),
            breaker_locked: row.get("breaker_locked"),
            maintenance_locked: row.get("maintenance_locked"),
            pending_destruction,
            latest_updated_at: row.get("latest_updated_at"),
        })
    }

    async fn query_traffic_in_tx(
        tx: &mut Transaction<'_, Postgres>,
        include_shared_pools: bool,
        personal_uid: Option<Uuid>,
        month_start: NaiveDate,
        now: DateTime<Utc>,
    ) -> CoreResult<OverviewTrafficData> {
        let current_utc_day = now.date_naive();
        let current_utc_day_start = current_utc_day
            .and_hms_opt(0, 0, 0)
            .expect("valid UTC midnight")
            .and_utc();

        let rollup_monthly = sqlx::query(
            "SELECT
                COUNT(*)::bigint AS rollup_rows,
                COALESCE(SUM(bytes_in), 0)::bigint AS sum_in,
                COALESCE(SUM(bytes_out), 0)::bigint AS sum_out,
                SUM(control_quota_bytes)::bigint AS sum_quota,
                MAX(last_bucket_end) AS max_last_bucket_end,
                MAX(updated_at) AS max_updated_at
             FROM traffic_rollups_monthly
             WHERE billing_period_month = $2
               AND ($1::uuid IS NULL OR tenant_user_id = $1)",
        )
        .bind(personal_uid)
        .bind(month_start)
        .fetch_one(&mut **tx)
        .await
        .map_err(|e| map_sqlx_error("query overview monthly rollup", e))?;

        let rollup_monthly_rows: i64 = rollup_monthly.get("rollup_rows");

        let rollup_daily_rows = sqlx::query(
            "SELECT
                bucket_date,
                SUM(bytes_in)::bigint AS bytes_in,
                SUM(bytes_out)::bigint AS bytes_out,
                SUM(bytes_total)::bigint AS total_bytes,
                SUM(valid_hours)::bigint AS valid_hours,
                SUM(missing_hours)::bigint AS missing_hours
             FROM traffic_rollups_daily
             WHERE billing_period_month = $2
               AND ($1::uuid IS NULL OR tenant_user_id = $1)
             GROUP BY bucket_date
             ORDER BY bucket_date ASC
             LIMIT $3",
        )
        .bind(personal_uid)
        .bind(month_start)
        .bind(MAX_OVERVIEW_TREND_DAYS)
        .fetch_all(&mut **tx)
        .await
        .map_err(|e| map_sqlx_error("query overview daily rollups", e))?;

        let has_daily_rollups = !rollup_daily_rows.is_empty();
        let mut closed_bytes_in = 0i64;
        let mut closed_bytes_out = 0i64;
        let mut closed_missing_hours = 0i64;
        let mut trend = Vec::new();

        if has_daily_rollups {
            for r in rollup_daily_rows {
                let date: NaiveDate = r.get("bucket_date");
                let valid_hours: i64 = r.get("valid_hours");
                let missing_hours: i64 = r.get("missing_hours");
                let b_in: i64 = r.get("bytes_in");
                let b_out: i64 = r.get("bytes_out");
                if date < current_utc_day {
                    closed_bytes_in = closed_bytes_in.saturating_add(b_in);
                    closed_bytes_out = closed_bytes_out.saturating_add(b_out);
                    closed_missing_hours = closed_missing_hours.saturating_add(missing_hours);
                }
                if valid_hours == 0 && missing_hours > 0 {
                    trend.push(OverviewTrafficTrendRow {
                        date,
                        bytes_in: None,
                        bytes_out: None,
                        total_bytes: None,
                        valid_samples: 0,
                        gap_samples: missing_hours,
                        stale_samples: 0,
                        missing_samples: missing_hours,
                    });
                } else {
                    let tot: i64 = r.get("total_bytes");
                    trend.push(OverviewTrafficTrendRow {
                        date,
                        bytes_in: Some(b_in),
                        bytes_out: Some(b_out),
                        total_bytes: Some(tot),
                        valid_samples: valid_hours,
                        gap_samples: missing_hours,
                        stale_samples: 0,
                        missing_samples: missing_hours,
                    });
                }
            }
        }

        // When daily rollups are present, scan only the open current UTC day in 300s buckets;
        // otherwise fall back to scanning the billing month so raw-bucket-only DBs remain exact.
        let bucket_agg = if has_daily_rollups {
            sqlx::query(
                "SELECT
                    COUNT(*)::bigint AS total_rows,
                    COALESCE(SUM(CASE WHEN data_quality NOT IN ('pending_verification', 'unverified_split', 'missing', 'negative_anomaly')
                        THEN COALESCE(bytes_in, 0) ELSE 0 END), 0)::bigint AS sum_in,
                    COALESCE(SUM(CASE WHEN data_quality NOT IN ('pending_verification', 'unverified_split', 'missing', 'negative_anomaly')
                        THEN COALESCE(bytes_out, 0) ELSE 0 END), 0)::bigint AS sum_out,
                    COUNT(*) FILTER (WHERE data_quality = 'valid' AND both_directions_valid)::bigint AS valid_buckets,
                    COUNT(*) FILTER (WHERE data_quality IN ('missing', 'partial', 'delayed', 'stale', 'negative_anomaly', 'pending_verification', 'unverified_split'))::bigint AS gap_buckets,
                    COUNT(*) FILTER (WHERE data_quality = 'stale')::bigint AS stale_buckets,
                    COUNT(*) FILTER (WHERE data_quality = 'missing')::bigint AS missing_buckets,
                    COUNT(*) FILTER (WHERE data_quality IN ('pending_verification', 'unverified_split'))::bigint AS pending_buckets,
                    MAX(bucket_end) FILTER (WHERE data_quality = 'valid' AND both_directions_valid) AS last_valid_bucket_end,
                    MAX(collected_at) AS last_collected_at
                 FROM traffic_metric_buckets_300s
                 WHERE billing_period_month = $2
                   AND ($1::uuid IS NULL OR tenant_user_id = $1)
                   AND bucket_start >= $3",
            )
            .bind(personal_uid)
            .bind(month_start)
            .bind(current_utc_day_start)
            .fetch_one(&mut **tx)
            .await
            .map_err(|e| map_sqlx_error("query overview traffic 300s open day", e))?
        } else {
            sqlx::query(
                "SELECT
                    COUNT(*)::bigint AS total_rows,
                    COALESCE(SUM(CASE WHEN data_quality NOT IN ('pending_verification', 'unverified_split', 'missing', 'negative_anomaly')
                        THEN COALESCE(bytes_in, 0) ELSE 0 END), 0)::bigint AS sum_in,
                    COALESCE(SUM(CASE WHEN data_quality NOT IN ('pending_verification', 'unverified_split', 'missing', 'negative_anomaly')
                        THEN COALESCE(bytes_out, 0) ELSE 0 END), 0)::bigint AS sum_out,
                    COUNT(*) FILTER (WHERE data_quality = 'valid' AND both_directions_valid)::bigint AS valid_buckets,
                    COUNT(*) FILTER (WHERE data_quality IN ('missing', 'partial', 'delayed', 'stale', 'negative_anomaly', 'pending_verification', 'unverified_split'))::bigint AS gap_buckets,
                    COUNT(*) FILTER (WHERE data_quality = 'stale')::bigint AS stale_buckets,
                    COUNT(*) FILTER (WHERE data_quality = 'missing')::bigint AS missing_buckets,
                    COUNT(*) FILTER (WHERE data_quality IN ('pending_verification', 'unverified_split'))::bigint AS pending_buckets,
                    MAX(bucket_end) FILTER (WHERE data_quality = 'valid' AND both_directions_valid) AS last_valid_bucket_end,
                    MAX(collected_at) AS last_collected_at
                 FROM traffic_metric_buckets_300s
                 WHERE billing_period_month = $2
                   AND ($1::uuid IS NULL OR tenant_user_id = $1)",
            )
            .bind(personal_uid)
            .bind(month_start)
            .fetch_one(&mut **tx)
            .await
            .map_err(|e| map_sqlx_error("query overview traffic 300s", e))?
        };

        let total_bucket_rows: i64 = bucket_agg.get("total_rows");
        let open_bytes_in: i64 = bucket_agg.get("sum_in");
        let open_bytes_out: i64 = bucket_agg.get("sum_out");
        let mut month_bytes_in = if has_daily_rollups {
            closed_bytes_in.saturating_add(open_bytes_in)
        } else {
            open_bytes_in
        };
        let mut month_bytes_out = if has_daily_rollups {
            closed_bytes_out.saturating_add(open_bytes_out)
        } else {
            open_bytes_out
        };
        let valid_buckets: i64 = bucket_agg.get("valid_buckets");
        let mut gap_buckets: i64 = bucket_agg.get("gap_buckets");
        let stale_buckets: i64 = bucket_agg.get("stale_buckets");
        let mut missing_buckets: i64 = bucket_agg.get("missing_buckets");
        let pending_buckets: i64 = bucket_agg.get("pending_buckets");
        let mut last_valid_bucket_end: Option<DateTime<Utc>> =
            bucket_agg.get("last_valid_bucket_end");
        let mut last_collected_at: Option<DateTime<Utc>> = bucket_agg.get("last_collected_at");

        if total_bucket_rows == 0 && rollup_monthly_rows > 0 {
            if !has_daily_rollups {
                month_bytes_in = rollup_monthly.get("sum_in");
                month_bytes_out = rollup_monthly.get("sum_out");
            }
            if last_valid_bucket_end.is_none() {
                last_valid_bucket_end = rollup_monthly.get("max_last_bucket_end");
            }
            if last_collected_at.is_none() {
                last_collected_at = rollup_monthly.get("max_updated_at");
            }
        }
        if has_daily_rollups
            && total_bucket_rows == 0
            && missing_buckets == 0
            && gap_buckets == 0
            && closed_missing_hours > 0
        {
            missing_buckets = closed_missing_hours;
            gap_buckets = closed_missing_hours;
        }

        if !has_daily_rollups {
            let daily_from_buckets = sqlx::query(
                "SELECT
                    (bucket_start AT TIME ZONE 'UTC')::date AS day,
                    SUM(CASE WHEN data_quality NOT IN ('pending_verification', 'unverified_split', 'missing', 'negative_anomaly')
                        THEN bytes_in ELSE NULL END)::bigint AS sum_in,
                    SUM(CASE WHEN data_quality NOT IN ('pending_verification', 'unverified_split', 'missing', 'negative_anomaly')
                        THEN bytes_out ELSE NULL END)::bigint AS sum_out,
                    COUNT(*) FILTER (WHERE data_quality = 'valid' AND both_directions_valid)::bigint AS valid_cnt,
                    COUNT(*) FILTER (WHERE data_quality IN ('missing', 'partial', 'delayed', 'stale', 'negative_anomaly', 'pending_verification', 'unverified_split'))::bigint AS gap_cnt,
                    COUNT(*) FILTER (WHERE data_quality = 'stale')::bigint AS stale_cnt,
                    COUNT(*) FILTER (WHERE data_quality = 'missing')::bigint AS missing_cnt
                 FROM traffic_metric_buckets_300s
                 WHERE billing_period_month = $2
                   AND ($1::uuid IS NULL OR tenant_user_id = $1)
                 GROUP BY (bucket_start AT TIME ZONE 'UTC')::date
                 ORDER BY day ASC
                 LIMIT $3",
            )
            .bind(personal_uid)
            .bind(month_start)
            .bind(MAX_OVERVIEW_TREND_DAYS)
            .fetch_all(&mut **tx)
            .await
            .map_err(|e| map_sqlx_error("query overview daily trend from 300s", e))?;

            for r in daily_from_buckets {
                let date: NaiveDate = r.get("day");
                let valid_cnt: i64 = r.get("valid_cnt");
                let gap_cnt: i64 = r.get("gap_cnt");
                let stale_cnt: i64 = r.get("stale_cnt");
                let missing_cnt: i64 = r.get("missing_cnt");
                let sum_in: Option<i64> = r.get("sum_in");
                let sum_out: Option<i64> = r.get("sum_out");

                if valid_cnt == 0 {
                    trend.push(OverviewTrafficTrendRow {
                        date,
                        bytes_in: None,
                        bytes_out: None,
                        total_bytes: None,
                        valid_samples: 0,
                        gap_samples: gap_cnt,
                        stale_samples: stale_cnt,
                        missing_samples: missing_cnt,
                    });
                } else {
                    let total = match (sum_in, sum_out) {
                        (Some(i), Some(o)) => i.checked_add(o),
                        _ => None,
                    };
                    trend.push(OverviewTrafficTrendRow {
                        date,
                        bytes_in: sum_in,
                        bytes_out: sum_out,
                        total_bytes: total,
                        valid_samples: valid_cnt,
                        gap_samples: gap_cnt,
                        stale_samples: stale_cnt,
                        missing_samples: missing_cnt,
                    });
                }
            }
        }

        if total_bucket_rows == 0 && rollup_monthly_rows == 0 && !trend.is_empty() {
            month_bytes_in = trend.iter().filter_map(|t| t.bytes_in).sum();
            month_bytes_out = trend.iter().filter_map(|t| t.bytes_out).sum();
        }

        let total_used_bytes = month_bytes_in.saturating_add(month_bytes_out);

        let min_stale_secs: Option<i32> = sqlx::query_scalar(
            "SELECT MIN(stale_after_seconds)
             FROM traffic_rules
             WHERE enabled = true
               AND ($1::uuid IS NULL OR (scope_type IN ('instance', 'user') AND tenant_user_id = $1))",
        )
        .bind(personal_uid)
        .fetch_one(&mut **tx)
        .await
        .map_err(|e| map_sqlx_error("query overview traffic stale threshold", e))?;

        let stale_after_seconds = i64::from(min_stale_secs.unwrap_or(900)).max(300);

        let shared_pools = if include_shared_pools {
            let pool_row = sqlx::query(
                "SELECT
                    COUNT(*)::bigint AS pool_count,
                    COUNT(*) FILTER (WHERE is_quota_known AND pool_limit_bytes IS NOT NULL)::bigint AS known_cnt,
                    SUM(pool_limit_bytes) FILTER (WHERE is_quota_known AND pool_limit_bytes IS NOT NULL)::bigint AS sum_limit,
                    COALESCE(SUM(consumed_in_bytes), 0)::bigint AS sum_in,
                    COALESCE(SUM(consumed_out_bytes), 0)::bigint AS sum_out,
                    COALESCE(SUM(billable_overage_out_bytes), 0)::bigint AS sum_overage,
                    COALESCE(SUM(unverified_bytes), 0)::bigint AS sum_unverified,
                    COALESCE(BOOL_OR(NOT is_quota_known OR unverified_bytes > 0), false) AS any_incomplete
                 FROM traffic_shared_pool_ledger
                 WHERE billing_period_month = $1",
            )
            .bind(month_start)
            .fetch_one(&mut **tx)
            .await
            .map_err(|e| map_sqlx_error("query overview shared pools", e))?;

            let pending_verif_cnt: i64 = sqlx::query_scalar(
                "SELECT COUNT(*)::bigint
                 FROM traffic_pending_verification_ledger
                 WHERE billing_period_month = $1
                   AND resolution_status = 'pending'",
            )
            .bind(month_start)
            .fetch_one(&mut **tx)
            .await
            .map_err(|e| map_sqlx_error("query overview pending verification ledger", e))?;

            Some(OverviewSharedPoolAggregate {
                pool_count: pool_row.get("pool_count"),
                known_quota_pools_count: pool_row.get("known_cnt"),
                total_pool_limit_bytes: pool_row.get("sum_limit"),
                total_consumed_in_bytes: pool_row.get("sum_in"),
                total_consumed_out_bytes: pool_row.get("sum_out"),
                total_billable_overage_out_bytes: pool_row.get("sum_overage"),
                total_unverified_bytes: pool_row.get("sum_unverified"),
                has_incomplete_history: pool_row.get("any_incomplete"),
                pending_verification_ledger_count: pending_verif_cnt,
            })
        } else {
            None
        };

        let total_quota_bytes: Option<i64> = if let Some(uid) = personal_uid {
            let user_quota: Option<i64> = sqlx::query_scalar(
                "SELECT monthly_traffic_bytes FROM user_quotas WHERE tenant_user_id = $1",
            )
            .bind(uid)
            .fetch_optional(&mut **tx)
            .await
            .map_err(|e| map_sqlx_error("query overview user quota", e))?
            .flatten();

            if user_quota.is_some() {
                user_quota
            } else {
                let rule_limit: Option<i64> = sqlx::query_scalar(
                    "SELECT COALESCE(admin_ceiling_bytes, control_limit_bytes)
                     FROM traffic_rules
                     WHERE scope_type = 'user'
                       AND tenant_user_id = $1
                       AND enabled = true
                     LIMIT 1",
                )
                .bind(uid)
                .fetch_optional(&mut **tx)
                .await
                .map_err(|e| map_sqlx_error("query overview user traffic rule", e))?
                .flatten();

                if rule_limit.is_some() {
                    rule_limit
                } else {
                    rollup_monthly.get::<Option<i64>, _>("sum_quota")
                }
            }
        } else if let Some(ref pools) = shared_pools {
            if pools.known_quota_pools_count > 0 && pools.total_pool_limit_bytes.is_some() {
                pools.total_pool_limit_bytes
            } else {
                rollup_monthly.get::<Option<i64>, _>("sum_quota")
            }
        } else {
            rollup_monthly.get::<Option<i64>, _>("sum_quota")
        };

        Ok(OverviewTrafficData {
            billing_period_month: month_start,
            month_bytes_in,
            month_bytes_out,
            total_used_bytes,
            total_quota_bytes,
            valid_buckets,
            gap_buckets,
            stale_buckets,
            missing_buckets,
            pending_buckets,
            last_valid_bucket_end,
            last_collected_at,
            stale_after_seconds,
            trend,
            shared_pools,
        })
    }

    async fn query_cost_in_tx(
        tx: &mut Transaction<'_, Postgres>,
        principal: &AuthPrincipal,
        scope: OverviewScope,
        personal_uid: Option<Uuid>,
        month_start: NaiveDate,
    ) -> CoreResult<CostSummaryView> {
        let prev_month = prev_utc_month_start(month_start);
        let next_month = next_utc_month_start(month_start);
        let period_str = month_start.format("%Y-%m").to_string();

        if scope == OverviewScope::Global && principal.role.is_super_admin() {
            let agg_rows = sqlx::query(
                "SELECT
                    currency::text AS currency_text,
                    cost_source,
                    granularity,
                    data_status,
                    (LOWER(service_name) LIKE '%lightsail%') AS is_lightsail,
                    (period_start >= $1) AS is_current_month,
                    SUM(amount) AS total_amount,
                    MAX(fetched_at) AS max_fetched_at
                 FROM cost_snapshots
                 WHERE period_start >= $2
                   AND period_start < $3
                   AND cost_source <> 'aws_budgets'
                 GROUP BY 1, 2, 3, 4, 5, 6",
            )
            .bind(month_start)
            .bind(prev_month)
            .bind(next_month)
            .fetch_all(&mut **tx)
            .await
            .map_err(|e| map_sqlx_error("query overview global cost snapshots", e))?;

            let daily_rows = sqlx::query(
                "SELECT
                    period_start,
                    currency::text AS currency_text,
                    SUM(amount) AS total_amount
                 FROM cost_snapshots
                 WHERE cost_source = 'cost_explorer'
                   AND granularity = 'daily'
                   AND data_status IN ('available', 'delayed')
                   AND amount IS NOT NULL
                   AND period_start >= $1
                   AND period_start < $2
                 GROUP BY period_start, currency::text
                 ORDER BY period_start ASC
                 LIMIT 62",
            )
            .bind(month_start)
            .bind(next_month)
            .fetch_all(&mut **tx)
            .await
            .map_err(|e| map_sqlx_error("query overview cost daily trend", e))?;

            let alloc_rows = sqlx::query(
                "SELECT currency::text AS currency_text, COALESCE(SUM(allocated_amount), 0) AS total_alloc
                 FROM user_cost_allocations
                 WHERE billing_period_month = $1
                 GROUP BY currency::text",
            )
            .bind(month_start)
            .fetch_all(&mut **tx)
            .await
            .map_err(|e| map_sqlx_error("query overview global cost allocations", e))?;

            let mut allocated_by_cur: BTreeMap<Currency, Money> = BTreeMap::new();
            for r in alloc_rows {
                let cur_raw: String = r
                    .try_get("currency_text")
                    .map_err(|e| map_sqlx_error("alloc cur", e))?;
                let cur = parse_currency(&cur_raw)?;
                let dec: rust_decimal::Decimal = r
                    .try_get("total_alloc")
                    .map_err(|e| map_sqlx_error("alloc dec", e))?;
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
            let mut updated_at: Option<DateTime<Utc>> = None;
            let mut saw_ce_available = false;
            let mut saw_ce_delayed = false;
            let mut saw_ce_denied = false;
            let mut saw_ce_unavailable = false;
            let mut saw_est_available = false;

            for row in agg_rows {
                let cur_raw: String = row
                    .try_get("currency_text")
                    .map_err(|e| map_sqlx_error("cur", e))?;
                let source: String = row
                    .try_get("cost_source")
                    .map_err(|e| map_sqlx_error("src", e))?;
                let gran: String = row
                    .try_get("granularity")
                    .map_err(|e| map_sqlx_error("gran", e))?;
                let st_raw: String = row
                    .try_get("data_status")
                    .map_err(|e| map_sqlx_error("st", e))?;
                let is_lightsail: bool = row
                    .try_get("is_lightsail")
                    .map_err(|e| map_sqlx_error("ls", e))?;
                let is_current_month: bool = row
                    .try_get("is_current_month")
                    .map_err(|e| map_sqlx_error("cm", e))?;
                let amt_dec: Option<rust_decimal::Decimal> = row
                    .try_get("total_amount")
                    .map_err(|e| map_sqlx_error("amt", e))?;
                let fetched: DateTime<Utc> = row
                    .try_get("max_fetched_at")
                    .map_err(|e| map_sqlx_error("fat", e))?;

                updated_at = Some(updated_at.map_or(fetched, |p| p.max(fetched)));
                let status = parse_cost_status(&st_raw)?;
                if source == "cost_explorer" {
                    match status {
                        cp_core::CostDataStatus::Available => saw_ce_available = true,
                        cp_core::CostDataStatus::Delayed => saw_ce_delayed = true,
                        cp_core::CostDataStatus::PermissionDenied => saw_ce_denied = true,
                        cp_core::CostDataStatus::Unavailable => saw_ce_unavailable = true,
                        cp_core::CostDataStatus::Empty => {}
                    }
                } else if source == "lightsail_estimate"
                    && status == cp_core::CostDataStatus::Available
                {
                    saw_est_available = true;
                }

                let cur = parse_currency(&cur_raw)?;
                let Some(m) = decode_money_opt(amt_dec, &cur_raw)? else {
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

                if source == "lightsail_estimate" && is_current_month {
                    acc.lightsail_est = acc.lightsail_est.checked_add(&m)?;
                    continue;
                }

                if source == "cost_explorer" {
                    match gran.as_str() {
                        "daily" => {
                            if is_current_month {
                                acc.cur_month_daily_fallback =
                                    acc.cur_month_daily_fallback.checked_add(&m)?;
                                if is_lightsail && !acc.has_cur_monthly_ce {
                                    acc.lightsail_ce = acc.lightsail_ce.checked_add(&m)?;
                                    acc.has_lightsail_ce = true;
                                }
                            } else {
                                acc.last_month_daily_fallback =
                                    acc.last_month_daily_fallback.checked_add(&m)?;
                            }
                        }
                        "monthly" => {
                            if is_current_month {
                                acc.cur_month_ce = acc.cur_month_ce.checked_add(&m)?;
                                acc.has_cur_monthly_ce = true;
                                if is_lightsail {
                                    acc.lightsail_ce = acc.lightsail_ce.checked_add(&m)?;
                                    acc.has_lightsail_ce = true;
                                }
                            } else {
                                acc.last_month_ce = acc.last_month_ce.checked_add(&m)?;
                                acc.has_last_monthly_ce = true;
                            }
                        }
                        "forecast" if is_current_month => {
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
                    cp_core::CostDataStatus::PermissionDenied,
                    Some(
                        "Access denied for ce:GetCostAndUsage / ce:GetCostForecast; missing figures are not zero-filled."
                            .to_string(),
                    ),
                )
            } else if saw_ce_unavailable && !saw_ce_available && !saw_ce_delayed {
                (
                    cp_core::CostDataStatus::Unavailable,
                    Some(
                        "Cost Explorer data is temporarily unavailable; missing figures are not zero-filled."
                            .to_string(),
                    ),
                )
            } else if saw_ce_delayed {
                (
                    cp_core::CostDataStatus::Delayed,
                    Some(
                        "Billing data is delayed; automated resource destruction based on cost estimates is prohibited."
                            .to_string(),
                    ),
                )
            } else if saw_ce_available || saw_est_available {
                (
                    cp_core::CostDataStatus::Available,
                    if saw_ce_denied || saw_ce_unavailable {
                        Some(
                            "Partial billing data: some accounts/queries returned permission_denied or unavailable."
                                .to_string(),
                        )
                    } else {
                        None
                    },
                )
            } else {
                (
                    cp_core::CostDataStatus::Empty,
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

            let mut daily_trend = Vec::new();
            for r in daily_rows {
                let date: NaiveDate = r
                    .try_get("period_start")
                    .map_err(|e| map_sqlx_error("ps", e))?;
                let cur_raw: String = r
                    .try_get("currency_text")
                    .map_err(|e| map_sqlx_error("cur", e))?;
                let amt: Option<rust_decimal::Decimal> = r
                    .try_get("total_amount")
                    .map_err(|e| map_sqlx_error("amt", e))?;
                if let Some(m) = decode_money_opt(amt, &cur_raw)? {
                    daily_trend.push(DailyCostPointDto { date, amount: m });
                }
            }

            return Ok(CostSummaryView {
                period: period_str,
                availability,
                availability_note,
                currency_summaries,
                daily_trend,
                updated_at,
                estimated_query_cost_notice:
                    "Overview reads cached pre-aggregated local snapshots only (AWS Cost Explorer API $0.01/call is only invoked on manual refresh)."
                        .to_string(),
                breakdowns: Vec::new(),
            });
        }

        // Personal scope (member, readonly, or super_admin viewing personal perspective):
        // Strictly isolated to `uid`'s own allocations & instances. Never reads global `cost_snapshots`.
        let uid = personal_uid.unwrap_or(principal.user_id.0);

        if !principal.role.is_super_admin() {
            let active_grants: i64 = sqlx::query_scalar(
                "SELECT COUNT(*)::bigint
                 FROM user_account_grants
                 WHERE tenant_user_id = $1 AND status = 'active'",
            )
            .bind(uid)
            .fetch_one(&mut **tx)
            .await
            .map_err(|e| map_sqlx_error("query overview member grants", e))?;

            if active_grants == 0 {
                let has_alloc_or_inst: bool = sqlx::query_scalar(
                    "SELECT EXISTS(
                        SELECT 1 FROM user_cost_allocations WHERE tenant_user_id = $1
                     ) OR EXISTS(
                        SELECT 1 FROM instances WHERE tenant_user_id = $1 AND deleted_at IS NULL AND lifecycle_state <> 'deleted'
                     )",
                )
                .bind(uid)
                .fetch_one(&mut **tx)
                .await
                .map_err(|e| map_sqlx_error("query overview member fallback check", e))?;

                if !has_alloc_or_inst {
                    return Ok(CostSummaryView {
                        period: period_str,
                        availability: cp_core::CostDataStatus::Empty,
                        availability_note: Some(
                            "No active account grant or personal cost attribution for requested scope."
                                .to_string(),
                        ),
                        currency_summaries: Vec::new(),
                        daily_trend: Vec::new(),
                        updated_at: None,
                        estimated_query_cost_notice:
                            "Personal view displays attributed spend only; global AWS bills remain restricted."
                                .to_string(),
                        breakdowns: Vec::new(),
                    });
                }
            }
        }

        let alloc_rows = sqlx::query(
            "SELECT
                billing_period_month, currency::text AS currency_text,
                allocated_amount, estimation_basis, unallocated_note, updated_at
             FROM user_cost_allocations
             WHERE tenant_user_id = $1
               AND billing_period_month IN ($2, $3)",
        )
        .bind(uid)
        .bind(month_start)
        .bind(prev_month)
        .fetch_all(&mut **tx)
        .await
        .map_err(|e| map_sqlx_error("query overview personal allocations", e))?;

        let inst_rows = sqlx::query(
            "SELECT lcb.price_amount, lcb.currency::text AS currency_text, i.updated_at
             FROM instances i
             LEFT JOIN lightsail_catalog_bundles lcb
               ON lcb.region = i.region AND lcb.bundle_id = i.bundle_id
             WHERE i.tenant_user_id = $1
               AND i.deleted_at IS NULL
               AND i.lifecycle_state <> 'deleted'",
        )
        .bind(uid)
        .fetch_all(&mut **tx)
        .await
        .map_err(|e| map_sqlx_error("query overview personal instances cost", e))?;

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
                "Organization-wide unallocated/shared fees are excluded from personal scope."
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
                scope_note: format!("Personal attributed cost ({basis_str}). {note_extra}"),
            });
        }

        let availability = if !currency_summaries.is_empty() {
            cp_core::CostDataStatus::Available
        } else if has_unavailable_price {
            cp_core::CostDataStatus::Unavailable
        } else {
            cp_core::CostDataStatus::Empty
        };

        Ok(CostSummaryView {
            period: period_str,
            availability,
            availability_note: if has_unavailable_price {
                Some(
                    "Some owned bundle prices or allocations are unavailable; missing prices are not zero-filled."
                        .to_string(),
                )
            } else if availability == cp_core::CostDataStatus::Empty {
                Some(
                    "No personal cost allocations or active instances for this period yet."
                        .to_string(),
                )
            } else {
                None
            },
            currency_summaries,
            daily_trend: Vec::new(),
            updated_at,
            estimated_query_cost_notice:
                "Personal view displays attributed spend only; AWS Cost Explorer global billing remains restricted."
                    .to_string(),
            breakdowns: Vec::new(),
        })
    }

    async fn query_credits_in_tx(
        tx: &mut Transaction<'_, Postgres>,
        principal: &AuthPrincipal,
        scope: OverviewScope,
    ) -> CoreResult<Option<CreditsView>> {
        if !principal.role.is_super_admin() {
            return Ok(Some(CreditsView {
                availability: cp_core::CostDataStatus::PermissionDenied,
                availability_note: Some(
                    "Raw AWS Billing Credits are restricted to super_admin; personal scope exposes attributed spend and personal budgets only."
                        .to_string(),
                ),
                credits: Vec::new(),
                updated_at: None,
            }));
        }

        if scope == OverviewScope::Personal {
            return Ok(None);
        }

        let rows = sqlx::query(
            "SELECT
                id, payer_account_id, credit_source_id, credit_name,
                remaining_amount, currency::text AS currency_text,
                applicable_products, is_shared, expires_at, data_status, fetched_at
             FROM credit_balances
             ORDER BY payer_account_id ASC, expires_at ASC NULLS LAST, credit_source_id ASC
             LIMIT 100",
        )
        .fetch_all(&mut **tx)
        .await
        .map_err(|e| map_sqlx_error("query overview credit balances", e))?;

        let mut credits = Vec::new();
        let mut updated_at: Option<DateTime<Utc>> = None;
        let mut saw_available = false;
        let mut saw_denied = false;
        let mut saw_unavailable = false;
        let mut saw_delayed = false;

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
                cp_core::CostDataStatus::Available => saw_available = true,
                cp_core::CostDataStatus::PermissionDenied => saw_denied = true,
                cp_core::CostDataStatus::Unavailable => saw_unavailable = true,
                cp_core::CostDataStatus::Delayed => saw_delayed = true,
                cp_core::CostDataStatus::Empty => {}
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
            (cp_core::CostDataStatus::Available, None)
        } else if saw_denied {
            (
                cp_core::CostDataStatus::PermissionDenied,
                Some(
                    "billing:GetCredits returned AccessDenied; credits are not zero-filled."
                        .to_string(),
                ),
            )
        } else if saw_unavailable {
            (
                cp_core::CostDataStatus::Unavailable,
                Some("billing:GetCredits temporarily unavailable.".to_string()),
            )
        } else if saw_delayed {
            (
                cp_core::CostDataStatus::Delayed,
                Some(
                    "billing:GetCredits data is delayed; credits are not zero-filled.".to_string(),
                ),
            )
        } else if saw_available {
            (cp_core::CostDataStatus::Available, None)
        } else {
            (
                cp_core::CostDataStatus::Empty,
                Some("No active AWS Credits reported for payer account(s).".to_string()),
            )
        };

        Ok(Some(CreditsView {
            availability,
            availability_note,
            credits,
            updated_at,
        }))
    }

    async fn query_budgets_in_tx(
        tx: &mut Transaction<'_, Postgres>,
        scope: OverviewScope,
        personal_uid: Option<Uuid>,
        month_start: NaiveDate,
        cost: &CostSummaryView,
    ) -> CoreResult<Vec<OverviewBudgetStatusRow>> {
        let rows = sqlx::query(
            "SELECT
                id, scope_type, tenant_user_id, cloud_account_id,
                currency::text AS currency_text,
                monthly_limit, incurred_amount, committed_estimate_amount,
                warn_threshold_bps, pause_create_on_exceed, updated_at
             FROM cost_budgets
             WHERE billing_period_month = $1
               AND (
                    $2::uuid IS NULL
                    OR (scope_type = 'user' AND tenant_user_id = $2)
               )
             ORDER BY updated_at DESC
             LIMIT 50",
        )
        .bind(month_start)
        .bind(personal_uid)
        .fetch_all(&mut **tx)
        .await
        .map_err(|e| map_sqlx_error("query overview budgets", e))?;

        let mut out = Vec::with_capacity(rows.len());
        for row in rows {
            let id: Uuid = row.get("id");
            let scope_type: String = row.get("scope_type");
            if scope == OverviewScope::Personal && scope_type != "user" {
                continue;
            }
            let cur_raw: String = row.get("currency_text");
            let currency = parse_currency(&cur_raw)?;
            let monthly_limit_dec: Option<rust_decimal::Decimal> = row.get("monthly_limit");
            let incurred_dec: Option<rust_decimal::Decimal> = row.get("incurred_amount");
            let committed_dec: rust_decimal::Decimal = row.get("committed_estimate_amount");
            let warn_bps: i32 = row.get("warn_threshold_bps");

            let monthly_limit = decode_money_opt(monthly_limit_dec, &cur_raw)?;
            let mut incurred_amount = decode_money_opt(incurred_dec, &cur_raw)?;
            if incurred_amount.is_none() {
                incurred_amount = cost
                    .currency_summaries
                    .iter()
                    .find(|c| c.currency == currency.as_str())
                    .map(|c| c.current_month_spend);
            }
            let committed_estimate_amount = Money::from_decimal(committed_dec, currency)?;

            out.push(OverviewBudgetStatusRow {
                id,
                scope_type: scope_type.clone(),
                tenant_user_id: row.get::<Option<Uuid>, _>("tenant_user_id").map(UserId),
                cloud_account_id: row
                    .get::<Option<Uuid>, _>("cloud_account_id")
                    .map(AccountId),
                name: format!("{scope_type} budget ({currency})"),
                currency,
                monthly_limit,
                incurred_amount,
                committed_estimate_amount,
                warn_threshold_bps: warn_bps,
                pause_create_on_exceed: row.get("pause_create_on_exceed"),
                updated_at: row.get("updated_at"),
            });
        }
        Ok(out)
    }

    async fn query_active_breakers_in_tx(
        tx: &mut Transaction<'_, Postgres>,
        personal_uid: Option<Uuid>,
    ) -> CoreResult<Vec<OverviewBreakerLockItem>> {
        let rows = sqlx::query(
            "SELECT
                cbl.id, cbl.scope_type, cbl.instance_id, i.display_alias AS instance_alias,
                cbl.tenant_user_id, cbl.cloud_account_id, cbl.lock_status,
                cbl.evidence_sealed, cbl.tripped_at, cbl.updated_at
             FROM circuit_breaker_locks cbl
             LEFT JOIN instances i ON i.id = cbl.instance_id
             WHERE cbl.lock_status IN (
                'active', 're_stopping', 'controlled_start_pending', 'controlled_start_monitoring'
             )
               AND ($1::uuid IS NULL OR cbl.tenant_user_id = $1)
             ORDER BY cbl.tripped_at DESC NULLS LAST, cbl.created_at DESC
             LIMIT $2",
        )
        .bind(personal_uid)
        .bind(MAX_OVERVIEW_ALERTS_PER_KIND)
        .fetch_all(&mut **tx)
        .await
        .map_err(|e| map_sqlx_error("query overview active breakers", e))?;

        let mut items = Vec::with_capacity(rows.len());
        for row in rows {
            let status_raw: String = row.get("lock_status");
            let evidence: serde_json::Value = row.get("evidence_sealed");
            let reason = evidence
                .get("reason")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("traffic_threshold_breached")
                .to_string();

            items.push(OverviewBreakerLockItem {
                id: BreakerLockId(row.get("id")),
                scope_type: row.get("scope_type"),
                instance_id: row.get::<Option<Uuid>, _>("instance_id").map(InstanceId),
                instance_alias: row.get("instance_alias"),
                tenant_user_id: row.get::<Option<Uuid>, _>("tenant_user_id").map(UserId),
                cloud_account_id: AccountId(row.get("cloud_account_id")),
                lock_status: parse_breaker_status(&status_raw)?,
                reason,
                tripped_at: row.get("tripped_at"),
                updated_at: row.get("updated_at"),
            });
        }
        Ok(items)
    }

    async fn query_active_countdowns_in_tx(
        tx: &mut Transaction<'_, Postgres>,
        personal_uid: Option<Uuid>,
    ) -> CoreResult<Vec<OverviewCountdownItem>> {
        let rows = sqlx::query(
            "SELECT
                dc.id, dc.instance_id, i.display_alias AS instance_alias,
                dc.tenant_user_id, dc.cloud_account_id, dc.trigger_path, dc.status,
                dc.notice_accepted, dc.snapshot_before_destroy, dc.scheduled_destroy_at,
                dc.created_at, dc.updated_at
             FROM destruction_countdowns dc
             LEFT JOIN instances i ON i.id = dc.instance_id
             WHERE dc.status IN (
                'pending_pre_notice', 'countdown_waiting', 'pre_commit_verifying',
                'snapshotting_prereq', 'committing', 'deleting_cloud',
                'cleaning_up_dependents', 'waiting_manual_verification',
                'unknown_outcome_reconciling'
             )
               AND ($1::uuid IS NULL OR dc.tenant_user_id = $1)
             ORDER BY dc.scheduled_destroy_at ASC NULLS LAST, dc.created_at DESC
             LIMIT $2",
        )
        .bind(personal_uid)
        .bind(MAX_OVERVIEW_ALERTS_PER_KIND)
        .fetch_all(&mut **tx)
        .await
        .map_err(|e| map_sqlx_error("query overview active countdowns", e))?;

        let mut items = Vec::with_capacity(rows.len());
        for row in rows {
            let trigger_raw: String = row.get("trigger_path");
            let status_raw: String = row.get("status");
            items.push(OverviewCountdownItem {
                id: DestructionCountdownId(row.get("id")),
                instance_id: InstanceId(row.get("instance_id")),
                instance_alias: row.get("instance_alias"),
                tenant_user_id: UserId(row.get("tenant_user_id")),
                cloud_account_id: AccountId(row.get("cloud_account_id")),
                trigger_path: parse_trigger_path(&trigger_raw)?,
                status: parse_destruction_state(&status_raw)?,
                notice_accepted: row.get("notice_accepted"),
                snapshot_before_destroy: row.get("snapshot_before_destroy"),
                scheduled_destroy_at: row.get("scheduled_destroy_at"),
                created_at: row.get("created_at"),
                updated_at: row.get("updated_at"),
            });
        }
        Ok(items)
    }

    async fn query_failed_notifications_in_tx(
        tx: &mut Transaction<'_, Postgres>,
        personal_uid: Option<Uuid>,
    ) -> CoreResult<Vec<OverviewNotificationAlertItem>> {
        let rows = sqlx::query(
            "SELECT
                id, event_type, severity, payload_redacted, status, created_at
             FROM notification_outbox
             WHERE status = 'failed'
               AND ($1::uuid IS NULL OR tenant_user_id = $1)
             ORDER BY created_at DESC
             LIMIT 10",
        )
        .bind(personal_uid)
        .fetch_all(&mut **tx)
        .await
        .map_err(|e| map_sqlx_error("query overview failed notifications", e))?;

        let mut items = Vec::with_capacity(rows.len());
        for row in rows {
            let payload: serde_json::Value = row.get("payload_redacted");
            let category: String = row.get("event_type");
            let title = payload
                .get("title")
                .and_then(serde_json::Value::as_str)
                .unwrap_or(&category)
                .to_string();
            let summary = payload
                .get("summary")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("Notification delivery failed; check channel configuration.")
                .to_string();

            items.push(OverviewNotificationAlertItem {
                id: row.get("id"),
                category,
                severity: row.get("severity"),
                title,
                summary,
                status: row.get("status"),
                created_at: row.get("created_at"),
            });
        }
        Ok(items)
    }

    async fn query_jobs_in_tx(
        tx: &mut Transaction<'_, Postgres>,
        personal_uid: Option<Uuid>,
    ) -> CoreResult<(Vec<OverviewJobItem>, i64, i64)> {
        let counts_row = sqlx::query(
            "SELECT
                COUNT(*) FILTER (WHERE status IN ('queued', 'running', 'waiting_cloud', 'waiting_verification', 'retrying'))::bigint AS active_cnt,
                COUNT(*) FILTER (WHERE status = 'unknown_outcome')::bigint AS unknown_cnt
             FROM jobs
             WHERE ($1::uuid IS NULL OR tenant_user_id = $1)",
        )
        .bind(personal_uid)
        .fetch_one(&mut **tx)
        .await
        .map_err(|e| map_sqlx_error("query overview job counts", e))?;

        let rows = sqlx::query(
            "SELECT
                id, batch_id, action_type, cloud_account_id, instance_id,
                target_resource_generation, status, attempt_count, max_attempts,
                cloud_operation_id, last_error_code, last_error_message,
                next_run_at, created_at, updated_at, finished_at
             FROM jobs
             WHERE ($1::uuid IS NULL OR tenant_user_id = $1)
             ORDER BY updated_at DESC, created_at DESC, id DESC
             LIMIT $2",
        )
        .bind(personal_uid)
        .bind(MAX_OVERVIEW_RECENT_JOBS)
        .fetch_all(&mut **tx)
        .await
        .map_err(|e| map_sqlx_error("query overview recent jobs", e))?;

        let mut items = Vec::with_capacity(rows.len());
        for row in rows {
            let status_raw: String = row.get("status");
            let status = parse_job_state(&status_raw)?;
            let instance_id: Option<Uuid> = row.get("instance_id");
            let cloud_account_id: Option<Uuid> = row.get("cloud_account_id");
            let (target_type, target_id) = if let Some(iid) = instance_id {
                (Some("instance".to_string()), Some(iid.to_string()))
            } else if let Some(aid) = cloud_account_id {
                (Some("cloud_account".to_string()), Some(aid.to_string()))
            } else {
                (None, None)
            };
            let next_run_at: DateTime<Utc> = row.get("next_run_at");

            items.push(OverviewJobItem {
                id: JobId(row.get("id")),
                batch_id: row.get("batch_id"),
                job_type: row.get("action_type"),
                target_type,
                target_id,
                target_generation: row.get("target_resource_generation"),
                status,
                attempt_count: row.get("attempt_count"),
                max_attempts: row.get("max_attempts"),
                cloud_operation_id: row.get("cloud_operation_id"),
                error_code: row.get("last_error_code"),
                error_message: row.get("last_error_message"),
                next_retry_at: if status == JobState::Retrying {
                    Some(next_run_at)
                } else {
                    None
                },
                created_at: row.get("created_at"),
                updated_at: row.get("updated_at"),
                finished_at: row.get("finished_at"),
            });
        }

        Ok((
            items,
            counts_row.get("active_cnt"),
            counts_row.get("unknown_cnt"),
        ))
    }
}

impl D34Repo {
    /// Query role- and scope-isolated overview summary at an explicit UTC timestamp (`SimClock`-friendly).
    pub async fn get_overview_at(
        &self,
        principal: &AuthPrincipal,
        now: DateTime<Utc>,
    ) -> CoreResult<OverviewSummary> {
        let scope = if principal.role == Role::SuperAdmin {
            OverviewScope::Global
        } else {
            OverviewScope::Personal
        };
        let data = self.query_overview(principal, scope, now).await?;

        let month_estimated_cost = data
            .cost
            .currency_summaries
            .iter()
            .find(|c| c.currency == "USD")
            .or_else(|| data.cost.currency_summaries.first())
            .map(|c| c.current_month_spend)
            .unwrap_or_else(|| Money::new(0, Money::DEFAULT_SCALE, Currency::USD).unwrap());

        let active_alerts = data.active_breaker_locks.len()
            + data.active_countdowns.len()
            + data.failed_notifications.len()
            + usize::try_from(data.unknown_outcome_jobs_count.max(0)).unwrap_or(0);

        Ok(OverviewSummary {
            total_instances: i32::try_from(data.instances.total).unwrap_or(i32::MAX),
            running_instances: i32::try_from(data.instances.running).unwrap_or(i32::MAX),
            stopped_instances: i32::try_from(data.instances.stopped).unwrap_or(i32::MAX),
            breaker_locked_instances: i32::try_from(data.instances.breaker_locked)
                .unwrap_or(i32::MAX),
            pending_destructions: i32::try_from(data.instances.pending_destruction)
                .unwrap_or(i32::MAX),
            active_alerts: i32::try_from(active_alerts).unwrap_or(i32::MAX),
            active_jobs: i32::try_from(data.active_jobs_count).unwrap_or(i32::MAX),
            month_bytes_in: data.traffic.month_bytes_in,
            month_bytes_out: data.traffic.month_bytes_out,
            month_estimated_cost,
            updated_at: data.generated_at,
        })
    }
}

#[async_trait]
impl OverviewRepo for D34Repo {
    async fn get_overview(&self, principal: &AuthPrincipal) -> CoreResult<OverviewSummary> {
        self.get_overview_at(principal, self.clock.now_utc()).await
    }
}
