//! Task D07: 300s paired traffic buckets, non-overlapping hourly/daily/monthly rollups,
//! explicit outage/missingness tracking, and per-instance collection freshness checkpoints.

use crate::db::{begin_rls_tx, begin_scanner_tx, DbContext};
use async_trait::async_trait;
use chrono::{DateTime, Datelike, Duration, NaiveDate, TimeZone, Utc};
use cp_core::{
    AccountId, AwsAccountId, BucketStatus, CoreError, CoreResult, CredentialId, ErrorCode,
    InstanceId, JobId, JobState, MeteringRepo, SortDir, TrafficMetricBucket,
    TrafficSharedPoolLedger, UserId,
};
use serde::{Deserialize, Serialize};
use sqlx::{PgPool, Postgres, Row, Transaction};
use std::collections::{BTreeMap, BTreeSet};
use uuid::Uuid;

pub const METRIC_PERIOD_300S_SECS: i64 = 300;
pub const METRIC_PERIOD_HOURLY_SECS: i64 = 3_600;
pub const METRIC_PERIOD_DAILY_SECS: i64 = 86_400;
pub const DEFAULT_STALE_AFTER_SECS: i64 = 900;
pub const TRAFFIC_CHECKPOINT_ACTION: &str = "traffic_collect_checkpoint";
pub const TRAFFIC_REFRESH_ACTION: &str = "traffic_refresh";

#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BucketGranularity {
    #[serde(rename = "300s")]
    Seconds300,
    Hourly,
    Daily,
}

impl BucketGranularity {
    #[must_use]
    pub const fn period_seconds(self) -> i32 {
        match self {
            Self::Seconds300 => 300,
            Self::Hourly => 3600,
            Self::Daily => 86400,
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct CoarseHourlyBackfillInput {
    pub instance_id: InstanceId,
    pub tenant_user_id: Option<UserId>,
    pub cloud_account_id: AccountId,
    pub resource_generation: i64,
    pub billing_period_month: NaiveDate,
    pub bucket_start: DateTime<Utc>,
    pub bytes_in: Option<i64>,
    pub bytes_out: Option<i64>,
    pub data_quality: BucketStatus,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct CoarseDailyBackfillInput {
    pub instance_id: InstanceId,
    pub tenant_user_id: Option<UserId>,
    pub cloud_account_id: AccountId,
    pub resource_generation: i64,
    pub billing_period_month: NaiveDate,
    pub bucket_date: NaiveDate,
    pub bytes_in: Option<i64>,
    pub bytes_out: Option<i64>,
    pub data_quality: BucketStatus,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct TrafficCollectionCheckpoint {
    pub instance_id: InstanceId,
    pub resource_generation: i64,
    pub last_attempt_at: Option<DateTime<Utc>>,
    pub last_collected_at: Option<DateTime<Utc>>,
    pub last_success_at: Option<DateTime<Utc>>,
    pub coverage_end_at: Option<DateTime<Utc>>,
    pub next_collection_at: Option<DateTime<Utc>>,
    pub consecutive_failures: u32,
    pub last_error_code: Option<String>,
    pub last_error_message: Option<String>,
    pub accelerated: bool,
    pub poll_interval_seconds: i64,
}

#[derive(Clone, Debug)]
pub struct CollectableInstanceRecord {
    pub instance_id: InstanceId,
    pub external_id: Uuid,
    pub cloud_account_id: AccountId,
    pub aws_account_id: AwsAccountId,
    pub tenant_user_id: Option<UserId>,
    pub region: String,
    pub cloud_name: String,
    pub bundle_id: String,
    pub equivalence_group_key: Option<String>,
    pub resource_generation: i64,
    pub cloud_created_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
    pub power_state: String,
    pub lifecycle_state: String,
    pub monitoring_excluded: bool,
    pub credential_id: CredentialId,
    pub credential_version: i64,
    pub catalog_monthly_transfer_bytes: Option<i64>,
    pub catalog_fetched_at: Option<DateTime<Utc>>,
    pub user_control_limit_bytes: Option<i64>,
    pub accelerate_collection: bool,
    pub stale_after_seconds: i32,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct TrafficBucketRow {
    pub id: i64,
    pub bucket_start: DateTime<Utc>,
    pub bucket_end: DateTime<Utc>,
    pub granularity_seconds: i32,
    pub network_in_bytes: Option<i64>,
    pub network_out_bytes: Option<i64>,
    pub total_bytes: Option<i64>,
    pub status: BucketStatus,
    pub source: String,
    pub revision: i32,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BucketCursor {
    pub bucket_start: DateTime<Utc>,
    pub id: i64,
}

#[derive(Clone, Debug)]
pub struct InstanceTrafficSummaryRecord {
    pub instance_id: InstanceId,
    pub external_id: Uuid,
    pub resource_generation: i64,
    pub region: String,
    pub bundle_id: String,
    pub instance_created_at: DateTime<Utc>,
    pub period_start: DateTime<Utc>,
    pub period_end: DateTime<Utc>,
    pub network_in_bytes: i64,
    pub network_out_bytes: i64,
    pub total_bytes: i64,
    pub valid_bucket_count: i64,
    pub gap_count: i64,
    pub used_coarse_backfill: bool,
    pub catalog_monthly_transfer_bytes: Option<i64>,
    pub catalog_fetched_at: Option<DateTime<Utc>>,
    pub user_control_limit_bytes: Option<i64>,
    pub stale_after_seconds: i32,
    pub checkpoint: Option<TrafficCollectionCheckpoint>,
    pub latest_bucket_collected_at: Option<DateTime<Utc>>,
    pub coverage_end_at: Option<DateTime<Utc>>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct EnqueuedTrafficRefresh {
    pub job_id: JobId,
    pub status: JobState,
    pub coalesced: bool,
}

#[derive(Clone, Debug)]
pub struct D07Repo {
    pool: PgPool,
    scanner_pool: Option<PgPool>,
}

impl D07Repo {
    #[must_use]
    pub fn new(pool: PgPool) -> Self {
        Self {
            pool,
            scanner_pool: None,
        }
    }

    #[must_use]
    pub fn with_scanner_pool(app_pool: PgPool, scanner_pool: PgPool) -> Self {
        Self {
            pool: app_pool,
            scanner_pool: Some(scanner_pool),
        }
    }

    #[must_use]
    pub fn app_pool(&self) -> &PgPool {
        &self.pool
    }

    #[must_use]
    pub fn pool(&self) -> &PgPool {
        &self.pool
    }

    #[must_use]
    pub fn scanner_pool(&self) -> &PgPool {
        self.scanner_pool.as_ref().unwrap_or(&self.pool)
    }

    /// Upsert 300-second paired buckets at an explicit timestamp (`SimClock`-friendly) and
    /// recompute non-overlapping hourly, daily, and monthly rollups inside the same transaction.
    pub async fn upsert_buckets_300s_at(
        &self,
        buckets: &[TrafficMetricBucket],
        collected_at: DateTime<Utc>,
    ) -> CoreResult<u64> {
        if buckets.is_empty() {
            return Ok(0);
        }

        for b in buckets {
            validate_300s_bucket(b)?;
        }

        let mut tx = begin_scanner_tx(self.scanner_pool()).await?;
        let mut affected = 0u64;

        type MonthGroupKey = (InstanceId, i64, NaiveDate);
        struct MonthGroupAcc {
            tenant_user_id: Option<UserId>,
            cloud_account_id: AccountId,
            hours: BTreeSet<DateTime<Utc>>,
            days: BTreeSet<NaiveDate>,
        }
        let mut groups: BTreeMap<MonthGroupKey, MonthGroupAcc> = BTreeMap::new();

        for b in buckets {
            let status_str = bucket_status_to_db(b.data_quality);
            let source_str = validate_bucket_source(&b.source)?;

            let res = sqlx::query(
                r#"
                INSERT INTO traffic_metric_buckets_300s (
                    instance_id, tenant_user_id, cloud_account_id, resource_generation,
                    billing_period_month, bucket_start, bucket_end,
                    bytes_in, bytes_out, data_quality, source, revision, collected_at
                )
                VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13)
                ON CONFLICT (instance_id, resource_generation, billing_period_month, bucket_start)
                DO UPDATE SET
                    tenant_user_id = EXCLUDED.tenant_user_id,
                    bytes_in = EXCLUDED.bytes_in,
                    bytes_out = EXCLUDED.bytes_out,
                    data_quality = EXCLUDED.data_quality,
                    source = EXCLUDED.source,
                    revision = CASE
                        WHEN traffic_metric_buckets_300s.bytes_in IS DISTINCT FROM EXCLUDED.bytes_in
                          OR traffic_metric_buckets_300s.bytes_out IS DISTINCT FROM EXCLUDED.bytes_out
                          OR traffic_metric_buckets_300s.data_quality IS DISTINCT FROM EXCLUDED.data_quality
                          OR traffic_metric_buckets_300s.source IS DISTINCT FROM EXCLUDED.source
                        THEN GREATEST(traffic_metric_buckets_300s.revision + 1, EXCLUDED.revision)
                        ELSE traffic_metric_buckets_300s.revision
                    END,
                    collected_at = GREATEST(traffic_metric_buckets_300s.collected_at, EXCLUDED.collected_at)
                WHERE traffic_metric_buckets_300s.data_quality <> 'valid'
                   OR EXCLUDED.data_quality IN ('valid', 'negative_anomaly')
                "#,
            )
            .bind(b.instance_id.0)
            .bind(b.tenant_user_id.map(|u| u.0))
            .bind(b.cloud_account_id.0)
            .bind(b.resource_generation)
            .bind(b.billing_period_month)
            .bind(b.bucket_start)
            .bind(b.bucket_end)
            .bind(b.bytes_in)
            .bind(b.bytes_out)
            .bind(status_str)
            .bind(source_str)
            .bind(b.revision.max(1))
            .bind(collected_at)
            .execute(&mut *tx)
            .await
            .map_err(map_sqlx_err)?;

            affected += res.rows_affected();

            let hour_ts = b
                .bucket_start
                .timestamp()
                .div_euclid(METRIC_PERIOD_HOURLY_SECS)
                * METRIC_PERIOD_HOURLY_SECS;
            let hour_start = DateTime::<Utc>::from_timestamp(hour_ts, 0).ok_or_else(|| {
                CoreError::new(ErrorCode::ValidationError, "invalid hour timestamp")
            })?;
            let day_date = b.bucket_start.date_naive();

            let entry = groups
                .entry((b.instance_id, b.resource_generation, b.billing_period_month))
                .or_insert_with(|| MonthGroupAcc {
                    tenant_user_id: b.tenant_user_id,
                    cloud_account_id: b.cloud_account_id,
                    hours: BTreeSet::new(),
                    days: BTreeSet::new(),
                });
            entry.tenant_user_id = b.tenant_user_id;
            entry.hours.insert(hour_start);
            entry.days.insert(day_date);
        }

        for ((instance_id, resource_generation, billing_period_month), acc) in groups {
            for hour_start in &acc.hours {
                recompute_hourly_from_300s_in_tx(
                    &mut tx,
                    instance_id,
                    acc.tenant_user_id,
                    acc.cloud_account_id,
                    resource_generation,
                    billing_period_month,
                    *hour_start,
                    collected_at,
                )
                .await?;
            }
            for day_date in &acc.days {
                recompute_daily_from_hourly_in_tx(
                    &mut tx,
                    instance_id,
                    acc.tenant_user_id,
                    acc.cloud_account_id,
                    resource_generation,
                    billing_period_month,
                    *day_date,
                    collected_at,
                )
                .await?;
            }
            recompute_monthly_rollup_in_tx(
                &mut tx,
                instance_id,
                acc.tenant_user_id,
                acc.cloud_account_id,
                resource_generation,
                billing_period_month,
                collected_at,
            )
            .await?;
        }

        tx.commit().await.map_err(map_sqlx_err)?;
        Ok(affected)
    }

    /// Store coarse hourly backfill windows ONLY where 300s buckets do not already cover the hour.
    pub async fn upsert_coarse_hourly_rollups(
        &self,
        items: &[CoarseHourlyBackfillInput],
        updated_at: DateTime<Utc>,
    ) -> CoreResult<u64> {
        if items.is_empty() {
            return Ok(0);
        }
        let mut tx = begin_scanner_tx(self.scanner_pool()).await?;
        let mut affected = 0u64;
        type DayAcc = (Option<UserId>, AccountId, BTreeSet<NaiveDate>);
        let mut touched_days: BTreeMap<(InstanceId, i64, NaiveDate), DayAcc> = BTreeMap::new();

        for item in items {
            validate_coarse_hour(item)?;
            let hour_end = item.bucket_start + Duration::seconds(METRIC_PERIOD_HOURLY_SECS);
            let has_300s: bool = sqlx::query_scalar(
                r#"
                SELECT EXISTS(
                    SELECT 1 FROM traffic_metric_buckets_300s
                    WHERE instance_id = $1
                      AND resource_generation = $2
                      AND billing_period_month = $3
                      AND bucket_start >= $4
                      AND bucket_start < $5
                )
                "#,
            )
            .bind(item.instance_id.0)
            .bind(item.resource_generation)
            .bind(item.billing_period_month)
            .bind(item.bucket_start)
            .bind(hour_end)
            .fetch_one(&mut *tx)
            .await
            .map_err(map_sqlx_err)?;

            if has_300s {
                continue;
            }

            let (bytes_in, bytes_out, valid_buckets, missing_buckets) =
                match (item.data_quality, item.bytes_in, item.bytes_out) {
                    (BucketStatus::Valid, Some(bi), Some(bo)) if bi >= 0 && bo >= 0 => {
                        (bi, bo, 1i16, 0i16)
                    }
                    _ => (0i64, 0i64, 0i16, 1i16),
                };

            let res = sqlx::query(
                r#"
                INSERT INTO traffic_rollups_hourly (
                    instance_id, tenant_user_id, cloud_account_id, resource_generation,
                    billing_period_month, bucket_start, bytes_in, bytes_out,
                    expected_buckets, valid_buckets, missing_buckets, coverage_source, revision, updated_at
                )
                VALUES ($1, $2, $3, $4, $5, $6, $7, $8, 1, $9, $10, 'coarse_backfill', 1, $11)
                ON CONFLICT (instance_id, resource_generation, billing_period_month, bucket_start)
                DO UPDATE SET
                    tenant_user_id = EXCLUDED.tenant_user_id,
                    bytes_in = EXCLUDED.bytes_in,
                    bytes_out = EXCLUDED.bytes_out,
                    expected_buckets = 1,
                    valid_buckets = EXCLUDED.valid_buckets,
                    missing_buckets = EXCLUDED.missing_buckets,
                    coverage_source = 'coarse_backfill',
                    revision = traffic_rollups_hourly.revision + 1,
                    updated_at = EXCLUDED.updated_at
                WHERE traffic_rollups_hourly.coverage_source = 'coarse_backfill'
                  AND (traffic_rollups_hourly.valid_buckets = 0 OR EXCLUDED.valid_buckets > 0)
                "#,
            )
            .bind(item.instance_id.0)
            .bind(item.tenant_user_id.map(|u| u.0))
            .bind(item.cloud_account_id.0)
            .bind(item.resource_generation)
            .bind(item.billing_period_month)
            .bind(item.bucket_start)
            .bind(bytes_in)
            .bind(bytes_out)
            .bind(valid_buckets)
            .bind(missing_buckets)
            .bind(updated_at)
            .execute(&mut *tx)
            .await
            .map_err(map_sqlx_err)?;

            affected += res.rows_affected();
            let entry = touched_days
                .entry((
                    item.instance_id,
                    item.resource_generation,
                    item.billing_period_month,
                ))
                .or_insert_with(|| (item.tenant_user_id, item.cloud_account_id, BTreeSet::new()));
            entry.2.insert(item.bucket_start.date_naive());
        }

        for (
            (instance_id, resource_generation, billing_period_month),
            (tenant_user_id, cloud_account_id, days),
        ) in touched_days
        {
            for day_date in days {
                recompute_daily_from_hourly_in_tx(
                    &mut tx,
                    instance_id,
                    tenant_user_id,
                    cloud_account_id,
                    resource_generation,
                    billing_period_month,
                    day_date,
                    updated_at,
                )
                .await?;
            }
            recompute_monthly_rollup_in_tx(
                &mut tx,
                instance_id,
                tenant_user_id,
                cloud_account_id,
                resource_generation,
                billing_period_month,
                updated_at,
            )
            .await?;
        }

        tx.commit().await.map_err(map_sqlx_err)?;
        Ok(affected)
    }

    /// Store coarse daily backfill windows ONLY where hourly/300s rollups do not already cover the day.
    pub async fn upsert_coarse_daily_rollups(
        &self,
        items: &[CoarseDailyBackfillInput],
        updated_at: DateTime<Utc>,
    ) -> CoreResult<u64> {
        if items.is_empty() {
            return Ok(0);
        }
        let mut tx = begin_scanner_tx(self.scanner_pool()).await?;
        let mut affected = 0u64;
        let mut touched_months: BTreeMap<
            (InstanceId, i64, NaiveDate),
            (Option<UserId>, AccountId),
        > = BTreeMap::new();

        for item in items {
            validate_coarse_day(item)?;
            let has_hourly: bool = sqlx::query_scalar(
                r#"
                SELECT EXISTS(
                    SELECT 1 FROM traffic_rollups_hourly
                    WHERE instance_id = $1
                      AND resource_generation = $2
                      AND billing_period_month = $3
                      AND (bucket_start AT TIME ZONE 'UTC')::date = $4
                )
                "#,
            )
            .bind(item.instance_id.0)
            .bind(item.resource_generation)
            .bind(item.billing_period_month)
            .bind(item.bucket_date)
            .fetch_one(&mut *tx)
            .await
            .map_err(map_sqlx_err)?;

            if has_hourly {
                continue;
            }

            let (bytes_in, bytes_out, valid_hours, missing_hours) =
                match (item.data_quality, item.bytes_in, item.bytes_out) {
                    (BucketStatus::Valid, Some(bi), Some(bo)) if bi >= 0 && bo >= 0 => {
                        (bi, bo, 24i16, 0i16)
                    }
                    _ => (0i64, 0i64, 0i16, 24i16),
                };

            let res = sqlx::query(
                r#"
                INSERT INTO traffic_rollups_daily (
                    instance_id, tenant_user_id, cloud_account_id, resource_generation,
                    billing_period_month, bucket_date, bytes_in, bytes_out,
                    valid_hours, missing_hours, coverage_source, revision, updated_at
                )
                VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, 'coarse_backfill', 1, $11)
                ON CONFLICT (instance_id, resource_generation, billing_period_month, bucket_date)
                DO UPDATE SET
                    tenant_user_id = EXCLUDED.tenant_user_id,
                    bytes_in = EXCLUDED.bytes_in,
                    bytes_out = EXCLUDED.bytes_out,
                    valid_hours = EXCLUDED.valid_hours,
                    missing_hours = EXCLUDED.missing_hours,
                    coverage_source = 'coarse_backfill',
                    revision = traffic_rollups_daily.revision + 1,
                    updated_at = EXCLUDED.updated_at
                WHERE traffic_rollups_daily.coverage_source = 'coarse_backfill'
                  AND (traffic_rollups_daily.valid_hours = 0 OR EXCLUDED.valid_hours > 0)
                "#,
            )
            .bind(item.instance_id.0)
            .bind(item.tenant_user_id.map(|u| u.0))
            .bind(item.cloud_account_id.0)
            .bind(item.resource_generation)
            .bind(item.billing_period_month)
            .bind(item.bucket_date)
            .bind(bytes_in)
            .bind(bytes_out)
            .bind(valid_hours)
            .bind(missing_hours)
            .bind(updated_at)
            .execute(&mut *tx)
            .await
            .map_err(map_sqlx_err)?;

            affected += res.rows_affected();
            touched_months.insert(
                (
                    item.instance_id,
                    item.resource_generation,
                    item.billing_period_month,
                ),
                (item.tenant_user_id, item.cloud_account_id),
            );
        }

        for (
            (instance_id, resource_generation, billing_period_month),
            (tenant_user_id, cloud_account_id),
        ) in touched_months
        {
            recompute_monthly_rollup_in_tx(
                &mut tx,
                instance_id,
                tenant_user_id,
                cloud_account_id,
                resource_generation,
                billing_period_month,
                updated_at,
            )
            .await?;
        }

        tx.commit().await.map_err(map_sqlx_err)?;
        Ok(affected)
    }

    /// Persist `control_quota_bytes` on `traffic_rollups_monthly` (creating row if none exists yet).
    #[allow(clippy::too_many_arguments)]
    pub async fn upsert_monthly_quota(
        &self,
        instance_id: InstanceId,
        tenant_user_id: Option<UserId>,
        cloud_account_id: AccountId,
        resource_generation: i64,
        billing_period_month: NaiveDate,
        control_quota_bytes: Option<i64>,
        updated_at: DateTime<Utc>,
    ) -> CoreResult<()> {
        let mut tx = begin_scanner_tx(self.scanner_pool()).await?;
        sqlx::query(
            r#"
            INSERT INTO traffic_rollups_monthly (
                instance_id, tenant_user_id, cloud_account_id, resource_generation,
                billing_period_month, control_quota_bytes, updated_at
            )
            VALUES ($1, $2, $3, $4, $5, $6, $7)
            ON CONFLICT (instance_id, resource_generation, billing_period_month)
            DO UPDATE SET
                tenant_user_id = EXCLUDED.tenant_user_id,
                control_quota_bytes = EXCLUDED.control_quota_bytes,
                updated_at = EXCLUDED.updated_at
            "#,
        )
        .bind(instance_id.0)
        .bind(tenant_user_id.map(|u| u.0))
        .bind(cloud_account_id.0)
        .bind(resource_generation)
        .bind(billing_period_month)
        .bind(control_quota_bytes)
        .bind(updated_at)
        .execute(&mut *tx)
        .await
        .map_err(map_sqlx_err)?;
        tx.commit().await.map_err(map_sqlx_err)?;
        Ok(())
    }

    /// List intervals in `[range_start, range_end)` that already hold `'valid'` buckets or rollups
    /// so gap recovery and coarse backfill never double-count valid intervals.
    pub async fn list_valid_intervals(
        &self,
        instance_id: InstanceId,
        resource_generation: i64,
        range_start: DateTime<Utc>,
        range_end: DateTime<Utc>,
    ) -> CoreResult<Vec<(DateTime<Utc>, DateTime<Utc>)>> {
        let mut tx = begin_scanner_tx(self.scanner_pool()).await?;
        let mut intervals = Vec::new();

        let rows_300s = sqlx::query(
            r#"
            SELECT bucket_start, bucket_end
            FROM traffic_metric_buckets_300s
            WHERE instance_id = $1
              AND resource_generation = $2
              AND bucket_end > $3
              AND bucket_start < $4
              AND data_quality = 'valid'
              AND both_directions_valid = true
            ORDER BY bucket_start ASC
            "#,
        )
        .bind(instance_id.0)
        .bind(resource_generation)
        .bind(range_start)
        .bind(range_end)
        .fetch_all(&mut *tx)
        .await
        .map_err(map_sqlx_err)?;

        for row in rows_300s {
            let s: DateTime<Utc> = row.get("bucket_start");
            let e: DateTime<Utc> = row.get("bucket_end");
            intervals.push((s, e));
        }

        let rows_hourly = sqlx::query(
            r#"
            SELECT bucket_start, bucket_start + interval '1 hour' AS bucket_end
            FROM traffic_rollups_hourly
            WHERE instance_id = $1
              AND resource_generation = $2
              AND coverage_source = 'coarse_backfill'
              AND valid_buckets > 0
              AND bucket_start + interval '1 hour' > $3
              AND bucket_start < $4
            ORDER BY bucket_start ASC
            "#,
        )
        .bind(instance_id.0)
        .bind(resource_generation)
        .bind(range_start)
        .bind(range_end)
        .fetch_all(&mut *tx)
        .await
        .map_err(map_sqlx_err)?;

        for row in rows_hourly {
            let s: DateTime<Utc> = row.get("bucket_start");
            let e: DateTime<Utc> = row.get("bucket_end");
            intervals.push((s, e));
        }

        let rows_daily = sqlx::query(
            r#"
            SELECT (bucket_date::timestamp AT TIME ZONE 'UTC') AS bucket_start,
                   ((bucket_date + 1)::timestamp AT TIME ZONE 'UTC') AS bucket_end
            FROM traffic_rollups_daily
            WHERE instance_id = $1
              AND resource_generation = $2
              AND coverage_source = 'coarse_backfill'
              AND valid_hours > 0
              AND ((bucket_date + 1)::timestamp AT TIME ZONE 'UTC') > $3
              AND (bucket_date::timestamp AT TIME ZONE 'UTC') < $4
            ORDER BY bucket_date ASC
            "#,
        )
        .bind(instance_id.0)
        .bind(resource_generation)
        .bind(range_start)
        .bind(range_end)
        .fetch_all(&mut *tx)
        .await
        .map_err(map_sqlx_err)?;

        for row in rows_daily {
            let s: DateTime<Utc> = row.get("bucket_start");
            let e: DateTime<Utc> = row.get("bucket_end");
            intervals.push((s, e));
        }

        tx.commit().await.map_err(map_sqlx_err)?;
        Ok(intervals)
    }

    /// Find earliest non-valid (`missing`, `partial`, `delayed`, `stale`, `negative_anomaly`) 300s
    /// bucket timestamp since `since` so gap recovery automatically heals earlier outages.
    pub async fn earliest_incomplete_bucket_start(
        &self,
        instance_id: InstanceId,
        resource_generation: i64,
        since: DateTime<Utc>,
    ) -> CoreResult<Option<DateTime<Utc>>> {
        let mut tx = begin_scanner_tx(self.scanner_pool()).await?;
        let earliest: Option<DateTime<Utc>> = sqlx::query_scalar(
            r#"
            SELECT MIN(bucket_start)
            FROM traffic_metric_buckets_300s
            WHERE instance_id = $1
              AND resource_generation = $2
              AND bucket_start >= $3
              AND (data_quality <> 'valid' OR both_directions_valid = false)
            "#,
        )
        .bind(instance_id.0)
        .bind(resource_generation)
        .bind(since)
        .fetch_one(&mut *tx)
        .await
        .map_err(map_sqlx_err)?;
        tx.commit().await.map_err(map_sqlx_err)?;
        Ok(earliest)
    }

    /// Load persistent per-instance collection freshness checkpoint (scanner context).
    pub async fn get_collection_checkpoint_as_scanner(
        &self,
        instance_id: InstanceId,
        resource_generation: i64,
    ) -> CoreResult<Option<TrafficCollectionCheckpoint>> {
        let mut tx = begin_scanner_tx(self.scanner_pool()).await?;
        let cp = load_checkpoint_in_tx(&mut tx, instance_id, resource_generation).await?;
        tx.commit().await.map_err(map_sqlx_err)?;
        Ok(cp)
    }

    /// Persist per-instance collection freshness checkpoint inside `jobs` (terminal `succeeded`
    /// checkpoint row so background execution queues never dequeue it).
    pub async fn save_collection_checkpoint(
        &self,
        tenant_user_id: Option<UserId>,
        cloud_account_id: AccountId,
        checkpoint: &TrafficCollectionCheckpoint,
        updated_at: DateTime<Utc>,
    ) -> CoreResult<()> {
        let mut tx = begin_scanner_tx(self.scanner_pool()).await?;
        let payload = serde_json::to_value(checkpoint).map_err(|e| {
            CoreError::new(
                ErrorCode::InternalError,
                format!("failed to serialize traffic checkpoint: {e}"),
            )
        })?;
        let dedupe_key = format!(
            "traffic_checkpoint:{}:{}",
            checkpoint.instance_id.0, checkpoint.resource_generation
        );

        let existing_id: Option<Uuid> = sqlx::query_scalar(
            r#"
            SELECT id
            FROM jobs
            WHERE instance_id = $1
              AND target_resource_generation = $2
              AND action_type = $3
            ORDER BY created_at ASC
            LIMIT 1
            FOR UPDATE
            "#,
        )
        .bind(checkpoint.instance_id.0)
        .bind(checkpoint.resource_generation)
        .bind(TRAFFIC_CHECKPOINT_ACTION)
        .fetch_optional(&mut *tx)
        .await
        .map_err(map_sqlx_err)?;

        if let Some(job_id) = existing_id {
            sqlx::query(
                r#"
                UPDATE jobs
                SET tenant_user_id = $2,
                    cloud_account_id = $3,
                    checkpoint = $4,
                    last_error_code = $5,
                    last_error_message = $6,
                    finished_at = $7,
                    updated_at = $7
                WHERE id = $1
                "#,
            )
            .bind(job_id)
            .bind(tenant_user_id.map(|u| u.0))
            .bind(cloud_account_id.0)
            .bind(&payload)
            .bind(&checkpoint.last_error_code)
            .bind(&checkpoint.last_error_message)
            .bind(updated_at)
            .execute(&mut *tx)
            .await
            .map_err(map_sqlx_err)?;
        } else {
            sqlx::query(
                r#"
                INSERT INTO jobs (
                    tenant_user_id, cloud_account_id, instance_id, target_resource_generation,
                    action_type, trigger_source, dedupe_key, status, priority_lane, priority,
                    checkpoint, last_error_code, last_error_message, started_at, finished_at, updated_at
                )
                VALUES ($1, $2, $3, $4, $5, 'system_sync', $6, 'succeeded', 3, 10, $7, $8, $9, $10, $10, $10)
                "#,
            )
            .bind(tenant_user_id.map(|u| u.0))
            .bind(cloud_account_id.0)
            .bind(checkpoint.instance_id.0)
            .bind(checkpoint.resource_generation)
            .bind(TRAFFIC_CHECKPOINT_ACTION)
            .bind(&dedupe_key)
            .bind(&payload)
            .bind(&checkpoint.last_error_code)
            .bind(&checkpoint.last_error_message)
            .bind(updated_at)
            .execute(&mut *tx)
            .await
            .map_err(map_sqlx_err)?;
        }

        tx.commit().await.map_err(map_sqlx_err)?;
        Ok(())
    }

    /// Fetch instance metadata, catalog bundle quota, traffic rule, and active credential for collection.
    pub async fn get_instance_for_collection(
        &self,
        instance_id: InstanceId,
    ) -> CoreResult<Option<CollectableInstanceRecord>> {
        let mut tx = begin_scanner_tx(self.scanner_pool()).await?;
        let row = sqlx::query(
            r#"
            SELECT
                i.id,
                i.external_id,
                i.cloud_account_id,
                i.aws_account_id,
                i.tenant_user_id,
                i.region,
                i.cloud_name,
                i.bundle_id,
                i.equivalence_group_key,
                i.resource_generation,
                i.cloud_created_at,
                i.created_at,
                i.power_state,
                i.lifecycle_state,
                i.monitoring_excluded,
                cb.id AS credential_id,
                cb.credential_version,
                cat.monthly_transfer_bytes,
                cat.fetched_at AS catalog_fetched_at,
                tr.control_limit_bytes,
                COALESCE(tr.accelerate_collection, false) AS accelerate_collection,
                COALESCE(tr.stale_after_seconds, 900) AS stale_after_seconds
            FROM instances i
            LEFT JOIN LATERAL (
                SELECT id, credential_version
                FROM cloud_credential_bindings
                WHERE cloud_account_id = i.cloud_account_id
                  AND status = 'active'
                  AND deleted_at IS NULL
                ORDER BY credential_version DESC, created_at DESC
                LIMIT 1
            ) cb ON true
            LEFT JOIN lightsail_catalog_bundles cat
              ON cat.region = i.region AND cat.bundle_id = i.bundle_id
            LEFT JOIN traffic_rules tr
              ON tr.scope_type = 'instance' AND tr.instance_id = i.id AND tr.enabled = true
            WHERE i.id = $1
              AND i.deleted_at IS NULL
            LIMIT 1
            "#,
        )
        .bind(instance_id.0)
        .fetch_optional(&mut *tx)
        .await
        .map_err(map_sqlx_err)?;

        tx.commit().await.map_err(map_sqlx_err)?;
        Ok(row.map(map_collectable_instance_row))
    }

    /// List active monitored instances due for collection (scanner context).
    pub async fn list_collectable_instances(
        &self,
        limit: i64,
    ) -> CoreResult<Vec<CollectableInstanceRecord>> {
        let mut tx = begin_scanner_tx(self.scanner_pool()).await?;
        let rows = sqlx::query(
            r#"
            SELECT
                i.id,
                i.external_id,
                i.cloud_account_id,
                i.aws_account_id,
                i.tenant_user_id,
                i.region,
                i.cloud_name,
                i.bundle_id,
                i.equivalence_group_key,
                i.resource_generation,
                i.cloud_created_at,
                i.created_at,
                i.power_state,
                i.lifecycle_state,
                i.monitoring_excluded,
                cb.id AS credential_id,
                cb.credential_version,
                cat.monthly_transfer_bytes,
                cat.fetched_at AS catalog_fetched_at,
                tr.control_limit_bytes,
                COALESCE(tr.accelerate_collection, false) AS accelerate_collection,
                COALESCE(tr.stale_after_seconds, 900) AS stale_after_seconds
            FROM instances i
            JOIN cloud_accounts ca ON ca.id = i.cloud_account_id
            LEFT JOIN LATERAL (
                SELECT id, credential_version
                FROM cloud_credential_bindings
                WHERE cloud_account_id = i.cloud_account_id
                  AND status = 'active'
                  AND deleted_at IS NULL
                ORDER BY credential_version DESC, created_at DESC
                LIMIT 1
            ) cb ON true
            LEFT JOIN lightsail_catalog_bundles cat
              ON cat.region = i.region AND cat.bundle_id = i.bundle_id
            LEFT JOIN traffic_rules tr
              ON tr.scope_type = 'instance' AND tr.instance_id = i.id AND tr.enabled = true
            WHERE i.deleted_at IS NULL
              AND ca.deleted_at IS NULL
              AND ca.is_enabled = true
              AND i.monitoring_excluded = false
              AND i.lifecycle_state NOT IN ('deleted', 'unmonitored')
            ORDER BY i.created_at ASC, i.id ASC
            LIMIT $1
            "#,
        )
        .bind(limit.clamp(1, 1000))
        .fetch_all(&mut *tx)
        .await
        .map_err(map_sqlx_err)?;

        tx.commit().await.map_err(map_sqlx_err)?;
        Ok(rows.into_iter().map(map_collectable_instance_row).collect())
    }

    /// List active monitored instances due for collection along with their existing checkpoint
    /// in a single query (`LEFT JOIN LATERAL`), eliminating N+1 checkpoint lookups (`PERF-01`).
    pub async fn list_due_collectable_instances(
        &self,
        now_utc: DateTime<Utc>,
        limit: i64,
    ) -> CoreResult<
        Vec<(
            CollectableInstanceRecord,
            Option<TrafficCollectionCheckpoint>,
        )>,
    > {
        let mut tx = begin_scanner_tx(self.scanner_pool()).await?;
        let rows = sqlx::query(
            r#"
            SELECT
                i.id,
                i.external_id,
                i.cloud_account_id,
                i.aws_account_id,
                i.tenant_user_id,
                i.region,
                i.cloud_name,
                i.bundle_id,
                i.equivalence_group_key,
                i.resource_generation,
                i.cloud_created_at,
                i.created_at,
                i.power_state,
                i.lifecycle_state,
                i.monitoring_excluded,
                cb.id AS credential_id,
                cb.credential_version,
                cat.monthly_transfer_bytes,
                cat.fetched_at AS catalog_fetched_at,
                tr.control_limit_bytes,
                COALESCE(tr.accelerate_collection, false) AS accelerate_collection,
                COALESCE(tr.stale_after_seconds, 900) AS stale_after_seconds,
                cp.checkpoint AS checkpoint_json
            FROM instances i
            JOIN cloud_accounts ca ON ca.id = i.cloud_account_id
            LEFT JOIN LATERAL (
                SELECT id, credential_version
                FROM cloud_credential_bindings
                WHERE cloud_account_id = i.cloud_account_id
                  AND status = 'active'
                  AND deleted_at IS NULL
                ORDER BY credential_version DESC, created_at DESC
                LIMIT 1
            ) cb ON true
            LEFT JOIN lightsail_catalog_bundles cat
              ON cat.region = i.region AND cat.bundle_id = i.bundle_id
            LEFT JOIN traffic_rules tr
              ON tr.scope_type = 'instance' AND tr.instance_id = i.id AND tr.enabled = true
            LEFT JOIN LATERAL (
                SELECT j.checkpoint
                FROM jobs j
                WHERE j.instance_id = i.id
                  AND j.target_resource_generation = i.resource_generation
                  AND j.action_type = $3
                ORDER BY j.created_at ASC
                LIMIT 1
            ) cp ON true
            WHERE i.deleted_at IS NULL
              AND ca.deleted_at IS NULL
              AND ca.is_enabled = true
              AND i.monitoring_excluded = false
              AND i.lifecycle_state NOT IN ('deleted', 'unmonitored')
              AND (
                  cp.checkpoint IS NULL
                  OR cp.checkpoint->>'next_collection_at' IS NULL
                  OR (cp.checkpoint->>'next_collection_at')::timestamptz <= $2
              )
            ORDER BY i.created_at ASC, i.id ASC
            LIMIT $1
            "#,
        )
        .bind(limit.clamp(1, 1000))
        .bind(now_utc + Duration::milliseconds(1))
        .bind(TRAFFIC_CHECKPOINT_ACTION)
        .fetch_all(&mut *tx)
        .await
        .map_err(map_sqlx_err)?;

        tx.commit().await.map_err(map_sqlx_err)?;
        let mut out = Vec::with_capacity(rows.len());
        for row in rows {
            let cp_val: Option<serde_json::Value> = row.get("checkpoint_json");
            let cp = match cp_val {
                Some(val) => Some(serde_json::from_value(val).map_err(|e| {
                    CoreError::new(
                        ErrorCode::DatabaseError,
                        format!("invalid traffic checkpoint JSON: {e}"),
                    )
                })?),
                None => None,
            };
            out.push((map_collectable_instance_row(row), cp));
        }
        Ok(out)
    }

    /// Query non-overlapping traffic summary for `[period_start, period_end)` under Forced RLS.
    /// Returns `Ok(None)` if instance does not exist or is invisible to `ctx`.
    pub async fn query_instance_traffic_summary(
        &self,
        ctx: &DbContext,
        instance_id: InstanceId,
        period_start: DateTime<Utc>,
        period_end: DateTime<Utc>,
    ) -> CoreResult<Option<InstanceTrafficSummaryRecord>> {
        if period_end <= period_start {
            return Err(CoreError::new(
                ErrorCode::ValidationError,
                "period_end must be strictly after period_start",
            ));
        }

        let mut tx = begin_rls_tx(&self.pool, ctx).await?;

        let inst_row = sqlx::query(
            r#"
            SELECT
                i.id,
                i.external_id,
                i.resource_generation,
                i.region,
                i.bundle_id,
                COALESCE(i.cloud_created_at, i.created_at) AS instance_created_at,
                cat.monthly_transfer_bytes,
                cat.fetched_at AS catalog_fetched_at,
                tr.control_limit_bytes,
                COALESCE(tr.stale_after_seconds, 900) AS stale_after_seconds
            FROM instances i
            LEFT JOIN lightsail_catalog_bundles cat
              ON cat.region = i.region AND cat.bundle_id = i.bundle_id
            LEFT JOIN traffic_rules tr
              ON tr.scope_type = 'instance' AND tr.instance_id = i.id AND tr.enabled = true
            WHERE (i.id = $1 OR i.external_id = $1)
              AND i.deleted_at IS NULL
            LIMIT 1
            "#,
        )
        .bind(instance_id.0)
        .fetch_optional(&mut *tx)
        .await
        .map_err(map_sqlx_err)?;

        let Some(inst) = inst_row else {
            tx.commit().await.map_err(map_sqlx_err)?;
            return Ok(None);
        };

        let resolved_id = InstanceId::from_uuid(inst.get::<Uuid, _>("id"));
        let external_id: Uuid = inst.get("external_id");
        let resource_generation: i64 = inst.get("resource_generation");
        let region: String = inst.get("region");
        let bundle_id: String = inst.get("bundle_id");
        let instance_created_at: DateTime<Utc> = inst.get("instance_created_at");
        let catalog_monthly_transfer_bytes: Option<i64> = inst.get("monthly_transfer_bytes");
        let catalog_fetched_at: Option<DateTime<Utc>> = inst.get("catalog_fetched_at");
        let user_control_limit_bytes: Option<i64> = inst.get("control_limit_bytes");
        let stale_after_seconds: i32 = inst.get("stale_after_seconds");

        // 1. Aggregate 300s valid buckets + gaps inside [period_start, period_end)
        let row_300s = sqlx::query(
            r#"
            SELECT
                COALESCE(SUM(bytes_in) FILTER (WHERE data_quality = 'valid' AND both_directions_valid), 0)::bigint AS in_bytes,
                COALESCE(SUM(bytes_out) FILTER (WHERE data_quality = 'valid' AND both_directions_valid), 0)::bigint AS out_bytes,
                COUNT(*) FILTER (WHERE data_quality = 'valid' AND both_directions_valid)::bigint AS valid_cnt,
                COUNT(*) FILTER (WHERE NOT (data_quality = 'valid' AND both_directions_valid))::bigint AS gap_cnt,
                MAX(bucket_end) FILTER (WHERE data_quality = 'valid' AND both_directions_valid) AS max_valid_end,
                MAX(collected_at) AS max_collected_at
            FROM traffic_metric_buckets_300s
            WHERE instance_id = $1
              AND resource_generation = $2
              AND bucket_start >= $3
              AND bucket_start < $4
            "#,
        )
        .bind(resolved_id.0)
        .bind(resource_generation)
        .bind(period_start)
        .bind(period_end)
        .fetch_one(&mut *tx)
        .await
        .map_err(map_sqlx_err)?;

        let in_300s: i64 = row_300s.get("in_bytes");
        let out_300s: i64 = row_300s.get("out_bytes");
        let valid_300s: i64 = row_300s.get("valid_cnt");
        let gap_300s: i64 = row_300s.get("gap_cnt");
        let max_valid_300s_end: Option<DateTime<Utc>> = row_300s.get("max_valid_end");
        let latest_bucket_collected_at: Option<DateTime<Utc>> = row_300s.get("max_collected_at");

        // 2. Non-overlapping coarse hourly backfill only (hours with zero 300s buckets)
        let row_coarse_h = sqlx::query(
            r#"
            SELECT
                COALESCE(SUM(bytes_in) FILTER (WHERE valid_buckets > 0), 0)::bigint AS in_bytes,
                COALESCE(SUM(bytes_out) FILTER (WHERE valid_buckets > 0), 0)::bigint AS out_bytes,
                COUNT(*) FILTER (WHERE valid_buckets > 0)::bigint AS valid_cnt,
                COUNT(*) FILTER (WHERE valid_buckets = 0 OR missing_buckets > 0)::bigint AS gap_cnt,
                MAX(bucket_start + interval '1 hour') FILTER (WHERE valid_buckets > 0) AS max_valid_end
            FROM traffic_rollups_hourly
            WHERE instance_id = $1
              AND resource_generation = $2
              AND coverage_source = 'coarse_backfill'
              AND bucket_start >= $3
              AND bucket_start < $4
            "#,
        )
        .bind(resolved_id.0)
        .bind(resource_generation)
        .bind(period_start)
        .bind(period_end)
        .fetch_one(&mut *tx)
        .await
        .map_err(map_sqlx_err)?;

        let in_ch: i64 = row_coarse_h.get("in_bytes");
        let out_ch: i64 = row_coarse_h.get("out_bytes");
        let valid_ch: i64 = row_coarse_h.get("valid_cnt");
        let gap_ch: i64 = row_coarse_h.get("gap_cnt");
        let max_valid_ch_end: Option<DateTime<Utc>> = row_coarse_h.get("max_valid_end");

        // 3. Non-overlapping coarse daily backfill only (days with zero hourly rollups)
        let row_coarse_d = sqlx::query(
            r#"
            SELECT
                COALESCE(SUM(bytes_in) FILTER (WHERE valid_hours > 0), 0)::bigint AS in_bytes,
                COALESCE(SUM(bytes_out) FILTER (WHERE valid_hours > 0), 0)::bigint AS out_bytes,
                COUNT(*) FILTER (WHERE valid_hours > 0)::bigint AS valid_cnt,
                COUNT(*) FILTER (WHERE valid_hours = 0 OR missing_hours > 0)::bigint AS gap_cnt,
                MAX((bucket_date + 1)::timestamp AT TIME ZONE 'UTC') FILTER (WHERE valid_hours > 0) AS max_valid_end
            FROM traffic_rollups_daily
            WHERE instance_id = $1
              AND resource_generation = $2
              AND coverage_source = 'coarse_backfill'
              AND (bucket_date::timestamp AT TIME ZONE 'UTC') >= $3
              AND ((bucket_date + 1)::timestamp AT TIME ZONE 'UTC') <= $4
            "#,
        )
        .bind(resolved_id.0)
        .bind(resource_generation)
        .bind(period_start)
        .bind(period_end)
        .fetch_one(&mut *tx)
        .await
        .map_err(map_sqlx_err)?;

        let in_cd: i64 = row_coarse_d.get("in_bytes");
        let out_cd: i64 = row_coarse_d.get("out_bytes");
        let valid_cd: i64 = row_coarse_d.get("valid_cnt");
        let gap_cd: i64 = row_coarse_d.get("gap_cnt");
        let max_valid_cd_end: Option<DateTime<Utc>> = row_coarse_d.get("max_valid_end");

        // Global latest coverage across current generation
        let global_cov_end: Option<DateTime<Utc>> = sqlx::query_scalar(
            r#"
            SELECT MAX(last_bucket_end)
            FROM traffic_rollups_monthly
            WHERE instance_id = $1 AND resource_generation = $2
            "#,
        )
        .bind(resolved_id.0)
        .bind(resource_generation)
        .fetch_one(&mut *tx)
        .await
        .map_err(map_sqlx_err)?;

        let checkpoint = load_checkpoint_in_tx(&mut tx, resolved_id, resource_generation).await?;

        tx.commit().await.map_err(map_sqlx_err)?;

        let network_in_bytes = in_300s.saturating_add(in_ch).saturating_add(in_cd);
        let network_out_bytes = out_300s.saturating_add(out_ch).saturating_add(out_cd);
        let total_bytes = network_in_bytes.saturating_add(network_out_bytes);
        let valid_bucket_count = valid_300s + valid_ch + valid_cd;
        let gap_count = gap_300s + gap_ch + gap_cd;
        let used_coarse_backfill = (valid_ch + valid_cd) > 0;

        let coverage_end_at = [
            max_valid_300s_end,
            max_valid_ch_end,
            max_valid_cd_end,
            global_cov_end,
            checkpoint.as_ref().and_then(|c| c.coverage_end_at),
        ]
        .into_iter()
        .flatten()
        .max();

        Ok(Some(InstanceTrafficSummaryRecord {
            instance_id: resolved_id,
            external_id,
            resource_generation,
            region,
            bundle_id,
            instance_created_at,
            period_start,
            period_end,
            network_in_bytes,
            network_out_bytes,
            total_bytes,
            valid_bucket_count,
            gap_count,
            used_coarse_backfill,
            catalog_monthly_transfer_bytes,
            catalog_fetched_at,
            user_control_limit_bytes,
            stale_after_seconds,
            checkpoint,
            latest_bucket_collected_at,
            coverage_end_at,
        }))
    }

    /// Paginated keyset-sorted query for 300s, hourly, or daily buckets under Forced RLS.
    #[allow(clippy::too_many_arguments)]
    pub async fn query_instance_buckets(
        &self,
        ctx: &DbContext,
        instance_id: InstanceId,
        granularity: BucketGranularity,
        start: DateTime<Utc>,
        end: DateTime<Utc>,
        limit: u32,
        cursor: Option<&BucketCursor>,
        sort_dir: SortDir,
    ) -> CoreResult<Option<(Vec<TrafficBucketRow>, Option<BucketCursor>, bool, i64)>> {
        if end <= start {
            return Err(CoreError::new(
                ErrorCode::ValidationError,
                "end must be strictly after start",
            ));
        }

        let mut tx = begin_rls_tx(&self.pool, ctx).await?;

        let inst_row = sqlx::query(
            r#"
            SELECT id, resource_generation
            FROM instances
            WHERE (id = $1 OR external_id = $1) AND deleted_at IS NULL
            LIMIT 1
            "#,
        )
        .bind(instance_id.0)
        .fetch_optional(&mut *tx)
        .await
        .map_err(map_sqlx_err)?;

        let Some(inst) = inst_row else {
            tx.commit().await.map_err(map_sqlx_err)?;
            return Ok(None);
        };
        let resolved_id: Uuid = inst.get("id");
        let resource_generation: i64 = inst.get("resource_generation");
        let fetch_limit = i64::from(limit.clamp(1, 200)) + 1;
        let is_asc = matches!(sort_dir, SortDir::Asc);

        let (rows, total_count): (Vec<TrafficBucketRow>, i64) = match granularity {
            BucketGranularity::Seconds300 => {
                let total: i64 = sqlx::query_scalar(
                    r#"
                    SELECT COUNT(*)::bigint
                    FROM traffic_metric_buckets_300s
                    WHERE instance_id = $1 AND resource_generation = $2
                      AND bucket_start >= $3 AND bucket_start < $4
                    "#,
                )
                .bind(resolved_id)
                .bind(resource_generation)
                .bind(start)
                .bind(end)
                .fetch_one(&mut *tx)
                .await
                .map_err(map_sqlx_err)?;

                let cursor_ts = cursor.map(|c| c.bucket_start);
                let cursor_id = cursor.map(|c| c.id);

                let sql = if is_asc {
                    r#"
                    SELECT id, bucket_start, bucket_end, bytes_in, bytes_out, bytes_total, data_quality, source, revision
                    FROM traffic_metric_buckets_300s
                    WHERE instance_id = $1 AND resource_generation = $2
                      AND bucket_start >= $3 AND bucket_start < $4
                      AND ($5::timestamptz IS NULL OR (bucket_start, id) > ($5, $6))
                    ORDER BY bucket_start ASC, id ASC
                    LIMIT $7
                    "#
                } else {
                    r#"
                    SELECT id, bucket_start, bucket_end, bytes_in, bytes_out, bytes_total, data_quality, source, revision
                    FROM traffic_metric_buckets_300s
                    WHERE instance_id = $1 AND resource_generation = $2
                      AND bucket_start >= $3 AND bucket_start < $4
                      AND ($5::timestamptz IS NULL OR (bucket_start, id) < ($5, $6))
                    ORDER BY bucket_start DESC, id DESC
                    LIMIT $7
                    "#
                };

                let db_rows = sqlx::query(sql)
                    .bind(resolved_id)
                    .bind(resource_generation)
                    .bind(start)
                    .bind(end)
                    .bind(cursor_ts)
                    .bind(cursor_id.unwrap_or(0))
                    .bind(fetch_limit)
                    .fetch_all(&mut *tx)
                    .await
                    .map_err(map_sqlx_err)?;

                let mut items = Vec::with_capacity(db_rows.len());
                for r in db_rows {
                    let status =
                        bucket_status_from_db(r.get::<String, _>("data_quality").as_str())?;
                    let bytes_in: Option<i64> = r.get("bytes_in");
                    let bytes_out: Option<i64> = r.get("bytes_out");
                    let total_bytes: Option<i64> = r.get("bytes_total");
                    items.push(TrafficBucketRow {
                        id: r.get("id"),
                        bucket_start: r.get("bucket_start"),
                        bucket_end: r.get("bucket_end"),
                        granularity_seconds: 300,
                        network_in_bytes: bytes_in,
                        network_out_bytes: bytes_out,
                        total_bytes,
                        status,
                        source: r.get("source"),
                        revision: r.get("revision"),
                    });
                }
                (items, total)
            }
            BucketGranularity::Hourly => {
                let total: i64 = sqlx::query_scalar(
                    r#"
                    SELECT COUNT(*)::bigint
                    FROM traffic_rollups_hourly
                    WHERE instance_id = $1 AND resource_generation = $2
                      AND bucket_start >= $3 AND bucket_start < $4
                    "#,
                )
                .bind(resolved_id)
                .bind(resource_generation)
                .bind(start)
                .bind(end)
                .fetch_one(&mut *tx)
                .await
                .map_err(map_sqlx_err)?;

                let cursor_ts = cursor.map(|c| c.bucket_start);
                let cursor_id = cursor.map(|c| c.id);

                let sql = if is_asc {
                    r#"
                    SELECT id, bucket_start, bytes_in, bytes_out, valid_buckets, missing_buckets, coverage_source, revision
                    FROM traffic_rollups_hourly
                    WHERE instance_id = $1 AND resource_generation = $2
                      AND bucket_start >= $3 AND bucket_start < $4
                      AND ($5::timestamptz IS NULL OR (bucket_start, id) > ($5, $6))
                    ORDER BY bucket_start ASC, id ASC
                    LIMIT $7
                    "#
                } else {
                    r#"
                    SELECT id, bucket_start, bytes_in, bytes_out, valid_buckets, missing_buckets, coverage_source, revision
                    FROM traffic_rollups_hourly
                    WHERE instance_id = $1 AND resource_generation = $2
                      AND bucket_start >= $3 AND bucket_start < $4
                      AND ($5::timestamptz IS NULL OR (bucket_start, id) < ($5, $6))
                    ORDER BY bucket_start DESC, id DESC
                    LIMIT $7
                    "#
                };

                let db_rows = sqlx::query(sql)
                    .bind(resolved_id)
                    .bind(resource_generation)
                    .bind(start)
                    .bind(end)
                    .bind(cursor_ts)
                    .bind(cursor_id.unwrap_or(0))
                    .bind(fetch_limit)
                    .fetch_all(&mut *tx)
                    .await
                    .map_err(map_sqlx_err)?;

                let mut items = Vec::with_capacity(db_rows.len());
                for r in db_rows {
                    let b_start: DateTime<Utc> = r.get("bucket_start");
                    let valid_buckets: i16 = r.get("valid_buckets");
                    let missing_buckets: i16 = r.get("missing_buckets");
                    let (network_in_bytes, network_out_bytes, total_bytes, status) =
                        rollup_projection(
                            r.get::<i64, _>("bytes_in"),
                            r.get::<i64, _>("bytes_out"),
                            i64::from(valid_buckets),
                            i64::from(missing_buckets),
                        );
                    items.push(TrafficBucketRow {
                        id: r.get("id"),
                        bucket_start: b_start,
                        bucket_end: b_start + Duration::seconds(METRIC_PERIOD_HOURLY_SECS),
                        granularity_seconds: METRIC_PERIOD_HOURLY_SECS as i32,
                        network_in_bytes,
                        network_out_bytes,
                        total_bytes,
                        status,
                        source: r.get("coverage_source"),
                        revision: r.get("revision"),
                    });
                }
                (items, total)
            }
            BucketGranularity::Daily => {
                let start_date = start.date_naive();
                let end_date = (end - Duration::nanoseconds(1)).date_naive();
                let total: i64 = sqlx::query_scalar(
                    r#"
                    SELECT COUNT(*)::bigint
                    FROM traffic_rollups_daily
                    WHERE instance_id = $1 AND resource_generation = $2
                      AND bucket_date >= $3 AND bucket_date <= $4
                    "#,
                )
                .bind(resolved_id)
                .bind(resource_generation)
                .bind(start_date)
                .bind(end_date)
                .fetch_one(&mut *tx)
                .await
                .map_err(map_sqlx_err)?;

                let cursor_date = cursor.map(|c| c.bucket_start.date_naive());
                let cursor_id = cursor.map(|c| c.id);

                let sql = if is_asc {
                    r#"
                    SELECT id, bucket_date, bytes_in, bytes_out, valid_hours, missing_hours, coverage_source, revision
                    FROM traffic_rollups_daily
                    WHERE instance_id = $1 AND resource_generation = $2
                      AND bucket_date >= $3 AND bucket_date <= $4
                      AND ($5::date IS NULL OR (bucket_date, id) > ($5, $6))
                    ORDER BY bucket_date ASC, id ASC
                    LIMIT $7
                    "#
                } else {
                    r#"
                    SELECT id, bucket_date, bytes_in, bytes_out, valid_hours, missing_hours, coverage_source, revision
                    FROM traffic_rollups_daily
                    WHERE instance_id = $1 AND resource_generation = $2
                      AND bucket_date >= $3 AND bucket_date <= $4
                      AND ($5::date IS NULL OR (bucket_date, id) < ($5, $6))
                    ORDER BY bucket_date DESC, id DESC
                    LIMIT $7
                    "#
                };

                let db_rows = sqlx::query(sql)
                    .bind(resolved_id)
                    .bind(resource_generation)
                    .bind(start_date)
                    .bind(end_date)
                    .bind(cursor_date)
                    .bind(cursor_id.unwrap_or(0))
                    .bind(fetch_limit)
                    .fetch_all(&mut *tx)
                    .await
                    .map_err(map_sqlx_err)?;

                let mut items = Vec::with_capacity(db_rows.len());
                for r in db_rows {
                    let b_date: NaiveDate = r.get("bucket_date");
                    let b_start =
                        Utc.from_utc_datetime(&b_date.and_hms_opt(0, 0, 0).expect("midnight"));
                    let valid_hours: i16 = r.get("valid_hours");
                    let missing_hours: i16 = r.get("missing_hours");
                    let (network_in_bytes, network_out_bytes, total_bytes, status) =
                        rollup_projection(
                            r.get::<i64, _>("bytes_in"),
                            r.get::<i64, _>("bytes_out"),
                            i64::from(valid_hours),
                            i64::from(missing_hours),
                        );
                    items.push(TrafficBucketRow {
                        id: r.get("id"),
                        bucket_start: b_start,
                        bucket_end: b_start + Duration::days(1),
                        granularity_seconds: METRIC_PERIOD_DAILY_SECS as i32,
                        network_in_bytes,
                        network_out_bytes,
                        total_bytes,
                        status,
                        source: r.get("coverage_source"),
                        revision: r.get("revision"),
                    });
                }
                (items, total)
            }
        };

        tx.commit().await.map_err(map_sqlx_err)?;

        let page_limit = limit.clamp(1, 200) as usize;
        let has_more = rows.len() > page_limit;
        let mut page_items = rows;
        if has_more {
            page_items.truncate(page_limit);
        }
        let next_cursor = if has_more {
            page_items.last().map(|last| BucketCursor {
                bucket_start: last.bucket_start,
                id: last.id,
            })
        } else {
            None
        };

        Ok(Some((page_items, next_cursor, has_more, total_count)))
    }

    /// Export non-overlapping traffic history (300s + disjoint coarse hourly/daily) in ascending order.
    pub async fn export_instance_buckets(
        &self,
        ctx: &DbContext,
        instance_id: InstanceId,
        start: DateTime<Utc>,
        end: DateTime<Utc>,
    ) -> CoreResult<Option<Vec<TrafficBucketRow>>> {
        if end <= start {
            return Err(CoreError::new(
                ErrorCode::ValidationError,
                "end must be strictly after start",
            ));
        }

        let mut tx = begin_rls_tx(&self.pool, ctx).await?;

        let inst_row = sqlx::query(
            r#"
            SELECT id, resource_generation
            FROM instances
            WHERE (id = $1 OR external_id = $1) AND deleted_at IS NULL
            LIMIT 1
            "#,
        )
        .bind(instance_id.0)
        .fetch_optional(&mut *tx)
        .await
        .map_err(map_sqlx_err)?;

        let Some(inst) = inst_row else {
            tx.commit().await.map_err(map_sqlx_err)?;
            return Ok(None);
        };
        let resolved_id: Uuid = inst.get("id");
        let resource_generation: i64 = inst.get("resource_generation");

        let mut exported = Vec::new();

        let rows_300s = sqlx::query(
            r#"
            SELECT id, bucket_start, bucket_end, bytes_in, bytes_out, bytes_total, data_quality, source, revision
            FROM traffic_metric_buckets_300s
            WHERE instance_id = $1 AND resource_generation = $2
              AND bucket_start >= $3 AND bucket_start < $4
            ORDER BY bucket_start ASC, id ASC
            "#,
        )
        .bind(resolved_id)
        .bind(resource_generation)
        .bind(start)
        .bind(end)
        .fetch_all(&mut *tx)
        .await
        .map_err(map_sqlx_err)?;

        for r in rows_300s {
            let status = bucket_status_from_db(r.get::<String, _>("data_quality").as_str())?;
            exported.push(TrafficBucketRow {
                id: r.get("id"),
                bucket_start: r.get("bucket_start"),
                bucket_end: r.get("bucket_end"),
                granularity_seconds: 300,
                network_in_bytes: r.get("bytes_in"),
                network_out_bytes: r.get("bytes_out"),
                total_bytes: r.get("bytes_total"),
                status,
                source: r.get("source"),
                revision: r.get("revision"),
            });
        }

        let rows_ch = sqlx::query(
            r#"
            SELECT id, bucket_start, bytes_in, bytes_out, valid_buckets, missing_buckets, coverage_source, revision
            FROM traffic_rollups_hourly
            WHERE instance_id = $1 AND resource_generation = $2
              AND coverage_source = 'coarse_backfill'
              AND bucket_start >= $3 AND bucket_start < $4
            ORDER BY bucket_start ASC, id ASC
            "#,
        )
        .bind(resolved_id)
        .bind(resource_generation)
        .bind(start)
        .bind(end)
        .fetch_all(&mut *tx)
        .await
        .map_err(map_sqlx_err)?;

        for r in rows_ch {
            let b_start: DateTime<Utc> = r.get("bucket_start");
            let valid_buckets: i16 = r.get("valid_buckets");
            let missing_buckets: i16 = r.get("missing_buckets");
            let (network_in_bytes, network_out_bytes, total_bytes, status) = rollup_projection(
                r.get::<i64, _>("bytes_in"),
                r.get::<i64, _>("bytes_out"),
                i64::from(valid_buckets),
                i64::from(missing_buckets),
            );
            exported.push(TrafficBucketRow {
                id: r.get("id"),
                bucket_start: b_start,
                bucket_end: b_start + Duration::seconds(METRIC_PERIOD_HOURLY_SECS),
                granularity_seconds: METRIC_PERIOD_HOURLY_SECS as i32,
                network_in_bytes,
                network_out_bytes,
                total_bytes,
                status,
                source: r.get("coverage_source"),
                revision: r.get("revision"),
            });
        }

        let rows_cd = sqlx::query(
            r#"
            SELECT id, bucket_date, bytes_in, bytes_out, valid_hours, missing_hours, coverage_source, revision
            FROM traffic_rollups_daily
            WHERE instance_id = $1 AND resource_generation = $2
              AND coverage_source = 'coarse_backfill'
              AND (bucket_date::timestamp AT TIME ZONE 'UTC') >= $3
              AND ((bucket_date + 1)::timestamp AT TIME ZONE 'UTC') <= $4
            ORDER BY bucket_date ASC, id ASC
            "#,
        )
        .bind(resolved_id)
        .bind(resource_generation)
        .bind(start)
        .bind(end)
        .fetch_all(&mut *tx)
        .await
        .map_err(map_sqlx_err)?;

        for r in rows_cd {
            let b_date: NaiveDate = r.get("bucket_date");
            let b_start = Utc.from_utc_datetime(&b_date.and_hms_opt(0, 0, 0).expect("midnight"));
            let valid_hours: i16 = r.get("valid_hours");
            let missing_hours: i16 = r.get("missing_hours");
            let (network_in_bytes, network_out_bytes, total_bytes, status) = rollup_projection(
                r.get::<i64, _>("bytes_in"),
                r.get::<i64, _>("bytes_out"),
                i64::from(valid_hours),
                i64::from(missing_hours),
            );
            exported.push(TrafficBucketRow {
                id: r.get("id"),
                bucket_start: b_start,
                bucket_end: b_start + Duration::days(1),
                granularity_seconds: METRIC_PERIOD_DAILY_SECS as i32,
                network_in_bytes,
                network_out_bytes,
                total_bytes,
                status,
                source: r.get("coverage_source"),
                revision: r.get("revision"),
            });
        }

        tx.commit().await.map_err(map_sqlx_err)?;

        exported.sort_by_key(|b| (b.bucket_start, b.granularity_seconds, b.id));
        Ok(Some(exported))
    }

    /// Enqueue or coalesce an active manual traffic refresh job for an instance under Forced RLS.
    pub async fn enqueue_or_coalesce_traffic_refresh(
        &self,
        ctx: &DbContext,
        instance_id: InstanceId,
        actor_user_id: UserId,
        request_id: &str,
    ) -> CoreResult<EnqueuedTrafficRefresh> {
        let mut tx = begin_rls_tx(&self.pool, ctx).await?;

        let inst = sqlx::query(
            r#"
            SELECT id, tenant_user_id, cloud_account_id, resource_generation
            FROM instances
            WHERE (id = $1 OR external_id = $1) AND deleted_at IS NULL
            LIMIT 1
            "#,
        )
        .bind(instance_id.0)
        .fetch_optional(&mut *tx)
        .await
        .map_err(map_sqlx_err)?;

        let Some(row) = inst else {
            return Err(CoreError::new(
                ErrorCode::NotFound,
                format!("instance {} not found", instance_id.0),
            ));
        };

        let resolved_id: Uuid = row.get("id");
        let tenant_user_id: Option<Uuid> = row.get("tenant_user_id");
        let cloud_account_id: Uuid = row.get("cloud_account_id");
        let resource_generation: i64 = row.get("resource_generation");

        let dedupe_key = format!("traffic_refresh:{resolved_id}:{resource_generation}");
        let input_ref = serde_json::json!({
            "instance_id": resolved_id,
            "resource_generation": resource_generation,
        });

        let inserted_id: Option<Uuid> = sqlx::query_scalar(
            r#"
            INSERT INTO jobs (
                tenant_user_id, actor_user_id, cloud_account_id, instance_id,
                target_resource_generation, action_type, trigger_source, dedupe_key,
                status, priority_lane, priority, input_ref, request_id
            )
            VALUES ($1, $2, $3, $4, $5, $6, 'api', $7, 'queued', 1, 120, $8, $9)
            ON CONFLICT (dedupe_key)
                WHERE dedupe_key IS NOT NULL
                  AND status IN ('queued', 'running', 'waiting_cloud', 'waiting_verification', 'retrying')
            DO NOTHING
            RETURNING id
            "#,
        )
        .bind(tenant_user_id)
        .bind(actor_user_id.0)
        .bind(cloud_account_id)
        .bind(resolved_id)
        .bind(resource_generation)
        .bind(TRAFFIC_REFRESH_ACTION)
        .bind(&dedupe_key)
        .bind(&input_ref)
        .bind(request_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(map_sqlx_err)?;

        let result = if let Some(job_id) = inserted_id {
            EnqueuedTrafficRefresh {
                job_id: JobId::from_uuid(job_id),
                status: JobState::Queued,
                coalesced: false,
            }
        } else {
            let existing = sqlx::query(
                r#"
                SELECT id, status
                FROM jobs
                WHERE dedupe_key = $1
                  AND status IN ('queued', 'running', 'waiting_cloud', 'waiting_verification', 'retrying')
                ORDER BY created_at DESC
                LIMIT 1
                "#,
            )
            .bind(&dedupe_key)
            .fetch_one(&mut *tx)
            .await
            .map_err(map_sqlx_err)?;

            let status_str: String = existing.get("status");
            EnqueuedTrafficRefresh {
                job_id: JobId::from_uuid(existing.get::<Uuid, _>("id")),
                status: job_state_from_db(&status_str),
                coalesced: true,
            }
        };

        tx.commit().await.map_err(map_sqlx_err)?;
        Ok(result)
    }

    /// Mark an enqueued traffic refresh job as terminal `succeeded` or `failed` (scanner context).
    pub async fn complete_traffic_refresh_job(
        &self,
        job_id: JobId,
        succeeded: bool,
        error_code: Option<&str>,
        error_message: Option<&str>,
        finished_at: DateTime<Utc>,
    ) -> CoreResult<()> {
        let mut tx = begin_scanner_tx(self.scanner_pool()).await?;
        let status = if succeeded { "succeeded" } else { "failed" };
        sqlx::query(
            r#"
            UPDATE jobs
            SET status = $2,
                last_error_code = $3,
                last_error_message = $4,
                finished_at = $5,
                updated_at = $5
            WHERE id = $1
            "#,
        )
        .bind(job_id.0)
        .bind(status)
        .bind(error_code)
        .bind(error_message)
        .bind(finished_at)
        .execute(&mut *tx)
        .await
        .map_err(map_sqlx_err)?;
        tx.commit().await.map_err(map_sqlx_err)?;
        Ok(())
    }
}

#[async_trait]
impl MeteringRepo for D07Repo {
    async fn upsert_buckets_300s(&self, buckets: &[TrafficMetricBucket]) -> CoreResult<u64> {
        self.upsert_buckets_300s_at(buckets, Utc::now()).await
    }

    async fn get_shared_pool_ledger(
        &self,
        account_id: AccountId,
        region: &str,
        equivalence_group_key: &str,
        billing_period_month: NaiveDate,
    ) -> CoreResult<Option<TrafficSharedPoolLedger>> {
        let mut tx = begin_scanner_tx(self.scanner_pool()).await?;
        let row = sqlx::query(
            r#"
            SELECT id, cloud_account_id, region, equivalence_group_key, billing_period_month,
                   pool_limit_bytes, is_quota_known, active_instance_count, deleted_instance_count,
                   consumed_in_bytes, consumed_out_bytes, billable_overage_out_bytes, unverified_bytes, revision
            FROM traffic_shared_pool_ledger
            WHERE cloud_account_id = $1
              AND region = $2
              AND equivalence_group_key = $3
              AND billing_period_month = $4
            LIMIT 1
            "#,
        )
        .bind(account_id.0)
        .bind(region)
        .bind(equivalence_group_key)
        .bind(billing_period_month)
        .fetch_optional(&mut *tx)
        .await
        .map_err(map_sqlx_err)?;

        tx.commit().await.map_err(map_sqlx_err)?;

        Ok(row.map(|r| TrafficSharedPoolLedger {
            id: r.get("id"),
            cloud_account_id: AccountId::from_uuid(r.get("cloud_account_id")),
            region: r.get("region"),
            equivalence_group_key: r.get("equivalence_group_key"),
            billing_period_month: r.get("billing_period_month"),
            pool_limit_bytes: r.get("pool_limit_bytes"),
            is_quota_known: r.get("is_quota_known"),
            active_instance_count: r.get("active_instance_count"),
            deleted_instance_count: r.get("deleted_instance_count"),
            consumed_in_bytes: r.get("consumed_in_bytes"),
            consumed_out_bytes: r.get("consumed_out_bytes"),
            billable_overage_out_bytes: r.get("billable_overage_out_bytes"),
            unverified_bytes: r.get("unverified_bytes"),
            revision: r.get("revision"),
        }))
    }
}

async fn load_checkpoint_in_tx(
    tx: &mut Transaction<'_, Postgres>,
    instance_id: InstanceId,
    resource_generation: i64,
) -> CoreResult<Option<TrafficCollectionCheckpoint>> {
    let row = sqlx::query(
        r#"
        SELECT checkpoint
        FROM jobs
        WHERE instance_id = $1
          AND target_resource_generation = $2
          AND action_type = $3
        ORDER BY created_at ASC
        LIMIT 1
        "#,
    )
    .bind(instance_id.0)
    .bind(resource_generation)
    .bind(TRAFFIC_CHECKPOINT_ACTION)
    .fetch_optional(&mut **tx)
    .await
    .map_err(map_sqlx_err)?;

    let Some(r) = row else {
        return Ok(None);
    };
    let val: serde_json::Value = r.get("checkpoint");
    let parsed: TrafficCollectionCheckpoint = serde_json::from_value(val).map_err(|e| {
        CoreError::new(
            ErrorCode::DatabaseError,
            format!("invalid traffic checkpoint JSON: {e}"),
        )
    })?;
    Ok(Some(parsed))
}

#[allow(clippy::too_many_arguments)]
async fn recompute_hourly_from_300s_in_tx(
    tx: &mut Transaction<'_, Postgres>,
    instance_id: InstanceId,
    tenant_user_id: Option<UserId>,
    cloud_account_id: AccountId,
    resource_generation: i64,
    billing_period_month: NaiveDate,
    hour_start: DateTime<Utc>,
    updated_at: DateTime<Utc>,
) -> CoreResult<()> {
    let hour_end = hour_start + Duration::seconds(METRIC_PERIOD_HOURLY_SECS);
    sqlx::query(
        r#"
        WITH agg AS (
            SELECT
                COALESCE(SUM(bytes_in) FILTER (WHERE data_quality = 'valid' AND both_directions_valid), 0)::bigint AS bytes_in,
                COALESCE(SUM(bytes_out) FILTER (WHERE data_quality = 'valid' AND both_directions_valid), 0)::bigint AS bytes_out,
                COUNT(*) FILTER (WHERE data_quality = 'valid' AND both_directions_valid)::smallint AS valid_buckets,
                COUNT(*) FILTER (WHERE NOT (data_quality = 'valid' AND both_directions_valid))::smallint AS missing_buckets
            FROM traffic_metric_buckets_300s
            WHERE instance_id = $1
              AND resource_generation = $2
              AND billing_period_month = $3
              AND bucket_start >= $4
              AND bucket_start < $5
        )
        INSERT INTO traffic_rollups_hourly (
            instance_id, tenant_user_id, cloud_account_id, resource_generation,
            billing_period_month, bucket_start, bytes_in, bytes_out,
            expected_buckets, valid_buckets, missing_buckets, coverage_source, revision, updated_at
        )
        SELECT
            $1, $6, $7, $2,
            $3, $4, agg.bytes_in, agg.bytes_out,
            12, agg.valid_buckets, agg.missing_buckets, '300s_agg', 1, $8
        FROM agg
        ON CONFLICT (instance_id, resource_generation, billing_period_month, bucket_start)
        DO UPDATE SET
            tenant_user_id = EXCLUDED.tenant_user_id,
            bytes_in = EXCLUDED.bytes_in,
            bytes_out = EXCLUDED.bytes_out,
            expected_buckets = 12,
            valid_buckets = EXCLUDED.valid_buckets,
            missing_buckets = EXCLUDED.missing_buckets,
            coverage_source = '300s_agg',
            revision = CASE
                WHEN traffic_rollups_hourly.bytes_in IS DISTINCT FROM EXCLUDED.bytes_in
                  OR traffic_rollups_hourly.bytes_out IS DISTINCT FROM EXCLUDED.bytes_out
                  OR traffic_rollups_hourly.valid_buckets IS DISTINCT FROM EXCLUDED.valid_buckets
                  OR traffic_rollups_hourly.missing_buckets IS DISTINCT FROM EXCLUDED.missing_buckets
                  OR traffic_rollups_hourly.coverage_source IS DISTINCT FROM EXCLUDED.coverage_source
                THEN traffic_rollups_hourly.revision + 1
                ELSE traffic_rollups_hourly.revision
            END,
            updated_at = EXCLUDED.updated_at
        "#,
    )
    .bind(instance_id.0)
    .bind(resource_generation)
    .bind(billing_period_month)
    .bind(hour_start)
    .bind(hour_end)
    .bind(tenant_user_id.map(|u| u.0))
    .bind(cloud_account_id.0)
    .bind(updated_at)
    .execute(&mut **tx)
    .await
    .map_err(map_sqlx_err)?;

    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn recompute_daily_from_hourly_in_tx(
    tx: &mut Transaction<'_, Postgres>,
    instance_id: InstanceId,
    tenant_user_id: Option<UserId>,
    cloud_account_id: AccountId,
    resource_generation: i64,
    billing_period_month: NaiveDate,
    bucket_date: NaiveDate,
    updated_at: DateTime<Utc>,
) -> CoreResult<()> {
    sqlx::query(
        r#"
        WITH agg AS (
            SELECT
                COALESCE(SUM(bytes_in), 0)::bigint AS bytes_in,
                COALESCE(SUM(bytes_out), 0)::bigint AS bytes_out,
                COUNT(*) FILTER (WHERE valid_buckets > 0 AND missing_buckets = 0)::smallint AS valid_hours,
                COUNT(*) FILTER (WHERE missing_buckets > 0 OR valid_buckets = 0)::smallint AS missing_hours,
                CASE
                    WHEN BOOL_OR(coverage_source = 'coarse_backfill') THEN 'mixed'
                    ELSE 'hourly_agg'
                END AS coverage_source
            FROM traffic_rollups_hourly
            WHERE instance_id = $1
              AND resource_generation = $2
              AND billing_period_month = $3
              AND (bucket_start AT TIME ZONE 'UTC')::date = $4
        )
        INSERT INTO traffic_rollups_daily (
            instance_id, tenant_user_id, cloud_account_id, resource_generation,
            billing_period_month, bucket_date, bytes_in, bytes_out,
            valid_hours, missing_hours, coverage_source, revision, updated_at
        )
        SELECT
            $1, $5, $6, $2,
            $3, $4, agg.bytes_in, agg.bytes_out,
            agg.valid_hours, agg.missing_hours, agg.coverage_source, 1, $7
        FROM agg
        ON CONFLICT (instance_id, resource_generation, billing_period_month, bucket_date)
        DO UPDATE SET
            tenant_user_id = EXCLUDED.tenant_user_id,
            bytes_in = EXCLUDED.bytes_in,
            bytes_out = EXCLUDED.bytes_out,
            valid_hours = EXCLUDED.valid_hours,
            missing_hours = EXCLUDED.missing_hours,
            coverage_source = EXCLUDED.coverage_source,
            revision = CASE
                WHEN traffic_rollups_daily.bytes_in IS DISTINCT FROM EXCLUDED.bytes_in
                  OR traffic_rollups_daily.bytes_out IS DISTINCT FROM EXCLUDED.bytes_out
                  OR traffic_rollups_daily.valid_hours IS DISTINCT FROM EXCLUDED.valid_hours
                  OR traffic_rollups_daily.missing_hours IS DISTINCT FROM EXCLUDED.missing_hours
                  OR traffic_rollups_daily.coverage_source IS DISTINCT FROM EXCLUDED.coverage_source
                THEN traffic_rollups_daily.revision + 1
                ELSE traffic_rollups_daily.revision
            END,
            updated_at = EXCLUDED.updated_at
        "#,
    )
    .bind(instance_id.0)
    .bind(resource_generation)
    .bind(billing_period_month)
    .bind(bucket_date)
    .bind(tenant_user_id.map(|u| u.0))
    .bind(cloud_account_id.0)
    .bind(updated_at)
    .execute(&mut **tx)
    .await
    .map_err(map_sqlx_err)?;

    Ok(())
}

async fn recompute_monthly_rollup_in_tx(
    tx: &mut Transaction<'_, Postgres>,
    instance_id: InstanceId,
    tenant_user_id: Option<UserId>,
    cloud_account_id: AccountId,
    resource_generation: i64,
    billing_period_month: NaiveDate,
    updated_at: DateTime<Utc>,
) -> CoreResult<()> {
    sqlx::query(
        r#"
        WITH daily_agg AS (
            SELECT
                COALESCE(SUM(bytes_in), 0)::bigint AS bytes_in,
                COALESCE(SUM(bytes_out), 0)::bigint AS bytes_out,
                COALESCE(SUM(valid_hours), 0)::bigint AS valid_hours,
                COALESCE(SUM(missing_hours), 0)::bigint AS missing_hours,
                MAX((bucket_date + 1)::timestamp AT TIME ZONE 'UTC') FILTER (WHERE valid_hours > 0) AS max_daily_end
            FROM traffic_rollups_daily
            WHERE instance_id = $1
              AND resource_generation = $2
              AND billing_period_month = $3
        ),
        b300_agg AS (
            SELECT
                COUNT(*) FILTER (WHERE data_quality = 'valid' AND both_directions_valid)::bigint AS valid_300s,
                COUNT(*) FILTER (WHERE NOT (data_quality = 'valid' AND both_directions_valid))::bigint AS missing_300s,
                MAX(bucket_end) FILTER (WHERE data_quality = 'valid' AND both_directions_valid) AS max_300s_end
            FROM traffic_metric_buckets_300s
            WHERE instance_id = $1
              AND resource_generation = $2
              AND billing_period_month = $3
        ),
        hourly_agg AS (
            SELECT
                MAX(bucket_start + interval '1 hour') FILTER (WHERE valid_buckets > 0) AS max_hourly_end,
                BOOL_OR(missing_buckets > 0 OR valid_buckets = 0) AS hourly_has_gaps
            FROM traffic_rollups_hourly
            WHERE instance_id = $1
              AND resource_generation = $2
              AND billing_period_month = $3
        )
        INSERT INTO traffic_rollups_monthly (
            instance_id, tenant_user_id, cloud_account_id, resource_generation,
            billing_period_month, bytes_in, bytes_out,
            completeness_pct_bps, has_gaps, last_bucket_end, revision, updated_at
        )
        SELECT
            $1,
            $4,
            $5,
            $2,
            $3,
            daily_agg.bytes_in,
            daily_agg.bytes_out,
            CASE
                WHEN (b300_agg.valid_300s + b300_agg.missing_300s) > 0 THEN
                    ((b300_agg.valid_300s * 10000) / (b300_agg.valid_300s + b300_agg.missing_300s))::integer
                WHEN (daily_agg.valid_hours + daily_agg.missing_hours) > 0 THEN
                    ((daily_agg.valid_hours * 10000) / (daily_agg.valid_hours + daily_agg.missing_hours))::integer
                ELSE 0
            END,
            (b300_agg.missing_300s > 0 OR daily_agg.missing_hours > 0 OR COALESCE(hourly_agg.hourly_has_gaps, false)),
            COALESCE(b300_agg.max_300s_end, hourly_agg.max_hourly_end, daily_agg.max_daily_end),
            1,
            $6
        FROM daily_agg, b300_agg, hourly_agg
        ON CONFLICT (instance_id, resource_generation, billing_period_month)
        DO UPDATE SET
            tenant_user_id = EXCLUDED.tenant_user_id,
            bytes_in = EXCLUDED.bytes_in,
            bytes_out = EXCLUDED.bytes_out,
            completeness_pct_bps = EXCLUDED.completeness_pct_bps,
            has_gaps = EXCLUDED.has_gaps,
            last_bucket_end = EXCLUDED.last_bucket_end,
            revision = CASE
                WHEN traffic_rollups_monthly.bytes_in IS DISTINCT FROM EXCLUDED.bytes_in
                  OR traffic_rollups_monthly.bytes_out IS DISTINCT FROM EXCLUDED.bytes_out
                  OR traffic_rollups_monthly.completeness_pct_bps IS DISTINCT FROM EXCLUDED.completeness_pct_bps
                  OR traffic_rollups_monthly.has_gaps IS DISTINCT FROM EXCLUDED.has_gaps
                  OR traffic_rollups_monthly.last_bucket_end IS DISTINCT FROM EXCLUDED.last_bucket_end
                THEN traffic_rollups_monthly.revision + 1
                ELSE traffic_rollups_monthly.revision
            END,
            updated_at = EXCLUDED.updated_at
        "#,
    )
    .bind(instance_id.0)
    .bind(resource_generation)
    .bind(billing_period_month)
    .bind(tenant_user_id.map(|u| u.0))
    .bind(cloud_account_id.0)
    .bind(updated_at)
    .execute(&mut **tx)
    .await
    .map_err(map_sqlx_err)?;

    Ok(())
}

fn rollup_projection(
    bytes_in: i64,
    bytes_out: i64,
    valid_units: i64,
    missing_units: i64,
) -> (Option<i64>, Option<i64>, Option<i64>, BucketStatus) {
    if valid_units == 0 {
        (None, None, None, BucketStatus::Missing)
    } else if missing_units > 0 {
        (
            Some(bytes_in),
            Some(bytes_out),
            bytes_in.checked_add(bytes_out),
            BucketStatus::Partial,
        )
    } else {
        (
            Some(bytes_in),
            Some(bytes_out),
            bytes_in.checked_add(bytes_out),
            BucketStatus::Valid,
        )
    }
}

fn validate_300s_bucket(b: &TrafficMetricBucket) -> CoreResult<()> {
    if b.bucket_start.timestamp_subsec_nanos() != 0 || b.bucket_end.timestamp_subsec_nanos() != 0 {
        return Err(CoreError::new(
            ErrorCode::ValidationError,
            "300s bucket bounds must have zero subsecond nanoseconds",
        ));
    }
    if b.bucket_start
        .timestamp()
        .rem_euclid(METRIC_PERIOD_300S_SECS)
        != 0
        || b.bucket_end.timestamp().rem_euclid(METRIC_PERIOD_300S_SECS) != 0
    {
        return Err(CoreError::new(
            ErrorCode::ValidationError,
            "300s bucket bounds must align to 300s UTC boundaries",
        ));
    }
    if b.bucket_end <= b.bucket_start
        || (b.bucket_end - b.bucket_start).num_seconds() != METRIC_PERIOD_300S_SECS
    {
        return Err(CoreError::new(
            ErrorCode::ValidationError,
            "300s bucket must be a [start, end) interval of exactly 300s",
        ));
    }
    let start_month = month_floor(b.bucket_start)?;
    let end_incl = b.bucket_end - Duration::nanoseconds(1);
    let end_month = month_floor(end_incl)?;
    if start_month != end_month || start_month != b.billing_period_month {
        return Err(CoreError::new(
            ErrorCode::ValidationError,
            "300s bucket crosses UTC billing month boundary or mismatches billing_period_month",
        ));
    }
    validate_bucket_source(&b.source)?;
    if b.bytes_in.is_some_and(|v| v < 0) || b.bytes_out.is_some_and(|v| v < 0) {
        return Err(CoreError::new(
            ErrorCode::ValidationError,
            "bucket byte counts cannot be negative",
        ));
    }
    match b.data_quality {
        BucketStatus::Valid if b.bytes_in.is_none() || b.bytes_out.is_none() => {
            return Err(CoreError::new(
                ErrorCode::ValidationError,
                "valid 300s bucket requires both bytes_in and bytes_out",
            ));
        }
        BucketStatus::Missing if b.bytes_in.is_some() || b.bytes_out.is_some() => {
            return Err(CoreError::new(
                ErrorCode::ValidationError,
                "missing 300s bucket must use NULL (None), never 0",
            ));
        }
        _ => {}
    }
    Ok(())
}

fn validate_coarse_hour(item: &CoarseHourlyBackfillInput) -> CoreResult<()> {
    if item.bucket_start.timestamp_subsec_nanos() != 0
        || item
            .bucket_start
            .timestamp()
            .rem_euclid(METRIC_PERIOD_HOURLY_SECS)
            != 0
    {
        return Err(CoreError::new(
            ErrorCode::ValidationError,
            "coarse hourly bucket_start must align to UTC hour",
        ));
    }
    let m = month_floor(item.bucket_start)?;
    if m != item.billing_period_month {
        return Err(CoreError::new(
            ErrorCode::ValidationError,
            "coarse hourly bucket mismatches billing_period_month",
        ));
    }
    Ok(())
}

fn validate_coarse_day(item: &CoarseDailyBackfillInput) -> CoreResult<()> {
    let m = NaiveDate::from_ymd_opt(item.bucket_date.year(), item.bucket_date.month(), 1)
        .ok_or_else(|| CoreError::new(ErrorCode::ValidationError, "invalid bucket_date"))?;
    if m != item.billing_period_month {
        return Err(CoreError::new(
            ErrorCode::ValidationError,
            "coarse daily bucket mismatches billing_period_month",
        ));
    }
    Ok(())
}

fn month_floor(dt: DateTime<Utc>) -> CoreResult<NaiveDate> {
    NaiveDate::from_ymd_opt(dt.year(), dt.month(), 1)
        .ok_or_else(|| CoreError::new(ErrorCode::ValidationError, "invalid UTC month"))
}

fn validate_bucket_source(src: &str) -> CoreResult<&'static str> {
    match src {
        "lightsail_5m" => Ok("lightsail_5m"),
        "lightsail_coarse_backfill" => Ok("lightsail_coarse_backfill"),
        other => Err(CoreError::new(
            ErrorCode::ValidationError,
            format!("invalid traffic bucket source: {other}"),
        )),
    }
}

fn bucket_status_to_db(status: BucketStatus) -> &'static str {
    match status {
        BucketStatus::Valid => "valid",
        BucketStatus::Delayed => "delayed",
        BucketStatus::Partial => "partial",
        BucketStatus::Missing => "missing",
        BucketStatus::NegativeAnomaly => "negative_anomaly",
        BucketStatus::Stale => "stale",
        BucketStatus::PendingVerification => "pending_verification",
        BucketStatus::UnverifiedSplit => "unverified_split",
    }
}

fn bucket_status_from_db(raw: &str) -> CoreResult<BucketStatus> {
    match raw {
        "valid" => Ok(BucketStatus::Valid),
        "delayed" => Ok(BucketStatus::Delayed),
        "partial" => Ok(BucketStatus::Partial),
        "missing" => Ok(BucketStatus::Missing),
        "negative_anomaly" => Ok(BucketStatus::NegativeAnomaly),
        "stale" => Ok(BucketStatus::Stale),
        "pending_verification" => Ok(BucketStatus::PendingVerification),
        "unverified_split" => Ok(BucketStatus::UnverifiedSplit),
        other => Err(CoreError::new(
            ErrorCode::DatabaseError,
            format!("unknown bucket data_quality value: {other}"),
        )),
    }
}

fn job_state_from_db(raw: &str) -> JobState {
    match raw {
        "queued" => JobState::Queued,
        "running" => JobState::Running,
        "waiting_cloud" => JobState::WaitingCloud,
        "waiting_verification" => JobState::WaitingVerification,
        "retrying" => JobState::Retrying,
        "succeeded" => JobState::Succeeded,
        "failed" => JobState::Failed,
        "cancelled" => JobState::Cancelled,
        "unknown_outcome" => JobState::UnknownOutcome,
        _ => JobState::Queued,
    }
}

fn map_collectable_instance_row(r: sqlx::postgres::PgRow) -> CollectableInstanceRecord {
    let cred_id: Option<Uuid> = r.get("credential_id");
    let cred_ver: Option<i64> = r.get("credential_version");
    CollectableInstanceRecord {
        instance_id: InstanceId::from_uuid(r.get("id")),
        external_id: r.get("external_id"),
        cloud_account_id: AccountId::from_uuid(r.get("cloud_account_id")),
        aws_account_id: AwsAccountId(r.get("aws_account_id")),
        tenant_user_id: r
            .get::<Option<Uuid>, _>("tenant_user_id")
            .map(UserId::from_uuid),
        region: r.get("region"),
        cloud_name: r.get("cloud_name"),
        bundle_id: r.get("bundle_id"),
        equivalence_group_key: r.get("equivalence_group_key"),
        resource_generation: r.get("resource_generation"),
        cloud_created_at: r.get("cloud_created_at"),
        created_at: r.get("created_at"),
        power_state: r.get("power_state"),
        lifecycle_state: r.get("lifecycle_state"),
        monitoring_excluded: r.get("monitoring_excluded"),
        credential_id: CredentialId::from_uuid(cred_id.unwrap_or_else(Uuid::nil)),
        credential_version: cred_ver.unwrap_or(1),
        catalog_monthly_transfer_bytes: r.get("monthly_transfer_bytes"),
        catalog_fetched_at: r.get("catalog_fetched_at"),
        user_control_limit_bytes: r.get("control_limit_bytes"),
        accelerate_collection: r.get("accelerate_collection"),
        stale_after_seconds: r.get("stale_after_seconds"),
    }
}

fn map_sqlx_err(err: sqlx::Error) -> CoreError {
    CoreError::new(ErrorCode::DatabaseError, format!("database error: {err}"))
}
