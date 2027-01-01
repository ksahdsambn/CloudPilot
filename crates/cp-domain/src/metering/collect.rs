//! Task D07: 300s-aligned CloudWatch/Lightsail metric collector, incremental gap recovery,
//! strict missing-datapoint vs zero-traffic handling, stale-window detection, and coarse backfill.

use crate::metering::core::{
    billing_period_bounds, pair_daily_windows, pair_hourly_windows, pair_metric_points_300s,
    resolve_bundle_quota_with_fallback, select_coarse_backfill_windows, BackfillGranularity,
    StaticBundleTableMetadata, DEFAULT_STALE_AFTER_SECS, METRIC_PERIOD_300S_SECS,
    RETENTION_300S_DAYS,
};
use chrono::{DateTime, Duration, Utc};
use cp_core::{
    Clock, CloudCallContext, CoreError, CoreResult, ErrorCode, InstanceId, LightsailClient,
    RequestId, TrafficMetricBucket,
};
use cp_db::repos::d07::{
    CoarseDailyBackfillInput, CoarseHourlyBackfillInput, CollectableInstanceRecord, D07Repo,
    TrafficCollectionCheckpoint,
};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use tokio::sync::Semaphore;
use tokio::task::JoinSet;

pub const DEFAULT_POLL_INTERVAL_SECS: i64 = 300;
pub const ACCELERATED_POLL_INTERVAL_SECS: i64 = 60;
pub const DEFAULT_LOOKBACK_BUCKETS: i64 = 6;
pub const DEFAULT_COLLECTION_CONCURRENCY: usize = 16;
pub const DEFAULT_PER_ACCOUNT_CONCURRENCY: usize = 8;
pub const DEFAULT_PER_ACCOUNT_REGION_CONCURRENCY: usize = 4;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CollectorConfig {
    pub default_poll_interval_secs: i64,
    pub accelerated_poll_interval_secs: i64,
    pub default_lookback_buckets: i64,
    pub default_stale_after_secs: i64,
    pub max_concurrent_instances: usize,
    pub per_account_limit: usize,
    pub per_account_region_limit: usize,
}

impl Default for CollectorConfig {
    fn default() -> Self {
        Self {
            default_poll_interval_secs: DEFAULT_POLL_INTERVAL_SECS,
            accelerated_poll_interval_secs: ACCELERATED_POLL_INTERVAL_SECS,
            default_lookback_buckets: DEFAULT_LOOKBACK_BUCKETS,
            default_stale_after_secs: DEFAULT_STALE_AFTER_SECS,
            max_concurrent_instances: DEFAULT_COLLECTION_CONCURRENCY,
            per_account_limit: DEFAULT_PER_ACCOUNT_CONCURRENCY,
            per_account_region_limit: DEFAULT_PER_ACCOUNT_REGION_CONCURRENCY,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum QuotaSourceWire {
    AwsBundleVerified,
    UpstreamFallback,
    UserOverride,
    Unknown,
}

impl QuotaSourceWire {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::AwsBundleVerified => "aws_bundle_verified",
            Self::UpstreamFallback => "upstream_fallback",
            Self::UserOverride => "user_override",
            Self::Unknown => "unknown",
        }
    }
}

/// Resolve monthly traffic control quota with source provenance (`NET-01`, never guesses unknown).
pub fn resolve_instance_quota_summary(
    region: &str,
    bundle_id: &str,
    catalog_monthly_transfer_bytes: Option<i64>,
    _catalog_fetched_at: Option<DateTime<Utc>>,
    user_control_limit_bytes: Option<i64>,
    now_utc: DateTime<Utc>,
) -> CoreResult<(Option<i64>, QuotaSourceWire)> {
    if let Some(limit) = user_control_limit_bytes.filter(|v| *v > 0) {
        return Ok((Some(limit), QuotaSourceWire::UserOverride));
    }
    if let Some(cat_bytes) = catalog_monthly_transfer_bytes.filter(|v| *v > 0) {
        return Ok((Some(cat_bytes), QuotaSourceWire::AwsBundleVerified));
    }
    let table_meta = StaticBundleTableMetadata::default_v1();
    if let Some(fallback) = resolve_bundle_quota_with_fallback(
        region,
        Some(bundle_id),
        None,
        None,
        &table_meta,
        now_utc,
    )? {
        return Ok((
            Some(fallback.monthly_bytes),
            QuotaSourceWire::UpstreamFallback,
        ));
    }
    Ok((None, QuotaSourceWire::Unknown))
}

/// Evaluate whether an instance's traffic metrics are stale (`> 15m` by default).
#[must_use]
pub fn evaluate_staleness(
    coverage_end_at: Option<DateTime<Utc>>,
    checkpoint: Option<&TrafficCollectionCheckpoint>,
    instance_created_at: DateTime<Utc>,
    has_gaps: bool,
    now_utc: DateTime<Utc>,
    stale_after_secs: i64,
) -> bool {
    let threshold = stale_after_secs.max(METRIC_PERIOD_300S_SECS);
    if let Some(cov_end) = coverage_end_at {
        return (now_utc - cov_end).num_seconds() > threshold;
    }
    if has_gaps && (now_utc - instance_created_at).num_seconds() > threshold {
        return true;
    }
    if checkpoint.is_some_and(|c| c.consecutive_failures > 0)
        && (now_utc - instance_created_at).num_seconds() > threshold
    {
        return true;
    }
    (now_utc - instance_created_at).num_seconds() > METRIC_PERIOD_300S_SECS + threshold
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CollectionPollStatus {
    Succeeded,
    NoClosedBucketsYet,
    FailedRetained,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CollectionOutcome {
    pub instance_id: InstanceId,
    pub resource_generation: i64,
    pub status: CollectionPollStatus,
    pub window_start: Option<DateTime<Utc>>,
    pub window_end: Option<DateTime<Utc>>,
    pub upserted_buckets: u64,
    pub valid_count: usize,
    pub missing_count: usize,
    pub partial_count: usize,
    pub negative_anomaly_count: usize,
    pub latest_complete_bucket_end: Option<DateTime<Utc>>,
    pub stale: bool,
    pub checkpoint: TrafficCollectionCheckpoint,
    pub error: Option<String>,
}

#[derive(Clone)]
pub struct TrafficCollector {
    lightsail: Arc<dyn LightsailClient>,
    repo: D07Repo,
    clock: Arc<dyn Clock>,
    config: CollectorConfig,
}

impl std::fmt::Debug for TrafficCollector {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TrafficCollector")
            .field("config", &self.config)
            .finish()
    }
}

impl TrafficCollector {
    #[must_use]
    pub fn new(lightsail: Arc<dyn LightsailClient>, repo: D07Repo, clock: Arc<dyn Clock>) -> Self {
        Self {
            lightsail,
            repo,
            clock,
            config: CollectorConfig::default(),
        }
    }

    #[must_use]
    pub fn with_config(mut self, config: CollectorConfig) -> Self {
        self.config = config;
        self
    }

    #[must_use]
    pub fn repo(&self) -> &D07Repo {
        &self.repo
    }

    #[must_use]
    pub fn clock(&self) -> &Arc<dyn Clock> {
        &self.clock
    }

    /// Compute the `[window_start, window_end)` 300s-aligned query window inside the active UTC
    /// billing month, automatically extending backwards on outage gap recovery or delayed buckets.
    pub async fn plan_300s_window(
        &self,
        inst: &CollectableInstanceRecord,
        checkpoint: Option<&TrafficCollectionCheckpoint>,
        now_utc: DateTime<Utc>,
    ) -> CoreResult<Option<(DateTime<Utc>, DateTime<Utc>)>> {
        let period = billing_period_bounds(now_utc);
        let aligned_end = align_floor_300s(now_utc)?;
        let window_end = aligned_end.min(period.end_utc);
        if window_end <= period.start_utc {
            return Ok(None);
        }

        let retention_floor = align_ceil_300s(now_utc - Duration::days(RETENTION_300S_DAYS))?;
        let mut floor_bound = period.start_utc.max(retention_floor);
        if let Some(cloud_created) = inst.cloud_created_at {
            if cloud_created <= window_end {
                floor_bound = floor_bound.max(align_floor_300s(cloud_created)?);
            }
        }
        if floor_bound >= window_end {
            return Ok(None);
        }

        let lookback_secs = self.config.default_lookback_buckets.max(1) * METRIC_PERIOD_300S_SECS;
        let mut window_start = window_end - Duration::seconds(lookback_secs);

        if let Some(cov_end) = checkpoint.and_then(|c| c.coverage_end_at) {
            let aligned_cov = align_floor_300s(cov_end)?;
            if aligned_cov < window_start && aligned_cov >= period.start_utc {
                window_start = aligned_cov;
            }
        }

        if let Some(earliest_gap) = self
            .repo
            .earliest_incomplete_bucket_start(
                inst.instance_id,
                inst.resource_generation,
                floor_bound,
            )
            .await?
        {
            if earliest_gap < window_start {
                window_start = earliest_gap;
            }
        }

        window_start = window_start.max(floor_bound);
        if window_start >= window_end {
            return Ok(None);
        }
        Ok(Some((window_start, window_end)))
    }

    /// Collect 300s bidirectional traffic metrics for an instance by ID.
    pub async fn collect_instance_by_id(
        &self,
        instance_id: InstanceId,
    ) -> CoreResult<CollectionOutcome> {
        let inst = self
            .repo
            .get_instance_for_collection(instance_id)
            .await?
            .ok_or_else(|| {
                CoreError::new(
                    ErrorCode::NotFound,
                    format!(
                        "instance {} not found for traffic collection",
                        instance_id.0
                    ),
                )
            })?;
        if inst.monitoring_excluded || inst.lifecycle_state == "unmonitored" {
            return Err(CoreError::new(
                ErrorCode::ValidationError,
                format!("instance {} is excluded from monitoring", instance_id.0),
            ));
        }
        self.collect_record(&inst).await
    }

    /// Collect and persist 300s traffic metrics for a loaded `CollectableInstanceRecord`.
    /// Single-poll AWS failures preserve existing valid data and checkpoint coverage.
    pub async fn collect_record(
        &self,
        inst: &CollectableInstanceRecord,
    ) -> CoreResult<CollectionOutcome> {
        let prev_cp = self
            .repo
            .get_collection_checkpoint_as_scanner(inst.instance_id, inst.resource_generation)
            .await?;
        self.collect_record_with_checkpoint(inst, prev_cp).await
    }

    /// Collect and persist 300s traffic metrics using a pre-loaded checkpoint (avoids redundant DB lookups).
    pub async fn collect_record_with_checkpoint(
        &self,
        inst: &CollectableInstanceRecord,
        prev_cp: Option<TrafficCollectionCheckpoint>,
    ) -> CoreResult<CollectionOutcome> {
        let now_utc = self.clock.now_utc();

        let poll_interval = if inst.accelerate_collection {
            self.config.accelerated_poll_interval_secs.max(60)
        } else {
            self.config.default_poll_interval_secs.max(60)
        };
        let stale_after_secs = i64::from(inst.stale_after_seconds.max(300));
        let period = billing_period_bounds(now_utc);

        let Some((window_start, window_end)) = self
            .plan_300s_window(inst, prev_cp.as_ref(), now_utc)
            .await?
        else {
            let next_cp = TrafficCollectionCheckpoint {
                instance_id: inst.instance_id,
                resource_generation: inst.resource_generation,
                last_attempt_at: Some(now_utc),
                last_collected_at: prev_cp.as_ref().and_then(|c| c.last_collected_at),
                last_success_at: prev_cp.as_ref().and_then(|c| c.last_success_at),
                coverage_end_at: prev_cp.as_ref().and_then(|c| c.coverage_end_at),
                next_collection_at: Some(now_utc + Duration::seconds(poll_interval)),
                consecutive_failures: prev_cp.as_ref().map_or(0, |c| c.consecutive_failures),
                last_error_code: prev_cp.as_ref().and_then(|c| c.last_error_code.clone()),
                last_error_message: prev_cp.as_ref().and_then(|c| c.last_error_message.clone()),
                accelerated: inst.accelerate_collection,
                poll_interval_seconds: poll_interval,
            };
            self.repo
                .save_collection_checkpoint(
                    inst.tenant_user_id,
                    inst.cloud_account_id,
                    &next_cp,
                    now_utc,
                )
                .await?;
            return Ok(CollectionOutcome {
                instance_id: inst.instance_id,
                resource_generation: inst.resource_generation,
                status: CollectionPollStatus::NoClosedBucketsYet,
                window_start: None,
                window_end: None,
                upserted_buckets: 0,
                valid_count: 0,
                missing_count: 0,
                partial_count: 0,
                negative_anomaly_count: 0,
                latest_complete_bucket_end: next_cp.coverage_end_at,
                stale: false,
                checkpoint: next_cp,
                error: None,
            });
        };

        let ctx = CloudCallContext {
            account_id: inst.cloud_account_id,
            aws_account_id: inst.aws_account_id.clone(),
            region: inst.region.clone(),
            credential_id: inst.credential_id,
            credential_version: inst.credential_version,
            request_id: RequestId::new(),
        };

        let in_res = self
            .lightsail
            .get_instance_metric_data(
                &ctx,
                &inst.cloud_name,
                "NetworkIn",
                window_start,
                window_end,
                METRIC_PERIOD_300S_SECS as i32,
            )
            .await;

        let out_res = match in_res {
            Ok(in_pts) => {
                let out = self
                    .lightsail
                    .get_instance_metric_data(
                        &ctx,
                        &inst.cloud_name,
                        "NetworkOut",
                        window_start,
                        window_end,
                        METRIC_PERIOD_300S_SECS as i32,
                    )
                    .await;
                out.map(|out_pts| (in_pts, out_pts))
            }
            Err(e) => Err(e),
        };

        match out_res {
            Err(err) => {
                let prev_cov = prev_cp.as_ref().and_then(|c| c.coverage_end_at);
                let failures = prev_cp
                    .as_ref()
                    .map_or(1, |c| c.consecutive_failures.saturating_add(1));
                let next_cp = TrafficCollectionCheckpoint {
                    instance_id: inst.instance_id,
                    resource_generation: inst.resource_generation,
                    last_attempt_at: Some(now_utc),
                    last_collected_at: prev_cp.as_ref().and_then(|c| c.last_collected_at),
                    last_success_at: prev_cp.as_ref().and_then(|c| c.last_success_at),
                    coverage_end_at: prev_cov,
                    next_collection_at: Some(now_utc + Duration::seconds(poll_interval)),
                    consecutive_failures: failures,
                    last_error_code: Some(format!("{:?}", err.code)),
                    last_error_message: Some(err.message.clone()),
                    accelerated: inst.accelerate_collection,
                    poll_interval_seconds: poll_interval,
                };
                self.repo
                    .save_collection_checkpoint(
                        inst.tenant_user_id,
                        inst.cloud_account_id,
                        &next_cp,
                        now_utc,
                    )
                    .await?;

                let ref_created = inst.cloud_created_at.unwrap_or(inst.created_at);
                let stale = evaluate_staleness(
                    prev_cov,
                    Some(&next_cp),
                    ref_created,
                    false,
                    now_utc,
                    stale_after_secs,
                );
                Ok(CollectionOutcome {
                    instance_id: inst.instance_id,
                    resource_generation: inst.resource_generation,
                    status: CollectionPollStatus::FailedRetained,
                    window_start: Some(window_start),
                    window_end: Some(window_end),
                    upserted_buckets: 0,
                    valid_count: 0,
                    missing_count: 0,
                    partial_count: 0,
                    negative_anomaly_count: 0,
                    latest_complete_bucket_end: prev_cov,
                    stale,
                    checkpoint: next_cp,
                    error: Some(err.message),
                })
            }
            Ok((in_pts, out_pts)) => {
                let series = pair_metric_points_300s(
                    &in_pts,
                    &out_pts,
                    window_start,
                    window_end,
                    now_utc,
                    Some(stale_after_secs),
                )?;

                let buckets: Vec<TrafficMetricBucket> = series
                    .buckets
                    .iter()
                    .map(|b| TrafficMetricBucket {
                        instance_id: inst.instance_id,
                        tenant_user_id: inst.tenant_user_id,
                        cloud_account_id: inst.cloud_account_id,
                        resource_generation: inst.resource_generation,
                        billing_period_month: b.billing_period_month,
                        bucket_start: b.bucket_start,
                        bucket_end: b.bucket_end,
                        bytes_in: b.bytes_in,
                        bytes_out: b.bytes_out,
                        data_quality: b.status,
                        source: "lightsail_5m".to_string(),
                        revision: 1,
                    })
                    .collect();

                let upserted = self.repo.upsert_buckets_300s_at(&buckets, now_utc).await?;

                let (resolved_quota, _) = resolve_instance_quota_summary(
                    &inst.region,
                    &inst.bundle_id,
                    inst.catalog_monthly_transfer_bytes,
                    inst.catalog_fetched_at,
                    inst.user_control_limit_bytes,
                    now_utc,
                )?;
                self.repo
                    .upsert_monthly_quota(
                        inst.instance_id,
                        inst.tenant_user_id,
                        inst.cloud_account_id,
                        inst.resource_generation,
                        period.month,
                        resolved_quota,
                        now_utc,
                    )
                    .await?;

                let prev_cov = prev_cp.as_ref().and_then(|c| c.coverage_end_at);
                let cov_end = [prev_cov, series.latest_complete_bucket_end]
                    .into_iter()
                    .flatten()
                    .max();

                let next_cp = TrafficCollectionCheckpoint {
                    instance_id: inst.instance_id,
                    resource_generation: inst.resource_generation,
                    last_attempt_at: Some(now_utc),
                    last_collected_at: Some(now_utc),
                    last_success_at: Some(now_utc),
                    coverage_end_at: cov_end,
                    next_collection_at: Some(now_utc + Duration::seconds(poll_interval)),
                    consecutive_failures: 0,
                    last_error_code: None,
                    last_error_message: None,
                    accelerated: inst.accelerate_collection,
                    poll_interval_seconds: poll_interval,
                };
                self.repo
                    .save_collection_checkpoint(
                        inst.tenant_user_id,
                        inst.cloud_account_id,
                        &next_cp,
                        now_utc,
                    )
                    .await?;

                let ref_created = inst.cloud_created_at.unwrap_or(inst.created_at);
                let has_gaps = series.missing_count > 0
                    || series.partial_count > 0
                    || series.negative_anomaly_count > 0;
                let stale = evaluate_staleness(
                    cov_end,
                    Some(&next_cp),
                    ref_created,
                    has_gaps,
                    now_utc,
                    stale_after_secs,
                );

                Ok(CollectionOutcome {
                    instance_id: inst.instance_id,
                    resource_generation: inst.resource_generation,
                    status: CollectionPollStatus::Succeeded,
                    window_start: Some(window_start),
                    window_end: Some(window_end),
                    upserted_buckets: upserted,
                    valid_count: series.valid_count,
                    missing_count: series.missing_count,
                    partial_count: series.partial_count,
                    negative_anomaly_count: series.negative_anomaly_count,
                    latest_complete_bucket_end: cov_end,
                    stale,
                    checkpoint: next_cp,
                    error: None,
                })
            }
        }
    }

    /// Backfill an explicit single-month historical range `[range_start, range_end)` using
    /// non-overlapping 300s / hourly (`>63d`) / daily (`>455d`) granularities.
    pub async fn backfill_coarse_range(
        &self,
        inst: &CollectableInstanceRecord,
        range_start: DateTime<Utc>,
        range_end: DateTime<Utc>,
    ) -> CoreResult<u64> {
        let now_utc = self.clock.now_utc();
        let occupied = self
            .repo
            .list_valid_intervals(
                inst.instance_id,
                inst.resource_generation,
                range_start,
                range_end,
            )
            .await?;

        let requests = select_coarse_backfill_windows(range_start, range_end, &occupied, now_utc)?;
        if requests.is_empty() {
            return Ok(0);
        }

        let ctx = CloudCallContext {
            account_id: inst.cloud_account_id,
            aws_account_id: inst.aws_account_id.clone(),
            region: inst.region.clone(),
            credential_id: inst.credential_id,
            credential_version: inst.credential_version,
            request_id: RequestId::new(),
        };
        let stale_after_secs = i64::from(inst.stale_after_seconds.max(300));
        let mut total_upserted = 0u64;

        for req in requests {
            let period_secs = match req.granularity {
                BackfillGranularity::Seconds300 => 300,
                BackfillGranularity::Hourly => 3600,
                BackfillGranularity::Daily => 86400,
            };
            let in_pts = self
                .lightsail
                .get_instance_metric_data(
                    &ctx,
                    &inst.cloud_name,
                    "NetworkIn",
                    req.start,
                    req.end,
                    period_secs,
                )
                .await?;
            let out_pts = self
                .lightsail
                .get_instance_metric_data(
                    &ctx,
                    &inst.cloud_name,
                    "NetworkOut",
                    req.start,
                    req.end,
                    period_secs,
                )
                .await?;

            match req.granularity {
                BackfillGranularity::Seconds300 => {
                    let series = pair_metric_points_300s(
                        &in_pts,
                        &out_pts,
                        req.start,
                        req.end,
                        now_utc,
                        Some(stale_after_secs),
                    )?;
                    let buckets: Vec<TrafficMetricBucket> = series
                        .buckets
                        .into_iter()
                        .map(|b| TrafficMetricBucket {
                            instance_id: inst.instance_id,
                            tenant_user_id: inst.tenant_user_id,
                            cloud_account_id: inst.cloud_account_id,
                            resource_generation: inst.resource_generation,
                            billing_period_month: b.billing_period_month,
                            bucket_start: b.bucket_start,
                            bucket_end: b.bucket_end,
                            bytes_in: b.bytes_in,
                            bytes_out: b.bytes_out,
                            data_quality: b.status,
                            source: "lightsail_5m".to_string(),
                            revision: 1,
                        })
                        .collect();
                    total_upserted += self.repo.upsert_buckets_300s_at(&buckets, now_utc).await?;
                }
                BackfillGranularity::Hourly => {
                    let series = pair_hourly_windows(
                        &in_pts,
                        &out_pts,
                        req.start,
                        req.end,
                        now_utc,
                        Some(stale_after_secs),
                    )?;
                    let items: Vec<CoarseHourlyBackfillInput> = series
                        .buckets
                        .into_iter()
                        .map(|b| CoarseHourlyBackfillInput {
                            instance_id: inst.instance_id,
                            tenant_user_id: inst.tenant_user_id,
                            cloud_account_id: inst.cloud_account_id,
                            resource_generation: inst.resource_generation,
                            billing_period_month: b.billing_period_month,
                            bucket_start: b.bucket_start,
                            bytes_in: b.bytes_in,
                            bytes_out: b.bytes_out,
                            data_quality: b.status,
                        })
                        .collect();
                    total_upserted += self
                        .repo
                        .upsert_coarse_hourly_rollups(&items, now_utc)
                        .await?;
                }
                BackfillGranularity::Daily => {
                    let series = pair_daily_windows(
                        &in_pts,
                        &out_pts,
                        req.start,
                        req.end,
                        now_utc,
                        Some(stale_after_secs),
                    )?;
                    let items: Vec<CoarseDailyBackfillInput> = series
                        .buckets
                        .into_iter()
                        .map(|b| CoarseDailyBackfillInput {
                            instance_id: inst.instance_id,
                            tenant_user_id: inst.tenant_user_id,
                            cloud_account_id: inst.cloud_account_id,
                            resource_generation: inst.resource_generation,
                            billing_period_month: b.billing_period_month,
                            bucket_date: b.bucket_start.date_naive(),
                            bytes_in: b.bytes_in,
                            bytes_out: b.bytes_out,
                            data_quality: b.status,
                        })
                        .collect();
                    total_upserted += self
                        .repo
                        .upsert_coarse_daily_rollups(&items, now_utc)
                        .await?;
                }
            }
        }

        Ok(total_upserted)
    }

    /// Sweep all active monitored instances whose checkpoint `next_collection_at` is due.
    /// Pre-filters due instances in SQL and bounds concurrency (`max_concurrent_instances`,
    /// `per_account_limit`, `per_account_region_limit`) while preserving no-dup-poll guarantees.
    pub async fn collect_due_instances(&self, limit: i64) -> CoreResult<Vec<CollectionOutcome>> {
        let now_utc = self.clock.now_utc();
        let due_instances = self
            .repo
            .list_due_collectable_instances(now_utc, limit)
            .await?;
        if due_instances.is_empty() {
            return Ok(Vec::new());
        }

        let global_limit = self.config.max_concurrent_instances.max(1);
        let acct_limit = self.config.per_account_limit.max(1);
        let region_limit = self.config.per_account_region_limit.max(1).min(acct_limit);

        let global_sem = Arc::new(Semaphore::new(global_limit));
        let mut acct_sems: HashMap<cp_core::AccountId, Arc<Semaphore>> = HashMap::new();
        let mut region_sems: HashMap<(cp_core::AccountId, String), Arc<Semaphore>> = HashMap::new();
        let mut seen = HashSet::with_capacity(due_instances.len());

        let mut join_set: JoinSet<CoreResult<(usize, CollectionOutcome)>> = JoinSet::new();
        for (idx, (inst, prev_cp)) in due_instances.into_iter().enumerate() {
            if !seen.insert((inst.instance_id, inst.resource_generation)) {
                continue;
            }
            if prev_cp
                .as_ref()
                .and_then(|c| c.next_collection_at)
                .is_some_and(|next| next > now_utc)
            {
                continue;
            }

            let acct_sem = Arc::clone(
                acct_sems
                    .entry(inst.cloud_account_id)
                    .or_insert_with(|| Arc::new(Semaphore::new(acct_limit))),
            );
            let region_sem = Arc::clone(
                region_sems
                    .entry((inst.cloud_account_id, inst.region.clone()))
                    .or_insert_with(|| Arc::new(Semaphore::new(region_limit))),
            );
            let g_sem = Arc::clone(&global_sem);
            let collector = self.clone();

            join_set.spawn(async move {
                let _g_permit = g_sem.acquire_owned().await.map_err(|_| {
                    CoreError::new(
                        ErrorCode::InternalError,
                        "collector global semaphore closed",
                    )
                })?;
                let _a_permit = acct_sem.acquire_owned().await.map_err(|_| {
                    CoreError::new(
                        ErrorCode::InternalError,
                        "collector account semaphore closed",
                    )
                })?;
                let _r_permit = region_sem.acquire_owned().await.map_err(|_| {
                    CoreError::new(
                        ErrorCode::InternalError,
                        "collector account-region semaphore closed",
                    )
                })?;
                let outcome = collector
                    .collect_record_with_checkpoint(&inst, prev_cp)
                    .await?;
                Ok((idx, outcome))
            });
        }

        let mut indexed = Vec::with_capacity(join_set.len());
        while let Some(res) = join_set.join_next().await {
            let pair = res.map_err(|e| {
                CoreError::new(
                    ErrorCode::InternalError,
                    format!("traffic collection task failed: {e}"),
                )
            })??;
            indexed.push(pair);
        }
        indexed.sort_by_key(|(idx, _)| *idx);
        Ok(indexed.into_iter().map(|(_, outcome)| outcome).collect())
    }
}

fn align_floor_300s(dt: DateTime<Utc>) -> CoreResult<DateTime<Utc>> {
    let ts = dt.timestamp().div_euclid(METRIC_PERIOD_300S_SECS) * METRIC_PERIOD_300S_SECS;
    DateTime::<Utc>::from_timestamp(ts, 0)
        .ok_or_else(|| CoreError::new(ErrorCode::ValidationError, "invalid timestamp"))
}

fn align_ceil_300s(dt: DateTime<Utc>) -> CoreResult<DateTime<Utc>> {
    let secs = dt.timestamp();
    let rem = secs.rem_euclid(METRIC_PERIOD_300S_SECS);
    let aligned = if rem == 0 && dt.timestamp_subsec_nanos() == 0 {
        secs
    } else {
        secs - rem + METRIC_PERIOD_300S_SECS
    };
    DateTime::<Utc>::from_timestamp(aligned, 0)
        .ok_or_else(|| CoreError::new(ErrorCode::ValidationError, "invalid timestamp"))
}
