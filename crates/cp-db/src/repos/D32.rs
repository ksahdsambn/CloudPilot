//! Task D32: Lifecycle orchestration persistence helpers & cross-module safety guards (`D32Repo`).

use crate::db::{begin_worker_tx, DbPools};
use chrono::{DateTime, NaiveDate, Utc};
use cp_core::{
    AccountId, BreakerLockId, CoreError, CoreResult, DestructionCountdownId, ErrorCode, InstanceId,
    JobId, UserId,
};
use sqlx::{PgPool, Postgres, Row, Transaction};
use uuid::Uuid;

fn map_db_err(context: &str, err: sqlx::Error) -> CoreError {
    CoreError::new(ErrorCode::DatabaseError, format!("{context}: {err}"))
}

#[derive(Clone, Debug)]
pub struct PoolBucketAggregationRow {
    pub cloud_account_id: AccountId,
    pub region: String,
    pub equivalence_group_key: String,
    pub sample_bundle_id: String,
    pub per_slot_monthly_bytes: Option<i64>,
    pub active_instance_count: i32,
    pub deleted_instance_count: i32,
    pub total_valid_in_bytes: i64,
    pub total_valid_out_bytes: i64,
    pub has_incomplete_buckets: bool,
}

#[derive(Clone, Debug)]
pub struct LifecycleRuleTargetInstance {
    pub instance_id: InstanceId,
    pub cloud_account_id: AccountId,
    pub tenant_user_id: Option<UserId>,
    pub region: String,
    pub bundle_id: String,
    pub equivalence_group_key: Option<String>,
    pub resource_generation: i64,
    pub created_at: DateTime<Utc>,
    pub auto_destroy_authorized: bool,
    pub destroy_protected: bool,
    pub manual_lock: bool,
    pub circuit_breaker_locked: bool,
    pub pool_grant_authorized: bool,
    pub per_instance_quota_bytes: Option<u64>,
    pub has_collection_gaps: bool,
    pub pool_unverified_bytes: i64,
    pub pool_has_incomplete_history: bool,
}

#[derive(Clone, Debug)]
pub struct D32Repo {
    app_pool: PgPool,
    system_pool: PgPool,
}

impl D32Repo {
    #[must_use]
    pub fn new(pool: PgPool) -> Self {
        Self {
            app_pool: pool.clone(),
            system_pool: pool,
        }
    }

    #[must_use]
    pub fn with_pools(app_pool: PgPool, system_pool: PgPool) -> Self {
        Self {
            app_pool,
            system_pool,
        }
    }

    #[must_use]
    pub fn from_pools(pools: &DbPools) -> Self {
        Self {
            app_pool: pools.app.clone(),
            system_pool: pools.system.clone(),
        }
    }

    #[must_use]
    pub fn pool(&self) -> &PgPool {
        &self.app_pool
    }

    #[must_use]
    pub fn app_pool(&self) -> &PgPool {
        &self.app_pool
    }

    #[must_use]
    pub fn system_pool(&self) -> &PgPool {
        &self.system_pool
    }

    /// Aggregates valid 300s buckets and active/deleted instance counts per shared pool for `billing_period_month`.
    pub async fn aggregate_valid_buckets_by_pool_for_month(
        &self,
        billing_period_month: NaiveDate,
    ) -> CoreResult<Vec<PoolBucketAggregationRow>> {
        let mut tx = begin_worker_tx(&self.system_pool).await?;
        let rows = sqlx::query(
            "WITH inst_pools AS (
                SELECT
                    i.cloud_account_id,
                    i.region,
                    COALESCE(i.equivalence_group_key, regexp_replace(i.bundle_id, '_ipv6_', '_')) AS eq_key,
                    MIN(i.bundle_id) AS sample_bundle_id,
                    COUNT(*) FILTER (WHERE i.deleted_at IS NULL AND i.monitoring_excluded = false)::int AS active_cnt,
                    COUNT(*) FILTER (WHERE i.deleted_at IS NOT NULL)::int AS deleted_cnt
                FROM instances i
                GROUP BY i.cloud_account_id, i.region, COALESCE(i.equivalence_group_key, regexp_replace(i.bundle_id, '_ipv6_', '_'))
            ),
            bucket_sums AS (
                SELECT
                    b.cloud_account_id,
                    i.region,
                    COALESCE(i.equivalence_group_key, regexp_replace(i.bundle_id, '_ipv6_', '_')) AS eq_key,
                    COALESCE(SUM(CASE WHEN b.data_quality = 'valid' AND b.bytes_in IS NOT NULL AND b.bytes_out IS NOT NULL
                        THEN b.bytes_in ELSE 0 END), 0)::bigint AS valid_in,
                    COALESCE(SUM(CASE WHEN b.data_quality = 'valid' AND b.bytes_in IS NOT NULL AND b.bytes_out IS NOT NULL
                        THEN b.bytes_out ELSE 0 END), 0)::bigint AS valid_out,
                    BOOL_OR(b.data_quality IN ('missing', 'partial', 'delayed', 'negative_anomaly', 'pending_verification', 'unverified_split')) AS has_incomplete
                FROM traffic_metric_buckets_300s b
                JOIN instances i ON i.id = b.instance_id AND i.resource_generation = b.resource_generation
                WHERE b.billing_period_month = $1
                GROUP BY b.cloud_account_id, i.region, COALESCE(i.equivalence_group_key, regexp_replace(i.bundle_id, '_ipv6_', '_'))
            )
            SELECT
                p.cloud_account_id,
                p.region,
                p.eq_key,
                p.sample_bundle_id,
                p.active_cnt,
                p.deleted_cnt,
                COALESCE(bs.valid_in, 0)::bigint AS valid_in,
                COALESCE(bs.valid_out, 0)::bigint AS valid_out,
                COALESCE(bs.has_incomplete, false) AS has_incomplete,
                COALESCE(
                    (SELECT cb.monthly_transfer_bytes FROM lightsail_catalog_bundles cb
                     WHERE cb.region = p.region AND cb.bundle_id = p.sample_bundle_id LIMIT 1),
                    (SELECT beg.base_transfer_bytes FROM bundle_equivalence_groups beg
                     WHERE beg.group_key = p.eq_key LIMIT 1)
                ) AS per_slot_bytes
            FROM inst_pools p
            LEFT JOIN bucket_sums bs
              ON bs.cloud_account_id = p.cloud_account_id
             AND bs.region = p.region
             AND bs.eq_key = p.eq_key
            WHERE p.active_cnt > 0 OR COALESCE(bs.valid_in, 0) > 0 OR COALESCE(bs.valid_out, 0) > 0",
        )
        .bind(billing_period_month)
        .fetch_all(&mut *tx)
        .await
        .map_err(|e| map_db_err("aggregate_valid_buckets_by_pool_for_month", e))?;
        tx.commit()
            .await
            .map_err(|e| map_db_err("commit aggregate_valid_buckets_by_pool_for_month", e))?;

        Ok(rows
            .into_iter()
            .map(|r| PoolBucketAggregationRow {
                cloud_account_id: AccountId(r.get("cloud_account_id")),
                region: r.get("region"),
                equivalence_group_key: r.get("eq_key"),
                sample_bundle_id: r.get("sample_bundle_id"),
                per_slot_monthly_bytes: r.get("per_slot_bytes"),
                active_instance_count: r.get("active_cnt"),
                deleted_instance_count: r.get("deleted_cnt"),
                total_valid_in_bytes: r.get("valid_in"),
                total_valid_out_bytes: r.get("valid_out"),
                has_incomplete_buckets: r.get("has_incomplete"),
            })
            .collect())
    }

    /// Lists all enabled `traffic_rules.id` ordered by created_at.
    pub async fn list_enabled_traffic_rule_ids(&self, limit: i64) -> CoreResult<Vec<Uuid>> {
        let mut tx = begin_worker_tx(&self.system_pool).await?;
        let ids: Vec<Uuid> = sqlx::query_scalar(
            "SELECT id FROM traffic_rules
             WHERE enabled = true
             ORDER BY created_at ASC
             LIMIT $1",
        )
        .bind(limit.max(1))
        .fetch_all(&mut *tx)
        .await
        .map_err(|e| map_db_err("list_enabled_traffic_rule_ids", e))?;
        tx.commit()
            .await
            .map_err(|e| map_db_err("commit list_enabled_traffic_rule_ids", e))?;
        Ok(ids)
    }

    /// Resolves active monitored target instances matching a `traffic_rules` scope,
    /// including bundle quota, pool ledger completeness, and auto-destroy grants.
    #[allow(clippy::too_many_arguments)]
    pub async fn list_rule_target_instances(
        &self,
        rule_id: Uuid,
        scope_type: &str,
        tenant_user_id: Option<UserId>,
        cloud_account_id: Option<AccountId>,
        instance_id: Option<InstanceId>,
        region: Option<&str>,
        eq_group: Option<&str>,
        billing_period_month: NaiveDate,
    ) -> CoreResult<Vec<LifecycleRuleTargetInstance>> {
        let mut tx = begin_worker_tx(&self.system_pool).await?;
        let rows = sqlx::query(
            "SELECT
                i.id,
                i.cloud_account_id,
                i.tenant_user_id,
                i.region,
                i.bundle_id,
                COALESCE(i.equivalence_group_key, regexp_replace(i.bundle_id, '_ipv6_', '_')) AS eq_key,
                i.resource_generation,
                i.created_at,
                i.auto_destroy_authorized,
                i.destroy_protected,
                i.manual_lock,
                i.circuit_breaker_locked,
                COALESCE((
                    SELECT g.authorized
                    FROM traffic_pool_auto_destroy_grants g
                    WHERE g.traffic_rule_id = $1
                      AND g.instance_id = i.id
                      AND g.resource_generation = i.resource_generation
                      AND g.revoked_at IS NULL
                    LIMIT 1
                ), false) AS pool_grant_authorized,
                COALESCE(
                    (SELECT cb.monthly_transfer_bytes FROM lightsail_catalog_bundles cb
                     WHERE cb.region = i.region AND cb.bundle_id = i.bundle_id LIMIT 1),
                    (SELECT beg.base_transfer_bytes FROM bundle_equivalence_groups beg
                     WHERE beg.group_key = COALESCE(i.equivalence_group_key, regexp_replace(i.bundle_id, '_ipv6_', '_')) LIMIT 1)
                ) AS bundle_quota_bytes,
                EXISTS (
                    SELECT 1 FROM traffic_metric_buckets_300s b
                    WHERE b.instance_id = i.id
                      AND b.resource_generation = i.resource_generation
                      AND b.billing_period_month = $8
                      AND b.data_quality IN ('missing', 'partial', 'delayed', 'negative_anomaly', 'pending_verification', 'unverified_split')
                ) AS has_gaps,
                COALESCE((
                    SELECT l.unverified_bytes
                    FROM traffic_shared_pool_ledger l
                    WHERE l.cloud_account_id = i.cloud_account_id
                      AND l.region = i.region
                      AND l.equivalence_group_key = COALESCE(i.equivalence_group_key, regexp_replace(i.bundle_id, '_ipv6_', '_'))
                      AND l.billing_period_month = $8
                    LIMIT 1
                ), 0)::bigint AS pool_unverified_bytes,
                COALESCE((
                    SELECT l.pool_limit_bytes IS NULL OR l.is_quota_known = false OR l.unverified_bytes > 0
                    FROM traffic_shared_pool_ledger l
                    WHERE l.cloud_account_id = i.cloud_account_id
                      AND l.region = i.region
                      AND l.equivalence_group_key = COALESCE(i.equivalence_group_key, regexp_replace(i.bundle_id, '_ipv6_', '_'))
                      AND l.billing_period_month = $8
                    LIMIT 1
                ), false) AS pool_incomplete
             FROM instances i
             WHERE i.deleted_at IS NULL
               AND i.monitoring_excluded = false
               AND (
                    ($2 = 'instance' AND i.id = $5)
                 OR ($2 = 'user' AND i.tenant_user_id = $3)
                 OR ($2 = 'shared_pool'
                     AND i.cloud_account_id = $4
                     AND i.region = $6
                     AND COALESCE(i.equivalence_group_key, regexp_replace(i.bundle_id, '_ipv6_', '_')) = $7)
               )
             ORDER BY i.created_at ASC",
        )
        .bind(rule_id)
        .bind(scope_type)
        .bind(tenant_user_id.map(|u| u.0))
        .bind(cloud_account_id.map(|a| a.0))
        .bind(instance_id.map(|i| i.0))
        .bind(region)
        .bind(eq_group)
        .bind(billing_period_month)
        .fetch_all(&mut *tx)
        .await
        .map_err(|e| map_db_err("list_rule_target_instances", e))?;
        tx.commit()
            .await
            .map_err(|e| map_db_err("commit list_rule_target_instances", e))?;

        Ok(rows
            .into_iter()
            .map(|r| {
                let q_opt: Option<i64> = r.get("bundle_quota_bytes");
                LifecycleRuleTargetInstance {
                    instance_id: InstanceId(r.get("id")),
                    cloud_account_id: AccountId(r.get("cloud_account_id")),
                    tenant_user_id: r.get::<Option<Uuid>, _>("tenant_user_id").map(UserId),
                    region: r.get("region"),
                    bundle_id: r.get("bundle_id"),
                    equivalence_group_key: r.get("eq_key"),
                    resource_generation: r.get("resource_generation"),
                    created_at: r.get("created_at"),
                    auto_destroy_authorized: r.get("auto_destroy_authorized"),
                    destroy_protected: r.get("destroy_protected"),
                    manual_lock: r.get("manual_lock"),
                    circuit_breaker_locked: r.get("circuit_breaker_locked"),
                    pool_grant_authorized: r.get("pool_grant_authorized"),
                    per_instance_quota_bytes: q_opt.and_then(|v| u64::try_from(v).ok()),
                    has_collection_gaps: r.get("has_gaps"),
                    pool_unverified_bytes: r.get("pool_unverified_bytes"),
                    pool_has_incomplete_history: r.get("pool_incomplete"),
                }
            })
            .collect())
    }

    /// Lists `destruction_countdowns` waiting for initial pre-notice dispatch.
    pub async fn list_pending_pre_notice_countdown_ids(
        &self,
        limit: i64,
    ) -> CoreResult<Vec<DestructionCountdownId>> {
        let mut tx = begin_worker_tx(&self.system_pool).await?;
        let ids: Vec<Uuid> = sqlx::query_scalar(
            "SELECT id FROM destruction_countdowns
             WHERE status = 'pending_pre_notice'
             ORDER BY created_at ASC
             LIMIT $1",
        )
        .bind(limit.max(1))
        .fetch_all(&mut *tx)
        .await
        .map_err(|e| map_db_err("list_pending_pre_notice_countdown_ids", e))?;
        tx.commit()
            .await
            .map_err(|e| map_db_err("commit list_pending_pre_notice_countdown_ids", e))?;
        Ok(ids.into_iter().map(DestructionCountdownId).collect())
    }

    /// Lists `destruction_countdowns` in `unknown_outcome_reconciling` requiring read-only AWS reconciliation.
    pub async fn list_unknown_countdown_ids(
        &self,
        limit: i64,
    ) -> CoreResult<Vec<DestructionCountdownId>> {
        let mut tx = begin_worker_tx(&self.system_pool).await?;
        let ids: Vec<Uuid> = sqlx::query_scalar(
            "SELECT id FROM destruction_countdowns
             WHERE status = 'unknown_outcome_reconciling'
             ORDER BY updated_at ASC
             LIMIT $1",
        )
        .bind(limit.max(1))
        .fetch_all(&mut *tx)
        .await
        .map_err(|e| map_db_err("list_unknown_countdown_ids", e))?;
        tx.commit()
            .await
            .map_err(|e| map_db_err("commit list_unknown_countdown_ids", e))?;
        Ok(ids.into_iter().map(DestructionCountdownId).collect())
    }

    /// Lists `circuit_breaker_locks` currently in `controlled_start_monitoring`.
    pub async fn list_controlled_start_monitoring_breaker_ids(
        &self,
        limit: i64,
    ) -> CoreResult<Vec<BreakerLockId>> {
        let mut tx = begin_worker_tx(&self.system_pool).await?;
        let ids: Vec<Uuid> = sqlx::query_scalar(
            "SELECT id FROM circuit_breaker_locks
             WHERE lock_status = 'controlled_start_monitoring'
             ORDER BY updated_at ASC
             LIMIT $1",
        )
        .bind(limit.max(1))
        .fetch_all(&mut *tx)
        .await
        .map_err(|e| map_db_err("list_controlled_start_monitoring_breaker_ids", e))?;
        tx.commit()
            .await
            .map_err(|e| map_db_err("commit list_controlled_start_monitoring_breaker_ids", e))?;
        Ok(ids.into_iter().map(BreakerLockId).collect())
    }

    /// Lists `job_id`s of in-flight `ip_rotation_runs` whose parent job is waiting_verification/unknown_outcome
    /// or whose phase has remained non-terminal past `stale_before`.
    pub async fn list_reconcilable_ip_rotation_runs(
        &self,
        stale_before: DateTime<Utc>,
        limit: i64,
    ) -> CoreResult<Vec<JobId>> {
        let mut tx = begin_worker_tx(&self.system_pool).await?;
        let ids: Vec<Uuid> = sqlx::query_scalar(
            "SELECT r.job_id
             FROM ip_rotation_runs r
             LEFT JOIN jobs j ON j.id = r.job_id
             WHERE r.phase IN ('stopping', 'stopped', 'starting', 'running', 'dns_sync')
               AND (
                    r.started_at <= $1
                 OR j.status IN ('waiting_verification', 'unknown_outcome')
               )
             ORDER BY r.started_at ASC
             LIMIT $2",
        )
        .bind(stale_before)
        .bind(limit.max(1))
        .fetch_all(&mut *tx)
        .await
        .map_err(|e| map_db_err("list_reconcilable_ip_rotation_runs", e))?;
        tx.commit()
            .await
            .map_err(|e| map_db_err("commit list_reconcilable_ip_rotation_runs", e))?;
        Ok(ids.into_iter().map(JobId).collect())
    }

    /// Cross-module D16/D28 guard: returns `true` when deleting or disabling a critical notification
    /// channel for `owner_user_id` must be blocked because auto-destroy is enabled on rules, instances,
    /// pool grants, or active destruction countdowns AND zero enabled urgent-override channels would remain.
    pub async fn would_leave_zero_critical_channels_with_auto_destroy(
        tx: &mut Transaction<'_, Postgres>,
        owner_user_id: UserId,
        excluding_channel_id: Uuid,
    ) -> CoreResult<bool> {
        let remaining_critical: i64 = sqlx::query_scalar(
            "SELECT count(*)
             FROM notification_channels
             WHERE tenant_user_id = $1
               AND id <> $2
               AND is_enabled = true
               AND allow_urgent_override = true
               AND deleted_at IS NULL",
        )
        .bind(owner_user_id.0)
        .bind(excluding_channel_id)
        .fetch_one(&mut **tx)
        .await
        .map_err(|e| map_db_err("count remaining critical channels", e))?;

        if remaining_critical > 0 {
            return Ok(false);
        }

        let has_auto_destroy_requirement: bool = sqlx::query_scalar(
            "SELECT (
                EXISTS (
                    SELECT 1
                    FROM destruction_countdowns dc
                    WHERE dc.tenant_user_id = $1
                      AND dc.status IN (
                          'pending_pre_notice', 'countdown_waiting', 'pre_commit_verifying',
                          'snapshotting_prereq', 'committing'
                      )
                )
                OR EXISTS (
                    SELECT 1
                    FROM instances i
                    WHERE i.tenant_user_id = $1
                      AND i.deleted_at IS NULL
                      AND i.auto_destroy_authorized = true
                )
                OR EXISTS (
                    SELECT 1
                    FROM traffic_rules tr
                    JOIN traffic_rule_tiers trt ON trt.traffic_rule_id = tr.id
                    WHERE tr.enabled = true
                      AND trt.enabled = true
                      AND trt.action_mode IN ('destroy_notify', 'snapshot_then_destroy', 'stop_then_delay_destroy')
                      AND (
                          tr.tenant_user_id = $1
                          OR EXISTS (
                              SELECT 1
                              FROM traffic_pool_auto_destroy_grants g
                              WHERE g.traffic_rule_id = tr.id
                                AND g.tenant_user_id = $1
                                AND g.authorized = true
                                AND g.revoked_at IS NULL
                          )
                      )
                )
            )",
        )
        .bind(owner_user_id.0)
        .fetch_one(&mut **tx)
        .await
        .map_err(|e| map_db_err("check auto_destroy requirement for user", e))?;

        Ok(has_auto_destroy_requirement)
    }
}
