//! Task D08: 3-level traffic ledger (instance, user, regional shared pool),
//! `SharedPoolLedgerEvent` persistence, pending-verification isolation,
//! billing-period rollover, and forced-RLS repository operations (`TRF-01`, `TRF-02`, `NET-01`, `NET-02`).

use crate::db::{begin_rls_tx, begin_scanner_tx, begin_worker_tx};
use async_trait::async_trait;
use chrono::{DateTime, NaiveDate, Utc};
use cp_core::{
    AccountId, AuthIdentityType, AuthPrincipal, BucketStatus, CoreError, CoreResult, ErrorCode,
    InstanceId, MeteringRepo, PageRequest, PaginationMeta, SortDir, TrafficMetricBucket,
    TrafficSharedPoolLedger, UserId,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sqlx::{PgPool, Postgres, Row, Transaction};
use uuid::Uuid;

/// Shared pool ledger event types matching OpenAPI `SharedPoolLedgerEvent.event_type`.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SharedPoolEventType {
    Create,
    Delete,
    Resize,
    Migrate,
    Unmonitor,
    Reclaim,
    BucketReconcile,
}

impl SharedPoolEventType {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Create => "create",
            Self::Delete => "delete",
            Self::Resize => "resize",
            Self::Migrate => "migrate",
            Self::Unmonitor => "unmonitor",
            Self::Reclaim => "reclaim",
            Self::BucketReconcile => "bucket_reconcile",
        }
    }

    pub fn parse(raw: &str) -> CoreResult<Self> {
        match raw.trim() {
            "create" => Ok(Self::Create),
            "delete" => Ok(Self::Delete),
            "resize" => Ok(Self::Resize),
            "migrate" => Ok(Self::Migrate),
            "unmonitor" => Ok(Self::Unmonitor),
            "reclaim" => Ok(Self::Reclaim),
            "bucket_reconcile" => Ok(Self::BucketReconcile),
            other => Err(CoreError::new(
                ErrorCode::ValidationError,
                format!("unsupported shared pool event_type: {other}"),
            )),
        }
    }
}

/// Persisted `SharedPoolLedgerEvent` row matching OpenAPI `SharedPoolLedgerEvent`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SharedPoolLedgerEventRecord {
    pub id: Uuid,
    pub pool_id: Uuid,
    pub instance_id: Option<InstanceId>,
    pub event_type: SharedPoolEventType,
    pub delta_allowance_bytes: i64,
    pub delta_used_bytes: i64,
    pub note: Option<String>,
    pub occurred_at: DateTime<Utc>,
    pub calculation_basis: Option<String>,
}

/// Rich shared pool ledger row joined with account metadata & pending verification total.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SharedPoolRow {
    pub ledger: TrafficSharedPoolLedger,
    pub aws_account_id: String,
    pub account_alias: String,
    pub pending_verification_bytes: i64,
    pub peak_concurrent_instances: i32,
    pub calculation_basis: String,
    pub completeness: String,
    pub last_reconciled_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Clone, Debug, Default)]
pub struct SharedPoolListFilter {
    pub account_filter: Option<String>,
    pub billing_period_month: Option<NaiveDate>,
}

#[derive(Clone, Debug)]
pub struct UpsertSharedPoolInput {
    pub cloud_account_id: AccountId,
    pub region: String,
    pub equivalence_group_key: String,
    pub billing_period_month: NaiveDate,
    pub pool_limit_bytes: Option<i64>,
    pub is_quota_known: bool,
    pub active_instance_count: i32,
    pub deleted_instance_count: i32,
    pub peak_concurrent_instances: i32,
    pub consumed_in_bytes: i64,
    pub consumed_out_bytes: i64,
    pub billable_overage_out_bytes: i64,
    pub unverified_bytes: i64,
    pub event_type: SharedPoolEventType,
    pub instance_id: Option<InstanceId>,
    pub resource_generation: Option<i64>,
    pub delta_allowance_bytes: i64,
    pub delta_used_bytes: i64,
    pub note: Option<String>,
    pub calculation_basis: String,
    pub completeness: String,
    pub actor_user_id: Option<UserId>,
    pub occurred_at: DateTime<Utc>,
}

#[derive(Clone, Debug)]
pub struct InstanceLedgerRecord {
    pub instance_id: InstanceId,
    pub cloud_account_id: AccountId,
    pub tenant_user_id: Option<UserId>,
    pub aws_account_id: String,
    pub region: String,
    pub bundle_id: String,
    pub equivalence_group_key: String,
    pub resource_generation: i64,
    pub billing_period_month: NaiveDate,
    pub bytes_in: i64,
    pub bytes_out: i64,
    pub total_bytes: i64,
    pub valid_buckets: i64,
    pub gap_buckets: i64,
    pub pending_buckets: i64,
    pub last_bucket_end: Option<DateTime<Utc>>,
    pub last_collected_at: Option<DateTime<Utc>>,
    pub control_limit_bytes: Option<i64>,
    pub reserve_bytes: i64,
}

#[derive(Clone, Debug)]
pub struct UserTrafficLedgerRecord {
    pub user_id: UserId,
    pub billing_period_month: NaiveDate,
    pub bytes_in: i64,
    pub bytes_out: i64,
    pub total_bytes: i64,
    pub user_quota_bytes: Option<i64>,
    pub rule_control_limit_bytes: Option<i64>,
    pub rule_admin_ceiling_bytes: Option<i64>,
    pub valid_buckets: i64,
    pub gap_buckets: i64,
    pub pending_verification_count: i64,
    pub active_instance_count: i64,
}

#[derive(Clone, Debug)]
pub struct GlobalTrafficLedgerRecord {
    pub billing_period_month: NaiveDate,
    pub pool_count: i64,
    pub total_allowance_bytes: i64,
    pub total_consumed_in_bytes: i64,
    pub total_consumed_out_bytes: i64,
    pub total_consumed_bytes: i64,
    pub total_billable_overage_out_bytes: i64,
    pub total_unverified_bytes: i64,
    pub has_unknown_quota_pools: bool,
}

#[derive(Clone, Debug)]
pub struct PendingVerificationInput {
    pub cloud_account_id: AccountId,
    pub instance_id: InstanceId,
    pub resource_generation: i64,
    pub billing_period_month: NaiveDate,
    pub bucket_start: DateTime<Utc>,
    pub bucket_end: DateTime<Utc>,
    pub bytes_in: Option<i64>,
    pub bytes_out: Option<i64>,
    pub candidate_user_ids: Vec<UserId>,
    pub reason: String,
    pub occurred_at: DateTime<Utc>,
}

#[derive(Clone, Debug)]
pub struct PendingVerificationRow {
    pub id: Uuid,
    pub cloud_account_id: AccountId,
    pub instance_id: InstanceId,
    pub resource_generation: i64,
    pub billing_period_month: NaiveDate,
    pub bucket_start: DateTime<Utc>,
    pub bucket_end: DateTime<Utc>,
    pub bytes_in: Option<i64>,
    pub bytes_out: Option<i64>,
    pub candidate_user_ids: Vec<UserId>,
    pub reason: String,
    pub resolution_status: String,
    pub resolved_user_id: Option<UserId>,
    pub resolved_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum PendingResolutionDecision {
    AttributeToUser(UserId),
    UnattributedPoolOnly,
}

#[derive(Clone, Debug)]
pub struct D08Repo {
    pool: PgPool,
    scanner_pool: PgPool,
    system_pool: PgPool,
}

impl D08Repo {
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
            pool: app_pool,
            scanner_pool: system_pool.clone(),
            system_pool,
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

    /// Opens a worker or scanner transaction depending on the connected PostgreSQL role.
    async fn begin_backend_tx(
        &self,
        prefer_scanner: bool,
    ) -> CoreResult<Transaction<'_, Postgres>> {
        let target_pool = if prefer_scanner {
            &self.scanner_pool
        } else {
            &self.system_pool
        };
        let role_name: String = sqlx::query_scalar("SELECT current_user::text")
            .fetch_one(target_pool)
            .await
            .map_err(|e| map_db_err("failed to inspect current PostgreSQL role", e))?;
        if role_name == "cp_scanner" {
            begin_scanner_tx(target_pool).await
        } else {
            begin_worker_tx(target_pool).await
        }
    }

    /// Ensure an equivalence group exists in `bundle_equivalence_groups` (system/scanner scope).
    pub async fn ensure_bundle_equivalence_group(
        &self,
        group_key: &str,
        description: &str,
        vcpu_count: i32,
        ram_mb: i32,
        disk_gb: i32,
        base_transfer_bytes: i64,
    ) -> CoreResult<()> {
        if group_key.trim().is_empty()
            || vcpu_count <= 0
            || ram_mb <= 0
            || disk_gb <= 0
            || base_transfer_bytes < 0
        {
            return Err(CoreError::new(
                ErrorCode::ValidationError,
                "invalid bundle equivalence group parameters",
            ));
        }
        let mut tx = self.begin_backend_tx(true).await?;
        sqlx::query(
            "INSERT INTO bundle_equivalence_groups (
                group_key, description, vcpu_count, ram_mb, disk_gb, base_transfer_bytes
             ) VALUES ($1, $2, $3, $4, $5, $6)
             ON CONFLICT (group_key) DO NOTHING",
        )
        .bind(group_key.trim())
        .bind(description)
        .bind(vcpu_count)
        .bind(ram_mb)
        .bind(disk_gb)
        .bind(base_transfer_bytes)
        .execute(&mut *tx)
        .await
        .map_err(|e| map_db_err("failed to ensure bundle_equivalence_groups", e))?;
        tx.commit()
            .await
            .map_err(|e| map_db_err("commit bundle_equivalence_groups failed", e))?;
        Ok(())
    }

    /// Atomically upsert `traffic_shared_pool_ledger` and append an immutable `SharedPoolLedgerEvent`
    /// into `audit_logs` within the same PostgreSQL transaction.
    pub async fn upsert_shared_pool_and_event(
        &self,
        principal: Option<&AuthPrincipal>,
        input: &UpsertSharedPoolInput,
    ) -> CoreResult<SharedPoolRow> {
        validate_first_day_of_month(input.billing_period_month)?;
        if input.consumed_in_bytes < 0
            || input.consumed_out_bytes < 0
            || input.billable_overage_out_bytes < 0
            || input.unverified_bytes < 0
        {
            return Err(CoreError::new(
                ErrorCode::ValidationError,
                "pool byte counters must be non-negative",
            ));
        }
        if let Some(limit) = input.pool_limit_bytes {
            if limit < 0 {
                return Err(CoreError::new(
                    ErrorCode::ValidationError,
                    "pool_limit_bytes must be non-negative",
                ));
            }
        }

        let mut tx = match principal {
            Some(p) => {
                if !p.role.is_super_admin() {
                    return Err(CoreError::new(
                        ErrorCode::Forbidden,
                        "super_admin role is required to mutate shared pool ledger",
                    ));
                }
                begin_rls_tx(&self.pool, p).await?
            }
            None => self.begin_backend_tx(false).await?,
        };

        let existing = sqlx::query(
            "SELECT id, pool_limit_bytes, is_quota_known, active_instance_count,
                    deleted_instance_count, consumed_in_bytes, consumed_out_bytes,
                    billable_overage_out_bytes, unverified_bytes, revision
             FROM traffic_shared_pool_ledger
             WHERE cloud_account_id = $1
               AND region = $2
               AND equivalence_group_key = $3
               AND billing_period_month = $4
             FOR UPDATE",
        )
        .bind(input.cloud_account_id.0)
        .bind(&input.region)
        .bind(&input.equivalence_group_key)
        .bind(input.billing_period_month)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| map_db_err("failed to lock shared pool row", e))?;

        let before_state = existing.as_ref().map(|r| {
            json!({
                "pool_id": r.get::<Uuid, _>("id"),
                "pool_limit_bytes": r.get::<Option<i64>, _>("pool_limit_bytes"),
                "is_quota_known": r.get::<bool, _>("is_quota_known"),
                "active_instance_count": r.get::<i32, _>("active_instance_count"),
                "deleted_instance_count": r.get::<i32, _>("deleted_instance_count"),
                "consumed_in_bytes": r.get::<i64, _>("consumed_in_bytes"),
                "consumed_out_bytes": r.get::<i64, _>("consumed_out_bytes"),
                "billable_overage_out_bytes": r.get::<i64, _>("billable_overage_out_bytes"),
                "unverified_bytes": r.get::<i64, _>("unverified_bytes"),
                "revision": r.get::<i64, _>("revision"),
            })
        });

        // Irreversibility invariant (EX-6): billable_overage_out_bytes NEVER shrinks within a billing month.
        let prior_overage: i64 = existing
            .as_ref()
            .map_or(0, |r| r.get::<i64, _>("billable_overage_out_bytes"));
        let monotonic_overage = input.billable_overage_out_bytes.max(prior_overage);

        let pool_id: Uuid = if let Some(ref row) = existing {
            let pid: Uuid = row.get("id");
            sqlx::query(
                "UPDATE traffic_shared_pool_ledger
                 SET pool_limit_bytes = $2,
                     is_quota_known = $3,
                     active_instance_count = $4,
                     deleted_instance_count = $5,
                     consumed_in_bytes = $6,
                     consumed_out_bytes = $7,
                     billable_overage_out_bytes = $8,
                     unverified_bytes = $9,
                     revision = revision + 1,
                     last_reconciled_at = $10,
                     updated_at = $10
                 WHERE id = $1",
            )
            .bind(pid)
            .bind(input.pool_limit_bytes)
            .bind(input.is_quota_known)
            .bind(input.active_instance_count)
            .bind(input.deleted_instance_count)
            .bind(input.consumed_in_bytes)
            .bind(input.consumed_out_bytes)
            .bind(monotonic_overage)
            .bind(input.unverified_bytes)
            .bind(input.occurred_at)
            .execute(&mut *tx)
            .await
            .map_err(|e| map_db_err("failed to update traffic_shared_pool_ledger", e))?;
            pid
        } else {
            sqlx::query_scalar(
                "INSERT INTO traffic_shared_pool_ledger (
                    cloud_account_id, region, equivalence_group_key, billing_period_month,
                    pool_limit_bytes, is_quota_known, active_instance_count, deleted_instance_count,
                    consumed_in_bytes, consumed_out_bytes, billable_overage_out_bytes,
                    unverified_bytes, revision, last_reconciled_at, updated_at
                 ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, 1, $13, $13)
                 RETURNING id",
            )
            .bind(input.cloud_account_id.0)
            .bind(&input.region)
            .bind(&input.equivalence_group_key)
            .bind(input.billing_period_month)
            .bind(input.pool_limit_bytes)
            .bind(input.is_quota_known)
            .bind(input.active_instance_count)
            .bind(input.deleted_instance_count)
            .bind(input.consumed_in_bytes)
            .bind(input.consumed_out_bytes)
            .bind(monotonic_overage)
            .bind(input.unverified_bytes)
            .bind(input.occurred_at)
            .fetch_one(&mut *tx)
            .await
            .map_err(|e| map_db_err("failed to insert traffic_shared_pool_ledger", e))?
        };

        let (auth_identity_type, entry_point) = match principal {
            Some(p) if p.identity_type == AuthIdentityType::ApiToken => ("api_token", "api_token"),
            Some(_) => ("session", "ui"),
            None => ("system", "worker"),
        };

        let after_state = json!({
            "pool_id": pool_id,
            "billing_period_month": input.billing_period_month.format("%Y-%m-%d").to_string(),
            "equivalence_group_key": input.equivalence_group_key,
            "event_type": input.event_type.as_str(),
            "delta_allowance_bytes": input.delta_allowance_bytes,
            "delta_used_bytes": input.delta_used_bytes,
            "note": input.note,
            "pool_limit_bytes": input.pool_limit_bytes,
            "is_quota_known": input.is_quota_known,
            "active_instance_count": input.active_instance_count,
            "deleted_instance_count": input.deleted_instance_count,
            "peak_concurrent_instances": input.peak_concurrent_instances,
            "consumed_in_bytes": input.consumed_in_bytes,
            "consumed_out_bytes": input.consumed_out_bytes,
            "billable_overage_out_bytes": monotonic_overage,
            "unverified_bytes": input.unverified_bytes,
            "completeness": input.completeness,
        });

        let evidence = json!({
            "calculation_basis": input.calculation_basis,
            "completeness": input.completeness,
            "peak_concurrent_instances": input.peak_concurrent_instances,
            "overage_incurred": monotonic_overage > 0,
        });

        sqlx::query(
            "INSERT INTO audit_logs (
                external_id, occurred_at, actor_user_id, beneficiary_user_id,
                auth_identity_type, entry_point, cloud_account_id, region,
                instance_id, resource_generation, action, threshold_evidence,
                before_state, after_state, outcome
             ) VALUES (
                gen_random_uuid(), $1, $2, NULL,
                $3, $4, $5, $6,
                $7, $8, $9, $10,
                $11, $12, 'succeeded'
             )",
        )
        .bind(input.occurred_at)
        .bind(input.actor_user_id.map(|u| u.0))
        .bind(auth_identity_type)
        .bind(entry_point)
        .bind(input.cloud_account_id.0)
        .bind(&input.region)
        .bind(input.instance_id.map(|i| i.0))
        .bind(input.resource_generation)
        .bind(format!("shared_pool_ledger.{}", input.event_type.as_str()))
        .bind(evidence)
        .bind(before_state)
        .bind(after_state)
        .execute(&mut *tx)
        .await
        .map_err(|e| map_db_err("failed to append shared pool ledger event", e))?;

        let row = fetch_shared_pool_by_id_tx(&mut tx, pool_id)
            .await?
            .ok_or_else(|| {
                CoreError::new(
                    ErrorCode::DatabaseError,
                    "shared pool row vanished after upsert",
                )
            })?;

        tx.commit()
            .await
            .map_err(|e| map_db_err("commit shared pool upsert failed", e))?;

        Ok(row)
    }

    /// Cross-month UTC billing-period reset (`TRF-02` / `NET-02`).
    /// If `billing_period_month` does not yet exist for `(cloud_account_id, region, equivalence_group_key)`,
    /// initializes a fresh ledger row with zeroed consumption/overage while preserving active instance count
    /// and leaving historical billing months untouched.
    #[allow(clippy::too_many_arguments)]
    pub async fn ensure_pool_for_billing_month(
        &self,
        cloud_account_id: AccountId,
        region: &str,
        equivalence_group_key: &str,
        billing_period_month: NaiveDate,
        per_slot_allowance_bytes: Option<i64>,
        calculation_basis: &str,
        now: DateTime<Utc>,
    ) -> CoreResult<SharedPoolRow> {
        validate_first_day_of_month(billing_period_month)?;
        let mut tx = self.begin_backend_tx(false).await?;

        if let Some(existing_id) = sqlx::query_scalar::<_, Uuid>(
            "SELECT id FROM traffic_shared_pool_ledger
             WHERE cloud_account_id = $1
               AND region = $2
               AND equivalence_group_key = $3
               AND billing_period_month = $4",
        )
        .bind(cloud_account_id.0)
        .bind(region)
        .bind(equivalence_group_key)
        .bind(billing_period_month)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| map_db_err("failed to query billing month pool", e))?
        {
            let row = fetch_shared_pool_by_id_tx(&mut tx, existing_id)
                .await?
                .ok_or_else(|| CoreError::new(ErrorCode::InternalError, "pool vanished"))?;
            tx.commit()
                .await
                .map_err(|e| map_db_err("commit pool read failed", e))?;
            return Ok(row);
        }

        // Count active non-deleted instances at the start of the new billing month.
        let active_count: i64 = sqlx::query_scalar(
            "SELECT count(*)::bigint
             FROM instances
             WHERE cloud_account_id = $1
               AND region = $2
               AND COALESCE(equivalence_group_key, replace(bundle_id, '_ipv6_', '_')) = $3
               AND deleted_at IS NULL
               AND lifecycle_state <> 'deleted'",
        )
        .bind(cloud_account_id.0)
        .bind(region)
        .bind(equivalence_group_key)
        .fetch_one(&mut *tx)
        .await
        .map_err(|e| map_db_err("failed to count active instances for month rollover", e))?;

        let active_i32 = i32::try_from(active_count).unwrap_or(i32::MAX);
        let (pool_limit_bytes, is_quota_known, completeness) = match per_slot_allowance_bytes {
            Some(slot) if slot >= 0 => {
                let total =
                    i64::try_from(i128::from(slot) * i128::from(active_count)).map_err(|_| {
                        CoreError::new(ErrorCode::ValidationError, "pool allowance overflow")
                    })?;
                (Some(total), true, "complete")
            }
            _ => (None, false, "incomplete"),
        };

        let pool_id: Uuid = sqlx::query_scalar(
            "INSERT INTO traffic_shared_pool_ledger (
                cloud_account_id, region, equivalence_group_key, billing_period_month,
                pool_limit_bytes, is_quota_known, active_instance_count, deleted_instance_count,
                consumed_in_bytes, consumed_out_bytes, billable_overage_out_bytes,
                unverified_bytes, revision, last_reconciled_at, updated_at
             ) VALUES ($1, $2, $3, $4, $5, $6, $7, 0, 0, 0, 0, 0, 1, $8, $8)
             RETURNING id",
        )
        .bind(cloud_account_id.0)
        .bind(region)
        .bind(equivalence_group_key)
        .bind(billing_period_month)
        .bind(pool_limit_bytes)
        .bind(is_quota_known)
        .bind(active_i32)
        .bind(now)
        .fetch_one(&mut *tx)
        .await
        .map_err(|e| map_db_err("failed to initialize new billing period pool", e))?;

        let after_state = json!({
            "pool_id": pool_id,
            "billing_period_month": billing_period_month.format("%Y-%m-%d").to_string(),
            "equivalence_group_key": equivalence_group_key,
            "event_type": "bucket_reconcile",
            "delta_allowance_bytes": pool_limit_bytes.unwrap_or(0),
            "delta_used_bytes": 0_i64,
            "note": format!("UTC billing-period rollover initialized for {}", billing_period_month.format("%Y-%m")),
            "pool_limit_bytes": pool_limit_bytes,
            "is_quota_known": is_quota_known,
            "active_instance_count": active_i32,
            "deleted_instance_count": 0_i32,
            "peak_concurrent_instances": active_i32,
            "consumed_in_bytes": 0_i64,
            "consumed_out_bytes": 0_i64,
            "billable_overage_out_bytes": 0_i64,
            "unverified_bytes": 0_i64,
            "completeness": completeness,
        });

        sqlx::query(
            "INSERT INTO audit_logs (
                external_id, occurred_at, actor_user_id, beneficiary_user_id,
                auth_identity_type, entry_point, cloud_account_id, region,
                action, threshold_evidence, before_state, after_state, outcome
             ) VALUES (
                gen_random_uuid(), $1, NULL, NULL,
                'system', 'worker', $2, $3,
                'shared_pool_ledger.bucket_reconcile', $4, NULL, $5, 'succeeded'
             )",
        )
        .bind(now)
        .bind(cloud_account_id.0)
        .bind(region)
        .bind(json!({
            "calculation_basis": calculation_basis,
            "completeness": completeness,
            "peak_concurrent_instances": active_i32,
            "rollover": true,
        }))
        .bind(after_state)
        .execute(&mut *tx)
        .await
        .map_err(|e| map_db_err("failed to log billing rollover event", e))?;

        let row = fetch_shared_pool_by_id_tx(&mut tx, pool_id)
            .await?
            .ok_or_else(|| CoreError::new(ErrorCode::InternalError, "new pool vanished"))?;
        tx.commit()
            .await
            .map_err(|e| map_db_err("commit rollover pool failed", e))?;
        Ok(row)
    }

    /// List shared pools under forced RLS (`super_admin` only; non-admins get 0 rows under RLS).
    pub async fn list_shared_pools(
        &self,
        principal: &AuthPrincipal,
        filter: &SharedPoolListFilter,
        page: &PageRequest,
    ) -> CoreResult<(Vec<SharedPoolRow>, PaginationMeta)> {
        let mut tx = begin_rls_tx(&self.pool, principal).await?;
        let limit = page.limit.clamp(1, 200);
        let sort_dir = page.sort_dir.unwrap_or(SortDir::Desc);
        let sort_by = page.sort_by.as_deref().unwrap_or("period");
        if !matches!(sort_by, "period" | "region" | "used_bytes") {
            return Err(CoreError::new(
                ErrorCode::ValidationError,
                format!("unsupported sort_by field: {sort_by}"),
            ));
        }

        let offset = decode_offset_cursor(page.cursor.as_deref())?;

        let account_uuid = filter
            .account_filter
            .as_deref()
            .and_then(|s| Uuid::parse_str(s.trim()).ok());
        let aws_account_str = filter
            .account_filter
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty() && Uuid::parse_str(s).is_err())
            .map(ToString::to_string);

        let total_count: i64 = sqlx::query_scalar(
            "SELECT count(*)::bigint
             FROM traffic_shared_pool_ledger l
             JOIN cloud_accounts ca ON ca.id = l.cloud_account_id
             WHERE ($1::uuid IS NULL OR l.cloud_account_id = $1)
               AND ($2::text IS NULL OR ca.aws_account_id = $2)
               AND ($3::date IS NULL OR l.billing_period_month = $3)",
        )
        .bind(account_uuid)
        .bind(aws_account_str.as_deref())
        .bind(filter.billing_period_month)
        .fetch_one(&mut *tx)
        .await
        .map_err(|e| map_db_err("failed to count shared pools", e))?;

        let order_clause = match (sort_by, sort_dir) {
            ("period", SortDir::Asc) => "l.billing_period_month ASC, l.id ASC",
            ("period", SortDir::Desc) => "l.billing_period_month DESC, l.id DESC",
            ("region", SortDir::Asc) => "l.region ASC, l.id ASC",
            ("region", SortDir::Desc) => "l.region DESC, l.id DESC",
            ("used_bytes", SortDir::Asc) => "l.consumed_total_bytes ASC, l.id ASC",
            ("used_bytes", SortDir::Desc) => "l.consumed_total_bytes DESC, l.id DESC",
            _ => unreachable!(),
        };

        let sql = format!(
            "SELECT l.id, l.cloud_account_id, ca.aws_account_id, ca.alias AS account_alias,
                    l.region, l.equivalence_group_key, l.billing_period_month,
                    l.pool_limit_bytes, l.is_quota_known, l.active_instance_count,
                    l.deleted_instance_count, l.consumed_in_bytes, l.consumed_out_bytes,
                    l.billable_overage_out_bytes, l.unverified_bytes, l.revision,
                    l.last_reconciled_at, l.updated_at,
                    COALESCE((
                        SELECT SUM(COALESCE(p.bytes_in, 0) + COALESCE(p.bytes_out, 0))::bigint
                        FROM traffic_pending_verification_ledger p
                        JOIN instances i ON i.id = p.instance_id
                        WHERE p.cloud_account_id = l.cloud_account_id
                          AND p.billing_period_month = l.billing_period_month
                          AND i.region = l.region
                          AND COALESCE(i.equivalence_group_key, replace(i.bundle_id, '_ipv6_', '_')) = l.equivalence_group_key
                          AND p.resolution_status = 'pending'
                    ), 0)::bigint AS pending_bytes,
                    (
                        SELECT a.threshold_evidence->>'calculation_basis'
                        FROM audit_logs a
                        WHERE a.action LIKE 'shared_pool_ledger.%'
                          AND a.after_state->>'pool_id' = l.id::text
                        ORDER BY a.occurred_at DESC, a.id DESC
                        LIMIT 1
                    ) AS last_basis,
                    (
                        SELECT (a.after_state->>'peak_concurrent_instances')::int
                        FROM audit_logs a
                        WHERE a.action LIKE 'shared_pool_ledger.%'
                          AND a.after_state->>'pool_id' = l.id::text
                        ORDER BY a.occurred_at DESC, a.id DESC
                        LIMIT 1
                    ) AS last_peak,
                    (
                        SELECT a.after_state->>'completeness'
                        FROM audit_logs a
                        WHERE a.action LIKE 'shared_pool_ledger.%'
                          AND a.after_state->>'pool_id' = l.id::text
                        ORDER BY a.occurred_at DESC, a.id DESC
                        LIMIT 1
                    ) AS last_completeness
             FROM traffic_shared_pool_ledger l
             JOIN cloud_accounts ca ON ca.id = l.cloud_account_id
             WHERE ($1::uuid IS NULL OR l.cloud_account_id = $1)
               AND ($2::text IS NULL OR ca.aws_account_id = $2)
               AND ($3::date IS NULL OR l.billing_period_month = $3)
             ORDER BY {order_clause}
             LIMIT $4 OFFSET $5"
        );

        let fetch_limit = i64::from(limit) + 1;
        let rows = sqlx::query(sqlx::AssertSqlSafe(sql))
            .bind(account_uuid)
            .bind(aws_account_str.as_deref())
            .bind(filter.billing_period_month)
            .bind(fetch_limit)
            .bind(offset as i64)
            .fetch_all(&mut *tx)
            .await
            .map_err(|e| map_db_err("failed to query shared pools", e))?;

        let has_more = rows.len() > limit as usize;
        let items: Vec<SharedPoolRow> = rows
            .into_iter()
            .take(limit as usize)
            .map(|r| row_to_shared_pool(&r))
            .collect();

        let next_cursor = if has_more {
            Some(encode_offset_cursor(offset + u64::from(limit)))
        } else {
            None
        };

        tx.commit()
            .await
            .map_err(|e| map_db_err("commit list_shared_pools failed", e))?;

        Ok((
            items,
            PaginationMeta {
                limit,
                next_cursor,
                has_more,
                total_count: Some(total_count),
                sort_by: sort_by.to_string(),
                sort_dir,
            },
        ))
    }

    pub async fn get_shared_pool_by_id(
        &self,
        principal: &AuthPrincipal,
        pool_id: Uuid,
    ) -> CoreResult<Option<SharedPoolRow>> {
        let mut tx = begin_rls_tx(&self.pool, principal).await?;
        let row = fetch_shared_pool_by_id_tx(&mut tx, pool_id).await?;
        tx.commit()
            .await
            .map_err(|e| map_db_err("commit get_shared_pool_by_id failed", e))?;
        Ok(row)
    }

    pub async fn get_shared_pool_by_key(
        &self,
        principal: &AuthPrincipal,
        account_id: AccountId,
        region: &str,
        equivalence_group_key: &str,
        billing_period_month: NaiveDate,
    ) -> CoreResult<Option<SharedPoolRow>> {
        validate_first_day_of_month(billing_period_month)?;
        let mut tx = begin_rls_tx(&self.pool, principal).await?;
        let pool_id: Option<Uuid> = sqlx::query_scalar(
            "SELECT id FROM traffic_shared_pool_ledger
             WHERE cloud_account_id = $1
               AND region = $2
               AND equivalence_group_key = $3
               AND billing_period_month = $4",
        )
        .bind(account_id.0)
        .bind(region)
        .bind(equivalence_group_key)
        .bind(billing_period_month)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| map_db_err("failed to lookup pool id by key", e))?;

        let row = match pool_id {
            Some(pid) => fetch_shared_pool_by_id_tx(&mut tx, pid).await?,
            None => None,
        };
        tx.commit()
            .await
            .map_err(|e| map_db_err("commit get_shared_pool_by_key failed", e))?;
        Ok(row)
    }

    /// System/worker lookup of a shared pool row by composite key (bypasses app principal requirement).
    pub async fn get_shared_pool_by_key_system(
        &self,
        account_id: AccountId,
        region: &str,
        equivalence_group_key: &str,
        billing_period_month: NaiveDate,
    ) -> CoreResult<Option<SharedPoolRow>> {
        validate_first_day_of_month(billing_period_month)?;
        let mut tx = self.begin_backend_tx(false).await?;
        let pool_id: Option<Uuid> = sqlx::query_scalar(
            "SELECT id FROM traffic_shared_pool_ledger
             WHERE cloud_account_id = $1
               AND region = $2
               AND equivalence_group_key = $3
               AND billing_period_month = $4",
        )
        .bind(account_id.0)
        .bind(region)
        .bind(equivalence_group_key)
        .bind(billing_period_month)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| map_db_err("failed to lookup pool id by key (system)", e))?;

        let row = match pool_id {
            Some(pid) => fetch_shared_pool_by_id_tx(&mut tx, pid).await?,
            None => None,
        };
        tx.commit()
            .await
            .map_err(|e| map_db_err("commit get_shared_pool_by_key_system failed", e))?;
        Ok(row)
    }

    /// List immutable `SharedPoolLedgerEvent` entries for a pool under forced RLS.
    pub async fn list_shared_pool_ledger_events(
        &self,
        principal: &AuthPrincipal,
        pool_id: Uuid,
        page: &PageRequest,
    ) -> CoreResult<Option<(Vec<SharedPoolLedgerEventRecord>, PaginationMeta)>> {
        let mut tx = begin_rls_tx(&self.pool, principal).await?;

        let exists: bool = sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM traffic_shared_pool_ledger WHERE id = $1)",
        )
        .bind(pool_id)
        .fetch_one(&mut *tx)
        .await
        .map_err(|e| map_db_err("failed to check shared pool existence", e))?;
        if !exists {
            return Ok(None);
        }

        let limit = page.limit.clamp(1, 200);
        let sort_dir = page.sort_dir.unwrap_or(SortDir::Desc);
        let sort_by = page.sort_by.as_deref().unwrap_or("occurred_at");
        if sort_by != "occurred_at" {
            return Err(CoreError::new(
                ErrorCode::ValidationError,
                format!("unsupported sort_by field: {sort_by}"),
            ));
        }

        let offset = decode_offset_cursor(page.cursor.as_deref())?;

        let total_count: i64 = sqlx::query_scalar(
            "SELECT count(*)::bigint
             FROM audit_logs
             WHERE action LIKE 'shared_pool_ledger.%'
               AND after_state->>'pool_id' = $1::text",
        )
        .bind(pool_id)
        .fetch_one(&mut *tx)
        .await
        .map_err(|e| map_db_err("failed to count shared pool ledger events", e))?;

        let order_clause = match sort_dir {
            SortDir::Asc => "occurred_at ASC, id ASC",
            SortDir::Desc => "occurred_at DESC, id DESC",
        };

        let sql = format!(
            "SELECT external_id, instance_id, occurred_at, after_state, threshold_evidence
             FROM audit_logs
             WHERE action LIKE 'shared_pool_ledger.%'
               AND after_state->>'pool_id' = $1::text
             ORDER BY {order_clause}
             LIMIT $2 OFFSET $3"
        );

        let fetch_limit = i64::from(limit) + 1;
        let rows = sqlx::query(sqlx::AssertSqlSafe(sql))
            .bind(pool_id)
            .bind(fetch_limit)
            .bind(offset as i64)
            .fetch_all(&mut *tx)
            .await
            .map_err(|e| map_db_err("failed to query shared pool ledger events", e))?;

        let has_more = rows.len() > limit as usize;
        let mut items = Vec::with_capacity(limit as usize);
        for r in rows.into_iter().take(limit as usize) {
            let after_state: Value = r.get("after_state");
            let evidence: Option<Value> = r.get("threshold_evidence");
            let event_type_raw = after_state
                .get("event_type")
                .and_then(Value::as_str)
                .unwrap_or("bucket_reconcile");
            let event_type = SharedPoolEventType::parse(event_type_raw)?;
            let delta_allowance_bytes = after_state
                .get("delta_allowance_bytes")
                .and_then(Value::as_i64)
                .unwrap_or(0);
            let delta_used_bytes = after_state
                .get("delta_used_bytes")
                .and_then(Value::as_i64)
                .unwrap_or(0);
            let note = after_state
                .get("note")
                .and_then(Value::as_str)
                .map(ToString::to_string);
            let calculation_basis = evidence
                .as_ref()
                .and_then(|v| v.get("calculation_basis"))
                .and_then(Value::as_str)
                .map(ToString::to_string);

            items.push(SharedPoolLedgerEventRecord {
                id: r.get("external_id"),
                pool_id,
                instance_id: r.get::<Option<Uuid>, _>("instance_id").map(InstanceId),
                event_type,
                delta_allowance_bytes,
                delta_used_bytes,
                note,
                occurred_at: r.get("occurred_at"),
                calculation_basis,
            });
        }

        let next_cursor = if has_more {
            Some(encode_offset_cursor(offset + u64::from(limit)))
        } else {
            None
        };

        tx.commit()
            .await
            .map_err(|e| map_db_err("commit list_shared_pool_ledger_events failed", e))?;

        Ok(Some((
            items,
            PaginationMeta {
                limit,
                next_cursor,
                has_more,
                total_count: Some(total_count),
                sort_by: sort_by.to_string(),
                sort_dir,
            },
        )))
    }

    /// Level 1 (Instance) ledger aggregation under forced RLS.
    pub async fn get_instance_ledger_summary(
        &self,
        principal: &AuthPrincipal,
        instance_id: InstanceId,
        billing_period_month: NaiveDate,
    ) -> CoreResult<Option<InstanceLedgerRecord>> {
        validate_first_day_of_month(billing_period_month)?;
        let mut tx = begin_rls_tx(&self.pool, principal).await?;

        let inst_row = sqlx::query(
            "SELECT id, cloud_account_id, tenant_user_id, aws_account_id, region, bundle_id,
                    COALESCE(equivalence_group_key, replace(bundle_id, '_ipv6_', '_')) AS eq_group,
                    resource_generation
             FROM instances
             WHERE id = $1",
        )
        .bind(instance_id.0)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| map_db_err("failed to query instance for ledger", e))?;

        let Some(inst) = inst_row else {
            return Ok(None);
        };

        let resource_generation: i64 = inst.get("resource_generation");

        let agg = sqlx::query(
            "SELECT
                COALESCE(SUM(CASE WHEN data_quality NOT IN ('pending_verification', 'unverified_split', 'missing', 'negative_anomaly')
                    THEN COALESCE(bytes_in, 0) ELSE 0 END), 0)::bigint AS sum_in,
                COALESCE(SUM(CASE WHEN data_quality NOT IN ('pending_verification', 'unverified_split', 'missing', 'negative_anomaly')
                    THEN COALESCE(bytes_out, 0) ELSE 0 END), 0)::bigint AS sum_out,
                COUNT(*) FILTER (WHERE data_quality = 'valid' AND both_directions_valid)::bigint AS valid_cnt,
                COUNT(*) FILTER (WHERE data_quality IN ('missing', 'partial', 'delayed', 'stale', 'negative_anomaly'))::bigint AS gap_cnt,
                COUNT(*) FILTER (WHERE data_quality IN ('pending_verification', 'unverified_split'))::bigint AS pending_cnt,
                MAX(bucket_end) FILTER (WHERE data_quality = 'valid' AND both_directions_valid) AS last_bucket_end,
                MAX(collected_at) AS last_collected_at
             FROM traffic_metric_buckets_300s
             WHERE instance_id = $1
               AND resource_generation = $2
               AND billing_period_month = $3",
        )
        .bind(instance_id.0)
        .bind(resource_generation)
        .bind(billing_period_month)
        .fetch_one(&mut *tx)
        .await
        .map_err(|e| map_db_err("failed to aggregate instance traffic buckets", e))?;

        let rule = sqlx::query(
            "SELECT control_limit_bytes, reserve_bytes
             FROM traffic_rules
             WHERE scope_type = 'instance'
               AND instance_id = $1
               AND enabled = true
             LIMIT 1",
        )
        .bind(instance_id.0)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| map_db_err("failed to query instance traffic rule", e))?;

        let bytes_in: i64 = agg.get("sum_in");
        let bytes_out: i64 = agg.get("sum_out");
        let total_bytes = bytes_in.checked_add(bytes_out).ok_or_else(|| {
            CoreError::new(
                ErrorCode::ValidationError,
                "instance traffic byte sum overflow",
            )
        })?;

        tx.commit()
            .await
            .map_err(|e| map_db_err("commit get_instance_ledger_summary failed", e))?;

        Ok(Some(InstanceLedgerRecord {
            instance_id,
            cloud_account_id: AccountId(inst.get("cloud_account_id")),
            tenant_user_id: inst.get::<Option<Uuid>, _>("tenant_user_id").map(UserId),
            aws_account_id: inst.get("aws_account_id"),
            region: inst.get("region"),
            bundle_id: inst.get("bundle_id"),
            equivalence_group_key: inst.get("eq_group"),
            resource_generation,
            billing_period_month,
            bytes_in,
            bytes_out,
            total_bytes,
            valid_buckets: agg.get("valid_cnt"),
            gap_buckets: agg.get("gap_cnt"),
            pending_buckets: agg.get("pending_cnt"),
            last_bucket_end: agg.get("last_bucket_end"),
            last_collected_at: agg.get("last_collected_at"),
            control_limit_bytes: rule.as_ref().and_then(|r| r.get("control_limit_bytes")),
            reserve_bytes: rule.as_ref().map_or(0, |r| r.get("reserve_bytes")),
        }))
    }

    /// Level 2 (User) ledger aggregation under forced RLS (`member`/`readonly` only see self).
    pub async fn get_user_traffic_summary(
        &self,
        principal: &AuthPrincipal,
        target_user_id: UserId,
        billing_period_month: NaiveDate,
    ) -> CoreResult<Option<UserTrafficLedgerRecord>> {
        validate_first_day_of_month(billing_period_month)?;
        if !principal.role.is_super_admin() && principal.user_id != target_user_id {
            return Err(CoreError::new(
                ErrorCode::Forbidden,
                "cannot view another user's traffic summary",
            ));
        }

        let mut tx = begin_rls_tx(&self.pool, principal).await?;

        let user_exists: bool =
            sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM users WHERE id = $1)")
                .bind(target_user_id.0)
                .fetch_one(&mut *tx)
                .await
                .map_err(|e| map_db_err("failed to check target user", e))?;
        if !user_exists {
            return Ok(None);
        }

        // Only count buckets unambiguously attributed to `target_user_id` (NEVER double-count pending splits).
        let agg = sqlx::query(
            "SELECT
                COALESCE(SUM(CASE WHEN data_quality NOT IN ('pending_verification', 'unverified_split', 'missing', 'negative_anomaly')
                    THEN COALESCE(bytes_in, 0) ELSE 0 END), 0)::bigint AS sum_in,
                COALESCE(SUM(CASE WHEN data_quality NOT IN ('pending_verification', 'unverified_split', 'missing', 'negative_anomaly')
                    THEN COALESCE(bytes_out, 0) ELSE 0 END), 0)::bigint AS sum_out,
                COUNT(*) FILTER (WHERE data_quality = 'valid' AND both_directions_valid)::bigint AS valid_cnt,
                COUNT(*) FILTER (WHERE data_quality IN ('missing', 'partial', 'delayed', 'stale', 'negative_anomaly', 'pending_verification', 'unverified_split'))::bigint AS gap_cnt
             FROM traffic_metric_buckets_300s
             WHERE tenant_user_id = $1
               AND billing_period_month = $2",
        )
        .bind(target_user_id.0)
        .bind(billing_period_month)
        .fetch_one(&mut *tx)
        .await
        .map_err(|e| map_db_err("failed to aggregate user traffic buckets", e))?;

        let user_quota_bytes: Option<i64> = sqlx::query_scalar(
            "SELECT monthly_traffic_bytes FROM user_quotas WHERE tenant_user_id = $1",
        )
        .bind(target_user_id.0)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| map_db_err("failed to query user_quotas", e))?
        .flatten();

        let rule = sqlx::query(
            "SELECT control_limit_bytes, admin_ceiling_bytes
             FROM traffic_rules
             WHERE scope_type = 'user'
               AND tenant_user_id = $1
               AND enabled = true
             LIMIT 1",
        )
        .bind(target_user_id.0)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| map_db_err("failed to query user traffic rule", e))?;

        let active_instance_count: i64 = sqlx::query_scalar(
            "SELECT count(*)::bigint
             FROM instances
             WHERE tenant_user_id = $1
               AND deleted_at IS NULL",
        )
        .bind(target_user_id.0)
        .fetch_one(&mut *tx)
        .await
        .map_err(|e| map_db_err("failed to count user active instances", e))?;

        tx.commit()
            .await
            .map_err(|e| map_db_err("commit user traffic summary tx failed", e))?;

        let pending_verification_count: i64 = {
            let sys_role: String = sqlx::query_scalar("SELECT current_user::text")
                .fetch_one(&self.system_pool)
                .await
                .map_err(|e| map_db_err("failed to inspect system pool role", e))?;
            if sys_role == "cp_app" && !principal.role.is_super_admin() {
                0
            } else {
                let mut sys_tx = if sys_role == "cp_app" {
                    begin_rls_tx(&self.pool, principal).await?
                } else {
                    self.begin_backend_tx(false).await?
                };
                let cnt: i64 = sqlx::query_scalar(
                    "SELECT count(*)::bigint
                     FROM traffic_pending_verification_ledger
                     WHERE billing_period_month = $1
                       AND resolution_status = 'pending'
                       AND $2 = ANY(candidate_user_ids)",
                )
                .bind(billing_period_month)
                .bind(target_user_id.0)
                .fetch_one(&mut *sys_tx)
                .await
                .map_err(|e| map_db_err("failed to check pending verification count", e))?;
                sys_tx
                    .commit()
                    .await
                    .map_err(|e| map_db_err("commit pending count tx failed", e))?;
                cnt
            }
        };

        let bytes_in: i64 = agg.get("sum_in");
        let bytes_out: i64 = agg.get("sum_out");
        let total_bytes = bytes_in.checked_add(bytes_out).ok_or_else(|| {
            CoreError::new(ErrorCode::ValidationError, "user traffic byte sum overflow")
        })?;

        Ok(Some(UserTrafficLedgerRecord {
            user_id: target_user_id,
            billing_period_month,
            bytes_in,
            bytes_out,
            total_bytes,
            user_quota_bytes,
            rule_control_limit_bytes: rule.as_ref().and_then(|r| r.get("control_limit_bytes")),
            rule_admin_ceiling_bytes: rule.as_ref().and_then(|r| r.get("admin_ceiling_bytes")),
            valid_buckets: agg.get("valid_cnt"),
            gap_buckets: agg.get("gap_cnt"),
            pending_verification_count,
            active_instance_count,
        }))
    }

    /// Global / Account level summary (`super_admin` only via forced RLS).
    pub async fn get_global_account_traffic_summary(
        &self,
        principal: &AuthPrincipal,
        account_id: Option<AccountId>,
        billing_period_month: NaiveDate,
    ) -> CoreResult<GlobalTrafficLedgerRecord> {
        validate_first_day_of_month(billing_period_month)?;
        if !principal.role.is_super_admin() {
            return Err(CoreError::new(
                ErrorCode::Forbidden,
                "super_admin role is required for global/account traffic summary",
            ));
        }
        let mut tx = begin_rls_tx(&self.pool, principal).await?;
        let row = sqlx::query(
            "SELECT
                COUNT(*)::bigint AS pool_count,
                COALESCE(SUM(COALESCE(pool_limit_bytes, 0)), 0)::bigint AS total_allowance,
                COALESCE(SUM(consumed_in_bytes), 0)::bigint AS total_in,
                COALESCE(SUM(consumed_out_bytes), 0)::bigint AS total_out,
                COALESCE(SUM(consumed_total_bytes), 0)::bigint AS total_consumed,
                COALESCE(SUM(billable_overage_out_bytes), 0)::bigint AS total_overage,
                COALESCE(SUM(unverified_bytes), 0)::bigint AS total_unverified,
                COALESCE(BOOL_OR(NOT is_quota_known), false) AS has_unknown
             FROM traffic_shared_pool_ledger
             WHERE billing_period_month = $1
               AND ($2::uuid IS NULL OR cloud_account_id = $2)",
        )
        .bind(billing_period_month)
        .bind(account_id.map(|a| a.0))
        .fetch_one(&mut *tx)
        .await
        .map_err(|e| map_db_err("failed to aggregate global/account traffic summary", e))?;

        tx.commit()
            .await
            .map_err(|e| map_db_err("commit global traffic summary failed", e))?;

        Ok(GlobalTrafficLedgerRecord {
            billing_period_month,
            pool_count: row.get("pool_count"),
            total_allowance_bytes: row.get("total_allowance"),
            total_consumed_in_bytes: row.get("total_in"),
            total_consumed_out_bytes: row.get("total_out"),
            total_consumed_bytes: row.get("total_consumed"),
            total_billable_overage_out_bytes: row.get("total_overage"),
            total_unverified_bytes: row.get("total_unverified"),
            has_unknown_quota_pools: row.get("has_unknown"),
        })
    }

    /// Quarantine an ambiguous cross-ownership or rebuild-spanning bucket into `traffic_pending_verification_ledger`.
    /// Never attributes the bucket to two users simultaneously (`NET-01`).
    pub async fn insert_pending_verification_entry(
        &self,
        input: &PendingVerificationInput,
    ) -> CoreResult<PendingVerificationRow> {
        validate_first_day_of_month(input.billing_period_month)?;
        let mut tx = self.begin_backend_tx(true).await?;
        let candidate_uuids: Vec<Uuid> = input.candidate_user_ids.iter().map(|u| u.0).collect();

        let row = sqlx::query(
            "INSERT INTO traffic_pending_verification_ledger (
                cloud_account_id, instance_id, resource_generation, billing_period_month,
                bucket_start, bucket_end, bytes_in, bytes_out, candidate_user_ids, reason,
                resolution_status, created_at
             ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, 'pending', $11)
             RETURNING id, cloud_account_id, instance_id, resource_generation, billing_period_month,
                       bucket_start, bucket_end, bytes_in, bytes_out, candidate_user_ids, reason,
                       resolution_status, resolved_user_id, resolved_at, created_at",
        )
        .bind(input.cloud_account_id.0)
        .bind(input.instance_id.0)
        .bind(input.resource_generation)
        .bind(input.billing_period_month)
        .bind(input.bucket_start)
        .bind(input.bucket_end)
        .bind(input.bytes_in)
        .bind(input.bytes_out)
        .bind(&candidate_uuids)
        .bind(&input.reason)
        .bind(input.occurred_at)
        .fetch_one(&mut *tx)
        .await
        .map_err(|e| map_db_err("failed to insert pending verification ledger entry", e))?;

        tx.commit()
            .await
            .map_err(|e| map_db_err("commit pending verification entry failed", e))?;

        Ok(row_to_pending_verification(&row))
    }

    /// Resolve a pending verification bucket either to a single `UserId` or `unattributed_pool_only`.
    /// Appends an audit entry (`LOG-01`, `NET-02`).
    pub async fn resolve_pending_verification_entry(
        &self,
        principal: &AuthPrincipal,
        entry_id: Uuid,
        decision: PendingResolutionDecision,
        now: DateTime<Utc>,
    ) -> CoreResult<Option<PendingVerificationRow>> {
        if !principal.role.is_super_admin() {
            return Err(CoreError::new(
                ErrorCode::Forbidden,
                "super_admin role is required to resolve pending verification ledger entries",
            ));
        }

        let mut tx = begin_rls_tx(&self.pool, principal).await?;
        let (status_str, resolved_user) = match decision {
            PendingResolutionDecision::AttributeToUser(uid) => ("attributed", Some(uid.0)),
            PendingResolutionDecision::UnattributedPoolOnly => ("unattributed_pool_only", None),
        };

        let row = sqlx::query(
            "UPDATE traffic_pending_verification_ledger
             SET resolution_status = $2,
                 resolved_user_id = $3,
                 resolved_at = $4
             WHERE id = $1 AND resolution_status = 'pending'
             RETURNING id, cloud_account_id, instance_id, resource_generation, billing_period_month,
                       bucket_start, bucket_end, bytes_in, bytes_out, candidate_user_ids, reason,
                       resolution_status, resolved_user_id, resolved_at, created_at",
        )
        .bind(entry_id)
        .bind(status_str)
        .bind(resolved_user)
        .bind(now)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| map_db_err("failed to resolve pending verification ledger entry", e))?;

        let Some(ref r) = row else {
            return Ok(None);
        };
        let parsed = row_to_pending_verification(r);

        let auth_identity_type = if principal.identity_type == AuthIdentityType::ApiToken {
            "api_token"
        } else {
            "session"
        };
        let entry_point = if principal.identity_type == AuthIdentityType::ApiToken {
            "api_token"
        } else {
            "ui"
        };

        sqlx::query(
            "INSERT INTO audit_logs (
                external_id, occurred_at, actor_user_id, beneficiary_user_id,
                auth_identity_type, entry_point, cloud_account_id,
                instance_id, resource_generation, action, after_state, outcome
             ) VALUES (
                gen_random_uuid(), $1, $2, $3,
                $4, $5, $6,
                $7, $8, 'traffic_pending_ledger.resolved', $9, 'succeeded'
             )",
        )
        .bind(now)
        .bind(principal.user_id.0)
        .bind(resolved_user)
        .bind(auth_identity_type)
        .bind(entry_point)
        .bind(parsed.cloud_account_id.0)
        .bind(parsed.instance_id.0)
        .bind(parsed.resource_generation)
        .bind(json!({
            "pending_entry_id": parsed.id,
            "resolution_status": parsed.resolution_status,
            "resolved_user_id": parsed.resolved_user_id.map(|u| u.0),
            "bytes_in": parsed.bytes_in,
            "bytes_out": parsed.bytes_out,
        }))
        .execute(&mut *tx)
        .await
        .map_err(|e| map_db_err("failed to audit pending ledger resolution", e))?;

        tx.commit()
            .await
            .map_err(|e| map_db_err("commit resolve pending ledger failed", e))?;

        Ok(Some(parsed))
    }

    pub async fn list_pending_verification_entries(
        &self,
        principal: &AuthPrincipal,
        cloud_account_id: Option<AccountId>,
        billing_period_month: Option<NaiveDate>,
    ) -> CoreResult<Vec<PendingVerificationRow>> {
        if !principal.role.is_super_admin() {
            return Err(CoreError::new(
                ErrorCode::Forbidden,
                "super_admin role is required to inspect pending verification ledger",
            ));
        }
        let mut tx = begin_rls_tx(&self.pool, principal).await?;
        let rows = sqlx::query(
            "SELECT id, cloud_account_id, instance_id, resource_generation, billing_period_month,
                    bucket_start, bucket_end, bytes_in, bytes_out, candidate_user_ids, reason,
                    resolution_status, resolved_user_id, resolved_at, created_at
             FROM traffic_pending_verification_ledger
             WHERE ($1::uuid IS NULL OR cloud_account_id = $1)
               AND ($2::date IS NULL OR billing_period_month = $2)
             ORDER BY created_at DESC, id DESC",
        )
        .bind(cloud_account_id.map(|a| a.0))
        .bind(billing_period_month)
        .fetch_all(&mut *tx)
        .await
        .map_err(|e| map_db_err("failed to list pending verification entries", e))?;

        tx.commit()
            .await
            .map_err(|e| map_db_err("commit list pending entries failed", e))?;
        Ok(rows.iter().map(row_to_pending_verification).collect())
    }
}

#[async_trait]
impl MeteringRepo for D08Repo {
    async fn upsert_buckets_300s(&self, buckets: &[TrafficMetricBucket]) -> CoreResult<u64> {
        if buckets.is_empty() {
            return Ok(0);
        }
        let mut tx = self.begin_backend_tx(true).await?;
        let mut affected: u64 = 0;

        for b in buckets {
            let quality = bucket_status_to_db(b.data_quality);
            let res = sqlx::query(
                "INSERT INTO traffic_metric_buckets_300s (
                    instance_id, tenant_user_id, cloud_account_id, resource_generation,
                    billing_period_month, bucket_start, bucket_end, bytes_in, bytes_out,
                    data_quality, source, revision
                 ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)
                 ON CONFLICT (instance_id, resource_generation, billing_period_month, bucket_start)
                 DO UPDATE SET
                    tenant_user_id = EXCLUDED.tenant_user_id,
                    bytes_in = EXCLUDED.bytes_in,
                    bytes_out = EXCLUDED.bytes_out,
                    data_quality = EXCLUDED.data_quality,
                    source = EXCLUDED.source,
                    revision = GREATEST(traffic_metric_buckets_300s.revision + 1, EXCLUDED.revision),
                    collected_at = now()",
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
            .bind(quality)
            .bind(&b.source)
            .bind(b.revision.max(1))
            .execute(&mut *tx)
            .await
            .map_err(|e| map_db_err("failed to upsert traffic_metric_buckets_300s", e))?;
            affected += res.rows_affected();
        }

        tx.commit()
            .await
            .map_err(|e| map_db_err("commit upsert_buckets_300s failed", e))?;
        Ok(affected)
    }

    async fn get_shared_pool_ledger(
        &self,
        account_id: AccountId,
        region: &str,
        equivalence_group_key: &str,
        billing_period_month: NaiveDate,
    ) -> CoreResult<Option<TrafficSharedPoolLedger>> {
        validate_first_day_of_month(billing_period_month)?;
        let mut tx = self.begin_backend_tx(true).await?;

        let row = sqlx::query(
            "SELECT id, cloud_account_id, region, equivalence_group_key, billing_period_month,
                    pool_limit_bytes, is_quota_known, active_instance_count, deleted_instance_count,
                    consumed_in_bytes, consumed_out_bytes, billable_overage_out_bytes,
                    unverified_bytes, revision
             FROM traffic_shared_pool_ledger
             WHERE cloud_account_id = $1
               AND region = $2
               AND equivalence_group_key = $3
               AND billing_period_month = $4",
        )
        .bind(account_id.0)
        .bind(region)
        .bind(equivalence_group_key)
        .bind(billing_period_month)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| map_db_err("failed to query traffic_shared_pool_ledger", e))?;

        tx.commit()
            .await
            .map_err(|e| map_db_err("commit get_shared_pool_ledger failed", e))?;

        Ok(row.map(|r| TrafficSharedPoolLedger {
            id: r.get("id"),
            cloud_account_id: AccountId(r.get("cloud_account_id")),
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

async fn fetch_shared_pool_by_id_tx(
    tx: &mut Transaction<'_, Postgres>,
    pool_id: Uuid,
) -> CoreResult<Option<SharedPoolRow>> {
    let row = sqlx::query(
        "SELECT l.id, l.cloud_account_id, ca.aws_account_id, ca.alias AS account_alias,
                l.region, l.equivalence_group_key, l.billing_period_month,
                l.pool_limit_bytes, l.is_quota_known, l.active_instance_count,
                l.deleted_instance_count, l.consumed_in_bytes, l.consumed_out_bytes,
                l.billable_overage_out_bytes, l.unverified_bytes, l.revision,
                l.last_reconciled_at, l.updated_at,
                COALESCE((
                    SELECT SUM(COALESCE(p.bytes_in, 0) + COALESCE(p.bytes_out, 0))::bigint
                    FROM traffic_pending_verification_ledger p
                    JOIN instances i ON i.id = p.instance_id
                    WHERE p.cloud_account_id = l.cloud_account_id
                      AND p.billing_period_month = l.billing_period_month
                      AND i.region = l.region
                      AND COALESCE(i.equivalence_group_key, replace(i.bundle_id, '_ipv6_', '_')) = l.equivalence_group_key
                      AND p.resolution_status = 'pending'
                ), 0)::bigint AS pending_bytes,
                (
                    SELECT a.threshold_evidence->>'calculation_basis'
                    FROM audit_logs a
                    WHERE a.action LIKE 'shared_pool_ledger.%'
                      AND a.after_state->>'pool_id' = l.id::text
                    ORDER BY a.occurred_at DESC, a.id DESC
                    LIMIT 1
                ) AS last_basis,
                (
                    SELECT (a.after_state->>'peak_concurrent_instances')::int
                    FROM audit_logs a
                    WHERE a.action LIKE 'shared_pool_ledger.%'
                      AND a.after_state->>'pool_id' = l.id::text
                    ORDER BY a.occurred_at DESC, a.id DESC
                    LIMIT 1
                ) AS last_peak,
                (
                    SELECT a.after_state->>'completeness'
                    FROM audit_logs a
                    WHERE a.action LIKE 'shared_pool_ledger.%'
                      AND a.after_state->>'pool_id' = l.id::text
                    ORDER BY a.occurred_at DESC, a.id DESC
                    LIMIT 1
                ) AS last_completeness
         FROM traffic_shared_pool_ledger l
         JOIN cloud_accounts ca ON ca.id = l.cloud_account_id
         WHERE l.id = $1",
    )
    .bind(pool_id)
    .fetch_optional(&mut **tx)
    .await
    .map_err(|e| map_db_err("failed to query shared pool by id", e))?;

    Ok(row.map(|r| row_to_shared_pool(&r)))
}

fn row_to_shared_pool(r: &sqlx::postgres::PgRow) -> SharedPoolRow {
    let active_instance_count: i32 = r.get("active_instance_count");
    let is_quota_known: bool = r.get("is_quota_known");
    let unverified_bytes: i64 = r.get("unverified_bytes");
    let pending_bytes: i64 = r.get("pending_bytes");
    let combined_pending = pending_bytes.max(unverified_bytes);

    let peak_concurrent_instances = r
        .get::<Option<i32>, _>("last_peak")
        .unwrap_or(active_instance_count)
        .max(active_instance_count);

    let completeness = r
        .get::<Option<String>, _>("last_completeness")
        .unwrap_or_else(|| {
            if !is_quota_known {
                "incomplete".to_string()
            } else if combined_pending > 0 {
                "estimated".to_string()
            } else {
                "complete".to_string()
            }
        });

    let calculation_basis = r
        .get::<Option<String>, _>("last_basis")
        .unwrap_or_else(|| {
            format!(
                "coexisting_slots={peak_concurrent_instances};active={active_instance_count};quota_known={is_quota_known}"
            )
        });

    SharedPoolRow {
        ledger: TrafficSharedPoolLedger {
            id: r.get("id"),
            cloud_account_id: AccountId(r.get("cloud_account_id")),
            region: r.get("region"),
            equivalence_group_key: r.get("equivalence_group_key"),
            billing_period_month: r.get("billing_period_month"),
            pool_limit_bytes: r.get("pool_limit_bytes"),
            is_quota_known,
            active_instance_count,
            deleted_instance_count: r.get("deleted_instance_count"),
            consumed_in_bytes: r.get("consumed_in_bytes"),
            consumed_out_bytes: r.get("consumed_out_bytes"),
            billable_overage_out_bytes: r.get("billable_overage_out_bytes"),
            unverified_bytes: combined_pending,
            revision: r.get("revision"),
        },
        aws_account_id: r.get("aws_account_id"),
        account_alias: r.get("account_alias"),
        pending_verification_bytes: combined_pending,
        peak_concurrent_instances,
        calculation_basis,
        completeness,
        last_reconciled_at: r.get("last_reconciled_at"),
        updated_at: r.get("updated_at"),
    }
}

fn row_to_pending_verification(r: &sqlx::postgres::PgRow) -> PendingVerificationRow {
    let candidates: Vec<Uuid> = r.get("candidate_user_ids");
    PendingVerificationRow {
        id: r.get("id"),
        cloud_account_id: AccountId(r.get("cloud_account_id")),
        instance_id: InstanceId(r.get("instance_id")),
        resource_generation: r.get("resource_generation"),
        billing_period_month: r.get("billing_period_month"),
        bucket_start: r.get("bucket_start"),
        bucket_end: r.get("bucket_end"),
        bytes_in: r.get("bytes_in"),
        bytes_out: r.get("bytes_out"),
        candidate_user_ids: candidates.into_iter().map(UserId).collect(),
        reason: r.get("reason"),
        resolution_status: r.get("resolution_status"),
        resolved_user_id: r.get::<Option<Uuid>, _>("resolved_user_id").map(UserId),
        resolved_at: r.get("resolved_at"),
        created_at: r.get("created_at"),
    }
}

#[must_use]
pub const fn bucket_status_to_db(status: BucketStatus) -> &'static str {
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

fn validate_first_day_of_month(date: NaiveDate) -> CoreResult<()> {
    use chrono::Datelike;
    if date.day() != 1 {
        return Err(CoreError::new(
            ErrorCode::ValidationError,
            format!("billing_period_month must be day 1 of UTC month, got {date}"),
        ));
    }
    Ok(())
}

fn decode_offset_cursor(cursor: Option<&str>) -> CoreResult<u64> {
    let Some(raw) = cursor.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(0);
    };
    let decoded = raw
        .strip_prefix("off:")
        .ok_or_else(|| CoreError::new(ErrorCode::ValidationError, "invalid pagination cursor"))?;
    decoded.parse::<u64>().map_err(|_| {
        CoreError::new(
            ErrorCode::ValidationError,
            "invalid offset pagination cursor",
        )
    })
}

fn encode_offset_cursor(offset: u64) -> String {
    format!("off:{offset}")
}

fn map_db_err(context: &str, err: sqlx::Error) -> CoreError {
    CoreError::new(ErrorCode::DatabaseError, format!("{context}: {err}"))
}
