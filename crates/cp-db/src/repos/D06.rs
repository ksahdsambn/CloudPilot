//! Task D06 (`CF-05`, `BAK-01`): Snapshots, snapshot policies, retention pruning, and attached disks repository.

use crate::db::{begin_rls_tx, begin_worker_tx, DbContext};
use crate::repos::c07::C07Repo;
use async_trait::async_trait;
use chrono::{DateTime, Utc};
use cp_core::{
    AccountId, AttachedDiskEntity, AuditEntryPoint, AuditLogEntry, AuditOutcome, AuthIdentityType,
    AuthPrincipal, AwsAccountId, CoreError, CoreResult, CredentialId, Currency, DiskId, ErrorCode,
    InstanceId, Money, PageRequest, PaginationMeta, SnapshotEntity, SnapshotId,
    SnapshotPolicyEntity, SnapshotPolicyId, SnapshotPolicyRepo, SortDir, SshKeyId, UserId,
};
use serde::{Deserialize, Serialize};
use serde_json::json;
use sqlx::postgres::PgRow;
use sqlx::{PgPool, Row};
use uuid::Uuid;

const MAX_LIMIT: u32 = 200;

/// Snapshot monthly pricing: \$0.05 / GB-month (`VM-04` / Lightsail pricing).
pub const SNAPSHOT_COST_PER_GB_MINOR_SCALE6: i64 = 50_000;

#[must_use]
pub fn estimate_snapshot_monthly_cost(size_gb: Option<i32>) -> Option<Money> {
    let gb = size_gb?;
    if gb < 0 {
        return None;
    }
    let minor = i64::from(gb).checked_mul(SNAPSHOT_COST_PER_GB_MINOR_SCALE6)?;
    Money::new(minor, Money::DEFAULT_SCALE, Currency::USD).ok()
}

#[derive(Clone, Debug)]
pub struct CreateSnapshotRecordInput {
    pub tenant_user_id: Option<UserId>,
    pub cloud_account_id: AccountId,
    pub region: String,
    pub source_instance_id: Option<InstanceId>,
    pub source_resource_generation: Option<i64>,
    pub cloud_name: String,
    pub arn: Option<String>,
    pub size_gb: Option<i32>,
    pub state: String,
    pub is_pre_destroy: bool,
    pub retention_days: Option<i32>,
    pub expires_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
}

#[derive(Clone, Debug)]
pub struct CreateSnapshotPolicyInput {
    pub instance_id: InstanceId,
    pub cron_expr: String,
    pub timezone: String,
    pub retain_count: i32,
    pub retain_days: i32,
    pub enabled: bool,
    pub next_run_at: Option<DateTime<Utc>>,
}

#[derive(Clone, Debug, Default)]
pub struct UpdateSnapshotPolicyInput {
    pub cron_expr: Option<String>,
    pub timezone: Option<String>,
    pub retain_count: Option<i32>,
    pub retain_days: Option<i32>,
    pub enabled: Option<bool>,
    pub next_run_at: Option<Option<DateTime<Utc>>>,
}

#[derive(Clone, Debug)]
pub struct ClaimedSnapshotPolicy {
    pub policy: SnapshotPolicyEntity,
    pub aws_account_id: AwsAccountId,
    pub region: String,
    pub instance_cloud_name: String,
    pub instance_arn: Option<String>,
    pub instance_generation: i64,
    pub instance_bundle_id: String,
    pub instance_blueprint_id: String,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RetentionPruneReason {
    CountExceeded,
    AgeExpired,
}

impl RetentionPruneReason {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::CountExceeded => "count_exceeded",
            Self::AgeExpired => "age_expired",
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RetentionPruneRecord {
    pub snapshot_id: SnapshotId,
    pub tenant_user_id: Option<UserId>,
    pub cloud_account_id: AccountId,
    pub region: String,
    pub source_instance_id: Option<InstanceId>,
    pub cloud_name: String,
    pub policy_id: Option<SnapshotPolicyId>,
    pub reason: RetentionPruneReason,
    pub pruned_at: DateTime<Utc>,
}

#[derive(Clone, Debug)]
pub struct SnapshotTargetInstance {
    pub id: InstanceId,
    pub tenant_user_id: Option<UserId>,
    pub cloud_account_id: AccountId,
    pub aws_account_id: AwsAccountId,
    pub region: String,
    pub availability_zone: String,
    pub cloud_name: String,
    pub arn: Option<String>,
    pub resource_generation: i64,
    pub blueprint_id: String,
    pub bundle_id: String,
    pub lifecycle_state: String,
    pub deleted_at: Option<DateTime<Utc>>,
}

#[derive(Clone, Debug)]
pub struct UpsertDiskRecordInput {
    pub tenant_user_id: Option<UserId>,
    pub cloud_account_id: AccountId,
    pub region: String,
    pub attached_instance_id: Option<InstanceId>,
    pub cloud_name: String,
    pub arn: Option<String>,
    pub size_gb: i32,
    pub iops: Option<i32>,
    pub state: String,
    pub is_auto_snapshot: bool,
    pub last_synced_at: Option<DateTime<Utc>>,
}

#[derive(Clone, Debug)]
pub struct DiskRecord {
    pub entity: AttachedDiskEntity,
    pub is_system_disk: bool,
}

#[derive(Clone, Debug)]
pub struct D06Repo {
    pool: PgPool,
    system_pool: Option<PgPool>,
}

impl D06Repo {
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
    pub fn system_pool(&self) -> &PgPool {
        self.system_pool.as_ref().unwrap_or(&self.pool)
    }

    pub async fn list_snapshots(
        &self,
        principal: &AuthPrincipal,
        page: &PageRequest,
        instance_id: Option<InstanceId>,
    ) -> CoreResult<(Vec<SnapshotEntity>, PaginationMeta)> {
        let limit = page.limit.clamp(1, MAX_LIMIT);
        let sort_by = match page.sort_by.as_deref().unwrap_or("created_at") {
            "created_at" => "created_at",
            "name" => "name",
            "size_gb" => "size_gb",
            other => {
                return Err(CoreError::new(
                    ErrorCode::ValidationError,
                    format!("unsupported sort_by field: {other}"),
                )
                .with_detail("sort_by", "must be one of: created_at, name, size_gb"));
            }
        };
        let sort_dir = page.sort_dir.unwrap_or(SortDir::Desc);
        let offset = parse_offset_cursor(page.cursor.as_deref())?;

        let mut tx = begin_rls_tx(&self.pool, principal).await?;

        let total_count: i64 = sqlx::query_scalar(
            "SELECT count(*)
             FROM snapshots
             WHERE deleted_at IS NULL
               AND ($1::uuid IS NULL OR source_instance_id = $1)",
        )
        .bind(instance_id.map(|i| i.0))
        .fetch_one(&mut *tx)
        .await
        .map_err(|e| map_sqlx_err("count snapshots", e))?;

        let fetch_limit = i64::from(limit) + 1;
        let query_sql: &'static str = match (sort_by, sort_dir) {
            ("name", SortDir::Asc) => {
                "SELECT id, external_id, tenant_user_id, cloud_account_id, region,
                        source_instance_id, source_resource_generation, cloud_name, arn,
                        size_gb, state, is_pre_destroy, retention_days, expires_at, created_at
                 FROM snapshots
                 WHERE deleted_at IS NULL
                   AND ($1::uuid IS NULL OR source_instance_id = $1)
                 ORDER BY cloud_name ASC, id ASC
                 LIMIT $2 OFFSET $3"
            }
            ("name", SortDir::Desc) => {
                "SELECT id, external_id, tenant_user_id, cloud_account_id, region,
                        source_instance_id, source_resource_generation, cloud_name, arn,
                        size_gb, state, is_pre_destroy, retention_days, expires_at, created_at
                 FROM snapshots
                 WHERE deleted_at IS NULL
                   AND ($1::uuid IS NULL OR source_instance_id = $1)
                 ORDER BY cloud_name DESC, id DESC
                 LIMIT $2 OFFSET $3"
            }
            ("size_gb", SortDir::Asc) => {
                "SELECT id, external_id, tenant_user_id, cloud_account_id, region,
                        source_instance_id, source_resource_generation, cloud_name, arn,
                        size_gb, state, is_pre_destroy, retention_days, expires_at, created_at
                 FROM snapshots
                 WHERE deleted_at IS NULL
                   AND ($1::uuid IS NULL OR source_instance_id = $1)
                 ORDER BY COALESCE(size_gb, 0) ASC, id ASC
                 LIMIT $2 OFFSET $3"
            }
            ("size_gb", SortDir::Desc) => {
                "SELECT id, external_id, tenant_user_id, cloud_account_id, region,
                        source_instance_id, source_resource_generation, cloud_name, arn,
                        size_gb, state, is_pre_destroy, retention_days, expires_at, created_at
                 FROM snapshots
                 WHERE deleted_at IS NULL
                   AND ($1::uuid IS NULL OR source_instance_id = $1)
                 ORDER BY COALESCE(size_gb, 0) DESC, id DESC
                 LIMIT $2 OFFSET $3"
            }
            (_, SortDir::Asc) => {
                "SELECT id, external_id, tenant_user_id, cloud_account_id, region,
                        source_instance_id, source_resource_generation, cloud_name, arn,
                        size_gb, state, is_pre_destroy, retention_days, expires_at, created_at
                 FROM snapshots
                 WHERE deleted_at IS NULL
                   AND ($1::uuid IS NULL OR source_instance_id = $1)
                 ORDER BY created_at ASC, id ASC
                 LIMIT $2 OFFSET $3"
            }
            (_, SortDir::Desc) => {
                "SELECT id, external_id, tenant_user_id, cloud_account_id, region,
                        source_instance_id, source_resource_generation, cloud_name, arn,
                        size_gb, state, is_pre_destroy, retention_days, expires_at, created_at
                 FROM snapshots
                 WHERE deleted_at IS NULL
                   AND ($1::uuid IS NULL OR source_instance_id = $1)
                 ORDER BY created_at DESC, id DESC
                 LIMIT $2 OFFSET $3"
            }
        };

        let rows = sqlx::query(query_sql)
            .bind(instance_id.map(|i| i.0))
            .bind(fetch_limit)
            .bind(i64::try_from(offset).unwrap_or(i64::MAX))
            .fetch_all(&mut *tx)
            .await
            .map_err(|e| map_sqlx_err("list snapshots", e))?;

        tx.commit()
            .await
            .map_err(|e| map_sqlx_err("commit list snapshots", e))?;

        let has_more = rows.len() > limit as usize;
        let mut items = Vec::with_capacity(limit as usize);
        for row in rows.into_iter().take(limit as usize) {
            items.push(row_to_snapshot(&row)?);
        }
        let next_cursor = if has_more {
            Some(encode_offset_cursor(
                offset.saturating_add(u64::from(limit)),
            ))
        } else {
            None
        };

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

    pub async fn find_snapshot_by_id(
        &self,
        principal: &AuthPrincipal,
        snapshot_id: SnapshotId,
    ) -> CoreResult<Option<SnapshotEntity>> {
        let mut tx = begin_rls_tx(&self.pool, principal).await?;
        let row = sqlx::query(
            "SELECT id, external_id, tenant_user_id, cloud_account_id, region,
                    source_instance_id, source_resource_generation, cloud_name, arn,
                    size_gb, state, is_pre_destroy, retention_days, expires_at, created_at
             FROM snapshots
             WHERE id = $1 AND deleted_at IS NULL",
        )
        .bind(snapshot_id.0)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| map_sqlx_err("find snapshot by id", e))?;
        tx.commit()
            .await
            .map_err(|e| map_sqlx_err("commit find snapshot", e))?;
        row.as_ref().map(row_to_snapshot).transpose()
    }

    pub async fn find_snapshot_by_id_including_deleted(
        &self,
        principal: &AuthPrincipal,
        snapshot_id: SnapshotId,
    ) -> CoreResult<Option<SnapshotEntity>> {
        let mut tx = begin_rls_tx(&self.pool, principal).await?;
        let row = sqlx::query(
            "SELECT id, external_id, tenant_user_id, cloud_account_id, region,
                    source_instance_id, source_resource_generation, cloud_name, arn,
                    size_gb, state, is_pre_destroy, retention_days, expires_at, created_at
             FROM snapshots
             WHERE id = $1",
        )
        .bind(snapshot_id.0)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| map_sqlx_err("find snapshot by id including deleted", e))?;
        tx.commit()
            .await
            .map_err(|e| map_sqlx_err("commit find snapshot including deleted", e))?;
        row.as_ref().map(row_to_snapshot).transpose()
    }

    pub async fn find_snapshot_by_id_system(
        &self,
        snapshot_id: SnapshotId,
    ) -> CoreResult<Option<SnapshotEntity>> {
        let mut tx = begin_worker_tx(self.system_pool()).await?;
        let row = sqlx::query(
            "SELECT id, external_id, tenant_user_id, cloud_account_id, region,
                    source_instance_id, source_resource_generation, cloud_name, arn,
                    size_gb, state, is_pre_destroy, retention_days, expires_at, created_at
             FROM snapshots
             WHERE id = $1 AND deleted_at IS NULL",
        )
        .bind(snapshot_id.0)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| map_sqlx_err("find snapshot by id system", e))?;
        tx.commit()
            .await
            .map_err(|e| map_sqlx_err("commit find snapshot system", e))?;
        row.as_ref().map(row_to_snapshot).transpose()
    }

    pub async fn find_snapshot_by_name(
        &self,
        principal: &AuthPrincipal,
        account_id: AccountId,
        region: &str,
        cloud_name: &str,
    ) -> CoreResult<Option<SnapshotEntity>> {
        let mut tx = begin_rls_tx(&self.pool, principal).await?;
        let row = sqlx::query(
            "SELECT id, external_id, tenant_user_id, cloud_account_id, region,
                    source_instance_id, source_resource_generation, cloud_name, arn,
                    size_gb, state, is_pre_destroy, retention_days, expires_at, created_at
             FROM snapshots
             WHERE cloud_account_id = $1 AND region = $2 AND cloud_name = $3 AND deleted_at IS NULL",
        )
        .bind(account_id.0)
        .bind(region)
        .bind(cloud_name)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| map_sqlx_err("find snapshot by name", e))?;
        tx.commit()
            .await
            .map_err(|e| map_sqlx_err("commit find snapshot by name", e))?;
        row.as_ref().map(row_to_snapshot).transpose()
    }

    pub async fn create_snapshot_record<C: Into<DbContext>>(
        &self,
        ctx: C,
        use_system_pool: bool,
        input: CreateSnapshotRecordInput,
    ) -> CoreResult<SnapshotEntity> {
        let pool = if use_system_pool {
            self.system_pool()
        } else {
            &self.pool
        };
        let mut tx = begin_rls_tx(pool, ctx).await?;
        let row = sqlx::query(
            "INSERT INTO snapshots (
                tenant_user_id, cloud_account_id, region, source_instance_id,
                source_resource_generation, cloud_name, arn, size_gb, state,
                is_pre_destroy, retention_days, expires_at, created_at
             ) VALUES (
                $1, $2, $3, $4,
                $5, $6, NULLIF($7, ''), $8, $9,
                $10, $11, $12, $13
             )
             RETURNING id, external_id, tenant_user_id, cloud_account_id, region,
                       source_instance_id, source_resource_generation, cloud_name, arn,
                       size_gb, state, is_pre_destroy, retention_days, expires_at, created_at",
        )
        .bind(input.tenant_user_id.map(|u| u.0))
        .bind(input.cloud_account_id.0)
        .bind(&input.region)
        .bind(input.source_instance_id.map(|i| i.0))
        .bind(input.source_resource_generation)
        .bind(&input.cloud_name)
        .bind(input.arn.as_deref().unwrap_or(""))
        .bind(input.size_gb)
        .bind(&input.state)
        .bind(input.is_pre_destroy)
        .bind(input.retention_days)
        .bind(input.expires_at)
        .bind(input.created_at)
        .fetch_one(&mut *tx)
        .await
        .map_err(|e| map_sqlx_err("insert snapshot", e))?;
        tx.commit()
            .await
            .map_err(|e| map_sqlx_err("commit insert snapshot", e))?;
        row_to_snapshot(&row)
    }

    pub async fn mark_snapshot_available(
        &self,
        snapshot_id: SnapshotId,
        arn: Option<&str>,
        size_gb: Option<i32>,
        synced_at: DateTime<Utc>,
    ) -> CoreResult<SnapshotEntity> {
        let mut tx = begin_worker_tx(self.system_pool()).await?;
        let row = sqlx::query(
            "UPDATE snapshots
             SET state = 'available',
                 arn = COALESCE(NULLIF($2, ''), arn),
                 size_gb = COALESCE($3, size_gb),
                 last_synced_at = $4
             WHERE id = $1 AND deleted_at IS NULL
             RETURNING id, external_id, tenant_user_id, cloud_account_id, region,
                       source_instance_id, source_resource_generation, cloud_name, arn,
                       size_gb, state, is_pre_destroy, retention_days, expires_at, created_at",
        )
        .bind(snapshot_id.0)
        .bind(arn.unwrap_or(""))
        .bind(size_gb)
        .bind(synced_at)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| map_sqlx_err("mark snapshot available", e))?
        .ok_or_else(|| CoreError::new(ErrorCode::NotFound, "snapshot not found"))?;
        tx.commit()
            .await
            .map_err(|e| map_sqlx_err("commit mark snapshot available", e))?;
        row_to_snapshot(&row)
    }

    pub async fn mark_snapshot_state(
        &self,
        snapshot_id: SnapshotId,
        state: &str,
        deleted_at: Option<DateTime<Utc>>,
    ) -> CoreResult<SnapshotEntity> {
        let mut tx = begin_worker_tx(self.system_pool()).await?;
        let row = sqlx::query(
            "UPDATE snapshots
             SET state = $2,
                 deleted_at = COALESCE($3, deleted_at)
             WHERE id = $1
             RETURNING id, external_id, tenant_user_id, cloud_account_id, region,
                       source_instance_id, source_resource_generation, cloud_name, arn,
                       size_gb, state, is_pre_destroy, retention_days, expires_at, created_at",
        )
        .bind(snapshot_id.0)
        .bind(state)
        .bind(deleted_at)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| map_sqlx_err("mark snapshot state", e))?
        .ok_or_else(|| CoreError::new(ErrorCode::NotFound, "snapshot not found"))?;
        tx.commit()
            .await
            .map_err(|e| map_sqlx_err("commit mark snapshot state", e))?;
        row_to_snapshot(&row)
    }

    pub async fn mark_snapshot_deleting_rls(
        &self,
        principal: &AuthPrincipal,
        snapshot_id: SnapshotId,
    ) -> CoreResult<SnapshotEntity> {
        let mut tx = begin_rls_tx(&self.pool, principal).await?;
        let existing = sqlx::query(
            "SELECT state FROM snapshots WHERE id = $1 AND deleted_at IS NULL FOR UPDATE",
        )
        .bind(snapshot_id.0)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| map_sqlx_err("lock snapshot for delete", e))?;

        let Some(existing_row) = existing else {
            return Err(CoreError::new(ErrorCode::NotFound, "snapshot not found"));
        };
        let state: String = existing_row
            .try_get("state")
            .map_err(|e| map_sqlx_err("snapshot state", e))?;
        if matches!(state.as_str(), "deleting" | "deleted") {
            return Err(CoreError::new(
                ErrorCode::ResourceConflict,
                format!("snapshot is already in state '{state}'"),
            ));
        }

        let row = sqlx::query(
            "UPDATE snapshots
             SET state = 'deleting'
             WHERE id = $1
             RETURNING id, external_id, tenant_user_id, cloud_account_id, region,
                       source_instance_id, source_resource_generation, cloud_name, arn,
                       size_gb, state, is_pre_destroy, retention_days, expires_at, created_at",
        )
        .bind(snapshot_id.0)
        .fetch_one(&mut *tx)
        .await
        .map_err(|e| map_sqlx_err("mark snapshot deleting", e))?;

        tx.commit()
            .await
            .map_err(|e| map_sqlx_err("commit mark snapshot deleting", e))?;
        row_to_snapshot(&row)
    }

    pub async fn list_instance_snapshots_for_retention(
        &self,
        instance_id: InstanceId,
    ) -> CoreResult<Vec<SnapshotEntity>> {
        let mut tx = begin_worker_tx(self.system_pool()).await?;
        let rows = sqlx::query(
            "SELECT id, external_id, tenant_user_id, cloud_account_id, region,
                    source_instance_id, source_resource_generation, cloud_name, arn,
                    size_gb, state, is_pre_destroy, retention_days, expires_at, created_at
             FROM snapshots
             WHERE source_instance_id = $1
               AND deleted_at IS NULL
               AND state = 'available'
             ORDER BY created_at ASC, id ASC",
        )
        .bind(instance_id.0)
        .fetch_all(&mut *tx)
        .await
        .map_err(|e| map_sqlx_err("list instance snapshots for retention", e))?;
        tx.commit()
            .await
            .map_err(|e| map_sqlx_err("commit list instance snapshots for retention", e))?;

        rows.iter().map(row_to_snapshot).collect()
    }

    pub async fn record_retention_pruning(
        &self,
        records: &[RetentionPruneRecord],
    ) -> CoreResult<u64> {
        if records.is_empty() {
            return Ok(0);
        }
        let mut tx = begin_worker_tx(self.system_pool()).await?;
        let mut pruned_count = 0u64;
        for rec in records {
            let res = sqlx::query(
                "UPDATE snapshots
                 SET state = 'deleted',
                     deleted_at = $2
                 WHERE id = $1 AND deleted_at IS NULL",
            )
            .bind(rec.snapshot_id.0)
            .bind(rec.pruned_at)
            .execute(&mut *tx)
            .await
            .map_err(|e| map_sqlx_err("prune snapshot in db", e))?;

            if res.rows_affected() > 0 {
                pruned_count += 1;
                let audit = AuditLogEntry {
                    occurred_at: rec.pruned_at,
                    actor_user_id: rec.tenant_user_id,
                    beneficiary_user_id: rec.tenant_user_id,
                    auth_identity_type: AuthIdentityType::Scheduler,
                    source_ip: None,
                    entry_point: AuditEntryPoint::Scheduler,
                    cloud_account_id: Some(rec.cloud_account_id),
                    region: Some(rec.region.clone()),
                    instance_id: rec.source_instance_id,
                    resource_generation: None,
                    action: "snapshot.retention_prune".to_string(),
                    policy_id: rec.policy_id.map(|p| p.0),
                    threshold_evidence: None,
                    before_state: Some(json!({
                        "snapshot_id": rec.snapshot_id.0,
                        "cloud_name": rec.cloud_name,
                        "state": "available",
                    })),
                    after_state: Some(json!({
                        "snapshot_id": rec.snapshot_id.0,
                        "cloud_name": rec.cloud_name,
                        "state": "deleted",
                        "reason": rec.reason.as_str(),
                    })),
                    request_id: None,
                    aws_request_id: None,
                    job_id: None,
                    attempt_count: 1,
                    duration_ms: None,
                    outcome: AuditOutcome::Succeeded,
                    error_code: None,
                };
                let _ = C07Repo::append_audit_in_tx(&mut tx, &audit).await?;
            }
        }
        tx.commit()
            .await
            .map_err(|e| map_sqlx_err("commit record_retention_pruning", e))?;
        Ok(pruned_count)
    }

    pub async fn list_policies(
        &self,
        principal: &AuthPrincipal,
        page: &PageRequest,
    ) -> CoreResult<(Vec<SnapshotPolicyEntity>, PaginationMeta)> {
        let limit = page.limit.clamp(1, MAX_LIMIT);
        let sort_by = match page.sort_by.as_deref().unwrap_or("id") {
            "id" => "id",
            other => {
                return Err(CoreError::new(
                    ErrorCode::ValidationError,
                    format!("unsupported sort_by field: {other}"),
                )
                .with_detail("sort_by", "must be 'id'"));
            }
        };
        let sort_dir = page.sort_dir.unwrap_or(SortDir::Desc);
        let offset = parse_offset_cursor(page.cursor.as_deref())?;

        let mut tx = begin_rls_tx(&self.pool, principal).await?;
        let total_count: i64 = sqlx::query_scalar("SELECT count(*) FROM snapshot_policies")
            .fetch_one(&mut *tx)
            .await
            .map_err(|e| map_sqlx_err("count snapshot policies", e))?;

        let fetch_limit = i64::from(limit) + 1;
        let query_sql: &'static str = match sort_dir {
            SortDir::Asc => {
                "SELECT id, external_id, tenant_user_id, cloud_account_id, instance_id,
                        cron_expr, timezone, retain_count, retain_days, enabled,
                        next_run_at, last_run_at
                 FROM snapshot_policies
                 ORDER BY id ASC
                 LIMIT $1 OFFSET $2"
            }
            SortDir::Desc => {
                "SELECT id, external_id, tenant_user_id, cloud_account_id, instance_id,
                        cron_expr, timezone, retain_count, retain_days, enabled,
                        next_run_at, last_run_at
                 FROM snapshot_policies
                 ORDER BY id DESC
                 LIMIT $1 OFFSET $2"
            }
        };
        let rows = sqlx::query(query_sql)
            .bind(fetch_limit)
            .bind(i64::try_from(offset).unwrap_or(i64::MAX))
            .fetch_all(&mut *tx)
            .await
            .map_err(|e| map_sqlx_err("list snapshot policies", e))?;

        tx.commit()
            .await
            .map_err(|e| map_sqlx_err("commit list snapshot policies", e))?;

        let has_more = rows.len() > limit as usize;
        let mut items = Vec::with_capacity(limit as usize);
        for row in rows.into_iter().take(limit as usize) {
            items.push(row_to_snapshot_policy(&row)?);
        }
        let next_cursor = if has_more {
            Some(encode_offset_cursor(
                offset.saturating_add(u64::from(limit)),
            ))
        } else {
            None
        };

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

    pub async fn find_policy_by_id(
        &self,
        principal: &AuthPrincipal,
        policy_id: SnapshotPolicyId,
    ) -> CoreResult<Option<SnapshotPolicyEntity>> {
        let mut tx = begin_rls_tx(&self.pool, principal).await?;
        let row = sqlx::query(
            "SELECT id, external_id, tenant_user_id, cloud_account_id, instance_id,
                    cron_expr, timezone, retain_count, retain_days, enabled,
                    next_run_at, last_run_at
             FROM snapshot_policies
             WHERE id = $1",
        )
        .bind(policy_id.0)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| map_sqlx_err("find snapshot policy by id", e))?;
        tx.commit()
            .await
            .map_err(|e| map_sqlx_err("commit find snapshot policy", e))?;
        row.as_ref().map(row_to_snapshot_policy).transpose()
    }

    pub async fn create_policy(
        &self,
        principal: &AuthPrincipal,
        input: CreateSnapshotPolicyInput,
    ) -> CoreResult<SnapshotPolicyEntity> {
        let mut tx = begin_rls_tx(&self.pool, principal).await?;
        let inst_row = sqlx::query(
            "SELECT tenant_user_id, cloud_account_id
             FROM instances
             WHERE id = $1 AND deleted_at IS NULL",
        )
        .bind(input.instance_id.0)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| map_sqlx_err("lookup instance for snapshot policy", e))?
        .ok_or_else(|| CoreError::new(ErrorCode::NotFound, "instance not found"))?;

        let owner_id: Option<Uuid> = inst_row
            .try_get("tenant_user_id")
            .map_err(|e| map_sqlx_err("instance tenant_user_id", e))?;
        let owner_uuid = owner_id.ok_or_else(|| {
            CoreError::new(
                ErrorCode::ResourceConflict,
                "cannot attach snapshot policy to unassigned instance",
            )
        })?;
        let account_uuid: Uuid = inst_row
            .try_get("cloud_account_id")
            .map_err(|e| map_sqlx_err("instance cloud_account_id", e))?;

        let row = sqlx::query(
            "INSERT INTO snapshot_policies (
                tenant_user_id, cloud_account_id, instance_id,
                cron_expr, timezone, retain_count, retain_days,
                enabled, next_run_at
             ) VALUES (
                $1, $2, $3,
                $4, $5, $6, $7,
                $8, $9
             )
             RETURNING id, external_id, tenant_user_id, cloud_account_id, instance_id,
                       cron_expr, timezone, retain_count, retain_days, enabled,
                       next_run_at, last_run_at",
        )
        .bind(owner_uuid)
        .bind(account_uuid)
        .bind(input.instance_id.0)
        .bind(&input.cron_expr)
        .bind(&input.timezone)
        .bind(input.retain_count)
        .bind(input.retain_days)
        .bind(input.enabled)
        .bind(input.next_run_at)
        .fetch_one(&mut *tx)
        .await
        .map_err(|e| map_sqlx_err("insert snapshot policy", e))?;

        tx.commit()
            .await
            .map_err(|e| map_sqlx_err("commit create snapshot policy", e))?;
        row_to_snapshot_policy(&row)
    }

    pub async fn update_policy(
        &self,
        principal: &AuthPrincipal,
        policy_id: SnapshotPolicyId,
        input: UpdateSnapshotPolicyInput,
    ) -> CoreResult<Option<SnapshotPolicyEntity>> {
        let mut tx = begin_rls_tx(&self.pool, principal).await?;
        let existing = sqlx::query(
            "SELECT id, external_id, tenant_user_id, cloud_account_id, instance_id,
                    cron_expr, timezone, retain_count, retain_days, enabled,
                    next_run_at, last_run_at
             FROM snapshot_policies
             WHERE id = $1
             FOR UPDATE",
        )
        .bind(policy_id.0)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| map_sqlx_err("lock snapshot policy", e))?;

        let Some(existing_row) = existing else {
            return Ok(None);
        };
        let current = row_to_snapshot_policy(&existing_row)?;

        let cron_expr = input.cron_expr.unwrap_or(current.cron_expr);
        let timezone = input.timezone.unwrap_or(current.timezone);
        let retain_count = input.retain_count.unwrap_or(current.retain_count);
        let retain_days = input.retain_days.unwrap_or(current.retain_days);
        let enabled = input.enabled.unwrap_or(current.enabled);
        let next_run_at = match input.next_run_at {
            Some(v) => v,
            None => current.next_run_at,
        };

        let row = sqlx::query(
            "UPDATE snapshot_policies
             SET cron_expr = $2,
                 timezone = $3,
                 retain_count = $4,
                 retain_days = $5,
                 enabled = $6,
                 next_run_at = $7
             WHERE id = $1
             RETURNING id, external_id, tenant_user_id, cloud_account_id, instance_id,
                       cron_expr, timezone, retain_count, retain_days, enabled,
                       next_run_at, last_run_at",
        )
        .bind(policy_id.0)
        .bind(&cron_expr)
        .bind(&timezone)
        .bind(retain_count)
        .bind(retain_days)
        .bind(enabled)
        .bind(next_run_at)
        .fetch_one(&mut *tx)
        .await
        .map_err(|e| map_sqlx_err("update snapshot policy", e))?;

        tx.commit()
            .await
            .map_err(|e| map_sqlx_err("commit update snapshot policy", e))?;
        Ok(Some(row_to_snapshot_policy(&row)?))
    }

    pub async fn delete_policy(
        &self,
        principal: &AuthPrincipal,
        policy_id: SnapshotPolicyId,
    ) -> CoreResult<bool> {
        let mut tx = begin_rls_tx(&self.pool, principal).await?;
        let res = sqlx::query("DELETE FROM snapshot_policies WHERE id = $1")
            .bind(policy_id.0)
            .execute(&mut *tx)
            .await
            .map_err(|e| map_sqlx_err("delete snapshot policy", e))?;
        tx.commit()
            .await
            .map_err(|e| map_sqlx_err("commit delete snapshot policy", e))?;
        Ok(res.rows_affected() > 0)
    }

    /// Atomically claim due snapshot policies using `FOR UPDATE OF sp SKIP LOCKED`,
    /// bumping `next_run_at` by a 60s lease until `complete_policy_run` sets the next cron fire.
    pub async fn claim_due_policies(
        &self,
        now: DateTime<Utc>,
        limit: u32,
    ) -> CoreResult<Vec<ClaimedSnapshotPolicy>> {
        let bounded = i64::from(limit.clamp(1, 200));
        let mut tx = begin_worker_tx(self.system_pool()).await?;

        let rows = sqlx::query(
            "WITH due AS (
                SELECT sp.id
                FROM snapshot_policies sp
                JOIN instances i ON i.id = sp.instance_id
                WHERE sp.enabled = true
                  AND sp.next_run_at IS NOT NULL
                  AND sp.next_run_at <= $1
                  AND i.deleted_at IS NULL
                  AND i.lifecycle_state NOT IN ('deleting', 'deleted')
                ORDER BY sp.next_run_at ASC, sp.id ASC
                FOR UPDATE OF sp SKIP LOCKED
                LIMIT $2
             ),
             claimed AS (
                UPDATE snapshot_policies sp
                SET last_run_at = $1,
                    next_run_at = $1 + interval '60 seconds'
                FROM due
                WHERE sp.id = due.id
                RETURNING sp.id, sp.external_id, sp.tenant_user_id, sp.cloud_account_id,
                          sp.instance_id, sp.cron_expr, sp.timezone, sp.retain_count,
                          sp.retain_days, sp.enabled, sp.next_run_at, sp.last_run_at
             )
             SELECT c.id, c.external_id, c.tenant_user_id, c.cloud_account_id,
                    c.instance_id, c.cron_expr, c.timezone, c.retain_count,
                    c.retain_days, c.enabled, c.next_run_at, c.last_run_at,
                    i.aws_account_id, i.region, i.cloud_name AS instance_cloud_name,
                    i.arn AS instance_arn, i.resource_generation AS instance_generation,
                    i.bundle_id AS instance_bundle_id, i.blueprint_id AS instance_blueprint_id
             FROM claimed c
             JOIN instances i ON i.id = c.instance_id",
        )
        .bind(now)
        .bind(bounded)
        .fetch_all(&mut *tx)
        .await
        .map_err(|e| map_sqlx_err("claim due snapshot policies", e))?;

        tx.commit()
            .await
            .map_err(|e| map_sqlx_err("commit claim due snapshot policies", e))?;

        let mut out = Vec::with_capacity(rows.len());
        for row in &rows {
            let policy = row_to_snapshot_policy(row)?;
            let aws_raw: String = row
                .try_get("aws_account_id")
                .map_err(|e| map_sqlx_err("aws_account_id", e))?;
            let aws_account_id = AwsAccountId::parse(&aws_raw)
                .map_err(|e| CoreError::new(ErrorCode::DatabaseError, e))?;
            out.push(ClaimedSnapshotPolicy {
                policy,
                aws_account_id,
                region: row
                    .try_get("region")
                    .map_err(|e| map_sqlx_err("region", e))?,
                instance_cloud_name: row
                    .try_get("instance_cloud_name")
                    .map_err(|e| map_sqlx_err("instance_cloud_name", e))?,
                instance_arn: row
                    .try_get("instance_arn")
                    .map_err(|e| map_sqlx_err("instance_arn", e))?,
                instance_generation: row
                    .try_get("instance_generation")
                    .map_err(|e| map_sqlx_err("instance_generation", e))?,
                instance_bundle_id: row
                    .try_get("instance_bundle_id")
                    .map_err(|e| map_sqlx_err("instance_bundle_id", e))?,
                instance_blueprint_id: row
                    .try_get("instance_blueprint_id")
                    .map_err(|e| map_sqlx_err("instance_blueprint_id", e))?,
            });
        }
        Ok(out)
    }

    pub async fn complete_policy_run(
        &self,
        policy_id: SnapshotPolicyId,
        last_run_at: DateTime<Utc>,
        next_run_at: Option<DateTime<Utc>>,
    ) -> CoreResult<SnapshotPolicyEntity> {
        let mut tx = begin_worker_tx(self.system_pool()).await?;
        let row = sqlx::query(
            "UPDATE snapshot_policies
             SET last_run_at = $2,
                 next_run_at = $3
             WHERE id = $1
             RETURNING id, external_id, tenant_user_id, cloud_account_id, instance_id,
                       cron_expr, timezone, retain_count, retain_days, enabled,
                       next_run_at, last_run_at",
        )
        .bind(policy_id.0)
        .bind(last_run_at)
        .bind(next_run_at)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| map_sqlx_err("complete snapshot policy run", e))?
        .ok_or_else(|| CoreError::new(ErrorCode::NotFound, "snapshot policy not found"))?;
        tx.commit()
            .await
            .map_err(|e| map_sqlx_err("commit complete snapshot policy run", e))?;
        row_to_snapshot_policy(&row)
    }

    pub async fn load_instance_for_snapshot(
        &self,
        principal: &AuthPrincipal,
        instance_id: InstanceId,
    ) -> CoreResult<Option<SnapshotTargetInstance>> {
        let mut tx = begin_rls_tx(&self.pool, principal).await?;
        let row = sqlx::query(
            "SELECT id, tenant_user_id, cloud_account_id, aws_account_id, region,
                    availability_zone, cloud_name, arn, resource_generation,
                    blueprint_id, bundle_id, lifecycle_state, deleted_at
             FROM instances
             WHERE id = $1 AND deleted_at IS NULL",
        )
        .bind(instance_id.0)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| map_sqlx_err("load instance for snapshot", e))?;
        tx.commit()
            .await
            .map_err(|e| map_sqlx_err("commit load instance for snapshot", e))?;
        row.as_ref().map(row_to_target_instance).transpose()
    }

    pub async fn load_instance_by_id_system(
        &self,
        instance_id: InstanceId,
    ) -> CoreResult<Option<SnapshotTargetInstance>> {
        let mut tx = begin_worker_tx(self.system_pool()).await?;
        let row = sqlx::query(
            "SELECT id, tenant_user_id, cloud_account_id, aws_account_id, region,
                    availability_zone, cloud_name, arn, resource_generation,
                    blueprint_id, bundle_id, lifecycle_state, deleted_at
             FROM instances
             WHERE id = $1",
        )
        .bind(instance_id.0)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| map_sqlx_err("load instance by id system", e))?;
        tx.commit()
            .await
            .map_err(|e| map_sqlx_err("commit load instance by id system", e))?;
        row.as_ref().map(row_to_target_instance).transpose()
    }

    pub async fn load_ssh_key_for_restore(
        &self,
        principal: &AuthPrincipal,
        ssh_key_id: SshKeyId,
    ) -> CoreResult<Option<(SshKeyId, String, String)>> {
        let mut tx = begin_rls_tx(&self.pool, principal).await?;
        let row = sqlx::query(
            "SELECT id, cloud_key_name, region
             FROM ssh_keys
             WHERE id = $1 AND deleted_at IS NULL",
        )
        .bind(ssh_key_id.0)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| map_sqlx_err("load ssh key for restore", e))?;
        tx.commit()
            .await
            .map_err(|e| map_sqlx_err("commit load ssh key for restore", e))?;
        match row {
            Some(r) => {
                let id: Uuid = r.try_get("id").map_err(|e| map_sqlx_err("ssh id", e))?;
                let name: String = r
                    .try_get("cloud_key_name")
                    .map_err(|e| map_sqlx_err("ssh cloud_key_name", e))?;
                let region: String = r
                    .try_get("region")
                    .map_err(|e| map_sqlx_err("ssh region", e))?;
                Ok(Some((SshKeyId(id), name, region)))
            }
            None => Ok(None),
        }
    }

    pub async fn resolve_default_credential_id(
        &self,
        account_id: AccountId,
    ) -> CoreResult<Option<CredentialId>> {
        let mut tx = begin_worker_tx(self.system_pool()).await?;
        let id: Option<Uuid> = sqlx::query_scalar(
            "SELECT id
             FROM cloud_credential_bindings
             WHERE cloud_account_id = $1
               AND status = 'active'
               AND deleted_at IS NULL
             ORDER BY created_at ASC
             LIMIT 1",
        )
        .bind(account_id.0)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| map_sqlx_err("resolve default credential", e))?;
        tx.commit()
            .await
            .map_err(|e| map_sqlx_err("commit resolve default credential", e))?;
        Ok(id.map(CredentialId))
    }

    pub async fn has_terminal_idempotency(
        &self,
        actor_user_id: UserId,
        action_type: &str,
        idempotency_key: &str,
        now: DateTime<Utc>,
    ) -> CoreResult<bool> {
        let mut tx = begin_worker_tx(self.system_pool()).await?;
        let exists: bool = sqlx::query_scalar(
            "SELECT EXISTS (
                SELECT 1 FROM idempotency_keys
                WHERE actor_user_id = $1
                  AND action_type = $2
                  AND idempotency_key = $3
                  AND status = 'terminal'
                  AND expires_at > $4
            )",
        )
        .bind(actor_user_id.0)
        .bind(action_type)
        .bind(idempotency_key.trim())
        .bind(now)
        .fetch_one(&mut *tx)
        .await
        .map_err(|e| map_sqlx_err("check terminal idempotency", e))?;
        tx.commit()
            .await
            .map_err(|e| map_sqlx_err("commit check terminal idempotency", e))?;
        Ok(exists)
    }

    pub async fn list_disks(
        &self,
        principal: &AuthPrincipal,
        page: &PageRequest,
    ) -> CoreResult<(Vec<DiskRecord>, PaginationMeta)> {
        let limit = page.limit.clamp(1, MAX_LIMIT);
        let sort_by = match page.sort_by.as_deref().unwrap_or("id") {
            "id" => "id",
            "name" => "name",
            "size_gb" => "size_gb",
            other => {
                return Err(CoreError::new(
                    ErrorCode::ValidationError,
                    format!("unsupported sort_by field: {other}"),
                )
                .with_detail("sort_by", "must be one of: id, name, size_gb"));
            }
        };
        let sort_dir = page.sort_dir.unwrap_or(SortDir::Desc);
        let offset = parse_offset_cursor(page.cursor.as_deref())?;

        let mut tx = begin_rls_tx(&self.pool, principal).await?;
        let total_count: i64 =
            sqlx::query_scalar("SELECT count(*) FROM attached_disks WHERE deleted_at IS NULL")
                .fetch_one(&mut *tx)
                .await
                .map_err(|e| map_sqlx_err("count attached disks", e))?;

        let fetch_limit = i64::from(limit) + 1;
        let query_sql: &'static str = match (sort_by, sort_dir) {
            ("name", SortDir::Asc) => {
                "SELECT id, external_id, tenant_user_id, cloud_account_id, region,
                        attached_instance_id, cloud_name, arn, size_gb, iops, state, is_auto_snapshot
                 FROM attached_disks
                 WHERE deleted_at IS NULL
                 ORDER BY cloud_name ASC, id ASC
                 LIMIT $1 OFFSET $2"
            }
            ("name", SortDir::Desc) => {
                "SELECT id, external_id, tenant_user_id, cloud_account_id, region,
                        attached_instance_id, cloud_name, arn, size_gb, iops, state, is_auto_snapshot
                 FROM attached_disks
                 WHERE deleted_at IS NULL
                 ORDER BY cloud_name DESC, id DESC
                 LIMIT $1 OFFSET $2"
            }
            ("size_gb", SortDir::Asc) => {
                "SELECT id, external_id, tenant_user_id, cloud_account_id, region,
                        attached_instance_id, cloud_name, arn, size_gb, iops, state, is_auto_snapshot
                 FROM attached_disks
                 WHERE deleted_at IS NULL
                 ORDER BY size_gb ASC, id ASC
                 LIMIT $1 OFFSET $2"
            }
            ("size_gb", SortDir::Desc) => {
                "SELECT id, external_id, tenant_user_id, cloud_account_id, region,
                        attached_instance_id, cloud_name, arn, size_gb, iops, state, is_auto_snapshot
                 FROM attached_disks
                 WHERE deleted_at IS NULL
                 ORDER BY size_gb DESC, id DESC
                 LIMIT $1 OFFSET $2"
            }
            (_, SortDir::Asc) => {
                "SELECT id, external_id, tenant_user_id, cloud_account_id, region,
                        attached_instance_id, cloud_name, arn, size_gb, iops, state, is_auto_snapshot
                 FROM attached_disks
                 WHERE deleted_at IS NULL
                 ORDER BY id ASC
                 LIMIT $1 OFFSET $2"
            }
            (_, SortDir::Desc) => {
                "SELECT id, external_id, tenant_user_id, cloud_account_id, region,
                        attached_instance_id, cloud_name, arn, size_gb, iops, state, is_auto_snapshot
                 FROM attached_disks
                 WHERE deleted_at IS NULL
                 ORDER BY id DESC
                 LIMIT $1 OFFSET $2"
            }
        };

        let rows = sqlx::query(query_sql)
            .bind(fetch_limit)
            .bind(i64::try_from(offset).unwrap_or(i64::MAX))
            .fetch_all(&mut *tx)
            .await
            .map_err(|e| map_sqlx_err("list attached disks", e))?;

        tx.commit()
            .await
            .map_err(|e| map_sqlx_err("commit list attached disks", e))?;

        let has_more = rows.len() > limit as usize;
        let mut items = Vec::with_capacity(limit as usize);
        for row in rows.into_iter().take(limit as usize) {
            items.push(row_to_disk_record(&row)?);
        }
        let next_cursor = if has_more {
            Some(encode_offset_cursor(
                offset.saturating_add(u64::from(limit)),
            ))
        } else {
            None
        };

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

    pub async fn find_disk_by_id(
        &self,
        principal: &AuthPrincipal,
        disk_id: DiskId,
    ) -> CoreResult<Option<AttachedDiskEntity>> {
        let mut tx = begin_rls_tx(&self.pool, principal).await?;
        let row = sqlx::query(
            "SELECT id, external_id, tenant_user_id, cloud_account_id, region,
                    attached_instance_id, cloud_name, arn, size_gb, iops, state, is_auto_snapshot
             FROM attached_disks
             WHERE id = $1 AND deleted_at IS NULL",
        )
        .bind(disk_id.0)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| map_sqlx_err("find disk by id", e))?;
        tx.commit()
            .await
            .map_err(|e| map_sqlx_err("commit find disk by id", e))?;
        row.as_ref().map(row_to_attached_disk).transpose()
    }

    pub async fn upsert_disk_record<C: Into<DbContext>>(
        &self,
        ctx: C,
        use_system_pool: bool,
        input: UpsertDiskRecordInput,
    ) -> CoreResult<AttachedDiskEntity> {
        let pool = if use_system_pool {
            self.system_pool()
        } else {
            &self.pool
        };
        let mut tx = begin_rls_tx(pool, ctx).await?;
        let row = sqlx::query(
            "INSERT INTO attached_disks (
                tenant_user_id, cloud_account_id, region, attached_instance_id,
                cloud_name, arn, size_gb, iops, state, is_auto_snapshot, last_synced_at
             ) VALUES (
                $1, $2, $3, $4,
                $5, NULLIF($6, ''), $7, $8, $9, $10, $11
             )
             ON CONFLICT (cloud_account_id, region, cloud_name) WHERE deleted_at IS NULL DO UPDATE SET
                tenant_user_id = COALESCE(EXCLUDED.tenant_user_id, attached_disks.tenant_user_id),
                attached_instance_id = EXCLUDED.attached_instance_id,
                arn = COALESCE(NULLIF(EXCLUDED.arn, ''), attached_disks.arn),
                size_gb = EXCLUDED.size_gb,
                iops = COALESCE(EXCLUDED.iops, attached_disks.iops),
                state = EXCLUDED.state,
                is_auto_snapshot = EXCLUDED.is_auto_snapshot,
                last_synced_at = EXCLUDED.last_synced_at
             RETURNING id, external_id, tenant_user_id, cloud_account_id, region,
                       attached_instance_id, cloud_name, arn, size_gb, iops, state, is_auto_snapshot",
        )
        .bind(input.tenant_user_id.map(|u| u.0))
        .bind(input.cloud_account_id.0)
        .bind(&input.region)
        .bind(input.attached_instance_id.map(|i| i.0))
        .bind(&input.cloud_name)
        .bind(input.arn.as_deref().unwrap_or(""))
        .bind(input.size_gb)
        .bind(input.iops)
        .bind(&input.state)
        .bind(input.is_auto_snapshot)
        .bind(input.last_synced_at)
        .fetch_one(&mut *tx)
        .await
        .map_err(|e| map_sqlx_err("upsert attached disk", e))?;
        tx.commit()
            .await
            .map_err(|e| map_sqlx_err("commit upsert attached disk", e))?;
        row_to_attached_disk(&row)
    }

    pub async fn attach_disk(
        &self,
        principal: &AuthPrincipal,
        disk_id: DiskId,
        target_instance_id: InstanceId,
    ) -> CoreResult<AttachedDiskEntity> {
        let mut tx = begin_rls_tx(&self.pool, principal).await?;
        let disk_row = sqlx::query(
            "SELECT id, external_id, tenant_user_id, cloud_account_id, region,
                    attached_instance_id, cloud_name, arn, size_gb, iops, state, is_auto_snapshot
             FROM attached_disks
             WHERE id = $1 AND deleted_at IS NULL
             FOR UPDATE",
        )
        .bind(disk_id.0)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| map_sqlx_err("lock disk for attach", e))?
        .ok_or_else(|| CoreError::new(ErrorCode::NotFound, "disk not found"))?;
        let disk = row_to_attached_disk(&disk_row)?;

        if disk.attached_instance_id.is_some() || disk.state == "in_use" {
            return Err(CoreError::new(
                ErrorCode::ResourceConflict,
                "disk is already attached to an instance",
            ));
        }

        let inst_row = sqlx::query(
            "SELECT id, tenant_user_id, cloud_account_id, region, lifecycle_state
             FROM instances
             WHERE id = $1 AND deleted_at IS NULL",
        )
        .bind(target_instance_id.0)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| map_sqlx_err("load target instance for disk attach", e))?
        .ok_or_else(|| CoreError::new(ErrorCode::NotFound, "target instance not found"))?;

        let inst_owner: Option<Uuid> = inst_row
            .try_get("tenant_user_id")
            .map_err(|e| map_sqlx_err("inst owner", e))?;
        let inst_acc: Uuid = inst_row
            .try_get("cloud_account_id")
            .map_err(|e| map_sqlx_err("inst acc", e))?;
        let inst_reg: String = inst_row
            .try_get("region")
            .map_err(|e| map_sqlx_err("inst reg", e))?;

        if inst_acc != disk.cloud_account_id.0 || inst_reg != disk.region {
            return Err(CoreError::new(
                ErrorCode::ValidationError,
                "disk and target instance must be in the same cloud account and region",
            ));
        }
        if disk.tenant_user_id.map(|u| u.0) != inst_owner {
            return Err(CoreError::new(
                ErrorCode::Forbidden,
                "cross-user disk attachment is forbidden",
            ));
        }

        let updated = sqlx::query(
            "UPDATE attached_disks
             SET attached_instance_id = $2,
                 state = 'in_use'
             WHERE id = $1
             RETURNING id, external_id, tenant_user_id, cloud_account_id, region,
                       attached_instance_id, cloud_name, arn, size_gb, iops, state, is_auto_snapshot",
        )
        .bind(disk_id.0)
        .bind(target_instance_id.0)
        .fetch_one(&mut *tx)
        .await
        .map_err(|e| map_sqlx_err("attach disk", e))?;
        tx.commit()
            .await
            .map_err(|e| map_sqlx_err("commit attach disk", e))?;
        row_to_attached_disk(&updated)
    }

    pub async fn detach_disk(
        &self,
        principal: &AuthPrincipal,
        disk_id: DiskId,
    ) -> CoreResult<AttachedDiskEntity> {
        let mut tx = begin_rls_tx(&self.pool, principal).await?;
        let disk_row = sqlx::query(
            "SELECT id, external_id, tenant_user_id, cloud_account_id, region,
                    attached_instance_id, cloud_name, arn, size_gb, iops, state, is_auto_snapshot
             FROM attached_disks
             WHERE id = $1 AND deleted_at IS NULL
             FOR UPDATE",
        )
        .bind(disk_id.0)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| map_sqlx_err("lock disk for detach", e))?
        .ok_or_else(|| CoreError::new(ErrorCode::NotFound, "disk not found"))?;
        let disk = row_to_attached_disk(&disk_row)?;

        if disk.attached_instance_id.is_none() {
            return Err(CoreError::new(
                ErrorCode::ResourceConflict,
                "disk is not attached to any instance",
            ));
        }

        let updated = sqlx::query(
            "UPDATE attached_disks
             SET attached_instance_id = NULL,
                 state = 'available'
             WHERE id = $1
             RETURNING id, external_id, tenant_user_id, cloud_account_id, region,
                       attached_instance_id, cloud_name, arn, size_gb, iops, state, is_auto_snapshot",
        )
        .bind(disk_id.0)
        .fetch_one(&mut *tx)
        .await
        .map_err(|e| map_sqlx_err("detach disk", e))?;
        tx.commit()
            .await
            .map_err(|e| map_sqlx_err("commit detach disk", e))?;
        row_to_attached_disk(&updated)
    }

    pub async fn delete_disk(
        &self,
        principal: &AuthPrincipal,
        disk_id: DiskId,
        deleted_at: DateTime<Utc>,
    ) -> CoreResult<AttachedDiskEntity> {
        let mut tx = begin_rls_tx(&self.pool, principal).await?;
        let disk_row = sqlx::query(
            "SELECT id, external_id, tenant_user_id, cloud_account_id, region,
                    attached_instance_id, cloud_name, arn, size_gb, iops, state, is_auto_snapshot
             FROM attached_disks
             WHERE id = $1 AND deleted_at IS NULL
             FOR UPDATE",
        )
        .bind(disk_id.0)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| map_sqlx_err("lock disk for delete", e))?
        .ok_or_else(|| CoreError::new(ErrorCode::NotFound, "disk not found"))?;
        let disk = row_to_attached_disk(&disk_row)?;

        if disk.attached_instance_id.is_some() {
            return Err(CoreError::new(
                ErrorCode::ResourceConflict,
                "cannot delete attached disk; detach it first",
            ));
        }

        let updated = sqlx::query(
            "UPDATE attached_disks
             SET state = 'deleted',
                 deleted_at = $2
             WHERE id = $1
             RETURNING id, external_id, tenant_user_id, cloud_account_id, region,
                       attached_instance_id, cloud_name, arn, size_gb, iops, state, is_auto_snapshot",
        )
        .bind(disk_id.0)
        .bind(deleted_at)
        .fetch_one(&mut *tx)
        .await
        .map_err(|e| map_sqlx_err("delete disk", e))?;
        tx.commit()
            .await
            .map_err(|e| map_sqlx_err("commit delete disk", e))?;
        row_to_attached_disk(&updated)
    }
}

#[async_trait]
impl SnapshotPolicyRepo for D06Repo {
    async fn find_by_instance(
        &self,
        principal: &AuthPrincipal,
        instance_id: InstanceId,
    ) -> CoreResult<Option<SnapshotPolicyEntity>> {
        let mut tx = begin_rls_tx(&self.pool, principal).await?;
        let row = sqlx::query(
            "SELECT id, external_id, tenant_user_id, cloud_account_id, instance_id,
                    cron_expr, timezone, retain_count, retain_days, enabled,
                    next_run_at, last_run_at
             FROM snapshot_policies
             WHERE instance_id = $1",
        )
        .bind(instance_id.0)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| map_sqlx_err("find snapshot policy by instance", e))?;
        tx.commit()
            .await
            .map_err(|e| map_sqlx_err("commit find snapshot policy by instance", e))?;
        row.as_ref().map(row_to_snapshot_policy).transpose()
    }
}

fn row_to_snapshot(row: &PgRow) -> CoreResult<SnapshotEntity> {
    let id: Uuid = row.try_get("id").map_err(|e| map_sqlx_err("id", e))?;
    let external_id: Uuid = row
        .try_get("external_id")
        .map_err(|e| map_sqlx_err("external_id", e))?;
    let tenant_user_id: Option<Uuid> = row
        .try_get("tenant_user_id")
        .map_err(|e| map_sqlx_err("tenant_user_id", e))?;
    let cloud_account_id: Uuid = row
        .try_get("cloud_account_id")
        .map_err(|e| map_sqlx_err("cloud_account_id", e))?;
    let source_instance_id: Option<Uuid> = row
        .try_get("source_instance_id")
        .map_err(|e| map_sqlx_err("source_instance_id", e))?;
    Ok(SnapshotEntity {
        id: SnapshotId(id),
        external_id,
        tenant_user_id: tenant_user_id.map(UserId),
        cloud_account_id: AccountId(cloud_account_id),
        region: row
            .try_get("region")
            .map_err(|e| map_sqlx_err("region", e))?,
        source_instance_id: source_instance_id.map(InstanceId),
        source_resource_generation: row
            .try_get("source_resource_generation")
            .map_err(|e| map_sqlx_err("source_resource_generation", e))?,
        cloud_name: row
            .try_get("cloud_name")
            .map_err(|e| map_sqlx_err("cloud_name", e))?,
        arn: row.try_get("arn").map_err(|e| map_sqlx_err("arn", e))?,
        size_gb: row
            .try_get("size_gb")
            .map_err(|e| map_sqlx_err("size_gb", e))?,
        state: row.try_get("state").map_err(|e| map_sqlx_err("state", e))?,
        is_pre_destroy: row
            .try_get("is_pre_destroy")
            .map_err(|e| map_sqlx_err("is_pre_destroy", e))?,
        retention_days: row
            .try_get("retention_days")
            .map_err(|e| map_sqlx_err("retention_days", e))?,
        expires_at: row
            .try_get("expires_at")
            .map_err(|e| map_sqlx_err("expires_at", e))?,
        created_at: row
            .try_get("created_at")
            .map_err(|e| map_sqlx_err("created_at", e))?,
    })
}

fn row_to_snapshot_policy(row: &PgRow) -> CoreResult<SnapshotPolicyEntity> {
    let id: Uuid = row.try_get("id").map_err(|e| map_sqlx_err("id", e))?;
    let external_id: Uuid = row
        .try_get("external_id")
        .map_err(|e| map_sqlx_err("external_id", e))?;
    let tenant_user_id: Uuid = row
        .try_get("tenant_user_id")
        .map_err(|e| map_sqlx_err("tenant_user_id", e))?;
    let cloud_account_id: Uuid = row
        .try_get("cloud_account_id")
        .map_err(|e| map_sqlx_err("cloud_account_id", e))?;
    let instance_id: Uuid = row
        .try_get("instance_id")
        .map_err(|e| map_sqlx_err("instance_id", e))?;
    Ok(SnapshotPolicyEntity {
        id: SnapshotPolicyId(id),
        external_id,
        tenant_user_id: UserId(tenant_user_id),
        cloud_account_id: AccountId(cloud_account_id),
        instance_id: InstanceId(instance_id),
        cron_expr: row
            .try_get("cron_expr")
            .map_err(|e| map_sqlx_err("cron_expr", e))?,
        timezone: row
            .try_get("timezone")
            .map_err(|e| map_sqlx_err("timezone", e))?,
        retain_count: row
            .try_get("retain_count")
            .map_err(|e| map_sqlx_err("retain_count", e))?,
        retain_days: row
            .try_get("retain_days")
            .map_err(|e| map_sqlx_err("retain_days", e))?,
        enabled: row
            .try_get("enabled")
            .map_err(|e| map_sqlx_err("enabled", e))?,
        next_run_at: row
            .try_get("next_run_at")
            .map_err(|e| map_sqlx_err("next_run_at", e))?,
        last_run_at: row
            .try_get("last_run_at")
            .map_err(|e| map_sqlx_err("last_run_at", e))?,
    })
}

fn row_to_target_instance(row: &PgRow) -> CoreResult<SnapshotTargetInstance> {
    let id: Uuid = row.try_get("id").map_err(|e| map_sqlx_err("id", e))?;
    let tenant_user_id: Option<Uuid> = row
        .try_get("tenant_user_id")
        .map_err(|e| map_sqlx_err("tenant_user_id", e))?;
    let cloud_account_id: Uuid = row
        .try_get("cloud_account_id")
        .map_err(|e| map_sqlx_err("cloud_account_id", e))?;
    let aws_raw: String = row
        .try_get("aws_account_id")
        .map_err(|e| map_sqlx_err("aws_account_id", e))?;
    let aws_account_id =
        AwsAccountId::parse(&aws_raw).map_err(|e| CoreError::new(ErrorCode::DatabaseError, e))?;
    Ok(SnapshotTargetInstance {
        id: InstanceId(id),
        tenant_user_id: tenant_user_id.map(UserId),
        cloud_account_id: AccountId(cloud_account_id),
        aws_account_id,
        region: row
            .try_get("region")
            .map_err(|e| map_sqlx_err("region", e))?,
        availability_zone: row
            .try_get("availability_zone")
            .map_err(|e| map_sqlx_err("availability_zone", e))?,
        cloud_name: row
            .try_get("cloud_name")
            .map_err(|e| map_sqlx_err("cloud_name", e))?,
        arn: row.try_get("arn").map_err(|e| map_sqlx_err("arn", e))?,
        resource_generation: row
            .try_get("resource_generation")
            .map_err(|e| map_sqlx_err("resource_generation", e))?,
        blueprint_id: row
            .try_get("blueprint_id")
            .map_err(|e| map_sqlx_err("blueprint_id", e))?,
        bundle_id: row
            .try_get("bundle_id")
            .map_err(|e| map_sqlx_err("bundle_id", e))?,
        lifecycle_state: row
            .try_get("lifecycle_state")
            .map_err(|e| map_sqlx_err("lifecycle_state", e))?,
        deleted_at: row
            .try_get("deleted_at")
            .map_err(|e| map_sqlx_err("deleted_at", e))?,
    })
}

fn row_to_attached_disk(row: &PgRow) -> CoreResult<AttachedDiskEntity> {
    let id: Uuid = row.try_get("id").map_err(|e| map_sqlx_err("id", e))?;
    let external_id: Uuid = row
        .try_get("external_id")
        .map_err(|e| map_sqlx_err("external_id", e))?;
    let tenant_user_id: Option<Uuid> = row
        .try_get("tenant_user_id")
        .map_err(|e| map_sqlx_err("tenant_user_id", e))?;
    let cloud_account_id: Uuid = row
        .try_get("cloud_account_id")
        .map_err(|e| map_sqlx_err("cloud_account_id", e))?;
    let attached_instance_id: Option<Uuid> = row
        .try_get("attached_instance_id")
        .map_err(|e| map_sqlx_err("attached_instance_id", e))?;
    Ok(AttachedDiskEntity {
        id: DiskId(id),
        external_id,
        tenant_user_id: tenant_user_id.map(UserId),
        cloud_account_id: AccountId(cloud_account_id),
        region: row
            .try_get("region")
            .map_err(|e| map_sqlx_err("region", e))?,
        attached_instance_id: attached_instance_id.map(InstanceId),
        cloud_name: row
            .try_get("cloud_name")
            .map_err(|e| map_sqlx_err("cloud_name", e))?,
        arn: row.try_get("arn").map_err(|e| map_sqlx_err("arn", e))?,
        size_gb: row
            .try_get("size_gb")
            .map_err(|e| map_sqlx_err("size_gb", e))?,
        iops: row.try_get("iops").map_err(|e| map_sqlx_err("iops", e))?,
        state: row.try_get("state").map_err(|e| map_sqlx_err("state", e))?,
    })
}

fn row_to_disk_record(row: &PgRow) -> CoreResult<DiskRecord> {
    let entity = row_to_attached_disk(row)?;
    let is_system_disk: bool = row
        .try_get("is_auto_snapshot")
        .map_err(|e| map_sqlx_err("is_auto_snapshot", e))?;
    Ok(DiskRecord {
        entity,
        is_system_disk,
    })
}

fn parse_offset_cursor(raw: Option<&str>) -> CoreResult<u64> {
    let Some(c) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(0);
    };
    if let Ok(n) = c.parse::<u64>() {
        return Ok(n);
    }
    if let Some(rest) = c.strip_prefix("offset:") {
        if let Ok(n) = rest.parse::<u64>() {
            return Ok(n);
        }
    }
    Err(CoreError::new(
        ErrorCode::ValidationError,
        "invalid pagination cursor",
    ))
}

fn encode_offset_cursor(offset: u64) -> String {
    format!("offset:{offset}")
}

fn map_sqlx_err(op: &str, err: sqlx::Error) -> CoreError {
    if let sqlx::Error::Database(ref db_err) = err {
        let code_opt = db_err.code();
        let code = code_opt.as_deref().unwrap_or("");
        match code {
            "23505" => {
                return CoreError::new(
                    ErrorCode::ResourceConflict,
                    format!("{op}: duplicate resource conflict: {}", db_err.message()),
                );
            }
            "23503" | "23514" => {
                return CoreError::new(
                    ErrorCode::ValidationError,
                    format!("{op}: constraint violation: {}", db_err.message()),
                );
            }
            "42501" => {
                return CoreError::new(
                    ErrorCode::Forbidden,
                    format!("{op}: row-level security / permission denied"),
                );
            }
            _ => {}
        }
    }
    CoreError::new(ErrorCode::DatabaseError, format!("{op}: {err}"))
}
