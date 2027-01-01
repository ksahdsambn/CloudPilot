//! Task C09: Backup records, system reconciliation state, maintenance mode,
//! post-restore security lockdown, retention policies, and operational gauges repository.

use crate::db::{begin_rls_tx, DbContext};
use async_trait::async_trait;
use chrono::{DateTime, Duration, Utc};
use cp_core::{
    AccountId, AuditEntryPoint, AuditLogEntry, AuditOutcome, AuthIdentityType, AuthPrincipal,
    BackupId, BackupRecordEntity, BackupRepo, BackupStatus, CoreError, CoreResult, ErrorCode,
    GrantId, GrantStatus, JobId, JobState, MaintenanceAndReconciliationRepo, MaintenanceStatus,
    ReconciliationState, Role, SortDir, SystemOperatingMode, UserId,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sqlx::{PgPool, Postgres, Row, Transaction};
use std::collections::HashSet;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, RwLock};
use uuid::Uuid;

/// Backup schedule configuration persisted/managed by C09 (`OPS-02`, OpenAPI `BackupScheduleConfig`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackupScheduleConfigDto {
    pub enabled: bool,
    pub cron_expr: String,
    pub retain_count: u32,
    pub external_storage_uri: Option<String>,
}

impl Default for BackupScheduleConfigDto {
    fn default() -> Self {
        Self {
            enabled: true,
            cron_expr: "0 2 * * *".to_string(),
            retain_count: 7,
            external_storage_uri: None,
        }
    }
}

/// Full row projection for `backup_records`.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct BackupRecordRow {
    pub entity: BackupRecordEntity,
    pub pg_snapshot_id: Option<String>,
    pub triggered_by_user_id: Option<UserId>,
    pub error_message: Option<String>,
}

/// Parameters to insert a new `backup_records` row.
#[derive(Clone, Debug)]
pub struct NewBackupRecord {
    pub id: BackupId,
    pub backup_type: String,
    pub storage_target: String,
    pub manifest_sha256: Vec<u8>,
    pub encryption_key_version: i32,
    pub size_bytes: i64,
    pub pg_snapshot_id: Option<String>,
    pub status: BackupStatus,
    pub started_at: DateTime<Utc>,
    pub completed_at: Option<DateTime<Utc>>,
    pub verified_at: Option<DateTime<Utc>>,
    pub expires_at: DateTime<Utc>,
    pub triggered_by_user_id: Option<UserId>,
    pub error_message: Option<String>,
}

/// Outcome summary of the post-restore security lockdown (`OPS-02`, `BR-01`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PostRestoreLockdownReport {
    pub sessions_revoked: u64,
    pub api_tokens_revoked: u64,
    pub users_token_version_bumped: u64,
    pub confirmations_invalidated: u64,
    pub grants_frozen: u64,
    pub jobs_moved_to_verification: u64,
    pub mutexes_cleared: u64,
    pub mutations_paused: bool,
}

/// Job row inspected during post-restore read-only reconciliation (`BR-02`).
#[derive(Clone, Debug)]
pub struct ReconcileJobRow {
    pub id: JobId,
    pub cloud_account_id: Option<AccountId>,
    pub instance_id: Option<Uuid>,
    pub action_type: String,
    pub status: JobState,
    pub step_name: Option<String>,
    pub action_intent_written: bool,
    pub cloud_operation_id: Option<String>,
    pub target_resource_generation: Option<i64>,
}

/// Operational metrics sampled from PostgreSQL (`OPS-02`).
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct DbOperationalGauges {
    pub queue_depth: i64,
    pub oldest_job_age_seconds: i64,
    pub monitored_instances: i64,
    pub covered_instances: i64,
    pub collector_coverage_ratio: f64,
    pub cloud_throttled_total: i64,
    pub breaker_trips_total: i64,
    pub notification_failures_total: i64,
    pub last_backup_timestamp_seconds: i64,
}

/// Row from `data_retention_policies`.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RetentionPolicyRow {
    pub dataset_name: String,
    pub retain_days: i32,
    pub require_billing_archive: bool,
    pub last_archived_before: Option<DateTime<Utc>>,
    pub last_pruned_at: Option<DateTime<Utc>>,
    pub updated_at: DateTime<Utc>,
}

/// Result of verifying or replaying an idempotency key in PostgreSQL.
#[derive(Clone, Debug)]
pub enum DbIdempotencyResolution {
    ProceedNew,
    Replay {
        http_status: u16,
        response_body: Value,
    },
    ConflictDigestMismatch,
    ConflictInProgress,
}

#[derive(Clone, Debug)]
pub struct C09Repo {
    pool: PgPool,
    system_pool: PgPool,
    maintenance: Arc<RwLock<MaintenanceStatus>>,
    reconciliation_running: Arc<AtomicBool>,
    backup_schedule: Arc<RwLock<BackupScheduleConfigDto>>,
}

impl C09Repo {
    #[must_use]
    pub fn new(pool: PgPool) -> Self {
        Self::with_system_pool(pool.clone(), pool)
    }

    #[must_use]
    pub fn with_system_pool(app_pool: PgPool, system_pool: PgPool) -> Self {
        let now = Utc::now();
        Self {
            pool: app_pool,
            system_pool,
            maintenance: Arc::new(RwLock::new(MaintenanceStatus {
                enabled: false,
                reason: None,
                activated_by_user_id: None,
                activated_at: None,
                updated_at: now,
            })),
            reconciliation_running: Arc::new(AtomicBool::new(false)),
            backup_schedule: Arc::new(RwLock::new(BackupScheduleConfigDto::default())),
        }
    }

    #[must_use]
    pub fn with_initial_maintenance(self, enabled: bool, reason: Option<String>) -> Self {
        if let Ok(mut guard) = self.maintenance.write() {
            let now = Utc::now();
            guard.enabled = enabled;
            guard.reason = reason;
            guard.activated_at = if enabled { Some(now) } else { None };
            guard.updated_at = now;
        }
        self
    }

    #[must_use]
    pub fn pool(&self) -> &PgPool {
        &self.pool
    }

    #[must_use]
    pub fn system_pool(&self) -> &PgPool {
        &self.system_pool
    }

    async fn begin_ops_tx<'a>(
        &'a self,
        principal: Option<&AuthPrincipal>,
    ) -> CoreResult<Transaction<'a, Postgres>> {
        match principal {
            Some(p) => {
                if !p.role.is_super_admin() {
                    return Err(CoreError::new(
                        ErrorCode::Forbidden,
                        "super_admin role is required",
                    ));
                }
                begin_rls_tx(&self.pool, DbContext::for_principal(p)).await
            }
            None => begin_rls_tx(&self.system_pool, DbContext::backup_scope()).await,
        }
    }

    async fn begin_admin_or_backup_tx<'a>(
        &'a self,
        principal: Option<&AuthPrincipal>,
    ) -> CoreResult<Transaction<'a, Postgres>> {
        if let Some(p) = principal {
            return self.begin_ops_tx(Some(p)).await;
        }
        // Lookup an active super_admin id so policies requiring `app_is_super_admin()`
        // (e.g. `user_account_grants`, `reauth_confirmations`, `users`) also succeed
        // cleanly under `cp_system` when invoked from CLI/automated restore.
        let mut probe_tx = begin_rls_tx(&self.system_pool, DbContext::backup_scope()).await?;
        let admin_id: Option<Uuid> = sqlx::query_scalar(
            "SELECT id FROM users
             WHERE role = 'super_admin' AND status = 'active' AND deleted_at IS NULL
             ORDER BY created_at ASC LIMIT 1",
        )
        .fetch_optional(&mut *probe_tx)
        .await
        .map_err(|e| db_err("lookup super_admin for backup tx", e))?;
        probe_tx
            .commit()
            .await
            .map_err(|e| db_err("commit admin probe tx", e))?;

        let ctx = DbContext {
            user_id: admin_id.map(UserId),
            role: admin_id.map(|_| Role::SuperAdmin),
            system_scope: Some("backup"),
        };
        begin_rls_tx(&self.system_pool, ctx).await
    }

    #[must_use]
    pub fn get_backup_schedule(&self) -> BackupScheduleConfigDto {
        self.backup_schedule
            .read()
            .map(|g| g.clone())
            .unwrap_or_default()
    }

    pub fn set_backup_schedule(
        &self,
        cfg: BackupScheduleConfigDto,
    ) -> CoreResult<BackupScheduleConfigDto> {
        if cfg.retain_count < 7 {
            return Err(CoreError::new(
                ErrorCode::ValidationError,
                "retain_count must be at least 7",
            )
            .with_detail("retain_count", "minimum retention is 7 copies"));
        }
        if cfg.cron_expr.trim().is_empty() {
            return Err(
                CoreError::new(ErrorCode::ValidationError, "cron_expr cannot be empty")
                    .with_detail("cron_expr", "must be a valid 5-field cron expression"),
            );
        }
        if let Ok(mut guard) = self.backup_schedule.write() {
            *guard = cfg.clone();
        }
        Ok(cfg)
    }

    /// Insert a new `backup_records` row.
    pub async fn insert_backup_record(
        &self,
        principal: Option<&AuthPrincipal>,
        record: &NewBackupRecord,
    ) -> CoreResult<BackupRecordEntity> {
        let mut tx = self.begin_ops_tx(principal).await?;
        let row = sqlx::query(
            "INSERT INTO backup_records (
                id, backup_type, storage_target, manifest_sha256,
                encryption_key_version, size_bytes, pg_snapshot_id, status,
                started_at, completed_at, verified_at, expires_at,
                triggered_by_user_id, error_message
             ) VALUES (
                $1, $2, $3, $4,
                $5, $6, $7, $8,
                $9, $10, $11, $12,
                $13, $14
             )
             RETURNING id, backup_type, storage_target, manifest_sha256,
                       encryption_key_version, size_bytes, status,
                       started_at, completed_at, verified_at, expires_at",
        )
        .bind(record.id.0)
        .bind(&record.backup_type)
        .bind(&record.storage_target)
        .bind(&record.manifest_sha256)
        .bind(record.encryption_key_version)
        .bind(record.size_bytes)
        .bind(&record.pg_snapshot_id)
        .bind(backup_status_to_str(record.status))
        .bind(record.started_at)
        .bind(record.completed_at)
        .bind(record.verified_at)
        .bind(record.expires_at)
        .bind(record.triggered_by_user_id.map(|u| u.0))
        .bind(&record.error_message)
        .fetch_one(&mut *tx)
        .await
        .map_err(|e| db_err("insert backup_records", e))?;

        tx.commit()
            .await
            .map_err(|e| db_err("commit insert backup_records", e))?;

        row_to_backup_entity(&row)
    }

    /// Update status/checksum/size/verification metadata on an existing `backup_records` row.
    #[allow(clippy::too_many_arguments)]
    pub async fn update_backup_status(
        &self,
        principal: Option<&AuthPrincipal>,
        id: BackupId,
        status: BackupStatus,
        storage_target: Option<&str>,
        manifest_sha256: Option<&[u8]>,
        size_bytes: Option<i64>,
        pg_snapshot_id: Option<&str>,
        verified_at: Option<DateTime<Utc>>,
        error_message: Option<&str>,
    ) -> CoreResult<()> {
        let mut tx = self.begin_ops_tx(principal).await?;
        let completed_at = match status {
            BackupStatus::Ready | BackupStatus::Verified | BackupStatus::Failed => Some(Utc::now()),
            BackupStatus::Creating | BackupStatus::Expired => None,
        };
        sqlx::query(
            "UPDATE backup_records
             SET status = $2,
                 storage_target = COALESCE($3, storage_target),
                 manifest_sha256 = COALESCE($4, manifest_sha256),
                 size_bytes = COALESCE($5, size_bytes),
                 pg_snapshot_id = COALESCE($6, pg_snapshot_id),
                 completed_at = COALESCE($7, completed_at),
                 verified_at = COALESCE($8, verified_at),
                 error_message = $9
             WHERE id = $1",
        )
        .bind(id.0)
        .bind(backup_status_to_str(status))
        .bind(storage_target)
        .bind(manifest_sha256)
        .bind(size_bytes)
        .bind(pg_snapshot_id)
        .bind(completed_at)
        .bind(verified_at)
        .bind(error_message)
        .execute(&mut *tx)
        .await
        .map_err(|e| db_err("update backup_records", e))?;
        tx.commit()
            .await
            .map_err(|e| db_err("commit update backup_records", e))?;
        Ok(())
    }

    pub async fn get_backup_by_id(
        &self,
        principal: Option<&AuthPrincipal>,
        id: BackupId,
    ) -> CoreResult<Option<BackupRecordRow>> {
        let mut tx = self.begin_ops_tx(principal).await?;
        let row = sqlx::query(
            "SELECT id, backup_type, storage_target, manifest_sha256,
                    encryption_key_version, size_bytes, pg_snapshot_id, status,
                    started_at, completed_at, verified_at, expires_at,
                    triggered_by_user_id, error_message
             FROM backup_records
             WHERE id = $1",
        )
        .bind(id.0)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| db_err("get backup_records by id", e))?;
        tx.commit()
            .await
            .map_err(|e| db_err("commit get backup", e))?;

        row.as_ref().map(row_to_backup_full).transpose()
    }

    /// Paginated listing of `backup_records` with keyset cursor `(started_at, id)`.
    pub async fn list_backups_paginated(
        &self,
        principal: &AuthPrincipal,
        limit: u32,
        cursor: Option<&str>,
        sort_dir: SortDir,
    ) -> CoreResult<(Vec<BackupRecordEntity>, Option<String>, bool, i64)> {
        let clamped_limit = limit.clamp(1, 200);
        let fetch_limit = i64::from(clamped_limit) + 1;
        let parsed_cursor = cursor.map(decode_backup_cursor).transpose()?;

        let mut tx = self.begin_ops_tx(Some(principal)).await?;

        let total_count: i64 = sqlx::query_scalar("SELECT count(*) FROM backup_records")
            .fetch_one(&mut *tx)
            .await
            .map_err(|e| db_err("count backup_records", e))?;

        let rows = match (parsed_cursor, sort_dir) {
            (None, SortDir::Desc) => {
                sqlx::query(
                    "SELECT id, backup_type, storage_target, manifest_sha256,
                            encryption_key_version, size_bytes, status,
                            started_at, completed_at, verified_at, expires_at
                     FROM backup_records
                     ORDER BY started_at DESC, id DESC
                     LIMIT $1",
                )
                .bind(fetch_limit)
                .fetch_all(&mut *tx)
                .await
            }
            (None, SortDir::Asc) => {
                sqlx::query(
                    "SELECT id, backup_type, storage_target, manifest_sha256,
                            encryption_key_version, size_bytes, status,
                            started_at, completed_at, verified_at, expires_at
                     FROM backup_records
                     ORDER BY started_at ASC, id ASC
                     LIMIT $1",
                )
                .bind(fetch_limit)
                .fetch_all(&mut *tx)
                .await
            }
            (Some((c_ts, c_id)), SortDir::Desc) => {
                sqlx::query(
                    "SELECT id, backup_type, storage_target, manifest_sha256,
                            encryption_key_version, size_bytes, status,
                            started_at, completed_at, verified_at, expires_at
                     FROM backup_records
                     WHERE (started_at, id) < ($1, $2)
                     ORDER BY started_at DESC, id DESC
                     LIMIT $3",
                )
                .bind(c_ts)
                .bind(c_id)
                .bind(fetch_limit)
                .fetch_all(&mut *tx)
                .await
            }
            (Some((c_ts, c_id)), SortDir::Asc) => {
                sqlx::query(
                    "SELECT id, backup_type, storage_target, manifest_sha256,
                            encryption_key_version, size_bytes, status,
                            started_at, completed_at, verified_at, expires_at
                     FROM backup_records
                     WHERE (started_at, id) > ($1, $2)
                     ORDER BY started_at ASC, id ASC
                     LIMIT $3",
                )
                .bind(c_ts)
                .bind(c_id)
                .bind(fetch_limit)
                .fetch_all(&mut *tx)
                .await
            }
        }
        .map_err(|e| db_err("list backup_records paginated", e))?;

        tx.commit()
            .await
            .map_err(|e| db_err("commit list backups", e))?;

        let has_more = rows.len() > clamped_limit as usize;
        let mut items = Vec::with_capacity(rows.len().min(clamped_limit as usize));
        for row in rows.into_iter().take(clamped_limit as usize) {
            items.push(row_to_backup_entity(&row)?);
        }
        let next_cursor = if has_more {
            items
                .last()
                .map(|last| encode_backup_cursor(last.started_at, last.id.0))
        } else {
            None
        };

        Ok((items, next_cursor, has_more, total_count))
    }

    pub async fn mark_backups_expired(
        &self,
        principal: Option<&AuthPrincipal>,
        ids: &[BackupId],
    ) -> CoreResult<u64> {
        if ids.is_empty() {
            return Ok(0);
        }
        let raw_ids: Vec<Uuid> = ids.iter().map(|id| id.0).collect();
        let mut tx = self.begin_ops_tx(principal).await?;
        let res = sqlx::query(
            "UPDATE backup_records
             SET status = 'expired'
             WHERE id = ANY($1) AND status <> 'expired'",
        )
        .bind(&raw_ids)
        .execute(&mut *tx)
        .await
        .map_err(|e| db_err("mark backups expired", e))?;
        tx.commit()
            .await
            .map_err(|e| db_err("commit mark backups expired", e))?;
        Ok(res.rows_affected())
    }

    /// Validate (and optionally atomically consume) a high-risk `X-Confirmation-Token` in `reauth_confirmations`.
    #[allow(clippy::too_many_arguments)]
    pub async fn verify_confirmation_token(
        &self,
        principal: &AuthPrincipal,
        token_hash: &[u8],
        action_type: &str,
        target_scope_digest: &[u8],
        params_digest: &[u8],
        consume: bool,
    ) -> CoreResult<()> {
        let mut tx = self.begin_ops_tx(Some(principal)).await?;
        let row = sqlx::query(
            "SELECT id, user_id, action_type, target_scope_digest, params_digest, expires_at, consumed_at
             FROM reauth_confirmations
             WHERE token_hash = $1",
        )
        .bind(token_hash)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| db_err("lookup reauth_confirmations", e))?;

        let Some(row) = row else {
            return Err(CoreError::new(
                ErrorCode::ConfirmationMismatch,
                "Invalid X-Confirmation-Token",
            ));
        };

        let row_user: Uuid = row.get("user_id");
        let row_action: String = row.get("action_type");
        let row_target: Vec<u8> = row.get("target_scope_digest");
        let row_params: Vec<u8> = row.get("params_digest");
        let expires_at: DateTime<Utc> = row.get("expires_at");
        let consumed_at: Option<DateTime<Utc>> = row.get("consumed_at");

        if row_user != principal.user_id.0
            || row_action != action_type
            || row_target != target_scope_digest
            || row_params != params_digest
        {
            return Err(CoreError::new(
                ErrorCode::ConfirmationMismatch,
                "X-Confirmation-Token does not match actor, action, target, or parameters",
            ));
        }

        if consumed_at.is_some() {
            return Err(CoreError::new(
                ErrorCode::ConfirmationMismatch,
                "X-Confirmation-Token has already been consumed",
            ));
        }

        if expires_at <= Utc::now() {
            return Err(CoreError::new(
                ErrorCode::ConfirmationExpired,
                "X-Confirmation-Token has expired",
            ));
        }

        if consume {
            let id: Uuid = row.get("id");
            let res = sqlx::query(
                "UPDATE reauth_confirmations
                 SET consumed_at = now()
                 WHERE id = $1 AND user_id = $2 AND expires_at > now() AND consumed_at IS NULL",
            )
            .bind(id)
            .bind(principal.user_id.0)
            .execute(&mut *tx)
            .await
            .map_err(|e| db_err("consume reauth_confirmations", e))?;
            if res.rows_affected() != 1 {
                return Err(CoreError::new(
                    ErrorCode::ConfirmationMismatch,
                    "X-Confirmation-Token could not be consumed",
                ));
            }
        }

        tx.commit()
            .await
            .map_err(|e| db_err("commit confirmation verification", e))?;
        Ok(())
    }

    /// Check or start an idempotency record in PostgreSQL `idempotency_keys`.
    pub async fn begin_idempotency(
        &self,
        principal: &AuthPrincipal,
        action_type: &str,
        idempotency_key: &str,
        request_digest: &[u8],
    ) -> CoreResult<DbIdempotencyResolution> {
        let mut tx = self.begin_ops_tx(Some(principal)).await?;
        let now = Utc::now();
        let initial_expiry = now + Duration::hours(24);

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
        .map_err(|e| db_err("insert idempotency_keys", e))?;

        if inserted.is_some() {
            tx.commit()
                .await
                .map_err(|e| db_err("commit begin idempotency", e))?;
            return Ok(DbIdempotencyResolution::ProceedNew);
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
        .map_err(|e| db_err("select idempotency_keys", e))?;

        let stored_digest: Vec<u8> = existing.get("request_digest");
        let status: String = existing.get("status");
        let expires_at: DateTime<Utc> = existing.get("expires_at");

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
            .map_err(|e| db_err("refresh expired idempotency_keys", e))?;
            tx.commit()
                .await
                .map_err(|e| db_err("commit expired idempotency refresh", e))?;
            return Ok(DbIdempotencyResolution::ProceedNew);
        }

        if stored_digest != request_digest {
            tx.commit().await.ok();
            return Ok(DbIdempotencyResolution::ConflictDigestMismatch);
        }

        if status == "terminal" {
            let http_status: i32 = existing.get::<Option<i32>, _>("http_status").unwrap_or(200);
            let response_body: Value = existing
                .get::<Option<Value>, _>("response_body")
                .unwrap_or(Value::Null);
            tx.commit().await.ok();
            return Ok(DbIdempotencyResolution::Replay {
                http_status: http_status as u16,
                response_body,
            });
        }

        tx.commit().await.ok();
        Ok(DbIdempotencyResolution::ConflictInProgress)
    }

    pub async fn complete_idempotency(
        &self,
        principal: &AuthPrincipal,
        action_type: &str,
        idempotency_key: &str,
        http_status: u16,
        response_body: &Value,
    ) -> CoreResult<()> {
        let mut tx = self.begin_ops_tx(Some(principal)).await?;
        let now = Utc::now();
        let expires_at = now + Duration::hours(24);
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
        .map_err(|e| db_err("complete idempotency_keys", e))?;
        tx.commit()
            .await
            .map_err(|e| db_err("commit complete idempotency", e))?;
        Ok(())
    }

    /// Execute the mandatory post-restore security lockdown atomically (`OPS-02`, `BR-01`):
    /// 1. Invalidate ALL active `user_sessions` (`revoked_at = now()`).
    /// 2. Invalidate ALL active `api_tokens` (`revoked_at = now()`) + bump `users.token_version`.
    /// 3. Invalidate ALL unconsumed `reauth_confirmations` (`consumed_at = now()`).
    /// 4. Freeze unconfirmed `user_account_grants` (`status = 'frozen'`, `revocation_freeze`).
    /// 5. Transition in-flight `running`/`waiting_cloud` jobs to `waiting_verification` & clear `resource_mutex_locks`.
    /// 6. Set `system_reconciliation_state.mutations_paused = true` (`reconcile_only`), blocking stale queued jobs.
    /// 7. Append `system.backup_restore_reconcile_started` audit entry.
    #[allow(clippy::too_many_arguments)]
    pub async fn post_restore_security_lockdown(
        &self,
        principal: Option<&AuthPrincipal>,
        entry_point: AuditEntryPoint,
        auth_identity_type: AuthIdentityType,
        backup_id: BackupId,
        backup_created_at: DateTime<Utc>,
        freeze_uncertain_grants: bool,
        confirmed_unrevoked_grants: Option<&HashSet<Uuid>>,
        known_revoked_grants: Option<&HashSet<Uuid>>,
    ) -> CoreResult<PostRestoreLockdownReport> {
        let mut tx = self.begin_admin_or_backup_tx(principal).await?;
        let mut report = PostRestoreLockdownReport {
            mutations_paused: true,
            ..Default::default()
        };

        // 1. Invalidate all existing user sessions.
        let sess_res = sqlx::query(
            "UPDATE user_sessions
             SET revoked_at = now(),
                 revoke_reason = COALESCE(revoke_reason, 'backup_restore_invalidation')
             WHERE revoked_at IS NULL",
        )
        .execute(&mut *tx)
        .await
        .map_err(|e| db_err("revoke all user_sessions on restore", e))?;
        report.sessions_revoked = sess_res.rows_affected();

        // 2. Invalidate all existing API tokens + bump users.token_version.
        let tok_res = sqlx::query(
            "UPDATE api_tokens
             SET revoked_at = now(),
                 revoke_reason = COALESCE(revoke_reason, 'backup_restore_invalidation')
             WHERE revoked_at IS NULL",
        )
        .execute(&mut *tx)
        .await
        .map_err(|e| db_err("revoke all api_tokens on restore", e))?;
        report.api_tokens_revoked = tok_res.rows_affected();

        let user_res = sqlx::query(
            "UPDATE users
             SET token_version = token_version + 1
             WHERE deleted_at IS NULL",
        )
        .execute(&mut *tx)
        .await
        .map_err(|e| db_err("bump users.token_version on restore", e))?;
        report.users_token_version_bumped = user_res.rows_affected();

        // 3. Invalidate all unconsumed high-risk confirmations.
        let conf_res = sqlx::query(
            "UPDATE reauth_confirmations
             SET consumed_at = now()
             WHERE consumed_at IS NULL",
        )
        .execute(&mut *tx)
        .await
        .map_err(|e| db_err("invalidate reauth_confirmations on restore", e))?;
        report.confirmations_invalidated = conf_res.rows_affected();

        // 4. Freeze accounts/grants whose revocation status cannot be confirmed against audit/snapshot.
        if let Some(revoked_ids) = known_revoked_grants {
            if !revoked_ids.is_empty() {
                let ids: Vec<Uuid> = revoked_ids.iter().copied().collect();
                let res = sqlx::query(
                    "UPDATE user_account_grants
                     SET status = 'frozen',
                         grant_version = grant_version + 1,
                         updated_at = now()
                     WHERE id = ANY($1) AND status = 'active'",
                )
                .bind(&ids)
                .execute(&mut *tx)
                .await
                .map_err(|e| db_err("freeze known revoked grants on restore", e))?;
                report.grants_frozen += res.rows_affected();
            }
        }

        if freeze_uncertain_grants {
            let active_rows = sqlx::query(
                "SELECT g.id, u.status AS user_status
                 FROM user_account_grants g
                 JOIN users u ON u.id = g.tenant_user_id
                 WHERE g.status = 'active'",
            )
            .fetch_all(&mut *tx)
            .await
            .map_err(|e| db_err("query active grants on restore", e))?;

            let mut to_freeze = Vec::new();
            for row in active_rows {
                let grant_id: Uuid = row.get("id");
                let user_status: String = row.get("user_status");
                let confirmed = user_status == "active"
                    && confirmed_unrevoked_grants.is_some_and(|set| set.contains(&grant_id));
                if !confirmed {
                    to_freeze.push(grant_id);
                }
            }

            if !to_freeze.is_empty() {
                let res = sqlx::query(
                    "UPDATE user_account_grants
                     SET status = 'frozen',
                         grant_version = grant_version + 1,
                         updated_at = now()
                     WHERE id = ANY($1) AND status = 'active'",
                )
                .bind(&to_freeze)
                .execute(&mut *tx)
                .await
                .map_err(|e| db_err("revocation_freeze on user_account_grants", e))?;
                report.grants_frozen += res.rows_affected();
            }
        }

        // 5. Park in-flight jobs into `waiting_verification` and clear pre-restore mutex locks.
        let jobs_res = sqlx::query(
            "UPDATE jobs
             SET status = 'waiting_verification',
                 lease_owner = NULL,
                 lease_expires_at = NULL,
                 step_name = 'post_restore_reconcile',
                 updated_at = now()
             WHERE status IN ('running', 'waiting_cloud')",
        )
        .execute(&mut *tx)
        .await
        .map_err(|e| db_err("park in-flight jobs on restore", e))?;
        report.jobs_moved_to_verification = jobs_res.rows_affected();

        let mutex_res = sqlx::query("DELETE FROM resource_mutex_locks")
            .execute(&mut *tx)
            .await
            .map_err(|e| db_err("clear resource_mutex_locks on restore", e))?;
        report.mutexes_cleared = mutex_res.rows_affected();

        // 6. Enforce `reconcile_only` (`mutations_paused = true`) so stale queued jobs cannot replay.
        let pause_reason = format!(
            "post_restore_reconcile_required:backup_id={}:snapshot_utc={}",
            backup_id,
            backup_created_at.to_rfc3339()
        );
        sqlx::query(
            "INSERT INTO system_reconciliation_state (
                singleton_id, mutations_paused, pause_reason, last_restore_at, updated_at
             ) VALUES (1, true, $1, now(), now())
             ON CONFLICT (singleton_id) DO UPDATE
             SET mutations_paused = true,
                 pause_reason = EXCLUDED.pause_reason,
                 last_restore_at = now(),
                 updated_at = now()",
        )
        .bind(&pause_reason)
        .execute(&mut *tx)
        .await
        .map_err(|e| db_err("set mutations_paused on restore", e))?;

        // 7. Record audit event `system.backup_restore_reconcile_started`.
        insert_audit_in_tx(
            &mut tx,
            &AuditLogEntry {
                occurred_at: Utc::now(),
                actor_user_id: principal.map(|p| p.user_id),
                beneficiary_user_id: None,
                auth_identity_type,
                source_ip: None,
                entry_point,
                cloud_account_id: None,
                region: None,
                instance_id: None,
                resource_generation: None,
                action: "system.backup_restore_reconcile_started".to_string(),
                policy_id: None,
                threshold_evidence: None,
                before_state: None,
                after_state: Some(json!({
                    "backup_id": backup_id.to_string(),
                    "backup_created_at_utc": backup_created_at.to_rfc3339(),
                    "sessions_revoked": report.sessions_revoked,
                    "api_tokens_revoked": report.api_tokens_revoked,
                    "users_token_version_bumped": report.users_token_version_bumped,
                    "confirmations_invalidated": report.confirmations_invalidated,
                    "grants_frozen": report.grants_frozen,
                    "jobs_moved_to_verification": report.jobs_moved_to_verification,
                    "mutexes_cleared": report.mutexes_cleared,
                    "mutations_paused": true,
                })),
                request_id: None,
                aws_request_id: None,
                job_id: None,
                attempt_count: 1,
                duration_ms: None,
                outcome: AuditOutcome::Succeeded,
                error_code: None,
            },
        )
        .await?;

        tx.commit()
            .await
            .map_err(|e| db_err("commit post_restore_security_lockdown", e))?;
        Ok(report)
    }

    /// Resolve a frozen grant (`status = 'frozen'`) to `active` or `revoked` during reconciliation.
    pub async fn resolve_frozen_grant(
        &self,
        principal: &AuthPrincipal,
        grant_id: GrantId,
        new_status: GrantStatus,
    ) -> CoreResult<()> {
        if !principal.role.is_super_admin() {
            return Err(CoreError::new(
                ErrorCode::Forbidden,
                "super_admin role is required to resolve frozen grants",
            ));
        }
        let target = match new_status {
            GrantStatus::Active => "active",
            GrantStatus::Revoked => "revoked",
            GrantStatus::Frozen => "frozen",
        };
        let mut tx = self.begin_ops_tx(Some(principal)).await?;
        let res = sqlx::query(
            "UPDATE user_account_grants
             SET status = $2,
                 grant_version = grant_version + 1,
                 revoked_by_user_id = CASE WHEN $2 = 'revoked' THEN $3 ELSE revoked_by_user_id END,
                 revoked_at = CASE WHEN $2 = 'revoked' THEN now() ELSE revoked_at END,
                 updated_at = now()
             WHERE id = $1 AND status = 'frozen'",
        )
        .bind(grant_id.0)
        .bind(target)
        .bind(principal.user_id.0)
        .execute(&mut *tx)
        .await
        .map_err(|e| db_err("resolve frozen grant", e))?;

        if res.rows_affected() == 0 {
            return Err(CoreError::new(
                ErrorCode::NotFound,
                "Frozen grant not found",
            ));
        }

        insert_audit_in_tx(
            &mut tx,
            &AuditLogEntry {
                occurred_at: Utc::now(),
                actor_user_id: Some(principal.user_id),
                beneficiary_user_id: None,
                auth_identity_type: principal.identity_type,
                source_ip: None,
                entry_point: entry_point_from_identity(principal.identity_type),
                cloud_account_id: None,
                region: None,
                instance_id: None,
                resource_generation: None,
                action: "system.reconcile_grant_resolved".to_string(),
                policy_id: None,
                threshold_evidence: None,
                before_state: Some(json!({"grant_id": grant_id.to_string(), "status": "frozen"})),
                after_state: Some(json!({"grant_id": grant_id.to_string(), "status": target})),
                request_id: None,
                aws_request_id: None,
                job_id: None,
                attempt_count: 1,
                duration_ms: None,
                outcome: AuditOutcome::Succeeded,
                error_code: None,
            },
        )
        .await?;

        tx.commit()
            .await
            .map_err(|e| db_err("commit resolve_frozen_grant", e))?;
        Ok(())
    }

    pub async fn list_reconcile_candidate_jobs(
        &self,
        principal: Option<&AuthPrincipal>,
        account_ids: Option<&[AccountId]>,
    ) -> CoreResult<Vec<ReconcileJobRow>> {
        let mut tx = self.begin_ops_tx(principal).await?;
        let rows = if let Some(accounts) = account_ids {
            let ids: Vec<Uuid> = accounts.iter().map(|a| a.0).collect();
            sqlx::query(
                "SELECT id, cloud_account_id, instance_id, action_type, status, step_name,
                        action_intent_written, cloud_operation_id, target_resource_generation
                 FROM jobs
                 WHERE status IN ('running', 'waiting_cloud', 'waiting_verification')
                   AND (cloud_account_id = ANY($1) OR cloud_account_id IS NULL)
                 ORDER BY created_at ASC",
            )
            .bind(&ids)
            .fetch_all(&mut *tx)
            .await
        } else {
            sqlx::query(
                "SELECT id, cloud_account_id, instance_id, action_type, status, step_name,
                        action_intent_written, cloud_operation_id, target_resource_generation
                 FROM jobs
                 WHERE status IN ('running', 'waiting_cloud', 'waiting_verification')
                 ORDER BY created_at ASC",
            )
            .fetch_all(&mut *tx)
            .await
        }
        .map_err(|e| db_err("list reconcile candidate jobs", e))?;
        tx.commit()
            .await
            .map_err(|e| db_err("commit list reconcile jobs", e))?;

        let mut out = Vec::with_capacity(rows.len());
        for row in rows {
            let status_str: String = row.get("status");
            out.push(ReconcileJobRow {
                id: JobId(row.get("id")),
                cloud_account_id: row
                    .get::<Option<Uuid>, _>("cloud_account_id")
                    .map(AccountId),
                instance_id: row.get("instance_id"),
                action_type: row.get("action_type"),
                status: parse_job_state(&status_str)?,
                step_name: row.get("step_name"),
                action_intent_written: row.get("action_intent_written"),
                cloud_operation_id: row.get("cloud_operation_id"),
                target_resource_generation: row.get("target_resource_generation"),
            });
        }
        Ok(out)
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn update_job_after_reconcile(
        &self,
        principal: Option<&AuthPrincipal>,
        job_id: JobId,
        new_status: JobState,
        step_name: Option<&str>,
        cloud_result: Option<&Value>,
        error_code: Option<&str>,
        error_message: Option<&str>,
    ) -> CoreResult<()> {
        let mut tx = self.begin_ops_tx(principal).await?;
        let status_str = job_state_to_str(new_status);
        let finished_at = if new_status.is_terminal() {
            Some(Utc::now())
        } else {
            None
        };
        sqlx::query(
            "UPDATE jobs
             SET status = $2,
                 step_name = COALESCE($3, step_name),
                 cloud_result = COALESCE($4, cloud_result),
                 last_error_code = COALESCE($5, last_error_code),
                 last_error_message = COALESCE($6, last_error_message),
                 finished_at = COALESCE($7, finished_at),
                 lease_owner = NULL,
                 lease_expires_at = NULL,
                 updated_at = now()
             WHERE id = $1",
        )
        .bind(job_id.0)
        .bind(status_str)
        .bind(step_name)
        .bind(cloud_result)
        .bind(error_code)
        .bind(error_message)
        .bind(finished_at)
        .execute(&mut *tx)
        .await
        .map_err(|e| db_err("update job after reconcile", e))?;
        tx.commit()
            .await
            .map_err(|e| db_err("commit job reconcile update", e))?;
        Ok(())
    }

    pub async fn mark_reconciled_now(
        &self,
        principal: Option<&AuthPrincipal>,
        summary: &Value,
    ) -> CoreResult<ReconciliationState> {
        let mut tx = self.begin_ops_tx(principal).await?;
        sqlx::query(
            "UPDATE system_reconciliation_state
             SET last_reconciled_at = now(),
                 updated_at = now()
             WHERE singleton_id = 1",
        )
        .execute(&mut *tx)
        .await
        .map_err(|e| db_err("update last_reconciled_at", e))?;

        insert_audit_in_tx(
            &mut tx,
            &AuditLogEntry {
                occurred_at: Utc::now(),
                actor_user_id: principal.map(|p| p.user_id),
                beneficiary_user_id: None,
                auth_identity_type: principal.map_or(AuthIdentityType::System, |p| p.identity_type),
                source_ip: None,
                entry_point: principal.map_or(AuditEntryPoint::Worker, |p| {
                    entry_point_from_identity(p.identity_type)
                }),
                cloud_account_id: None,
                region: None,
                instance_id: None,
                resource_generation: None,
                action: "system.reconcile_account_checked".to_string(),
                policy_id: None,
                threshold_evidence: None,
                before_state: None,
                after_state: Some(summary.clone()),
                request_id: None,
                aws_request_id: None,
                job_id: None,
                attempt_count: 1,
                duration_ms: None,
                outcome: AuditOutcome::Succeeded,
                error_code: None,
            },
        )
        .await?;

        tx.commit()
            .await
            .map_err(|e| db_err("commit mark_reconciled_now", e))?;
        self.get_reconciliation_state_with_principal(principal)
            .await
    }

    pub async fn is_mutations_paused(&self) -> CoreResult<bool> {
        let mut tx = self.begin_ops_tx(None).await?;
        let paused: Option<bool> = sqlx::query_scalar(
            "SELECT mutations_paused FROM system_reconciliation_state WHERE singleton_id = 1",
        )
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| db_err("check mutations_paused", e))?;
        tx.commit().await.ok();
        Ok(paused.unwrap_or(false))
    }

    /// Gate-enforced job claim helper (`BR-01`..`BR-03`): refuses to claim `queued`/`retrying`
    /// jobs while `system_reconciliation_state.mutations_paused = true` or `maintenance_mode = true`.
    pub async fn claim_next_queued_job_gated(
        &self,
        worker_id: &str,
        lease_seconds: i64,
    ) -> CoreResult<Option<JobId>> {
        if self.get_maintenance_status().await?.enabled {
            return Err(CoreError::new(
                ErrorCode::MaintenanceMode,
                "Cannot claim mutating jobs while maintenance mode is active",
            ));
        }

        let mut tx = begin_rls_tx(&self.system_pool, DbContext::worker_scope()).await?;
        let paused: bool = sqlx::query_scalar(
            "SELECT mutations_paused FROM system_reconciliation_state WHERE singleton_id = 1",
        )
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| db_err("check mutations_paused in worker claim", e))?
        .unwrap_or(false);

        if paused {
            tx.rollback().await.ok();
            return Err(CoreError::new(
                ErrorCode::ResourceConflict,
                "Mutations are paused in reconcile_only mode until post-restore reconciliation completes",
            ));
        }

        let row = sqlx::query(
            "WITH next_job AS (
                SELECT id
                FROM jobs
                WHERE status IN ('queued', 'retrying')
                  AND next_run_at <= now()
                ORDER BY priority_lane ASC, priority DESC, next_run_at ASC, created_at ASC
                FOR UPDATE SKIP LOCKED
                LIMIT 1
             )
             UPDATE jobs j
             SET status = 'running',
                 execution_version = j.execution_version + 1,
                 lease_owner = $1,
                 lease_expires_at = now() + ($2 || ' seconds')::interval,
                 heartbeat_at = now(),
                 started_at = COALESCE(j.started_at, now()),
                 updated_at = now()
             FROM next_job
             WHERE j.id = next_job.id
             RETURNING j.id",
        )
        .bind(worker_id)
        .bind(lease_seconds.max(5))
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| db_err("gated job claim", e))?;

        tx.commit()
            .await
            .map_err(|e| db_err("commit gated job claim", e))?;

        Ok(row.map(|r| JobId(r.get("id"))))
    }

    /// Sample bounded operational metrics directly from PostgreSQL (`OPS-02`).
    pub async fn sample_operational_gauges(
        &self,
        principal: Option<&AuthPrincipal>,
    ) -> CoreResult<DbOperationalGauges> {
        let mut tx = self.begin_ops_tx(principal).await?;

        let queue_row = sqlx::query(
            "SELECT count(*)::bigint AS queue_depth,
                    COALESCE(EXTRACT(EPOCH FROM (now() - MIN(created_at)))::bigint, 0) AS oldest_age
             FROM jobs
             WHERE status IN ('queued', 'retrying')",
        )
        .fetch_one(&mut *tx)
        .await
        .map_err(|e| db_err("sample job queue metrics", e))?;

        let queue_depth: i64 = queue_row.get("queue_depth");
        let oldest_job_age_seconds: i64 = queue_row.get::<i64, _>("oldest_age").max(0);

        let cov_row = sqlx::query(
            "SELECT count(*)::bigint AS monitored_instances,
                    count(*) FILTER (
                        WHERE EXISTS (
                            SELECT 1 FROM traffic_metric_buckets_300s b
                            WHERE b.instance_id = i.id
                              AND b.bucket_start >= now() - interval '15 minutes'
                        )
                    )::bigint AS covered_instances
             FROM instances i
             WHERE i.deleted_at IS NULL
               AND i.lifecycle_state IN ('creating', 'active')",
        )
        .fetch_one(&mut *tx)
        .await
        .map_err(|e| db_err("sample collector coverage", e))?;

        let monitored_instances: i64 = cov_row.get("monitored_instances");
        let covered_instances: i64 = cov_row.get("covered_instances");
        let collector_coverage_ratio = if monitored_instances == 0 {
            1.0
        } else {
            (covered_instances as f64) / (monitored_instances as f64)
        };

        let cloud_throttled_total: i64 = sqlx::query_scalar(
            "SELECT count(*)::bigint FROM cloud_api_logs WHERE throttled = true OR outcome = 'throttled'",
        )
        .fetch_one(&mut *tx)
        .await
        .map_err(|e| db_err("sample cloud_throttled_total", e))?;

        let breaker_trips_total: i64 = sqlx::query_scalar(
            "SELECT count(*)::bigint FROM circuit_breaker_locks WHERE lock_status <> 'clear'",
        )
        .fetch_one(&mut *tx)
        .await
        .map_err(|e| db_err("sample breaker_trips_total", e))?;

        let notification_failures_total: i64 = sqlx::query_scalar(
            "SELECT count(*)::bigint FROM notification_outbox WHERE status = 'failed'",
        )
        .fetch_one(&mut *tx)
        .await
        .map_err(|e| db_err("sample notification_failures_total", e))?;

        let last_backup_timestamp_seconds: i64 = sqlx::query_scalar(
            "SELECT COALESCE(EXTRACT(EPOCH FROM MAX(COALESCE(completed_at, started_at)))::bigint, 0)
             FROM backup_records
             WHERE status IN ('ready', 'verified')",
        )
        .fetch_one(&mut *tx)
        .await
        .map_err(|e| db_err("sample last_backup_timestamp_seconds", e))?;

        tx.commit()
            .await
            .map_err(|e| db_err("commit sample_operational_gauges", e))?;

        Ok(DbOperationalGauges {
            queue_depth,
            oldest_job_age_seconds,
            monitored_instances,
            covered_instances,
            collector_coverage_ratio,
            cloud_throttled_total,
            breaker_trips_total,
            notification_failures_total,
            last_backup_timestamp_seconds,
        })
    }

    pub async fn record_audit_event(
        &self,
        principal: Option<&AuthPrincipal>,
        entry: &AuditLogEntry,
    ) -> CoreResult<()> {
        let mut tx = self.begin_ops_tx(principal).await?;
        insert_audit_in_tx(&mut tx, entry).await?;
        tx.commit()
            .await
            .map_err(|e| db_err("commit audit event", e))?;
        Ok(())
    }

    pub async fn list_retention_policies(
        &self,
        principal: &AuthPrincipal,
    ) -> CoreResult<Vec<RetentionPolicyRow>> {
        let mut tx = self.begin_ops_tx(Some(principal)).await?;
        let rows = sqlx::query(
            "SELECT dataset_name, retain_days, require_billing_archive,
                    last_archived_before, last_pruned_at, updated_at
             FROM data_retention_policies
             ORDER BY dataset_name ASC",
        )
        .fetch_all(&mut *tx)
        .await
        .map_err(|e| db_err("list data_retention_policies", e))?;
        tx.commit()
            .await
            .map_err(|e| db_err("commit list retention policies", e))?;

        Ok(rows
            .into_iter()
            .map(|r| RetentionPolicyRow {
                dataset_name: r.get("dataset_name"),
                retain_days: r.get("retain_days"),
                require_billing_archive: r.get("require_billing_archive"),
                last_archived_before: r.get("last_archived_before"),
                last_pruned_at: r.get("last_pruned_at"),
                updated_at: r.get("updated_at"),
            })
            .collect())
    }

    /// Prune expired records only after verifying billing period archive completeness (`OPS-02`).
    pub async fn verify_archive_before_retention_prune(
        &self,
        dataset_name: &str,
        cutoff_utc: DateTime<Utc>,
    ) -> CoreResult<()> {
        let mut tx = begin_rls_tx(&self.system_pool, DbContext::archiver_scope()).await?;
        let row = sqlx::query(
            "SELECT require_billing_archive FROM data_retention_policies WHERE dataset_name = $1",
        )
        .bind(dataset_name)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| db_err("fetch retention policy", e))?;

        let Some(row) = row else {
            return Err(CoreError::new(
                ErrorCode::NotFound,
                format!("unknown retention dataset: {dataset_name}"),
            ));
        };

        let require_archive: bool = row.get("require_billing_archive");
        if require_archive {
            let unarchived: i64 = sqlx::query_scalar(
                "SELECT count(*)
                 FROM billing_period_archives
                 WHERE billing_period_month < date_trunc('month', $1 AT TIME ZONE 'UTC')::date
                   AND archive_status <> 'archived_verified'",
            )
            .bind(cutoff_utc)
            .fetch_one(&mut *tx)
            .await
            .map_err(|e| db_err("check billing_period_archives", e))?;

            if unarchived > 0 {
                return Err(CoreError::new(
                    ErrorCode::ResourceConflict,
                    "Cannot prune retention dataset before prior billing period archives are verified",
                ));
            }
        }
        tx.commit().await.ok();
        Ok(())
    }

    async fn get_reconciliation_state_with_principal(
        &self,
        principal: Option<&AuthPrincipal>,
    ) -> CoreResult<ReconciliationState> {
        let mut tx = self.begin_ops_tx(principal).await?;
        let state_row = sqlx::query(
            "SELECT mutations_paused, pause_reason, last_restore_at, last_reconciled_at, updated_at
             FROM system_reconciliation_state
             WHERE singleton_id = 1",
        )
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| db_err("select system_reconciliation_state", e))?;

        let frozen_grants_count: i64 = sqlx::query_scalar(
            "SELECT count(*)::bigint FROM user_account_grants WHERE status = 'frozen'",
        )
        .fetch_one(&mut *tx)
        .await
        .map_err(|e| db_err("count frozen grants", e))?;

        let unknown_jobs_count: i64 = sqlx::query_scalar(
            "SELECT count(*)::bigint FROM jobs WHERE status = 'unknown_outcome'",
        )
        .fetch_one(&mut *tx)
        .await
        .map_err(|e| db_err("count unknown_outcome jobs", e))?;

        let reconciling_countdowns_count: i64 = sqlx::query_scalar(
            "SELECT count(*)::bigint
             FROM destruction_countdowns
             WHERE status IN ('waiting_manual_verification', 'unknown_outcome_reconciling')",
        )
        .fetch_one(&mut *tx)
        .await
        .map_err(|e| db_err("count reconciling countdowns", e))?;

        tx.commit()
            .await
            .map_err(|e| db_err("commit get_reconciliation_state", e))?;

        let running = self.reconciliation_running.load(Ordering::SeqCst);
        if let Some(row) = state_row {
            Ok(ReconciliationState {
                mutations_paused: row.get("mutations_paused"),
                pause_reason: row.get("pause_reason"),
                last_restore_at: row.get("last_restore_at"),
                last_reconciled_at: row.get("last_reconciled_at"),
                reconciliation_running: running,
                frozen_grants_count,
                unknown_jobs_count,
                reconciling_countdowns_count,
                updated_at: row.get("updated_at"),
            })
        } else {
            Ok(ReconciliationState {
                mutations_paused: false,
                pause_reason: None,
                last_restore_at: None,
                last_reconciled_at: None,
                reconciliation_running: running,
                frozen_grants_count,
                unknown_jobs_count,
                reconciling_countdowns_count,
                updated_at: Utc::now(),
            })
        }
    }
}

#[async_trait]
impl BackupRepo for C09Repo {
    async fn get_reconciliation_mode(&self) -> CoreResult<SystemOperatingMode> {
        if self.get_maintenance_status().await?.enabled {
            return Ok(SystemOperatingMode::Maintenance);
        }
        if self.is_mutations_paused().await? {
            return Ok(SystemOperatingMode::ReconcileOnly);
        }
        Ok(SystemOperatingMode::Normal)
    }

    async fn list_backups(&self, principal: &AuthPrincipal) -> CoreResult<Vec<BackupRecordEntity>> {
        let (items, _, _, _) = self
            .list_backups_paginated(principal, 200, None, SortDir::Desc)
            .await?;
        Ok(items)
    }
}

#[async_trait]
impl MaintenanceAndReconciliationRepo for C09Repo {
    async fn get_maintenance_status(&self) -> CoreResult<MaintenanceStatus> {
        self.maintenance
            .read()
            .map(|g| g.clone())
            .map_err(|_| CoreError::new(ErrorCode::InternalError, "maintenance lock poisoned"))
    }

    async fn set_maintenance_mode(
        &self,
        principal: &AuthPrincipal,
        enabled: bool,
        reason: Option<&str>,
    ) -> CoreResult<MaintenanceStatus> {
        if !principal.role.is_super_admin() {
            return Err(CoreError::new(
                ErrorCode::Forbidden,
                "super_admin role is required to toggle maintenance mode",
            ));
        }

        let trimmed_reason = reason
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string);
        if let Some(ref r) = trimmed_reason {
            if r.len() > 500 {
                return Err(CoreError::new(
                    ErrorCode::ValidationError,
                    "maintenance reason must not exceed 500 characters",
                ));
            }
        }

        let now = Utc::now();
        let next = {
            let mut guard = self.maintenance.write().map_err(|_| {
                CoreError::new(ErrorCode::InternalError, "maintenance lock poisoned")
            })?;
            let prev_enabled = guard.enabled;
            guard.enabled = enabled;
            guard.reason = trimmed_reason.clone();
            if enabled {
                if !prev_enabled || guard.activated_at.is_none() {
                    guard.activated_by_user_id = Some(principal.user_id);
                    guard.activated_at = Some(now);
                }
            } else {
                guard.activated_by_user_id = None;
                guard.activated_at = None;
            }
            guard.updated_at = now;
            guard.clone()
        };

        let _ = self
            .record_audit_event(
                Some(principal),
                &AuditLogEntry {
                    occurred_at: now,
                    actor_user_id: Some(principal.user_id),
                    beneficiary_user_id: None,
                    auth_identity_type: principal.identity_type,
                    source_ip: None,
                    entry_point: entry_point_from_identity(principal.identity_type),
                    cloud_account_id: None,
                    region: None,
                    instance_id: None,
                    resource_generation: None,
                    action: "system.maintenance_mode_changed".to_string(),
                    policy_id: None,
                    threshold_evidence: None,
                    before_state: None,
                    after_state: Some(json!({
                        "enabled": next.enabled,
                        "reason": next.reason,
                    })),
                    request_id: None,
                    aws_request_id: None,
                    job_id: None,
                    attempt_count: 1,
                    duration_ms: None,
                    outcome: AuditOutcome::Succeeded,
                    error_code: None,
                },
            )
            .await;

        Ok(next)
    }

    async fn get_reconciliation_state(&self) -> CoreResult<ReconciliationState> {
        self.get_reconciliation_state_with_principal(None).await
    }

    async fn set_reconciliation_running(&self, running: bool) -> CoreResult<()> {
        self.reconciliation_running.store(running, Ordering::SeqCst);
        Ok(())
    }

    async fn resume_mutations(
        &self,
        principal: &AuthPrincipal,
        reason: Option<&str>,
    ) -> CoreResult<ReconciliationState> {
        if !principal.role.is_super_admin() {
            return Err(CoreError::new(
                ErrorCode::Forbidden,
                "super_admin role is required to resume mutations",
            ));
        }

        if self.reconciliation_running.load(Ordering::SeqCst) {
            return Err(CoreError::new(
                ErrorCode::ResourceConflict,
                "Cannot resume mutations while reconciliation sweep is still running",
            ));
        }

        let mut tx = self.begin_ops_tx(Some(principal)).await?;

        let active_uninspected: i64 = sqlx::query_scalar(
            "SELECT count(*)::bigint FROM jobs WHERE status IN ('running', 'waiting_cloud')",
        )
        .fetch_one(&mut *tx)
        .await
        .map_err(|e| db_err("check active uninspected jobs", e))?;

        if active_uninspected > 0 {
            return Err(CoreError::new(
                ErrorCode::ResourceConflict,
                "Cannot resume mutations while running or waiting_cloud jobs remain uninspected",
            ));
        }

        let state_row = sqlx::query(
            "SELECT last_restore_at, last_reconciled_at
             FROM system_reconciliation_state
             WHERE singleton_id = 1",
        )
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| db_err("check last_restore_at", e))?;

        if let Some(row) = state_row {
            let last_restore: Option<DateTime<Utc>> = row.get("last_restore_at");
            let last_reconciled: Option<DateTime<Utc>> = row.get("last_reconciled_at");
            if let Some(restored_at) = last_restore {
                let reconciled_ok = last_reconciled.is_some_and(|rec| rec >= restored_at);
                if !reconciled_ok {
                    return Err(CoreError::new(
                        ErrorCode::ResourceConflict,
                        "Read-only reconciliation must complete after restore before resuming mutations",
                    ));
                }
            }
        }

        let note = reason
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string);

        sqlx::query(
            "INSERT INTO system_reconciliation_state (
                singleton_id, mutations_paused, pause_reason, updated_at
             ) VALUES (1, false, $1, now())
             ON CONFLICT (singleton_id) DO UPDATE
             SET mutations_paused = false,
                 pause_reason = $1,
                 updated_at = now()",
        )
        .bind(note.as_deref())
        .execute(&mut *tx)
        .await
        .map_err(|e| db_err("clear mutations_paused", e))?;

        insert_audit_in_tx(
            &mut tx,
            &AuditLogEntry {
                occurred_at: Utc::now(),
                actor_user_id: Some(principal.user_id),
                beneficiary_user_id: None,
                auth_identity_type: principal.identity_type,
                source_ip: None,
                entry_point: entry_point_from_identity(principal.identity_type),
                cloud_account_id: None,
                region: None,
                instance_id: None,
                resource_generation: None,
                action: "system.reconcile_completed_normal".to_string(),
                policy_id: None,
                threshold_evidence: None,
                before_state: Some(json!({"mutations_paused": true})),
                after_state: Some(json!({"mutations_paused": false, "note": note})),
                request_id: None,
                aws_request_id: None,
                job_id: None,
                attempt_count: 1,
                duration_ms: None,
                outcome: AuditOutcome::Succeeded,
                error_code: None,
            },
        )
        .await?;

        tx.commit()
            .await
            .map_err(|e| db_err("commit resume_mutations", e))?;

        self.get_reconciliation_state_with_principal(Some(principal))
            .await
    }
}

async fn insert_audit_in_tx(
    tx: &mut Transaction<'_, Postgres>,
    entry: &AuditLogEntry,
) -> CoreResult<()> {
    sqlx::query(
        "INSERT INTO audit_logs (
            occurred_at, actor_user_id, beneficiary_user_id, auth_identity_type,
            source_ip, entry_point, cloud_account_id, region, instance_id,
            resource_generation, action, policy_id, threshold_evidence,
            before_state, after_state, request_id, aws_request_id, job_id,
            attempt_count, duration_ms, outcome, error_code
         ) VALUES (
            $1, $2, $3, $4,
            $5, $6, $7, $8, $9,
            $10, $11, $12, $13,
            $14, $15, $16, $17, $18,
            $19, $20, $21, $22
         )",
    )
    .bind(entry.occurred_at)
    .bind(entry.actor_user_id.map(|u| u.0))
    .bind(entry.beneficiary_user_id.map(|u| u.0))
    .bind(auth_identity_to_str(entry.auth_identity_type))
    .bind(entry.source_ip.map(ipnet::IpNet::from))
    .bind(audit_entry_point_to_str(entry.entry_point))
    .bind(entry.cloud_account_id.map(|a| a.0))
    .bind(&entry.region)
    .bind(entry.instance_id.map(|i| i.0))
    .bind(entry.resource_generation)
    .bind(&entry.action)
    .bind(entry.policy_id)
    .bind(&entry.threshold_evidence)
    .bind(&entry.before_state)
    .bind(&entry.after_state)
    .bind(&entry.request_id)
    .bind(&entry.aws_request_id)
    .bind(entry.job_id.map(|j| j.0))
    .bind(entry.attempt_count.max(1))
    .bind(entry.duration_ms)
    .bind(audit_outcome_to_str(entry.outcome))
    .bind(&entry.error_code)
    .execute(&mut **tx)
    .await
    .map_err(|e| db_err("insert audit_logs", e))?;
    Ok(())
}

fn row_to_backup_entity(row: &sqlx::postgres::PgRow) -> CoreResult<BackupRecordEntity> {
    let status_str: String = row.get("status");
    let sha_bytes: Vec<u8> = row.get("manifest_sha256");
    Ok(BackupRecordEntity {
        id: BackupId(row.get("id")),
        backup_type: row.get("backup_type"),
        storage_target: row.get("storage_target"),
        manifest_sha256: encode_hex(&sha_bytes),
        encryption_key_version: row.get("encryption_key_version"),
        size_bytes: row.get("size_bytes"),
        status: parse_backup_status(&status_str)?,
        started_at: row.get("started_at"),
        completed_at: row.get("completed_at"),
        verified_at: row.get("verified_at"),
        expires_at: row.get("expires_at"),
    })
}

fn row_to_backup_full(row: &sqlx::postgres::PgRow) -> CoreResult<BackupRecordRow> {
    Ok(BackupRecordRow {
        entity: row_to_backup_entity(row)?,
        pg_snapshot_id: row.get("pg_snapshot_id"),
        triggered_by_user_id: row
            .get::<Option<Uuid>, _>("triggered_by_user_id")
            .map(UserId),
        error_message: row.get("error_message"),
    })
}

fn encode_backup_cursor(started_at: DateTime<Utc>, id: Uuid) -> String {
    format!("{}:{}", started_at.timestamp_nanos_opt().unwrap_or(0), id)
}

fn decode_backup_cursor(raw: &str) -> CoreResult<(DateTime<Utc>, Uuid)> {
    let (ts_str, id_str) = raw.split_once(':').ok_or_else(|| {
        CoreError::new(ErrorCode::ValidationError, "invalid backup cursor format")
    })?;
    let nanos: i64 = ts_str.parse().map_err(|_| {
        CoreError::new(
            ErrorCode::ValidationError,
            "invalid backup cursor timestamp",
        )
    })?;
    let dt = DateTime::from_timestamp_nanos(nanos);
    let id = Uuid::parse_str(id_str)
        .map_err(|_| CoreError::new(ErrorCode::ValidationError, "invalid backup cursor id"))?;
    Ok((dt, id))
}

fn encode_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        s.push(HEX[(b >> 4) as usize] as char);
        s.push(HEX[(b & 0x0f) as usize] as char);
    }
    s
}

fn parse_backup_status(s: &str) -> CoreResult<BackupStatus> {
    match s {
        "creating" => Ok(BackupStatus::Creating),
        "ready" => Ok(BackupStatus::Ready),
        "verified" => Ok(BackupStatus::Verified),
        "failed" => Ok(BackupStatus::Failed),
        "expired" => Ok(BackupStatus::Expired),
        other => Err(CoreError::new(
            ErrorCode::DatabaseError,
            format!("unknown backup status '{other}'"),
        )),
    }
}

fn backup_status_to_str(status: BackupStatus) -> &'static str {
    match status {
        BackupStatus::Creating => "creating",
        BackupStatus::Ready => "ready",
        BackupStatus::Verified => "verified",
        BackupStatus::Failed => "failed",
        BackupStatus::Expired => "expired",
    }
}

fn parse_job_state(s: &str) -> CoreResult<JobState> {
    match s {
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
            format!("unknown job status '{other}'"),
        )),
    }
}

fn job_state_to_str(state: JobState) -> &'static str {
    match state {
        JobState::Queued => "queued",
        JobState::Running => "running",
        JobState::WaitingCloud => "waiting_cloud",
        JobState::WaitingVerification => "waiting_verification",
        JobState::Retrying => "retrying",
        JobState::Succeeded => "succeeded",
        JobState::Failed => "failed",
        JobState::Cancelled => "cancelled",
        JobState::UnknownOutcome => "unknown_outcome",
    }
}

fn auth_identity_to_str(t: AuthIdentityType) -> &'static str {
    match t {
        AuthIdentityType::Session => "session",
        AuthIdentityType::ApiToken => "api_token",
        AuthIdentityType::Cli => "cli",
        AuthIdentityType::Scheduler => "scheduler",
        AuthIdentityType::System => "system",
    }
}

fn audit_entry_point_to_str(ep: AuditEntryPoint) -> &'static str {
    match ep {
        AuditEntryPoint::Ui => "ui",
        AuditEntryPoint::ApiToken => "api_token",
        AuditEntryPoint::Scheduler => "scheduler",
        AuditEntryPoint::Worker => "worker",
        AuditEntryPoint::Cli => "cli",
    }
}

fn entry_point_from_identity(t: AuthIdentityType) -> AuditEntryPoint {
    match t {
        AuthIdentityType::Session => AuditEntryPoint::Ui,
        AuthIdentityType::ApiToken => AuditEntryPoint::ApiToken,
        AuthIdentityType::Cli => AuditEntryPoint::Cli,
        AuthIdentityType::Scheduler => AuditEntryPoint::Scheduler,
        AuthIdentityType::System => AuditEntryPoint::Worker,
    }
}

fn audit_outcome_to_str(o: AuditOutcome) -> &'static str {
    match o {
        AuditOutcome::Intent => "intent",
        AuditOutcome::Succeeded => "succeeded",
        AuditOutcome::Failed => "failed",
        AuditOutcome::Denied => "denied",
        AuditOutcome::Cancelled => "cancelled",
        AuditOutcome::UnknownOutcome => "unknown_outcome",
    }
}

fn db_err(op: &str, err: sqlx::Error) -> CoreError {
    CoreError::new(ErrorCode::DatabaseError, format!("{op}: {err}"))
}
