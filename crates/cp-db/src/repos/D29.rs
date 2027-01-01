//! Task D29: IP rotation policies, runs, batches, IP history, and DNS linkage repository (`CF-03`, `DNS-02`, `JOB-03`).
//!
//! Enforces PostgreSQL 17 Forced RLS (`cp_app` for tenant/admin HTTP operations,
//! `cp_system` with `worker` / `scheduler` scope for background rotation execution
//! and scheduled triggers), optimistic `policy_version` CAS, per-instance mutex
//! acquisition, IP history tracking, and atomic instance-IP / DNS partial-failure updates.

use crate::db::{begin_rls_tx, begin_scheduler_tx, begin_worker_tx, DbContext, DbPools};
use crate::repos::c07::C07Repo;
use crate::repos::d10::{
    DnsBindingRecord, DnsBindingSyncStateUpdate, DnsManagedRecordRow, DnsZoneGrantRecord,
    UpsertManagedRecordInput,
};
use chrono::{DateTime, NaiveTime, Utc};
use cp_core::{
    AccountId, AuditLogEntry, AuthPrincipal, AwsAccountId, CoreError, CoreResult, CredentialId,
    DnsBindingId, DnsBindingStatus, DnsPropagationStatus, DnsProviderId, DnsRecordMode,
    DnsRecordType, DnsSyncState, DnsZoneGrantId, ErrorCode, GrantStatus, InstanceEntity,
    InstanceId, InstanceLifecycleState, InstancePlatform, InstancePowerState, IpAddressType,
    IpRotationBatchId, IpRotationBatchItemId, IpRotationBatchItemStatus, IpRotationBatchStatus,
    IpRotationMode, IpRotationPhase, IpRotationPolicyId, JobId, OwnershipStatus, PageRequest,
    PaginationMeta, SortDir, UserId, UserStatus,
};
use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sqlx::postgres::PgRow;
use sqlx::{PgPool, Postgres, Row, Transaction};
use std::collections::BTreeMap;
use std::net::IpAddr;
use uuid::Uuid;

pub const DEFAULT_IP_ROTATION_POLICY_LIMIT: u32 = 50;
pub const MAX_IP_ROTATION_POLICY_LIMIT: u32 = 200;

#[derive(Clone, Debug)]
pub struct D29Repo {
    pool: PgPool,
    system_pool: Option<PgPool>,
}

impl D29Repo {
    #[must_use]
    pub fn new(pool: PgPool) -> Self {
        Self {
            pool,
            system_pool: None,
        }
    }

    #[must_use]
    pub fn with_pools(app_pool: PgPool, system_pool: PgPool) -> Self {
        Self {
            pool: app_pool,
            system_pool: Some(system_pool),
        }
    }

    #[must_use]
    pub fn from_pools(pools: &DbPools) -> Self {
        Self::with_pools(pools.app.clone(), pools.system.clone())
    }

    #[must_use]
    pub fn pool(&self) -> &PgPool {
        &self.pool
    }

    #[must_use]
    pub fn system_pool(&self) -> &PgPool {
        self.system_pool.as_ref().unwrap_or(&self.pool)
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum IpRotationPolicySortBy {
    Id,
    UpdatedAt,
}

impl IpRotationPolicySortBy {
    pub fn parse(raw: Option<&str>) -> CoreResult<Self> {
        match raw.map(str::trim).filter(|s| !s.is_empty()) {
            None | Some("id") => Ok(Self::Id),
            Some("name") | Some("updated_at") => Ok(Self::UpdatedAt),
            Some(other) => Err(CoreError::new(
                ErrorCode::ValidationError,
                format!("unsupported sort_by field: {other}"),
            )
            .with_detail("sort_by", "must be one of: id, name, updated_at")),
        }
    }

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Id => "id",
            Self::UpdatedAt => "updated_at",
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct IpRotationPolicyRecord {
    pub id: IpRotationPolicyId,
    pub instance_id: InstanceId,
    pub tenant_user_id: UserId,
    pub cloud_account_id: AccountId,
    pub resource_generation: i64,
    pub is_enabled: bool,
    pub interval_mode: IpRotationMode,
    pub interval_hours: Option<i32>,
    pub time_of_day: Option<NaiveTime>,
    pub day_of_week: Option<i16>,
    pub cron_expr: Option<String>,
    pub iana_timezone: String,
    pub maintenance_window_start: Option<NaiveTime>,
    pub maintenance_window_end: Option<NaiveTime>,
    pub cooldown_seconds: i32,
    pub daily_limit: i32,
    pub policy_version: i64,
    pub next_run_at: Option<DateTime<Utc>>,
    pub last_rotated_at: Option<DateTime<Utc>>,
    pub updated_at: DateTime<Utc>,
}

impl IpRotationPolicyRecord {
    #[must_use]
    pub fn to_entity(&self) -> cp_core::IpRotationPolicyEntity {
        cp_core::IpRotationPolicyEntity {
            id: self.id,
            instance_id: self.instance_id,
            tenant_user_id: self.tenant_user_id,
            cloud_account_id: self.cloud_account_id,
            resource_generation: self.resource_generation,
            is_enabled: self.is_enabled,
            interval_mode: self.interval_mode,
            interval_hours: self.interval_hours,
            time_of_day: self.time_of_day,
            day_of_week: self.day_of_week,
            cron_expr: self.cron_expr.clone(),
            iana_timezone: self.iana_timezone.clone(),
            maintenance_window_start: self.maintenance_window_start,
            maintenance_window_end: self.maintenance_window_end,
            cooldown_seconds: self.cooldown_seconds,
            daily_limit: self.daily_limit,
            policy_version: self.policy_version,
            next_run_at: self.next_run_at,
            last_rotated_at: self.last_rotated_at,
        }
    }
}

#[derive(Clone, Debug)]
pub struct UpsertIpRotationPolicyInput {
    pub instance_id: InstanceId,
    pub is_enabled: bool,
    pub interval_mode: IpRotationMode,
    pub interval_hours: Option<i32>,
    pub time_of_day: Option<NaiveTime>,
    pub day_of_week: Option<i16>,
    pub cron_expr: Option<String>,
    pub iana_timezone: String,
    pub maintenance_window_start: Option<NaiveTime>,
    pub maintenance_window_end: Option<NaiveTime>,
    pub cooldown_seconds: i32,
    pub daily_limit: i32,
    pub next_run_at: Option<DateTime<Utc>>,
}

#[derive(Clone, Debug, Default)]
pub struct UpdateIpRotationPolicyInput {
    pub is_enabled: Option<bool>,
    pub interval_mode: Option<IpRotationMode>,
    pub interval_hours: Option<Option<i32>>,
    pub time_of_day: Option<Option<NaiveTime>>,
    pub day_of_week: Option<Option<i16>>,
    pub cron_expr: Option<Option<String>>,
    pub iana_timezone: Option<String>,
    pub maintenance_window_start: Option<Option<NaiveTime>>,
    pub maintenance_window_end: Option<Option<NaiveTime>>,
    pub cooldown_seconds: Option<i32>,
    pub daily_limit: Option<i32>,
    pub next_run_at: Option<Option<DateTime<Utc>>>,
    pub expected_version: Option<i64>,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum IpHistorySortBy {
    StartedAt,
}

impl IpHistorySortBy {
    pub fn parse(raw: Option<&str>) -> CoreResult<Self> {
        match raw.map(str::trim).filter(|s| !s.is_empty()) {
            None | Some("started_at") => Ok(Self::StartedAt),
            Some(other) => Err(CoreError::new(
                ErrorCode::ValidationError,
                format!("unsupported sort_by field for ip-history: {other}"),
            )
            .with_detail("sort_by", "must be one of: started_at")),
        }
    }

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::StartedAt => "started_at",
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct InstanceIpHistoryListItem {
    pub history: InstanceIpHistoryRecord,
    pub run_phase: Option<IpRotationPhase>,
    pub dns_sync_status: Option<String>,
    pub started_at: DateTime<Utc>,
    pub finished_at: Option<DateTime<Utc>>,
}

#[derive(Clone, Debug)]
pub struct RotationJobState {
    pub id: JobId,
    pub status: String,
    pub step_name: String,
    pub action_intent_written: bool,
    pub checkpoint: Value,
    pub cloud_operation_id: Option<String>,
    pub started_at: Option<DateTime<Utc>>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct InstanceIpHistoryRecord {
    pub id: Uuid,
    pub instance_id: InstanceId,
    pub tenant_user_id: UserId,
    pub cloud_account_id: AccountId,
    pub resource_generation: i64,
    pub job_id: Option<JobId>,
    pub actor_user_id: Option<UserId>,
    pub old_public_ipv4: Option<IpAddr>,
    pub new_public_ipv4: Option<IpAddr>,
    pub old_ipv6_addresses: Vec<IpAddr>,
    pub new_ipv6_addresses: Vec<IpAddr>,
    pub change_reason: String,
    pub ip_changed: bool,
    pub observed_at: DateTime<Utc>,
}

#[derive(Clone, Debug)]
pub struct RecordIpHistoryInput {
    pub instance_id: InstanceId,
    pub tenant_user_id: UserId,
    pub cloud_account_id: AccountId,
    pub resource_generation: i64,
    pub job_id: Option<JobId>,
    pub actor_user_id: Option<UserId>,
    pub old_public_ipv4: Option<IpAddr>,
    pub new_public_ipv4: Option<IpAddr>,
    pub old_ipv6_addresses: Vec<IpAddr>,
    pub new_ipv6_addresses: Vec<IpAddr>,
    pub change_reason: String,
    pub ip_changed: bool,
    pub observed_at: DateTime<Utc>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct IpRotationRunRecord {
    pub id: Uuid,
    pub job_id: JobId,
    pub instance_id: InstanceId,
    pub tenant_user_id: UserId,
    pub cloud_account_id: AccountId,
    pub resource_generation: i64,
    pub actor_user_id: Option<UserId>,
    pub trigger_reason: String,
    pub phase: IpRotationPhase,
    pub old_power_state: InstancePowerState,
    pub old_public_ipv4: Option<IpAddr>,
    pub new_public_ipv4: Option<IpAddr>,
    pub ip_changed: Option<bool>,
    pub dns_sync_status: Option<String>,
    pub started_at: DateTime<Utc>,
    pub finished_at: Option<DateTime<Utc>>,
    pub error_message: Option<String>,
}

#[derive(Clone, Debug)]
pub struct CreateIpRotationRunInput {
    pub job_id: JobId,
    pub instance_id: InstanceId,
    pub tenant_user_id: UserId,
    pub cloud_account_id: AccountId,
    pub resource_generation: i64,
    pub actor_user_id: Option<UserId>,
    pub trigger_reason: String,
    pub phase: IpRotationPhase,
    pub old_power_state: InstancePowerState,
    pub old_public_ipv4: Option<IpAddr>,
    pub started_at: DateTime<Utc>,
}

#[derive(Clone, Debug)]
pub struct UpdateIpRotationRunInput {
    pub phase: IpRotationPhase,
    pub new_public_ipv4: Option<Option<IpAddr>>,
    pub ip_changed: Option<bool>,
    pub dns_sync_status: Option<Option<String>>,
    pub finished_at: Option<Option<DateTime<Utc>>>,
    pub error_message: Option<Option<String>>,
}

impl Default for UpdateIpRotationRunInput {
    fn default() -> Self {
        Self {
            phase: IpRotationPhase::Precheck,
            new_public_ipv4: None,
            ip_changed: None,
            dns_sync_status: None,
            finished_at: None,
            error_message: None,
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct IpRotationBatchRecord {
    pub id: IpRotationBatchId,
    pub external_id: Uuid,
    pub tenant_user_id: UserId,
    pub actor_user_id: UserId,
    pub status: IpRotationBatchStatus,
    pub total_items: i32,
    pub current_sequence_no: i32,
    pub cooldown_between_items_sec: i32,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct IpRotationBatchItemRecord {
    pub id: IpRotationBatchItemId,
    pub batch_id: IpRotationBatchId,
    pub tenant_user_id: UserId,
    pub cloud_account_id: AccountId,
    pub instance_id: InstanceId,
    pub resource_generation: i64,
    pub sequence_no: i32,
    pub job_id: Option<JobId>,
    pub status: IpRotationBatchItemStatus,
    pub started_at: Option<DateTime<Utc>>,
    pub finished_at: Option<DateTime<Utc>>,
    pub error_message: Option<String>,
}

#[derive(Clone, Debug)]
pub struct RotationPreflightContext {
    pub instance: InstanceEntity,
    pub deleted_at: Option<DateTime<Utc>>,
    pub account_enabled: bool,
    pub credential_id: Option<CredentialId>,
    pub credential_version: Option<i64>,
    pub credential_active: bool,
    pub owner_user_status: Option<UserStatus>,
    pub owner_expires_at: Option<DateTime<Utc>>,
    pub owner_grant_active: bool,
    pub owner_grant_actions: Vec<String>,
    pub has_active_breaker_lock: bool,
    pub has_active_manual_stop_lock: bool,
    pub has_active_maintenance_lock: bool,
    pub has_unknown_job: bool,
    pub active_account_region_rotations: i64,
    pub policy: Option<IpRotationPolicyRecord>,
    pub last_rotated_at: Option<DateTime<Utc>>,
    pub rotations_today_utc: i64,
    pub user_daily_rotations_limit: Option<i32>,
    pub user_daily_rotations_used: i32,
    pub recent_ipv4s: Vec<IpAddr>,
    pub linked_dns_bindings_count: i64,
}

#[derive(Clone, Debug)]
pub struct LinkedDnsBindingForRotation {
    pub binding: DnsBindingRecord,
    pub zone_enabled: bool,
    pub zone_allowed_suffixes: Vec<String>,
    pub zone_max_records: Option<i32>,
    pub grant: DnsZoneGrantRecord,
    pub managed_records: Vec<DnsManagedRecordRow>,
}

impl D29Repo {
    pub async fn list_policies(
        &self,
        principal: &AuthPrincipal,
        instance_id_filter: Option<InstanceId>,
        page: &PageRequest,
    ) -> CoreResult<(Vec<IpRotationPolicyRecord>, PaginationMeta)> {
        let limit = page.limit.clamp(1, MAX_IP_ROTATION_POLICY_LIMIT);
        let sort_by = IpRotationPolicySortBy::parse(page.sort_by.as_deref())?;
        let sort_dir = page.sort_dir.unwrap_or(SortDir::Asc);
        let offset = parse_offset_cursor(page.cursor.as_deref())?;

        let mut tx = begin_rls_tx(&self.pool, DbContext::for_principal(principal)).await?;

        let total_count: i64 = sqlx::query_scalar(
            r#"
            SELECT COUNT(*)
            FROM ip_rotation_policies
            WHERE ($1::uuid IS NULL OR instance_id = $1)
            "#,
        )
        .bind(instance_id_filter.map(|i| i.0))
        .fetch_one(&mut *tx)
        .await
        .map_err(|e| map_db_err("count ip_rotation_policies", e))?;

        let dir_sql = match sort_dir {
            SortDir::Asc => "ASC",
            SortDir::Desc => "DESC",
        };
        let order_sql = match sort_by {
            IpRotationPolicySortBy::Id => format!("id {dir_sql}"),
            IpRotationPolicySortBy::UpdatedAt => format!("updated_at {dir_sql}, id {dir_sql}"),
        };

        let sql = format!(
            r#"
            SELECT id, instance_id, tenant_user_id, cloud_account_id, resource_generation,
                   is_enabled, interval_mode, interval_hours, time_of_day, day_of_week,
                   cron_expr, iana_timezone, maintenance_window_start, maintenance_window_end,
                   cooldown_seconds, daily_limit, policy_version, next_run_at, last_rotated_at,
                   updated_at
            FROM ip_rotation_policies
            WHERE ($1::uuid IS NULL OR instance_id = $1)
            ORDER BY {order_sql}
            LIMIT $2 OFFSET $3
            "#
        );

        let rows = sqlx::query(sqlx::AssertSqlSafe(sql))
            .bind(instance_id_filter.map(|i| i.0))
            .bind(i64::from(limit) + 1)
            .bind(offset)
            .fetch_all(&mut *tx)
            .await
            .map_err(|e| map_db_err("list ip_rotation_policies", e))?;

        let has_more = rows.len() > limit as usize;
        let take_count = rows.len().min(limit as usize);
        let mut items = Vec::with_capacity(take_count);
        for row in rows.into_iter().take(take_count) {
            items.push(decode_policy_row(&row)?);
        }

        tx.commit()
            .await
            .map_err(|e| map_db_err("commit list_policies", e))?;

        let next_cursor = if has_more {
            Some((offset + i64::try_from(take_count).unwrap_or(0)).to_string())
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
                sort_by: sort_by.as_str().to_string(),
                sort_dir,
            },
        ))
    }

    pub async fn get_policy(
        &self,
        principal: &AuthPrincipal,
        id: IpRotationPolicyId,
    ) -> CoreResult<Option<IpRotationPolicyRecord>> {
        let mut tx = begin_rls_tx(&self.pool, DbContext::for_principal(principal)).await?;
        let row = sqlx::query(
            r#"
            SELECT id, instance_id, tenant_user_id, cloud_account_id, resource_generation,
                   is_enabled, interval_mode, interval_hours, time_of_day, day_of_week,
                   cron_expr, iana_timezone, maintenance_window_start, maintenance_window_end,
                   cooldown_seconds, daily_limit, policy_version, next_run_at, last_rotated_at,
                   updated_at
            FROM ip_rotation_policies
            WHERE id = $1
            "#,
        )
        .bind(id.0)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| map_db_err("get_policy", e))?;

        let rec = row.as_ref().map(decode_policy_row).transpose()?;
        tx.commit()
            .await
            .map_err(|e| map_db_err("commit get_policy", e))?;
        Ok(rec)
    }

    pub async fn get_policy_by_instance(
        &self,
        principal: &AuthPrincipal,
        instance_id: InstanceId,
    ) -> CoreResult<Option<IpRotationPolicyRecord>> {
        let mut tx = begin_rls_tx(&self.pool, DbContext::for_principal(principal)).await?;
        let row = sqlx::query(
            r#"
            SELECT id, instance_id, tenant_user_id, cloud_account_id, resource_generation,
                   is_enabled, interval_mode, interval_hours, time_of_day, day_of_week,
                   cron_expr, iana_timezone, maintenance_window_start, maintenance_window_end,
                   cooldown_seconds, daily_limit, policy_version, next_run_at, last_rotated_at,
                   updated_at
            FROM ip_rotation_policies
            WHERE instance_id = $1
            "#,
        )
        .bind(instance_id.0)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| map_db_err("get_policy_by_instance", e))?;

        let rec = row.as_ref().map(decode_policy_row).transpose()?;
        tx.commit()
            .await
            .map_err(|e| map_db_err("commit get_policy_by_instance", e))?;
        Ok(rec)
    }

    /// Atomically create or update IP rotation policies for one or more instances under Forced RLS.
    ///
    /// Rejects the entire batch if any target instance is missing/cross-tenant (`404`),
    /// unassigned/non-active (`409`), or missing `rotate_ip` grant (`403`).
    pub async fn upsert_policies_atomic(
        &self,
        principal: &AuthPrincipal,
        inputs: &[UpsertIpRotationPolicyInput],
    ) -> CoreResult<Vec<IpRotationPolicyRecord>> {
        if inputs.is_empty() {
            return Err(CoreError::new(
                ErrorCode::ValidationError,
                "at least one target instance is required",
            ));
        }

        let mut tx = begin_rls_tx(&self.pool, DbContext::for_principal(principal)).await?;
        let mut created = Vec::with_capacity(inputs.len());

        for inp in inputs {
            let inst_row = sqlx::query(
                r#"
                SELECT id, tenant_user_id, cloud_account_id, resource_generation,
                       lifecycle_state, ownership_status, monitoring_excluded, deleted_at
                FROM instances
                WHERE id = $1 AND deleted_at IS NULL
                FOR UPDATE
                "#,
            )
            .bind(inp.instance_id.0)
            .fetch_optional(&mut *tx)
            .await
            .map_err(|e| map_db_err("load instance for ip_rotation_policy", e))?
            .ok_or_else(|| CoreError::new(ErrorCode::NotFound, "target instance not found"))?;

            let tenant_user_id: Option<Uuid> = inst_row
                .try_get("tenant_user_id")
                .map_err(|e| map_db_err("tenant_user_id", e))?;
            let cloud_account_id: Uuid = inst_row
                .try_get("cloud_account_id")
                .map_err(|e| map_db_err("cloud_account_id", e))?;
            let resource_generation: i64 = inst_row
                .try_get("resource_generation")
                .map_err(|e| map_db_err("resource_generation", e))?;
            let lifecycle_state: String = inst_row
                .try_get("lifecycle_state")
                .map_err(|e| map_db_err("lifecycle_state", e))?;
            let ownership_status: String = inst_row
                .try_get("ownership_status")
                .map_err(|e| map_db_err("ownership_status", e))?;
            let monitoring_excluded: bool = inst_row
                .try_get("monitoring_excluded")
                .map_err(|e| map_db_err("monitoring_excluded", e))?;

            let Some(owner_uid) = tenant_user_id else {
                return Err(CoreError::new(
                    ErrorCode::ResourceConflict,
                    "unassigned instance cannot attach an IP rotation policy",
                ));
            };

            if ownership_status == "unassigned"
                || ownership_status == "transferred_out"
                || monitoring_excluded
                || lifecycle_state != "active"
            {
                return Err(CoreError::new(
                    ErrorCode::ResourceConflict,
                    format!(
                        "instance {} cannot accept IP rotation policy in lifecycle '{lifecycle_state}'",
                        inp.instance_id.0
                    ),
                ));
            }

            if !principal.role.is_super_admin() {
                if owner_uid != principal.user_id.0 {
                    return Err(CoreError::new(
                        ErrorCode::NotFound,
                        "target instance not found",
                    ));
                }
                assert_rotate_ip_grant_in_tx(&mut tx, principal, cloud_account_id).await?;
            }

            let row = sqlx::query(
                r#"
                INSERT INTO ip_rotation_policies (
                    instance_id, tenant_user_id, cloud_account_id, resource_generation,
                    is_enabled, interval_mode, interval_hours, time_of_day, day_of_week,
                    cron_expr, iana_timezone, maintenance_window_start, maintenance_window_end,
                    cooldown_seconds, daily_limit, next_run_at
                )
                VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16)
                ON CONFLICT (instance_id) DO UPDATE SET
                    tenant_user_id = EXCLUDED.tenant_user_id,
                    cloud_account_id = EXCLUDED.cloud_account_id,
                    resource_generation = EXCLUDED.resource_generation,
                    is_enabled = EXCLUDED.is_enabled,
                    interval_mode = EXCLUDED.interval_mode,
                    interval_hours = EXCLUDED.interval_hours,
                    time_of_day = EXCLUDED.time_of_day,
                    day_of_week = EXCLUDED.day_of_week,
                    cron_expr = EXCLUDED.cron_expr,
                    iana_timezone = EXCLUDED.iana_timezone,
                    maintenance_window_start = EXCLUDED.maintenance_window_start,
                    maintenance_window_end = EXCLUDED.maintenance_window_end,
                    cooldown_seconds = EXCLUDED.cooldown_seconds,
                    daily_limit = EXCLUDED.daily_limit,
                    next_run_at = EXCLUDED.next_run_at,
                    policy_version = ip_rotation_policies.policy_version + 1,
                    updated_at = now()
                RETURNING id, instance_id, tenant_user_id, cloud_account_id, resource_generation,
                          is_enabled, interval_mode, interval_hours, time_of_day, day_of_week,
                          cron_expr, iana_timezone, maintenance_window_start, maintenance_window_end,
                          cooldown_seconds, daily_limit, policy_version, next_run_at, last_rotated_at,
                          updated_at
                "#,
            )
            .bind(inp.instance_id.0)
            .bind(owner_uid)
            .bind(cloud_account_id)
            .bind(resource_generation)
            .bind(inp.is_enabled)
            .bind(rotation_mode_to_db(inp.interval_mode))
            .bind(inp.interval_hours)
            .bind(inp.time_of_day)
            .bind(inp.day_of_week)
            .bind(inp.cron_expr.as_deref())
            .bind(&inp.iana_timezone)
            .bind(inp.maintenance_window_start)
            .bind(inp.maintenance_window_end)
            .bind(inp.cooldown_seconds)
            .bind(inp.daily_limit)
            .bind(inp.next_run_at)
            .fetch_one(&mut *tx)
            .await
            .map_err(|e| map_db_err("upsert ip_rotation_policy", e))?;

            created.push(decode_policy_row(&row)?);
        }

        tx.commit()
            .await
            .map_err(|e| map_db_err("commit upsert_policies_atomic", e))?;
        Ok(created)
    }

    pub async fn update_policy(
        &self,
        principal: &AuthPrincipal,
        id: IpRotationPolicyId,
        input: UpdateIpRotationPolicyInput,
    ) -> CoreResult<Option<IpRotationPolicyRecord>> {
        let mut tx = begin_rls_tx(&self.pool, DbContext::for_principal(principal)).await?;

        let existing_row = sqlx::query(
            r#"
            SELECT id, instance_id, tenant_user_id, cloud_account_id, resource_generation,
                   is_enabled, interval_mode, interval_hours, time_of_day, day_of_week,
                   cron_expr, iana_timezone, maintenance_window_start, maintenance_window_end,
                   cooldown_seconds, daily_limit, policy_version, next_run_at, last_rotated_at,
                   updated_at
            FROM ip_rotation_policies
            WHERE id = $1
            FOR UPDATE
            "#,
        )
        .bind(id.0)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| map_db_err("lock ip_rotation_policy", e))?;

        let Some(existing_row) = existing_row else {
            tx.rollback().await.ok();
            return Ok(None);
        };
        let existing = decode_policy_row(&existing_row)?;

        if !principal.role.is_super_admin() {
            if existing.tenant_user_id != principal.user_id {
                tx.rollback().await.ok();
                return Ok(None);
            }
            assert_rotate_ip_grant_in_tx(&mut tx, principal, existing.cloud_account_id.0).await?;
        }

        if let Some(exp_ver) = input.expected_version {
            if existing.policy_version != exp_ver {
                tx.rollback().await.ok();
                return Err(CoreError::new(
                    ErrorCode::ResourceConflict,
                    format!(
                        "policy_version mismatch: expected {exp_ver}, found {}",
                        existing.policy_version
                    ),
                )
                .with_detail("policy_version", "VERSION_CONFLICT"));
            }
        }

        let is_enabled = input.is_enabled.unwrap_or(existing.is_enabled);
        let interval_mode = input.interval_mode.unwrap_or(existing.interval_mode);
        let interval_hours = input.interval_hours.unwrap_or(existing.interval_hours);
        let time_of_day = input.time_of_day.unwrap_or(existing.time_of_day);
        let day_of_week = input.day_of_week.unwrap_or(existing.day_of_week);
        let cron_expr = input.cron_expr.unwrap_or(existing.cron_expr);
        let iana_timezone = input.iana_timezone.unwrap_or(existing.iana_timezone);
        let mw_start = input
            .maintenance_window_start
            .unwrap_or(existing.maintenance_window_start);
        let mw_end = input
            .maintenance_window_end
            .unwrap_or(existing.maintenance_window_end);
        let cooldown_seconds = input.cooldown_seconds.unwrap_or(existing.cooldown_seconds);
        let daily_limit = input.daily_limit.unwrap_or(existing.daily_limit);
        let next_run_at = input.next_run_at.unwrap_or(existing.next_run_at);

        let row = sqlx::query(
            r#"
            UPDATE ip_rotation_policies
            SET is_enabled = $2,
                interval_mode = $3,
                interval_hours = $4,
                time_of_day = $5,
                day_of_week = $6,
                cron_expr = $7,
                iana_timezone = $8,
                maintenance_window_start = $9,
                maintenance_window_end = $10,
                cooldown_seconds = $11,
                daily_limit = $12,
                next_run_at = $13,
                policy_version = policy_version + 1,
                updated_at = now()
            WHERE id = $1
            RETURNING id, instance_id, tenant_user_id, cloud_account_id, resource_generation,
                      is_enabled, interval_mode, interval_hours, time_of_day, day_of_week,
                      cron_expr, iana_timezone, maintenance_window_start, maintenance_window_end,
                      cooldown_seconds, daily_limit, policy_version, next_run_at, last_rotated_at,
                      updated_at
            "#,
        )
        .bind(id.0)
        .bind(is_enabled)
        .bind(rotation_mode_to_db(interval_mode))
        .bind(interval_hours)
        .bind(time_of_day)
        .bind(day_of_week)
        .bind(cron_expr.as_deref())
        .bind(&iana_timezone)
        .bind(mw_start)
        .bind(mw_end)
        .bind(cooldown_seconds)
        .bind(daily_limit)
        .bind(next_run_at)
        .fetch_one(&mut *tx)
        .await
        .map_err(|e| map_db_err("update ip_rotation_policy", e))?;

        let updated = decode_policy_row(&row)?;
        tx.commit()
            .await
            .map_err(|e| map_db_err("commit update_policy", e))?;
        Ok(Some(updated))
    }

    pub async fn delete_policy(
        &self,
        principal: &AuthPrincipal,
        id: IpRotationPolicyId,
    ) -> CoreResult<bool> {
        let mut tx = begin_rls_tx(&self.pool, DbContext::for_principal(principal)).await?;
        let existing = sqlx::query(
            r#"
            SELECT tenant_user_id, cloud_account_id
            FROM ip_rotation_policies
            WHERE id = $1
            FOR UPDATE
            "#,
        )
        .bind(id.0)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| map_db_err("lock policy for delete", e))?;

        let Some(existing) = existing else {
            tx.rollback().await.ok();
            return Ok(false);
        };

        let owner_uid: Uuid = existing
            .try_get("tenant_user_id")
            .map_err(|e| map_db_err("tenant_user_id", e))?;
        let cloud_account_id: Uuid = existing
            .try_get("cloud_account_id")
            .map_err(|e| map_db_err("cloud_account_id", e))?;

        if !principal.role.is_super_admin() {
            if owner_uid != principal.user_id.0 {
                tx.rollback().await.ok();
                return Ok(false);
            }
            assert_rotate_ip_grant_in_tx(&mut tx, principal, cloud_account_id).await?;
        }

        let res = sqlx::query(
            r#"
            DELETE FROM ip_rotation_policies
            WHERE id = $1
            "#,
        )
        .bind(id.0)
        .execute(&mut *tx)
        .await
        .map_err(|e| map_db_err("delete_policy", e))?;
        tx.commit()
            .await
            .map_err(|e| map_db_err("commit delete_policy", e))?;
        Ok(res.rows_affected() > 0)
    }

    pub async fn list_due_policies_worker(
        &self,
        now: DateTime<Utc>,
        limit: u32,
    ) -> CoreResult<Vec<IpRotationPolicyRecord>> {
        let mut tx = begin_scheduler_tx(self.system_pool()).await?;
        let rows = sqlx::query(
            r#"
            SELECT id, instance_id, tenant_user_id, cloud_account_id, resource_generation,
                   is_enabled, interval_mode, interval_hours, time_of_day, day_of_week,
                   cron_expr, iana_timezone, maintenance_window_start, maintenance_window_end,
                   cooldown_seconds, daily_limit, policy_version, next_run_at, last_rotated_at,
                   updated_at
            FROM ip_rotation_policies
            WHERE is_enabled = true
              AND next_run_at IS NOT NULL
              AND next_run_at <= $1
            ORDER BY next_run_at ASC, id ASC
            LIMIT $2
            FOR UPDATE SKIP LOCKED
            "#,
        )
        .bind(now)
        .bind(i64::from(limit.clamp(1, 200)))
        .fetch_all(&mut *tx)
        .await
        .map_err(|e| map_db_err("list_due_policies_worker", e))?;

        let mut items = Vec::with_capacity(rows.len());
        for row in &rows {
            items.push(decode_policy_row(row)?);
        }
        tx.commit()
            .await
            .map_err(|e| map_db_err("commit list_due_policies_worker", e))?;
        Ok(items)
    }

    pub async fn update_policy_schedule_after_run_worker(
        &self,
        policy_id: IpRotationPolicyId,
        next_run_at: Option<DateTime<Utc>>,
        last_rotated_at: Option<DateTime<Utc>>,
    ) -> CoreResult<()> {
        let mut tx = begin_scheduler_tx(self.system_pool()).await?;
        sqlx::query(
            r#"
            UPDATE ip_rotation_policies
            SET next_run_at = $2,
                last_rotated_at = COALESCE($3, last_rotated_at),
                updated_at = now()
            WHERE id = $1
            "#,
        )
        .bind(policy_id.0)
        .bind(next_run_at)
        .bind(last_rotated_at)
        .execute(&mut *tx)
        .await
        .map_err(|e| map_db_err("update_policy_schedule_after_run_worker", e))?;
        tx.commit()
            .await
            .map_err(|e| map_db_err("commit update_policy_schedule_after_run_worker", e))?;
        Ok(())
    }

    pub async fn list_instance_ip_history(
        &self,
        principal: &AuthPrincipal,
        instance_id: InstanceId,
        limit: u32,
    ) -> CoreResult<Vec<InstanceIpHistoryRecord>> {
        let mut tx = begin_rls_tx(&self.pool, DbContext::for_principal(principal)).await?;
        let rows = sqlx::query(
            r#"
            SELECT id, instance_id, tenant_user_id, cloud_account_id, resource_generation,
                   job_id, actor_user_id,
                   host(old_public_ipv4) AS old_public_ipv4,
                   host(new_public_ipv4) AS new_public_ipv4,
                   ARRAY(SELECT host(x) FROM unnest(old_ipv6_addresses) AS x) AS old_ipv6_addresses,
                   ARRAY(SELECT host(x) FROM unnest(new_ipv6_addresses) AS x) AS new_ipv6_addresses,
                   change_reason, ip_changed, observed_at
            FROM instance_ip_history
            WHERE instance_id = $1
            ORDER BY observed_at DESC, id DESC
            LIMIT $2
            "#,
        )
        .bind(instance_id.0)
        .bind(i64::from(limit.clamp(1, 200)))
        .fetch_all(&mut *tx)
        .await
        .map_err(|e| map_db_err("list_instance_ip_history", e))?;

        let mut items = Vec::with_capacity(rows.len());
        for row in &rows {
            items.push(decode_ip_history_row(row)?);
        }
        tx.commit()
            .await
            .map_err(|e| map_db_err("commit list_instance_ip_history", e))?;
        Ok(items)
    }

    pub async fn list_instance_ip_history_page(
        &self,
        principal: &AuthPrincipal,
        instance_id: InstanceId,
        sort_by: IpHistorySortBy,
        page: &PageRequest,
    ) -> CoreResult<(Vec<InstanceIpHistoryListItem>, PaginationMeta)> {
        let limit = page.limit.clamp(1, 200);
        let offset = page
            .cursor
            .as_deref()
            .and_then(|c| c.parse::<i64>().ok())
            .unwrap_or(0)
            .max(0);
        let sort_dir = page.sort_dir.unwrap_or(SortDir::Desc);

        let mut tx = begin_rls_tx(&self.pool, DbContext::for_principal(principal)).await?;

        let total_count: i64 = sqlx::query_scalar(
            r#"
            SELECT COUNT(*)
            FROM instance_ip_history
            WHERE instance_id = $1
            "#,
        )
        .bind(instance_id.0)
        .fetch_one(&mut *tx)
        .await
        .map_err(|e| map_db_err("count instance_ip_history", e))?;

        let dir_sql = match sort_dir {
            SortDir::Asc => "ASC",
            SortDir::Desc => "DESC",
        };
        let order_sql = match sort_by {
            IpHistorySortBy::StartedAt => {
                format!("COALESCE(r.started_at, h.observed_at) {dir_sql}, h.id {dir_sql}")
            }
        };

        let sql = format!(
            r#"
            SELECT h.id, h.instance_id, h.tenant_user_id, h.cloud_account_id, h.resource_generation,
                   h.job_id, h.actor_user_id,
                   host(h.old_public_ipv4) AS old_public_ipv4,
                   host(h.new_public_ipv4) AS new_public_ipv4,
                   ARRAY(SELECT host(x) FROM unnest(h.old_ipv6_addresses) AS x) AS old_ipv6_addresses,
                   ARRAY(SELECT host(x) FROM unnest(h.new_ipv6_addresses) AS x) AS new_ipv6_addresses,
                   h.change_reason, h.ip_changed, h.observed_at,
                   r.phase AS run_phase,
                   r.dns_sync_status AS dns_sync_status,
                   COALESCE(r.started_at, h.observed_at) AS started_at,
                   COALESCE(r.finished_at, h.observed_at) AS finished_at
            FROM instance_ip_history h
            LEFT JOIN ip_rotation_runs r
              ON r.job_id = h.job_id AND r.instance_id = h.instance_id
            WHERE h.instance_id = $1
            ORDER BY {order_sql}
            LIMIT $2 OFFSET $3
            "#
        );

        let rows = sqlx::query(sqlx::AssertSqlSafe(sql))
            .bind(instance_id.0)
            .bind(i64::from(limit) + 1)
            .bind(offset)
            .fetch_all(&mut *tx)
            .await
            .map_err(|e| map_db_err("list_instance_ip_history_page", e))?;

        let has_more = rows.len() > limit as usize;
        let take_count = rows.len().min(limit as usize);
        let mut items = Vec::with_capacity(take_count);
        for row in rows.into_iter().take(take_count) {
            let history = decode_ip_history_row(&row)?;
            let run_phase_raw: Option<String> = row
                .try_get("run_phase")
                .map_err(|e| map_db_err("run_phase", e))?;
            let run_phase = run_phase_raw
                .as_deref()
                .map(parse_rotation_phase)
                .transpose()?;
            let dns_sync_status: Option<String> = row
                .try_get("dns_sync_status")
                .map_err(|e| map_db_err("dns_sync_status", e))?;
            let started_at: DateTime<Utc> = row
                .try_get("started_at")
                .map_err(|e| map_db_err("started_at", e))?;
            let finished_at: Option<DateTime<Utc>> = row
                .try_get("finished_at")
                .map_err(|e| map_db_err("finished_at", e))?;
            items.push(InstanceIpHistoryListItem {
                history,
                run_phase,
                dns_sync_status,
                started_at,
                finished_at,
            });
        }

        tx.commit()
            .await
            .map_err(|e| map_db_err("commit list_instance_ip_history_page", e))?;

        let next_cursor = if has_more {
            Some((offset + i64::try_from(take_count).unwrap_or(0)).to_string())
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
                sort_by: sort_by.as_str().to_string(),
                sort_dir,
            },
        ))
    }

    pub async fn list_recent_ipv4s_worker(
        &self,
        instance_id: InstanceId,
        limit: u32,
    ) -> CoreResult<Vec<IpAddr>> {
        let mut tx = begin_worker_tx(self.system_pool()).await?;
        let rows = sqlx::query(
            r#"
            SELECT host(old_public_ipv4) AS old_ip, host(new_public_ipv4) AS new_ip
            FROM instance_ip_history
            WHERE instance_id = $1
            ORDER BY observed_at DESC, id DESC
            LIMIT $2
            "#,
        )
        .bind(instance_id.0)
        .bind(i64::from(limit.clamp(1, 100)))
        .fetch_all(&mut *tx)
        .await
        .map_err(|e| map_db_err("list_recent_ipv4s_worker", e))?;

        let mut ips = Vec::new();
        for row in rows {
            if let Ok(Some(s)) = row.try_get::<Option<String>, _>("new_ip") {
                if let Ok(ip) = s.parse::<IpAddr>() {
                    if !ips.contains(&ip) {
                        ips.push(ip);
                    }
                }
            }
            if let Ok(Some(s)) = row.try_get::<Option<String>, _>("old_ip") {
                if let Ok(ip) = s.parse::<IpAddr>() {
                    if !ips.contains(&ip) {
                        ips.push(ip);
                    }
                }
            }
        }
        tx.commit()
            .await
            .map_err(|e| map_db_err("commit list_recent_ipv4s_worker", e))?;
        Ok(ips)
    }

    pub async fn record_ip_history_worker(
        &self,
        input: &RecordIpHistoryInput,
    ) -> CoreResult<InstanceIpHistoryRecord> {
        let mut tx = begin_worker_tx(self.system_pool()).await?;
        let rec = insert_ip_history_in_tx(&mut tx, input).await?;
        tx.commit()
            .await
            .map_err(|e| map_db_err("commit record_ip_history_worker", e))?;
        Ok(rec)
    }

    pub async fn list_instance_rotation_runs(
        &self,
        principal: &AuthPrincipal,
        instance_id: InstanceId,
        limit: u32,
    ) -> CoreResult<Vec<IpRotationRunRecord>> {
        let mut tx = begin_rls_tx(&self.pool, DbContext::for_principal(principal)).await?;
        let rows = sqlx::query(
            r#"
            SELECT id, job_id, instance_id, tenant_user_id, cloud_account_id,
                   resource_generation, actor_user_id, trigger_reason, phase,
                   old_power_state,
                   host(old_public_ipv4) AS old_public_ipv4,
                   host(new_public_ipv4) AS new_public_ipv4,
                   ip_changed, dns_sync_status, started_at, finished_at, error_message
            FROM ip_rotation_runs
            WHERE instance_id = $1
            ORDER BY started_at DESC, id DESC
            LIMIT $2
            "#,
        )
        .bind(instance_id.0)
        .bind(i64::from(limit.clamp(1, 200)))
        .fetch_all(&mut *tx)
        .await
        .map_err(|e| map_db_err("list_instance_rotation_runs", e))?;

        let mut items = Vec::with_capacity(rows.len());
        for row in &rows {
            items.push(decode_rotation_run_row(row)?);
        }
        tx.commit()
            .await
            .map_err(|e| map_db_err("commit list_instance_rotation_runs", e))?;
        Ok(items)
    }

    pub async fn create_rotation_run_worker(
        &self,
        input: &CreateIpRotationRunInput,
    ) -> CoreResult<IpRotationRunRecord> {
        let mut tx = begin_worker_tx(self.system_pool()).await?;
        let row = sqlx::query(
            r#"
            INSERT INTO ip_rotation_runs (
                job_id, instance_id, tenant_user_id, cloud_account_id,
                resource_generation, actor_user_id, trigger_reason, phase,
                old_power_state, old_public_ipv4, started_at
            )
            VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)
            RETURNING id, job_id, instance_id, tenant_user_id, cloud_account_id,
                      resource_generation, actor_user_id, trigger_reason, phase,
                      old_power_state,
                      host(old_public_ipv4) AS old_public_ipv4,
                      host(new_public_ipv4) AS new_public_ipv4,
                      ip_changed, dns_sync_status, started_at, finished_at, error_message
            "#,
        )
        .bind(input.job_id.0)
        .bind(input.instance_id.0)
        .bind(input.tenant_user_id.0)
        .bind(input.cloud_account_id.0)
        .bind(input.resource_generation)
        .bind(input.actor_user_id.map(|u| u.0))
        .bind(&input.trigger_reason)
        .bind(rotation_phase_to_db(input.phase))
        .bind(power_state_to_db(input.old_power_state))
        .bind(input.old_public_ipv4.map(IpNet::from))
        .bind(input.started_at)
        .fetch_one(&mut *tx)
        .await
        .map_err(|e| map_db_err("create_rotation_run_worker", e))?;

        let rec = decode_rotation_run_row(&row)?;
        tx.commit()
            .await
            .map_err(|e| map_db_err("commit create_rotation_run_worker", e))?;
        Ok(rec)
    }

    pub async fn update_rotation_run_phase_worker(
        &self,
        run_id: Uuid,
        update: &UpdateIpRotationRunInput,
    ) -> CoreResult<IpRotationRunRecord> {
        let mut tx = begin_worker_tx(self.system_pool()).await?;

        let existing = sqlx::query(
            r#"
            SELECT id, job_id, instance_id, tenant_user_id, cloud_account_id,
                   resource_generation, actor_user_id, trigger_reason, phase,
                   old_power_state,
                   host(old_public_ipv4) AS old_public_ipv4,
                   host(new_public_ipv4) AS new_public_ipv4,
                   ip_changed, dns_sync_status, started_at, finished_at, error_message
            FROM ip_rotation_runs
            WHERE id = $1
            FOR UPDATE
            "#,
        )
        .bind(run_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| map_db_err("select rotation_run for update", e))?
        .ok_or_else(|| CoreError::new(ErrorCode::NotFound, "ip_rotation_run not found"))?;
        let cur = decode_rotation_run_row(&existing)?;

        let new_ip = update.new_public_ipv4.unwrap_or(cur.new_public_ipv4);
        let ip_changed = update.ip_changed.or(cur.ip_changed);
        let dns_sync_status = update
            .dns_sync_status
            .clone()
            .unwrap_or(cur.dns_sync_status);
        let finished_at = update.finished_at.unwrap_or(cur.finished_at);
        let error_message = update.error_message.clone().unwrap_or(cur.error_message);

        let row = sqlx::query(
            r#"
            UPDATE ip_rotation_runs
            SET phase = $2,
                new_public_ipv4 = $3,
                ip_changed = $4,
                dns_sync_status = $5,
                finished_at = $6,
                error_message = $7
            WHERE id = $1
            RETURNING id, job_id, instance_id, tenant_user_id, cloud_account_id,
                      resource_generation, actor_user_id, trigger_reason, phase,
                      old_power_state,
                      host(old_public_ipv4) AS old_public_ipv4,
                      host(new_public_ipv4) AS new_public_ipv4,
                      ip_changed, dns_sync_status, started_at, finished_at, error_message
            "#,
        )
        .bind(run_id)
        .bind(rotation_phase_to_db(update.phase))
        .bind(new_ip.map(IpNet::from))
        .bind(ip_changed)
        .bind(dns_sync_status.as_deref())
        .bind(finished_at)
        .bind(error_message.as_deref())
        .fetch_one(&mut *tx)
        .await
        .map_err(|e| map_db_err("update_rotation_run_phase_worker", e))?;

        let rec = decode_rotation_run_row(&row)?;
        tx.commit()
            .await
            .map_err(|e| map_db_err("commit update_rotation_run_phase_worker", e))?;
        Ok(rec)
    }

    pub async fn get_rotation_run_worker(
        &self,
        run_id: Uuid,
    ) -> CoreResult<Option<IpRotationRunRecord>> {
        let mut tx = begin_worker_tx(self.system_pool()).await?;
        let row = sqlx::query(
            r#"
            SELECT id, job_id, instance_id, tenant_user_id, cloud_account_id,
                   resource_generation, actor_user_id, trigger_reason, phase,
                   old_power_state,
                   host(old_public_ipv4) AS old_public_ipv4,
                   host(new_public_ipv4) AS new_public_ipv4,
                   ip_changed, dns_sync_status, started_at, finished_at, error_message
            FROM ip_rotation_runs
            WHERE id = $1
            "#,
        )
        .bind(run_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| map_db_err("get_rotation_run_worker", e))?;
        let rec = row.as_ref().map(decode_rotation_run_row).transpose()?;
        tx.commit()
            .await
            .map_err(|e| map_db_err("commit get_rotation_run_worker", e))?;
        Ok(rec)
    }

    pub async fn find_rotation_run_by_job_worker(
        &self,
        job_id: JobId,
    ) -> CoreResult<Option<IpRotationRunRecord>> {
        let mut tx = begin_worker_tx(self.system_pool()).await?;
        let row = sqlx::query(
            r#"
            SELECT id, job_id, instance_id, tenant_user_id, cloud_account_id,
                   resource_generation, actor_user_id, trigger_reason, phase,
                   old_power_state,
                   host(old_public_ipv4) AS old_public_ipv4,
                   host(new_public_ipv4) AS new_public_ipv4,
                   ip_changed, dns_sync_status, started_at, finished_at, error_message
            FROM ip_rotation_runs
            WHERE job_id = $1
            ORDER BY started_at DESC
            LIMIT 1
            "#,
        )
        .bind(job_id.0)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| map_db_err("find_rotation_run_by_job_worker", e))?;
        let rec = row.as_ref().map(decode_rotation_run_row).transpose()?;
        tx.commit()
            .await
            .map_err(|e| map_db_err("commit find_rotation_run_by_job_worker", e))?;
        Ok(rec)
    }

    pub async fn find_latest_pending_dns_run_worker(
        &self,
        instance_id: InstanceId,
    ) -> CoreResult<Option<IpRotationRunRecord>> {
        let mut tx = begin_worker_tx(self.system_pool()).await?;
        let row = sqlx::query(
            r#"
            SELECT id, job_id, instance_id, tenant_user_id, cloud_account_id,
                   resource_generation, actor_user_id, trigger_reason, phase,
                   old_power_state,
                   host(old_public_ipv4) AS old_public_ipv4,
                   host(new_public_ipv4) AS new_public_ipv4,
                   ip_changed, dns_sync_status, started_at, finished_at, error_message
            FROM ip_rotation_runs
            WHERE instance_id = $1
              AND phase = 'dns_sync'
            ORDER BY started_at DESC
            LIMIT 1
            "#,
        )
        .bind(instance_id.0)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| map_db_err("find_latest_pending_dns_run_worker", e))?;
        let rec = row.as_ref().map(decode_rotation_run_row).transpose()?;
        tx.commit()
            .await
            .map_err(|e| map_db_err("commit find_latest_pending_dns_run_worker", e))?;
        Ok(rec)
    }

    pub async fn create_rotation_batch(
        &self,
        principal: &AuthPrincipal,
        instance_ids: &[InstanceId],
        cooldown_between_items_sec: i32,
    ) -> CoreResult<(IpRotationBatchRecord, Vec<IpRotationBatchItemRecord>)> {
        if instance_ids.is_empty() {
            return Err(CoreError::new(
                ErrorCode::ValidationError,
                "ip rotation batch requires at least one instance",
            ));
        }
        if cooldown_between_items_sec < 0 {
            return Err(CoreError::new(
                ErrorCode::ValidationError,
                "cooldown_between_items_sec must be >= 0",
            ));
        }

        let mut tx = begin_rls_tx(&self.pool, DbContext::for_principal(principal)).await?;

        struct TargetRow {
            instance_id: InstanceId,
            tenant_user_id: UserId,
            cloud_account_id: AccountId,
            resource_generation: i64,
        }

        let mut targets = Vec::with_capacity(instance_ids.len());
        let mut batch_owner: Option<UserId> = None;

        for &inst_id in instance_ids {
            let row = sqlx::query(
                r#"
                SELECT id, tenant_user_id, cloud_account_id, resource_generation,
                       lifecycle_state, ownership_status, monitoring_excluded
                FROM instances
                WHERE id = $1 AND deleted_at IS NULL
                "#,
            )
            .bind(inst_id.0)
            .fetch_optional(&mut *tx)
            .await
            .map_err(|e| map_db_err("load batch instance", e))?
            .ok_or_else(|| CoreError::new(ErrorCode::NotFound, "target instance not found"))?;

            let owner_uid: Option<Uuid> = row
                .try_get("tenant_user_id")
                .map_err(|e| map_db_err("tenant_user_id", e))?;
            let Some(owner_uuid) = owner_uid else {
                return Err(CoreError::new(
                    ErrorCode::ResourceConflict,
                    "unassigned instance cannot join IP rotation batch",
                ));
            };
            let cloud_account_id = AccountId(
                row.try_get("cloud_account_id")
                    .map_err(|e| map_db_err("cloud_account_id", e))?,
            );
            let resource_generation: i64 = row
                .try_get("resource_generation")
                .map_err(|e| map_db_err("resource_generation", e))?;
            let lifecycle_state: String = row
                .try_get("lifecycle_state")
                .map_err(|e| map_db_err("lifecycle_state", e))?;
            let ownership_status: String = row
                .try_get("ownership_status")
                .map_err(|e| map_db_err("ownership_status", e))?;
            let monitoring_excluded: bool = row
                .try_get("monitoring_excluded")
                .map_err(|e| map_db_err("monitoring_excluded", e))?;

            if ownership_status != "assigned" || monitoring_excluded || lifecycle_state != "active"
            {
                return Err(CoreError::new(
                    ErrorCode::ResourceConflict,
                    format!("instance {} is not eligible for batch rotation", inst_id.0),
                ));
            }
            if !principal.role.is_super_admin() {
                if owner_uuid != principal.user_id.0 {
                    return Err(CoreError::new(
                        ErrorCode::NotFound,
                        "target instance not found",
                    ));
                }
                assert_rotate_ip_grant_in_tx(&mut tx, principal, cloud_account_id.0).await?;
            }
            let owner = UserId(owner_uuid);
            if let Some(prev) = batch_owner {
                if prev != owner {
                    return Err(CoreError::new(
                        ErrorCode::ValidationError,
                        "ip_rotation_batch items must belong to the same tenant owner",
                    ));
                }
            } else {
                batch_owner = Some(owner);
            }

            targets.push(TargetRow {
                instance_id: inst_id,
                tenant_user_id: owner,
                cloud_account_id,
                resource_generation,
            });
        }

        let owner_user = batch_owner.unwrap_or(principal.user_id);
        let total_items = i32::try_from(targets.len())
            .map_err(|_| CoreError::new(ErrorCode::ValidationError, "too many batch items"))?;

        let batch_row = sqlx::query(
            r#"
            INSERT INTO ip_rotation_batches (
                tenant_user_id, actor_user_id, status, total_items, cooldown_between_items_sec
            )
            VALUES ($1, $2, 'queued', $3, $4)
            RETURNING id, external_id, tenant_user_id, actor_user_id, status,
                      total_items, current_sequence_no, cooldown_between_items_sec,
                      created_at, updated_at
            "#,
        )
        .bind(owner_user.0)
        .bind(principal.user_id.0)
        .bind(total_items)
        .bind(cooldown_between_items_sec)
        .fetch_one(&mut *tx)
        .await
        .map_err(|e| map_db_err("insert ip_rotation_batch", e))?;

        let batch = decode_batch_row(&batch_row)?;
        let mut items = Vec::with_capacity(targets.len());

        for (idx, t) in targets.into_iter().enumerate() {
            let seq = i32::try_from(idx + 1).unwrap_or(i32::MAX);
            let item_row = sqlx::query(
                r#"
                INSERT INTO ip_rotation_batch_items (
                    batch_id, tenant_user_id, cloud_account_id, instance_id,
                    resource_generation, sequence_no, status
                )
                VALUES ($1, $2, $3, $4, $5, $6, 'queued')
                RETURNING id, batch_id, tenant_user_id, cloud_account_id, instance_id,
                          resource_generation, sequence_no, job_id, status,
                          started_at, finished_at, error_message
                "#,
            )
            .bind(batch.id.0)
            .bind(t.tenant_user_id.0)
            .bind(t.cloud_account_id.0)
            .bind(t.instance_id.0)
            .bind(t.resource_generation)
            .bind(seq)
            .fetch_one(&mut *tx)
            .await
            .map_err(|e| map_db_err("insert ip_rotation_batch_item", e))?;
            items.push(decode_batch_item_row(&item_row)?);
        }

        tx.commit()
            .await
            .map_err(|e| map_db_err("commit create_rotation_batch", e))?;
        Ok((batch, items))
    }

    pub async fn get_rotation_batch(
        &self,
        principal: &AuthPrincipal,
        batch_id: IpRotationBatchId,
    ) -> CoreResult<Option<(IpRotationBatchRecord, Vec<IpRotationBatchItemRecord>)>> {
        let mut tx = begin_rls_tx(&self.pool, DbContext::for_principal(principal)).await?;
        let batch_row = sqlx::query(
            r#"
            SELECT id, external_id, tenant_user_id, actor_user_id, status,
                   total_items, current_sequence_no, cooldown_between_items_sec,
                   created_at, updated_at
            FROM ip_rotation_batches
            WHERE id = $1
            "#,
        )
        .bind(batch_id.0)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| map_db_err("get_rotation_batch", e))?;

        let Some(batch_row) = batch_row else {
            tx.commit()
                .await
                .map_err(|e| map_db_err("commit get_rotation_batch empty", e))?;
            return Ok(None);
        };
        let batch = decode_batch_row(&batch_row)?;

        let item_rows = sqlx::query(
            r#"
            SELECT id, batch_id, tenant_user_id, cloud_account_id, instance_id,
                   resource_generation, sequence_no, job_id, status,
                   started_at, finished_at, error_message
            FROM ip_rotation_batch_items
            WHERE batch_id = $1
            ORDER BY sequence_no ASC
            "#,
        )
        .bind(batch_id.0)
        .fetch_all(&mut *tx)
        .await
        .map_err(|e| map_db_err("list batch items", e))?;

        let mut items = Vec::with_capacity(item_rows.len());
        for row in &item_rows {
            items.push(decode_batch_item_row(row)?);
        }
        tx.commit()
            .await
            .map_err(|e| map_db_err("commit get_rotation_batch", e))?;
        Ok(Some((batch, items)))
    }

    pub async fn get_rotation_batch_worker(
        &self,
        batch_id: IpRotationBatchId,
    ) -> CoreResult<Option<(IpRotationBatchRecord, Vec<IpRotationBatchItemRecord>)>> {
        let mut tx = begin_worker_tx(self.system_pool()).await?;
        let batch_row = sqlx::query(
            r#"
            SELECT id, external_id, tenant_user_id, actor_user_id, status,
                   total_items, current_sequence_no, cooldown_between_items_sec,
                   created_at, updated_at
            FROM ip_rotation_batches
            WHERE id = $1
            "#,
        )
        .bind(batch_id.0)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| map_db_err("get_rotation_batch_worker", e))?;

        let Some(batch_row) = batch_row else {
            tx.commit()
                .await
                .map_err(|e| map_db_err("commit get_rotation_batch_worker empty", e))?;
            return Ok(None);
        };
        let batch = decode_batch_row(&batch_row)?;

        let item_rows = sqlx::query(
            r#"
            SELECT id, batch_id, tenant_user_id, cloud_account_id, instance_id,
                   resource_generation, sequence_no, job_id, status,
                   started_at, finished_at, error_message
            FROM ip_rotation_batch_items
            WHERE batch_id = $1
            ORDER BY sequence_no ASC
            "#,
        )
        .bind(batch_id.0)
        .fetch_all(&mut *tx)
        .await
        .map_err(|e| map_db_err("list batch items worker", e))?;

        let mut items = Vec::with_capacity(item_rows.len());
        for row in &item_rows {
            items.push(decode_batch_item_row(row)?);
        }
        tx.commit()
            .await
            .map_err(|e| map_db_err("commit get_rotation_batch_worker", e))?;
        Ok(Some((batch, items)))
    }

    pub async fn claim_next_batch_item_worker(
        &self,
        batch_id: IpRotationBatchId,
        now: DateTime<Utc>,
    ) -> CoreResult<Option<(IpRotationBatchRecord, IpRotationBatchItemRecord)>> {
        let mut tx = begin_worker_tx(self.system_pool()).await?;

        let batch_row = sqlx::query(
            r#"
            SELECT id, external_id, tenant_user_id, actor_user_id, status,
                   total_items, current_sequence_no, cooldown_between_items_sec,
                   created_at, updated_at
            FROM ip_rotation_batches
            WHERE id = $1
            FOR UPDATE
            "#,
        )
        .bind(batch_id.0)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| map_db_err("claim_next_batch_item lock batch", e))?;

        let Some(batch_row) = batch_row else {
            tx.rollback().await.ok();
            return Err(CoreError::new(
                ErrorCode::NotFound,
                "ip_rotation_batch not found",
            ));
        };
        let batch = decode_batch_row(&batch_row)?;
        if matches!(
            batch.status,
            IpRotationBatchStatus::Succeeded
                | IpRotationBatchStatus::PartialSuccess
                | IpRotationBatchStatus::Failed
                | IpRotationBatchStatus::Cancelled
        ) {
            tx.commit().await.ok();
            return Ok(None);
        }

        let item_rows = sqlx::query(
            r#"
            SELECT id, batch_id, tenant_user_id, cloud_account_id, instance_id,
                   resource_generation, sequence_no, job_id, status,
                   started_at, finished_at, error_message
            FROM ip_rotation_batch_items
            WHERE batch_id = $1
            ORDER BY sequence_no ASC
            FOR UPDATE
            "#,
        )
        .bind(batch_id.0)
        .fetch_all(&mut *tx)
        .await
        .map_err(|e| map_db_err("claim_next_batch_item lock items", e))?;

        let mut items = Vec::with_capacity(item_rows.len());
        for row in &item_rows {
            items.push(decode_batch_item_row(row)?);
        }

        if items
            .iter()
            .any(|i| i.status == IpRotationBatchItemStatus::Running)
        {
            tx.commit().await.ok();
            return Ok(None);
        }

        if batch.cooldown_between_items_sec > 0 {
            if let Some(last_finished) = items.iter().filter_map(|i| i.finished_at).max() {
                let next_allowed = last_finished
                    + chrono::Duration::seconds(i64::from(batch.cooldown_between_items_sec));
                if now < next_allowed {
                    tx.commit().await.ok();
                    return Ok(None);
                }
            }
        }

        let Some(next_item) = items
            .iter()
            .find(|i| i.status == IpRotationBatchItemStatus::Queued)
            .cloned()
        else {
            let final_status = compute_batch_status_from_items(&items);
            sqlx::query(
                r#"
                UPDATE ip_rotation_batches
                SET status = $2, updated_at = $3
                WHERE id = $1
                "#,
            )
            .bind(batch_id.0)
            .bind(batch_status_to_db(final_status))
            .bind(now)
            .execute(&mut *tx)
            .await
            .map_err(|e| map_db_err("finalize empty queue batch", e))?;
            tx.commit()
                .await
                .map_err(|e| map_db_err("commit claim_next_batch_item none", e))?;
            return Ok(None);
        };

        let updated_batch_row = sqlx::query(
            r#"
            UPDATE ip_rotation_batches
            SET status = 'running',
                current_sequence_no = $2,
                updated_at = $3
            WHERE id = $1
            RETURNING id, external_id, tenant_user_id, actor_user_id, status,
                      total_items, current_sequence_no, cooldown_between_items_sec,
                      created_at, updated_at
            "#,
        )
        .bind(batch_id.0)
        .bind(next_item.sequence_no)
        .bind(now)
        .fetch_one(&mut *tx)
        .await
        .map_err(|e| map_db_err("update batch running", e))?;

        let updated_item_row = sqlx::query(
            r#"
            UPDATE ip_rotation_batch_items
            SET status = 'running',
                started_at = $2
            WHERE id = $1
            RETURNING id, batch_id, tenant_user_id, cloud_account_id, instance_id,
                      resource_generation, sequence_no, job_id, status,
                      started_at, finished_at, error_message
            "#,
        )
        .bind(next_item.id.0)
        .bind(now)
        .fetch_one(&mut *tx)
        .await
        .map_err(|e| map_db_err("update batch item running", e))?;

        let updated_batch = decode_batch_row(&updated_batch_row)?;
        let updated_item = decode_batch_item_row(&updated_item_row)?;
        tx.commit()
            .await
            .map_err(|e| map_db_err("commit claim_next_batch_item_worker", e))?;
        Ok(Some((updated_batch, updated_item)))
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn finish_batch_item_worker(
        &self,
        batch_id: IpRotationBatchId,
        item_id: IpRotationBatchItemId,
        item_status: IpRotationBatchItemStatus,
        job_id: Option<JobId>,
        error_message: Option<&str>,
        now: DateTime<Utc>,
    ) -> CoreResult<(IpRotationBatchRecord, Vec<IpRotationBatchItemRecord>)> {
        let mut tx = begin_worker_tx(self.system_pool()).await?;

        sqlx::query(
            r#"
            SELECT id
            FROM ip_rotation_batches
            WHERE id = $1
            FOR UPDATE
            "#,
        )
        .bind(batch_id.0)
        .fetch_one(&mut *tx)
        .await
        .map_err(|e| map_db_err("finish_batch_item lock batch", e))?;

        sqlx::query(
            r#"
            UPDATE ip_rotation_batch_items
            SET status = $2,
                job_id = COALESCE($3, job_id),
                finished_at = $4,
                error_message = $5
            WHERE id = $1 AND batch_id = $6
            "#,
        )
        .bind(item_id.0)
        .bind(batch_item_status_to_db(item_status))
        .bind(job_id.map(|j| j.0))
        .bind(now)
        .bind(error_message)
        .bind(batch_id.0)
        .execute(&mut *tx)
        .await
        .map_err(|e| map_db_err("finish_batch_item update item", e))?;

        let item_rows = sqlx::query(
            r#"
            SELECT id, batch_id, tenant_user_id, cloud_account_id, instance_id,
                   resource_generation, sequence_no, job_id, status,
                   started_at, finished_at, error_message
            FROM ip_rotation_batch_items
            WHERE batch_id = $1
            ORDER BY sequence_no ASC
            "#,
        )
        .bind(batch_id.0)
        .fetch_all(&mut *tx)
        .await
        .map_err(|e| map_db_err("finish_batch_item list items", e))?;

        let mut items = Vec::with_capacity(item_rows.len());
        for row in &item_rows {
            items.push(decode_batch_item_row(row)?);
        }

        let batch_status = compute_batch_status_from_items(&items);
        let batch_row = sqlx::query(
            r#"
            UPDATE ip_rotation_batches
            SET status = $2,
                updated_at = $3
            WHERE id = $1
            RETURNING id, external_id, tenant_user_id, actor_user_id, status,
                      total_items, current_sequence_no, cooldown_between_items_sec,
                      created_at, updated_at
            "#,
        )
        .bind(batch_id.0)
        .bind(batch_status_to_db(batch_status))
        .bind(now)
        .fetch_one(&mut *tx)
        .await
        .map_err(|e| map_db_err("finish_batch_item update batch", e))?;

        let batch = decode_batch_row(&batch_row)?;
        tx.commit()
            .await
            .map_err(|e| map_db_err("commit finish_batch_item_worker", e))?;
        Ok((batch, items))
    }

    pub async fn find_rotation_job_state_worker(
        &self,
        job_id: JobId,
    ) -> CoreResult<Option<RotationJobState>> {
        let mut tx = begin_worker_tx(self.system_pool()).await?;
        let row = sqlx::query(
            r#"
            SELECT id, status, step_name, action_intent_written, checkpoint,
                   cloud_operation_id, started_at
            FROM jobs
            WHERE id = $1
            "#,
        )
        .bind(job_id.0)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| map_db_err("find_rotation_job_state_worker", e))?;

        let rec = match row {
            Some(r) => Some(RotationJobState {
                id: JobId(r.try_get("id").map_err(|e| map_db_err("job id", e))?),
                status: r
                    .try_get("status")
                    .map_err(|e| map_db_err("job status", e))?,
                step_name: r
                    .try_get("step_name")
                    .map_err(|e| map_db_err("step_name", e))?,
                action_intent_written: r
                    .try_get("action_intent_written")
                    .map_err(|e| map_db_err("action_intent_written", e))?,
                checkpoint: r
                    .try_get("checkpoint")
                    .map_err(|e| map_db_err("checkpoint", e))?,
                cloud_operation_id: r
                    .try_get("cloud_operation_id")
                    .map_err(|e| map_db_err("cloud_operation_id", e))?,
                started_at: r
                    .try_get("started_at")
                    .map_err(|e| map_db_err("started_at", e))?,
            }),
            None => None,
        };
        tx.commit()
            .await
            .map_err(|e| map_db_err("commit find_rotation_job_state_worker", e))?;
        Ok(rec)
    }

    pub async fn load_rotation_preflight_context_principal(
        &self,
        principal: &AuthPrincipal,
        instance_id: InstanceId,
        now: DateTime<Utc>,
    ) -> CoreResult<Option<RotationPreflightContext>> {
        let mut tx = begin_rls_tx(&self.pool, DbContext::for_principal(principal)).await?;
        let ctx = load_preflight_context_in_tx(&mut tx, instance_id, now).await?;
        tx.commit()
            .await
            .map_err(|e| map_db_err("commit load_rotation_preflight_context_principal", e))?;
        Ok(ctx)
    }

    pub async fn load_rotation_preflight_context_worker(
        &self,
        instance_id: InstanceId,
        now: DateTime<Utc>,
    ) -> CoreResult<Option<RotationPreflightContext>> {
        let mut tx = begin_worker_tx(self.system_pool()).await?;
        let ctx = load_preflight_context_in_tx(&mut tx, instance_id, now).await?;
        tx.commit()
            .await
            .map_err(|e| map_db_err("commit load_rotation_preflight_context_worker", e))?;
        Ok(ctx)
    }

    /// Acquire the per-instance `resource_mutex_locks` entry and return a valid `JobId`
    /// (`existing_job_id` or a newly inserted `rotate_ip` job row so `ip_rotation_runs.job_id` FK holds).
    #[allow(clippy::too_many_arguments)]
    pub async fn acquire_rotation_job_and_mutex_worker(
        &self,
        existing_job_id: Option<JobId>,
        instance_id: InstanceId,
        tenant_user_id: UserId,
        actor_user_id: Option<UserId>,
        cloud_account_id: AccountId,
        resource_generation: i64,
        trigger_source: &str,
        now: DateTime<Utc>,
    ) -> CoreResult<JobId> {
        let mut tx = begin_worker_tx(self.system_pool()).await?;

        let job_id = if let Some(jid) = existing_job_id {
            sqlx::query(
                r#"
                UPDATE jobs
                SET status = 'running',
                    started_at = COALESCE(started_at, $2),
                    execution_version = execution_version + 1,
                    updated_at = $2
                WHERE id = $1
                "#,
            )
            .bind(jid.0)
            .bind(now)
            .execute(&mut *tx)
            .await
            .map_err(|e| map_db_err("mark rotation job running", e))?;
            jid
        } else {
            let new_id: Uuid = sqlx::query_scalar(
                r#"
                INSERT INTO jobs (
                    tenant_user_id, actor_user_id, cloud_account_id, instance_id,
                    target_resource_generation, action_type, trigger_source, status,
                    priority_lane, priority, execution_version, step_name,
                    started_at, created_at, updated_at
                )
                VALUES ($1, $2, $3, $4, $5, 'rotate_ip', $6, 'running', 1, 100, 1, 'precheck', $7, $7, $7)
                RETURNING id
                "#,
            )
            .bind(tenant_user_id.0)
            .bind(actor_user_id.map(|u| u.0))
            .bind(cloud_account_id.0)
            .bind(instance_id.0)
            .bind(resource_generation)
            .bind(trigger_source)
            .bind(now)
            .fetch_one(&mut *tx)
            .await
            .map_err(|e| map_db_err("insert rotation job", e))?;
            JobId(new_id)
        };

        let lease_exp = now + chrono::Duration::seconds(300);
        let inserted_mutex = sqlx::query(
            r#"
            INSERT INTO resource_mutex_locks (
                resource_type, resource_id, job_id, execution_version, locked_at, lease_expires_at
            )
            VALUES ('instance', $1, $2, 1, $3, $4)
            ON CONFLICT (resource_type, resource_id) DO UPDATE SET
                job_id = EXCLUDED.job_id,
                execution_version = resource_mutex_locks.execution_version + 1,
                locked_at = EXCLUDED.locked_at,
                lease_expires_at = EXCLUDED.lease_expires_at
            WHERE resource_mutex_locks.job_id = EXCLUDED.job_id
               OR resource_mutex_locks.lease_expires_at <= $3
            RETURNING job_id
            "#,
        )
        .bind(instance_id.0)
        .bind(job_id.0)
        .bind(now)
        .bind(lease_exp)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| map_db_err("acquire instance mutex", e))?;

        if inserted_mutex.is_none() {
            tx.rollback().await.ok();
            return Err(CoreError::new(
                ErrorCode::ResourceConflict,
                "instance already holds an active rotation or lifecycle mutex lock",
            )
            .with_detail("mutex", "INSTANCE_MUTEX_HELD"));
        }

        tx.commit()
            .await
            .map_err(|e| map_db_err("commit acquire_rotation_job_and_mutex_worker", e))?;
        Ok(job_id)
    }

    pub async fn release_rotation_mutex_worker(
        &self,
        instance_id: InstanceId,
        job_id: JobId,
    ) -> CoreResult<()> {
        let mut tx = begin_worker_tx(self.system_pool()).await?;
        sqlx::query(
            r#"
            DELETE FROM resource_mutex_locks
            WHERE resource_type = 'instance'
              AND resource_id = $1
              AND job_id = $2
            "#,
        )
        .bind(instance_id.0)
        .bind(job_id.0)
        .execute(&mut *tx)
        .await
        .map_err(|e| map_db_err("release_rotation_mutex_worker", e))?;
        tx.commit()
            .await
            .map_err(|e| map_db_err("commit release_rotation_mutex_worker", e))?;
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn checkpoint_rotation_job_worker(
        &self,
        job_id: JobId,
        status: &str,
        step_name: &str,
        action_intent_written: bool,
        checkpoint: &Value,
        cloud_operation_id: Option<&str>,
        last_error_code: Option<&str>,
        last_error_message: Option<&str>,
        finished_at: Option<DateTime<Utc>>,
    ) -> CoreResult<()> {
        let mut tx = begin_worker_tx(self.system_pool()).await?;
        sqlx::query(
            r#"
            UPDATE jobs
            SET status = $2,
                step_name = $3,
                action_intent_written = (action_intent_written OR $4),
                checkpoint = $5,
                cloud_operation_id = COALESCE($6, cloud_operation_id),
                last_error_code = $7,
                last_error_message = $8,
                finished_at = COALESCE($9, finished_at),
                updated_at = now()
            WHERE id = $1
            "#,
        )
        .bind(job_id.0)
        .bind(status)
        .bind(step_name)
        .bind(action_intent_written)
        .bind(checkpoint)
        .bind(cloud_operation_id)
        .bind(last_error_code)
        .bind(last_error_message)
        .bind(finished_at)
        .execute(&mut *tx)
        .await
        .map_err(|e| map_db_err("checkpoint_rotation_job_worker", e))?;
        tx.commit()
            .await
            .map_err(|e| map_db_err("commit checkpoint_rotation_job_worker", e))?;
        Ok(())
    }

    /// Atomically persist rotated cloud IPv4/IPv6 + running state into `instances`,
    /// insert the `instance_ip_history` transition row, and update `ip_rotation_policies.last_rotated_at`.
    ///
    /// Called immediately after `StartInstance` succeeds and BEFORE DNS sync so that
    /// downstream DNS failures can NEVER revert the healthy instance state or lose the new IP.
    #[allow(clippy::too_many_arguments)]
    pub async fn commit_rotated_instance_state_worker(
        &self,
        instance_id: InstanceId,
        expected_generation: i64,
        power_state: InstancePowerState,
        new_public_ipv4: Option<IpAddr>,
        new_ipv6_addresses: &[IpAddr],
        history_input: &RecordIpHistoryInput,
        synced_at: DateTime<Utc>,
    ) -> CoreResult<InstanceIpHistoryRecord> {
        let mut tx = begin_worker_tx(self.system_pool()).await?;

        let pub_v4 = new_public_ipv4.map(IpNet::from);
        let ipv6s: Vec<IpNet> = new_ipv6_addresses
            .iter()
            .copied()
            .map(IpNet::from)
            .collect();

        let updated = sqlx::query(
            r#"
            UPDATE instances
            SET power_state = $2,
                public_ipv4 = $3,
                ipv6_addresses = $4,
                last_synced_at = $5,
                version = version + 1,
                updated_at = now()
            WHERE id = $1
              AND resource_generation = $6
              AND deleted_at IS NULL
            RETURNING id
            "#,
        )
        .bind(instance_id.0)
        .bind(power_state_to_db(power_state))
        .bind(pub_v4)
        .bind(&ipv6s)
        .bind(synced_at)
        .bind(expected_generation)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| map_db_err("commit_rotated_instance_state_worker update instance", e))?;

        if updated.is_none() {
            tx.rollback().await.ok();
            return Err(CoreError::new(
                ErrorCode::ResourceConflict,
                "instance disappeared or resource_generation changed during rotation commit",
            ));
        }

        let hist = insert_ip_history_in_tx(&mut tx, history_input).await?;

        sqlx::query(
            r#"
            UPDATE ip_rotation_policies
            SET last_rotated_at = $2,
                updated_at = now()
            WHERE instance_id = $1
            "#,
        )
        .bind(instance_id.0)
        .bind(synced_at)
        .execute(&mut *tx)
        .await
        .map_err(|e| map_db_err("update policy last_rotated_at", e))?;

        let utc_date = synced_at.date_naive();
        sqlx::query(
            r#"
            INSERT INTO user_quota_counters (
                tenant_user_id,
                daily_ip_rot_utc_date,
                daily_ip_rotations_used,
                daily_ip_rotations_reserved,
                updated_at
            )
            VALUES ($1, $2, 1, 0, $3)
            ON CONFLICT (tenant_user_id) DO UPDATE SET
                daily_ip_rotations_used = CASE
                    WHEN user_quota_counters.daily_ip_rot_utc_date = EXCLUDED.daily_ip_rot_utc_date
                        THEN user_quota_counters.daily_ip_rotations_used + 1
                    ELSE 1
                END,
                daily_ip_rotations_reserved = CASE
                    WHEN user_quota_counters.daily_ip_rot_utc_date = EXCLUDED.daily_ip_rot_utc_date
                        THEN GREATEST(user_quota_counters.daily_ip_rotations_reserved - 1, 0)
                    ELSE 0
                END,
                daily_ip_rot_utc_date = EXCLUDED.daily_ip_rot_utc_date,
                updated_at = EXCLUDED.updated_at
            "#,
        )
        .bind(history_input.tenant_user_id.0)
        .bind(utc_date)
        .bind(synced_at)
        .execute(&mut *tx)
        .await
        .map_err(|e| map_db_err("increment daily_ip_rotations_used", e))?;

        tx.commit()
            .await
            .map_err(|e| map_db_err("commit commit_rotated_instance_state_worker", e))?;
        Ok(hist)
    }

    pub async fn update_instance_paused_stopped_worker(
        &self,
        instance_id: InstanceId,
        expected_generation: i64,
        synced_at: DateTime<Utc>,
    ) -> CoreResult<()> {
        let mut tx = begin_worker_tx(self.system_pool()).await?;
        sqlx::query(
            r#"
            UPDATE instances
            SET power_state = 'stopped',
                public_ipv4 = NULL,
                last_synced_at = $3,
                version = version + 1,
                updated_at = now()
            WHERE id = $1
              AND resource_generation = $2
              AND deleted_at IS NULL
            "#,
        )
        .bind(instance_id.0)
        .bind(expected_generation)
        .bind(synced_at)
        .execute(&mut *tx)
        .await
        .map_err(|e| map_db_err("update_instance_paused_stopped_worker", e))?;
        tx.commit()
            .await
            .map_err(|e| map_db_err("commit update_instance_paused_stopped_worker", e))?;
        Ok(())
    }

    pub async fn list_linked_dns_bindings_worker(
        &self,
        instance_id: InstanceId,
    ) -> CoreResult<Vec<LinkedDnsBindingForRotation>> {
        let mut tx = begin_worker_tx(self.system_pool()).await?;
        let rows = sqlx::query(
            r#"
            SELECT b.id, b.external_id, b.tenant_user_id, b.cloud_account_id, b.instance_id,
                   b.resource_generation, b.dns_provider_id, b.dns_zone_grant_id, b.fqdn,
                   b.record_mode, b.ttl, b.dns_group, b.proxied, b.naming_template,
                   b.sync_on_events, b.withdraw_on_stop_or_delete, b.binding_version,
                   b.status, b.last_a_status, b.last_aaaa_status, b.last_api_readback_at,
                   b.last_dns_propagated_at, b.conflict_diff, b.last_error,
                   b.created_at, b.updated_at,
                   g.zone_name, g.allowed_subdomain_suffixes, g.max_records AS grant_max_records,
                   g.allowed_operations, g.status AS grant_status, g.grant_version,
                   g.granted_by_user_id, g.created_at AS grant_created_at,
                   g.updated_at AS grant_updated_at,
                   p.config_json, p.status AS provider_status
            FROM dns_bindings b
            JOIN dns_zone_grants g ON g.id = b.dns_zone_grant_id
            JOIN dns_providers p ON p.id = b.dns_provider_id
            WHERE b.instance_id = $1
              AND b.deleted_at IS NULL
              AND b.status <> 'withdrawn'
              AND b.sync_on_events = true
              AND p.deleted_at IS NULL
            ORDER BY b.created_at ASC, b.id ASC
            "#,
        )
        .bind(instance_id.0)
        .fetch_all(&mut *tx)
        .await
        .map_err(|e| map_db_err("list_linked_dns_bindings_worker", e))?;

        let mut out = Vec::with_capacity(rows.len());
        for row in &rows {
            let zone_name: String = row
                .try_get("zone_name")
                .map_err(|e| map_db_err("zone_name", e))?;
            let grant_id: Uuid = row
                .try_get("dns_zone_grant_id")
                .map_err(|e| map_db_err("dns_zone_grant_id", e))?;
            let config_json: Value = row
                .try_get("config_json")
                .map_err(|e| map_db_err("config_json", e))?;
            let provider_status: String = row
                .try_get("provider_status")
                .map_err(|e| map_db_err("provider_status", e))?;

            let (zone_id, zone_enabled, zone_allowed_suffixes, zone_max_records) =
                extract_zone_meta(&config_json, &zone_name).unwrap_or((
                    grant_id,
                    provider_status == "active",
                    Vec::new(),
                    None,
                ));

            let binding = decode_dns_binding_row(row, zone_id, zone_name.clone())?;
            let grant = DnsZoneGrantRecord {
                id: DnsZoneGrantId(grant_id),
                zone_id,
                dns_provider_id: binding.dns_provider_id,
                tenant_user_id: binding.tenant_user_id,
                zone_name,
                allowed_subdomain_suffixes: row
                    .try_get("allowed_subdomain_suffixes")
                    .map_err(|e| map_db_err("allowed_subdomain_suffixes", e))?,
                max_records: row
                    .try_get("grant_max_records")
                    .map_err(|e| map_db_err("grant_max_records", e))?,
                allowed_operations: row
                    .try_get("allowed_operations")
                    .map_err(|e| map_db_err("allowed_operations", e))?,
                status: parse_grant_status(
                    &row.try_get::<String, _>("grant_status")
                        .map_err(|e| map_db_err("grant_status", e))?,
                )?,
                grant_version: row
                    .try_get("grant_version")
                    .map_err(|e| map_db_err("grant_version", e))?,
                granted_by_user_id: UserId(
                    row.try_get("granted_by_user_id")
                        .map_err(|e| map_db_err("granted_by_user_id", e))?,
                ),
                created_at: row
                    .try_get("grant_created_at")
                    .map_err(|e| map_db_err("grant_created_at", e))?,
                updated_at: row
                    .try_get("grant_updated_at")
                    .map_err(|e| map_db_err("grant_updated_at", e))?,
            };

            let rec_rows = sqlx::query(
                r#"
                SELECT id, dns_binding_id, tenant_user_id, record_type, fqdn,
                       provider_record_id, member_key,
                       host(expected_value) AS expected_value,
                       host(last_known_value) AS last_known_value,
                       is_managed, sync_state, last_readback_at, updated_at
                FROM dns_managed_records
                WHERE dns_binding_id = $1
                ORDER BY record_type ASC, member_key ASC
                "#,
            )
            .bind(binding.id.0)
            .fetch_all(&mut *tx)
            .await
            .map_err(|e| map_db_err("list managed records for rotation", e))?;

            let mut managed_records = Vec::with_capacity(rec_rows.len());
            for rr in &rec_rows {
                managed_records.push(decode_managed_record_row(rr)?);
            }

            out.push(LinkedDnsBindingForRotation {
                binding,
                zone_enabled: zone_enabled && provider_status == "active",
                zone_allowed_suffixes,
                zone_max_records,
                grant,
                managed_records,
            });
        }

        tx.commit()
            .await
            .map_err(|e| map_db_err("commit list_linked_dns_bindings_worker", e))?;
        Ok(out)
    }

    pub async fn persist_dns_binding_sync_worker(
        &self,
        binding_id: DnsBindingId,
        update: &DnsBindingSyncStateUpdate,
        managed_records: &[UpsertManagedRecordInput],
    ) -> CoreResult<()> {
        let mut tx = begin_worker_tx(self.system_pool()).await?;

        for mr in managed_records {
            sqlx::query(
                r#"
                INSERT INTO dns_managed_records (
                    dns_binding_id, tenant_user_id, record_type, fqdn,
                    provider_record_id, member_key, expected_value, last_known_value,
                    is_managed, sync_state, last_readback_at
                )
                VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)
                ON CONFLICT (dns_binding_id, record_type, member_key) DO UPDATE SET
                    fqdn = EXCLUDED.fqdn,
                    provider_record_id = COALESCE(EXCLUDED.provider_record_id, dns_managed_records.provider_record_id),
                    expected_value = EXCLUDED.expected_value,
                    last_known_value = COALESCE(EXCLUDED.last_known_value, dns_managed_records.last_known_value),
                    is_managed = EXCLUDED.is_managed,
                    sync_state = EXCLUDED.sync_state,
                    last_readback_at = COALESCE(EXCLUDED.last_readback_at, dns_managed_records.last_readback_at),
                    updated_at = now()
                "#,
            )
            .bind(mr.dns_binding_id.0)
            .bind(mr.tenant_user_id.0)
            .bind(record_type_to_db(mr.record_type))
            .bind(&mr.fqdn)
            .bind(mr.provider_record_id.as_deref())
            .bind(&mr.member_key)
            .bind(mr.expected_value.map(IpNet::from))
            .bind(mr.last_known_value.map(IpNet::from))
            .bind(mr.is_managed)
            .bind(sync_state_to_db(mr.sync_state))
            .bind(mr.last_readback_at)
            .execute(&mut *tx)
            .await
            .map_err(|e| map_db_err("upsert dns_managed_record worker", e))?;
        }

        sqlx::query(
            r#"
            UPDATE dns_bindings
            SET status = $2,
                last_a_status = $3,
                last_aaaa_status = $4,
                last_api_readback_at = COALESCE($5, last_api_readback_at),
                last_dns_propagated_at = COALESCE($6, last_dns_propagated_at),
                conflict_diff = $7,
                last_error = $8,
                binding_version = binding_version + 1,
                updated_at = now()
            WHERE id = $1 AND deleted_at IS NULL
            "#,
        )
        .bind(binding_id.0)
        .bind(binding_status_to_db(update.status))
        .bind(update.last_a_status.as_deref())
        .bind(update.last_aaaa_status.as_deref())
        .bind(update.last_api_readback_at)
        .bind(update.last_dns_propagated_at)
        .bind(&update.conflict_diff)
        .bind(update.last_error.as_deref())
        .execute(&mut *tx)
        .await
        .map_err(|e| map_db_err("update dns_binding sync state worker", e))?;

        tx.commit()
            .await
            .map_err(|e| map_db_err("commit persist_dns_binding_sync_worker", e))?;
        Ok(())
    }

    pub async fn mark_dns_binding_pending_retry_worker(
        &self,
        binding_id: DnsBindingId,
        a_status: Option<&str>,
        aaaa_status: Option<&str>,
        error_message: &str,
    ) -> CoreResult<()> {
        let mut tx = begin_worker_tx(self.system_pool()).await?;

        sqlx::query(
            r#"
            UPDATE dns_bindings
            SET status = 'partial_failure',
                last_a_status = COALESCE($2, last_a_status),
                last_aaaa_status = COALESCE($3, last_aaaa_status),
                last_error = $4,
                binding_version = binding_version + 1,
                updated_at = now()
            WHERE id = $1 AND deleted_at IS NULL
            "#,
        )
        .bind(binding_id.0)
        .bind(a_status)
        .bind(aaaa_status)
        .bind(error_message)
        .execute(&mut *tx)
        .await
        .map_err(|e| map_db_err("mark_dns_binding_pending_retry_worker binding", e))?;

        sqlx::query(
            r#"
            UPDATE dns_managed_records
            SET sync_state = 'pending',
                updated_at = now()
            WHERE dns_binding_id = $1
              AND is_managed = true
            "#,
        )
        .bind(binding_id.0)
        .execute(&mut *tx)
        .await
        .map_err(|e| map_db_err("mark_dns_binding_pending_retry_worker records", e))?;

        tx.commit()
            .await
            .map_err(|e| map_db_err("commit mark_dns_binding_pending_retry_worker", e))?;
        Ok(())
    }

    pub async fn append_audit_worker(&self, entry: &AuditLogEntry) -> CoreResult<()> {
        let mut tx = begin_worker_tx(self.system_pool()).await?;
        C07Repo::append_audit_in_tx(&mut tx, entry).await?;
        tx.commit()
            .await
            .map_err(|e| map_db_err("commit append_audit_worker", e))?;
        Ok(())
    }
}

async fn load_preflight_context_in_tx(
    tx: &mut Transaction<'_, Postgres>,
    instance_id: InstanceId,
    now: DateTime<Utc>,
) -> CoreResult<Option<RotationPreflightContext>> {
    let row = sqlx::query(
        r#"
        SELECT i.id, i.external_id, i.cloud_account_id, i.tenant_user_id, i.aws_account_id,
               i.region, i.availability_zone, i.cloud_name, i.display_alias, i.arn,
               i.resource_generation, i.cloud_created_at, i.platform, i.blueprint_id, i.bundle_id,
               i.equivalence_group_key, i.power_state, i.lifecycle_state, i.ownership_status,
               i.ip_address_type, i.public_ipv4, i.private_ipv4, i.ipv6_addresses,
               i.is_static_ip, i.static_ip_name, i.destroy_protected, i.monitoring_excluded,
               i.auto_destroy_authorized, i.manual_lock, i.manual_lock_reason,
               i.manual_lock_expires_at, i.circuit_breaker_locked, i.tags, i.version,
               i.last_synced_at, i.deleted_at,
               ca.is_enabled AS account_enabled
        FROM instances i
        JOIN cloud_accounts ca ON ca.id = i.cloud_account_id
        WHERE i.id = $1
        "#,
    )
    .bind(instance_id.0)
    .fetch_optional(&mut **tx)
    .await
    .map_err(|e| map_db_err("load_preflight_context instance", e))?;

    let Some(row) = row else {
        return Ok(None);
    };

    let deleted_at: Option<DateTime<Utc>> = row
        .try_get("deleted_at")
        .map_err(|e| map_db_err("deleted_at", e))?;
    let instance = decode_instance_entity(&row, deleted_at)?;
    let account_enabled: bool = row
        .try_get("account_enabled")
        .map_err(|e| map_db_err("account_enabled", e))?;

    let cred_row = sqlx::query(
        r#"
        SELECT id, credential_version, status
        FROM cloud_credential_bindings
        WHERE cloud_account_id = $1
          AND deleted_at IS NULL
        ORDER BY credential_version DESC
        LIMIT 1
        "#,
    )
    .bind(instance.cloud_account_id.0)
    .fetch_optional(&mut **tx)
    .await
    .map_err(|e| map_db_err("load credential binding", e))?;

    let (credential_id, credential_version, credential_active) = match cred_row {
        Some(cr) => {
            let cid = CredentialId(cr.try_get("id").map_err(|e| map_db_err("cred id", e))?);
            let cver: i64 = cr
                .try_get("credential_version")
                .map_err(|e| map_db_err("cred credential_version", e))?;
            let cstatus: String = cr
                .try_get("status")
                .map_err(|e| map_db_err("cred status", e))?;
            (Some(cid), Some(cver), cstatus == "active")
        }
        None => (None, None, true),
    };

    let (owner_user_status, owner_expires_at, owner_grant_active, owner_grant_actions) =
        if let Some(owner_uid) = instance.tenant_user_id {
            let urow = sqlx::query(
                r#"
                SELECT status, expires_at
                FROM users
                WHERE id = $1
                "#,
            )
            .bind(owner_uid.0)
            .fetch_optional(&mut **tx)
            .await
            .map_err(|e| map_db_err("load owner user", e))?;

            let (u_status, u_exp) = match urow {
                Some(ur) => {
                    let s: String = ur
                        .try_get("status")
                        .map_err(|e| map_db_err("user status", e))?;
                    let exp: Option<DateTime<Utc>> = ur
                        .try_get("expires_at")
                        .map_err(|e| map_db_err("user expires_at", e))?;
                    (Some(parse_user_status(&s)?), exp)
                }
                None => (None, None),
            };

            let grow = sqlx::query(
                r#"
                SELECT status, expires_at, allowed_actions
                FROM user_account_grants
                WHERE tenant_user_id = $1
                  AND cloud_account_id = $2
                "#,
            )
            .bind(owner_uid.0)
            .bind(instance.cloud_account_id.0)
            .fetch_optional(&mut **tx)
            .await
            .map_err(|e| map_db_err("load owner grant", e))?;

            let (g_active, g_actions) = match grow {
                Some(gr) => {
                    let gs: String = gr
                        .try_get("status")
                        .map_err(|e| map_db_err("grant status", e))?;
                    let gexp: Option<DateTime<Utc>> = gr
                        .try_get("expires_at")
                        .map_err(|e| map_db_err("grant expires_at", e))?;
                    let actions: Vec<String> = gr
                        .try_get("allowed_actions")
                        .map_err(|e| map_db_err("allowed_actions", e))?;
                    let active = gs == "active" && gexp.is_none_or(|e| e > now);
                    (active, actions)
                }
                None => (false, Vec::new()),
            };

            (u_status, u_exp, g_active, g_actions)
        } else {
            (None, None, false, Vec::new())
        };

    let has_active_breaker_lock: bool = sqlx::query_scalar(
        r#"
        SELECT EXISTS(
            SELECT 1
            FROM circuit_breaker_locks
            WHERE instance_id = $1
              AND lock_status IN ('active', 're_stopping', 'controlled_start_pending', 'controlled_start_monitoring')
        )
        "#,
    )
    .bind(instance_id.0)
    .fetch_one(&mut **tx)
    .await
    .map_err(|e| map_db_err("check breaker lock", e))?;

    let has_active_manual_stop_lock: bool = sqlx::query_scalar(
        r#"
        SELECT EXISTS(
            SELECT 1
            FROM maintenance_locks
            WHERE instance_id = $1
              AND lock_type = 'manual_stop'
              AND released_at IS NULL
              AND (expires_at IS NULL OR expires_at > $2)
        )
        "#,
    )
    .bind(instance_id.0)
    .bind(now)
    .fetch_one(&mut **tx)
    .await
    .map_err(|e| map_db_err("check manual_stop lock", e))?;

    let has_active_maintenance_lock: bool = sqlx::query_scalar(
        r#"
        SELECT EXISTS(
            SELECT 1
            FROM maintenance_locks
            WHERE instance_id = $1
              AND lock_type = 'maintenance'
              AND released_at IS NULL
              AND (expires_at IS NULL OR expires_at > $2)
        )
        "#,
    )
    .bind(instance_id.0)
    .bind(now)
    .fetch_one(&mut **tx)
    .await
    .map_err(|e| map_db_err("check maintenance lock", e))?;

    let has_unknown_job: bool = sqlx::query_scalar(
        r#"
        SELECT EXISTS(
            SELECT 1
            FROM jobs
            WHERE instance_id = $1
              AND status IN ('unknown_outcome', 'waiting_verification')
        )
        "#,
    )
    .bind(instance_id.0)
    .fetch_one(&mut **tx)
    .await
    .map_err(|e| map_db_err("check unknown job", e))?;

    let active_account_region_rotations: i64 = sqlx::query_scalar(
        r#"
        SELECT COUNT(*)
        FROM ip_rotation_runs r
        JOIN instances inst ON inst.id = r.instance_id
        WHERE r.cloud_account_id = $1
          AND inst.region = $2
          AND r.instance_id <> $3
          AND r.finished_at IS NULL
          AND r.phase IN ('precheck', 'stopping', 'stopped', 'starting', 'running')
        "#,
    )
    .bind(instance.cloud_account_id.0)
    .bind(&instance.region)
    .bind(instance_id.0)
    .fetch_one(&mut **tx)
    .await
    .map_err(|e| map_db_err("count active account region rotations", e))?;

    let policy_row = sqlx::query(
        r#"
        SELECT id, instance_id, tenant_user_id, cloud_account_id, resource_generation,
               is_enabled, interval_mode, interval_hours, time_of_day, day_of_week,
               cron_expr, iana_timezone, maintenance_window_start, maintenance_window_end,
               cooldown_seconds, daily_limit, policy_version, next_run_at, last_rotated_at,
               updated_at
        FROM ip_rotation_policies
        WHERE instance_id = $1
        "#,
    )
    .bind(instance_id.0)
    .fetch_optional(&mut **tx)
    .await
    .map_err(|e| map_db_err("load policy for preflight", e))?;
    let policy = policy_row.as_ref().map(decode_policy_row).transpose()?;

    let latest_run_at: Option<DateTime<Utc>> = sqlx::query_scalar(
        r#"
        SELECT MAX(COALESCE(finished_at, started_at))
        FROM ip_rotation_runs
        WHERE instance_id = $1
          AND phase IN ('running', 'dns_sync', 'completed', 'paused_for_lock')
        "#,
    )
    .bind(instance_id.0)
    .fetch_one(&mut **tx)
    .await
    .map_err(|e| map_db_err("load latest rotation timestamp", e))?;

    let last_rotated_at = match (
        policy.as_ref().and_then(|p| p.last_rotated_at),
        latest_run_at,
    ) {
        (Some(a), Some(b)) => Some(a.max(b)),
        (Some(a), None) => Some(a),
        (None, Some(b)) => Some(b),
        (None, None) => None,
    };

    let utc_day_start = now
        .date_naive()
        .and_hms_opt(0, 0, 0)
        .map(|ndt| ndt.and_utc())
        .unwrap_or(now);

    let rotations_today_utc: i64 = sqlx::query_scalar(
        r#"
        SELECT COUNT(*)
        FROM ip_rotation_runs
        WHERE instance_id = $1
          AND started_at >= $2
          AND phase NOT IN ('precheck', 'failed')
        "#,
    )
    .bind(instance_id.0)
    .bind(utc_day_start)
    .fetch_one(&mut **tx)
    .await
    .map_err(|e| map_db_err("count rotations today", e))?;

    let (user_daily_rotations_limit, user_daily_rotations_used) =
        if let Some(owner_uid) = instance.tenant_user_id {
            let max_lim: Option<i32> = sqlx::query_scalar(
                r#"
                SELECT max_daily_ip_rotations
                FROM user_quotas
                WHERE tenant_user_id = $1
                "#,
            )
            .bind(owner_uid.0)
            .fetch_optional(&mut **tx)
            .await
            .map_err(|e| map_db_err("load user_quotas", e))?;

            let counter_row = sqlx::query(
                r#"
                SELECT daily_ip_rot_utc_date, daily_ip_rotations_used, daily_ip_rotations_reserved
                FROM user_quota_counters
                WHERE tenant_user_id = $1
                "#,
            )
            .bind(owner_uid.0)
            .fetch_optional(&mut **tx)
            .await
            .map_err(|e| map_db_err("load user_quota_counters", e))?;

            let used = match counter_row {
                Some(cr) => {
                    let cdate: chrono::NaiveDate = cr
                        .try_get("daily_ip_rot_utc_date")
                        .map_err(|e| map_db_err("daily_ip_rot_utc_date", e))?;
                    if cdate == now.date_naive() {
                        let u: i32 = cr
                            .try_get("daily_ip_rotations_used")
                            .map_err(|e| map_db_err("daily_ip_rotations_used", e))?;
                        let r: i32 = cr
                            .try_get("daily_ip_rotations_reserved")
                            .map_err(|e| map_db_err("daily_ip_rotations_reserved", e))?;
                        u + r
                    } else {
                        0
                    }
                }
                None => 0,
            };
            (max_lim, used)
        } else {
            (None, 0)
        };

    let recent_rows = sqlx::query(
        r#"
        SELECT host(new_public_ipv4) AS new_ip, host(old_public_ipv4) AS old_ip
        FROM instance_ip_history
        WHERE instance_id = $1
        ORDER BY observed_at DESC, id DESC
        LIMIT 10
        "#,
    )
    .bind(instance_id.0)
    .fetch_all(&mut **tx)
    .await
    .map_err(|e| map_db_err("load recent ip history", e))?;

    let mut recent_ipv4s = Vec::new();
    for r in recent_rows {
        if let Ok(Some(s)) = r.try_get::<Option<String>, _>("new_ip") {
            if let Ok(ip) = s.parse::<IpAddr>() {
                if !recent_ipv4s.contains(&ip) {
                    recent_ipv4s.push(ip);
                }
            }
        }
        if let Ok(Some(s)) = r.try_get::<Option<String>, _>("old_ip") {
            if let Ok(ip) = s.parse::<IpAddr>() {
                if !recent_ipv4s.contains(&ip) {
                    recent_ipv4s.push(ip);
                }
            }
        }
    }

    let linked_dns_bindings_count: i64 = sqlx::query_scalar(
        r#"
        SELECT COUNT(*)
        FROM dns_bindings
        WHERE instance_id = $1
          AND deleted_at IS NULL
          AND status <> 'withdrawn'
          AND sync_on_events = true
        "#,
    )
    .bind(instance_id.0)
    .fetch_one(&mut **tx)
    .await
    .map_err(|e| map_db_err("count linked dns bindings", e))?;

    Ok(Some(RotationPreflightContext {
        instance,
        deleted_at,
        account_enabled,
        credential_id,
        credential_version,
        credential_active,
        owner_user_status,
        owner_expires_at,
        owner_grant_active,
        owner_grant_actions,
        has_active_breaker_lock,
        has_active_manual_stop_lock,
        has_active_maintenance_lock,
        has_unknown_job,
        active_account_region_rotations,
        policy,
        last_rotated_at,
        rotations_today_utc,
        user_daily_rotations_limit,
        user_daily_rotations_used,
        recent_ipv4s,
        linked_dns_bindings_count,
    }))
}

async fn assert_rotate_ip_grant_in_tx(
    tx: &mut Transaction<'_, Postgres>,
    principal: &AuthPrincipal,
    cloud_account_id: Uuid,
) -> CoreResult<()> {
    if principal.role.is_super_admin() {
        return Ok(());
    }
    let grant_ok: Option<Uuid> = sqlx::query_scalar(
        r#"
        SELECT id
        FROM user_account_grants
        WHERE tenant_user_id = $1
          AND cloud_account_id = $2
          AND status = 'active'
          AND (expires_at IS NULL OR expires_at > now())
          AND 'rotate_ip' = ANY(allowed_actions)
        "#,
    )
    .bind(principal.user_id.0)
    .bind(cloud_account_id)
    .fetch_optional(&mut **tx)
    .await
    .map_err(|e| map_db_err("check rotate_ip grant", e))?;

    if grant_ok.is_none() {
        return Err(CoreError::new(
            ErrorCode::Forbidden,
            "account grant does not authorize rotate_ip",
        ));
    }
    Ok(())
}

fn compute_batch_status_from_items(items: &[IpRotationBatchItemRecord]) -> IpRotationBatchStatus {
    if items.iter().any(|i| {
        matches!(
            i.status,
            IpRotationBatchItemStatus::Queued | IpRotationBatchItemStatus::Running
        )
    }) {
        return IpRotationBatchStatus::Running;
    }
    let succeeded = items
        .iter()
        .filter(|i| i.status == IpRotationBatchItemStatus::Succeeded)
        .count();
    if succeeded == items.len() && !items.is_empty() {
        IpRotationBatchStatus::Succeeded
    } else if succeeded > 0 {
        IpRotationBatchStatus::PartialSuccess
    } else if !items.is_empty()
        && items
            .iter()
            .all(|i| i.status == IpRotationBatchItemStatus::Cancelled)
    {
        IpRotationBatchStatus::Cancelled
    } else {
        IpRotationBatchStatus::Failed
    }
}

const fn batch_status_to_db(st: IpRotationBatchStatus) -> &'static str {
    match st {
        IpRotationBatchStatus::Queued => "queued",
        IpRotationBatchStatus::Running => "running",
        IpRotationBatchStatus::PartialSuccess => "partial_success",
        IpRotationBatchStatus::Succeeded => "succeeded",
        IpRotationBatchStatus::Failed => "failed",
        IpRotationBatchStatus::Cancelled => "cancelled",
    }
}

const fn batch_item_status_to_db(st: IpRotationBatchItemStatus) -> &'static str {
    match st {
        IpRotationBatchItemStatus::Queued => "queued",
        IpRotationBatchItemStatus::Running => "running",
        IpRotationBatchItemStatus::Succeeded => "succeeded",
        IpRotationBatchItemStatus::Failed => "failed",
        IpRotationBatchItemStatus::Skipped => "skipped",
        IpRotationBatchItemStatus::Cancelled => "cancelled",
    }
}

async fn insert_ip_history_in_tx(
    tx: &mut Transaction<'_, Postgres>,
    input: &RecordIpHistoryInput,
) -> CoreResult<InstanceIpHistoryRecord> {
    let old_v6: Vec<IpNet> = input
        .old_ipv6_addresses
        .iter()
        .copied()
        .map(IpNet::from)
        .collect();
    let new_v6: Vec<IpNet> = input
        .new_ipv6_addresses
        .iter()
        .copied()
        .map(IpNet::from)
        .collect();

    let row = sqlx::query(
        r#"
        INSERT INTO instance_ip_history (
            instance_id, tenant_user_id, cloud_account_id, resource_generation,
            job_id, actor_user_id, old_public_ipv4, new_public_ipv4,
            old_ipv6_addresses, new_ipv6_addresses, change_reason, ip_changed, observed_at
        )
        VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13)
        RETURNING id, instance_id, tenant_user_id, cloud_account_id, resource_generation,
                  job_id, actor_user_id,
                  host(old_public_ipv4) AS old_public_ipv4,
                  host(new_public_ipv4) AS new_public_ipv4,
                  ARRAY(SELECT host(x) FROM unnest(old_ipv6_addresses) AS x) AS old_ipv6_addresses,
                  ARRAY(SELECT host(x) FROM unnest(new_ipv6_addresses) AS x) AS new_ipv6_addresses,
                  change_reason, ip_changed, observed_at
        "#,
    )
    .bind(input.instance_id.0)
    .bind(input.tenant_user_id.0)
    .bind(input.cloud_account_id.0)
    .bind(input.resource_generation)
    .bind(input.job_id.map(|j| j.0))
    .bind(input.actor_user_id.map(|u| u.0))
    .bind(input.old_public_ipv4.map(IpNet::from))
    .bind(input.new_public_ipv4.map(IpNet::from))
    .bind(&old_v6)
    .bind(&new_v6)
    .bind(&input.change_reason)
    .bind(input.ip_changed)
    .bind(input.observed_at)
    .fetch_one(&mut **tx)
    .await
    .map_err(|e| map_db_err("insert instance_ip_history", e))?;

    decode_ip_history_row(&row)
}

fn decode_policy_row(row: &PgRow) -> CoreResult<IpRotationPolicyRecord> {
    let mode_str: String = row
        .try_get("interval_mode")
        .map_err(|e| map_db_err("interval_mode", e))?;
    Ok(IpRotationPolicyRecord {
        id: IpRotationPolicyId(row.try_get("id").map_err(|e| map_db_err("policy id", e))?),
        instance_id: InstanceId(
            row.try_get("instance_id")
                .map_err(|e| map_db_err("instance_id", e))?,
        ),
        tenant_user_id: UserId(
            row.try_get("tenant_user_id")
                .map_err(|e| map_db_err("tenant_user_id", e))?,
        ),
        cloud_account_id: AccountId(
            row.try_get("cloud_account_id")
                .map_err(|e| map_db_err("cloud_account_id", e))?,
        ),
        resource_generation: row
            .try_get("resource_generation")
            .map_err(|e| map_db_err("resource_generation", e))?,
        is_enabled: row
            .try_get("is_enabled")
            .map_err(|e| map_db_err("is_enabled", e))?,
        interval_mode: parse_rotation_mode(&mode_str)?,
        interval_hours: row
            .try_get("interval_hours")
            .map_err(|e| map_db_err("interval_hours", e))?,
        time_of_day: row
            .try_get("time_of_day")
            .map_err(|e| map_db_err("time_of_day", e))?,
        day_of_week: row
            .try_get("day_of_week")
            .map_err(|e| map_db_err("day_of_week", e))?,
        cron_expr: row
            .try_get("cron_expr")
            .map_err(|e| map_db_err("cron_expr", e))?,
        iana_timezone: row
            .try_get("iana_timezone")
            .map_err(|e| map_db_err("iana_timezone", e))?,
        maintenance_window_start: row
            .try_get("maintenance_window_start")
            .map_err(|e| map_db_err("maintenance_window_start", e))?,
        maintenance_window_end: row
            .try_get("maintenance_window_end")
            .map_err(|e| map_db_err("maintenance_window_end", e))?,
        cooldown_seconds: row
            .try_get("cooldown_seconds")
            .map_err(|e| map_db_err("cooldown_seconds", e))?,
        daily_limit: row
            .try_get("daily_limit")
            .map_err(|e| map_db_err("daily_limit", e))?,
        policy_version: row
            .try_get("policy_version")
            .map_err(|e| map_db_err("policy_version", e))?,
        next_run_at: row
            .try_get("next_run_at")
            .map_err(|e| map_db_err("next_run_at", e))?,
        last_rotated_at: row
            .try_get("last_rotated_at")
            .map_err(|e| map_db_err("last_rotated_at", e))?,
        updated_at: row
            .try_get("updated_at")
            .map_err(|e| map_db_err("updated_at", e))?,
    })
}

fn decode_ip_history_row(row: &PgRow) -> CoreResult<InstanceIpHistoryRecord> {
    let old_v4: Option<String> = row
        .try_get("old_public_ipv4")
        .map_err(|e| map_db_err("old_public_ipv4", e))?;
    let new_v4: Option<String> = row
        .try_get("new_public_ipv4")
        .map_err(|e| map_db_err("new_public_ipv4", e))?;
    let old_v6_strs: Vec<String> = row
        .try_get("old_ipv6_addresses")
        .map_err(|e| map_db_err("old_ipv6_addresses", e))?;
    let new_v6_strs: Vec<String> = row
        .try_get("new_ipv6_addresses")
        .map_err(|e| map_db_err("new_ipv6_addresses", e))?;

    Ok(InstanceIpHistoryRecord {
        id: row.try_get("id").map_err(|e| map_db_err("hist id", e))?,
        instance_id: InstanceId(
            row.try_get("instance_id")
                .map_err(|e| map_db_err("instance_id", e))?,
        ),
        tenant_user_id: UserId(
            row.try_get("tenant_user_id")
                .map_err(|e| map_db_err("tenant_user_id", e))?,
        ),
        cloud_account_id: AccountId(
            row.try_get("cloud_account_id")
                .map_err(|e| map_db_err("cloud_account_id", e))?,
        ),
        resource_generation: row
            .try_get("resource_generation")
            .map_err(|e| map_db_err("resource_generation", e))?,
        job_id: row
            .try_get::<Option<Uuid>, _>("job_id")
            .map_err(|e| map_db_err("job_id", e))?
            .map(JobId),
        actor_user_id: row
            .try_get::<Option<Uuid>, _>("actor_user_id")
            .map_err(|e| map_db_err("actor_user_id", e))?
            .map(UserId),
        old_public_ipv4: old_v4.as_deref().and_then(|s| s.parse::<IpAddr>().ok()),
        new_public_ipv4: new_v4.as_deref().and_then(|s| s.parse::<IpAddr>().ok()),
        old_ipv6_addresses: old_v6_strs
            .iter()
            .filter_map(|s| s.parse::<IpAddr>().ok())
            .collect(),
        new_ipv6_addresses: new_v6_strs
            .iter()
            .filter_map(|s| s.parse::<IpAddr>().ok())
            .collect(),
        change_reason: row
            .try_get("change_reason")
            .map_err(|e| map_db_err("change_reason", e))?,
        ip_changed: row
            .try_get("ip_changed")
            .map_err(|e| map_db_err("ip_changed", e))?,
        observed_at: row
            .try_get("observed_at")
            .map_err(|e| map_db_err("observed_at", e))?,
    })
}

fn decode_rotation_run_row(row: &PgRow) -> CoreResult<IpRotationRunRecord> {
    let phase_str: String = row.try_get("phase").map_err(|e| map_db_err("phase", e))?;
    let power_str: String = row
        .try_get("old_power_state")
        .map_err(|e| map_db_err("old_power_state", e))?;
    let old_v4: Option<String> = row
        .try_get("old_public_ipv4")
        .map_err(|e| map_db_err("old_public_ipv4", e))?;
    let new_v4: Option<String> = row
        .try_get("new_public_ipv4")
        .map_err(|e| map_db_err("new_public_ipv4", e))?;

    Ok(IpRotationRunRecord {
        id: row.try_get("id").map_err(|e| map_db_err("run id", e))?,
        job_id: JobId(row.try_get("job_id").map_err(|e| map_db_err("job_id", e))?),
        instance_id: InstanceId(
            row.try_get("instance_id")
                .map_err(|e| map_db_err("instance_id", e))?,
        ),
        tenant_user_id: UserId(
            row.try_get("tenant_user_id")
                .map_err(|e| map_db_err("tenant_user_id", e))?,
        ),
        cloud_account_id: AccountId(
            row.try_get("cloud_account_id")
                .map_err(|e| map_db_err("cloud_account_id", e))?,
        ),
        resource_generation: row
            .try_get("resource_generation")
            .map_err(|e| map_db_err("resource_generation", e))?,
        actor_user_id: row
            .try_get::<Option<Uuid>, _>("actor_user_id")
            .map_err(|e| map_db_err("actor_user_id", e))?
            .map(UserId),
        trigger_reason: row
            .try_get("trigger_reason")
            .map_err(|e| map_db_err("trigger_reason", e))?,
        phase: parse_rotation_phase(&phase_str)?,
        old_power_state: parse_power_state(&power_str)?,
        old_public_ipv4: old_v4.as_deref().and_then(|s| s.parse::<IpAddr>().ok()),
        new_public_ipv4: new_v4.as_deref().and_then(|s| s.parse::<IpAddr>().ok()),
        ip_changed: row
            .try_get("ip_changed")
            .map_err(|e| map_db_err("ip_changed", e))?,
        dns_sync_status: row
            .try_get("dns_sync_status")
            .map_err(|e| map_db_err("dns_sync_status", e))?,
        started_at: row
            .try_get("started_at")
            .map_err(|e| map_db_err("started_at", e))?,
        finished_at: row
            .try_get("finished_at")
            .map_err(|e| map_db_err("finished_at", e))?,
        error_message: row
            .try_get("error_message")
            .map_err(|e| map_db_err("error_message", e))?,
    })
}

fn decode_batch_row(row: &PgRow) -> CoreResult<IpRotationBatchRecord> {
    let status_str: String = row
        .try_get("status")
        .map_err(|e| map_db_err("batch status", e))?;
    Ok(IpRotationBatchRecord {
        id: IpRotationBatchId(row.try_get("id").map_err(|e| map_db_err("batch id", e))?),
        external_id: row
            .try_get("external_id")
            .map_err(|e| map_db_err("external_id", e))?,
        tenant_user_id: UserId(
            row.try_get("tenant_user_id")
                .map_err(|e| map_db_err("tenant_user_id", e))?,
        ),
        actor_user_id: UserId(
            row.try_get("actor_user_id")
                .map_err(|e| map_db_err("actor_user_id", e))?,
        ),
        status: parse_batch_status(&status_str)?,
        total_items: row
            .try_get("total_items")
            .map_err(|e| map_db_err("total_items", e))?,
        current_sequence_no: row
            .try_get("current_sequence_no")
            .map_err(|e| map_db_err("current_sequence_no", e))?,
        cooldown_between_items_sec: row
            .try_get("cooldown_between_items_sec")
            .map_err(|e| map_db_err("cooldown_between_items_sec", e))?,
        created_at: row
            .try_get("created_at")
            .map_err(|e| map_db_err("created_at", e))?,
        updated_at: row
            .try_get("updated_at")
            .map_err(|e| map_db_err("updated_at", e))?,
    })
}

fn decode_batch_item_row(row: &PgRow) -> CoreResult<IpRotationBatchItemRecord> {
    let status_str: String = row
        .try_get("status")
        .map_err(|e| map_db_err("item status", e))?;
    Ok(IpRotationBatchItemRecord {
        id: IpRotationBatchItemId(row.try_get("id").map_err(|e| map_db_err("item id", e))?),
        batch_id: IpRotationBatchId(
            row.try_get("batch_id")
                .map_err(|e| map_db_err("batch_id", e))?,
        ),
        tenant_user_id: UserId(
            row.try_get("tenant_user_id")
                .map_err(|e| map_db_err("tenant_user_id", e))?,
        ),
        cloud_account_id: AccountId(
            row.try_get("cloud_account_id")
                .map_err(|e| map_db_err("cloud_account_id", e))?,
        ),
        instance_id: InstanceId(
            row.try_get("instance_id")
                .map_err(|e| map_db_err("instance_id", e))?,
        ),
        resource_generation: row
            .try_get("resource_generation")
            .map_err(|e| map_db_err("resource_generation", e))?,
        sequence_no: row
            .try_get("sequence_no")
            .map_err(|e| map_db_err("sequence_no", e))?,
        job_id: row
            .try_get::<Option<Uuid>, _>("job_id")
            .map_err(|e| map_db_err("job_id", e))?
            .map(JobId),
        status: parse_batch_item_status(&status_str)?,
        started_at: row
            .try_get("started_at")
            .map_err(|e| map_db_err("started_at", e))?,
        finished_at: row
            .try_get("finished_at")
            .map_err(|e| map_db_err("finished_at", e))?,
        error_message: row
            .try_get("error_message")
            .map_err(|e| map_db_err("error_message", e))?,
    })
}

fn decode_instance_entity(
    row: &PgRow,
    deleted_at: Option<DateTime<Utc>>,
) -> CoreResult<InstanceEntity> {
    let aws_acc_raw: String = row
        .try_get("aws_account_id")
        .map_err(|e| map_db_err("aws_account_id", e))?;
    let aws_account_id = AwsAccountId::parse(&aws_acc_raw)
        .unwrap_or_else(|_| AwsAccountId("000000000000".to_string()));
    let platform_str: String = row
        .try_get("platform")
        .map_err(|e| map_db_err("platform", e))?;
    let power_str: String = row
        .try_get("power_state")
        .map_err(|e| map_db_err("power_state", e))?;
    let lc_str: String = row
        .try_get("lifecycle_state")
        .map_err(|e| map_db_err("lifecycle_state", e))?;
    let own_str: String = row
        .try_get("ownership_status")
        .map_err(|e| map_db_err("ownership_status", e))?;
    let ip_type_str: String = row
        .try_get("ip_address_type")
        .map_err(|e| map_db_err("ip_address_type", e))?;
    let pub_v4: Option<IpNet> = row
        .try_get("public_ipv4")
        .map_err(|e| map_db_err("public_ipv4", e))?;
    let priv_v4: Option<IpNet> = row
        .try_get("private_ipv4")
        .map_err(|e| map_db_err("private_ipv4", e))?;
    let ipv6_nets: Vec<IpNet> = row
        .try_get("ipv6_addresses")
        .map_err(|e| map_db_err("ipv6_addresses", e))?;
    let tags_val: Value = row.try_get("tags").map_err(|e| map_db_err("tags", e))?;
    let mut tags: BTreeMap<String, String> = serde_json::from_value(tags_val).unwrap_or_default();
    tags.remove("__cp_notes");

    Ok(InstanceEntity {
        id: InstanceId(row.try_get("id").map_err(|e| map_db_err("inst id", e))?),
        external_id: row
            .try_get("external_id")
            .map_err(|e| map_db_err("external_id", e))?,
        cloud_account_id: AccountId(
            row.try_get("cloud_account_id")
                .map_err(|e| map_db_err("cloud_account_id", e))?,
        ),
        tenant_user_id: row
            .try_get::<Option<Uuid>, _>("tenant_user_id")
            .map_err(|e| map_db_err("tenant_user_id", e))?
            .map(UserId),
        aws_account_id,
        region: row.try_get("region").map_err(|e| map_db_err("region", e))?,
        availability_zone: row
            .try_get("availability_zone")
            .map_err(|e| map_db_err("availability_zone", e))?,
        cloud_name: row
            .try_get("cloud_name")
            .map_err(|e| map_db_err("cloud_name", e))?,
        display_alias: row
            .try_get("display_alias")
            .map_err(|e| map_db_err("display_alias", e))?,
        arn: row.try_get("arn").map_err(|e| map_db_err("arn", e))?,
        resource_generation: row
            .try_get("resource_generation")
            .map_err(|e| map_db_err("resource_generation", e))?,
        cloud_created_at: row
            .try_get("cloud_created_at")
            .map_err(|e| map_db_err("cloud_created_at", e))?,
        platform: match platform_str.as_str() {
            "windows" => InstancePlatform::Windows,
            _ => InstancePlatform::Linux,
        },
        blueprint_id: row
            .try_get("blueprint_id")
            .map_err(|e| map_db_err("blueprint_id", e))?,
        bundle_id: row
            .try_get("bundle_id")
            .map_err(|e| map_db_err("bundle_id", e))?,
        equivalence_group_key: row
            .try_get("equivalence_group_key")
            .map_err(|e| map_db_err("equivalence_group_key", e))?,
        power_state: parse_power_state(&power_str)?,
        lifecycle_state: parse_lifecycle_state(&lc_str)?,
        ownership_status: parse_ownership_status(&own_str)?,
        ip_address_type: parse_ip_address_type(&ip_type_str)?,
        public_ipv4: pub_v4.map(|n| n.addr()),
        private_ipv4: priv_v4.map(|n| n.addr()),
        ipv6_addresses: ipv6_nets.into_iter().map(|n| n.addr()).collect(),
        is_static_ip: row
            .try_get("is_static_ip")
            .map_err(|e| map_db_err("is_static_ip", e))?,
        static_ip_name: row
            .try_get("static_ip_name")
            .map_err(|e| map_db_err("static_ip_name", e))?,
        destroy_protected: row
            .try_get("destroy_protected")
            .map_err(|e| map_db_err("destroy_protected", e))?,
        monitoring_excluded: row
            .try_get("monitoring_excluded")
            .map_err(|e| map_db_err("monitoring_excluded", e))?,
        auto_destroy_authorized: row
            .try_get("auto_destroy_authorized")
            .map_err(|e| map_db_err("auto_destroy_authorized", e))?,
        manual_lock: row
            .try_get("manual_lock")
            .map_err(|e| map_db_err("manual_lock", e))?,
        manual_lock_reason: row
            .try_get("manual_lock_reason")
            .map_err(|e| map_db_err("manual_lock_reason", e))?,
        manual_lock_expires_at: row
            .try_get("manual_lock_expires_at")
            .map_err(|e| map_db_err("manual_lock_expires_at", e))?,
        circuit_breaker_locked: row
            .try_get("circuit_breaker_locked")
            .map_err(|e| map_db_err("circuit_breaker_locked", e))?,
        tags,
        version: row
            .try_get("version")
            .map_err(|e| map_db_err("version", e))?,
        last_synced_at: row
            .try_get("last_synced_at")
            .map_err(|e| map_db_err("last_synced_at", e))?,
        deleted_at,
    })
}

fn decode_dns_binding_row(
    row: &PgRow,
    zone_id: Uuid,
    zone_name: String,
) -> CoreResult<DnsBindingRecord> {
    let record_mode_str: String = row
        .try_get("record_mode")
        .map_err(|e| map_db_err("record_mode", e))?;
    let status_str: String = row
        .try_get("status")
        .map_err(|e| map_db_err("binding status", e))?;
    let last_api_readback_at: Option<DateTime<Utc>> = row
        .try_get("last_api_readback_at")
        .map_err(|e| map_db_err("last_api_readback_at", e))?;
    let last_dns_propagated_at: Option<DateTime<Utc>> = row
        .try_get("last_dns_propagated_at")
        .map_err(|e| map_db_err("last_dns_propagated_at", e))?;
    let last_error: Option<String> = row
        .try_get("last_error")
        .map_err(|e| map_db_err("last_error", e))?;
    let status = parse_binding_status(&status_str)?;
    let propagation_status = if last_dns_propagated_at.is_some() {
        DnsPropagationStatus::Verified
    } else if last_api_readback_at.is_some() {
        DnsPropagationStatus::WaitingCache
    } else if last_error.is_some()
        || matches!(
            status,
            DnsBindingStatus::Error | DnsBindingStatus::PartialFailure
        )
    {
        DnsPropagationStatus::WriteFailed
    } else {
        DnsPropagationStatus::Unknown
    };

    Ok(DnsBindingRecord {
        id: DnsBindingId(row.try_get("id").map_err(|e| map_db_err("binding id", e))?),
        external_id: row
            .try_get("external_id")
            .map_err(|e| map_db_err("external_id", e))?,
        tenant_user_id: UserId(
            row.try_get("tenant_user_id")
                .map_err(|e| map_db_err("tenant_user_id", e))?,
        ),
        cloud_account_id: AccountId(
            row.try_get("cloud_account_id")
                .map_err(|e| map_db_err("cloud_account_id", e))?,
        ),
        instance_id: InstanceId(
            row.try_get("instance_id")
                .map_err(|e| map_db_err("instance_id", e))?,
        ),
        resource_generation: row
            .try_get("resource_generation")
            .map_err(|e| map_db_err("resource_generation", e))?,
        dns_provider_id: DnsProviderId(
            row.try_get("dns_provider_id")
                .map_err(|e| map_db_err("dns_provider_id", e))?,
        ),
        dns_zone_grant_id: DnsZoneGrantId(
            row.try_get("dns_zone_grant_id")
                .map_err(|e| map_db_err("dns_zone_grant_id", e))?,
        ),
        zone_id,
        zone_name,
        fqdn: row.try_get("fqdn").map_err(|e| map_db_err("fqdn", e))?,
        record_mode: parse_record_mode(&record_mode_str)?,
        ttl: row.try_get("ttl").map_err(|e| map_db_err("ttl", e))?,
        dns_group: row
            .try_get("dns_group")
            .map_err(|e| map_db_err("dns_group", e))?,
        proxied: row
            .try_get("proxied")
            .map_err(|e| map_db_err("proxied", e))?,
        naming_template: row
            .try_get("naming_template")
            .map_err(|e| map_db_err("naming_template", e))?,
        sync_on_events: row
            .try_get("sync_on_events")
            .map_err(|e| map_db_err("sync_on_events", e))?,
        withdraw_on_stop_or_delete: row
            .try_get("withdraw_on_stop_or_delete")
            .map_err(|e| map_db_err("withdraw_on_stop_or_delete", e))?,
        binding_version: row
            .try_get("binding_version")
            .map_err(|e| map_db_err("binding_version", e))?,
        status,
        last_a_status: row
            .try_get("last_a_status")
            .map_err(|e| map_db_err("last_a_status", e))?,
        last_aaaa_status: row
            .try_get("last_aaaa_status")
            .map_err(|e| map_db_err("last_aaaa_status", e))?,
        last_api_readback_at,
        last_dns_propagated_at,
        propagation_status,
        conflict_diff: row
            .try_get("conflict_diff")
            .map_err(|e| map_db_err("conflict_diff", e))?,
        last_error,
        created_at: row
            .try_get("created_at")
            .map_err(|e| map_db_err("created_at", e))?,
        updated_at: row
            .try_get("updated_at")
            .map_err(|e| map_db_err("updated_at", e))?,
    })
}

fn decode_managed_record_row(row: &PgRow) -> CoreResult<DnsManagedRecordRow> {
    let rt_str: String = row
        .try_get("record_type")
        .map_err(|e| map_db_err("record_type", e))?;
    let sync_str: String = row
        .try_get("sync_state")
        .map_err(|e| map_db_err("sync_state", e))?;
    let exp_str: Option<String> = row
        .try_get("expected_value")
        .map_err(|e| map_db_err("expected_value", e))?;
    let known_str: Option<String> = row
        .try_get("last_known_value")
        .map_err(|e| map_db_err("last_known_value", e))?;

    Ok(DnsManagedRecordRow {
        id: row.try_get("id").map_err(|e| map_db_err("rec id", e))?,
        dns_binding_id: DnsBindingId(
            row.try_get("dns_binding_id")
                .map_err(|e| map_db_err("dns_binding_id", e))?,
        ),
        tenant_user_id: UserId(
            row.try_get("tenant_user_id")
                .map_err(|e| map_db_err("tenant_user_id", e))?,
        ),
        record_type: match rt_str.as_str() {
            "A" => DnsRecordType::A,
            "AAAA" => DnsRecordType::AAAA,
            other => {
                return Err(CoreError::new(
                    ErrorCode::DatabaseError,
                    format!("unknown dns record_type: {other}"),
                ))
            }
        },
        fqdn: row.try_get("fqdn").map_err(|e| map_db_err("fqdn", e))?,
        provider_record_id: row
            .try_get("provider_record_id")
            .map_err(|e| map_db_err("provider_record_id", e))?,
        member_key: row
            .try_get("member_key")
            .map_err(|e| map_db_err("member_key", e))?,
        expected_value: exp_str.as_deref().and_then(|s| s.parse::<IpAddr>().ok()),
        last_known_value: known_str.as_deref().and_then(|s| s.parse::<IpAddr>().ok()),
        is_managed: row
            .try_get("is_managed")
            .map_err(|e| map_db_err("is_managed", e))?,
        sync_state: parse_sync_state(&sync_str)?,
        last_readback_at: row
            .try_get("last_readback_at")
            .map_err(|e| map_db_err("last_readback_at", e))?,
        updated_at: row
            .try_get("updated_at")
            .map_err(|e| map_db_err("updated_at", e))?,
    })
}

fn extract_zone_meta(
    config_json: &Value,
    zone_name: &str,
) -> Option<(Uuid, bool, Vec<String>, Option<i32>)> {
    let zones = config_json.get("zones")?.as_array()?;
    let target = zone_name.trim().trim_end_matches('.').to_ascii_lowercase();
    for z in zones {
        let zn = z
            .get("zone_name")
            .and_then(Value::as_str)
            .map(|s| s.trim().trim_end_matches('.').to_ascii_lowercase())?;
        if zn == target {
            let id = z
                .get("id")
                .and_then(Value::as_str)
                .and_then(|s| Uuid::parse_str(s).ok())?;
            let enabled = z.get("enabled").and_then(Value::as_bool).unwrap_or(true);
            let suffixes = z
                .get("allowed_suffixes")
                .and_then(Value::as_array)
                .map(|arr| {
                    arr.iter()
                        .filter_map(Value::as_str)
                        .map(ToString::to_string)
                        .collect()
                })
                .unwrap_or_default();
            let max_records = z
                .get("max_records")
                .and_then(Value::as_i64)
                .and_then(|n| i32::try_from(n).ok());
            return Some((id, enabled, suffixes, max_records));
        }
    }
    None
}

fn parse_offset_cursor(cursor: Option<&str>) -> CoreResult<i64> {
    match cursor.map(str::trim).filter(|s| !s.is_empty()) {
        None => Ok(0),
        Some(raw) => raw
            .parse::<i64>()
            .map_err(|_| CoreError::new(ErrorCode::ValidationError, "invalid pagination cursor")),
    }
}

const fn rotation_mode_to_db(mode: IpRotationMode) -> &'static str {
    match mode {
        IpRotationMode::EveryNHours => "every_n_hours",
        IpRotationMode::Daily => "daily",
        IpRotationMode::Weekly => "weekly",
        IpRotationMode::Cron => "cron",
    }
}

fn parse_rotation_mode(raw: &str) -> CoreResult<IpRotationMode> {
    match raw {
        "every_n_hours" => Ok(IpRotationMode::EveryNHours),
        "daily" => Ok(IpRotationMode::Daily),
        "weekly" => Ok(IpRotationMode::Weekly),
        "cron" => Ok(IpRotationMode::Cron),
        other => Err(CoreError::new(
            ErrorCode::DatabaseError,
            format!("unknown ip_rotation_policies.interval_mode: {other}"),
        )),
    }
}

const fn rotation_phase_to_db(phase: IpRotationPhase) -> &'static str {
    match phase {
        IpRotationPhase::Precheck => "precheck",
        IpRotationPhase::Stopping => "stopping",
        IpRotationPhase::Stopped => "stopped",
        IpRotationPhase::Starting => "starting",
        IpRotationPhase::Running => "running",
        IpRotationPhase::DnsSync => "dns_sync",
        IpRotationPhase::Completed => "completed",
        IpRotationPhase::PausedForLock => "paused_for_lock",
        IpRotationPhase::Failed => "failed",
    }
}

fn parse_rotation_phase(raw: &str) -> CoreResult<IpRotationPhase> {
    match raw {
        "precheck" => Ok(IpRotationPhase::Precheck),
        "stopping" => Ok(IpRotationPhase::Stopping),
        "stopped" => Ok(IpRotationPhase::Stopped),
        "starting" => Ok(IpRotationPhase::Starting),
        "running" => Ok(IpRotationPhase::Running),
        "dns_sync" => Ok(IpRotationPhase::DnsSync),
        "completed" => Ok(IpRotationPhase::Completed),
        "paused_for_lock" => Ok(IpRotationPhase::PausedForLock),
        "failed" => Ok(IpRotationPhase::Failed),
        other => Err(CoreError::new(
            ErrorCode::DatabaseError,
            format!("unknown ip_rotation_runs.phase: {other}"),
        )),
    }
}

const fn power_state_to_db(state: InstancePowerState) -> &'static str {
    match state {
        InstancePowerState::Pending => "pending",
        InstancePowerState::Running => "running",
        InstancePowerState::Stopping => "stopping",
        InstancePowerState::Stopped => "stopped",
        InstancePowerState::Rebooting => "rebooting",
        InstancePowerState::Deleting => "deleting",
        InstancePowerState::Deleted => "deleted",
        InstancePowerState::Unmonitored => "unmonitored",
        InstancePowerState::Unknown => "unknown",
    }
}

fn parse_power_state(raw: &str) -> CoreResult<InstancePowerState> {
    match raw {
        "pending" => Ok(InstancePowerState::Pending),
        "running" => Ok(InstancePowerState::Running),
        "stopping" => Ok(InstancePowerState::Stopping),
        "stopped" => Ok(InstancePowerState::Stopped),
        "rebooting" => Ok(InstancePowerState::Rebooting),
        "deleting" => Ok(InstancePowerState::Deleting),
        "deleted" => Ok(InstancePowerState::Deleted),
        "unmonitored" => Ok(InstancePowerState::Unmonitored),
        "unknown" => Ok(InstancePowerState::Unknown),
        other => Err(CoreError::new(
            ErrorCode::DatabaseError,
            format!("unknown power_state: {other}"),
        )),
    }
}

fn parse_lifecycle_state(raw: &str) -> CoreResult<InstanceLifecycleState> {
    match raw {
        "creating" => Ok(InstanceLifecycleState::Creating),
        "active" => Ok(InstanceLifecycleState::Active),
        "unmonitored" => Ok(InstanceLifecycleState::Unmonitored),
        "suspected_missing" => Ok(InstanceLifecycleState::SuspectedMissing),
        "deleting" => Ok(InstanceLifecycleState::Deleting),
        "deleted" => Ok(InstanceLifecycleState::Deleted),
        "transferring" => Ok(InstanceLifecycleState::Transferring),
        other => Err(CoreError::new(
            ErrorCode::DatabaseError,
            format!("unknown lifecycle_state: {other}"),
        )),
    }
}

fn parse_ownership_status(raw: &str) -> CoreResult<OwnershipStatus> {
    match raw {
        "assigned" => Ok(OwnershipStatus::Assigned),
        "unassigned" => Ok(OwnershipStatus::Unassigned),
        "transferred_out" => Ok(OwnershipStatus::TransferredOut),
        other => Err(CoreError::new(
            ErrorCode::DatabaseError,
            format!("unknown ownership_status: {other}"),
        )),
    }
}

fn parse_ip_address_type(raw: &str) -> CoreResult<IpAddressType> {
    match raw {
        "dualstack" => Ok(IpAddressType::Dualstack),
        "ipv4" => Ok(IpAddressType::Ipv4),
        "ipv6" => Ok(IpAddressType::Ipv6),
        other => Err(CoreError::new(
            ErrorCode::DatabaseError,
            format!("unknown ip_address_type: {other}"),
        )),
    }
}

fn parse_user_status(raw: &str) -> CoreResult<UserStatus> {
    match raw {
        "active" => Ok(UserStatus::Active),
        "disabled" => Ok(UserStatus::Disabled),
        "expired" => Ok(UserStatus::Expired),
        other => Err(CoreError::new(
            ErrorCode::DatabaseError,
            format!("unknown user status: {other}"),
        )),
    }
}

fn parse_grant_status(raw: &str) -> CoreResult<GrantStatus> {
    match raw {
        "active" => Ok(GrantStatus::Active),
        "revoked" => Ok(GrantStatus::Revoked),
        "frozen" => Ok(GrantStatus::Frozen),
        other => Err(CoreError::new(
            ErrorCode::DatabaseError,
            format!("unknown grant status: {other}"),
        )),
    }
}

fn parse_batch_status(raw: &str) -> CoreResult<IpRotationBatchStatus> {
    match raw {
        "queued" => Ok(IpRotationBatchStatus::Queued),
        "running" => Ok(IpRotationBatchStatus::Running),
        "partial_success" => Ok(IpRotationBatchStatus::PartialSuccess),
        "succeeded" => Ok(IpRotationBatchStatus::Succeeded),
        "failed" => Ok(IpRotationBatchStatus::Failed),
        "cancelled" => Ok(IpRotationBatchStatus::Cancelled),
        other => Err(CoreError::new(
            ErrorCode::DatabaseError,
            format!("unknown ip_rotation_batches.status: {other}"),
        )),
    }
}

fn parse_batch_item_status(raw: &str) -> CoreResult<IpRotationBatchItemStatus> {
    match raw {
        "queued" => Ok(IpRotationBatchItemStatus::Queued),
        "running" => Ok(IpRotationBatchItemStatus::Running),
        "succeeded" => Ok(IpRotationBatchItemStatus::Succeeded),
        "failed" => Ok(IpRotationBatchItemStatus::Failed),
        "skipped" => Ok(IpRotationBatchItemStatus::Skipped),
        "cancelled" => Ok(IpRotationBatchItemStatus::Cancelled),
        other => Err(CoreError::new(
            ErrorCode::DatabaseError,
            format!("unknown ip_rotation_batch_items.status: {other}"),
        )),
    }
}

fn parse_record_mode(raw: &str) -> CoreResult<DnsRecordMode> {
    match raw {
        "a_only" => Ok(DnsRecordMode::AOnly),
        "aaaa_only" => Ok(DnsRecordMode::AaaaOnly),
        "dualstack" => Ok(DnsRecordMode::Dualstack),
        other => Err(CoreError::new(
            ErrorCode::DatabaseError,
            format!("unknown dns record_mode: {other}"),
        )),
    }
}

fn parse_binding_status(raw: &str) -> CoreResult<DnsBindingStatus> {
    match raw {
        "active" => Ok(DnsBindingStatus::Active),
        "synced" => Ok(DnsBindingStatus::Synced),
        "partial_failure" => Ok(DnsBindingStatus::PartialFailure),
        "conflict" => Ok(DnsBindingStatus::Conflict),
        "syncing" => Ok(DnsBindingStatus::Syncing),
        "withdrawn" => Ok(DnsBindingStatus::Withdrawn),
        "error" => Ok(DnsBindingStatus::Error),
        other => Err(CoreError::new(
            ErrorCode::DatabaseError,
            format!("unknown dns binding status: {other}"),
        )),
    }
}

fn parse_sync_state(raw: &str) -> CoreResult<DnsSyncState> {
    match raw {
        "pending" => Ok(DnsSyncState::Pending),
        "synced" => Ok(DnsSyncState::Synced),
        "conflict_external" => Ok(DnsSyncState::ConflictExternal),
        "withdrawn" => Ok(DnsSyncState::Withdrawn),
        "failed" => Ok(DnsSyncState::Failed),
        other => Err(CoreError::new(
            ErrorCode::DatabaseError,
            format!("unknown dns sync_state: {other}"),
        )),
    }
}

const fn record_type_to_db(rt: DnsRecordType) -> &'static str {
    match rt {
        DnsRecordType::A => "A",
        DnsRecordType::AAAA => "AAAA",
    }
}

const fn binding_status_to_db(st: DnsBindingStatus) -> &'static str {
    match st {
        DnsBindingStatus::Active => "active",
        DnsBindingStatus::Synced => "synced",
        DnsBindingStatus::PartialFailure => "partial_failure",
        DnsBindingStatus::Conflict => "conflict",
        DnsBindingStatus::Syncing => "syncing",
        DnsBindingStatus::Withdrawn => "withdrawn",
        DnsBindingStatus::Error => "error",
    }
}

const fn sync_state_to_db(st: DnsSyncState) -> &'static str {
    match st {
        DnsSyncState::Pending => "pending",
        DnsSyncState::Synced => "synced",
        DnsSyncState::ConflictExternal => "conflict_external",
        DnsSyncState::Withdrawn => "withdrawn",
        DnsSyncState::Failed => "failed",
    }
}

fn map_db_err(context: &str, err: sqlx::Error) -> CoreError {
    if let sqlx::Error::Database(ref db_err) = err {
        if db_err.code().as_deref() == Some("42501") {
            return CoreError::new(
                ErrorCode::Forbidden,
                format!("{context}: RLS or permission denied"),
            );
        }
        if db_err.code().as_deref() == Some("23505") {
            return CoreError::new(
                ErrorCode::ResourceConflict,
                format!("{context}: unique constraint conflict"),
            );
        }
        if db_err.code().as_deref() == Some("23503") {
            return CoreError::new(
                ErrorCode::ResourceConflict,
                format!("{context}: foreign key reference violation"),
            );
        }
    }
    CoreError::new(ErrorCode::DatabaseError, format!("{context}: {err}"))
}
