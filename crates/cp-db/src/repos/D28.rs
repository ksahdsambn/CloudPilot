//! Task D28: Traffic rules, multi-tier thresholds, pool auto-destroy grants, cooldown checkpoints,
//! circuit breaker locks across all 6 `BreakerLockStatus` variants, and controlled cross-month start.

use crate::db::{begin_rls_tx, begin_worker_tx};
use async_trait::async_trait;
use chrono::{DateTime, Datelike, Duration, NaiveDate, Utc};
use cp_core::{
    AccountId, AuthIdentityType, AuthPrincipal, BreakerLockId, BreakerLockStatus, CoreError,
    CoreResult, ErrorCode, ErrorDetail, InstanceId, JobId, JobPriorityLane, PaginationMeta,
    SortDir, TrafficPoolAutoDestroyGrantEntity, TrafficPoolAutoDestroyGrantId,
    TrafficRuleActionMode, TrafficRuleEntity, TrafficRuleId, TrafficRuleRepo,
    TrafficRuleTierEntity, TrafficRuleTierId, TrafficScopeType, TrafficSelectionOrder,
    TrafficTierThresholdKind, UserId,
};
use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sqlx::{PgPool, Postgres, Row, Transaction};
use std::collections::HashMap;
use std::net::IpAddr;
use uuid::Uuid;

pub const EMERGENCY_CHANNEL_MISSING_CODE: &str = "EMERGENCY_CHANNEL_MISSING";
pub const CONTROLLED_START_MONITOR_SECS: i64 = 900;
pub const SAFETY_POLICY_BREAKER_FORCE_STOP: &str = "breaker_emergency_force_stop";
pub const SAFETY_POLICY_CONTROLLED_START: &str = "controlled_start_permit";

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct TrafficRuleTierInput {
    pub tier_order: i16,
    pub threshold_kind: TrafficTierThresholdKind,
    pub threshold_value: i64,
    pub action_mode: TrafficRuleActionMode,
    pub enabled: bool,
    pub reserve_bytes: Option<i64>,
    pub delay_after_stop_minutes: Option<i32>,
    pub cooldown_seconds: Option<i32>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct UpsertTrafficRuleInput {
    pub scope_type: TrafficScopeType,
    pub tenant_user_id: Option<UserId>,
    pub cloud_account_id: Option<AccountId>,
    pub instance_id: Option<InstanceId>,
    pub region: Option<String>,
    pub equivalence_group_key: Option<String>,
    pub control_limit_bytes: Option<i64>,
    pub admin_ceiling_bytes: Option<i64>,
    pub reserve_bytes: i64,
    pub accelerate_collection: bool,
    pub block_create_on_exceed: bool,
    pub max_affected_instances: Option<i32>,
    pub selection_order: Option<TrafficSelectionOrder>,
    pub excluded_instance_ids: Vec<InstanceId>,
    pub countdown_minutes: i32,
    pub snapshot_before_destroy: bool,
    pub post_stop_destroy_delay_sec: Option<i32>,
    pub consecutive_required: i16,
    pub stale_after_seconds: i32,
    pub enabled: bool,
    pub tiers: Vec<TrafficRuleTierInput>,
    pub authorized_instance_ids: Vec<InstanceId>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct TrafficRuleRecord {
    pub entity: TrafficRuleEntity,
    pub pool_ledger_id: Option<Uuid>,
    pub updated_by_user_id: Option<UserId>,
    pub authorized_instance_ids: Vec<InstanceId>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

impl TrafficRuleRecord {
    #[must_use]
    pub fn auto_destroy_enabled(&self) -> bool {
        self.entity.tiers.iter().any(|t| {
            t.enabled
                && matches!(
                    t.action_mode,
                    TrafficRuleActionMode::DestroyNotify
                        | TrafficRuleActionMode::SnapshotThenDestroy
                        | TrafficRuleActionMode::StopThenDelayDestroy
                )
        })
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ControlledStartRecord {
    pub permit_id: Uuid,
    pub breaker_lock_id: BreakerLockId,
    pub instance_id: InstanceId,
    pub resource_generation: i64,
    pub target_billing_month: NaiveDate,
    pub issued_by_user_id: UserId,
    pub issued_at: DateTime<Utc>,
    pub started_at: Option<DateTime<Utc>>,
    pub check_deadline_at: Option<DateTime<Utc>>,
    pub job_id: Option<JobId>,
    pub status: String,
    pub reason: String,
    pub resolved_at: Option<DateTime<Utc>>,
    pub resolution_note: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct BreakerLockRecord {
    pub id: BreakerLockId,
    pub scope_type: String,
    pub instance_id: Option<InstanceId>,
    pub tenant_user_id: Option<UserId>,
    pub cloud_account_id: AccountId,
    pub resource_generation: Option<i64>,
    pub billing_period_month: NaiveDate,
    pub lock_status: BreakerLockStatus,
    pub consecutive_confirmations: i16,
    pub last_confirmed_bucket_end: Option<DateTime<Utc>>,
    pub evidence_sealed: Value,
    pub tripped_at: Option<DateTime<Utc>>,
    pub released_at: Option<DateTime<Utc>>,
    pub released_by_user_id: Option<UserId>,
    pub release_reason: Option<String>,
    pub version: i64,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

impl BreakerLockRecord {
    #[must_use]
    pub fn rule_id_str(&self) -> String {
        self.evidence_sealed
            .get("rule_id")
            .and_then(Value::as_str)
            .map(ToString::to_string)
            .unwrap_or_else(|| self.id.0.to_string())
    }

    #[must_use]
    pub fn reason_str(&self) -> String {
        self.release_reason
            .as_deref()
            .filter(|_| {
                matches!(
                    self.lock_status,
                    BreakerLockStatus::Released | BreakerLockStatus::Clear
                )
            })
            .or_else(|| self.evidence_sealed.get("reason").and_then(Value::as_str))
            .unwrap_or("traffic_threshold_breached")
            .to_string()
    }

    #[must_use]
    pub fn evidence_used_bytes(&self) -> i64 {
        self.evidence_sealed
            .get("used_bytes")
            .and_then(Value::as_i64)
            .unwrap_or(0)
    }

    #[must_use]
    pub fn evidence_threshold_bytes(&self) -> i64 {
        self.evidence_sealed
            .get("threshold_bytes")
            .and_then(Value::as_i64)
            .unwrap_or(0)
    }

    #[must_use]
    pub fn controlled_start_record(&self) -> Option<ControlledStartRecord> {
        self.evidence_sealed
            .get("controlled_start")
            .and_then(|v| serde_json::from_value::<ControlledStartRecord>(v.clone()).ok())
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ThresholdEventRecord {
    pub id: Uuid,
    pub scope_type: String,
    pub scope_id: String,
    pub tenant_user_id: Option<UserId>,
    pub cloud_account_id: Option<AccountId>,
    pub billing_period_month: NaiveDate,
    pub rule_level: String,
    pub event_generation: i64,
    pub policy_version: i64,
    pub measured_bytes: Option<i64>,
    pub limit_bytes: Option<i64>,
    pub evidence_json: Value,
    pub created_at: DateTime<Utc>,
}

#[derive(Clone, Debug)]
pub struct RecordThresholdEventInput {
    pub scope_type: String,
    pub scope_id: String,
    pub tenant_user_id: Option<UserId>,
    pub cloud_account_id: Option<AccountId>,
    pub billing_period_month: NaiveDate,
    pub rule_level: String,
    pub event_generation: i64,
    pub policy_version: i64,
    pub measured_bytes: Option<i64>,
    pub limit_bytes: Option<i64>,
    pub evidence_json: Value,
    pub triggered_at: DateTime<Utc>,
}

#[derive(Clone, Debug)]
pub struct TripBreakerInput {
    pub scope_type: String,
    pub instance_id: Option<InstanceId>,
    pub tenant_user_id: Option<UserId>,
    pub cloud_account_id: AccountId,
    pub resource_generation: Option<i64>,
    pub billing_period_month: NaiveDate,
    pub consecutive_confirmations: i16,
    pub last_confirmed_bucket_end: Option<DateTime<Utc>>,
    pub evidence_sealed: Value,
    pub tripped_at: DateTime<Utc>,
    pub enqueue_force_stop: bool,
    pub rule_id: Option<TrafficRuleId>,
    pub policy_version: Option<i64>,
    pub request_id: Option<String>,
}

#[derive(Clone, Debug)]
pub struct ControlledStartRequest {
    pub reason: String,
    pub target_billing_month: NaiveDate,
    pub request_id: Option<String>,
    pub source_ip: Option<IpAddr>,
}

#[derive(Clone, Debug)]
pub struct ControlledStartOutcome {
    pub breaker: BreakerLockRecord,
    pub permit: ControlledStartRecord,
    pub job_id: JobId,
}

#[derive(Clone, Debug)]
pub struct MonthlyValidTrafficSummary {
    pub latest_bucket_start: DateTime<Utc>,
    pub latest_bucket_end: DateTime<Utc>,
    pub latest_bucket_bytes: i64,
    pub cumulative_valid_bytes: i64,
    pub cumulative_known_bytes: i64,
    pub valid_bucket_count: i64,
}

#[derive(Clone, Debug)]
pub struct InstancePolicyContextRow {
    pub instance_id: InstanceId,
    pub tenant_user_id: Option<UserId>,
    pub cloud_account_id: AccountId,
    pub region: String,
    pub equivalence_group_key: Option<String>,
    pub resource_generation: i64,
    pub power_state: String,
    pub lifecycle_state: String,
    pub destroy_protected: bool,
    pub auto_destroy_authorized: bool,
    pub manual_lock: bool,
    pub circuit_breaker_locked: bool,
    pub has_active_maintenance_lock: bool,
    pub created_at: DateTime<Utc>,
}

#[derive(Clone, Debug)]
pub struct SharedPoolTargetRow {
    pub pool_id: Uuid,
    pub cloud_account_id: AccountId,
    pub region: String,
    pub equivalence_group_key: String,
    pub billing_period_month: NaiveDate,
    pub pool_limit_bytes: Option<i64>,
    pub is_quota_known: bool,
    pub consumed_in_bytes: i64,
    pub consumed_out_bytes: i64,
    pub unverified_bytes: i64,
}

#[derive(Clone, Debug)]
pub struct D28Repo {
    pool: PgPool,
    system_pool: PgPool,
}

impl D28Repo {
    #[must_use]
    pub fn new(pool: PgPool) -> Self {
        Self {
            system_pool: pool.clone(),
            pool,
        }
    }

    #[must_use]
    pub fn with_system_pool(app_pool: PgPool, system_pool: PgPool) -> Self {
        Self {
            pool: app_pool,
            system_pool,
        }
    }

    #[must_use]
    pub fn with_pools(app_pool: PgPool, system_pool: PgPool) -> Self {
        Self::with_system_pool(app_pool, system_pool)
    }

    #[must_use]
    pub fn pool(&self) -> &PgPool {
        &self.pool
    }

    #[must_use]
    pub fn system_pool(&self) -> &PgPool {
        &self.system_pool
    }

    /// Checks if at least one enabled critical notification channel exists (`EMERGENCY_CHANNEL_MISSING` guard).
    pub async fn has_enabled_critical_channel(
        &self,
        owner_user_id: Option<UserId>,
    ) -> CoreResult<bool> {
        let mut tx = begin_worker_tx(&self.system_pool).await?;
        let ok = has_enabled_critical_channel_in_tx(&mut tx, owner_user_id).await?;
        tx.commit()
            .await
            .map_err(|e| map_db_err("commit emergency channel check", e))?;
        Ok(ok)
    }

    pub async fn list_rules(
        &self,
        principal: &AuthPrincipal,
        scope_type: Option<TrafficScopeType>,
        sort_by: &str,
        sort_dir: &str,
        cursor: Option<&str>,
        limit: u32,
    ) -> CoreResult<(Vec<TrafficRuleRecord>, PaginationMeta)> {
        let limit_i64 = i64::from(limit.clamp(1, 200));
        let offset = decode_offset_cursor(cursor)?;
        let order_col = match sort_by {
            "scope_type" => "r.scope_type",
            _ => "r.id",
        };
        let dir = if sort_dir.eq_ignore_ascii_case("desc") {
            "DESC"
        } else {
            "ASC"
        };

        let mut tx = begin_rls_tx(&self.pool, principal).await?;
        let scope_filter = scope_type.map(scope_type_to_db);

        let sql = format!(
            "SELECT r.id, r.external_id, r.scope_type, r.tenant_user_id, r.cloud_account_id,
                    r.instance_id, r.region, r.equivalence_group_key,
                    r.control_limit_bytes, r.admin_ceiling_bytes, r.reserve_bytes,
                    r.accelerate_collection, r.block_create_on_exceed,
                    r.max_affected_instances, r.selection_order, r.excluded_instance_ids,
                    r.countdown_minutes, r.snapshot_before_destroy, r.post_stop_destroy_delay_sec,
                    r.consecutive_required, r.stale_after_seconds, r.enabled,
                    r.policy_version, r.updated_by_user_id, r.created_at, r.updated_at,
                    (SELECT p.id FROM traffic_shared_pool_ledger p
                     WHERE r.scope_type = 'shared_pool'
                       AND p.cloud_account_id = r.cloud_account_id
                       AND p.region = r.region
                       AND p.equivalence_group_key = r.equivalence_group_key
                     ORDER BY p.billing_period_month DESC LIMIT 1) AS pool_ledger_id
             FROM traffic_rules r
             WHERE ($1::text IS NULL OR r.scope_type = $1)
             ORDER BY {order_col} {dir}, r.id {dir}
             LIMIT $2 OFFSET $3"
        );

        let rows = sqlx::query(sqlx::AssertSqlSafe(sql))
            .bind(scope_filter)
            .bind(limit_i64 + 1)
            .bind(offset as i64)
            .fetch_all(&mut *tx)
            .await
            .map_err(|e| map_db_err("list traffic_rules", e))?;

        let has_more = rows.len() as i64 > limit_i64;
        let rows_slice = if has_more {
            &rows[..limit_i64 as usize]
        } else {
            &rows[..]
        };

        let rule_ids: Vec<Uuid> = rows_slice.iter().map(|r| r.get::<Uuid, _>("id")).collect();
        let tiers_map = load_tiers_map_in_tx(&mut tx, &rule_ids).await?;
        let grants_map = load_authorized_instances_map_in_tx(&mut tx, &rule_ids).await?;

        let mut items = Vec::with_capacity(rows_slice.len());
        for row in rows_slice {
            let id: Uuid = row.get("id");
            let tiers = tiers_map.get(&id).cloned().unwrap_or_default();
            let auth_ids = grants_map.get(&id).cloned().unwrap_or_default();
            items.push(row_to_traffic_rule_record(row, tiers, auth_ids)?);
        }
        tx.commit()
            .await
            .map_err(|e| map_db_err("commit list_rules", e))?;

        let next_cursor = if has_more {
            Some(encode_offset_cursor(offset + items.len() as u64))
        } else {
            None
        };
        let meta = PaginationMeta {
            limit: limit.clamp(1, 200),
            next_cursor,
            has_more,
            total_count: None,
            sort_by: if sort_by == "scope_type" {
                "scope_type".to_string()
            } else {
                "id".to_string()
            },
            sort_dir: if dir == "DESC" {
                SortDir::Desc
            } else {
                SortDir::Asc
            },
        };
        Ok((items, meta))
    }

    pub async fn get_rule(
        &self,
        principal: &AuthPrincipal,
        id: TrafficRuleId,
    ) -> CoreResult<Option<TrafficRuleRecord>> {
        let mut tx = begin_rls_tx(&self.pool, principal).await?;
        let rec = get_rule_in_tx(&mut tx, id).await?;
        tx.commit()
            .await
            .map_err(|e| map_db_err("commit get_rule", e))?;
        Ok(rec)
    }

    pub async fn get_rule_system(
        &self,
        id: TrafficRuleId,
    ) -> CoreResult<Option<TrafficRuleRecord>> {
        let mut tx = begin_worker_tx(&self.system_pool).await?;
        let rec = get_rule_in_tx(&mut tx, id).await?;
        tx.commit()
            .await
            .map_err(|e| map_db_err("commit get_rule_system", e))?;
        Ok(rec)
    }

    pub async fn resolve_shared_pool_by_id_or_key(
        &self,
        principal: &AuthPrincipal,
        raw: &str,
    ) -> CoreResult<Option<SharedPoolTargetRow>> {
        let trimmed = raw.trim();
        let mut tx = if principal.role.is_super_admin() {
            begin_worker_tx(&self.system_pool).await?
        } else {
            begin_rls_tx(&self.pool, principal).await?
        };
        let res = if let Ok(uuid) = Uuid::parse_str(trimmed) {
            sqlx::query(
                "SELECT id, cloud_account_id, region, equivalence_group_key, billing_period_month,
                        pool_limit_bytes, is_quota_known, consumed_in_bytes, consumed_out_bytes, unverified_bytes
                 FROM traffic_shared_pool_ledger
                 WHERE id = $1
                 ORDER BY billing_period_month DESC
                 LIMIT 1",
            )
            .bind(uuid)
            .fetch_optional(&mut *tx)
            .await
            .map_err(|e| map_db_err("resolve shared pool by id", e))?
        } else if let Some((acct_str, region, equiv)) = parse_composite_pool_key(trimmed) {
            sqlx::query(
                "SELECT id, cloud_account_id, region, equivalence_group_key, billing_period_month,
                        pool_limit_bytes, is_quota_known, consumed_in_bytes, consumed_out_bytes, unverified_bytes
                 FROM traffic_shared_pool_ledger
                 WHERE cloud_account_id = $1 AND region = $2 AND equivalence_group_key = $3
                 ORDER BY billing_period_month DESC
                 LIMIT 1",
            )
            .bind(acct_str)
            .bind(region)
            .bind(equiv)
            .fetch_optional(&mut *tx)
            .await
            .map_err(|e| map_db_err("resolve shared pool by key", e))?
        } else {
            None
        };
        tx.commit()
            .await
            .map_err(|e| map_db_err("commit resolve_shared_pool", e))?;

        Ok(res.map(|r| SharedPoolTargetRow {
            pool_id: r.get("id"),
            cloud_account_id: AccountId(r.get("cloud_account_id")),
            region: r.get("region"),
            equivalence_group_key: r.get("equivalence_group_key"),
            billing_period_month: r.get("billing_period_month"),
            pool_limit_bytes: r.get("pool_limit_bytes"),
            is_quota_known: r.get("is_quota_known"),
            consumed_in_bytes: r.get("consumed_in_bytes"),
            consumed_out_bytes: r.get("consumed_out_bytes"),
            unverified_bytes: r.get("unverified_bytes"),
        }))
    }

    pub async fn create_rule(
        &self,
        principal: &AuthPrincipal,
        input: &UpsertTrafficRuleInput,
        request_id: Option<&str>,
        source_ip: Option<IpAddr>,
        now: DateTime<Utc>,
    ) -> CoreResult<TrafficRuleRecord> {
        if !principal.role.can_mutate() {
            return Err(CoreError::new(
                ErrorCode::Forbidden,
                "readonly users cannot create traffic rules",
            ));
        }

        let has_auto_destroy = input.tiers.iter().any(|t| {
            t.enabled
                && matches!(
                    t.action_mode,
                    TrafficRuleActionMode::DestroyNotify
                        | TrafficRuleActionMode::SnapshotThenDestroy
                        | TrafficRuleActionMode::StopThenDelayDestroy
                )
        });

        if input.scope_type == TrafficScopeType::SharedPool && !principal.role.is_super_admin() {
            return Err(CoreError::new(
                ErrorCode::Forbidden,
                "only super_admin may configure shared_pool traffic rules",
            ));
        }
        if input.admin_ceiling_bytes.is_some() && !principal.role.is_super_admin() {
            return Err(CoreError::new(
                ErrorCode::Forbidden,
                "only super_admin may set admin_ceiling_bytes",
            ));
        }

        let mut tx = begin_rls_tx(&self.pool, principal).await?;

        let (tenant_user_id, cloud_account_id, instance_id, region, equiv_key) =
            resolve_and_authorize_rule_scope_in_tx(&mut tx, principal, input).await?;

        if let (Some(limit), Some(ceil)) = (input.control_limit_bytes, input.admin_ceiling_bytes) {
            if limit > ceil {
                return Err(CoreError::new(
                    ErrorCode::Forbidden,
                    "control_limit_bytes cannot exceed admin_ceiling_bytes",
                ));
            }
        }

        if has_auto_destroy {
            enforce_auto_destroy_prereq_in_tx(
                &mut tx,
                &self.system_pool,
                principal,
                input.scope_type,
                tenant_user_id,
            )
            .await?;
        }

        let rule_id = TrafficRuleId(Uuid::new_v4());
        let excluded: Vec<Uuid> = input.excluded_instance_ids.iter().map(|i| i.0).collect();

        sqlx::query(
            "INSERT INTO traffic_rules (
                id, scope_type, tenant_user_id, cloud_account_id, instance_id,
                region, equivalence_group_key, control_limit_bytes, admin_ceiling_bytes,
                reserve_bytes, accelerate_collection, block_create_on_exceed,
                max_affected_instances, selection_order, excluded_instance_ids,
                countdown_minutes, snapshot_before_destroy, post_stop_destroy_delay_sec,
                consecutive_required, stale_after_seconds, enabled, policy_version,
                updated_by_user_id, created_at, updated_at
             ) VALUES (
                $1, $2, $3, $4, $5,
                $6, $7, $8, $9,
                $10, $11, $12,
                $13, $14, $15,
                $16, $17, $18,
                $19, $20, $21, 1,
                $22, $23, $23
             )",
        )
        .bind(rule_id.0)
        .bind(scope_type_to_db(input.scope_type))
        .bind(tenant_user_id.map(|u| u.0))
        .bind(cloud_account_id.map(|a| a.0))
        .bind(instance_id.map(|i| i.0))
        .bind(region.as_deref())
        .bind(equiv_key.as_deref())
        .bind(input.control_limit_bytes)
        .bind(input.admin_ceiling_bytes)
        .bind(input.reserve_bytes)
        .bind(input.accelerate_collection)
        .bind(input.block_create_on_exceed)
        .bind(input.max_affected_instances)
        .bind(input.selection_order.map(selection_order_to_db))
        .bind(&excluded)
        .bind(input.countdown_minutes)
        .bind(input.snapshot_before_destroy)
        .bind(input.post_stop_destroy_delay_sec)
        .bind(input.consecutive_required)
        .bind(input.stale_after_seconds)
        .bind(input.enabled)
        .bind(principal.user_id.0)
        .bind(now)
        .execute(&mut *tx)
        .await
        .map_err(|e| map_rule_constraint_err("insert traffic_rules", e))?;

        replace_rule_tiers_in_tx(&mut tx, rule_id, &input.tiers, now).await?;

        if input.scope_type == TrafficScopeType::SharedPool
            && !input.authorized_instance_ids.is_empty()
        {
            if !has_auto_destroy {
                enforce_auto_destroy_prereq_in_tx(
                    &mut tx,
                    &self.system_pool,
                    principal,
                    input.scope_type,
                    tenant_user_id,
                )
                .await?;
            }
            for inst_id in &input.authorized_instance_ids {
                upsert_pool_auto_destroy_grant_in_tx(
                    &mut tx, principal, rule_id, *inst_id, true, now,
                )
                .await?;
            }
        }

        let created = get_rule_in_tx(&mut tx, rule_id)
            .await?
            .ok_or_else(|| CoreError::new(ErrorCode::DatabaseError, "created rule missing"))?;

        append_d28_audit_in_tx(
            &mut tx,
            principal,
            tenant_user_id,
            cloud_account_id,
            instance_id,
            source_ip,
            request_id,
            "traffic_rule.created",
            Some(rule_id.0),
            None,
            Some(json!({
                "rule_id": rule_id.0,
                "scope_type": scope_type_to_db(input.scope_type),
                "enabled": input.enabled,
                "auto_destroy_enabled": created.auto_destroy_enabled(),
                "policy_version": created.entity.policy_version,
            })),
            now,
        )
        .await?;

        tx.commit()
            .await
            .map_err(|e| map_db_err("commit create_rule", e))?;
        Ok(created)
    }

    pub async fn update_rule(
        &self,
        principal: &AuthPrincipal,
        id: TrafficRuleId,
        input: &UpsertTrafficRuleInput,
        request_id: Option<&str>,
        source_ip: Option<IpAddr>,
        now: DateTime<Utc>,
    ) -> CoreResult<Option<TrafficRuleRecord>> {
        if !principal.role.can_mutate() {
            return Err(CoreError::new(
                ErrorCode::Forbidden,
                "readonly users cannot update traffic rules",
            ));
        }

        let mut tx = begin_rls_tx(&self.pool, principal).await?;
        let Some(existing) = get_rule_for_update_in_tx(&mut tx, id).await? else {
            return Ok(None);
        };

        if existing.entity.scope_type != input.scope_type {
            return Err(CoreError::new(
                ErrorCode::ValidationError,
                "cannot change traffic rule scope_type",
            ));
        }
        if existing.entity.scope_type == TrafficScopeType::SharedPool
            && !principal.role.is_super_admin()
        {
            return Err(CoreError::new(
                ErrorCode::Forbidden,
                "only super_admin may update shared_pool traffic rules",
            ));
        }

        enforce_non_relaxation_rules(principal, &existing, input)?;

        let new_auto_destroy = input.tiers.iter().any(|t| {
            t.enabled
                && matches!(
                    t.action_mode,
                    TrafficRuleActionMode::DestroyNotify
                        | TrafficRuleActionMode::SnapshotThenDestroy
                        | TrafficRuleActionMode::StopThenDelayDestroy
                )
        });
        if new_auto_destroy {
            enforce_auto_destroy_prereq_in_tx(
                &mut tx,
                &self.system_pool,
                principal,
                existing.entity.scope_type,
                existing.entity.tenant_user_id,
            )
            .await?;
        }

        let next_ceiling = if principal.role.is_super_admin() {
            input.admin_ceiling_bytes
        } else {
            existing.entity.admin_ceiling_bytes
        };
        if let (Some(limit), Some(ceil)) = (input.control_limit_bytes, next_ceiling) {
            if limit > ceil {
                return Err(CoreError::new(
                    ErrorCode::Forbidden,
                    "control_limit_bytes cannot exceed admin_ceiling_bytes",
                ));
            }
        }

        let excluded: Vec<Uuid> = input.excluded_instance_ids.iter().map(|i| i.0).collect();
        sqlx::query(
            "UPDATE traffic_rules
             SET control_limit_bytes = $2,
                 admin_ceiling_bytes = $3,
                 reserve_bytes = $4,
                 accelerate_collection = $5,
                 block_create_on_exceed = $6,
                 max_affected_instances = $7,
                 selection_order = $8,
                 excluded_instance_ids = $9,
                 countdown_minutes = $10,
                 snapshot_before_destroy = $11,
                 post_stop_destroy_delay_sec = $12,
                 consecutive_required = $13,
                 stale_after_seconds = $14,
                 enabled = $15,
                 policy_version = policy_version + 1,
                 updated_by_user_id = $16,
                 updated_at = $17
             WHERE id = $1",
        )
        .bind(id.0)
        .bind(input.control_limit_bytes)
        .bind(next_ceiling)
        .bind(input.reserve_bytes)
        .bind(input.accelerate_collection)
        .bind(input.block_create_on_exceed)
        .bind(input.max_affected_instances)
        .bind(input.selection_order.map(selection_order_to_db))
        .bind(&excluded)
        .bind(input.countdown_minutes)
        .bind(input.snapshot_before_destroy)
        .bind(input.post_stop_destroy_delay_sec)
        .bind(input.consecutive_required)
        .bind(input.stale_after_seconds)
        .bind(input.enabled)
        .bind(principal.user_id.0)
        .bind(now)
        .execute(&mut *tx)
        .await
        .map_err(|e| map_rule_constraint_err("update traffic_rules", e))?;

        replace_rule_tiers_in_tx(&mut tx, id, &input.tiers, now).await?;

        if existing.entity.scope_type == TrafficScopeType::SharedPool
            && principal.role.is_super_admin()
            && !input.authorized_instance_ids.is_empty()
        {
            for inst_id in &input.authorized_instance_ids {
                upsert_pool_auto_destroy_grant_in_tx(&mut tx, principal, id, *inst_id, true, now)
                    .await?;
            }
        }

        let updated = get_rule_in_tx(&mut tx, id)
            .await?
            .ok_or_else(|| CoreError::new(ErrorCode::DatabaseError, "updated rule missing"))?;

        append_d28_audit_in_tx(
            &mut tx,
            principal,
            existing.entity.tenant_user_id,
            existing.entity.cloud_account_id,
            existing.entity.instance_id,
            source_ip,
            request_id,
            "traffic_rule.updated",
            Some(id.0),
            Some(json!({
                "policy_version": existing.entity.policy_version,
                "enabled": existing.entity.enabled,
                "control_limit_bytes": existing.entity.control_limit_bytes,
                "admin_ceiling_bytes": existing.entity.admin_ceiling_bytes,
            })),
            Some(json!({
                "policy_version": updated.entity.policy_version,
                "enabled": updated.entity.enabled,
                "control_limit_bytes": updated.entity.control_limit_bytes,
                "admin_ceiling_bytes": updated.entity.admin_ceiling_bytes,
            })),
            now,
        )
        .await?;

        tx.commit()
            .await
            .map_err(|e| map_db_err("commit update_rule", e))?;
        Ok(Some(updated))
    }

    pub async fn delete_rule(
        &self,
        principal: &AuthPrincipal,
        id: TrafficRuleId,
        request_id: Option<&str>,
        source_ip: Option<IpAddr>,
        now: DateTime<Utc>,
    ) -> CoreResult<bool> {
        if !principal.role.can_mutate() {
            return Err(CoreError::new(
                ErrorCode::Forbidden,
                "readonly users cannot delete traffic rules",
            ));
        }

        let mut tx = begin_rls_tx(&self.pool, principal).await?;
        let Some(existing) = get_rule_for_update_in_tx(&mut tx, id).await? else {
            return Ok(false);
        };

        if !principal.role.is_super_admin()
            && (existing.entity.scope_type == TrafficScopeType::SharedPool
                || existing.entity.admin_ceiling_bytes.is_some())
        {
            return Err(CoreError::new(
                ErrorCode::Forbidden,
                "admin-enforced traffic rules cannot be deleted by members",
            ));
        }

        sqlx::query("DELETE FROM traffic_rules WHERE id = $1")
            .bind(id.0)
            .execute(&mut *tx)
            .await
            .map_err(|e| map_db_err("delete traffic_rules", e))?;

        append_d28_audit_in_tx(
            &mut tx,
            principal,
            existing.entity.tenant_user_id,
            existing.entity.cloud_account_id,
            existing.entity.instance_id,
            source_ip,
            request_id,
            "traffic_rule.deleted",
            Some(id.0),
            Some(json!({
                "rule_id": id.0,
                "scope_type": scope_type_to_db(existing.entity.scope_type),
                "policy_version": existing.entity.policy_version,
            })),
            None,
            now,
        )
        .await?;

        tx.commit()
            .await
            .map_err(|e| map_db_err("commit delete_rule", e))?;
        Ok(true)
    }

    /// List per-instance auto-destroy grants for a pool rule (accepts rule UUID or pool ledger UUID).
    pub async fn list_pool_auto_destroy_grants(
        &self,
        principal: &AuthPrincipal,
        pool_or_rule_id: &str,
    ) -> CoreResult<Option<(TrafficRuleRecord, Vec<TrafficPoolAutoDestroyGrantEntity>)>> {
        let mut tx = begin_rls_tx(&self.pool, principal).await?;
        let Some(rule) =
            resolve_pool_rule_in_tx(&mut tx, &self.system_pool, pool_or_rule_id).await?
        else {
            return Ok(None);
        };

        let rows = sqlx::query(
            "SELECT id, traffic_rule_id, instance_id, tenant_user_id, cloud_account_id,
                    resource_generation, authorized, authorized_by_user_id, authorized_at, revoked_at
             FROM traffic_pool_auto_destroy_grants
             WHERE traffic_rule_id = $1
             ORDER BY authorized_at DESC, id ASC",
        )
        .bind(rule.entity.id.0)
        .fetch_all(&mut *tx)
        .await
        .map_err(|e| map_db_err("list traffic_pool_auto_destroy_grants", e))?;

        let grants = rows
            .into_iter()
            .map(|r| TrafficPoolAutoDestroyGrantEntity {
                id: TrafficPoolAutoDestroyGrantId(r.get("id")),
                traffic_rule_id: TrafficRuleId(r.get("traffic_rule_id")),
                instance_id: InstanceId(r.get("instance_id")),
                tenant_user_id: UserId(r.get("tenant_user_id")),
                cloud_account_id: AccountId(r.get("cloud_account_id")),
                resource_generation: r.get("resource_generation"),
                authorized: r.get("authorized"),
                authorized_by_user_id: UserId(r.get("authorized_by_user_id")),
                authorized_at: r.get("authorized_at"),
                revoked_at: r.get("revoked_at"),
            })
            .collect();

        tx.commit()
            .await
            .map_err(|e| map_db_err("commit list_pool_auto_destroy_grants", e))?;
        Ok(Some((rule, grants)))
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn set_pool_auto_destroy_grant(
        &self,
        principal: &AuthPrincipal,
        pool_or_rule_id: &str,
        instance_id: InstanceId,
        authorized: bool,
        request_id: Option<&str>,
        source_ip: Option<IpAddr>,
        now: DateTime<Utc>,
    ) -> CoreResult<TrafficPoolAutoDestroyGrantEntity> {
        if !principal.role.is_super_admin() {
            return Err(CoreError::new(
                ErrorCode::Forbidden,
                "only super_admin may manage shared-pool auto-destroy grants",
            ));
        }

        let mut tx = begin_rls_tx(&self.pool, principal).await?;
        let rule = resolve_pool_rule_in_tx(&mut tx, &self.system_pool, pool_or_rule_id)
            .await?
            .ok_or_else(|| {
                CoreError::new(ErrorCode::NotFound, "Shared pool traffic rule not found")
            })?;

        if rule.entity.scope_type != TrafficScopeType::SharedPool {
            return Err(CoreError::new(
                ErrorCode::ValidationError,
                "auto-destroy grants apply only to shared_pool rules",
            ));
        }

        if authorized {
            let inst_owner: Option<Uuid> = sqlx::query_scalar(
                "SELECT tenant_user_id FROM instances WHERE id = $1 AND deleted_at IS NULL",
            )
            .bind(instance_id.0)
            .fetch_optional(&mut *tx)
            .await
            .map_err(|e| map_db_err("load instance owner for pool grant", e))?
            .flatten();

            let owner_uid = inst_owner.map(UserId);
            if !has_enabled_critical_channel_in_tx(&mut tx, owner_uid).await? {
                return Err(emergency_channel_missing_error());
            }
        }

        let grant = upsert_pool_auto_destroy_grant_in_tx(
            &mut tx,
            principal,
            rule.entity.id,
            instance_id,
            authorized,
            now,
        )
        .await?;

        append_d28_audit_in_tx(
            &mut tx,
            principal,
            Some(grant.tenant_user_id),
            Some(grant.cloud_account_id),
            Some(grant.instance_id),
            source_ip,
            request_id,
            if authorized {
                "traffic_pool_auto_destroy_grant.authorized"
            } else {
                "traffic_pool_auto_destroy_grant.revoked"
            },
            Some(rule.entity.id.0),
            None,
            Some(json!({
                "grant_id": grant.id.0,
                "traffic_rule_id": grant.traffic_rule_id.0,
                "instance_id": grant.instance_id.0,
                "resource_generation": grant.resource_generation,
                "authorized": grant.authorized,
            })),
            now,
        )
        .await?;

        tx.commit()
            .await
            .map_err(|e| map_db_err("commit set_pool_auto_destroy_grant", e))?;
        Ok(grant)
    }

    pub async fn get_latest_threshold_event(
        &self,
        scope_type: &str,
        scope_id: &str,
        billing_period_month: NaiveDate,
        rule_level: &str,
    ) -> CoreResult<Option<ThresholdEventRecord>> {
        let mut tx = begin_worker_tx(&self.system_pool).await?;
        let row = sqlx::query(
            "SELECT id, scope_type, scope_id, tenant_user_id, cloud_account_id,
                    billing_period_month, rule_level, event_generation, policy_version,
                    measured_bytes, limit_bytes, evidence_json, created_at
             FROM traffic_threshold_events
             WHERE scope_type = $1
               AND scope_id = $2
               AND billing_period_month = $3
               AND rule_level = $4
             ORDER BY event_generation DESC, created_at DESC
             LIMIT 1",
        )
        .bind(scope_type)
        .bind(scope_id)
        .bind(billing_period_month)
        .bind(rule_level)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| map_db_err("get_latest_threshold_event", e))?;
        tx.commit()
            .await
            .map_err(|e| map_db_err("commit get_latest_threshold_event", e))?;

        Ok(row.map(|r| row_to_threshold_event(&r)))
    }

    /// Inserts a deduplicated threshold event / cooldown checkpoint (`ON CONFLICT DO NOTHING`).
    /// Returns `Some(record)` if inserted (not deduplicated), or `None` if already recorded.
    pub async fn record_threshold_event_if_new(
        &self,
        input: &RecordThresholdEventInput,
    ) -> CoreResult<Option<ThresholdEventRecord>> {
        let mut tx = begin_worker_tx(&self.system_pool).await?;
        let id = Uuid::new_v4();
        let row = sqlx::query(
            "INSERT INTO traffic_threshold_events (
                id, scope_type, scope_id, tenant_user_id, cloud_account_id,
                billing_period_month, rule_level, event_generation, policy_version,
                measured_bytes, limit_bytes, evidence_json, created_at
             ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13)
             ON CONFLICT (scope_type, scope_id, billing_period_month, rule_level, event_generation)
             DO NOTHING
             RETURNING id, scope_type, scope_id, tenant_user_id, cloud_account_id,
                       billing_period_month, rule_level, event_generation, policy_version,
                       measured_bytes, limit_bytes, evidence_json, created_at",
        )
        .bind(id)
        .bind(&input.scope_type)
        .bind(&input.scope_id)
        .bind(input.tenant_user_id.map(|u| u.0))
        .bind(input.cloud_account_id.map(|a| a.0))
        .bind(input.billing_period_month)
        .bind(&input.rule_level)
        .bind(input.event_generation)
        .bind(input.policy_version)
        .bind(input.measured_bytes)
        .bind(input.limit_bytes)
        .bind(&input.evidence_json)
        .bind(input.triggered_at)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| map_db_err("insert traffic_threshold_events", e))?;
        tx.commit()
            .await
            .map_err(|e| map_db_err("commit record_threshold_event_if_new", e))?;

        Ok(row.map(|r| row_to_threshold_event(&r)))
    }

    pub async fn list_breaker_locks(
        &self,
        principal: &AuthPrincipal,
        status: Option<BreakerLockStatus>,
        instance_id: Option<InstanceId>,
        sort_dir: &str,
        cursor: Option<&str>,
        limit: u32,
    ) -> CoreResult<(Vec<BreakerLockRecord>, PaginationMeta)> {
        let limit_i64 = i64::from(limit.clamp(1, 200));
        let offset = decode_offset_cursor(cursor)?;
        let dir = if sort_dir.eq_ignore_ascii_case("asc") {
            "ASC"
        } else {
            "DESC"
        };

        let mut tx = begin_rls_tx(&self.pool, principal).await?;
        let status_str = status.map(breaker_status_to_db);
        let sql = format!(
            "SELECT id, scope_type, instance_id, tenant_user_id, cloud_account_id,
                    resource_generation, billing_period_month, lock_status,
                    consecutive_confirmations, last_confirmed_bucket_end, evidence_sealed,
                    tripped_at, released_at, released_by_user_id, release_reason,
                    version, created_at, updated_at
             FROM circuit_breaker_locks
             WHERE ($1::text IS NULL OR lock_status = $1)
               AND ($2::uuid IS NULL OR instance_id = $2)
             ORDER BY COALESCE(tripped_at, created_at) {dir}, id {dir}
             LIMIT $3 OFFSET $4"
        );
        let rows = sqlx::query(sqlx::AssertSqlSafe(sql))
            .bind(status_str)
            .bind(instance_id.map(|i| i.0))
            .bind(limit_i64 + 1)
            .bind(offset as i64)
            .fetch_all(&mut *tx)
            .await
            .map_err(|e| map_db_err("list circuit_breaker_locks", e))?;
        tx.commit()
            .await
            .map_err(|e| map_db_err("commit list_breaker_locks", e))?;

        let has_more = rows.len() as i64 > limit_i64;
        let rows_slice = if has_more {
            &rows[..limit_i64 as usize]
        } else {
            &rows[..]
        };

        let mut items = Vec::with_capacity(rows_slice.len());
        for r in rows_slice {
            items.push(row_to_breaker_lock(r)?);
        }

        let next_cursor = if has_more {
            Some(encode_offset_cursor(offset + items.len() as u64))
        } else {
            None
        };
        Ok((
            items,
            PaginationMeta {
                limit: limit.clamp(1, 200),
                next_cursor,
                has_more,
                total_count: None,
                sort_by: "locked_at".to_string(),
                sort_dir: if dir == "ASC" {
                    SortDir::Asc
                } else {
                    SortDir::Desc
                },
            },
        ))
    }

    pub async fn get_breaker_lock(
        &self,
        principal: &AuthPrincipal,
        id: BreakerLockId,
    ) -> CoreResult<Option<BreakerLockRecord>> {
        let mut tx = begin_rls_tx(&self.pool, principal).await?;
        let row = get_breaker_row_in_tx(&mut tx, id).await?;
        tx.commit()
            .await
            .map_err(|e| map_db_err("commit get_breaker_lock", e))?;
        row.map(|r| row_to_breaker_lock(&r)).transpose()
    }

    pub async fn get_breaker_lock_system(
        &self,
        id: BreakerLockId,
    ) -> CoreResult<Option<BreakerLockRecord>> {
        let mut tx = begin_worker_tx(&self.system_pool).await?;
        let row = get_breaker_row_in_tx(&mut tx, id).await?;
        tx.commit()
            .await
            .map_err(|e| map_db_err("commit get_breaker_lock_system", e))?;
        row.map(|r| row_to_breaker_lock(&r)).transpose()
    }

    /// Trip a circuit breaker lock (`Clear`/`Released` -> `Active`), lock instance, and optionally
    /// enqueue a Priority-0 (`ProtectionCritical`) emergency `stop_instance` job (`TB-01`).
    pub async fn trip_breaker_lock(
        &self,
        input: &TripBreakerInput,
    ) -> CoreResult<(BreakerLockRecord, Option<JobId>)> {
        let mut tx = begin_worker_tx(&self.system_pool).await?;

        let existing = if let Some(inst_id) = input.instance_id {
            sqlx::query(
                "SELECT id, scope_type, instance_id, tenant_user_id, cloud_account_id,
                        resource_generation, billing_period_month, lock_status,
                        consecutive_confirmations, last_confirmed_bucket_end, evidence_sealed,
                        tripped_at, released_at, released_by_user_id, release_reason,
                        version, created_at, updated_at
                 FROM circuit_breaker_locks
                 WHERE instance_id = $1
                   AND billing_period_month = $2
                   AND lock_status IN ('active', 're_stopping', 'controlled_start_pending', 'controlled_start_monitoring')
                 FOR UPDATE",
            )
            .bind(inst_id.0)
            .bind(input.billing_period_month)
            .fetch_optional(&mut *tx)
            .await
            .map_err(|e| map_db_err("select active breaker lock", e))?
        } else {
            None
        };

        let lock = if let Some(row) = existing {
            let current = row_to_breaker_lock(&row)?;
            let updated = sqlx::query(
                "UPDATE circuit_breaker_locks
                 SET consecutive_confirmations = $2,
                     last_confirmed_bucket_end = COALESCE($3, last_confirmed_bucket_end),
                     evidence_sealed = evidence_sealed || $4,
                     version = version + 1,
                     updated_at = $5
                 WHERE id = $1
                 RETURNING id, scope_type, instance_id, tenant_user_id, cloud_account_id,
                           resource_generation, billing_period_month, lock_status,
                           consecutive_confirmations, last_confirmed_bucket_end, evidence_sealed,
                           tripped_at, released_at, released_by_user_id, release_reason,
                           version, created_at, updated_at",
            )
            .bind(current.id.0)
            .bind(input.consecutive_confirmations)
            .bind(input.last_confirmed_bucket_end)
            .bind(&input.evidence_sealed)
            .bind(input.tripped_at)
            .fetch_one(&mut *tx)
            .await
            .map_err(|e| map_db_err("update existing active breaker lock", e))?;
            row_to_breaker_lock(&updated)?
        } else {
            let id = Uuid::new_v4();
            let inserted = sqlx::query(
                "INSERT INTO circuit_breaker_locks (
                    id, scope_type, instance_id, tenant_user_id, cloud_account_id,
                    resource_generation, billing_period_month, lock_status,
                    consecutive_confirmations, last_confirmed_bucket_end, evidence_sealed,
                    tripped_at, version, created_at, updated_at
                 ) VALUES ($1, $2, $3, $4, $5, $6, $7, 'active', $8, $9, $10, $11, 1, $11, $11)
                 RETURNING id, scope_type, instance_id, tenant_user_id, cloud_account_id,
                           resource_generation, billing_period_month, lock_status,
                           consecutive_confirmations, last_confirmed_bucket_end, evidence_sealed,
                           tripped_at, released_at, released_by_user_id, release_reason,
                           version, created_at, updated_at",
            )
            .bind(id)
            .bind(&input.scope_type)
            .bind(input.instance_id.map(|i| i.0))
            .bind(input.tenant_user_id.map(|u| u.0))
            .bind(input.cloud_account_id.0)
            .bind(input.resource_generation)
            .bind(input.billing_period_month)
            .bind(input.consecutive_confirmations)
            .bind(input.last_confirmed_bucket_end)
            .bind(&input.evidence_sealed)
            .bind(input.tripped_at)
            .fetch_one(&mut *tx)
            .await
            .map_err(|e| map_db_err("insert active circuit_breaker_locks", e))?;
            row_to_breaker_lock(&inserted)?
        };

        let mut job_id = None;
        if let Some(inst_id) = input.instance_id {
            sqlx::query(
                "UPDATE instances
                 SET circuit_breaker_locked = true, version = version + 1, updated_at = $2
                 WHERE id = $1",
            )
            .bind(inst_id.0)
            .bind(input.tripped_at)
            .execute(&mut *tx)
            .await
            .map_err(|e| map_db_err("set instances.circuit_breaker_locked", e))?;

            if input.enqueue_force_stop {
                let dedupe = format!(
                    "breaker-stop:{}:{}:{}",
                    inst_id.0, input.billing_period_month, lock.id.0
                );
                let jid = enqueue_priority_stop_job_in_tx(
                    &mut tx,
                    inst_id,
                    input.tenant_user_id,
                    input.cloud_account_id,
                    input.resource_generation,
                    input.policy_version,
                    &dedupe,
                    json!({
                        "safety_policy": SAFETY_POLICY_BREAKER_FORCE_STOP,
                        "breaker_lock_id": lock.id.0,
                        "rule_id": input.rule_id.map(|r| r.0),
                    }),
                    input.request_id.as_deref(),
                    input.tripped_at,
                )
                .await?;
                job_id = Some(jid);
            }
        }

        append_system_audit_in_tx(
            &mut tx,
            input.tenant_user_id,
            Some(input.cloud_account_id),
            input.instance_id,
            input.resource_generation,
            "traffic_breaker.locked",
            input.rule_id.map(|r| r.0),
            Some(input.evidence_sealed.clone()),
            None,
            Some(json!({
                "breaker_lock_id": lock.id.0,
                "lock_status": breaker_status_to_db(lock.lock_status),
                "job_id": job_id.map(|j| j.0),
            })),
            input.request_id.as_deref(),
            input.tripped_at,
        )
        .await?;

        tx.commit()
            .await
            .map_err(|e| map_db_err("commit trip_breaker_lock", e))?;
        Ok((lock, job_id))
    }

    /// Transitions an `Active` or `ControlledStartMonitoring` breaker into `ReStopping`
    /// and enqueues a Priority-0 (`ProtectionCritical`) `stop_instance` job (`TB-02`, `TB-08`).
    pub async fn transition_to_re_stopping(
        &self,
        id: BreakerLockId,
        expected_version: i64,
        reason: &str,
        audit_action: &str,
        now: DateTime<Utc>,
    ) -> CoreResult<(BreakerLockRecord, Option<JobId>)> {
        let mut tx = begin_worker_tx(&self.system_pool).await?;
        let Some(row) = get_breaker_row_for_update_in_tx(&mut tx, id).await? else {
            return Err(CoreError::new(
                ErrorCode::NotFound,
                "Breaker lock not found",
            ));
        };
        let current = row_to_breaker_lock(&row)?;
        if current.version != expected_version {
            return Err(CoreError::new(
                ErrorCode::ResourceConflict,
                "Breaker lock version conflict",
            ));
        }
        if !matches!(
            current.lock_status,
            BreakerLockStatus::Active | BreakerLockStatus::ControlledStartMonitoring
        ) {
            return Err(CoreError::new(
                ErrorCode::ResourceConflict,
                format!(
                    "cannot transition breaker from {:?} to re_stopping",
                    current.lock_status
                ),
            ));
        }

        let mut next_evidence = current.evidence_sealed.clone();
        if let Some(obj) = next_evidence.as_object_mut() {
            obj.insert("re_stop_reason".to_string(), json!(reason));
            obj.insert("re_stopped_at".to_string(), json!(now));
            if let Some(cs) = obj
                .get_mut("controlled_start")
                .and_then(Value::as_object_mut)
            {
                cs.insert("status".to_string(), json!("failed_restopped"));
                cs.insert("resolved_at".to_string(), json!(now));
                cs.insert("resolution_note".to_string(), json!(reason));
            }
        }

        let updated_row = sqlx::query(
            "UPDATE circuit_breaker_locks
             SET lock_status = 're_stopping',
                 evidence_sealed = $2,
                 version = version + 1,
                 updated_at = $3
             WHERE id = $1 AND version = $4
             RETURNING id, scope_type, instance_id, tenant_user_id, cloud_account_id,
                       resource_generation, billing_period_month, lock_status,
                       consecutive_confirmations, last_confirmed_bucket_end, evidence_sealed,
                       tripped_at, released_at, released_by_user_id, release_reason,
                       version, created_at, updated_at",
        )
        .bind(id.0)
        .bind(&next_evidence)
        .bind(now)
        .bind(expected_version)
        .fetch_one(&mut *tx)
        .await
        .map_err(|e| map_db_err("update breaker to re_stopping", e))?;

        let updated = row_to_breaker_lock(&updated_row)?;
        let mut job_id = None;
        if let Some(inst_id) = updated.instance_id {
            sqlx::query(
                "UPDATE instances
                 SET circuit_breaker_locked = true, version = version + 1, updated_at = $2
                 WHERE id = $1",
            )
            .bind(inst_id.0)
            .bind(now)
            .execute(&mut *tx)
            .await
            .map_err(|e| map_db_err("keep circuit_breaker_locked=true", e))?;

            let dedupe = format!("breaker-restop:{}:v{}", updated.id.0, updated.version);
            let jid = enqueue_priority_stop_job_in_tx(
                &mut tx,
                inst_id,
                updated.tenant_user_id,
                updated.cloud_account_id,
                updated.resource_generation,
                None,
                &dedupe,
                json!({
                    "safety_policy": SAFETY_POLICY_BREAKER_FORCE_STOP,
                    "breaker_lock_id": updated.id.0,
                    "reason": reason,
                }),
                None,
                now,
            )
            .await?;
            job_id = Some(jid);
        }

        append_system_audit_in_tx(
            &mut tx,
            updated.tenant_user_id,
            Some(updated.cloud_account_id),
            updated.instance_id,
            updated.resource_generation,
            audit_action,
            None,
            Some(next_evidence),
            Some(json!({ "lock_status": breaker_status_to_db(current.lock_status) })),
            Some(json!({
                "lock_status": "re_stopping",
                "reason": reason,
                "job_id": job_id.map(|j| j.0),
            })),
            None,
            now,
        )
        .await?;

        tx.commit()
            .await
            .map_err(|e| map_db_err("commit transition_to_re_stopping", e))?;
        Ok((updated, job_id))
    }

    /// Completes `ReStopping` -> `Active` after `StopInstance` succeeds (`TB-02`, `TB-08`).
    pub async fn complete_re_stop(
        &self,
        id: BreakerLockId,
        expected_version: i64,
        now: DateTime<Utc>,
    ) -> CoreResult<BreakerLockRecord> {
        let mut tx = begin_worker_tx(&self.system_pool).await?;
        let Some(row) = get_breaker_row_for_update_in_tx(&mut tx, id).await? else {
            return Err(CoreError::new(
                ErrorCode::NotFound,
                "Breaker lock not found",
            ));
        };
        let current = row_to_breaker_lock(&row)?;
        if current.version != expected_version {
            return Err(CoreError::new(
                ErrorCode::ResourceConflict,
                "Breaker lock version conflict",
            ));
        }
        if current.lock_status != BreakerLockStatus::ReStopping {
            return Err(CoreError::new(
                ErrorCode::ResourceConflict,
                "breaker lock is not in re_stopping state",
            ));
        }

        let updated_row = sqlx::query(
            "UPDATE circuit_breaker_locks
             SET lock_status = 'active',
                 version = version + 1,
                 updated_at = $2
             WHERE id = $1 AND version = $3
             RETURNING id, scope_type, instance_id, tenant_user_id, cloud_account_id,
                       resource_generation, billing_period_month, lock_status,
                       consecutive_confirmations, last_confirmed_bucket_end, evidence_sealed,
                       tripped_at, released_at, released_by_user_id, release_reason,
                       version, created_at, updated_at",
        )
        .bind(id.0)
        .bind(now)
        .bind(expected_version)
        .fetch_one(&mut *tx)
        .await
        .map_err(|e| map_db_err("complete re_stopping -> active", e))?;

        tx.commit()
            .await
            .map_err(|e| map_db_err("commit complete_re_stop", e))?;
        row_to_breaker_lock(&updated_row)
    }

    /// Safely releases/clears a breaker lock (`Active` | `ReStopping` | `ControlledStartPending` |
    /// `ControlledStartMonitoring` -> `Released` or `Clear`), preserving any independent Tier-3
    /// `manual_lock` / `maintenance_locks`.
    #[allow(clippy::too_many_arguments)]
    pub async fn release_breaker_lock(
        &self,
        principal: &AuthPrincipal,
        id: BreakerLockId,
        target_status: BreakerLockStatus,
        release_reason: &str,
        request_id: Option<&str>,
        source_ip: Option<IpAddr>,
        now: DateTime<Utc>,
    ) -> CoreResult<BreakerLockRecord> {
        if !principal.role.can_mutate() {
            return Err(CoreError::new(
                ErrorCode::Forbidden,
                "readonly users cannot release breaker locks",
            ));
        }
        if !matches!(
            target_status,
            BreakerLockStatus::Released | BreakerLockStatus::Clear
        ) {
            return Err(CoreError::new(
                ErrorCode::ValidationError,
                "target release status must be released or clear",
            ));
        }

        // First enforce Forced-RLS read visibility + ownership check via cp_app pool.
        {
            let mut rls_tx = begin_rls_tx(&self.pool, principal).await?;
            let Some(visible_row) = get_breaker_row_in_tx(&mut rls_tx, id).await? else {
                return Err(CoreError::new(
                    ErrorCode::NotFound,
                    "Breaker lock not found",
                ));
            };
            let visible = row_to_breaker_lock(&visible_row)?;
            if !principal.role.is_super_admin() && visible.tenant_user_id != Some(principal.user_id)
            {
                return Err(CoreError::new(
                    ErrorCode::Forbidden,
                    "cannot release breaker lock owned by another user",
                ));
            }
            rls_tx
                .commit()
                .await
                .map_err(|e| map_db_err("commit rls visibility check", e))?;
        }

        let mut tx = begin_worker_tx(&self.system_pool).await?;
        let Some(row) = get_breaker_row_for_update_in_tx(&mut tx, id).await? else {
            return Err(CoreError::new(
                ErrorCode::NotFound,
                "Breaker lock not found",
            ));
        };
        let current = row_to_breaker_lock(&row)?;

        if matches!(
            current.lock_status,
            BreakerLockStatus::Released | BreakerLockStatus::Clear
        ) {
            return Err(CoreError::new(
                ErrorCode::ResourceConflict,
                "breaker lock is already released or clear",
            ));
        }

        let mut next_evidence = current.evidence_sealed.clone();
        if let Some(obj) = next_evidence.as_object_mut() {
            if let Some(cs) = obj
                .get_mut("controlled_start")
                .and_then(Value::as_object_mut)
            {
                if cs.get("resolved_at").is_none_or(Value::is_null) {
                    cs.insert("status".to_string(), json!("consumed_passed"));
                    cs.insert("resolved_at".to_string(), json!(now));
                    cs.insert("resolution_note".to_string(), json!(release_reason));
                }
            }
        }

        let updated_row = sqlx::query(
            "UPDATE circuit_breaker_locks
             SET lock_status = $2,
                 evidence_sealed = $3,
                 released_at = $4,
                 released_by_user_id = $5,
                 release_reason = $6,
                 version = version + 1,
                 updated_at = $4
             WHERE id = $1
             RETURNING id, scope_type, instance_id, tenant_user_id, cloud_account_id,
                       resource_generation, billing_period_month, lock_status,
                       consecutive_confirmations, last_confirmed_bucket_end, evidence_sealed,
                       tripped_at, released_at, released_by_user_id, release_reason,
                       version, created_at, updated_at",
        )
        .bind(id.0)
        .bind(breaker_status_to_db(target_status))
        .bind(&next_evidence)
        .bind(now)
        .bind(principal.user_id.0)
        .bind(release_reason)
        .fetch_one(&mut *tx)
        .await
        .map_err(|e| map_db_err("release circuit_breaker_locks", e))?;

        let updated = row_to_breaker_lock(&updated_row)?;
        if let Some(inst_id) = updated.instance_id {
            let remaining_active: i64 = sqlx::query_scalar(
                "SELECT count(*)
                 FROM circuit_breaker_locks
                 WHERE instance_id = $1
                   AND id <> $2
                   AND lock_status IN ('active', 're_stopping', 'controlled_start_pending', 'controlled_start_monitoring')",
            )
            .bind(inst_id.0)
            .bind(id.0)
            .fetch_one(&mut *tx)
            .await
            .map_err(|e| map_db_err("count remaining active breakers", e))?;

            if remaining_active == 0 {
                sqlx::query(
                    "UPDATE instances
                     SET circuit_breaker_locked = false, version = version + 1, updated_at = $2
                     WHERE id = $1",
                )
                .bind(inst_id.0)
                .bind(now)
                .execute(&mut *tx)
                .await
                .map_err(|e| map_db_err("clear instances.circuit_breaker_locked", e))?;
            }
        }

        append_d28_audit_in_tx(
            &mut tx,
            principal,
            updated.tenant_user_id,
            Some(updated.cloud_account_id),
            updated.instance_id,
            source_ip,
            request_id,
            "traffic_breaker.released",
            None,
            Some(json!({ "lock_status": breaker_status_to_db(current.lock_status) })),
            Some(json!({
                "lock_status": breaker_status_to_db(updated.lock_status),
                "release_reason": release_reason,
            })),
            now,
        )
        .await?;

        tx.commit()
            .await
            .map_err(|e| map_db_err("commit release_breaker_lock", e))?;
        Ok(updated)
    }

    /// Issues a single-use cross-month controlled start permit (`Active` -> `ControlledStartPending`)
    /// and enqueues a priority `start_instance` job (`TB-05`, `NET-03` §3).
    pub async fn issue_controlled_start(
        &self,
        principal: &AuthPrincipal,
        id: BreakerLockId,
        req: &ControlledStartRequest,
        now: DateTime<Utc>,
    ) -> CoreResult<ControlledStartOutcome> {
        if !principal.role.is_super_admin() {
            return Err(CoreError::new(
                ErrorCode::Forbidden,
                "only super_admin may issue controlled_start permits",
            ));
        }
        validate_first_day_of_month(req.target_billing_month)?;

        let mut tx = begin_worker_tx(&self.system_pool).await?;
        let Some(row) = get_breaker_row_for_update_in_tx(&mut tx, id).await? else {
            return Err(CoreError::new(
                ErrorCode::NotFound,
                "Breaker lock not found",
            ));
        };
        let current = row_to_breaker_lock(&row)?;

        if current.lock_status != BreakerLockStatus::Active {
            return Err(CoreError::new(
                ErrorCode::ResourceConflict,
                format!(
                    "controlled_start requires breaker status 'active', found '{}'",
                    breaker_status_to_db(current.lock_status)
                ),
            ));
        }
        if req.target_billing_month <= current.billing_period_month {
            return Err(CoreError::new(
                ErrorCode::ResourceConflict,
                "controlled_start requires a newer UTC billing period month than the tripped lock",
            ));
        }
        let inst_id = current.instance_id.ok_or_else(|| {
            CoreError::new(
                ErrorCode::ValidationError,
                "controlled_start requires an instance-bound breaker lock",
            )
        })?;

        let inst = load_instance_policy_ctx_in_tx(&mut tx, inst_id)
            .await?
            .ok_or_else(|| CoreError::new(ErrorCode::NotFound, "Target instance not found"))?;

        if matches!(
            inst.lifecycle_state.as_str(),
            "deleting" | "deleted" | "archived_missing" | "unmonitored"
        ) {
            return Err(CoreError::new(
                ErrorCode::ResourceConflict,
                "cannot issue controlled_start for terminal or unmonitored instance",
            ));
        }
        if inst.manual_lock || inst.has_active_maintenance_lock {
            return Err(CoreError::new(
                ErrorCode::ResourceConflict,
                "cannot issue controlled_start while Tier-3 manual_lock or maintenance_lock is active",
            ));
        }

        let permit_id = Uuid::new_v4();
        let job_id = JobId(Uuid::new_v4());
        let permit = ControlledStartRecord {
            permit_id,
            breaker_lock_id: id,
            instance_id: inst_id,
            resource_generation: inst.resource_generation,
            target_billing_month: req.target_billing_month,
            issued_by_user_id: principal.user_id,
            issued_at: now,
            started_at: None,
            check_deadline_at: None,
            job_id: Some(job_id),
            status: "pending".to_string(),
            reason: req.reason.clone(),
            resolved_at: None,
            resolution_note: None,
        };

        let mut next_evidence = current.evidence_sealed.clone();
        if let Some(obj) = next_evidence.as_object_mut() {
            obj.insert(
                "controlled_start".to_string(),
                serde_json::to_value(&permit).map_err(|e| {
                    CoreError::new(
                        ErrorCode::InternalError,
                        format!("serialize controlled_start permit: {e}"),
                    )
                })?,
            );
        }

        let dedupe = format!("controlled-start:{}:{}", id.0, permit_id);
        let input_ref = json!({
            "safety_policy": SAFETY_POLICY_CONTROLLED_START,
            "breaker_lock_id": id.0,
            "permit_id": permit_id,
            "target_billing_month": req.target_billing_month.to_string(),
            "monitoring_window_seconds": CONTROLLED_START_MONITOR_SECS,
            "reason": req.reason,
        });

        sqlx::query(
            "INSERT INTO jobs (
                id, tenant_user_id, actor_user_id, cloud_account_id, instance_id,
                target_resource_generation, action_type, trigger_source, dedupe_key,
                status, priority_lane, priority, next_run_at, input_ref, request_id,
                created_at, updated_at
             ) VALUES (
                $1, $2, $3, $4, $5,
                $6, 'start_instance', 'traffic_policy', $7,
                'queued', 0, 1000, $8, $9, $10,
                $8, $8
             )",
        )
        .bind(job_id.0)
        .bind(inst.tenant_user_id.map(|u| u.0))
        .bind(principal.user_id.0)
        .bind(inst.cloud_account_id.0)
        .bind(inst_id.0)
        .bind(inst.resource_generation)
        .bind(&dedupe)
        .bind(now)
        .bind(&input_ref)
        .bind(req.request_id.as_deref())
        .execute(&mut *tx)
        .await
        .map_err(|e| map_db_err("enqueue controlled_start job", e))?;

        let updated_row = sqlx::query(
            "UPDATE circuit_breaker_locks
             SET lock_status = 'controlled_start_pending',
                 evidence_sealed = $2,
                 version = version + 1,
                 updated_at = $3
             WHERE id = $1 AND version = $4
             RETURNING id, scope_type, instance_id, tenant_user_id, cloud_account_id,
                       resource_generation, billing_period_month, lock_status,
                       consecutive_confirmations, last_confirmed_bucket_end, evidence_sealed,
                       tripped_at, released_at, released_by_user_id, release_reason,
                       version, created_at, updated_at",
        )
        .bind(id.0)
        .bind(&next_evidence)
        .bind(now)
        .bind(current.version)
        .fetch_one(&mut *tx)
        .await
        .map_err(|e| map_db_err("update breaker to controlled_start_pending", e))?;

        let breaker = row_to_breaker_lock(&updated_row)?;
        append_d28_audit_in_tx(
            &mut tx,
            principal,
            breaker.tenant_user_id,
            Some(breaker.cloud_account_id),
            Some(inst_id),
            req.source_ip,
            req.request_id.as_deref(),
            "traffic_breaker.controlled_start_issued",
            None,
            Some(json!({ "lock_status": "active" })),
            Some(json!({
                "lock_status": "controlled_start_pending",
                "permit_id": permit_id,
                "job_id": job_id.0,
                "target_billing_month": req.target_billing_month.to_string(),
            })),
            now,
        )
        .await?;

        tx.commit()
            .await
            .map_err(|e| map_db_err("commit issue_controlled_start", e))?;

        Ok(ControlledStartOutcome {
            breaker,
            permit,
            job_id,
        })
    }

    /// Transitions `ControlledStartPending` -> `ControlledStartMonitoring` once the cloud start
    /// reaches `running`, arming the strict 15-minute (`900s`) verification deadline (`TB-06`).
    pub async fn activate_controlled_start_monitoring(
        &self,
        id: BreakerLockId,
        permit_id: Uuid,
        started_at: DateTime<Utc>,
    ) -> CoreResult<BreakerLockRecord> {
        let mut tx = begin_worker_tx(&self.system_pool).await?;
        let Some(row) = get_breaker_row_for_update_in_tx(&mut tx, id).await? else {
            return Err(CoreError::new(
                ErrorCode::NotFound,
                "Breaker lock not found",
            ));
        };
        let current = row_to_breaker_lock(&row)?;
        if current.lock_status != BreakerLockStatus::ControlledStartPending {
            return Err(CoreError::new(
                ErrorCode::ResourceConflict,
                "breaker lock is not in controlled_start_pending state",
            ));
        }

        let mut permit = current.controlled_start_record().ok_or_else(|| {
            CoreError::new(
                ErrorCode::ResourceConflict,
                "missing controlled_start permit record",
            )
        })?;
        if permit.permit_id != permit_id {
            return Err(CoreError::new(
                ErrorCode::ResourceConflict,
                "controlled_start permit_id mismatch",
            ));
        }

        let deadline = started_at + Duration::seconds(CONTROLLED_START_MONITOR_SECS);
        permit.started_at = Some(started_at);
        permit.check_deadline_at = Some(deadline);
        permit.status = "monitoring".to_string();

        let mut next_evidence = current.evidence_sealed.clone();
        if let Some(obj) = next_evidence.as_object_mut() {
            obj.insert(
                "controlled_start".to_string(),
                serde_json::to_value(&permit).map_err(|e| {
                    CoreError::new(ErrorCode::InternalError, format!("serialize permit: {e}"))
                })?,
            );
        }

        let updated_row = sqlx::query(
            "UPDATE circuit_breaker_locks
             SET lock_status = 'controlled_start_monitoring',
                 evidence_sealed = $2,
                 version = version + 1,
                 updated_at = $3
             WHERE id = $1 AND version = $4
             RETURNING id, scope_type, instance_id, tenant_user_id, cloud_account_id,
                       resource_generation, billing_period_month, lock_status,
                       consecutive_confirmations, last_confirmed_bucket_end, evidence_sealed,
                       tripped_at, released_at, released_by_user_id, release_reason,
                       version, created_at, updated_at",
        )
        .bind(id.0)
        .bind(&next_evidence)
        .bind(started_at)
        .bind(current.version)
        .fetch_one(&mut *tx)
        .await
        .map_err(|e| map_db_err("activate controlled_start_monitoring", e))?;

        let updated = row_to_breaker_lock(&updated_row)?;
        if let Some(inst_id) = updated.instance_id {
            sqlx::query(
                "UPDATE instances
                 SET power_state = 'running', version = version + 1, updated_at = $2
                 WHERE id = $1",
            )
            .bind(inst_id.0)
            .bind(started_at)
            .execute(&mut *tx)
            .await
            .map_err(|e| map_db_err("update instance power_state running", e))?;
        }

        append_system_audit_in_tx(
            &mut tx,
            updated.tenant_user_id,
            Some(updated.cloud_account_id),
            updated.instance_id,
            updated.resource_generation,
            "traffic_breaker.controlled_start_active",
            None,
            Some(next_evidence),
            Some(json!({ "lock_status": "controlled_start_pending" })),
            Some(json!({
                "lock_status": "controlled_start_monitoring",
                "permit_id": permit_id,
                "check_deadline_at": deadline,
            })),
            None,
            started_at,
        )
        .await?;

        tx.commit()
            .await
            .map_err(|e| map_db_err("commit activate_controlled_start_monitoring", e))?;
        Ok(updated)
    }

    /// Reverts `ControlledStartPending` -> `Active` if the cloud start attempt failed before running (`TB-05`).
    pub async fn revert_failed_controlled_start(
        &self,
        id: BreakerLockId,
        permit_id: Uuid,
        reason: &str,
        now: DateTime<Utc>,
    ) -> CoreResult<BreakerLockRecord> {
        let mut tx = begin_worker_tx(&self.system_pool).await?;
        let Some(row) = get_breaker_row_for_update_in_tx(&mut tx, id).await? else {
            return Err(CoreError::new(
                ErrorCode::NotFound,
                "Breaker lock not found",
            ));
        };
        let current = row_to_breaker_lock(&row)?;
        if current.lock_status != BreakerLockStatus::ControlledStartPending {
            return Err(CoreError::new(
                ErrorCode::ResourceConflict,
                "breaker lock is not in controlled_start_pending state",
            ));
        }

        let mut next_evidence = current.evidence_sealed.clone();
        if let Some(obj) = next_evidence.as_object_mut() {
            if let Some(cs) = obj
                .get_mut("controlled_start")
                .and_then(Value::as_object_mut)
            {
                if cs.get("permit_id").and_then(Value::as_str) == Some(&permit_id.to_string()) {
                    cs.insert("status".to_string(), json!("start_failed_reverted"));
                    cs.insert("resolved_at".to_string(), json!(now));
                    cs.insert("resolution_note".to_string(), json!(reason));
                }
            }
        }

        let updated_row = sqlx::query(
            "UPDATE circuit_breaker_locks
             SET lock_status = 'active',
                 evidence_sealed = $2,
                 version = version + 1,
                 updated_at = $3
             WHERE id = $1 AND version = $4
             RETURNING id, scope_type, instance_id, tenant_user_id, cloud_account_id,
                       resource_generation, billing_period_month, lock_status,
                       consecutive_confirmations, last_confirmed_bucket_end, evidence_sealed,
                       tripped_at, released_at, released_by_user_id, release_reason,
                       version, created_at, updated_at",
        )
        .bind(id.0)
        .bind(&next_evidence)
        .bind(now)
        .bind(current.version)
        .fetch_one(&mut *tx)
        .await
        .map_err(|e| map_db_err("revert controlled_start_pending -> active", e))?;

        tx.commit()
            .await
            .map_err(|e| map_db_err("commit revert_failed_controlled_start", e))?;
        row_to_breaker_lock(&updated_row)
    }

    /// Loads instance state + active maintenance lock flag via system pool for policy evaluation.
    pub async fn get_instance_policy_context(
        &self,
        instance_id: InstanceId,
    ) -> CoreResult<Option<InstancePolicyContextRow>> {
        let mut tx = begin_worker_tx(&self.system_pool).await?;
        let res = load_instance_policy_ctx_in_tx(&mut tx, instance_id).await?;
        tx.commit()
            .await
            .map_err(|e| map_db_err("commit get_instance_policy_context", e))?;
        Ok(res)
    }

    /// Loads latest complete `Valid` 300s bucket in a specific billing month for safe-unlock / controlled-start checks.
    pub async fn get_latest_valid_bucket_for_month(
        &self,
        instance_id: InstanceId,
        resource_generation: i64,
        billing_period_month: NaiveDate,
    ) -> CoreResult<Option<(DateTime<Utc>, DateTime<Utc>, i64, i64)>> {
        let mut tx = begin_worker_tx(&self.system_pool).await?;
        let row = sqlx::query(
            "SELECT bucket_start, bucket_end, bytes_in, bytes_out
             FROM traffic_metric_buckets_300s
             WHERE instance_id = $1
               AND resource_generation = $2
               AND billing_period_month = $3
               AND data_quality = 'valid'
               AND bytes_in IS NOT NULL
               AND bytes_out IS NOT NULL
             ORDER BY bucket_end DESC
             LIMIT 1",
        )
        .bind(instance_id.0)
        .bind(resource_generation)
        .bind(billing_period_month)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| map_db_err("load latest valid bucket for month", e))?;
        tx.commit()
            .await
            .map_err(|e| map_db_err("commit get_latest_valid_bucket_for_month", e))?;

        Ok(row.map(|r| {
            (
                r.get("bucket_start"),
                r.get("bucket_end"),
                r.get("bytes_in"),
                r.get("bytes_out"),
            )
        }))
    }

    /// Loads the latest complete `Valid` 300s bucket AND cumulative monthly usage across all
    /// `Valid` / known buckets in `billing_period_month` for `(instance_id, resource_generation)`.
    pub async fn get_monthly_valid_traffic_summary(
        &self,
        instance_id: InstanceId,
        resource_generation: i64,
        billing_period_month: NaiveDate,
    ) -> CoreResult<Option<MonthlyValidTrafficSummary>> {
        let mut tx = begin_worker_tx(&self.system_pool).await?;
        let row = sqlx::query(
            "WITH valid_latest AS (
                SELECT bucket_start, bucket_end, (bytes_in + bytes_out)::bigint AS bucket_bytes
                FROM traffic_metric_buckets_300s
                WHERE instance_id = $1
                  AND resource_generation = $2
                  AND billing_period_month = $3
                  AND data_quality = 'valid'
                  AND bytes_in IS NOT NULL
                  AND bytes_out IS NOT NULL
                ORDER BY bucket_end DESC
                LIMIT 1
            ),
            monthly_agg AS (
                SELECT
                    COALESCE(SUM(CASE WHEN data_quality = 'valid' AND bytes_in IS NOT NULL AND bytes_out IS NOT NULL
                        THEN (bytes_in + bytes_out)::bigint ELSE 0 END), 0)::bigint AS cumulative_valid_bytes,
                    COALESCE(SUM(CASE WHEN data_quality NOT IN ('pending_verification', 'unverified_split', 'missing', 'negative_anomaly')
                        THEN COALESCE(bytes_in, 0) + COALESCE(bytes_out, 0) ELSE 0 END), 0)::bigint AS cumulative_known_bytes,
                    COUNT(*) FILTER (WHERE data_quality = 'valid' AND bytes_in IS NOT NULL AND bytes_out IS NOT NULL)::bigint AS valid_bucket_count
                FROM traffic_metric_buckets_300s
                WHERE instance_id = $1
                  AND resource_generation = $2
                  AND billing_period_month = $3
            )
            SELECT v.bucket_start, v.bucket_end, v.bucket_bytes,
                   m.cumulative_valid_bytes, m.cumulative_known_bytes, m.valid_bucket_count
            FROM valid_latest v
            CROSS JOIN monthly_agg m",
        )
        .bind(instance_id.0)
        .bind(resource_generation)
        .bind(billing_period_month)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| map_db_err("load monthly valid traffic summary", e))?;
        tx.commit()
            .await
            .map_err(|e| map_db_err("commit get_monthly_valid_traffic_summary", e))?;

        Ok(row.map(|r| MonthlyValidTrafficSummary {
            latest_bucket_start: r.get("bucket_start"),
            latest_bucket_end: r.get("bucket_end"),
            latest_bucket_bytes: r.get("bucket_bytes"),
            cumulative_valid_bytes: r.get("cumulative_valid_bytes"),
            cumulative_known_bytes: r.get("cumulative_known_bytes"),
            valid_bucket_count: r.get("valid_bucket_count"),
        }))
    }
}

#[async_trait]
impl TrafficRuleRepo for D28Repo {
    async fn find_rule_by_id(
        &self,
        principal: &AuthPrincipal,
        id: TrafficRuleId,
    ) -> CoreResult<Option<TrafficRuleEntity>> {
        Ok(self.get_rule(principal, id).await?.map(|r| r.entity))
    }

    async fn list_rules_for_scope(
        &self,
        principal: &AuthPrincipal,
        scope_type: TrafficScopeType,
    ) -> CoreResult<Vec<TrafficRuleEntity>> {
        let (items, _) = self
            .list_rules(principal, Some(scope_type), "id", "asc", None, 200)
            .await?;
        Ok(items.into_iter().map(|r| r.entity).collect())
    }

    async fn is_pool_auto_destroy_authorized(
        &self,
        rule_id: TrafficRuleId,
        instance_id: InstanceId,
        resource_generation: i64,
    ) -> CoreResult<bool> {
        let mut tx = begin_worker_tx(&self.system_pool).await?;
        let authorized: Option<bool> = sqlx::query_scalar(
            "SELECT authorized
             FROM traffic_pool_auto_destroy_grants
             WHERE traffic_rule_id = $1
               AND instance_id = $2
               AND resource_generation = $3
               AND revoked_at IS NULL",
        )
        .bind(rule_id.0)
        .bind(instance_id.0)
        .bind(resource_generation)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| map_db_err("check is_pool_auto_destroy_authorized", e))?;
        tx.commit()
            .await
            .map_err(|e| map_db_err("commit is_pool_auto_destroy_authorized", e))?;
        Ok(authorized.unwrap_or(false))
    }
}

// =============================================================================
// Internal Helpers
// =============================================================================

#[must_use]
pub fn emergency_channel_missing_error() -> CoreError {
    let mut err = CoreError::new(
        ErrorCode::ResourceConflict,
        "Cannot enable auto_destroy without at least one enabled critical notification channel",
    );
    err.details.push(ErrorDetail {
        field: "auto_destroy_enabled".to_string(),
        reason: "no enabled critical notification channel configured".to_string(),
        code: Some(EMERGENCY_CHANNEL_MISSING_CODE.to_string()),
    });
    err
}

async fn has_enabled_critical_channel_in_tx(
    tx: &mut Transaction<'_, Postgres>,
    owner_user_id: Option<UserId>,
) -> CoreResult<bool> {
    let count: i64 = match owner_user_id {
        Some(uid) => sqlx::query_scalar(
            "SELECT count(*)
             FROM notification_channels c
             WHERE c.deleted_at IS NULL
               AND c.is_enabled = true
               AND c.allow_urgent_override = true
               AND c.scope = 'user'
               AND c.tenant_user_id = $1
               AND (
                   NOT EXISTS (SELECT 1 FROM notification_subscriptions s WHERE s.channel_id = c.id)
                   OR EXISTS (
                       SELECT 1 FROM notification_subscriptions s
                       WHERE s.channel_id = c.id
                         AND s.is_enabled = true
                         AND s.event_type IN ('*', 'all', 'traffic', 'traffic.*', 'traffic.breaker_auto_destroy', 'destruction', 'destruction.*')
                   )
               )",
        )
        .bind(uid.0)
        .fetch_one(&mut **tx)
        .await
        .map_err(|e| map_db_err("check user critical notification channel", e))?,
        None => sqlx::query_scalar(
            "SELECT count(*)
             FROM notification_channels c
             WHERE c.deleted_at IS NULL
               AND c.is_enabled = true
               AND c.allow_urgent_override = true
               AND c.scope = 'system_fault'",
        )
        .fetch_one(&mut **tx)
        .await
        .map_err(|e| map_db_err("check system_fault critical notification channel", e))?,
    };
    Ok(count > 0)
}

async fn enforce_auto_destroy_prereq_in_tx(
    rls_tx: &mut Transaction<'_, Postgres>,
    system_pool: &PgPool,
    principal: &AuthPrincipal,
    scope_type: TrafficScopeType,
    tenant_user_id: Option<UserId>,
) -> CoreResult<()> {
    if let Some(uid) = tenant_user_id {
        let can_auto_destroy: Option<bool> = sqlx::query_scalar(
            "SELECT can_auto_destroy FROM user_quotas WHERE tenant_user_id = $1",
        )
        .bind(uid.0)
        .fetch_optional(&mut **rls_tx)
        .await
        .map_err(|e| map_db_err("check user_quotas.can_auto_destroy", e))?;

        if can_auto_destroy == Some(false) && !principal.role.is_super_admin() {
            return Err(CoreError::new(
                ErrorCode::Forbidden,
                "user quota does not allow auto_destroy",
            ));
        }
    }

    let check_owner = match scope_type {
        TrafficScopeType::SharedPool => None,
        TrafficScopeType::Instance | TrafficScopeType::User => tenant_user_id,
    };

    let mut sys_tx = begin_worker_tx(system_pool).await?;
    let has_chan = has_enabled_critical_channel_in_tx(&mut sys_tx, check_owner).await?;
    sys_tx
        .commit()
        .await
        .map_err(|e| map_db_err("commit critical channel prereq check", e))?;

    if !has_chan {
        return Err(emergency_channel_missing_error());
    }
    Ok(())
}

async fn resolve_and_authorize_rule_scope_in_tx(
    tx: &mut Transaction<'_, Postgres>,
    principal: &AuthPrincipal,
    input: &UpsertTrafficRuleInput,
) -> CoreResult<(
    Option<UserId>,
    Option<AccountId>,
    Option<InstanceId>,
    Option<String>,
    Option<String>,
)> {
    match input.scope_type {
        TrafficScopeType::Instance => {
            let inst_id = input.instance_id.ok_or_else(|| {
                CoreError::new(
                    ErrorCode::ValidationError,
                    "instance scope requires instance_id",
                )
            })?;
            let row = sqlx::query(
                "SELECT id, tenant_user_id, cloud_account_id
                 FROM instances
                 WHERE id = $1 AND deleted_at IS NULL",
            )
            .bind(inst_id.0)
            .fetch_optional(&mut **tx)
            .await
            .map_err(|e| map_db_err("load instance for rule scope", e))?
            .ok_or_else(|| CoreError::new(ErrorCode::NotFound, "Instance not found"))?;

            let owner_uid: Option<Uuid> = row.get("tenant_user_id");
            let account_id = AccountId(row.get("cloud_account_id"));
            let owner_id = owner_uid.map(UserId).ok_or_else(|| {
                CoreError::new(
                    ErrorCode::ResourceConflict,
                    "cannot attach user/instance rule to unassigned instance",
                )
            })?;
            if !principal.role.is_super_admin() && owner_id != principal.user_id {
                return Err(CoreError::new(
                    ErrorCode::Forbidden,
                    "cannot create rule for another user's instance",
                ));
            }
            Ok((Some(owner_id), Some(account_id), Some(inst_id), None, None))
        }
        TrafficScopeType::User => {
            let target_uid = input.tenant_user_id.unwrap_or(principal.user_id);
            if !principal.role.is_super_admin() && target_uid != principal.user_id {
                return Err(CoreError::new(
                    ErrorCode::Forbidden,
                    "members may only create user traffic rules for themselves",
                ));
            }
            Ok((Some(target_uid), None, None, None, None))
        }
        TrafficScopeType::SharedPool => {
            let account_id = input.cloud_account_id.ok_or_else(|| {
                CoreError::new(
                    ErrorCode::ValidationError,
                    "shared_pool scope requires cloud_account_id",
                )
            })?;
            let region = input
                .region
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    CoreError::new(
                        ErrorCode::ValidationError,
                        "shared_pool scope requires region",
                    )
                })?
                .to_string();
            let equiv = input
                .equivalence_group_key
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    CoreError::new(
                        ErrorCode::ValidationError,
                        "shared_pool scope requires equivalence_group_key",
                    )
                })?
                .to_string();
            Ok((None, Some(account_id), None, Some(region), Some(equiv)))
        }
    }
}

fn enforce_non_relaxation_rules(
    principal: &AuthPrincipal,
    existing: &TrafficRuleRecord,
    input: &UpsertTrafficRuleInput,
) -> CoreResult<()> {
    if principal.role.is_super_admin() {
        return Ok(());
    }

    if input.admin_ceiling_bytes != existing.entity.admin_ceiling_bytes {
        return Err(CoreError::new(
            ErrorCode::Forbidden,
            "members cannot modify admin_ceiling_bytes",
        ));
    }

    if let Some(ceil) = existing.entity.admin_ceiling_bytes {
        if let Some(new_limit) = input.control_limit_bytes {
            if new_limit > ceil {
                return Err(CoreError::new(
                    ErrorCode::Forbidden,
                    "control_limit_bytes cannot exceed admin_ceiling_bytes",
                ));
            }
        }
        if !input.enabled && existing.entity.enabled {
            return Err(CoreError::new(
                ErrorCode::Forbidden,
                "members cannot disable a rule with an active admin_ceiling_bytes",
            ));
        }
        for old_tier in existing
            .entity
            .tiers
            .iter()
            .filter(|t| t.enabled && t.action_mode == TrafficRuleActionMode::Stop)
        {
            let matching_or_stricter = input.tiers.iter().any(|nt| {
                nt.enabled
                    && nt.action_mode == TrafficRuleActionMode::Stop
                    && nt.threshold_kind == old_tier.threshold_kind
                    && nt.threshold_value <= old_tier.threshold_value
            });
            if !matching_or_stricter {
                return Err(CoreError::new(
                    ErrorCode::Forbidden,
                    "members cannot relax admin-enforced stop thresholds",
                ));
            }
        }
    }

    Ok(())
}

async fn replace_rule_tiers_in_tx(
    tx: &mut Transaction<'_, Postgres>,
    rule_id: TrafficRuleId,
    tiers: &[TrafficRuleTierInput],
    now: DateTime<Utc>,
) -> CoreResult<()> {
    sqlx::query("DELETE FROM traffic_rule_tiers WHERE traffic_rule_id = $1")
        .bind(rule_id.0)
        .execute(&mut **tx)
        .await
        .map_err(|e| map_db_err("delete old traffic_rule_tiers", e))?;

    for tier in tiers {
        sqlx::query(
            "INSERT INTO traffic_rule_tiers (
                id, traffic_rule_id, tier_order, threshold_kind, threshold_value,
                action_mode, enabled, created_at, updated_at
             ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $8)",
        )
        .bind(Uuid::new_v4())
        .bind(rule_id.0)
        .bind(tier.tier_order)
        .bind(threshold_kind_to_db(tier.threshold_kind))
        .bind(tier.threshold_value)
        .bind(action_mode_to_db(tier.action_mode))
        .bind(tier.enabled)
        .bind(now)
        .execute(&mut **tx)
        .await
        .map_err(|e| map_rule_constraint_err("insert traffic_rule_tiers", e))?;
    }
    Ok(())
}

async fn upsert_pool_auto_destroy_grant_in_tx(
    tx: &mut Transaction<'_, Postgres>,
    principal: &AuthPrincipal,
    rule_id: TrafficRuleId,
    instance_id: InstanceId,
    authorized: bool,
    now: DateTime<Utc>,
) -> CoreResult<TrafficPoolAutoDestroyGrantEntity> {
    let inst_row = sqlx::query(
        "SELECT tenant_user_id, cloud_account_id, resource_generation
         FROM instances
         WHERE id = $1 AND deleted_at IS NULL",
    )
    .bind(instance_id.0)
    .fetch_optional(&mut **tx)
    .await
    .map_err(|e| map_db_err("load instance for pool grant", e))?
    .ok_or_else(|| CoreError::new(ErrorCode::NotFound, "Target instance not found"))?;

    let tenant_user_id: Option<Uuid> = inst_row.get("tenant_user_id");
    let tenant_uid = tenant_user_id.ok_or_else(|| {
        CoreError::new(
            ErrorCode::ResourceConflict,
            "cannot authorize auto-destroy for unassigned instance",
        )
    })?;
    let cloud_account_id: Uuid = inst_row.get("cloud_account_id");
    let resource_generation: i64 = inst_row.get("resource_generation");

    let revoked_at = if authorized { None } else { Some(now) };
    let grant_id = Uuid::new_v4();
    let row = sqlx::query(
        "INSERT INTO traffic_pool_auto_destroy_grants (
            id, traffic_rule_id, instance_id, tenant_user_id, cloud_account_id,
            resource_generation, authorized, authorized_by_user_id, authorized_at, revoked_at,
            created_at, updated_at
         ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $9, $9)
         ON CONFLICT (traffic_rule_id, instance_id, resource_generation)
         DO UPDATE SET
            authorized = EXCLUDED.authorized,
            authorized_by_user_id = EXCLUDED.authorized_by_user_id,
            authorized_at = EXCLUDED.authorized_at,
            revoked_at = EXCLUDED.revoked_at,
            updated_at = EXCLUDED.updated_at
         RETURNING id, traffic_rule_id, instance_id, tenant_user_id, cloud_account_id,
                   resource_generation, authorized, authorized_by_user_id, authorized_at, revoked_at",
    )
    .bind(grant_id)
    .bind(rule_id.0)
    .bind(instance_id.0)
    .bind(tenant_uid)
    .bind(cloud_account_id)
    .bind(resource_generation)
    .bind(authorized)
    .bind(principal.user_id.0)
    .bind(now)
    .bind(revoked_at)
    .fetch_one(&mut **tx)
    .await
    .map_err(|e| map_db_err("upsert traffic_pool_auto_destroy_grants", e))?;

    Ok(TrafficPoolAutoDestroyGrantEntity {
        id: TrafficPoolAutoDestroyGrantId(row.get("id")),
        traffic_rule_id: TrafficRuleId(row.get("traffic_rule_id")),
        instance_id: InstanceId(row.get("instance_id")),
        tenant_user_id: UserId(row.get("tenant_user_id")),
        cloud_account_id: AccountId(row.get("cloud_account_id")),
        resource_generation: row.get("resource_generation"),
        authorized: row.get("authorized"),
        authorized_by_user_id: UserId(row.get("authorized_by_user_id")),
        authorized_at: row.get("authorized_at"),
        revoked_at: row.get("revoked_at"),
    })
}

async fn resolve_pool_rule_in_tx(
    rls_tx: &mut Transaction<'_, Postgres>,
    system_pool: &PgPool,
    pool_or_rule_id: &str,
) -> CoreResult<Option<TrafficRuleRecord>> {
    let trimmed = pool_or_rule_id.trim();
    if let Ok(uuid) = Uuid::parse_str(trimmed) {
        if let Some(rule) = get_rule_in_tx(rls_tx, TrafficRuleId(uuid)).await? {
            return Ok(Some(rule));
        }
        let mut sys_tx = begin_worker_tx(system_pool).await?;
        let ledger_row = sqlx::query(
            "SELECT cloud_account_id, region, equivalence_group_key
             FROM traffic_shared_pool_ledger
             WHERE id = $1",
        )
        .bind(uuid)
        .fetch_optional(&mut *sys_tx)
        .await
        .map_err(|e| map_db_err("lookup pool ledger for rule", e))?;

        if let Some(lr) = ledger_row {
            let acct: Uuid = lr.get("cloud_account_id");
            let reg: String = lr.get("region");
            let eq: String = lr.get("equivalence_group_key");
            let rule_id: Option<Uuid> = sqlx::query_scalar(
                "SELECT id FROM traffic_rules
                 WHERE scope_type = 'shared_pool'
                   AND cloud_account_id = $1
                   AND region = $2
                   AND equivalence_group_key = $3",
            )
            .bind(acct)
            .bind(&reg)
            .bind(&eq)
            .fetch_optional(&mut *sys_tx)
            .await
            .map_err(|e| map_db_err("lookup shared_pool rule by pool key", e))?;
            if let Some(rid) = rule_id {
                let rule = get_rule_in_tx(&mut sys_tx, TrafficRuleId(rid)).await?;
                sys_tx
                    .commit()
                    .await
                    .map_err(|e| map_db_err("commit resolve pool rule", e))?;
                return Ok(rule);
            }
        }
        sys_tx
            .commit()
            .await
            .map_err(|e| map_db_err("commit resolve pool rule empty", e))?;
        return Ok(None);
    }

    if let Some((acct, reg, eq)) = parse_composite_pool_key(trimmed) {
        let mut sys_tx = begin_worker_tx(system_pool).await?;
        let rule_id: Option<Uuid> = sqlx::query_scalar(
            "SELECT id FROM traffic_rules
             WHERE scope_type = 'shared_pool'
               AND cloud_account_id = $1
               AND region = $2
               AND equivalence_group_key = $3",
        )
        .bind(acct)
        .bind(reg)
        .bind(eq)
        .fetch_optional(&mut *sys_tx)
        .await
        .map_err(|e| map_db_err("lookup shared_pool rule by composite key", e))?;
        let res = if let Some(rid) = rule_id {
            get_rule_in_tx(&mut sys_tx, TrafficRuleId(rid)).await?
        } else {
            None
        };
        sys_tx
            .commit()
            .await
            .map_err(|e| map_db_err("commit resolve composite pool rule", e))?;
        return Ok(res);
    }

    Ok(None)
}

async fn get_rule_in_tx(
    tx: &mut Transaction<'_, Postgres>,
    id: TrafficRuleId,
) -> CoreResult<Option<TrafficRuleRecord>> {
    let row = sqlx::query(
        "SELECT r.id, r.external_id, r.scope_type, r.tenant_user_id, r.cloud_account_id,
                r.instance_id, r.region, r.equivalence_group_key,
                r.control_limit_bytes, r.admin_ceiling_bytes, r.reserve_bytes,
                r.accelerate_collection, r.block_create_on_exceed,
                r.max_affected_instances, r.selection_order, r.excluded_instance_ids,
                r.countdown_minutes, r.snapshot_before_destroy, r.post_stop_destroy_delay_sec,
                r.consecutive_required, r.stale_after_seconds, r.enabled,
                r.policy_version, r.updated_by_user_id, r.created_at, r.updated_at,
                (SELECT p.id FROM traffic_shared_pool_ledger p
                 WHERE r.scope_type = 'shared_pool'
                   AND p.cloud_account_id = r.cloud_account_id
                   AND p.region = r.region
                   AND p.equivalence_group_key = r.equivalence_group_key
                 ORDER BY p.billing_period_month DESC LIMIT 1) AS pool_ledger_id
         FROM traffic_rules r
         WHERE r.id = $1",
    )
    .bind(id.0)
    .fetch_optional(&mut **tx)
    .await
    .map_err(|e| map_db_err("get traffic_rule", e))?;

    let Some(r) = row else {
        return Ok(None);
    };
    let tiers_map = load_tiers_map_in_tx(tx, &[id.0]).await?;
    let auth_map = load_authorized_instances_map_in_tx(tx, &[id.0]).await?;
    let tiers = tiers_map.get(&id.0).cloned().unwrap_or_default();
    let auth_ids = auth_map.get(&id.0).cloned().unwrap_or_default();
    Ok(Some(row_to_traffic_rule_record(&r, tiers, auth_ids)?))
}

async fn get_rule_for_update_in_tx(
    tx: &mut Transaction<'_, Postgres>,
    id: TrafficRuleId,
) -> CoreResult<Option<TrafficRuleRecord>> {
    let row = sqlx::query(
        "SELECT r.id, r.external_id, r.scope_type, r.tenant_user_id, r.cloud_account_id,
                r.instance_id, r.region, r.equivalence_group_key,
                r.control_limit_bytes, r.admin_ceiling_bytes, r.reserve_bytes,
                r.accelerate_collection, r.block_create_on_exceed,
                r.max_affected_instances, r.selection_order, r.excluded_instance_ids,
                r.countdown_minutes, r.snapshot_before_destroy, r.post_stop_destroy_delay_sec,
                r.consecutive_required, r.stale_after_seconds, r.enabled,
                r.policy_version, r.updated_by_user_id, r.created_at, r.updated_at,
                NULL::uuid AS pool_ledger_id
         FROM traffic_rules r
         WHERE r.id = $1
         FOR UPDATE",
    )
    .bind(id.0)
    .fetch_optional(&mut **tx)
    .await
    .map_err(|e| map_db_err("get traffic_rule for update", e))?;

    let Some(r) = row else {
        return Ok(None);
    };
    let tiers_map = load_tiers_map_in_tx(tx, &[id.0]).await?;
    let auth_map = load_authorized_instances_map_in_tx(tx, &[id.0]).await?;
    let tiers = tiers_map.get(&id.0).cloned().unwrap_or_default();
    let auth_ids = auth_map.get(&id.0).cloned().unwrap_or_default();
    Ok(Some(row_to_traffic_rule_record(&r, tiers, auth_ids)?))
}

async fn load_tiers_map_in_tx(
    tx: &mut Transaction<'_, Postgres>,
    rule_ids: &[Uuid],
) -> CoreResult<HashMap<Uuid, Vec<TrafficRuleTierEntity>>> {
    if rule_ids.is_empty() {
        return Ok(HashMap::new());
    }
    let rows = sqlx::query(
        "SELECT id, traffic_rule_id, tier_order, threshold_kind, threshold_value, action_mode, enabled
         FROM traffic_rule_tiers
         WHERE traffic_rule_id = ANY($1)
         ORDER BY traffic_rule_id ASC, tier_order ASC, id ASC",
    )
    .bind(rule_ids)
    .fetch_all(&mut **tx)
    .await
    .map_err(|e| map_db_err("load traffic_rule_tiers", e))?;

    let mut map: HashMap<Uuid, Vec<TrafficRuleTierEntity>> = HashMap::new();
    for r in rows {
        let rid: Uuid = r.get("traffic_rule_id");
        let tier = TrafficRuleTierEntity {
            id: TrafficRuleTierId(r.get("id")),
            traffic_rule_id: TrafficRuleId(rid),
            tier_order: r.get("tier_order"),
            threshold_kind: threshold_kind_from_db(r.get::<&str, _>("threshold_kind"))?,
            threshold_value: r.get("threshold_value"),
            action_mode: action_mode_from_db(r.get::<&str, _>("action_mode"))?,
            enabled: r.get("enabled"),
        };
        map.entry(rid).or_default().push(tier);
    }
    Ok(map)
}

async fn load_authorized_instances_map_in_tx(
    tx: &mut Transaction<'_, Postgres>,
    rule_ids: &[Uuid],
) -> CoreResult<HashMap<Uuid, Vec<InstanceId>>> {
    if rule_ids.is_empty() {
        return Ok(HashMap::new());
    }
    let rows = sqlx::query(
        "SELECT traffic_rule_id, instance_id
         FROM traffic_pool_auto_destroy_grants
         WHERE traffic_rule_id = ANY($1)
           AND authorized = true
           AND revoked_at IS NULL
         ORDER BY instance_id ASC",
    )
    .bind(rule_ids)
    .fetch_all(&mut **tx)
    .await
    .map_err(|e| map_db_err("load authorized pool grant instances", e))?;

    let mut map: HashMap<Uuid, Vec<InstanceId>> = HashMap::new();
    for r in rows {
        let rid: Uuid = r.get("traffic_rule_id");
        let iid = InstanceId(r.get("instance_id"));
        map.entry(rid).or_default().push(iid);
    }
    Ok(map)
}

async fn get_breaker_row_in_tx(
    tx: &mut Transaction<'_, Postgres>,
    id: BreakerLockId,
) -> CoreResult<Option<sqlx::postgres::PgRow>> {
    sqlx::query(
        "SELECT id, scope_type, instance_id, tenant_user_id, cloud_account_id,
                resource_generation, billing_period_month, lock_status,
                consecutive_confirmations, last_confirmed_bucket_end, evidence_sealed,
                tripped_at, released_at, released_by_user_id, release_reason,
                version, created_at, updated_at
         FROM circuit_breaker_locks
         WHERE id = $1",
    )
    .bind(id.0)
    .fetch_optional(&mut **tx)
    .await
    .map_err(|e| map_db_err("get circuit_breaker_locks", e))
}

async fn get_breaker_row_for_update_in_tx(
    tx: &mut Transaction<'_, Postgres>,
    id: BreakerLockId,
) -> CoreResult<Option<sqlx::postgres::PgRow>> {
    sqlx::query(
        "SELECT id, scope_type, instance_id, tenant_user_id, cloud_account_id,
                resource_generation, billing_period_month, lock_status,
                consecutive_confirmations, last_confirmed_bucket_end, evidence_sealed,
                tripped_at, released_at, released_by_user_id, release_reason,
                version, created_at, updated_at
         FROM circuit_breaker_locks
         WHERE id = $1
         FOR UPDATE",
    )
    .bind(id.0)
    .fetch_optional(&mut **tx)
    .await
    .map_err(|e| map_db_err("get circuit_breaker_locks for update", e))
}

async fn load_instance_policy_ctx_in_tx(
    tx: &mut Transaction<'_, Postgres>,
    instance_id: InstanceId,
) -> CoreResult<Option<InstancePolicyContextRow>> {
    let row = sqlx::query(
        "SELECT i.id, i.tenant_user_id, i.cloud_account_id, i.region, i.equivalence_group_key,
                i.resource_generation, i.power_state, i.lifecycle_state,
                i.destroy_protected, i.auto_destroy_authorized, i.manual_lock,
                i.circuit_breaker_locked, i.created_at,
                EXISTS (
                    SELECT 1 FROM maintenance_locks ml
                    WHERE ml.instance_id = i.id
                      AND ml.released_at IS NULL
                      AND (ml.expires_at IS NULL OR ml.expires_at > now())
                ) AS has_active_maintenance_lock
         FROM instances i
         WHERE i.id = $1 AND i.deleted_at IS NULL",
    )
    .bind(instance_id.0)
    .fetch_optional(&mut **tx)
    .await
    .map_err(|e| map_db_err("load instance policy context", e))?;

    Ok(row.map(|r| InstancePolicyContextRow {
        instance_id: InstanceId(r.get("id")),
        tenant_user_id: r.get::<Option<Uuid>, _>("tenant_user_id").map(UserId),
        cloud_account_id: AccountId(r.get("cloud_account_id")),
        region: r.get("region"),
        equivalence_group_key: r.get("equivalence_group_key"),
        resource_generation: r.get("resource_generation"),
        power_state: r.get("power_state"),
        lifecycle_state: r.get("lifecycle_state"),
        destroy_protected: r.get("destroy_protected"),
        auto_destroy_authorized: r.get("auto_destroy_authorized"),
        manual_lock: r.get("manual_lock"),
        circuit_breaker_locked: r.get("circuit_breaker_locked"),
        has_active_maintenance_lock: r.get("has_active_maintenance_lock"),
        created_at: r.get("created_at"),
    }))
}

#[allow(clippy::too_many_arguments)]
async fn enqueue_priority_stop_job_in_tx(
    tx: &mut Transaction<'_, Postgres>,
    instance_id: InstanceId,
    tenant_user_id: Option<UserId>,
    cloud_account_id: AccountId,
    resource_generation: Option<i64>,
    policy_version: Option<i64>,
    dedupe_key: &str,
    input_ref: Value,
    request_id: Option<&str>,
    now: DateTime<Utc>,
) -> CoreResult<JobId> {
    if let Some(existing_id) = sqlx::query_scalar::<_, Uuid>(
        "SELECT id FROM jobs
         WHERE dedupe_key = $1
           AND status IN ('queued', 'running', 'waiting_cloud', 'waiting_verification', 'retrying')",
    )
    .bind(dedupe_key)
    .fetch_optional(&mut **tx)
    .await
    .map_err(|e| map_db_err("lookup deduped stop job", e))?
    {
        return Ok(JobId(existing_id));
    }

    let job_id = JobId(Uuid::new_v4());
    sqlx::query(
        "INSERT INTO jobs (
            id, tenant_user_id, cloud_account_id, instance_id,
            target_resource_generation, policy_version, action_type, trigger_source,
            dedupe_key, status, priority_lane, priority, next_run_at,
            input_ref, request_id, created_at, updated_at
         ) VALUES (
            $1, $2, $3, $4,
            $5, $6, 'stop_instance', 'traffic_policy',
            $7, 'queued', $8, 1000, $9,
            $10, $11, $9, $9
         )",
    )
    .bind(job_id.0)
    .bind(tenant_user_id.map(|u| u.0))
    .bind(cloud_account_id.0)
    .bind(instance_id.0)
    .bind(resource_generation)
    .bind(policy_version)
    .bind(dedupe_key)
    .bind(JobPriorityLane::ProtectionCritical as i16)
    .bind(now)
    .bind(&input_ref)
    .bind(request_id)
    .execute(&mut **tx)
    .await
    .map_err(|e| map_db_err("insert priority-0 stop_instance job", e))?;

    Ok(job_id)
}

#[allow(clippy::too_many_arguments)]
async fn append_d28_audit_in_tx(
    tx: &mut Transaction<'_, Postgres>,
    principal: &AuthPrincipal,
    beneficiary_user_id: Option<UserId>,
    cloud_account_id: Option<AccountId>,
    instance_id: Option<InstanceId>,
    source_ip: Option<IpAddr>,
    request_id: Option<&str>,
    action: &str,
    policy_id: Option<Uuid>,
    before_state: Option<Value>,
    after_state: Option<Value>,
    occurred_at: DateTime<Utc>,
) -> CoreResult<()> {
    let identity_type = match principal.identity_type {
        AuthIdentityType::Session => "session",
        AuthIdentityType::ApiToken => "api_token",
        AuthIdentityType::Cli => "cli",
        AuthIdentityType::Scheduler => "scheduler",
        AuthIdentityType::System => "system",
    };
    let entry_point = match principal.identity_type {
        AuthIdentityType::ApiToken => "api_token",
        AuthIdentityType::Cli => "cli",
        AuthIdentityType::Scheduler => "scheduler",
        AuthIdentityType::System => "worker",
        AuthIdentityType::Session => "ui",
    };

    sqlx::query(
        "INSERT INTO audit_logs (
            occurred_at, actor_user_id, beneficiary_user_id, auth_identity_type, source_ip,
            entry_point, cloud_account_id, instance_id, action, policy_id,
            before_state, after_state, request_id, outcome
         ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, 'succeeded')",
    )
    .bind(occurred_at)
    .bind(principal.user_id.0)
    .bind(beneficiary_user_id.map(|u| u.0))
    .bind(identity_type)
    .bind(source_ip.map(IpNet::from))
    .bind(entry_point)
    .bind(cloud_account_id.map(|a| a.0))
    .bind(instance_id.map(|i| i.0))
    .bind(action)
    .bind(policy_id)
    .bind(before_state)
    .bind(after_state)
    .bind(request_id)
    .execute(&mut **tx)
    .await
    .map_err(|e| map_db_err("append d28 audit log", e))?;
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn append_system_audit_in_tx(
    tx: &mut Transaction<'_, Postgres>,
    beneficiary_user_id: Option<UserId>,
    cloud_account_id: Option<AccountId>,
    instance_id: Option<InstanceId>,
    resource_generation: Option<i64>,
    action: &str,
    policy_id: Option<Uuid>,
    threshold_evidence: Option<Value>,
    before_state: Option<Value>,
    after_state: Option<Value>,
    request_id: Option<&str>,
    occurred_at: DateTime<Utc>,
) -> CoreResult<()> {
    sqlx::query(
        "INSERT INTO audit_logs (
            occurred_at, beneficiary_user_id, auth_identity_type, entry_point,
            cloud_account_id, instance_id, resource_generation, action, policy_id,
            threshold_evidence, before_state, after_state, request_id, outcome
         ) VALUES ($1, $2, 'system', 'worker', $3, $4, $5, $6, $7, $8, $9, $10, $11, 'succeeded')",
    )
    .bind(occurred_at)
    .bind(beneficiary_user_id.map(|u| u.0))
    .bind(cloud_account_id.map(|a| a.0))
    .bind(instance_id.map(|i| i.0))
    .bind(resource_generation)
    .bind(action)
    .bind(policy_id)
    .bind(threshold_evidence)
    .bind(before_state)
    .bind(after_state)
    .bind(request_id)
    .execute(&mut **tx)
    .await
    .map_err(|e| map_db_err("append system audit log", e))?;
    Ok(())
}

fn row_to_traffic_rule_record(
    r: &sqlx::postgres::PgRow,
    tiers: Vec<TrafficRuleTierEntity>,
    authorized_instance_ids: Vec<InstanceId>,
) -> CoreResult<TrafficRuleRecord> {
    let excluded_raw: Vec<Uuid> = r.get("excluded_instance_ids");
    let sel_raw: Option<String> = r.get("selection_order");
    let selection_order = sel_raw
        .as_deref()
        .map(selection_order_from_db)
        .transpose()?;

    Ok(TrafficRuleRecord {
        entity: TrafficRuleEntity {
            id: TrafficRuleId(r.get("id")),
            external_id: r.get("external_id"),
            scope_type: scope_type_from_db(r.get::<&str, _>("scope_type"))?,
            tenant_user_id: r.get::<Option<Uuid>, _>("tenant_user_id").map(UserId),
            cloud_account_id: r.get::<Option<Uuid>, _>("cloud_account_id").map(AccountId),
            instance_id: r.get::<Option<Uuid>, _>("instance_id").map(InstanceId),
            region: r.get("region"),
            equivalence_group_key: r.get("equivalence_group_key"),
            control_limit_bytes: r.get("control_limit_bytes"),
            admin_ceiling_bytes: r.get("admin_ceiling_bytes"),
            reserve_bytes: r.get("reserve_bytes"),
            accelerate_collection: r.get("accelerate_collection"),
            block_create_on_exceed: r.get("block_create_on_exceed"),
            max_affected_instances: r.get("max_affected_instances"),
            selection_order,
            excluded_instance_ids: excluded_raw.into_iter().map(InstanceId).collect(),
            countdown_minutes: r.get("countdown_minutes"),
            snapshot_before_destroy: r.get("snapshot_before_destroy"),
            post_stop_destroy_delay_sec: r.get("post_stop_destroy_delay_sec"),
            consecutive_required: r.get("consecutive_required"),
            stale_after_seconds: r.get("stale_after_seconds"),
            enabled: r.get("enabled"),
            policy_version: r.get("policy_version"),
            tiers,
        },
        pool_ledger_id: r.try_get("pool_ledger_id").ok().flatten(),
        updated_by_user_id: r.get::<Option<Uuid>, _>("updated_by_user_id").map(UserId),
        authorized_instance_ids,
        created_at: r.get("created_at"),
        updated_at: r.get("updated_at"),
    })
}

fn row_to_breaker_lock(r: &sqlx::postgres::PgRow) -> CoreResult<BreakerLockRecord> {
    Ok(BreakerLockRecord {
        id: BreakerLockId(r.get("id")),
        scope_type: r.get("scope_type"),
        instance_id: r.get::<Option<Uuid>, _>("instance_id").map(InstanceId),
        tenant_user_id: r.get::<Option<Uuid>, _>("tenant_user_id").map(UserId),
        cloud_account_id: AccountId(r.get("cloud_account_id")),
        resource_generation: r.get("resource_generation"),
        billing_period_month: r.get("billing_period_month"),
        lock_status: breaker_status_from_db(r.get::<&str, _>("lock_status"))?,
        consecutive_confirmations: r.get("consecutive_confirmations"),
        last_confirmed_bucket_end: r.get("last_confirmed_bucket_end"),
        evidence_sealed: r.get("evidence_sealed"),
        tripped_at: r.get("tripped_at"),
        released_at: r.get("released_at"),
        released_by_user_id: r.get::<Option<Uuid>, _>("released_by_user_id").map(UserId),
        release_reason: r.get("release_reason"),
        version: r.get("version"),
        created_at: r.get("created_at"),
        updated_at: r.get("updated_at"),
    })
}

fn row_to_threshold_event(r: &sqlx::postgres::PgRow) -> ThresholdEventRecord {
    ThresholdEventRecord {
        id: r.get("id"),
        scope_type: r.get("scope_type"),
        scope_id: r.get("scope_id"),
        tenant_user_id: r.get::<Option<Uuid>, _>("tenant_user_id").map(UserId),
        cloud_account_id: r.get::<Option<Uuid>, _>("cloud_account_id").map(AccountId),
        billing_period_month: r.get("billing_period_month"),
        rule_level: r.get("rule_level"),
        event_generation: r.get("event_generation"),
        policy_version: r.get("policy_version"),
        measured_bytes: r.get("measured_bytes"),
        limit_bytes: r.get("limit_bytes"),
        evidence_json: r.get("evidence_json"),
        created_at: r.get("created_at"),
    }
}

fn parse_composite_pool_key(raw: &str) -> Option<(Uuid, String, String)> {
    let mut parts = raw.splitn(3, ':');
    let acct = Uuid::parse_str(parts.next()?.trim()).ok()?;
    let region = parts.next()?.trim().to_string();
    let equiv = parts.next()?.trim().to_string();
    if region.is_empty() || equiv.is_empty() {
        return None;
    }
    Some((acct, region, equiv))
}

#[must_use]
pub const fn scope_type_to_db(scope: TrafficScopeType) -> &'static str {
    match scope {
        TrafficScopeType::Instance => "instance",
        TrafficScopeType::User => "user",
        TrafficScopeType::SharedPool => "shared_pool",
    }
}

pub fn scope_type_from_db(raw: &str) -> CoreResult<TrafficScopeType> {
    match raw {
        "instance" => Ok(TrafficScopeType::Instance),
        "user" => Ok(TrafficScopeType::User),
        "shared_pool" => Ok(TrafficScopeType::SharedPool),
        other => Err(CoreError::new(
            ErrorCode::DatabaseError,
            format!("invalid traffic_rules.scope_type: {other}"),
        )),
    }
}

#[must_use]
pub const fn selection_order_to_db(order: TrafficSelectionOrder) -> &'static str {
    match order {
        TrafficSelectionOrder::HighestUsage => "highest_usage",
        TrafficSelectionOrder::LowestUsage => "lowest_usage",
        TrafficSelectionOrder::NewestFirst => "newest_first",
        TrafficSelectionOrder::OldestFirst => "oldest_first",
    }
}

pub fn selection_order_from_db(raw: &str) -> CoreResult<TrafficSelectionOrder> {
    match raw {
        "highest_usage" => Ok(TrafficSelectionOrder::HighestUsage),
        "lowest_usage" => Ok(TrafficSelectionOrder::LowestUsage),
        "newest_first" => Ok(TrafficSelectionOrder::NewestFirst),
        "oldest_first" => Ok(TrafficSelectionOrder::OldestFirst),
        other => Err(CoreError::new(
            ErrorCode::DatabaseError,
            format!("invalid selection_order: {other}"),
        )),
    }
}

#[must_use]
pub const fn threshold_kind_to_db(kind: TrafficTierThresholdKind) -> &'static str {
    match kind {
        TrafficTierThresholdKind::PercentBps => "percent_bps",
        TrafficTierThresholdKind::AbsoluteBytes => "absolute_bytes",
    }
}

pub fn threshold_kind_from_db(raw: &str) -> CoreResult<TrafficTierThresholdKind> {
    match raw {
        "percent_bps" => Ok(TrafficTierThresholdKind::PercentBps),
        "absolute_bytes" => Ok(TrafficTierThresholdKind::AbsoluteBytes),
        other => Err(CoreError::new(
            ErrorCode::DatabaseError,
            format!("invalid threshold_kind: {other}"),
        )),
    }
}

#[must_use]
pub const fn action_mode_to_db(mode: TrafficRuleActionMode) -> &'static str {
    match mode {
        TrafficRuleActionMode::NotifyOnly => "notify_only",
        TrafficRuleActionMode::Stop => "stop",
        TrafficRuleActionMode::DestroyNotify => "destroy_notify",
        TrafficRuleActionMode::SnapshotThenDestroy => "snapshot_then_destroy",
        TrafficRuleActionMode::StopThenDelayDestroy => "stop_then_delay_destroy",
    }
}

pub fn action_mode_from_db(raw: &str) -> CoreResult<TrafficRuleActionMode> {
    match raw {
        "notify_only" => Ok(TrafficRuleActionMode::NotifyOnly),
        "stop" => Ok(TrafficRuleActionMode::Stop),
        "destroy_notify" => Ok(TrafficRuleActionMode::DestroyNotify),
        "snapshot_then_destroy" => Ok(TrafficRuleActionMode::SnapshotThenDestroy),
        "stop_then_delay_destroy" => Ok(TrafficRuleActionMode::StopThenDelayDestroy),
        other => Err(CoreError::new(
            ErrorCode::DatabaseError,
            format!("invalid action_mode: {other}"),
        )),
    }
}

#[must_use]
pub const fn breaker_status_to_db(status: BreakerLockStatus) -> &'static str {
    match status {
        BreakerLockStatus::Clear => "clear",
        BreakerLockStatus::Active => "active",
        BreakerLockStatus::ReStopping => "re_stopping",
        BreakerLockStatus::ControlledStartPending => "controlled_start_pending",
        BreakerLockStatus::ControlledStartMonitoring => "controlled_start_monitoring",
        BreakerLockStatus::Released => "released",
    }
}

pub fn breaker_status_from_db(raw: &str) -> CoreResult<BreakerLockStatus> {
    match raw {
        "clear" => Ok(BreakerLockStatus::Clear),
        "active" => Ok(BreakerLockStatus::Active),
        "re_stopping" => Ok(BreakerLockStatus::ReStopping),
        "controlled_start_pending" => Ok(BreakerLockStatus::ControlledStartPending),
        "controlled_start_monitoring" => Ok(BreakerLockStatus::ControlledStartMonitoring),
        "released" => Ok(BreakerLockStatus::Released),
        other => Err(CoreError::new(
            ErrorCode::DatabaseError,
            format!("invalid breaker lock_status: {other}"),
        )),
    }
}

fn validate_first_day_of_month(date: NaiveDate) -> CoreResult<()> {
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

fn map_rule_constraint_err(context: &str, err: sqlx::Error) -> CoreError {
    if let sqlx::Error::Database(ref db_err) = err {
        if db_err.code().as_deref() == Some("23505") {
            return CoreError::new(
                ErrorCode::ResourceConflict,
                "a traffic rule already exists for this scope",
            );
        }
        if db_err.code().as_deref() == Some("23514") {
            return CoreError::new(
                ErrorCode::ValidationError,
                "traffic rule violates field bounds constraint",
            );
        }
    }
    map_db_err(context, err)
}

fn map_db_err(context: &str, err: sqlx::Error) -> CoreError {
    CoreError::new(ErrorCode::DatabaseError, format!("{context}: {err}"))
}
