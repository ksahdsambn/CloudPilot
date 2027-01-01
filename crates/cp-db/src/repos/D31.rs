//! Task D31: Ownership transfer preview, atomic deadlock-free cascade execution,
//! freeze/unfreeze lock safety, post-transfer isolation verification, and
//! zero-leakage global search index (`ID-02`, `ID-03`, `COST-02`, `API-01`).

use crate::db::{begin_rls_tx, DbContext};
use crate::repos::c07::C07Repo;
use chrono::{DateTime, NaiveDate, Utc};
use cp_core::{
    AuditEntryPoint, AuditLogEntry, AuditOutcome, AuthIdentityType, AuthPrincipal, CoreError,
    CoreResult, ErrorCode, GrantStatus, InstanceId, InstanceLifecycleState, OwnershipStatus,
    OwnershipTransferMode, RequestId, Role, SshKeyId, UserId, UserStatus,
};
use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sqlx::{postgres::PgRow, PgPool, Postgres, Row, Transaction};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::net::IpAddr;
use uuid::Uuid;

#[derive(Clone, Debug)]
pub struct D31Repo {
    pool: PgPool,
    system_pool: Option<PgPool>,
}

impl D31Repo {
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
    pub fn with_pools(app_pool: PgPool, system_pool: PgPool) -> Self {
        Self {
            pool: app_pool,
            system_pool: Some(system_pool),
        }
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

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct TransferConflictPolicy {
    pub allow_maintenance_locks: bool,
    pub allow_breaker_locks: bool,
    pub cancel_active_countdowns: bool,
    pub withdraw_ungranted_dns: bool,
    pub expected_transfer_id: Option<Uuid>,
}

impl Default for TransferConflictPolicy {
    fn default() -> Self {
        Self {
            allow_maintenance_locks: false,
            allow_breaker_locks: false,
            cancel_active_countdowns: true,
            withdraw_ungranted_dns: false,
            expected_transfer_id: None,
        }
    }
}

#[derive(Clone, Debug)]
pub struct TransferPreviewInput {
    pub instance_ids: Vec<InstanceId>,
    pub target_user_id: UserId,
    pub mode: OwnershipTransferMode,
    pub rebind_ssh_key_id: Option<SshKeyId>,
    pub conflict_policy: TransferConflictPolicy,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct TransferPreviewReport {
    pub eligible: bool,
    pub blockers: Vec<String>,
    pub affected_schedules: Vec<Uuid>,
    pub affected_destructions: Vec<Uuid>,
    pub preserved_admin_locks: Vec<String>,
    pub affected_dns_bindings: Vec<Uuid>,
    pub affected_static_ips: Vec<Uuid>,
    pub affected_snapshots: Vec<Uuid>,
    pub affected_disks: Vec<Uuid>,
    pub affected_traffic_rules: Vec<Uuid>,
    pub affected_snapshot_policies: Vec<Uuid>,
    pub affected_ip_rotation_policies: Vec<Uuid>,
    pub affected_cost_allocations: Vec<Uuid>,
    pub active_breaker_locks: Vec<Uuid>,
    pub active_maintenance_locks: Vec<Uuid>,
    pub in_flight_job_ids: Vec<Uuid>,
    pub target_quota_sufficient: bool,
    pub ledger_split_note: Option<String>,
    pub source_user_ids: Vec<UserId>,
    pub instances_to_transfer_count: i32,
    pub dns_bindings_to_transfer_count: i32,
}

#[derive(Clone, Debug)]
pub struct TransferConfirmationCheck<'a> {
    pub token_hash: &'a [u8],
    pub action_type: &'a str,
    pub target_scope_digest: &'a [u8],
    pub params_digest: &'a [u8],
}

#[derive(Clone, Debug)]
pub struct TransferExecuteInput {
    pub transfer_id: Uuid,
    pub instance_ids: Vec<InstanceId>,
    pub target_user_id: UserId,
    pub mode: OwnershipTransferMode,
    pub rebind_ssh_key_id: Option<SshKeyId>,
    pub reason: Option<String>,
    pub conflict_policy: TransferConflictPolicy,
    pub source_ip: Option<IpAddr>,
    pub request_id: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct TransferExecuteOutcome {
    pub transfer_id: Uuid,
    pub transferred_instance_ids: Vec<InstanceId>,
    pub revoked_schedule_ids: Vec<Uuid>,
    pub cancelled_destruction_ids: Vec<Uuid>,
    pub cascaded_static_ip_ids: Vec<Uuid>,
    pub cascaded_disk_ids: Vec<Uuid>,
    pub cascaded_snapshot_ids: Vec<Uuid>,
    pub cascaded_snapshot_policy_ids: Vec<Uuid>,
    pub cascaded_dns_binding_ids: Vec<Uuid>,
    pub withdrawn_dns_binding_ids: Vec<Uuid>,
    pub cascaded_traffic_rule_ids: Vec<Uuid>,
    pub cascaded_ip_rotation_policy_ids: Vec<Uuid>,
    pub cascaded_cost_allocation_ids: Vec<Uuid>,
    pub preserved_admin_lock_ids: Vec<Uuid>,
    pub completed_at: DateTime<Utc>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct TransferFreezeLockOutcome {
    pub transfer_id: Uuid,
    pub frozen_instance_ids: Vec<InstanceId>,
    pub locked_countdown_ids: Vec<Uuid>,
    pub frozen_at: DateTime<Utc>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct TransferUnfreezeOutcome {
    pub transfer_id: Uuid,
    pub unfrozen_instance_ids: Vec<InstanceId>,
    pub unlocked_countdown_ids: Vec<Uuid>,
    pub unfrozen_at: DateTime<Utc>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RollbackCheckReport {
    pub transfer_id: Uuid,
    pub clean: bool,
    pub frozen_instance_ids: Vec<Uuid>,
    pub locked_countdown_ids: Vec<Uuid>,
    pub history_entries_count: i64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct OwnershipHistoryEntry {
    pub id: Uuid,
    pub instance_id: Uuid,
    pub cloud_account_id: Uuid,
    pub resource_generation: i64,
    pub from_user_id: Option<Uuid>,
    pub to_user_id: Option<Uuid>,
    pub transition_type: String,
    pub isolation_verified: bool,
    pub actor_user_id: Option<Uuid>,
    pub reason: String,
    pub valid_from: DateTime<Utc>,
    pub valid_to: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct D31SearchItem {
    pub kind: String,
    pub id: String,
    pub title: String,
    pub subtitle: Option<String>,
    pub route: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ownership_status: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct D31SearchResult {
    pub query: String,
    pub results: Vec<D31SearchItem>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PostTransferAccessCheck {
    pub old_owner_visible_instances: i64,
    pub old_owner_visible_static_ips: i64,
    pub old_owner_visible_disks: i64,
    pub old_owner_visible_snapshots: i64,
    pub old_owner_visible_dns_bindings: i64,
    pub old_owner_visible_schedules: i64,
    pub old_owner_search_hits: usize,
    pub new_owner_visible_instances: i64,
    pub zero_leakage_verified: bool,
}

#[derive(Clone, Debug)]
struct LockedInstanceRow {
    id: Uuid,
    cloud_account_id: Uuid,
    tenant_user_id: Option<Uuid>,
    region: String,
    bundle_id: String,
    blueprint_id: String,
    resource_generation: i64,
    lifecycle_state: String,
    ownership_status: String,
    destroy_protected: bool,
    manual_lock: bool,
    manual_lock_reason: Option<String>,
    manual_lock_expires_at: Option<DateTime<Utc>>,
    circuit_breaker_locked: bool,
}

#[derive(Clone, Debug)]
struct TargetUserRow {
    role: Role,
    status: UserStatus,
    expires_at: Option<DateTime<Utc>>,
}

#[derive(Clone, Debug)]
struct TargetQuotaRow {
    allowed_regions: Option<Vec<String>>,
    allowed_bundles: Option<Vec<String>>,
    allowed_blueprints: Option<Vec<String>>,
    max_instances: i32,
    max_ddns_bindings: i32,
    valid_until: Option<DateTime<Utc>>,
}

#[derive(Clone, Debug)]
struct GrantRow {
    id: Uuid,
    cloud_account_id: Uuid,
    allowed_regions: Option<Vec<String>>,
    allowed_bundles: Option<Vec<String>>,
    allowed_blueprints: Option<Vec<String>>,
    status: GrantStatus,
    expires_at: Option<DateTime<Utc>>,
}

impl D31Repo {
    /// Load instance `(id, resource_generation)` pairs for confirmation-token scope digest verification.
    pub async fn load_instance_generations(
        &self,
        principal: &AuthPrincipal,
        instance_ids: &[InstanceId],
    ) -> CoreResult<Vec<(InstanceId, i64)>> {
        require_super_admin(principal)?;
        let deduped = dedupe_sorted_instance_ids(instance_ids)?;
        let mut tx = begin_rls_tx(&self.pool, principal).await?;
        let rows = sqlx::query(
            "SELECT id, resource_generation FROM instances WHERE id = ANY($1) AND deleted_at IS NULL ORDER BY id ASC",
        )
        .bind(&deduped)
        .fetch_all(&mut *tx)
        .await
        .map_err(|e| map_db_err("load_instance_generations", e))?;
        tx.commit()
            .await
            .map_err(|e| map_db_err("commit load_instance_generations", e))?;

        if rows.len() != deduped.len() {
            return Err(CoreError::new(
                ErrorCode::NotFound,
                "One or more target instances were not found",
            ));
        }

        let mut out = Vec::with_capacity(rows.len());
        for row in rows {
            let id: Uuid = row.try_get("id").map_err(|e| map_db_err("decode id", e))?;
            let gen: i64 = row
                .try_get("resource_generation")
                .map_err(|e| map_db_err("decode resource_generation", e))?;
            out.push((InstanceId(id), gen));
        }
        Ok(out)
    }

    /// Preview an ownership transfer across 1..N instances, checking target user, grants, quotas,
    /// active locks/countdowns/in-flight jobs, and all dependent resources (`ID-02`, `ID-03`, `COST-02`).
    pub async fn preview_transfer(
        &self,
        principal: &AuthPrincipal,
        req: &TransferPreviewInput,
        now: DateTime<Utc>,
    ) -> CoreResult<TransferPreviewReport> {
        require_super_admin(principal)?;
        let inst_uuids = dedupe_sorted_instance_ids(&req.instance_ids)?;

        let mut tx = begin_rls_tx(&self.pool, principal).await?;
        let analysis = analyze_transfer_tx(
            &mut tx,
            &inst_uuids,
            req.target_user_id,
            req.rebind_ssh_key_id,
            &req.conflict_policy,
            now,
            false,
        )
        .await?;
        tx.commit()
            .await
            .map_err(|e| map_db_err("commit preview_transfer", e))?;

        Ok(analysis.report)
    }

    /// Freeze source instances (`lifecycle_state = 'transferring'`) and lock cancellable
    /// `destruction_countdowns` with `ownership_transfer_id` in `evidence_payload`.
    pub async fn freeze_for_transfer(
        &self,
        principal: &AuthPrincipal,
        instance_ids: &[InstanceId],
        transfer_id: Uuid,
        now: DateTime<Utc>,
        request_id: Option<&str>,
    ) -> CoreResult<TransferFreezeLockOutcome> {
        require_super_admin(principal)?;
        let inst_uuids = dedupe_sorted_instance_ids(instance_ids)?;
        let mut tx = begin_rls_tx(&self.pool, principal).await?;

        let rows = sqlx::query(
            "SELECT id, tenant_user_id, cloud_account_id, region, resource_generation, lifecycle_state, ownership_status
             FROM instances
             WHERE id = ANY($1) AND deleted_at IS NULL
             ORDER BY id ASC
             FOR UPDATE",
        )
        .bind(&inst_uuids)
        .fetch_all(&mut *tx)
        .await
        .map_err(|e| map_db_err("freeze_for_transfer instances", e))?;

        if rows.len() != inst_uuids.len() {
            return Err(CoreError::new(
                ErrorCode::NotFound,
                "One or more instances were not found",
            ));
        }

        for r in &rows {
            let ls: String = r
                .try_get("lifecycle_state")
                .map_err(|e| map_db_err("decode lifecycle_state", e))?;
            let os: String = r
                .try_get("ownership_status")
                .map_err(|e| map_db_err("decode ownership_status", e))?;
            if os != "assigned" {
                return Err(CoreError::new(
                    ErrorCode::ResourceConflict,
                    "Cannot freeze unassigned or transferred-out instance",
                ));
            }
            if ls == "transferring" {
                return Err(CoreError::new(
                    ErrorCode::ResourceConflict,
                    "Instance is already frozen by an active ownership transfer",
                ));
            }
            if matches!(ls.as_str(), "deleting" | "deleted") {
                return Err(CoreError::new(
                    ErrorCode::ResourceConflict,
                    "Cannot freeze deleting or deleted instance",
                ));
            }
        }

        let countdown_rows = sqlx::query(
            "SELECT id, status, evidence_payload
             FROM destruction_countdowns
             WHERE instance_id = ANY($1)
               AND status NOT IN ('completed', 'cancelled', 'snapshot_failed_aborted')
             ORDER BY id ASC
             FOR UPDATE",
        )
        .bind(&inst_uuids)
        .fetch_all(&mut *tx)
        .await
        .map_err(|e| map_db_err("freeze_for_transfer countdowns", e))?;

        let mut locked_countdown_ids = Vec::new();
        for cr in countdown_rows {
            let cid: Uuid = cr.try_get("id").map_err(|e| map_db_err("decode cid", e))?;
            let status: String = cr
                .try_get("status")
                .map_err(|e| map_db_err("decode status", e))?;
            let payload: Value = cr
                .try_get("evidence_payload")
                .map_err(|e| map_db_err("decode evidence_payload", e))?;
            if !matches!(
                status.as_str(),
                "pending_pre_notice" | "countdown_waiting" | "waiting_manual_verification"
            ) {
                return Err(CoreError::new(
                    ErrorCode::ResourceConflict,
                    format!("Cannot freeze destruction countdown {cid} in state {status}"),
                ));
            }
            if let Some(existing_tid) = payload
                .get("ownership_transfer_id")
                .and_then(|v| v.as_str())
            {
                if existing_tid != transfer_id.to_string() {
                    return Err(CoreError::new(
                        ErrorCode::ResourceConflict,
                        format!("Destruction countdown {cid} is locked by transfer {existing_tid}"),
                    ));
                }
            }
            sqlx::query(
                "UPDATE destruction_countdowns
                 SET evidence_payload = jsonb_set(COALESCE(evidence_payload, '{}'::jsonb), '{ownership_transfer_id}', to_jsonb($2::text), true),
                     version = version + 1,
                     updated_at = $3
                 WHERE id = $1",
            )
            .bind(cid)
            .bind(transfer_id.to_string())
            .bind(now)
            .execute(&mut *tx)
            .await
            .map_err(|e| map_db_err("lock countdown with ownership_transfer_id", e))?;
            locked_countdown_ids.push(cid);
        }

        sqlx::query(
            "UPDATE instances
             SET lifecycle_state = 'transferring',
                 version = version + 1,
                 updated_at = $2
             WHERE id = ANY($1)",
        )
        .bind(&inst_uuids)
        .bind(now)
        .execute(&mut *tx)
        .await
        .map_err(|e| map_db_err("freeze instances", e))?;

        for r in &rows {
            let iid: Uuid = r.try_get("id").map_err(|e| map_db_err("decode id", e))?;
            let owner: Option<Uuid> = r
                .try_get("tenant_user_id")
                .map_err(|e| map_db_err("decode owner", e))?;
            let acc: Uuid = r
                .try_get("cloud_account_id")
                .map_err(|e| map_db_err("decode acc", e))?;
            let region: String = r
                .try_get("region")
                .map_err(|e| map_db_err("decode region", e))?;
            let gen: i64 = r
                .try_get("resource_generation")
                .map_err(|e| map_db_err("decode gen", e))?;
            let audit = build_transfer_audit_entry(
                principal,
                owner.map(UserId),
                cp_core::AccountId(acc),
                &region,
                InstanceId(iid),
                gen,
                "ownership_transfer.freeze_acquired",
                Some(json!({ "lifecycle_state": "active" })),
                Some(json!({ "lifecycle_state": "transferring", "transfer_id": transfer_id })),
                request_id,
                AuditOutcome::Succeeded,
                None,
                now,
            );
            C07Repo::append_audit_in_tx(&mut tx, &audit).await?;
        }

        tx.commit()
            .await
            .map_err(|e| map_db_err("commit freeze_for_transfer", e))?;

        Ok(TransferFreezeLockOutcome {
            transfer_id,
            frozen_instance_ids: inst_uuids.into_iter().map(InstanceId).collect(),
            locked_countdown_ids,
            frozen_at: now,
        })
    }

    /// Rollback / unfreeze instances and unlock `destruction_countdowns` bearing `ownership_transfer_id`.
    pub async fn unfreeze_for_transfer(
        &self,
        principal: &AuthPrincipal,
        instance_ids: &[InstanceId],
        transfer_id: Uuid,
        now: DateTime<Utc>,
        reason: &str,
        request_id: Option<&str>,
    ) -> CoreResult<TransferUnfreezeOutcome> {
        require_super_admin(principal)?;
        let inst_uuids = dedupe_sorted_instance_ids(instance_ids)?;
        let mut tx = begin_rls_tx(&self.pool, principal).await?;

        let rows = sqlx::query(
            "SELECT id, tenant_user_id, cloud_account_id, region, resource_generation, lifecycle_state
             FROM instances
             WHERE id = ANY($1) AND deleted_at IS NULL
             ORDER BY id ASC
             FOR UPDATE",
        )
        .bind(&inst_uuids)
        .fetch_all(&mut *tx)
        .await
        .map_err(|e| map_db_err("unfreeze_for_transfer instances", e))?;

        let mut unfrozen_ids = Vec::new();
        for r in &rows {
            let iid: Uuid = r.try_get("id").map_err(|e| map_db_err("decode id", e))?;
            let ls: String = r
                .try_get("lifecycle_state")
                .map_err(|e| map_db_err("decode ls", e))?;
            if ls == "transferring" {
                sqlx::query(
                    "UPDATE instances
                     SET lifecycle_state = 'active',
                         version = version + 1,
                         updated_at = $2
                     WHERE id = $1",
                )
                .bind(iid)
                .bind(now)
                .execute(&mut *tx)
                .await
                .map_err(|e| map_db_err("unfreeze instance", e))?;
                unfrozen_ids.push(InstanceId(iid));

                let owner: Option<Uuid> = r.try_get("tenant_user_id").ok().flatten();
                let acc: Uuid = r
                    .try_get("cloud_account_id")
                    .map_err(|e| map_db_err("decode acc", e))?;
                let region: String = r
                    .try_get("region")
                    .map_err(|e| map_db_err("decode region", e))?;
                let gen: i64 = r
                    .try_get("resource_generation")
                    .map_err(|e| map_db_err("decode gen", e))?;
                let audit = build_transfer_audit_entry(
                    principal,
                    owner.map(UserId),
                    cp_core::AccountId(acc),
                    &region,
                    InstanceId(iid),
                    gen,
                    "ownership_transfer.freeze_released",
                    Some(json!({ "lifecycle_state": "transferring", "transfer_id": transfer_id })),
                    Some(json!({ "lifecycle_state": "active", "reason": reason })),
                    request_id,
                    AuditOutcome::Succeeded,
                    None,
                    now,
                );
                C07Repo::append_audit_in_tx(&mut tx, &audit).await?;
            }
        }

        let unlocked_rows = sqlx::query(
            "UPDATE destruction_countdowns
             SET evidence_payload = evidence_payload - 'ownership_transfer_id',
                 version = version + 1,
                 updated_at = $3
             WHERE instance_id = ANY($1)
               AND evidence_payload->>'ownership_transfer_id' = $2
             RETURNING id",
        )
        .bind(&inst_uuids)
        .bind(transfer_id.to_string())
        .bind(now)
        .fetch_all(&mut *tx)
        .await
        .map_err(|e| map_db_err("unfreeze destruction_countdowns", e))?;

        let unlocked_countdown_ids = unlocked_rows
            .into_iter()
            .filter_map(|r| r.try_get::<Uuid, _>("id").ok())
            .collect();

        tx.commit()
            .await
            .map_err(|e| map_db_err("commit unfreeze_for_transfer", e))?;

        Ok(TransferUnfreezeOutcome {
            transfer_id,
            unfrozen_instance_ids: unfrozen_ids,
            unlocked_countdown_ids,
            unfrozen_at: now,
        })
    }

    /// Execute an atomic, deadlock-free ownership transfer across all selected instances and
    /// dependent tables (`instances`, `static_ips`, `attached_disks`, `snapshots`,
    /// `snapshot_policies`, `dns_bindings`, `traffic_rules`, `automation_schedules`,
    /// `ip_rotation_policies`, `destruction_countdowns`, `user_cost_allocations`,
    /// `user_quota_counters`, `instance_ownership_history`, and `audit_logs`).
    pub async fn execute_transfer(
        &self,
        principal: &AuthPrincipal,
        input: &TransferExecuteInput,
        confirmation: Option<&TransferConfirmationCheck<'_>>,
        now: DateTime<Utc>,
    ) -> CoreResult<TransferExecuteOutcome> {
        require_super_admin(principal)?;
        let inst_uuids = dedupe_sorted_instance_ids(&input.instance_ids)?;
        let transfer_id = if input.transfer_id.is_nil() {
            Uuid::new_v4()
        } else {
            input.transfer_id
        };

        let mut tx = begin_rls_tx(&self.pool, principal).await?;

        if let Some(conf) = confirmation {
            verify_and_consume_confirmation_in_tx(&mut tx, principal.user_id, conf, now).await?;
        }

        let analysis = analyze_transfer_tx(
            &mut tx,
            &inst_uuids,
            input.target_user_id,
            input.rebind_ssh_key_id,
            &input.conflict_policy,
            now,
            true,
        )
        .await?;

        if !analysis.report.eligible {
            let reason_joined = analysis.report.blockers.join("; ");
            let code = if !analysis.report.target_quota_sufficient {
                ErrorCode::QuotaExceeded
            } else if !analysis.report.active_breaker_locks.is_empty()
                && !input.conflict_policy.allow_breaker_locks
            {
                ErrorCode::BreakerLocked
            } else {
                ErrorCode::ResourceConflict
            };
            let mut err = CoreError::new(
                code,
                format!("Ownership transfer rejected: {reason_joined}"),
            );
            for b in &analysis.report.blockers {
                err = err.with_detail("blocker", b.clone());
            }
            return Err(err);
        }

        // Deterministic UUID-ordered quota locking (`ORDER BY tenant_user_id ASC FOR UPDATE`)
        // to eliminate deadlocks across concurrent transfers.
        let mut all_user_ids: BTreeSet<Uuid> = BTreeSet::new();
        for inst in &analysis.instances {
            if let Some(uid) = inst.tenant_user_id {
                all_user_ids.insert(uid);
            }
        }
        all_user_ids.insert(input.target_user_id.0);
        let sorted_user_ids: Vec<Uuid> = all_user_ids.into_iter().collect();

        sqlx::query(
            "SELECT id FROM users WHERE id = ANY($1) AND deleted_at IS NULL ORDER BY id ASC FOR UPDATE",
        )
        .bind(&sorted_user_ids)
        .fetch_all(&mut *tx)
        .await
        .map_err(|e| map_db_err("lock users in deterministic UUID order", e))?;

        for &uid in &sorted_user_ids {
            sqlx::query(
                "INSERT INTO user_quota_counters (tenant_user_id) VALUES ($1) ON CONFLICT (tenant_user_id) DO NOTHING",
            )
            .bind(uid)
            .execute(&mut *tx)
            .await
            .map_err(|e| map_db_err("ensure user_quota_counters row", e))?;
        }

        let locked_counters = sqlx::query(
            "SELECT tenant_user_id, active_instances_count, reserved_instances_count,
                    ddns_bindings_used, ddns_bindings_reserved
             FROM user_quota_counters
             WHERE tenant_user_id = ANY($1)
             ORDER BY tenant_user_id ASC
             FOR UPDATE",
        )
        .bind(&sorted_user_ids)
        .fetch_all(&mut *tx)
        .await
        .map_err(|e| map_db_err("lock user_quota_counters FOR UPDATE", e))?;

        let mut counter_map: HashMap<Uuid, (i32, i32, i32, i32)> = HashMap::new();
        for row in locked_counters {
            let uid: Uuid = row
                .try_get("tenant_user_id")
                .map_err(|e| map_db_err("decode counter tenant_user_id", e))?;
            let active_inst: i32 = row
                .try_get("active_instances_count")
                .map_err(|e| map_db_err("decode active_instances_count", e))?;
            let res_inst: i32 = row
                .try_get("reserved_instances_count")
                .map_err(|e| map_db_err("decode reserved_instances_count", e))?;
            let ddns_used: i32 = row
                .try_get("ddns_bindings_used")
                .map_err(|e| map_db_err("decode ddns_bindings_used", e))?;
            let ddns_res: i32 = row
                .try_get("ddns_bindings_reserved")
                .map_err(|e| map_db_err("decode ddns_bindings_reserved", e))?;
            counter_map.insert(uid, (active_inst, res_inst, ddns_used, ddns_res));
        }

        // Re-check target quotas under the FOR UPDATE lock to prevent concurrent quota races!
        let target_quota = load_target_quota_tx(&mut tx, input.target_user_id).await?;
        let (target_active_inst, target_res_inst, target_ddns_used, target_ddns_res) = counter_map
            .get(&input.target_user_id.0)
            .copied()
            .unwrap_or((0, 0, 0, 0));

        let inst_delta = i32::try_from(analysis.instances.len()).unwrap_or(i32::MAX);
        let ddns_transfer_delta = analysis.dns_cascade_count;

        let Some(ref tq) = target_quota else {
            return Err(CoreError::new(
                ErrorCode::QuotaExceeded,
                "Target user does not have configured user_quotas",
            ));
        };
        if tq.valid_until.is_some_and(|v| v <= now) {
            return Err(CoreError::new(
                ErrorCode::QuotaExceeded,
                "Target user quota validity period has expired",
            ));
        }
        if target_active_inst + target_res_inst + inst_delta > tq.max_instances {
            return Err(CoreError::new(
                ErrorCode::QuotaExceeded,
                format!(
                    "Target user instance quota exceeded under lock: used={} reserved={} delta={} max={}",
                    target_active_inst, target_res_inst, inst_delta, tq.max_instances
                ),
            ));
        }
        if target_ddns_used + target_ddns_res + ddns_transfer_delta > tq.max_ddns_bindings {
            return Err(CoreError::new(
                ErrorCode::QuotaExceeded,
                format!(
                    "Target user DDNS binding quota exceeded under lock: used={} reserved={} delta={} max={}",
                    target_ddns_used, target_ddns_res, ddns_transfer_delta, tq.max_ddns_bindings
                ),
            ));
        }

        // Compute per-source-user instance & DDNS deltas.
        let mut source_inst_deltas: BTreeMap<Uuid, i32> = BTreeMap::new();
        for inst in &analysis.instances {
            if let Some(uid) = inst.tenant_user_id {
                *source_inst_deltas.entry(uid).or_insert(0) += 1;
            }
        }
        let mut source_ddns_release_deltas: BTreeMap<Uuid, i32> = BTreeMap::new();
        for b in &analysis.dns_bindings {
            if b.is_active_counted {
                *source_ddns_release_deltas
                    .entry(b.tenant_user_id)
                    .or_insert(0) += 1;
            }
        }

        // Cancel queued/retrying jobs for old owners on these instances.
        sqlx::query(
            "UPDATE jobs
             SET status = 'cancelled',
                 last_error_code = 'OWNERSHIP_TRANSFERRED',
                 last_error_message = 'Cancelled due to resource ownership transfer',
                 finished_at = $2,
                 updated_at = $2
             WHERE instance_id = ANY($1)
               AND status IN ('queued', 'retrying')",
        )
        .bind(&inst_uuids)
        .bind(now)
        .execute(&mut *tx)
        .await
        .map_err(|e| map_db_err("cancel pending jobs on transferred instances", e))?;

        // Snapshot dependent rows before temporarily clearing / re-inserting composite-FK children.
        let static_ip_links = capture_and_unlink_static_ips(&mut tx, &inst_uuids).await?;
        let disk_links = capture_and_unlink_disks(&mut tx, &inst_uuids).await?;
        let snapshot_links = capture_and_unlink_snapshots(&mut tx, &inst_uuids).await?;
        let breaker_rows = capture_and_unlink_breaker_locks(&mut tx, &inst_uuids).await?;

        let snapshot_policies = capture_snapshot_policies(&mut tx, &inst_uuids).await?;
        let firewall_rules = capture_firewall_rules(&mut tx, &inst_uuids).await?;
        let maint_locks = capture_active_maintenance_locks(&mut tx, &inst_uuids).await?;
        let traffic_rules = capture_traffic_rules(&mut tx, &inst_uuids).await?;
        let schedules = capture_active_schedules(&mut tx, &inst_uuids).await?;
        let ip_rot_policies = capture_ip_rotation_policies(&mut tx, &inst_uuids).await?;
        let countdowns = capture_active_countdowns(&mut tx, &inst_uuids).await?;
        let dns_managed = capture_dns_managed_records(&mut tx, &analysis.dns_bindings).await?;

        // Clean up non-transferred composite-FK child rows referencing old `(instance_id, old_tenant_user_id, ...)`.
        for delete_sql in [
            "DELETE FROM windows_rdp_credentials WHERE instance_id = ANY($1)",
            "DELETE FROM traffic_pool_auto_destroy_grants WHERE instance_id = ANY($1)",
            "DELETE FROM dns_bindings WHERE instance_id = ANY($1)",
            "DELETE FROM snapshot_policies WHERE instance_id = ANY($1)",
            "DELETE FROM firewall_rules WHERE instance_id = ANY($1)",
            "DELETE FROM maintenance_locks WHERE instance_id = ANY($1)",
            "DELETE FROM traffic_rules WHERE instance_id = ANY($1) AND scope_type = 'instance'",
            "DELETE FROM automation_schedules WHERE instance_id = ANY($1)",
            "DELETE FROM ip_rotation_policies WHERE instance_id = ANY($1)",
            "DELETE FROM ip_rotation_batch_items WHERE instance_id = ANY($1)",
            "DELETE FROM ip_rotation_runs WHERE instance_id = ANY($1)",
            "DELETE FROM instance_ip_history WHERE instance_id = ANY($1)",
            "DELETE FROM destruction_countdowns WHERE instance_id = ANY($1)",
        ] {
            sqlx::query(delete_sql)
                .bind(&inst_uuids)
                .execute(&mut *tx)
                .await
                .map_err(|e| map_db_err("clear composite-FK children before re-attribution", e))?;
        }

        // Update instances ownership atomically and unfreeze `lifecycle_state` back to `active`.
        for inst in &analysis.instances {
            sqlx::query(
                "UPDATE instances
                 SET tenant_user_id = $2,
                     ownership_status = 'assigned',
                     lifecycle_state = 'active',
                     destroy_protected = true,
                     auto_destroy_authorized = false,
                     version = version + 1,
                     updated_at = $3
                 WHERE id = $1",
            )
            .bind(inst.id)
            .bind(input.target_user_id.0)
            .bind(now)
            .execute(&mut *tx)
            .await
            .map_err(|e| map_db_err("update instance tenant_user_id", e))?;
        }

        // Re-link & cascade static IPs, disks, snapshots, and breaker locks.
        let mut cascaded_static_ip_ids = Vec::new();
        for link in static_ip_links {
            if link.deleted_at.is_none() {
                sqlx::query(
                    "UPDATE static_ips
                     SET tenant_user_id = $2,
                         attached_instance_id = $3,
                         updated_at = $4
                     WHERE id = $1",
                )
                .bind(link.id)
                .bind(input.target_user_id.0)
                .bind(link.instance_id)
                .bind(now)
                .execute(&mut *tx)
                .await
                .map_err(|e| map_db_err("cascade static_ip ownership", e))?;
                cascaded_static_ip_ids.push(link.id);
            }
        }

        let mut cascaded_disk_ids = Vec::new();
        for link in disk_links {
            if link.deleted_at.is_none() {
                sqlx::query(
                    "UPDATE attached_disks
                     SET tenant_user_id = $2,
                         attached_instance_id = $3
                     WHERE id = $1",
                )
                .bind(link.id)
                .bind(input.target_user_id.0)
                .bind(link.instance_id)
                .execute(&mut *tx)
                .await
                .map_err(|e| map_db_err("cascade attached_disk ownership", e))?;
                cascaded_disk_ids.push(link.id);
            }
        }

        let mut cascaded_snapshot_ids = Vec::new();
        for link in snapshot_links {
            if link.deleted_at.is_none() {
                sqlx::query(
                    "UPDATE snapshots
                     SET tenant_user_id = $2,
                         source_instance_id = $3
                     WHERE id = $1",
                )
                .bind(link.id)
                .bind(input.target_user_id.0)
                .bind(link.instance_id)
                .execute(&mut *tx)
                .await
                .map_err(|e| map_db_err("cascade snapshot ownership", e))?;
                cascaded_snapshot_ids.push(link.id);
            }
        }

        let mut preserved_admin_lock_ids = Vec::new();
        for br in breaker_rows {
            sqlx::query(
                "UPDATE circuit_breaker_locks
                 SET tenant_user_id = $2,
                     instance_id = $3,
                     version = version + 1,
                     updated_at = $4
                 WHERE id = $1",
            )
            .bind(br.id)
            .bind(input.target_user_id.0)
            .bind(br.instance_id)
            .bind(now)
            .execute(&mut *tx)
            .await
            .map_err(|e| map_db_err("cascade circuit_breaker_lock ownership", e))?;
            preserved_admin_lock_ids.push(br.id);
        }

        for ml in maint_locks {
            sqlx::query(
                "INSERT INTO maintenance_locks (
                    id, tenant_user_id, cloud_account_id, instance_id, lock_type,
                    reason, expires_at, released_at, created_by, created_at, updated_at
                ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)",
            )
            .bind(ml.id)
            .bind(input.target_user_id.0)
            .bind(ml.cloud_account_id)
            .bind(ml.instance_id)
            .bind(&ml.lock_type)
            .bind(&ml.reason)
            .bind(ml.expires_at)
            .bind(ml.released_at)
            .bind(ml.created_by)
            .bind(ml.created_at)
            .bind(now)
            .execute(&mut *tx)
            .await
            .map_err(|e| map_db_err("reinsert maintenance_lock on target owner", e))?;
            preserved_admin_lock_ids.push(ml.id);
        }

        for fw in firewall_rules {
            sqlx::query(
                "INSERT INTO firewall_rules (
                    id, instance_id, tenant_user_id, cloud_account_id, protocol,
                    from_port, to_port, cidrs, cidr_list_aliases, rule_source, sync_state, updated_at
                ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)",
            )
            .bind(fw.id)
            .bind(fw.instance_id)
            .bind(input.target_user_id.0)
            .bind(fw.cloud_account_id)
            .bind(&fw.protocol)
            .bind(fw.from_port)
            .bind(fw.to_port)
            .bind(&fw.cidrs)
            .bind(&fw.cidr_list_aliases)
            .bind(&fw.rule_source)
            .bind(&fw.sync_state)
            .bind(now)
            .execute(&mut *tx)
            .await
            .map_err(|e| map_db_err("reinsert firewall_rule on target owner", e))?;
        }

        let mut cascaded_snapshot_policy_ids = Vec::new();
        for sp in snapshot_policies {
            let new_enabled = if input.mode == OwnershipTransferMode::CleanRebuild {
                false
            } else {
                sp.enabled
            };
            sqlx::query(
                "INSERT INTO snapshot_policies (
                    id, external_id, tenant_user_id, cloud_account_id, instance_id,
                    cron_expr, timezone, retain_count, retain_days, enabled,
                    next_run_at, last_run_at, created_at, updated_at
                ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14)",
            )
            .bind(sp.id)
            .bind(sp.external_id)
            .bind(input.target_user_id.0)
            .bind(sp.cloud_account_id)
            .bind(sp.instance_id)
            .bind(&sp.cron_expr)
            .bind(&sp.timezone)
            .bind(sp.retain_count)
            .bind(sp.retain_days)
            .bind(new_enabled)
            .bind(if new_enabled { sp.next_run_at } else { None })
            .bind(sp.last_run_at)
            .bind(sp.created_at)
            .bind(now)
            .execute(&mut *tx)
            .await
            .map_err(|e| map_db_err("reinsert snapshot_policy on target owner", e))?;
            cascaded_snapshot_policy_ids.push(sp.id);
        }

        let mut cascaded_traffic_rule_ids = Vec::new();
        for tr in traffic_rules {
            sqlx::query(
                "INSERT INTO traffic_rules (
                    id, external_id, scope_type, tenant_user_id, cloud_account_id, instance_id,
                    region, equivalence_group_key, control_limit_bytes, admin_ceiling_bytes,
                    reserve_bytes, accelerate_collection, block_create_on_exceed,
                    max_affected_instances, selection_order, excluded_instance_ids,
                    countdown_minutes, snapshot_before_destroy, post_stop_destroy_delay_sec,
                    consecutive_required, stale_after_seconds, enabled, policy_version,
                    updated_by_user_id, created_at, updated_at
                ) VALUES (
                    $1, $2, 'instance', $3, $4, $5,
                    $6, $7, $8, $9,
                    $10, $11, $12,
                    $13, $14, $15,
                    $16, $17, $18,
                    $19, $20, $21, $22,
                    $23, $24, $25
                )",
            )
            .bind(tr.id)
            .bind(tr.external_id)
            .bind(input.target_user_id.0)
            .bind(tr.cloud_account_id)
            .bind(tr.instance_id)
            .bind(&tr.region)
            .bind(&tr.equivalence_group_key)
            .bind(tr.control_limit_bytes)
            .bind(tr.admin_ceiling_bytes)
            .bind(tr.reserve_bytes)
            .bind(tr.accelerate_collection)
            .bind(tr.block_create_on_exceed)
            .bind(tr.max_affected_instances)
            .bind(&tr.selection_order)
            .bind(&tr.excluded_instance_ids)
            .bind(tr.countdown_minutes)
            .bind(tr.snapshot_before_destroy)
            .bind(tr.post_stop_destroy_delay_sec)
            .bind(tr.consecutive_required)
            .bind(tr.stale_after_seconds)
            .bind(tr.enabled)
            .bind(tr.policy_version + 1)
            .bind(principal.user_id.0)
            .bind(tr.created_at)
            .bind(now)
            .execute(&mut *tx)
            .await
            .map_err(|e| map_db_err("reinsert traffic_rule on target owner", e))?;

            for tier in &tr.tiers {
                sqlx::query(
                    "INSERT INTO traffic_rule_tiers (
                        id, traffic_rule_id, tier_order, threshold_kind, threshold_value,
                        action_mode, enabled, created_at, updated_at
                    ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)",
                )
                .bind(tier.id)
                .bind(tr.id)
                .bind(tier.tier_order)
                .bind(&tier.threshold_kind)
                .bind(tier.threshold_value)
                .bind(&tier.action_mode)
                .bind(tier.enabled)
                .bind(tier.created_at)
                .bind(now)
                .execute(&mut *tx)
                .await
                .map_err(|e| map_db_err("reinsert traffic_rule_tier", e))?;
            }
            cascaded_traffic_rule_ids.push(tr.id);
        }

        let mut revoked_schedule_ids = Vec::new();
        for sc in schedules {
            sqlx::query(
                "INSERT INTO automation_schedules (
                    id, external_id, tenant_user_id, cloud_account_id, instance_id,
                    resource_generation, name, schedule_type, action_type, cron_expr,
                    iana_timezone, run_at_utc, duration_seconds, accumulated_running_seconds,
                    expires_at, misfire_window_seconds, notify_before_seconds, is_paused,
                    schedule_version, next_run_at, last_run_at, last_result_status,
                    created_at, updated_at, deleted_at
                ) VALUES (
                    $1, $2, $3, $4, $5,
                    $6, $7, $8, $9, $10,
                    $11, $12, $13, $14,
                    $15, $16, $17, true,
                    $18, NULL, $19, 'ownership_transferred',
                    $20, $21, NULL
                )",
            )
            .bind(sc.id)
            .bind(sc.external_id)
            .bind(input.target_user_id.0)
            .bind(sc.cloud_account_id)
            .bind(sc.instance_id)
            .bind(sc.resource_generation)
            .bind(&sc.name)
            .bind(&sc.schedule_type)
            .bind(&sc.action_type)
            .bind(&sc.cron_expr)
            .bind(&sc.iana_timezone)
            .bind(sc.run_at_utc)
            .bind(sc.duration_seconds)
            .bind(sc.accumulated_running_seconds)
            .bind(sc.expires_at)
            .bind(sc.misfire_window_seconds)
            .bind(sc.notify_before_seconds)
            .bind(sc.schedule_version + 1)
            .bind(sc.last_run_at)
            .bind(sc.created_at)
            .bind(now)
            .execute(&mut *tx)
            .await
            .map_err(|e| map_db_err("cascade paused automation_schedule on target owner", e))?;
            revoked_schedule_ids.push(sc.id);
        }

        let mut cascaded_ip_rotation_policy_ids = Vec::new();
        for pol in ip_rot_policies {
            sqlx::query(
                "INSERT INTO ip_rotation_policies (
                    id, instance_id, tenant_user_id, cloud_account_id, resource_generation,
                    is_enabled, interval_mode, interval_hours, time_of_day, day_of_week,
                    cron_expr, iana_timezone, maintenance_window_start, maintenance_window_end,
                    cooldown_seconds, daily_limit, policy_version, next_run_at, last_rotated_at, updated_at
                ) VALUES (
                    $1, $2, $3, $4, $5,
                    false, $6, $7, $8, $9,
                    $10, $11, $12, $13,
                    $14, $15, $16, NULL, $17, $18
                )",
            )
            .bind(pol.id)
            .bind(pol.instance_id)
            .bind(input.target_user_id.0)
            .bind(pol.cloud_account_id)
            .bind(pol.resource_generation)
            .bind(&pol.interval_mode)
            .bind(pol.interval_hours)
            .bind(pol.time_of_day)
            .bind(pol.day_of_week)
            .bind(&pol.cron_expr)
            .bind(&pol.iana_timezone)
            .bind(pol.maintenance_window_start)
            .bind(pol.maintenance_window_end)
            .bind(pol.cooldown_seconds)
            .bind(pol.daily_limit)
            .bind(pol.policy_version + 1)
            .bind(pol.last_rotated_at)
            .bind(now)
            .execute(&mut *tx)
            .await
            .map_err(|e| map_db_err("cascade disabled ip_rotation_policy on target owner", e))?;
            cascaded_ip_rotation_policy_ids.push(pol.id);
        }

        // Cancel & cascade destruction_countdowns with `ownership_transfer_id` stamped in `evidence_payload`.
        let mut cancelled_destruction_ids = Vec::new();
        for mut dc in countdowns {
            if let Some(obj) = dc.evidence_payload.as_object_mut() {
                obj.insert(
                    "ownership_transfer_id".to_string(),
                    Value::String(transfer_id.to_string()),
                );
                obj.insert("unfrozen_at".to_string(), Value::String(now.to_rfc3339()));
            } else {
                dc.evidence_payload = json!({
                    "ownership_transfer_id": transfer_id.to_string(),
                    "unfrozen_at": now.to_rfc3339(),
                });
            }
            let cancel_reason = format!("ownership_transfer:{transfer_id}");
            sqlx::query(
                "INSERT INTO destruction_countdowns (
                    id, instance_id, tenant_user_id, cloud_account_id, resource_generation,
                    trigger_path, policy_id, policy_version, schedule_version, status,
                    notice_accepted, notice_receipt_id, notice_sent_at, notice_accepted_at,
                    snapshot_before_destroy, evidence_sealed_at, evidence_payload,
                    countdown_started_at, scheduled_destroy_at, final_verified_at,
                    cancelled_at, cancelled_by_user_id, cancel_reason, version, created_at, updated_at
                ) VALUES (
                    $1, $2, $3, $4, $5,
                    $6, $7, $8, $9, 'cancelled',
                    $10, $11, $12, $13,
                    $14, $15, $16,
                    $17, $18, $19,
                    $20, $21, $22, $23, $24, $20
                )",
            )
            .bind(dc.id)
            .bind(dc.instance_id)
            .bind(input.target_user_id.0)
            .bind(dc.cloud_account_id)
            .bind(dc.resource_generation)
            .bind(&dc.trigger_path)
            .bind(dc.policy_id)
            .bind(dc.policy_version)
            .bind(dc.schedule_version)
            .bind(dc.notice_accepted)
            .bind(&dc.notice_receipt_id)
            .bind(dc.notice_sent_at)
            .bind(dc.notice_accepted_at)
            .bind(dc.snapshot_before_destroy)
            .bind(dc.evidence_sealed_at)
            .bind(&dc.evidence_payload)
            .bind(dc.countdown_started_at)
            .bind(dc.scheduled_destroy_at)
            .bind(dc.final_verified_at)
            .bind(now)
            .bind(principal.user_id.0)
            .bind(&cancel_reason)
            .bind(dc.version + 1)
            .bind(dc.created_at)
            .execute(&mut *tx)
            .await
            .map_err(|e| map_db_err("cascade cancelled destruction_countdown", e))?;
            cancelled_destruction_ids.push(dc.id);
        }

        // Cascade or withdraw DNS bindings (remapping `dns_zone_grant_id` to target user's matching grant).
        let mut cascaded_dns_binding_ids = Vec::new();
        let mut withdrawn_dns_binding_ids = Vec::new();
        for b in &analysis.dns_bindings {
            if let Some(target_grant_id) = b.target_grant_id {
                sqlx::query(
                    "INSERT INTO dns_bindings (
                        id, external_id, tenant_user_id, cloud_account_id, instance_id,
                        resource_generation, dns_provider_id, dns_zone_grant_id, fqdn,
                        record_mode, ttl, dns_group, proxied, naming_template,
                        sync_on_events, withdraw_on_stop_or_delete, binding_version, status,
                        last_a_status, last_aaaa_status, last_api_readback_at,
                        last_dns_propagated_at, conflict_diff, last_error,
                        created_at, updated_at, deleted_at
                    ) VALUES (
                        $1, $2, $3, $4, $5,
                        $6, $7, $8, $9,
                        $10, $11, $12, $13, $14,
                        $15, $16, $17, $18,
                        $19, $20, $21,
                        $22, $23, $24,
                        $25, $26, NULL
                    )",
                )
                .bind(b.id)
                .bind(b.external_id)
                .bind(input.target_user_id.0)
                .bind(b.cloud_account_id)
                .bind(b.instance_id)
                .bind(b.resource_generation)
                .bind(b.dns_provider_id)
                .bind(target_grant_id)
                .bind(&b.fqdn)
                .bind(&b.record_mode)
                .bind(b.ttl)
                .bind(&b.dns_group)
                .bind(b.proxied)
                .bind(&b.naming_template)
                .bind(b.sync_on_events)
                .bind(b.withdraw_on_stop_or_delete)
                .bind(b.binding_version + 1)
                .bind(&b.status)
                .bind(&b.last_a_status)
                .bind(&b.last_aaaa_status)
                .bind(b.last_api_readback_at)
                .bind(b.last_dns_propagated_at)
                .bind(&b.conflict_diff)
                .bind(&b.last_error)
                .bind(b.created_at)
                .bind(now)
                .execute(&mut *tx)
                .await
                .map_err(|e| map_db_err("cascade dns_binding to target user", e))?;

                for rec in dns_managed.iter().filter(|m| m.dns_binding_id == b.id) {
                    sqlx::query(
                        "INSERT INTO dns_managed_records (
                            id, dns_binding_id, tenant_user_id, record_type, fqdn,
                            provider_record_id, member_key, expected_value, last_known_value,
                            is_managed, sync_state, last_readback_at, updated_at
                        ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13)",
                    )
                    .bind(rec.id)
                    .bind(rec.dns_binding_id)
                    .bind(input.target_user_id.0)
                    .bind(&rec.record_type)
                    .bind(&rec.fqdn)
                    .bind(&rec.provider_record_id)
                    .bind(&rec.member_key)
                    .bind(rec.expected_value)
                    .bind(rec.last_known_value)
                    .bind(rec.is_managed)
                    .bind(&rec.sync_state)
                    .bind(rec.last_readback_at)
                    .bind(now)
                    .execute(&mut *tx)
                    .await
                    .map_err(|e| map_db_err("cascade dns_managed_record to target user", e))?;
                }
                cascaded_dns_binding_ids.push(b.id);
            } else {
                withdrawn_dns_binding_ids.push(b.id);
            }
        }

        // Re-attribute user_cost_allocations for transferred instances.
        let cost_rows = sqlx::query(
            "UPDATE user_cost_allocations
             SET tenant_user_id = $2,
                 unallocated_note = CASE
                     WHEN unallocated_note = '' THEN 'reattributed_by_ownership_transfer:' || $3
                     ELSE unallocated_note || ';reattributed_by_ownership_transfer:' || $3
                 END,
                 updated_at = $4
             WHERE instance_id = ANY($1)
               AND tenant_user_id <> $2
             RETURNING id",
        )
        .bind(&inst_uuids)
        .bind(input.target_user_id.0)
        .bind(transfer_id.to_string())
        .bind(now)
        .fetch_all(&mut *tx)
        .await
        .map_err(|e| map_db_err("cascade user_cost_allocations ownership", e))?;

        let cascaded_cost_allocation_ids: Vec<Uuid> = cost_rows
            .into_iter()
            .filter_map(|r| r.try_get::<Uuid, _>("id").ok())
            .collect();

        // Update source and target user_quota_counters (`active_instances_count` + `ddns_bindings_used`).
        for (src_uid, delta) in &source_inst_deltas {
            let ddns_release = source_ddns_release_deltas
                .get(src_uid)
                .copied()
                .unwrap_or(0);
            sqlx::query(
                "UPDATE user_quota_counters
                 SET active_instances_count = GREATEST(0, active_instances_count - $2),
                     ddns_bindings_used = GREATEST(0, ddns_bindings_used - $3),
                     updated_at = $4
                 WHERE tenant_user_id = $1",
            )
            .bind(src_uid)
            .bind(delta)
            .bind(ddns_release)
            .bind(now)
            .execute(&mut *tx)
            .await
            .map_err(|e| map_db_err("decrement source user_quota_counters", e))?;
        }
        for (src_uid, ddns_release) in &source_ddns_release_deltas {
            if !source_inst_deltas.contains_key(src_uid) {
                sqlx::query(
                    "UPDATE user_quota_counters
                     SET ddns_bindings_used = GREATEST(0, ddns_bindings_used - $2),
                         updated_at = $3
                     WHERE tenant_user_id = $1",
                )
                .bind(src_uid)
                .bind(ddns_release)
                .bind(now)
                .execute(&mut *tx)
                .await
                .map_err(|e| map_db_err("decrement source ddns_bindings_used", e))?;
            }
        }

        sqlx::query(
            "UPDATE user_quota_counters
             SET active_instances_count = active_instances_count + $2,
                 ddns_bindings_used = ddns_bindings_used + $3,
                 updated_at = $4
             WHERE tenant_user_id = $1",
        )
        .bind(input.target_user_id.0)
        .bind(inst_delta)
        .bind(ddns_transfer_delta)
        .bind(now)
        .execute(&mut *tx)
        .await
        .map_err(|e| map_db_err("increment target user_quota_counters", e))?;

        // Close old instance_ownership_history windows & append new ownership rows + C07 audit logs.
        let transition_type_str = match input.mode {
            OwnershipTransferMode::CleanRebuild => "clean_rebuild",
            OwnershipTransferMode::InPlaceRetain => "in_place_retain",
        };
        let reason_text = input
            .reason
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("ownership_transfer");

        for inst in &analysis.instances {
            sqlx::query(
                "UPDATE instance_ownership_history
                 SET valid_to = $2
                 WHERE instance_id = $1 AND valid_to IS NULL",
            )
            .bind(inst.id)
            .bind(now)
            .execute(&mut *tx)
            .await
            .map_err(|e| map_db_err("close previous instance_ownership_history", e))?;

            sqlx::query(
                "INSERT INTO instance_ownership_history (
                    instance_id, cloud_account_id, resource_generation,
                    from_user_id, to_user_id, transition_type,
                    isolation_verified, actor_user_id, reason, valid_from, valid_to
                ) VALUES ($1, $2, $3, $4, $5, $6, true, $7, $8, $9, NULL)",
            )
            .bind(inst.id)
            .bind(inst.cloud_account_id)
            .bind(inst.resource_generation)
            .bind(inst.tenant_user_id)
            .bind(input.target_user_id.0)
            .bind(transition_type_str)
            .bind(principal.user_id.0)
            .bind(reason_text)
            .bind(now)
            .execute(&mut *tx)
            .await
            .map_err(|e| map_db_err("insert instance_ownership_history", e))?;

            let mut audit = build_transfer_audit_entry(
                principal,
                Some(input.target_user_id),
                cp_core::AccountId(inst.cloud_account_id),
                &inst.region,
                InstanceId(inst.id),
                inst.resource_generation,
                "ownership_transfer.executed",
                Some(json!({
                    "owner_user_id": inst.tenant_user_id,
                    "lifecycle_state": inst.lifecycle_state,
                })),
                Some(json!({
                    "transfer_id": transfer_id,
                    "owner_user_id": input.target_user_id.0,
                    "mode": transition_type_str,
                    "rebind_ssh_key_id": input.rebind_ssh_key_id.map(|k| k.0),
                    "cascaded_static_ips": cascaded_static_ip_ids.len(),
                    "cascaded_disks": cascaded_disk_ids.len(),
                    "cascaded_snapshots": cascaded_snapshot_ids.len(),
                    "cascaded_dns_bindings": cascaded_dns_binding_ids.len(),
                    "withdrawn_dns_bindings": withdrawn_dns_binding_ids.len(),
                    "revoked_schedules": revoked_schedule_ids.len(),
                    "cancelled_destructions": cancelled_destruction_ids.len(),
                })),
                input.request_id.as_deref(),
                AuditOutcome::Succeeded,
                None,
                now,
            );
            audit.source_ip = input.source_ip;
            C07Repo::append_audit_in_tx(&mut tx, &audit).await?;
        }

        tx.commit()
            .await
            .map_err(|e| map_db_err("commit execute_transfer", e))?;

        Ok(TransferExecuteOutcome {
            transfer_id,
            transferred_instance_ids: analysis
                .instances
                .into_iter()
                .map(|i| InstanceId(i.id))
                .collect(),
            revoked_schedule_ids,
            cancelled_destruction_ids,
            cascaded_static_ip_ids,
            cascaded_disk_ids,
            cascaded_snapshot_ids,
            cascaded_snapshot_policy_ids,
            cascaded_dns_binding_ids,
            withdrawn_dns_binding_ids,
            cascaded_traffic_rule_ids,
            cascaded_ip_rotation_policy_ids,
            cascaded_cost_allocation_ids,
            preserved_admin_lock_ids,
            completed_at: now,
        })
    }

    /// Inspect transfer rollback / freeze consistency under Forced RLS (`super_admin` only).
    pub async fn check_transfer_rollback_state(
        &self,
        principal: &AuthPrincipal,
        transfer_id: Uuid,
    ) -> CoreResult<RollbackCheckReport> {
        require_super_admin(principal)?;
        let mut tx = begin_rls_tx(&self.pool, principal).await?;

        let frozen_rows = sqlx::query(
            "SELECT id FROM instances WHERE deleted_at IS NULL AND lifecycle_state = 'transferring' ORDER BY id ASC",
        )
        .fetch_all(&mut *tx)
        .await
        .map_err(|e| map_db_err("check frozen instances", e))?;
        let frozen_instance_ids: Vec<Uuid> = frozen_rows
            .into_iter()
            .filter_map(|r| r.try_get::<Uuid, _>("id").ok())
            .collect();

        let locked_rows = sqlx::query(
            "SELECT id FROM destruction_countdowns
             WHERE evidence_payload->>'ownership_transfer_id' = $1
               AND status NOT IN ('completed', 'cancelled', 'snapshot_failed_aborted')
             ORDER BY id ASC",
        )
        .bind(transfer_id.to_string())
        .fetch_all(&mut *tx)
        .await
        .map_err(|e| map_db_err("check locked countdowns", e))?;
        let locked_countdown_ids: Vec<Uuid> = locked_rows
            .into_iter()
            .filter_map(|r| r.try_get::<Uuid, _>("id").ok())
            .collect();

        let history_entries_count: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM audit_logs
             WHERE action = 'ownership_transfer.executed'
               AND after_state->>'transfer_id' = $1",
        )
        .bind(transfer_id.to_string())
        .fetch_one(&mut *tx)
        .await
        .map_err(|e| map_db_err("check audit_logs for transfer_id", e))?;

        tx.commit()
            .await
            .map_err(|e| map_db_err("commit check_transfer_rollback_state", e))?;

        let clean = frozen_instance_ids.is_empty() && locked_countdown_ids.is_empty();
        Ok(RollbackCheckReport {
            transfer_id,
            clean,
            frozen_instance_ids,
            locked_countdown_ids,
            history_entries_count,
        })
    }

    /// List ownership history rows under Forced RLS (tenants only see rows where they are `from_user_id` or `to_user_id`).
    pub async fn list_ownership_history(
        &self,
        principal: &AuthPrincipal,
        instance_id: Option<InstanceId>,
        limit: i64,
    ) -> CoreResult<Vec<OwnershipHistoryEntry>> {
        let mut tx = begin_rls_tx(&self.pool, principal).await?;
        let lim = limit.clamp(1, 200);
        let rows = sqlx::query(
            "SELECT id, instance_id, cloud_account_id, resource_generation,
                    from_user_id, to_user_id, transition_type, isolation_verified,
                    actor_user_id, reason, valid_from, valid_to, created_at
             FROM instance_ownership_history
             WHERE ($1::uuid IS NULL OR instance_id = $1)
             ORDER BY valid_from DESC, id DESC
             LIMIT $2",
        )
        .bind(instance_id.map(|i| i.0))
        .bind(lim)
        .fetch_all(&mut *tx)
        .await
        .map_err(|e| map_db_err("list_ownership_history", e))?;
        tx.commit()
            .await
            .map_err(|e| map_db_err("commit list_ownership_history", e))?;

        let mut out = Vec::with_capacity(rows.len());
        for r in rows {
            out.push(OwnershipHistoryEntry {
                id: r.try_get("id").map_err(|e| map_db_err("id", e))?,
                instance_id: r
                    .try_get("instance_id")
                    .map_err(|e| map_db_err("instance_id", e))?,
                cloud_account_id: r
                    .try_get("cloud_account_id")
                    .map_err(|e| map_db_err("cloud_account_id", e))?,
                resource_generation: r
                    .try_get("resource_generation")
                    .map_err(|e| map_db_err("resource_generation", e))?,
                from_user_id: r
                    .try_get("from_user_id")
                    .map_err(|e| map_db_err("from_user_id", e))?,
                to_user_id: r
                    .try_get("to_user_id")
                    .map_err(|e| map_db_err("to_user_id", e))?,
                transition_type: r
                    .try_get("transition_type")
                    .map_err(|e| map_db_err("transition_type", e))?,
                isolation_verified: r
                    .try_get("isolation_verified")
                    .map_err(|e| map_db_err("isolation_verified", e))?,
                actor_user_id: r
                    .try_get("actor_user_id")
                    .map_err(|e| map_db_err("actor_user_id", e))?,
                reason: r.try_get("reason").map_err(|e| map_db_err("reason", e))?,
                valid_from: r
                    .try_get("valid_from")
                    .map_err(|e| map_db_err("valid_from", e))?,
                valid_to: r
                    .try_get("valid_to")
                    .map_err(|e| map_db_err("valid_to", e))?,
                created_at: r
                    .try_get("created_at")
                    .map_err(|e| map_db_err("created_at", e))?,
            });
        }
        Ok(out)
    }

    /// Verify zero-leakage post-transfer access under Forced RLS:
    /// previous owner sees ZERO instances / companion resources / search hits for transferred items,
    /// while new owner sees all transferred instances.
    pub async fn verify_post_transfer_access(
        &self,
        old_owner: &AuthPrincipal,
        new_owner: &AuthPrincipal,
        transferred_instance_ids: &[InstanceId],
        search_probe: Option<&str>,
    ) -> CoreResult<PostTransferAccessCheck> {
        let inst_uuids = dedupe_sorted_instance_ids(transferred_instance_ids)?;

        let mut old_tx = begin_rls_tx(&self.pool, old_owner).await?;
        let old_inst: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM instances WHERE id = ANY($1) AND deleted_at IS NULL",
        )
        .bind(&inst_uuids)
        .fetch_one(&mut *old_tx)
        .await
        .map_err(|e| map_db_err("verify old_owner instances", e))?;

        let old_ips: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM static_ips WHERE attached_instance_id = ANY($1) AND deleted_at IS NULL",
        )
        .bind(&inst_uuids)
        .fetch_one(&mut *old_tx)
        .await
        .map_err(|e| map_db_err("verify old_owner static_ips", e))?;

        let old_disks: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM attached_disks WHERE attached_instance_id = ANY($1) AND deleted_at IS NULL",
        )
        .bind(&inst_uuids)
        .fetch_one(&mut *old_tx)
        .await
        .map_err(|e| map_db_err("verify old_owner attached_disks", e))?;

        let old_snaps: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM snapshots WHERE source_instance_id = ANY($1) AND deleted_at IS NULL",
        )
        .bind(&inst_uuids)
        .fetch_one(&mut *old_tx)
        .await
        .map_err(|e| map_db_err("verify old_owner snapshots", e))?;

        let old_dns: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM dns_bindings WHERE instance_id = ANY($1) AND deleted_at IS NULL",
        )
        .bind(&inst_uuids)
        .fetch_one(&mut *old_tx)
        .await
        .map_err(|e| map_db_err("verify old_owner dns_bindings", e))?;

        let old_sched: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM automation_schedules WHERE instance_id = ANY($1) AND deleted_at IS NULL",
        )
        .bind(&inst_uuids)
        .fetch_one(&mut *old_tx)
        .await
        .map_err(|e| map_db_err("verify old_owner schedules", e))?;

        old_tx
            .commit()
            .await
            .map_err(|e| map_db_err("commit old_owner access check", e))?;

        let old_owner_search_hits = if let Some(q) = search_probe {
            let sr = self
                .search_global(&DbContext::for_principal(old_owner), q, 50)
                .await?;
            let id_set: BTreeSet<String> = inst_uuids.iter().map(ToString::to_string).collect();
            sr.results
                .iter()
                .filter(|item| id_set.contains(&item.id))
                .count()
        } else {
            0
        };

        let mut new_tx = begin_rls_tx(&self.pool, new_owner).await?;
        let new_inst: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM instances WHERE id = ANY($1) AND deleted_at IS NULL",
        )
        .bind(&inst_uuids)
        .fetch_one(&mut *new_tx)
        .await
        .map_err(|e| map_db_err("verify new_owner instances", e))?;
        new_tx
            .commit()
            .await
            .map_err(|e| map_db_err("commit new_owner access check", e))?;

        let expected_new = i64::try_from(inst_uuids.len()).unwrap_or(i64::MAX);
        let zero_leakage_verified = old_inst == 0
            && old_ips == 0
            && old_disks == 0
            && old_snaps == 0
            && old_dns == 0
            && old_sched == 0
            && old_owner_search_hits == 0
            && new_inst == expected_new;

        Ok(PostTransferAccessCheck {
            old_owner_visible_instances: old_inst,
            old_owner_visible_static_ips: old_ips,
            old_owner_visible_disks: old_disks,
            old_owner_visible_snapshots: old_snaps,
            old_owner_visible_dns_bindings: old_dns,
            old_owner_visible_schedules: old_sched,
            old_owner_search_hits,
            new_owner_visible_instances: new_inst,
            zero_leakage_verified,
        })
    }

    /// Zero-leakage global search index query under Forced RLS across:
    /// instances, templates, static IPs, attached disks, DNS bindings,
    /// automation schedules, jobs, cloud accounts, and (for `super_admin` only) users.
    pub async fn search_global(
        &self,
        ctx: &DbContext,
        raw_query: &str,
        limit: i64,
    ) -> CoreResult<D31SearchResult> {
        let trimmed = raw_query.trim();
        if trimmed.is_empty() || trimmed.len() > 128 {
            return Err(CoreError::new(
                ErrorCode::ValidationError,
                "search query must be between 1 and 128 characters",
            ));
        }
        let Some(caller_uid) = ctx.user_id.map(|u| u.0) else {
            return Err(CoreError::new(
                ErrorCode::Unauthorized,
                "authentication required for search",
            ));
        };
        let is_admin = ctx.role == Some(Role::SuperAdmin);

        let escaped = trimmed
            .replace('\\', "\\\\")
            .replace('%', "\\%")
            .replace('_', "\\_");
        let pattern = format!("%{escaped}%");
        let lim = limit.clamp(1, 50);

        let mut tx = begin_rls_tx(&self.pool, ctx).await?;
        let mut results: Vec<D31SearchItem> = Vec::new();

        // 1. Instances (Forced RLS + explicit tenant scope).
        let inst_rows = sqlx::query(
            "SELECT id, cloud_name, display_alias, region, power_state, ownership_status,
                    host(public_ipv4) AS ipv4
             FROM instances
             WHERE deleted_at IS NULL
               AND ($2 OR tenant_user_id = $3)
               AND (
                   display_alias ILIKE $1 ESCAPE '\\'
                   OR cloud_name ILIKE $1 ESCAPE '\\'
                   OR region ILIKE $1 ESCAPE '\\'
                   OR COALESCE(host(public_ipv4), '') ILIKE $1 ESCAPE '\\'
                   OR COALESCE(host(private_ipv4), '') ILIKE $1 ESCAPE '\\'
                   OR COALESCE(arn, '') ILIKE $1 ESCAPE '\\'
               )
             ORDER BY created_at DESC, id DESC
             LIMIT $4",
        )
        .bind(&pattern)
        .bind(is_admin)
        .bind(caller_uid)
        .bind(lim)
        .fetch_all(&mut *tx)
        .await
        .map_err(|e| map_db_err("search instances", e))?;

        for r in inst_rows {
            let id: Uuid = r.get("id");
            let ownership_status: String = r.get("ownership_status");
            let region: String = r.get("region");
            let power_state: String = r.get("power_state");
            let ipv4: Option<String> = r.get("ipv4");
            let title = if ownership_status == "unassigned" {
                r.get("cloud_name")
            } else {
                r.get("display_alias")
            };
            let route = if ownership_status == "unassigned" {
                "/accounts/unassigned".to_string()
            } else {
                format!("/instances/{id}")
            };
            let subtitle = Some(format!(
                "{region} · {power_state}{}",
                ipv4.as_deref()
                    .map(|ip| format!(" · {ip}"))
                    .unwrap_or_default()
            ));
            results.push(D31SearchItem {
                kind: "instance".to_string(),
                id: id.to_string(),
                title,
                subtitle,
                route,
                ownership_status: Some(ownership_status),
            });
        }

        // 2. Instance Templates (strictly own or admin-shared; never other users' private templates).
        let tmpl_rows = sqlx::query(
            "SELECT id, name, region, platform
             FROM instance_templates
             WHERE deleted_at IS NULL
               AND ($2 OR tenant_user_id = $3 OR is_admin_shared = true)
               AND (
                   name ILIKE $1 ESCAPE '\\'
                   OR description ILIKE $1 ESCAPE '\\'
                   OR region ILIKE $1 ESCAPE '\\'
                   OR blueprint_id ILIKE $1 ESCAPE '\\'
                   OR bundle_id ILIKE $1 ESCAPE '\\'
               )
             ORDER BY updated_at DESC, id DESC
             LIMIT $4",
        )
        .bind(&pattern)
        .bind(is_admin)
        .bind(caller_uid)
        .bind(lim)
        .fetch_all(&mut *tx)
        .await
        .map_err(|e| map_db_err("search instance_templates", e))?;

        for r in tmpl_rows {
            let id: Uuid = r.get("id");
            let region: String = r.get("region");
            let platform: String = r.get("platform");
            results.push(D31SearchItem {
                kind: "template".to_string(),
                id: id.to_string(),
                title: r.get("name"),
                subtitle: Some(format!("{region} · {platform}")),
                route: format!("/templates/{id}"),
                ownership_status: None,
            });
        }

        // 3. Static IPs
        let ip_rows = sqlx::query(
            "SELECT id, cloud_name, host(ip_address) AS ip_addr, region, lifecycle_state
             FROM static_ips
             WHERE deleted_at IS NULL
               AND ($2 OR tenant_user_id = $3)
               AND (
                   cloud_name ILIKE $1 ESCAPE '\\'
                   OR host(ip_address) ILIKE $1 ESCAPE '\\'
                   OR region ILIKE $1 ESCAPE '\\'
                   OR COALESCE(arn, '') ILIKE $1 ESCAPE '\\'
               )
             ORDER BY created_at DESC, id DESC
             LIMIT $4",
        )
        .bind(&pattern)
        .bind(is_admin)
        .bind(caller_uid)
        .bind(lim)
        .fetch_all(&mut *tx)
        .await
        .map_err(|e| map_db_err("search static_ips", e))?;

        for r in ip_rows {
            let id: Uuid = r.get("id");
            let ip_addr: String = r.get("ip_addr");
            let region: String = r.get("region");
            results.push(D31SearchItem {
                kind: "static_ip".to_string(),
                id: id.to_string(),
                title: r.get("cloud_name"),
                subtitle: Some(format!("{ip_addr} · {region}")),
                route: format!("/network/static-ips/{id}"),
                ownership_status: None,
            });
        }

        // 4. Attached Disks
        let disk_rows = sqlx::query(
            "SELECT id, cloud_name, region, size_gb, state
             FROM attached_disks
             WHERE deleted_at IS NULL
               AND ($2 OR tenant_user_id = $3)
               AND (
                   cloud_name ILIKE $1 ESCAPE '\\'
                   OR region ILIKE $1 ESCAPE '\\'
                   OR COALESCE(arn, '') ILIKE $1 ESCAPE '\\'
               )
             ORDER BY created_at DESC, id DESC
             LIMIT $4",
        )
        .bind(&pattern)
        .bind(is_admin)
        .bind(caller_uid)
        .bind(lim)
        .fetch_all(&mut *tx)
        .await
        .map_err(|e| map_db_err("search attached_disks", e))?;

        for r in disk_rows {
            let id: Uuid = r.get("id");
            let region: String = r.get("region");
            let size_gb: i32 = r.get("size_gb");
            let state: String = r.get("state");
            results.push(D31SearchItem {
                kind: "disk".to_string(),
                id: id.to_string(),
                title: r.get("cloud_name"),
                subtitle: Some(format!("{size_gb} GB · {region} · {state}")),
                route: format!("/storage/disks/{id}"),
                ownership_status: None,
            });
        }

        // 5. DNS Bindings
        let dns_rows = sqlx::query(
            "SELECT id, fqdn, status
             FROM dns_bindings
             WHERE deleted_at IS NULL
               AND ($2 OR tenant_user_id = $3)
               AND (
                   fqdn ILIKE $1 ESCAPE '\\'
                   OR dns_group ILIKE $1 ESCAPE '\\'
                   OR status ILIKE $1 ESCAPE '\\'
               )
             ORDER BY created_at DESC, id DESC
             LIMIT $4",
        )
        .bind(&pattern)
        .bind(is_admin)
        .bind(caller_uid)
        .bind(lim)
        .fetch_all(&mut *tx)
        .await
        .map_err(|e| map_db_err("search dns_bindings", e))?;

        for r in dns_rows {
            let id: Uuid = r.get("id");
            results.push(D31SearchItem {
                kind: "dns_binding".to_string(),
                id: id.to_string(),
                title: r.get("fqdn"),
                subtitle: Some(r.get("status")),
                route: format!("/dns/bindings/{id}"),
                ownership_status: None,
            });
        }

        // 6. Automation Schedules
        let sched_rows = sqlx::query(
            "SELECT id, name, action_type, schedule_type
             FROM automation_schedules
             WHERE deleted_at IS NULL
               AND ($2 OR tenant_user_id = $3)
               AND (
                   name ILIKE $1 ESCAPE '\\'
                   OR action_type ILIKE $1 ESCAPE '\\'
                   OR schedule_type ILIKE $1 ESCAPE '\\'
               )
             ORDER BY created_at DESC, id DESC
             LIMIT $4",
        )
        .bind(&pattern)
        .bind(is_admin)
        .bind(caller_uid)
        .bind(lim)
        .fetch_all(&mut *tx)
        .await
        .map_err(|e| map_db_err("search automation_schedules", e))?;

        for r in sched_rows {
            let id: Uuid = r.get("id");
            let action_type: String = r.get("action_type");
            let schedule_type: String = r.get("schedule_type");
            results.push(D31SearchItem {
                kind: "schedule".to_string(),
                id: id.to_string(),
                title: r.get("name"),
                subtitle: Some(format!("{schedule_type} · {action_type}")),
                route: format!("/automation/schedules/{id}"),
                ownership_status: None,
            });
        }

        // 7. Jobs
        let job_rows = sqlx::query(
            "SELECT id, action_type, status
             FROM jobs
             WHERE ($2 OR tenant_user_id = $3)
               AND (
                   action_type ILIKE $1 ESCAPE '\\'
                   OR status ILIKE $1 ESCAPE '\\'
                   OR id::text ILIKE $1 ESCAPE '\\'
               )
             ORDER BY created_at DESC, id DESC
             LIMIT $4",
        )
        .bind(&pattern)
        .bind(is_admin)
        .bind(caller_uid)
        .bind(lim)
        .fetch_all(&mut *tx)
        .await
        .map_err(|e| map_db_err("search jobs", e))?;

        for r in job_rows {
            let id: Uuid = r.get("id");
            results.push(D31SearchItem {
                kind: "job".to_string(),
                id: id.to_string(),
                title: r.get("action_type"),
                subtitle: Some(r.get("status")),
                route: format!("/automation/jobs/{id}"),
                ownership_status: None,
            });
        }

        // 8. Cloud accounts (RLS restricts non-admin to active grants; AWS ID masked/omitted for non-admin).
        let acc_rows = sqlx::query(
            "SELECT id, alias, aws_account_id, account_group
             FROM cloud_accounts
             WHERE deleted_at IS NULL
               AND (
                   alias ILIKE $1 ESCAPE '\\'
                   OR account_group ILIKE $1 ESCAPE '\\'
                   OR ($2 AND aws_account_id ILIKE $1 ESCAPE '\\')
               )
             ORDER BY created_at DESC, id DESC
             LIMIT $3",
        )
        .bind(&pattern)
        .bind(is_admin)
        .bind(lim)
        .fetch_all(&mut *tx)
        .await
        .map_err(|e| map_db_err("search cloud_accounts", e))?;

        for r in acc_rows {
            let id: Uuid = r.get("id");
            let alias: String = r.get("alias");
            let aws_account_id: String = r.get("aws_account_id");
            let group: String = r.get("account_group");
            let subtitle = if is_admin {
                if group.is_empty() {
                    Some(aws_account_id)
                } else {
                    Some(format!("{group} · {aws_account_id}"))
                }
            } else if group.is_empty() {
                None
            } else {
                Some(group)
            };
            results.push(D31SearchItem {
                kind: "account".to_string(),
                id: id.to_string(),
                title: alias,
                subtitle,
                route: format!("/accounts/{id}"),
                ownership_status: None,
            });
        }

        // 9. Users (super_admin ONLY).
        if is_admin {
            let user_rows = sqlx::query(
                "SELECT id, username, role, status
                 FROM users
                 WHERE deleted_at IS NULL
                   AND (
                       username ILIKE $1 ESCAPE '\\'
                       OR display_name ILIKE $1 ESCAPE '\\'
                       OR email ILIKE $1 ESCAPE '\\'
                   )
                 ORDER BY created_at DESC, id DESC
                 LIMIT $2",
            )
            .bind(&pattern)
            .bind(lim)
            .fetch_all(&mut *tx)
            .await
            .map_err(|e| map_db_err("search users", e))?;

            for r in user_rows {
                let id: Uuid = r.get("id");
                let role: String = r.get("role");
                let status: String = r.get("status");
                results.push(D31SearchItem {
                    kind: "user".to_string(),
                    id: id.to_string(),
                    title: r.get("username"),
                    subtitle: Some(format!("{role} · {status}")),
                    route: format!("/users/{id}"),
                    ownership_status: None,
                });
            }
        }

        tx.commit()
            .await
            .map_err(|e| map_db_err("commit search_global", e))?;

        results.truncate(usize::try_from(lim).unwrap_or(20));
        Ok(D31SearchResult {
            query: trimmed.to_string(),
            results,
        })
    }
}

// ============================================================================
// Internal Analysis & Cascade Helpers
// ============================================================================

struct TransferAnalysis {
    report: TransferPreviewReport,
    instances: Vec<LockedInstanceRow>,
    dns_bindings: Vec<CapturedDnsBinding>,
    dns_cascade_count: i32,
}

#[derive(Clone, Debug)]
struct LinkedCompanionRow {
    id: Uuid,
    instance_id: Uuid,
    deleted_at: Option<DateTime<Utc>>,
}

#[derive(Clone, Debug)]
struct LinkedBreakerRow {
    id: Uuid,
    instance_id: Option<Uuid>,
}

#[derive(Clone, Debug)]
struct CapturedMaintenanceLock {
    id: Uuid,
    cloud_account_id: Uuid,
    instance_id: Uuid,
    lock_type: String,
    reason: String,
    expires_at: Option<DateTime<Utc>>,
    released_at: Option<DateTime<Utc>>,
    created_by: Uuid,
    created_at: DateTime<Utc>,
}

#[derive(Clone, Debug)]
struct CapturedFirewallRule {
    id: Uuid,
    instance_id: Uuid,
    cloud_account_id: Uuid,
    protocol: String,
    from_port: i32,
    to_port: i32,
    cidrs: Vec<String>,
    cidr_list_aliases: Vec<String>,
    rule_source: String,
    sync_state: String,
}

#[derive(Clone, Debug)]
struct CapturedSnapshotPolicy {
    id: Uuid,
    external_id: Uuid,
    cloud_account_id: Uuid,
    instance_id: Uuid,
    cron_expr: String,
    timezone: String,
    retain_count: i32,
    retain_days: i32,
    enabled: bool,
    next_run_at: Option<DateTime<Utc>>,
    last_run_at: Option<DateTime<Utc>>,
    created_at: DateTime<Utc>,
}

#[derive(Clone, Debug)]
struct CapturedTrafficRuleTier {
    id: Uuid,
    tier_order: i16,
    threshold_kind: String,
    threshold_value: i64,
    action_mode: String,
    enabled: bool,
    created_at: DateTime<Utc>,
}

#[derive(Clone, Debug)]
struct CapturedTrafficRule {
    id: Uuid,
    external_id: Uuid,
    cloud_account_id: Uuid,
    instance_id: Uuid,
    region: String,
    equivalence_group_key: Option<String>,
    control_limit_bytes: Option<i64>,
    admin_ceiling_bytes: Option<i64>,
    reserve_bytes: i64,
    accelerate_collection: bool,
    block_create_on_exceed: bool,
    max_affected_instances: Option<i32>,
    selection_order: Option<String>,
    excluded_instance_ids: Vec<Uuid>,
    countdown_minutes: i32,
    snapshot_before_destroy: bool,
    post_stop_destroy_delay_sec: Option<i32>,
    consecutive_required: i16,
    stale_after_seconds: i32,
    enabled: bool,
    policy_version: i64,
    created_at: DateTime<Utc>,
    tiers: Vec<CapturedTrafficRuleTier>,
}

#[derive(Clone, Debug)]
struct CapturedSchedule {
    id: Uuid,
    external_id: Uuid,
    cloud_account_id: Uuid,
    instance_id: Uuid,
    resource_generation: i64,
    name: String,
    schedule_type: String,
    action_type: String,
    cron_expr: Option<String>,
    iana_timezone: String,
    run_at_utc: Option<DateTime<Utc>>,
    duration_seconds: Option<i64>,
    accumulated_running_seconds: i64,
    expires_at: Option<DateTime<Utc>>,
    misfire_window_seconds: i32,
    notify_before_seconds: Option<i32>,
    schedule_version: i64,
    last_run_at: Option<DateTime<Utc>>,
    created_at: DateTime<Utc>,
}

#[derive(Clone, Debug)]
struct CapturedIpRotationPolicy {
    id: Uuid,
    instance_id: Uuid,
    cloud_account_id: Uuid,
    resource_generation: i64,
    interval_mode: String,
    interval_hours: Option<i32>,
    time_of_day: Option<chrono::NaiveTime>,
    day_of_week: Option<i16>,
    cron_expr: Option<String>,
    iana_timezone: String,
    maintenance_window_start: Option<chrono::NaiveTime>,
    maintenance_window_end: Option<chrono::NaiveTime>,
    cooldown_seconds: i32,
    daily_limit: i32,
    policy_version: i64,
    last_rotated_at: Option<DateTime<Utc>>,
}

#[derive(Clone, Debug)]
struct CapturedCountdown {
    id: Uuid,
    instance_id: Uuid,
    cloud_account_id: Uuid,
    resource_generation: i64,
    trigger_path: String,
    policy_id: Option<Uuid>,
    policy_version: i64,
    schedule_version: i64,
    notice_accepted: bool,
    notice_receipt_id: Option<String>,
    notice_sent_at: Option<DateTime<Utc>>,
    notice_accepted_at: Option<DateTime<Utc>>,
    snapshot_before_destroy: bool,
    evidence_sealed_at: Option<DateTime<Utc>>,
    evidence_payload: Value,
    countdown_started_at: Option<DateTime<Utc>>,
    scheduled_destroy_at: Option<DateTime<Utc>>,
    final_verified_at: Option<DateTime<Utc>>,
    version: i64,
    created_at: DateTime<Utc>,
}

#[derive(Clone, Debug)]
struct CapturedDnsBinding {
    id: Uuid,
    external_id: Uuid,
    tenant_user_id: Uuid,
    cloud_account_id: Uuid,
    instance_id: Uuid,
    resource_generation: i64,
    dns_provider_id: Uuid,
    target_grant_id: Option<Uuid>,
    #[allow(dead_code)]
    zone_name: String,
    fqdn: String,
    record_mode: String,
    ttl: i32,
    dns_group: String,
    proxied: bool,
    naming_template: Option<String>,
    sync_on_events: bool,
    withdraw_on_stop_or_delete: bool,
    binding_version: i64,
    status: String,
    last_a_status: Option<String>,
    last_aaaa_status: Option<String>,
    last_api_readback_at: Option<DateTime<Utc>>,
    last_dns_propagated_at: Option<DateTime<Utc>>,
    conflict_diff: Option<Value>,
    last_error: Option<String>,
    created_at: DateTime<Utc>,
    is_active_counted: bool,
}

#[derive(Clone, Debug)]
struct CapturedDnsManagedRecord {
    id: Uuid,
    dns_binding_id: Uuid,
    record_type: String,
    fqdn: String,
    provider_record_id: Option<String>,
    member_key: String,
    expected_value: Option<IpNet>,
    last_known_value: Option<IpNet>,
    is_managed: bool,
    sync_state: String,
    last_readback_at: Option<DateTime<Utc>>,
}

#[allow(clippy::too_many_lines)]
async fn analyze_transfer_tx(
    tx: &mut Transaction<'_, Postgres>,
    inst_uuids: &[Uuid],
    target_user_id: UserId,
    rebind_ssh_key_id: Option<SshKeyId>,
    policy: &TransferConflictPolicy,
    now: DateTime<Utc>,
    for_update: bool,
) -> CoreResult<TransferAnalysis> {
    let inst_sql = if for_update {
        "SELECT id, cloud_account_id, tenant_user_id, region, bundle_id, blueprint_id,
                resource_generation, lifecycle_state, ownership_status,
                destroy_protected, manual_lock, manual_lock_reason, manual_lock_expires_at,
                circuit_breaker_locked
         FROM instances
         WHERE id = ANY($1) AND deleted_at IS NULL
         ORDER BY id ASC
         FOR UPDATE"
    } else {
        "SELECT id, cloud_account_id, tenant_user_id, region, bundle_id, blueprint_id,
                resource_generation, lifecycle_state, ownership_status,
                destroy_protected, manual_lock, manual_lock_reason, manual_lock_expires_at,
                circuit_breaker_locked
         FROM instances
         WHERE id = ANY($1) AND deleted_at IS NULL
         ORDER BY id ASC"
    };

    let inst_rows = sqlx::query(inst_sql)
        .bind(inst_uuids)
        .fetch_all(&mut **tx)
        .await
        .map_err(|e| map_db_err("load instances for transfer analysis", e))?;

    if inst_rows.len() != inst_uuids.len() {
        return Err(CoreError::new(
            ErrorCode::NotFound,
            "One or more target instances were not found",
        ));
    }

    let mut instances = Vec::with_capacity(inst_rows.len());
    for r in inst_rows {
        instances.push(LockedInstanceRow {
            id: r.try_get("id").map_err(|e| map_db_err("id", e))?,
            cloud_account_id: r
                .try_get("cloud_account_id")
                .map_err(|e| map_db_err("cloud_account_id", e))?,
            tenant_user_id: r
                .try_get("tenant_user_id")
                .map_err(|e| map_db_err("tenant_user_id", e))?,
            region: r.try_get("region").map_err(|e| map_db_err("region", e))?,
            bundle_id: r
                .try_get("bundle_id")
                .map_err(|e| map_db_err("bundle_id", e))?,
            blueprint_id: r
                .try_get("blueprint_id")
                .map_err(|e| map_db_err("blueprint_id", e))?,
            resource_generation: r
                .try_get("resource_generation")
                .map_err(|e| map_db_err("resource_generation", e))?,
            lifecycle_state: r
                .try_get("lifecycle_state")
                .map_err(|e| map_db_err("lifecycle_state", e))?,
            ownership_status: r
                .try_get("ownership_status")
                .map_err(|e| map_db_err("ownership_status", e))?,
            destroy_protected: r
                .try_get("destroy_protected")
                .map_err(|e| map_db_err("destroy_protected", e))?,
            manual_lock: r
                .try_get("manual_lock")
                .map_err(|e| map_db_err("manual_lock", e))?,
            manual_lock_reason: r
                .try_get("manual_lock_reason")
                .map_err(|e| map_db_err("manual_lock_reason", e))?,
            manual_lock_expires_at: r
                .try_get("manual_lock_expires_at")
                .map_err(|e| map_db_err("manual_lock_expires_at", e))?,
            circuit_breaker_locked: r
                .try_get("circuit_breaker_locked")
                .map_err(|e| map_db_err("circuit_breaker_locked", e))?,
        });
    }

    // Target user existence & active status check.
    let target_user_row = sqlx::query(
        "SELECT role, status, expires_at FROM users WHERE id = $1 AND deleted_at IS NULL",
    )
    .bind(target_user_id.0)
    .fetch_optional(&mut **tx)
    .await
    .map_err(|e| map_db_err("load target user", e))?
    .ok_or_else(|| CoreError::new(ErrorCode::NotFound, "Target user not found"))?;

    let target_user = TargetUserRow {
        role: parse_role(
            &target_user_row
                .try_get::<String, _>("role")
                .map_err(|e| map_db_err("role", e))?,
        )?,
        status: parse_user_status(
            &target_user_row
                .try_get::<String, _>("status")
                .map_err(|e| map_db_err("status", e))?,
        )?,
        expires_at: target_user_row
            .try_get("expires_at")
            .map_err(|e| map_db_err("expires_at", e))?,
    };

    let mut blockers: Vec<String> = Vec::new();
    if target_user.status != UserStatus::Active {
        blockers.push(format!(
            "Target user {} is not active (status={:?})",
            target_user_id.0, target_user.status
        ));
    }
    if target_user.expires_at.is_some_and(|e| e <= now) {
        blockers.push(format!(
            "Target user {} account has expired",
            target_user_id.0
        ));
    }
    if target_user.role.is_readonly() {
        blockers.push("Cannot transfer ownership to a readonly user".to_string());
    }

    // Load target user's account grants.
    let account_ids: Vec<Uuid> = instances
        .iter()
        .map(|i| i.cloud_account_id)
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let grant_rows = sqlx::query(
        "SELECT id, cloud_account_id, allowed_regions, allowed_bundles, allowed_blueprints, status, expires_at
         FROM user_account_grants
         WHERE tenant_user_id = $1 AND cloud_account_id = ANY($2)",
    )
    .bind(target_user_id.0)
    .bind(&account_ids)
    .fetch_all(&mut **tx)
    .await
    .map_err(|e| map_db_err("load target user_account_grants", e))?;

    let mut grant_map: HashMap<Uuid, GrantRow> = HashMap::new();
    for gr in grant_rows {
        let g = GrantRow {
            id: gr.try_get("id").map_err(|e| map_db_err("grant id", e))?,
            cloud_account_id: gr
                .try_get("cloud_account_id")
                .map_err(|e| map_db_err("grant cloud_account_id", e))?,
            allowed_regions: gr
                .try_get("allowed_regions")
                .map_err(|e| map_db_err("grant allowed_regions", e))?,
            allowed_bundles: gr
                .try_get("allowed_bundles")
                .map_err(|e| map_db_err("grant allowed_bundles", e))?,
            allowed_blueprints: gr
                .try_get("allowed_blueprints")
                .map_err(|e| map_db_err("grant allowed_blueprints", e))?,
            status: parse_grant_status(
                &gr.try_get::<String, _>("status")
                    .map_err(|e| map_db_err("grant status", e))?,
            )?,
            expires_at: gr
                .try_get("expires_at")
                .map_err(|e| map_db_err("grant expires_at", e))?,
        };
        grant_map.insert(g.cloud_account_id, g);
    }

    let target_quota = load_target_quota_tx(tx, target_user_id).await?;
    if target_quota.is_none() {
        blockers.push(format!(
            "Target user {} has no configured user_quotas record",
            target_user_id.0
        ));
    } else if let Some(ref tq) = target_quota {
        if tq.valid_until.is_some_and(|v| v <= now) {
            blockers.push("Target user quota validity window has expired".to_string());
        }
    }

    // Optional SSH key rebind verification.
    if let Some(ssh_id) = rebind_ssh_key_id {
        let ssh_row = sqlx::query(
            "SELECT tenant_user_id, cloud_account_id, region FROM ssh_keys WHERE id = $1 AND deleted_at IS NULL",
        )
        .bind(ssh_id.0)
        .fetch_optional(&mut **tx)
        .await
        .map_err(|e| map_db_err("check rebind_ssh_key_id", e))?;
        match ssh_row {
            None => blockers.push(format!("Rebind SSH key {} not found", ssh_id.0)),
            Some(sr) => {
                let owner: Uuid = sr
                    .try_get("tenant_user_id")
                    .map_err(|e| map_db_err("uid", e))?;
                let acc: Uuid = sr
                    .try_get("cloud_account_id")
                    .map_err(|e| map_db_err("acc", e))?;
                let reg: String = sr.try_get("region").map_err(|e| map_db_err("reg", e))?;
                if owner != target_user_id.0 {
                    blockers.push(format!(
                        "Rebind SSH key {} does not belong to target user {}",
                        ssh_id.0, target_user_id.0
                    ));
                }
                for inst in &instances {
                    if inst.cloud_account_id != acc || inst.region != reg {
                        blockers.push(format!(
                            "Rebind SSH key {} ({}/{}) does not match instance {} ({}/{})",
                            ssh_id.0, acc, reg, inst.id, inst.cloud_account_id, inst.region
                        ));
                    }
                }
            }
        }
    }

    let mut source_users_set: BTreeSet<UserId> = BTreeSet::new();
    let mut preserved_admin_locks: Vec<String> = Vec::new();

    for inst in &instances {
        match inst.tenant_user_id {
            None => blockers.push(format!(
                "Instance {} is unassigned; use claim instead of transfer",
                inst.id
            )),
            Some(uid) => {
                source_users_set.insert(UserId(uid));
                if uid == target_user_id.0 {
                    blockers.push(format!(
                        "Instance {} is already owned by target user {}",
                        inst.id, target_user_id.0
                    ));
                }
            }
        }
        if inst.ownership_status != "assigned" {
            blockers.push(format!(
                "Instance {} ownership_status is '{}' (expected 'assigned')",
                inst.id, inst.ownership_status
            ));
        }
        if inst.lifecycle_state == "transferring" {
            if policy.expected_transfer_id.is_none() {
                blockers.push(format!(
                    "Instance {} is already frozen for an active ownership transfer",
                    inst.id
                ));
            }
        } else if matches!(inst.lifecycle_state.as_str(), "deleting" | "deleted") {
            blockers.push(format!(
                "Instance {} is in terminal/deleting state '{}'",
                inst.id, inst.lifecycle_state
            ));
        }

        match grant_map.get(&inst.cloud_account_id) {
            None => blockers.push(format!(
                "Target user {} lacks account grant for cloud_account {}",
                target_user_id.0, inst.cloud_account_id
            )),
            Some(g) => {
                if g.status != GrantStatus::Active || g.expires_at.is_some_and(|e| e <= now) {
                    blockers.push(format!(
                        "Target user grant {} for cloud_account {} is inactive or expired",
                        g.id, inst.cloud_account_id
                    ));
                }
                if let Some(ref regions) = g.allowed_regions {
                    if !regions.iter().any(|r| r == &inst.region) {
                        blockers.push(format!(
                            "Target user account grant does not allow region {}",
                            inst.region
                        ));
                    }
                }
                if let Some(ref bundles) = g.allowed_bundles {
                    if !bundles.iter().any(|b| b == &inst.bundle_id) {
                        blockers.push(format!(
                            "Target user account grant does not allow bundle {}",
                            inst.bundle_id
                        ));
                    }
                }
                if let Some(ref blueprints) = g.allowed_blueprints {
                    if !blueprints.iter().any(|bp| bp == &inst.blueprint_id) {
                        blockers.push(format!(
                            "Target user account grant does not allow blueprint {}",
                            inst.blueprint_id
                        ));
                    }
                }
            }
        }

        if let Some(ref tq) = target_quota {
            if let Some(ref regions) = tq.allowed_regions {
                if !regions.iter().any(|r| r == &inst.region) {
                    blockers.push(format!(
                        "Target user_quotas does not allow region {}",
                        inst.region
                    ));
                }
            }
            if let Some(ref bundles) = tq.allowed_bundles {
                if !bundles.iter().any(|b| b == &inst.bundle_id) {
                    blockers.push(format!(
                        "Target user_quotas does not allow bundle {}",
                        inst.bundle_id
                    ));
                }
            }
            if let Some(ref blueprints) = tq.allowed_blueprints {
                if !blueprints.iter().any(|bp| bp == &inst.blueprint_id) {
                    blockers.push(format!(
                        "Target user_quotas does not allow blueprint {}",
                        inst.blueprint_id
                    ));
                }
            }
        }

        if inst.destroy_protected {
            preserved_admin_locks.push(format!("instance:{}:destroy_protected", inst.id));
        }
        if inst.manual_lock && inst.manual_lock_expires_at.is_none_or(|e| e > now) {
            preserved_admin_locks.push(format!(
                "instance:{}:manual_lock({})",
                inst.id,
                inst.manual_lock_reason.as_deref().unwrap_or("locked")
            ));
        }
        if inst.circuit_breaker_locked {
            preserved_admin_locks.push(format!("instance:{}:circuit_breaker_flag", inst.id));
            if !policy.allow_breaker_locks {
                blockers.push(format!(
                    "Instance {} has active circuit_breaker_locked flag",
                    inst.id
                ));
            }
        }
    }

    // Check active MaintenanceLocks.
    let maint_rows = sqlx::query(
        "SELECT id, lock_type, reason, expires_at
         FROM maintenance_locks
         WHERE instance_id = ANY($1)
           AND released_at IS NULL
           AND (expires_at IS NULL OR expires_at > $2)
         ORDER BY id ASC",
    )
    .bind(inst_uuids)
    .bind(now)
    .fetch_all(&mut **tx)
    .await
    .map_err(|e| map_db_err("check maintenance_locks", e))?;

    let mut active_maintenance_locks = Vec::new();
    for mr in maint_rows {
        let mid: Uuid = mr.try_get("id").map_err(|e| map_db_err("mid", e))?;
        let ltype: String = mr
            .try_get("lock_type")
            .map_err(|e| map_db_err("ltype", e))?;
        let reason: String = mr.try_get("reason").map_err(|e| map_db_err("reason", e))?;
        preserved_admin_locks.push(format!("maintenance_lock:{mid}:{ltype}:{reason}"));
        if ltype == "maintenance" {
            active_maintenance_locks.push(mid);
            if !policy.allow_maintenance_locks {
                blockers.push(format!(
                    "Active maintenance lock {mid} ({reason}) blocks ownership transfer"
                ));
            }
        }
    }

    // Check active BreakerLocks.
    let breaker_rows = sqlx::query(
        "SELECT id, lock_status
         FROM circuit_breaker_locks
         WHERE instance_id = ANY($1)
           AND lock_status IN ('active', 're_stopping', 'controlled_start_pending', 'controlled_start_monitoring')
         ORDER BY id ASC",
    )
    .bind(inst_uuids)
    .fetch_all(&mut **tx)
    .await
    .map_err(|e| map_db_err("check circuit_breaker_locks", e))?;

    let mut active_breaker_locks = Vec::new();
    for br in breaker_rows {
        let bid: Uuid = br.try_get("id").map_err(|e| map_db_err("bid", e))?;
        let st: String = br.try_get("lock_status").map_err(|e| map_db_err("st", e))?;
        active_breaker_locks.push(bid);
        preserved_admin_locks.push(format!("breaker_lock:{bid}:{st}"));
        if !policy.allow_breaker_locks {
            blockers.push(format!(
                "Active circuit breaker lock {bid} ({st}) blocks ownership transfer"
            ));
        }
    }

    // Check active DestructionCountdowns.
    let dc_rows = sqlx::query(
        "SELECT id, status, evidence_payload
         FROM destruction_countdowns
         WHERE instance_id = ANY($1)
           AND status NOT IN ('completed', 'cancelled', 'snapshot_failed_aborted')
         ORDER BY id ASC",
    )
    .bind(inst_uuids)
    .fetch_all(&mut **tx)
    .await
    .map_err(|e| map_db_err("check destruction_countdowns", e))?;

    let mut affected_destructions = Vec::new();
    for dr in dc_rows {
        let did: Uuid = dr.try_get("id").map_err(|e| map_db_err("did", e))?;
        let st: String = dr.try_get("status").map_err(|e| map_db_err("st", e))?;
        let payload: Value = dr
            .try_get("evidence_payload")
            .map_err(|e| map_db_err("evidence_payload", e))?;
        affected_destructions.push(did);

        let locked_by_other = payload
            .get("ownership_transfer_id")
            .and_then(|v| v.as_str())
            .is_some_and(|tid| {
                policy
                    .expected_transfer_id
                    .is_none_or(|exp| exp.to_string() != tid)
            });
        if locked_by_other {
            blockers.push(format!(
                "Destruction countdown {did} is currently locked by another ownership transfer"
            ));
            continue;
        }

        if !matches!(
            st.as_str(),
            "pending_pre_notice" | "countdown_waiting" | "waiting_manual_verification"
        ) {
            blockers.push(format!(
                "Active destruction countdown {did} in non-cancellable phase '{st}' blocks transfer"
            ));
        } else if !policy.cancel_active_countdowns {
            blockers.push(format!(
                "Active destruction countdown {did} ({st}) blocks transfer when cancel_active_countdowns=false"
            ));
        }
    }

    // Check in-flight mutating jobs.
    let job_rows = sqlx::query(
        "SELECT id, action_type, status
         FROM jobs
         WHERE instance_id = ANY($1)
           AND status IN ('running', 'waiting_cloud', 'waiting_verification')
         ORDER BY id ASC",
    )
    .bind(inst_uuids)
    .fetch_all(&mut **tx)
    .await
    .map_err(|e| map_db_err("check in-flight jobs", e))?;

    let mut in_flight_job_ids = Vec::new();
    for jr in job_rows {
        let jid: Uuid = jr.try_get("id").map_err(|e| map_db_err("jid", e))?;
        let atype: String = jr
            .try_get("action_type")
            .map_err(|e| map_db_err("atype", e))?;
        let st: String = jr.try_get("status").map_err(|e| map_db_err("st", e))?;
        in_flight_job_ids.push(jid);
        blockers.push(format!(
            "In-flight job {jid} ({atype}, status={st}) blocks ownership transfer"
        ));
    }

    // Dependent companion resources & policies.
    let affected_static_ips = query_uuid_list(
        tx,
        "SELECT id FROM static_ips WHERE attached_instance_id = ANY($1) AND deleted_at IS NULL ORDER BY id ASC",
        inst_uuids,
    )
    .await?;
    let affected_disks = query_uuid_list(
        tx,
        "SELECT id FROM attached_disks WHERE attached_instance_id = ANY($1) AND deleted_at IS NULL ORDER BY id ASC",
        inst_uuids,
    )
    .await?;
    let affected_snapshots = query_uuid_list(
        tx,
        "SELECT id FROM snapshots WHERE source_instance_id = ANY($1) AND deleted_at IS NULL ORDER BY id ASC",
        inst_uuids,
    )
    .await?;
    let affected_schedules = query_uuid_list(
        tx,
        "SELECT id FROM automation_schedules WHERE instance_id = ANY($1) AND deleted_at IS NULL ORDER BY id ASC",
        inst_uuids,
    )
    .await?;
    let affected_traffic_rules = query_uuid_list(
        tx,
        "SELECT id FROM traffic_rules WHERE instance_id = ANY($1) AND scope_type = 'instance' ORDER BY id ASC",
        inst_uuids,
    )
    .await?;
    let affected_snapshot_policies = query_uuid_list(
        tx,
        "SELECT id FROM snapshot_policies WHERE instance_id = ANY($1) ORDER BY id ASC",
        inst_uuids,
    )
    .await?;
    let affected_ip_rotation_policies = query_uuid_list(
        tx,
        "SELECT id FROM ip_rotation_policies WHERE instance_id = ANY($1) ORDER BY id ASC",
        inst_uuids,
    )
    .await?;
    let affected_cost_allocations = query_uuid_list(
        tx,
        "SELECT id FROM user_cost_allocations WHERE instance_id = ANY($1) ORDER BY id ASC",
        inst_uuids,
    )
    .await?;

    // Inspect DNS bindings + target user matching `dns_zone_grants`.
    let dns_rows = sqlx::query(
        "SELECT b.id, b.external_id, b.tenant_user_id, b.cloud_account_id, b.instance_id,
                b.resource_generation, b.dns_provider_id, b.fqdn, b.record_mode, b.ttl,
                b.dns_group, b.proxied, b.naming_template, b.sync_on_events,
                b.withdraw_on_stop_or_delete, b.binding_version, b.status,
                b.last_a_status, b.last_aaaa_status, b.last_api_readback_at,
                b.last_dns_propagated_at, b.conflict_diff, b.last_error, b.created_at,
                zg.zone_name,
                tg.id AS target_grant_id
         FROM dns_bindings b
         JOIN dns_zone_grants zg ON zg.id = b.dns_zone_grant_id
         LEFT JOIN dns_zone_grants tg
           ON tg.dns_provider_id = b.dns_provider_id
          AND tg.zone_name = zg.zone_name
          AND tg.tenant_user_id = $2
          AND tg.status = 'active'
         WHERE b.instance_id = ANY($1)
           AND b.deleted_at IS NULL
         ORDER BY b.id ASC",
    )
    .bind(inst_uuids)
    .bind(target_user_id.0)
    .fetch_all(&mut **tx)
    .await
    .map_err(|e| map_db_err("inspect dns_bindings for transfer", e))?;

    let mut dns_bindings = Vec::with_capacity(dns_rows.len());
    let mut affected_dns_bindings = Vec::with_capacity(dns_rows.len());
    let mut dns_cascade_count = 0i32;

    for dr in dns_rows {
        let id: Uuid = dr.try_get("id").map_err(|e| map_db_err("dns id", e))?;
        let status: String = dr
            .try_get("status")
            .map_err(|e| map_db_err("dns status", e))?;
        let zone_name: String = dr
            .try_get("zone_name")
            .map_err(|e| map_db_err("dns zone_name", e))?;
        let target_grant_id: Option<Uuid> = dr
            .try_get("target_grant_id")
            .map_err(|e| map_db_err("target_grant_id", e))?;
        let is_active_counted = status != "withdrawn";
        affected_dns_bindings.push(id);

        if is_active_counted {
            if target_grant_id.is_some() {
                dns_cascade_count += 1;
            } else if !policy.withdraw_ungranted_dns {
                blockers.push(format!(
                    "Target user {} lacks active dns_zone_grant for zone '{}' required by dns_binding {}",
                    target_user_id.0, zone_name, id
                ));
            }
        }

        dns_bindings.push(CapturedDnsBinding {
            id,
            external_id: dr
                .try_get("external_id")
                .map_err(|e| map_db_err("external_id", e))?,
            tenant_user_id: dr
                .try_get("tenant_user_id")
                .map_err(|e| map_db_err("tenant_user_id", e))?,
            cloud_account_id: dr
                .try_get("cloud_account_id")
                .map_err(|e| map_db_err("cloud_account_id", e))?,
            instance_id: dr
                .try_get("instance_id")
                .map_err(|e| map_db_err("instance_id", e))?,
            resource_generation: dr
                .try_get("resource_generation")
                .map_err(|e| map_db_err("resource_generation", e))?,
            dns_provider_id: dr
                .try_get("dns_provider_id")
                .map_err(|e| map_db_err("dns_provider_id", e))?,
            target_grant_id,
            zone_name,
            fqdn: dr.try_get("fqdn").map_err(|e| map_db_err("fqdn", e))?,
            record_mode: dr
                .try_get("record_mode")
                .map_err(|e| map_db_err("record_mode", e))?,
            ttl: dr.try_get("ttl").map_err(|e| map_db_err("ttl", e))?,
            dns_group: dr
                .try_get("dns_group")
                .map_err(|e| map_db_err("dns_group", e))?,
            proxied: dr
                .try_get("proxied")
                .map_err(|e| map_db_err("proxied", e))?,
            naming_template: dr
                .try_get("naming_template")
                .map_err(|e| map_db_err("naming_template", e))?,
            sync_on_events: dr
                .try_get("sync_on_events")
                .map_err(|e| map_db_err("sync_on_events", e))?,
            withdraw_on_stop_or_delete: dr
                .try_get("withdraw_on_stop_or_delete")
                .map_err(|e| map_db_err("withdraw_on_stop_or_delete", e))?,
            binding_version: dr
                .try_get("binding_version")
                .map_err(|e| map_db_err("binding_version", e))?,
            status,
            last_a_status: dr
                .try_get("last_a_status")
                .map_err(|e| map_db_err("last_a_status", e))?,
            last_aaaa_status: dr
                .try_get("last_aaaa_status")
                .map_err(|e| map_db_err("last_aaaa_status", e))?,
            last_api_readback_at: dr
                .try_get("last_api_readback_at")
                .map_err(|e| map_db_err("last_api_readback_at", e))?,
            last_dns_propagated_at: dr
                .try_get("last_dns_propagated_at")
                .map_err(|e| map_db_err("last_dns_propagated_at", e))?,
            conflict_diff: dr
                .try_get("conflict_diff")
                .map_err(|e| map_db_err("conflict_diff", e))?,
            last_error: dr
                .try_get("last_error")
                .map_err(|e| map_db_err("last_error", e))?,
            created_at: dr
                .try_get("created_at")
                .map_err(|e| map_db_err("created_at", e))?,
            is_active_counted,
        });
    }

    // Check target quota sufficiency (`max_instances`, `max_ddns_bindings`).
    let (cur_inst_used, cur_inst_res, cur_ddns_used, cur_ddns_res) =
        load_counter_snapshot_tx(tx, target_user_id).await?;
    let inst_needed = i32::try_from(instances.len()).unwrap_or(i32::MAX);
    let mut target_quota_sufficient = false;
    if let Some(ref tq) = target_quota {
        let inst_ok = cur_inst_used + cur_inst_res + inst_needed <= tq.max_instances;
        let ddns_ok = cur_ddns_used + cur_ddns_res + dns_cascade_count <= tq.max_ddns_bindings;
        if !inst_ok {
            blockers.push(format!(
                "Target user instance quota insufficient: used={} reserved={} needed={} max={}",
                cur_inst_used, cur_inst_res, inst_needed, tq.max_instances
            ));
        }
        if !ddns_ok {
            blockers.push(format!(
                "Target user DDNS quota insufficient: used={} reserved={} needed={} max={}",
                cur_ddns_used, cur_ddns_res, dns_cascade_count, tq.max_ddns_bindings
            ));
        }
        target_quota_sufficient = inst_ok && ddns_ok;
    }

    let ledger_split_note = Some(format!(
        "Historical traffic buckets before {} remain attributed to original owner(s); future metering & {} cost allocation(s) attribute to target user {}",
        now.to_rfc3339(),
        affected_cost_allocations.len(),
        target_user_id.0
    ));

    let eligible = blockers.is_empty() && target_quota_sufficient;

    Ok(TransferAnalysis {
        report: TransferPreviewReport {
            eligible,
            blockers,
            affected_schedules,
            affected_destructions,
            preserved_admin_locks,
            affected_dns_bindings,
            affected_static_ips,
            affected_snapshots,
            affected_disks,
            affected_traffic_rules,
            affected_snapshot_policies,
            affected_ip_rotation_policies,
            affected_cost_allocations,
            active_breaker_locks,
            active_maintenance_locks,
            in_flight_job_ids,
            target_quota_sufficient,
            ledger_split_note,
            source_user_ids: source_users_set.into_iter().collect(),
            instances_to_transfer_count: inst_needed,
            dns_bindings_to_transfer_count: dns_cascade_count,
        },
        instances,
        dns_bindings,
        dns_cascade_count,
    })
}

async fn load_target_quota_tx(
    tx: &mut Transaction<'_, Postgres>,
    user_id: UserId,
) -> CoreResult<Option<TargetQuotaRow>> {
    let row = sqlx::query(
        "SELECT allowed_regions, allowed_bundles, allowed_blueprints,
                max_instances, max_ddns_bindings, valid_until
         FROM user_quotas
         WHERE tenant_user_id = $1",
    )
    .bind(user_id.0)
    .fetch_optional(&mut **tx)
    .await
    .map_err(|e| map_db_err("load user_quotas", e))?;

    let Some(r) = row else {
        return Ok(None);
    };

    Ok(Some(TargetQuotaRow {
        allowed_regions: r
            .try_get("allowed_regions")
            .map_err(|e| map_db_err("allowed_regions", e))?,
        allowed_bundles: r
            .try_get("allowed_bundles")
            .map_err(|e| map_db_err("allowed_bundles", e))?,
        allowed_blueprints: r
            .try_get("allowed_blueprints")
            .map_err(|e| map_db_err("allowed_blueprints", e))?,
        max_instances: r
            .try_get("max_instances")
            .map_err(|e| map_db_err("max_instances", e))?,
        max_ddns_bindings: r
            .try_get("max_ddns_bindings")
            .map_err(|e| map_db_err("max_ddns_bindings", e))?,
        valid_until: r
            .try_get("valid_until")
            .map_err(|e| map_db_err("valid_until", e))?,
    }))
}

async fn load_counter_snapshot_tx(
    tx: &mut Transaction<'_, Postgres>,
    user_id: UserId,
) -> CoreResult<(i32, i32, i32, i32)> {
    let row = sqlx::query(
        "SELECT active_instances_count, reserved_instances_count,
                ddns_bindings_used, ddns_bindings_reserved
         FROM user_quota_counters
         WHERE tenant_user_id = $1",
    )
    .bind(user_id.0)
    .fetch_optional(&mut **tx)
    .await
    .map_err(|e| map_db_err("load user_quota_counters", e))?;

    let Some(r) = row else {
        return Ok((0, 0, 0, 0));
    };

    Ok((
        r.try_get("active_instances_count")
            .map_err(|e| map_db_err("active_instances_count", e))?,
        r.try_get("reserved_instances_count")
            .map_err(|e| map_db_err("reserved_instances_count", e))?,
        r.try_get("ddns_bindings_used")
            .map_err(|e| map_db_err("ddns_bindings_used", e))?,
        r.try_get("ddns_bindings_reserved")
            .map_err(|e| map_db_err("ddns_bindings_reserved", e))?,
    ))
}

async fn verify_and_consume_confirmation_in_tx(
    tx: &mut Transaction<'_, Postgres>,
    user_id: UserId,
    conf: &TransferConfirmationCheck<'_>,
    now: DateTime<Utc>,
) -> CoreResult<()> {
    let row = sqlx::query(
        "SELECT id, user_id, action_type, target_scope_digest, params_digest, expires_at, consumed_at
         FROM reauth_confirmations
         WHERE token_hash = $1
         FOR UPDATE",
    )
    .bind(conf.token_hash)
    .fetch_optional(&mut **tx)
    .await
    .map_err(|e| map_db_err("lookup reauth_confirmations", e))?
    .ok_or_else(|| {
        CoreError::new(
            ErrorCode::ConfirmationMismatch,
            "Invalid confirmation token",
        )
    })?;

    let token_user_id: Uuid = row
        .try_get("user_id")
        .map_err(|e| map_db_err("token user_id", e))?;
    let token_action: String = row
        .try_get("action_type")
        .map_err(|e| map_db_err("token action_type", e))?;
    let stored_scope: Vec<u8> = row
        .try_get("target_scope_digest")
        .map_err(|e| map_db_err("token target_scope_digest", e))?;
    let stored_params: Vec<u8> = row
        .try_get("params_digest")
        .map_err(|e| map_db_err("token params_digest", e))?;
    let expires_at: DateTime<Utc> = row
        .try_get("expires_at")
        .map_err(|e| map_db_err("token expires_at", e))?;
    let consumed_at: Option<DateTime<Utc>> = row
        .try_get("consumed_at")
        .map_err(|e| map_db_err("token consumed_at", e))?;

    if token_user_id != user_id.0 {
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
    if token_action != conf.action_type
        || stored_scope.as_slice() != conf.target_scope_digest
        || stored_params.as_slice() != conf.params_digest
    {
        return Err(CoreError::new(
            ErrorCode::ConfirmationMismatch,
            "Confirmation token does not match ownership transfer target or parameters",
        ));
    }

    let conf_id: Uuid = row.try_get("id").map_err(|e| map_db_err("conf id", e))?;
    sqlx::query("UPDATE reauth_confirmations SET consumed_at = $2 WHERE id = $1")
        .bind(conf_id)
        .bind(now)
        .execute(&mut **tx)
        .await
        .map_err(|e| map_db_err("consume reauth_confirmations", e))?;

    Ok(())
}

async fn query_uuid_list(
    tx: &mut Transaction<'_, Postgres>,
    sql: &'static str,
    inst_uuids: &[Uuid],
) -> CoreResult<Vec<Uuid>> {
    let rows = sqlx::query(sql)
        .bind(inst_uuids)
        .fetch_all(&mut **tx)
        .await
        .map_err(|e| map_db_err("query_uuid_list", e))?;
    rows.into_iter()
        .map(|r| r.try_get("id").map_err(|e| map_db_err("decode uuid", e)))
        .collect()
}

async fn capture_and_unlink_static_ips(
    tx: &mut Transaction<'_, Postgres>,
    inst_uuids: &[Uuid],
) -> CoreResult<Vec<LinkedCompanionRow>> {
    let rows = sqlx::query(
        "SELECT id, attached_instance_id, deleted_at FROM static_ips WHERE attached_instance_id = ANY($1) ORDER BY id ASC",
    )
    .bind(inst_uuids)
    .fetch_all(&mut **tx)
    .await
    .map_err(|e| map_db_err("capture static_ips", e))?;

    let mut out = Vec::with_capacity(rows.len());
    for r in rows {
        out.push(LinkedCompanionRow {
            id: r.try_get("id").map_err(|e| map_db_err("id", e))?,
            instance_id: r
                .try_get("attached_instance_id")
                .map_err(|e| map_db_err("attached_instance_id", e))?,
            deleted_at: r
                .try_get("deleted_at")
                .map_err(|e| map_db_err("deleted_at", e))?,
        });
    }
    if !out.is_empty() {
        sqlx::query("UPDATE static_ips SET attached_instance_id = NULL WHERE attached_instance_id = ANY($1)")
            .bind(inst_uuids)
            .execute(&mut **tx)
            .await
            .map_err(|e| map_db_err("unlink static_ips", e))?;
    }
    Ok(out)
}

async fn capture_and_unlink_disks(
    tx: &mut Transaction<'_, Postgres>,
    inst_uuids: &[Uuid],
) -> CoreResult<Vec<LinkedCompanionRow>> {
    let rows = sqlx::query(
        "SELECT id, attached_instance_id, deleted_at FROM attached_disks WHERE attached_instance_id = ANY($1) ORDER BY id ASC",
    )
    .bind(inst_uuids)
    .fetch_all(&mut **tx)
    .await
    .map_err(|e| map_db_err("capture attached_disks", e))?;

    let mut out = Vec::with_capacity(rows.len());
    for r in rows {
        out.push(LinkedCompanionRow {
            id: r.try_get("id").map_err(|e| map_db_err("id", e))?,
            instance_id: r
                .try_get("attached_instance_id")
                .map_err(|e| map_db_err("attached_instance_id", e))?,
            deleted_at: r
                .try_get("deleted_at")
                .map_err(|e| map_db_err("deleted_at", e))?,
        });
    }
    if !out.is_empty() {
        sqlx::query("UPDATE attached_disks SET attached_instance_id = NULL WHERE attached_instance_id = ANY($1)")
            .bind(inst_uuids)
            .execute(&mut **tx)
            .await
            .map_err(|e| map_db_err("unlink attached_disks", e))?;
    }
    Ok(out)
}

async fn capture_and_unlink_snapshots(
    tx: &mut Transaction<'_, Postgres>,
    inst_uuids: &[Uuid],
) -> CoreResult<Vec<LinkedCompanionRow>> {
    let rows = sqlx::query(
        "SELECT id, source_instance_id, deleted_at FROM snapshots WHERE source_instance_id = ANY($1) ORDER BY id ASC",
    )
    .bind(inst_uuids)
    .fetch_all(&mut **tx)
    .await
    .map_err(|e| map_db_err("capture snapshots", e))?;

    let mut out = Vec::with_capacity(rows.len());
    for r in rows {
        out.push(LinkedCompanionRow {
            id: r.try_get("id").map_err(|e| map_db_err("id", e))?,
            instance_id: r
                .try_get("source_instance_id")
                .map_err(|e| map_db_err("source_instance_id", e))?,
            deleted_at: r
                .try_get("deleted_at")
                .map_err(|e| map_db_err("deleted_at", e))?,
        });
    }
    if !out.is_empty() {
        sqlx::query(
            "UPDATE snapshots SET source_instance_id = NULL WHERE source_instance_id = ANY($1)",
        )
        .bind(inst_uuids)
        .execute(&mut **tx)
        .await
        .map_err(|e| map_db_err("unlink snapshots", e))?;
    }
    Ok(out)
}

async fn capture_and_unlink_breaker_locks(
    tx: &mut Transaction<'_, Postgres>,
    inst_uuids: &[Uuid],
) -> CoreResult<Vec<LinkedBreakerRow>> {
    let rows = sqlx::query(
        "SELECT id, instance_id, lock_status FROM circuit_breaker_locks WHERE instance_id = ANY($1) ORDER BY id ASC",
    )
    .bind(inst_uuids)
    .fetch_all(&mut **tx)
    .await
    .map_err(|e| map_db_err("capture circuit_breaker_locks", e))?;

    let mut active_out = Vec::new();
    for r in &rows {
        let id: Uuid = r.try_get("id").map_err(|e| map_db_err("id", e))?;
        let iid: Option<Uuid> = r
            .try_get("instance_id")
            .map_err(|e| map_db_err("instance_id", e))?;
        let st: String = r
            .try_get("lock_status")
            .map_err(|e| map_db_err("lock_status", e))?;
        if matches!(
            st.as_str(),
            "active" | "re_stopping" | "controlled_start_pending" | "controlled_start_monitoring"
        ) {
            active_out.push(LinkedBreakerRow {
                id,
                instance_id: iid,
            });
        }
    }
    if !rows.is_empty() {
        sqlx::query(
            "UPDATE circuit_breaker_locks SET instance_id = NULL WHERE instance_id = ANY($1)",
        )
        .bind(inst_uuids)
        .execute(&mut **tx)
        .await
        .map_err(|e| map_db_err("unlink circuit_breaker_locks", e))?;
    }
    Ok(active_out)
}

async fn capture_active_maintenance_locks(
    tx: &mut Transaction<'_, Postgres>,
    inst_uuids: &[Uuid],
) -> CoreResult<Vec<CapturedMaintenanceLock>> {
    let rows = sqlx::query(
        "SELECT id, cloud_account_id, instance_id, lock_type, reason, expires_at, released_at, created_by, created_at
         FROM maintenance_locks
         WHERE instance_id = ANY($1) AND released_at IS NULL
         ORDER BY id ASC",
    )
    .bind(inst_uuids)
    .fetch_all(&mut **tx)
    .await
    .map_err(|e| map_db_err("capture maintenance_locks", e))?;

    let mut out = Vec::with_capacity(rows.len());
    for r in rows {
        out.push(CapturedMaintenanceLock {
            id: r.try_get("id").map_err(|e| map_db_err("id", e))?,
            cloud_account_id: r
                .try_get("cloud_account_id")
                .map_err(|e| map_db_err("cloud_account_id", e))?,
            instance_id: r
                .try_get("instance_id")
                .map_err(|e| map_db_err("instance_id", e))?,
            lock_type: r
                .try_get("lock_type")
                .map_err(|e| map_db_err("lock_type", e))?,
            reason: r.try_get("reason").map_err(|e| map_db_err("reason", e))?,
            expires_at: r
                .try_get("expires_at")
                .map_err(|e| map_db_err("expires_at", e))?,
            released_at: r
                .try_get("released_at")
                .map_err(|e| map_db_err("released_at", e))?,
            created_by: r
                .try_get("created_by")
                .map_err(|e| map_db_err("created_by", e))?,
            created_at: r
                .try_get("created_at")
                .map_err(|e| map_db_err("created_at", e))?,
        });
    }
    Ok(out)
}

async fn capture_firewall_rules(
    tx: &mut Transaction<'_, Postgres>,
    inst_uuids: &[Uuid],
) -> CoreResult<Vec<CapturedFirewallRule>> {
    let rows = sqlx::query(
        "SELECT id, instance_id, cloud_account_id, protocol, from_port, to_port,
                cidrs, cidr_list_aliases, rule_source, sync_state
         FROM firewall_rules
         WHERE instance_id = ANY($1)
         ORDER BY id ASC",
    )
    .bind(inst_uuids)
    .fetch_all(&mut **tx)
    .await
    .map_err(|e| map_db_err("capture firewall_rules", e))?;

    let mut out = Vec::with_capacity(rows.len());
    for r in rows {
        out.push(CapturedFirewallRule {
            id: r.try_get("id").map_err(|e| map_db_err("id", e))?,
            instance_id: r
                .try_get("instance_id")
                .map_err(|e| map_db_err("instance_id", e))?,
            cloud_account_id: r
                .try_get("cloud_account_id")
                .map_err(|e| map_db_err("cloud_account_id", e))?,
            protocol: r
                .try_get("protocol")
                .map_err(|e| map_db_err("protocol", e))?,
            from_port: r
                .try_get("from_port")
                .map_err(|e| map_db_err("from_port", e))?,
            to_port: r.try_get("to_port").map_err(|e| map_db_err("to_port", e))?,
            cidrs: r.try_get("cidrs").map_err(|e| map_db_err("cidrs", e))?,
            cidr_list_aliases: r
                .try_get("cidr_list_aliases")
                .map_err(|e| map_db_err("cidr_list_aliases", e))?,
            rule_source: r
                .try_get("rule_source")
                .map_err(|e| map_db_err("rule_source", e))?,
            sync_state: r
                .try_get("sync_state")
                .map_err(|e| map_db_err("sync_state", e))?,
        });
    }
    Ok(out)
}

async fn capture_snapshot_policies(
    tx: &mut Transaction<'_, Postgres>,
    inst_uuids: &[Uuid],
) -> CoreResult<Vec<CapturedSnapshotPolicy>> {
    let rows = sqlx::query(
        "SELECT id, external_id, cloud_account_id, instance_id, cron_expr, timezone,
                retain_count, retain_days, enabled, next_run_at, last_run_at, created_at
         FROM snapshot_policies
         WHERE instance_id = ANY($1)
         ORDER BY id ASC",
    )
    .bind(inst_uuids)
    .fetch_all(&mut **tx)
    .await
    .map_err(|e| map_db_err("capture snapshot_policies", e))?;

    let mut out = Vec::with_capacity(rows.len());
    for r in rows {
        out.push(CapturedSnapshotPolicy {
            id: r.try_get("id").map_err(|e| map_db_err("id", e))?,
            external_id: r
                .try_get("external_id")
                .map_err(|e| map_db_err("external_id", e))?,
            cloud_account_id: r
                .try_get("cloud_account_id")
                .map_err(|e| map_db_err("cloud_account_id", e))?,
            instance_id: r
                .try_get("instance_id")
                .map_err(|e| map_db_err("instance_id", e))?,
            cron_expr: r
                .try_get("cron_expr")
                .map_err(|e| map_db_err("cron_expr", e))?,
            timezone: r
                .try_get("timezone")
                .map_err(|e| map_db_err("timezone", e))?,
            retain_count: r
                .try_get("retain_count")
                .map_err(|e| map_db_err("retain_count", e))?,
            retain_days: r
                .try_get("retain_days")
                .map_err(|e| map_db_err("retain_days", e))?,
            enabled: r.try_get("enabled").map_err(|e| map_db_err("enabled", e))?,
            next_run_at: r
                .try_get("next_run_at")
                .map_err(|e| map_db_err("next_run_at", e))?,
            last_run_at: r
                .try_get("last_run_at")
                .map_err(|e| map_db_err("last_run_at", e))?,
            created_at: r
                .try_get("created_at")
                .map_err(|e| map_db_err("created_at", e))?,
        });
    }
    Ok(out)
}

async fn capture_traffic_rules(
    tx: &mut Transaction<'_, Postgres>,
    inst_uuids: &[Uuid],
) -> CoreResult<Vec<CapturedTrafficRule>> {
    let rows = sqlx::query(
        "SELECT id, external_id, cloud_account_id, instance_id, region, equivalence_group_key,
                control_limit_bytes, admin_ceiling_bytes, reserve_bytes, accelerate_collection,
                block_create_on_exceed, max_affected_instances, selection_order,
                excluded_instance_ids, countdown_minutes, snapshot_before_destroy,
                post_stop_destroy_delay_sec, consecutive_required, stale_after_seconds,
                enabled, policy_version, created_at
         FROM traffic_rules
         WHERE instance_id = ANY($1) AND scope_type = 'instance'
         ORDER BY id ASC",
    )
    .bind(inst_uuids)
    .fetch_all(&mut **tx)
    .await
    .map_err(|e| map_db_err("capture traffic_rules", e))?;

    let mut out = Vec::with_capacity(rows.len());
    for r in rows {
        let id: Uuid = r.try_get("id").map_err(|e| map_db_err("id", e))?;
        let tier_rows = sqlx::query(
            "SELECT id, tier_order, threshold_kind, threshold_value, action_mode, enabled, created_at
             FROM traffic_rule_tiers
             WHERE traffic_rule_id = $1
             ORDER BY tier_order ASC",
        )
        .bind(id)
        .fetch_all(&mut **tx)
        .await
        .map_err(|e| map_db_err("capture traffic_rule_tiers", e))?;

        let mut tiers = Vec::with_capacity(tier_rows.len());
        for tr in tier_rows {
            tiers.push(CapturedTrafficRuleTier {
                id: tr.try_get("id").map_err(|e| map_db_err("tier id", e))?,
                tier_order: tr
                    .try_get("tier_order")
                    .map_err(|e| map_db_err("tier_order", e))?,
                threshold_kind: tr
                    .try_get("threshold_kind")
                    .map_err(|e| map_db_err("threshold_kind", e))?,
                threshold_value: tr
                    .try_get("threshold_value")
                    .map_err(|e| map_db_err("threshold_value", e))?,
                action_mode: tr
                    .try_get("action_mode")
                    .map_err(|e| map_db_err("action_mode", e))?,
                enabled: tr
                    .try_get("enabled")
                    .map_err(|e| map_db_err("tier enabled", e))?,
                created_at: tr
                    .try_get("created_at")
                    .map_err(|e| map_db_err("tier created_at", e))?,
            });
        }

        out.push(CapturedTrafficRule {
            id,
            external_id: r
                .try_get("external_id")
                .map_err(|e| map_db_err("external_id", e))?,
            cloud_account_id: r
                .try_get("cloud_account_id")
                .map_err(|e| map_db_err("cloud_account_id", e))?,
            instance_id: r
                .try_get("instance_id")
                .map_err(|e| map_db_err("instance_id", e))?,
            region: r
                .try_get::<Option<String>, _>("region")
                .map_err(|e| map_db_err("region", e))?
                .unwrap_or_default(),
            equivalence_group_key: r
                .try_get("equivalence_group_key")
                .map_err(|e| map_db_err("equivalence_group_key", e))?,
            control_limit_bytes: r
                .try_get("control_limit_bytes")
                .map_err(|e| map_db_err("control_limit_bytes", e))?,
            admin_ceiling_bytes: r
                .try_get("admin_ceiling_bytes")
                .map_err(|e| map_db_err("admin_ceiling_bytes", e))?,
            reserve_bytes: r
                .try_get("reserve_bytes")
                .map_err(|e| map_db_err("reserve_bytes", e))?,
            accelerate_collection: r
                .try_get("accelerate_collection")
                .map_err(|e| map_db_err("accelerate_collection", e))?,
            block_create_on_exceed: r
                .try_get("block_create_on_exceed")
                .map_err(|e| map_db_err("block_create_on_exceed", e))?,
            max_affected_instances: r
                .try_get("max_affected_instances")
                .map_err(|e| map_db_err("max_affected_instances", e))?,
            selection_order: r
                .try_get("selection_order")
                .map_err(|e| map_db_err("selection_order", e))?,
            excluded_instance_ids: r
                .try_get("excluded_instance_ids")
                .map_err(|e| map_db_err("excluded_instance_ids", e))?,
            countdown_minutes: r
                .try_get("countdown_minutes")
                .map_err(|e| map_db_err("countdown_minutes", e))?,
            snapshot_before_destroy: r
                .try_get("snapshot_before_destroy")
                .map_err(|e| map_db_err("snapshot_before_destroy", e))?,
            post_stop_destroy_delay_sec: r
                .try_get("post_stop_destroy_delay_sec")
                .map_err(|e| map_db_err("post_stop_destroy_delay_sec", e))?,
            consecutive_required: r
                .try_get("consecutive_required")
                .map_err(|e| map_db_err("consecutive_required", e))?,
            stale_after_seconds: r
                .try_get("stale_after_seconds")
                .map_err(|e| map_db_err("stale_after_seconds", e))?,
            enabled: r.try_get("enabled").map_err(|e| map_db_err("enabled", e))?,
            policy_version: r
                .try_get("policy_version")
                .map_err(|e| map_db_err("policy_version", e))?,
            created_at: r
                .try_get("created_at")
                .map_err(|e| map_db_err("created_at", e))?,
            tiers,
        });
    }
    Ok(out)
}

async fn capture_active_schedules(
    tx: &mut Transaction<'_, Postgres>,
    inst_uuids: &[Uuid],
) -> CoreResult<Vec<CapturedSchedule>> {
    let rows = sqlx::query(
        "SELECT id, external_id, cloud_account_id, instance_id, resource_generation,
                name, schedule_type, action_type, cron_expr, iana_timezone,
                run_at_utc, duration_seconds, accumulated_running_seconds, expires_at,
                misfire_window_seconds, notify_before_seconds, schedule_version,
                last_run_at, created_at
         FROM automation_schedules
         WHERE instance_id = ANY($1) AND deleted_at IS NULL
         ORDER BY id ASC",
    )
    .bind(inst_uuids)
    .fetch_all(&mut **tx)
    .await
    .map_err(|e| map_db_err("capture automation_schedules", e))?;

    let mut out = Vec::with_capacity(rows.len());
    for r in rows {
        out.push(CapturedSchedule {
            id: r.try_get("id").map_err(|e| map_db_err("id", e))?,
            external_id: r
                .try_get("external_id")
                .map_err(|e| map_db_err("external_id", e))?,
            cloud_account_id: r
                .try_get("cloud_account_id")
                .map_err(|e| map_db_err("cloud_account_id", e))?,
            instance_id: r
                .try_get("instance_id")
                .map_err(|e| map_db_err("instance_id", e))?,
            resource_generation: r
                .try_get("resource_generation")
                .map_err(|e| map_db_err("resource_generation", e))?,
            name: r.try_get("name").map_err(|e| map_db_err("name", e))?,
            schedule_type: r
                .try_get("schedule_type")
                .map_err(|e| map_db_err("schedule_type", e))?,
            action_type: r
                .try_get("action_type")
                .map_err(|e| map_db_err("action_type", e))?,
            cron_expr: r
                .try_get("cron_expr")
                .map_err(|e| map_db_err("cron_expr", e))?,
            iana_timezone: r
                .try_get("iana_timezone")
                .map_err(|e| map_db_err("iana_timezone", e))?,
            run_at_utc: r
                .try_get("run_at_utc")
                .map_err(|e| map_db_err("run_at_utc", e))?,
            duration_seconds: r
                .try_get("duration_seconds")
                .map_err(|e| map_db_err("duration_seconds", e))?,
            accumulated_running_seconds: r
                .try_get("accumulated_running_seconds")
                .map_err(|e| map_db_err("accumulated_running_seconds", e))?,
            expires_at: r
                .try_get("expires_at")
                .map_err(|e| map_db_err("expires_at", e))?,
            misfire_window_seconds: r
                .try_get("misfire_window_seconds")
                .map_err(|e| map_db_err("misfire_window_seconds", e))?,
            notify_before_seconds: r
                .try_get("notify_before_seconds")
                .map_err(|e| map_db_err("notify_before_seconds", e))?,
            schedule_version: r
                .try_get("schedule_version")
                .map_err(|e| map_db_err("schedule_version", e))?,
            last_run_at: r
                .try_get("last_run_at")
                .map_err(|e| map_db_err("last_run_at", e))?,
            created_at: r
                .try_get("created_at")
                .map_err(|e| map_db_err("created_at", e))?,
        });
    }
    Ok(out)
}

async fn capture_ip_rotation_policies(
    tx: &mut Transaction<'_, Postgres>,
    inst_uuids: &[Uuid],
) -> CoreResult<Vec<CapturedIpRotationPolicy>> {
    let rows = sqlx::query(
        "SELECT id, instance_id, cloud_account_id, resource_generation,
                interval_mode, interval_hours, time_of_day, day_of_week,
                cron_expr, iana_timezone, maintenance_window_start, maintenance_window_end,
                cooldown_seconds, daily_limit, policy_version, last_rotated_at
         FROM ip_rotation_policies
         WHERE instance_id = ANY($1)
         ORDER BY id ASC",
    )
    .bind(inst_uuids)
    .fetch_all(&mut **tx)
    .await
    .map_err(|e| map_db_err("capture ip_rotation_policies", e))?;

    let mut out = Vec::with_capacity(rows.len());
    for r in rows {
        out.push(CapturedIpRotationPolicy {
            id: r.try_get("id").map_err(|e| map_db_err("id", e))?,
            instance_id: r
                .try_get("instance_id")
                .map_err(|e| map_db_err("instance_id", e))?,
            cloud_account_id: r
                .try_get("cloud_account_id")
                .map_err(|e| map_db_err("cloud_account_id", e))?,
            resource_generation: r
                .try_get("resource_generation")
                .map_err(|e| map_db_err("resource_generation", e))?,
            interval_mode: r
                .try_get("interval_mode")
                .map_err(|e| map_db_err("interval_mode", e))?,
            interval_hours: r
                .try_get("interval_hours")
                .map_err(|e| map_db_err("interval_hours", e))?,
            time_of_day: r
                .try_get("time_of_day")
                .map_err(|e| map_db_err("time_of_day", e))?,
            day_of_week: r
                .try_get("day_of_week")
                .map_err(|e| map_db_err("day_of_week", e))?,
            cron_expr: r
                .try_get("cron_expr")
                .map_err(|e| map_db_err("cron_expr", e))?,
            iana_timezone: r
                .try_get("iana_timezone")
                .map_err(|e| map_db_err("iana_timezone", e))?,
            maintenance_window_start: r
                .try_get("maintenance_window_start")
                .map_err(|e| map_db_err("maintenance_window_start", e))?,
            maintenance_window_end: r
                .try_get("maintenance_window_end")
                .map_err(|e| map_db_err("maintenance_window_end", e))?,
            cooldown_seconds: r
                .try_get("cooldown_seconds")
                .map_err(|e| map_db_err("cooldown_seconds", e))?,
            daily_limit: r
                .try_get("daily_limit")
                .map_err(|e| map_db_err("daily_limit", e))?,
            policy_version: r
                .try_get("policy_version")
                .map_err(|e| map_db_err("policy_version", e))?,
            last_rotated_at: r
                .try_get("last_rotated_at")
                .map_err(|e| map_db_err("last_rotated_at", e))?,
        });
    }
    Ok(out)
}

async fn capture_active_countdowns(
    tx: &mut Transaction<'_, Postgres>,
    inst_uuids: &[Uuid],
) -> CoreResult<Vec<CapturedCountdown>> {
    let rows = sqlx::query(
        "SELECT id, instance_id, cloud_account_id, resource_generation,
                trigger_path, policy_id, policy_version, schedule_version,
                notice_accepted, notice_receipt_id, notice_sent_at, notice_accepted_at,
                snapshot_before_destroy, evidence_sealed_at, evidence_payload,
                countdown_started_at, scheduled_destroy_at, final_verified_at,
                version, created_at
         FROM destruction_countdowns
         WHERE instance_id = ANY($1)
           AND status NOT IN ('completed', 'cancelled', 'snapshot_failed_aborted')
         ORDER BY id ASC",
    )
    .bind(inst_uuids)
    .fetch_all(&mut **tx)
    .await
    .map_err(|e| map_db_err("capture destruction_countdowns", e))?;

    let mut out = Vec::with_capacity(rows.len());
    for r in rows {
        out.push(CapturedCountdown {
            id: r.try_get("id").map_err(|e| map_db_err("id", e))?,
            instance_id: r
                .try_get("instance_id")
                .map_err(|e| map_db_err("instance_id", e))?,
            cloud_account_id: r
                .try_get("cloud_account_id")
                .map_err(|e| map_db_err("cloud_account_id", e))?,
            resource_generation: r
                .try_get("resource_generation")
                .map_err(|e| map_db_err("resource_generation", e))?,
            trigger_path: r
                .try_get("trigger_path")
                .map_err(|e| map_db_err("trigger_path", e))?,
            policy_id: r
                .try_get("policy_id")
                .map_err(|e| map_db_err("policy_id", e))?,
            policy_version: r
                .try_get("policy_version")
                .map_err(|e| map_db_err("policy_version", e))?,
            schedule_version: r
                .try_get("schedule_version")
                .map_err(|e| map_db_err("schedule_version", e))?,
            notice_accepted: r
                .try_get("notice_accepted")
                .map_err(|e| map_db_err("notice_accepted", e))?,
            notice_receipt_id: r
                .try_get("notice_receipt_id")
                .map_err(|e| map_db_err("notice_receipt_id", e))?,
            notice_sent_at: r
                .try_get("notice_sent_at")
                .map_err(|e| map_db_err("notice_sent_at", e))?,
            notice_accepted_at: r
                .try_get("notice_accepted_at")
                .map_err(|e| map_db_err("notice_accepted_at", e))?,
            snapshot_before_destroy: r
                .try_get("snapshot_before_destroy")
                .map_err(|e| map_db_err("snapshot_before_destroy", e))?,
            evidence_sealed_at: r
                .try_get("evidence_sealed_at")
                .map_err(|e| map_db_err("evidence_sealed_at", e))?,
            evidence_payload: r
                .try_get("evidence_payload")
                .map_err(|e| map_db_err("evidence_payload", e))?,
            countdown_started_at: r
                .try_get("countdown_started_at")
                .map_err(|e| map_db_err("countdown_started_at", e))?,
            scheduled_destroy_at: r
                .try_get("scheduled_destroy_at")
                .map_err(|e| map_db_err("scheduled_destroy_at", e))?,
            final_verified_at: r
                .try_get("final_verified_at")
                .map_err(|e| map_db_err("final_verified_at", e))?,
            version: r.try_get("version").map_err(|e| map_db_err("version", e))?,
            created_at: r
                .try_get("created_at")
                .map_err(|e| map_db_err("created_at", e))?,
        });
    }
    Ok(out)
}

async fn capture_dns_managed_records(
    tx: &mut Transaction<'_, Postgres>,
    bindings: &[CapturedDnsBinding],
) -> CoreResult<Vec<CapturedDnsManagedRecord>> {
    let binding_ids: Vec<Uuid> = bindings.iter().map(|b| b.id).collect();
    if binding_ids.is_empty() {
        return Ok(Vec::new());
    }
    let rows = sqlx::query(
        "SELECT id, dns_binding_id, record_type, fqdn, provider_record_id, member_key,
                expected_value, last_known_value, is_managed, sync_state, last_readback_at
         FROM dns_managed_records
         WHERE dns_binding_id = ANY($1)
         ORDER BY id ASC",
    )
    .bind(&binding_ids)
    .fetch_all(&mut **tx)
    .await
    .map_err(|e| map_db_err("capture dns_managed_records", e))?;

    let mut out = Vec::with_capacity(rows.len());
    for r in rows {
        out.push(CapturedDnsManagedRecord {
            id: r.try_get("id").map_err(|e| map_db_err("id", e))?,
            dns_binding_id: r
                .try_get("dns_binding_id")
                .map_err(|e| map_db_err("dns_binding_id", e))?,
            record_type: r
                .try_get("record_type")
                .map_err(|e| map_db_err("record_type", e))?,
            fqdn: r.try_get("fqdn").map_err(|e| map_db_err("fqdn", e))?,
            provider_record_id: r
                .try_get("provider_record_id")
                .map_err(|e| map_db_err("provider_record_id", e))?,
            member_key: r
                .try_get("member_key")
                .map_err(|e| map_db_err("member_key", e))?,
            expected_value: r
                .try_get("expected_value")
                .map_err(|e| map_db_err("expected_value", e))?,
            last_known_value: r
                .try_get("last_known_value")
                .map_err(|e| map_db_err("last_known_value", e))?,
            is_managed: r
                .try_get("is_managed")
                .map_err(|e| map_db_err("is_managed", e))?,
            sync_state: r
                .try_get("sync_state")
                .map_err(|e| map_db_err("sync_state", e))?,
            last_readback_at: r
                .try_get("last_readback_at")
                .map_err(|e| map_db_err("last_readback_at", e))?,
        });
    }
    Ok(out)
}

#[allow(clippy::too_many_arguments)]
fn build_transfer_audit_entry(
    actor: &AuthPrincipal,
    beneficiary: Option<UserId>,
    account_id: cp_core::AccountId,
    region: &str,
    instance_id: InstanceId,
    resource_generation: i64,
    action: &str,
    before_state: Option<Value>,
    after_state: Option<Value>,
    request_id: Option<&str>,
    outcome: AuditOutcome,
    error_code: Option<&str>,
    now: DateTime<Utc>,
) -> AuditLogEntry {
    let entry_point = match actor.identity_type {
        AuthIdentityType::Session => AuditEntryPoint::Ui,
        AuthIdentityType::ApiToken => AuditEntryPoint::ApiToken,
        AuthIdentityType::Cli => AuditEntryPoint::Cli,
        AuthIdentityType::Scheduler => AuditEntryPoint::Scheduler,
        AuthIdentityType::System => AuditEntryPoint::Worker,
    };
    AuditLogEntry {
        occurred_at: now,
        actor_user_id: Some(actor.user_id),
        beneficiary_user_id: beneficiary,
        auth_identity_type: actor.identity_type,
        source_ip: None,
        entry_point,
        cloud_account_id: Some(account_id),
        region: Some(region.to_string()),
        instance_id: Some(instance_id),
        resource_generation: Some(resource_generation),
        action: action.to_string(),
        policy_id: None,
        threshold_evidence: None,
        before_state,
        after_state,
        request_id: request_id.map(ToString::to_string),
        aws_request_id: None,
        job_id: None,
        attempt_count: 1,
        duration_ms: None,
        outcome,
        error_code: error_code.map(ToString::to_string),
    }
}

fn dedupe_sorted_instance_ids(ids: &[InstanceId]) -> CoreResult<Vec<Uuid>> {
    if ids.is_empty() {
        return Err(CoreError::new(
            ErrorCode::ValidationError,
            "instance_ids must contain at least one instance ID",
        ));
    }
    let set: BTreeSet<Uuid> = ids.iter().map(|i| i.0).collect();
    Ok(set.into_iter().collect())
}

fn require_super_admin(principal: &AuthPrincipal) -> CoreResult<()> {
    if principal.role.is_super_admin() && principal.status == UserStatus::Active {
        Ok(())
    } else if !principal.role.is_super_admin() {
        Err(CoreError::new(
            ErrorCode::Forbidden,
            "Super administrator role is required for ownership transfer",
        ))
    } else {
        Err(CoreError::new(
            ErrorCode::Unauthorized,
            "Principal account is disabled or expired",
        ))
    }
}

fn parse_role(raw: &str) -> CoreResult<Role> {
    match raw {
        "super_admin" => Ok(Role::SuperAdmin),
        "member" => Ok(Role::Member),
        "readonly" => Ok(Role::Readonly),
        other => Err(CoreError::new(
            ErrorCode::DatabaseError,
            format!("unexpected user role in database: {other}"),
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
            format!("unexpected user status in database: {other}"),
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
            format!("unexpected grant status in database: {other}"),
        )),
    }
}

fn map_db_err(ctx: &str, err: sqlx::Error) -> CoreError {
    if let sqlx::Error::Database(ref db_err) = err {
        if db_err.code().as_deref() == Some("42501") {
            return CoreError::new(
                ErrorCode::Forbidden,
                format!("{ctx}: row-level security policy denied access"),
            );
        }
        if db_err.code().as_deref() == Some("23505") {
            return CoreError::new(
                ErrorCode::ResourceConflict,
                format!("{ctx}: database uniqueness conflict: {db_err}"),
            );
        }
        if db_err.code().as_deref() == Some("23514") {
            return CoreError::new(
                ErrorCode::ResourceConflict,
                format!("{ctx}: check constraint violated: {db_err}"),
            );
        }
    }
    CoreError::new(
        ErrorCode::DatabaseError,
        format!("{ctx}: database operation failed: {err}"),
    )
}

#[allow(dead_code)]
fn _d31_repo_contract_markers(
    _l: InstanceLifecycleState,
    _o: OwnershipStatus,
    _d: NaiveDate,
    _r: RequestId,
    _row: Option<PgRow>,
) {
}
