//! Task D30: Destruction countdowns 12-state machine, CAS cancel/extend, `SKIP LOCKED` due claims,
//! `MaintenanceLock` management, gate context, `audit_logs`, and notification integration (`TRF-03`, `SCH-01`, `VM-03`).

use crate::db::{begin_rls_tx, begin_scheduler_tx, begin_worker_tx, DbContext};
use crate::repos::c07::C07Repo;
use crate::repos::d03::{
    destruction_state_from_db, destruction_state_to_db, trigger_path_from_db, trigger_path_to_db,
};
use async_trait::async_trait;
use chrono::{DateTime, Duration as ChronoDuration, NaiveDate, Utc};
use cp_core::{
    AccountId, AuditEntryPoint, AuditLogEntry, AuditOutcome, AuthIdentityType, AuthPrincipal,
    AwsAccountId, CoreError, CoreResult, CredentialId, DestructionCountdownId, DestructionState,
    DestructionTriggerPath, ErrorCode, InstanceEntity, InstanceId, InstanceLifecycleState,
    InstancePlatform, InstancePowerState, IpAddressType, MaintenanceLockEntity, MaintenanceLockId,
    MaintenanceLockKind, MaintenanceLockRepo, OwnershipStatus, PageRequest, PaginationMeta, Role,
    SortDir, TrafficScopeType, UserId, UserStatus,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sqlx::{postgres::PgRow, PgPool, Postgres, Row, Transaction};
use std::collections::BTreeMap;
use std::net::IpAddr;
use uuid::Uuid;

pub const MIN_COUNTDOWN_EXTEND_MINUTES: i64 = 5;
pub const MAX_COUNTDOWN_EXTEND_MINUTES: i64 = 10_080;
pub const DEFAULT_MAX_TOTAL_EXTENSION_MINUTES: i64 = 43_200;

#[derive(Clone, Debug)]
pub struct D30Repo {
    pool: PgPool,
    system_pool: Option<PgPool>,
}

impl D30Repo {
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

fn map_db_err(ctx: &str, err: sqlx::Error) -> CoreError {
    if let sqlx::Error::Database(ref db_err) = err {
        if db_err.code().as_deref() == Some("23505") {
            return CoreError::new(ErrorCode::ResourceConflict, format!("{ctx}: {db_err}"));
        }
        if db_err.code().as_deref() == Some("42501") {
            return CoreError::new(
                ErrorCode::Forbidden,
                format!("{ctx}: permission denied by database policy"),
            );
        }
    }
    CoreError::new(ErrorCode::DatabaseError, format!("{ctx}: {err}"))
}

async fn begin_tx_for_principal<'a>(
    repo: &'a D30Repo,
    principal: &AuthPrincipal,
) -> CoreResult<Transaction<'a, Postgres>> {
    if matches!(
        principal.identity_type,
        AuthIdentityType::System | AuthIdentityType::Scheduler
    ) {
        if let Some(ref sys) = repo.system_pool {
            return begin_worker_tx(sys).await;
        }
    }
    begin_rls_tx(&repo.pool, DbContext::for_principal(principal)).await
}

fn entry_point_for(id_type: AuthIdentityType) -> AuditEntryPoint {
    match id_type {
        AuthIdentityType::Session => AuditEntryPoint::Ui,
        AuthIdentityType::ApiToken => AuditEntryPoint::ApiToken,
        AuthIdentityType::Cli => AuditEntryPoint::Cli,
        AuthIdentityType::Scheduler => AuditEntryPoint::Scheduler,
        AuthIdentityType::System => AuditEntryPoint::Worker,
    }
}

fn actor_user_id_for(principal: &AuthPrincipal) -> Option<UserId> {
    if matches!(
        principal.identity_type,
        AuthIdentityType::System | AuthIdentityType::Scheduler
    ) || principal.user_id.0.is_nil()
    {
        None
    } else {
        Some(principal.user_id)
    }
}

fn encode_offset_cursor(offset: u64) -> String {
    format!("off:{offset}")
}

fn decode_offset_cursor(cursor: Option<&str>) -> CoreResult<u64> {
    let Some(raw) = cursor.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(0);
    };
    if let Some(rest) = raw.strip_prefix("off:") {
        rest.parse::<u64>().map_err(|_| {
            CoreError::new(
                ErrorCode::ValidationError,
                "invalid pagination cursor format",
            )
        })
    } else {
        Err(CoreError::new(
            ErrorCode::ValidationError,
            "invalid pagination cursor format",
        ))
    }
}

// ============================================================================
// Models & Inputs
// ============================================================================

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DestructionCountdownRecord {
    pub id: DestructionCountdownId,
    pub instance_id: InstanceId,
    pub tenant_user_id: UserId,
    pub cloud_account_id: AccountId,
    pub resource_generation: i64,
    pub trigger_path: DestructionTriggerPath,
    pub policy_id: Option<Uuid>,
    pub policy_version: i64,
    pub schedule_version: i64,
    pub status: DestructionState,
    pub notice_accepted: bool,
    pub notice_receipt_id: Option<String>,
    pub notice_sent_at: Option<DateTime<Utc>>,
    pub notice_accepted_at: Option<DateTime<Utc>>,
    pub snapshot_before_destroy: bool,
    pub evidence_sealed_at: Option<DateTime<Utc>>,
    pub evidence_payload: Value,
    pub countdown_started_at: Option<DateTime<Utc>>,
    pub scheduled_destroy_at: Option<DateTime<Utc>>,
    pub final_verified_at: Option<DateTime<Utc>>,
    pub cancelled_at: Option<DateTime<Utc>>,
    pub cancelled_by_user_id: Option<UserId>,
    pub cancel_reason: Option<String>,
    pub version: i64,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Clone, Debug, Default)]
pub struct DestructionCountdownFilter {
    pub instance_id: Option<InstanceId>,
    pub status: Option<DestructionState>,
    pub trigger_path: Option<DestructionTriggerPath>,
    pub active_only: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DestructionCountdownSort {
    ExecuteAfter,
    CreatedAt,
}

#[derive(Clone, Debug)]
pub struct CreateCountdownInput {
    pub instance_id: InstanceId,
    pub tenant_user_id: UserId,
    pub cloud_account_id: AccountId,
    pub resource_generation: i64,
    pub trigger_path: DestructionTriggerPath,
    pub policy_id: Option<Uuid>,
    pub policy_version: i64,
    pub schedule_version: i64,
    pub initial_status: DestructionState,
    pub snapshot_before_destroy: bool,
    pub evidence_sealed_at: Option<DateTime<Utc>>,
    pub evidence_payload: Value,
    pub event_dedupe_key: Option<String>,
    pub request_id: Option<String>,
    pub now: DateTime<Utc>,
}

#[derive(Clone, Debug)]
pub enum CreateCountdownOutcome {
    Created(DestructionCountdownRecord),
    ExistingActive(DestructionCountdownRecord),
    SuppressedDuplicate(DestructionCountdownRecord),
}

#[derive(Clone, Debug)]
pub struct RecordPreNoticeReceiptInput {
    pub countdown_id: DestructionCountdownId,
    pub expected_version: i64,
    pub notice_receipt_id: String,
    pub channel_id: Option<Uuid>,
    pub outbox_id: Option<Uuid>,
    pub accepted_at: DateTime<Utc>,
    pub scheduled_destroy_at: DateTime<Utc>,
    pub request_id: Option<String>,
}

#[derive(Clone, Debug)]
pub struct DestructionGateContext {
    pub instance: InstanceEntity,
    pub owner_user_status: Option<UserStatus>,
    pub owner_role: Option<Role>,
    pub cloud_account_enabled: bool,
    pub cloud_credential_id: Option<CredentialId>,
    pub cloud_credential_version: Option<i64>,
    pub can_destroy_quota: bool,
    pub active_maintenance_locks: Vec<MaintenanceLockEntity>,
    pub has_unknown_job: bool,
    pub has_enabled_critical_channel: bool,
    pub traffic_rule_enabled: Option<bool>,
    pub traffic_rule_version: Option<i64>,
    pub traffic_scope_type: Option<TrafficScopeType>,
    pub pool_grant_authorized: bool,
    pub schedule_is_paused: Option<bool>,
    pub schedule_version: Option<i64>,
    pub schedule_expires_at: Option<DateTime<Utc>>,
}

#[derive(Clone, Debug, Default)]
pub struct MaintenanceLockFilter {
    pub instance_id: Option<InstanceId>,
    pub active_only: bool,
    pub lock_type: Option<MaintenanceLockKind>,
}

#[derive(Clone, Debug)]
pub struct CreateMaintenanceLockDbInput {
    pub instance_id: InstanceId,
    pub lock_type: MaintenanceLockKind,
    pub reason: String,
    pub expires_at: Option<DateTime<Utc>>,
    pub request_id: Option<String>,
    pub source_ip: Option<IpAddr>,
    pub now: DateTime<Utc>,
}

const COUNTDOWN_COLS: &str = "
    id, instance_id, tenant_user_id, cloud_account_id, resource_generation,
    trigger_path, policy_id, policy_version, schedule_version, status,
    notice_accepted, notice_receipt_id, notice_sent_at, notice_accepted_at,
    snapshot_before_destroy, evidence_sealed_at, evidence_payload,
    countdown_started_at, scheduled_destroy_at, final_verified_at,
    cancelled_at, cancelled_by_user_id, cancel_reason, version,
    created_at, updated_at
";

fn row_to_countdown(row: &PgRow) -> CoreResult<DestructionCountdownRecord> {
    Ok(DestructionCountdownRecord {
        id: DestructionCountdownId(row.try_get("id").map_err(|e| map_db_err("dc id", e))?),
        instance_id: InstanceId(
            row.try_get("instance_id")
                .map_err(|e| map_db_err("dc instance_id", e))?,
        ),
        tenant_user_id: UserId(
            row.try_get("tenant_user_id")
                .map_err(|e| map_db_err("dc tenant_user_id", e))?,
        ),
        cloud_account_id: AccountId(
            row.try_get("cloud_account_id")
                .map_err(|e| map_db_err("dc cloud_account_id", e))?,
        ),
        resource_generation: row
            .try_get("resource_generation")
            .map_err(|e| map_db_err("dc resource_generation", e))?,
        trigger_path: trigger_path_from_db(
            &row.try_get::<String, _>("trigger_path")
                .map_err(|e| map_db_err("dc trigger_path", e))?,
        )?,
        policy_id: row
            .try_get("policy_id")
            .map_err(|e| map_db_err("dc policy_id", e))?,
        policy_version: row
            .try_get("policy_version")
            .map_err(|e| map_db_err("dc policy_version", e))?,
        schedule_version: row
            .try_get("schedule_version")
            .map_err(|e| map_db_err("dc schedule_version", e))?,
        status: destruction_state_from_db(
            &row.try_get::<String, _>("status")
                .map_err(|e| map_db_err("dc status", e))?,
        )?,
        notice_accepted: row
            .try_get("notice_accepted")
            .map_err(|e| map_db_err("dc notice_accepted", e))?,
        notice_receipt_id: row
            .try_get("notice_receipt_id")
            .map_err(|e| map_db_err("dc notice_receipt_id", e))?,
        notice_sent_at: row
            .try_get("notice_sent_at")
            .map_err(|e| map_db_err("dc notice_sent_at", e))?,
        notice_accepted_at: row
            .try_get("notice_accepted_at")
            .map_err(|e| map_db_err("dc notice_accepted_at", e))?,
        snapshot_before_destroy: row
            .try_get("snapshot_before_destroy")
            .map_err(|e| map_db_err("dc snapshot_before_destroy", e))?,
        evidence_sealed_at: row
            .try_get("evidence_sealed_at")
            .map_err(|e| map_db_err("dc evidence_sealed_at", e))?,
        evidence_payload: row
            .try_get("evidence_payload")
            .map_err(|e| map_db_err("dc evidence_payload", e))?,
        countdown_started_at: row
            .try_get("countdown_started_at")
            .map_err(|e| map_db_err("dc countdown_started_at", e))?,
        scheduled_destroy_at: row
            .try_get("scheduled_destroy_at")
            .map_err(|e| map_db_err("dc scheduled_destroy_at", e))?,
        final_verified_at: row
            .try_get("final_verified_at")
            .map_err(|e| map_db_err("dc final_verified_at", e))?,
        cancelled_at: row
            .try_get("cancelled_at")
            .map_err(|e| map_db_err("dc cancelled_at", e))?,
        cancelled_by_user_id: row
            .try_get::<Option<Uuid>, _>("cancelled_by_user_id")
            .map_err(|e| map_db_err("dc cancelled_by_user_id", e))?
            .map(UserId),
        cancel_reason: row
            .try_get("cancel_reason")
            .map_err(|e| map_db_err("dc cancel_reason", e))?,
        version: row
            .try_get("version")
            .map_err(|e| map_db_err("dc version", e))?,
        created_at: row
            .try_get("created_at")
            .map_err(|e| map_db_err("dc created_at", e))?,
        updated_at: row
            .try_get("updated_at")
            .map_err(|e| map_db_err("dc updated_at", e))?,
    })
}

fn row_to_maintenance_lock(row: &PgRow) -> CoreResult<MaintenanceLockEntity> {
    let lock_type = match row
        .try_get::<String, _>("lock_type")
        .map_err(|e| map_db_err("lock_type", e))?
        .as_str()
    {
        "manual_stop" => MaintenanceLockKind::ManualStop,
        "maintenance" => MaintenanceLockKind::Maintenance,
        other => {
            return Err(CoreError::new(
                ErrorCode::DatabaseError,
                format!("unknown maintenance_locks.lock_type '{other}'"),
            ));
        }
    };

    Ok(MaintenanceLockEntity {
        id: MaintenanceLockId(row.try_get("id").map_err(|e| map_db_err("ml id", e))?),
        tenant_user_id: UserId(
            row.try_get("tenant_user_id")
                .map_err(|e| map_db_err("ml tenant_user_id", e))?,
        ),
        cloud_account_id: AccountId(
            row.try_get("cloud_account_id")
                .map_err(|e| map_db_err("ml cloud_account_id", e))?,
        ),
        instance_id: InstanceId(
            row.try_get("instance_id")
                .map_err(|e| map_db_err("ml instance_id", e))?,
        ),
        lock_type,
        reason: row
            .try_get("reason")
            .map_err(|e| map_db_err("ml reason", e))?,
        expires_at: row
            .try_get("expires_at")
            .map_err(|e| map_db_err("ml expires_at", e))?,
        released_at: row
            .try_get("released_at")
            .map_err(|e| map_db_err("ml released_at", e))?,
        created_by: UserId(
            row.try_get("created_by")
                .map_err(|e| map_db_err("ml created_by", e))?,
        ),
        created_at: row
            .try_get("created_at")
            .map_err(|e| map_db_err("ml created_at", e))?,
        updated_at: row
            .try_get("updated_at")
            .map_err(|e| map_db_err("ml updated_at", e))?,
    })
}

fn parse_platform(raw: &str) -> CoreResult<InstancePlatform> {
    match raw {
        "linux" => Ok(InstancePlatform::Linux),
        "windows" => Ok(InstancePlatform::Windows),
        other => Err(CoreError::new(
            ErrorCode::DatabaseError,
            format!("unknown platform '{other}'"),
        )),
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
            format!("unknown power_state '{other}'"),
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
            format!("unknown lifecycle_state '{other}'"),
        )),
    }
}

fn parse_ip_type(raw: &str) -> CoreResult<IpAddressType> {
    match raw {
        "dualstack" => Ok(IpAddressType::Dualstack),
        "ipv4" => Ok(IpAddressType::Ipv4),
        "ipv6" => Ok(IpAddressType::Ipv6),
        other => Err(CoreError::new(
            ErrorCode::DatabaseError,
            format!("unknown ip_address_type '{other}'"),
        )),
    }
}

fn parse_user_status(raw: &str) -> Option<UserStatus> {
    match raw {
        "active" => Some(UserStatus::Active),
        "disabled" => Some(UserStatus::Disabled),
        "expired" => Some(UserStatus::Expired),
        _ => None,
    }
}

fn parse_ownership_status(raw: &str) -> CoreResult<OwnershipStatus> {
    match raw {
        "assigned" => Ok(OwnershipStatus::Assigned),
        "unassigned" => Ok(OwnershipStatus::Unassigned),
        "transferred_out" => Ok(OwnershipStatus::TransferredOut),
        other => Err(CoreError::new(
            ErrorCode::DatabaseError,
            format!("unknown ownership_status '{other}'"),
        )),
    }
}

fn parse_role(raw: &str) -> Option<Role> {
    match raw {
        "super_admin" => Some(Role::SuperAdmin),
        "member" => Some(Role::Member),
        "readonly" => Some(Role::Readonly),
        _ => None,
    }
}

fn parse_scope_type(raw: &str) -> Option<TrafficScopeType> {
    match raw {
        "instance" => Some(TrafficScopeType::Instance),
        "user" => Some(TrafficScopeType::User),
        "shared_pool" => Some(TrafficScopeType::SharedPool),
        _ => None,
    }
}

fn row_to_instance_entity(row: &PgRow) -> CoreResult<InstanceEntity> {
    let aws_acc_raw: String = row
        .try_get("aws_account_id")
        .map_err(|e| map_db_err("inst aws_account_id", e))?;
    let pub_ip_str: Option<String> = row
        .try_get("public_ipv4")
        .map_err(|e| map_db_err("inst public_ipv4", e))?;
    let priv_ip_str: Option<String> = row
        .try_get("private_ipv4")
        .map_err(|e| map_db_err("inst private_ipv4", e))?;
    let ipv6_strs: Vec<String> = row
        .try_get("ipv6_addresses")
        .map_err(|e| map_db_err("inst ipv6_addresses", e))?;
    let tags_val: Value = row
        .try_get("tags")
        .map_err(|e| map_db_err("inst tags", e))?;
    let tags: BTreeMap<String, String> = serde_json::from_value(tags_val).unwrap_or_default();

    Ok(InstanceEntity {
        id: InstanceId(row.try_get("id").map_err(|e| map_db_err("inst id", e))?),
        external_id: row
            .try_get("external_id")
            .map_err(|e| map_db_err("inst external_id", e))?,
        cloud_account_id: AccountId(
            row.try_get("cloud_account_id")
                .map_err(|e| map_db_err("inst cloud_account_id", e))?,
        ),
        tenant_user_id: row
            .try_get::<Option<Uuid>, _>("tenant_user_id")
            .map_err(|e| map_db_err("inst tenant_user_id", e))?
            .map(UserId),
        aws_account_id: AwsAccountId(aws_acc_raw),
        region: row
            .try_get("region")
            .map_err(|e| map_db_err("inst region", e))?,
        availability_zone: row
            .try_get("availability_zone")
            .map_err(|e| map_db_err("inst availability_zone", e))?,
        cloud_name: row
            .try_get("cloud_name")
            .map_err(|e| map_db_err("inst cloud_name", e))?,
        display_alias: row
            .try_get("display_alias")
            .map_err(|e| map_db_err("inst display_alias", e))?,
        arn: row.try_get("arn").map_err(|e| map_db_err("inst arn", e))?,
        resource_generation: row
            .try_get("resource_generation")
            .map_err(|e| map_db_err("inst resource_generation", e))?,
        cloud_created_at: row
            .try_get("cloud_created_at")
            .map_err(|e| map_db_err("inst cloud_created_at", e))?,
        platform: parse_platform(
            &row.try_get::<String, _>("platform")
                .map_err(|e| map_db_err("inst platform", e))?,
        )?,
        blueprint_id: row
            .try_get("blueprint_id")
            .map_err(|e| map_db_err("inst blueprint_id", e))?,
        bundle_id: row
            .try_get("bundle_id")
            .map_err(|e| map_db_err("inst bundle_id", e))?,
        equivalence_group_key: row
            .try_get("equivalence_group_key")
            .map_err(|e| map_db_err("inst equivalence_group_key", e))?,
        power_state: parse_power_state(
            &row.try_get::<String, _>("power_state")
                .map_err(|e| map_db_err("inst power_state", e))?,
        )?,
        lifecycle_state: parse_lifecycle_state(
            &row.try_get::<String, _>("lifecycle_state")
                .map_err(|e| map_db_err("inst lifecycle_state", e))?,
        )?,
        ownership_status: parse_ownership_status(
            &row.try_get::<String, _>("ownership_status")
                .map_err(|e| map_db_err("inst ownership_status", e))?,
        )?,
        ip_address_type: parse_ip_type(
            &row.try_get::<String, _>("ip_address_type")
                .map_err(|e| map_db_err("inst ip_address_type", e))?,
        )?,
        public_ipv4: pub_ip_str.and_then(|s| s.parse::<IpAddr>().ok()),
        private_ipv4: priv_ip_str.and_then(|s| s.parse::<IpAddr>().ok()),
        ipv6_addresses: ipv6_strs
            .into_iter()
            .filter_map(|s| s.parse::<IpAddr>().ok())
            .collect(),
        is_static_ip: row
            .try_get("is_static_ip")
            .map_err(|e| map_db_err("inst is_static_ip", e))?,
        static_ip_name: row
            .try_get("static_ip_name")
            .map_err(|e| map_db_err("inst static_ip_name", e))?,
        destroy_protected: row
            .try_get("destroy_protected")
            .map_err(|e| map_db_err("inst destroy_protected", e))?,
        monitoring_excluded: row
            .try_get("monitoring_excluded")
            .map_err(|e| map_db_err("inst monitoring_excluded", e))?,
        auto_destroy_authorized: row
            .try_get("auto_destroy_authorized")
            .map_err(|e| map_db_err("inst auto_destroy_authorized", e))?,
        manual_lock: row
            .try_get("manual_lock")
            .map_err(|e| map_db_err("inst manual_lock", e))?,
        manual_lock_reason: row
            .try_get("manual_lock_reason")
            .map_err(|e| map_db_err("inst manual_lock_reason", e))?,
        manual_lock_expires_at: row
            .try_get("manual_lock_expires_at")
            .map_err(|e| map_db_err("inst manual_lock_expires_at", e))?,
        circuit_breaker_locked: row
            .try_get("circuit_breaker_locked")
            .map_err(|e| map_db_err("inst circuit_breaker_locked", e))?,
        tags,
        version: row
            .try_get("version")
            .map_err(|e| map_db_err("inst version", e))?,
        last_synced_at: row
            .try_get("last_synced_at")
            .map_err(|e| map_db_err("inst last_synced_at", e))?,
        deleted_at: row
            .try_get("deleted_at")
            .map_err(|e| map_db_err("inst deleted_at", e))?,
    })
}

fn merge_json_patch(base: &mut Value, patch: Option<Value>) {
    let Some(patch) = patch else {
        return;
    };
    if let (Some(base_obj), Some(patch_obj)) = (base.as_object_mut(), patch.as_object()) {
        for (k, v) in patch_obj {
            base_obj.insert(k.clone(), v.clone());
        }
    } else {
        *base = patch;
    }
}

async fn cancel_stale_destroy_jobs_in_tx(
    tx: &mut Transaction<'_, Postgres>,
    instance_id: InstanceId,
    countdown_id: DestructionCountdownId,
    policy_id: Option<Uuid>,
    reason: &str,
    now: DateTime<Utc>,
) -> CoreResult<u64> {
    let res = sqlx::query(
        "UPDATE jobs
         SET status = 'cancelled',
             last_error_code = 'COUNTDOWN_SUPERSEDED',
             last_error_message = $3,
             finished_at = $4,
             updated_at = $4
         WHERE instance_id = $1
           AND status IN ('queued', 'retrying')
           AND action_type IN ('destroy_instance', 'compute.destroy', 'auto_destroy', 'expire_destroy')
           AND (
               input_ref->>'countdown_id' = $2
               OR ($5::uuid IS NOT NULL AND input_ref->>'policy_id' = $5::text)
           )",
    )
    .bind(instance_id.0)
    .bind(countdown_id.0.to_string())
    .bind(reason)
    .bind(now)
    .bind(policy_id)
    .execute(&mut **tx)
    .await
    .map_err(|e| map_db_err("cancel_stale_destroy_jobs_in_tx", e))?;
    Ok(res.rows_affected())
}

// ============================================================================
// MaintenanceLockRepo + Paginated Lock Operations
// ============================================================================

#[async_trait]
impl MaintenanceLockRepo for D30Repo {
    async fn list_active_locks(
        &self,
        principal: &AuthPrincipal,
        instance_id: Option<InstanceId>,
    ) -> CoreResult<Vec<MaintenanceLockEntity>> {
        let now = Utc::now();
        self.list_active_locks_at(principal, instance_id, now).await
    }
}

impl D30Repo {
    pub async fn list_active_locks_at(
        &self,
        principal: &AuthPrincipal,
        instance_id: Option<InstanceId>,
        now: DateTime<Utc>,
    ) -> CoreResult<Vec<MaintenanceLockEntity>> {
        let mut tx = begin_tx_for_principal(self, principal).await?;
        let rows = if let Some(inst_id) = instance_id {
            sqlx::query(
                "SELECT id, tenant_user_id, cloud_account_id, instance_id, lock_type,
                        reason, expires_at, released_at, created_by, created_at, updated_at
                 FROM maintenance_locks
                 WHERE instance_id = $1
                   AND released_at IS NULL
                   AND (expires_at IS NULL OR expires_at > $2)
                 ORDER BY created_at DESC, id DESC",
            )
            .bind(inst_id.0)
            .bind(now)
            .fetch_all(&mut *tx)
            .await
            .map_err(|e| map_db_err("list_active_locks_at by instance", e))?
        } else {
            sqlx::query(
                "SELECT id, tenant_user_id, cloud_account_id, instance_id, lock_type,
                        reason, expires_at, released_at, created_by, created_at, updated_at
                 FROM maintenance_locks
                 WHERE released_at IS NULL
                   AND (expires_at IS NULL OR expires_at > $1)
                 ORDER BY created_at DESC, id DESC",
            )
            .bind(now)
            .fetch_all(&mut *tx)
            .await
            .map_err(|e| map_db_err("list_active_locks_at all", e))?
        };
        tx.commit().await.map_err(|e| map_db_err("commit", e))?;
        rows.iter().map(row_to_maintenance_lock).collect()
    }

    pub async fn list_maintenance_locks_paginated(
        &self,
        principal: &AuthPrincipal,
        filter: &MaintenanceLockFilter,
        page_req: &PageRequest,
        now: DateTime<Utc>,
    ) -> CoreResult<(Vec<MaintenanceLockEntity>, PaginationMeta)> {
        let limit = page_req.limit.clamp(1, 200);
        let limit_i64 = i64::from(limit);
        let offset = decode_offset_cursor(page_req.cursor.as_deref())?;
        let dir = match page_req.sort_dir.unwrap_or(SortDir::Desc) {
            SortDir::Asc => "ASC",
            SortDir::Desc => "DESC",
        };
        let lock_type_filter = filter.lock_type.map(|k| match k {
            MaintenanceLockKind::ManualStop => "manual_stop",
            MaintenanceLockKind::Maintenance => "maintenance",
        });

        let mut tx = begin_tx_for_principal(self, principal).await?;
        let sql = format!(
            "SELECT id, tenant_user_id, cloud_account_id, instance_id, lock_type,
                    reason, expires_at, released_at, created_by, created_at, updated_at
             FROM maintenance_locks
             WHERE ($1::uuid IS NULL OR instance_id = $1)
               AND ($2::text IS NULL OR lock_type = $2)
               AND (NOT $3::boolean OR (released_at IS NULL AND (expires_at IS NULL OR expires_at > $4)))
             ORDER BY created_at {dir}, id {dir}
             LIMIT $5 OFFSET $6"
        );
        let rows = sqlx::query(sqlx::AssertSqlSafe(sql))
            .bind(filter.instance_id.map(|i| i.0))
            .bind(lock_type_filter)
            .bind(filter.active_only)
            .bind(now)
            .bind(limit_i64 + 1)
            .bind(offset as i64)
            .fetch_all(&mut *tx)
            .await
            .map_err(|e| map_db_err("list_maintenance_locks_paginated", e))?;

        let has_more = rows.len() as i64 > limit_i64;
        let slice = if has_more {
            &rows[..limit_i64 as usize]
        } else {
            &rows[..]
        };
        let mut items = Vec::with_capacity(slice.len());
        for row in slice {
            items.push(row_to_maintenance_lock(row)?);
        }
        tx.commit().await.map_err(|e| map_db_err("commit", e))?;

        let next_cursor = if has_more {
            Some(encode_offset_cursor(offset + items.len() as u64))
        } else {
            None
        };
        let meta = PaginationMeta {
            limit,
            next_cursor,
            has_more,
            total_count: None,
            sort_by: "created_at".to_string(),
            sort_dir: page_req.sort_dir.unwrap_or(SortDir::Desc),
        };
        Ok((items, meta))
    }

    pub async fn get_maintenance_lock(
        &self,
        principal: &AuthPrincipal,
        lock_id: MaintenanceLockId,
    ) -> CoreResult<Option<MaintenanceLockEntity>> {
        let mut tx = begin_tx_for_principal(self, principal).await?;
        let row = sqlx::query(
            "SELECT id, tenant_user_id, cloud_account_id, instance_id, lock_type,
                    reason, expires_at, released_at, created_by, created_at, updated_at
             FROM maintenance_locks
             WHERE id = $1",
        )
        .bind(lock_id.0)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| map_db_err("get_maintenance_lock", e))?;
        tx.commit().await.map_err(|e| map_db_err("commit", e))?;
        row.as_ref().map(row_to_maintenance_lock).transpose()
    }

    pub async fn create_maintenance_lock(
        &self,
        principal: &AuthPrincipal,
        input: CreateMaintenanceLockDbInput,
    ) -> CoreResult<MaintenanceLockEntity> {
        if principal.role.is_readonly() {
            return Err(CoreError::new(
                ErrorCode::Forbidden,
                "readonly principal cannot create maintenance locks",
            ));
        }
        if let Some(exp) = input.expires_at {
            if exp <= input.now {
                return Err(CoreError::new(
                    ErrorCode::ValidationError,
                    "expires_at must be strictly in the future",
                ));
            }
        }
        let reason_trimmed = input.reason.trim();
        if reason_trimmed.is_empty() || reason_trimmed.len() > 500 {
            return Err(CoreError::new(
                ErrorCode::ValidationError,
                "reason must be between 1 and 500 characters",
            ));
        }

        let mut tx = begin_tx_for_principal(self, principal).await?;
        let inst_row = sqlx::query(
            "SELECT id, cloud_account_id, tenant_user_id, region, resource_generation, deleted_at
             FROM instances
             WHERE id = $1",
        )
        .bind(input.instance_id.0)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| map_db_err("create_maintenance_lock lookup instance", e))?
        .ok_or_else(|| CoreError::new(ErrorCode::NotFound, "Instance not found"))?;

        let deleted_at: Option<DateTime<Utc>> = inst_row
            .try_get("deleted_at")
            .map_err(|e| map_db_err("inst deleted_at", e))?;
        if deleted_at.is_some() {
            return Err(CoreError::new(
                ErrorCode::ResourceConflict,
                "Cannot attach maintenance lock to a deleted instance",
            ));
        }

        let owner_id = inst_row
            .try_get::<Option<Uuid>, _>("tenant_user_id")
            .map_err(|e| map_db_err("inst tenant_user_id", e))?
            .map(UserId)
            .ok_or_else(|| {
                CoreError::new(
                    ErrorCode::ResourceConflict,
                    "Cannot attach maintenance lock to unassigned instance",
                )
            })?;
        let cloud_account_id = AccountId(
            inst_row
                .try_get("cloud_account_id")
                .map_err(|e| map_db_err("inst cloud_account_id", e))?,
        );
        let region: String = inst_row
            .try_get("region")
            .map_err(|e| map_db_err("inst region", e))?;
        let resource_generation: i64 = inst_row
            .try_get("resource_generation")
            .map_err(|e| map_db_err("inst resource_generation", e))?;

        let lock_type_str = match input.lock_type {
            MaintenanceLockKind::ManualStop => "manual_stop",
            MaintenanceLockKind::Maintenance => "maintenance",
        };
        let row = sqlx::query(
            "INSERT INTO maintenance_locks (
                tenant_user_id, cloud_account_id, instance_id, lock_type,
                reason, expires_at, created_by, created_at, updated_at
             ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $8)
             RETURNING id, tenant_user_id, cloud_account_id, instance_id, lock_type,
                       reason, expires_at, released_at, created_by, created_at, updated_at",
        )
        .bind(owner_id.0)
        .bind(cloud_account_id.0)
        .bind(input.instance_id.0)
        .bind(lock_type_str)
        .bind(reason_trimmed)
        .bind(input.expires_at)
        .bind(principal.user_id.0)
        .bind(input.now)
        .fetch_one(&mut *tx)
        .await
        .map_err(|e| map_db_err("insert maintenance_lock", e))?;
        let lock = row_to_maintenance_lock(&row)?;

        let entry = AuditLogEntry {
            occurred_at: input.now,
            actor_user_id: actor_user_id_for(principal),
            beneficiary_user_id: Some(owner_id),
            auth_identity_type: principal.identity_type,
            source_ip: input.source_ip,
            entry_point: entry_point_for(principal.identity_type),
            cloud_account_id: Some(cloud_account_id),
            region: Some(region),
            instance_id: Some(input.instance_id),
            resource_generation: Some(resource_generation),
            action: "maintenance_lock.acquired".to_string(),
            policy_id: None,
            threshold_evidence: None,
            before_state: None,
            after_state: Some(json!({
                "lock_id": lock.id.0,
                "lock_type": lock_type_str,
                "expires_at": input.expires_at,
            })),
            request_id: input.request_id,
            aws_request_id: None,
            job_id: None,
            attempt_count: 1,
            duration_ms: None,
            outcome: AuditOutcome::Succeeded,
            error_code: None,
        };
        C07Repo::append_audit_in_tx(&mut tx, &entry).await?;
        tx.commit().await.map_err(|e| map_db_err("commit", e))?;
        Ok(lock)
    }

    pub async fn release_maintenance_lock(
        &self,
        principal: &AuthPrincipal,
        lock_id: MaintenanceLockId,
        request_id: Option<String>,
        source_ip: Option<IpAddr>,
        now: DateTime<Utc>,
    ) -> CoreResult<MaintenanceLockEntity> {
        if principal.role.is_readonly() {
            return Err(CoreError::new(
                ErrorCode::Forbidden,
                "readonly principal cannot release maintenance locks",
            ));
        }

        let mut tx = begin_tx_for_principal(self, principal).await?;
        let existing = sqlx::query(
            "SELECT id, tenant_user_id, cloud_account_id, instance_id, lock_type,
                    reason, expires_at, released_at, created_by, created_at, updated_at
             FROM maintenance_locks
             WHERE id = $1",
        )
        .bind(lock_id.0)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| map_db_err("release_maintenance_lock select", e))?
        .ok_or_else(|| CoreError::new(ErrorCode::NotFound, "Maintenance lock not found"))?;
        let cur = row_to_maintenance_lock(&existing)?;

        if cur.released_at.is_some() {
            return Err(CoreError::new(
                ErrorCode::ResourceConflict,
                "maintenance lock is already released",
            ));
        }

        // Ceiling rule (`ML-02` / `ID-02`): non-admin cannot release an admin-created maintenance lock.
        if !principal.role.is_super_admin()
            && !matches!(
                principal.identity_type,
                AuthIdentityType::System | AuthIdentityType::Scheduler
            )
            && cur.lock_type == MaintenanceLockKind::Maintenance
            && cur.created_by != principal.user_id
        {
            return Err(CoreError::new(
                ErrorCode::Forbidden,
                "member cannot release an admin-created maintenance lock",
            ));
        }

        let row = sqlx::query(
            "UPDATE maintenance_locks
             SET released_at = $2, updated_at = $2
             WHERE id = $1 AND released_at IS NULL
             RETURNING id, tenant_user_id, cloud_account_id, instance_id, lock_type,
                       reason, expires_at, released_at, created_by, created_at, updated_at",
        )
        .bind(lock_id.0)
        .bind(now)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| map_db_err("release_maintenance_lock update", e))?
        .ok_or_else(|| {
            CoreError::new(
                ErrorCode::ResourceConflict,
                "maintenance lock was concurrently released",
            )
        })?;
        let lock = row_to_maintenance_lock(&row)?;

        let entry = AuditLogEntry {
            occurred_at: now,
            actor_user_id: actor_user_id_for(principal),
            beneficiary_user_id: Some(lock.tenant_user_id),
            auth_identity_type: principal.identity_type,
            source_ip,
            entry_point: entry_point_for(principal.identity_type),
            cloud_account_id: Some(lock.cloud_account_id),
            region: None,
            instance_id: Some(lock.instance_id),
            resource_generation: None,
            action: "maintenance_lock.released".to_string(),
            policy_id: None,
            threshold_evidence: None,
            before_state: None,
            after_state: Some(json!({ "lock_id": lock.id.0, "released_at": now })),
            request_id,
            aws_request_id: None,
            job_id: None,
            attempt_count: 1,
            duration_ms: None,
            outcome: AuditOutcome::Succeeded,
            error_code: None,
        };
        C07Repo::append_audit_in_tx(&mut tx, &entry).await?;
        tx.commit().await.map_err(|e| map_db_err("commit", e))?;
        Ok(lock)
    }

    /// Sweeper for expired `maintenance_locks` (`ML-03`: `expires_at <= now` -> released_at = now).
    pub async fn expire_due_maintenance_locks(
        &self,
        now: DateTime<Utc>,
    ) -> CoreResult<Vec<MaintenanceLockEntity>> {
        let mut tx = begin_scheduler_tx(self.system_pool()).await?;
        let rows = sqlx::query(
            "UPDATE maintenance_locks
             SET released_at = $1, updated_at = $1
             WHERE released_at IS NULL
               AND expires_at IS NOT NULL
               AND expires_at <= $1
             RETURNING id, tenant_user_id, cloud_account_id, instance_id, lock_type,
                       reason, expires_at, released_at, created_by, created_at, updated_at",
        )
        .bind(now)
        .fetch_all(&mut *tx)
        .await
        .map_err(|e| map_db_err("expire_due_maintenance_locks", e))?;

        let mut expired = Vec::with_capacity(rows.len());
        for row in &rows {
            let lock = row_to_maintenance_lock(row)?;
            let entry = AuditLogEntry {
                occurred_at: now,
                actor_user_id: None,
                beneficiary_user_id: Some(lock.tenant_user_id),
                auth_identity_type: AuthIdentityType::Scheduler,
                source_ip: None,
                entry_point: AuditEntryPoint::Scheduler,
                cloud_account_id: Some(lock.cloud_account_id),
                region: None,
                instance_id: Some(lock.instance_id),
                resource_generation: None,
                action: "maintenance_lock.expired".to_string(),
                policy_id: None,
                threshold_evidence: None,
                before_state: None,
                after_state: Some(json!({ "lock_id": lock.id.0, "expired_at": now })),
                request_id: None,
                aws_request_id: None,
                job_id: None,
                attempt_count: 1,
                duration_ms: None,
                outcome: AuditOutcome::Succeeded,
                error_code: None,
            };
            C07Repo::append_audit_in_tx(&mut tx, &entry).await?;
            expired.push(lock);
        }
        tx.commit().await.map_err(|e| map_db_err("commit", e))?;
        Ok(expired)
    }
}

// ============================================================================
// Destruction Countdowns: Create, Pre-Notice, List/Get, Cancel/Extend, Claims, CAS
// ============================================================================

impl D30Repo {
    /// Insert a new countdown row (typically in `PendingPreNotice` or `WaitingManualVerification`),
    /// enforcing active uniqueness and suppressing re-entry for previously cancelled event keys.
    pub async fn create_countdown(
        &self,
        principal: &AuthPrincipal,
        input: CreateCountdownInput,
    ) -> CoreResult<CreateCountdownOutcome> {
        let mut tx = begin_tx_for_principal(self, principal).await?;

        if let Some(ref dedupe_key) = input.event_dedupe_key {
            let suppressed_sql = format!(
                "SELECT {COUNTDOWN_COLS}
                 FROM destruction_countdowns
                 WHERE instance_id = $1
                   AND resource_generation = $2
                   AND status = 'cancelled'
                   AND evidence_payload->>'event_dedupe_key' = $3
                 ORDER BY updated_at DESC, id DESC
                 LIMIT 1"
            );
            if let Some(row) = sqlx::query(sqlx::AssertSqlSafe(suppressed_sql))
                .bind(input.instance_id.0)
                .bind(input.resource_generation)
                .bind(dedupe_key)
                .fetch_optional(&mut *tx)
                .await
                .map_err(|e| map_db_err("check suppressed countdown", e))?
            {
                let rec = row_to_countdown(&row)?;
                tx.commit().await.map_err(|e| map_db_err("commit", e))?;
                return Ok(CreateCountdownOutcome::SuppressedDuplicate(rec));
            }
        }

        let active_sql = format!(
            "SELECT {COUNTDOWN_COLS}
             FROM destruction_countdowns
             WHERE instance_id = $1
               AND resource_generation = $2
               AND status IN (
                   'pending_pre_notice', 'countdown_waiting', 'pre_commit_verifying',
                   'snapshotting_prereq', 'committing', 'deleting_cloud',
                   'cleaning_up_dependents', 'waiting_manual_verification',
                   'unknown_outcome_reconciling'
               )
             LIMIT 1"
        );
        if let Some(row) = sqlx::query(sqlx::AssertSqlSafe(active_sql))
            .bind(input.instance_id.0)
            .bind(input.resource_generation)
            .fetch_optional(&mut *tx)
            .await
            .map_err(|e| map_db_err("check active countdown", e))?
        {
            let rec = row_to_countdown(&row)?;
            tx.commit().await.map_err(|e| map_db_err("commit", e))?;
            return Ok(CreateCountdownOutcome::ExistingActive(rec));
        }

        let mut evidence = input.evidence_payload;
        if let Some(ref key) = input.event_dedupe_key {
            merge_json_patch(&mut evidence, Some(json!({ "event_dedupe_key": key })));
        }

        let status_str = destruction_state_to_db(input.initial_status);
        let trigger_str = trigger_path_to_db(input.trigger_path);
        let insert_sql = format!(
            "INSERT INTO destruction_countdowns (
                instance_id, tenant_user_id, cloud_account_id, resource_generation,
                trigger_path, policy_id, policy_version, schedule_version, status,
                notice_accepted, snapshot_before_destroy, evidence_sealed_at,
                evidence_payload, created_at, updated_at
             ) VALUES (
                $1, $2, $3, $4,
                $5, $6, $7, $8, $9,
                false, $10, $11,
                $12, $13, $13
             )
             RETURNING {COUNTDOWN_COLS}"
        );
        let row = sqlx::query(sqlx::AssertSqlSafe(insert_sql))
            .bind(input.instance_id.0)
            .bind(input.tenant_user_id.0)
            .bind(input.cloud_account_id.0)
            .bind(input.resource_generation)
            .bind(trigger_str)
            .bind(input.policy_id)
            .bind(input.policy_version)
            .bind(input.schedule_version)
            .bind(status_str)
            .bind(input.snapshot_before_destroy)
            .bind(input.evidence_sealed_at)
            .bind(&evidence)
            .bind(input.now)
            .fetch_one(&mut *tx)
            .await
            .map_err(|e| map_db_err("insert destruction_countdown", e))?;
        let rec = row_to_countdown(&row)?;

        let audit_action = match input.trigger_path {
            DestructionTriggerPath::TrafficThreshold => "auto_destroy.traffic_triggered",
            DestructionTriggerPath::PostStopDelay => "auto_destroy.post_stop_delay_satisfied",
            DestructionTriggerPath::PureExpiry => "auto_destroy.expiry_triggered",
        };
        let entry = AuditLogEntry {
            occurred_at: input.now,
            actor_user_id: actor_user_id_for(principal),
            beneficiary_user_id: Some(input.tenant_user_id),
            auth_identity_type: principal.identity_type,
            source_ip: None,
            entry_point: entry_point_for(principal.identity_type),
            cloud_account_id: Some(input.cloud_account_id),
            region: None,
            instance_id: Some(input.instance_id),
            resource_generation: Some(input.resource_generation),
            action: audit_action.to_string(),
            policy_id: input.policy_id,
            threshold_evidence: Some(evidence),
            before_state: None,
            after_state: Some(json!({
                "countdown_id": rec.id.0,
                "status": status_str,
                "trigger_path": trigger_str,
            })),
            request_id: input.request_id,
            aws_request_id: None,
            job_id: None,
            attempt_count: 1,
            duration_ms: None,
            outcome: AuditOutcome::Intent,
            error_code: None,
        };
        C07Repo::append_audit_in_tx(&mut tx, &entry).await?;
        tx.commit().await.map_err(|e| map_db_err("commit", e))?;
        Ok(CreateCountdownOutcome::Created(rec))
    }

    /// Record verifiable pre-notice acceptance receipt and advance `PendingPreNotice -> CountdownWaiting` (`AD-06`).
    pub async fn record_pre_notice_receipt_and_start_countdown(
        &self,
        principal: &AuthPrincipal,
        input: RecordPreNoticeReceiptInput,
    ) -> CoreResult<DestructionCountdownRecord> {
        if input.notice_receipt_id.trim().is_empty() {
            return Err(CoreError::new(
                ErrorCode::ValidationError,
                "notice_receipt_id must not be empty",
            ));
        }

        let mut tx = begin_tx_for_principal(self, principal).await?;
        let cur = sqlx::query(
            "SELECT status, evidence_payload, version
             FROM destruction_countdowns
             WHERE id = $1
             FOR UPDATE",
        )
        .bind(input.countdown_id.0)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| map_db_err("record_pre_notice_receipt select", e))?
        .ok_or_else(|| CoreError::new(ErrorCode::NotFound, "Destruction countdown not found"))?;

        let cur_status: String = cur
            .try_get("status")
            .map_err(|e| map_db_err("cur status", e))?;
        let cur_ver: i64 = cur
            .try_get("version")
            .map_err(|e| map_db_err("cur version", e))?;
        if cur_status != "pending_pre_notice" || cur_ver != input.expected_version {
            return Err(CoreError::new(
                ErrorCode::ResourceConflict,
                format!(
                    "cannot record pre-notice receipt (status={cur_status}, version={cur_ver}, expected={})",
                    input.expected_version
                ),
            ));
        }

        let mut evidence: Value = cur
            .try_get("evidence_payload")
            .map_err(|e| map_db_err("cur evidence_payload", e))?;
        merge_json_patch(
            &mut evidence,
            Some(json!({
                "notice_channel_id": input.channel_id.map(|u| u.to_string()),
                "notice_outbox_id": input.outbox_id.map(|u| u.to_string()),
                "notice_receipt_id": input.notice_receipt_id,
                "notice_accepted_at": input.accepted_at,
            })),
        );

        let update_sql = format!(
            "UPDATE destruction_countdowns
             SET status = 'countdown_waiting',
                 notice_accepted = true,
                 notice_receipt_id = $2,
                 notice_sent_at = COALESCE(notice_sent_at, $3),
                 notice_accepted_at = $3,
                 countdown_started_at = $3,
                 scheduled_destroy_at = $4,
                 evidence_payload = $5,
                 version = version + 1,
                 updated_at = $3
             WHERE id = $1 AND status = 'pending_pre_notice' AND version = $6
             RETURNING {COUNTDOWN_COLS}"
        );
        let row = sqlx::query(sqlx::AssertSqlSafe(update_sql))
            .bind(input.countdown_id.0)
            .bind(input.notice_receipt_id.trim())
            .bind(input.accepted_at)
            .bind(input.scheduled_destroy_at)
            .bind(&evidence)
            .bind(input.expected_version)
            .fetch_optional(&mut *tx)
            .await
            .map_err(|e| map_db_err("record_pre_notice_receipt update", e))?
            .ok_or_else(|| {
                CoreError::new(
                    ErrorCode::ResourceConflict,
                    "pre-notice receipt CAS update lost race",
                )
            })?;
        let rec = row_to_countdown(&row)?;

        let entry = AuditLogEntry {
            occurred_at: input.accepted_at,
            actor_user_id: actor_user_id_for(principal),
            beneficiary_user_id: Some(rec.tenant_user_id),
            auth_identity_type: principal.identity_type,
            source_ip: None,
            entry_point: entry_point_for(principal.identity_type),
            cloud_account_id: Some(rec.cloud_account_id),
            region: None,
            instance_id: Some(rec.instance_id),
            resource_generation: Some(rec.resource_generation),
            action: "auto_destroy.pre_notice_accepted_countdown_started".to_string(),
            policy_id: rec.policy_id,
            threshold_evidence: None,
            before_state: Some(
                json!({ "status": "pending_pre_notice", "version": input.expected_version }),
            ),
            after_state: Some(json!({
                "status": "countdown_waiting",
                "version": rec.version,
                "notice_receipt_id": rec.notice_receipt_id,
                "scheduled_destroy_at": rec.scheduled_destroy_at,
            })),
            request_id: input.request_id,
            aws_request_id: None,
            job_id: None,
            attempt_count: 1,
            duration_ms: None,
            outcome: AuditOutcome::Succeeded,
            error_code: None,
        };
        C07Repo::append_audit_in_tx(&mut tx, &entry).await?;
        tx.commit().await.map_err(|e| map_db_err("commit", e))?;
        Ok(rec)
    }

    pub async fn list_countdowns(
        &self,
        principal: &AuthPrincipal,
        filter: &DestructionCountdownFilter,
        sort_by: DestructionCountdownSort,
        page_req: &PageRequest,
    ) -> CoreResult<(Vec<DestructionCountdownRecord>, PaginationMeta)> {
        let limit = page_req.limit.clamp(1, 200);
        let limit_i64 = i64::from(limit);
        let offset = decode_offset_cursor(page_req.cursor.as_deref())?;
        let dir = match page_req.sort_dir.unwrap_or(SortDir::Asc) {
            SortDir::Asc => "ASC",
            SortDir::Desc => "DESC",
        };
        let order_expr = match sort_by {
            DestructionCountdownSort::ExecuteAfter => "COALESCE(scheduled_destroy_at, created_at)",
            DestructionCountdownSort::CreatedAt => "created_at",
        };
        let status_filter = filter.status.map(destruction_state_to_db);
        let trigger_filter = filter.trigger_path.map(trigger_path_to_db);

        let mut tx = begin_tx_for_principal(self, principal).await?;
        let sql = format!(
            "SELECT {COUNTDOWN_COLS}
             FROM destruction_countdowns
             WHERE ($1::uuid IS NULL OR instance_id = $1)
               AND ($2::text IS NULL OR status = $2)
               AND ($3::text IS NULL OR trigger_path = $3)
               AND (NOT $4::boolean OR status NOT IN ('completed', 'cancelled', 'snapshot_failed_aborted'))
             ORDER BY {order_expr} {dir}, id {dir}
             LIMIT $5 OFFSET $6"
        );
        let rows = sqlx::query(sqlx::AssertSqlSafe(sql))
            .bind(filter.instance_id.map(|i| i.0))
            .bind(status_filter)
            .bind(trigger_filter)
            .bind(filter.active_only)
            .bind(limit_i64 + 1)
            .bind(offset as i64)
            .fetch_all(&mut *tx)
            .await
            .map_err(|e| map_db_err("list_countdowns", e))?;

        let has_more = rows.len() as i64 > limit_i64;
        let slice = if has_more {
            &rows[..limit_i64 as usize]
        } else {
            &rows[..]
        };
        let mut items = Vec::with_capacity(slice.len());
        for row in slice {
            items.push(row_to_countdown(row)?);
        }
        tx.commit().await.map_err(|e| map_db_err("commit", e))?;

        let next_cursor = if has_more {
            Some(encode_offset_cursor(offset + items.len() as u64))
        } else {
            None
        };
        let meta = PaginationMeta {
            limit,
            next_cursor,
            has_more,
            total_count: None,
            sort_by: match sort_by {
                DestructionCountdownSort::ExecuteAfter => "execute_after".to_string(),
                DestructionCountdownSort::CreatedAt => "created_at".to_string(),
            },
            sort_dir: page_req.sort_dir.unwrap_or(SortDir::Asc),
        };
        Ok((items, meta))
    }

    pub async fn get_countdown(
        &self,
        principal: &AuthPrincipal,
        countdown_id: DestructionCountdownId,
    ) -> CoreResult<Option<DestructionCountdownRecord>> {
        let mut tx = begin_tx_for_principal(self, principal).await?;
        let sql = format!("SELECT {COUNTDOWN_COLS} FROM destruction_countdowns WHERE id = $1");
        let row = sqlx::query(sqlx::AssertSqlSafe(sql))
            .bind(countdown_id.0)
            .fetch_optional(&mut *tx)
            .await
            .map_err(|e| map_db_err("get_countdown", e))?;
        tx.commit().await.map_err(|e| map_db_err("commit", e))?;
        row.as_ref().map(row_to_countdown).transpose()
    }

    pub async fn get_countdown_system(
        &self,
        countdown_id: DestructionCountdownId,
    ) -> CoreResult<Option<DestructionCountdownRecord>> {
        let mut tx = begin_worker_tx(self.system_pool()).await?;
        let sql = format!("SELECT {COUNTDOWN_COLS} FROM destruction_countdowns WHERE id = $1");
        let row = sqlx::query(sqlx::AssertSqlSafe(sql))
            .bind(countdown_id.0)
            .fetch_optional(&mut *tx)
            .await
            .map_err(|e| map_db_err("get_countdown_system", e))?;
        tx.commit().await.map_err(|e| map_db_err("commit", e))?;
        row.as_ref().map(row_to_countdown).transpose()
    }

    /// Atomic CAS cancellation (`AD-09`): rejects `409 Conflict` once `committing` or `unknown_outcome_reconciling`
    /// (or any post-intent/terminal state) is reached, suppresses event re-entry, and invalidates stale queued destroy jobs.
    #[allow(clippy::too_many_arguments)]
    pub async fn cancel_countdown(
        &self,
        principal: &AuthPrincipal,
        countdown_id: DestructionCountdownId,
        expected_version: Option<i64>,
        reason: &str,
        source_ip: Option<IpAddr>,
        request_id: Option<String>,
        now: DateTime<Utc>,
    ) -> CoreResult<DestructionCountdownRecord> {
        if principal.role.is_readonly() {
            return Err(CoreError::new(
                ErrorCode::Forbidden,
                "readonly principal cannot cancel destruction countdowns",
            ));
        }

        let mut tx = begin_tx_for_principal(self, principal).await?;
        let cur_sql = format!(
            "SELECT {COUNTDOWN_COLS}
             FROM destruction_countdowns
             WHERE id = $1
             FOR UPDATE"
        );
        let cur_row = sqlx::query(sqlx::AssertSqlSafe(cur_sql))
            .bind(countdown_id.0)
            .fetch_optional(&mut *tx)
            .await
            .map_err(|e| map_db_err("cancel_countdown select", e))?
            .ok_or_else(|| {
                CoreError::new(ErrorCode::NotFound, "Destruction countdown not found")
            })?;
        let cur = row_to_countdown(&cur_row)?;

        if matches!(
            cur.status,
            DestructionState::Committing
                | DestructionState::DeletingCloud
                | DestructionState::CleaningUpDependents
                | DestructionState::Completed
                | DestructionState::UnknownOutcomeReconciling
        ) {
            return Err(CoreError::new(
                ErrorCode::ResourceConflict,
                "destruction is already committing or unknown_outcome_reconciling; verify cloud outcome before taking action",
            ));
        }
        if matches!(
            cur.status,
            DestructionState::Cancelled | DestructionState::SnapshotFailedAborted
        ) {
            return Err(CoreError::new(
                ErrorCode::ResourceConflict,
                format!(
                    "destruction countdown is already terminal ({})",
                    destruction_state_to_db(cur.status)
                ),
            ));
        }
        if let Some(exp) = expected_version {
            if cur.version != exp {
                return Err(CoreError::new(
                    ErrorCode::ResourceConflict,
                    format!(
                        "destruction countdown version conflict (current={}, expected={exp})",
                        cur.version
                    ),
                ));
            }
        }

        let cancel_reason = if reason.trim().is_empty() {
            "cancelled_by_user".to_string()
        } else {
            reason.trim().to_string()
        };

        let mut evidence = cur.evidence_payload.clone();
        merge_json_patch(
            &mut evidence,
            Some(json!({
                "cancelled_event_suppressed": true,
                "cancelled_from_status": destruction_state_to_db(cur.status),
                "cancelled_at": now,
                "cancel_reason": cancel_reason,
            })),
        );

        let upd_sql = format!(
            "UPDATE destruction_countdowns
             SET status = 'cancelled',
                 cancelled_at = $2,
                 cancelled_by_user_id = $3,
                 cancel_reason = $4,
                 evidence_payload = $5,
                 version = version + 1,
                 updated_at = $2
             WHERE id = $1
               AND version = $6
               AND status IN ('pending_pre_notice', 'countdown_waiting', 'pre_commit_verifying', 'snapshotting_prereq', 'waiting_manual_verification')
             RETURNING {COUNTDOWN_COLS}"
        );
        let updated_row = sqlx::query(sqlx::AssertSqlSafe(upd_sql))
            .bind(countdown_id.0)
            .bind(now)
            .bind(principal.user_id.0)
            .bind(&cancel_reason)
            .bind(&evidence)
            .bind(cur.version)
            .fetch_optional(&mut *tx)
            .await
            .map_err(|e| map_db_err("cancel_countdown update", e))?
            .ok_or_else(|| {
                CoreError::new(
                    ErrorCode::ResourceConflict,
                    "destruction countdown cancel lost optimistic CAS race",
                )
            })?;
        let updated = row_to_countdown(&updated_row)?;

        let invalidated_jobs = cancel_stale_destroy_jobs_in_tx(
            &mut tx,
            updated.instance_id,
            updated.id,
            updated.policy_id,
            &format!("countdown cancelled: {cancel_reason}"),
            now,
        )
        .await?;

        let entry = AuditLogEntry {
            occurred_at: now,
            actor_user_id: actor_user_id_for(principal),
            beneficiary_user_id: Some(updated.tenant_user_id),
            auth_identity_type: principal.identity_type,
            source_ip,
            entry_point: entry_point_for(principal.identity_type),
            cloud_account_id: Some(updated.cloud_account_id),
            region: None,
            instance_id: Some(updated.instance_id),
            resource_generation: Some(updated.resource_generation),
            action: "auto_destroy.cancelled_in_countdown".to_string(),
            policy_id: updated.policy_id,
            threshold_evidence: None,
            before_state: Some(json!({
                "status": destruction_state_to_db(cur.status),
                "version": cur.version,
            })),
            after_state: Some(json!({
                "status": "cancelled",
                "version": updated.version,
                "invalidated_jobs": invalidated_jobs,
                "reason": cancel_reason,
            })),
            request_id,
            aws_request_id: None,
            job_id: None,
            attempt_count: 1,
            duration_ms: None,
            outcome: AuditOutcome::Cancelled,
            error_code: None,
        };
        C07Repo::append_audit_in_tx(&mut tx, &entry).await?;
        tx.commit().await.map_err(|e| map_db_err("commit", e))?;
        Ok(updated)
    }

    /// Atomic CAS extension (`AD-08`): extends `scheduled_destroy_at` while in `CountdownWaiting`
    /// and invalidates any stale queued destroy jobs for the previous deadline.
    #[allow(clippy::too_many_arguments)]
    pub async fn extend_countdown(
        &self,
        principal: &AuthPrincipal,
        countdown_id: DestructionCountdownId,
        expected_version: i64,
        extend_minutes: i64,
        reason: Option<&str>,
        source_ip: Option<IpAddr>,
        request_id: Option<String>,
        now: DateTime<Utc>,
    ) -> CoreResult<DestructionCountdownRecord> {
        if principal.role.is_readonly() {
            return Err(CoreError::new(
                ErrorCode::Forbidden,
                "readonly principal cannot extend destruction countdowns",
            ));
        }
        if !(MIN_COUNTDOWN_EXTEND_MINUTES..=MAX_COUNTDOWN_EXTEND_MINUTES).contains(&extend_minutes)
        {
            return Err(CoreError::new(
                ErrorCode::ValidationError,
                format!(
                    "extend_minutes must be between {MIN_COUNTDOWN_EXTEND_MINUTES} and {MAX_COUNTDOWN_EXTEND_MINUTES}"
                ),
            ));
        }

        let mut tx = begin_tx_for_principal(self, principal).await?;
        let cur_sql = format!(
            "SELECT {COUNTDOWN_COLS}
             FROM destruction_countdowns
             WHERE id = $1
             FOR UPDATE"
        );
        let cur_row = sqlx::query(sqlx::AssertSqlSafe(cur_sql))
            .bind(countdown_id.0)
            .fetch_optional(&mut *tx)
            .await
            .map_err(|e| map_db_err("extend_countdown select", e))?
            .ok_or_else(|| {
                CoreError::new(ErrorCode::NotFound, "Destruction countdown not found")
            })?;
        let cur = row_to_countdown(&cur_row)?;

        if cur.status != DestructionState::CountdownWaiting {
            return Err(CoreError::new(
                ErrorCode::ResourceConflict,
                format!(
                    "cannot extend destruction countdown in status '{}'",
                    destruction_state_to_db(cur.status)
                ),
            ));
        }
        if cur.version != expected_version {
            return Err(CoreError::new(
                ErrorCode::ResourceConflict,
                format!(
                    "destruction countdown version conflict (current={}, expected={expected_version})",
                    cur.version
                ),
            ));
        }

        let base_deadline = cur.scheduled_destroy_at.unwrap_or(now).max(now);
        let new_deadline = base_deadline + ChronoDuration::minutes(extend_minutes);
        let total_from_start = cur
            .countdown_started_at
            .map(|start| (new_deadline - start).num_minutes())
            .unwrap_or(extend_minutes);
        if total_from_start > DEFAULT_MAX_TOTAL_EXTENSION_MINUTES {
            return Err(CoreError::new(
                ErrorCode::ValidationError,
                format!(
                    "total countdown extension exceeds maximum allowed ({DEFAULT_MAX_TOTAL_EXTENSION_MINUTES} minutes)"
                ),
            ));
        }

        let mut evidence = cur.evidence_payload.clone();
        merge_json_patch(
            &mut evidence,
            Some(json!({
                "last_extended_at": now,
                "last_extend_minutes": extend_minutes,
                "last_extend_reason": reason.map(str::trim).filter(|s| !s.is_empty()),
                "previous_scheduled_destroy_at": cur.scheduled_destroy_at,
                "new_scheduled_destroy_at": new_deadline,
            })),
        );

        let upd_sql = format!(
            "UPDATE destruction_countdowns
             SET scheduled_destroy_at = $2,
                 evidence_payload = $3,
                 version = version + 1,
                 updated_at = $4
             WHERE id = $1 AND status = 'countdown_waiting' AND version = $5
             RETURNING {COUNTDOWN_COLS}"
        );
        let updated_row = sqlx::query(sqlx::AssertSqlSafe(upd_sql))
            .bind(countdown_id.0)
            .bind(new_deadline)
            .bind(&evidence)
            .bind(now)
            .bind(expected_version)
            .fetch_optional(&mut *tx)
            .await
            .map_err(|e| map_db_err("extend_countdown update", e))?
            .ok_or_else(|| {
                CoreError::new(
                    ErrorCode::ResourceConflict,
                    "destruction countdown extend lost optimistic CAS race",
                )
            })?;
        let updated = row_to_countdown(&updated_row)?;

        let invalidated_jobs = cancel_stale_destroy_jobs_in_tx(
            &mut tx,
            updated.instance_id,
            updated.id,
            updated.policy_id,
            "countdown extended; stale queued destroy job invalidated",
            now,
        )
        .await?;

        let entry = AuditLogEntry {
            occurred_at: now,
            actor_user_id: actor_user_id_for(principal),
            beneficiary_user_id: Some(updated.tenant_user_id),
            auth_identity_type: principal.identity_type,
            source_ip,
            entry_point: entry_point_for(principal.identity_type),
            cloud_account_id: Some(updated.cloud_account_id),
            region: None,
            instance_id: Some(updated.instance_id),
            resource_generation: Some(updated.resource_generation),
            action: "auto_destroy.countdown_extended".to_string(),
            policy_id: updated.policy_id,
            threshold_evidence: None,
            before_state: Some(json!({
                "scheduled_destroy_at": cur.scheduled_destroy_at,
                "version": cur.version,
            })),
            after_state: Some(json!({
                "scheduled_destroy_at": updated.scheduled_destroy_at,
                "version": updated.version,
                "invalidated_jobs": invalidated_jobs,
            })),
            request_id,
            aws_request_id: None,
            job_id: None,
            attempt_count: 1,
            duration_ms: None,
            outcome: AuditOutcome::Succeeded,
            error_code: None,
        };
        C07Repo::append_audit_in_tx(&mut tx, &entry).await?;
        tx.commit().await.map_err(|e| map_db_err("commit", e))?;
        Ok(updated)
    }

    /// Claim due `countdown_waiting` records using `FOR UPDATE SKIP LOCKED` and transition to `PreCommitVerifying` (`AD-10`).
    pub async fn claim_due_countdowns(
        &self,
        now: DateTime<Utc>,
        limit: i64,
    ) -> CoreResult<Vec<DestructionCountdownRecord>> {
        let mut tx = begin_scheduler_tx(self.system_pool()).await?;
        let due_ids: Vec<Uuid> = sqlx::query_scalar(
            "SELECT id
             FROM destruction_countdowns
             WHERE status = 'countdown_waiting'
               AND scheduled_destroy_at IS NOT NULL
               AND scheduled_destroy_at <= $1
             ORDER BY scheduled_destroy_at ASC, id ASC
             FOR UPDATE SKIP LOCKED
             LIMIT $2",
        )
        .bind(now)
        .bind(limit.max(1))
        .fetch_all(&mut *tx)
        .await
        .map_err(|e| map_db_err("claim_due_countdowns select", e))?;

        if due_ids.is_empty() {
            tx.commit().await.map_err(|e| map_db_err("commit", e))?;
            return Ok(Vec::new());
        }

        let upd_sql = format!(
            "UPDATE destruction_countdowns
             SET status = 'pre_commit_verifying',
                 version = version + 1,
                 updated_at = $2
             WHERE id = ANY($1)
               AND status = 'countdown_waiting'
             RETURNING {COUNTDOWN_COLS}"
        );
        let rows = sqlx::query(sqlx::AssertSqlSafe(upd_sql))
            .bind(&due_ids)
            .bind(now)
            .fetch_all(&mut *tx)
            .await
            .map_err(|e| map_db_err("claim_due_countdowns update", e))?;

        let mut claimed = Vec::with_capacity(rows.len());
        for row in &rows {
            let rec = row_to_countdown(row)?;
            let entry = AuditLogEntry {
                occurred_at: now,
                actor_user_id: None,
                beneficiary_user_id: Some(rec.tenant_user_id),
                auth_identity_type: AuthIdentityType::Scheduler,
                source_ip: None,
                entry_point: AuditEntryPoint::Scheduler,
                cloud_account_id: Some(rec.cloud_account_id),
                region: None,
                instance_id: Some(rec.instance_id),
                resource_generation: Some(rec.resource_generation),
                action: "auto_destroy.countdown_elapsed_verifying".to_string(),
                policy_id: rec.policy_id,
                threshold_evidence: None,
                before_state: Some(json!({ "status": "countdown_waiting" })),
                after_state: Some(
                    json!({ "status": "pre_commit_verifying", "version": rec.version }),
                ),
                request_id: None,
                aws_request_id: None,
                job_id: None,
                attempt_count: 1,
                duration_ms: None,
                outcome: AuditOutcome::Intent,
                error_code: None,
            };
            C07Repo::append_audit_in_tx(&mut tx, &entry).await?;
            claimed.push(rec);
        }
        tx.commit().await.map_err(|e| map_db_err("commit", e))?;
        Ok(claimed)
    }

    /// Claim a single countdown (`CountdownWaiting` -> `PreCommitVerifying`) with optional CAS `expected_version`.
    pub async fn claim_countdown_for_execution(
        &self,
        principal: &AuthPrincipal,
        countdown_id: DestructionCountdownId,
        expected_version: Option<i64>,
        now: DateTime<Utc>,
    ) -> CoreResult<DestructionCountdownRecord> {
        let mut tx = begin_tx_for_principal(self, principal).await?;
        let cur_sql = format!(
            "SELECT {COUNTDOWN_COLS}
             FROM destruction_countdowns
             WHERE id = $1
             FOR UPDATE"
        );
        let cur_row = sqlx::query(sqlx::AssertSqlSafe(cur_sql))
            .bind(countdown_id.0)
            .fetch_optional(&mut *tx)
            .await
            .map_err(|e| map_db_err("claim_countdown_for_execution select", e))?
            .ok_or_else(|| {
                CoreError::new(ErrorCode::NotFound, "Destruction countdown not found")
            })?;
        let cur = row_to_countdown(&cur_row)?;

        if let Some(exp) = expected_version {
            if cur.version != exp {
                return Err(CoreError::new(
                    ErrorCode::ResourceConflict,
                    format!(
                        "countdown version conflict (current={}, expected={exp})",
                        cur.version
                    ),
                ));
            }
        }

        if cur.status == DestructionState::PreCommitVerifying {
            tx.commit().await.map_err(|e| map_db_err("commit", e))?;
            return Ok(cur);
        }
        if cur.status != DestructionState::CountdownWaiting {
            return Err(CoreError::new(
                ErrorCode::ResourceConflict,
                format!(
                    "countdown cannot enter pre_commit_verifying from status '{}'",
                    destruction_state_to_db(cur.status)
                ),
            ));
        }

        let upd_sql = format!(
            "UPDATE destruction_countdowns
             SET status = 'pre_commit_verifying',
                 version = version + 1,
                 updated_at = $2
             WHERE id = $1 AND status = 'countdown_waiting' AND version = $3
             RETURNING {COUNTDOWN_COLS}"
        );
        let row = sqlx::query(sqlx::AssertSqlSafe(upd_sql))
            .bind(countdown_id.0)
            .bind(now)
            .bind(cur.version)
            .fetch_optional(&mut *tx)
            .await
            .map_err(|e| map_db_err("claim_countdown_for_execution update", e))?
            .ok_or_else(|| {
                CoreError::new(
                    ErrorCode::ResourceConflict,
                    "countdown execution claim lost optimistic CAS race",
                )
            })?;
        tx.commit().await.map_err(|e| map_db_err("commit", e))?;
        row_to_countdown(&row)
    }

    /// Generic optimistic CAS transition across all 12 `DestructionState`s with optional `audit_logs` emission.
    #[allow(clippy::too_many_arguments)]
    pub async fn transition_state_cas(
        &self,
        principal: &AuthPrincipal,
        countdown_id: DestructionCountdownId,
        from_states: &[DestructionState],
        to_state: DestructionState,
        expected_version: i64,
        evidence_patch: Option<Value>,
        cancel_reason: Option<&str>,
        audit_action: Option<&str>,
        audit_outcome: AuditOutcome,
        request_id: Option<String>,
        now: DateTime<Utc>,
    ) -> CoreResult<DestructionCountdownRecord> {
        let mut tx = begin_tx_for_principal(self, principal).await?;
        let from_strs: Vec<&str> = from_states
            .iter()
            .copied()
            .map(destruction_state_to_db)
            .collect();
        let to_str = destruction_state_to_db(to_state);

        let cur = sqlx::query(
            "SELECT status, evidence_payload, version
             FROM destruction_countdowns
             WHERE id = $1
             FOR UPDATE",
        )
        .bind(countdown_id.0)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| map_db_err("transition_state_cas select", e))?
        .ok_or_else(|| CoreError::new(ErrorCode::NotFound, "Destruction countdown not found"))?;

        let cur_status_raw: String = cur
            .try_get("status")
            .map_err(|e| map_db_err("cur status", e))?;
        let cur_ver: i64 = cur
            .try_get("version")
            .map_err(|e| map_db_err("cur version", e))?;

        if cur_ver != expected_version || !from_strs.contains(&cur_status_raw.as_str()) {
            return Err(CoreError::new(
                ErrorCode::ResourceConflict,
                format!(
                    "destruction state CAS failed (current status={cur_status_raw}, version={cur_ver}, expected={expected_version})"
                ),
            ));
        }

        let mut merged_evidence: Value = cur
            .try_get("evidence_payload")
            .map_err(|e| map_db_err("cur evidence_payload", e))?;
        merge_json_patch(&mut merged_evidence, evidence_patch);

        let set_final_verified = matches!(
            to_state,
            DestructionState::Committing
                | DestructionState::DeletingCloud
                | DestructionState::Completed
        );
        let set_cancelled = matches!(
            to_state,
            DestructionState::Cancelled | DestructionState::SnapshotFailedAborted
        );

        let upd_sql = format!(
            "UPDATE destruction_countdowns
             SET status = $2,
                 evidence_payload = $3,
                 final_verified_at = CASE WHEN $4 THEN COALESCE(final_verified_at, $5) ELSE final_verified_at END,
                 cancelled_at = CASE WHEN $6 THEN COALESCE(cancelled_at, $5) ELSE cancelled_at END,
                 cancel_reason = COALESCE($7, cancel_reason),
                 version = version + 1,
                 updated_at = $5
             WHERE id = $1 AND version = $8 AND status = ANY($9)
             RETURNING {COUNTDOWN_COLS}"
        );
        let updated_row = sqlx::query(sqlx::AssertSqlSafe(upd_sql))
            .bind(countdown_id.0)
            .bind(to_str)
            .bind(&merged_evidence)
            .bind(set_final_verified)
            .bind(now)
            .bind(set_cancelled)
            .bind(cancel_reason)
            .bind(expected_version)
            .bind(&from_strs)
            .fetch_optional(&mut *tx)
            .await
            .map_err(|e| map_db_err("transition_state_cas update", e))?
            .ok_or_else(|| {
                CoreError::new(
                    ErrorCode::ResourceConflict,
                    "destruction state transition lost optimistic CAS race",
                )
            })?;
        let updated = row_to_countdown(&updated_row)?;

        if let Some(action) = audit_action {
            let entry = AuditLogEntry {
                occurred_at: now,
                actor_user_id: actor_user_id_for(principal),
                beneficiary_user_id: Some(updated.tenant_user_id),
                auth_identity_type: principal.identity_type,
                source_ip: None,
                entry_point: entry_point_for(principal.identity_type),
                cloud_account_id: Some(updated.cloud_account_id),
                region: None,
                instance_id: Some(updated.instance_id),
                resource_generation: Some(updated.resource_generation),
                action: action.to_string(),
                policy_id: updated.policy_id,
                threshold_evidence: None,
                before_state: Some(json!({ "status": cur_status_raw, "version": cur_ver })),
                after_state: Some(json!({
                    "status": to_str,
                    "version": updated.version,
                    "cancel_reason": cancel_reason,
                })),
                request_id,
                aws_request_id: None,
                job_id: None,
                attempt_count: 1,
                duration_ms: None,
                outcome: audit_outcome,
                error_code: None,
            };
            C07Repo::append_audit_in_tx(&mut tx, &entry).await?;
        }

        tx.commit().await.map_err(|e| map_db_err("commit", e))?;
        Ok(updated)
    }

    /// Load complete DB gate context for an auto-destruction countdown (`worker` system scope).
    pub async fn load_destruction_gate_context(
        &self,
        countdown: &DestructionCountdownRecord,
        now: DateTime<Utc>,
    ) -> CoreResult<Option<DestructionGateContext>> {
        let mut tx = begin_worker_tx(self.system_pool()).await?;

        let inst_row = sqlx::query(
            "SELECT i.id, i.external_id, i.cloud_account_id, i.tenant_user_id, i.aws_account_id,
                    i.region, i.availability_zone, i.cloud_name, i.display_alias, i.arn,
                    i.resource_generation, i.cloud_created_at, i.platform, i.blueprint_id,
                    i.bundle_id, i.equivalence_group_key, i.power_state, i.lifecycle_state,
                    i.ownership_status, i.ip_address_type,
                    host(i.public_ipv4)::text AS public_ipv4,
                    host(i.private_ipv4)::text AS private_ipv4,
                    ARRAY(SELECT host(x)::text FROM unnest(i.ipv6_addresses) AS x) AS ipv6_addresses,
                    i.is_static_ip, i.static_ip_name, i.destroy_protected, i.monitoring_excluded,
                    i.auto_destroy_authorized, i.manual_lock, i.manual_lock_reason,
                    i.manual_lock_expires_at, i.circuit_breaker_locked, i.tags, i.version,
                    i.last_synced_at, i.deleted_at,
                    u.status AS owner_user_status,
                    u.role AS owner_role,
                    ca.is_enabled AS cloud_account_enabled,
                    COALESCE(uq.can_destroy, false) AS can_destroy_quota
             FROM instances i
             JOIN cloud_accounts ca ON ca.id = i.cloud_account_id
             LEFT JOIN users u ON u.id = i.tenant_user_id
             LEFT JOIN user_quotas uq ON uq.tenant_user_id = i.tenant_user_id
             WHERE i.id = $1",
        )
        .bind(countdown.instance_id.0)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| map_db_err("load_destruction_gate_context instance", e))?;

        let Some(inst_row) = inst_row else {
            tx.commit().await.map_err(|e| map_db_err("commit", e))?;
            return Ok(None);
        };
        let instance = row_to_instance_entity(&inst_row)?;
        let owner_user_status = inst_row
            .try_get::<Option<String>, _>("owner_user_status")
            .map_err(|e| map_db_err("owner_user_status", e))?
            .as_deref()
            .and_then(parse_user_status);
        let owner_role = inst_row
            .try_get::<Option<String>, _>("owner_role")
            .map_err(|e| map_db_err("owner_role", e))?
            .as_deref()
            .and_then(parse_role);
        let cloud_account_enabled: bool = inst_row
            .try_get("cloud_account_enabled")
            .map_err(|e| map_db_err("cloud_account_enabled", e))?;
        let can_destroy_quota: bool = inst_row
            .try_get("can_destroy_quota")
            .map_err(|e| map_db_err("can_destroy_quota", e))?;

        let cred_row = sqlx::query(
            "SELECT id, credential_version
             FROM cloud_credential_bindings
             WHERE cloud_account_id = $1
               AND status = 'active'
               AND deleted_at IS NULL
             ORDER BY created_at DESC
             LIMIT 1",
        )
        .bind(instance.cloud_account_id.0)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| map_db_err("load_destruction_gate_context cred", e))?;
        let (cloud_credential_id, cloud_credential_version) = match cred_row {
            Some(r) => (
                Some(CredentialId(
                    r.try_get("id").map_err(|e| map_db_err("cred id", e))?,
                )),
                Some(
                    r.try_get::<i64, _>("credential_version")
                        .map_err(|e| map_db_err("cred ver", e))?,
                ),
            ),
            None => (None, None),
        };

        let lock_rows = sqlx::query(
            "SELECT id, tenant_user_id, cloud_account_id, instance_id, lock_type,
                    reason, expires_at, released_at, created_by, created_at, updated_at
             FROM maintenance_locks
             WHERE instance_id = $1
               AND released_at IS NULL
               AND (expires_at IS NULL OR expires_at > $2)
             ORDER BY created_at DESC, id DESC",
        )
        .bind(instance.id.0)
        .bind(now)
        .fetch_all(&mut *tx)
        .await
        .map_err(|e| map_db_err("load_destruction_gate_context locks", e))?;
        let active_maintenance_locks: Vec<MaintenanceLockEntity> = lock_rows
            .iter()
            .map(row_to_maintenance_lock)
            .collect::<CoreResult<Vec<_>>>()?;

        let has_unknown_job: bool = sqlx::query_scalar(
            "SELECT EXISTS(
                SELECT 1 FROM jobs
                WHERE instance_id = $1 AND status = 'unknown_outcome'
             )",
        )
        .bind(instance.id.0)
        .fetch_one(&mut *tx)
        .await
        .map_err(|e| map_db_err("load_destruction_gate_context unknown_job", e))?;

        let has_enabled_critical_channel: bool = if let Some(uid) = instance.tenant_user_id {
            sqlx::query_scalar(
                "SELECT EXISTS(
                    SELECT 1 FROM notification_channels c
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
                      )
                 )",
            )
            .bind(uid.0)
            .fetch_one(&mut *tx)
            .await
            .map_err(|e| map_db_err("load_destruction_gate_context critical channel", e))?
        } else {
            false
        };

        let mut traffic_rule_enabled = None;
        let mut traffic_rule_version = None;
        let mut traffic_scope_type = None;
        let mut pool_grant_authorized = false;
        let mut schedule_is_paused = None;
        let mut schedule_version = None;
        let mut schedule_expires_at = None;

        if let Some(policy_id) = countdown.policy_id {
            if matches!(
                countdown.trigger_path,
                DestructionTriggerPath::TrafficThreshold | DestructionTriggerPath::PostStopDelay
            ) {
                if let Some(rule_row) = sqlx::query(
                    "SELECT enabled, policy_version, scope_type
                     FROM traffic_rules
                     WHERE id = $1",
                )
                .bind(policy_id)
                .fetch_optional(&mut *tx)
                .await
                .map_err(|e| map_db_err("load_destruction_gate_context traffic_rule", e))?
                {
                    let enabled: bool = rule_row
                        .try_get("enabled")
                        .map_err(|e| map_db_err("rule enabled", e))?;
                    let ver: i64 = rule_row
                        .try_get("policy_version")
                        .map_err(|e| map_db_err("rule policy_version", e))?;
                    let scope_raw: String = rule_row
                        .try_get("scope_type")
                        .map_err(|e| map_db_err("rule scope_type", e))?;
                    traffic_rule_enabled = Some(enabled);
                    traffic_rule_version = Some(ver);
                    traffic_scope_type = parse_scope_type(&scope_raw);

                    if traffic_scope_type == Some(TrafficScopeType::SharedPool) {
                        pool_grant_authorized = sqlx::query_scalar(
                            "SELECT COALESCE(
                                (SELECT authorized
                                 FROM traffic_pool_auto_destroy_grants
                                 WHERE traffic_rule_id = $1
                                   AND instance_id = $2
                                   AND resource_generation = $3
                                   AND revoked_at IS NULL),
                                false
                             )",
                        )
                        .bind(policy_id)
                        .bind(instance.id.0)
                        .bind(instance.resource_generation)
                        .fetch_one(&mut *tx)
                        .await
                        .map_err(|e| map_db_err("load_destruction_gate_context pool_grant", e))?;
                    }
                }
            } else if countdown.trigger_path == DestructionTriggerPath::PureExpiry {
                if let Some(sched_row) = sqlx::query(
                    "SELECT is_paused, schedule_version, expires_at
                     FROM automation_schedules
                     WHERE id = $1",
                )
                .bind(policy_id)
                .fetch_optional(&mut *tx)
                .await
                .map_err(|e| map_db_err("load_destruction_gate_context schedule", e))?
                {
                    schedule_is_paused = Some(
                        sched_row
                            .try_get("is_paused")
                            .map_err(|e| map_db_err("sched is_paused", e))?,
                    );
                    schedule_version = Some(
                        sched_row
                            .try_get("schedule_version")
                            .map_err(|e| map_db_err("sched schedule_version", e))?,
                    );
                    schedule_expires_at = sched_row
                        .try_get("expires_at")
                        .map_err(|e| map_db_err("sched expires_at", e))?;
                }
            }
        }

        tx.commit().await.map_err(|e| map_db_err("commit", e))?;
        Ok(Some(DestructionGateContext {
            instance,
            owner_user_status,
            owner_role,
            cloud_account_enabled,
            cloud_credential_id,
            cloud_credential_version,
            can_destroy_quota,
            active_maintenance_locks,
            has_unknown_job,
            has_enabled_critical_channel,
            traffic_rule_enabled,
            traffic_rule_version,
            traffic_scope_type,
            pool_grant_authorized,
            schedule_is_paused,
            schedule_version,
            schedule_expires_at,
        }))
    }

    /// Inspect `traffic_shared_pool_ledger` completeness & `is_quota_known` via `D08Repo` (`NET-02`).
    pub async fn get_pool_ledger_completeness(
        &self,
        cloud_account_id: AccountId,
        region: &str,
        equivalence_group_key: &str,
        billing_period_month: NaiveDate,
    ) -> CoreResult<Option<(String, bool)>> {
        let d08 = crate::repos::d08::D08Repo::with_system_pool(
            self.pool.clone(),
            self.system_pool().clone(),
        );
        let row = d08
            .get_shared_pool_by_key_system(
                cloud_account_id,
                region,
                equivalence_group_key,
                billing_period_month,
            )
            .await?;
        Ok(row.map(|r| {
            let comp = if r.ledger.unverified_bytes > 0 && r.completeness == "complete" {
                "estimated".to_string()
            } else {
                r.completeness
            };
            (comp, r.ledger.is_quota_known)
        }))
    }

    /// Check if at least one enabled critical notification channel exists for the user (`EMERGENCY_CHANNEL_MISSING` guard).
    pub async fn has_enabled_critical_channel(&self, owner_user_id: UserId) -> CoreResult<bool> {
        let mut tx = begin_worker_tx(self.system_pool()).await?;
        let ok: bool = sqlx::query_scalar(
            "SELECT EXISTS(
                SELECT 1 FROM notification_channels c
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
                  )
             )",
        )
        .bind(owner_user_id.0)
        .fetch_one(&mut *tx)
        .await
        .map_err(|e| map_db_err("has_enabled_critical_channel", e))?;
        tx.commit().await.map_err(|e| map_db_err("commit", e))?;
        Ok(ok)
    }

    /// List outbox items matching an event_id (`notification_outbox` worker read for pre-notice receipt verification).
    pub async fn list_outbox_by_event_uuid(
        &self,
        event_uuid: Uuid,
    ) -> CoreResult<Vec<(Uuid, Uuid, String, Option<String>, Option<DateTime<Utc>>)>> {
        let mut tx = begin_worker_tx(self.system_pool()).await?;
        let rows = sqlx::query(
            "SELECT id, channel_id, status, provider_receipt_id, sent_at
             FROM notification_outbox
             WHERE event_id = $1
             ORDER BY created_at ASC, id ASC",
        )
        .bind(event_uuid)
        .fetch_all(&mut *tx)
        .await
        .map_err(|e| map_db_err("list_outbox_by_event_uuid", e))?;
        tx.commit().await.map_err(|e| map_db_err("commit", e))?;

        let mut out = Vec::with_capacity(rows.len());
        for r in rows {
            out.push((
                r.try_get("id").map_err(|e| map_db_err("ob id", e))?,
                r.try_get("channel_id")
                    .map_err(|e| map_db_err("ob channel_id", e))?,
                r.try_get("status")
                    .map_err(|e| map_db_err("ob status", e))?,
                r.try_get("provider_receipt_id")
                    .map_err(|e| map_db_err("ob provider_receipt_id", e))?,
                r.try_get("sent_at")
                    .map_err(|e| map_db_err("ob sent_at", e))?,
            ));
        }
        Ok(out)
    }
}
