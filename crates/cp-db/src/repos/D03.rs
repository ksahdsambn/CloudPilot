//! Task D03: Destruction prechecks, dependency checks, maintenance lock & protection queries,
//! `DestructionState` transitions, tombstoning, unmonitoring, and dependent cleanup repository (`CF-03`, `TRF-03`, `VM-03`).

use crate::db::{begin_rls_tx, begin_worker_tx, DbContext};
use crate::repos::c07::C07Repo;
use async_trait::async_trait;
use chrono::{DateTime, Duration as ChronoDuration, Utc};
use cp_core::{
    AccountId, AuditEntryPoint, AuditLogEntry, AuditOutcome, AuthIdentityType, AuthPrincipal,
    AwsAccountId, CoreError, CoreResult, CredentialId, DestructionCountdownId, DestructionState,
    DestructionTriggerPath, DiskId, DnsBindingId, DnsBindingStatus, DnsProviderId, DnsRecordMode,
    ErrorCode, InstanceEntity, InstanceId, InstanceLifecycleState, InstancePlatform,
    InstancePowerState, InstanceRepo, IpAddressType, MaintenanceLockEntity, MaintenanceLockId,
    MaintenanceLockKind, MaintenanceLockRepo, OwnershipStatus, PageRequest, PaginationMeta,
    SnapshotId, SortDir, StaticIpId, UserId,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sqlx::{postgres::PgRow, PgPool, Postgres, Row, Transaction};
use std::collections::BTreeMap;
use std::net::IpAddr;
use uuid::Uuid;

#[derive(Clone, Debug)]
pub struct D03Repo {
    pool: PgPool,
    system_pool: Option<PgPool>,
}

impl D03Repo {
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
    pub fn system_pool(&self) -> Option<&PgPool> {
        self.system_pool.as_ref()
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
    repo: &'a D03Repo,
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

#[must_use]
pub fn destruction_state_to_db(state: DestructionState) -> &'static str {
    match state {
        DestructionState::PendingPreNotice => "pending_pre_notice",
        DestructionState::CountdownWaiting => "countdown_waiting",
        DestructionState::PreCommitVerifying => "pre_commit_verifying",
        DestructionState::SnapshottingPrereq => "snapshotting_prereq",
        DestructionState::Committing => "committing",
        DestructionState::DeletingCloud => "deleting_cloud",
        DestructionState::CleaningUpDependents => "cleaning_up_dependents",
        DestructionState::Completed => "completed",
        DestructionState::Cancelled => "cancelled",
        DestructionState::SnapshotFailedAborted => "snapshot_failed_aborted",
        DestructionState::WaitingManualVerification => "waiting_manual_verification",
        DestructionState::UnknownOutcomeReconciling => "unknown_outcome_reconciling",
    }
}

pub fn destruction_state_from_db(raw: &str) -> CoreResult<DestructionState> {
    match raw {
        "pending_pre_notice" => Ok(DestructionState::PendingPreNotice),
        "countdown_waiting" => Ok(DestructionState::CountdownWaiting),
        "pre_commit_verifying" => Ok(DestructionState::PreCommitVerifying),
        "snapshotting_prereq" => Ok(DestructionState::SnapshottingPrereq),
        "committing" => Ok(DestructionState::Committing),
        "deleting_cloud" => Ok(DestructionState::DeletingCloud),
        "cleaning_up_dependents" => Ok(DestructionState::CleaningUpDependents),
        "completed" => Ok(DestructionState::Completed),
        "cancelled" => Ok(DestructionState::Cancelled),
        "snapshot_failed_aborted" => Ok(DestructionState::SnapshotFailedAborted),
        "waiting_manual_verification" => Ok(DestructionState::WaitingManualVerification),
        "unknown_outcome_reconciling" => Ok(DestructionState::UnknownOutcomeReconciling),
        other => Err(CoreError::new(
            ErrorCode::DatabaseError,
            format!("unknown destruction_countdowns.status '{other}'"),
        )),
    }
}

#[must_use]
pub fn trigger_path_to_db(path: DestructionTriggerPath) -> &'static str {
    match path {
        DestructionTriggerPath::TrafficThreshold => "traffic_threshold",
        DestructionTriggerPath::PostStopDelay => "post_stop_delay",
        DestructionTriggerPath::PureExpiry => "pure_expiry",
    }
}

pub fn trigger_path_from_db(raw: &str) -> CoreResult<DestructionTriggerPath> {
    match raw {
        "traffic_threshold" => Ok(DestructionTriggerPath::TrafficThreshold),
        "post_stop_delay" => Ok(DestructionTriggerPath::PostStopDelay),
        "pure_expiry" => Ok(DestructionTriggerPath::PureExpiry),
        other => Err(CoreError::new(
            ErrorCode::DatabaseError,
            format!("unknown destruction_countdowns.trigger_path '{other}'"),
        )),
    }
}

fn parse_platform(raw: &str) -> CoreResult<InstancePlatform> {
    match raw {
        "linux" => Ok(InstancePlatform::Linux),
        "windows" => Ok(InstancePlatform::Windows),
        other => Err(CoreError::new(
            ErrorCode::DatabaseError,
            format!("unknown instances.platform '{other}'"),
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
            format!("unknown instances.power_state '{other}'"),
        )),
    }
}

fn parse_lifecycle_state(raw: &str) -> CoreResult<InstanceLifecycleState> {
    match raw {
        "creating" => Ok(InstanceLifecycleState::Creating),
        "active" => Ok(InstanceLifecycleState::Active),
        "unmonitored" => Ok(InstanceLifecycleState::Unmonitored),
        "suspected_missing" => Ok(InstanceLifecycleState::SuspectedMissing),
        "archived_missing" => Ok(InstanceLifecycleState::ArchivedMissing),
        "deleting" => Ok(InstanceLifecycleState::Deleting),
        "deleted" => Ok(InstanceLifecycleState::Deleted),
        "transferring" => Ok(InstanceLifecycleState::Transferring),
        other => Err(CoreError::new(
            ErrorCode::DatabaseError,
            format!("unknown instances.lifecycle_state '{other}'"),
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
            format!("unknown instances.ownership_status '{other}'"),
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
            format!("unknown instances.ip_address_type '{other}'"),
        )),
    }
}

fn parse_lock_kind(raw: &str) -> CoreResult<MaintenanceLockKind> {
    match raw {
        "manual_stop" => Ok(MaintenanceLockKind::ManualStop),
        "maintenance" => Ok(MaintenanceLockKind::Maintenance),
        other => Err(CoreError::new(
            ErrorCode::DatabaseError,
            format!("unknown maintenance_locks.lock_type '{other}'"),
        )),
    }
}

fn parse_dns_record_mode(raw: &str) -> CoreResult<DnsRecordMode> {
    match raw {
        "a_only" => Ok(DnsRecordMode::AOnly),
        "aaaa_only" => Ok(DnsRecordMode::AaaaOnly),
        "dualstack" => Ok(DnsRecordMode::Dualstack),
        other => Err(CoreError::new(
            ErrorCode::DatabaseError,
            format!("unknown dns_bindings.record_mode '{other}'"),
        )),
    }
}

fn parse_dns_binding_status(raw: &str) -> CoreResult<DnsBindingStatus> {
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
            format!("unknown dns_bindings.status '{other}'"),
        )),
    }
}

macro_rules! inst_cols {
    () => {
        "
    id, external_id, cloud_account_id, tenant_user_id, aws_account_id,
    region, availability_zone, cloud_name, display_alias, arn,
    resource_generation, cloud_created_at, platform, blueprint_id, bundle_id,
    equivalence_group_key, power_state, lifecycle_state, ownership_status,
    ip_address_type,
    host(public_ipv4)::text AS public_ipv4,
    host(private_ipv4)::text AS private_ipv4,
    ARRAY(SELECT host(x)::text FROM unnest(ipv6_addresses) AS x) AS ipv6_addresses,
    is_static_ip, static_ip_name, destroy_protected, monitoring_excluded,
    auto_destroy_authorized, manual_lock, manual_lock_reason,
    manual_lock_expires_at, circuit_breaker_locked, tags, version,
    last_synced_at, deleted_at, created_at
"
    };
}

fn row_to_instance_entity(row: &PgRow) -> CoreResult<InstanceEntity> {
    let aws_acc_raw: String = row
        .try_get("aws_account_id")
        .map_err(|e| map_db_err("aws_account_id", e))?;
    let pub_ip_str: Option<String> = row
        .try_get("public_ipv4")
        .map_err(|e| map_db_err("public_ipv4", e))?;
    let priv_ip_str: Option<String> = row
        .try_get("private_ipv4")
        .map_err(|e| map_db_err("private_ipv4", e))?;
    let ipv6_strs: Vec<String> = row
        .try_get("ipv6_addresses")
        .map_err(|e| map_db_err("ipv6_addresses", e))?;

    let public_ipv4 = pub_ip_str.and_then(|s| s.parse::<IpAddr>().ok());
    let private_ipv4 = priv_ip_str.and_then(|s| s.parse::<IpAddr>().ok());
    let ipv6_addresses = ipv6_strs
        .into_iter()
        .filter_map(|s| s.parse::<IpAddr>().ok())
        .collect();

    let tags_val: Value = row.try_get("tags").map_err(|e| map_db_err("tags", e))?;
    let tags: BTreeMap<String, String> = serde_json::from_value(tags_val).unwrap_or_default();

    Ok(InstanceEntity {
        id: InstanceId(row.try_get("id").map_err(|e| map_db_err("id", e))?),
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
        aws_account_id: AwsAccountId(aws_acc_raw),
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
        platform: parse_platform(
            &row.try_get::<String, _>("platform")
                .map_err(|e| map_db_err("platform", e))?,
        )?,
        blueprint_id: row
            .try_get("blueprint_id")
            .map_err(|e| map_db_err("blueprint_id", e))?,
        bundle_id: row
            .try_get("bundle_id")
            .map_err(|e| map_db_err("bundle_id", e))?,
        equivalence_group_key: row
            .try_get("equivalence_group_key")
            .map_err(|e| map_db_err("equivalence_group_key", e))?,
        power_state: parse_power_state(
            &row.try_get::<String, _>("power_state")
                .map_err(|e| map_db_err("power_state", e))?,
        )?,
        lifecycle_state: parse_lifecycle_state(
            &row.try_get::<String, _>("lifecycle_state")
                .map_err(|e| map_db_err("lifecycle_state", e))?,
        )?,
        ownership_status: parse_ownership_status(
            &row.try_get::<String, _>("ownership_status")
                .map_err(|e| map_db_err("ownership_status", e))?,
        )?,
        ip_address_type: parse_ip_address_type(
            &row.try_get::<String, _>("ip_address_type")
                .map_err(|e| map_db_err("ip_address_type", e))?,
        )?,
        public_ipv4,
        private_ipv4,
        ipv6_addresses,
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
        deleted_at: row
            .try_get("deleted_at")
            .map_err(|e| map_db_err("deleted_at", e))?,
    })
}

fn row_to_maintenance_lock(row: &PgRow) -> CoreResult<MaintenanceLockEntity> {
    Ok(MaintenanceLockEntity {
        id: MaintenanceLockId(row.try_get("id").map_err(|e| map_db_err("lock id", e))?),
        tenant_user_id: UserId(
            row.try_get("tenant_user_id")
                .map_err(|e| map_db_err("lock tenant_user_id", e))?,
        ),
        cloud_account_id: AccountId(
            row.try_get("cloud_account_id")
                .map_err(|e| map_db_err("lock cloud_account_id", e))?,
        ),
        instance_id: InstanceId(
            row.try_get("instance_id")
                .map_err(|e| map_db_err("lock instance_id", e))?,
        ),
        lock_type: parse_lock_kind(
            &row.try_get::<String, _>("lock_type")
                .map_err(|e| map_db_err("lock_type", e))?,
        )?,
        reason: row
            .try_get("reason")
            .map_err(|e| map_db_err("lock reason", e))?,
        expires_at: row
            .try_get("expires_at")
            .map_err(|e| map_db_err("lock expires_at", e))?,
        released_at: row
            .try_get("released_at")
            .map_err(|e| map_db_err("lock released_at", e))?,
        created_by: UserId(
            row.try_get("created_by")
                .map_err(|e| map_db_err("lock created_by", e))?,
        ),
        created_at: row
            .try_get("created_at")
            .map_err(|e| map_db_err("lock created_at", e))?,
        updated_at: row
            .try_get("updated_at")
            .map_err(|e| map_db_err("lock updated_at", e))?,
    })
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DestructionDependentStaticIp {
    pub id: StaticIpId,
    pub cloud_name: String,
    pub arn: Option<String>,
    pub ip_address: IpAddr,
    pub is_idle: bool,
    pub lifecycle_state: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DestructionDependentDisk {
    pub id: DiskId,
    pub cloud_name: String,
    pub arn: Option<String>,
    pub size_gb: i32,
    pub state: String,
    pub is_auto_snapshot: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DestructionDependentDnsBinding {
    pub id: DnsBindingId,
    pub dns_provider_id: DnsProviderId,
    pub fqdn: String,
    pub record_mode: DnsRecordMode,
    pub status: DnsBindingStatus,
    pub withdraw_on_stop_or_delete: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DestructionPrecheckRecord {
    pub instance: InstanceEntity,
    pub active_maintenance_locks: Vec<MaintenanceLockEntity>,
    pub active_countdown_id: Option<DestructionCountdownId>,
    pub active_countdown_status: Option<DestructionState>,
    pub has_unknown_job: bool,
    pub can_destroy_quota: bool,
    pub can_auto_destroy_quota: bool,
    pub static_ips: Vec<DestructionDependentStaticIp>,
    pub attached_disks: Vec<DestructionDependentDisk>,
    pub dns_bindings: Vec<DestructionDependentDnsBinding>,
    pub active_snapshots_count: i64,
    pub cloud_credential_id: Option<CredentialId>,
    pub cloud_credential_version: Option<i64>,
    pub cloud_account_enabled: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DestructionExecutionRecord {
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
    pub snapshot_before_destroy: bool,
    pub evidence_sealed_at: Option<DateTime<Utc>>,
    pub evidence_payload: Value,
    pub final_verified_at: Option<DateTime<Utc>>,
    pub cancelled_at: Option<DateTime<Utc>>,
    pub cancel_reason: Option<String>,
    pub version: i64,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

fn row_to_destruction_record(row: &PgRow) -> CoreResult<DestructionExecutionRecord> {
    Ok(DestructionExecutionRecord {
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
        snapshot_before_destroy: row
            .try_get("snapshot_before_destroy")
            .map_err(|e| map_db_err("dc snapshot_before_destroy", e))?,
        evidence_sealed_at: row
            .try_get("evidence_sealed_at")
            .map_err(|e| map_db_err("dc evidence_sealed_at", e))?,
        evidence_payload: row
            .try_get("evidence_payload")
            .map_err(|e| map_db_err("dc evidence_payload", e))?,
        final_verified_at: row
            .try_get("final_verified_at")
            .map_err(|e| map_db_err("dc final_verified_at", e))?,
        cancelled_at: row
            .try_get("cancelled_at")
            .map_err(|e| map_db_err("dc cancelled_at", e))?,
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

#[derive(Clone, Debug)]
pub struct CreateDestructionRecordInput {
    pub instance_id: InstanceId,
    pub tenant_user_id: UserId,
    pub cloud_account_id: AccountId,
    pub resource_generation: i64,
    pub trigger_path: DestructionTriggerPath,
    pub policy_id: Option<Uuid>,
    pub policy_version: i64,
    pub initial_status: DestructionState,
    pub snapshot_before_destroy: bool,
    pub evidence_payload: Value,
    pub now: DateTime<Utc>,
}

#[derive(Clone, Debug)]
pub struct RecordPreDestroySnapshotInput {
    pub tenant_user_id: Option<UserId>,
    pub cloud_account_id: AccountId,
    pub region: String,
    pub source_instance_id: InstanceId,
    pub source_resource_generation: i64,
    pub cloud_name: String,
    pub arn: Option<String>,
    pub retention_days: Option<i32>,
    pub now: DateTime<Utc>,
}

#[derive(Clone, Debug)]
pub struct FinalizeTombstoneInput {
    pub instance_id: InstanceId,
    pub expected_generation: i64,
    pub reason: String,
    pub decrement_quota_slot: bool,
    pub request_id: Option<String>,
    pub aws_request_id: Option<String>,
    pub now: DateTime<Utc>,
}

#[derive(Clone, Debug)]
pub struct RemoveMonitoringDbInput {
    pub instance_id: InstanceId,
    pub expected_generation: Option<i64>,
    pub withdraw_dns: bool,
    pub reason: Option<String>,
    pub request_id: Option<String>,
    pub now: DateTime<Utc>,
}

#[derive(Clone, Debug)]
pub struct CreateMaintenanceLockInput {
    pub instance_id: InstanceId,
    pub lock_type: MaintenanceLockKind,
    pub reason: String,
    pub expires_at: Option<DateTime<Utc>>,
    pub request_id: Option<String>,
    pub now: DateTime<Utc>,
}

#[async_trait]
impl InstanceRepo for D03Repo {
    async fn find_by_id(
        &self,
        principal: &AuthPrincipal,
        id: InstanceId,
    ) -> CoreResult<Option<InstanceEntity>> {
        let mut tx = begin_tx_for_principal(self, principal).await?;
        let row = sqlx::query(concat!(
            "SELECT ",
            inst_cols!(),
            " FROM instances WHERE id = $1"
        ))
        .bind(id.0)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| map_db_err("find_by_id instances", e))?;
        tx.commit().await.map_err(|e| map_db_err("commit", e))?;
        row.as_ref().map(row_to_instance_entity).transpose()
    }

    async fn list_instances(
        &self,
        principal: &AuthPrincipal,
        page: &PageRequest,
    ) -> CoreResult<(Vec<InstanceEntity>, PaginationMeta)> {
        let limit = page.limit.clamp(1, 200);
        let fetch_limit = i64::from(limit) + 1;
        let sort_dir = page.sort_dir.unwrap_or(SortDir::Desc);

        let mut tx = begin_tx_for_principal(self, principal).await?;
        let total_count: i64 =
            sqlx::query_scalar("SELECT count(*) FROM instances WHERE deleted_at IS NULL")
                .fetch_one(&mut *tx)
                .await
                .map_err(|e| map_db_err("count instances", e))?;

        let cursor_pair: Option<(DateTime<Utc>, Uuid)> = page.cursor.as_deref().and_then(|c| {
            let (ts_raw, id_raw) = c.split_once('|')?;
            let ts = DateTime::parse_from_rfc3339(ts_raw)
                .ok()?
                .with_timezone(&Utc);
            let uid = Uuid::parse_str(id_raw).ok()?;
            Some((ts, uid))
        });

        let rows = match (cursor_pair, sort_dir) {
            (Some((c_ts, c_id)), SortDir::Desc) => sqlx::query(concat!(
                "SELECT ",
                inst_cols!(),
                " FROM instances WHERE deleted_at IS NULL AND (created_at, id) < ($1, $2) ORDER BY created_at DESC, id DESC LIMIT $3"
            ))
            .bind(c_ts)
            .bind(c_id)
            .bind(fetch_limit)
            .fetch_all(&mut *tx)
            .await
            .map_err(|e| map_db_err("list_instances cursor desc", e))?,
            (Some((c_ts, c_id)), SortDir::Asc) => sqlx::query(concat!(
                "SELECT ",
                inst_cols!(),
                " FROM instances WHERE deleted_at IS NULL AND (created_at, id) > ($1, $2) ORDER BY created_at ASC, id ASC LIMIT $3"
            ))
            .bind(c_ts)
            .bind(c_id)
            .bind(fetch_limit)
            .fetch_all(&mut *tx)
            .await
            .map_err(|e| map_db_err("list_instances cursor asc", e))?,
            (None, SortDir::Desc) => sqlx::query(concat!(
                "SELECT ",
                inst_cols!(),
                " FROM instances WHERE deleted_at IS NULL ORDER BY created_at DESC, id DESC LIMIT $1"
            ))
            .bind(fetch_limit)
            .fetch_all(&mut *tx)
            .await
            .map_err(|e| map_db_err("list_instances desc", e))?,
            (None, SortDir::Asc) => sqlx::query(concat!(
                "SELECT ",
                inst_cols!(),
                " FROM instances WHERE deleted_at IS NULL ORDER BY created_at ASC, id ASC LIMIT $1"
            ))
            .bind(fetch_limit)
            .fetch_all(&mut *tx)
            .await
            .map_err(|e| map_db_err("list_instances asc", e))?,
        };
        tx.commit().await.map_err(|e| map_db_err("commit", e))?;

        let has_more = rows.len() > limit as usize;
        let mut items = Vec::with_capacity(rows.len().min(limit as usize));
        let mut next_cursor = None;
        for (idx, row) in rows.iter().enumerate() {
            if idx >= limit as usize {
                break;
            }
            let entity = row_to_instance_entity(row)?;
            if has_more && idx + 1 == limit as usize {
                let created_at: DateTime<Utc> = row
                    .try_get("created_at")
                    .map_err(|e| map_db_err("created_at", e))?;
                next_cursor = Some(format!("{}|{}", created_at.to_rfc3339(), entity.id.0));
            }
            items.push(entity);
        }

        Ok((
            items,
            PaginationMeta {
                limit,
                next_cursor,
                has_more,
                total_count: Some(total_count),
                sort_by: page
                    .sort_by
                    .clone()
                    .unwrap_or_else(|| "created_at".to_string()),
                sort_dir,
            },
        ))
    }
}

#[async_trait]
impl MaintenanceLockRepo for D03Repo {
    async fn list_active_locks(
        &self,
        principal: &AuthPrincipal,
        instance_id: Option<InstanceId>,
    ) -> CoreResult<Vec<MaintenanceLockEntity>> {
        let mut tx = begin_tx_for_principal(self, principal).await?;
        let rows = if let Some(inst_id) = instance_id {
            sqlx::query(
                "SELECT id, tenant_user_id, cloud_account_id, instance_id, lock_type,
                        reason, expires_at, released_at, created_by, created_at, updated_at
                 FROM maintenance_locks
                 WHERE instance_id = $1
                   AND released_at IS NULL
                   AND (expires_at IS NULL OR expires_at > now())
                 ORDER BY created_at DESC, id DESC",
            )
            .bind(inst_id.0)
            .fetch_all(&mut *tx)
            .await
            .map_err(|e| map_db_err("list_active_locks by instance", e))?
        } else {
            sqlx::query(
                "SELECT id, tenant_user_id, cloud_account_id, instance_id, lock_type,
                        reason, expires_at, released_at, created_by, created_at, updated_at
                 FROM maintenance_locks
                 WHERE released_at IS NULL
                   AND (expires_at IS NULL OR expires_at > now())
                 ORDER BY created_at DESC, id DESC",
            )
            .fetch_all(&mut *tx)
            .await
            .map_err(|e| map_db_err("list_active_locks all", e))?
        };
        tx.commit().await.map_err(|e| map_db_err("commit", e))?;

        rows.iter().map(row_to_maintenance_lock).collect()
    }
}

impl D03Repo {
    /// Load full precheck state for an instance under Forced RLS (`None` when missing or out of scope).
    pub async fn load_destruction_precheck(
        &self,
        principal: &AuthPrincipal,
        instance_id: InstanceId,
        now: DateTime<Utc>,
    ) -> CoreResult<Option<DestructionPrecheckRecord>> {
        let mut tx = begin_tx_for_principal(self, principal).await?;

        let Some(inst_row) = sqlx::query(concat!(
            "SELECT ",
            inst_cols!(),
            " FROM instances WHERE id = $1"
        ))
        .bind(instance_id.0)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| map_db_err("load_destruction_precheck instance", e))?
        else {
            tx.commit().await.ok();
            return Ok(None);
        };
        let instance = row_to_instance_entity(&inst_row)?;

        let lock_rows = sqlx::query(
            "SELECT id, tenant_user_id, cloud_account_id, instance_id, lock_type,
                    reason, expires_at, released_at, created_by, created_at, updated_at
             FROM maintenance_locks
             WHERE instance_id = $1
               AND released_at IS NULL
               AND (expires_at IS NULL OR expires_at > $2)
             ORDER BY created_at DESC, id DESC",
        )
        .bind(instance_id.0)
        .bind(now)
        .fetch_all(&mut *tx)
        .await
        .map_err(|e| map_db_err("precheck maintenance_locks", e))?;
        let active_maintenance_locks: Vec<MaintenanceLockEntity> = lock_rows
            .iter()
            .map(row_to_maintenance_lock)
            .collect::<CoreResult<Vec<_>>>()?;

        let dc_row = sqlx::query(
            "SELECT id, status
             FROM destruction_countdowns
             WHERE instance_id = $1
               AND resource_generation = $2
               AND status NOT IN ('completed', 'cancelled', 'snapshot_failed_aborted')
             LIMIT 1",
        )
        .bind(instance_id.0)
        .bind(instance.resource_generation)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| map_db_err("precheck destruction_countdowns", e))?;

        let (active_countdown_id, active_countdown_status) = match dc_row {
            Some(r) => {
                let id =
                    DestructionCountdownId(r.try_get("id").map_err(|e| map_db_err("dc id", e))?);
                let st_raw: String = r
                    .try_get("status")
                    .map_err(|e| map_db_err("dc status", e))?;
                (Some(id), Some(destruction_state_from_db(&st_raw)?))
            }
            None => (None, None),
        };

        let has_unknown_job: bool = sqlx::query_scalar(
            "SELECT EXISTS (
                SELECT 1 FROM jobs
                WHERE instance_id = $1
                  AND status IN ('waiting_verification', 'unknown_outcome')
             )",
        )
        .bind(instance_id.0)
        .fetch_one(&mut *tx)
        .await
        .map_err(|e| map_db_err("precheck unknown jobs", e))?;

        let (can_destroy_quota, can_auto_destroy_quota) = if principal.role.is_super_admin() {
            (true, true)
        } else {
            let qrow = sqlx::query(
                "SELECT can_destroy, can_auto_destroy
                 FROM user_quotas
                 WHERE tenant_user_id = $1",
            )
            .bind(principal.user_id.0)
            .fetch_optional(&mut *tx)
            .await
            .map_err(|e| map_db_err("precheck user_quotas", e))?;
            match qrow {
                Some(r) => (
                    r.try_get("can_destroy")
                        .map_err(|e| map_db_err("can_destroy", e))?,
                    r.try_get("can_auto_destroy")
                        .map_err(|e| map_db_err("can_auto_destroy", e))?,
                ),
                None => (false, false),
            }
        };

        let sip_rows = sqlx::query(
            "SELECT id, cloud_name, arn, host(ip_address)::text AS ip_address, is_idle, lifecycle_state
             FROM static_ips
             WHERE attached_instance_id = $1 AND deleted_at IS NULL
             ORDER BY created_at ASC, id ASC",
        )
        .bind(instance_id.0)
        .fetch_all(&mut *tx)
        .await
        .map_err(|e| map_db_err("precheck static_ips", e))?;
        let mut static_ips = Vec::with_capacity(sip_rows.len());
        for r in sip_rows {
            let ip_str: String = r
                .try_get("ip_address")
                .map_err(|e| map_db_err("sip ip_address", e))?;
            let ip_address = ip_str
                .parse::<IpAddr>()
                .map_err(|e| CoreError::new(ErrorCode::DatabaseError, format!("bad ip: {e}")))?;
            static_ips.push(DestructionDependentStaticIp {
                id: StaticIpId(r.try_get("id").map_err(|e| map_db_err("sip id", e))?),
                cloud_name: r
                    .try_get("cloud_name")
                    .map_err(|e| map_db_err("sip cloud_name", e))?,
                arn: r.try_get("arn").map_err(|e| map_db_err("sip arn", e))?,
                ip_address,
                is_idle: r
                    .try_get("is_idle")
                    .map_err(|e| map_db_err("sip is_idle", e))?,
                lifecycle_state: r
                    .try_get("lifecycle_state")
                    .map_err(|e| map_db_err("sip lifecycle_state", e))?,
            });
        }

        let disk_rows = sqlx::query(
            "SELECT id, cloud_name, arn, size_gb, state, is_auto_snapshot
             FROM attached_disks
             WHERE attached_instance_id = $1 AND deleted_at IS NULL
             ORDER BY created_at ASC, id ASC",
        )
        .bind(instance_id.0)
        .fetch_all(&mut *tx)
        .await
        .map_err(|e| map_db_err("precheck attached_disks", e))?;
        let mut attached_disks = Vec::with_capacity(disk_rows.len());
        for r in disk_rows {
            attached_disks.push(DestructionDependentDisk {
                id: DiskId(r.try_get("id").map_err(|e| map_db_err("disk id", e))?),
                cloud_name: r
                    .try_get("cloud_name")
                    .map_err(|e| map_db_err("disk cloud_name", e))?,
                arn: r.try_get("arn").map_err(|e| map_db_err("disk arn", e))?,
                size_gb: r
                    .try_get("size_gb")
                    .map_err(|e| map_db_err("disk size_gb", e))?,
                state: r
                    .try_get("state")
                    .map_err(|e| map_db_err("disk state", e))?,
                is_auto_snapshot: r
                    .try_get("is_auto_snapshot")
                    .map_err(|e| map_db_err("disk is_auto_snapshot", e))?,
            });
        }

        let dns_rows = sqlx::query(
            "SELECT id, dns_provider_id, fqdn, record_mode, status, withdraw_on_stop_or_delete
             FROM dns_bindings
             WHERE instance_id = $1
               AND resource_generation = $2
               AND deleted_at IS NULL
               AND status <> 'withdrawn'
             ORDER BY created_at ASC, id ASC",
        )
        .bind(instance_id.0)
        .bind(instance.resource_generation)
        .fetch_all(&mut *tx)
        .await
        .map_err(|e| map_db_err("precheck dns_bindings", e))?;
        let mut dns_bindings = Vec::with_capacity(dns_rows.len());
        for r in dns_rows {
            dns_bindings.push(DestructionDependentDnsBinding {
                id: DnsBindingId(r.try_get("id").map_err(|e| map_db_err("dns id", e))?),
                dns_provider_id: DnsProviderId(
                    r.try_get("dns_provider_id")
                        .map_err(|e| map_db_err("dns provider_id", e))?,
                ),
                fqdn: r.try_get("fqdn").map_err(|e| map_db_err("dns fqdn", e))?,
                record_mode: parse_dns_record_mode(
                    &r.try_get::<String, _>("record_mode")
                        .map_err(|e| map_db_err("dns record_mode", e))?,
                )?,
                status: parse_dns_binding_status(
                    &r.try_get::<String, _>("status")
                        .map_err(|e| map_db_err("dns status", e))?,
                )?,
                withdraw_on_stop_or_delete: r
                    .try_get("withdraw_on_stop_or_delete")
                    .map_err(|e| map_db_err("dns withdraw_on_stop_or_delete", e))?,
            });
        }

        let active_snapshots_count: i64 = sqlx::query_scalar(
            "SELECT count(*)
             FROM snapshots
             WHERE source_instance_id = $1 AND deleted_at IS NULL",
        )
        .bind(instance_id.0)
        .fetch_one(&mut *tx)
        .await
        .map_err(|e| map_db_err("precheck snapshots count", e))?;

        let cloud_account_enabled: bool = sqlx::query_scalar(
            "SELECT is_enabled AND deleted_at IS NULL FROM cloud_accounts WHERE id = $1",
        )
        .bind(instance.cloud_account_id.0)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| map_db_err("precheck cloud_accounts", e))?
        .unwrap_or(false);

        tx.commit().await.map_err(|e| map_db_err("commit", e))?;

        // Credentials are protected by RLS from non-admin roles (`p_cloud_cred_all`),
        // so read credential metadata via `system_pool` when available (or fallback when admin).
        let (cloud_credential_id, cloud_credential_version) = self
            .lookup_active_credential_metadata(principal, instance.cloud_account_id)
            .await?;

        Ok(Some(DestructionPrecheckRecord {
            instance,
            active_maintenance_locks,
            active_countdown_id,
            active_countdown_status,
            has_unknown_job,
            can_destroy_quota,
            can_auto_destroy_quota,
            static_ips,
            attached_disks,
            dns_bindings,
            active_snapshots_count,
            cloud_credential_id,
            cloud_credential_version,
            cloud_account_enabled,
        }))
    }

    async fn lookup_active_credential_metadata(
        &self,
        principal: &AuthPrincipal,
        account_id: AccountId,
    ) -> CoreResult<(Option<CredentialId>, Option<i64>)> {
        let mut tx = if let Some(ref sys) = self.system_pool {
            begin_worker_tx(sys).await?
        } else if principal.role.is_super_admin() {
            begin_rls_tx(&self.pool, DbContext::for_principal(principal)).await?
        } else {
            return Ok((None, None));
        };

        let row = sqlx::query(
            "SELECT id, credential_version
             FROM cloud_credential_bindings
             WHERE cloud_account_id = $1
               AND status = 'active'
               AND deleted_at IS NULL
             ORDER BY created_at DESC
             LIMIT 1",
        )
        .bind(account_id.0)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| map_db_err("lookup credential metadata", e))?;
        tx.commit().await.ok();

        match row {
            Some(r) => Ok((
                Some(CredentialId(
                    r.try_get("id").map_err(|e| map_db_err("cred id", e))?,
                )),
                Some(
                    r.try_get("credential_version")
                        .map_err(|e| map_db_err("cred ver", e))?,
                ),
            )),
            None => Ok((None, None)),
        }
    }

    pub async fn list_active_maintenance_locks_for_instance(
        &self,
        principal: &AuthPrincipal,
        instance_id: InstanceId,
        now: DateTime<Utc>,
    ) -> CoreResult<Vec<MaintenanceLockEntity>> {
        let mut tx = begin_tx_for_principal(self, principal).await?;
        let rows = sqlx::query(
            "SELECT id, tenant_user_id, cloud_account_id, instance_id, lock_type,
                    reason, expires_at, released_at, created_by, created_at, updated_at
             FROM maintenance_locks
             WHERE instance_id = $1
               AND released_at IS NULL
               AND (expires_at IS NULL OR expires_at > $2)
             ORDER BY created_at DESC, id DESC",
        )
        .bind(instance_id.0)
        .bind(now)
        .fetch_all(&mut *tx)
        .await
        .map_err(|e| map_db_err("list_active_maintenance_locks_for_instance", e))?;
        tx.commit().await.map_err(|e| map_db_err("commit", e))?;
        rows.iter().map(row_to_maintenance_lock).collect()
    }

    pub async fn create_maintenance_lock(
        &self,
        principal: &AuthPrincipal,
        input: CreateMaintenanceLockInput,
    ) -> CoreResult<MaintenanceLockEntity> {
        let mut tx = begin_tx_for_principal(self, principal).await?;
        let inst_row = sqlx::query(concat!(
            "SELECT ",
            inst_cols!(),
            " FROM instances WHERE id = $1"
        ))
        .bind(input.instance_id.0)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| map_db_err("create_maintenance_lock instance", e))?
        .ok_or_else(|| CoreError::new(ErrorCode::NotFound, "Instance not found"))?;
        let inst = row_to_instance_entity(&inst_row)?;
        let owner_id = inst.tenant_user_id.ok_or_else(|| {
            CoreError::new(
                ErrorCode::ResourceConflict,
                "Cannot attach maintenance lock to unassigned instance",
            )
        })?;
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
        .bind(inst.cloud_account_id.0)
        .bind(inst.id.0)
        .bind(lock_type_str)
        .bind(&input.reason)
        .bind(input.expires_at)
        .bind(principal.user_id.0)
        .bind(input.now)
        .fetch_one(&mut *tx)
        .await
        .map_err(|e| map_db_err("insert maintenance_lock", e))?;
        let lock = row_to_maintenance_lock(&row)?;

        let entry = AuditLogEntry {
            occurred_at: input.now,
            actor_user_id: Some(principal.user_id),
            beneficiary_user_id: Some(owner_id),
            auth_identity_type: principal.identity_type,
            source_ip: None,
            entry_point: entry_point_for(principal.identity_type),
            cloud_account_id: Some(inst.cloud_account_id),
            region: Some(inst.region),
            instance_id: Some(inst.id),
            resource_generation: Some(inst.resource_generation),
            action: "maintenance_lock.created".to_string(),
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
        now: DateTime<Utc>,
    ) -> CoreResult<MaintenanceLockEntity> {
        let mut tx = begin_tx_for_principal(self, principal).await?;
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
        .map_err(|e| map_db_err("release maintenance_lock", e))?
        .ok_or_else(|| CoreError::new(ErrorCode::NotFound, "Active maintenance lock not found"))?;
        let lock = row_to_maintenance_lock(&row)?;

        let entry = AuditLogEntry {
            occurred_at: now,
            actor_user_id: Some(principal.user_id),
            beneficiary_user_id: Some(lock.tenant_user_id),
            auth_identity_type: principal.identity_type,
            source_ip: None,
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

    /// Update `destroy_protected` and/or `auto_destroy_authorized` flags with optimistic version check and audit.
    #[allow(clippy::too_many_arguments)]
    pub async fn update_protection_flags(
        &self,
        principal: &AuthPrincipal,
        instance_id: InstanceId,
        destroy_protected: Option<bool>,
        auto_destroy_authorized: Option<bool>,
        expected_version: Option<i64>,
        request_id: Option<&str>,
        now: DateTime<Utc>,
    ) -> CoreResult<InstanceEntity> {
        let mut tx = begin_tx_for_principal(self, principal).await?;
        let cur_row = sqlx::query(concat!(
            "SELECT ",
            inst_cols!(),
            " FROM instances WHERE id = $1 AND deleted_at IS NULL FOR UPDATE"
        ))
        .bind(instance_id.0)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| map_db_err("update_protection_flags select", e))?
        .ok_or_else(|| CoreError::new(ErrorCode::NotFound, "Instance not found"))?;
        let before = row_to_instance_entity(&cur_row)?;

        if let Some(exp) = expected_version {
            if before.version != exp {
                return Err(CoreError::new(
                    ErrorCode::ResourceConflict,
                    format!(
                        "instance version conflict: expected {exp}, found {}",
                        before.version
                    ),
                ));
            }
        }

        let new_protected = destroy_protected.unwrap_or(before.destroy_protected);
        let new_auto_destroy = auto_destroy_authorized.unwrap_or(before.auto_destroy_authorized);
        let upd_row = sqlx::query(concat!(
            "UPDATE instances
             SET destroy_protected = $2,
                 auto_destroy_authorized = $3,
                 version = version + 1,
                 updated_at = $4
             WHERE id = $1 AND deleted_at IS NULL
             RETURNING ",
            inst_cols!()
        ))
        .bind(instance_id.0)
        .bind(new_protected)
        .bind(new_auto_destroy)
        .bind(now)
        .fetch_one(&mut *tx)
        .await
        .map_err(|e| map_db_err("update_protection_flags update", e))?;
        let after = row_to_instance_entity(&upd_row)?;

        let entry = AuditLogEntry {
            occurred_at: now,
            actor_user_id: Some(principal.user_id),
            beneficiary_user_id: after.tenant_user_id.or(Some(principal.user_id)),
            auth_identity_type: principal.identity_type,
            source_ip: None,
            entry_point: entry_point_for(principal.identity_type),
            cloud_account_id: Some(after.cloud_account_id),
            region: Some(after.region.clone()),
            instance_id: Some(after.id),
            resource_generation: Some(after.resource_generation),
            action: "instance.protection_updated".to_string(),
            policy_id: None,
            threshold_evidence: None,
            before_state: Some(json!({
                "destroy_protected": before.destroy_protected,
                "auto_destroy_authorized": before.auto_destroy_authorized,
            })),
            after_state: Some(json!({
                "destroy_protected": after.destroy_protected,
                "auto_destroy_authorized": after.auto_destroy_authorized,
            })),
            request_id: request_id.map(ToString::to_string),
            aws_request_id: None,
            job_id: None,
            attempt_count: 1,
            duration_ms: None,
            outcome: AuditOutcome::Succeeded,
            error_code: None,
        };
        C07Repo::append_audit_in_tx(&mut tx, &entry).await?;
        tx.commit().await.map_err(|e| map_db_err("commit", e))?;
        Ok(after)
    }

    /// Create a destruction tracking record in `destruction_countdowns` for an assigned instance.
    pub async fn create_destruction_record(
        &self,
        principal: &AuthPrincipal,
        input: CreateDestructionRecordInput,
    ) -> CoreResult<DestructionExecutionRecord> {
        let mut tx = begin_tx_for_principal(self, principal).await?;
        let status_str = destruction_state_to_db(input.initial_status);
        let trigger_str = trigger_path_to_db(input.trigger_path);
        let row = sqlx::query(
            "INSERT INTO destruction_countdowns (
                instance_id, tenant_user_id, cloud_account_id, resource_generation,
                trigger_path, policy_id, policy_version, schedule_version, status,
                notice_accepted, snapshot_before_destroy, evidence_sealed_at,
                evidence_payload, created_at, updated_at
             ) VALUES (
                $1, $2, $3, $4,
                $5, $6, $7, 1, $8,
                true, $9, $10,
                $11, $10, $10
             )
             RETURNING id, instance_id, tenant_user_id, cloud_account_id, resource_generation,
                       trigger_path, policy_id, policy_version, schedule_version, status,
                       snapshot_before_destroy, evidence_sealed_at, evidence_payload,
                       final_verified_at, cancelled_at, cancel_reason, version,
                       created_at, updated_at",
        )
        .bind(input.instance_id.0)
        .bind(input.tenant_user_id.0)
        .bind(input.cloud_account_id.0)
        .bind(input.resource_generation)
        .bind(trigger_str)
        .bind(input.policy_id)
        .bind(input.policy_version)
        .bind(status_str)
        .bind(input.snapshot_before_destroy)
        .bind(input.now)
        .bind(&input.evidence_payload)
        .fetch_one(&mut *tx)
        .await
        .map_err(|e| map_db_err("create_destruction_record", e))?;
        tx.commit().await.map_err(|e| map_db_err("commit", e))?;
        row_to_destruction_record(&row)
    }

    /// Atomic CAS state transition across `DestructionState`.
    #[allow(clippy::too_many_arguments)]
    pub async fn transition_destruction_state(
        &self,
        principal: &AuthPrincipal,
        countdown_id: DestructionCountdownId,
        from_states: &[DestructionState],
        to_state: DestructionState,
        expected_version: i64,
        evidence_patch: Option<Value>,
        cancel_reason: Option<&str>,
        now: DateTime<Utc>,
    ) -> CoreResult<DestructionExecutionRecord> {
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
        .map_err(|e| map_db_err("transition_destruction_state select", e))?
        .ok_or_else(|| {
            CoreError::new(
                ErrorCode::NotFound,
                "Destruction execution record not found",
            )
        })?;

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
                    "destruction state transition CAS failed (current status={cur_status_raw}, version={cur_ver}, expected_version={expected_version})"
                ),
            ));
        }

        let mut merged_evidence: Value = cur
            .try_get("evidence_payload")
            .map_err(|e| map_db_err("cur evidence_payload", e))?;
        if let Some(patch) = evidence_patch {
            if let (Some(base_obj), Some(patch_obj)) =
                (merged_evidence.as_object_mut(), patch.as_object())
            {
                for (k, v) in patch_obj {
                    base_obj.insert(k.clone(), v.clone());
                }
            } else {
                merged_evidence = patch;
            }
        }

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

        let updated = sqlx::query(
            "UPDATE destruction_countdowns
             SET status = $2,
                 evidence_payload = $3,
                 final_verified_at = CASE WHEN $4 THEN COALESCE(final_verified_at, $5) ELSE final_verified_at END,
                 cancelled_at = CASE WHEN $6 THEN COALESCE(cancelled_at, $5) ELSE cancelled_at END,
                 cancel_reason = COALESCE($7, cancel_reason),
                 version = version + 1,
                 updated_at = $5
             WHERE id = $1 AND version = $8 AND status = ANY($9)
             RETURNING id, instance_id, tenant_user_id, cloud_account_id, resource_generation,
                       trigger_path, policy_id, policy_version, schedule_version, status,
                       snapshot_before_destroy, evidence_sealed_at, evidence_payload,
                       final_verified_at, cancelled_at, cancel_reason, version,
                       created_at, updated_at",
        )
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
        .map_err(|e| map_db_err("transition_destruction_state update", e))?
        .ok_or_else(|| {
            CoreError::new(
                ErrorCode::ResourceConflict,
                "destruction state transition lost optimistic CAS race",
            )
        })?;

        tx.commit().await.map_err(|e| map_db_err("commit", e))?;
        row_to_destruction_record(&updated)
    }

    pub async fn find_destruction_record(
        &self,
        principal: &AuthPrincipal,
        countdown_id: DestructionCountdownId,
    ) -> CoreResult<Option<DestructionExecutionRecord>> {
        let mut tx = begin_tx_for_principal(self, principal).await?;
        let row = sqlx::query(
            "SELECT id, instance_id, tenant_user_id, cloud_account_id, resource_generation,
                    trigger_path, policy_id, policy_version, schedule_version, status,
                    snapshot_before_destroy, evidence_sealed_at, evidence_payload,
                    final_verified_at, cancelled_at, cancel_reason, version,
                    created_at, updated_at
             FROM destruction_countdowns
             WHERE id = $1",
        )
        .bind(countdown_id.0)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| map_db_err("find_destruction_record", e))?;
        tx.commit().await.map_err(|e| map_db_err("commit", e))?;
        row.as_ref().map(row_to_destruction_record).transpose()
    }

    pub async fn find_latest_destruction_for_instance(
        &self,
        principal: &AuthPrincipal,
        instance_id: InstanceId,
    ) -> CoreResult<Option<DestructionExecutionRecord>> {
        let mut tx = begin_tx_for_principal(self, principal).await?;
        let row = sqlx::query(
            "SELECT id, instance_id, tenant_user_id, cloud_account_id, resource_generation,
                    trigger_path, policy_id, policy_version, schedule_version, status,
                    snapshot_before_destroy, evidence_sealed_at, evidence_payload,
                    final_verified_at, cancelled_at, cancel_reason, version,
                    created_at, updated_at
             FROM destruction_countdowns
             WHERE instance_id = $1
             ORDER BY updated_at DESC,
                      (status NOT IN ('cancelled', 'snapshot_failed_aborted')) DESC,
                      created_at DESC,
                      id DESC
             LIMIT 1",
        )
        .bind(instance_id.0)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| map_db_err("find_latest_destruction_for_instance", e))?;
        tx.commit().await.map_err(|e| map_db_err("commit", e))?;
        row.as_ref().map(row_to_destruction_record).transpose()
    }

    pub async fn find_latest_cleanup_target_for_instance(
        &self,
        principal: &AuthPrincipal,
        instance_id: InstanceId,
    ) -> CoreResult<Option<DestructionExecutionRecord>> {
        let mut tx = begin_tx_for_principal(self, principal).await?;
        let row = sqlx::query(
            "SELECT id, instance_id, tenant_user_id, cloud_account_id, resource_generation,
                    trigger_path, policy_id, policy_version, schedule_version, status,
                    snapshot_before_destroy, evidence_sealed_at, evidence_payload,
                    final_verified_at, cancelled_at, cancel_reason, version,
                    created_at, updated_at
             FROM destruction_countdowns
             WHERE instance_id = $1
               AND status IN ('cleaning_up_dependents', 'completed')
             ORDER BY updated_at DESC, created_at DESC, id DESC
             LIMIT 1",
        )
        .bind(instance_id.0)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| map_db_err("find_latest_cleanup_target_for_instance", e))?;
        tx.commit().await.map_err(|e| map_db_err("commit", e))?;
        row.as_ref().map(row_to_destruction_record).transpose()
    }

    pub async fn record_pre_destroy_snapshot(
        &self,
        principal: &AuthPrincipal,
        input: RecordPreDestroySnapshotInput,
    ) -> CoreResult<SnapshotId> {
        let mut tx = begin_tx_for_principal(self, principal).await?;
        let expires_at = input
            .retention_days
            .map(|days| input.now + ChronoDuration::days(i64::from(days)));
        let id: Uuid = sqlx::query_scalar(
            "INSERT INTO snapshots (
                tenant_user_id, cloud_account_id, region, source_instance_id,
                source_resource_generation, cloud_name, arn, state,
                is_pre_destroy, retention_days, expires_at, last_synced_at, created_at
             ) VALUES (
                $1, $2, $3, $4,
                $5, $6, $7, 'available',
                true, $8, $9, $10, $10
             )
             RETURNING id",
        )
        .bind(input.tenant_user_id.map(|u| u.0))
        .bind(input.cloud_account_id.0)
        .bind(&input.region)
        .bind(input.source_instance_id.0)
        .bind(input.source_resource_generation)
        .bind(&input.cloud_name)
        .bind(input.arn.as_deref())
        .bind(input.retention_days)
        .bind(expires_at)
        .bind(input.now)
        .fetch_one(&mut *tx)
        .await
        .map_err(|e| map_db_err("record_pre_destroy_snapshot", e))?;
        tx.commit().await.map_err(|e| map_db_err("commit", e))?;
        Ok(SnapshotId(id))
    }

    pub async fn list_static_ips_by_ids(
        &self,
        principal: &AuthPrincipal,
        ids: &[StaticIpId],
    ) -> CoreResult<Vec<DestructionDependentStaticIp>> {
        if ids.is_empty() {
            return Ok(Vec::new());
        }
        let raw_ids: Vec<Uuid> = ids.iter().map(|s| s.0).collect();
        let mut tx = begin_tx_for_principal(self, principal).await?;
        let rows = sqlx::query(
            "SELECT id, cloud_name, arn, host(ip_address)::text AS ip_address, is_idle, lifecycle_state
             FROM static_ips
             WHERE id = ANY($1) AND deleted_at IS NULL
             ORDER BY created_at ASC, id ASC",
        )
        .bind(&raw_ids)
        .fetch_all(&mut *tx)
        .await
        .map_err(|e| map_db_err("list_static_ips_by_ids", e))?;
        tx.commit().await.map_err(|e| map_db_err("commit", e))?;
        let mut out = Vec::with_capacity(rows.len());
        for r in rows {
            let ip_str: String = r
                .try_get("ip_address")
                .map_err(|e| map_db_err("sip ip_address", e))?;
            let ip_address = ip_str
                .parse::<IpAddr>()
                .map_err(|e| CoreError::new(ErrorCode::DatabaseError, format!("bad ip: {e}")))?;
            out.push(DestructionDependentStaticIp {
                id: StaticIpId(r.try_get("id").map_err(|e| map_db_err("sip id", e))?),
                cloud_name: r
                    .try_get("cloud_name")
                    .map_err(|e| map_db_err("sip cloud_name", e))?,
                arn: r.try_get("arn").map_err(|e| map_db_err("sip arn", e))?,
                ip_address,
                is_idle: r
                    .try_get("is_idle")
                    .map_err(|e| map_db_err("sip is_idle", e))?,
                lifecycle_state: r
                    .try_get("lifecycle_state")
                    .map_err(|e| map_db_err("sip lifecycle_state", e))?,
            });
        }
        Ok(out)
    }

    pub async fn list_disks_by_ids(
        &self,
        principal: &AuthPrincipal,
        ids: &[DiskId],
    ) -> CoreResult<Vec<DestructionDependentDisk>> {
        if ids.is_empty() {
            return Ok(Vec::new());
        }
        let raw_ids: Vec<Uuid> = ids.iter().map(|d| d.0).collect();
        let mut tx = begin_tx_for_principal(self, principal).await?;
        let rows = sqlx::query(
            "SELECT id, cloud_name, arn, size_gb, state, is_auto_snapshot
             FROM attached_disks
             WHERE id = ANY($1) AND deleted_at IS NULL
             ORDER BY created_at ASC, id ASC",
        )
        .bind(&raw_ids)
        .fetch_all(&mut *tx)
        .await
        .map_err(|e| map_db_err("list_disks_by_ids", e))?;
        tx.commit().await.map_err(|e| map_db_err("commit", e))?;
        let mut out = Vec::with_capacity(rows.len());
        for r in rows {
            out.push(DestructionDependentDisk {
                id: DiskId(r.try_get("id").map_err(|e| map_db_err("disk id", e))?),
                cloud_name: r
                    .try_get("cloud_name")
                    .map_err(|e| map_db_err("disk cloud_name", e))?,
                arn: r.try_get("arn").map_err(|e| map_db_err("disk arn", e))?,
                size_gb: r
                    .try_get("size_gb")
                    .map_err(|e| map_db_err("disk size_gb", e))?,
                state: r
                    .try_get("state")
                    .map_err(|e| map_db_err("disk state", e))?,
                is_auto_snapshot: r
                    .try_get("is_auto_snapshot")
                    .map_err(|e| map_db_err("disk is_auto_snapshot", e))?,
            });
        }
        Ok(out)
    }

    pub async fn mark_static_ip_detached_or_released(
        &self,
        principal: &AuthPrincipal,
        static_ip_id: StaticIpId,
        release: bool,
        now: DateTime<Utc>,
    ) -> CoreResult<()> {
        let mut tx = begin_tx_for_principal(self, principal).await?;
        if release {
            sqlx::query(
                "UPDATE static_ips
                 SET attached_instance_id = NULL,
                     is_idle = true,
                     lifecycle_state = 'released',
                     deleted_at = $2,
                     updated_at = $2
                 WHERE id = $1 AND deleted_at IS NULL",
            )
            .bind(static_ip_id.0)
            .bind(now)
            .execute(&mut *tx)
            .await
            .map_err(|e| map_db_err("release static_ip", e))?;
        } else {
            sqlx::query(
                "UPDATE static_ips
                 SET attached_instance_id = NULL,
                     is_idle = true,
                     updated_at = $2
                 WHERE id = $1 AND deleted_at IS NULL",
            )
            .bind(static_ip_id.0)
            .bind(now)
            .execute(&mut *tx)
            .await
            .map_err(|e| map_db_err("detach static_ip", e))?;
        }
        tx.commit().await.map_err(|e| map_db_err("commit", e))?;
        Ok(())
    }

    pub async fn mark_disk_detached_or_deleted(
        &self,
        principal: &AuthPrincipal,
        disk_id: DiskId,
        delete_disk: bool,
        now: DateTime<Utc>,
    ) -> CoreResult<()> {
        let mut tx = begin_tx_for_principal(self, principal).await?;
        if delete_disk {
            sqlx::query(
                "UPDATE attached_disks
                 SET attached_instance_id = NULL,
                     state = 'deleted',
                     deleted_at = $2
                 WHERE id = $1 AND deleted_at IS NULL",
            )
            .bind(disk_id.0)
            .bind(now)
            .execute(&mut *tx)
            .await
            .map_err(|e| map_db_err("delete attached_disk", e))?;
        } else {
            sqlx::query(
                "UPDATE attached_disks
                 SET attached_instance_id = NULL,
                     state = 'available'
                 WHERE id = $1 AND deleted_at IS NULL",
            )
            .bind(disk_id.0)
            .execute(&mut *tx)
            .await
            .map_err(|e| map_db_err("detach attached_disk", e))?;
        }
        tx.commit().await.map_err(|e| map_db_err("commit", e))?;
        Ok(())
    }

    pub async fn mark_dns_bindings_withdrawn(
        &self,
        principal: &AuthPrincipal,
        instance_id: InstanceId,
        binding_ids: Option<&[DnsBindingId]>,
        now: DateTime<Utc>,
    ) -> CoreResult<u64> {
        let mut tx = begin_tx_for_principal(self, principal).await?;
        let updated_ids: Vec<Uuid> = if let Some(ids) = binding_ids {
            let raw_ids: Vec<Uuid> = ids.iter().map(|b| b.0).collect();
            if raw_ids.is_empty() {
                tx.commit().await.ok();
                return Ok(0);
            }
            sqlx::query_scalar(
                "UPDATE dns_bindings
                 SET status = 'withdrawn',
                     last_a_status = CASE WHEN last_a_status IS NOT NULL THEN 'withdrawn' ELSE NULL END,
                     last_aaaa_status = CASE WHEN last_aaaa_status IS NOT NULL THEN 'withdrawn' ELSE NULL END,
                     binding_version = binding_version + 1,
                     updated_at = $3
                 WHERE instance_id = $1
                   AND id = ANY($2)
                   AND deleted_at IS NULL
                   AND status <> 'withdrawn'
                 RETURNING id",
            )
            .bind(instance_id.0)
            .bind(&raw_ids)
            .bind(now)
            .fetch_all(&mut *tx)
            .await
            .map_err(|e| map_db_err("withdraw selected dns_bindings", e))?
        } else {
            sqlx::query_scalar(
                "UPDATE dns_bindings
                 SET status = 'withdrawn',
                     last_a_status = CASE WHEN last_a_status IS NOT NULL THEN 'withdrawn' ELSE NULL END,
                     last_aaaa_status = CASE WHEN last_aaaa_status IS NOT NULL THEN 'withdrawn' ELSE NULL END,
                     binding_version = binding_version + 1,
                     updated_at = $2
                 WHERE instance_id = $1
                   AND deleted_at IS NULL
                   AND status <> 'withdrawn'
                 RETURNING id",
            )
            .bind(instance_id.0)
            .bind(now)
            .fetch_all(&mut *tx)
            .await
            .map_err(|e| map_db_err("withdraw all dns_bindings", e))?
        };

        if !updated_ids.is_empty() {
            sqlx::query(
                "UPDATE dns_managed_records
                 SET sync_state = 'withdrawn', updated_at = $2
                 WHERE dns_binding_id = ANY($1) AND sync_state <> 'withdrawn'",
            )
            .bind(&updated_ids)
            .bind(now)
            .execute(&mut *tx)
            .await
            .map_err(|e| map_db_err("withdraw dns_managed_records", e))?;
        }

        tx.commit().await.map_err(|e| map_db_err("commit", e))?;
        Ok(updated_ids.len() as u64)
    }

    pub async fn mark_dns_binding_failed(
        &self,
        principal: &AuthPrincipal,
        binding_id: DnsBindingId,
        err_msg: &str,
        now: DateTime<Utc>,
    ) -> CoreResult<()> {
        let mut tx = begin_tx_for_principal(self, principal).await?;
        sqlx::query(
            "UPDATE dns_bindings
             SET status = 'partial_failure',
                 last_error = $2,
                 updated_at = $3
             WHERE id = $1 AND deleted_at IS NULL",
        )
        .bind(binding_id.0)
        .bind(err_msg)
        .bind(now)
        .execute(&mut *tx)
        .await
        .map_err(|e| map_db_err("mark_dns_binding_failed", e))?;
        tx.commit().await.map_err(|e| map_db_err("commit", e))?;
        Ok(())
    }

    /// Clean post-destroy soft/archive DB tombstone update:
    /// - Sets `lifecycle_state = 'deleted'`, `power_state = 'deleted'`, `deleted_at`, `tombstone_reason`.
    /// - Preserves `tenant_user_id`, `arn`, `resource_generation`, and all historical usage/cost/audit records.
    /// - Disables automation schedules & snapshot policies, releases maintenance/breaker locks.
    /// - Releases active quota instance slot (`active_instances_count`) without touching `daily_creates_used`.
    pub async fn finalize_instance_tombstone(
        &self,
        principal: &AuthPrincipal,
        input: FinalizeTombstoneInput,
    ) -> CoreResult<InstanceEntity> {
        let mut tx = begin_tx_for_principal(self, principal).await?;

        let row = sqlx::query(concat!(
            "UPDATE instances
             SET lifecycle_state = 'deleted',
                 power_state = 'deleted',
                 deleted_at = $3,
                 tombstone_reason = $4,
                 is_static_ip = false,
                 static_ip_name = NULL,
                 manual_lock = false,
                 circuit_breaker_locked = false,
                 version = version + 1,
                 updated_at = $3
             WHERE id = $1
               AND resource_generation = $2
               AND deleted_at IS NULL
             RETURNING ",
            inst_cols!()
        ))
        .bind(input.instance_id.0)
        .bind(input.expected_generation)
        .bind(input.now)
        .bind(&input.reason)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| map_db_err("finalize_instance_tombstone update", e))?
        .ok_or_else(|| {
            CoreError::new(
                ErrorCode::ResourceConflict,
                "instance already tombstoned or generation mismatch",
            )
        })?;
        let tombstoned = row_to_instance_entity(&row)?;

        if tombstoned.tenant_user_id.is_some() {
            sqlx::query(
                "UPDATE automation_schedules
                 SET is_paused = true, updated_at = $2
                 WHERE instance_id = $1 AND deleted_at IS NULL AND is_paused = false",
            )
            .bind(input.instance_id.0)
            .bind(input.now)
            .execute(&mut *tx)
            .await
            .map_err(|e| map_db_err("pause automation_schedules on tombstone", e))?;

            sqlx::query(
                "UPDATE snapshot_policies
                 SET enabled = false, updated_at = $2
                 WHERE instance_id = $1 AND enabled = true",
            )
            .bind(input.instance_id.0)
            .bind(input.now)
            .execute(&mut *tx)
            .await
            .map_err(|e| map_db_err("disable snapshot_policies on tombstone", e))?;
        }

        if input.decrement_quota_slot {
            if let Some(owner_id) = tombstoned.tenant_user_id {
                sqlx::query(
                    "UPDATE user_quota_counters
                     SET active_instances_count = GREATEST(active_instances_count - 1, 0),
                         updated_at = $2
                     WHERE tenant_user_id = $1",
                )
                .bind(owner_id.0)
                .bind(input.now)
                .execute(&mut *tx)
                .await
                .map_err(|e| map_db_err("decrement active_instances_count", e))?;
            }
        }

        let entry = AuditLogEntry {
            occurred_at: input.now,
            actor_user_id: Some(principal.user_id),
            beneficiary_user_id: tombstoned.tenant_user_id.or(Some(principal.user_id)),
            auth_identity_type: principal.identity_type,
            source_ip: None,
            entry_point: entry_point_for(principal.identity_type),
            cloud_account_id: Some(tombstoned.cloud_account_id),
            region: Some(tombstoned.region.clone()),
            instance_id: Some(tombstoned.id),
            resource_generation: Some(tombstoned.resource_generation),
            action: "instance.destroyed_tombstoned".to_string(),
            policy_id: None,
            threshold_evidence: None,
            before_state: Some(json!({
                "cloud_name": tombstoned.cloud_name,
                "arn": tombstoned.arn,
                "resource_generation": tombstoned.resource_generation,
            })),
            after_state: Some(json!({
                "lifecycle_state": "deleted",
                "power_state": "deleted",
                "deleted_at": tombstoned.deleted_at,
                "tombstone_reason": input.reason,
            })),
            request_id: input.request_id,
            aws_request_id: input.aws_request_id,
            job_id: None,
            attempt_count: 1,
            duration_ms: None,
            outcome: AuditOutcome::Succeeded,
            error_code: None,
        };
        C07Repo::append_audit_in_tx(&mut tx, &entry).await?;
        tx.commit().await.map_err(|e| map_db_err("commit", e))?;

        if let Some(ref sys_pool) = self.system_pool {
            let mut wtx = begin_worker_tx(sys_pool).await?;
            sqlx::query(
                "UPDATE circuit_breaker_locks
                 SET lock_status = 'released',
                     released_at = $2,
                     release_reason = 'instance_destroyed',
                     version = version + 1,
                     updated_at = $2
                 WHERE instance_id = $1
                   AND lock_status IN ('active', 're_stopping', 'controlled_start_pending', 'controlled_start_monitoring')",
            )
            .bind(input.instance_id.0)
            .bind(input.now)
            .execute(&mut *wtx)
            .await
            .map_err(|e| map_db_err("release circuit_breaker_locks on tombstone", e))?;

            sqlx::query(
                "UPDATE maintenance_locks
                 SET released_at = $2, updated_at = $2
                 WHERE instance_id = $1 AND released_at IS NULL",
            )
            .bind(input.instance_id.0)
            .bind(input.now)
            .execute(&mut *wtx)
            .await
            .map_err(|e| map_db_err("release maintenance_locks on tombstone", e))?;
            wtx.commit()
                .await
                .map_err(|e| map_db_err("commit wtx", e))?;
        } else if principal.role.is_super_admin() {
            let mut rtx = begin_rls_tx(&self.pool, DbContext::for_principal(principal)).await?;
            sqlx::query(
                "UPDATE circuit_breaker_locks
                 SET lock_status = 'released',
                     released_at = $2,
                     release_reason = 'instance_destroyed',
                     version = version + 1,
                     updated_at = $2
                 WHERE instance_id = $1
                   AND lock_status IN ('active', 're_stopping', 'controlled_start_pending', 'controlled_start_monitoring')",
            )
            .bind(input.instance_id.0)
            .bind(input.now)
            .execute(&mut *rtx)
            .await
            .map_err(|e| map_db_err("release circuit_breaker_locks admin", e))?;
            sqlx::query(
                "UPDATE maintenance_locks
                 SET released_at = $2, updated_at = $2
                 WHERE instance_id = $1 AND released_at IS NULL",
            )
            .bind(input.instance_id.0)
            .bind(input.now)
            .execute(&mut *rtx)
            .await
            .map_err(|e| map_db_err("release maintenance_locks admin", e))?;
            rtx.commit()
                .await
                .map_err(|e| map_db_err("commit rtx", e))?;
        }

        Ok(tombstoned)
    }

    /// Admin-only: Remove monitoring (`VM-03`). Preserves cloud instance, ownership, historical usage/cost,
    /// and sets `monitoring_excluded = true`.
    pub async fn apply_remove_monitoring(
        &self,
        principal: &AuthPrincipal,
        input: RemoveMonitoringDbInput,
    ) -> CoreResult<InstanceEntity> {
        if !principal.role.is_super_admin() {
            return Err(CoreError::new(
                ErrorCode::Forbidden,
                "Only super_admin can remove instance monitoring",
            ));
        }

        let mut tx = begin_tx_for_principal(self, principal).await?;
        let cur_row = sqlx::query(concat!(
            "SELECT ",
            inst_cols!(),
            " FROM instances WHERE id = $1 AND deleted_at IS NULL FOR UPDATE"
        ))
        .bind(input.instance_id.0)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| map_db_err("apply_remove_monitoring select", e))?
        .ok_or_else(|| CoreError::new(ErrorCode::NotFound, "Instance not found"))?;
        let before = row_to_instance_entity(&cur_row)?;

        if let Some(exp_gen) = input.expected_generation {
            if before.resource_generation != exp_gen {
                return Err(CoreError::new(
                    ErrorCode::ResourceConflict,
                    format!(
                        "resource_generation mismatch: expected {exp_gen}, found {}",
                        before.resource_generation
                    ),
                ));
            }
        }

        let upd_row = sqlx::query(concat!(
            "UPDATE instances
             SET monitoring_excluded = true,
                 lifecycle_state = 'unmonitored',
                 power_state = 'unmonitored',
                 version = version + 1,
                 updated_at = $2
             WHERE id = $1 AND deleted_at IS NULL
             RETURNING ",
            inst_cols!()
        ))
        .bind(input.instance_id.0)
        .bind(input.now)
        .fetch_one(&mut *tx)
        .await
        .map_err(|e| map_db_err("apply_remove_monitoring update", e))?;
        let after = row_to_instance_entity(&upd_row)?;

        sqlx::query(
            "UPDATE automation_schedules
             SET is_paused = true, updated_at = $2
             WHERE instance_id = $1 AND deleted_at IS NULL AND is_paused = false",
        )
        .bind(input.instance_id.0)
        .bind(input.now)
        .execute(&mut *tx)
        .await
        .map_err(|e| map_db_err("pause schedules on unmonitor", e))?;

        sqlx::query(
            "UPDATE snapshot_policies
             SET enabled = false, updated_at = $2
             WHERE instance_id = $1 AND enabled = true",
        )
        .bind(input.instance_id.0)
        .bind(input.now)
        .execute(&mut *tx)
        .await
        .map_err(|e| map_db_err("disable snapshot_policies on unmonitor", e))?;

        sqlx::query(
            "UPDATE destruction_countdowns
             SET status = 'cancelled',
                 cancelled_at = $2,
                 cancelled_by_user_id = $3,
                 cancel_reason = 'monitoring_removed',
                 version = version + 1,
                 updated_at = $2
             WHERE instance_id = $1
               AND status IN ('pending_pre_notice', 'countdown_waiting', 'pre_commit_verifying', 'waiting_manual_verification')",
        )
        .bind(input.instance_id.0)
        .bind(input.now)
        .bind(principal.user_id.0)
        .execute(&mut *tx)
        .await
        .map_err(|e| map_db_err("cancel pre-commit countdowns on unmonitor", e))?;

        if input.withdraw_dns {
            let withdrawn_ids: Vec<Uuid> = sqlx::query_scalar(
                "UPDATE dns_bindings
                 SET status = 'withdrawn',
                     last_a_status = CASE WHEN last_a_status IS NOT NULL THEN 'withdrawn' ELSE NULL END,
                     last_aaaa_status = CASE WHEN last_aaaa_status IS NOT NULL THEN 'withdrawn' ELSE NULL END,
                     binding_version = binding_version + 1,
                     updated_at = $2
                 WHERE instance_id = $1
                   AND deleted_at IS NULL
                   AND status <> 'withdrawn'
                 RETURNING id",
            )
            .bind(input.instance_id.0)
            .bind(input.now)
            .fetch_all(&mut *tx)
            .await
            .map_err(|e| map_db_err("withdraw dns_bindings on unmonitor", e))?;

            if !withdrawn_ids.is_empty() {
                sqlx::query(
                    "UPDATE dns_managed_records
                     SET sync_state = 'withdrawn', updated_at = $2
                     WHERE dns_binding_id = ANY($1) AND sync_state <> 'withdrawn'",
                )
                .bind(&withdrawn_ids)
                .bind(input.now)
                .execute(&mut *tx)
                .await
                .map_err(|e| map_db_err("withdraw dns_managed_records on unmonitor", e))?;
            }
        }

        let entry = AuditLogEntry {
            occurred_at: input.now,
            actor_user_id: Some(principal.user_id),
            beneficiary_user_id: after.tenant_user_id.or(Some(principal.user_id)),
            auth_identity_type: principal.identity_type,
            source_ip: None,
            entry_point: entry_point_for(principal.identity_type),
            cloud_account_id: Some(after.cloud_account_id),
            region: Some(after.region.clone()),
            instance_id: Some(after.id),
            resource_generation: Some(after.resource_generation),
            action: "instance.remove_monitoring".to_string(),
            policy_id: None,
            threshold_evidence: None,
            before_state: Some(json!({
                "monitoring_excluded": before.monitoring_excluded,
                "lifecycle_state": before.lifecycle_state,
            })),
            after_state: Some(json!({
                "monitoring_excluded": true,
                "lifecycle_state": "unmonitored",
                "withdraw_dns": input.withdraw_dns,
                "reason": input.reason,
                "cloud_instance_retained": true,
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
        Ok(after)
    }

    /// Admin-only: Re-onboard an unmonitored instance, restoring default `destroy_protected = true` (`PL-01`).
    pub async fn apply_re_monitor(
        &self,
        principal: &AuthPrincipal,
        instance_id: InstanceId,
        observed_power_state: Option<InstancePowerState>,
        request_id: Option<String>,
        now: DateTime<Utc>,
    ) -> CoreResult<InstanceEntity> {
        if !principal.role.is_super_admin() {
            return Err(CoreError::new(
                ErrorCode::Forbidden,
                "Only super_admin can re-monitor an instance",
            ));
        }

        let power_str = match observed_power_state.unwrap_or(InstancePowerState::Unknown) {
            InstancePowerState::Running => "running",
            InstancePowerState::Stopped => "stopped",
            InstancePowerState::Pending => "pending",
            InstancePowerState::Stopping => "stopping",
            InstancePowerState::Rebooting => "rebooting",
            _ => "unknown",
        };

        let mut tx = begin_tx_for_principal(self, principal).await?;
        let row = sqlx::query(concat!(
            "UPDATE instances
             SET monitoring_excluded = false,
                 lifecycle_state = 'active',
                 power_state = $2,
                 destroy_protected = true,
                 version = version + 1,
                 updated_at = $3
             WHERE id = $1
               AND deleted_at IS NULL
               AND monitoring_excluded = true
             RETURNING ",
            inst_cols!()
        ))
        .bind(instance_id.0)
        .bind(power_str)
        .bind(now)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| map_db_err("apply_re_monitor", e))?
        .ok_or_else(|| {
            CoreError::new(
                ErrorCode::ResourceConflict,
                "Instance not found or is not in unmonitored state",
            )
        })?;
        let after = row_to_instance_entity(&row)?;

        let entry = AuditLogEntry {
            occurred_at: now,
            actor_user_id: Some(principal.user_id),
            beneficiary_user_id: after.tenant_user_id.or(Some(principal.user_id)),
            auth_identity_type: principal.identity_type,
            source_ip: None,
            entry_point: entry_point_for(principal.identity_type),
            cloud_account_id: Some(after.cloud_account_id),
            region: Some(after.region.clone()),
            instance_id: Some(after.id),
            resource_generation: Some(after.resource_generation),
            action: "instance.re_monitor".to_string(),
            policy_id: None,
            threshold_evidence: None,
            before_state: Some(json!({ "monitoring_excluded": true })),
            after_state: Some(json!({
                "monitoring_excluded": false,
                "lifecycle_state": "active",
                "destroy_protected": true,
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
        Ok(after)
    }

    pub async fn append_destruction_audit(
        &self,
        principal: &AuthPrincipal,
        entry: &AuditLogEntry,
    ) -> CoreResult<()> {
        let mut tx = begin_tx_for_principal(self, principal).await?;
        C07Repo::append_audit_in_tx(&mut tx, entry).await?;
        tx.commit().await.map_err(|e| map_db_err("commit", e))?;
        Ok(())
    }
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
