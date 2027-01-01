//! Frozen shared domain entities and provider-agnostic DTOs (`A04`, `A05`, `A07`).

use crate::auth::{
    AuthIdentityType, PermissionCapability, PermissionCheckStatus, Role, UserStatus,
};
use crate::error::{CoreError, CoreResult, ErrorCode};
use crate::id::*;
use crate::money::{CostDataStatus, Currency, Money};
use crate::states::*;
use chrono::{DateTime, NaiveDate, NaiveTime, Utc};
use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::net::IpAddr;
use uuid::Uuid;

/// AWS STS AssumeRole duration bounds (`schema.sql`: `BETWEEN 900 AND 3600`).
pub const MIN_ASSUME_ROLE_SESSION_DURATION_SECONDS: i32 = 900;
pub const MAX_ASSUME_ROLE_SESSION_DURATION_SECONDS: i32 = 3600;

/// Default IP rotation cooldown (`ip_rotation_policies.cooldown_seconds` & OpenAPI default `600`).
pub const DEFAULT_IP_ROTATION_COOLDOWN_SECONDS: i32 = 600;

pub fn validate_assume_role_duration_seconds(duration: i32) -> CoreResult<i32> {
    if (MIN_ASSUME_ROLE_SESSION_DURATION_SECONDS..=MAX_ASSUME_ROLE_SESSION_DURATION_SECONDS)
        .contains(&duration)
    {
        Ok(duration)
    } else {
        Err(CoreError::new(
            ErrorCode::ValidationError,
            format!(
                "STS AssumeRole session_duration_seconds must be between {MIN_ASSUME_ROLE_SESSION_DURATION_SECONDS} and {MAX_ASSUME_ROLE_SESSION_DURATION_SECONDS}"
            ),
        ))
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct UserEntity {
    pub id: UserId,
    pub external_id: Uuid,
    pub username: String,
    pub email: String,
    pub display_name: String,
    pub role: Role,
    pub status: UserStatus,
    pub mfa_required: bool,
    pub mfa_enrolled: bool,
    pub token_version: i64,
    pub iana_timezone: String,
    pub expires_at: Option<DateTime<Utc>>,
    pub last_login_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CloudAccountEntity {
    pub id: AccountId,
    pub external_id: Uuid,
    pub aws_account_id: AwsAccountId,
    pub payer_account_id: Option<AwsAccountId>,
    pub alias: String,
    pub account_group: String,
    pub tags: BTreeMap<String, String>,
    pub is_enabled: bool,
    pub sync_interval_seconds: i32,
    pub last_sync_started_at: Option<DateTime<Utc>>,
    pub last_sync_succeeded_at: Option<DateTime<Utc>>,
    pub last_full_verify_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CloudCredentialBinding {
    pub id: CredentialId,
    pub cloud_account_id: AccountId,
    pub auth_mode: CredentialKind,
    pub label: String,
    pub access_key_id_masked: Option<String>,
    pub role_arn: Option<String>,
    pub external_id_value: Option<String>,
    pub session_name: Option<String>,
    /// Bounded to `900..=3600` seconds (`schema.sql` & `AWS-01`).
    pub session_duration_seconds: Option<i32>,
    pub credential_version: i64,
    pub status: CredentialStatus,
    pub verified_caller_arn: Option<String>,
    pub last_verified_at: Option<DateTime<Utc>>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PermissionCheckItem {
    pub capability: PermissionCapability,
    pub status: PermissionCheckStatus,
    pub detail: String,
    pub checked_at: DateTime<Utc>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct UserAccountGrant {
    pub id: GrantId,
    pub tenant_user_id: UserId,
    pub cloud_account_id: AccountId,
    pub allowed_actions: Vec<String>,
    pub allowed_regions: Option<Vec<String>>,
    pub allowed_bundles: Option<Vec<String>>,
    pub allowed_blueprints: Option<Vec<String>>,
    pub status: GrantStatus,
    pub grant_version: i64,
    pub expires_at: Option<DateTime<Utc>>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct UserQuota {
    pub tenant_user_id: UserId,
    pub allowed_regions: Option<Vec<String>>,
    pub allowed_bundles: Option<Vec<String>>,
    pub allowed_blueprints: Option<Vec<String>>,
    pub max_instances: i32,
    pub max_daily_creates: i32,
    pub monthly_traffic_bytes: Option<i64>,
    pub monthly_cost_limit: Option<Money>,
    pub max_bundle_price: Option<Money>,
    pub max_daily_ip_rotations: i32,
    pub max_ddns_bindings: i32,
    pub can_destroy: bool,
    pub can_auto_destroy: bool,
    pub valid_until: Option<DateTime<Utc>>,
    pub version: i64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct UserQuotaCounter {
    pub tenant_user_id: UserId,
    pub active_instances_count: i32,
    pub reserved_instances_count: i32,
    pub daily_create_utc_date: NaiveDate,
    pub daily_creates_used: i32,
    pub daily_creates_reserved: i32,
    pub daily_ip_rot_utc_date: NaiveDate,
    pub daily_ip_rotations_used: i32,
    pub daily_ip_rotations_reserved: i32,
    pub ddns_bindings_used: i32,
    pub ddns_bindings_reserved: i32,
    pub budget_month: NaiveDate,
    pub budget_currency: Currency,
    pub monthly_cost_committed: Money,
    pub monthly_cost_reserved: Money,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct InstanceEntity {
    pub id: InstanceId,
    pub external_id: Uuid,
    pub cloud_account_id: AccountId,
    pub tenant_user_id: Option<UserId>,
    pub aws_account_id: AwsAccountId,
    pub region: String,
    pub availability_zone: String,
    pub cloud_name: String,
    pub display_alias: String,
    pub arn: Option<String>,
    pub resource_generation: i64,
    pub cloud_created_at: Option<DateTime<Utc>>,
    pub platform: InstancePlatform,
    pub blueprint_id: String,
    pub bundle_id: String,
    pub equivalence_group_key: Option<String>,
    pub power_state: InstancePowerState,
    pub lifecycle_state: InstanceLifecycleState,
    pub ownership_status: OwnershipStatus,
    pub ip_address_type: IpAddressType,
    pub public_ipv4: Option<IpAddr>,
    pub private_ipv4: Option<IpAddr>,
    pub ipv6_addresses: Vec<IpAddr>,
    pub is_static_ip: bool,
    pub static_ip_name: Option<String>,
    pub destroy_protected: bool,
    pub monitoring_excluded: bool,
    pub auto_destroy_authorized: bool,
    pub manual_lock: bool,
    pub manual_lock_reason: Option<String>,
    pub manual_lock_expires_at: Option<DateTime<Utc>>,
    pub circuit_breaker_locked: bool,
    pub tags: BTreeMap<String, String>,
    pub version: i64,
    pub last_synced_at: Option<DateTime<Utc>>,
    pub deleted_at: Option<DateTime<Utc>>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct FirewallRuleEntity {
    pub id: FirewallRuleId,
    pub instance_id: InstanceId,
    pub protocol: String,
    pub from_port: i32,
    pub to_port: i32,
    pub cidrs: Vec<String>,
    pub cidr_list_aliases: Vec<String>,
    pub rule_source: String,
    pub sync_state: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct StaticIpEntity {
    pub id: StaticIpId,
    pub external_id: Uuid,
    pub tenant_user_id: Option<UserId>,
    pub cloud_account_id: AccountId,
    pub region: String,
    pub cloud_name: String,
    pub arn: Option<String>,
    pub ip_address: IpAddr,
    pub attached_instance_id: Option<InstanceId>,
    pub is_idle: bool,
    pub lifecycle_state: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SnapshotEntity {
    pub id: SnapshotId,
    pub external_id: Uuid,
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

/// Automated scheduled snapshot policy (`snapshot_policies` & OpenAPI `SnapshotPolicy`).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SnapshotPolicyEntity {
    pub id: SnapshotPolicyId,
    pub external_id: Uuid,
    pub tenant_user_id: UserId,
    pub cloud_account_id: AccountId,
    pub instance_id: InstanceId,
    pub cron_expr: String,
    pub timezone: String,
    pub retain_count: i32,
    pub retain_days: i32,
    pub enabled: bool,
    pub next_run_at: Option<DateTime<Utc>>,
    pub last_run_at: Option<DateTime<Utc>>,
}

pub type SnapshotPolicy = SnapshotPolicyEntity;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AttachedDiskEntity {
    pub id: DiskId,
    pub external_id: Uuid,
    pub tenant_user_id: Option<UserId>,
    pub cloud_account_id: AccountId,
    pub region: String,
    pub attached_instance_id: Option<InstanceId>,
    pub cloud_name: String,
    pub arn: Option<String>,
    pub size_gb: i32,
    pub iops: Option<i32>,
    pub state: String,
}

/// 300s bidirectional traffic fact bucket (`NET-01`, `NULL` means missing, never `0`).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct TrafficMetricBucket {
    pub instance_id: InstanceId,
    pub tenant_user_id: Option<UserId>,
    pub cloud_account_id: AccountId,
    pub resource_generation: i64,
    pub billing_period_month: NaiveDate,
    pub bucket_start: DateTime<Utc>,
    pub bucket_end: DateTime<Utc>,
    pub bytes_in: Option<i64>,
    pub bytes_out: Option<i64>,
    pub data_quality: BucketStatus,
    pub source: String,
    pub revision: i32,
}

impl TrafficMetricBucket {
    #[must_use]
    pub fn total_bytes(&self) -> Option<i64> {
        match (self.bytes_in, self.bytes_out) {
            (Some(i), Some(o)) if i >= 0 && o >= 0 => i.checked_add(o),
            _ => None,
        }
    }

    #[must_use]
    pub fn is_complete_valid(&self) -> bool {
        self.data_quality == BucketStatus::Valid
            && self.bytes_in.is_some_and(|v| v >= 0)
            && self.bytes_out.is_some_and(|v| v >= 0)
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct TrafficSharedPoolLedger {
    pub id: Uuid,
    pub cloud_account_id: AccountId,
    pub region: String,
    pub equivalence_group_key: String,
    pub billing_period_month: NaiveDate,
    pub pool_limit_bytes: Option<i64>,
    pub is_quota_known: bool,
    pub active_instance_count: i32,
    pub deleted_instance_count: i32,
    pub consumed_in_bytes: i64,
    pub consumed_out_bytes: i64,
    pub billable_overage_out_bytes: i64,
    pub unverified_bytes: i64,
    pub revision: i64,
}

/// Multi-scope traffic rule (`traffic_rules` & OpenAPI `TrafficRule`).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct TrafficRuleEntity {
    pub id: TrafficRuleId,
    pub external_id: Uuid,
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
    pub policy_version: i64,
    pub tiers: Vec<TrafficRuleTierEntity>,
}

pub type TrafficRule = TrafficRuleEntity;

/// Multi-tier threshold entry (`traffic_rule_tiers`).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct TrafficRuleTierEntity {
    pub id: TrafficRuleTierId,
    pub traffic_rule_id: TrafficRuleId,
    pub tier_order: i16,
    pub threshold_kind: TrafficTierThresholdKind,
    pub threshold_value: i64,
    pub action_mode: TrafficRuleActionMode,
    pub enabled: bool,
}

pub type TrafficRuleTier = TrafficRuleTierEntity;

/// Explicit per-instance authorization for shared-pool auto-destruction (`traffic_pool_auto_destroy_grants`).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct TrafficPoolAutoDestroyGrantEntity {
    pub id: TrafficPoolAutoDestroyGrantId,
    pub traffic_rule_id: TrafficRuleId,
    pub instance_id: InstanceId,
    pub tenant_user_id: UserId,
    pub cloud_account_id: AccountId,
    pub resource_generation: i64,
    pub authorized: bool,
    pub authorized_by_user_id: UserId,
    pub authorized_at: DateTime<Utc>,
    pub revoked_at: Option<DateTime<Utc>>,
}

pub type TrafficPoolAutoDestroyGrant = TrafficPoolAutoDestroyGrantEntity;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CircuitBreakerLockEntity {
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
    pub version: i64,
}

/// Tier-3 manual stop / maintenance lock (`maintenance_locks` & OpenAPI `MaintenanceLock`).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct MaintenanceLockEntity {
    pub id: MaintenanceLockId,
    pub tenant_user_id: UserId,
    pub cloud_account_id: AccountId,
    pub instance_id: InstanceId,
    pub lock_type: MaintenanceLockKind,
    pub reason: String,
    pub expires_at: Option<DateTime<Utc>>,
    pub released_at: Option<DateTime<Utc>>,
    pub created_by: UserId,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

pub type MaintenanceLock = MaintenanceLockEntity;

/// Active or terminal destruction countdown (`destruction_countdowns` & OpenAPI `DestructionCountdown`).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DestructionCountdownEntity {
    pub id: DestructionCountdownId,
    pub instance_id: InstanceId,
    pub tenant_user_id: UserId,
    pub cloud_account_id: AccountId,
    pub resource_generation: i64,
    pub trigger_path: DestructionTriggerPath,
    pub policy_version: i64,
    pub schedule_version: i64,
    pub status: DestructionState,
    pub notice_accepted: bool,
    pub notice_receipt_id: Option<String>,
    pub notice_sent_at: Option<DateTime<Utc>>,
    pub notice_accepted_at: Option<DateTime<Utc>>,
    pub snapshot_before_destroy: bool,
    pub scheduled_destroy_at: Option<DateTime<Utc>>,
    pub version: i64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct JobEntity {
    pub id: JobId,
    pub external_id: Uuid,
    pub batch_id: Option<BatchId>,
    pub tenant_user_id: Option<UserId>,
    pub actor_user_id: Option<UserId>,
    pub cloud_account_id: Option<AccountId>,
    pub instance_id: Option<InstanceId>,
    pub target_resource_generation: Option<i64>,
    pub policy_version: Option<i64>,
    pub action_type: String,
    pub trigger_source: TriggerSource,
    pub dedupe_key: Option<String>,
    pub status: JobState,
    pub priority_lane: JobPriorityLane,
    pub priority: i32,
    pub execution_version: i64,
    pub lease_owner: Option<String>,
    pub lease_expires_at: Option<DateTime<Utc>>,
    pub step_name: Option<String>,
    pub action_intent_written: bool,
    pub action_intent_id: Option<String>,
    pub attempt_count: i32,
    pub max_attempts: i32,
    pub next_run_at: DateTime<Utc>,
    pub deadline_at: Option<DateTime<Utc>>,
    pub input_ref: serde_json::Value,
    pub checkpoint: serde_json::Value,
    pub cloud_operation_id: Option<String>,
    pub aws_request_id: Option<String>,
    pub last_error_code: Option<String>,
    pub last_error_message: Option<String>,
    pub request_id: Option<String>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AutomationScheduleEntity {
    pub id: ScheduleId,
    pub external_id: Uuid,
    pub tenant_user_id: UserId,
    pub cloud_account_id: AccountId,
    pub instance_id: InstanceId,
    pub resource_generation: i64,
    pub name: String,
    pub schedule_kind: ScheduleKind,
    pub action_kind: ScheduleActionKind,
    pub cron_expr: Option<String>,
    pub iana_timezone: String,
    pub run_at_utc: Option<DateTime<Utc>>,
    pub duration_seconds: Option<i64>,
    pub expires_at: Option<DateTime<Utc>>,
    pub misfire_window_seconds: i32,
    pub is_paused: bool,
    pub schedule_version: i64,
    pub next_run_at: Option<DateTime<Utc>>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct IpRotationPolicyEntity {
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
    /// Minimum cooldown in seconds (default `600`).
    pub cooldown_seconds: i32,
    pub daily_limit: i32,
    pub policy_version: i64,
    pub next_run_at: Option<DateTime<Utc>>,
    pub last_rotated_at: Option<DateTime<Utc>>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct IpRotationBatchEntity {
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

pub type IpRotationBatch = IpRotationBatchEntity;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct IpRotationBatchItemEntity {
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

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DnsProviderEntity {
    pub id: DnsProviderId,
    pub external_id: Uuid,
    pub owner_user_id: Option<UserId>,
    pub is_admin_managed: bool,
    pub provider_type: DnsProviderKind,
    pub name: String,
    pub status: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DnsBindingEntity {
    pub id: DnsBindingId,
    pub external_id: Uuid,
    pub tenant_user_id: UserId,
    pub cloud_account_id: AccountId,
    pub instance_id: InstanceId,
    pub resource_generation: i64,
    pub dns_provider_id: DnsProviderId,
    pub dns_zone_grant_id: DnsZoneGrantId,
    pub fqdn: String,
    pub record_mode: DnsRecordMode,
    pub ttl: i32,
    pub dns_group: String,
    pub proxied: bool,
    pub binding_version: i64,
    pub status: DnsBindingStatus,
    pub propagation_status: DnsPropagationStatus,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct NotificationChannelEntity {
    pub id: NotificationChannelId,
    pub external_id: Uuid,
    pub tenant_user_id: Option<UserId>,
    pub channel_type: NotificationChannelKind,
    pub name: String,
    pub is_enabled: bool,
    pub quiet_iana_timezone: String,
    pub allow_urgent_override: bool,
    pub daily_digest_enabled: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CostSnapshotEntity {
    pub cloud_account_id: AccountId,
    pub payer_account_id: Option<AwsAccountId>,
    pub region: String,
    pub service_name: String,
    pub period_start: NaiveDate,
    pub period_end: NaiveDate,
    pub granularity: String,
    pub amount: Option<Money>,
    pub data_status: CostDataStatus,
    pub cost_source: String,
    pub fetched_at: DateTime<Utc>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CreditBalanceEntity {
    pub cloud_account_id: AccountId,
    pub payer_account_id: AwsAccountId,
    pub credit_source_id: String,
    pub credit_name: String,
    pub balance_type: String,
    pub remaining_amount: Option<Money>,
    pub is_shared: bool,
    pub expires_at: Option<DateTime<Utc>>,
    pub data_status: CostDataStatus,
    pub fetched_at: DateTime<Utc>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct BackupRecordEntity {
    pub id: BackupId,
    pub backup_type: String,
    pub storage_target: String,
    pub manifest_sha256: String,
    pub encryption_key_version: i32,
    pub size_bytes: i64,
    pub status: BackupStatus,
    pub started_at: DateTime<Utc>,
    pub completed_at: Option<DateTime<Utc>>,
    pub verified_at: Option<DateTime<Utc>>,
    pub expires_at: DateTime<Utc>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct MaintenanceStatus {
    pub enabled: bool,
    pub reason: Option<String>,
    pub activated_by_user_id: Option<UserId>,
    pub activated_at: Option<DateTime<Utc>>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ReconciliationState {
    pub mutations_paused: bool,
    pub pause_reason: Option<String>,
    pub last_restore_at: Option<DateTime<Utc>>,
    pub last_reconciled_at: Option<DateTime<Utc>>,
    pub reconciliation_running: bool,
    pub frozen_grants_count: i64,
    pub unknown_jobs_count: i64,
    pub reconciling_countdowns_count: i64,
    pub updated_at: DateTime<Utc>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AuditLogEntry {
    pub occurred_at: DateTime<Utc>,
    pub actor_user_id: Option<UserId>,
    pub beneficiary_user_id: Option<UserId>,
    pub auth_identity_type: AuthIdentityType,
    pub source_ip: Option<IpAddr>,
    pub entry_point: AuditEntryPoint,
    pub cloud_account_id: Option<AccountId>,
    pub region: Option<String>,
    pub instance_id: Option<InstanceId>,
    pub resource_generation: Option<i64>,
    pub action: String,
    pub policy_id: Option<Uuid>,
    pub threshold_evidence: Option<serde_json::Value>,
    pub before_state: Option<serde_json::Value>,
    pub after_state: Option<serde_json::Value>,
    pub request_id: Option<String>,
    pub aws_request_id: Option<String>,
    pub job_id: Option<JobId>,
    pub attempt_count: i32,
    pub duration_ms: Option<i32>,
    pub outcome: AuditOutcome,
    pub error_code: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct OverviewSummary {
    pub total_instances: i32,
    pub running_instances: i32,
    pub stopped_instances: i32,
    pub breaker_locked_instances: i32,
    pub pending_destructions: i32,
    pub active_alerts: i32,
    pub active_jobs: i32,
    pub month_bytes_in: i64,
    pub month_bytes_out: i64,
    pub month_estimated_cost: Money,
    pub updated_at: DateTime<Utc>,
}

#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct EncryptedPayload {
    pub key_version: i32,
    pub nonce: Vec<u8>,
    pub ciphertext: Vec<u8>,
}

#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EgressPurpose {
    NotificationWebhook,
    NotificationBark,
    NotificationSmtp,
    DnsWebhook,
    PublicProviderApi,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ValidatedEgressTarget {
    pub normalized_url: String,
    pub host: String,
    pub port: u16,
    pub resolved_ips: Vec<IpAddr>,
    pub allowlist_matched: Option<IpNet>,
}
