//! Frozen async traits and provider/repository contracts (`GA` freeze).

use crate::auth::{AuthPrincipal, PermissionCapability, PermissionCheckStatus};
use crate::domain::*;
use crate::error::CoreResult;
use crate::id::*;
use crate::money::{CostDataStatus, Money};
use crate::states::*;
use async_trait::async_trait;
use chrono::{DateTime, NaiveDate, Utc};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::net::{IpAddr, SocketAddr};
use zeroize::Zeroizing;

pub trait Clock: Send + Sync {
    fn now_utc(&self) -> DateTime<Utc>;
}

#[async_trait]
pub trait SecretCipher: Send + Sync {
    fn current_key_version(&self) -> i32;
    fn encrypt(&self, aad: &[u8], plaintext: &[u8]) -> CoreResult<EncryptedPayload>;
    fn decrypt(&self, aad: &[u8], payload: &EncryptedPayload) -> CoreResult<Zeroizing<Vec<u8>>>;
}

#[async_trait]
pub trait EgressValidator: Send + Sync {
    async fn validate_url(
        &self,
        raw_url: &str,
        purpose: EgressPurpose,
    ) -> CoreResult<ValidatedEgressTarget>;

    async fn resolve_and_verify_socket(
        &self,
        host: &str,
        port: u16,
        purpose: EgressPurpose,
    ) -> CoreResult<Vec<SocketAddr>>;
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CloudCallContext {
    pub account_id: AccountId,
    pub aws_account_id: AwsAccountId,
    pub region: String,
    pub credential_id: CredentialId,
    pub credential_version: i64,
    pub request_id: RequestId,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CallerIdentityInfo {
    pub aws_account_id: AwsAccountId,
    pub arn: String,
    pub user_id: String,
}

#[derive(Clone, Debug)]
pub struct AssumedRoleSession {
    pub access_key_id: String,
    pub secret_access_key: Zeroizing<String>,
    pub session_token: Zeroizing<String>,
    pub expiration: DateTime<Utc>,
    pub assumed_role_arn: String,
}

#[async_trait]
pub trait StsClient: Send + Sync {
    async fn get_caller_identity(&self, ctx: &CloudCallContext) -> CoreResult<CallerIdentityInfo>;
    async fn assume_role(
        &self,
        ctx: &CloudCallContext,
        role_arn: &str,
        external_id: Option<&str>,
        session_name: &str,
        duration_seconds: i32,
        inline_policy: Option<&str>,
    ) -> CoreResult<AssumedRoleSession>;
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct LightsailRegionInfo {
    pub name: String,
    pub display_name: String,
    pub availability_zones: Vec<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct LightsailBundleInfo {
    pub bundle_id: String,
    pub name: String,
    pub cpu_count: i32,
    pub ram_size_gb: f64,
    pub disk_size_gb: i32,
    pub power: i32,
    pub price_usd: f64,
    pub transfer_per_month_gb: i32,
    pub public_ipv4_count: i32,
    pub supported_platforms: Vec<String>,
    pub is_active: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct LightsailBlueprintInfo {
    pub blueprint_id: String,
    pub name: String,
    pub platform: InstancePlatform,
    pub blueprint_type: String,
    pub min_power: i32,
    pub is_active: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct LightsailInstanceInfo {
    pub name: String,
    pub arn: String,
    pub created_at: DateTime<Utc>,
    pub region: String,
    pub availability_zone: String,
    pub blueprint_id: String,
    pub bundle_id: String,
    pub state: InstancePowerState,
    pub ip_address_type: IpAddressType,
    pub public_ipv4: Option<IpAddr>,
    pub private_ipv4: Option<IpAddr>,
    pub ipv6_addresses: Vec<IpAddr>,
    pub is_static_ip: bool,
    pub monthly_transfer_gb: Option<i32>,
    pub tags: BTreeMap<String, String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct LightsailOperationInfo {
    pub id: String,
    pub operation_type: String,
    pub status: String,
    pub resource_name: String,
    pub created_at: DateTime<Utc>,
    pub error_code: Option<String>,
    pub error_details: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct LightsailMetricDatapoint {
    pub timestamp: DateTime<Utc>,
    pub sum: Option<f64>,
    pub unit: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct LightsailPortInfo {
    pub protocol: String,
    pub from_port: i32,
    pub to_port: i32,
    pub cidrs: Vec<String>,
    pub cidr_list_aliases: Vec<String>,
}

#[derive(Clone, Debug)]
pub struct LightsailAccessDetails {
    pub protocol: String,
    pub username: Option<String>,
    pub ip_address: Option<IpAddr>,
    pub private_key: Option<Zeroizing<String>>,
    pub cert_key: Option<String>,
    pub password: Option<Zeroizing<String>>,
    pub password_ciphertext: Option<String>,
    pub key_pair_name: Option<String>,
    pub expires_at: Option<DateTime<Utc>>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CreateLightsailInstanceSpec {
    pub instance_name: String,
    pub availability_zone: String,
    pub blueprint_id: String,
    pub bundle_id: String,
    pub key_pair_name: Option<String>,
    pub user_data: Option<String>,
    pub ip_address_type: IpAddressType,
    pub tags: BTreeMap<String, String>,
}

#[async_trait]
pub trait LightsailClient: Send + Sync {
    async fn get_regions(&self, ctx: &CloudCallContext) -> CoreResult<Vec<LightsailRegionInfo>>;
    async fn get_bundles(&self, ctx: &CloudCallContext) -> CoreResult<Vec<LightsailBundleInfo>>;
    async fn get_blueprints(
        &self,
        ctx: &CloudCallContext,
    ) -> CoreResult<Vec<LightsailBlueprintInfo>>;
    async fn get_instances(&self, ctx: &CloudCallContext)
        -> CoreResult<Vec<LightsailInstanceInfo>>;
    async fn get_instance(
        &self,
        ctx: &CloudCallContext,
        name: &str,
    ) -> CoreResult<Option<LightsailInstanceInfo>>;
    async fn get_instance_state(
        &self,
        ctx: &CloudCallContext,
        name: &str,
    ) -> CoreResult<InstancePowerState>;
    async fn get_instance_port_states(
        &self,
        ctx: &CloudCallContext,
        name: &str,
    ) -> CoreResult<Vec<LightsailPortInfo>>;
    async fn get_instance_metric_data(
        &self,
        ctx: &CloudCallContext,
        instance_name: &str,
        metric_name: &str,
        start_time: DateTime<Utc>,
        end_time: DateTime<Utc>,
        period_seconds: i32,
    ) -> CoreResult<Vec<LightsailMetricDatapoint>>;
    async fn get_operations_for_resource(
        &self,
        ctx: &CloudCallContext,
        resource_name: &str,
    ) -> CoreResult<Vec<LightsailOperationInfo>>;
    async fn get_operation(
        &self,
        ctx: &CloudCallContext,
        operation_id: &str,
    ) -> CoreResult<LightsailOperationInfo>;
    async fn get_instance_access_details(
        &self,
        ctx: &CloudCallContext,
        instance_name: &str,
        protocol: &str,
    ) -> CoreResult<LightsailAccessDetails>;

    async fn create_instances(
        &self,
        ctx: &CloudCallContext,
        spec: &CreateLightsailInstanceSpec,
    ) -> CoreResult<Vec<LightsailOperationInfo>>;
    async fn delete_instance(
        &self,
        ctx: &CloudCallContext,
        instance_name: &str,
        force_delete_add_ons: bool,
    ) -> CoreResult<Vec<LightsailOperationInfo>>;
    async fn start_instance(
        &self,
        ctx: &CloudCallContext,
        instance_name: &str,
    ) -> CoreResult<Vec<LightsailOperationInfo>>;
    async fn stop_instance(
        &self,
        ctx: &CloudCallContext,
        instance_name: &str,
    ) -> CoreResult<Vec<LightsailOperationInfo>>;
    async fn reboot_instance(
        &self,
        ctx: &CloudCallContext,
        instance_name: &str,
    ) -> CoreResult<Vec<LightsailOperationInfo>>;
    async fn set_ip_address_type(
        &self,
        ctx: &CloudCallContext,
        resource_name: &str,
        ip_address_type: IpAddressType,
    ) -> CoreResult<Vec<LightsailOperationInfo>>;
    async fn put_instance_public_ports(
        &self,
        ctx: &CloudCallContext,
        instance_name: &str,
        ports: &[LightsailPortInfo],
    ) -> CoreResult<Vec<LightsailOperationInfo>>;
    async fn allocate_static_ip(
        &self,
        ctx: &CloudCallContext,
        static_ip_name: &str,
    ) -> CoreResult<Vec<LightsailOperationInfo>>;
    async fn attach_static_ip(
        &self,
        ctx: &CloudCallContext,
        static_ip_name: &str,
        instance_name: &str,
    ) -> CoreResult<Vec<LightsailOperationInfo>>;
    async fn detach_static_ip(
        &self,
        ctx: &CloudCallContext,
        static_ip_name: &str,
    ) -> CoreResult<Vec<LightsailOperationInfo>>;
    async fn release_static_ip(
        &self,
        ctx: &CloudCallContext,
        static_ip_name: &str,
    ) -> CoreResult<Vec<LightsailOperationInfo>>;
    async fn create_key_pair(
        &self,
        ctx: &CloudCallContext,
        key_pair_name: &str,
        tags: &BTreeMap<String, String>,
    ) -> CoreResult<(String, Option<Zeroizing<String>>)>;
    async fn delete_key_pair(&self, ctx: &CloudCallContext, key_pair_name: &str) -> CoreResult<()>;
    async fn create_instance_snapshot(
        &self,
        ctx: &CloudCallContext,
        instance_name: &str,
        snapshot_name: &str,
        tags: &BTreeMap<String, String>,
    ) -> CoreResult<Vec<LightsailOperationInfo>>;
    async fn delete_instance_snapshot(
        &self,
        ctx: &CloudCallContext,
        snapshot_name: &str,
    ) -> CoreResult<Vec<LightsailOperationInfo>>;
    async fn tag_resource(
        &self,
        ctx: &CloudCallContext,
        resource_name: &str,
        tags: &BTreeMap<String, String>,
    ) -> CoreResult<Vec<LightsailOperationInfo>>;
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ServiceQuotaItem {
    pub quota_code: String,
    pub quota_name: String,
    pub value: Option<f64>,
    pub adjustable: bool,
}

#[async_trait]
pub trait ServiceQuotasClient: Send + Sync {
    async fn list_service_quotas(
        &self,
        ctx: &CloudCallContext,
        service_code: &str,
    ) -> CoreResult<Vec<ServiceQuotaItem>>;
    async fn get_service_quota(
        &self,
        ctx: &CloudCallContext,
        service_code: &str,
        quota_code: &str,
    ) -> CoreResult<ServiceQuotaItem>;
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Route53HostedZone {
    pub id: String,
    pub name: String,
    pub is_private: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Route53RecordSet {
    pub name: String,
    pub record_type: DnsRecordType,
    pub ttl: i64,
    pub values: Vec<String>,
}

#[async_trait]
pub trait Route53Client: Send + Sync {
    async fn list_hosted_zones(&self, ctx: &CloudCallContext)
        -> CoreResult<Vec<Route53HostedZone>>;
    async fn list_resource_record_sets(
        &self,
        ctx: &CloudCallContext,
        hosted_zone_id: &str,
    ) -> CoreResult<Vec<Route53RecordSet>>;
    async fn upsert_record_set(
        &self,
        ctx: &CloudCallContext,
        hosted_zone_id: &str,
        record: &Route53RecordSet,
    ) -> CoreResult<String>;
    async fn delete_record_set(
        &self,
        ctx: &CloudCallContext,
        hosted_zone_id: &str,
        record: &Route53RecordSet,
    ) -> CoreResult<String>;
    async fn get_change_status(
        &self,
        ctx: &CloudCallContext,
        change_id: &str,
    ) -> CoreResult<String>;
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CostQueryRow {
    pub period_start: NaiveDate,
    pub period_end: NaiveDate,
    pub service_name: String,
    pub amount: Option<Money>,
    pub status: CostDataStatus,
}

#[async_trait]
pub trait CostExplorerClient: Send + Sync {
    async fn get_cost_and_usage(
        &self,
        ctx: &CloudCallContext,
        start: NaiveDate,
        end: NaiveDate,
        granularity: &str,
    ) -> CoreResult<Vec<CostQueryRow>>;
    async fn get_cost_forecast(
        &self,
        ctx: &CloudCallContext,
        start: NaiveDate,
        end: NaiveDate,
    ) -> CoreResult<(Option<Money>, CostDataStatus)>;
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct BillingCreditItem {
    pub credit_source_id: String,
    pub credit_name: String,
    pub balance_type: String,
    pub remaining_amount: Option<Money>,
    pub payer_account_id: AwsAccountId,
    pub expires_at: Option<DateTime<Utc>>,
}

#[async_trait]
pub trait BillingClient: Send + Sync {
    async fn get_credits(
        &self,
        ctx: &CloudCallContext,
    ) -> CoreResult<(Vec<BillingCreditItem>, CostDataStatus)>;
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AwsBudgetItem {
    pub budget_name: String,
    pub limit_amount: Option<Money>,
    pub actual_spend: Option<Money>,
    pub forecasted_spend: Option<Money>,
}

#[async_trait]
pub trait BudgetsClient: Send + Sync {
    async fn describe_budgets(
        &self,
        ctx: &CloudCallContext,
    ) -> CoreResult<(Vec<AwsBudgetItem>, CostDataStatus)>;
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DnsZoneInfo {
    pub zone_id: String,
    pub zone_name: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DnsRemoteRecord {
    pub provider_record_id: Option<String>,
    pub fqdn: String,
    pub record_type: DnsRecordType,
    pub value: String,
    pub ttl: i32,
    pub proxied: Option<bool>,
    pub version: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DnsSyncResult {
    pub record_type: DnsRecordType,
    pub status: DnsSyncState,
    pub provider_record_id: Option<String>,
    pub new_version: Option<String>,
    pub message: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DnsUpsertRequest {
    pub zone: String,
    pub fqdn: String,
    pub record_type: DnsRecordType,
    pub desired_values: Vec<String>,
    pub ttl: i32,
    pub proxied: bool,
    pub expected_version: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DnsWithdrawRequest {
    pub zone: String,
    pub fqdn: String,
    pub record_type: DnsRecordType,
    pub remove_values: Vec<String>,
    pub expected_version: Option<String>,
}

#[async_trait]
pub trait DnsProvider: Send + Sync {
    fn kind(&self) -> DnsProviderKind;
    async fn list_zones(&self) -> CoreResult<Vec<DnsZoneInfo>>;
    async fn query_records(
        &self,
        zone: &str,
        fqdn: &str,
        record_types: &[DnsRecordType],
    ) -> CoreResult<Vec<DnsRemoteRecord>>;
    async fn upsert_record_members(&self, req: &DnsUpsertRequest) -> CoreResult<DnsSyncResult>;
    async fn withdraw_record_members(&self, req: &DnsWithdrawRequest) -> CoreResult<DnsSyncResult>;
    async fn health_check(&self) -> CoreResult<()>;
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct NotificationMessage {
    pub event_id: String,
    pub delivery_id: String,
    pub dedup_key: String,
    pub timestamp: DateTime<Utc>,
    pub category: String,
    pub severity: NotificationSeverity,
    pub title: String,
    pub summary: String,
    pub beneficiary_user_id: Option<UserId>,
    pub resource: Option<serde_json::Value>,
    pub details: serde_json::Value,
    pub action_url: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct NotificationReceipt {
    pub accepted: bool,
    pub receipt_id: String,
    pub received_at: DateTime<Utc>,
    pub message: Option<String>,
}

#[async_trait]
pub trait NotificationChannel: Send + Sync {
    fn kind(&self) -> NotificationChannelKind;
    async fn send(&self, message: &NotificationMessage) -> CoreResult<NotificationReceipt>;
    async fn test_connection(&self) -> CoreResult<NotificationReceipt>;
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct EnqueueJobRequest {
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
    pub priority_lane: JobPriorityLane,
    pub priority: i32,
    pub max_attempts: i32,
    pub deadline_at: Option<DateTime<Utc>>,
    pub input_ref: serde_json::Value,
    pub request_id: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct JobCheckpointUpdate {
    pub step_name: String,
    pub action_intent_written: bool,
    pub action_intent_id: Option<String>,
    pub cloud_operation_id: Option<String>,
    pub aws_request_id: Option<String>,
    pub checkpoint: serde_json::Value,
}

#[async_trait]
pub trait JobQueue: Send + Sync {
    async fn enqueue(&self, req: EnqueueJobRequest) -> CoreResult<JobEntity>;
    async fn claim_next(
        &self,
        worker_id: &str,
        lease_ttl_secs: i64,
    ) -> CoreResult<Option<JobEntity>>;
    async fn heartbeat(
        &self,
        job_id: JobId,
        execution_version: i64,
        lease_ttl_secs: i64,
    ) -> CoreResult<bool>;
    async fn checkpoint(
        &self,
        job_id: JobId,
        execution_version: i64,
        update: &JobCheckpointUpdate,
    ) -> CoreResult<()>;
    async fn complete_succeeded(
        &self,
        job_id: JobId,
        execution_version: i64,
        result: Option<serde_json::Value>,
    ) -> CoreResult<()>;
    async fn fail_or_retry(
        &self,
        job_id: JobId,
        execution_version: i64,
        error_code: &str,
        error_message: &str,
        retry_at: Option<DateTime<Utc>>,
    ) -> CoreResult<()>;
    async fn mark_unknown_outcome(
        &self,
        job_id: JobId,
        execution_version: i64,
        reason: &str,
    ) -> CoreResult<()>;
    async fn cancel_pre_intent(&self, job_id: JobId, reason: &str) -> CoreResult<()>;
    async fn reclaim_expired_leases(&self) -> CoreResult<u64>;
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CommandEnvelope {
    pub principal: AuthPrincipal,
    pub request_id: RequestId,
    pub idempotency_key: Option<IdempotencyKey>,
    pub confirmation_token: Option<String>,
    pub action: String,
    pub target_resources: Vec<ResourceGenerationRef>,
    pub payload: serde_json::Value,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CommandOutcome {
    pub status_code: u16,
    pub replayed: bool,
    pub job_id: Option<JobId>,
    pub batch_id: Option<BatchId>,
    pub body: serde_json::Value,
}

#[async_trait]
pub trait CommandBus: Send + Sync {
    async fn dispatch(&self, cmd: CommandEnvelope) -> CoreResult<CommandOutcome>;
}

#[async_trait]
pub trait UserRepo: Send + Sync {
    async fn find_by_id(
        &self,
        principal: &AuthPrincipal,
        id: UserId,
    ) -> CoreResult<Option<UserEntity>>;
    async fn find_by_username_for_auth(&self, username: &str) -> CoreResult<Option<UserEntity>>;
    async fn list_users(
        &self,
        principal: &AuthPrincipal,
        page: &PageRequest,
    ) -> CoreResult<(Vec<UserEntity>, PaginationMeta)>;
}

#[async_trait]
pub trait AccountRepo: Send + Sync {
    async fn find_by_id(
        &self,
        principal: &AuthPrincipal,
        id: AccountId,
    ) -> CoreResult<Option<CloudAccountEntity>>;
    async fn list_accounts(
        &self,
        principal: &AuthPrincipal,
        page: &PageRequest,
    ) -> CoreResult<(Vec<CloudAccountEntity>, PaginationMeta)>;
    async fn list_permission_checks(
        &self,
        principal: &AuthPrincipal,
        account_id: AccountId,
    ) -> CoreResult<Vec<PermissionCheckItem>>;
}

#[async_trait]
pub trait GrantRepo: Send + Sync {
    async fn find_active_grant(
        &self,
        principal: &AuthPrincipal,
        user_id: UserId,
        account_id: AccountId,
    ) -> CoreResult<Option<UserAccountGrant>>;
}

#[async_trait]
pub trait QuotaRepo: Send + Sync {
    async fn get_user_quota(
        &self,
        principal: &AuthPrincipal,
        user_id: UserId,
    ) -> CoreResult<Option<UserQuota>>;
    async fn get_user_counters(
        &self,
        principal: &AuthPrincipal,
        user_id: UserId,
    ) -> CoreResult<Option<UserQuotaCounter>>;
}

#[async_trait]
pub trait InstanceRepo: Send + Sync {
    async fn find_by_id(
        &self,
        principal: &AuthPrincipal,
        id: InstanceId,
    ) -> CoreResult<Option<InstanceEntity>>;
    async fn list_instances(
        &self,
        principal: &AuthPrincipal,
        page: &PageRequest,
    ) -> CoreResult<(Vec<InstanceEntity>, PaginationMeta)>;
}

#[async_trait]
pub trait MeteringRepo: Send + Sync {
    async fn upsert_buckets_300s(&self, buckets: &[TrafficMetricBucket]) -> CoreResult<u64>;
    async fn get_shared_pool_ledger(
        &self,
        account_id: AccountId,
        region: &str,
        equivalence_group_key: &str,
        billing_period_month: NaiveDate,
    ) -> CoreResult<Option<TrafficSharedPoolLedger>>;
}

#[async_trait]
pub trait TrafficRuleRepo: Send + Sync {
    async fn find_rule_by_id(
        &self,
        principal: &AuthPrincipal,
        id: TrafficRuleId,
    ) -> CoreResult<Option<TrafficRuleEntity>>;
    async fn list_rules_for_scope(
        &self,
        principal: &AuthPrincipal,
        scope_type: TrafficScopeType,
    ) -> CoreResult<Vec<TrafficRuleEntity>>;
    async fn is_pool_auto_destroy_authorized(
        &self,
        rule_id: TrafficRuleId,
        instance_id: InstanceId,
        resource_generation: i64,
    ) -> CoreResult<bool>;
}

#[async_trait]
pub trait MaintenanceLockRepo: Send + Sync {
    async fn list_active_locks(
        &self,
        principal: &AuthPrincipal,
        instance_id: Option<InstanceId>,
    ) -> CoreResult<Vec<MaintenanceLockEntity>>;
}

#[async_trait]
pub trait SnapshotPolicyRepo: Send + Sync {
    async fn find_by_instance(
        &self,
        principal: &AuthPrincipal,
        instance_id: InstanceId,
    ) -> CoreResult<Option<SnapshotPolicyEntity>>;
}

#[async_trait]
pub trait ScheduleRepo: Send + Sync {
    async fn list_due_schedules(
        &self,
        now: DateTime<Utc>,
        limit: u32,
    ) -> CoreResult<Vec<AutomationScheduleEntity>>;
}

#[async_trait]
pub trait DnsRepo: Send + Sync {
    async fn find_binding_by_id(
        &self,
        principal: &AuthPrincipal,
        id: DnsBindingId,
    ) -> CoreResult<Option<DnsBindingEntity>>;
}

#[async_trait]
pub trait NotificationRepo: Send + Sync {
    async fn find_channel_by_id(
        &self,
        principal: &AuthPrincipal,
        id: NotificationChannelId,
    ) -> CoreResult<Option<NotificationChannelEntity>>;
}

#[async_trait]
pub trait CostRepo: Send + Sync {
    async fn list_cost_snapshots(
        &self,
        principal: &AuthPrincipal,
        account_id: AccountId,
    ) -> CoreResult<Vec<CostSnapshotEntity>>;
    async fn list_credits(
        &self,
        principal: &AuthPrincipal,
        account_id: AccountId,
    ) -> CoreResult<Vec<CreditBalanceEntity>>;
}

#[async_trait]
pub trait AuditRepo: Send + Sync {
    async fn append_audit(&self, entry: &AuditLogEntry) -> CoreResult<()>;
}

#[async_trait]
pub trait JobRepo: Send + Sync {
    async fn find_job_by_id(
        &self,
        principal: &AuthPrincipal,
        id: JobId,
    ) -> CoreResult<Option<JobEntity>>;
}

#[async_trait]
pub trait BackupRepo: Send + Sync {
    async fn get_reconciliation_mode(&self) -> CoreResult<SystemOperatingMode>;
    async fn list_backups(&self, principal: &AuthPrincipal) -> CoreResult<Vec<BackupRecordEntity>>;
}

/// Maintenance mode & post-restore reconciliation contract (`GET/POST /api/v1/system/maintenance` & `/reconciliation*`).
#[async_trait]
pub trait MaintenanceAndReconciliationRepo: Send + Sync {
    async fn get_maintenance_status(&self) -> CoreResult<MaintenanceStatus>;
    async fn set_maintenance_mode(
        &self,
        principal: &AuthPrincipal,
        enabled: bool,
        reason: Option<&str>,
    ) -> CoreResult<MaintenanceStatus>;
    async fn get_reconciliation_state(&self) -> CoreResult<ReconciliationState>;
    async fn set_reconciliation_running(&self, running: bool) -> CoreResult<()>;
    async fn resume_mutations(
        &self,
        principal: &AuthPrincipal,
        reason: Option<&str>,
    ) -> CoreResult<ReconciliationState>;
}

#[async_trait]
pub trait ReconciliationService: Send + Sync {
    async fn get_state(&self, principal: &AuthPrincipal) -> CoreResult<ReconciliationState>;
    async fn run_reconciliation(
        &self,
        principal: &AuthPrincipal,
        account_ids: Option<&[AccountId]>,
        include_dns: bool,
        include_jobs: bool,
        reason: Option<&str>,
    ) -> CoreResult<ReconciliationState>;
    async fn resume_mutations(
        &self,
        principal: &AuthPrincipal,
        reason: Option<&str>,
    ) -> CoreResult<ReconciliationState>;
}

#[async_trait]
pub trait OverviewRepo: Send + Sync {
    async fn get_overview(&self, principal: &AuthPrincipal) -> CoreResult<OverviewSummary>;
}

pub type CapabilityReport = Vec<(PermissionCapability, PermissionCheckStatus)>;
