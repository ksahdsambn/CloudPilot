use chrono::{DateTime, Utc};
use cp_core::{
    AccountId, AuthPrincipal, BatchId, CommandOutcome, CoreError, CoreResult, Currency, ErrorCode,
    IdempotencyKey, InstanceId, JobId, JobPriorityLane, Money, NotificationChannelId,
    NotificationSeverity, QuotaReservationId, RequestId, ResourceGenerationRef, TriggerSource,
    UserId,
};
use cp_domain::authz::AuthzAction;
use cp_domain::quotas::QuotaActionType;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::net::IpAddr;
use std::time::Duration;
use uuid::Uuid;

/// Canonical command taxonomy handled by [`super::PgCommandBus`].
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CommandKind {
    CreateInstance,
    CloneInstance,
    RestoreSnapshot,
    StartInstance,
    StopInstance,
    RebootInstance,
    RotateIp,
    DestroyInstance,
    UnlockProtection,
    LockProtection,
    AutoDestroyEnable,
    CreateSnapshot,
    DeleteSnapshot,
    ManageFirewall,
    ManageStaticIp,
    BindDdns,
    ManageDns,
    AccountCreate,
    AccountRotate,
    AccountDisable,
    GrantUpdate,
    QuotaUpdate,
    BackupRestore,
    TransferOwnership,
    BatchAction,
}

impl CommandKind {
    pub fn parse(raw: &str) -> CoreResult<Self> {
        match raw.trim() {
            "create" | "create_instance" | "compute.create" => Ok(Self::CreateInstance),
            "clone_instance" | "compute.clone" => Ok(Self::CloneInstance),
            "restore_snapshot" | "compute.restore_snapshot" => Ok(Self::RestoreSnapshot),
            "start" | "start_instance" | "compute.start" => Ok(Self::StartInstance),
            "stop" | "stop_instance" | "compute.stop" => Ok(Self::StopInstance),
            "reboot" | "reboot_instance" | "compute.reboot" => Ok(Self::RebootInstance),
            "rotate_ip" | "compute.rotate_ip" => Ok(Self::RotateIp),
            "delete" | "destroy" | "delete_instance" | "compute.destroy" => {
                Ok(Self::DestroyInstance)
            }
            "unlock_protection" | "protection_lock.disable" | "compute.unlock_protection" => {
                Ok(Self::UnlockProtection)
            }
            "lock_protection" | "protection_lock.enable" | "compute.lock_protection" => {
                Ok(Self::LockProtection)
            }
            "auto_destroy_enable" | "policies.auto_destroy.enable" => Ok(Self::AutoDestroyEnable),
            "snapshot" | "create_snapshot" | "compute.snapshot" => Ok(Self::CreateSnapshot),
            "delete_snapshot" | "compute.delete_snapshot" => Ok(Self::DeleteSnapshot),
            "firewall_update" | "compute.firewall" => Ok(Self::ManageFirewall),
            "static_ip_allocate" | "static_ip_attach" | "static_ip_detach"
            | "static_ip_release" | "compute.static_ip" => Ok(Self::ManageStaticIp),
            "bind_ddns" | "dns.bind_ddns" => Ok(Self::BindDdns),
            "dns_sync" | "dns_withdraw" | "dns.sync" => Ok(Self::ManageDns),
            "account_create" | "accounts.create" => Ok(Self::AccountCreate),
            "account_rotate" | "accounts.rotate" => Ok(Self::AccountRotate),
            "account_disable" | "accounts.disable" => Ok(Self::AccountDisable),
            "grant_update" | "grants.update" | "grants.revoke" => Ok(Self::GrantUpdate),
            "quota_update" | "update_user_quotas" | "quotas.update" => Ok(Self::QuotaUpdate),
            "backup_restore" | "system.backup.restore" => Ok(Self::BackupRestore),
            "transfer_ownership" | "compute.transfer_ownership" => Ok(Self::TransferOwnership),
            "batch" | "compute.batch" => Ok(Self::BatchAction),
            other => Err(CoreError::new(
                ErrorCode::ValidationError,
                format!("unsupported command action: {other}"),
            )
            .with_detail("action", "unknown command action")),
        }
    }

    #[must_use]
    pub const fn job_action_str(self) -> &'static str {
        match self {
            Self::CreateInstance => "create_instance",
            Self::CloneInstance => "clone_instance",
            Self::RestoreSnapshot => "restore_snapshot",
            Self::StartInstance => "start_instance",
            Self::StopInstance => "stop_instance",
            Self::RebootInstance => "reboot_instance",
            Self::RotateIp => "rotate_ip",
            Self::DestroyInstance => "delete_instance",
            Self::UnlockProtection => "unlock_protection",
            Self::LockProtection => "lock_protection",
            Self::AutoDestroyEnable => "auto_destroy_enable",
            Self::CreateSnapshot => "create_snapshot",
            Self::DeleteSnapshot => "delete_snapshot",
            Self::ManageFirewall => "firewall_update",
            Self::ManageStaticIp => "static_ip",
            Self::BindDdns => "bind_ddns",
            Self::ManageDns => "dns_sync",
            Self::AccountCreate => "account_create",
            Self::AccountRotate => "account_rotate",
            Self::AccountDisable => "account_disable",
            Self::GrantUpdate => "grant_update",
            Self::QuotaUpdate => "quota_update",
            Self::BackupRestore => "backup_restore",
            Self::TransferOwnership => "transfer_ownership",
            Self::BatchAction => "batch",
        }
    }

    #[must_use]
    pub const fn requires_confirmation(self) -> bool {
        matches!(
            self,
            Self::DestroyInstance
                | Self::UnlockProtection
                | Self::AccountCreate
                | Self::AccountRotate
                | Self::AccountDisable
                | Self::GrantUpdate
                | Self::QuotaUpdate
                | Self::BackupRestore
                | Self::AutoDestroyEnable
                | Self::TransferOwnership
        )
    }

    #[must_use]
    pub const fn is_admin_only(self) -> bool {
        matches!(
            self,
            Self::AccountCreate
                | Self::AccountRotate
                | Self::AccountDisable
                | Self::GrantUpdate
                | Self::QuotaUpdate
                | Self::BackupRestore
                | Self::TransferOwnership
        )
    }

    #[must_use]
    pub const fn is_instance_scoped(self) -> bool {
        matches!(
            self,
            Self::StartInstance
                | Self::StopInstance
                | Self::RebootInstance
                | Self::RotateIp
                | Self::DestroyInstance
                | Self::UnlockProtection
                | Self::LockProtection
                | Self::AutoDestroyEnable
                | Self::CreateSnapshot
                | Self::DeleteSnapshot
                | Self::ManageFirewall
                | Self::ManageStaticIp
                | Self::BindDdns
                | Self::ManageDns
                | Self::TransferOwnership
        )
    }

    #[must_use]
    pub const fn authz_action(self) -> AuthzAction {
        match self {
            Self::CreateInstance | Self::CloneInstance | Self::RestoreSnapshot => {
                AuthzAction::CreateInstance
            }
            Self::StartInstance => AuthzAction::StartInstance,
            Self::StopInstance => AuthzAction::StopInstance,
            Self::RebootInstance => AuthzAction::RebootInstance,
            Self::RotateIp => AuthzAction::RotateIp,
            Self::DestroyInstance | Self::AutoDestroyEnable => AuthzAction::DestroyInstance,
            Self::UnlockProtection | Self::LockProtection => AuthzAction::ManageProtectionLock,
            Self::CreateSnapshot | Self::DeleteSnapshot => AuthzAction::Snapshot,
            Self::ManageFirewall => AuthzAction::ManageFirewall,
            Self::ManageStaticIp => AuthzAction::ManageStaticIp,
            Self::BindDdns | Self::ManageDns => AuthzAction::ManageDns,
            Self::AccountCreate | Self::AccountRotate | Self::AccountDisable => {
                AuthzAction::ManageAccount
            }
            Self::GrantUpdate => AuthzAction::ManageGrants,
            Self::QuotaUpdate | Self::BackupRestore => AuthzAction::ManageAccount,
            Self::TransferOwnership => AuthzAction::TransferOwnership,
            Self::BatchAction => AuthzAction::ReadResource,
        }
    }

    #[must_use]
    pub const fn accepted_api_scopes(self) -> &'static [&'static str] {
        match self {
            Self::CreateInstance | Self::CloneInstance | Self::RestoreSnapshot => {
                &["instances:create", "instances:write", "*"]
            }
            Self::DestroyInstance | Self::AutoDestroyEnable => {
                &["instances:destroy", "instances:write", "*"]
            }
            Self::StartInstance
            | Self::StopInstance
            | Self::RebootInstance
            | Self::RotateIp
            | Self::UnlockProtection
            | Self::LockProtection
            | Self::BatchAction => &["instances:write", "*"],
            Self::CreateSnapshot | Self::DeleteSnapshot => {
                &["snapshots:write", "instances:write", "*"]
            }
            Self::ManageFirewall | Self::ManageStaticIp => {
                &["network:write", "instances:write", "*"]
            }
            Self::BindDdns | Self::ManageDns => &["dns:write", "*"],
            Self::AccountCreate
            | Self::AccountRotate
            | Self::AccountDisable
            | Self::GrantUpdate => &["accounts:write", "admin", "*"],
            Self::QuotaUpdate => &["quotas:write", "admin", "*"],
            Self::BackupRestore => &["backups:write", "admin", "*"],
            Self::TransferOwnership => &["admin", "*"],
        }
    }

    #[must_use]
    pub const fn quota_action_type(self) -> Option<QuotaActionType> {
        match self {
            Self::CreateInstance => Some(QuotaActionType::CreateInstance),
            Self::CloneInstance => Some(QuotaActionType::CloneInstance),
            Self::RestoreSnapshot => Some(QuotaActionType::RestoreSnapshot),
            Self::RotateIp => Some(QuotaActionType::RotateIp),
            Self::BindDdns => Some(QuotaActionType::BindDdns),
            _ => None,
        }
    }

    #[must_use]
    pub const fn is_non_idempotent_cloud_mutation(self) -> bool {
        matches!(
            self,
            Self::CreateInstance
                | Self::CloneInstance
                | Self::RestoreSnapshot
                | Self::DestroyInstance
                | Self::RotateIp
                | Self::CreateSnapshot
                | Self::DeleteSnapshot
                | Self::ManageStaticIp
        )
    }
}

/// Optional transactional notification specification enqueued into `notification_outbox`
/// inside the same PostgreSQL transaction as the command.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct OutboxNotificationSpec {
    pub channel_id: NotificationChannelId,
    pub event_id: Option<Uuid>,
    pub event_type: String,
    pub severity: NotificationSeverity,
    pub dedupe_key: Option<String>,
    pub payload_redacted: Value,
    pub max_attempts: i32,
}

/// Typed command input for creating an instance via [`super::PgCommandBus`].
#[derive(Clone, Debug)]
pub struct CreateInstanceCommand {
    pub principal: AuthPrincipal,
    pub request_id: RequestId,
    pub idempotency_key: Option<IdempotencyKey>,
    pub confirmation_token: Option<String>,
    pub source_ip: Option<IpAddr>,
    pub cloud_account_id: AccountId,
    pub requested_owner_user_id: Option<UserId>,
    pub region: String,
    pub availability_zone: String,
    pub bundle_id: String,
    pub blueprint_id: String,
    pub cloud_name: String,
    pub unit_monthly_price: Option<Money>,
    pub currency: Currency,
    pub count: u32,
    pub dedupe_key: Option<String>,
    pub priority_lane: JobPriorityLane,
    pub notification: Option<OutboxNotificationSpec>,
    pub extra_payload: Value,
}

/// Typed command input for single-instance mutations via [`super::PgCommandBus`].
#[derive(Clone, Debug)]
pub struct InstanceActionCommand {
    pub principal: AuthPrincipal,
    pub request_id: RequestId,
    pub idempotency_key: Option<IdempotencyKey>,
    pub confirmation_token: Option<String>,
    pub source_ip: Option<IpAddr>,
    pub action: String,
    pub instance_id: InstanceId,
    pub expected_generation: i64,
    pub expected_arn: Option<String>,
    pub dedupe_key: Option<String>,
    pub priority_lane: JobPriorityLane,
    pub notification: Option<OutboxNotificationSpec>,
    pub params: Value,
}

/// Typed command input for batch instance mutations via [`super::PgCommandBus`].
#[derive(Clone, Debug)]
pub struct BatchActionCommand {
    pub principal: AuthPrincipal,
    pub request_id: RequestId,
    pub idempotency_key: Option<IdempotencyKey>,
    pub confirmation_token: Option<String>,
    pub source_ip: Option<IpAddr>,
    pub action: String,
    pub targets: Vec<ResourceGenerationRef>,
    pub sequential: bool,
    pub notification: Option<OutboxNotificationSpec>,
    pub params: Value,
}

/// Typed command input for high-risk administrative / governance commands.
#[derive(Clone, Debug)]
pub struct AdminGovernanceCommand {
    pub principal: AuthPrincipal,
    pub request_id: RequestId,
    pub idempotency_key: Option<IdempotencyKey>,
    pub confirmation_token: Option<String>,
    pub source_ip: Option<IpAddr>,
    pub action: String,
    pub target_resources: Vec<ResourceGenerationRef>,
    pub cloud_account_id: Option<AccountId>,
    pub beneficiary_user_id: Option<UserId>,
    pub notification: Option<OutboxNotificationSpec>,
    pub params: Value,
}

/// Typed command input for scheduler/policy-driven mutations (never uses interactive confirmation tokens).
#[derive(Clone, Debug)]
pub struct ScheduledPolicyCommand {
    pub principal: AuthPrincipal,
    pub request_id: RequestId,
    pub dedupe_key: String,
    pub action: String,
    pub instance_id: InstanceId,
    pub expected_generation: i64,
    pub policy_id: Uuid,
    pub policy_version: i64,
    pub expected_grant_version: Option<i64>,
    pub trigger_source: TriggerSource,
    pub notification: Option<OutboxNotificationSpec>,
    pub params: Value,
}

/// Rich outcome returned by typed [`super::PgCommandBus`] methods.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct TypedCommandOutcome {
    pub status_code: u16,
    pub replayed: bool,
    pub job_id: Option<JobId>,
    pub batch_id: Option<BatchId>,
    pub quota_reservation_id: Option<QuotaReservationId>,
    pub outbox_id: Option<Uuid>,
    pub body: Value,
}

impl From<TypedCommandOutcome> for CommandOutcome {
    fn from(value: TypedCommandOutcome) -> Self {
        Self {
            status_code: value.status_code,
            replayed: value.replayed,
            job_id: value.job_id,
            batch_id: value.batch_id,
            body: value.body,
        }
    }
}

/// Explicit AWS SDK policy applied to non-idempotent cloud mutations (`JOB-01`).
#[derive(Clone, Copy, Debug)]
pub struct SdkMutationPolicy {
    pub max_attempts: u32,
    pub mutation_timeout: Duration,
}

impl Default for SdkMutationPolicy {
    fn default() -> Self {
        Self {
            max_attempts: 1,
            mutation_timeout: cp_providers::aws::credentials::MUTATION_TIMEOUT,
        }
    }
}

/// Outcome of [`super::execute_with_preflight`].
#[derive(Clone, Debug)]
pub enum PreflightExecutionOutcome {
    Succeeded {
        job_id: JobId,
        cloud_result: Option<Value>,
        quota_reservation_id: Option<QuotaReservationId>,
    },
    ParkedWaitingVerification {
        job_id: JobId,
        execution_version: i64,
        quota_reservation_id: Option<QuotaReservationId>,
        error: CoreError,
    },
    FailedPreIntent {
        job_id: JobId,
        error: CoreError,
        quota_reservation_id: Option<QuotaReservationId>,
    },
    FailedPostIntent {
        job_id: JobId,
        error: CoreError,
        quota_reservation_id: Option<QuotaReservationId>,
    },
    RescheduledRetry {
        job_id: JobId,
        next_run_at: DateTime<Utc>,
        error: CoreError,
    },
    SkippedOrYielded {
        job_id: JobId,
        reason: String,
    },
}

/// Outcome of read-only reconciliation on a `waiting_verification` / `unknown_outcome` job with quota resolution.
#[derive(Clone, Debug)]
pub enum ReconcileWithQuotaOutcome {
    ConfirmedSucceeded {
        job_id: JobId,
        cloud_result: Value,
        quota_reservation_id: Option<QuotaReservationId>,
    },
    ConfirmedFailed {
        job_id: JobId,
        reason: String,
        quota_reservation_id: Option<QuotaReservationId>,
    },
    StillUnknown {
        job_id: JobId,
        reason: String,
        quota_reservation_id: Option<QuotaReservationId>,
    },
}

/// Specification for a synchronous domain mutation routed through [`super::PgCommandBus::execute_sync_command`].
#[derive(Clone, Debug)]
pub struct SyncCommandSpec {
    pub principal: AuthPrincipal,
    pub request_id: RequestId,
    pub idempotency_key: Option<IdempotencyKey>,
    pub action: String,
    pub request_digest: Vec<u8>,
    pub cloud_account_id: Option<AccountId>,
    pub beneficiary_user_id: Option<UserId>,
    pub region: Option<String>,
    pub source_ip: Option<IpAddr>,
    pub bypass_maintenance_gate: bool,
    pub allow_readonly_self_service: bool,
    pub accepted_api_scopes: Vec<&'static str>,
    pub audit_action: Option<String>,
}

/// Outcome returned by [`super::PgCommandBus::execute_sync_command`].
#[derive(Clone, Debug)]
pub enum SyncCommandOutcome<T> {
    Replayed {
        status_code: u16,
        body: Value,
    },
    Executed {
        status_code: u16,
        value: T,
        body: Value,
    },
}
