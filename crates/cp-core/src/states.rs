//! Frozen state machine enums, lock priorities, and contract wire enums (`A04`, `A05`, `A06`, `A07`).

use serde::{Deserialize, Serialize};

/// Persistent job status (`design/states/job_states.md`, `schema.sql`, OpenAPI `JobStatus`).
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum JobState {
    Queued,
    Running,
    WaitingCloud,
    WaitingVerification,
    Retrying,
    Succeeded,
    Failed,
    Cancelled,
    UnknownOutcome,
}

pub type JobStatus = JobState;

impl JobState {
    #[must_use]
    pub const fn is_terminal(self) -> bool {
        matches!(self, Self::Succeeded | Self::Failed | Self::Cancelled)
    }
}

/// Persistent job priority lane (`jobs.priority_lane smallint CHECK (0..3)`).
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum JobPriorityLane {
    ProtectionCritical = 0,
    Interactive = 1,
    Scheduled = 2,
    BackgroundCollect = 3,
}

#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TriggerSource {
    Api,
    Ui,
    Schedule,
    TrafficPolicy,
    CostPolicy,
    SystemSync,
    Cli,
}

/// Pre-trigger policy evaluation states before a `destruction_countdowns` row is inserted (`destruction_and_locks.md` §5.1).
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PreTriggerDestructionState {
    Disabled,
    Armed,
    EvaluatingSamples,
    EvidenceSealedWaitingDelay,
}

/// 12 canonical `destruction_countdowns.status` states (`schema.sql`, OpenAPI `DestructionCountdown.status`).
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DestructionState {
    PendingPreNotice,
    CountdownWaiting,
    PreCommitVerifying,
    SnapshottingPrereq,
    Committing,
    DeletingCloud,
    CleaningUpDependents,
    Completed,
    Cancelled,
    SnapshotFailedAborted,
    WaitingManualVerification,
    UnknownOutcomeReconciling,
}

#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DestructionTriggerPath {
    TrafficThreshold,
    PostStopDelay,
    PureExpiry,
}

/// Metering 300s fact bucket quality status (`traffic_metric_buckets_300s.data_quality`, OpenAPI `TrafficBucket.status`).
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BucketStatus {
    Valid,
    Delayed,
    Partial,
    Missing,
    NegativeAnomaly,
    Stale,
    PendingVerification,
    UnverifiedSplit,
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LockKind {
    ResourceTerminalOrDisabled = 1,
    ProtectionLock = 2,
    TrafficBreakerLock = 3,
    BudgetLock = 4,
    ManualStopLock = 5,
    MaintenanceLock = 6,
    ScheduledPower = 7,
    AutoIpRotation = 8,
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LockPriorityLevel {
    TerminalOrDisabled = 1,
    ProtectionOrTrafficBudgetLock = 2,
    ManualStopOrMaintenanceLock = 3,
    ScheduledPower = 4,
    AutoIpRotation = 5,
}

#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InstanceActiveLockType {
    Breaker,
    Maintenance,
    ManualStop,
    Protection,
    DeletionCountdown,
}

/// Traffic circuit-breaker lock status (`circuit_breaker_locks.lock_status`, OpenAPI `BreakerLock.status`).
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BreakerLockStatus {
    Clear,
    Active,
    ReStopping,
    ControlledStartPending,
    ControlledStartMonitoring,
    Released,
}

/// Tier-3 lock kind (`maintenance_locks.lock_type`, OpenAPI `MaintenanceLock.lock_type`).
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MaintenanceLockKind {
    ManualStop,
    Maintenance,
}

#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TrafficScopeType {
    Instance,
    User,
    SharedPool,
}

#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TrafficSelectionOrder {
    HighestUsage,
    LowestUsage,
    #[serde(alias = "newest")]
    NewestFirst,
    #[serde(alias = "oldest")]
    OldestFirst,
}

#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TrafficRuleActionMode {
    NotifyOnly,
    Stop,
    DestroyNotify,
    SnapshotThenDestroy,
    StopThenDelayDestroy,
}

#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TrafficTierThresholdKind {
    PercentBps,
    AbsoluteBytes,
}

#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CreatePlanState {
    Planned,
    Submitting,
    Provisioning,
    CreateUnknown,
    VerifyingPostCreate,
    Active,
    PartialConfigFailed,
    CreateFailed,
}

#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InstancePowerState {
    Pending,
    Running,
    Stopping,
    Stopped,
    Rebooting,
    Deleting,
    Deleted,
    Unmonitored,
    Unknown,
}

#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InstanceLifecycleState {
    Creating,
    Active,
    Unmonitored,
    SuspectedMissing,
    ArchivedMissing,
    Deleting,
    Deleted,
    Transferring,
}

#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OwnershipStatus {
    Assigned,
    Unassigned,
    TransferredOut,
}

#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OwnershipTransferMode {
    CleanRebuild,
    InPlaceRetain,
}

#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OwnershipTransitionType {
    Created,
    Claimed,
    CleanRebuild,
    InPlaceRetain,
    RevokedFrozen,
    DeletedTombstone,
}

#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IpAddressType {
    Dualstack,
    Ipv4,
    Ipv6,
}

#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InstancePlatform {
    Linux,
    Windows,
}

pub type Platform = InstancePlatform;

#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IpRotationMode {
    EveryNHours,
    Daily,
    Weekly,
    Cron,
}

#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IpRotationBatchStatus {
    Queued,
    Running,
    PartialSuccess,
    Succeeded,
    Failed,
    Cancelled,
}

#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IpRotationBatchItemStatus {
    Queued,
    Running,
    Succeeded,
    Failed,
    Skipped,
    Cancelled,
}

#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IpRotationPhase {
    Precheck,
    Stopping,
    Stopped,
    Starting,
    Running,
    DnsSync,
    Completed,
    PausedForLock,
    Failed,
}

#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SystemOperatingMode {
    Normal,
    ReconcileOnly,
    Maintenance,
}

#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CredentialKind {
    AccessKey,
    AssumeRole,
}

#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CredentialStatus {
    Active,
    Disabled,
    Invalid,
}

#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GrantStatus {
    Active,
    Revoked,
    Frozen,
}

#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DnsProviderKind {
    Cloudflare,
    Route53,
    Alidns,
    Dnspod,
    CustomWebhook,
}

#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DnsRecordMode {
    AOnly,
    AaaaOnly,
    Dualstack,
}

#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DnsBindingStatus {
    Active,
    Synced,
    PartialFailure,
    Conflict,
    Syncing,
    Withdrawn,
    Error,
}

#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DnsPropagationStatus {
    Verified,
    WaitingCache,
    WriteFailed,
    Unknown,
}

#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, Serialize, Deserialize)]
pub enum DnsRecordType {
    A,
    AAAA,
}

#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DnsSyncState {
    Pending,
    Synced,
    ConflictExternal,
    Withdrawn,
    Failed,
}

#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NotificationChannelKind {
    Telegram,
    Bark,
    Email,
    Discord,
    CustomWebhook,
}

#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NotificationOutboxStatus {
    Pending,
    Sending,
    Accepted,
    Delivered,
    Failed,
    Suppressed,
}

pub type NotificationDeliveryStatus = NotificationOutboxStatus;

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NotificationSeverity {
    Info,
    Warning,
    High,
    Critical,
}

pub type SeverityLevel = NotificationSeverity;

#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScheduleKind {
    OneShot,
    Daily,
    Weekly,
    Cron,
    AfterCreate,
    AfterRuntime,
    ExpiresAt,
}

#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScheduleActionKind {
    Start,
    Stop,
    Reboot,
    RotateIp,
    Snapshot,
    Notify,
    ExpireStop,
    ExpireDestroy,
}

#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InstanceActionType {
    Start,
    Stop,
    Reboot,
    Refresh,
    RotateIp,
    Snapshot,
    ApplyPolicy,
    RemoveMonitoring,
    ReMonitor,
    Destroy,
}

#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BackupStatus {
    Creating,
    Ready,
    Verified,
    Failed,
    Expired,
}

#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuditEntryPoint {
    Ui,
    ApiToken,
    Scheduler,
    Worker,
    Cli,
}

#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, Serialize, Deserialize)]
pub enum TrafficUnit {
    B,
    KB,
    MB,
    GB,
    TB,
    KiB,
    MiB,
    GiB,
    TiB,
}

#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TrafficThresholdMode {
    BasisPoints,
    AbsoluteBytes,
}

#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TrafficThresholdAction {
    Notify,
    StopNotify,
    DestroyNotify,
    SnapshotThenDestroy,
}

#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct TrafficThresholdTier {
    pub level: u32,
    pub mode: TrafficThresholdMode,
    pub basis_points: Option<u32>,
    pub absolute_bytes: Option<i64>,
    pub reserve_bytes: i64,
    pub action: TrafficThresholdAction,
    pub delay_after_stop_minutes: Option<u32>,
}

#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuditOutcome {
    Intent,
    Succeeded,
    Failed,
    Denied,
    Cancelled,
    UnknownOutcome,
}

#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, Serialize, Deserialize)]
pub enum SseEventType {
    #[serde(rename = "ping")]
    Ping,
    #[serde(rename = "job.updated")]
    JobUpdated,
    #[serde(rename = "batch.updated")]
    BatchUpdated,
    #[serde(rename = "instance.updated")]
    InstanceUpdated,
    #[serde(rename = "traffic.breaker_updated")]
    TrafficBreakerUpdated,
    #[serde(rename = "countdown.updated")]
    CountdownUpdated,
    #[serde(rename = "dns.sync_updated")]
    DnsSyncUpdated,
    #[serde(rename = "account.sync_updated")]
    AccountSyncUpdated,
    #[serde(rename = "notification.delivery_updated")]
    NotificationDeliveryUpdated,
    #[serde(rename = "backup.updated")]
    BackupUpdated,
    #[serde(rename = "session.revoked")]
    SessionRevoked,
    #[serde(rename = "resync_required")]
    ResyncRequired,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SseEventEnvelope {
    pub event_id: String,
    pub event_type: SseEventType,
    pub occurred_at: chrono::DateTime<chrono::Utc>,
    pub payload: serde_json::Value,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SortDir {
    Asc,
    Desc,
}

#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct PaginationMeta {
    pub limit: u32,
    pub next_cursor: Option<String>,
    pub has_more: bool,
    pub total_count: Option<i64>,
    pub sort_by: String,
    pub sort_dir: SortDir,
}

#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct PageRequest {
    pub limit: u32,
    pub cursor: Option<String>,
    pub sort_by: Option<String>,
    pub sort_dir: Option<SortDir>,
}

impl Default for PageRequest {
    fn default() -> Self {
        Self {
            limit: 50,
            cursor: None,
            sort_by: None,
            sort_dir: None,
        }
    }
}
