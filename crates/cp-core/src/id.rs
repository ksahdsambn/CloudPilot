//! Immutable strongly-typed identifiers and cloud resource identity references.

use serde::{Deserialize, Serialize};
use std::fmt;
use ulid::Ulid;
use uuid::Uuid;

macro_rules! define_uuid_id {
    ($(#[$meta:meta])* $name:ident) => {
        $(#[$meta])*
        #[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
        #[serde(transparent)]
        pub struct $name(pub Uuid);

        impl $name {
            #[must_use]
            pub fn new_v4() -> Self {
                Self(Uuid::new_v4())
            }

            #[must_use]
            pub fn new_v7() -> Self {
                Self(Uuid::now_v7())
            }

            #[must_use]
            pub const fn from_uuid(id: Uuid) -> Self {
                Self(id)
            }

            #[must_use]
            pub const fn as_uuid(&self) -> &Uuid {
                &self.0
            }
        }

        impl From<Uuid> for $name {
            fn from(value: Uuid) -> Self {
                Self(value)
            }
        }

        impl From<$name> for Uuid {
            fn from(value: $name) -> Self {
                value.0
            }
        }

        impl fmt::Debug for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(f, "{}({})", stringify!($name), self.0)
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                self.0.fmt(f)
            }
        }
    };
}

define_uuid_id!(UserId);
define_uuid_id!(AccountId);
define_uuid_id!(CredentialId);
define_uuid_id!(GrantId);
define_uuid_id!(InstanceId);
define_uuid_id!(TemplateId);
define_uuid_id!(SshKeyId);
define_uuid_id!(StaticIpId);
define_uuid_id!(SnapshotId);
define_uuid_id!(SnapshotPolicyId);
define_uuid_id!(DiskId);
define_uuid_id!(FirewallRuleId);
define_uuid_id!(FirewallTemplateId);
define_uuid_id!(BatchId);
define_uuid_id!(CreatePlanId);
define_uuid_id!(JobId);
define_uuid_id!(ScheduleId);
define_uuid_id!(IpRotationPolicyId);
define_uuid_id!(IpRotationBatchId);
define_uuid_id!(IpRotationBatchItemId);
define_uuid_id!(IpRotationRunId);
define_uuid_id!(DnsProviderId);
define_uuid_id!(DnsZoneGrantId);
define_uuid_id!(DnsBindingId);
define_uuid_id!(DnsManagedRecordId);
define_uuid_id!(NotificationChannelId);
define_uuid_id!(NotificationOutboxId);
define_uuid_id!(CostBudgetId);
define_uuid_id!(BreakerLockId);
define_uuid_id!(MaintenanceLockId);
define_uuid_id!(DestructionCountdownId);
define_uuid_id!(TrafficRuleId);
define_uuid_id!(TrafficRuleTierId);
define_uuid_id!(TrafficPoolAutoDestroyGrantId);
define_uuid_id!(BackupId);
define_uuid_id!(SessionId);
define_uuid_id!(ApiTokenId);
define_uuid_id!(QuotaReservationId);

pub type TrafficPolicyId = TrafficRuleId;

/// Monotonic ULID identifier for SSE event stream resume (`Last-Event-ID`).
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct EventId(pub Ulid);

impl EventId {
    #[must_use]
    pub fn new() -> Self {
        Self(Ulid::generate())
    }

    #[must_use]
    pub const fn from_ulid(id: Ulid) -> Self {
        Self(id)
    }
}

impl Default for EventId {
    fn default() -> Self {
        Self::new()
    }
}

impl fmt::Debug for EventId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "EventId({})", self.0)
    }
}

impl fmt::Display for EventId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

/// Request correlation identifier (`X-Request-ID`).
#[derive(Clone, PartialEq, Eq, Hash, Debug, Serialize, Deserialize)]
#[serde(transparent)]
pub struct RequestId(pub String);

impl RequestId {
    #[must_use]
    pub fn new() -> Self {
        Self(format!("req_{}", Ulid::generate()))
    }
}

impl Default for RequestId {
    fn default() -> Self {
        Self::new()
    }
}

impl fmt::Display for RequestId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

/// Client-supplied idempotency key (`Idempotency-Key` HTTP header).
#[derive(Clone, PartialEq, Eq, Hash, Debug, Serialize, Deserialize)]
#[serde(transparent)]
pub struct IdempotencyKey(pub String);

impl fmt::Display for IdempotencyKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

/// 12-digit AWS Account ID wrapper.
#[derive(Clone, PartialEq, Eq, Hash, Debug, Serialize, Deserialize)]
#[serde(transparent)]
pub struct AwsAccountId(pub String);

impl AwsAccountId {
    pub fn parse(raw: &str) -> Result<Self, &'static str> {
        if raw.len() == 12 && raw.bytes().all(|b| b.is_ascii_digit()) {
            Ok(Self(raw.to_string()))
        } else {
            Err("AWS account ID must be exactly 12 ASCII digits")
        }
    }
}

impl fmt::Display for AwsAccountId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ResourceKind {
    Instance,
    Account,
    Credential,
    Backup,
    TrafficRule,
    Schedule,
    User,
}

#[derive(Clone, PartialEq, Eq, Hash, Debug, Serialize, Deserialize)]
pub struct ResourceGenerationRef {
    pub resource_type: ResourceKind,
    pub resource_id: String,
    pub generation: i64,
}

#[derive(Clone, PartialEq, Eq, Hash, Debug, Serialize, Deserialize)]
pub struct InstanceIdentity {
    pub instance_id: InstanceId,
    pub cloud_account_id: AccountId,
    pub aws_account_id: AwsAccountId,
    pub region: String,
    pub cloud_name: String,
    pub arn: Option<String>,
    pub resource_generation: i64,
}
