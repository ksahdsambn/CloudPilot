//! Identity roles, authentication principals, re-auth confirmation, and IAM capability enums.

use crate::id::{ApiTokenId, SessionId, UserId};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

/// Canonical 3-role RBAC enum matching `schema.sql` (`'super_admin' | 'member' | 'readonly'`)
/// and OpenAPI `UserRole` (`'super_admin' | 'member' | 'readonly'`).
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Role {
    SuperAdmin,
    #[serde(alias = "user")]
    Member,
    Readonly,
}

impl Role {
    #[must_use]
    pub const fn as_db_str(self) -> &'static str {
        match self {
            Self::SuperAdmin => "super_admin",
            Self::Member => "member",
            Self::Readonly => "readonly",
        }
    }

    #[must_use]
    pub const fn as_api_str(self) -> &'static str {
        self.as_db_str()
    }

    #[must_use]
    pub const fn is_super_admin(self) -> bool {
        matches!(self, Self::SuperAdmin)
    }

    #[must_use]
    pub const fn is_readonly(self) -> bool {
        matches!(self, Self::Readonly)
    }

    #[must_use]
    pub const fn can_mutate(self) -> bool {
        !matches!(self, Self::Readonly)
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UserStatus {
    Active,
    Disabled,
    Expired,
}

#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuthIdentityType {
    Session,
    ApiToken,
    Cli,
    Scheduler,
    System,
}

#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct AuthPrincipal {
    pub user_id: UserId,
    pub external_id: uuid::Uuid,
    pub username: String,
    pub role: Role,
    pub status: UserStatus,
    pub token_version: i64,
    pub identity_type: AuthIdentityType,
    pub session_id: Option<SessionId>,
    pub api_token_id: Option<ApiTokenId>,
    pub scopes: Vec<String>,
    pub iana_timezone: String,
    pub mfa_verified: bool,
    pub last_reauth_at: Option<DateTime<Utc>>,
}

impl AuthPrincipal {
    #[must_use]
    pub fn has_recent_reauth(&self, now: DateTime<Utc>, max_age_secs: i64) -> bool {
        self.last_reauth_at
            .is_some_and(|ts| (now - ts).num_seconds() <= max_age_secs)
    }

    #[must_use]
    pub fn has_scope(&self, required: &str) -> bool {
        if self.identity_type == AuthIdentityType::Session {
            return true;
        }
        self.scopes.iter().any(|s| s == "*" || s == required)
    }
}

#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct ReauthConfirmation {
    pub user_id: UserId,
    pub action_type: String,
    pub target_scope_digest: Vec<u8>,
    pub params_digest: Vec<u8>,
    pub expires_at: DateTime<Utc>,
    pub consumed_at: Option<DateTime<Utc>>,
}

/// AWS IAM capability probe groups (`AWS-01.3`, `schema.sql` & OpenAPI `PermissionCheckItem.category`).
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PermissionCapability {
    Discovery,
    Monitoring,
    Create,
    Lifecycle,
    Delete,
    Network,
    Dns,
    Billing,
    AutoDestroyScoped,
}

#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PermissionCheckStatus {
    Verified,
    Missing,
    #[serde(alias = "untested")]
    Unverified,
}

impl PermissionCheckStatus {
    #[must_use]
    pub const fn as_db_str(self) -> &'static str {
        match self {
            Self::Verified => "verified",
            Self::Missing => "missing",
            Self::Unverified => "unverified",
        }
    }
}
