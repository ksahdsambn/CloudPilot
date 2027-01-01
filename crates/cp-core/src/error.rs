//! Unified CloudPilot error taxonomy and OpenAPI `ErrorResponse` contract.

use serde::{Deserialize, Serialize};
use thiserror::Error;

#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ErrorCode {
    Unauthorized,
    Forbidden,
    ReauthRequired,
    MfaRequired,
    ConfirmationRequired,
    ConfirmationMismatch,
    ConfirmationExpired,
    NotFound,
    ResourceConflict,
    IdempotencyKeyConflict,
    ValidationError,
    QuotaExceeded,
    RateLimited,
    BreakerLocked,
    ProtectionLocked,
    UnknownOutcome,
    ProviderAccessDenied,
    ProviderThrottled,
    ProviderTimeout,
    EgressBlocked,
    DatabaseError,
    EncryptionError,
    MaintenanceMode,
    NotBootstrapped,
    InternalError,
}

impl ErrorCode {
    #[must_use]
    pub const fn http_status(self) -> u16 {
        match self {
            Self::Unauthorized | Self::MfaRequired => 401,
            Self::Forbidden
            | Self::ReauthRequired
            | Self::ConfirmationRequired
            | Self::ConfirmationMismatch
            | Self::ConfirmationExpired
            | Self::ProtectionLocked
            | Self::BreakerLocked
            | Self::EgressBlocked
            | Self::ProviderAccessDenied => 403,
            Self::NotFound => 404,
            Self::ResourceConflict
            | Self::IdempotencyKeyConflict
            | Self::QuotaExceeded
            | Self::UnknownOutcome => 409,
            Self::ValidationError => 422,
            Self::RateLimited | Self::ProviderThrottled => 429,
            Self::MaintenanceMode | Self::NotBootstrapped => 503,
            Self::ProviderTimeout => 504,
            Self::DatabaseError | Self::EncryptionError | Self::InternalError => 500,
        }
    }

    #[must_use]
    pub const fn is_retryable(self) -> bool {
        matches!(
            self,
            Self::RateLimited
                | Self::ProviderThrottled
                | Self::ProviderTimeout
                | Self::MaintenanceMode
        )
    }

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Unauthorized => "UNAUTHORIZED",
            Self::Forbidden => "FORBIDDEN",
            Self::ReauthRequired => "REAUTH_REQUIRED",
            Self::MfaRequired => "MFA_REQUIRED",
            Self::ConfirmationRequired => "CONFIRMATION_REQUIRED",
            Self::ConfirmationMismatch => "CONFIRMATION_MISMATCH",
            Self::ConfirmationExpired => "CONFIRMATION_EXPIRED",
            Self::NotFound => "NOT_FOUND",
            Self::ResourceConflict => "RESOURCE_CONFLICT",
            Self::IdempotencyKeyConflict => "IDEMPOTENCY_KEY_CONFLICT",
            Self::ValidationError => "VALIDATION_ERROR",
            Self::QuotaExceeded => "QUOTA_EXCEEDED",
            Self::RateLimited => "RATE_LIMITED",
            Self::BreakerLocked => "BREAKER_LOCKED",
            Self::ProtectionLocked => "PROTECTION_LOCKED",
            Self::UnknownOutcome => "UNKNOWN_OUTCOME",
            Self::ProviderAccessDenied => "PROVIDER_ACCESS_DENIED",
            Self::ProviderThrottled => "PROVIDER_THROTTLED",
            Self::ProviderTimeout => "PROVIDER_TIMEOUT",
            Self::EgressBlocked => "EGRESS_BLOCKED",
            Self::DatabaseError => "DATABASE_ERROR",
            Self::EncryptionError => "ENCRYPTION_ERROR",
            Self::MaintenanceMode => "MAINTENANCE_MODE",
            Self::NotBootstrapped => "NOT_BOOTSTRAPPED",
            Self::InternalError => "INTERNAL_ERROR",
        }
    }
}

#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct ErrorDetail {
    pub field: String,
    pub reason: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub code: Option<String>,
}

#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct ErrorResponse {
    pub code: String,
    pub message: String,
    pub request_id: String,
    pub retryable: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub details: Option<Vec<ErrorDetail>>,
}

impl ErrorResponse {
    #[must_use]
    pub fn from_core_error(err: &CoreError, request_id: impl Into<String>) -> Self {
        Self {
            code: err.code.as_str().to_string(),
            message: err.message.clone(),
            request_id: request_id.into(),
            retryable: err.retryable,
            details: if err.details.is_empty() {
                None
            } else {
                Some(err.details.clone())
            },
        }
    }
}

#[derive(Error, Clone, Debug)]
#[error("{code:?}: {message}")]
pub struct CoreError {
    pub code: ErrorCode,
    pub message: String,
    pub retryable: bool,
    pub details: Vec<ErrorDetail>,
    pub aws_request_id: Option<String>,
}

impl CoreError {
    #[must_use]
    pub fn new(code: ErrorCode, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
            retryable: code.is_retryable(),
            details: Vec::new(),
            aws_request_id: None,
        }
    }

    #[must_use]
    pub fn with_detail(mut self, field: impl Into<String>, reason: impl Into<String>) -> Self {
        self.details.push(ErrorDetail {
            field: field.into(),
            reason: reason.into(),
            code: None,
        });
        self
    }

    #[must_use]
    pub fn with_aws_request_id(mut self, req_id: impl Into<String>) -> Self {
        self.aws_request_id = Some(req_id.into());
        self
    }

    #[must_use]
    pub const fn http_status(&self) -> u16 {
        self.code.http_status()
    }
}

pub type CoreResult<T> = Result<T, CoreError>;
