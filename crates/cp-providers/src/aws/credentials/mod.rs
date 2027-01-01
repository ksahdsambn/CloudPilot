//! Task C04: AWS Access Key & STS AssumeRole credential provider, AES-256-GCM encryption binding,
//! single-flight coalesced STS session cache, 9-category capability probe, IAM policy templates,
//! and SDK retry/timeout profiles (`AWS-01`).

pub mod cache;
pub mod policies;
pub mod probe;
pub mod sdk;

pub use cache::{
    AssumeRoleRequestSpec, StsSessionCache, StsSessionCacheKey, SystemClock, DEFAULT_BASE_BACKOFF,
    DEFAULT_MAX_BACKOFF, DEFAULT_PRE_EXPIRY_REFRESH_LEAD,
};
pub use policies::{
    build_setup_guidance, default_minified_assume_role_session_policy, descriptor_for_capability,
    minify_and_validate_inline_policy, render_iam_policy_templates, to_openapi_permission_item,
    CapabilityMatrixDescriptor, CredentialSetupGuidance, IamPolicyTemplatesBundle,
    PolicyTemplateRenderParams, CAPABILITY_MATRIX_DESCRIPTORS, MAX_STS_INLINE_POLICY_CHARS,
    TEMPLATE_ASSUME_ROLE_SESSION_POLICY, TEMPLATE_ASSUME_ROLE_TRUST, TEMPLATE_COMPUTE_CREATE,
    TEMPLATE_COMPUTE_DESTROY_MANAGED, TEMPLATE_COMPUTE_LIFECYCLE, TEMPLATE_COST_BILLING_BUDGETS,
    TEMPLATE_NETWORK_DNS_ROUTE53, TEMPLATE_READONLY_DISCOVERY,
};
pub use probe::{
    run_read_only_capability_probe, CapabilityProbeClients, CapabilityProbeReport,
    IamPolicyInspector, PolicyCapabilityAssessment, StaticPolicyAnalyzer,
};
pub use sdk::{
    build_sdk_config_from_credentials, build_workload_sdk_config, mutation_timeout_config,
    read_only_timeout_config, AwsSdkStsClient, FixedStsClientFactory, LiveAwsStsClientFactory,
    StsClientFactory,
};

use crate::secrets::{mask_access_key_id, AesGcmSecretCipher};
use aws_smithy_types::retry::RetryConfig;
use cp_core::{
    AccountId, AwsAccountId, CoreError, CoreResult, CredentialId, EncryptedPayload, ErrorCode,
    SecretCipher,
};
use serde::{Deserialize, Serialize};
use std::fmt;
use std::sync::Mutex;
use std::time::Duration;
use zeroize::Zeroize;
pub use zeroize::Zeroizing;

/// Read-only AWS SDK retry policy: `standard()`, max 4 attempts, 15s timeout (`A07` §7.1).
#[must_use]
pub fn read_only_retry_config() -> RetryConfig {
    RetryConfig::standard().with_max_attempts(4)
}

/// Non-idempotent mutation AWS SDK retry policy: strictly DISABLED (`max_attempts = 1`), 30s timeout (`A07` §7.1).
#[must_use]
pub fn mutation_retry_config() -> RetryConfig {
    RetryConfig::disabled()
}

pub const READ_ONLY_TIMEOUT: Duration = Duration::from_secs(15);
pub const MUTATION_TIMEOUT: Duration = Duration::from_secs(30);

pub fn _sdk_config_marker(_cfg: &aws_config::SdkConfig) {}

/// Classification of credential-lifecycle alerts emitted to admins/audit sinks (`AWS-01.2`, `AWS-01.3`).
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CredentialAlertKind {
    StsAssumeRoleFailed,
    CredentialDisabledOrRevoked,
    AccountIdMismatchRejected,
}

/// Structured administrative alert emitted on STS failure, revocation, or identity mismatch.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CredentialAlert {
    pub kind: CredentialAlertKind,
    pub cloud_account_id: AccountId,
    pub aws_account_id: AwsAccountId,
    pub credential_id: CredentialId,
    pub message: String,
    pub parked_jobs_count: i64,
    pub cancelled_jobs_count: i64,
    pub active_billing_resources_count: i64,
}

/// Sink notified synchronously on credential security/lifecycle alerts.
pub trait CredentialAlertSink: Send + Sync + fmt::Debug {
    fn record_alert(&self, alert: &CredentialAlert);
}

/// Default sink logging structured redacted alerts via `tracing`.
#[derive(Clone, Copy, Debug, Default)]
pub struct TracingCredentialAlertSink;

impl CredentialAlertSink for TracingCredentialAlertSink {
    fn record_alert(&self, alert: &CredentialAlert) {
        tracing::error!(
            target: "cloudpilot::credential_alert",
            kind = ?alert.kind,
            cloud_account_id = %alert.cloud_account_id,
            aws_account_id = %alert.aws_account_id,
            credential_id = %alert.credential_id,
            parked_jobs = alert.parked_jobs_count,
            cancelled_jobs = alert.cancelled_jobs_count,
            active_billing_resources = alert.active_billing_resources_count,
            "CREDENTIAL_ALERT: {}",
            alert.message
        );
    }
}

/// Thread-safe in-memory alert recorder for integration tests (also forwards to tracing).
#[derive(Debug, Default)]
pub struct RecordingCredentialAlertSink {
    alerts: Mutex<Vec<CredentialAlert>>,
}

impl RecordingCredentialAlertSink {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    #[must_use]
    pub fn alerts(&self) -> Vec<CredentialAlert> {
        self.alerts.lock().map(|g| g.clone()).unwrap_or_default()
    }
}

impl CredentialAlertSink for RecordingCredentialAlertSink {
    fn record_alert(&self, alert: &CredentialAlert) {
        TracingCredentialAlertSink.record_alert(alert);
        if let Ok(mut guard) = self.alerts.lock() {
            guard.push(alert.clone());
        }
    }
}

/// Encrypted at-rest payload for `cloud_credential_bindings.encrypted_secret_payload` (`AWS-01.5`).
///
/// Bound via AES-256-GCM AAD `("cloud_credential", cred_id, key_version)`.
/// Never exposes plaintext secrets in `Debug`.
#[derive(Clone, Serialize, Deserialize)]
#[serde(tag = "mode", rename_all = "snake_case")]
pub enum CloudCredentialSecretPayload {
    AccessKey {
        access_key_id: String,
        secret_access_key: String,
    },
    AssumeRole {
        role_arn: String,
        source_credential_ref: Option<String>,
        external_id: Option<String>,
        session_name: String,
        duration_seconds: i32,
        inline_session_policy: Option<String>,
    },
}

impl Drop for CloudCredentialSecretPayload {
    fn drop(&mut self) {
        match self {
            Self::AccessKey {
                access_key_id,
                secret_access_key,
            } => {
                access_key_id.zeroize();
                secret_access_key.zeroize();
            }
            Self::AssumeRole {
                role_arn,
                source_credential_ref,
                external_id,
                session_name,
                inline_session_policy,
                ..
            } => {
                role_arn.zeroize();
                if let Some(s) = source_credential_ref {
                    s.zeroize();
                }
                if let Some(s) = external_id {
                    s.zeroize();
                }
                session_name.zeroize();
                if let Some(s) = inline_session_policy {
                    s.zeroize();
                }
            }
        }
    }
}

impl fmt::Debug for CloudCredentialSecretPayload {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::AccessKey { access_key_id, .. } => f
                .debug_struct("AccessKey")
                .field("access_key_id_masked", &mask_access_key_id(access_key_id))
                .field("secret_access_key", &"[REDACTED]")
                .finish(),
            Self::AssumeRole {
                role_arn,
                source_credential_ref,
                external_id,
                session_name,
                duration_seconds,
                inline_session_policy,
            } => f
                .debug_struct("AssumeRole")
                .field("role_arn", role_arn)
                .field("source_credential_ref", source_credential_ref)
                .field("external_id", &external_id.as_ref().map(|_| "[REDACTED]"))
                .field("session_name", session_name)
                .field("duration_seconds", duration_seconds)
                .field(
                    "has_inline_session_policy",
                    &inline_session_policy.is_some(),
                )
                .finish(),
        }
    }
}

/// Build canonical AES-256-GCM AAD bound to `("cloud_credential", cred_id, key_version)` (`B05`, `AWS-01.5`).
pub fn build_credential_aad(cred_id: CredentialId, key_version: i32) -> CoreResult<Vec<u8>> {
    AesGcmSecretCipher::build_aad("cloud_credential", &cred_id.to_string(), key_version)
}

/// Encrypt a [`CloudCredentialSecretPayload`] using `cipher` with AAD bound to `("cloud_credential", cred_id, key_version)`.
pub fn encrypt_credential_payload(
    cipher: &dyn SecretCipher,
    cred_id: CredentialId,
    payload: &CloudCredentialSecretPayload,
) -> CoreResult<EncryptedPayload> {
    let key_version = cipher.current_key_version();
    let aad = build_credential_aad(cred_id, key_version)?;
    let serialized = Zeroizing::new(serde_json::to_vec(payload).map_err(|err| {
        CoreError::new(
            ErrorCode::EncryptionError,
            format!("failed to serialize cloud credential payload: {err}"),
        )
    })?);
    cipher.encrypt(&aad, serialized.as_slice())
}

/// Decrypt an [`EncryptedPayload`] verifying AAD binding to `("cloud_credential", cred_id, encrypted.key_version)`.
pub fn decrypt_credential_payload(
    cipher: &dyn SecretCipher,
    cred_id: CredentialId,
    encrypted: &EncryptedPayload,
) -> CoreResult<CloudCredentialSecretPayload> {
    let aad = build_credential_aad(cred_id, encrypted.key_version)?;
    let plaintext = cipher.decrypt(&aad, encrypted)?;
    serde_json::from_slice(plaintext.as_slice()).map_err(|err| {
        CoreError::new(
            ErrorCode::EncryptionError,
            format!("decrypted cloud credential payload is malformed: {err}"),
        )
    })
}

/// Validate an AWS Access Key ID (`16..=128` ASCII alphanumeric characters, no whitespace).
pub fn validate_access_key_id(raw: &str) -> CoreResult<String> {
    let trimmed = raw.trim();
    if trimmed.len() < 16
        || trimmed.len() > 128
        || !trimmed.bytes().all(|b| b.is_ascii_alphanumeric())
    {
        return Err(CoreError::new(
            ErrorCode::ValidationError,
            "access_key_id must be 16..=128 ASCII alphanumeric characters",
        )
        .with_detail("access_key_id", "invalid AWS access key ID format"));
    }
    Ok(trimmed.to_string())
}

/// Validate an AWS Secret Access Key (`16..=256` printable non-whitespace ASCII characters).
pub fn validate_secret_access_key(raw: &str) -> CoreResult<Zeroizing<String>> {
    let trimmed = raw.trim();
    if trimmed.len() < 16 || trimmed.len() > 256 || !trimmed.bytes().all(|b| b.is_ascii_graphic()) {
        return Err(CoreError::new(
            ErrorCode::ValidationError,
            "secret_access_key must be 16..=256 non-whitespace ASCII characters",
        )
        .with_detail("secret_access_key", "invalid AWS secret access key format"));
    }
    Ok(Zeroizing::new(trimmed.to_string()))
}

/// Validate an AWS IAM Role ARN and extract its 12-digit AWS Account ID.
pub fn validate_role_arn(raw: &str) -> CoreResult<(String, AwsAccountId)> {
    let trimmed = raw.trim();
    let parts: Vec<&str> = trimmed.split(':').collect();
    if parts.len() != 6
        || parts[0] != "arn"
        || !matches!(parts[1], "aws" | "aws-cn" | "aws-us-gov")
        || parts[2] != "iam"
        || !parts[3].is_empty()
        || !parts[5].starts_with("role/")
        || parts[5].len() <= "role/".len()
    {
        return Err(CoreError::new(
            ErrorCode::ValidationError,
            "role_arn must be a valid IAM role ARN (arn:aws:iam::<12-digit-account>:role/<name>)",
        )
        .with_detail("role_arn", "invalid IAM Role ARN"));
    }
    let aws_account_id = AwsAccountId::parse(parts[4]).map_err(|msg| {
        CoreError::new(ErrorCode::ValidationError, msg).with_detail("role_arn", msg)
    })?;
    Ok((trimmed.to_string(), aws_account_id))
}

/// Validate an STS `ExternalId` (`2..=1224` chars matching AWS STS charset `[A-Za-z0-9+=,.@:/-]`).
pub fn validate_external_id(raw: &str) -> CoreResult<String> {
    let trimmed = raw.trim();
    if trimmed.len() < 2
        || trimmed.len() > 1224
        || !trimmed.bytes().all(|b| {
            b.is_ascii_alphanumeric()
                || matches!(b, b'+' | b'=' | b',' | b'.' | b'@' | b':' | b'/' | b'-')
        })
    {
        return Err(CoreError::new(
            ErrorCode::ValidationError,
            "external_id must be 2..=1224 characters matching [A-Za-z0-9+=,.@:/-]",
        )
        .with_detail("external_id", "invalid STS ExternalId format"));
    }
    Ok(trimmed.to_string())
}

/// Validate or generate an STS `RoleSessionName` (`2..=64` chars matching `[A-Za-z0-9_=,.@-]`).
pub fn validate_session_name(raw: Option<&str>, fallback_slug: &str) -> CoreResult<String> {
    let candidate = match raw.map(str::trim).filter(|s| !s.is_empty()) {
        Some(s) => s.to_string(),
        None => {
            let clean_slug: String = fallback_slug
                .chars()
                .filter(|c| {
                    c.is_ascii_alphanumeric() || matches!(c, '_' | '=' | ',' | '.' | '@' | '-')
                })
                .take(48)
                .collect();
            if clean_slug.is_empty() {
                "cloudpilot-session".to_string()
            } else {
                format!("cloudpilot-{clean_slug}")
            }
        }
    };
    if candidate.len() < 2
        || candidate.len() > 64
        || !candidate.bytes().all(|b| {
            b.is_ascii_alphanumeric() || matches!(b, b'_' | b'=' | b',' | b'.' | b'@' | b'-')
        })
    {
        return Err(CoreError::new(
            ErrorCode::ValidationError,
            "session_name must be 2..=64 characters matching [A-Za-z0-9_=,.@-]",
        )
        .with_detail("session_name", "invalid STS RoleSessionName"));
    }
    Ok(candidate)
}

/// Mask a 12-digit AWS Account ID for non-super-admin callers (e.g. `"123456789012"` -> `"********9012"`).
#[must_use]
pub fn mask_aws_account_id(aws_account_id: &str) -> String {
    if aws_account_id.len() >= 4 {
        format!("********{}", &aws_account_id[aws_account_id.len() - 4..])
    } else {
        "********".to_string()
    }
}
