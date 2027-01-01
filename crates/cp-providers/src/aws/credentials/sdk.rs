//! Live AWS SDK STS client adapter (`AwsSdkStsClient`) and retry/timeout configuration builders (`A07` §7.1, `AWS-01`).

use super::{read_only_retry_config, READ_ONLY_TIMEOUT};
use async_trait::async_trait;
use aws_config::BehaviorVersion;
use aws_credential_types::Credentials as AwsCredentials;
use aws_sdk_sts::error::ProvideErrorMetadata;
use aws_sdk_sts::operation::RequestId as _;
use aws_sdk_sts::Client as StsSdkClient;
use aws_smithy_types::retry::RetryConfig;
use aws_smithy_types::timeout::TimeoutConfig;
use chrono::{DateTime, TimeZone, Utc};
use cp_core::{
    AssumedRoleSession, AwsAccountId, CallerIdentityInfo, CloudCallContext, CoreError, CoreResult,
    ErrorCode, StsClient,
};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use zeroize::Zeroizing;

/// Build a read-only `TimeoutConfig` (`15s` attempt & operation timeout per `A07` §7.1).
#[must_use]
pub fn read_only_timeout_config() -> TimeoutConfig {
    TimeoutConfig::builder()
        .operation_attempt_timeout(READ_ONLY_TIMEOUT)
        .operation_timeout(READ_ONLY_TIMEOUT.saturating_mul(4))
        .build()
}

/// Build a mutation `TimeoutConfig` (`30s` single attempt, no SDK retries per `A07` §7.1).
#[must_use]
pub fn mutation_timeout_config() -> TimeoutConfig {
    TimeoutConfig::builder()
        .operation_attempt_timeout(super::MUTATION_TIMEOUT)
        .operation_timeout(super::MUTATION_TIMEOUT)
        .build()
}

/// Build an [`aws_config::SdkConfig`] using static AWS credentials (Mode 1 Access Key or Mode 2 temporary STS session).
pub async fn build_sdk_config_from_credentials(
    region: &str,
    access_key_id: &str,
    secret_access_key: &str,
    session_token: Option<&str>,
    expiration: Option<DateTime<Utc>>,
    retry_config: RetryConfig,
    timeout_config: TimeoutConfig,
) -> aws_config::SdkConfig {
    let expires_after = expiration.and_then(|dt| {
        let secs = dt.timestamp();
        if secs >= 0 {
            Some(UNIX_EPOCH + Duration::from_secs(secs as u64))
        } else {
            None
        }
    });
    let creds = AwsCredentials::new(
        access_key_id.to_string(),
        secret_access_key.to_string(),
        session_token.map(ToString::to_string),
        expires_after,
        "cloudpilot-credential",
    );
    aws_config::defaults(BehaviorVersion::latest())
        .region(aws_config::Region::new(region.to_string()))
        .credentials_provider(creds)
        .retry_config(retry_config)
        .timeout_config(timeout_config)
        .load()
        .await
}

/// Build an [`aws_config::SdkConfig`] using the runtime workload IAM role (EC2/ECS/IRSA/Env).
pub async fn build_workload_sdk_config(
    region: &str,
    retry_config: RetryConfig,
    timeout_config: TimeoutConfig,
) -> aws_config::SdkConfig {
    aws_config::defaults(BehaviorVersion::latest())
        .region(aws_config::Region::new(region.to_string()))
        .retry_config(retry_config)
        .timeout_config(timeout_config)
        .load()
        .await
}

/// Live AWS SDK implementation of [`cp_core::StsClient`].
#[derive(Clone, Debug)]
pub struct AwsSdkStsClient {
    client: StsSdkClient,
}

impl AwsSdkStsClient {
    /// Construct from an existing [`aws_config::SdkConfig`].
    #[must_use]
    pub fn from_sdk_config(cfg: &aws_config::SdkConfig) -> Self {
        Self {
            client: StsSdkClient::new(cfg),
        }
    }

    /// Construct from an existing [`aws_sdk_sts::Client`].
    #[must_use]
    pub fn from_raw_client(client: StsSdkClient) -> Self {
        Self { client }
    }

    /// Construct for Mode 1 static Access Key credentials with `read_only_retry_config()`.
    pub async fn from_access_key(
        access_key_id: &str,
        secret_access_key: &str,
        region: &str,
    ) -> Self {
        let cfg = build_sdk_config_from_credentials(
            region,
            access_key_id,
            secret_access_key,
            None,
            None,
            read_only_retry_config(),
            read_only_timeout_config(),
        )
        .await;
        Self::from_sdk_config(&cfg)
    }

    /// Construct from an in-memory temporary [`AssumedRoleSession`].
    pub async fn from_assumed_session(session: &AssumedRoleSession, region: &str) -> Self {
        let cfg = build_sdk_config_from_credentials(
            region,
            &session.access_key_id,
            &session.secret_access_key,
            Some(&session.session_token),
            Some(session.expiration),
            read_only_retry_config(),
            read_only_timeout_config(),
        )
        .await;
        Self::from_sdk_config(&cfg)
    }

    /// Construct using the ambient runtime workload IAM role (`source_credential_ref = None`).
    pub async fn from_workload_env(region: &str) -> Self {
        let cfg =
            build_workload_sdk_config(region, read_only_retry_config(), read_only_timeout_config())
                .await;
        Self::from_sdk_config(&cfg)
    }
}

fn map_sts_sdk_error<E>(operation: &str, err: aws_sdk_sts::error::SdkError<E>) -> CoreError
where
    E: ProvideErrorMetadata + std::fmt::Display + std::fmt::Debug,
{
    let req_id = err.meta().request_id().map(ToString::to_string);
    let aws_code = err.meta().code().unwrap_or("");
    let mapped_code = match aws_code {
        "AccessDenied"
        | "AccessDeniedException"
        | "InvalidClientTokenId"
        | "SignatureDoesNotMatch"
        | "ExpiredToken"
        | "ExpiredTokenException"
        | "UnauthorizedOperation"
        | "UnauthenticatedException"
        | "RegionDisabledException" => ErrorCode::ProviderAccessDenied,
        "Throttling"
        | "ThrottlingException"
        | "TooManyRequestsException"
        | "RequestLimitExceeded" => ErrorCode::ProviderThrottled,
        "PackedPolicyTooLarge" | "MalformedPolicyDocument" | "ValidationError" => {
            ErrorCode::ValidationError
        }
        _ => match &err {
            aws_sdk_sts::error::SdkError::TimeoutError(_)
            | aws_sdk_sts::error::SdkError::DispatchFailure(_) => ErrorCode::ProviderTimeout,
            aws_sdk_sts::error::SdkError::ServiceError(svc) => {
                let status = svc.raw().status().as_u16();
                if status == 401 || status == 403 {
                    ErrorCode::ProviderAccessDenied
                } else if status == 429 {
                    ErrorCode::ProviderThrottled
                } else {
                    ErrorCode::ProviderTimeout
                }
            }
            _ => ErrorCode::ProviderTimeout,
        },
    };

    let msg = if aws_code.is_empty() {
        format!("AWS STS {operation} failed: {err}")
    } else {
        format!(
            "AWS STS {operation} failed ({aws_code}): {}",
            err.meta().message().unwrap_or("request rejected")
        )
    };
    let mut out = CoreError::new(mapped_code, msg);
    if let Some(id) = req_id {
        out = out.with_aws_request_id(id);
    }
    out
}

fn smithy_dt_to_utc(dt: aws_smithy_types::DateTime) -> CoreResult<DateTime<Utc>> {
    let sys: SystemTime = SystemTime::try_from(dt).map_err(|_| {
        CoreError::new(
            ErrorCode::InternalError,
            "invalid STS credential expiration timestamp",
        )
    })?;
    let dur = sys
        .duration_since(UNIX_EPOCH)
        .map_err(|_| CoreError::new(ErrorCode::InternalError, "STS expiration precedes epoch"))?;
    Utc.timestamp_opt(dur.as_secs() as i64, dur.subsec_nanos())
        .single()
        .ok_or_else(|| {
            CoreError::new(
                ErrorCode::InternalError,
                "out-of-range STS credential expiration timestamp",
            )
        })
}

#[async_trait]
impl StsClient for AwsSdkStsClient {
    async fn get_caller_identity(&self, _ctx: &CloudCallContext) -> CoreResult<CallerIdentityInfo> {
        let resp = self
            .client
            .get_caller_identity()
            .send()
            .await
            .map_err(|err| map_sts_sdk_error("GetCallerIdentity", err))?;

        let raw_account = resp.account().ok_or_else(|| {
            CoreError::new(
                ErrorCode::InternalError,
                "AWS STS GetCallerIdentity omitted account field",
            )
        })?;
        let aws_account_id = AwsAccountId::parse(raw_account).map_err(|msg| {
            CoreError::new(
                ErrorCode::ValidationError,
                format!("AWS STS GetCallerIdentity returned invalid account ID: {msg}"),
            )
        })?;
        let arn = resp.arn().unwrap_or_default().to_string();
        let user_id = resp.user_id().unwrap_or_default().to_string();

        Ok(CallerIdentityInfo {
            aws_account_id,
            arn,
            user_id,
        })
    }

    async fn assume_role(
        &self,
        _ctx: &CloudCallContext,
        role_arn: &str,
        external_id: Option<&str>,
        session_name: &str,
        duration_seconds: i32,
        inline_policy: Option<&str>,
    ) -> CoreResult<AssumedRoleSession> {
        cp_core::validate_assume_role_duration_seconds(duration_seconds)?;

        let mut req = self
            .client
            .assume_role()
            .role_arn(role_arn)
            .role_session_name(session_name)
            .duration_seconds(duration_seconds);

        if let Some(ext) = external_id {
            req = req.external_id(ext);
        }
        if let Some(policy) = inline_policy {
            req = req.policy(policy);
        }

        let resp = req
            .send()
            .await
            .map_err(|err| map_sts_sdk_error("AssumeRole", err))?;

        if let Some(util) = resp.session_token_utilization() {
            if util >= 90 {
                tracing::warn!(
                    session_token_utilization = util,
                    "AWS STS AssumeRole session_token_utilization is nearing 100%"
                );
            }
        }

        let creds = resp.credentials().ok_or_else(|| {
            CoreError::new(
                ErrorCode::InternalError,
                "AWS STS AssumeRole response omitted credentials",
            )
        })?;
        let expiration = smithy_dt_to_utc(creds.expiration)?;
        let assumed_role_arn = resp
            .assumed_role_user()
            .map(|u| u.arn().to_string())
            .unwrap_or_else(|| format!("{role_arn}/{session_name}"));

        Ok(AssumedRoleSession {
            access_key_id: creds.access_key_id().to_string(),
            secret_access_key: Zeroizing::new(creds.secret_access_key().to_string()),
            session_token: Zeroizing::new(creds.session_token().to_string()),
            expiration,
            assumed_role_arn,
        })
    }
}

/// Factory for resolving an [`StsClient`] from either static Access Key, an assumed STS session,
/// or the ambient runtime workload identity (`SimAwsSuite` overrides this in tests).
#[async_trait]
pub trait StsClientFactory: Send + Sync {
    async fn client_for_access_key(
        &self,
        access_key_id: &str,
        secret_access_key: &str,
        region: &str,
    ) -> CoreResult<Arc<dyn StsClient>>;

    async fn client_for_assumed_session(
        &self,
        session: &AssumedRoleSession,
        region: &str,
    ) -> CoreResult<Arc<dyn StsClient>>;

    async fn client_for_workload(&self, region: &str) -> CoreResult<Arc<dyn StsClient>>;
}

/// Production [`StsClientFactory`] backed by [`AwsSdkStsClient`].
#[derive(Clone, Copy, Debug, Default)]
pub struct LiveAwsStsClientFactory;

#[async_trait]
impl StsClientFactory for LiveAwsStsClientFactory {
    async fn client_for_access_key(
        &self,
        access_key_id: &str,
        secret_access_key: &str,
        region: &str,
    ) -> CoreResult<Arc<dyn StsClient>> {
        Ok(Arc::new(
            AwsSdkStsClient::from_access_key(access_key_id, secret_access_key, region).await,
        ))
    }

    async fn client_for_assumed_session(
        &self,
        session: &AssumedRoleSession,
        region: &str,
    ) -> CoreResult<Arc<dyn StsClient>> {
        Ok(Arc::new(
            AwsSdkStsClient::from_assumed_session(session, region).await,
        ))
    }

    async fn client_for_workload(&self, region: &str) -> CoreResult<Arc<dyn StsClient>> {
        Ok(Arc::new(AwsSdkStsClient::from_workload_env(region).await))
    }
}

/// Test/simulator [`StsClientFactory`] that routes all STS operations to a single injected [`StsClient`] (e.g. `SimAwsSuite`).
#[derive(Clone)]
pub struct FixedStsClientFactory {
    client: Arc<dyn StsClient>,
}

impl FixedStsClientFactory {
    #[must_use]
    pub fn new(client: Arc<dyn StsClient>) -> Self {
        Self { client }
    }
}

impl std::fmt::Debug for FixedStsClientFactory {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FixedStsClientFactory").finish()
    }
}

#[async_trait]
impl StsClientFactory for FixedStsClientFactory {
    async fn client_for_access_key(
        &self,
        _access_key_id: &str,
        _secret_access_key: &str,
        _region: &str,
    ) -> CoreResult<Arc<dyn StsClient>> {
        Ok(Arc::clone(&self.client))
    }

    async fn client_for_assumed_session(
        &self,
        _session: &AssumedRoleSession,
        _region: &str,
    ) -> CoreResult<Arc<dyn StsClient>> {
        Ok(Arc::clone(&self.client))
    }

    async fn client_for_workload(&self, _region: &str) -> CoreResult<Arc<dyn StsClient>> {
        Ok(Arc::clone(&self.client))
    }
}

/// Compute raw 32-byte SHA-256 digest (used for `reauth_confirmations.token_hash`).
#[must_use]
pub fn sha256_token_bytes(raw: &[u8]) -> Vec<u8> {
    use sha2::{Digest, Sha256};
    Sha256::digest(raw).to_vec()
}
