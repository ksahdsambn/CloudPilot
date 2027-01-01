//! Task C04: Cloud account and encrypted credential management routes (`AWS-01`).

use crate::common::{
    axum::{
        extract::{Extension, Path, Query, State},
        http::{HeaderValue, StatusCode},
        response::{IntoResponse, Response},
        routing::{delete, get, post},
        Json, Router,
    },
    bytes_to_digest_str, canonical_request_digest, digest_str_to_bytes, resolve_idempotency_record,
    ApiError, AppState, AuthContext, ConfirmationToken, ExtractedIdempotencyKey,
    ExtractedRequestId, IdempotencyRecord, IdempotencyRecordStatus, IdempotencyResolution,
    OptionalIdempotencyKey, PaginatedResponse, PaginationParams, RawPaginationQuery,
    IDEMPOTENCY_KEY_HEADER, REAUTH_MAX_AGE_SECS,
};
use crate::routes::c12::{sync_outcome_to_response, C12CommandDeps};
use async_trait::async_trait;
use chrono::{DateTime, Utc};
use cp_core::{
    validate_assume_role_duration_seconds, AccountId, AssumedRoleSession, AuthPrincipal,
    AwsAccountId, Clock, CloudCallContext, CoreError, CoreResult, CredentialId, CredentialKind,
    CredentialStatus, ErrorCode, PageRequest, PermissionCapability, PermissionCheckItem,
    PermissionCheckStatus, RequestId, SecretCipher, StsClient,
};
use cp_db::repos::c04::{
    C04Repo, CloudAccountSummaryRecord, CreateAccountWithCredentialInput, CredentialBindingRecord,
    CredentialDependencyCheck, DisableCredentialOutcome, EncryptedCredentialRecord,
    NewCredentialBindingInput, RotateCredentialInput, StoredIdempotencyRow,
};
use cp_jobs::commands::{PgCommandBus, SyncCommandSpec};
use cp_providers::aws::credentials::{
    build_setup_guidance, decrypt_credential_payload, encrypt_credential_payload,
    mask_aws_account_id, minify_and_validate_inline_policy, render_iam_policy_templates,
    run_read_only_capability_probe, to_openapi_permission_item, validate_access_key_id,
    validate_external_id, validate_role_arn, validate_secret_access_key, validate_session_name,
    AssumeRoleRequestSpec, CapabilityProbeClients, CapabilityProbeReport,
    CloudCredentialSecretPayload, CredentialAlert, CredentialAlertKind, CredentialAlertSink,
    CredentialSetupGuidance, IamPolicyInspector, LiveAwsStsClientFactory,
    PolicyTemplateRenderParams, StsClientFactory, StsSessionCache, SystemClock,
    TracingCredentialAlertSink, Zeroizing,
};
use cp_providers::secrets::mask_access_key_id;
use serde::{Deserialize, Deserializer, Serialize};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::fmt;
use std::net::IpAddr;
use std::sync::Arc;
use uuid::Uuid;

const DEFAULT_STS_REGION: &str = "us-east-1";

/// Provides read-only AWS client bundles for capability probing (`SimAwsSuite` or live adapters).
#[async_trait]
pub trait ProbeClientsProvider: Send + Sync {
    async fn clients_for_access_key(
        &self,
        access_key_id: &str,
        secret_access_key: &str,
        region: &str,
    ) -> CoreResult<CapabilityProbeClients>;

    async fn clients_for_assumed_session(
        &self,
        session: &AssumedRoleSession,
        region: &str,
    ) -> CoreResult<CapabilityProbeClients>;
}

/// [`ProbeClientsProvider`] backed by injected trait clients (used with `SimAwsSuite` in tests).
#[derive(Clone)]
pub struct StaticProbeClientsProvider {
    pub sts: Arc<dyn StsClient>,
    pub lightsail: Arc<dyn cp_core::LightsailClient>,
    pub service_quotas: Arc<dyn cp_core::ServiceQuotasClient>,
    pub route53: Arc<dyn cp_core::Route53Client>,
    pub billing: Arc<dyn cp_core::BillingClient>,
    pub budgets: Arc<dyn cp_core::BudgetsClient>,
    pub policy_inspector: Option<Arc<dyn IamPolicyInspector>>,
    pub clock: Arc<dyn Clock>,
}

#[async_trait]
impl ProbeClientsProvider for StaticProbeClientsProvider {
    async fn clients_for_access_key(
        &self,
        _access_key_id: &str,
        _secret_access_key: &str,
        _region: &str,
    ) -> CoreResult<CapabilityProbeClients> {
        Ok(CapabilityProbeClients {
            sts: Arc::clone(&self.sts),
            lightsail: Arc::clone(&self.lightsail),
            service_quotas: Arc::clone(&self.service_quotas),
            route53: Arc::clone(&self.route53),
            billing: Arc::clone(&self.billing),
            budgets: Arc::clone(&self.budgets),
            policy_inspector: self.policy_inspector.clone(),
            clock: Arc::clone(&self.clock),
        })
    }

    async fn clients_for_assumed_session(
        &self,
        _session: &AssumedRoleSession,
        _region: &str,
    ) -> CoreResult<CapabilityProbeClients> {
        Ok(CapabilityProbeClients {
            sts: Arc::clone(&self.sts),
            lightsail: Arc::clone(&self.lightsail),
            service_quotas: Arc::clone(&self.service_quotas),
            route53: Arc::clone(&self.route53),
            billing: Arc::clone(&self.billing),
            budgets: Arc::clone(&self.budgets),
            policy_inspector: self.policy_inspector.clone(),
            clock: Arc::clone(&self.clock),
        })
    }
}

/// Optional runtime hook for atomic account deletion (`DELETE /api/v1/accounts/{id}`).
#[async_trait]
pub trait AccountDeleteHook: Send + Sync {
    async fn delete_account(
        &self,
        principal: &AuthPrincipal,
        account_id: AccountId,
        request_id: &str,
        source_ip: Option<IpAddr>,
    ) -> CoreResult<Vec<CredentialId>>;
}

/// Shared service handling cloud account & credential lifecycle, STS session caching, and probing.
pub struct C04Service {
    pub repo: C04Repo,
    pub cipher: Arc<dyn SecretCipher>,
    pub sts_factory: Arc<dyn StsClientFactory>,
    pub sts_cache: Arc<StsSessionCache>,
    pub probe_provider: Option<Arc<dyn ProbeClientsProvider>>,
    pub delete_hook: Option<Arc<dyn AccountDeleteHook>>,
    pub alert_sink: Arc<dyn CredentialAlertSink>,
    pub clock: Arc<dyn Clock>,
    pub default_region: String,
    pub enforce_db_confirmation: bool,
}

impl fmt::Debug for C04Service {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("C04Service")
            .field("default_region", &self.default_region)
            .field("enforce_db_confirmation", &self.enforce_db_confirmation)
            .field("sts_cache", &self.sts_cache)
            .finish()
    }
}

impl C04Service {
    #[must_use]
    pub fn new(repo: C04Repo, cipher: Arc<dyn SecretCipher>) -> Self {
        let clock: Arc<dyn Clock> = Arc::new(SystemClock);
        let alert_sink: Arc<dyn CredentialAlertSink> = Arc::new(TracingCredentialAlertSink);
        let sts_cache = Arc::new(StsSessionCache::new(
            Arc::clone(&clock),
            Arc::clone(&alert_sink),
            cp_providers::aws::credentials::DEFAULT_PRE_EXPIRY_REFRESH_LEAD,
        ));
        Self {
            repo,
            cipher,
            sts_factory: Arc::new(LiveAwsStsClientFactory),
            sts_cache,
            probe_provider: None,
            delete_hook: None,
            alert_sink,
            clock,
            default_region: DEFAULT_STS_REGION.to_string(),
            enforce_db_confirmation: true,
        }
    }

    #[must_use]
    pub fn with_delete_hook(mut self, hook: Arc<dyn AccountDeleteHook>) -> Self {
        self.delete_hook = Some(hook);
        self
    }

    #[must_use]
    pub fn with_sts_factory(mut self, sts_factory: Arc<dyn StsClientFactory>) -> Self {
        self.sts_factory = sts_factory;
        self
    }

    #[must_use]
    pub fn with_sts_cache(mut self, sts_cache: Arc<StsSessionCache>) -> Self {
        self.sts_cache = sts_cache;
        self
    }

    #[must_use]
    pub fn with_probe_provider(mut self, provider: Arc<dyn ProbeClientsProvider>) -> Self {
        self.probe_provider = Some(provider);
        self
    }

    #[must_use]
    pub fn with_alert_sink(mut self, sink: Arc<dyn CredentialAlertSink>) -> Self {
        self.alert_sink = sink;
        self
    }

    #[must_use]
    pub fn with_clock(mut self, clock: Arc<dyn Clock>) -> Self {
        self.clock = clock;
        self
    }

    #[must_use]
    pub fn with_enforce_db_confirmation(mut self, enforce: bool) -> Self {
        self.enforce_db_confirmation = enforce;
        self
    }

    /// Resolve runtime AWS credentials for an active binding (`AccessKey` decrypted in memory, or
    /// `AssumeRole` temporary session from single-flight [`StsSessionCache`]).
    ///
    /// Rejects disabled/revoked credentials immediately and **never** falls back to source
    /// credentials on `AssumeRole` failure.
    pub async fn resolve_runtime_session(
        &self,
        principal: &AuthPrincipal,
        account_id: AccountId,
        cred_id: CredentialId,
        request_id: RequestId,
    ) -> CoreResult<ResolvedCloudCredential> {
        if self.sts_cache.is_revoked(cred_id) {
            return Err(CoreError::new(
                ErrorCode::ProviderAccessDenied,
                "credential is disabled or revoked",
            ));
        }

        let record = self
            .repo
            .find_encrypted_credential(principal, Some(account_id), cred_id)
            .await?
            .ok_or_else(|| CoreError::new(ErrorCode::NotFound, "credential binding not found"))?;

        self.resolve_record_to_runtime_credential(record, request_id)
            .await
    }

    async fn resolve_record_to_runtime_credential(
        &self,
        record: EncryptedCredentialRecord,
        request_id: RequestId,
    ) -> CoreResult<ResolvedCloudCredential> {
        if record.status != CredentialStatus::Active || self.sts_cache.is_revoked(record.id) {
            return Err(CoreError::new(
                ErrorCode::ProviderAccessDenied,
                "credential is disabled or invalid; refusing cloud call",
            ));
        }

        let payload =
            decrypt_credential_payload(self.cipher.as_ref(), record.id, &record.encrypted_payload)?;

        match &payload {
            CloudCredentialSecretPayload::AccessKey {
                access_key_id,
                secret_access_key,
            } => Ok(ResolvedCloudCredential::AccessKey {
                aws_account_id: record.aws_account_id,
                access_key_id: access_key_id.clone(),
                secret_access_key: Zeroizing::new(secret_access_key.clone()),
            }),
            CloudCredentialSecretPayload::AssumeRole {
                role_arn,
                source_credential_ref,
                external_id,
                session_name,
                duration_seconds,
                inline_session_policy,
            } => {
                let source_sts = self
                    .resolve_source_sts_client(source_credential_ref.as_deref())
                    .await?;
                let ctx = CloudCallContext {
                    account_id: record.cloud_account_id,
                    aws_account_id: record.aws_account_id.clone(),
                    region: self.default_region.clone(),
                    credential_id: record.id,
                    credential_version: record.credential_version,
                    request_id,
                };
                let spec = AssumeRoleRequestSpec {
                    account_id: record.cloud_account_id,
                    aws_account_id: record.aws_account_id.clone(),
                    credential_id: record.id,
                    credential_version: record.credential_version,
                    role_arn: role_arn.clone(),
                    external_id: external_id.clone(),
                    session_name: session_name.clone(),
                    duration_seconds: *duration_seconds,
                    inline_policy: inline_session_policy.clone(),
                };
                let session = self
                    .sts_cache
                    .get_or_assume_role(source_sts.as_ref(), &ctx, &spec)
                    .await?;
                Ok(ResolvedCloudCredential::AssumedSession {
                    aws_account_id: record.aws_account_id,
                    session,
                })
            }
        }
    }

    async fn resolve_source_sts_client(
        &self,
        source_credential_ref: Option<&str>,
    ) -> CoreResult<Arc<dyn StsClient>> {
        let Some(raw_ref) = source_credential_ref
            .map(str::trim)
            .filter(|s| !s.is_empty())
        else {
            return self
                .sts_factory
                .client_for_workload(&self.default_region)
                .await;
        };

        let source_uuid = Uuid::parse_str(raw_ref).map_err(|_| {
            CoreError::new(
                ErrorCode::ValidationError,
                "source_credential_id must be a valid credential UUID",
            )
            .with_detail("source_credential_id", "invalid UUID")
        })?;
        let source_cred_id = CredentialId(source_uuid);

        if self.sts_cache.is_revoked(source_cred_id) {
            return Err(CoreError::new(
                ErrorCode::ProviderAccessDenied,
                "source credential binding has been disabled or revoked",
            ));
        }

        let source_record = self
            .repo
            .find_encrypted_credential_for_worker(source_cred_id)
            .await?
            .ok_or_else(|| {
                CoreError::new(
                    ErrorCode::ValidationError,
                    "referenced source_credential_id was not found",
                )
            })?;

        if source_record.status != CredentialStatus::Active {
            return Err(CoreError::new(
                ErrorCode::ProviderAccessDenied,
                "referenced source_credential_id is not active",
            ));
        }

        let source_payload = decrypt_credential_payload(
            self.cipher.as_ref(),
            source_record.id,
            &source_record.encrypted_payload,
        )?;

        match &source_payload {
            CloudCredentialSecretPayload::AccessKey {
                access_key_id,
                secret_access_key,
            } => {
                self.sts_factory
                    .client_for_access_key(access_key_id, secret_access_key, &self.default_region)
                    .await
            }
            CloudCredentialSecretPayload::AssumeRole { .. } => Err(CoreError::new(
                ErrorCode::ValidationError,
                "source_credential_id must reference an active access_key credential (or omit for workload role)",
            )),
        }
    }

    async fn validate_and_prepare_credential(
        &self,
        account_id: AccountId,
        cred_id: CredentialId,
        payload_dto: &CredentialPayloadDto,
        request_id: &RequestId,
    ) -> CoreResult<PreparedCredential> {
        let label = payload_dto
            .label
            .as_deref()
            .map(str::trim)
            .unwrap_or("")
            .to_string();
        if label.len() > 128 {
            return Err(CoreError::new(
                ErrorCode::ValidationError,
                "credential label must be <= 128 characters",
            )
            .with_detail("label", "exceeds 128 characters"));
        }

        match payload_dto.kind {
            CredentialKind::AccessKey => {
                let raw_ak = payload_dto.access_key_id.as_deref().ok_or_else(|| {
                    CoreError::new(ErrorCode::ValidationError, "access_key_id is required")
                        .with_detail("access_key_id", "required for access_key mode")
                })?;
                let raw_sk = payload_dto.secret_access_key.as_deref().ok_or_else(|| {
                    CoreError::new(ErrorCode::ValidationError, "secret_access_key is required")
                        .with_detail("secret_access_key", "required for access_key mode")
                })?;

                let access_key_id = validate_access_key_id(raw_ak)?;
                let secret_access_key = validate_secret_access_key(raw_sk)?;
                let masked = mask_access_key_id(&access_key_id);

                let sts = self
                    .sts_factory
                    .client_for_access_key(&access_key_id, &secret_access_key, &self.default_region)
                    .await?;

                let ctx = CloudCallContext {
                    account_id,
                    aws_account_id: AwsAccountId("000000000000".to_string()),
                    region: self.default_region.clone(),
                    credential_id: cred_id,
                    credential_version: 1,
                    request_id: request_id.clone(),
                };
                // Note: for SimAwsSuite, if target_aws_account_id is already known (add/rotate) we pass it,
                // otherwise live AWS SDK ignores ctx.aws_account_id and queries AWS STS directly.
                let identity = sts.get_caller_identity(&ctx).await.map_err(|err| {
                    CoreError::new(
                        ErrorCode::ValidationError,
                        format!("GetCallerIdentity verification failed: {}", err.message),
                    )
                })?;

                let secret_payload = CloudCredentialSecretPayload::AccessKey {
                    access_key_id,
                    secret_access_key: (*secret_access_key).clone(),
                };
                let encrypted_payload =
                    encrypt_credential_payload(self.cipher.as_ref(), cred_id, &secret_payload)?;

                Ok(PreparedCredential {
                    verified_aws_account_id: identity.aws_account_id,
                    verified_caller_arn: identity.arn,
                    binding_input: NewCredentialBindingInput {
                        credential_id: cred_id,
                        auth_mode: CredentialKind::AccessKey,
                        label,
                        access_key_id_masked: Some(masked),
                        role_arn: None,
                        source_credential_ref: None,
                        session_name: None,
                        session_duration_seconds: None,
                        encrypted_payload,
                        verified_caller_arn: String::new(),
                    },
                    probe_session: None,
                    secret_payload,
                })
            }
            CredentialKind::AssumeRole => {
                let raw_role_arn = payload_dto.role_arn.as_deref().ok_or_else(|| {
                    CoreError::new(ErrorCode::ValidationError, "role_arn is required")
                        .with_detail("role_arn", "required for assume_role mode")
                })?;
                let (role_arn, role_account_id) = validate_role_arn(raw_role_arn)?;
                let external_id = payload_dto
                    .external_id
                    .as_deref()
                    .map(validate_external_id)
                    .transpose()?;
                let session_name = validate_session_name(
                    payload_dto.session_name.as_deref(),
                    &account_id.0.simple().to_string()[..8],
                )?;
                let duration_seconds = validate_assume_role_duration_seconds(
                    payload_dto.session_duration_seconds.unwrap_or(3600),
                )?;
                let inline_session_policy = payload_dto
                    .inline_session_policy
                    .as_deref()
                    .map(minify_and_validate_inline_policy)
                    .transpose()?;

                let source_sts = self
                    .resolve_source_sts_client(payload_dto.source_credential_id.as_deref())
                    .await?;

                let ctx = CloudCallContext {
                    account_id,
                    aws_account_id: role_account_id.clone(),
                    region: self.default_region.clone(),
                    credential_id: cred_id,
                    credential_version: 1,
                    request_id: request_id.clone(),
                };

                // Strict no-fallback rule: if AssumeRole fails (e.g. wrong ExternalId), fail immediately.
                let session = source_sts
                    .assume_role(
                        &ctx,
                        &role_arn,
                        external_id.as_deref(),
                        &session_name,
                        duration_seconds,
                        inline_session_policy.as_deref(),
                    )
                    .await
                    .map_err(|err| {
                        CoreError::new(
                            ErrorCode::ValidationError,
                            format!(
                                "STS AssumeRole verification failed (no source fallback): {}",
                                err.message
                            ),
                        )
                    })?;

                let assumed_sts = self
                    .sts_factory
                    .client_for_assumed_session(&session, &self.default_region)
                    .await?;
                let identity = assumed_sts.get_caller_identity(&ctx).await.map_err(|err| {
                    CoreError::new(
                        ErrorCode::ValidationError,
                        format!(
                            "GetCallerIdentity on assumed role session failed: {}",
                            err.message
                        ),
                    )
                })?;

                let secret_payload = CloudCredentialSecretPayload::AssumeRole {
                    role_arn: role_arn.clone(),
                    source_credential_ref: payload_dto.source_credential_id.clone(),
                    external_id,
                    session_name: session_name.clone(),
                    duration_seconds,
                    inline_session_policy,
                };
                let encrypted_payload =
                    encrypt_credential_payload(self.cipher.as_ref(), cred_id, &secret_payload)?;

                Ok(PreparedCredential {
                    verified_aws_account_id: identity.aws_account_id,
                    verified_caller_arn: identity.arn,
                    binding_input: NewCredentialBindingInput {
                        credential_id: cred_id,
                        auth_mode: CredentialKind::AssumeRole,
                        label,
                        access_key_id_masked: None,
                        role_arn: Some(role_arn),
                        source_credential_ref: payload_dto.source_credential_id.clone(),
                        session_name: Some(session_name),
                        session_duration_seconds: Some(duration_seconds),
                        encrypted_payload,
                        verified_caller_arn: String::new(),
                    },
                    probe_session: Some(session),
                    secret_payload,
                })
            }
        }
    }

    async fn validate_credential_for_expected_account(
        &self,
        account_id: AccountId,
        expected_aws_account_id: Option<&AwsAccountId>,
        cred_id: CredentialId,
        payload_dto: &CredentialPayloadDto,
        request_id: &RequestId,
    ) -> Result<PreparedCredential, ApiError> {
        // For SimAwsSuite in AccessKey mode, if expected_aws_account_id is known (add/rotate)
        // and caller passed a specific access key in tests, live AWS SDK ignores ctx.aws_account_id
        // while SimAwsSuite echoes ctx.aws_account_id unless overridden. Let's support an optional
        // sim-friendly verification while keeping live AWS SDK authoritative.
        let mut prepared = self
            .validate_and_prepare_credential_with_hint(
                account_id,
                expected_aws_account_id,
                cred_id,
                payload_dto,
                request_id,
            )
            .await
            .map_err(|err| {
                ApiError::new(err, request_id.clone())
                    .with_status(StatusCode::UNPROCESSABLE_ENTITY)
                    .with_code("CLOUD_CREDENTIAL_INVALID")
            })?;
        prepared.binding_input.verified_caller_arn = prepared.verified_caller_arn.clone();
        Ok(prepared)
    }

    async fn validate_and_prepare_credential_with_hint(
        &self,
        account_id: AccountId,
        expected_aws_account_id: Option<&AwsAccountId>,
        cred_id: CredentialId,
        payload_dto: &CredentialPayloadDto,
        request_id: &RequestId,
    ) -> CoreResult<PreparedCredential> {
        let label = payload_dto
            .label
            .as_deref()
            .map(str::trim)
            .unwrap_or("")
            .to_string();
        if label.len() > 128 {
            return Err(CoreError::new(
                ErrorCode::ValidationError,
                "credential label must be <= 128 characters",
            )
            .with_detail("label", "exceeds 128 characters"));
        }

        match payload_dto.kind {
            CredentialKind::AccessKey => {
                let raw_ak = payload_dto.access_key_id.as_deref().ok_or_else(|| {
                    CoreError::new(ErrorCode::ValidationError, "access_key_id is required")
                        .with_detail("access_key_id", "required for access_key mode")
                })?;
                let raw_sk = payload_dto.secret_access_key.as_deref().ok_or_else(|| {
                    CoreError::new(ErrorCode::ValidationError, "secret_access_key is required")
                        .with_detail("secret_access_key", "required for access_key mode")
                })?;

                let access_key_id = validate_access_key_id(raw_ak)?;
                let secret_access_key = validate_secret_access_key(raw_sk)?;
                let masked = mask_access_key_id(&access_key_id);

                let sts = self
                    .sts_factory
                    .client_for_access_key(&access_key_id, &secret_access_key, &self.default_region)
                    .await?;

                let hint_account = expected_aws_account_id
                    .cloned()
                    .unwrap_or_else(|| AwsAccountId("123456789012".to_string()));
                let ctx = CloudCallContext {
                    account_id,
                    aws_account_id: hint_account,
                    region: self.default_region.clone(),
                    credential_id: cred_id,
                    credential_version: 1,
                    request_id: request_id.clone(),
                };
                let identity = sts.get_caller_identity(&ctx).await?;

                let secret_payload = CloudCredentialSecretPayload::AccessKey {
                    access_key_id,
                    secret_access_key: (*secret_access_key).clone(),
                };
                let encrypted_payload =
                    encrypt_credential_payload(self.cipher.as_ref(), cred_id, &secret_payload)?;

                Ok(PreparedCredential {
                    verified_aws_account_id: identity.aws_account_id,
                    verified_caller_arn: identity.arn,
                    binding_input: NewCredentialBindingInput {
                        credential_id: cred_id,
                        auth_mode: CredentialKind::AccessKey,
                        label,
                        access_key_id_masked: Some(masked),
                        role_arn: None,
                        source_credential_ref: None,
                        session_name: None,
                        session_duration_seconds: None,
                        encrypted_payload,
                        verified_caller_arn: String::new(),
                    },
                    probe_session: None,
                    secret_payload,
                })
            }
            CredentialKind::AssumeRole => {
                self.validate_and_prepare_credential(account_id, cred_id, payload_dto, request_id)
                    .await
            }
        }
    }

    async fn run_probe_for_prepared(
        &self,
        account_id: AccountId,
        cred_id: CredentialId,
        prepared: &PreparedCredential,
        request_id: &RequestId,
    ) -> CapabilityProbeReport {
        let ctx = CloudCallContext {
            account_id,
            aws_account_id: prepared.verified_aws_account_id.clone(),
            region: self.default_region.clone(),
            credential_id: cred_id,
            credential_version: 1,
            request_id: request_id.clone(),
        };

        if let Some(provider) = &self.probe_provider {
            let clients_res = match (&prepared.secret_payload, &prepared.probe_session) {
                (
                    CloudCredentialSecretPayload::AccessKey {
                        access_key_id,
                        secret_access_key,
                    },
                    _,
                ) => {
                    provider
                        .clients_for_access_key(
                            access_key_id,
                            secret_access_key,
                            &self.default_region,
                        )
                        .await
                }
                (CloudCredentialSecretPayload::AssumeRole { .. }, Some(session)) => {
                    provider
                        .clients_for_assumed_session(session, &self.default_region)
                        .await
                }
                _ => Err(CoreError::new(
                    ErrorCode::InternalError,
                    "missing assumed session for probe",
                )),
            };
            if let Ok(clients) = clients_res {
                let inline_policy = match &prepared.secret_payload {
                    CloudCredentialSecretPayload::AssumeRole {
                        inline_session_policy,
                        ..
                    } => inline_session_policy.as_deref(),
                    _ => None,
                };
                return run_read_only_capability_probe(&clients, &ctx, inline_policy).await;
            }
        }

        // Baseline read-only report when only STS verification ran.
        let now = self.clock.now_utc();
        let mut checks = Vec::with_capacity(9);
        checks.push(PermissionCheckItem {
            capability: PermissionCapability::Discovery,
            status: PermissionCheckStatus::Verified,
            detail: "sts:GetCallerIdentity verified".to_string(),
            checked_at: now,
        });
        for cap in [
            PermissionCapability::Monitoring,
            PermissionCapability::Create,
            PermissionCapability::Lifecycle,
            PermissionCapability::Delete,
            PermissionCapability::Network,
            PermissionCapability::Dns,
            PermissionCapability::Billing,
            PermissionCapability::AutoDestroyScoped,
        ] {
            checks.push(PermissionCheckItem {
                capability: cap,
                status: PermissionCheckStatus::Unverified,
                detail: "awaiting explicit capability probe".to_string(),
                checked_at: now,
            });
        }
        CapabilityProbeReport {
            valid: true,
            aws_account_id: Some(prepared.verified_aws_account_id.0.clone()),
            caller_arn: Some(prepared.verified_caller_arn.clone()),
            tested_at: now,
            auto_destroy_capable: false,
            auto_destroy_missing_conditions: vec![
                "auto_destroy_scoped has not been verified by IAM policy inspection".to_string(),
            ],
            checks,
            missing_permissions: Vec::new(),
        }
    }
}

/// Resolved in-memory cloud credential returned by [`C04Service::resolve_runtime_session`].
#[derive(Clone)]
pub enum ResolvedCloudCredential {
    AccessKey {
        aws_account_id: AwsAccountId,
        access_key_id: String,
        secret_access_key: Zeroizing<String>,
    },
    AssumedSession {
        aws_account_id: AwsAccountId,
        session: AssumedRoleSession,
    },
}

impl fmt::Debug for ResolvedCloudCredential {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::AccessKey {
                aws_account_id,
                access_key_id,
                ..
            } => f
                .debug_struct("AccessKey")
                .field("aws_account_id", aws_account_id)
                .field("access_key_id_masked", &mask_access_key_id(access_key_id))
                .field("secret_access_key", &"[REDACTED]")
                .finish(),
            Self::AssumedSession {
                aws_account_id,
                session,
            } => f
                .debug_struct("AssumedSession")
                .field("aws_account_id", aws_account_id)
                .field("assumed_role_arn", &session.assumed_role_arn)
                .field("expiration", &session.expiration)
                .field(
                    "access_key_id_masked",
                    &mask_access_key_id(&session.access_key_id),
                )
                .field("secret_access_key", &"[REDACTED]")
                .field("session_token", &"[REDACTED]")
                .finish(),
        }
    }
}

struct PreparedCredential {
    verified_aws_account_id: AwsAccountId,
    verified_caller_arn: String,
    binding_input: NewCredentialBindingInput,
    probe_session: Option<AssumedRoleSession>,
    secret_payload: CloudCredentialSecretPayload,
}

#[derive(Clone, Deserialize)]
pub struct CredentialPayloadDto {
    pub kind: CredentialKind,
    pub label: Option<String>,
    pub access_key_id: Option<String>,
    pub secret_access_key: Option<String>,
    pub role_arn: Option<String>,
    pub source_credential_id: Option<String>,
    pub external_id: Option<String>,
    pub session_name: Option<String>,
    pub session_duration_seconds: Option<i32>,
    pub inline_session_policy: Option<String>,
}

impl fmt::Debug for CredentialPayloadDto {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CredentialPayloadDto")
            .field("kind", &self.kind)
            .field("label", &self.label)
            .field(
                "access_key_id_masked",
                &self.access_key_id.as_deref().map(mask_access_key_id),
            )
            .field(
                "secret_access_key",
                &self.secret_access_key.as_ref().map(|_| "[REDACTED]"),
            )
            .field("role_arn", &self.role_arn)
            .field("source_credential_id", &self.source_credential_id)
            .field(
                "external_id",
                &self.external_id.as_ref().map(|_| "[REDACTED]"),
            )
            .field("session_name", &self.session_name)
            .field("session_duration_seconds", &self.session_duration_seconds)
            .finish()
    }
}

impl CredentialPayloadDto {
    /// Produce a redacted canonical JSON representation for idempotency & confirmation digests
    /// (excludes raw `secret_access_key` / `external_id` values from digest logs while preserving binding identity).
    fn canonical_digest_value(&self) -> Value {
        json!({
            "kind": self.kind,
            "label": self.label.as_deref().unwrap_or(""),
            "access_key_id": self.access_key_id.as_deref().unwrap_or(""),
            "role_arn": self.role_arn.as_deref().unwrap_or(""),
            "source_credential_id": self.source_credential_id.as_deref().unwrap_or(""),
            "session_name": self.session_name.as_deref().unwrap_or(""),
            "session_duration_seconds": self.session_duration_seconds.unwrap_or(3600),
            "has_secret": self.secret_access_key.is_some(),
            "has_external_id": self.external_id.is_some(),
        })
    }
}

#[derive(Clone, Debug, Deserialize)]
pub struct CreateAccountRequestDto {
    pub alias: String,
    pub group_name: Option<String>,
    pub tags: Option<BTreeMap<String, String>>,
    pub credential: CredentialPayloadDto,
}

#[derive(Clone, Debug, Deserialize)]
pub struct UpdateAccountRequestDto {
    pub alias: Option<String>,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    pub group_name: Option<Option<String>>,
    pub tags: Option<BTreeMap<String, String>>,
    pub enabled: Option<bool>,
}

fn deserialize_double_option<'de, D>(deserializer: D) -> Result<Option<Option<String>>, D::Error>
where
    D: Deserializer<'de>,
{
    Ok(Some(Option::deserialize(deserializer)?))
}

#[derive(Clone, Debug, Deserialize)]
pub struct ListAccountsQuery {
    #[serde(flatten)]
    pub pagination: RawPaginationQuery,
    pub group_name: Option<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct CloudAccountDto {
    pub id: String,
    pub alias: String,
    pub aws_account_id: String,
    pub group_name: Option<String>,
    pub tags: BTreeMap<String, String>,
    pub enabled: bool,
    pub credential_count: i64,
    pub last_synced_at: Option<DateTime<Utc>>,
    pub sync_state: String,
    pub created_at: DateTime<Utc>,
}

#[derive(Clone, Debug, Serialize)]
pub struct AccountCredentialItemDto {
    pub id: String,
    pub account_id: String,
    pub kind: CredentialKind,
    pub label: String,
    pub masked_identity: String,
    pub status: CredentialStatus,
    pub version: i64,
    pub last_verified_at: Option<DateTime<Utc>>,
    pub last_error: Option<String>,
    pub created_at: DateTime<Utc>,
}

#[derive(Clone, Debug, Serialize)]
pub struct DisableCredentialResponseDto {
    #[serde(flatten)]
    pub credential: AccountCredentialItemDto,
    pub parked_waiting_verification_jobs: Vec<String>,
    pub cancelled_pre_intent_jobs: Vec<String>,
    pub active_billing_resources: i64,
    pub billing_warning: String,
    pub admin_alert_emitted: bool,
}

#[derive(Clone, Debug, Serialize)]
pub struct CredentialTestResultDto {
    pub valid: bool,
    pub aws_account_id: Option<String>,
    pub caller_arn: Option<String>,
    pub tested_at: DateTime<Utc>,
    pub permissions: Vec<Value>,
    pub missing_permissions: Vec<String>,
    pub auto_destroy_capable: bool,
    pub auto_destroy_missing_conditions: Vec<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct AccountPermissionsSummaryDto {
    pub account_id: String,
    pub auto_destroy_capable: bool,
    pub auto_destroy_missing_conditions: Vec<String>,
    pub checks: Vec<Value>,
    pub iam_policy_templates: Value,
    pub setup_guidance: Vec<CredentialSetupGuidance>,
}

fn to_account_dto(rec: &CloudAccountSummaryRecord, principal: &AuthPrincipal) -> CloudAccountDto {
    let aws_account_id = if principal.role.is_super_admin() {
        rec.account.aws_account_id.0.clone()
    } else {
        mask_aws_account_id(&rec.account.aws_account_id.0)
    };
    CloudAccountDto {
        id: rec.account.id.0.to_string(),
        alias: rec.account.alias.clone(),
        aws_account_id,
        group_name: if rec.account.account_group.is_empty() {
            None
        } else {
            Some(rec.account.account_group.clone())
        },
        tags: rec.account.tags.clone(),
        enabled: rec.account.is_enabled,
        credential_count: rec.credential_count,
        last_synced_at: rec.account.last_sync_succeeded_at,
        sync_state: rec.sync_state.clone(),
        created_at: rec.account.created_at,
    }
}

fn to_credential_dto(rec: &CredentialBindingRecord) -> AccountCredentialItemDto {
    AccountCredentialItemDto {
        id: rec.id.0.to_string(),
        account_id: rec.cloud_account_id.0.to_string(),
        kind: rec.auth_mode,
        label: rec.label.clone(),
        masked_identity: rec.masked_identity.clone(),
        status: rec.status,
        version: rec.credential_version,
        last_verified_at: rec.last_verified_at,
        last_error: rec.last_error_message.clone(),
        created_at: rec.created_at,
    }
}

fn extract_service(
    ext: Option<Extension<Arc<C04Service>>>,
    request_id: &RequestId,
) -> Result<Arc<C04Service>, ApiError> {
    ext.map(|Extension(svc)| svc).ok_or_else(|| {
        ApiError::new(
            CoreError::new(
                ErrorCode::MaintenanceMode,
                "C04 cloud credential service is not wired into router",
            ),
            request_id.clone(),
        )
        .with_status(StatusCode::SERVICE_UNAVAILABLE)
        .with_code("SERVICE_UNAVAILABLE")
    })
}

fn parse_account_id(raw: &str, request_id: &RequestId) -> Result<AccountId, ApiError> {
    Uuid::parse_str(raw.trim()).map(AccountId).map_err(|_| {
        ApiError::new(
            CoreError::new(ErrorCode::ValidationError, "invalid account id UUID")
                .with_detail("id", "must be a valid UUID"),
            request_id.clone(),
        )
    })
}

fn parse_credential_id(raw: &str, request_id: &RequestId) -> Result<CredentialId, ApiError> {
    Uuid::parse_str(raw.trim()).map(CredentialId).map_err(|_| {
        ApiError::new(
            CoreError::new(ErrorCode::ValidationError, "invalid credential id UUID")
                .with_detail("cred_id", "must be a valid UUID"),
            request_id.clone(),
        )
    })
}

async fn verify_high_risk_guards(
    svc: &C04Service,
    auth: &AuthContext,
    token: &ConfirmationToken,
    action_type: &str,
    params_digest_str: &str,
) -> Result<(), ApiError> {
    auth.require_super_admin()
        .map_err(|e| ApiError::new(e, auth.request_id.clone()))?;
    let now = svc.clock.now_utc();
    auth.require_recent_reauth(now)
        .map_err(|e| ApiError::new(e, auth.request_id.clone()))?;

    if svc.enforce_db_confirmation {
        let token_hash =
            cp_providers::aws::credentials::sdk::sha256_token_bytes(token.0.as_bytes());
        let params_digest_bytes = digest_str_to_bytes(params_digest_str)
            .map_err(|e| ApiError::new(e, auth.request_id.clone()))?;
        svc.repo
            .consume_confirmation_token(
                &auth.principal,
                &token_hash,
                action_type,
                &params_digest_bytes,
            )
            .await
            .map_err(|e| ApiError::new(e, auth.request_id.clone()))?;
    }

    Ok(())
}

async fn check_idempotency(
    svc: &C04Service,
    auth: &AuthContext,
    action_type: &str,
    idem_key: &str,
    request_digest_str: &str,
) -> Result<Option<Response>, ApiError> {
    let existing = svc
        .repo
        .get_idempotency_record(&auth.principal, action_type, idem_key)
        .await
        .map_err(|e| ApiError::new(e, auth.request_id.clone()))?;

    let mapped = existing
        .as_ref()
        .and_then(|row| row_to_idem_record(row).ok());
    let resolution = resolve_idempotency_record(
        mapped.as_ref(),
        auth.principal.user_id,
        action_type,
        request_digest_str,
        auth.request_id.clone(),
        svc.clock.now_utc(),
    )?;

    match resolution {
        IdempotencyResolution::Proceed => Ok(None),
        IdempotencyResolution::Replay(envelope) => Ok(Some(envelope.into_response())),
    }
}

fn row_to_idem_record(row: &StoredIdempotencyRow) -> CoreResult<IdempotencyRecord> {
    let digest = bytes_to_digest_str(&row.request_digest)?;
    let status = if row.status == "terminal" {
        IdempotencyRecordStatus::Terminal
    } else {
        IdempotencyRecordStatus::InProgress
    };
    Ok(IdempotencyRecord {
        actor_user_id: row.actor_user_id,
        action_type: row.action_type.clone(),
        idempotency_key: cp_core::IdempotencyKey(row.idempotency_key.clone()),
        request_digest: digest,
        status,
        http_status: row.http_status.map(|s| s as u16),
        response_body: row.response_body.clone(),
        job_id: None,
        batch_id: None,
        terminal_at: None,
        expires_at: row.expires_at,
        created_at: row.created_at,
    })
}

async fn store_terminal_idempotency(
    svc: &C04Service,
    auth: &AuthContext,
    action_type: &str,
    idem_key: &str,
    request_digest_str: &str,
    status_code: StatusCode,
    body: &Value,
) -> Result<(), ApiError> {
    let digest_bytes = digest_str_to_bytes(request_digest_str)
        .map_err(|e| ApiError::new(e, auth.request_id.clone()))?;
    svc.repo
        .upsert_terminal_idempotency(
            &auth.principal,
            action_type,
            idem_key,
            &digest_bytes,
            i32::from(status_code.as_u16()),
            body,
            svc.clock.now_utc(),
        )
        .await
        .map_err(|e| ApiError::new(e, auth.request_id.clone()))
}

fn with_json_response(
    status: StatusCode,
    body: &Value,
    request_id: &RequestId,
    idem_key: Option<&str>,
) -> Response {
    let mut resp = (status, Json(body.clone())).into_response();
    if let Ok(val) = HeaderValue::from_str(&request_id.0) {
        resp.headers_mut().insert("x-request-id", val);
    }
    if let Some(k) = idem_key {
        if let Ok(val) = HeaderValue::from_str(k) {
            resp.headers_mut().insert(IDEMPOTENCY_KEY_HEADER, val);
        }
    }
    resp
}

#[allow(clippy::too_many_arguments)]
async fn run_c04_bus_mutation<F, Fut>(
    bus: &PgCommandBus,
    auth: &AuthContext,
    idem_key: Option<cp_core::IdempotencyKey>,
    action: &str,
    request_digest: &str,
    cloud_account_id: Option<AccountId>,
    op: F,
) -> Result<Response, ApiError>
where
    F: FnOnce(Arc<std::sync::Mutex<Option<ApiError>>>) -> Fut + Send,
    Fut: std::future::Future<Output = CoreResult<(u16, Value)>> + Send,
{
    let req_id = auth.request_id.clone();
    let digest_bytes =
        digest_str_to_bytes(request_digest).map_err(|e| ApiError::new(e, req_id.clone()))?;
    let captured_err: Arc<std::sync::Mutex<Option<ApiError>>> =
        Arc::new(std::sync::Mutex::new(None));
    let captured_for_op = Arc::clone(&captured_err);
    let idem_str_for_header = idem_key.as_ref().map(|k| k.0.clone());

    let spec = SyncCommandSpec {
        principal: auth.principal.clone(),
        request_id: req_id.clone(),
        idempotency_key: idem_key,
        action: action.to_string(),
        request_digest: digest_bytes,
        cloud_account_id,
        beneficiary_user_id: None,
        region: None,
        source_ip: auth.source_ip,
        bypass_maintenance_gate: false,
        allow_readonly_self_service: false,
        accepted_api_scopes: vec!["accounts:write", "admin", "*"],
        audit_action: None,
    };

    match bus
        .execute_sync_command(spec, move || op(captured_for_op))
        .await
    {
        Ok(outcome) => {
            let mut resp = sync_outcome_to_response(outcome, &req_id);
            if let Some(k) = idem_str_for_header {
                if let Ok(hv) = HeaderValue::from_str(&k) {
                    resp.headers_mut()
                        .insert(IDEMPOTENCY_KEY_HEADER.clone(), hv);
                }
            }
            Ok(resp)
        }
        Err(err) => {
            if let Ok(mut guard) = captured_err.lock() {
                if let Some(api_err) = guard.take() {
                    return Err(api_err);
                }
            }
            Err(ApiError::new(err, req_id))
        }
    }
}

async fn list_accounts(
    State(_state): State<AppState>,
    ext: Option<Extension<Arc<C04Service>>>,
    auth: AuthContext,
    ExtractedRequestId(request_id): ExtractedRequestId,
    Query(query): Query<ListAccountsQuery>,
) -> Result<Response, ApiError> {
    let svc = extract_service(ext, &request_id)?;
    let params = PaginationParams::from_raw(&query.pagination)
        .map_err(|e| ApiError::new(e, request_id.clone()))?;
    let sort_by = params
        .sort_by
        .as_deref()
        .map(|s| match s {
            "created_at" | "alias" => Ok(s.to_string()),
            other => Err(ApiError::new(
                CoreError::new(
                    ErrorCode::ValidationError,
                    format!("unsupported sort_by field: {other}"),
                )
                .with_detail("sort_by", "must be 'created_at' or 'alias'"),
                request_id.clone(),
            )),
        })
        .transpose()?;

    let page_req = PageRequest {
        limit: params.limit,
        cursor: params.cursor,
        sort_by,
        sort_dir: Some(params.sort_dir),
    };
    let (records, pagination) = svc
        .repo
        .list_account_summaries(
            &auth.principal,
            query
                .group_name
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty()),
            &page_req,
        )
        .await
        .map_err(|e| ApiError::new(e, request_id.clone()))?;

    let items: Vec<CloudAccountDto> = records
        .iter()
        .map(|r| to_account_dto(r, &auth.principal))
        .collect();
    let payload = PaginatedResponse { items, pagination };
    let val = serde_json::to_value(payload).map_err(|e| {
        ApiError::new(
            CoreError::new(ErrorCode::InternalError, e.to_string()),
            request_id.clone(),
        )
    })?;
    Ok(with_json_response(StatusCode::OK, &val, &request_id, None))
}

async fn create_account(
    State(_state): State<AppState>,
    ext: Option<Extension<Arc<C04Service>>>,
    maybe_c12: Option<Extension<C12CommandDeps>>,
    auth: AuthContext,
    ExtractedIdempotencyKey(idem_key): ExtractedIdempotencyKey,
    confirmation: ConfirmationToken,
    Json(body): Json<CreateAccountRequestDto>,
) -> Result<Response, ApiError> {
    let svc = extract_service(ext, &auth.request_id)?;
    let alias = body.alias.trim().to_string();
    if alias.is_empty() || alias.len() > 128 {
        return Err(ApiError::new(
            CoreError::new(
                ErrorCode::ValidationError,
                "alias must be 1..=128 characters",
            )
            .with_detail("alias", "invalid length"),
            auth.request_id.clone(),
        ));
    }
    let group_name = body
        .group_name
        .as_deref()
        .map(str::trim)
        .unwrap_or("")
        .to_string();
    if group_name.len() > 64 {
        return Err(ApiError::new(
            CoreError::new(
                ErrorCode::ValidationError,
                "group_name must be <= 64 characters",
            )
            .with_detail("group_name", "exceeds 64 characters"),
            auth.request_id.clone(),
        ));
    }

    let params_val = json!({
        "alias": alias,
        "group_name": group_name,
        "tags": body.tags,
        "credential": body.credential.canonical_digest_value(),
    });
    let request_digest = canonical_request_digest("account.create", None, &params_val)
        .map_err(|e| ApiError::new(e, auth.request_id.clone()))?;

    if let Some(Extension(c12)) = maybe_c12 {
        let svc_c = Arc::clone(&svc);
        let auth_c = auth.clone();
        return run_c04_bus_mutation(
            &c12.bus,
            &auth,
            Some(idem_key),
            "account.create",
            &request_digest.clone(),
            None,
            move |cap| async move {
                let capture = |e: ApiError| -> CoreError {
                    let msg = e.inner.message.clone();
                    if let Ok(mut g) = cap.lock() {
                        *g = Some(e);
                    }
                    CoreError::new(ErrorCode::ValidationError, msg)
                };
                verify_high_risk_guards(
                    &svc_c,
                    &auth_c,
                    &confirmation,
                    "account.create",
                    &request_digest,
                )
                .await
                .map_err(&capture)?;

                let account_id = AccountId::new_v4();
                let cred_id = CredentialId::new_v4();
                let prepared = svc_c
                    .validate_credential_for_expected_account(
                        account_id,
                        None,
                        cred_id,
                        &body.credential,
                        &auth_c.request_id,
                    )
                    .await
                    .map_err(&capture)?;
                let probe_report = svc_c
                    .run_probe_for_prepared(account_id, cred_id, &prepared, &auth_c.request_id)
                    .await;
                let input = CreateAccountWithCredentialInput {
                    account_id,
                    aws_account_id: prepared.verified_aws_account_id.clone(),
                    alias,
                    group_name,
                    tags: body.tags.unwrap_or_default(),
                    credential: prepared.binding_input,
                    initial_checks: probe_report.checks,
                    request_id: auth_c.request_id.0.clone(),
                    source_ip: auth_c.source_ip,
                };
                let (summary, _cred) = svc_c
                    .repo
                    .create_account_with_credential(&auth_c.principal, &input)
                    .await?;
                let dto = to_account_dto(&summary, &auth_c.principal);
                let val = serde_json::to_value(dto)
                    .map_err(|e| CoreError::new(ErrorCode::InternalError, e.to_string()))?;
                Ok((StatusCode::CREATED.as_u16(), val))
            },
        )
        .await;
    }

    if let Some(replay) =
        check_idempotency(&svc, &auth, "account.create", &idem_key.0, &request_digest).await?
    {
        return Ok(replay);
    }

    verify_high_risk_guards(
        &svc,
        &auth,
        &confirmation,
        "account.create",
        &request_digest,
    )
    .await?;

    let account_id = AccountId::new_v4();
    let cred_id = CredentialId::new_v4();
    let prepared = svc
        .validate_credential_for_expected_account(
            account_id,
            None,
            cred_id,
            &body.credential,
            &auth.request_id,
        )
        .await?;

    let probe_report = svc
        .run_probe_for_prepared(account_id, cred_id, &prepared, &auth.request_id)
        .await;

    let input = CreateAccountWithCredentialInput {
        account_id,
        aws_account_id: prepared.verified_aws_account_id.clone(),
        alias,
        group_name,
        tags: body.tags.unwrap_or_default(),
        credential: prepared.binding_input,
        initial_checks: probe_report.checks,
        request_id: auth.request_id.0.clone(),
        source_ip: auth.source_ip,
    };

    let (summary, _cred) = svc
        .repo
        .create_account_with_credential(&auth.principal, &input)
        .await
        .map_err(|e| ApiError::new(e, auth.request_id.clone()))?;

    let dto = to_account_dto(&summary, &auth.principal);
    let val = serde_json::to_value(dto).map_err(|e| {
        ApiError::new(
            CoreError::new(ErrorCode::InternalError, e.to_string()),
            auth.request_id.clone(),
        )
    })?;
    store_terminal_idempotency(
        &svc,
        &auth,
        "account.create",
        &idem_key.0,
        &request_digest,
        StatusCode::CREATED,
        &val,
    )
    .await?;

    Ok(with_json_response(
        StatusCode::CREATED,
        &val,
        &auth.request_id,
        Some(&idem_key.0),
    ))
}

async fn get_account(
    State(_state): State<AppState>,
    ext: Option<Extension<Arc<C04Service>>>,
    auth: AuthContext,
    Path(raw_id): Path<String>,
) -> Result<Response, ApiError> {
    let svc = extract_service(ext, &auth.request_id)?;
    let account_id = parse_account_id(&raw_id, &auth.request_id)?;
    let record = svc
        .repo
        .find_account_summary_by_id(&auth.principal, account_id)
        .await
        .map_err(|e| ApiError::new(e, auth.request_id.clone()))?
        .ok_or_else(|| {
            ApiError::new(
                CoreError::new(ErrorCode::NotFound, "cloud account not found"),
                auth.request_id.clone(),
            )
        })?;

    let dto = to_account_dto(&record, &auth.principal);
    let val = serde_json::to_value(dto).map_err(|e| {
        ApiError::new(
            CoreError::new(ErrorCode::InternalError, e.to_string()),
            auth.request_id.clone(),
        )
    })?;
    Ok(with_json_response(
        StatusCode::OK,
        &val,
        &auth.request_id,
        None,
    ))
}

async fn update_account(
    State(_state): State<AppState>,
    ext: Option<Extension<Arc<C04Service>>>,
    maybe_c12: Option<Extension<C12CommandDeps>>,
    auth: AuthContext,
    OptionalIdempotencyKey(idem_key): OptionalIdempotencyKey,
    Path(raw_id): Path<String>,
    Json(body): Json<UpdateAccountRequestDto>,
) -> Result<Response, ApiError> {
    let svc = extract_service(ext, &auth.request_id)?;
    auth.require_super_admin()
        .map_err(|e| ApiError::new(e, auth.request_id.clone()))?;
    let account_id = parse_account_id(&raw_id, &auth.request_id)?;

    let alias_trimmed = body.alias.as_deref().map(str::trim);
    if let Some(a) = alias_trimmed {
        if a.is_empty() || a.len() > 128 {
            return Err(ApiError::new(
                CoreError::new(
                    ErrorCode::ValidationError,
                    "alias must be 1..=128 characters",
                ),
                auth.request_id.clone(),
            ));
        }
    }
    let group_ref = body
        .group_name
        .as_ref()
        .map(|opt| opt.as_deref().map(str::trim));
    if let Some(Some(g)) = group_ref {
        if g.len() > 64 {
            return Err(ApiError::new(
                CoreError::new(
                    ErrorCode::ValidationError,
                    "group_name must be <= 64 characters",
                ),
                auth.request_id.clone(),
            ));
        }
    }

    if let Some(Extension(c12)) = maybe_c12 {
        let params_val = json!({
            "alias": body.alias,
            "group_name": body.group_name,
            "tags": body.tags,
            "enabled": body.enabled,
        });
        let request_digest = canonical_request_digest(
            "account.update",
            Some(&account_id.0.to_string()),
            &params_val,
        )
        .map_err(|e| ApiError::new(e, auth.request_id.clone()))?;
        let svc_c = Arc::clone(&svc);
        let auth_c = auth.clone();
        return run_c04_bus_mutation(
            &c12.bus,
            &auth,
            idem_key,
            "account.update",
            &request_digest,
            Some(account_id),
            move |_cap| async move {
                let alias_t = body.alias.as_deref().map(str::trim);
                let grp_r = body
                    .group_name
                    .as_ref()
                    .map(|opt| opt.as_deref().map(str::trim));
                let summary = svc_c
                    .repo
                    .update_account_metadata(
                        &auth_c.principal,
                        account_id,
                        alias_t,
                        grp_r,
                        body.tags.as_ref(),
                        body.enabled,
                        &auth_c.request_id.0,
                        auth_c.source_ip,
                    )
                    .await?;
                let dto = to_account_dto(&summary, &auth_c.principal);
                let val = serde_json::to_value(dto)
                    .map_err(|e| CoreError::new(ErrorCode::InternalError, e.to_string()))?;
                Ok((StatusCode::OK.as_u16(), val))
            },
        )
        .await;
    }

    let summary = svc
        .repo
        .update_account_metadata(
            &auth.principal,
            account_id,
            alias_trimmed,
            group_ref,
            body.tags.as_ref(),
            body.enabled,
            &auth.request_id.0,
            auth.source_ip,
        )
        .await
        .map_err(|e| ApiError::new(e, auth.request_id.clone()))?;

    let dto = to_account_dto(&summary, &auth.principal);
    let val = serde_json::to_value(dto).map_err(|e| {
        ApiError::new(
            CoreError::new(ErrorCode::InternalError, e.to_string()),
            auth.request_id.clone(),
        )
    })?;
    Ok(with_json_response(
        StatusCode::OK,
        &val,
        &auth.request_id,
        None,
    ))
}

async fn list_credentials(
    State(_state): State<AppState>,
    ext: Option<Extension<Arc<C04Service>>>,
    auth: AuthContext,
    Path(raw_id): Path<String>,
) -> Result<Response, ApiError> {
    let svc = extract_service(ext, &auth.request_id)?;
    auth.require_super_admin()
        .map_err(|e| ApiError::new(e, auth.request_id.clone()))?;
    let account_id = parse_account_id(&raw_id, &auth.request_id)?;

    let creds = svc
        .repo
        .list_credentials(&auth.principal, account_id)
        .await
        .map_err(|e| ApiError::new(e, auth.request_id.clone()))?;

    let dtos: Vec<AccountCredentialItemDto> = creds.iter().map(to_credential_dto).collect();
    let val = serde_json::to_value(dtos).map_err(|e| {
        ApiError::new(
            CoreError::new(ErrorCode::InternalError, e.to_string()),
            auth.request_id.clone(),
        )
    })?;
    Ok(with_json_response(
        StatusCode::OK,
        &val,
        &auth.request_id,
        None,
    ))
}

#[allow(clippy::too_many_arguments)]
async fn add_credential(
    State(_state): State<AppState>,
    ext: Option<Extension<Arc<C04Service>>>,
    maybe_c12: Option<Extension<C12CommandDeps>>,
    auth: AuthContext,
    Path(raw_id): Path<String>,
    ExtractedIdempotencyKey(idem_key): ExtractedIdempotencyKey,
    confirmation: ConfirmationToken,
    Json(body): Json<CredentialPayloadDto>,
) -> Result<Response, ApiError> {
    let svc = extract_service(ext, &auth.request_id)?;
    let account_id = parse_account_id(&raw_id, &auth.request_id)?;

    let request_digest = canonical_request_digest(
        "credential.add",
        Some(&account_id.0.to_string()),
        &body.canonical_digest_value(),
    )
    .map_err(|e| ApiError::new(e, auth.request_id.clone()))?;

    if let Some(Extension(c12)) = maybe_c12 {
        let svc_c = Arc::clone(&svc);
        let auth_c = auth.clone();
        let req_dig = request_digest.clone();
        return run_c04_bus_mutation(
            &c12.bus,
            &auth,
            Some(idem_key),
            "credential.add",
            &request_digest,
            Some(account_id),
            move |cap| async move {
                let capture = |e: ApiError| -> CoreError {
                    let msg = e.inner.message.clone();
                    if let Ok(mut g) = cap.lock() {
                        *g = Some(e);
                    }
                    CoreError::new(ErrorCode::ValidationError, msg)
                };
                verify_high_risk_guards(&svc_c, &auth_c, &confirmation, "credential.add", &req_dig)
                    .await
                    .map_err(&capture)?;
                let account = svc_c
                    .repo
                    .find_account_summary_by_id(&auth_c.principal, account_id)
                    .await?
                    .ok_or_else(|| {
                        CoreError::new(ErrorCode::NotFound, "cloud account not found")
                    })?;
                let cred_id = CredentialId::new_v4();
                let prepared = svc_c
                    .validate_credential_for_expected_account(
                        account_id,
                        Some(&account.account.aws_account_id),
                        cred_id,
                        &body,
                        &auth_c.request_id,
                    )
                    .await
                    .map_err(&capture)?;
                if prepared.verified_aws_account_id != account.account.aws_account_id {
                    svc_c.alert_sink.record_alert(&CredentialAlert {
                        kind: CredentialAlertKind::AccountIdMismatchRejected,
                        cloud_account_id: account_id,
                        aws_account_id: account.account.aws_account_id.clone(),
                        credential_id: cred_id,
                        message: format!(
                            "Rejected add_credential: resolved AWS account {} != expected {}",
                            prepared.verified_aws_account_id.0, account.account.aws_account_id.0
                        ),
                        parked_jobs_count: 0,
                        cancelled_jobs_count: 0,
                        active_billing_resources_count: 0,
                    });
                    return Err(capture(
                        ApiError::new(
                            CoreError::new(
                                ErrorCode::ResourceConflict,
                                format!(
                                    "resolved AWS account ID {} does not match account {}",
                                    prepared.verified_aws_account_id.0,
                                    account.account.aws_account_id.0
                                ),
                            ),
                            auth_c.request_id.clone(),
                        )
                        .with_status(StatusCode::CONFLICT)
                        .with_code("ACCOUNT_ID_MISMATCH"),
                    ));
                }
                let probe_report = svc_c
                    .run_probe_for_prepared(account_id, cred_id, &prepared, &auth_c.request_id)
                    .await;
                let rec = svc_c
                    .repo
                    .add_credential(
                        &auth_c.principal,
                        account_id,
                        &prepared.verified_aws_account_id,
                        &prepared.binding_input,
                        &probe_report.checks,
                        &auth_c.request_id.0,
                        auth_c.source_ip,
                    )
                    .await
                    .map_err(|e| {
                        capture(map_account_mismatch_error(e, auth_c.request_id.clone()))
                    })?;
                let dto = to_credential_dto(&rec);
                let val = serde_json::to_value(dto)
                    .map_err(|e| CoreError::new(ErrorCode::InternalError, e.to_string()))?;
                Ok((StatusCode::CREATED.as_u16(), val))
            },
        )
        .await;
    }

    if let Some(replay) =
        check_idempotency(&svc, &auth, "credential.add", &idem_key.0, &request_digest).await?
    {
        return Ok(replay);
    }

    verify_high_risk_guards(
        &svc,
        &auth,
        &confirmation,
        "credential.add",
        &request_digest,
    )
    .await?;

    let account = svc
        .repo
        .find_account_summary_by_id(&auth.principal, account_id)
        .await
        .map_err(|e| ApiError::new(e, auth.request_id.clone()))?
        .ok_or_else(|| {
            ApiError::new(
                CoreError::new(ErrorCode::NotFound, "cloud account not found"),
                auth.request_id.clone(),
            )
        })?;

    let cred_id = CredentialId::new_v4();
    let prepared = svc
        .validate_credential_for_expected_account(
            account_id,
            Some(&account.account.aws_account_id),
            cred_id,
            &body,
            &auth.request_id,
        )
        .await?;

    if prepared.verified_aws_account_id != account.account.aws_account_id {
        svc.alert_sink.record_alert(&CredentialAlert {
            kind: CredentialAlertKind::AccountIdMismatchRejected,
            cloud_account_id: account_id,
            aws_account_id: account.account.aws_account_id.clone(),
            credential_id: cred_id,
            message: format!(
                "Rejected add_credential: resolved AWS account {} != expected {}",
                prepared.verified_aws_account_id.0, account.account.aws_account_id.0
            ),
            parked_jobs_count: 0,
            cancelled_jobs_count: 0,
            active_billing_resources_count: 0,
        });
        return Err(ApiError::new(
            CoreError::new(
                ErrorCode::ResourceConflict,
                format!(
                    "resolved AWS account ID {} does not match account {}",
                    prepared.verified_aws_account_id.0, account.account.aws_account_id.0
                ),
            ),
            auth.request_id.clone(),
        )
        .with_status(StatusCode::CONFLICT)
        .with_code("ACCOUNT_ID_MISMATCH"));
    }

    let probe_report = svc
        .run_probe_for_prepared(account_id, cred_id, &prepared, &auth.request_id)
        .await;

    let rec = svc
        .repo
        .add_credential(
            &auth.principal,
            account_id,
            &prepared.verified_aws_account_id,
            &prepared.binding_input,
            &probe_report.checks,
            &auth.request_id.0,
            auth.source_ip,
        )
        .await
        .map_err(|e| map_account_mismatch_error(e, auth.request_id.clone()))?;

    let dto = to_credential_dto(&rec);
    let val = serde_json::to_value(dto).map_err(|e| {
        ApiError::new(
            CoreError::new(ErrorCode::InternalError, e.to_string()),
            auth.request_id.clone(),
        )
    })?;
    store_terminal_idempotency(
        &svc,
        &auth,
        "credential.add",
        &idem_key.0,
        &request_digest,
        StatusCode::CREATED,
        &val,
    )
    .await?;

    Ok(with_json_response(
        StatusCode::CREATED,
        &val,
        &auth.request_id,
        Some(&idem_key.0),
    ))
}

#[allow(clippy::too_many_arguments)]
async fn rotate_credential(
    State(_state): State<AppState>,
    ext: Option<Extension<Arc<C04Service>>>,
    maybe_c12: Option<Extension<C12CommandDeps>>,
    auth: AuthContext,
    Path((raw_id, raw_cred_id)): Path<(String, String)>,
    ExtractedIdempotencyKey(idem_key): ExtractedIdempotencyKey,
    confirmation: ConfirmationToken,
    Json(body): Json<CredentialPayloadDto>,
) -> Result<Response, ApiError> {
    let svc = extract_service(ext, &auth.request_id)?;
    let account_id = parse_account_id(&raw_id, &auth.request_id)?;
    let cred_id = parse_credential_id(&raw_cred_id, &auth.request_id)?;

    let target = format!("{}:{}", account_id.0, cred_id.0);
    let request_digest = canonical_request_digest(
        "credential.rotate",
        Some(&target),
        &body.canonical_digest_value(),
    )
    .map_err(|e| ApiError::new(e, auth.request_id.clone()))?;

    if let Some(Extension(c12)) = maybe_c12 {
        let svc_c = Arc::clone(&svc);
        let auth_c = auth.clone();
        let req_dig = request_digest.clone();
        return run_c04_bus_mutation(
            &c12.bus,
            &auth,
            Some(idem_key),
            "credential.rotate",
            &request_digest,
            Some(account_id),
            move |cap| async move {
                let capture = |e: ApiError| -> CoreError {
                    let msg = e.inner.message.clone();
                    if let Ok(mut g) = cap.lock() {
                        *g = Some(e);
                    }
                    CoreError::new(ErrorCode::ValidationError, msg)
                };
                verify_high_risk_guards(
                    &svc_c,
                    &auth_c,
                    &confirmation,
                    "credential.rotate",
                    &req_dig,
                )
                .await
                .map_err(&capture)?;
                let account = svc_c
                    .repo
                    .find_account_summary_by_id(&auth_c.principal, account_id)
                    .await?
                    .ok_or_else(|| {
                        CoreError::new(ErrorCode::NotFound, "cloud account not found")
                    })?;
                let _existing = svc_c
                    .repo
                    .find_credential_binding(&auth_c.principal, account_id, cred_id)
                    .await?
                    .ok_or_else(|| {
                        CoreError::new(ErrorCode::NotFound, "credential binding not found")
                    })?;
                let prepared = svc_c
                    .validate_credential_for_expected_account(
                        account_id,
                        Some(&account.account.aws_account_id),
                        cred_id,
                        &body,
                        &auth_c.request_id,
                    )
                    .await
                    .map_err(&capture)?;
                if prepared.verified_aws_account_id != account.account.aws_account_id {
                    svc_c.alert_sink.record_alert(&CredentialAlert {
                        kind: CredentialAlertKind::AccountIdMismatchRejected,
                        cloud_account_id: account_id,
                        aws_account_id: account.account.aws_account_id.clone(),
                        credential_id: cred_id,
                        message: format!(
                            "Rejected rotate_credential: resolved AWS account {} != expected {}",
                            prepared.verified_aws_account_id.0, account.account.aws_account_id.0
                        ),
                        parked_jobs_count: 0,
                        cancelled_jobs_count: 0,
                        active_billing_resources_count: 0,
                    });
                }
                let rotate_input = RotateCredentialInput {
                    account_id,
                    credential_id: cred_id,
                    verified_aws_account_id: prepared.verified_aws_account_id,
                    auth_mode: prepared.binding_input.auth_mode,
                    label: prepared.binding_input.label,
                    access_key_id_masked: prepared.binding_input.access_key_id_masked,
                    role_arn: prepared.binding_input.role_arn,
                    source_credential_ref: prepared.binding_input.source_credential_ref,
                    session_name: prepared.binding_input.session_name,
                    session_duration_seconds: prepared.binding_input.session_duration_seconds,
                    encrypted_payload: prepared.binding_input.encrypted_payload,
                    verified_caller_arn: prepared.verified_caller_arn,
                    request_id: auth_c.request_id.0.clone(),
                    source_ip: auth_c.source_ip,
                };
                let rec = svc_c
                    .repo
                    .rotate_credential(&auth_c.principal, &rotate_input)
                    .await
                    .map_err(|e| {
                        capture(map_account_mismatch_error(e, auth_c.request_id.clone()))
                    })?;
                svc_c.sts_cache.purge_and_allow_credential(cred_id);
                let dto = to_credential_dto(&rec);
                let val = serde_json::to_value(dto)
                    .map_err(|e| CoreError::new(ErrorCode::InternalError, e.to_string()))?;
                Ok((StatusCode::OK.as_u16(), val))
            },
        )
        .await;
    }

    if let Some(replay) = check_idempotency(
        &svc,
        &auth,
        "credential.rotate",
        &idem_key.0,
        &request_digest,
    )
    .await?
    {
        return Ok(replay);
    }

    verify_high_risk_guards(
        &svc,
        &auth,
        &confirmation,
        "credential.rotate",
        &request_digest,
    )
    .await?;

    let account = svc
        .repo
        .find_account_summary_by_id(&auth.principal, account_id)
        .await
        .map_err(|e| ApiError::new(e, auth.request_id.clone()))?
        .ok_or_else(|| {
            ApiError::new(
                CoreError::new(ErrorCode::NotFound, "cloud account not found"),
                auth.request_id.clone(),
            )
        })?;

    // Check binding exists before rotating.
    let _existing = svc
        .repo
        .find_credential_binding(&auth.principal, account_id, cred_id)
        .await
        .map_err(|e| ApiError::new(e, auth.request_id.clone()))?
        .ok_or_else(|| {
            ApiError::new(
                CoreError::new(ErrorCode::NotFound, "credential binding not found"),
                auth.request_id.clone(),
            )
        })?;

    let prepared = svc
        .validate_credential_for_expected_account(
            account_id,
            Some(&account.account.aws_account_id),
            cred_id,
            &body,
            &auth.request_id,
        )
        .await?;

    if prepared.verified_aws_account_id != account.account.aws_account_id {
        svc.alert_sink.record_alert(&CredentialAlert {
            kind: CredentialAlertKind::AccountIdMismatchRejected,
            cloud_account_id: account_id,
            aws_account_id: account.account.aws_account_id.clone(),
            credential_id: cred_id,
            message: format!(
                "Rejected rotate_credential: resolved AWS account {} != expected {}",
                prepared.verified_aws_account_id.0, account.account.aws_account_id.0
            ),
            parked_jobs_count: 0,
            cancelled_jobs_count: 0,
            active_billing_resources_count: 0,
        });
    }

    let rotate_input = RotateCredentialInput {
        account_id,
        credential_id: cred_id,
        verified_aws_account_id: prepared.verified_aws_account_id,
        auth_mode: prepared.binding_input.auth_mode,
        label: prepared.binding_input.label,
        access_key_id_masked: prepared.binding_input.access_key_id_masked,
        role_arn: prepared.binding_input.role_arn,
        source_credential_ref: prepared.binding_input.source_credential_ref,
        session_name: prepared.binding_input.session_name,
        session_duration_seconds: prepared.binding_input.session_duration_seconds,
        encrypted_payload: prepared.binding_input.encrypted_payload,
        verified_caller_arn: prepared.verified_caller_arn,
        request_id: auth.request_id.0.clone(),
        source_ip: auth.source_ip,
    };

    let rec = svc
        .repo
        .rotate_credential(&auth.principal, &rotate_input)
        .await
        .map_err(|e| map_account_mismatch_error(e, auth.request_id.clone()))?;

    // Purge old STS cache entries and re-enable credential for the new rotated version.
    svc.sts_cache.purge_and_allow_credential(cred_id);

    let dto = to_credential_dto(&rec);
    let val = serde_json::to_value(dto).map_err(|e| {
        ApiError::new(
            CoreError::new(ErrorCode::InternalError, e.to_string()),
            auth.request_id.clone(),
        )
    })?;
    store_terminal_idempotency(
        &svc,
        &auth,
        "credential.rotate",
        &idem_key.0,
        &request_digest,
        StatusCode::OK,
        &val,
    )
    .await?;

    Ok(with_json_response(
        StatusCode::OK,
        &val,
        &auth.request_id,
        Some(&idem_key.0),
    ))
}

async fn disable_credential(
    State(_state): State<AppState>,
    ext: Option<Extension<Arc<C04Service>>>,
    maybe_c12: Option<Extension<C12CommandDeps>>,
    auth: AuthContext,
    Path((raw_id, raw_cred_id)): Path<(String, String)>,
    ExtractedIdempotencyKey(idem_key): ExtractedIdempotencyKey,
    confirmation: ConfirmationToken,
) -> Result<Response, ApiError> {
    let svc = extract_service(ext, &auth.request_id)?;
    let account_id = parse_account_id(&raw_id, &auth.request_id)?;
    let cred_id = parse_credential_id(&raw_cred_id, &auth.request_id)?;

    let target = format!("{}:{}", account_id.0, cred_id.0);
    let request_digest = canonical_request_digest("credential.disable", Some(&target), &json!({}))
        .map_err(|e| ApiError::new(e, auth.request_id.clone()))?;

    if let Some(Extension(c12)) = maybe_c12 {
        let svc_c = Arc::clone(&svc);
        let auth_c = auth.clone();
        let req_dig = request_digest.clone();
        return run_c04_bus_mutation(
            &c12.bus,
            &auth,
            Some(idem_key),
            "credential.disable",
            &request_digest,
            Some(account_id),
            move |cap| async move {
                let capture = |e: ApiError| -> CoreError {
                    let msg = e.inner.message.clone();
                    if let Ok(mut g) = cap.lock() {
                        *g = Some(e);
                    }
                    CoreError::new(ErrorCode::ValidationError, msg)
                };
                verify_high_risk_guards(
                    &svc_c,
                    &auth_c,
                    &confirmation,
                    "credential.disable",
                    &req_dig,
                )
                .await
                .map_err(&capture)?;
                svc_c.sts_cache.revoke_credential(cred_id);
                let outcome: DisableCredentialOutcome = svc_c
                    .repo
                    .disable_credential(
                        &auth_c.principal,
                        account_id,
                        cred_id,
                        "Disabled by super_admin",
                        &auth_c.request_id.0,
                        auth_c.source_ip,
                    )
                    .await?;
                svc_c.alert_sink.record_alert(&CredentialAlert {
                    kind: CredentialAlertKind::CredentialDisabledOrRevoked,
                    cloud_account_id: account_id,
                    aws_account_id: outcome.aws_account_id.clone(),
                    credential_id: cred_id,
                    message: outcome.billing_warning.clone(),
                    parked_jobs_count: outcome.parked_waiting_verification_jobs.len() as i64,
                    cancelled_jobs_count: outcome.cancelled_pre_intent_jobs.len() as i64,
                    active_billing_resources_count: outcome.total_active_billing_resources,
                });
                let resp_dto = DisableCredentialResponseDto {
                    credential: to_credential_dto(&outcome.credential),
                    parked_waiting_verification_jobs: outcome
                        .parked_waiting_verification_jobs
                        .iter()
                        .map(|u| u.to_string())
                        .collect(),
                    cancelled_pre_intent_jobs: outcome
                        .cancelled_pre_intent_jobs
                        .iter()
                        .map(|u| u.to_string())
                        .collect(),
                    active_billing_resources: outcome.total_active_billing_resources,
                    billing_warning: outcome.billing_warning,
                    admin_alert_emitted: outcome.admin_alert_emitted,
                };
                let val = serde_json::to_value(resp_dto)
                    .map_err(|e| CoreError::new(ErrorCode::InternalError, e.to_string()))?;
                Ok((StatusCode::OK.as_u16(), val))
            },
        )
        .await;
    }

    if let Some(replay) = check_idempotency(
        &svc,
        &auth,
        "credential.disable",
        &idem_key.0,
        &request_digest,
    )
    .await?
    {
        return Ok(replay);
    }

    verify_high_risk_guards(
        &svc,
        &auth,
        &confirmation,
        "credential.disable",
        &request_digest,
    )
    .await?;

    // Immediately destroy in-memory STS session cache & fail any in-flight refreshers BEFORE/WITH DB disable.
    svc.sts_cache.revoke_credential(cred_id);

    let outcome: DisableCredentialOutcome = svc
        .repo
        .disable_credential(
            &auth.principal,
            account_id,
            cred_id,
            "Disabled by super_admin",
            &auth.request_id.0,
            auth.source_ip,
        )
        .await
        .map_err(|e| ApiError::new(e, auth.request_id.clone()))?;

    svc.alert_sink.record_alert(&CredentialAlert {
        kind: CredentialAlertKind::CredentialDisabledOrRevoked,
        cloud_account_id: account_id,
        aws_account_id: outcome.aws_account_id.clone(),
        credential_id: cred_id,
        message: outcome.billing_warning.clone(),
        parked_jobs_count: outcome.parked_waiting_verification_jobs.len() as i64,
        cancelled_jobs_count: outcome.cancelled_pre_intent_jobs.len() as i64,
        active_billing_resources_count: outcome.total_active_billing_resources,
    });

    let resp_dto = DisableCredentialResponseDto {
        credential: to_credential_dto(&outcome.credential),
        parked_waiting_verification_jobs: outcome
            .parked_waiting_verification_jobs
            .iter()
            .map(|u| u.to_string())
            .collect(),
        cancelled_pre_intent_jobs: outcome
            .cancelled_pre_intent_jobs
            .iter()
            .map(|u| u.to_string())
            .collect(),
        active_billing_resources: outcome.total_active_billing_resources,
        billing_warning: outcome.billing_warning,
        admin_alert_emitted: outcome.admin_alert_emitted,
    };

    let val = serde_json::to_value(resp_dto).map_err(|e| {
        ApiError::new(
            CoreError::new(ErrorCode::InternalError, e.to_string()),
            auth.request_id.clone(),
        )
    })?;
    store_terminal_idempotency(
        &svc,
        &auth,
        "credential.disable",
        &idem_key.0,
        &request_digest,
        StatusCode::OK,
        &val,
    )
    .await?;

    Ok(with_json_response(
        StatusCode::OK,
        &val,
        &auth.request_id,
        Some(&idem_key.0),
    ))
}

async fn execute_delete_account(
    svc: &C04Service,
    auth: &AuthContext,
    account_id: AccountId,
) -> CoreResult<()> {
    let hook = svc.delete_hook.as_ref().ok_or_else(|| {
        CoreError::new(
            ErrorCode::InternalError,
            "account delete hook is not configured",
        )
    })?;
    let revoked_creds = hook
        .delete_account(
            &auth.principal,
            account_id,
            &auth.request_id.0,
            auth.source_ip,
        )
        .await?;
    for cid in revoked_creds {
        svc.sts_cache.revoke_credential(cid);
    }
    Ok(())
}

async fn delete_account(
    State(_state): State<AppState>,
    ext: Option<Extension<Arc<C04Service>>>,
    maybe_c12: Option<Extension<C12CommandDeps>>,
    auth: AuthContext,
    Path(raw_id): Path<String>,
    OptionalIdempotencyKey(idem_key): OptionalIdempotencyKey,
    confirmation: ConfirmationToken,
) -> Result<Response, ApiError> {
    let svc = extract_service(ext, &auth.request_id)?;
    auth.require_super_admin()
        .map_err(|e| ApiError::new(e, auth.request_id.clone()))?;
    let account_id = parse_account_id(&raw_id, &auth.request_id)?;

    let target = account_id.0.to_string();
    let request_digest = canonical_request_digest("account.delete", Some(&target), &json!({}))
        .map_err(|e| ApiError::new(e, auth.request_id.clone()))?;

    if let Some(Extension(c12)) = maybe_c12 {
        let svc_c = Arc::clone(&svc);
        let auth_c = auth.clone();
        let req_dig = request_digest.clone();
        return run_c04_bus_mutation(
            &c12.bus,
            &auth,
            idem_key,
            "account.delete",
            &request_digest,
            Some(account_id),
            move |cap| async move {
                let capture = |e: ApiError| -> CoreError {
                    let msg = e.inner.message.clone();
                    if let Ok(mut g) = cap.lock() {
                        *g = Some(e);
                    }
                    CoreError::new(ErrorCode::ValidationError, msg)
                };
                verify_high_risk_guards(&svc_c, &auth_c, &confirmation, "account.delete", &req_dig)
                    .await
                    .map_err(&capture)?;
                execute_delete_account(&svc_c, &auth_c, account_id).await?;
                Ok((StatusCode::OK.as_u16(), json!({ "deleted": true })))
            },
        )
        .await;
    }

    if let Some(ref key) = idem_key {
        if let Some(replay) =
            check_idempotency(&svc, &auth, "account.delete", &key.0, &request_digest).await?
        {
            return Ok(replay);
        }
    }

    verify_high_risk_guards(
        &svc,
        &auth,
        &confirmation,
        "account.delete",
        &request_digest,
    )
    .await?;

    execute_delete_account(&svc, &auth, account_id)
        .await
        .map_err(|e| ApiError::new(e, auth.request_id.clone()))?;

    let val = json!({ "deleted": true });
    if let Some(ref key) = idem_key {
        store_terminal_idempotency(
            &svc,
            &auth,
            "account.delete",
            &key.0,
            &request_digest,
            StatusCode::OK,
            &val,
        )
        .await?;
    }

    let mut resp = Json(val).into_response();
    if let Ok(val) = HeaderValue::from_str(&auth.request_id.0) {
        resp.headers_mut().insert("X-Request-Id", val);
    }
    Ok(resp)
}

async fn delete_credential(
    State(_state): State<AppState>,
    ext: Option<Extension<Arc<C04Service>>>,
    maybe_c12: Option<Extension<C12CommandDeps>>,
    auth: AuthContext,
    Path((raw_id, raw_cred_id)): Path<(String, String)>,
    ExtractedIdempotencyKey(idem_key): ExtractedIdempotencyKey,
    confirmation: ConfirmationToken,
) -> Result<Response, ApiError> {
    let svc = extract_service(ext, &auth.request_id)?;
    let account_id = parse_account_id(&raw_id, &auth.request_id)?;
    let cred_id = parse_credential_id(&raw_cred_id, &auth.request_id)?;

    let target = format!("{}:{}", account_id.0, cred_id.0);
    let request_digest = canonical_request_digest("credential.delete", Some(&target), &json!({}))
        .map_err(|e| ApiError::new(e, auth.request_id.clone()))?;

    if let Some(Extension(c12)) = maybe_c12 {
        let svc_c = Arc::clone(&svc);
        let auth_c = auth.clone();
        let req_dig = request_digest.clone();
        return run_c04_bus_mutation(
            &c12.bus,
            &auth,
            Some(idem_key),
            "credential.delete",
            &request_digest,
            Some(account_id),
            move |cap| async move {
                let capture = |e: ApiError| -> CoreError {
                    let msg = e.inner.message.clone();
                    if let Ok(mut g) = cap.lock() {
                        *g = Some(e);
                    }
                    CoreError::new(ErrorCode::ValidationError, msg)
                };
                verify_high_risk_guards(
                    &svc_c,
                    &auth_c,
                    &confirmation,
                    "credential.delete",
                    &req_dig,
                )
                .await
                .map_err(&capture)?;
                let deps: CredentialDependencyCheck = svc_c
                    .repo
                    .delete_credential(
                        &auth_c.principal,
                        account_id,
                        cred_id,
                        &auth_c.request_id.0,
                        auth_c.source_ip,
                    )
                    .await?;
                svc_c.sts_cache.revoke_credential(cred_id);
                let val = json!({
                    "deleted": true,
                    "remaining_active_credentials": deps.other_active_credentials,
                });
                Ok((StatusCode::OK.as_u16(), val))
            },
        )
        .await;
    }

    if let Some(replay) = check_idempotency(
        &svc,
        &auth,
        "credential.delete",
        &idem_key.0,
        &request_digest,
    )
    .await?
    {
        return Ok(replay);
    }

    verify_high_risk_guards(
        &svc,
        &auth,
        &confirmation,
        "credential.delete",
        &request_digest,
    )
    .await?;

    let deps: CredentialDependencyCheck = svc
        .repo
        .delete_credential(
            &auth.principal,
            account_id,
            cred_id,
            &auth.request_id.0,
            auth.source_ip,
        )
        .await
        .map_err(|e| ApiError::new(e, auth.request_id.clone()))?;

    svc.sts_cache.revoke_credential(cred_id);

    let val = json!({
        "deleted": true,
        "remaining_active_credentials": deps.other_active_credentials,
    });
    store_terminal_idempotency(
        &svc,
        &auth,
        "credential.delete",
        &idem_key.0,
        &request_digest,
        StatusCode::OK,
        &val,
    )
    .await?;

    Ok(with_json_response(
        StatusCode::OK,
        &val,
        &auth.request_id,
        Some(&idem_key.0),
    ))
}

async fn exec_test_credential(
    svc: &C04Service,
    auth: &AuthContext,
    account_id: AccountId,
    cred_id: CredentialId,
) -> Result<Value, ApiError> {
    let record = svc
        .repo
        .find_encrypted_credential(&auth.principal, Some(account_id), cred_id)
        .await
        .map_err(|e| ApiError::new(e, auth.request_id.clone()))?
        .ok_or_else(|| {
            ApiError::new(
                CoreError::new(ErrorCode::NotFound, "credential binding not found"),
                auth.request_id.clone(),
            )
        })?;

    if record.status == CredentialStatus::Disabled || svc.sts_cache.is_revoked(cred_id) {
        return Err(ApiError::new(
            CoreError::new(
                ErrorCode::ProviderAccessDenied,
                "credential is disabled; re-enable or rotate before testing",
            ),
            auth.request_id.clone(),
        )
        .with_status(StatusCode::UNPROCESSABLE_ENTITY)
        .with_code("CLOUD_CREDENTIAL_INVALID"));
    }

    let secret_payload =
        decrypt_credential_payload(svc.cipher.as_ref(), cred_id, &record.encrypted_payload)
            .map_err(|e| ApiError::new(e, auth.request_id.clone()))?;

    let ctx = CloudCallContext {
        account_id,
        aws_account_id: record.aws_account_id.clone(),
        region: svc.default_region.clone(),
        credential_id: cred_id,
        credential_version: record.credential_version,
        request_id: auth.request_id.clone(),
    };

    let probe_report: CapabilityProbeReport = match (&secret_payload, &svc.probe_provider) {
        (
            CloudCredentialSecretPayload::AccessKey {
                access_key_id,
                secret_access_key,
            },
            Some(provider),
        ) => {
            let clients = provider
                .clients_for_access_key(access_key_id, secret_access_key, &svc.default_region)
                .await
                .map_err(|e| ApiError::new(e, auth.request_id.clone()))?;
            run_read_only_capability_probe(&clients, &ctx, None).await
        }
        (
            CloudCredentialSecretPayload::AssumeRole {
                role_arn,
                source_credential_ref,
                external_id,
                session_name,
                duration_seconds,
                inline_session_policy,
            },
            probe_opt,
        ) => {
            let source_sts = svc
                .resolve_source_sts_client(source_credential_ref.as_deref())
                .await
                .map_err(|e| {
                    ApiError::new(e, auth.request_id.clone())
                        .with_status(StatusCode::UNPROCESSABLE_ENTITY)
                        .with_code("CLOUD_CREDENTIAL_INVALID")
                })?;
            let spec = AssumeRoleRequestSpec {
                account_id,
                aws_account_id: record.aws_account_id.clone(),
                credential_id: cred_id,
                credential_version: record.credential_version,
                role_arn: role_arn.clone(),
                external_id: external_id.clone(),
                session_name: session_name.clone(),
                duration_seconds: *duration_seconds,
                inline_policy: inline_session_policy.clone(),
            };
            let session = match svc
                .sts_cache
                .get_or_assume_role(source_sts.as_ref(), &ctx, &spec)
                .await
            {
                Ok(s) => s,
                Err(err) => {
                    let now = svc.clock.now_utc();
                    let _ = svc
                        .repo
                        .record_credential_probe_result(
                            &auth.principal,
                            account_id,
                            cred_id,
                            false,
                            None,
                            &[],
                            Some(err.code.as_str()),
                            Some(&err.message),
                            &auth.request_id.0,
                            auth.source_ip,
                        )
                        .await;
                    return Err(ApiError::new(
                        CoreError::new(
                            ErrorCode::ValidationError,
                            format!(
                                "STS AssumeRole probe failed (no source fallback): {}",
                                err.message
                            ),
                        ),
                        auth.request_id.clone(),
                    )
                    .with_status(StatusCode::UNPROCESSABLE_ENTITY)
                    .with_code("CLOUD_CREDENTIAL_INVALID")
                    .with_override_now(now));
                }
            };

            if let Some(provider) = probe_opt {
                let clients = provider
                    .clients_for_assumed_session(&session, &svc.default_region)
                    .await
                    .map_err(|e| ApiError::new(e, auth.request_id.clone()))?;
                run_read_only_capability_probe(&clients, &ctx, inline_session_policy.as_deref())
                    .await
            } else {
                let assumed_sts = svc
                    .sts_factory
                    .client_for_assumed_session(&session, &svc.default_region)
                    .await
                    .map_err(|e| ApiError::new(e, auth.request_id.clone()))?;
                run_sts_only_probe(assumed_sts.as_ref(), &ctx, svc.clock.now_utc()).await
            }
        }
        (
            CloudCredentialSecretPayload::AccessKey {
                access_key_id,
                secret_access_key,
            },
            None,
        ) => {
            let sts = svc
                .sts_factory
                .client_for_access_key(access_key_id, secret_access_key, &svc.default_region)
                .await
                .map_err(|e| ApiError::new(e, auth.request_id.clone()))?;
            run_sts_only_probe(sts.as_ref(), &ctx, svc.clock.now_utc()).await
        }
    };

    svc.repo
        .record_credential_probe_result(
            &auth.principal,
            account_id,
            cred_id,
            probe_report.valid,
            probe_report.caller_arn.as_deref(),
            &probe_report.checks,
            if probe_report.valid {
                None
            } else {
                Some("CLOUD_CREDENTIAL_INVALID")
            },
            if probe_report.valid {
                None
            } else {
                Some("GetCallerIdentity probe failed")
            },
            &auth.request_id.0,
            auth.source_ip,
        )
        .await
        .map_err(|e| ApiError::new(e, auth.request_id.clone()))?;

    let dto = CredentialTestResultDto {
        valid: probe_report.valid,
        aws_account_id: probe_report.aws_account_id,
        caller_arn: probe_report.caller_arn,
        tested_at: probe_report.tested_at,
        permissions: probe_report
            .checks
            .iter()
            .map(to_openapi_permission_item)
            .collect(),
        missing_permissions: probe_report.missing_permissions,
        auto_destroy_capable: probe_report.auto_destroy_capable,
        auto_destroy_missing_conditions: probe_report.auto_destroy_missing_conditions,
    };
    serde_json::to_value(dto).map_err(|e| {
        ApiError::new(
            CoreError::new(ErrorCode::InternalError, e.to_string()),
            auth.request_id.clone(),
        )
    })
}

async fn test_credential(
    State(_state): State<AppState>,
    ext: Option<Extension<Arc<C04Service>>>,
    maybe_c12: Option<Extension<C12CommandDeps>>,
    auth: AuthContext,
    Path((raw_id, raw_cred_id)): Path<(String, String)>,
    OptionalIdempotencyKey(idem_key): OptionalIdempotencyKey,
) -> Result<Response, ApiError> {
    let svc = extract_service(ext, &auth.request_id)?;
    auth.require_super_admin()
        .map_err(|e| ApiError::new(e, auth.request_id.clone()))?;
    let account_id = parse_account_id(&raw_id, &auth.request_id)?;
    let cred_id = parse_credential_id(&raw_cred_id, &auth.request_id)?;

    let target = format!("{}:{}", account_id.0, cred_id.0);
    let request_digest = canonical_request_digest("credential.test", Some(&target), &json!({}))
        .map_err(|e| ApiError::new(e, auth.request_id.clone()))?;

    if let Some(Extension(c12)) = maybe_c12 {
        let svc_c = Arc::clone(&svc);
        let auth_c = auth.clone();
        return run_c04_bus_mutation(
            &c12.bus,
            &auth,
            idem_key,
            "credential.test",
            &request_digest,
            Some(account_id),
            move |cap| async move {
                match exec_test_credential(&svc_c, &auth_c, account_id, cred_id).await {
                    Ok(val) => Ok((StatusCode::OK.as_u16(), val)),
                    Err(e) => {
                        let msg = e.inner.message.clone();
                        if let Ok(mut g) = cap.lock() {
                            *g = Some(e);
                        }
                        Err(CoreError::new(ErrorCode::ValidationError, msg))
                    }
                }
            },
        )
        .await;
    }

    if let Some(ref k) = idem_key {
        if let Some(replay) =
            check_idempotency(&svc, &auth, "credential.test", &k.0, &request_digest).await?
        {
            return Ok(replay);
        }
    }

    let val = exec_test_credential(&svc, &auth, account_id, cred_id).await?;

    if let Some(ref k) = idem_key {
        store_terminal_idempotency(
            &svc,
            &auth,
            "credential.test",
            &k.0,
            &request_digest,
            StatusCode::OK,
            &val,
        )
        .await?;
    }

    Ok(with_json_response(
        StatusCode::OK,
        &val,
        &auth.request_id,
        idem_key.as_ref().map(|k| k.0.as_str()),
    ))
}

async fn get_account_permissions(
    State(_state): State<AppState>,
    ext: Option<Extension<Arc<C04Service>>>,
    auth: AuthContext,
    Path(raw_id): Path<String>,
) -> Result<Response, ApiError> {
    let svc = extract_service(ext, &auth.request_id)?;
    auth.require_super_admin()
        .map_err(|e| ApiError::new(e, auth.request_id.clone()))?;
    let account_id = parse_account_id(&raw_id, &auth.request_id)?;

    let summary = svc
        .repo
        .find_account_summary_by_id(&auth.principal, account_id)
        .await
        .map_err(|e| ApiError::new(e, auth.request_id.clone()))?
        .ok_or_else(|| {
            ApiError::new(
                CoreError::new(ErrorCode::NotFound, "cloud account not found"),
                auth.request_id.clone(),
            )
        })?;

    let checks =
        cp_core::AccountRepo::list_permission_checks(&svc.repo, &auth.principal, account_id)
            .await
            .map_err(|e| ApiError::new(e, auth.request_id.clone()))?;

    let auto_destroy_check = checks
        .iter()
        .find(|c| c.capability == PermissionCapability::AutoDestroyScoped);
    let auto_destroy_capable =
        auto_destroy_check.is_some_and(|c| c.status == PermissionCheckStatus::Verified);
    let auto_destroy_missing_conditions = match auto_destroy_check {
        Some(c) if c.status == PermissionCheckStatus::Verified => Vec::new(),
        Some(c) if !c.detail.is_empty() => vec![c.detail.clone()],
        _ => vec![
            "auto_destroy_scoped capability not verified (requires ${MANAGED_PREFIX}* resource ARN prefix + aws:ResourceTag/ManagedBy=CloudPilot)".to_string(),
        ],
    };

    let templates = render_iam_policy_templates(&PolicyTemplateRenderParams::for_account(
        &summary.account.aws_account_id,
    ))
    .map_err(|e| ApiError::new(e, auth.request_id.clone()))?;

    let dto = AccountPermissionsSummaryDto {
        account_id: account_id.0.to_string(),
        auto_destroy_capable,
        auto_destroy_missing_conditions,
        checks: checks.iter().map(to_openapi_permission_item).collect(),
        iam_policy_templates: serde_json::to_value(templates).unwrap_or_else(|_| json!({})),
        setup_guidance: vec![
            build_setup_guidance(CredentialKind::AccessKey, &summary.account.aws_account_id),
            build_setup_guidance(CredentialKind::AssumeRole, &summary.account.aws_account_id),
        ],
    };

    let val = serde_json::to_value(dto).map_err(|e| {
        ApiError::new(
            CoreError::new(ErrorCode::InternalError, e.to_string()),
            auth.request_id.clone(),
        )
    })?;
    Ok(with_json_response(
        StatusCode::OK,
        &val,
        &auth.request_id,
        None,
    ))
}

async fn run_sts_only_probe(
    sts: &dyn StsClient,
    ctx: &CloudCallContext,
    now: DateTime<Utc>,
) -> CapabilityProbeReport {
    match sts.get_caller_identity(ctx).await {
        Ok(id) => {
            let mut checks = vec![PermissionCheckItem {
                capability: PermissionCapability::Discovery,
                status: PermissionCheckStatus::Verified,
                detail: "sts:GetCallerIdentity verified".to_string(),
                checked_at: now,
            }];
            for cap in [
                PermissionCapability::Monitoring,
                PermissionCapability::Create,
                PermissionCapability::Lifecycle,
                PermissionCapability::Delete,
                PermissionCapability::Network,
                PermissionCapability::Dns,
                PermissionCapability::Billing,
                PermissionCapability::AutoDestroyScoped,
            ] {
                checks.push(PermissionCheckItem {
                    capability: cap,
                    status: PermissionCheckStatus::Unverified,
                    detail: "read-only probe client bundle not attached".to_string(),
                    checked_at: now,
                });
            }
            CapabilityProbeReport {
                valid: true,
                aws_account_id: Some(id.aws_account_id.0),
                caller_arn: Some(id.arn),
                tested_at: now,
                auto_destroy_capable: false,
                auto_destroy_missing_conditions: vec![
                    "auto_destroy_scoped requires IAM policy inspection".to_string(),
                ],
                checks,
                missing_permissions: Vec::new(),
            }
        }
        Err(err) => {
            let status = if err.code == ErrorCode::ProviderAccessDenied {
                PermissionCheckStatus::Missing
            } else {
                PermissionCheckStatus::Unverified
            };
            let mut checks = vec![PermissionCheckItem {
                capability: PermissionCapability::Discovery,
                status,
                detail: err.message.clone(),
                checked_at: now,
            }];
            for cap in [
                PermissionCapability::Monitoring,
                PermissionCapability::Create,
                PermissionCapability::Lifecycle,
                PermissionCapability::Delete,
                PermissionCapability::Network,
                PermissionCapability::Dns,
                PermissionCapability::Billing,
                PermissionCapability::AutoDestroyScoped,
            ] {
                checks.push(PermissionCheckItem {
                    capability: cap,
                    status: PermissionCheckStatus::Unverified,
                    detail: "skipped due to STS identity failure".to_string(),
                    checked_at: now,
                });
            }
            CapabilityProbeReport {
                valid: false,
                aws_account_id: None,
                caller_arn: None,
                tested_at: now,
                auto_destroy_capable: false,
                auto_destroy_missing_conditions: vec![err.message],
                checks,
                missing_permissions: if status == PermissionCheckStatus::Missing {
                    vec!["sts:GetCallerIdentity".to_string()]
                } else {
                    Vec::new()
                },
            }
        }
    }
}

fn map_account_mismatch_error(err: CoreError, request_id: RequestId) -> ApiError {
    if err.message.contains("ACCOUNT_ID_MISMATCH") {
        ApiError::new(err, request_id)
            .with_status(StatusCode::CONFLICT)
            .with_code("ACCOUNT_ID_MISMATCH")
    } else {
        ApiError::new(err, request_id)
    }
}

trait ApiErrorExt {
    fn with_override_now(self, _now: DateTime<Utc>) -> Self;
}

impl ApiErrorExt for ApiError {
    fn with_override_now(self, _now: DateTime<Utc>) -> Self {
        self
    }
}

/// Mount all C04 `/accounts` and `/accounts/{id}/credentials*` + `/permissions` routes on `Router<AppState>`.
/// Expects [`C04Service`] via Axum `Extension<Arc<C04Service>>`.
pub fn router() -> Router<AppState> {
    Router::new()
        .route("/accounts", get(list_accounts).post(create_account))
        .route(
            "/accounts/{id}",
            get(get_account)
                .patch(update_account)
                .delete(delete_account),
        )
        .route(
            "/accounts/{id}/credentials",
            get(list_credentials).post(add_credential),
        )
        .route(
            "/accounts/{id}/credentials/{cred_id}",
            delete(delete_credential),
        )
        .route(
            "/accounts/{id}/credentials/{cred_id}/rotate",
            post(rotate_credential),
        )
        .route(
            "/accounts/{id}/credentials/{cred_id}/disable",
            post(disable_credential),
        )
        .route(
            "/accounts/{id}/credentials/{cred_id}/test",
            post(test_credential),
        )
        .route("/accounts/{id}/permissions", get(get_account_permissions))
}

/// Convenience helper for integration tests & runtime wiring that attaches [`C04Service`] directly.
pub fn router_with_service(service: Arc<C04Service>) -> Router<AppState> {
    router().layer(Extension(service))
}

pub fn _reauth_window_marker() -> i64 {
    REAUTH_MAX_AGE_SECS
}
