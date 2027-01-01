//! Task D15: Versioned signed custom DNS Webhook adapter (`DNS-01`).

use crate::egress::{
    compute_hmac_sha256_signature, verify_webhook_signature, PinnedClientConfig,
    PolicyEgressValidator, RedirectPolicy, ValidatedRequestOptions, DEFAULT_REPLAY_WINDOW_SECS,
    HEADER_CLOUDPILOT_SCHEMA_VERSION, HEADER_CLOUDPILOT_SIGNATURE, HEADER_CLOUDPILOT_TIMESTAMP,
    HEADER_IDEMPOTENCY_KEY,
};
use async_trait::async_trait;
use chrono::{DateTime, Utc};
use cp_core::{
    Clock, CoreError, CoreResult, DnsProvider, DnsProviderKind, DnsRecordType, DnsRemoteRecord,
    DnsSyncResult, DnsSyncState, DnsUpsertRequest, DnsWithdrawRequest, DnsZoneInfo, EgressPurpose,
    EgressValidator, ErrorCode, RequestId, ValidatedEgressTarget,
};
use rand::{rngs::SysRng, TryRng};
use reqwest::header::{HeaderMap, HeaderName, HeaderValue, CONTENT_TYPE};
use reqwest::Method;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fmt;
use std::sync::Arc;
use std::time::Duration;
use url::Url;
use zeroize::Zeroizing;

pub const DNS_WEBHOOK_SCHEMA_VERSION: &str = "1.0";
pub const DEFAULT_DNS_WEBHOOK_MAX_RESPONSE_BYTES: usize = 512 * 1024;
pub const HEADER_CLOUDPILOT_NONCE: &str = "x-cloudpilot-nonce";
pub const HEADER_REQUEST_ID: &str = "x-request-id";
const REDACTED_SECRET: &str = "[REDACTED]";
const MASKED_CONFIG_SECRET: &str = "********";

#[derive(Clone, Debug)]
pub struct WebhookDnsModuleMarker;

impl WebhookDnsModuleMarker {
    #[must_use]
    pub const fn task_id() -> &'static str {
        "D15"
    }
}

pub fn _check_core_dep(_kind: DnsProviderKind) {}

/// `openapi.yaml` `DnsWebhookRecord` (v1.0).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DnsWebhookRecord {
    pub record_id: String,
    pub fqdn: String,
    pub record_type: String,
    pub value: String,
    pub ttl: i32,
    pub version: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub managed_tag: Option<String>,
}

/// `openapi.yaml` `DnsWebhookQueryRequest` (v1.0).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DnsWebhookQueryRequest {
    pub schema_version: String,
    pub request_id: String,
    pub timestamp: String,
    pub zone: String,
    pub fqdn: String,
    pub record_types: Vec<String>,
}

/// `openapi.yaml` `DnsWebhookQueryResponse` (v1.0).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DnsWebhookQueryResponse {
    pub schema_version: String,
    pub request_id: String,
    pub records: Vec<DnsWebhookRecord>,
}

/// `openapi.yaml` `DnsWebhookMutateRequest` (v1.0).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DnsWebhookMutateRequest {
    pub schema_version: String,
    pub request_id: String,
    pub idempotency_key: String,
    pub timestamp: String,
    pub action: String,
    pub zone: String,
    pub fqdn: String,
    pub record_type: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ttl: Option<i32>,
    pub desired_values: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_old_values: Option<Vec<String>>,
}

/// `openapi.yaml` `DnsWebhookMutateResponse` (v1.0).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DnsWebhookMutateResponse {
    pub schema_version: String,
    pub request_id: String,
    pub status: String,
    #[serde(default)]
    pub new_version: Option<String>,
    #[serde(default)]
    pub records: Vec<DnsWebhookRecord>,
    #[serde(default)]
    pub conflict_reason: Option<String>,
}

/// Optional `/health` JSON response returned by DNS webhook endpoints.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DnsWebhookHealthResponse {
    #[serde(default)]
    pub ok: Option<bool>,
    #[serde(default)]
    pub schema_version: Option<String>,
    #[serde(default)]
    pub message: Option<String>,
}

#[derive(Clone, Debug, Deserialize)]
struct DnsWebhookZoneItem {
    #[serde(alias = "id")]
    zone_id: String,
    #[serde(alias = "name")]
    zone_name: String,
}

#[derive(Clone, Debug, Deserialize)]
struct DnsWebhookZonesEnvelope {
    #[serde(default)]
    schema_version: Option<String>,
    #[serde(default, alias = "items")]
    zones: Vec<DnsWebhookZoneItem>,
}

/// Configuration for [`WebhookDnsProvider`].
///
/// The HMAC secret is wrapped in [`Zeroizing`] and redacted from [`fmt::Debug`] and [`Self::masked_config`].
#[derive(Clone)]
pub struct WebhookDnsConfig {
    pub endpoint_url: String,
    hmac_secret: Zeroizing<String>,
    pub zones: Vec<DnsZoneInfo>,
    pub connect_timeout: Duration,
    pub request_timeout: Duration,
    pub max_response_bytes: usize,
    pub replay_window_secs: i64,
    pub health_path: String,
    pub zones_path: String,
    pub query_path: String,
    pub mutate_path: String,
    pub extra_headers: BTreeMap<String, String>,
}

impl fmt::Debug for WebhookDnsConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WebhookDnsConfig")
            .field("endpoint_url", &self.endpoint_url)
            .field("hmac_secret", &REDACTED_SECRET)
            .field("zones", &self.zones)
            .field("connect_timeout", &self.connect_timeout)
            .field("request_timeout", &self.request_timeout)
            .field("max_response_bytes", &self.max_response_bytes)
            .field("replay_window_secs", &self.replay_window_secs)
            .field("health_path", &self.health_path)
            .field("zones_path", &self.zones_path)
            .field("query_path", &self.query_path)
            .field("mutate_path", &self.mutate_path)
            .field("extra_headers_count", &self.extra_headers.len())
            .finish()
    }
}

impl WebhookDnsConfig {
    /// Construct and validate basic invariants of a DNS Webhook configuration.
    ///
    /// Note: Network/SSRF checks (`https://`, DNS resolution, private/metadata blocking) are
    /// enforced on every outbound request by [`PolicyEgressValidator`].
    pub fn new(
        endpoint_url: impl Into<String>,
        hmac_secret: impl Into<String>,
    ) -> CoreResult<Self> {
        let cfg = Self {
            endpoint_url: endpoint_url.into().trim().to_string(),
            hmac_secret: Zeroizing::new(hmac_secret.into()),
            zones: Vec::new(),
            connect_timeout: Duration::from_secs(5),
            request_timeout: Duration::from_secs(10),
            max_response_bytes: DEFAULT_DNS_WEBHOOK_MAX_RESPONSE_BYTES,
            replay_window_secs: DEFAULT_REPLAY_WINDOW_SECS,
            health_path: "/health".to_string(),
            zones_path: "/zones".to_string(),
            query_path: "/query".to_string(),
            mutate_path: "/mutate".to_string(),
            extra_headers: BTreeMap::new(),
        };
        cfg.validate()?;
        Ok(cfg)
    }

    pub fn validate(&self) -> CoreResult<()> {
        if self.endpoint_url.trim().is_empty() {
            return Err(CoreError::new(
                ErrorCode::ValidationError,
                "DNS webhook endpoint_url must not be empty",
            ));
        }
        let parsed = Url::parse(self.endpoint_url.trim()).map_err(|e| {
            CoreError::new(
                ErrorCode::ValidationError,
                format!("invalid DNS webhook endpoint_url: {e}"),
            )
        })?;
        if parsed.host_str().is_none() {
            return Err(CoreError::new(
                ErrorCode::ValidationError,
                "DNS webhook endpoint_url must include a host",
            ));
        }
        if self.hmac_secret.trim().is_empty() {
            return Err(CoreError::new(
                ErrorCode::ValidationError,
                "DNS webhook hmac_secret must not be empty",
            ));
        }
        if self.max_response_bytes == 0 {
            return Err(CoreError::new(
                ErrorCode::ValidationError,
                "DNS webhook max_response_bytes must be positive",
            ));
        }
        if self.replay_window_secs < 0 {
            return Err(CoreError::new(
                ErrorCode::ValidationError,
                "DNS webhook replay_window_secs must be non-negative",
            ));
        }
        for (name, val) in &self.extra_headers {
            if is_reserved_header(name) {
                return Err(CoreError::new(
                    ErrorCode::ValidationError,
                    format!("header '{name}' is reserved and cannot be overridden"),
                ));
            }
            HeaderName::from_bytes(name.as_bytes()).map_err(|_| {
                CoreError::new(
                    ErrorCode::ValidationError,
                    format!("invalid custom header name '{name}'"),
                )
            })?;
            HeaderValue::from_str(val).map_err(|_| {
                CoreError::new(
                    ErrorCode::ValidationError,
                    format!("invalid custom header value for '{name}'"),
                )
            })?;
        }
        Ok(())
    }

    #[must_use]
    pub fn with_zones(mut self, zones: Vec<DnsZoneInfo>) -> Self {
        self.zones = zones;
        self
    }

    #[must_use]
    pub const fn with_timeouts(
        mut self,
        connect_timeout: Duration,
        request_timeout: Duration,
    ) -> Self {
        self.connect_timeout = connect_timeout;
        self.request_timeout = request_timeout;
        self
    }

    #[must_use]
    pub const fn with_max_response_bytes(mut self, max_bytes: usize) -> Self {
        self.max_response_bytes = max_bytes;
        self
    }

    #[must_use]
    pub const fn with_replay_window_secs(mut self, secs: i64) -> Self {
        self.replay_window_secs = secs;
        self
    }

    #[must_use]
    pub fn with_paths(
        mut self,
        health_path: impl Into<String>,
        zones_path: impl Into<String>,
        query_path: impl Into<String>,
        mutate_path: impl Into<String>,
    ) -> Self {
        self.health_path = health_path.into();
        self.zones_path = zones_path.into();
        self.query_path = query_path.into();
        self.mutate_path = mutate_path.into();
        self
    }

    pub fn with_extra_header(
        mut self,
        name: impl Into<String>,
        value: impl Into<String>,
    ) -> CoreResult<Self> {
        let name = name.into();
        let value = value.into();
        if is_reserved_header(&name) {
            return Err(CoreError::new(
                ErrorCode::ValidationError,
                format!("header '{name}' is reserved and cannot be overridden"),
            ));
        }
        HeaderName::from_bytes(name.as_bytes()).map_err(|_| {
            CoreError::new(
                ErrorCode::ValidationError,
                format!("invalid custom header name '{name}'"),
            )
        })?;
        HeaderValue::from_str(&value).map_err(|_| {
            CoreError::new(
                ErrorCode::ValidationError,
                format!("invalid custom header value for '{name}'"),
            )
        })?;
        self.extra_headers.insert(name, value);
        Ok(self)
    }

    /// Return a safe, masked representation of this config for API/UI responses (`hmac_secret` redacted).
    #[must_use]
    pub fn masked_config(&self) -> BTreeMap<String, String> {
        let mut map = BTreeMap::new();
        map.insert("endpoint_url".to_string(), self.endpoint_url.clone());
        map.insert("hmac_secret".to_string(), MASKED_CONFIG_SECRET.to_string());
        map.insert(
            "schema_version".to_string(),
            DNS_WEBHOOK_SCHEMA_VERSION.to_string(),
        );
        map.insert("health_path".to_string(), self.health_path.clone());
        map.insert("zones_path".to_string(), self.zones_path.clone());
        map.insert("query_path".to_string(), self.query_path.clone());
        map.insert("mutate_path".to_string(), self.mutate_path.clone());
        map
    }
}

/// Custom DNS Webhook [`DnsProvider`] adapter with C08 pinned-IP SSRF protection,
/// strict redirect blocking, HMAC-SHA256 signing, anti-replay timestamp/nonce headers,
/// and idempotency keys.
#[derive(Clone)]
pub struct WebhookDnsProvider {
    config: WebhookDnsConfig,
    validator: PolicyEgressValidator,
    clock: Option<Arc<dyn Clock>>,
}

impl fmt::Debug for WebhookDnsProvider {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WebhookDnsProvider")
            .field("config", &self.config)
            .field("allowlist_len", &self.validator.allowlist().len())
            .finish()
    }
}

impl WebhookDnsProvider {
    pub fn new(config: WebhookDnsConfig, validator: PolicyEgressValidator) -> CoreResult<Self> {
        config.validate()?;
        Ok(Self {
            config,
            validator,
            clock: None,
        })
    }

    pub fn with_standard_egress(config: WebhookDnsConfig) -> CoreResult<Self> {
        Self::new(config, PolicyEgressValidator::default())
    }

    #[must_use]
    pub fn with_clock(mut self, clock: Arc<dyn Clock>) -> Self {
        self.clock = Some(clock);
        self
    }

    #[must_use]
    pub const fn config(&self) -> &WebhookDnsConfig {
        &self.config
    }

    #[must_use]
    pub const fn validator(&self) -> &PolicyEgressValidator {
        &self.validator
    }

    /// Pre-validate the configured endpoint URL through the C08 SSRF egress validator.
    pub async fn validate_endpoint(&self) -> CoreResult<ValidatedEgressTarget> {
        self.validator
            .validate_url(&self.config.endpoint_url, EgressPurpose::DnsWebhook)
            .await
    }

    /// Verify an incoming request signature and anti-replay timestamp against this adapter's secret.
    pub fn verify_inbound_signature(
        &self,
        timestamp_header: &str,
        signature_header: &str,
        body: &[u8],
        now: DateTime<Utc>,
    ) -> CoreResult<()> {
        verify_webhook_signature(
            self.config.hmac_secret.as_str(),
            timestamp_header,
            signature_header,
            body,
            now,
            self.config.replay_window_secs,
        )
    }

    /// Alias for [`DnsProvider::query_records`] matching `list_records` naming.
    pub async fn list_records(
        &self,
        zone: &str,
        fqdn: &str,
        record_types: &[DnsRecordType],
    ) -> CoreResult<Vec<DnsRemoteRecord>> {
        self.query_records(zone, fqdn, record_types).await
    }

    /// Execute an upsert mutation with optional explicit idempotency key and expected old values.
    pub async fn upsert_record(
        &self,
        req: &DnsUpsertRequest,
        idempotency_key: Option<&str>,
        expected_old_values: Option<&[String]>,
    ) -> CoreResult<DnsSyncResult> {
        validate_upsert_request(req)?;
        let request_id = RequestId::new();
        let idem_key = match idempotency_key {
            Some(k) if !k.trim().is_empty() => k.trim().to_string(),
            Some(_) => {
                return Err(CoreError::new(
                    ErrorCode::ValidationError,
                    "idempotency_key must not be blank",
                ));
            }
            None => generate_token("dnswh-idem")?,
        };
        let now = self.now_utc();
        let payload = DnsWebhookMutateRequest {
            schema_version: DNS_WEBHOOK_SCHEMA_VERSION.to_string(),
            request_id: request_id.0.clone(),
            idempotency_key: idem_key.clone(),
            timestamp: now.to_rfc3339(),
            action: "upsert".to_string(),
            zone: req.zone.trim().to_string(),
            fqdn: req.fqdn.trim().to_string(),
            record_type: record_type_as_str(req.record_type).to_string(),
            ttl: Some(req.ttl),
            desired_values: req.desired_values.clone(),
            expected_version: req.expected_version.clone(),
            expected_old_values: expected_old_values.map(|v| v.to_vec()),
        };

        self.send_mutate(
            &request_id,
            &idem_key,
            now,
            &payload,
            req.record_type,
            DnsSyncState::Synced,
        )
        .await
    }

    /// Execute a delete/withdraw mutation with an optional explicit idempotency key.
    pub async fn delete_record(
        &self,
        req: &DnsWithdrawRequest,
        idempotency_key: Option<&str>,
    ) -> CoreResult<DnsSyncResult> {
        validate_withdraw_request(req)?;
        let request_id = RequestId::new();
        let idem_key = match idempotency_key {
            Some(k) if !k.trim().is_empty() => k.trim().to_string(),
            Some(_) => {
                return Err(CoreError::new(
                    ErrorCode::ValidationError,
                    "idempotency_key must not be blank",
                ));
            }
            None => generate_token("dnswh-idem")?,
        };
        let now = self.now_utc();
        let expected_old_values = if req.remove_values.is_empty() {
            None
        } else {
            Some(req.remove_values.clone())
        };
        let payload = DnsWebhookMutateRequest {
            schema_version: DNS_WEBHOOK_SCHEMA_VERSION.to_string(),
            request_id: request_id.0.clone(),
            idempotency_key: idem_key.clone(),
            timestamp: now.to_rfc3339(),
            action: "delete".to_string(),
            zone: req.zone.trim().to_string(),
            fqdn: req.fqdn.trim().to_string(),
            record_type: record_type_as_str(req.record_type).to_string(),
            ttl: None,
            desired_values: Vec::new(),
            expected_version: req.expected_version.clone(),
            expected_old_values,
        };

        self.send_mutate(
            &request_id,
            &idem_key,
            now,
            &payload,
            req.record_type,
            DnsSyncState::Withdrawn,
        )
        .await
    }

    fn now_utc(&self) -> DateTime<Utc> {
        self.clock.as_ref().map_or_else(Utc::now, |c| c.now_utc())
    }

    fn endpoint_for(&self, suffix_path: &str) -> CoreResult<String> {
        let mut target = Url::parse(self.config.endpoint_url.trim()).map_err(|e| {
            CoreError::new(
                ErrorCode::ValidationError,
                format!("invalid DNS webhook endpoint_url: {e}"),
            )
        })?;
        let trimmed_base_path = target.path().trim_end_matches('/').to_string();
        let trimmed_suffix = suffix_path.trim();
        let normalized_suffix = if trimmed_suffix.is_empty() || trimmed_suffix == "/" {
            String::new()
        } else if trimmed_suffix.starts_with('/') {
            trimmed_suffix.to_string()
        } else {
            format!("/{trimmed_suffix}")
        };

        let combined_path = if trimmed_base_path.is_empty() {
            if normalized_suffix.is_empty() {
                "/".to_string()
            } else {
                normalized_suffix
            }
        } else {
            format!("{trimmed_base_path}{normalized_suffix}")
        };
        target.set_path(&combined_path);
        Ok(target.to_string())
    }

    fn build_signed_headers(
        &self,
        now: DateTime<Utc>,
        request_id: &RequestId,
        idempotency_key: Option<&str>,
        body: &[u8],
    ) -> CoreResult<HeaderMap> {
        let ts = now.timestamp().to_string();
        let nonce = generate_token("nonce")?;
        let signature = compute_hmac_sha256_signature(self.config.hmac_secret.as_str(), &ts, body);

        let mut headers = HeaderMap::new();
        headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
        headers.insert(
            HeaderName::from_static(HEADER_CLOUDPILOT_TIMESTAMP),
            HeaderValue::from_str(&ts).map_err(|e| {
                CoreError::new(
                    ErrorCode::ValidationError,
                    format!("invalid webhook timestamp header: {e}"),
                )
            })?,
        );
        headers.insert(
            HeaderName::from_static(HEADER_CLOUDPILOT_NONCE),
            HeaderValue::from_str(&nonce).map_err(|e| {
                CoreError::new(
                    ErrorCode::ValidationError,
                    format!("invalid webhook nonce header: {e}"),
                )
            })?,
        );
        headers.insert(
            HeaderName::from_static(HEADER_CLOUDPILOT_SIGNATURE),
            HeaderValue::from_str(&signature).map_err(|e| {
                CoreError::new(
                    ErrorCode::ValidationError,
                    format!("invalid webhook signature header: {e}"),
                )
            })?,
        );
        headers.insert(
            HeaderName::from_static(HEADER_CLOUDPILOT_SCHEMA_VERSION),
            HeaderValue::from_static(DNS_WEBHOOK_SCHEMA_VERSION),
        );
        headers.insert(
            HeaderName::from_static(HEADER_REQUEST_ID),
            HeaderValue::from_str(&request_id.0).map_err(|e| {
                CoreError::new(
                    ErrorCode::ValidationError,
                    format!("invalid request_id header: {e}"),
                )
            })?,
        );
        if let Some(idem) = idempotency_key {
            headers.insert(
                HeaderName::from_static(HEADER_IDEMPOTENCY_KEY),
                HeaderValue::from_str(idem).map_err(|e| {
                    CoreError::new(
                        ErrorCode::ValidationError,
                        format!("invalid idempotency_key header: {e}"),
                    )
                })?,
            );
        }

        for (name, val) in &self.config.extra_headers {
            if let (Ok(hn), Ok(hv)) = (
                HeaderName::from_bytes(name.as_bytes()),
                HeaderValue::from_str(val),
            ) {
                headers.insert(hn, hv);
            }
        }
        Ok(headers)
    }

    async fn execute_signed_request(
        &self,
        method: Method,
        path: &str,
        now: DateTime<Utc>,
        request_id: &RequestId,
        idempotency_key: Option<&str>,
        body: Option<Vec<u8>>,
    ) -> CoreResult<(u16, Vec<u8>)> {
        let url = self.endpoint_for(path)?;
        let sign_bytes = body.as_deref().unwrap_or(&[]);
        let headers = self.build_signed_headers(now, request_id, idempotency_key, sign_bytes)?;
        let options = ValidatedRequestOptions {
            client: PinnedClientConfig {
                connect_timeout: self.config.connect_timeout,
                request_timeout: self.config.request_timeout,
                ..PinnedClientConfig::default()
            },
            redirect_policy: RedirectPolicy::BlockAll,
        };

        let resp = self
            .validator
            .send_validated_request(
                method,
                &url,
                EgressPurpose::DnsWebhook,
                headers,
                body,
                &options,
            )
            .await?;

        let status = resp.status().as_u16();
        if let Some(len) = resp.content_length() {
            if len > self.config.max_response_bytes as u64 {
                return Err(CoreError::new(
                    ErrorCode::ValidationError,
                    format!(
                        "DNS webhook response content-length ({len} bytes) exceeds limit ({} bytes)",
                        self.config.max_response_bytes
                    ),
                ));
            }
        }

        let bytes = resp.bytes().await.map_err(|e| {
            if e.is_timeout() {
                CoreError::new(
                    ErrorCode::ProviderTimeout,
                    format!("timed out reading DNS webhook response: {e}"),
                )
            } else {
                CoreError::new(
                    ErrorCode::InternalError,
                    format!("failed reading DNS webhook response: {e}"),
                )
            }
        })?;

        if bytes.len() > self.config.max_response_bytes {
            return Err(CoreError::new(
                ErrorCode::ValidationError,
                format!(
                    "DNS webhook response body ({} bytes) exceeds limit ({} bytes)",
                    bytes.len(),
                    self.config.max_response_bytes
                ),
            ));
        }

        Ok((status, bytes.to_vec()))
    }

    async fn send_mutate(
        &self,
        request_id: &RequestId,
        idem_key: &str,
        now: DateTime<Utc>,
        payload: &DnsWebhookMutateRequest,
        record_type: DnsRecordType,
        success_state: DnsSyncState,
    ) -> CoreResult<DnsSyncResult> {
        let body = serde_json::to_vec(payload).map_err(|e| {
            CoreError::new(
                ErrorCode::ValidationError,
                format!("failed to serialize DNS webhook mutate request: {e}"),
            )
        })?;

        let (status, resp_bytes) = self
            .execute_signed_request(
                Method::POST,
                &self.config.mutate_path,
                now,
                request_id,
                Some(idem_key),
                Some(body),
            )
            .await?;

        if status == 409 {
            if let Ok(parsed) = serde_json::from_slice::<DnsWebhookMutateResponse>(&resp_bytes) {
                validate_response_envelope(
                    &parsed.schema_version,
                    &parsed.request_id,
                    Some(&request_id.0),
                )?;
                if parsed.conflict_reason.as_deref() == Some("idempotency_key_conflict") {
                    return Err(CoreError::new(
                        ErrorCode::IdempotencyKeyConflict,
                        "DNS webhook reported idempotency key conflict",
                    ));
                }
                return Ok(DnsSyncResult {
                    record_type,
                    status: DnsSyncState::ConflictExternal,
                    provider_record_id: parsed.records.first().map(|r| r.record_id.clone()),
                    new_version: parsed.new_version,
                    message: parsed.conflict_reason,
                });
            }
            return Err(CoreError::new(
                ErrorCode::ResourceConflict,
                "DNS webhook returned 409 Conflict",
            ));
        }

        map_non_success_status(status, "mutate")?;

        let parsed: DnsWebhookMutateResponse =
            serde_json::from_slice(&resp_bytes).map_err(|e| {
                CoreError::new(
                    ErrorCode::ValidationError,
                    format!("invalid DNS webhook mutate response JSON: {e}"),
                )
            })?;
        let expected_req_id = (parsed.status != "noop").then_some(request_id.0.as_str());
        validate_response_envelope(&parsed.schema_version, &parsed.request_id, expected_req_id)?;

        match parsed.status.as_str() {
            "applied" | "noop" => Ok(DnsSyncResult {
                record_type,
                status: success_state,
                provider_record_id: parsed.records.first().map(|r| r.record_id.clone()),
                new_version: parsed.new_version,
                message: (parsed.status == "noop").then(|| "idempotent_noop".to_string()),
            }),
            "conflict" => {
                if parsed.conflict_reason.as_deref() == Some("idempotency_key_conflict") {
                    return Err(CoreError::new(
                        ErrorCode::IdempotencyKeyConflict,
                        "DNS webhook reported idempotency key conflict",
                    ));
                }
                Ok(DnsSyncResult {
                    record_type,
                    status: DnsSyncState::ConflictExternal,
                    provider_record_id: parsed.records.first().map(|r| r.record_id.clone()),
                    new_version: parsed.new_version,
                    message: parsed.conflict_reason,
                })
            }
            other => Err(CoreError::new(
                ErrorCode::ValidationError,
                format!("unexpected DNS webhook mutate response status '{other}'"),
            )),
        }
    }
}

#[async_trait]
impl DnsProvider for WebhookDnsProvider {
    fn kind(&self) -> DnsProviderKind {
        DnsProviderKind::CustomWebhook
    }

    async fn list_zones(&self) -> CoreResult<Vec<DnsZoneInfo>> {
        let request_id = RequestId::new();
        let now = self.now_utc();
        let (status, resp_bytes) = self
            .execute_signed_request(
                Method::GET,
                &self.config.zones_path,
                now,
                &request_id,
                None,
                None,
            )
            .await?;

        if status == 404 || status == 405 {
            return Ok(self.config.zones.clone());
        }

        map_non_success_status(status, "list_zones")?;

        if let Ok(env) = serde_json::from_slice::<DnsWebhookZonesEnvelope>(&resp_bytes) {
            if let Some(ref sv) = env.schema_version {
                if sv != DNS_WEBHOOK_SCHEMA_VERSION {
                    return Err(CoreError::new(
                        ErrorCode::ValidationError,
                        format!("unsupported DNS webhook schema_version '{sv}'"),
                    ));
                }
            }
            return Ok(env
                .zones
                .into_iter()
                .map(|z| DnsZoneInfo {
                    zone_id: z.zone_id,
                    zone_name: z.zone_name,
                })
                .collect());
        }

        let items: Vec<DnsWebhookZoneItem> = serde_json::from_slice(&resp_bytes).map_err(|e| {
            CoreError::new(
                ErrorCode::ValidationError,
                format!("invalid DNS webhook zones response JSON: {e}"),
            )
        })?;
        Ok(items
            .into_iter()
            .map(|z| DnsZoneInfo {
                zone_id: z.zone_id,
                zone_name: z.zone_name,
            })
            .collect())
    }

    async fn query_records(
        &self,
        zone: &str,
        fqdn: &str,
        record_types: &[DnsRecordType],
    ) -> CoreResult<Vec<DnsRemoteRecord>> {
        if zone.trim().is_empty() {
            return Err(CoreError::new(
                ErrorCode::ValidationError,
                "DNS zone must not be empty",
            ));
        }
        if fqdn.trim().is_empty() {
            return Err(CoreError::new(
                ErrorCode::ValidationError,
                "DNS fqdn must not be empty",
            ));
        }
        if record_types.is_empty() {
            return Err(CoreError::new(
                ErrorCode::ValidationError,
                "DNS query record_types must contain at least one record type",
            ));
        }

        let request_id = RequestId::new();
        let now = self.now_utc();
        let payload = DnsWebhookQueryRequest {
            schema_version: DNS_WEBHOOK_SCHEMA_VERSION.to_string(),
            request_id: request_id.0.clone(),
            timestamp: now.to_rfc3339(),
            zone: zone.trim().to_string(),
            fqdn: fqdn.trim().to_string(),
            record_types: record_types
                .iter()
                .map(|t| record_type_as_str(*t).to_string())
                .collect(),
        };
        let body = serde_json::to_vec(&payload).map_err(|e| {
            CoreError::new(
                ErrorCode::ValidationError,
                format!("failed to serialize DNS webhook query request: {e}"),
            )
        })?;

        let (status, resp_bytes) = self
            .execute_signed_request(
                Method::POST,
                &self.config.query_path,
                now,
                &request_id,
                None,
                Some(body),
            )
            .await?;

        map_non_success_status(status, "query")?;

        let parsed: DnsWebhookQueryResponse = serde_json::from_slice(&resp_bytes).map_err(|e| {
            CoreError::new(
                ErrorCode::ValidationError,
                format!("invalid DNS webhook query response JSON: {e}"),
            )
        })?;
        validate_response_envelope(
            &parsed.schema_version,
            &parsed.request_id,
            Some(&request_id.0),
        )?;

        let mut records = Vec::with_capacity(parsed.records.len());
        for rec in parsed.records {
            if rec.ttl < 1 {
                return Err(CoreError::new(
                    ErrorCode::ValidationError,
                    format!(
                        "DNS webhook record '{}' returned invalid ttl {}",
                        rec.record_id, rec.ttl
                    ),
                ));
            }
            let rtype = parse_record_type(&rec.record_type)?;
            records.push(DnsRemoteRecord {
                provider_record_id: Some(rec.record_id),
                fqdn: rec.fqdn,
                record_type: rtype,
                value: rec.value,
                ttl: rec.ttl,
                proxied: None,
                version: Some(rec.version),
            });
        }
        Ok(records)
    }

    async fn upsert_record_members(&self, req: &DnsUpsertRequest) -> CoreResult<DnsSyncResult> {
        self.upsert_record(req, None, None).await
    }

    async fn withdraw_record_members(&self, req: &DnsWithdrawRequest) -> CoreResult<DnsSyncResult> {
        self.delete_record(req, None).await
    }

    async fn health_check(&self) -> CoreResult<()> {
        let request_id = RequestId::new();
        let now = self.now_utc();
        let (status, resp_bytes) = self
            .execute_signed_request(
                Method::GET,
                &self.config.health_path,
                now,
                &request_id,
                None,
                None,
            )
            .await?;

        map_non_success_status(status, "health_check")?;

        if !resp_bytes.is_empty() {
            let parsed: DnsWebhookHealthResponse =
                serde_json::from_slice(&resp_bytes).map_err(|e| {
                    CoreError::new(
                        ErrorCode::ValidationError,
                        format!("invalid DNS webhook health response JSON: {e}"),
                    )
                })?;
            if let Some(ref sv) = parsed.schema_version {
                if sv != DNS_WEBHOOK_SCHEMA_VERSION {
                    return Err(CoreError::new(
                        ErrorCode::ValidationError,
                        format!("unsupported DNS webhook schema_version '{sv}'"),
                    ));
                }
            }
            if parsed.ok == Some(false) {
                return Err(CoreError::new(
                    ErrorCode::ValidationError,
                    parsed.message.unwrap_or_else(|| {
                        "DNS webhook health check returned ok=false".to_string()
                    }),
                ));
            }
        }
        Ok(())
    }
}

fn validate_upsert_request(req: &DnsUpsertRequest) -> CoreResult<()> {
    if req.zone.trim().is_empty() {
        return Err(CoreError::new(
            ErrorCode::ValidationError,
            "DNS upsert zone must not be empty",
        ));
    }
    if req.fqdn.trim().is_empty() {
        return Err(CoreError::new(
            ErrorCode::ValidationError,
            "DNS upsert fqdn must not be empty",
        ));
    }
    if req.ttl < 1 {
        return Err(CoreError::new(
            ErrorCode::ValidationError,
            "DNS upsert ttl must be >= 1",
        ));
    }
    if req.desired_values.is_empty() || req.desired_values.iter().any(|v| v.trim().is_empty()) {
        return Err(CoreError::new(
            ErrorCode::ValidationError,
            "DNS upsert desired_values must contain non-empty values",
        ));
    }
    Ok(())
}

fn validate_withdraw_request(req: &DnsWithdrawRequest) -> CoreResult<()> {
    if req.zone.trim().is_empty() {
        return Err(CoreError::new(
            ErrorCode::ValidationError,
            "DNS withdraw zone must not be empty",
        ));
    }
    if req.fqdn.trim().is_empty() {
        return Err(CoreError::new(
            ErrorCode::ValidationError,
            "DNS withdraw fqdn must not be empty",
        ));
    }
    Ok(())
}

fn validate_response_envelope(
    schema_version: &str,
    response_request_id: &str,
    expected_request_id: Option<&str>,
) -> CoreResult<()> {
    if schema_version != DNS_WEBHOOK_SCHEMA_VERSION {
        return Err(CoreError::new(
            ErrorCode::ValidationError,
            format!("unsupported DNS webhook schema_version '{schema_version}'"),
        ));
    }
    if response_request_id.trim().is_empty() {
        return Err(CoreError::new(
            ErrorCode::ValidationError,
            "DNS webhook response request_id must not be empty",
        ));
    }
    if let Some(expected) = expected_request_id {
        if response_request_id != expected {
            return Err(CoreError::new(
                ErrorCode::ValidationError,
                format!(
                    "DNS webhook response request_id '{response_request_id}' did not match request '{expected}'"
                ),
            ));
        }
    }
    Ok(())
}

fn map_non_success_status(status: u16, op: &str) -> CoreResult<()> {
    if (200..300).contains(&status) {
        return Ok(());
    }
    if status == 401 || status == 403 {
        return Err(CoreError::new(
            ErrorCode::ProviderAccessDenied,
            format!("DNS webhook {op} rejected authentication with HTTP {status}"),
        ));
    }
    if status == 404 {
        return Err(CoreError::new(
            ErrorCode::NotFound,
            format!("DNS webhook {op} endpoint returned HTTP 404"),
        ));
    }
    if status == 409 {
        return Err(CoreError::new(
            ErrorCode::ResourceConflict,
            format!("DNS webhook {op} returned HTTP 409 Conflict"),
        ));
    }
    if status == 429 {
        return Err(CoreError::new(
            ErrorCode::ProviderThrottled,
            format!("DNS webhook {op} rate limited with HTTP 429"),
        ));
    }
    if (500..600).contains(&status) {
        let mut err = CoreError::new(
            ErrorCode::ProviderTimeout,
            format!("DNS webhook {op} failed with upstream HTTP {status}"),
        );
        err.retryable = true;
        return Err(err);
    }
    Err(CoreError::new(
        ErrorCode::ValidationError,
        format!("DNS webhook {op} rejected request with HTTP {status}"),
    ))
}

const fn record_type_as_str(rt: DnsRecordType) -> &'static str {
    match rt {
        DnsRecordType::A => "A",
        DnsRecordType::AAAA => "AAAA",
    }
}

fn parse_record_type(raw: &str) -> CoreResult<DnsRecordType> {
    match raw {
        "A" => Ok(DnsRecordType::A),
        "AAAA" => Ok(DnsRecordType::AAAA),
        other => Err(CoreError::new(
            ErrorCode::ValidationError,
            format!("unsupported DNS record_type '{other}' in webhook response"),
        )),
    }
}

fn is_reserved_header(name: &str) -> bool {
    matches!(
        name.trim().to_ascii_lowercase().as_str(),
        "content-type"
            | "host"
            | "content-length"
            | "x-cloudpilot-signature"
            | "x-cloudpilot-timestamp"
            | "x-cloudpilot-nonce"
            | "x-cloudpilot-schema-version"
            | "x-request-id"
            | "idempotency-key"
    )
}

fn generate_token(prefix: &str) -> CoreResult<String> {
    let mut bytes = [0_u8; 16];
    SysRng.try_fill_bytes(&mut bytes).map_err(|e| {
        CoreError::new(
            ErrorCode::InternalError,
            format!("failed to generate cryptographic random bytes: {e}"),
        )
    })?;
    Ok(format!("{prefix}_{}", hex::encode(bytes)))
}
