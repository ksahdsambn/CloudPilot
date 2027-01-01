//! Task D11: Native Cloudflare DNS API v4 adapter (optional, zero Workers/Wasm dependencies).

use crate::egress::reqwest::header::{
    HeaderMap, HeaderValue, AUTHORIZATION, CONTENT_TYPE, RETRY_AFTER,
};
use crate::egress::reqwest::{Method, StatusCode};
use crate::egress::{
    PinnedClientConfig, PolicyEgressValidator, RedirectPolicy, ValidatedRequestOptions,
};
use crate::secrets::{redact_secret, RedactedString};
use async_trait::async_trait;
use chrono::{DateTime, Utc};
use cp_core::{
    CoreError, CoreResult, DnsProvider, DnsProviderKind, DnsRecordType, DnsRemoteRecord,
    DnsSyncResult, DnsSyncState, DnsUpsertRequest, DnsWithdrawRequest, DnsZoneInfo, EgressPurpose,
    EgressValidator, ErrorCode, ValidatedEgressTarget,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashSet};
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::time::Duration;

/// Default Cloudflare API v4 base origin.
pub const DEFAULT_CLOUDFLARE_API_BASE_URL: &str = "https://api.cloudflare.com";

/// Default safety setting for Cloudflare proxy status (`proxied = false`).
pub const DEFAULT_CLOUDFLARE_PROXIED: bool = false;

/// Default TTL in seconds when creating records via direct adapter helpers.
pub const DEFAULT_CLOUDFLARE_TTL: i32 = 120;

const MAX_ZONES_PAGES: usize = 100;
const MAX_RECORDS_PAGES: usize = 200;
const MAX_ERROR_BODY_BYTES: usize = 16 * 1024;
const MAX_RETRY_AFTER_CAP_SECS: u64 = 60;

#[derive(Clone, Debug)]
pub struct CloudflareDnsModuleMarker;

impl CloudflareDnsModuleMarker {
    #[must_use]
    pub const fn task_id() -> &'static str {
        "D11"
    }
}

pub fn _check_core_dep(_kind: DnsProviderKind) {}

pub fn _http_client_marker(_client: &crate::egress::reqwest::Client) {}

/// Cloudflare DNS record types supported by the native adapter (`A`, `AAAA`, `TXT`, `CNAME`,
/// plus `Other` for preserving/inspecting unmanaged record types such as `MX`).
#[derive(Clone, PartialEq, Eq, Hash, Debug, Serialize, Deserialize)]
pub enum CloudflareRecordType {
    A,
    AAAA,
    TXT,
    CNAME,
    Other(String),
}

impl CloudflareRecordType {
    #[must_use]
    pub fn as_str(&self) -> &str {
        match self {
            Self::A => "A",
            Self::AAAA => "AAAA",
            Self::TXT => "TXT",
            Self::CNAME => "CNAME",
            Self::Other(other) => other.as_str(),
        }
    }

    #[must_use]
    pub fn from_api_str(raw: &str) -> Self {
        match raw.trim().to_ascii_uppercase().as_str() {
            "A" => Self::A,
            "AAAA" => Self::AAAA,
            "TXT" => Self::TXT,
            "CNAME" => Self::CNAME,
            other => Self::Other(other.to_string()),
        }
    }

    #[must_use]
    pub const fn to_core_record_type(&self) -> Option<DnsRecordType> {
        match self {
            Self::A => Some(DnsRecordType::A),
            Self::AAAA => Some(DnsRecordType::AAAA),
            Self::TXT | Self::CNAME | Self::Other(_) => None,
        }
    }
}

impl From<DnsRecordType> for CloudflareRecordType {
    fn from(value: DnsRecordType) -> Self {
        match value {
            DnsRecordType::A => Self::A,
            DnsRecordType::AAAA => Self::AAAA,
        }
    }
}

/// Cloudflare DNS record returned by API v4.
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct CloudflareRecord {
    pub id: String,
    #[serde(default)]
    pub zone_id: String,
    #[serde(default)]
    pub zone_name: String,
    pub name: String,
    #[serde(rename = "type")]
    pub record_type: String,
    pub content: String,
    #[serde(default = "default_auto_ttl")]
    pub ttl: i32,
    #[serde(default)]
    pub proxied: bool,
}

const fn default_auto_ttl() -> i32 {
    1
}

/// Request payload for native `CloudflareDnsProvider::upsert_record` (`A`/`AAAA`/`TXT`/`CNAME`).
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct CloudflareUpsertRecordRequest {
    /// Cloudflare Zone ID or Zone domain name.
    pub zone: String,
    /// Target record FQDN (normalized automatically).
    pub fqdn: String,
    /// Record type (`A`, `AAAA`, `TXT`, `CNAME`).
    pub record_type: CloudflareRecordType,
    /// Record value (IPv4, IPv6, TXT content, or CNAME target).
    pub content: String,
    /// Record TTL (`1` for Auto, or `60..=86400`).
    pub ttl: i32,
    /// Cloudflare orange-cloud proxy flag; defaults to `false` when `None`.
    pub proxied: Option<bool>,
    /// Optional optimistic lock: expected existing provider record ID.
    pub expected_record_id: Option<String>,
    /// Optional optimistic lock: expected existing content value.
    pub expected_content: Option<String>,
}

/// Result returned by `/client/v4/user/tokens/verify`.
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct CloudflareTokenVerifyResult {
    pub id: String,
    pub status: String,
}

/// Result of a non-mutating dry-run plan for a Cloudflare upsert operation.
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct CloudflareDryRunPlan {
    pub zone_id: String,
    pub zone_name: String,
    pub fqdn: String,
    pub record_type: DnsRecordType,
    pub action: String,
    pub has_conflict: bool,
    pub conflict_reason: Option<String>,
    pub current_version: Option<String>,
    pub existing_record_ids: Vec<String>,
    pub desired_values: Vec<String>,
    pub proxied: bool,
    pub ttl: i32,
}

/// Configuration for [`CloudflareDnsProvider`].
#[derive(Clone)]
pub struct CloudflareDnsConfig {
    api_token: RedactedString,
    /// Optional Zone ID scope (e.g., for zone-scoped API tokens).
    pub zone_id: Option<String>,
    /// Base URL for Cloudflare API v4 (default: `https://api.cloudflare.com`).
    pub base_url: String,
    /// Safety default for `proxied` when omitted (`false`).
    pub default_proxied: bool,
    /// Connect timeout per HTTP request.
    pub connect_timeout: Duration,
    /// Total request timeout per HTTP request.
    pub request_timeout: Duration,
    /// Maximum automatic retries for transient `429`/`5xx` responses (default `0`).
    pub max_retries: usize,
    /// Egress SSRF validator (`C08`) used for all outbound requests.
    pub egress_validator: PolicyEgressValidator,
}

impl fmt::Debug for CloudflareDnsConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CloudflareDnsConfig")
            .field("api_token", &redact_secret(self.api_token.expose()))
            .field("zone_id", &self.zone_id)
            .field("base_url", &self.base_url)
            .field("default_proxied", &self.default_proxied)
            .field("connect_timeout", &self.connect_timeout)
            .field("request_timeout", &self.request_timeout)
            .field("max_retries", &self.max_retries)
            .finish_non_exhaustive()
    }
}

impl CloudflareDnsConfig {
    #[must_use]
    pub fn new(api_token: impl Into<String>) -> Self {
        Self {
            api_token: RedactedString::new(api_token.into()),
            zone_id: None,
            base_url: DEFAULT_CLOUDFLARE_API_BASE_URL.to_string(),
            default_proxied: DEFAULT_CLOUDFLARE_PROXIED,
            connect_timeout: Duration::from_secs(5),
            request_timeout: Duration::from_secs(10),
            max_retries: 0,
            egress_validator: PolicyEgressValidator::default(),
        }
    }

    #[must_use]
    pub fn with_zone_id(mut self, zone_id: impl Into<String>) -> Self {
        let trimmed = zone_id.into().trim().to_string();
        self.zone_id = if trimmed.is_empty() {
            None
        } else {
            Some(trimmed)
        };
        self
    }

    #[must_use]
    pub fn with_base_url(mut self, base_url: impl Into<String>) -> Self {
        self.base_url = base_url.into();
        self
    }

    #[must_use]
    pub const fn with_default_proxied(mut self, proxied: bool) -> Self {
        self.default_proxied = proxied;
        self
    }

    #[must_use]
    pub const fn with_timeouts(mut self, connect: Duration, request: Duration) -> Self {
        self.connect_timeout = connect;
        self.request_timeout = request;
        self
    }

    #[must_use]
    pub const fn with_max_retries(mut self, max_retries: usize) -> Self {
        self.max_retries = max_retries;
        self
    }

    #[must_use]
    pub fn with_egress_validator(mut self, validator: PolicyEgressValidator) -> Self {
        self.egress_validator = validator;
        self
    }
}

/// Native Cloudflare DNS API v4 adapter implementing [`DnsProvider`].
#[derive(Clone)]
pub struct CloudflareDnsProvider {
    config: CloudflareDnsConfig,
    normalized_origin: String,
}

impl fmt::Debug for CloudflareDnsProvider {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CloudflareDnsProvider")
            .field("config", &self.config)
            .field("normalized_origin", &self.normalized_origin)
            .finish()
    }
}

#[derive(Debug, Deserialize)]
struct CfEnvelope<T> {
    #[serde(default)]
    success: bool,
    #[serde(default)]
    errors: Vec<CfApiErrorItem>,
    result: Option<T>,
    result_info: Option<CfResultInfo>,
}

#[derive(Debug, Deserialize)]
struct CfApiErrorItem {
    #[serde(default)]
    code: i64,
    #[serde(default)]
    message: String,
}

#[derive(Debug, Deserialize)]
struct CfResultInfo {
    #[serde(default = "default_one")]
    #[allow(dead_code)]
    page: usize,
    #[serde(default = "default_one")]
    total_pages: usize,
}

const fn default_one() -> usize {
    1
}

#[derive(Debug, Deserialize)]
struct CfZoneDto {
    id: String,
    name: String,
    #[serde(default)]
    status: String,
}

#[derive(Debug, Serialize)]
struct CfWriteRecordBody<'a> {
    #[serde(rename = "type")]
    record_type: &'a str,
    name: &'a str,
    content: &'a str,
    ttl: i32,
    proxied: bool,
}

impl CloudflareDnsProvider {
    /// Construct and validate a new [`CloudflareDnsProvider`].
    pub fn new(config: CloudflareDnsConfig) -> CoreResult<Self> {
        let token = config.api_token.expose().trim();
        if token.is_empty() {
            return Err(CoreError::new(
                ErrorCode::ValidationError,
                "Cloudflare API token must not be empty",
            ));
        }
        if token.chars().any(char::is_control) {
            return Err(CoreError::new(
                ErrorCode::ValidationError,
                "Cloudflare API token contains invalid control characters",
            ));
        }

        let normalized_origin = normalize_base_origin(&config.base_url)?;

        Ok(Self {
            config,
            normalized_origin,
        })
    }

    /// Construct a provider using the default Cloudflare API v4 endpoint and standard SSRF guard.
    pub fn from_token(api_token: impl Into<String>) -> CoreResult<Self> {
        Self::new(CloudflareDnsConfig::new(api_token))
    }

    /// Validate the configured endpoint against the C08 SSRF egress validator without issuing a call.
    pub async fn validate_endpoint(&self) -> CoreResult<ValidatedEgressTarget> {
        let probe_url = self.client_v4_url("/zones?per_page=1");
        self.config
            .egress_validator
            .validate_url(&probe_url, EgressPurpose::PublicProviderApi)
            .await
    }

    #[must_use]
    pub const fn egress_validator(&self) -> &PolicyEgressValidator {
        &self.config.egress_validator
    }

    #[must_use]
    pub fn normalized_base_url(&self) -> &str {
        &self.normalized_origin
    }

    fn client_v4_url(&self, path: &str) -> String {
        let suffix = path.strip_prefix('/').unwrap_or(path);
        format!("{}/client/v4/{suffix}", self.normalized_origin)
    }

    fn auth_headers(&self) -> CoreResult<HeaderMap> {
        let mut headers = HeaderMap::new();
        let bearer = format!("Bearer {}", self.config.api_token.expose().trim());
        let auth_val = HeaderValue::from_str(&bearer).map_err(|_| {
            CoreError::new(
                ErrorCode::ValidationError,
                "Cloudflare API token cannot be encoded in Authorization header",
            )
        })?;
        headers.insert(AUTHORIZATION, auth_val);
        headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
        Ok(headers)
    }

    fn request_options(&self) -> ValidatedRequestOptions {
        ValidatedRequestOptions {
            client: PinnedClientConfig {
                connect_timeout: self.config.connect_timeout,
                request_timeout: self.config.request_timeout,
                ..PinnedClientConfig::default()
            },
            redirect_policy: RedirectPolicy::BlockAll,
        }
    }

    fn sanitize_text(&self, raw: &str) -> String {
        let token = self.config.api_token.expose().trim();
        let mut out = if token.is_empty() {
            raw.to_string()
        } else {
            raw.replace(token, "[REDACTED]")
        };
        if let Some(idx) = out.find("Bearer ") {
            let rest = &out[idx + 7..];
            let end = rest
                .find(|c: char| c.is_whitespace() || c == ',' || c == ';')
                .unwrap_or(rest.len());
            if end > 0 {
                let mut redacted = String::with_capacity(out.len());
                redacted.push_str(&out[..idx + 7]);
                redacted.push_str("[REDACTED]");
                redacted.push_str(&rest[end..]);
                out = redacted;
            }
        }
        out
    }

    fn sanitize_error(&self, mut err: CoreError) -> CoreError {
        err.message = self.sanitize_text(&err.message);
        for detail in &mut err.details {
            detail.reason = self.sanitize_text(&detail.reason);
        }
        err
    }

    async fn execute_json<T: for<'de> Deserialize<'de>>(
        &self,
        method: Method,
        path: &str,
        body: Option<Vec<u8>>,
    ) -> CoreResult<(StatusCode, T)> {
        let url = self.client_v4_url(path);
        let headers = self.auth_headers()?;
        let options = self.request_options();

        let mut attempt = 0usize;
        loop {
            let resp = self
                .config
                .egress_validator
                .send_validated_request(
                    method.clone(),
                    &url,
                    EgressPurpose::PublicProviderApi,
                    headers.clone(),
                    body.clone(),
                    &options,
                )
                .await
                .map_err(|e| self.sanitize_error(e))?;

            let status = resp.status();
            let retry_after_secs = parse_retry_after_header(resp.headers());
            let bytes = resp.bytes().await.map_err(|e| {
                let code = if e.is_timeout() {
                    ErrorCode::ProviderTimeout
                } else {
                    ErrorCode::InternalError
                };
                self.sanitize_error(CoreError::new(
                    code,
                    format!("failed reading Cloudflare API response body: {e}"),
                ))
            })?;

            let bounded = if bytes.len() > MAX_ERROR_BODY_BYTES {
                &bytes[..MAX_ERROR_BODY_BYTES]
            } else {
                &bytes[..]
            };

            if !status.is_success() {
                let err = self.classify_http_error(status, retry_after_secs, bounded);
                if err.retryable && attempt < self.config.max_retries {
                    attempt += 1;
                    let delay_secs = retry_after_secs
                        .unwrap_or(1)
                        .clamp(1, MAX_RETRY_AFTER_CAP_SECS);
                    tokio::time::sleep(Duration::from_secs(delay_secs)).await;
                    continue;
                }
                return Err(err);
            }

            let parsed: T = serde_json::from_slice(&bytes).map_err(|e| {
                self.sanitize_error(CoreError::new(
                    ErrorCode::InternalError,
                    format!("invalid JSON in Cloudflare API response: {e}"),
                ))
            })?;
            return Ok((status, parsed));
        }
    }

    fn classify_http_error(
        &self,
        status: StatusCode,
        retry_after_secs: Option<u64>,
        body: &[u8],
    ) -> CoreError {
        let cf_err = serde_json::from_slice::<CfEnvelope<serde_json::Value>>(body)
            .ok()
            .and_then(|env| env.errors.into_iter().next());
        let cf_code = cf_err.as_ref().map(|e| e.code);
        let cf_msg = cf_err
            .as_ref()
            .map(|e| self.sanitize_text(&e.message))
            .filter(|s| !s.is_empty());

        let mut err = match status.as_u16() {
            401 => CoreError::new(
                ErrorCode::Unauthorized,
                cf_msg.unwrap_or_else(|| "Cloudflare API authentication failed (401)".to_string()),
            ),
            403 => CoreError::new(
                ErrorCode::ProviderAccessDenied,
                cf_msg.unwrap_or_else(|| "Cloudflare API access denied (403)".to_string()),
            ),
            404 => CoreError::new(
                ErrorCode::NotFound,
                cf_msg.unwrap_or_else(|| "Cloudflare API resource not found (404)".to_string()),
            ),
            409 => CoreError::new(
                ErrorCode::ResourceConflict,
                cf_msg.unwrap_or_else(|| "Cloudflare DNS record conflict (409)".to_string()),
            ),
            429 => {
                let mut msg = "Cloudflare API rate limited (429 Too Many Requests)".to_string();
                if let Some(secs) = retry_after_secs {
                    msg.push_str(&format!("; retry after {secs}s"));
                }
                CoreError::new(ErrorCode::ProviderThrottled, msg)
            }
            code if code >= 500 => {
                let mut e = CoreError::new(
                    ErrorCode::ProviderTimeout,
                    cf_msg.unwrap_or_else(|| format!("Cloudflare API returned HTTP {code}")),
                );
                e.retryable = true;
                e
            }
            code => {
                if is_cloudflare_conflict_error(cf_code, cf_msg.as_deref()) {
                    CoreError::new(
                        ErrorCode::ResourceConflict,
                        cf_msg.unwrap_or_else(|| {
                            format!("Cloudflare DNS record conflict (HTTP {code})")
                        }),
                    )
                } else if is_cloudflare_auth_error(cf_code) {
                    CoreError::new(
                        ErrorCode::Unauthorized,
                        cf_msg.unwrap_or_else(|| {
                            format!("Cloudflare API authentication failed (HTTP {code})")
                        }),
                    )
                } else {
                    CoreError::new(
                        ErrorCode::ValidationError,
                        cf_msg.unwrap_or_else(|| {
                            format!("Cloudflare API rejected request (HTTP {code})")
                        }),
                    )
                }
            }
        };

        if let Some(secs) = retry_after_secs {
            err = err.with_detail("retry_after_seconds", secs.to_string());
        }
        if let Some(code) = cf_code {
            err = err.with_detail("cloudflare_error_code", code.to_string());
        }
        self.sanitize_error(err)
    }

    fn unwrap_envelope<T>(&self, env: CfEnvelope<T>) -> CoreResult<(T, Option<CfResultInfo>)> {
        if !env.success {
            let first = env.errors.into_iter().next();
            let cf_code = first.as_ref().map(|e| e.code);
            let cf_msg = first
                .as_ref()
                .map(|e| self.sanitize_text(&e.message))
                .filter(|s| !s.is_empty());

            let code = if is_cloudflare_auth_error(cf_code) {
                ErrorCode::Unauthorized
            } else if matches!(cf_code, Some(9103 | 9106)) {
                ErrorCode::ProviderAccessDenied
            } else if is_cloudflare_conflict_error(cf_code, cf_msg.as_deref()) {
                ErrorCode::ResourceConflict
            } else if matches!(cf_code, Some(7003 | 81044)) {
                ErrorCode::NotFound
            } else {
                ErrorCode::ValidationError
            };
            let mut err = CoreError::new(
                code,
                cf_msg.unwrap_or_else(|| "Cloudflare API returned success=false".to_string()),
            );
            if let Some(c) = cf_code {
                err = err.with_detail("cloudflare_error_code", c.to_string());
            }
            return Err(self.sanitize_error(err));
        }

        let result = env.result.ok_or_else(|| {
            CoreError::new(
                ErrorCode::InternalError,
                "Cloudflare API response missing 'result' field",
            )
        })?;
        Ok((result, env.result_info))
    }

    /// Explicitly verify the API token against `/client/v4/user/tokens/verify`.
    pub async fn verify_token(&self) -> CoreResult<CloudflareTokenVerifyResult> {
        let (_, env): (_, CfEnvelope<CloudflareTokenVerifyResult>) = self
            .execute_json(Method::GET, "/user/tokens/verify", None)
            .await?;
        let (result, _) = self.unwrap_envelope(env)?;
        if !result.status.is_empty() && !result.status.eq_ignore_ascii_case("active") {
            return Err(CoreError::new(
                ErrorCode::Unauthorized,
                format!(
                    "Cloudflare API token status is '{}', expected 'active'",
                    result.status
                ),
            ));
        }
        Ok(result)
    }

    /// Fetch a single Cloudflare zone by ID (`GET /client/v4/zones/{zone_id}`).
    pub async fn get_zone(&self, zone_id: &str) -> CoreResult<DnsZoneInfo> {
        let trimmed = zone_id.trim();
        if trimmed.is_empty() {
            return Err(CoreError::new(
                ErrorCode::ValidationError,
                "Cloudflare zone_id must not be empty",
            ));
        }
        let path = format!("/zones/{trimmed}");
        let (_, env): (_, CfEnvelope<CfZoneDto>) =
            self.execute_json(Method::GET, &path, None).await?;
        let (dto, _) = self.unwrap_envelope(env)?;
        Ok(DnsZoneInfo {
            zone_id: dto.id,
            zone_name: normalize_dns_name(&dto.name)?,
        })
    }

    /// List accessible Cloudflare DNS zones (with pagination and optional `zone_id` scope filtering).
    pub async fn list_zones(&self) -> CoreResult<Vec<DnsZoneInfo>> {
        let mut zones = Vec::new();
        for page in 1..=MAX_ZONES_PAGES {
            let path = format!("/zones?page={page}&per_page=50");
            let res: CoreResult<(StatusCode, CfEnvelope<Vec<CfZoneDto>>)> =
                self.execute_json(Method::GET, &path, None).await;
            match res {
                Ok((_, env)) => {
                    let (items, info) = self.unwrap_envelope(env)?;
                    let empty = items.is_empty();
                    for item in items {
                        if let Some(ref scoped_id) = self.config.zone_id {
                            if item.id != *scoped_id {
                                continue;
                            }
                        }
                        if item.status.eq_ignore_ascii_case("deleted") {
                            continue;
                        }
                        zones.push(DnsZoneInfo {
                            zone_id: item.id,
                            zone_name: normalize_dns_name(&item.name)?,
                        });
                    }
                    let total_pages = info.map_or(1, |i| i.total_pages);
                    if empty || page >= total_pages {
                        break;
                    }
                }
                Err(err)
                    if page == 1
                        && matches!(err.code, ErrorCode::ProviderAccessDenied)
                        && self.config.zone_id.is_some() =>
                {
                    let scoped_id = self.config.zone_id.as_deref().unwrap_or_default();
                    return Ok(vec![self.get_zone(scoped_id).await?]);
                }
                Err(err) => return Err(err),
            }
        }
        Ok(zones)
    }

    /// Resolve a zone identifier (either zone ID or zone domain name) into [`DnsZoneInfo`],
    /// enforcing any configured `zone_id` scope.
    pub async fn resolve_zone(&self, zone: &str) -> CoreResult<DnsZoneInfo> {
        let trimmed = zone.trim();
        if trimmed.is_empty() {
            return Err(CoreError::new(
                ErrorCode::ValidationError,
                "Cloudflare zone must not be empty",
            ));
        }

        let normalized = normalize_dns_name(trimmed).ok();
        let zones = self.list_zones().await?;

        if let Some(found) = zones.into_iter().find(|z| {
            z.zone_id == trimmed
                || normalized
                    .as_deref()
                    .is_some_and(|norm| z.zone_name == norm)
        }) {
            if let Some(ref scoped_id) = self.config.zone_id {
                if found.zone_id != *scoped_id {
                    return Err(CoreError::new(
                        ErrorCode::ProviderAccessDenied,
                        format!("zone '{trimmed}' is outside scoped Cloudflare zone_id"),
                    ));
                }
            }
            return Ok(found);
        }

        Err(CoreError::new(
            ErrorCode::NotFound,
            format!("Cloudflare zone '{trimmed}' not found or not authorized"),
        ))
    }

    /// List DNS records in a zone, handling pagination and optional `name` / `type` filters.
    pub async fn list_records(
        &self,
        zone_id: &str,
        name: Option<&str>,
        record_type: Option<&CloudflareRecordType>,
    ) -> CoreResult<Vec<CloudflareRecord>> {
        let trimmed_zone = zone_id.trim();
        if trimmed_zone.is_empty() {
            return Err(CoreError::new(
                ErrorCode::ValidationError,
                "Cloudflare zone_id must not be empty",
            ));
        }
        if let Some(ref scoped_id) = self.config.zone_id {
            if trimmed_zone != scoped_id {
                return Err(CoreError::new(
                    ErrorCode::ProviderAccessDenied,
                    "zone_id does not match configured Cloudflare zone scope",
                ));
            }
        }

        let normalized_name = match name {
            Some(n) => Some(normalize_dns_name(n)?),
            None => None,
        };

        let mut all_records = Vec::new();
        for page in 1..=MAX_RECORDS_PAGES {
            let mut query_parts = vec![format!("page={page}"), "per_page=100".to_string()];
            if let Some(ref fqdn) = normalized_name {
                query_parts.push(format!("name={}", urlencoding_param(fqdn)));
            }
            if let Some(rtype) = record_type {
                query_parts.push(format!("type={}", urlencoding_param(rtype.as_str())));
            }
            let path = format!(
                "/zones/{trimmed_zone}/dns_records?{}",
                query_parts.join("&")
            );
            let (_, env): (_, CfEnvelope<Vec<CloudflareRecord>>) =
                self.execute_json(Method::GET, &path, None).await?;
            let (items, info) = self.unwrap_envelope(env)?;
            let empty = items.is_empty();
            all_records.extend(items);
            let total_pages = info.map_or(1, |i| i.total_pages);
            if empty || page >= total_pages {
                break;
            }
        }
        Ok(all_records)
    }

    /// Native Cloudflare record upsert supporting `A`, `AAAA`, `TXT`, and `CNAME`, with
    /// `proxied: false` safety default and CNAME/optimistic-lock conflict detection.
    pub async fn upsert_record(
        &self,
        req: &CloudflareUpsertRecordRequest,
    ) -> CoreResult<CloudflareRecord> {
        validate_ttl(req.ttl)?;
        let proxied = req.proxied.unwrap_or(self.config.default_proxied);
        if matches!(req.record_type, CloudflareRecordType::TXT) && proxied {
            return Err(CoreError::new(
                ErrorCode::ValidationError,
                "Cloudflare TXT records cannot be proxied",
            ));
        }

        let allow_underscore = matches!(req.record_type, CloudflareRecordType::TXT);
        let fqdn = normalize_and_validate_fqdn(&req.fqdn, allow_underscore)?;
        let normalized_content =
            validate_and_normalize_record_content(&req.record_type, &req.content)?;

        let zone_info = self.resolve_zone(&req.zone).await?;
        ensure_fqdn_in_zone(&fqdn, &zone_info.zone_name)?;

        let existing = self
            .list_records(&zone_info.zone_id, Some(&fqdn), None)
            .await?;

        let rtype_str = req.record_type.as_str();
        if matches!(req.record_type, CloudflareRecordType::CNAME) {
            if let Some(conflict) = existing.iter().find(|r| {
                let t = r.record_type.to_ascii_uppercase();
                t == "A"
                    || t == "AAAA"
                    || (t == "CNAME" && r.id != req.expected_record_id.as_deref().unwrap_or(""))
            }) {
                if !conflict.record_type.eq_ignore_ascii_case("CNAME")
                    || req.expected_record_id.is_some()
                {
                    return Err(CoreError::new(
                        ErrorCode::ResourceConflict,
                        format!(
                            "cannot upsert CNAME for '{fqdn}': conflicting {} record '{}' exists",
                            conflict.record_type, conflict.id
                        ),
                    ));
                }
            }
        } else if matches!(
            req.record_type,
            CloudflareRecordType::A | CloudflareRecordType::AAAA
        ) {
            if let Some(cname) = existing
                .iter()
                .find(|r| r.record_type.eq_ignore_ascii_case("CNAME"))
            {
                return Err(CoreError::new(
                    ErrorCode::ResourceConflict,
                    format!(
                        "cannot upsert {rtype_str} for '{fqdn}': conflicting CNAME record '{}' exists",
                        cname.id
                    ),
                ));
            }
        }

        let same_type: Vec<&CloudflareRecord> = existing
            .iter()
            .filter(|r| r.record_type.eq_ignore_ascii_case(rtype_str))
            .collect();

        if let Some(ref exp_id) = req.expected_record_id {
            let target = same_type
                .iter()
                .find(|r| r.id == *exp_id)
                .ok_or_else(|| {
                    CoreError::new(
                        ErrorCode::ResourceConflict,
                        format!(
                            "expected Cloudflare record '{exp_id}' for '{fqdn}' ({rtype_str}) no longer exists"
                        ),
                    )
                })?;
            if let Some(ref exp_content) = req.expected_content {
                if !contents_equal(&req.record_type, &target.content, exp_content) {
                    return Err(CoreError::new(
                        ErrorCode::ResourceConflict,
                        format!(
                            "external modification detected on record '{}': content differs from expected value",
                            target.id
                        ),
                    ));
                }
            }
            return self
                .update_existing_record(
                    &zone_info.zone_id,
                    &target.id,
                    rtype_str,
                    &fqdn,
                    &normalized_content,
                    req.ttl,
                    proxied,
                )
                .await;
        }

        if let Some(ref exp_content) = req.expected_content {
            let matching: Vec<&&CloudflareRecord> = same_type
                .iter()
                .filter(|r| contents_equal(&req.record_type, &r.content, exp_content))
                .collect();
            if matching.len() != 1 || same_type.len() > 1 {
                return Err(CoreError::new(
                    ErrorCode::ResourceConflict,
                    format!(
                        "external modification or duplicate records detected for '{fqdn}' ({rtype_str})"
                    ),
                ));
            }
            return self
                .update_existing_record(
                    &zone_info.zone_id,
                    &matching[0].id,
                    rtype_str,
                    &fqdn,
                    &normalized_content,
                    req.ttl,
                    proxied,
                )
                .await;
        }

        if same_type.len() > 1 {
            return Err(CoreError::new(
                ErrorCode::ResourceConflict,
                format!(
                    "multiple existing {rtype_str} records ({}) found for '{fqdn}'; refusing ambiguous overwrite",
                    same_type.len()
                ),
            ));
        }

        if let Some(existing_rec) = same_type.first() {
            return self
                .update_existing_record(
                    &zone_info.zone_id,
                    &existing_rec.id,
                    rtype_str,
                    &fqdn,
                    &normalized_content,
                    req.ttl,
                    proxied,
                )
                .await;
        }

        self.create_new_record(
            &zone_info.zone_id,
            rtype_str,
            &fqdn,
            &normalized_content,
            req.ttl,
            proxied,
        )
        .await
    }

    async fn create_new_record(
        &self,
        zone_id: &str,
        record_type: &str,
        fqdn: &str,
        content: &str,
        ttl: i32,
        proxied: bool,
    ) -> CoreResult<CloudflareRecord> {
        let payload = CfWriteRecordBody {
            record_type,
            name: fqdn,
            content,
            ttl,
            proxied,
        };
        let body = serde_json::to_vec(&payload).map_err(|e| {
            CoreError::new(
                ErrorCode::InternalError,
                format!("failed to serialize Cloudflare DNS create payload: {e}"),
            )
        })?;
        let path = format!("/zones/{zone_id}/dns_records");
        let (_, env): (_, CfEnvelope<CloudflareRecord>) =
            self.execute_json(Method::POST, &path, Some(body)).await?;
        let (rec, _) = self.unwrap_envelope(env)?;
        Ok(rec)
    }

    #[allow(clippy::too_many_arguments)]
    async fn update_existing_record(
        &self,
        zone_id: &str,
        record_id: &str,
        record_type: &str,
        fqdn: &str,
        content: &str,
        ttl: i32,
        proxied: bool,
    ) -> CoreResult<CloudflareRecord> {
        let payload = CfWriteRecordBody {
            record_type,
            name: fqdn,
            content,
            ttl,
            proxied,
        };
        let body = serde_json::to_vec(&payload).map_err(|e| {
            CoreError::new(
                ErrorCode::InternalError,
                format!("failed to serialize Cloudflare DNS update payload: {e}"),
            )
        })?;
        let path = format!("/zones/{zone_id}/dns_records/{record_id}");
        let (_, env): (_, CfEnvelope<CloudflareRecord>) =
            self.execute_json(Method::PUT, &path, Some(body)).await?;
        let (rec, _) = self.unwrap_envelope(env)?;
        Ok(rec)
    }

    /// Delete a specific DNS record by ID (`DELETE /client/v4/zones/{zone_id}/dns_records/{record_id}`).
    pub async fn delete_record(&self, zone_id: &str, record_id: &str) -> CoreResult<()> {
        let trimmed_zone = zone_id.trim();
        let trimmed_rec = record_id.trim();
        if trimmed_zone.is_empty() || trimmed_rec.is_empty() {
            return Err(CoreError::new(
                ErrorCode::ValidationError,
                "Cloudflare zone_id and record_id must not be empty",
            ));
        }
        if let Some(ref scoped_id) = self.config.zone_id {
            if trimmed_zone != scoped_id {
                return Err(CoreError::new(
                    ErrorCode::ProviderAccessDenied,
                    "zone_id does not match configured Cloudflare zone scope",
                ));
            }
        }
        let path = format!("/zones/{trimmed_zone}/dns_records/{trimmed_rec}");
        let (_, env): (_, CfEnvelope<serde_json::Value>) =
            self.execute_json(Method::DELETE, &path, None).await?;
        let (_, _) = self.unwrap_envelope(env)?;
        Ok(())
    }

    /// Non-mutating dry-run inspection of a [`DnsUpsertRequest`] against live/mock Cloudflare state.
    pub async fn dry_run_upsert(&self, req: &DnsUpsertRequest) -> CoreResult<CloudflareDryRunPlan> {
        validate_ttl(req.ttl)?;
        let fqdn = normalize_and_validate_fqdn(&req.fqdn, false)?;
        let desired_values = validate_desired_ips(req.record_type, &req.desired_values)?;
        let zone_info = self.resolve_zone(&req.zone).await?;
        ensure_fqdn_in_zone(&fqdn, &zone_info.zone_name)?;

        let existing = self
            .list_records(&zone_info.zone_id, Some(&fqdn), None)
            .await?;
        let rtype_str = core_record_type_str(req.record_type);
        let same_type: Vec<CloudflareRecord> = existing
            .iter()
            .filter(|r| r.record_type.eq_ignore_ascii_case(rtype_str))
            .cloned()
            .collect();
        let current_version = compute_record_set_version(&same_type);
        let existing_ids: Vec<String> = same_type.iter().map(|r| r.id.clone()).collect();

        let (has_conflict, conflict_reason) =
            detect_member_conflict(&existing, &same_type, current_version.as_deref(), req);

        let action = if has_conflict {
            "conflict"
        } else if same_type.is_empty() {
            "create"
        } else if is_record_set_in_sync(&same_type, &desired_values, req.ttl, req.proxied) {
            "noop"
        } else {
            "update"
        };

        Ok(CloudflareDryRunPlan {
            zone_id: zone_info.zone_id,
            zone_name: zone_info.zone_name,
            fqdn,
            record_type: req.record_type,
            action: action.to_string(),
            has_conflict,
            conflict_reason,
            current_version,
            existing_record_ids: existing_ids,
            desired_values,
            proxied: req.proxied,
            ttl: req.ttl,
        })
    }
}

#[async_trait]
impl DnsProvider for CloudflareDnsProvider {
    fn kind(&self) -> DnsProviderKind {
        DnsProviderKind::Cloudflare
    }

    async fn list_zones(&self) -> CoreResult<Vec<DnsZoneInfo>> {
        Self::list_zones(self).await
    }

    async fn query_records(
        &self,
        zone: &str,
        fqdn: &str,
        record_types: &[DnsRecordType],
    ) -> CoreResult<Vec<DnsRemoteRecord>> {
        let normalized_fqdn = normalize_and_validate_fqdn(fqdn, false)?;
        let zone_info = self.resolve_zone(zone).await?;
        ensure_fqdn_in_zone(&normalized_fqdn, &zone_info.zone_name)?;

        let records = self
            .list_records(&zone_info.zone_id, Some(&normalized_fqdn), None)
            .await?;

        let want_a = record_types.is_empty() || record_types.contains(&DnsRecordType::A);
        let want_aaaa = record_types.is_empty() || record_types.contains(&DnsRecordType::AAAA);

        let a_records: Vec<CloudflareRecord> = records
            .iter()
            .filter(|r| r.record_type.eq_ignore_ascii_case("A"))
            .cloned()
            .collect();
        let aaaa_records: Vec<CloudflareRecord> = records
            .iter()
            .filter(|r| r.record_type.eq_ignore_ascii_case("AAAA"))
            .cloned()
            .collect();

        let a_version = compute_record_set_version(&a_records);
        let aaaa_version = compute_record_set_version(&aaaa_records);

        let mut out = Vec::new();
        if want_a {
            for r in a_records {
                out.push(DnsRemoteRecord {
                    provider_record_id: Some(r.id),
                    fqdn: normalize_dns_name(&r.name).unwrap_or(r.name),
                    record_type: DnsRecordType::A,
                    value: r.content,
                    ttl: r.ttl,
                    proxied: Some(r.proxied),
                    version: a_version.clone(),
                });
            }
        }
        if want_aaaa {
            for r in aaaa_records {
                out.push(DnsRemoteRecord {
                    provider_record_id: Some(r.id),
                    fqdn: normalize_dns_name(&r.name).unwrap_or(r.name),
                    record_type: DnsRecordType::AAAA,
                    value: r.content,
                    ttl: r.ttl,
                    proxied: Some(r.proxied),
                    version: aaaa_version.clone(),
                });
            }
        }
        Ok(out)
    }

    async fn upsert_record_members(&self, req: &DnsUpsertRequest) -> CoreResult<DnsSyncResult> {
        validate_ttl(req.ttl)?;
        let fqdn = normalize_and_validate_fqdn(&req.fqdn, false)?;
        let desired_values = validate_desired_ips(req.record_type, &req.desired_values)?;

        let zone_info = self.resolve_zone(&req.zone).await?;
        ensure_fqdn_in_zone(&fqdn, &zone_info.zone_name)?;

        let existing = self
            .list_records(&zone_info.zone_id, Some(&fqdn), None)
            .await?;
        let rtype_str = core_record_type_str(req.record_type);
        let same_type: Vec<CloudflareRecord> = existing
            .iter()
            .filter(|r| r.record_type.eq_ignore_ascii_case(rtype_str))
            .cloned()
            .collect();
        let current_version = compute_record_set_version(&same_type);

        let (has_conflict, conflict_reason) =
            detect_member_conflict(&existing, &same_type, current_version.as_deref(), req);
        if has_conflict {
            return Ok(DnsSyncResult {
                record_type: req.record_type,
                status: DnsSyncState::ConflictExternal,
                provider_record_id: existing
                    .iter()
                    .find(|r| r.record_type.eq_ignore_ascii_case("CNAME"))
                    .or_else(|| same_type.first())
                    .map(|r| r.id.clone()),
                new_version: current_version,
                message: conflict_reason,
            });
        }

        if is_record_set_in_sync(&same_type, &desired_values, req.ttl, req.proxied) {
            return Ok(DnsSyncResult {
                record_type: req.record_type,
                status: DnsSyncState::Synced,
                provider_record_id: same_type.first().map(|r| r.id.clone()),
                new_version: current_version,
                message: Some("record set already in sync".to_string()),
            });
        }

        let cf_rtype = CloudflareRecordType::from(req.record_type);
        let mut final_records = Vec::with_capacity(desired_values.len());
        let mut matched_existing_indices = HashSet::new();
        let mut remaining_desired = Vec::new();

        for val in &desired_values {
            if let Some((idx, rec)) = same_type.iter().enumerate().find(|(idx, r)| {
                !matched_existing_indices.contains(idx)
                    && contents_equal(&cf_rtype, &r.content, val)
            }) {
                matched_existing_indices.insert(idx);
                if rec.ttl != req.ttl || rec.proxied != req.proxied {
                    match self
                        .update_existing_record(
                            &zone_info.zone_id,
                            &rec.id,
                            rtype_str,
                            &fqdn,
                            val,
                            req.ttl,
                            req.proxied,
                        )
                        .await
                    {
                        Ok(updated) => final_records.push(updated),
                        Err(e) if e.code == ErrorCode::ResourceConflict => {
                            return Ok(DnsSyncResult {
                                record_type: req.record_type,
                                status: DnsSyncState::ConflictExternal,
                                provider_record_id: Some(rec.id.clone()),
                                new_version: current_version,
                                message: Some(e.message),
                            });
                        }
                        Err(e) => return Err(e),
                    }
                } else {
                    final_records.push(rec.clone());
                }
            } else {
                remaining_desired.push(val.clone());
            }
        }

        let mut reusable_existing: Vec<&CloudflareRecord> = same_type
            .iter()
            .enumerate()
            .filter(|(idx, _)| !matched_existing_indices.contains(idx))
            .map(|(_, r)| r)
            .collect();

        for val in remaining_desired {
            if let Some(rec) = reusable_existing.pop() {
                match self
                    .update_existing_record(
                        &zone_info.zone_id,
                        &rec.id,
                        rtype_str,
                        &fqdn,
                        &val,
                        req.ttl,
                        req.proxied,
                    )
                    .await
                {
                    Ok(updated) => final_records.push(updated),
                    Err(e) if e.code == ErrorCode::ResourceConflict => {
                        return Ok(DnsSyncResult {
                            record_type: req.record_type,
                            status: DnsSyncState::ConflictExternal,
                            provider_record_id: Some(rec.id.clone()),
                            new_version: current_version,
                            message: Some(e.message),
                        });
                    }
                    Err(e) => return Err(e),
                }
            } else {
                match self
                    .create_new_record(
                        &zone_info.zone_id,
                        rtype_str,
                        &fqdn,
                        &val,
                        req.ttl,
                        req.proxied,
                    )
                    .await
                {
                    Ok(created) => final_records.push(created),
                    Err(e) if e.code == ErrorCode::ResourceConflict => {
                        return Ok(DnsSyncResult {
                            record_type: req.record_type,
                            status: DnsSyncState::ConflictExternal,
                            provider_record_id: None,
                            new_version: current_version,
                            message: Some(e.message),
                        });
                    }
                    Err(e) => return Err(e),
                }
            }
        }

        for extra in reusable_existing {
            self.delete_record(&zone_info.zone_id, &extra.id).await?;
        }

        let new_version = compute_record_set_version(&final_records);
        Ok(DnsSyncResult {
            record_type: req.record_type,
            status: DnsSyncState::Synced,
            provider_record_id: final_records.first().map(|r| r.id.clone()),
            new_version,
            message: Some(format!(
                "synced {} {} record(s) for {}",
                final_records.len(),
                rtype_str,
                fqdn
            )),
        })
    }

    async fn withdraw_record_members(&self, req: &DnsWithdrawRequest) -> CoreResult<DnsSyncResult> {
        let fqdn = normalize_and_validate_fqdn(&req.fqdn, false)?;
        let zone_info = self.resolve_zone(&req.zone).await?;
        ensure_fqdn_in_zone(&fqdn, &zone_info.zone_name)?;

        let rtype_str = core_record_type_str(req.record_type);
        let cf_rtype = CloudflareRecordType::from(req.record_type);
        let same_type = self
            .list_records(&zone_info.zone_id, Some(&fqdn), Some(&cf_rtype))
            .await?;
        let current_version = compute_record_set_version(&same_type);

        if let Some(ref exp_ver) = req.expected_version {
            if current_version.as_deref() != Some(exp_ver.as_str()) {
                return Ok(DnsSyncResult {
                    record_type: req.record_type,
                    status: DnsSyncState::ConflictExternal,
                    provider_record_id: same_type.first().map(|r| r.id.clone()),
                    new_version: current_version,
                    message: Some(
                        "external modification detected before withdraw: expected_version mismatch"
                            .to_string(),
                    ),
                });
            }
        }

        if req.remove_values.is_empty() {
            return Ok(DnsSyncResult {
                record_type: req.record_type,
                status: DnsSyncState::Withdrawn,
                provider_record_id: None,
                new_version: current_version,
                message: Some("no managed values specified for withdrawal".to_string()),
            });
        }

        let mut remaining = Vec::new();
        let mut last_deleted_id = None;
        let mut deleted_count = 0usize;

        for rec in same_type {
            let should_remove = req
                .remove_values
                .iter()
                .any(|v| contents_equal(&cf_rtype, &rec.content, v));
            if should_remove {
                match self.delete_record(&zone_info.zone_id, &rec.id).await {
                    Ok(()) => {
                        last_deleted_id = Some(rec.id);
                        deleted_count += 1;
                    }
                    Err(e) if e.code == ErrorCode::NotFound => {
                        last_deleted_id = Some(rec.id);
                    }
                    Err(e) => return Err(e),
                }
            } else {
                remaining.push(rec);
            }
        }

        let new_version = compute_record_set_version(&remaining);
        Ok(DnsSyncResult {
            record_type: req.record_type,
            status: DnsSyncState::Withdrawn,
            provider_record_id: last_deleted_id,
            new_version,
            message: Some(format!(
                "withdrew {deleted_count} {rtype_str} record(s) for {fqdn}"
            )),
        })
    }

    async fn health_check(&self) -> CoreResult<()> {
        match self.verify_token().await {
            Ok(_) => Ok(()),
            Err(err) if err.code == ErrorCode::NotFound => {
                // Some mock servers (e.g. cp-sim MockCloudflareServer) mount `/client/v4/zones*`
                // without `/client/v4/user/tokens/verify`. Fall back to a read-only zone check.
                let _ = self.list_zones().await?;
                Ok(())
            }
            Err(err) => Err(err),
        }
    }
}

fn normalize_base_origin(raw: &str) -> CoreResult<String> {
    let trimmed = raw.trim().trim_end_matches('/');
    if trimmed.is_empty() {
        return Err(CoreError::new(
            ErrorCode::ValidationError,
            "Cloudflare base URL must not be empty",
        ));
    }
    let without_v4 = trimmed
        .strip_suffix("/client/v4")
        .unwrap_or(trimmed)
        .trim_end_matches('/');
    let parsed = url::Url::parse(without_v4).map_err(|e| {
        CoreError::new(
            ErrorCode::ValidationError,
            format!("invalid Cloudflare base URL: {e}"),
        )
    })?;
    if parsed.host_str().is_none() {
        return Err(CoreError::new(
            ErrorCode::ValidationError,
            "Cloudflare base URL missing host",
        ));
    }
    Ok(without_v4.to_string())
}

/// Normalize a DNS domain name by trimming whitespace, stripping trailing dots, and lowercasing.
pub fn normalize_dns_name(raw: &str) -> CoreResult<String> {
    let trimmed = raw.trim().trim_end_matches('.').to_ascii_lowercase();
    if trimmed.is_empty() {
        return Err(CoreError::new(
            ErrorCode::ValidationError,
            "DNS name must not be empty",
        ));
    }
    if trimmed.len() > 253 {
        return Err(CoreError::new(
            ErrorCode::ValidationError,
            format!("DNS name exceeds 253 characters ({})", trimmed.len()),
        ));
    }
    Ok(trimmed)
}

/// Normalize and validate an FQDN according to RFC 1035/1123 label boundaries.
pub fn normalize_and_validate_fqdn(raw: &str, allow_underscore: bool) -> CoreResult<String> {
    let normalized = normalize_dns_name(raw)?;
    let labels: Vec<&str> = normalized.split('.').collect();
    if labels.is_empty() {
        return Err(CoreError::new(
            ErrorCode::ValidationError,
            "DNS name must have at least one label",
        ));
    }
    for (idx, label) in labels.iter().enumerate() {
        if label.is_empty() || label.len() > 63 {
            return Err(CoreError::new(
                ErrorCode::ValidationError,
                format!("DNS label '{label}' must be between 1 and 63 characters"),
            ));
        }
        if idx == 0 && *label == "*" {
            continue;
        }
        if label.starts_with('-') || label.ends_with('-') {
            return Err(CoreError::new(
                ErrorCode::ValidationError,
                format!("DNS label '{label}' must not start or end with '-'"),
            ));
        }
        for ch in label.chars() {
            let ok = ch.is_ascii_lowercase()
                || ch.is_ascii_digit()
                || ch == '-'
                || (allow_underscore && ch == '_');
            if !ok {
                return Err(CoreError::new(
                    ErrorCode::ValidationError,
                    format!("DNS label '{label}' contains invalid character '{ch}'"),
                ));
            }
        }
    }
    Ok(normalized)
}

fn ensure_fqdn_in_zone(fqdn: &str, zone_name: &str) -> CoreResult<()> {
    if fqdn == zone_name || fqdn.ends_with(&format!(".{zone_name}")) {
        return Ok(());
    }
    Err(CoreError::new(
        ErrorCode::ValidationError,
        format!("FQDN '{fqdn}' does not belong to Cloudflare zone '{zone_name}'"),
    ))
}

fn validate_ttl(ttl: i32) -> CoreResult<()> {
    if ttl == 1 || (60..=86_400).contains(&ttl) {
        return Ok(());
    }
    Err(CoreError::new(
        ErrorCode::ValidationError,
        format!("Cloudflare DNS TTL must be 1 (Auto) or in 60..=86400, got {ttl}"),
    ))
}

fn validate_desired_ips(record_type: DnsRecordType, values: &[String]) -> CoreResult<Vec<String>> {
    if values.is_empty() {
        return Err(CoreError::new(
            ErrorCode::ValidationError,
            "desired_values must not be empty for DNS upsert",
        ));
    }
    let mut out = Vec::with_capacity(values.len());
    let mut seen = HashSet::new();
    let cf_type = CloudflareRecordType::from(record_type);
    for raw in values {
        let canonical = validate_and_normalize_record_content(&cf_type, raw)?;
        if seen.insert(canonical.clone()) {
            out.push(canonical);
        }
    }
    Ok(out)
}

fn validate_and_normalize_record_content(
    record_type: &CloudflareRecordType,
    raw: &str,
) -> CoreResult<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(CoreError::new(
            ErrorCode::ValidationError,
            "DNS record content must not be empty",
        ));
    }
    match record_type {
        CloudflareRecordType::A => {
            let v4: Ipv4Addr = trimmed.parse().map_err(|_| {
                CoreError::new(
                    ErrorCode::ValidationError,
                    format!("invalid IPv4 address for A record: '{trimmed}'"),
                )
            })?;
            Ok(v4.to_string())
        }
        CloudflareRecordType::AAAA => {
            let v6: Ipv6Addr = trimmed.parse().map_err(|_| {
                CoreError::new(
                    ErrorCode::ValidationError,
                    format!("invalid IPv6 address for AAAA record: '{trimmed}'"),
                )
            })?;
            Ok(v6.to_string())
        }
        CloudflareRecordType::CNAME => normalize_and_validate_fqdn(trimmed, false),
        CloudflareRecordType::TXT | CloudflareRecordType::Other(_) => Ok(trimmed.to_string()),
    }
}

fn contents_equal(record_type: &CloudflareRecordType, left: &str, right: &str) -> bool {
    match record_type {
        CloudflareRecordType::A | CloudflareRecordType::AAAA => {
            match (
                left.trim().parse::<IpAddr>(),
                right.trim().parse::<IpAddr>(),
            ) {
                (Ok(a), Ok(b)) => a == b,
                _ => left.trim() == right.trim(),
            }
        }
        CloudflareRecordType::CNAME => left
            .trim()
            .trim_end_matches('.')
            .eq_ignore_ascii_case(right.trim().trim_end_matches('.')),
        CloudflareRecordType::TXT | CloudflareRecordType::Other(_) => left.trim() == right.trim(),
    }
}

fn detect_member_conflict(
    all_for_fqdn: &[CloudflareRecord],
    same_type: &[CloudflareRecord],
    current_version: Option<&str>,
    req: &DnsUpsertRequest,
) -> (bool, Option<String>) {
    if let Some(cname) = all_for_fqdn
        .iter()
        .find(|r| r.record_type.eq_ignore_ascii_case("CNAME"))
    {
        return (
            true,
            Some(format!(
                "CNAME conflict at '{}': existing CNAME record '{}' points to '{}'",
                req.fqdn, cname.id, cname.content
            )),
        );
    }

    if let Some(ref expected) = req.expected_version {
        if current_version != Some(expected.as_str()) {
            return (
                true,
                Some(format!(
                    "expected_version mismatch for '{}' ({}): expected '{expected}', remote is '{}'",
                    req.fqdn,
                    core_record_type_str(req.record_type),
                    current_version.unwrap_or("none")
                )),
            );
        }
    }

    if req.desired_values.len() == 1 && same_type.len() > 1 {
        return (
            true,
            Some(format!(
                "duplicate {} records ({}) detected at '{}' requiring conflict resolution",
                core_record_type_str(req.record_type),
                same_type.len(),
                req.fqdn
            )),
        );
    }

    (false, None)
}

fn is_record_set_in_sync(
    same_type: &[CloudflareRecord],
    desired_values: &[String],
    ttl: i32,
    proxied: bool,
) -> bool {
    if same_type.len() != desired_values.len() {
        return false;
    }
    let desired_set: BTreeMap<String, ()> =
        desired_values.iter().map(|v| (v.clone(), ())).collect();
    let mut seen = HashSet::new();
    for rec in same_type {
        if rec.ttl != ttl || rec.proxied != proxied {
            return false;
        }
        let canonical = rec
            .content
            .trim()
            .parse::<IpAddr>()
            .map_or_else(|_| rec.content.trim().to_string(), |ip| ip.to_string());
        if !desired_set.contains_key(&canonical) || !seen.insert(canonical) {
            return false;
        }
    }
    true
}

/// Compute a deterministic content-based version fingerprint for a Cloudflare record set.
#[must_use]
pub fn compute_record_set_version(records: &[CloudflareRecord]) -> Option<String> {
    if records.is_empty() {
        return None;
    }
    let mut canonical_rows: Vec<(String, String, String, String, i32, bool)> = records
        .iter()
        .map(|r| {
            let norm_content = r
                .content
                .trim()
                .parse::<IpAddr>()
                .map_or_else(|_| r.content.trim().to_string(), |ip| ip.to_string());
            (
                r.id.clone(),
                r.record_type.to_ascii_uppercase(),
                r.name.trim().trim_end_matches('.').to_ascii_lowercase(),
                norm_content,
                r.ttl,
                r.proxied,
            )
        })
        .collect();
    canonical_rows.sort();

    let mut hasher = Sha256::new();
    for (id, rtype, name, content, ttl, proxied) in canonical_rows {
        hasher.update(id.as_bytes());
        hasher.update(b"|");
        hasher.update(rtype.as_bytes());
        hasher.update(b"|");
        hasher.update(name.as_bytes());
        hasher.update(b"|");
        hasher.update(content.as_bytes());
        hasher.update(b"|");
        hasher.update(ttl.to_string().as_bytes());
        hasher.update(b"|");
        hasher.update(if proxied { b"1" } else { b"0" });
        hasher.update(b"\n");
    }
    let digest = hex::encode(hasher.finalize());
    Some(format!("cf-v1:{}", &digest[..16]))
}

const fn core_record_type_str(rt: DnsRecordType) -> &'static str {
    match rt {
        DnsRecordType::A => "A",
        DnsRecordType::AAAA => "AAAA",
    }
}

/// Parse HTTP `Retry-After` header (integer seconds or RFC 2822 HTTP-date).
#[must_use]
pub fn parse_retry_after_header(headers: &HeaderMap) -> Option<u64> {
    let raw = headers.get(RETRY_AFTER)?.to_str().ok()?.trim();
    if raw.is_empty() {
        return None;
    }
    if let Ok(secs) = raw.parse::<u64>() {
        return Some(secs);
    }
    if let Ok(dt) = DateTime::parse_from_rfc2822(raw) {
        let delta = (dt.with_timezone(&Utc) - Utc::now()).num_seconds();
        return Some(delta.max(1) as u64);
    }
    None
}

const fn is_cloudflare_auth_error(code: Option<i64>) -> bool {
    matches!(code, Some(6003 | 9109 | 10000 | 10001))
}

fn is_cloudflare_conflict_error(code: Option<i64>, message: Option<&str>) -> bool {
    if matches!(code, Some(81053 | 81057 | 81058)) {
        return true;
    }
    message.is_some_and(|m| {
        let lower = m.to_ascii_lowercase();
        lower.contains("already exists") || lower.contains("conflict")
    })
}

fn urlencoding_param(raw: &str) -> String {
    url::form_urlencoded::byte_serialize(raw.as_bytes()).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unit_fqdn_normalization_and_validation() {
        assert_eq!(
            normalize_and_validate_fqdn("Web01.Sub.Example.COM.", false).expect("valid"),
            "web01.sub.example.com"
        );
        assert!(normalize_and_validate_fqdn("*.example.com", false).is_ok());
        assert!(normalize_and_validate_fqdn("_acme.example.com", false).is_err());
        assert!(normalize_and_validate_fqdn("_acme.example.com", true).is_ok());
        let too_long_label = format!("{}.example.com", "a".repeat(64));
        assert!(normalize_and_validate_fqdn(&too_long_label, false).is_err());
        let too_long_fqdn = format!(
            "{}.{}.{}.{}.com",
            "a".repeat(60),
            "b".repeat(60),
            "c".repeat(60),
            "d".repeat(70)
        );
        assert!(normalize_and_validate_fqdn(&too_long_fqdn, false).is_err());
    }

    #[test]
    fn unit_debug_and_error_never_leak_token() {
        let secret = "cf_secret_token_987654321_xyz";
        let cfg = CloudflareDnsConfig::new(secret)
            .with_zone_id("zone-123")
            .with_base_url("https://api.cloudflare.com/client/v4/");
        assert!(!cfg.default_proxied);
        let cfg_dbg = format!("{cfg:?}");
        assert!(!cfg_dbg.contains(secret));
        assert!(cfg_dbg.contains("[REDACTED]"));

        let provider = CloudflareDnsProvider::new(cfg).expect("provider");
        assert_eq!(provider.normalized_base_url(), "https://api.cloudflare.com");
        let prov_dbg = format!("{provider:?}");
        assert!(!prov_dbg.contains(secret));

        let raw_err = CoreError::new(
            ErrorCode::Unauthorized,
            format!("upstream rejected Authorization: Bearer {secret} and raw {secret}"),
        );
        let sanitized = provider.sanitize_error(raw_err);
        assert!(!sanitized.message.contains(secret));
        assert!(sanitized.message.contains("[REDACTED]"));
    }

    #[test]
    fn unit_parse_retry_after_header_supports_seconds() {
        let mut headers = HeaderMap::new();
        headers.insert(RETRY_AFTER, HeaderValue::from_static("17"));
        assert_eq!(parse_retry_after_header(&headers), Some(17));
    }

    #[test]
    fn unit_compute_record_set_version_is_order_independent() {
        let r1 = CloudflareRecord {
            id: "rec-1".to_string(),
            zone_id: "z1".to_string(),
            zone_name: "example.test".to_string(),
            name: "a.example.test".to_string(),
            record_type: "A".to_string(),
            content: "198.51.100.1".to_string(),
            ttl: 120,
            proxied: false,
        };
        let r2 = CloudflareRecord {
            id: "rec-2".to_string(),
            zone_id: "z1".to_string(),
            zone_name: "example.test".to_string(),
            name: "a.example.test".to_string(),
            record_type: "A".to_string(),
            content: "198.51.100.2".to_string(),
            ttl: 120,
            proxied: false,
        };
        let v_ab = compute_record_set_version(&[r1.clone(), r2.clone()]);
        let v_ba = compute_record_set_version(&[r2, r1]);
        assert_eq!(v_ab, v_ba);
        assert!(v_ab.is_some());
        assert_eq!(compute_record_set_version(&[]), None);
    }
}
