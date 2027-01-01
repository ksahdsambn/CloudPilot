//! Task D14: Tencent Cloud DNSPod (`TC3-HMAC-SHA256` & `login_token`) DNS adapter (`DNS-01`).

use crate::egress::validator::{
    PinnedClientConfig, PolicyEgressValidator, RedirectPolicy, ValidatedRequestOptions,
};
use async_trait::async_trait;
use chrono::{DateTime, Utc};
use cp_core::{
    Clock, CoreError, CoreResult, DnsProvider, DnsProviderKind, DnsRecordType, DnsRemoteRecord,
    DnsSyncResult, DnsSyncState, DnsUpsertRequest, DnsWithdrawRequest, DnsZoneInfo, EgressPurpose,
    EgressValidator, ErrorCode, ValidatedEgressTarget,
};
use hmac::{Hmac, KeyInit, Mac};
use reqwest::header::{HeaderMap, HeaderName, HeaderValue, CONTENT_TYPE, HOST};
use reqwest::Method;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use std::fmt;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::sync::Arc;
use url::{form_urlencoded, Url};
use zeroize::Zeroizing;

type HmacSha256 = Hmac<Sha256>;

/// Default Tencent Cloud DNSPod TC3 API endpoint.
pub const DEFAULT_DNSPOD_TC3_ENDPOINT: &str = "https://dnspod.tencentcloudapi.com";
/// Default legacy DNSPod Token API endpoint.
pub const DEFAULT_DNSPOD_TOKEN_ENDPOINT: &str = "https://dnsapi.cn";
/// Tencent Cloud TC3 service identifier for DNSPod.
pub const DNSPOD_TC3_SERVICE: &str = "dnspod";
/// Tencent Cloud DNSPod API version.
pub const DNSPOD_TC3_VERSION: &str = "2021-03-23";
/// Tencent Cloud TC3 signing algorithm identifier.
pub const DNSPOD_TC3_ALGORITHM: &str = "TC3-HMAC-SHA256";
/// Default DNSPod record line.
pub const DEFAULT_DNSPOD_RECORD_LINE: &str = "默认";

const MAX_RESPONSE_BYTES: usize = 1024 * 1024;
const MAX_PAGINATION_PAGES: usize = 100;
const PAGE_LIMIT: usize = 100;

#[derive(Clone, Debug)]
pub struct DnspodDnsModuleMarker;

impl DnspodDnsModuleMarker {
    #[must_use]
    pub const fn task_id() -> &'static str {
        "D14"
    }
}

pub fn _check_core_dep(_kind: DnsProviderKind) {}

/// Authentication credentials for Tencent Cloud DNSPod.
#[derive(Clone)]
pub enum DnspodAuth {
    /// Tencent Cloud API v3 (`TC3-HMAC-SHA256`) using `SecretId` and `SecretKey`.
    Tc3 {
        secret_id: String,
        secret_key: Zeroizing<String>,
        region: Option<String>,
    },
    /// Legacy DNSPod API token (`login_token = "<id>,<token>"`).
    LoginToken { login_token: Zeroizing<String> },
}

impl fmt::Debug for DnspodAuth {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Tc3 { region, .. } => f
                .debug_struct("DnspodAuth::Tc3")
                .field("secret_id", &"[REDACTED]")
                .field("secret_key", &"[REDACTED]")
                .field("region", region)
                .finish(),
            Self::LoginToken { .. } => f
                .debug_struct("DnspodAuth::LoginToken")
                .field("login_token", &"[REDACTED]")
                .finish(),
        }
    }
}

impl DnspodAuth {
    #[must_use]
    pub fn tc3(secret_id: impl Into<String>, secret_key: impl Into<String>) -> Self {
        Self::Tc3 {
            secret_id: secret_id.into(),
            secret_key: Zeroizing::new(secret_key.into()),
            region: None,
        }
    }

    #[must_use]
    pub fn login_token(login_token: impl Into<String>) -> Self {
        Self::LoginToken {
            login_token: Zeroizing::new(login_token.into()),
        }
    }

    #[must_use]
    pub fn login_token_pair(token_id: impl AsRef<str>, token_key: impl AsRef<str>) -> Self {
        Self::LoginToken {
            login_token: Zeroizing::new(format!("{},{}", token_id.as_ref(), token_key.as_ref())),
        }
    }

    pub fn validate(&self) -> CoreResult<()> {
        match self {
            Self::Tc3 {
                secret_id,
                secret_key,
                ..
            } => {
                if secret_id.trim().is_empty() || secret_key.trim().is_empty() {
                    return Err(CoreError::new(
                        ErrorCode::ValidationError,
                        "DNSPod TC3 secret_id and secret_key must not be empty",
                    ));
                }
                if contains_control_chars(secret_id) || contains_control_chars(secret_key) {
                    return Err(CoreError::new(
                        ErrorCode::ValidationError,
                        "DNSPod TC3 credentials contain invalid control characters",
                    ));
                }
                Ok(())
            }
            Self::LoginToken { login_token } => {
                let trimmed = login_token.trim();
                let Some((id, token)) = trimmed.split_once(',') else {
                    return Err(CoreError::new(
                        ErrorCode::ValidationError,
                        "DNSPod login_token must be formatted as '<id>,<token>'",
                    ));
                };
                if id.trim().is_empty() || token.trim().is_empty() {
                    return Err(CoreError::new(
                        ErrorCode::ValidationError,
                        "DNSPod login_token id and token must not be empty",
                    ));
                }
                if contains_control_chars(trimmed) {
                    return Err(CoreError::new(
                        ErrorCode::ValidationError,
                        "DNSPod login_token contains invalid control characters",
                    ));
                }
                Ok(())
            }
        }
    }

    fn contains_secret_in(&self, text: &str) -> bool {
        match self {
            Self::Tc3 {
                secret_id,
                secret_key,
                ..
            } => {
                (!secret_key.is_empty() && text.contains(secret_key.as_str()))
                    || (!secret_id.is_empty() && text.contains(secret_id.as_str()))
            }
            Self::LoginToken { login_token } => {
                if !login_token.is_empty() && text.contains(login_token.as_str()) {
                    return true;
                }
                if let Some((_, tok)) = login_token.split_once(',') {
                    if !tok.is_empty() && text.contains(tok) {
                        return true;
                    }
                }
                false
            }
        }
    }

    fn scrub_secrets(&self, raw: &str) -> String {
        let mut out = raw.to_string();
        match self {
            Self::Tc3 {
                secret_id,
                secret_key,
                ..
            } => {
                if !secret_key.is_empty() {
                    out = out.replace(secret_key.as_str(), "[REDACTED]");
                }
                if !secret_id.is_empty() {
                    out = out.replace(secret_id.as_str(), "[REDACTED]");
                }
            }
            Self::LoginToken { login_token } => {
                if !login_token.is_empty() {
                    out = out.replace(login_token.as_str(), "[REDACTED]");
                }
                if let Some((id, tok)) = login_token.split_once(',') {
                    if !tok.is_empty() {
                        out = out.replace(tok, "[REDACTED]");
                    }
                    if !id.is_empty() && id.len() >= 4 {
                        out = out.replace(id, "[REDACTED]");
                    }
                }
            }
        }
        out
    }
}

/// Configuration for [`DnspodDnsProvider`].
#[derive(Clone)]
pub struct DnspodConfig {
    pub auth: DnspodAuth,
    pub endpoint_url: String,
    pub record_line: String,
    pub egress_validator: Arc<PolicyEgressValidator>,
    pub request_options: ValidatedRequestOptions,
    pub clock: Option<Arc<dyn Clock>>,
}

impl fmt::Debug for DnspodConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DnspodConfig")
            .field("auth", &self.auth)
            .field("endpoint_url", &self.endpoint_url)
            .field("record_line", &self.record_line)
            .field("has_custom_clock", &self.clock.is_some())
            .finish_non_exhaustive()
    }
}

impl DnspodConfig {
    #[must_use]
    pub fn tc3(secret_id: impl Into<String>, secret_key: impl Into<String>) -> Self {
        Self {
            auth: DnspodAuth::tc3(secret_id, secret_key),
            endpoint_url: DEFAULT_DNSPOD_TC3_ENDPOINT.to_string(),
            record_line: DEFAULT_DNSPOD_RECORD_LINE.to_string(),
            egress_validator: Arc::new(PolicyEgressValidator::default()),
            request_options: ValidatedRequestOptions {
                client: PinnedClientConfig::default(),
                redirect_policy: RedirectPolicy::BlockAll,
            },
            clock: None,
        }
    }

    #[must_use]
    pub fn login_token(login_token: impl Into<String>) -> Self {
        Self {
            auth: DnspodAuth::login_token(login_token),
            endpoint_url: DEFAULT_DNSPOD_TOKEN_ENDPOINT.to_string(),
            record_line: DEFAULT_DNSPOD_RECORD_LINE.to_string(),
            egress_validator: Arc::new(PolicyEgressValidator::default()),
            request_options: ValidatedRequestOptions {
                client: PinnedClientConfig::default(),
                redirect_policy: RedirectPolicy::BlockAll,
            },
            clock: None,
        }
    }

    #[must_use]
    pub fn with_endpoint_url(mut self, endpoint_url: impl Into<String>) -> Self {
        self.endpoint_url = endpoint_url.into();
        self
    }

    #[must_use]
    pub fn with_region(mut self, region: Option<String>) -> Self {
        if let DnspodAuth::Tc3 {
            region: ref mut r, ..
        } = self.auth
        {
            *r = region;
        }
        self
    }

    #[must_use]
    pub fn with_record_line(mut self, record_line: impl Into<String>) -> Self {
        self.record_line = record_line.into();
        self
    }

    #[must_use]
    pub fn with_egress_validator(mut self, validator: Arc<PolicyEgressValidator>) -> Self {
        self.egress_validator = validator;
        self
    }

    #[must_use]
    pub fn with_request_options(mut self, options: ValidatedRequestOptions) -> Self {
        self.request_options = options;
        self
    }

    #[must_use]
    pub fn with_clock(mut self, clock: Arc<dyn Clock>) -> Self {
        self.clock = Some(clock);
        self
    }

    pub fn validate(&self) -> CoreResult<()> {
        self.auth.validate()?;
        if self.record_line.trim().is_empty() {
            return Err(CoreError::new(
                ErrorCode::ValidationError,
                "DNSPod record_line must not be empty",
            ));
        }
        let parsed = Url::parse(self.endpoint_url.trim()).map_err(|e| {
            CoreError::new(
                ErrorCode::ValidationError,
                format!("invalid DNSPod endpoint URL: {e}"),
            )
        })?;
        if !parsed.username().is_empty() || parsed.password().is_some() {
            return Err(CoreError::new(
                ErrorCode::EgressBlocked,
                "DNSPod endpoint URL must not contain embedded credentials",
            ));
        }
        if parsed.host_str().is_none() {
            return Err(CoreError::new(
                ErrorCode::ValidationError,
                "DNSPod endpoint URL must contain a valid host",
            ));
        }
        Ok(())
    }
}

/// Signed Tencent Cloud TC3-HMAC-SHA256 headers and canonical signing artifacts.
#[derive(Clone)]
pub struct Tc3SignedHeaders {
    pub authorization: String,
    pub content_type: String,
    pub host: String,
    pub x_tc_action: String,
    pub x_tc_timestamp: String,
    pub x_tc_version: String,
    pub x_tc_region: Option<String>,
    pub canonical_request: String,
    pub string_to_sign: String,
    pub signature: String,
}

impl fmt::Debug for Tc3SignedHeaders {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Tc3SignedHeaders")
            .field("authorization", &"[REDACTED]")
            .field("content_type", &self.content_type)
            .field("host", &self.host)
            .field("x_tc_action", &self.x_tc_action)
            .field("x_tc_timestamp", &self.x_tc_timestamp)
            .field("x_tc_version", &self.x_tc_version)
            .field("x_tc_region", &self.x_tc_region)
            .finish()
    }
}

impl Tc3SignedHeaders {
    pub fn to_header_map(&self) -> CoreResult<HeaderMap> {
        let mut headers = HeaderMap::new();
        headers.insert(
            CONTENT_TYPE,
            HeaderValue::from_str(&self.content_type).map_err(|_| {
                CoreError::new(ErrorCode::ValidationError, "invalid Content-Type header")
            })?,
        );
        headers.insert(
            HOST,
            HeaderValue::from_str(&self.host)
                .map_err(|_| CoreError::new(ErrorCode::ValidationError, "invalid Host header"))?,
        );
        headers.insert(
            HeaderName::from_static("authorization"),
            HeaderValue::from_str(&self.authorization).map_err(|_| {
                CoreError::new(ErrorCode::ValidationError, "invalid Authorization header")
            })?,
        );
        headers.insert(
            HeaderName::from_static("x-tc-action"),
            HeaderValue::from_str(&self.x_tc_action).map_err(|_| {
                CoreError::new(ErrorCode::ValidationError, "invalid X-TC-Action header")
            })?,
        );
        headers.insert(
            HeaderName::from_static("x-tc-timestamp"),
            HeaderValue::from_str(&self.x_tc_timestamp).map_err(|_| {
                CoreError::new(ErrorCode::ValidationError, "invalid X-TC-Timestamp header")
            })?,
        );
        headers.insert(
            HeaderName::from_static("x-tc-version"),
            HeaderValue::from_str(&self.x_tc_version).map_err(|_| {
                CoreError::new(ErrorCode::ValidationError, "invalid X-TC-Version header")
            })?,
        );
        if let Some(ref region) = self.x_tc_region {
            if !region.trim().is_empty() {
                headers.insert(
                    HeaderName::from_static("x-tc-region"),
                    HeaderValue::from_str(region.trim()).map_err(|_| {
                        CoreError::new(ErrorCode::ValidationError, "invalid X-TC-Region header")
                    })?,
                );
            }
        }
        Ok(headers)
    }
}

/// Compute Tencent Cloud `TC3-HMAC-SHA256` signature and headers for a DNSPod JSON POST call.
pub fn sign_tc3_request(
    secret_id: &str,
    secret_key: &str,
    endpoint_url: &str,
    action: &str,
    timestamp_utc: DateTime<Utc>,
    region: Option<&str>,
    payload_bytes: &[u8],
) -> CoreResult<Tc3SignedHeaders> {
    if secret_id.trim().is_empty() || secret_key.trim().is_empty() {
        return Err(CoreError::new(
            ErrorCode::ValidationError,
            "TC3 secret_id and secret_key must not be empty",
        ));
    }
    if action.trim().is_empty() {
        return Err(CoreError::new(
            ErrorCode::ValidationError,
            "TC3 action must not be empty",
        ));
    }

    let url = Url::parse(endpoint_url.trim()).map_err(|e| {
        CoreError::new(
            ErrorCode::ValidationError,
            format!("invalid TC3 endpoint URL: {e}"),
        )
    })?;
    let host_only = url.host_str().ok_or_else(|| {
        CoreError::new(ErrorCode::ValidationError, "TC3 endpoint URL missing host")
    })?;
    let host_header = match url.port() {
        Some(port) => format!("{host_only}:{port}"),
        None => host_only.to_string(),
    };

    let content_type = "application/json; charset=utf-8";
    let canonical_uri = if url.path().is_empty() {
        "/"
    } else {
        url.path()
    };
    let canonical_query = url.query().unwrap_or("");
    let action_lower = action.trim().to_ascii_lowercase();
    let host_lower = host_header.to_ascii_lowercase();
    let signed_headers = "content-type;host;x-tc-action";
    let canonical_headers =
        format!("content-type:{content_type}\nhost:{host_lower}\nx-tc-action:{action_lower}\n");

    let hashed_payload = hex::encode(Sha256::digest(payload_bytes));
    let canonical_request = format!(
        "POST\n{canonical_uri}\n{canonical_query}\n{canonical_headers}\n{signed_headers}\n{hashed_payload}"
    );

    let timestamp_secs = timestamp_utc.timestamp();
    let timestamp_str = timestamp_secs.to_string();
    let date_str = timestamp_utc.format("%Y-%m-%d").to_string();
    let credential_scope = format!("{date_str}/{DNSPOD_TC3_SERVICE}/tc3_request");
    let hashed_canonical_request = hex::encode(Sha256::digest(canonical_request.as_bytes()));
    let string_to_sign = format!(
        "{DNSPOD_TC3_ALGORITHM}\n{timestamp_str}\n{credential_scope}\n{hashed_canonical_request}"
    );

    let initial_key = format!("TC3{secret_key}");
    let secret_date = hmac_sha256_raw(initial_key.as_bytes(), date_str.as_bytes())?;
    let secret_service = hmac_sha256_raw(&secret_date, DNSPOD_TC3_SERVICE.as_bytes())?;
    let secret_signing = hmac_sha256_raw(&secret_service, b"tc3_request")?;
    let signature_bytes = hmac_sha256_raw(&secret_signing, string_to_sign.as_bytes())?;
    let signature = hex::encode(signature_bytes);

    let authorization = format!(
        "{DNSPOD_TC3_ALGORITHM} Credential={secret_id}/{credential_scope}, SignedHeaders={signed_headers}, Signature={signature}"
    );

    Ok(Tc3SignedHeaders {
        authorization,
        content_type: content_type.to_string(),
        host: host_header,
        x_tc_action: action.trim().to_string(),
        x_tc_timestamp: timestamp_str,
        x_tc_version: DNSPOD_TC3_VERSION.to_string(),
        x_tc_region: region.map(ToString::to_string),
        canonical_request,
        string_to_sign,
        signature,
    })
}

fn hmac_sha256_raw(key: &[u8], data: &[u8]) -> CoreResult<Vec<u8>> {
    let mut mac = HmacSha256::new_from_slice(key).map_err(|_| {
        CoreError::new(
            ErrorCode::EncryptionError,
            "failed to initialize HMAC-SHA256 signer",
        )
    })?;
    mac.update(data);
    Ok(mac.finalize().into_bytes().to_vec())
}

/// High-level Tencent Cloud / DNSPod upstream error classification.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum DnspodErrorClass {
    Throttled,
    AuthFailure,
    InvalidParameter,
    NotFound,
    QuotaExceeded,
    UpstreamTimeout,
    UpstreamError,
}

#[must_use]
pub fn classify_tencent_error_kind(code: &str) -> DnspodErrorClass {
    let trimmed = code.trim();
    if trimmed == "RequestLimitExceeded"
        || trimmed.starts_with("RequestLimitExceeded.")
        || trimmed == "51"
        || trimmed == "10004"
    {
        return DnspodErrorClass::Throttled;
    }
    if trimmed == "AuthFailure"
        || trimmed.starts_with("AuthFailure.")
        || trimmed == "UnauthorizedOperation"
        || trimmed.starts_with("UnauthorizedOperation.")
        || matches!(trimmed, "-1" | "-2" | "-4" | "10002" | "10003")
    {
        return DnspodErrorClass::AuthFailure;
    }
    if trimmed == "InvalidParameter"
        || trimmed.starts_with("InvalidParameter.")
        || trimmed == "InvalidParameterValue"
        || trimmed.starts_with("InvalidParameterValue.")
        || trimmed == "MissingParameter"
        || trimmed.starts_with("MissingParameter.")
        || trimmed == "UnsupportedOperation"
    {
        return DnspodErrorClass::InvalidParameter;
    }
    if trimmed == "ResourceNotFound" || trimmed.starts_with("ResourceNotFound.") {
        return DnspodErrorClass::NotFound;
    }
    if trimmed == "ResourceInsufficient"
        || trimmed.starts_with("ResourceInsufficient.")
        || trimmed == "LimitExceeded"
        || trimmed.starts_with("LimitExceeded.")
    {
        return DnspodErrorClass::QuotaExceeded;
    }
    if trimmed == "InternalError" || trimmed.starts_with("InternalError.") {
        return DnspodErrorClass::UpstreamError;
    }
    DnspodErrorClass::UpstreamError
}

/// Classify a Tencent Cloud DNSPod error code into a [`CoreError`] without leaking credentials.
#[must_use]
pub fn classify_tencent_error(code: &str, message: &str, request_id: Option<&str>) -> CoreError {
    let clean_code = code.trim();
    let clean_msg = message.trim();
    let class = classify_tencent_error_kind(clean_code);

    let (error_code, retryable, prefix) = match class {
        DnspodErrorClass::Throttled => (
            ErrorCode::ProviderThrottled,
            true,
            "DNSPod rate limit exceeded",
        ),
        DnspodErrorClass::AuthFailure => (
            ErrorCode::ProviderAccessDenied,
            false,
            "DNSPod authentication or authorization failed",
        ),
        DnspodErrorClass::InvalidParameter => (
            ErrorCode::ValidationError,
            false,
            "DNSPod rejected invalid parameter",
        ),
        DnspodErrorClass::NotFound => (ErrorCode::NotFound, false, "DNSPod resource not found"),
        DnspodErrorClass::QuotaExceeded => (
            ErrorCode::QuotaExceeded,
            false,
            "DNSPod account quota exceeded",
        ),
        DnspodErrorClass::UpstreamTimeout => (
            ErrorCode::ProviderTimeout,
            true,
            "DNSPod upstream request timed out",
        ),
        DnspodErrorClass::UpstreamError => {
            (ErrorCode::InternalError, true, "DNSPod upstream API error")
        }
    };

    let detail_msg = if clean_msg.is_empty() {
        format!("{prefix} ({clean_code})")
    } else {
        format!("{prefix} ({clean_code}): {clean_msg}")
    };

    let mut err = CoreError::new(error_code, detail_msg);
    err.retryable = retryable;
    if let Some(req_id) = request_id.filter(|s| !s.trim().is_empty()) {
        err = err.with_aws_request_id(req_id.trim());
    }
    err
}

/// Normalize a DNS zone or FQDN (trim, strip trailing dot, lowercase ASCII, validate labels).
pub fn normalize_dns_name(raw: &str) -> CoreResult<String> {
    let trimmed = raw.trim().trim_end_matches('.').to_ascii_lowercase();
    if trimmed.is_empty() || trimmed.len() > 253 {
        return Err(CoreError::new(
            ErrorCode::ValidationError,
            "DNS name must be between 1 and 253 characters",
        ));
    }
    let labels: Vec<&str> = trimmed.split('.').collect();
    for (idx, label) in labels.iter().enumerate() {
        if label.is_empty() || label.len() > 63 {
            return Err(CoreError::new(
                ErrorCode::ValidationError,
                format!("invalid DNS label length in '{trimmed}'"),
            ));
        }
        if *label == "*" && idx == 0 {
            continue;
        }
        if label.starts_with('-') || label.ends_with('-') {
            return Err(CoreError::new(
                ErrorCode::ValidationError,
                format!("DNS label must not start or end with '-' in '{trimmed}'"),
            ));
        }
        if !label
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
        {
            return Err(CoreError::new(
                ErrorCode::ValidationError,
                format!("DNS label contains invalid characters in '{trimmed}'"),
            ));
        }
    }
    Ok(trimmed)
}

/// Convert an authorized `zone` and target `fqdn` to a DNSPod `SubDomain` (`"@"` for zone apex).
pub fn fqdn_to_subdomain(zone: &str, fqdn: &str) -> CoreResult<String> {
    let norm_zone = normalize_dns_name(zone)?;
    let norm_fqdn = normalize_dns_name(fqdn)?;

    if norm_fqdn == norm_zone {
        return Ok("@".to_string());
    }

    let suffix = format!(".{norm_zone}");
    if let Some(sub) = norm_fqdn.strip_suffix(&suffix) {
        if sub.is_empty() {
            return Err(CoreError::new(
                ErrorCode::ValidationError,
                "subdomain label must not be empty",
            ));
        }
        Ok(sub.to_string())
    } else {
        Err(CoreError::new(
            ErrorCode::ValidationError,
            format!("FQDN '{norm_fqdn}' is outside authorized zone '{norm_zone}'"),
        ))
    }
}

/// Convert a DNSPod `SubDomain` (`"@"` or relative label) and `zone` into a canonical FQDN.
pub fn subdomain_to_fqdn(zone: &str, sub_domain: &str) -> CoreResult<String> {
    let norm_zone = normalize_dns_name(zone)?;
    let sub = sub_domain.trim().trim_end_matches('.').to_ascii_lowercase();
    if sub.is_empty() || sub == "@" {
        return Ok(norm_zone);
    }
    if sub == norm_zone || sub.ends_with(&format!(".{norm_zone}")) {
        return normalize_dns_name(&sub);
    }
    normalize_dns_name(&format!("{sub}.{norm_zone}"))
}

fn contains_control_chars(s: &str) -> bool {
    s.bytes().any(|b| b < 0x20 || b == 0x7f)
}

fn validate_record_value(record_type: DnsRecordType, raw_value: &str) -> CoreResult<String> {
    let trimmed = raw_value.trim();
    match record_type {
        DnsRecordType::A => {
            let ip: Ipv4Addr = trimmed.parse().map_err(|_| {
                CoreError::new(
                    ErrorCode::ValidationError,
                    format!("invalid IPv4 address '{trimmed}' for A record"),
                )
            })?;
            Ok(ip.to_string())
        }
        DnsRecordType::AAAA => {
            let ip: Ipv6Addr = trimmed.parse().map_err(|_| {
                CoreError::new(
                    ErrorCode::ValidationError,
                    format!("invalid IPv6 address '{trimmed}' for AAAA record"),
                )
            })?;
            Ok(ip.to_string())
        }
    }
}

fn canonicalize_existing_value(record_type: DnsRecordType, raw_value: &str) -> String {
    match record_type {
        DnsRecordType::A => raw_value
            .trim()
            .parse::<Ipv4Addr>()
            .map_or_else(|_| raw_value.trim().to_string(), |ip| ip.to_string()),
        DnsRecordType::AAAA => raw_value
            .trim()
            .parse::<Ipv6Addr>()
            .map_or_else(|_| raw_value.trim().to_string(), |ip| ip.to_string()),
    }
}

const fn record_type_str(record_type: DnsRecordType) -> &'static str {
    match record_type {
        DnsRecordType::A => "A",
        DnsRecordType::AAAA => "AAAA",
    }
}

#[derive(Clone, Debug)]
struct ParsedDnspodRecord {
    record_id: String,
    record_id_num: u64,
    sub_domain: String,
    raw_type: String,
    value: String,
    ttl: i32,
}

fn compute_recordset_version(records: &[ParsedDnspodRecord]) -> Option<String> {
    if records.is_empty() {
        return None;
    }
    let mut parts: Vec<String> = records
        .iter()
        .map(|r| format!("{}:{}:{}:{}", r.record_id, r.raw_type, r.value, r.ttl))
        .collect();
    parts.sort();
    let joined = parts.join("|");
    let digest = hex::encode(Sha256::digest(joined.as_bytes()));
    Some(format!("dnspod-v1-{}", &digest[..16]))
}

/// Tencent Cloud DNSPod `DnsProvider` adapter supporting both `TC3-HMAC-SHA256` and `login_token`.
#[derive(Clone)]
pub struct DnspodDnsProvider {
    config: DnspodConfig,
}

impl fmt::Debug for DnspodDnsProvider {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DnspodDnsProvider")
            .field("config", &self.config)
            .finish()
    }
}

impl DnspodDnsProvider {
    pub fn new(config: DnspodConfig) -> CoreResult<Self> {
        config.validate()?;
        Ok(Self { config })
    }

    #[must_use]
    pub const fn config(&self) -> &DnspodConfig {
        &self.config
    }

    pub async fn validate_endpoint(&self) -> CoreResult<ValidatedEgressTarget> {
        self.config
            .egress_validator
            .validate_url(&self.config.endpoint_url, EgressPurpose::PublicProviderApi)
            .await
    }

    fn now_utc(&self) -> DateTime<Utc> {
        self.config
            .clock
            .as_ref()
            .map_or_else(Utc::now, |c| c.now_utc())
    }

    async fn call_api(&self, tc3_action: &str, params: &Value) -> CoreResult<Value> {
        let base = self.config.endpoint_url.trim_end_matches('/');
        let (target_url, headers, body_bytes) = match &self.config.auth {
            DnspodAuth::Tc3 {
                secret_id,
                secret_key,
                region,
            } => {
                let target_url = if Url::parse(base)
                    .ok()
                    .is_some_and(|u| u.path().is_empty() || u.path() == "/")
                {
                    format!("{base}/")
                } else {
                    base.to_string()
                };
                let body_bytes = serde_json::to_vec(params).map_err(|e| {
                    CoreError::new(
                        ErrorCode::ValidationError,
                        format!("failed to serialize DNSPod TC3 request: {e}"),
                    )
                })?;
                let signed = sign_tc3_request(
                    secret_id,
                    secret_key,
                    &target_url,
                    tc3_action,
                    self.now_utc(),
                    region.as_deref(),
                    &body_bytes,
                )?;
                let headers = signed.to_header_map()?;
                (target_url, headers, body_bytes)
            }
            DnspodAuth::LoginToken { login_token } => {
                let token_action = match tc3_action {
                    "DescribeDomainList" => "Domain.List",
                    "DescribeRecordList" => "Record.List",
                    "CreateRecord" => "Record.Create",
                    "ModifyRecord" => "Record.Modify",
                    "DeleteRecord" => "Record.Remove",
                    other => other,
                };
                let target_url = format!("{base}/{token_action}");
                let body_bytes = build_login_token_form_body(login_token, params);
                let mut headers = HeaderMap::new();
                headers.insert(
                    CONTENT_TYPE,
                    HeaderValue::from_static("application/x-www-form-urlencoded"),
                );
                (target_url, headers, body_bytes)
            }
        };

        let resp = self
            .config
            .egress_validator
            .send_validated_request(
                Method::POST,
                &target_url,
                EgressPurpose::PublicProviderApi,
                headers,
                Some(body_bytes),
                &self.config.request_options,
            )
            .await
            .map_err(|e| self.sanitize_core_error(e))?;

        let status = resp.status();
        let bytes = resp.bytes().await.map_err(|e| {
            let err = if e.is_timeout() {
                CoreError::new(
                    ErrorCode::ProviderTimeout,
                    "DNSPod API response read timed out",
                )
            } else {
                CoreError::new(
                    ErrorCode::InternalError,
                    "failed reading DNSPod API response body",
                )
            };
            self.sanitize_core_error(err)
        })?;

        let bounded = if bytes.len() > MAX_RESPONSE_BYTES {
            &bytes[..MAX_RESPONSE_BYTES]
        } else {
            &bytes[..]
        };

        if status.as_u16() == 429 {
            let mut err = CoreError::new(
                ErrorCode::ProviderThrottled,
                "DNSPod API returned HTTP 429 Too Many Requests",
            );
            err.retryable = true;
            return Err(err);
        }

        let json_val: Value = serde_json::from_slice(bounded).map_err(|_| {
            let mut err = CoreError::new(
                if status.is_server_error() {
                    ErrorCode::InternalError
                } else {
                    ErrorCode::ValidationError
                },
                format!(
                    "DNSPod returned non-JSON response (HTTP {})",
                    status.as_u16()
                ),
            );
            if status.is_server_error() {
                err.retryable = true;
            }
            err
        })?;

        // 1) Handle Tencent Cloud TC3 `Response` envelope (also emitted by MockDnspodServer).
        if let Some(resp_obj) = json_val.get("Response") {
            let req_id = resp_obj
                .get("RequestId")
                .and_then(|v| v.as_str())
                .map(ToString::to_string);
            if let Some(err_obj) = resp_obj.get("Error") {
                let code = err_obj
                    .get("Code")
                    .and_then(|v| v.as_str())
                    .unwrap_or("InternalError");
                let raw_msg = err_obj
                    .get("Message")
                    .and_then(|v| v.as_str())
                    .unwrap_or("upstream error");
                let clean_msg = self.config.auth.scrub_secrets(raw_msg);
                return Err(classify_tencent_error(code, &clean_msg, req_id.as_deref()));
            }
            if !status.is_success() {
                let mut err = CoreError::new(
                    if status.as_u16() == 401 || status.as_u16() == 403 {
                        ErrorCode::ProviderAccessDenied
                    } else if status.is_server_error() {
                        ErrorCode::InternalError
                    } else {
                        ErrorCode::ValidationError
                    },
                    format!("DNSPod returned HTTP {}", status.as_u16()),
                );
                if status.is_server_error() {
                    err.retryable = true;
                }
                return Err(err);
            }
            return Ok(resp_obj.clone());
        }

        // 2) Handle legacy DNSPod `dnsapi.cn` `status` envelope.
        if let Some(status_obj) = json_val.get("status") {
            let code = status_obj
                .get("code")
                .and_then(|v| {
                    v.as_str()
                        .map(ToString::to_string)
                        .or_else(|| v.as_i64().map(|n| n.to_string()))
                })
                .unwrap_or_else(|| "0".to_string());
            if code != "1" {
                let raw_msg = status_obj
                    .get("message")
                    .and_then(|v| v.as_str())
                    .unwrap_or("DNSPod API error");
                let clean_msg = self.config.auth.scrub_secrets(raw_msg);
                return Err(classify_tencent_error(&code, &clean_msg, None));
            }
            return Ok(json_val);
        }

        if status.is_server_error() {
            let mut err = CoreError::new(
                ErrorCode::InternalError,
                format!("DNSPod upstream returned HTTP {}", status.as_u16()),
            );
            err.retryable = true;
            return Err(err);
        }
        if !status.is_success() {
            return Err(CoreError::new(
                ErrorCode::ValidationError,
                format!("DNSPod returned HTTP {}", status.as_u16()),
            ));
        }

        Ok(json_val)
    }

    fn sanitize_core_error(&self, mut err: CoreError) -> CoreError {
        if self.config.auth.contains_secret_in(&err.message) {
            err.message = self.config.auth.scrub_secrets(&err.message);
        }
        err
    }

    async fn fetch_subdomain_records(
        &self,
        zone: &str,
        sub_domain: &str,
    ) -> CoreResult<Vec<ParsedDnspodRecord>> {
        let mut collected = Vec::new();
        let mut seen_ids = BTreeSet::new();
        let mut offset: usize = 0;

        for _page in 0..MAX_PAGINATION_PAGES {
            let params = json!({
                "Domain": zone,
                "Subdomain": sub_domain,
                "Offset": offset,
                "Limit": PAGE_LIMIT,
            });
            let resp_val = match self.call_api("DescribeRecordList", &params).await {
                Ok(v) => v,
                Err(e)
                    if e.code == ErrorCode::NotFound
                        && (e.message.contains("ResourceNotFound.NoDataOfRecord")
                            || e.message.contains("ResourceNotFound.NoData")) =>
                {
                    return Ok(Vec::new());
                }
                Err(e) => return Err(e),
            };

            let list_val = resp_val
                .get("RecordList")
                .or_else(|| resp_val.get("records"))
                .and_then(|v| v.as_array())
                .cloned()
                .unwrap_or_default();

            let batch_len = list_val.len();
            for item in list_val {
                let parsed = parse_dnspod_record_item(&item, sub_domain)?;
                if parsed.sub_domain == sub_domain && seen_ids.insert(parsed.record_id_num) {
                    collected.push(parsed);
                }
            }

            let total_count = resp_val
                .get("RecordCountInfo")
                .and_then(|c| c.get("TotalCount"))
                .and_then(|v| v.as_u64())
                .map(|n| n as usize);

            if let Some(total) = total_count {
                if offset + batch_len >= total || batch_len == 0 {
                    break;
                }
            } else if batch_len < PAGE_LIMIT {
                break;
            }
            offset += batch_len;
        }

        Ok(collected)
    }

    async fn create_record(
        &self,
        zone: &str,
        sub_domain: &str,
        record_type: DnsRecordType,
        value: &str,
        ttl: i32,
    ) -> CoreResult<String> {
        let params = json!({
            "Domain": zone,
            "SubDomain": sub_domain,
            "RecordType": record_type_str(record_type),
            "RecordLine": self.config.record_line,
            "Value": value,
            "TTL": ttl,
        });
        let resp = self.call_api("CreateRecord", &params).await?;
        extract_record_id(&resp).ok_or_else(|| {
            CoreError::new(
                ErrorCode::InternalError,
                "DNSPod CreateRecord response missing RecordId",
            )
        })
    }

    async fn modify_record(
        &self,
        zone: &str,
        record_id_num: u64,
        sub_domain: &str,
        record_type: DnsRecordType,
        value: &str,
        ttl: i32,
    ) -> CoreResult<String> {
        let params = json!({
            "Domain": zone,
            "RecordId": record_id_num,
            "SubDomain": sub_domain,
            "RecordType": record_type_str(record_type),
            "RecordLine": self.config.record_line,
            "Value": value,
            "TTL": ttl,
        });
        let resp = self.call_api("ModifyRecord", &params).await?;
        Ok(extract_record_id(&resp).unwrap_or_else(|| record_id_num.to_string()))
    }

    async fn delete_record(&self, zone: &str, record_id_num: u64) -> CoreResult<()> {
        let params = json!({
            "Domain": zone,
            "RecordId": record_id_num,
        });
        let _ = self.call_api("DeleteRecord", &params).await?;
        Ok(())
    }
}

#[async_trait]
impl DnsProvider for DnspodDnsProvider {
    fn kind(&self) -> DnsProviderKind {
        DnsProviderKind::Dnspod
    }

    async fn list_zones(&self) -> CoreResult<Vec<DnsZoneInfo>> {
        let mut zones = Vec::new();
        let mut seen_names = BTreeSet::new();
        let mut offset: usize = 0;

        for _page in 0..MAX_PAGINATION_PAGES {
            let params = json!({
                "Offset": offset,
                "Limit": PAGE_LIMIT,
            });
            let resp_val = match self.call_api("DescribeDomainList", &params).await {
                Ok(v) => v,
                Err(e)
                    if e.code == ErrorCode::NotFound
                        && e.message.contains("ResourceNotFound.NoDataOfDomain") =>
                {
                    return Ok(Vec::new());
                }
                Err(e) => return Err(e),
            };

            let list_val = resp_val
                .get("DomainList")
                .or_else(|| resp_val.get("domains"))
                .and_then(|v| v.as_array())
                .cloned()
                .unwrap_or_default();
            let batch_len = list_val.len();

            for item in list_val {
                let raw_name = item
                    .get("Name")
                    .or_else(|| item.get("name"))
                    .and_then(|v| v.as_str())
                    .unwrap_or_default();
                if raw_name.trim().is_empty() {
                    continue;
                }
                let zone_name = normalize_dns_name(raw_name)?;
                let zone_id = item
                    .get("DomainId")
                    .or_else(|| item.get("id"))
                    .and_then(value_to_id_string)
                    .unwrap_or_else(|| zone_name.clone());
                if seen_names.insert(zone_name.clone()) {
                    zones.push(DnsZoneInfo { zone_id, zone_name });
                }
            }

            let total_count = resp_val
                .get("DomainCountInfo")
                .and_then(|c| c.get("DomainTotal"))
                .and_then(|v| v.as_u64())
                .map(|n| n as usize);

            if let Some(total) = total_count {
                if offset + batch_len >= total || batch_len == 0 {
                    break;
                }
            } else if batch_len < PAGE_LIMIT {
                break;
            }
            offset += batch_len;
        }

        Ok(zones)
    }

    async fn query_records(
        &self,
        zone: &str,
        fqdn: &str,
        record_types: &[DnsRecordType],
    ) -> CoreResult<Vec<DnsRemoteRecord>> {
        let norm_zone = normalize_dns_name(zone)?;
        let norm_fqdn = normalize_dns_name(fqdn)?;
        let sub_domain = fqdn_to_subdomain(&norm_zone, &norm_fqdn)?;
        let remote = self
            .fetch_subdomain_records(&norm_zone, &sub_domain)
            .await?;

        let mut a_recs = Vec::new();
        let mut aaaa_recs = Vec::new();
        for rec in remote {
            let parsed_type = match rec.raw_type.to_ascii_uppercase().as_str() {
                "A" => DnsRecordType::A,
                "AAAA" => DnsRecordType::AAAA,
                _ => continue,
            };
            if !record_types.is_empty() && !record_types.contains(&parsed_type) {
                continue;
            }
            match parsed_type {
                DnsRecordType::A => a_recs.push(rec),
                DnsRecordType::AAAA => aaaa_recs.push(rec),
            }
        }

        let mut out = Vec::new();
        for (rtype, recs) in [(DnsRecordType::A, a_recs), (DnsRecordType::AAAA, aaaa_recs)] {
            if recs.is_empty() {
                continue;
            }
            let version = compute_recordset_version(&recs);
            for rec in recs {
                let rec_fqdn = subdomain_to_fqdn(&norm_zone, &rec.sub_domain)?;
                out.push(DnsRemoteRecord {
                    provider_record_id: Some(rec.record_id),
                    fqdn: rec_fqdn,
                    record_type: rtype,
                    value: canonicalize_existing_value(rtype, &rec.value),
                    ttl: rec.ttl,
                    proxied: None,
                    version: version.clone(),
                });
            }
        }
        Ok(out)
    }

    async fn upsert_record_members(&self, req: &DnsUpsertRequest) -> CoreResult<DnsSyncResult> {
        let norm_zone = normalize_dns_name(&req.zone)?;
        let norm_fqdn = normalize_dns_name(&req.fqdn)?;
        let sub_domain = fqdn_to_subdomain(&norm_zone, &norm_fqdn)?;

        if req.ttl <= 0 {
            return Err(CoreError::new(
                ErrorCode::ValidationError,
                "DNS record TTL must be positive",
            ));
        }
        if req.desired_values.is_empty() {
            return Err(CoreError::new(
                ErrorCode::ValidationError,
                "desired_values must not be empty for upsert; use withdraw_record_members to remove records",
            ));
        }

        let mut desired = Vec::with_capacity(req.desired_values.len());
        let mut desired_set = BTreeSet::new();
        for raw in &req.desired_values {
            let canonical = validate_record_value(req.record_type, raw)?;
            if !desired_set.insert(canonical.clone()) {
                return Err(CoreError::new(
                    ErrorCode::ValidationError,
                    format!("duplicate target IP '{canonical}' in desired_values"),
                ));
            }
            desired.push(canonical);
        }

        let all_sub_records = self
            .fetch_subdomain_records(&norm_zone, &sub_domain)
            .await?;

        // Detect CNAME conflict at same FQDN (CNAME cannot coexist with A/AAAA).
        if let Some(cname) = all_sub_records
            .iter()
            .find(|r| r.raw_type.eq_ignore_ascii_case("CNAME"))
        {
            return Ok(DnsSyncResult {
                record_type: req.record_type,
                status: DnsSyncState::ConflictExternal,
                provider_record_id: Some(cname.record_id.clone()),
                new_version: None,
                message: Some(format!(
                    "conflicting CNAME record exists at '{norm_fqdn}' (record_id={})",
                    cname.record_id
                )),
            });
        }

        let target_type_str = record_type_str(req.record_type);
        let mut existing: Vec<ParsedDnspodRecord> = all_sub_records
            .into_iter()
            .filter(|r| r.raw_type.eq_ignore_ascii_case(target_type_str))
            .collect();
        existing.sort_by_key(|r| r.record_id_num);

        let current_version = compute_recordset_version(&existing);

        if let Some(ref exp_ver) = req.expected_version {
            if current_version.as_deref() != Some(exp_ver.as_str()) {
                return Ok(DnsSyncResult {
                    record_type: req.record_type,
                    status: DnsSyncState::ConflictExternal,
                    provider_record_id: existing.first().map(|r| r.record_id.clone()),
                    new_version: current_version,
                    message: Some(format!(
                        "remote {target_type_str} recordset version mismatch at '{norm_fqdn}'"
                    )),
                });
            }
        } else {
            // Without an explicit expected_version token, detect duplicate or unexpected extra
            // unmanaged records of the same type at the same FQDN.
            let existing_vals: BTreeSet<String> = existing
                .iter()
                .map(|r| canonicalize_existing_value(req.record_type, &r.value))
                .collect();
            let has_duplicate_values = existing_vals.len() < existing.len();
            if has_duplicate_values || existing.len() > desired.len() {
                return Ok(DnsSyncResult {
                    record_type: req.record_type,
                    status: DnsSyncState::ConflictExternal,
                    provider_record_id: existing.first().map(|r| r.record_id.clone()),
                    new_version: current_version,
                    message: Some(format!(
                        "duplicate or unmanaged remote {target_type_str} records detected at '{norm_fqdn}'"
                    )),
                });
            }
        }

        // Already converged check.
        let existing_pairs: BTreeSet<(String, i32)> = existing
            .iter()
            .map(|r| {
                (
                    canonicalize_existing_value(req.record_type, &r.value),
                    r.ttl,
                )
            })
            .collect();
        let desired_pairs: BTreeSet<(String, i32)> =
            desired.iter().map(|v| (v.clone(), req.ttl)).collect();
        if existing.len() == desired.len() && existing_pairs == desired_pairs {
            return Ok(DnsSyncResult {
                record_type: req.record_type,
                status: DnsSyncState::Synced,
                provider_record_id: existing.first().map(|r| r.record_id.clone()),
                new_version: current_version,
                message: Some("already in sync".to_string()),
            });
        }

        let mut primary_id: Option<String> = None;
        let common = existing.len().min(desired.len());
        for i in 0..common {
            let rec = &existing[i];
            let target_val = &desired[i];
            let current_val = canonicalize_existing_value(req.record_type, &rec.value);
            if current_val != *target_val || rec.ttl != req.ttl {
                let updated_id = self
                    .modify_record(
                        &norm_zone,
                        rec.record_id_num,
                        &sub_domain,
                        req.record_type,
                        target_val,
                        req.ttl,
                    )
                    .await?;
                if primary_id.is_none() {
                    primary_id = Some(updated_id);
                }
            } else if primary_id.is_none() {
                primary_id = Some(rec.record_id.clone());
            }
        }

        for val in desired.iter().skip(common) {
            let created_id = self
                .create_record(&norm_zone, &sub_domain, req.record_type, val, req.ttl)
                .await?;
            if primary_id.is_none() {
                primary_id = Some(created_id);
            }
        }

        for extra in existing.iter().skip(desired.len()) {
            self.delete_record(&norm_zone, extra.record_id_num).await?;
        }

        // Read back from provider to verify write and compute updated version.
        let updated_sub_records = self
            .fetch_subdomain_records(&norm_zone, &sub_domain)
            .await?;
        let mut updated_of_type: Vec<ParsedDnspodRecord> = updated_sub_records
            .into_iter()
            .filter(|r| r.raw_type.eq_ignore_ascii_case(target_type_str))
            .collect();
        updated_of_type.sort_by_key(|r| r.record_id_num);
        let new_version = compute_recordset_version(&updated_of_type);
        if primary_id.is_none() {
            primary_id = updated_of_type.first().map(|r| r.record_id.clone());
        }

        Ok(DnsSyncResult {
            record_type: req.record_type,
            status: DnsSyncState::Synced,
            provider_record_id: primary_id,
            new_version,
            message: None,
        })
    }

    async fn withdraw_record_members(&self, req: &DnsWithdrawRequest) -> CoreResult<DnsSyncResult> {
        let norm_zone = normalize_dns_name(&req.zone)?;
        let norm_fqdn = normalize_dns_name(&req.fqdn)?;
        let sub_domain = fqdn_to_subdomain(&norm_zone, &norm_fqdn)?;

        let mut remove_set = BTreeSet::new();
        for raw in &req.remove_values {
            remove_set.insert(validate_record_value(req.record_type, raw)?);
        }

        let target_type_str = record_type_str(req.record_type);
        let all_sub_records = self
            .fetch_subdomain_records(&norm_zone, &sub_domain)
            .await?;
        let mut existing: Vec<ParsedDnspodRecord> = all_sub_records
            .into_iter()
            .filter(|r| r.raw_type.eq_ignore_ascii_case(target_type_str))
            .collect();
        existing.sort_by_key(|r| r.record_id_num);

        let current_version = compute_recordset_version(&existing);
        if let Some(ref exp_ver) = req.expected_version {
            if current_version.as_deref() != Some(exp_ver.as_str()) {
                return Ok(DnsSyncResult {
                    record_type: req.record_type,
                    status: DnsSyncState::ConflictExternal,
                    provider_record_id: existing.first().map(|r| r.record_id.clone()),
                    new_version: current_version,
                    message: Some(format!(
                        "remote {target_type_str} recordset version mismatch during withdraw at '{norm_fqdn}'"
                    )),
                });
            }
        }

        if existing.is_empty() {
            return Ok(DnsSyncResult {
                record_type: req.record_type,
                status: DnsSyncState::Withdrawn,
                provider_record_id: None,
                new_version: None,
                message: Some("no matching records present".to_string()),
            });
        }

        let mut deleted_id: Option<String> = None;
        let mut remaining = Vec::new();
        for rec in existing {
            let val = canonicalize_existing_value(req.record_type, &rec.value);
            let should_remove = remove_set.is_empty() || remove_set.contains(&val);
            if should_remove {
                self.delete_record(&norm_zone, rec.record_id_num).await?;
                if deleted_id.is_none() {
                    deleted_id = Some(rec.record_id);
                }
            } else {
                remaining.push(rec);
            }
        }

        let new_version = compute_recordset_version(&remaining);
        Ok(DnsSyncResult {
            record_type: req.record_type,
            status: DnsSyncState::Withdrawn,
            provider_record_id: deleted_id,
            new_version,
            message: None,
        })
    }

    async fn health_check(&self) -> CoreResult<()> {
        let _ = self.list_zones().await?;
        Ok(())
    }
}

fn build_login_token_form_body(login_token: &str, params: &Value) -> Vec<u8> {
    let mut ser = form_urlencoded::Serializer::new(String::new());
    ser.append_pair("login_token", login_token);
    ser.append_pair("format", "json");
    ser.append_pair("lang", "en");

    if let Some(obj) = params.as_object() {
        for (k, v) in obj {
            let key = match k.as_str() {
                "Domain" => "domain",
                "SubDomain" | "Subdomain" => "sub_domain",
                "RecordType" => "record_type",
                "RecordLine" => "record_line",
                "Value" => "value",
                "TTL" => "ttl",
                "RecordId" => "record_id",
                "Offset" => "offset",
                "Limit" => "length",
                other => other,
            };
            if let Some(s) = v.as_str() {
                ser.append_pair(key, s);
            } else if let Some(n) = v.as_u64() {
                ser.append_pair(key, &n.to_string());
            } else if let Some(n) = v.as_i64() {
                ser.append_pair(key, &n.to_string());
            }
        }
    }
    ser.finish().into_bytes()
}

fn value_to_id_string(val: &Value) -> Option<String> {
    val.as_u64()
        .map(|n| n.to_string())
        .or_else(|| val.as_str().map(|s| s.trim().to_string()))
        .filter(|s| !s.is_empty())
}

fn extract_record_id(resp: &Value) -> Option<String> {
    resp.get("RecordId")
        .and_then(value_to_id_string)
        .or_else(|| {
            resp.get("record")
                .and_then(|r| r.get("id"))
                .and_then(value_to_id_string)
        })
}

fn parse_dnspod_record_item(item: &Value, default_sub: &str) -> CoreResult<ParsedDnspodRecord> {
    let record_id = item
        .get("RecordId")
        .or_else(|| item.get("id"))
        .and_then(value_to_id_string)
        .ok_or_else(|| {
            CoreError::new(
                ErrorCode::InternalError,
                "DNSPod record item missing RecordId",
            )
        })?;
    let record_id_num = record_id.parse::<u64>().map_err(|_| {
        CoreError::new(
            ErrorCode::InternalError,
            "DNSPod record item has non-numeric RecordId",
        )
    })?;
    let sub_domain = item
        .get("Name")
        .or_else(|| item.get("name"))
        .and_then(|v| v.as_str())
        .unwrap_or(default_sub)
        .trim()
        .to_ascii_lowercase();
    let raw_type = item
        .get("Type")
        .or_else(|| item.get("type"))
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim()
        .to_string();
    let value = item
        .get("Value")
        .or_else(|| item.get("value"))
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim()
        .to_string();
    let ttl = item
        .get("TTL")
        .or_else(|| item.get("ttl"))
        .and_then(|v| {
            v.as_i64()
                .or_else(|| v.as_str().and_then(|s| s.parse::<i64>().ok()))
        })
        .unwrap_or(600) as i32;

    Ok(ParsedDnspodRecord {
        record_id,
        record_id_num,
        sub_domain,
        raw_type,
        value,
        ttl,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone;

    #[test]
    fn tc3_signature_and_headers_are_deterministic_and_secret_free() {
        let ts = Utc.with_ymd_and_hms(2026, 6, 1, 12, 0, 0).unwrap();
        let body = br#"{"Domain":"example.test","Subdomain":"@"}"#;
        let signed = sign_tc3_request(
            "AKIDTESTSECRETID1234",
            "SuperSecretKeyValue9999",
            DEFAULT_DNSPOD_TC3_ENDPOINT,
            "DescribeRecordList",
            ts,
            None,
            body,
        )
        .unwrap();

        assert!(signed.authorization.starts_with(
            "TC3-HMAC-SHA256 Credential=AKIDTESTSECRETID1234/2026-06-01/dnspod/tc3_request, SignedHeaders=content-type;host;x-tc-action, Signature="
        ));
        assert_eq!(signed.signature.len(), 64);
        assert_eq!(signed.x_tc_action, "DescribeRecordList");
        assert_eq!(signed.x_tc_version, "2021-03-23");
        assert_eq!(signed.host, "dnspod.tencentcloudapi.com");
        assert!(!signed.authorization.contains("SuperSecretKeyValue9999"));
        assert!(!format!("{signed:?}").contains("SuperSecretKeyValue9999"));
        assert!(!format!("{signed:?}").contains("AKIDTESTSECRETID1234"));
    }

    #[test]
    fn fqdn_and_subdomain_roundtrip() {
        assert_eq!(
            fqdn_to_subdomain("example.test", "example.test.").unwrap(),
            "@"
        );
        assert_eq!(
            fqdn_to_subdomain("example.test", "node1.example.test").unwrap(),
            "node1"
        );
        assert_eq!(
            fqdn_to_subdomain("example.test", "a.b.example.test").unwrap(),
            "a.b"
        );
        assert!(fqdn_to_subdomain("example.test", "other.test").is_err());

        assert_eq!(
            subdomain_to_fqdn("example.test", "@").unwrap(),
            "example.test"
        );
        assert_eq!(
            subdomain_to_fqdn("example.test", "node1").unwrap(),
            "node1.example.test"
        );
    }

    #[test]
    fn error_classification_maps_tencent_codes() {
        let throttled = classify_tencent_error("RequestLimitExceeded", "too fast", Some("req-1"));
        assert_eq!(throttled.code, ErrorCode::ProviderThrottled);
        assert!(throttled.retryable);

        let auth = classify_tencent_error("AuthFailure.SignatureFailure", "bad sig", None);
        assert_eq!(auth.code, ErrorCode::ProviderAccessDenied);
        assert!(!auth.retryable);

        let invalid = classify_tencent_error("InvalidParameter.DomainInvalid", "bad domain", None);
        assert_eq!(invalid.code, ErrorCode::ValidationError);
        assert!(!invalid.retryable);
    }
}
