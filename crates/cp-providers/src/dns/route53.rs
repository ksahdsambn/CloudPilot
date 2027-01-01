//! Task D12: AWS Route 53 DNS adapter (`DNS-01`).
//!
//! Supports both injectable `Arc<dyn Route53Client>` (for `SimAwsSuite` and unit tests)
//! and live `aws_sdk_route53::Client` constructed from C04 AWS credentials (Mode 1 Access Key
//! and Mode 2 STS `AssumeRole` with `StsSessionCache`).
//!
//! Key safety guarantees:
//! - Hosted zone ID normalization (`/hostedzone/Z...` <-> `Z...`) and zone name resolution.
//! - Strict conflict protection against overwriting existing unmanaged RRsets (`CREATE` vs CAS `UPSERT`)
//!   and same-name `CNAME` conflicts.
//! - Shared RRSet member preservation on `withdraw_record_members` and `upsert_shared_member_preserving_others`.
//! - Full `NextRecordName`/`Marker` pagination and `Throttling`/`PriorRequestNotComplete` retryable classification.
//! - Zero secret leakage in `Debug` implementations and error messages.

use crate::aws::credentials::{
    build_sdk_config_from_credentials, build_workload_sdk_config, mutation_retry_config,
    mutation_timeout_config, read_only_retry_config, read_only_timeout_config,
    validate_access_key_id, validate_external_id, validate_role_arn, validate_secret_access_key,
    AssumeRoleRequestSpec, CloudCredentialSecretPayload, StsClientFactory, StsSessionCache,
};
use crate::secrets::mask_access_key_id;
use async_trait::async_trait;
use aws_sdk_route53::error::ProvideErrorMetadata;
use aws_sdk_route53::operation::RequestId as _;
use aws_sdk_route53::types::{
    Change, ChangeAction, ChangeBatch, ResourceRecord, ResourceRecordSet, RrType,
};
use aws_sdk_route53::Client as Route53SdkClient;
use cp_core::{
    AssumedRoleSession, CloudCallContext, CoreError, CoreResult, DnsPropagationStatus, DnsProvider,
    DnsProviderKind, DnsRecordType, DnsRemoteRecord, DnsSyncResult, DnsSyncState, DnsUpsertRequest,
    DnsWithdrawRequest, DnsZoneInfo, ErrorCode, Route53Client, Route53HostedZone, Route53RecordSet,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeSet, HashMap};
use std::fmt;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::sync::{Arc, RwLock};
use std::time::Duration;
use zeroize::Zeroizing;

/// Route 53 is a global AWS service whose API endpoint signs against `us-east-1`.
pub const ROUTE53_GLOBAL_REGION: &str = "us-east-1";

/// Minimum DNS TTL allowed by CloudPilot / Route 53.
pub const MIN_DNS_TTL_SECONDS: i32 = 1;

/// Maximum DNS TTL allowed by CloudPilot (`migrations/0008_dns_ddns.sql`).
pub const MAX_DNS_TTL_SECONDS: i32 = 86_400;

/// Safety cap against malformed pagination loops from upstream APIs.
const MAX_PAGINATION_PAGES: usize = 10_000;

#[derive(Clone, Debug)]
pub struct Route53DnsModuleMarker;

impl Route53DnsModuleMarker {
    #[must_use]
    pub const fn task_id() -> &'static str {
        "D12"
    }
}

pub fn _check_core_dep(_kind: DnsProviderKind) {}

pub fn _route53_client_marker(_client: &aws_sdk_route53::Client) {}

/// Route 53 resource record types handled by the D12 adapter.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, Serialize, Deserialize)]
pub enum Route53RecordType {
    A,
    Aaaa,
    Cname,
    Txt,
}

impl Route53RecordType {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::A => "A",
            Self::Aaaa => "AAAA",
            Self::Cname => "CNAME",
            Self::Txt => "TXT",
        }
    }

    #[must_use]
    pub fn to_sdk_rr_type(self) -> RrType {
        match self {
            Self::A => RrType::A,
            Self::Aaaa => RrType::Aaaa,
            Self::Cname => RrType::Cname,
            Self::Txt => RrType::Txt,
        }
    }

    #[must_use]
    pub fn from_sdk_rr_type(rr: &RrType) -> Option<Self> {
        match rr {
            RrType::A => Some(Self::A),
            RrType::Aaaa => Some(Self::Aaaa),
            RrType::Cname => Some(Self::Cname),
            RrType::Txt => Some(Self::Txt),
            _ => None,
        }
    }
}

impl From<DnsRecordType> for Route53RecordType {
    fn from(value: DnsRecordType) -> Self {
        match value {
            DnsRecordType::A => Self::A,
            DnsRecordType::AAAA => Self::Aaaa,
        }
    }
}

impl TryFrom<Route53RecordType> for DnsRecordType {
    type Error = CoreError;

    fn try_from(value: Route53RecordType) -> Result<Self, Self::Error> {
        match value {
            Route53RecordType::A => Ok(Self::A),
            Route53RecordType::Aaaa => Ok(Self::AAAA),
            Route53RecordType::Cname | Route53RecordType::Txt => Err(CoreError::new(
                ErrorCode::ValidationError,
                format!(
                    "record type {} is not representable as core A/AAAA DnsRecordType",
                    value.as_str()
                ),
            )),
        }
    }
}

/// Route 53 change batch action (`CREATE`, `UPSERT`, `DELETE`).
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum Route53ChangeAction {
    Create,
    Upsert,
    Delete,
}

impl Route53ChangeAction {
    #[must_use]
    pub fn to_sdk_action(self) -> ChangeAction {
        match self {
            Self::Create => ChangeAction::Create,
            Self::Upsert => ChangeAction::Upsert,
            Self::Delete => ChangeAction::Delete,
        }
    }
}

/// Typed Route 53 RRSet supporting `A`, `AAAA`, `CNAME`, and `TXT`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Route53TypedRecordSet {
    pub name: String,
    pub record_type: Route53RecordType,
    pub ttl: i64,
    pub values: Vec<String>,
}

impl From<Route53RecordSet> for Route53TypedRecordSet {
    fn from(r: Route53RecordSet) -> Self {
        Self {
            name: r.name,
            record_type: r.record_type.into(),
            ttl: r.ttl,
            values: r.values,
        }
    }
}

/// Normalize a Route 53 hosted zone ID by trimming whitespace and stripping `/hostedzone/`.
pub fn normalize_hosted_zone_id(raw: &str) -> CoreResult<String> {
    let trimmed = raw.trim();
    let stripped = trimmed
        .strip_prefix("/hostedzone/")
        .unwrap_or(trimmed)
        .trim_matches('/');

    if stripped.is_empty()
        || stripped.len() > 64
        || !stripped
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err(CoreError::new(
            ErrorCode::ValidationError,
            format!("invalid Route 53 hosted zone ID: {trimmed}"),
        )
        .with_detail("zone", "invalid Route 53 hosted zone ID"));
    }
    Ok(stripped.to_string())
}

/// Format a normalized hosted zone ID as a canonical `/hostedzone/<id>` path.
pub fn format_hosted_zone_path(raw: &str) -> CoreResult<String> {
    let id = normalize_hosted_zone_id(raw)?;
    Ok(format!("/hostedzone/{id}"))
}

/// Normalize a Route 53 DNS name (unescape `\052` wildcard, lowercase, strip trailing dot, validate labels).
pub fn normalize_dns_name(raw: &str) -> CoreResult<String> {
    let unescaped = raw.trim().replace("\\052", "*");
    let lowered = unescaped.trim_end_matches('.').to_ascii_lowercase();
    if lowered.is_empty() || lowered.len() > 253 {
        return Err(CoreError::new(
            ErrorCode::ValidationError,
            "DNS name must be 1..=253 ASCII characters",
        )
        .with_detail("fqdn", "invalid DNS name length"));
    }

    let labels: Vec<&str> = lowered.split('.').collect();
    for (idx, label) in labels.iter().enumerate() {
        if label.is_empty() || label.len() > 63 {
            return Err(CoreError::new(
                ErrorCode::ValidationError,
                format!("invalid DNS label in '{lowered}'"),
            )
            .with_detail("fqdn", "invalid DNS label length"));
        }
        if *label == "*" {
            if idx != 0 {
                return Err(CoreError::new(
                    ErrorCode::ValidationError,
                    "wildcard '*' is only allowed as the leftmost label",
                )
                .with_detail("fqdn", "invalid wildcard position"));
            }
            continue;
        }
        if label.starts_with('-') || label.ends_with('-') {
            return Err(CoreError::new(
                ErrorCode::ValidationError,
                format!("DNS label '{label}' cannot start or end with '-'"),
            )
            .with_detail("fqdn", "invalid DNS label hyphen placement"));
        }
        if !label
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        {
            return Err(CoreError::new(
                ErrorCode::ValidationError,
                format!("DNS label '{label}' contains unsupported characters"),
            )
            .with_detail("fqdn", "invalid characters in DNS label"));
        }
    }

    Ok(lowered)
}

/// Format a validated DNS name with Route 53's canonical trailing dot (`host.example.com.`).
pub fn to_route53_fqdn(raw: &str) -> CoreResult<String> {
    let norm = normalize_dns_name(raw)?;
    Ok(format!("{norm}."))
}

/// Validate and normalize TTL for CloudPilot DNS bindings (`1..=86400`).
pub fn validate_ttl(ttl: i32) -> CoreResult<i32> {
    if !(MIN_DNS_TTL_SECONDS..=MAX_DNS_TTL_SECONDS).contains(&ttl) {
        return Err(CoreError::new(
            ErrorCode::ValidationError,
            format!("TTL must be between {MIN_DNS_TTL_SECONDS} and {MAX_DNS_TTL_SECONDS}"),
        )
        .with_detail("ttl", "out of allowed range 1..=86400"));
    }
    Ok(ttl)
}

/// Format a TXT string into Route 53 RDATA representation (quoted <=255-byte segments).
pub fn format_txt_rdata(raw: &str) -> CoreResult<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(CoreError::new(
            ErrorCode::ValidationError,
            "TXT record value cannot be empty",
        )
        .with_detail("value", "empty TXT record"));
    }

    // Unquote if already wrapped in matching Route 53 double quotes (possibly multi-chunk `"a" "b"`).
    let unquoted = if trimmed.starts_with('"') && trimmed.ends_with('"') && trimmed.len() >= 2 {
        parse_route53_txt_rdata(trimmed)
    } else {
        trimmed.to_string()
    };

    if unquoted.is_empty() {
        return Err(CoreError::new(
            ErrorCode::ValidationError,
            "TXT record value cannot be empty",
        )
        .with_detail("value", "empty TXT record"));
    }

    let mut segments = Vec::new();
    let mut current = String::new();
    for ch in unquoted.chars() {
        let escaped = match ch {
            '\\' => "\\\\".to_string(),
            '"' => "\\\"".to_string(),
            _ => ch.to_string(),
        };
        if current.len() + escaped.len() > 255 {
            segments.push(format!("\"{current}\""));
            current.clear();
        }
        current.push_str(&escaped);
    }
    if !current.is_empty() {
        segments.push(format!("\"{current}\""));
    }
    Ok(segments.join(" "))
}

fn parse_route53_txt_rdata(raw: &str) -> String {
    let mut out = String::new();
    let mut chars = raw.chars().peekable();
    let mut in_quotes = false;
    while let Some(c) = chars.next() {
        if c == '"' {
            in_quotes = !in_quotes;
        } else if in_quotes && c == '\\' {
            if let Some(next) = chars.next() {
                out.push(next);
            }
        } else if in_quotes || !c.is_ascii_whitespace() {
            out.push(c);
        }
    }
    out
}

/// Validate and normalize record values for a given `Route53RecordType`, returning sorted unique values.
pub fn normalize_record_values(
    record_type: Route53RecordType,
    values: &[String],
) -> CoreResult<Vec<String>> {
    if values.is_empty() {
        return Err(CoreError::new(
            ErrorCode::ValidationError,
            "record values must not be empty",
        )
        .with_detail("desired_values", "at least one value is required"));
    }

    let mut set = BTreeSet::new();
    match record_type {
        Route53RecordType::A => {
            for raw in values {
                let ip: Ipv4Addr = raw.trim().parse().map_err(|_| {
                    CoreError::new(
                        ErrorCode::ValidationError,
                        format!("invalid IPv4 address for A record: '{}'", raw.trim()),
                    )
                    .with_detail("desired_values", "invalid IPv4 address")
                })?;
                set.insert(ip.to_string());
            }
        }
        Route53RecordType::Aaaa => {
            for raw in values {
                let ip: Ipv6Addr = raw.trim().parse().map_err(|_| {
                    CoreError::new(
                        ErrorCode::ValidationError,
                        format!("invalid IPv6 address for AAAA record: '{}'", raw.trim()),
                    )
                    .with_detail("desired_values", "invalid IPv6 address")
                })?;
                set.insert(ip.to_string());
            }
        }
        Route53RecordType::Cname => {
            if values.len() != 1 {
                return Err(CoreError::new(
                    ErrorCode::ValidationError,
                    "Route 53 CNAME record set must contain exactly one target hostname",
                )
                .with_detail("desired_values", "CNAME requires exactly 1 target"));
            }
            let norm = normalize_dns_name(&values[0])?;
            set.insert(format!("{norm}."));
        }
        Route53RecordType::Txt => {
            for raw in values {
                set.insert(format_txt_rdata(raw)?);
            }
        }
    }

    Ok(set.into_iter().collect())
}

fn normalize_comparable_value(record_type: Route53RecordType, raw: &str) -> String {
    match record_type {
        Route53RecordType::A => raw
            .trim()
            .parse::<Ipv4Addr>()
            .map_or_else(|_| raw.trim().to_string(), |ip| ip.to_string()),
        Route53RecordType::Aaaa => raw
            .trim()
            .parse::<Ipv6Addr>()
            .map_or_else(|_| raw.trim().to_ascii_lowercase(), |ip| ip.to_string()),
        Route53RecordType::Cname => normalize_dns_name(raw)
            .map(|d| format!("{d}."))
            .unwrap_or_else(|_| raw.trim().to_ascii_lowercase()),
        Route53RecordType::Txt => format_txt_rdata(raw).unwrap_or_else(|_| raw.trim().to_string()),
    }
}

/// Deterministic content fingerprint version for a Route 53 RRSet (`(ttl, sorted normalized values)`).
#[must_use]
pub fn compute_rrset_version(
    record_type: Route53RecordType,
    ttl: i64,
    values: &[String],
) -> String {
    let normalized: BTreeSet<String> = values
        .iter()
        .map(|v| normalize_comparable_value(record_type, v))
        .collect();
    let joined: Vec<String> = normalized.into_iter().collect();
    let mut hasher = Sha256::new();
    hasher.update(record_type.as_str().as_bytes());
    hasher.update(b"|");
    hasher.update(ttl.to_string().as_bytes());
    hasher.update(b"|");
    hasher.update(joined.join(",").as_bytes());
    let digest = hasher.finalize();
    format!("r53v1:{}", &hex::encode(digest)[..24])
}

fn build_provider_record_id(
    normalized_zone_id: &str,
    normalized_fqdn: &str,
    record_type: Route53RecordType,
) -> String {
    format!(
        "r53:{normalized_zone_id}:{normalized_fqdn}:{}",
        record_type.as_str()
    )
}

/// Classify a Route 53 error code / HTTP status into CloudPilot's [`ErrorCode`] and `retryable` flag.
///
/// Explicitly marks `Throttling`, `ThrottlingException`, `TooManyRequestsException`,
/// `RequestLimitExceeded`, and `PriorRequestNotComplete` as `ErrorCode::ProviderThrottled`
/// with `retryable = true`.
#[must_use]
pub fn classify_route53_error(
    aws_code: Option<&str>,
    http_status: Option<u16>,
    message: &str,
) -> (ErrorCode, bool) {
    let code = aws_code.unwrap_or("").trim();
    match code {
        "Throttling"
        | "ThrottlingException"
        | "TooManyRequestsException"
        | "RequestLimitExceeded"
        | "PriorRequestNotComplete" => (ErrorCode::ProviderThrottled, true),

        "AccessDenied"
        | "AccessDeniedException"
        | "InvalidClientTokenId"
        | "SignatureDoesNotMatch"
        | "ExpiredToken"
        | "ExpiredTokenException"
        | "UnauthorizedOperation"
        | "UnauthenticatedException"
        | "OptInRequired" => (ErrorCode::ProviderAccessDenied, false),

        "NoSuchHostedZone" | "NoSuchChange" | "HostedZoneNotFound" => (ErrorCode::NotFound, false),

        "InvalidChangeBatch" => {
            let lower = message.to_ascii_lowercase();
            if lower.contains("already exists")
                || lower.contains("does not match")
                || lower.contains("but it is not found")
                || lower.contains("protected")
                || lower.contains("cname")
                || lower.contains("conflict")
            {
                (ErrorCode::ResourceConflict, false)
            } else {
                (ErrorCode::ValidationError, false)
            }
        }

        "ConcurrentModification" | "ConflictingDomainExists" | "HostedZoneAlreadyExists" => {
            (ErrorCode::ResourceConflict, false)
        }

        "InvalidInput" | "InvalidDomainName" | "InvalidArgument" | "InvalidPaginationToken" => {
            (ErrorCode::ValidationError, false)
        }

        _ => match http_status {
            Some(401 | 403) => (ErrorCode::ProviderAccessDenied, false),
            Some(404) => (ErrorCode::NotFound, false),
            Some(409) => (ErrorCode::ResourceConflict, false),
            Some(400 | 422) => (ErrorCode::ValidationError, false),
            Some(429) => (ErrorCode::ProviderThrottled, true),
            Some(500..=599) | None => (ErrorCode::ProviderTimeout, true),
            Some(_) => (ErrorCode::ProviderTimeout, true),
        },
    }
}

fn sanitize_aws_error_message(raw: &str) -> String {
    // Redact any accidental AKIA/ASIA access key IDs or signature/token fragments.
    let mut out = String::with_capacity(raw.len());
    for word in raw.split_inclusive(char::is_whitespace) {
        let trimmed = word.trim_end_matches(|c: char| c.is_whitespace());
        let ws = &word[trimmed.len()..];
        let clean = trimmed.trim_matches(|c: char| matches!(c, ',' | ';' | '\'' | '"' | '(' | ')'));
        if (clean.starts_with("AKIA") || clean.starts_with("ASIA")) && clean.len() >= 16 {
            out.push_str(&mask_access_key_id(clean));
            out.push_str(ws);
        } else if clean.contains("AWS4-HMAC-SHA256")
            || clean.starts_with("Signature=")
            || clean.starts_with("X-Amz-Security-Token=")
        {
            out.push_str("[REDACTED]");
            out.push_str(ws);
        } else {
            out.push_str(word);
        }
    }
    out
}

fn map_route53_sdk_error<E>(operation: &str, err: aws_sdk_route53::error::SdkError<E>) -> CoreError
where
    E: ProvideErrorMetadata + std::fmt::Display + std::fmt::Debug,
{
    let req_id = err.meta().request_id().map(ToString::to_string);
    let aws_code = err.meta().code().map(ToString::to_string);
    let aws_msg = err.meta().message().unwrap_or("").to_string();
    let http_status = match &err {
        aws_sdk_route53::error::SdkError::ServiceError(svc) => Some(svc.raw().status().as_u16()),
        _ => None,
    };

    let (mapped_code, retryable) = match &err {
        aws_sdk_route53::error::SdkError::TimeoutError(_)
        | aws_sdk_route53::error::SdkError::DispatchFailure(_) => {
            (ErrorCode::ProviderTimeout, true)
        }
        _ => classify_route53_error(aws_code.as_deref(), http_status, &aws_msg),
    };

    let msg = match aws_code.as_deref() {
        Some(c) if !c.is_empty() => {
            let safe_detail = if aws_msg.is_empty() {
                "request rejected".to_string()
            } else {
                sanitize_aws_error_message(&aws_msg)
            };
            format!("AWS Route53 {operation} failed ({c}): {safe_detail}")
        }
        _ => format!(
            "AWS Route53 {operation} failed: {}",
            sanitize_aws_error_message(&err.to_string())
        ),
    };

    let mut out = CoreError::new(mapped_code, msg);
    out.retryable = retryable;
    if let Some(id) = req_id {
        out = out.with_aws_request_id(id);
    }
    out
}

/// C04 credential source configuration for live Route 53 SDK clients (Mode 1 Access Key & Mode 2 STS).
///
/// Secrets are zeroized on drop and strictly redacted in `Debug`.
#[derive(Clone)]
pub enum Route53CredentialsConfig {
    /// Mode 1: Static IAM Access Key + Secret Access Key.
    AccessKey {
        access_key_id: String,
        secret_access_key: Zeroizing<String>,
        region: String,
    },
    /// Mode 2 (pre-issued): Temporary STS `AssumedRoleSession`.
    AssumedSession {
        session: AssumedRoleSession,
        region: String,
    },
    /// Mode 2 (auto-refreshing): STS `AssumeRole` backed by C04 `StsSessionCache` + `StsClientFactory`.
    AssumeRole {
        spec: AssumeRoleRequestSpec,
        source_access_key: Option<(String, Zeroizing<String>)>,
        region: String,
    },
    /// Ambient runtime workload IAM identity (EC2/ECS/IRSA/Env).
    Workload { region: String },
}

impl fmt::Debug for Route53CredentialsConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::AccessKey {
                access_key_id,
                region,
                ..
            } => f
                .debug_struct("AccessKey")
                .field("access_key_id_masked", &mask_access_key_id(access_key_id))
                .field("secret_access_key", &"[REDACTED]")
                .field("region", region)
                .finish(),
            Self::AssumedSession { session, region } => f
                .debug_struct("AssumedSession")
                .field(
                    "access_key_id_masked",
                    &mask_access_key_id(&session.access_key_id),
                )
                .field("secret_access_key", &"[REDACTED]")
                .field("session_token", &"[REDACTED]")
                .field("assumed_role_arn", &session.assumed_role_arn)
                .field("expiration", &session.expiration)
                .field("region", region)
                .finish(),
            Self::AssumeRole {
                spec,
                source_access_key,
                region,
            } => f
                .debug_struct("AssumeRole")
                .field("credential_id", &spec.credential_id)
                .field("role_arn", &spec.role_arn)
                .field(
                    "external_id",
                    &spec.external_id.as_ref().map(|_| "[REDACTED]"),
                )
                .field(
                    "source_access_key_masked",
                    &source_access_key
                        .as_ref()
                        .map(|(ak, _)| mask_access_key_id(ak)),
                )
                .field("region", region)
                .finish(),
            Self::Workload { region } => {
                f.debug_struct("Workload").field("region", region).finish()
            }
        }
    }
}

impl Route53CredentialsConfig {
    /// Build a validated [`Route53CredentialsConfig`] from a C04 [`CloudCredentialSecretPayload`].
    pub fn from_c04_payload(
        payload: &CloudCredentialSecretPayload,
        ctx: &CloudCallContext,
        source_access_key: Option<(&str, &str)>,
        region: Option<&str>,
    ) -> CoreResult<Self> {
        let resolved_region = region
            .map(str::trim)
            .filter(|r| !r.is_empty())
            .unwrap_or(ROUTE53_GLOBAL_REGION)
            .to_string();

        match payload {
            CloudCredentialSecretPayload::AccessKey {
                access_key_id,
                secret_access_key,
            } => {
                let ak = validate_access_key_id(access_key_id)?;
                let sk = validate_secret_access_key(secret_access_key)?;
                Ok(Self::AccessKey {
                    access_key_id: ak,
                    secret_access_key: sk,
                    region: resolved_region,
                })
            }
            CloudCredentialSecretPayload::AssumeRole {
                role_arn,
                external_id,
                session_name,
                duration_seconds,
                inline_session_policy,
                ..
            } => {
                let (valid_role_arn, aws_account_id) = validate_role_arn(role_arn)?;
                let valid_ext = match external_id.as_deref() {
                    Some(raw) => Some(validate_external_id(raw)?),
                    None => None,
                };
                cp_core::validate_assume_role_duration_seconds(*duration_seconds)?;
                let src = match source_access_key {
                    Some((ak, sk)) => {
                        Some((validate_access_key_id(ak)?, validate_secret_access_key(sk)?))
                    }
                    None => None,
                };
                Ok(Self::AssumeRole {
                    spec: AssumeRoleRequestSpec {
                        account_id: ctx.account_id,
                        aws_account_id,
                        credential_id: ctx.credential_id,
                        credential_version: ctx.credential_version,
                        role_arn: valid_role_arn,
                        external_id: valid_ext,
                        session_name: session_name.clone(),
                        duration_seconds: *duration_seconds,
                        inline_policy: inline_session_policy.clone(),
                    },
                    source_access_key: src,
                    region: resolved_region,
                })
            }
        }
    }
}

#[derive(Clone)]
struct DynamicStsRoute53Source {
    spec: AssumeRoleRequestSpec,
    source_access_key: Option<(String, Zeroizing<String>)>,
    sts_cache: Arc<StsSessionCache>,
    sts_factory: Arc<dyn StsClientFactory>,
    region: String,
    cached_clients: Arc<RwLock<Option<(String, Route53SdkClient, Route53SdkClient)>>>,
}

impl DynamicStsRoute53Source {
    async fn resolve_clients(
        &self,
        ctx: &CloudCallContext,
    ) -> CoreResult<(Route53SdkClient, Route53SdkClient)> {
        let sts_client = match &self.source_access_key {
            Some((ak, sk)) => {
                self.sts_factory
                    .client_for_access_key(ak, sk, &self.region)
                    .await?
            }
            None => self.sts_factory.client_for_workload(&self.region).await?,
        };

        let session = self
            .sts_cache
            .get_or_assume_role(sts_client.as_ref(), ctx, &self.spec)
            .await?;

        let cache_tag = format!(
            "{}:{}",
            session.access_key_id,
            session.expiration.timestamp()
        );
        if let Ok(guard) = self.cached_clients.read() {
            if let Some((tag, read_c, write_c)) = guard.as_ref() {
                if tag == &cache_tag {
                    return Ok((read_c.clone(), write_c.clone()));
                }
            }
        }

        let read_cfg = build_sdk_config_from_credentials(
            &self.region,
            &session.access_key_id,
            &session.secret_access_key,
            Some(&session.session_token),
            Some(session.expiration),
            read_only_retry_config(),
            read_only_timeout_config(),
        )
        .await;
        let write_cfg = build_sdk_config_from_credentials(
            &self.region,
            &session.access_key_id,
            &session.secret_access_key,
            Some(&session.session_token),
            Some(session.expiration),
            mutation_retry_config(),
            mutation_timeout_config(),
        )
        .await;
        let read_client = Route53SdkClient::new(&read_cfg);
        let write_client = Route53SdkClient::new(&write_cfg);

        if let Ok(mut guard) = self.cached_clients.write() {
            *guard = Some((cache_tag, read_client.clone(), write_client.clone()));
        }
        Ok((read_client, write_client))
    }
}

/// Extension trait adding typed `A`/`AAAA`/`CNAME`/`TXT` + `CREATE`/`UPSERT`/`DELETE` operations
/// over [`Route53Client`].
#[async_trait]
pub trait Route53TypedClient: Route53Client {
    async fn list_typed_resource_record_sets(
        &self,
        ctx: &CloudCallContext,
        hosted_zone_id: &str,
    ) -> CoreResult<Vec<Route53TypedRecordSet>>;

    async fn change_typed_record_set(
        &self,
        ctx: &CloudCallContext,
        hosted_zone_id: &str,
        action: Route53ChangeAction,
        record: &Route53TypedRecordSet,
    ) -> CoreResult<String>;
}

/// Live AWS SDK implementation of [`cp_core::Route53Client`] and [`Route53TypedClient`].
///
/// Uses `read_only_retry_config()` (4 attempts, 15s timeout) for read operations and
/// `mutation_retry_config()` (1 attempt, 30s timeout) for `ChangeResourceRecordSets`.
#[derive(Clone)]
pub struct AwsSdkRoute53Client {
    read_client: Route53SdkClient,
    write_client: Route53SdkClient,
    dynamic_sts: Option<DynamicStsRoute53Source>,
    masked_identity: String,
}

impl fmt::Debug for AwsSdkRoute53Client {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AwsSdkRoute53Client")
            .field("identity", &self.masked_identity)
            .field("uses_dynamic_sts", &self.dynamic_sts.is_some())
            .finish()
    }
}

impl AwsSdkRoute53Client {
    /// Construct from an existing [`aws_config::SdkConfig`].
    #[must_use]
    pub fn from_sdk_config(cfg: &aws_config::SdkConfig) -> Self {
        let read_conf = aws_sdk_route53::config::Builder::from(cfg)
            .retry_config(read_only_retry_config())
            .timeout_config(read_only_timeout_config())
            .build();
        let write_conf = aws_sdk_route53::config::Builder::from(cfg)
            .retry_config(mutation_retry_config())
            .timeout_config(mutation_timeout_config())
            .build();
        Self {
            read_client: Route53SdkClient::from_conf(read_conf),
            write_client: Route53SdkClient::from_conf(write_conf),
            dynamic_sts: None,
            masked_identity: "sdk_config".to_string(),
        }
    }

    /// Construct from separate read and write [`aws_config::SdkConfig`] profiles.
    #[must_use]
    pub fn from_read_write_sdk_configs(
        read_cfg: &aws_config::SdkConfig,
        write_cfg: &aws_config::SdkConfig,
    ) -> Self {
        Self {
            read_client: Route53SdkClient::new(read_cfg),
            write_client: Route53SdkClient::new(write_cfg),
            dynamic_sts: None,
            masked_identity: "sdk_config_rw".to_string(),
        }
    }

    /// Construct directly from a pre-configured [`aws_sdk_route53::Client`].
    #[must_use]
    pub fn from_raw_client(client: Route53SdkClient) -> Self {
        Self {
            read_client: client.clone(),
            write_client: client,
            dynamic_sts: None,
            masked_identity: "raw_client".to_string(),
        }
    }

    /// Construct for C04 Mode 1 static Access Key credentials.
    pub async fn from_access_key(
        access_key_id: &str,
        secret_access_key: &str,
        region: Option<&str>,
    ) -> CoreResult<Self> {
        let ak = validate_access_key_id(access_key_id)?;
        let sk = validate_secret_access_key(secret_access_key)?;
        let region = region
            .map(str::trim)
            .filter(|r| !r.is_empty())
            .unwrap_or(ROUTE53_GLOBAL_REGION);

        let read_cfg = build_sdk_config_from_credentials(
            region,
            &ak,
            &sk,
            None,
            None,
            read_only_retry_config(),
            read_only_timeout_config(),
        )
        .await;
        let write_cfg = build_sdk_config_from_credentials(
            region,
            &ak,
            &sk,
            None,
            None,
            mutation_retry_config(),
            mutation_timeout_config(),
        )
        .await;

        Ok(Self {
            read_client: Route53SdkClient::new(&read_cfg),
            write_client: Route53SdkClient::new(&write_cfg),
            dynamic_sts: None,
            masked_identity: format!("access_key:{}", mask_access_key_id(&ak)),
        })
    }

    /// Construct for C04 Mode 2 from an in-memory temporary [`AssumedRoleSession`].
    pub async fn from_assumed_session(session: &AssumedRoleSession, region: Option<&str>) -> Self {
        let region = region
            .map(str::trim)
            .filter(|r| !r.is_empty())
            .unwrap_or(ROUTE53_GLOBAL_REGION);

        let read_cfg = build_sdk_config_from_credentials(
            region,
            &session.access_key_id,
            &session.secret_access_key,
            Some(&session.session_token),
            Some(session.expiration),
            read_only_retry_config(),
            read_only_timeout_config(),
        )
        .await;
        let write_cfg = build_sdk_config_from_credentials(
            region,
            &session.access_key_id,
            &session.secret_access_key,
            Some(&session.session_token),
            Some(session.expiration),
            mutation_retry_config(),
            mutation_timeout_config(),
        )
        .await;

        Self {
            read_client: Route53SdkClient::new(&read_cfg),
            write_client: Route53SdkClient::new(&write_cfg),
            dynamic_sts: None,
            masked_identity: format!(
                "sts_session:{}:{}",
                session.assumed_role_arn,
                mask_access_key_id(&session.access_key_id)
            ),
        }
    }

    /// Construct using the ambient runtime workload IAM role.
    pub async fn from_workload_env(region: Option<&str>) -> Self {
        let region = region
            .map(str::trim)
            .filter(|r| !r.is_empty())
            .unwrap_or(ROUTE53_GLOBAL_REGION);
        let read_cfg =
            build_workload_sdk_config(region, read_only_retry_config(), read_only_timeout_config())
                .await;
        let write_cfg =
            build_workload_sdk_config(region, mutation_retry_config(), mutation_timeout_config())
                .await;
        Self {
            read_client: Route53SdkClient::new(&read_cfg),
            write_client: Route53SdkClient::new(&write_cfg),
            dynamic_sts: None,
            masked_identity: "workload_env".to_string(),
        }
    }

    /// Construct from a [`Route53CredentialsConfig`] (supports Mode 1 AccessKey and Mode 2 auto-refreshing STS).
    pub async fn from_credentials_config(
        creds: Route53CredentialsConfig,
        sts_cache: Option<Arc<StsSessionCache>>,
        sts_factory: Option<Arc<dyn StsClientFactory>>,
    ) -> CoreResult<Self> {
        match creds {
            Route53CredentialsConfig::AccessKey {
                access_key_id,
                secret_access_key,
                region,
            } => Self::from_access_key(&access_key_id, &secret_access_key, Some(&region)).await,
            Route53CredentialsConfig::AssumedSession { session, region } => {
                Ok(Self::from_assumed_session(&session, Some(&region)).await)
            }
            Route53CredentialsConfig::Workload { region } => {
                Ok(Self::from_workload_env(Some(&region)).await)
            }
            Route53CredentialsConfig::AssumeRole {
                spec,
                source_access_key,
                region,
            } => {
                let cache = sts_cache.unwrap_or_default();
                let factory = sts_factory.ok_or_else(|| {
                    CoreError::new(
                        ErrorCode::ValidationError,
                        "StsClientFactory is required for AssumeRole Route53 credentials",
                    )
                })?;
                let placeholder_cfg = build_workload_sdk_config(
                    &region,
                    read_only_retry_config(),
                    read_only_timeout_config(),
                )
                .await;
                let placeholder = Route53SdkClient::new(&placeholder_cfg);
                let role_arn = spec.role_arn.clone();
                Ok(Self {
                    read_client: placeholder.clone(),
                    write_client: placeholder,
                    dynamic_sts: Some(DynamicStsRoute53Source {
                        spec,
                        source_access_key,
                        sts_cache: cache,
                        sts_factory: factory,
                        region,
                        cached_clients: Arc::new(RwLock::new(None)),
                    }),
                    masked_identity: format!("assume_role:{role_arn}"),
                })
            }
        }
    }

    /// Construct directly from a C04 [`CloudCredentialSecretPayload`] (Mode 1 or Mode 2 STS).
    pub async fn from_c04_credential_payload(
        payload: &CloudCredentialSecretPayload,
        ctx: &CloudCallContext,
        source_access_key: Option<(&str, &str)>,
        sts_cache: Option<Arc<StsSessionCache>>,
        sts_factory: Option<Arc<dyn StsClientFactory>>,
        region: Option<&str>,
    ) -> CoreResult<Self> {
        let cfg =
            Route53CredentialsConfig::from_c04_payload(payload, ctx, source_access_key, region)?;
        Self::from_credentials_config(cfg, sts_cache, sts_factory).await
    }

    async fn read_client_for(&self, ctx: &CloudCallContext) -> CoreResult<Route53SdkClient> {
        if let Some(dyn_sts) = &self.dynamic_sts {
            let (read_c, _) = dyn_sts.resolve_clients(ctx).await?;
            Ok(read_c)
        } else {
            Ok(self.read_client.clone())
        }
    }

    async fn write_client_for(&self, ctx: &CloudCallContext) -> CoreResult<Route53SdkClient> {
        if let Some(dyn_sts) = &self.dynamic_sts {
            let (_, write_c) = dyn_sts.resolve_clients(ctx).await?;
            Ok(write_c)
        } else {
            Ok(self.write_client.clone())
        }
    }
}

#[async_trait]
impl Route53Client for AwsSdkRoute53Client {
    async fn list_hosted_zones(
        &self,
        ctx: &CloudCallContext,
    ) -> CoreResult<Vec<Route53HostedZone>> {
        let client = self.read_client_for(ctx).await?;
        let mut zones = Vec::new();
        let mut marker: Option<String> = None;

        for _ in 0..MAX_PAGINATION_PAGES {
            let mut req = client.list_hosted_zones();
            if let Some(m) = marker.as_deref() {
                req = req.marker(m);
            }
            let resp = req
                .send()
                .await
                .map_err(|e| map_route53_sdk_error("ListHostedZones", e))?;

            for hz in resp.hosted_zones() {
                let id = normalize_hosted_zone_id(hz.id())?;
                let is_private = hz.config().is_some_and(|c| c.private_zone());
                zones.push(Route53HostedZone {
                    id,
                    name: hz.name().to_string(),
                    is_private,
                });
            }

            if resp.is_truncated() {
                match resp.next_marker() {
                    Some(next) if !next.is_empty() && marker.as_deref() != Some(next) => {
                        marker = Some(next.to_string());
                    }
                    _ => break,
                }
            } else {
                break;
            }
        }

        Ok(zones)
    }

    async fn list_resource_record_sets(
        &self,
        ctx: &CloudCallContext,
        hosted_zone_id: &str,
    ) -> CoreResult<Vec<Route53RecordSet>> {
        let typed = self
            .list_typed_resource_record_sets(ctx, hosted_zone_id)
            .await?;
        Ok(typed
            .into_iter()
            .filter_map(|r| {
                let core_ty = DnsRecordType::try_from(r.record_type).ok()?;
                Some(Route53RecordSet {
                    name: r.name,
                    record_type: core_ty,
                    ttl: r.ttl,
                    values: r.values,
                })
            })
            .collect())
    }

    async fn upsert_record_set(
        &self,
        ctx: &CloudCallContext,
        hosted_zone_id: &str,
        record: &Route53RecordSet,
    ) -> CoreResult<String> {
        self.change_typed_record_set(
            ctx,
            hosted_zone_id,
            Route53ChangeAction::Upsert,
            &Route53TypedRecordSet::from(record.clone()),
        )
        .await
    }

    async fn delete_record_set(
        &self,
        ctx: &CloudCallContext,
        hosted_zone_id: &str,
        record: &Route53RecordSet,
    ) -> CoreResult<String> {
        self.change_typed_record_set(
            ctx,
            hosted_zone_id,
            Route53ChangeAction::Delete,
            &Route53TypedRecordSet::from(record.clone()),
        )
        .await
    }

    async fn get_change_status(
        &self,
        ctx: &CloudCallContext,
        change_id: &str,
    ) -> CoreResult<String> {
        let client = self.read_client_for(ctx).await?;
        let trimmed = change_id.trim();
        let norm_change_id = trimmed.strip_prefix("/change/").unwrap_or(trimmed);
        if norm_change_id.is_empty() {
            return Err(
                CoreError::new(ErrorCode::ValidationError, "change_id cannot be empty")
                    .with_detail("change_id", "empty change_id"),
            );
        }
        let resp = client
            .get_change()
            .id(norm_change_id)
            .send()
            .await
            .map_err(|e| map_route53_sdk_error("GetChange", e))?;
        let status = resp
            .change_info()
            .map(|ci| ci.status().as_str().to_string())
            .ok_or_else(|| {
                CoreError::new(
                    ErrorCode::InternalError,
                    "AWS Route53 GetChange response omitted change_info",
                )
            })?;
        Ok(status)
    }
}

#[async_trait]
impl Route53TypedClient for AwsSdkRoute53Client {
    async fn list_typed_resource_record_sets(
        &self,
        ctx: &CloudCallContext,
        hosted_zone_id: &str,
    ) -> CoreResult<Vec<Route53TypedRecordSet>> {
        let zone_id = normalize_hosted_zone_id(hosted_zone_id)?;
        let client = self.read_client_for(ctx).await?;

        let mut records = Vec::new();
        let mut next_name: Option<String> = None;
        let mut next_type: Option<RrType> = None;
        let mut next_identifier: Option<String> = None;

        for _ in 0..MAX_PAGINATION_PAGES {
            let mut req = client.list_resource_record_sets().hosted_zone_id(&zone_id);
            if let Some(ref n) = next_name {
                req = req.start_record_name(n);
            }
            if let Some(ref t) = next_type {
                req = req.start_record_type(t.clone());
            }
            if let Some(ref id) = next_identifier {
                req = req.start_record_identifier(id);
            }

            let resp = req
                .send()
                .await
                .map_err(|e| map_route53_sdk_error("ListResourceRecordSets", e))?;

            for rrs in resp.resource_record_sets() {
                let Some(record_type) = Route53RecordType::from_sdk_rr_type(rrs.r#type()) else {
                    continue;
                };
                // Skip alias-only RRSets (no ResourceRecords list) so unmanaged alias targets are untouched.
                if rrs.alias_target().is_some() && rrs.resource_records().is_empty() {
                    continue;
                }
                let values: Vec<String> = rrs
                    .resource_records()
                    .iter()
                    .map(|rr| rr.value().to_string())
                    .collect();
                if values.is_empty() {
                    continue;
                }
                records.push(Route53TypedRecordSet {
                    name: rrs.name().to_string(),
                    record_type,
                    ttl: rrs.ttl().unwrap_or(60),
                    values,
                });
            }

            if resp.is_truncated() {
                let Some(n) = resp.next_record_name() else {
                    break;
                };
                let t = resp.next_record_type().cloned();
                let ident = resp.next_record_identifier().map(ToString::to_string);
                if next_name.as_deref() == Some(n) && next_type == t && next_identifier == ident {
                    break;
                }
                next_name = Some(n.to_string());
                next_type = t;
                next_identifier = ident;
            } else {
                break;
            }
        }

        Ok(records)
    }

    async fn change_typed_record_set(
        &self,
        ctx: &CloudCallContext,
        hosted_zone_id: &str,
        action: Route53ChangeAction,
        record: &Route53TypedRecordSet,
    ) -> CoreResult<String> {
        let zone_id = normalize_hosted_zone_id(hosted_zone_id)?;
        let fqdn = to_route53_fqdn(&record.name)?;
        let ttl = i64::from(validate_ttl(i32::try_from(record.ttl).map_err(|_| {
            CoreError::new(ErrorCode::ValidationError, "TTL overflows i32")
        })?)?);
        let values = normalize_record_values(record.record_type, &record.values)?;
        let client = self.write_client_for(ctx).await?;

        let mut rr_list = Vec::with_capacity(values.len());
        for val in values {
            rr_list.push(ResourceRecord::builder().value(val).build().map_err(|e| {
                CoreError::new(
                    ErrorCode::ValidationError,
                    format!("failed to build Route53 ResourceRecord: {e}"),
                )
            })?);
        }

        let rrs = ResourceRecordSet::builder()
            .name(fqdn)
            .r#type(record.record_type.to_sdk_rr_type())
            .ttl(ttl)
            .set_resource_records(Some(rr_list))
            .build()
            .map_err(|e| {
                CoreError::new(
                    ErrorCode::ValidationError,
                    format!("failed to build Route53 ResourceRecordSet: {e}"),
                )
            })?;

        let change = Change::builder()
            .action(action.to_sdk_action())
            .resource_record_set(rrs)
            .build()
            .map_err(|e| {
                CoreError::new(
                    ErrorCode::ValidationError,
                    format!("failed to build Route53 Change: {e}"),
                )
            })?;

        let batch = ChangeBatch::builder()
            .changes(change)
            .build()
            .map_err(|e| {
                CoreError::new(
                    ErrorCode::ValidationError,
                    format!("failed to build Route53 ChangeBatch: {e}"),
                )
            })?;

        let resp = client
            .change_resource_record_sets()
            .hosted_zone_id(zone_id)
            .change_batch(batch)
            .send()
            .await
            .map_err(|e| map_route53_sdk_error("ChangeResourceRecordSets", e))?;

        let change_id = resp
            .change_info()
            .map(|ci| ci.id().to_string())
            .ok_or_else(|| {
                CoreError::new(
                    ErrorCode::InternalError,
                    "AWS Route53 ChangeResourceRecordSets omitted change_info",
                )
            })?;
        Ok(change_id)
    }
}

#[derive(Default)]
struct ZoneResolutionCache {
    by_norm_id: HashMap<String, String>,
    by_norm_name: HashMap<String, Vec<String>>,
}

/// Route 53 [`DnsProvider`] adapter supporting both `Arc<dyn Route53Client>` (e.g. `SimAwsSuite`)
/// and live [`AwsSdkRoute53Client`].
pub struct Route53DnsProvider {
    client: Arc<dyn Route53Client>,
    typed_client: Option<Arc<dyn Route53TypedClient>>,
    ctx: CloudCallContext,
    zone_cache: RwLock<ZoneResolutionCache>,
}

impl fmt::Debug for Route53DnsProvider {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Route53DnsProvider")
            .field("aws_account_id", &self.ctx.aws_account_id)
            .field("region", &self.ctx.region)
            .field("credential_id", &self.ctx.credential_id)
            .field("has_typed_client", &self.typed_client.is_some())
            .finish()
    }
}

impl Route53DnsProvider {
    /// Construct from an injectable [`Route53Client`] (e.g. `Arc<SimAwsSuite>`).
    #[must_use]
    pub fn new(client: Arc<dyn Route53Client>, ctx: CloudCallContext) -> Self {
        Self {
            client,
            typed_client: None,
            ctx,
            zone_cache: RwLock::new(ZoneResolutionCache::default()),
        }
    }

    /// Construct from a live [`AwsSdkRoute53Client`], enabling both core `DnsProvider` and typed
    /// `A`/`AAAA`/`CNAME`/`TXT` + atomic `CREATE` support.
    #[must_use]
    pub fn from_sdk_client(client: Arc<AwsSdkRoute53Client>, ctx: CloudCallContext) -> Self {
        let base: Arc<dyn Route53Client> = client.clone();
        let typed: Arc<dyn Route53TypedClient> = client;
        Self {
            client: base,
            typed_client: Some(typed),
            ctx,
            zone_cache: RwLock::new(ZoneResolutionCache::default()),
        }
    }

    /// Construct from any [`Route53TypedClient`] implementation.
    #[must_use]
    pub fn with_typed_client(client: Arc<dyn Route53TypedClient>, ctx: CloudCallContext) -> Self {
        let base: Arc<dyn Route53Client> = client.clone();
        Self {
            client: base,
            typed_client: Some(client),
            ctx,
            zone_cache: RwLock::new(ZoneResolutionCache::default()),
        }
    }

    async fn refresh_zone_cache(&self) -> CoreResult<Vec<DnsZoneInfo>> {
        let raw_zones = self.client.list_hosted_zones(&self.ctx).await?;
        let mut by_norm_id = HashMap::new();
        let mut by_norm_name: HashMap<String, Vec<String>> = HashMap::new();
        let mut out = Vec::with_capacity(raw_zones.len());

        for z in raw_zones {
            let norm_id = normalize_hosted_zone_id(&z.id)?;
            let norm_name = normalize_dns_name(&z.name)?;
            by_norm_id.insert(norm_id.clone(), z.id.clone());
            by_norm_name
                .entry(norm_name.clone())
                .or_default()
                .push(z.id.clone());
            out.push(DnsZoneInfo {
                zone_id: norm_id,
                zone_name: norm_name,
            });
        }

        if let Ok(mut guard) = self.zone_cache.write() {
            guard.by_norm_id = by_norm_id;
            guard.by_norm_name = by_norm_name;
        }
        Ok(out)
    }

    /// Resolve a zone identifier (either `/hostedzone/Z...`, `Z...`, or zone domain name `example.com`)
    /// into `(normalized_zone_id, raw_client_zone_id)`.
    async fn resolve_zone(&self, zone: &str) -> CoreResult<(String, String)> {
        let trimmed = zone.trim();
        if trimmed.is_empty() {
            return Err(
                CoreError::new(ErrorCode::ValidationError, "DNS zone cannot be empty")
                    .with_detail("zone", "empty zone"),
            );
        }

        let is_domain_name = !trimmed.starts_with("/hostedzone/") && trimmed.contains('.');
        if is_domain_name {
            let norm_name = normalize_dns_name(trimmed)?;
            let cached = self
                .zone_cache
                .read()
                .ok()
                .and_then(|g| g.by_norm_name.get(&norm_name).cloned());

            let matches = match cached {
                Some(m) if !m.is_empty() => m,
                _ => {
                    self.refresh_zone_cache().await?;
                    self.zone_cache
                        .read()
                        .ok()
                        .and_then(|g| g.by_norm_name.get(&norm_name).cloned())
                        .unwrap_or_default()
                }
            };

            return match matches.len() {
                0 => Err(CoreError::new(
                    ErrorCode::NotFound,
                    format!("Route 53 hosted zone '{norm_name}' not found"),
                )),
                1 => {
                    let raw_id = matches[0].clone();
                    let norm_id = normalize_hosted_zone_id(&raw_id)?;
                    Ok((norm_id, raw_id))
                }
                _ => Err(CoreError::new(
                    ErrorCode::ResourceConflict,
                    format!(
                        "multiple Route 53 hosted zones match '{norm_name}'; specify hosted zone ID"
                    ),
                )),
            };
        }

        let norm_id = normalize_hosted_zone_id(trimmed)?;
        let raw_id = self
            .zone_cache
            .read()
            .ok()
            .and_then(|g| g.by_norm_id.get(&norm_id).cloned())
            .unwrap_or_else(|| norm_id.clone());
        Ok((norm_id, raw_id))
    }

    async fn fetch_all_typed_raw(&self, zid: &str) -> CoreResult<Vec<Route53TypedRecordSet>> {
        if let Some(typed) = &self.typed_client {
            typed.list_typed_resource_record_sets(&self.ctx, zid).await
        } else {
            let sets = self
                .client
                .list_resource_record_sets(&self.ctx, zid)
                .await?;
            Ok(sets.into_iter().map(Route53TypedRecordSet::from).collect())
        }
    }

    async fn list_all_typed_in_zone(
        &self,
        norm_zone_id: &str,
        raw_zone_id: &str,
    ) -> CoreResult<(String, Vec<Route53TypedRecordSet>)> {
        match self.fetch_all_typed_raw(raw_zone_id).await {
            Ok(records) => Ok((raw_zone_id.to_string(), records)),
            Err(err) if err.code == ErrorCode::NotFound && raw_zone_id == norm_zone_id => {
                // Backend (e.g. SimAwsSuite) might have been seeded with `/hostedzone/Z...`.
                self.refresh_zone_cache().await?;
                let refreshed_raw = self
                    .zone_cache
                    .read()
                    .ok()
                    .and_then(|g| g.by_norm_id.get(norm_zone_id).cloned());
                if let Some(r) = refreshed_raw {
                    if r != raw_zone_id {
                        let records = self.fetch_all_typed_raw(&r).await?;
                        return Ok((r, records));
                    }
                }
                Err(err)
            }
            Err(err) => Err(err),
        }
    }

    async fn write_record_set(
        &self,
        raw_zone_id: &str,
        action: Route53ChangeAction,
        record: &Route53TypedRecordSet,
    ) -> CoreResult<String> {
        if let Some(typed) = &self.typed_client {
            return typed
                .change_typed_record_set(&self.ctx, raw_zone_id, action, record)
                .await;
        }

        let core_ty = DnsRecordType::try_from(record.record_type)?;
        let core_rec = Route53RecordSet {
            name: record.name.clone(),
            record_type: core_ty,
            ttl: record.ttl,
            values: record.values.clone(),
        };
        match action {
            Route53ChangeAction::Create | Route53ChangeAction::Upsert => {
                self.client
                    .upsert_record_set(&self.ctx, raw_zone_id, &core_rec)
                    .await
            }
            Route53ChangeAction::Delete => {
                self.client
                    .delete_record_set(&self.ctx, raw_zone_id, &core_rec)
                    .await
            }
        }
    }

    /// Query Route 53 change batch status (`PENDING` / `INSYNC`).
    pub async fn get_change_status(&self, change_id: &str) -> CoreResult<String> {
        self.client.get_change_status(&self.ctx, change_id).await
    }

    /// Poll Route 53 `GetChange` up to `max_polls` times to distinguish `Verified` (`INSYNC`)
    /// from `WaitingCache` (`PENDING`).
    pub async fn wait_for_change_insync(
        &self,
        change_id: &str,
        max_polls: usize,
        poll_interval: Duration,
    ) -> CoreResult<DnsPropagationStatus> {
        let polls = max_polls.max(1);
        for idx in 0..polls {
            let status = self.get_change_status(change_id).await?;
            if status.eq_ignore_ascii_case("INSYNC") {
                return Ok(DnsPropagationStatus::Verified);
            }
            if idx + 1 < polls && !poll_interval.is_zero() {
                tokio::time::sleep(poll_interval).await;
            }
        }
        Ok(DnsPropagationStatus::WaitingCache)
    }

    /// Atomically update ONLY our managed member(s) in a shared Route 53 RRSet while preserving
    /// all other/unmanaged members, guarded by `expected_version` CAS.
    #[allow(clippy::too_many_arguments)]
    pub async fn upsert_shared_member_preserving_others(
        &self,
        zone: &str,
        fqdn: &str,
        record_type: Route53RecordType,
        previous_managed_values: &[String],
        new_managed_values: &[String],
        ttl: i32,
        expected_version: Option<&str>,
    ) -> CoreResult<DnsSyncResult> {
        let core_ty = DnsRecordType::try_from(record_type)?;
        let norm_fqdn = normalize_dns_name(fqdn)?;
        let valid_ttl = validate_ttl(ttl)?;
        let new_managed = normalize_record_values(record_type, new_managed_values)?;
        let prev_set: BTreeSet<String> = previous_managed_values
            .iter()
            .map(|v| normalize_comparable_value(record_type, v))
            .collect();

        let (norm_zone_id, raw_zone_id) = self.resolve_zone(zone).await?;
        let (effective_raw_zone_id, records) = self
            .list_all_typed_in_zone(&norm_zone_id, &raw_zone_id)
            .await?;

        let provider_record_id = build_provider_record_id(&norm_zone_id, &norm_fqdn, record_type);

        // Reject same-name CNAME conflicts for A/AAAA/TXT.
        if record_type != Route53RecordType::Cname
            && records.iter().any(|r| {
                r.record_type == Route53RecordType::Cname
                    && normalize_dns_name(&r.name).is_ok_and(|n| n == norm_fqdn)
            })
        {
            return Ok(DnsSyncResult {
                record_type: core_ty,
                status: DnsSyncState::ConflictExternal,
                provider_record_id: Some(provider_record_id),
                new_version: None,
                message: Some(format!(
                    "conflict: CNAME RRSet already exists at {norm_fqdn}"
                )),
            });
        }

        let existing = records.into_iter().find(|r| {
            r.record_type == record_type
                && normalize_dns_name(&r.name).is_ok_and(|n| n == norm_fqdn)
        });

        match (expected_version, existing) {
            (Some(exp), None) => Ok(DnsSyncResult {
                record_type: core_ty,
                status: DnsSyncState::ConflictExternal,
                provider_record_id: Some(provider_record_id),
                new_version: None,
                message: Some(format!(
                    "conflict: expected RRSet version {exp}, but {norm_fqdn} ({}) is absent",
                    record_type.as_str()
                )),
            }),
            (None, Some(ex)) => {
                let current_version = compute_rrset_version(record_type, ex.ttl, &ex.values);
                Ok(DnsSyncResult {
                    record_type: core_ty,
                    status: DnsSyncState::ConflictExternal,
                    provider_record_id: Some(provider_record_id),
                    new_version: Some(current_version),
                    message: Some(format!(
                        "conflict: unmanaged {} RRSet already exists at {norm_fqdn} with values {:?}",
                        record_type.as_str(),
                        ex.values
                    )),
                })
            }
            (None, None) => {
                let target_record = Route53TypedRecordSet {
                    name: format!("{norm_fqdn}."),
                    record_type,
                    ttl: i64::from(valid_ttl),
                    values: new_managed.clone(),
                };
                let change_id = self
                    .write_record_set(
                        &effective_raw_zone_id,
                        Route53ChangeAction::Create,
                        &target_record,
                    )
                    .await?;
                let new_ver = compute_rrset_version(record_type, target_record.ttl, &new_managed);
                Ok(DnsSyncResult {
                    record_type: core_ty,
                    status: DnsSyncState::Synced,
                    provider_record_id: Some(provider_record_id),
                    new_version: Some(new_ver),
                    message: Some(format!("created RRSet (change_id={change_id})")),
                })
            }
            (Some(exp), Some(ex)) => {
                let current_version = compute_rrset_version(record_type, ex.ttl, &ex.values);
                if current_version != exp {
                    return Ok(DnsSyncResult {
                        record_type: core_ty,
                        status: DnsSyncState::ConflictExternal,
                        provider_record_id: Some(provider_record_id),
                        new_version: Some(current_version),
                        message: Some(format!(
                            "conflict: external modification detected at {norm_fqdn} (expected {exp}, found {:?})",
                            ex.values
                        )),
                    });
                }

                // Preserve unmanaged members (those not in previous_managed_values).
                let mut merged: BTreeSet<String> = ex
                    .values
                    .iter()
                    .map(|v| normalize_comparable_value(record_type, v))
                    .filter(|v| !prev_set.contains(v))
                    .collect();
                for v in new_managed {
                    merged.insert(v);
                }
                let final_values: Vec<String> = merged.into_iter().collect();
                let target_record = Route53TypedRecordSet {
                    name: ex.name,
                    record_type,
                    ttl: i64::from(valid_ttl),
                    values: final_values.clone(),
                };
                let change_id = self
                    .write_record_set(
                        &effective_raw_zone_id,
                        Route53ChangeAction::Upsert,
                        &target_record,
                    )
                    .await?;
                let new_ver = compute_rrset_version(record_type, target_record.ttl, &final_values);
                Ok(DnsSyncResult {
                    record_type: core_ty,
                    status: DnsSyncState::Synced,
                    provider_record_id: Some(provider_record_id),
                    new_version: Some(new_ver),
                    message: Some(format!("upserted shared RRSet (change_id={change_id})")),
                })
            }
        }
    }

    /// Query typed Route 53 records (`A`, `AAAA`, `CNAME`, `TXT`) for a given FQDN.
    pub async fn query_typed_records(
        &self,
        zone: &str,
        fqdn: &str,
        record_types: &[Route53RecordType],
    ) -> CoreResult<Vec<Route53TypedRecordSet>> {
        let norm_fqdn = normalize_dns_name(fqdn)?;
        let (norm_zone_id, raw_zone_id) = self.resolve_zone(zone).await?;
        let (_, records) = self
            .list_all_typed_in_zone(&norm_zone_id, &raw_zone_id)
            .await?;

        Ok(records
            .into_iter()
            .filter(|r| {
                (record_types.is_empty() || record_types.contains(&r.record_type))
                    && normalize_dns_name(&r.name).is_ok_and(|n| n == norm_fqdn)
            })
            .collect())
    }

    /// Create or CAS-upsert any typed Route 53 record (`A`, `AAAA`, `CNAME`, `TXT`) with conflict protection.
    pub async fn upsert_typed_record(
        &self,
        zone: &str,
        fqdn: &str,
        record_type: Route53RecordType,
        desired_values: &[String],
        ttl: i32,
        expected_version: Option<&str>,
    ) -> CoreResult<(DnsSyncState, Option<String>, String)> {
        let norm_fqdn = normalize_dns_name(fqdn)?;
        let valid_ttl = validate_ttl(ttl)?;
        let normalized_values = normalize_record_values(record_type, desired_values)?;
        let (norm_zone_id, raw_zone_id) = self.resolve_zone(zone).await?;
        let (effective_raw_zone_id, records) = self
            .list_all_typed_in_zone(&norm_zone_id, &raw_zone_id)
            .await?;

        // Check CNAME mutual exclusivity.
        let has_cname_conflict = if record_type == Route53RecordType::Cname {
            records.iter().any(|r| {
                r.record_type != Route53RecordType::Cname
                    && normalize_dns_name(&r.name).is_ok_and(|n| n == norm_fqdn)
            })
        } else {
            records.iter().any(|r| {
                r.record_type == Route53RecordType::Cname
                    && normalize_dns_name(&r.name).is_ok_and(|n| n == norm_fqdn)
            })
        };
        if has_cname_conflict {
            return Ok((
                DnsSyncState::ConflictExternal,
                None,
                format!("conflict: incompatible RRSet (CNAME exclusivity) exists at {norm_fqdn}"),
            ));
        }

        let existing = records.into_iter().find(|r| {
            r.record_type == record_type
                && normalize_dns_name(&r.name).is_ok_and(|n| n == norm_fqdn)
        });

        match (expected_version, existing) {
            (None, Some(ex)) => {
                let ver = compute_rrset_version(record_type, ex.ttl, &ex.values);
                Ok((
                    DnsSyncState::ConflictExternal,
                    Some(ver),
                    format!(
                        "conflict: unmanaged {} RRSet already exists at {norm_fqdn}",
                        record_type.as_str()
                    ),
                ))
            }
            (Some(exp), None) => Ok((
                DnsSyncState::ConflictExternal,
                None,
                format!("conflict: expected version {exp}, but RRSet is absent"),
            )),
            (None, None) => {
                let rec = Route53TypedRecordSet {
                    name: format!("{norm_fqdn}."),
                    record_type,
                    ttl: i64::from(valid_ttl),
                    values: normalized_values.clone(),
                };
                let change_id = self
                    .write_record_set(&effective_raw_zone_id, Route53ChangeAction::Create, &rec)
                    .await?;
                let ver = compute_rrset_version(record_type, rec.ttl, &normalized_values);
                Ok((
                    DnsSyncState::Synced,
                    Some(ver),
                    format!(
                        "created {} RRSet (change_id={change_id})",
                        record_type.as_str()
                    ),
                ))
            }
            (Some(exp), Some(ex)) => {
                let current_ver = compute_rrset_version(record_type, ex.ttl, &ex.values);
                if current_ver != exp {
                    return Ok((
                        DnsSyncState::ConflictExternal,
                        Some(current_ver),
                        format!("conflict: expected version {exp}, found different RRSet"),
                    ));
                }
                let rec = Route53TypedRecordSet {
                    name: ex.name,
                    record_type,
                    ttl: i64::from(valid_ttl),
                    values: normalized_values.clone(),
                };
                let change_id = self
                    .write_record_set(&effective_raw_zone_id, Route53ChangeAction::Upsert, &rec)
                    .await?;
                let ver = compute_rrset_version(record_type, rec.ttl, &normalized_values);
                Ok((
                    DnsSyncState::Synced,
                    Some(ver),
                    format!(
                        "upserted {} RRSet (change_id={change_id})",
                        record_type.as_str()
                    ),
                ))
            }
        }
    }

    /// Delete a typed Route 53 record (`A`, `AAAA`, `CNAME`, `TXT`) with optional CAS version check.
    pub async fn delete_typed_record(
        &self,
        zone: &str,
        fqdn: &str,
        record_type: Route53RecordType,
        expected_version: Option<&str>,
    ) -> CoreResult<(DnsSyncState, Option<String>, String)> {
        let norm_fqdn = normalize_dns_name(fqdn)?;
        let (norm_zone_id, raw_zone_id) = self.resolve_zone(zone).await?;
        let (effective_raw_zone_id, records) = self
            .list_all_typed_in_zone(&norm_zone_id, &raw_zone_id)
            .await?;

        let existing = records.into_iter().find(|r| {
            r.record_type == record_type
                && normalize_dns_name(&r.name).is_ok_and(|n| n == norm_fqdn)
        });

        match (expected_version, existing) {
            (None, None) => Ok((
                DnsSyncState::Withdrawn,
                None,
                "RRSet already absent".to_string(),
            )),
            (Some(exp), None) => Ok((
                DnsSyncState::ConflictExternal,
                None,
                format!("conflict: expected version {exp}, but RRSet is absent"),
            )),
            (Some(exp), Some(ex)) => {
                let current_ver = compute_rrset_version(record_type, ex.ttl, &ex.values);
                if current_ver != exp {
                    return Ok((
                        DnsSyncState::ConflictExternal,
                        Some(current_ver.clone()),
                        format!("conflict: expected version {exp}, found {current_ver}"),
                    ));
                }
                let change_id = self
                    .write_record_set(&effective_raw_zone_id, Route53ChangeAction::Delete, &ex)
                    .await?;
                Ok((
                    DnsSyncState::Withdrawn,
                    None,
                    format!(
                        "deleted {} RRSet (change_id={change_id})",
                        record_type.as_str()
                    ),
                ))
            }
            (None, Some(ex)) => {
                let change_id = self
                    .write_record_set(&effective_raw_zone_id, Route53ChangeAction::Delete, &ex)
                    .await?;
                Ok((
                    DnsSyncState::Withdrawn,
                    None,
                    format!(
                        "deleted {} RRSet (change_id={change_id})",
                        record_type.as_str()
                    ),
                ))
            }
        }
    }
}

#[async_trait]
impl DnsProvider for Route53DnsProvider {
    fn kind(&self) -> DnsProviderKind {
        DnsProviderKind::Route53
    }

    async fn list_zones(&self) -> CoreResult<Vec<DnsZoneInfo>> {
        self.refresh_zone_cache().await
    }

    async fn query_records(
        &self,
        zone: &str,
        fqdn: &str,
        record_types: &[DnsRecordType],
    ) -> CoreResult<Vec<DnsRemoteRecord>> {
        let norm_fqdn = normalize_dns_name(fqdn)?;
        let (norm_zone_id, raw_zone_id) = self.resolve_zone(zone).await?;
        let (_, records) = self
            .list_all_typed_in_zone(&norm_zone_id, &raw_zone_id)
            .await?;

        let mut out = Vec::new();
        for rrs in records {
            let Ok(core_ty) = DnsRecordType::try_from(rrs.record_type) else {
                continue;
            };
            if !record_types.is_empty() && !record_types.contains(&core_ty) {
                continue;
            }
            if !normalize_dns_name(&rrs.name).is_ok_and(|n| n == norm_fqdn) {
                continue;
            }

            let ver = compute_rrset_version(rrs.record_type, rrs.ttl, &rrs.values);
            let rec_id = build_provider_record_id(&norm_zone_id, &norm_fqdn, rrs.record_type);
            let ttl_i32 = i32::try_from(rrs.ttl).unwrap_or(MAX_DNS_TTL_SECONDS);

            for val in rrs.values {
                out.push(DnsRemoteRecord {
                    provider_record_id: Some(rec_id.clone()),
                    fqdn: norm_fqdn.clone(),
                    record_type: core_ty,
                    value: normalize_comparable_value(rrs.record_type, &val),
                    ttl: ttl_i32,
                    proxied: None,
                    version: Some(ver.clone()),
                });
            }
        }
        Ok(out)
    }

    async fn upsert_record_members(&self, req: &DnsUpsertRequest) -> CoreResult<DnsSyncResult> {
        let r53_ty = Route53RecordType::from(req.record_type);
        let norm_fqdn = normalize_dns_name(&req.fqdn)?;
        let valid_ttl = validate_ttl(req.ttl)?;
        let desired = normalize_record_values(r53_ty, &req.desired_values)?;

        let (norm_zone_id, raw_zone_id) = self.resolve_zone(&req.zone).await?;
        let (effective_raw_zone_id, records) = self
            .list_all_typed_in_zone(&norm_zone_id, &raw_zone_id)
            .await?;

        let provider_record_id = build_provider_record_id(&norm_zone_id, &norm_fqdn, r53_ty);

        // Guard against same-name CNAME conflict.
        if records.iter().any(|r| {
            r.record_type == Route53RecordType::Cname
                && normalize_dns_name(&r.name).is_ok_and(|n| n == norm_fqdn)
        }) {
            return Ok(DnsSyncResult {
                record_type: req.record_type,
                status: DnsSyncState::ConflictExternal,
                provider_record_id: Some(provider_record_id),
                new_version: None,
                message: Some(format!(
                    "conflict: CNAME RRSet already exists at {norm_fqdn}; cannot upsert {}",
                    r53_ty.as_str()
                )),
            });
        }

        let existing = records.into_iter().find(|r| {
            r.record_type == r53_ty && normalize_dns_name(&r.name).is_ok_and(|n| n == norm_fqdn)
        });

        match (req.expected_version.as_deref(), existing) {
            (None, Some(ex)) => {
                let current_version = compute_rrset_version(r53_ty, ex.ttl, &ex.values);
                Ok(DnsSyncResult {
                    record_type: req.record_type,
                    status: DnsSyncState::ConflictExternal,
                    provider_record_id: Some(provider_record_id),
                    new_version: Some(current_version),
                    message: Some(format!(
                        "conflict: unmanaged {} RRSet already exists for {norm_fqdn} with values {:?} (ttl={}); desired {:?}",
                        r53_ty.as_str(),
                        ex.values,
                        ex.ttl,
                        desired
                    )),
                })
            }
            (Some(exp), None) => Ok(DnsSyncResult {
                record_type: req.record_type,
                status: DnsSyncState::ConflictExternal,
                provider_record_id: Some(provider_record_id),
                new_version: None,
                message: Some(format!(
                    "conflict: expected {} RRSet version {exp} for {norm_fqdn}, but record set is absent (externally deleted)",
                    r53_ty.as_str()
                )),
            }),
            (None, None) => {
                let target_record = Route53TypedRecordSet {
                    name: format!("{norm_fqdn}."),
                    record_type: r53_ty,
                    ttl: i64::from(valid_ttl),
                    values: desired.clone(),
                };
                let change_id = self
                    .write_record_set(
                        &effective_raw_zone_id,
                        Route53ChangeAction::Create,
                        &target_record,
                    )
                    .await?;
                let new_ver = compute_rrset_version(r53_ty, target_record.ttl, &desired);
                Ok(DnsSyncResult {
                    record_type: req.record_type,
                    status: DnsSyncState::Synced,
                    provider_record_id: Some(provider_record_id),
                    new_version: Some(new_ver),
                    message: Some(format!(
                        "created {} RRSet (change_id={change_id})",
                        r53_ty.as_str()
                    )),
                })
            }
            (Some(exp), Some(ex)) => {
                let current_version = compute_rrset_version(r53_ty, ex.ttl, &ex.values);
                if current_version != exp {
                    return Ok(DnsSyncResult {
                        record_type: req.record_type,
                        status: DnsSyncState::ConflictExternal,
                        provider_record_id: Some(provider_record_id),
                        new_version: Some(current_version),
                        message: Some(format!(
                            "conflict: external modification on {} RRSet for {norm_fqdn} (expected version {exp}, current values={:?}, ttl={}, desired={:?})",
                            r53_ty.as_str(),
                            ex.values,
                            ex.ttl,
                            desired
                        )),
                    });
                }

                let desired_version =
                    compute_rrset_version(r53_ty, i64::from(valid_ttl), &desired);
                if current_version == desired_version {
                    return Ok(DnsSyncResult {
                        record_type: req.record_type,
                        status: DnsSyncState::Synced,
                        provider_record_id: Some(provider_record_id),
                        new_version: Some(current_version),
                        message: Some("RRSet already converged".to_string()),
                    });
                }

                let target_record = Route53TypedRecordSet {
                    name: ex.name,
                    record_type: r53_ty,
                    ttl: i64::from(valid_ttl),
                    values: desired.clone(),
                };
                let change_id = self
                    .write_record_set(
                        &effective_raw_zone_id,
                        Route53ChangeAction::Upsert,
                        &target_record,
                    )
                    .await?;
                Ok(DnsSyncResult {
                    record_type: req.record_type,
                    status: DnsSyncState::Synced,
                    provider_record_id: Some(provider_record_id),
                    new_version: Some(desired_version),
                    message: Some(format!(
                        "upserted {} RRSet (change_id={change_id})",
                        r53_ty.as_str()
                    )),
                })
            }
        }
    }

    async fn withdraw_record_members(&self, req: &DnsWithdrawRequest) -> CoreResult<DnsSyncResult> {
        let r53_ty = Route53RecordType::from(req.record_type);
        let norm_fqdn = normalize_dns_name(&req.fqdn)?;
        let remove_norm: BTreeSet<String> = if req.remove_values.is_empty() {
            BTreeSet::new()
        } else {
            normalize_record_values(r53_ty, &req.remove_values)?
                .into_iter()
                .collect()
        };

        let (norm_zone_id, raw_zone_id) = self.resolve_zone(&req.zone).await?;
        let (effective_raw_zone_id, records) = self
            .list_all_typed_in_zone(&norm_zone_id, &raw_zone_id)
            .await?;

        let provider_record_id = build_provider_record_id(&norm_zone_id, &norm_fqdn, r53_ty);

        let existing = records.into_iter().find(|r| {
            r.record_type == r53_ty && normalize_dns_name(&r.name).is_ok_and(|n| n == norm_fqdn)
        });

        let Some(ex) = existing else {
            return match req.expected_version.as_deref() {
                Some(exp) => Ok(DnsSyncResult {
                    record_type: req.record_type,
                    status: DnsSyncState::ConflictExternal,
                    provider_record_id: Some(provider_record_id),
                    new_version: None,
                    message: Some(format!(
                        "conflict: expected {} RRSet version {exp} for {norm_fqdn}, but record set is absent",
                        r53_ty.as_str()
                    )),
                }),
                None => Ok(DnsSyncResult {
                    record_type: req.record_type,
                    status: DnsSyncState::Withdrawn,
                    provider_record_id: Some(provider_record_id),
                    new_version: None,
                    message: Some("RRSet already absent".to_string()),
                }),
            };
        };

        let current_version = compute_rrset_version(r53_ty, ex.ttl, &ex.values);
        if let Some(exp) = req.expected_version.as_deref() {
            if current_version != exp {
                return Ok(DnsSyncResult {
                    record_type: req.record_type,
                    status: DnsSyncState::ConflictExternal,
                    provider_record_id: Some(provider_record_id),
                    new_version: Some(current_version),
                    message: Some(format!(
                        "conflict: external modification on {} RRSet for {norm_fqdn} during withdraw (expected {exp}, current values={:?})",
                        r53_ty.as_str(),
                        ex.values
                    )),
                });
            }
        }

        if remove_norm.is_empty() {
            return Ok(DnsSyncResult {
                record_type: req.record_type,
                status: DnsSyncState::Withdrawn,
                provider_record_id: Some(provider_record_id),
                new_version: Some(current_version),
                message: Some("no managed values specified; existing RRSet preserved".to_string()),
            });
        }

        let remaining: Vec<String> = ex
            .values
            .iter()
            .filter(|v| !remove_norm.contains(&normalize_comparable_value(r53_ty, v)))
            .cloned()
            .collect();

        if remaining.len() == ex.values.len() {
            return Ok(DnsSyncResult {
                record_type: req.record_type,
                status: DnsSyncState::Withdrawn,
                provider_record_id: Some(provider_record_id),
                new_version: Some(current_version),
                message: Some(
                    "managed values already absent; unmanaged RRSet members preserved".to_string(),
                ),
            });
        }

        if remaining.is_empty() {
            let change_id = self
                .write_record_set(&effective_raw_zone_id, Route53ChangeAction::Delete, &ex)
                .await?;
            Ok(DnsSyncResult {
                record_type: req.record_type,
                status: DnsSyncState::Withdrawn,
                provider_record_id: Some(provider_record_id),
                new_version: None,
                message: Some(format!(
                    "deleted {} RRSet (change_id={change_id})",
                    r53_ty.as_str()
                )),
            })
        } else {
            let updated_record = Route53TypedRecordSet {
                name: ex.name,
                record_type: r53_ty,
                ttl: ex.ttl,
                values: remaining.clone(),
            };
            let change_id = self
                .write_record_set(
                    &effective_raw_zone_id,
                    Route53ChangeAction::Upsert,
                    &updated_record,
                )
                .await?;
            let new_ver = compute_rrset_version(r53_ty, updated_record.ttl, &remaining);
            Ok(DnsSyncResult {
                record_type: req.record_type,
                status: DnsSyncState::Withdrawn,
                provider_record_id: Some(provider_record_id),
                new_version: Some(new_ver),
                message: Some(format!(
                    "withdrew managed members while preserving {} unmanaged member(s) (change_id={change_id})",
                    remaining.len()
                )),
            })
        }
    }

    async fn health_check(&self) -> CoreResult<()> {
        self.client.list_hosted_zones(&self.ctx).await.map(|_| ())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use aws_smithy_runtime_api::client::http::{
        http_client_fn, HttpConnector, HttpConnectorFuture, SharedHttpConnector,
    };
    use aws_smithy_runtime_api::client::orchestrator::{HttpRequest, HttpResponse};
    use aws_smithy_runtime_api::http::StatusCode;
    use aws_smithy_types::body::SdkBody;
    use chrono::TimeZone;
    use cp_core::{AccountId, AwsAccountId, CredentialId, RequestId};
    use std::collections::VecDeque;
    use std::sync::Mutex;

    fn test_ctx() -> CloudCallContext {
        CloudCallContext {
            account_id: AccountId::new_v4(),
            aws_account_id: AwsAccountId::parse("123456789012").unwrap(),
            region: "us-east-1".to_string(),
            credential_id: CredentialId::new_v4(),
            credential_version: 1,
            request_id: RequestId::new(),
        }
    }

    #[derive(Debug)]
    struct MockXmlConnector {
        requests: Mutex<Vec<String>>,
        responses: Mutex<VecDeque<(u16, String)>>,
    }

    impl MockXmlConnector {
        fn new(responses: Vec<(u16, String)>) -> Self {
            Self {
                requests: Mutex::new(Vec::new()),
                responses: Mutex::new(responses.into_iter().collect()),
            }
        }

        fn recorded_uris(&self) -> Vec<String> {
            self.requests.lock().unwrap().clone()
        }
    }

    impl HttpConnector for MockXmlConnector {
        fn call(&self, request: HttpRequest) -> HttpConnectorFuture {
            let line = format!("{} {}", request.method(), request.uri());
            self.requests.lock().unwrap().push(line);
            let (status, body) = self
                .responses
                .lock()
                .unwrap()
                .pop_front()
                .expect("unexpected extra SDK HTTP request");
            let mut resp =
                HttpResponse::new(StatusCode::try_from(status).unwrap(), SdkBody::from(body));
            resp.headers_mut().insert("content-type", "application/xml");
            resp.headers_mut()
                .insert("x-amzn-requestid", "req-r53-mock-1");
            HttpConnectorFuture::ready(Ok(resp))
        }
    }

    #[derive(Clone, Debug)]
    struct SharedMockConnector(Arc<MockXmlConnector>);

    impl HttpConnector for SharedMockConnector {
        fn call(&self, request: HttpRequest) -> HttpConnectorFuture {
            self.0.call(request)
        }
    }

    async fn mock_sdk_client(connector: Arc<MockXmlConnector>) -> AwsSdkRoute53Client {
        let http_client = http_client_fn(move |_, _| {
            SharedHttpConnector::new(SharedMockConnector(Arc::clone(&connector)))
        });
        let cfg = aws_sdk_route53::Config::builder()
            .behavior_version(aws_config::BehaviorVersion::latest())
            .region(aws_config::Region::new("us-east-1"))
            .credentials_provider(aws_credential_types::Credentials::new(
                ["AKIA", "IOSFODNN7EXAMPLE"].concat(),
                "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
                None,
                None,
                "mock",
            ))
            .retry_config(mutation_retry_config())
            .http_client(http_client)
            .build();
        AwsSdkRoute53Client::from_raw_client(Route53SdkClient::from_conf(cfg))
    }

    #[test]
    fn zone_id_and_dns_name_normalization() {
        assert_eq!(
            normalize_hosted_zone_id("/hostedzone/Z0123456789ABC").unwrap(),
            "Z0123456789ABC"
        );
        assert_eq!(
            normalize_hosted_zone_id("  Z0123456789ABC  ").unwrap(),
            "Z0123456789ABC"
        );
        assert_eq!(
            format_hosted_zone_path("Z0123456789ABC").unwrap(),
            "/hostedzone/Z0123456789ABC"
        );
        assert!(normalize_hosted_zone_id("").is_err());
        assert!(normalize_hosted_zone_id("/hostedzone/").is_err());
        assert!(normalize_hosted_zone_id("Z123/extra").is_err());

        assert_eq!(
            normalize_dns_name("  VM1.Example.COM. ").unwrap(),
            "vm1.example.com"
        );
        assert_eq!(
            normalize_dns_name("\\052.dyn.example.com.").unwrap(),
            "*.dyn.example.com"
        );
        assert!(normalize_dns_name("bad.*.example.com").is_err());
        assert!(normalize_dns_name("-bad.example.com").is_err());
    }

    #[test]
    fn error_classification_marks_throttling_and_prior_request_retryable() {
        for code in [
            "Throttling",
            "ThrottlingException",
            "TooManyRequestsException",
            "RequestLimitExceeded",
            "PriorRequestNotComplete",
        ] {
            let (err_code, retryable) = classify_route53_error(Some(code), Some(400), "slow down");
            assert_eq!(err_code, ErrorCode::ProviderThrottled);
            assert!(retryable, "{code} must be retryable");
        }

        let (denied, retry_denied) =
            classify_route53_error(Some("AccessDenied"), Some(403), "denied");
        assert_eq!(denied, ErrorCode::ProviderAccessDenied);
        assert!(!retry_denied);

        let (conflict, _) = classify_route53_error(
            Some("InvalidChangeBatch"),
            Some(400),
            "Tried to create resource record set [name='a.example.com.', type='A'] but it already exists",
        );
        assert_eq!(conflict, ErrorCode::ResourceConflict);
    }

    #[test]
    fn zero_secret_leakage_in_debug_and_sanitized_errors() {
        let ak = ["AKIA", "IOSFODNN7EXAMPLE"].concat();
        let sts_ak = ["ASIA", "IOSFODNN7EXAMPLE"].concat();
        let sk = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY";
        let creds = Route53CredentialsConfig::AccessKey {
            access_key_id: ak.clone(),
            secret_access_key: Zeroizing::new(sk.to_string()),
            region: "us-east-1".to_string(),
        };
        let dbg = format!("{creds:?}");
        assert!(!dbg.contains(sk));
        assert!(!dbg.contains(&ak));
        assert!(dbg.contains("AKIA************MPLE"));
        assert!(dbg.contains("[REDACTED]"));

        let session = AssumedRoleSession {
            access_key_id: sts_ak.clone(),
            secret_access_key: Zeroizing::new(sk.to_string()),
            session_token: Zeroizing::new("FwoGZXIvYXdzESECRETTOKEN".to_string()),
            expiration: chrono::Utc
                .with_ymd_and_hms(2026, 12, 31, 23, 59, 59)
                .unwrap(),
            assumed_role_arn: "arn:aws:sts::123456789012:assumed-role/cp/s1".to_string(),
        };
        let sts_creds = Route53CredentialsConfig::AssumedSession {
            session,
            region: "us-east-1".to_string(),
        };
        let sts_dbg = format!("{sts_creds:?}");
        assert!(!sts_dbg.contains(sk));
        assert!(!sts_dbg.contains("FwoGZXIvYXdzESECRETTOKEN"));
        assert!(!sts_dbg.contains(&sts_ak));

        let raw_err = format!("failed with key {ak} X-Amz-Security-Token=SECRET");
        let sanitized = sanitize_aws_error_message(&raw_err);
        assert!(!sanitized.contains(&ak));
        assert!(!sanitized.contains("SECRET"));
    }

    #[tokio::test]
    async fn sdk_client_paginates_marker_and_next_record_name_and_maps_txt_cname() {
        let hz_page_1 = r#"<?xml version="1.0" encoding="UTF-8"?>
<ListHostedZonesResponse xmlns="https://route53.amazonaws.com/doc/2013-04-01/">
  <HostedZones>
    <HostedZone>
      <Id>/hostedzone/Z111111111</Id>
      <Name>one.example.com.</Name>
      <CallerReference>c1</CallerReference>
      <Config><PrivateZone>false</PrivateZone></Config>
    </HostedZone>
  </HostedZones>
  <Marker></Marker>
  <IsTruncated>true</IsTruncated>
  <NextMarker>Z222222222</NextMarker>
  <MaxItems>1</MaxItems>
</ListHostedZonesResponse>"#;

        let hz_page_2 = r#"<?xml version="1.0" encoding="UTF-8"?>
<ListHostedZonesResponse xmlns="https://route53.amazonaws.com/doc/2013-04-01/">
  <HostedZones>
    <HostedZone>
      <Id>/hostedzone/Z222222222</Id>
      <Name>two.example.com.</Name>
      <CallerReference>c2</CallerReference>
      <Config><PrivateZone>true</PrivateZone></Config>
    </HostedZone>
  </HostedZones>
  <Marker>Z222222222</Marker>
  <IsTruncated>false</IsTruncated>
  <MaxItems>1</MaxItems>
</ListHostedZonesResponse>"#;

        let rrs_page_1 = r#"<?xml version="1.0" encoding="UTF-8"?>
<ListResourceRecordSetsResponse xmlns="https://route53.amazonaws.com/doc/2013-04-01/">
  <ResourceRecordSets>
    <ResourceRecordSet>
      <Name>vm1.one.example.com.</Name>
      <Type>A</Type>
      <TTL>60</TTL>
      <ResourceRecords>
        <ResourceRecord><Value>198.51.100.10</Value></ResourceRecord>
      </ResourceRecords>
    </ResourceRecordSet>
  </ResourceRecordSets>
  <IsTruncated>true</IsTruncated>
  <NextRecordName>alias.one.example.com.</NextRecordName>
  <NextRecordType>CNAME</NextRecordType>
  <MaxItems>1</MaxItems>
</ListResourceRecordSetsResponse>"#;

        let rrs_page_2 = r#"<?xml version="1.0" encoding="UTF-8"?>
<ListResourceRecordSetsResponse xmlns="https://route53.amazonaws.com/doc/2013-04-01/">
  <ResourceRecordSets>
    <ResourceRecordSet>
      <Name>alias.one.example.com.</Name>
      <Type>CNAME</Type>
      <TTL>300</TTL>
      <ResourceRecords>
        <ResourceRecord><Value>target.one.example.com.</Value></ResourceRecord>
      </ResourceRecords>
    </ResourceRecordSet>
    <ResourceRecordSet>
      <Name>_verify.one.example.com.</Name>
      <Type>TXT</Type>
      <TTL>120</TTL>
      <ResourceRecords>
        <ResourceRecord><Value>"cp-token=abc"</Value></ResourceRecord>
      </ResourceRecords>
    </ResourceRecordSet>
  </ResourceRecordSets>
  <IsTruncated>false</IsTruncated>
  <MaxItems>2</MaxItems>
</ListResourceRecordSetsResponse>"#;

        let connector = Arc::new(MockXmlConnector::new(vec![
            (200, hz_page_1.to_string()),
            (200, hz_page_2.to_string()),
            (200, rrs_page_1.to_string()),
            (200, rrs_page_2.to_string()),
        ]));
        let sdk_client = mock_sdk_client(Arc::clone(&connector)).await;
        let ctx = test_ctx();

        let zones = sdk_client.list_hosted_zones(&ctx).await.unwrap();
        assert_eq!(zones.len(), 2);
        assert_eq!(zones[0].id, "Z111111111");
        assert_eq!(zones[1].id, "Z222222222");
        assert!(zones[1].is_private);

        let typed = sdk_client
            .list_typed_resource_record_sets(&ctx, "/hostedzone/Z111111111")
            .await
            .unwrap();
        assert_eq!(typed.len(), 3);
        assert_eq!(typed[0].record_type, Route53RecordType::A);
        assert_eq!(typed[1].record_type, Route53RecordType::Cname);
        assert_eq!(typed[2].record_type, Route53RecordType::Txt);

        let uris = connector.recorded_uris();
        assert!(uris[1].contains("marker=Z222222222"));
        assert!(uris[3].contains("name=alias.one.example.com."));
        assert!(uris[3].contains("type=CNAME"));
    }

    #[tokio::test]
    async fn sdk_client_maps_prior_request_not_complete_as_retryable_throttled() {
        let err_xml = r#"<?xml version="1.0"?>
<ErrorResponse xmlns="https://route53.amazonaws.com/doc/2013-04-01/">
  <Error>
    <Type>Sender</Type>
    <Code>PriorRequestNotComplete</Code>
    <Message>The request was rejected because Route 53 was still processing a prior request.</Message>
  </Error>
  <RequestId>req-prior-1</RequestId>
</ErrorResponse>"#;

        let connector = Arc::new(MockXmlConnector::new(vec![(400, err_xml.to_string())]));
        let sdk_client = mock_sdk_client(connector).await;
        let ctx = test_ctx();

        let err = sdk_client
            .change_typed_record_set(
                &ctx,
                "/hostedzone/Z111111111",
                Route53ChangeAction::Create,
                &Route53TypedRecordSet {
                    name: "vm1.one.example.com".to_string(),
                    record_type: Route53RecordType::A,
                    ttl: 60,
                    values: vec!["198.51.100.10".to_string()],
                },
            )
            .await
            .unwrap_err();
        assert_eq!(err.code, ErrorCode::ProviderThrottled);
        assert!(err.retryable);
    }
}
