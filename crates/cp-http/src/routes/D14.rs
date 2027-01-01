//! Task D14: Tencent Cloud DNSPod HTTP route module & OpenAPI adapter helpers (`DNS-01`).
//!
//! `router()` intentionally returns an empty `Router<AppState>` so it composes cleanly alongside
//! D10's `/dns/providers` OpenAPI routes without overlapping path registrations, while exposing
//! DNSPod credential parsing, secret masking, adapter construction, connection testing, and error
//! mapping helpers aligned with `design/http/openapi.yaml`.

use crate::common::{sanitize_error_message, ApiError, AppState};
use axum::http::StatusCode;
use axum::Router;
use cp_core::{CoreError, CoreResult, DnsProvider, ErrorCode, RequestId};
use cp_providers::dns::dnspod::{DnspodAuth, DnspodConfig, DnspodDnsProvider};
use cp_providers::egress::PolicyEgressValidator;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::sync::Arc;

/// OpenAPI `POST /api/v1/dns/providers/{id}/test` response payload (`testDnsProvider`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DnspodTestProviderResponse {
    pub ok: bool,
    pub error: Option<String>,
}

/// Clean pre-mounted router for D14 (DNS provider CRUD/dispatch lives in D10).
pub fn router() -> Router<AppState> {
    Router::new()
}

/// Mask an identifier such as Tencent Cloud `SecretId` or DNSPod `token_id` for `DnsProvider.masked_config`.
#[must_use]
pub fn mask_secret_identifier(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return "****".to_string();
    }
    let chars: Vec<char> = trimmed.chars().collect();
    if chars.len() >= 12 {
        let prefix: String = chars[..4].iter().collect();
        let suffix: String = chars[chars.len() - 4..].iter().collect();
        format!("{prefix}****{suffix}")
    } else {
        "****".to_string()
    }
}

/// Parse write-only `CreateDnsProviderRequest.credentials` for `kind = dnspod`.
///
/// Supports:
/// - Tencent Cloud TC3: `secret_id` + `secret_key` (optional `region`)
/// - Legacy DNSPod token: `login_token` (`"<id>,<token>"`) or `token_id` + `token_key`
pub fn parse_dnspod_credentials(credentials: &BTreeMap<String, String>) -> CoreResult<DnspodAuth> {
    let secret_id = credentials
        .get("secret_id")
        .or_else(|| credentials.get("SecretId"))
        .map(|s| s.trim())
        .filter(|s| !s.is_empty());
    let secret_key = credentials
        .get("secret_key")
        .or_else(|| credentials.get("SecretKey"))
        .map(|s| s.trim())
        .filter(|s| !s.is_empty());
    let login_token = credentials
        .get("login_token")
        .map(|s| s.trim())
        .filter(|s| !s.is_empty());
    let token_id = credentials
        .get("token_id")
        .map(|s| s.trim())
        .filter(|s| !s.is_empty());
    let token_key = credentials
        .get("token_key")
        .map(|s| s.trim())
        .filter(|s| !s.is_empty());

    let has_tc3 = secret_id.is_some() || secret_key.is_some();
    let has_token = login_token.is_some() || token_id.is_some() || token_key.is_some();

    if has_tc3 && has_token {
        return Err(CoreError::new(
            ErrorCode::ValidationError,
            "DNSPod credentials must specify either TC3 (secret_id/secret_key) or login_token, not both",
        ));
    }

    let auth = if has_tc3 {
        let (Some(id), Some(key)) = (secret_id, secret_key) else {
            return Err(CoreError::new(
                ErrorCode::ValidationError,
                "DNSPod TC3 credentials require both secret_id and secret_key",
            ));
        };
        let region = credentials
            .get("region")
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        let mut auth = DnspodAuth::tc3(id, key);
        if let DnspodAuth::Tc3 {
            region: ref mut r, ..
        } = auth
        {
            *r = region;
        }
        auth
    } else if let Some(tok) = login_token {
        DnspodAuth::login_token(tok)
    } else if let (Some(id), Some(key)) = (token_id, token_key) {
        DnspodAuth::login_token_pair(id, key)
    } else {
        return Err(CoreError::new(
            ErrorCode::ValidationError,
            "DNSPod credentials require secret_id/secret_key or login_token",
        ));
    };

    auth.validate()?;
    Ok(auth)
}

/// Produce OpenAPI `DnsProvider.masked_config` from write-only DNSPod credentials without leaking secrets.
pub fn mask_dnspod_credentials(
    credentials: &BTreeMap<String, String>,
) -> CoreResult<BTreeMap<String, String>> {
    let auth = parse_dnspod_credentials(credentials)?;
    let mut masked = BTreeMap::new();
    match auth {
        DnspodAuth::Tc3 {
            secret_id, region, ..
        } => {
            masked.insert("auth_mode".to_string(), "tc3".to_string());
            masked.insert("secret_id".to_string(), mask_secret_identifier(&secret_id));
            masked.insert("secret_key".to_string(), "[REDACTED]".to_string());
            if let Some(r) = region {
                masked.insert("region".to_string(), r);
            }
        }
        DnspodAuth::LoginToken { login_token } => {
            masked.insert("auth_mode".to_string(), "login_token".to_string());
            if let Some((id, _)) = login_token.split_once(',') {
                masked.insert("token_id".to_string(), mask_secret_identifier(id));
            }
            masked.insert("login_token".to_string(), "[REDACTED]".to_string());
        }
    }
    if let Some(line) = credentials
        .get("record_line")
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
    {
        masked.insert("record_line".to_string(), line.to_string());
    }
    Ok(masked)
}

/// Construct a validated [`DnspodDnsProvider`] from OpenAPI `CreateDnsProviderRequest` inputs.
pub fn build_dnspod_provider(
    endpoint_url: Option<&str>,
    credentials: &BTreeMap<String, String>,
    egress_validator: Arc<PolicyEgressValidator>,
) -> CoreResult<DnspodDnsProvider> {
    let auth = parse_dnspod_credentials(credentials)?;
    let mut config = match auth {
        DnspodAuth::Tc3 {
            secret_id,
            secret_key,
            region,
        } => {
            let mut c = DnspodConfig::tc3(secret_id, secret_key.as_str());
            c = c.with_region(region);
            c
        }
        DnspodAuth::LoginToken { login_token } => DnspodConfig::login_token(login_token.as_str()),
    };

    if let Some(raw_url) = endpoint_url {
        let trimmed = raw_url.trim();
        if trimmed.is_empty() {
            return Err(CoreError::new(
                ErrorCode::ValidationError,
                "DNSPod endpoint_url must not be empty when provided",
            ));
        }
        config = config.with_endpoint_url(trimmed);
    }

    if let Some(line) = credentials
        .get("record_line")
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
    {
        config = config.with_record_line(line);
    }

    config = config.with_egress_validator(egress_validator);
    DnspodDnsProvider::new(config)
}

/// Execute `POST /api/v1/dns/providers/{id}/test` connectivity check with strictly sanitized errors.
pub async fn test_dnspod_provider_connection(
    provider: &DnspodDnsProvider,
) -> DnspodTestProviderResponse {
    match provider.health_check().await {
        Ok(()) => DnspodTestProviderResponse {
            ok: true,
            error: None,
        },
        Err(err) => {
            let status = StatusCode::from_u16(err.http_status()).unwrap_or(StatusCode::BAD_GATEWAY);
            let safe_msg = sanitize_error_message(status, err.code, &err.message);
            DnspodTestProviderResponse {
                ok: false,
                error: Some(safe_msg),
            }
        }
    }
}

/// Map a DNSPod [`CoreError`] to an OpenAPI [`ApiError`] with appropriate status & `Retry-After`.
#[must_use]
pub fn dnspod_error_to_api_error(err: CoreError, request_id: RequestId) -> ApiError {
    let retryable = err.retryable;
    let code = err.code;
    let mut api_err = ApiError::new(err, request_id);
    if code == ErrorCode::InternalError && retryable {
        api_err = api_err
            .with_status(StatusCode::BAD_GATEWAY)
            .with_retryable(true);
    }
    api_err
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mask_dnspod_credentials_hides_all_secrets() {
        let mut tc3 = BTreeMap::new();
        tc3.insert("secret_id".to_string(), "AKID1234567890ABCD".to_string());
        tc3.insert("secret_key".to_string(), "TopSecretKeyXYZ".to_string());
        tc3.insert("region".to_string(), "ap-guangzhou".to_string());

        let masked = mask_dnspod_credentials(&tc3).unwrap();
        assert_eq!(masked.get("auth_mode").unwrap(), "tc3");
        assert_eq!(masked.get("secret_id").unwrap(), "AKID****ABCD");
        assert_eq!(masked.get("secret_key").unwrap(), "[REDACTED]");
        assert_eq!(masked.get("region").unwrap(), "ap-guangzhou");
        assert!(!format!("{masked:?}").contains("TopSecretKeyXYZ"));
        assert!(!format!("{masked:?}").contains("AKID1234567890ABCD"));

        let mut tok = BTreeMap::new();
        tok.insert(
            "login_token".to_string(),
            "987654321098,verysecrettokenvalue".to_string(),
        );
        let masked_tok = mask_dnspod_credentials(&tok).unwrap();
        assert_eq!(masked_tok.get("auth_mode").unwrap(), "login_token");
        assert_eq!(masked_tok.get("login_token").unwrap(), "[REDACTED]");
        assert!(!format!("{masked_tok:?}").contains("verysecrettokenvalue"));
    }

    #[test]
    fn parse_dnspod_credentials_rejects_mixed_or_incomplete() {
        let mut mixed = BTreeMap::new();
        mixed.insert("secret_id".to_string(), "AKID1234".to_string());
        mixed.insert("secret_key".to_string(), "KEY1234".to_string());
        mixed.insert("login_token".to_string(), "123,abc".to_string());
        assert_eq!(
            parse_dnspod_credentials(&mixed).unwrap_err().code,
            ErrorCode::ValidationError
        );

        let mut partial = BTreeMap::new();
        partial.insert("secret_id".to_string(), "AKID1234".to_string());
        assert_eq!(
            parse_dnspod_credentials(&partial).unwrap_err().code,
            ErrorCode::ValidationError
        );
    }
}
