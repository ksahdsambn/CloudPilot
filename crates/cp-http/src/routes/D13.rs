//! Task D13: Alibaba Cloud DNS (AliDNS) HTTP adapter helpers (`DNS-01`).
//!
//! Generic `/api/v1/dns/*` endpoints live in `D10`; this module supplies the clean
//! pre-mounted `router()` plus Alidns-specific credential validation and `masked_config`
//! helpers aligned with `design/http/openapi.yaml` (`CreateDnsProviderRequest` / `DnsProvider`).

use crate::common::redaction::REDACTED_VALUE;
use crate::common::AppState;
use axum::Router;
use cp_core::{CoreError, CoreResult, ErrorCode};
use cp_providers::dns::alidns::{mask_access_key_id, AlidnsConfig, DEFAULT_ALIDNS_ENDPOINT};
use std::collections::BTreeMap;

pub fn router() -> Router<AppState> {
    Router::new()
}

/// Validate `CreateDnsProviderRequest.credentials` & `endpoint_url` for `kind = alidns`
/// and construct a validated [`AlidnsConfig`].
pub fn validate_alidns_credentials(
    credentials: &BTreeMap<String, String>,
    endpoint_url: Option<&str>,
) -> CoreResult<AlidnsConfig> {
    let key_id = credentials
        .get("access_key_id")
        .or_else(|| credentials.get("AccessKeyId"))
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            CoreError::new(
                ErrorCode::ValidationError,
                "alidns credentials require non-empty 'access_key_id'",
            )
            .with_detail("credentials.access_key_id", "missing or empty")
        })?;

    let key_secret = credentials
        .get("access_key_secret")
        .or_else(|| credentials.get("AccessKeySecret"))
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            CoreError::new(
                ErrorCode::ValidationError,
                "alidns credentials require non-empty 'access_key_secret'",
            )
            .with_detail("credentials.access_key_secret", "missing or empty")
        })?;

    let mut cfg = AlidnsConfig::new(key_id, key_secret);

    if let Some(ep) = endpoint_url.map(str::trim).filter(|s| !s.is_empty()) {
        cfg = cfg.with_endpoint_url(ep);
    }

    if let Some(line) = credentials
        .get("line")
        .or_else(|| credentials.get("default_line"))
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
    {
        cfg = cfg.with_default_line(line);
    }

    cfg.validate()?;
    Ok(cfg)
}

/// Build OpenAPI `DnsProvider.masked_config` for `kind = alidns`, guaranteeing
/// `access_key_secret` is always redacted.
#[must_use]
pub fn mask_alidns_config(
    credentials: &BTreeMap<String, String>,
    endpoint_url: Option<&str>,
) -> BTreeMap<String, String> {
    let mut masked = BTreeMap::new();

    if let Some(key_id) = credentials
        .get("access_key_id")
        .or_else(|| credentials.get("AccessKeyId"))
    {
        masked.insert("access_key_id".to_string(), mask_access_key_id(key_id));
    }

    masked.insert("access_key_secret".to_string(), REDACTED_VALUE.to_string());

    if let Some(line) = credentials
        .get("line")
        .or_else(|| credentials.get("default_line"))
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
    {
        masked.insert("line".to_string(), line.to_string());
    }

    let ep = endpoint_url
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(DEFAULT_ALIDNS_ENDPOINT);
    masked.insert("endpoint_url".to_string(), ep.to_string());

    masked
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validate_and_mask_alidns_credentials_redacts_secrets() {
        let mut creds = BTreeMap::new();
        creds.insert(
            "access_key_id".to_string(),
            "LTAI5tTestKeyId999".to_string(),
        );
        creds.insert(
            "access_key_secret".to_string(),
            "TopSecretAliyunKeyValue".to_string(),
        );
        creds.insert("line".to_string(), "telecom".to_string());

        let cfg = validate_alidns_credentials(&creds, None).expect("valid credentials");
        assert_eq!(cfg.default_line, "telecom");
        assert_eq!(cfg.endpoint_url, DEFAULT_ALIDNS_ENDPOINT);

        let masked = mask_alidns_config(&creds, None);
        assert_eq!(masked.get("access_key_id").unwrap(), "LTAI****999");
        assert_eq!(masked.get("access_key_secret").unwrap(), REDACTED_VALUE);
        assert!(!format!("{masked:?}").contains("TopSecretAliyunKeyValue"));
        assert!(!format!("{masked:?}").contains("LTAI5tTestKeyId999"));
    }

    #[test]
    fn validate_alidns_credentials_rejects_missing_secret() {
        let mut creds = BTreeMap::new();
        creds.insert(
            "access_key_id".to_string(),
            "LTAI5tTestKeyId999".to_string(),
        );
        let err = validate_alidns_credentials(&creds, None).expect_err("missing secret");
        assert_eq!(err.code, ErrorCode::ValidationError);
    }
}
