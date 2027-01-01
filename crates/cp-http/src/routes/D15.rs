//! Task D15: Custom DNS Webhook HTTP route module & OpenAPI v1.0 webhook helpers.

use crate::common::AppState;
use axum::http::HeaderMap;
use axum::Router;
use chrono::{DateTime, Utc};
use cp_core::{CoreError, CoreResult, DnsProvider, ErrorCode, ValidatedEgressTarget};
use cp_providers::dns::webhook::{
    DnsWebhookMutateRequest, DnsWebhookQueryRequest, WebhookDnsConfig, WebhookDnsProvider,
    DNS_WEBHOOK_SCHEMA_VERSION, HEADER_CLOUDPILOT_NONCE,
};
use cp_providers::egress::{
    verify_webhook_signature, PolicyEgressValidator, HEADER_CLOUDPILOT_SCHEMA_VERSION,
    HEADER_CLOUDPILOT_SIGNATURE, HEADER_CLOUDPILOT_TIMESTAMP,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Pre-mounted `/api/v1` router hook for Task D15.
///
/// DNS CRUD endpoints (`/api/v1/dns/providers*`, `/zones*`, `/bindings*`) are owned by D10;
/// D15 supplies the `CustomWebhook` adapter helpers below without duplicating route paths.
pub fn router() -> Router<AppState> {
    Router::new()
}

/// Result shape matching `POST /api/v1/dns/providers/{id}/test` in `openapi.yaml`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DnsWebhookTestResult {
    pub ok: bool,
    pub error: Option<String>,
}

/// Extract the HMAC signing secret from `CreateDnsProviderRequest.credentials`.
///
/// Accepts `"hmac_secret"` or `"secret"` and fails closed if missing or blank.
pub fn extract_hmac_secret(credentials: &BTreeMap<String, String>) -> CoreResult<String> {
    let secret = credentials
        .get("hmac_secret")
        .or_else(|| credentials.get("secret"))
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            CoreError::new(
                ErrorCode::ValidationError,
                "custom_webhook credentials require non-empty 'hmac_secret'",
            )
        })?;
    Ok(secret.to_string())
}

/// Validate `CreateDnsProviderRequest` fields for `DnsProviderKind::CustomWebhook` per `openapi.yaml`.
pub fn validate_custom_webhook_provider_config(
    endpoint_url: Option<&str>,
    credentials: &BTreeMap<String, String>,
) -> CoreResult<WebhookDnsConfig> {
    let url = endpoint_url
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            CoreError::new(
                ErrorCode::ValidationError,
                "custom_webhook DNS provider requires endpoint_url",
            )
        })?;
    let secret = extract_hmac_secret(credentials)?;
    let mut cfg = WebhookDnsConfig::new(url, secret)?;

    let health_path = credentials
        .get("health_path")
        .map(String::as_str)
        .unwrap_or("/health");
    let zones_path = credentials
        .get("zones_path")
        .map(String::as_str)
        .unwrap_or("/zones");
    let query_path = credentials
        .get("query_path")
        .map(String::as_str)
        .unwrap_or("/query");
    let mutate_path = credentials
        .get("mutate_path")
        .map(String::as_str)
        .unwrap_or("/mutate");
    cfg = cfg.with_paths(health_path, zones_path, query_path, mutate_path);
    cfg.validate()?;
    Ok(cfg)
}

/// Validate both the custom webhook config and its egress target URL via C08 [`PolicyEgressValidator`].
pub async fn validate_custom_webhook_provider_with_egress(
    endpoint_url: Option<&str>,
    credentials: &BTreeMap<String, String>,
    validator: &PolicyEgressValidator,
) -> CoreResult<(WebhookDnsConfig, ValidatedEgressTarget)> {
    let cfg = validate_custom_webhook_provider_config(endpoint_url, credentials)?;
    let provider = WebhookDnsProvider::new(cfg.clone(), validator.clone())?;
    let target = provider.validate_endpoint().await?;
    Ok((cfg, target))
}

/// Produce `DnsProvider.masked_config` per `openapi.yaml` with zero secret leakage.
#[must_use]
pub fn mask_custom_webhook_provider_config(
    endpoint_url: Option<&str>,
    credentials: &BTreeMap<String, String>,
) -> BTreeMap<String, String> {
    let mut masked = BTreeMap::new();
    if let Some(url) = endpoint_url.map(str::trim).filter(|s| !s.is_empty()) {
        masked.insert("endpoint_url".to_string(), url.to_string());
    }
    let has_secret = credentials
        .get("hmac_secret")
        .or_else(|| credentials.get("secret"))
        .is_some_and(|s| !s.trim().is_empty());
    if has_secret {
        masked.insert("hmac_secret".to_string(), "********".to_string());
    }
    masked.insert(
        "schema_version".to_string(),
        DNS_WEBHOOK_SCHEMA_VERSION.to_string(),
    );
    masked
}

/// Construct a [`WebhookDnsProvider`] from API request/stored credentials and a C08 validator.
pub fn build_custom_webhook_provider(
    endpoint_url: Option<&str>,
    credentials: &BTreeMap<String, String>,
    validator: PolicyEgressValidator,
) -> CoreResult<WebhookDnsProvider> {
    let cfg = validate_custom_webhook_provider_config(endpoint_url, credentials)?;
    WebhookDnsProvider::new(cfg, validator)
}

/// Execute `POST /api/v1/dns/providers/{id}/test` connectivity check for a `custom_webhook` provider.
pub async fn test_custom_webhook_provider(
    endpoint_url: Option<&str>,
    credentials: &BTreeMap<String, String>,
    validator: PolicyEgressValidator,
) -> DnsWebhookTestResult {
    let provider = match build_custom_webhook_provider(endpoint_url, credentials, validator) {
        Ok(p) => p,
        Err(err) => {
            return DnsWebhookTestResult {
                ok: false,
                error: Some(err.message),
            };
        }
    };

    match provider.health_check().await {
        Ok(()) => DnsWebhookTestResult {
            ok: true,
            error: None,
        },
        Err(err) => DnsWebhookTestResult {
            ok: false,
            error: Some(err.message),
        },
    }
}

/// Verify inbound CloudPilot DNS webhook signature, schema version, nonce presence, and replay window.
pub fn verify_dns_webhook_inbound_headers(
    secret: &str,
    headers: &HeaderMap,
    body: &[u8],
    now: DateTime<Utc>,
    max_skew_secs: i64,
) -> CoreResult<()> {
    let ts = headers
        .get(HEADER_CLOUDPILOT_TIMESTAMP)
        .and_then(|v| v.to_str().ok())
        .ok_or_else(|| {
            CoreError::new(
                ErrorCode::Unauthorized,
                "missing x-cloudpilot-timestamp header",
            )
        })?;
    let sig = headers
        .get(HEADER_CLOUDPILOT_SIGNATURE)
        .and_then(|v| v.to_str().ok())
        .ok_or_else(|| {
            CoreError::new(
                ErrorCode::Unauthorized,
                "missing x-cloudpilot-signature header",
            )
        })?;
    let nonce = headers
        .get(HEADER_CLOUDPILOT_NONCE)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            CoreError::new(ErrorCode::Unauthorized, "missing x-cloudpilot-nonce header")
        })?;
    let _ = nonce;

    if let Some(sv) = headers
        .get(HEADER_CLOUDPILOT_SCHEMA_VERSION)
        .and_then(|v| v.to_str().ok())
    {
        if sv.trim() != DNS_WEBHOOK_SCHEMA_VERSION {
            return Err(CoreError::new(
                ErrorCode::ValidationError,
                format!("unsupported webhook schema version '{sv}'"),
            ));
        }
    }

    verify_webhook_signature(secret, ts, sig, body, now, max_skew_secs)
}

/// Parse and validate an `openapi.yaml` `DnsWebhookQueryRequest` payload.
pub fn parse_dns_webhook_query_request(body: &[u8]) -> CoreResult<DnsWebhookQueryRequest> {
    let req: DnsWebhookQueryRequest = serde_json::from_slice(body).map_err(|e| {
        CoreError::new(
            ErrorCode::ValidationError,
            format!("invalid DnsWebhookQueryRequest JSON: {e}"),
        )
    })?;
    if req.schema_version != DNS_WEBHOOK_SCHEMA_VERSION {
        return Err(CoreError::new(
            ErrorCode::ValidationError,
            format!("unsupported schema_version '{}'", req.schema_version),
        ));
    }
    if req.request_id.trim().is_empty() || req.zone.trim().is_empty() || req.fqdn.trim().is_empty()
    {
        return Err(CoreError::new(
            ErrorCode::ValidationError,
            "request_id, zone, and fqdn must be non-empty",
        ));
    }
    if DateTime::parse_from_rfc3339(&req.timestamp).is_err() {
        return Err(CoreError::new(
            ErrorCode::ValidationError,
            "timestamp must be valid RFC3339 date-time",
        ));
    }
    if req.record_types.is_empty() || req.record_types.iter().any(|t| t != "A" && t != "AAAA") {
        return Err(CoreError::new(
            ErrorCode::ValidationError,
            "record_types must be non-empty and contain only A or AAAA",
        ));
    }
    Ok(req)
}

/// Parse and validate an `openapi.yaml` `DnsWebhookMutateRequest` payload.
pub fn parse_dns_webhook_mutate_request(body: &[u8]) -> CoreResult<DnsWebhookMutateRequest> {
    let req: DnsWebhookMutateRequest = serde_json::from_slice(body).map_err(|e| {
        CoreError::new(
            ErrorCode::ValidationError,
            format!("invalid DnsWebhookMutateRequest JSON: {e}"),
        )
    })?;
    if req.schema_version != DNS_WEBHOOK_SCHEMA_VERSION {
        return Err(CoreError::new(
            ErrorCode::ValidationError,
            format!("unsupported schema_version '{}'", req.schema_version),
        ));
    }
    if req.request_id.trim().is_empty()
        || req.idempotency_key.trim().is_empty()
        || req.zone.trim().is_empty()
        || req.fqdn.trim().is_empty()
    {
        return Err(CoreError::new(
            ErrorCode::ValidationError,
            "request_id, idempotency_key, zone, and fqdn must be non-empty",
        ));
    }
    if DateTime::parse_from_rfc3339(&req.timestamp).is_err() {
        return Err(CoreError::new(
            ErrorCode::ValidationError,
            "timestamp must be valid RFC3339 date-time",
        ));
    }
    if req.action != "upsert" && req.action != "delete" {
        return Err(CoreError::new(
            ErrorCode::ValidationError,
            format!("unsupported action '{}'", req.action),
        ));
    }
    if req.record_type != "A" && req.record_type != "AAAA" {
        return Err(CoreError::new(
            ErrorCode::ValidationError,
            format!("unsupported record_type '{}'", req.record_type),
        ));
    }
    if let Some(ttl) = req.ttl {
        if ttl < 1 {
            return Err(CoreError::new(
                ErrorCode::ValidationError,
                "ttl must be >= 1",
            ));
        }
    }
    Ok(req)
}
