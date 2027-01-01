//! Task D11: Cloudflare DNS adapter HTTP helper constructors, masked config projection,
//! and verification/probe helpers (`DNS-01`).
//!
//! Generic `/api/v1/dns/providers*` endpoints in `design/http/openapi.yaml` are owned by `D10`;
//! this module preserves the pre-mounted `router()` export and exposes Cloudflare-specific
//! construction, SSRF-validated probe, and secret-redacting config helpers.

use crate::common::AppState;
use axum::Router;
use cp_core::{CoreResult, DnsProvider};
use cp_providers::dns::cloudflare::{
    CloudflareDnsConfig, CloudflareDnsProvider, DEFAULT_CLOUDFLARE_API_BASE_URL,
};
use cp_providers::egress::PolicyEgressValidator;
use cp_providers::secrets::redact_secret;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Probe result matching `POST /api/v1/dns/providers/{id}/test` (`ok` + optional sanitized `error`).
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct CloudflareProviderProbeResult {
    pub ok: bool,
    pub error: Option<String>,
    pub zones_count: Option<usize>,
}

/// Pre-mounted route stub (`openapi.yaml` delegates `/api/v1/dns/providers*` to D10).
pub fn router() -> Router<AppState> {
    Router::new()
}

/// Construct a [`CloudflareDnsProvider`] from provider record configuration & decrypted secret fields,
/// routing all HTTP requests through `PolicyEgressValidator` (`C08` SSRF guard).
pub fn build_cloudflare_provider_from_config(
    endpoint_url: Option<&str>,
    api_token: &str,
    zone_id: Option<&str>,
    egress_validator: Option<PolicyEgressValidator>,
) -> CoreResult<CloudflareDnsProvider> {
    let mut cfg = CloudflareDnsConfig::new(api_token);
    if let Some(url) = endpoint_url.map(str::trim).filter(|u| !u.is_empty()) {
        cfg = cfg.with_base_url(url);
    }
    if let Some(zid) = zone_id.map(str::trim).filter(|z| !z.is_empty()) {
        cfg = cfg.with_zone_id(zid);
    }
    if let Some(validator) = egress_validator {
        cfg = cfg.with_egress_validator(validator);
    }
    CloudflareDnsProvider::new(cfg)
}

/// Perform a read-only live/mock connectivity & token verification probe against Cloudflare API v4.
pub async fn probe_cloudflare_provider(
    provider: &CloudflareDnsProvider,
) -> CloudflareProviderProbeResult {
    if let Err(err) = provider.validate_endpoint().await {
        return CloudflareProviderProbeResult {
            ok: false,
            error: Some(err.message),
            zones_count: None,
        };
    }

    if let Err(err) = provider.health_check().await {
        return CloudflareProviderProbeResult {
            ok: false,
            error: Some(err.message),
            zones_count: None,
        };
    }

    match provider.list_zones().await {
        Ok(zones) => CloudflareProviderProbeResult {
            ok: true,
            error: None,
            zones_count: Some(zones.len()),
        },
        Err(err) => CloudflareProviderProbeResult {
            ok: false,
            error: Some(err.message),
            zones_count: None,
        },
    }
}

/// Build a masked `masked_config` map safe for API responses (`DnsProvider.masked_config`).
#[must_use]
pub fn mask_cloudflare_config(
    api_token: &str,
    endpoint_url: Option<&str>,
    zone_id: Option<&str>,
) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    map.insert(
        "api_token".to_string(),
        redact_secret(api_token).to_string(),
    );
    let base = endpoint_url
        .map(str::trim)
        .filter(|u| !u.is_empty())
        .unwrap_or(DEFAULT_CLOUDFLARE_API_BASE_URL);
    map.insert("endpoint_url".to_string(), base.to_string());
    if let Some(zid) = zone_id.map(str::trim).filter(|z| !z.is_empty()) {
        map.insert("zone_id".to_string(), zid.to_string());
    }
    map
}
