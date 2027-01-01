//! Task D13: Alibaba Cloud DNS (AliDNS) RPC `v2015-01-09` adapter (`DNS-01`).

use crate::egress::{
    PinnedClientConfig, PolicyEgressValidator, RedirectPolicy, ValidatedRequestOptions,
};
use async_trait::async_trait;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use base64::Engine as _;
use chrono::{DateTime, Utc};
use cp_core::{
    CoreError, CoreResult, DnsProvider, DnsProviderKind, DnsRecordType, DnsRemoteRecord,
    DnsSyncResult, DnsSyncState, DnsUpsertRequest, DnsWithdrawRequest, DnsZoneInfo, EgressPurpose,
    ErrorCode,
};
use rand::{rngs::SysRng, TryRng};
use reqwest::header::{HeaderMap, HeaderName, HeaderValue, ACCEPT};
use reqwest::Method;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashSet};
use std::fmt::{self, Write as _};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Arc;
use std::time::Duration;
use url::Url;
use zeroize::Zeroizing;

pub const DEFAULT_ALIDNS_ENDPOINT: &str = "https://alidns.aliyuncs.com";
pub const ALIDNS_API_VERSION: &str = "2015-01-09";
pub const ALIDNS_SIGNATURE_METHOD: &str = "HMAC-SHA1";
pub const ALIDNS_SIGNATURE_VERSION: &str = "1.0";
pub const DEFAULT_ALIDNS_LINE: &str = "default";
pub const DEFAULT_ALIDNS_TTL: i32 = 600;
pub const MIN_ALIDNS_TTL: i32 = 1;
pub const MAX_ALIDNS_TTL: i32 = 86_400;
const PAGE_SIZE_ZONES: usize = 100;
const PAGE_SIZE_RECORDS: usize = 500;
const MAX_PAGINATION_PAGES: usize = 100;

#[derive(Clone, Debug)]
pub struct AlidnsDnsModuleMarker;

impl AlidnsDnsModuleMarker {
    #[must_use]
    pub const fn task_id() -> &'static str {
        "D13"
    }
}

pub fn _check_core_dep(_kind: DnsProviderKind) {}

/// Configuration for [`AlidnsDnsProvider`].
///
/// `access_key_secret` is wrapped in [`Zeroizing`] and redacted from [`fmt::Debug`].
#[derive(Clone)]
pub struct AlidnsConfig {
    pub access_key_id: String,
    pub access_key_secret: Zeroizing<String>,
    pub endpoint_url: String,
    pub default_line: String,
    pub egress_validator: Arc<PolicyEgressValidator>,
    pub request_options: ValidatedRequestOptions,
}

impl AlidnsConfig {
    #[must_use]
    pub fn new(access_key_id: impl Into<String>, access_key_secret: impl Into<String>) -> Self {
        Self {
            access_key_id: access_key_id.into(),
            access_key_secret: Zeroizing::new(access_key_secret.into()),
            endpoint_url: DEFAULT_ALIDNS_ENDPOINT.to_string(),
            default_line: DEFAULT_ALIDNS_LINE.to_string(),
            egress_validator: Arc::new(PolicyEgressValidator::default()),
            request_options: ValidatedRequestOptions {
                client: PinnedClientConfig {
                    connect_timeout: Duration::from_secs(5),
                    request_timeout: Duration::from_secs(15),
                    ..PinnedClientConfig::default()
                },
                redirect_policy: RedirectPolicy::BlockAll,
            },
        }
    }

    #[must_use]
    pub fn with_endpoint_url(mut self, endpoint_url: impl Into<String>) -> Self {
        self.endpoint_url = endpoint_url.into();
        self
    }

    #[must_use]
    pub fn with_default_line(mut self, default_line: impl Into<String>) -> Self {
        self.default_line = default_line.into();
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

    pub fn validate(&self) -> CoreResult<()> {
        if self.access_key_id.trim().is_empty() {
            return Err(CoreError::new(
                ErrorCode::ValidationError,
                "Alidns access_key_id must not be empty",
            ));
        }
        if self.access_key_secret.trim().is_empty() {
            return Err(CoreError::new(
                ErrorCode::ValidationError,
                "Alidns access_key_secret must not be empty",
            ));
        }
        if self.default_line.trim().is_empty() {
            return Err(CoreError::new(
                ErrorCode::ValidationError,
                "Alidns default_line must not be empty",
            ));
        }
        let parsed = Url::parse(self.endpoint_url.trim()).map_err(|e| {
            CoreError::new(
                ErrorCode::ValidationError,
                format!("invalid Alidns endpoint_url: {e}"),
            )
        })?;
        if !parsed.username().is_empty() || parsed.password().is_some() {
            return Err(CoreError::new(
                ErrorCode::EgressBlocked,
                "Alidns endpoint_url must not contain embedded credentials",
            ));
        }
        let scheme = parsed.scheme().to_ascii_lowercase();
        if scheme != "https" && scheme != "http" {
            return Err(CoreError::new(
                ErrorCode::EgressBlocked,
                format!("unsupported Alidns endpoint scheme '{scheme}'"),
            ));
        }
        if parsed.host_str().is_none_or(|h| h.trim().is_empty()) {
            return Err(CoreError::new(
                ErrorCode::ValidationError,
                "Alidns endpoint_url must include a host",
            ));
        }
        Ok(())
    }
}

impl fmt::Debug for AlidnsConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AlidnsConfig")
            .field("access_key_id", &mask_access_key_id(&self.access_key_id))
            .field("access_key_secret", &"[REDACTED]")
            .field("endpoint_url", &self.endpoint_url)
            .field("default_line", &self.default_line)
            .finish_non_exhaustive()
    }
}

/// Mask an AccessKeyId for safe display/Debug output.
#[must_use]
pub fn mask_access_key_id(key_id: &str) -> String {
    let trimmed = key_id.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    let chars: Vec<char> = trimmed.chars().collect();
    if chars.len() <= 6 {
        return "****".to_string();
    }
    let prefix: String = chars.iter().take(4).collect();
    let suffix: String = chars[chars.len().saturating_sub(3)..].iter().collect();
    format!("{prefix}****{suffix}")
}

/// Production Alibaba Cloud DNS (AliDNS) `DnsProvider` adapter.
#[derive(Clone)]
pub struct AlidnsDnsProvider {
    config: AlidnsConfig,
}

impl fmt::Debug for AlidnsDnsProvider {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AlidnsDnsProvider")
            .field("config", &self.config)
            .finish()
    }
}

impl AlidnsDnsProvider {
    pub fn new(config: AlidnsConfig) -> CoreResult<Self> {
        config.validate()?;
        Ok(Self { config })
    }

    #[must_use]
    pub fn config(&self) -> &AlidnsConfig {
        &self.config
    }

    fn sanitize_message(&self, raw: &str) -> String {
        let mut sanitized = raw.to_string();
        if !self.config.access_key_secret.is_empty() {
            sanitized = sanitized.replace(self.config.access_key_secret.as_str(), "[REDACTED]");
        }
        if !self.config.access_key_id.is_empty() {
            let masked = mask_access_key_id(&self.config.access_key_id);
            sanitized = sanitized.replace(&self.config.access_key_id, &masked);
        }
        sanitized
    }

    async fn call_rpc<T: for<'de> Deserialize<'de>>(
        &self,
        method: Method,
        action: &str,
        action_params: BTreeMap<String, String>,
    ) -> CoreResult<T> {
        let timestamp = Utc::now();
        let nonce = generate_signature_nonce();
        let signed_query = sign_rpc_query_with(
            &self.config.access_key_id,
            self.config.access_key_secret.as_str(),
            method.as_str(),
            action,
            &action_params,
            timestamp,
            &nonce,
        );

        let base = self.config.endpoint_url.trim().trim_end_matches('/');
        let url = format!("{base}/?{signed_query}");

        let mut headers = HeaderMap::new();
        headers.insert(ACCEPT, HeaderValue::from_static("application/json"));
        if let Ok(val) = HeaderValue::from_str(action) {
            headers.insert(HeaderName::from_static("x-acs-action"), val);
        }
        headers.insert(
            HeaderName::from_static("x-acs-version"),
            HeaderValue::from_static(ALIDNS_API_VERSION),
        );

        let resp = self
            .config
            .egress_validator
            .send_validated_request(
                method,
                &url,
                EgressPurpose::PublicProviderApi,
                headers,
                None,
                &self.config.request_options,
            )
            .await
            .map_err(|e| self.sanitize_core_error(e))?;

        let status = resp.status().as_u16();
        let body_bytes = resp.bytes().await.map_err(|e| {
            CoreError::new(
                ErrorCode::ProviderTimeout,
                self.sanitize_message(&format!(
                    "failed reading Alidns response body for {action}: {e}"
                )),
            )
        })?;

        if !(200..300).contains(&status) {
            return Err(self.map_error_response(action, status, &body_bytes));
        }

        if let Ok(err_probe) = serde_json::from_slice::<AlidnsErrorEnvelope>(&body_bytes) {
            if err_probe.code.as_deref().is_some_and(|c| !c.is_empty()) {
                return Err(self.map_error_response(action, status, &body_bytes));
            }
        }

        serde_json::from_slice::<T>(&body_bytes).map_err(|e| {
            CoreError::new(
                ErrorCode::InternalError,
                self.sanitize_message(&format!(
                    "failed decoding Alidns JSON response for {action}: {e}"
                )),
            )
        })
    }

    fn sanitize_core_error(&self, mut err: CoreError) -> CoreError {
        err.message = self.sanitize_message(&err.message);
        for d in &mut err.details {
            d.reason = self.sanitize_message(&d.reason);
        }
        err
    }

    fn map_error_response(&self, action: &str, http_status: u16, body: &[u8]) -> CoreError {
        let parsed = serde_json::from_slice::<AlidnsErrorEnvelope>(body).ok();
        let raw_code = parsed
            .as_ref()
            .and_then(|e| e.code.as_deref())
            .unwrap_or("");
        let raw_msg = parsed
            .as_ref()
            .and_then(|e| e.message.as_deref())
            .map(|m| self.sanitize_message(m))
            .unwrap_or_else(|| {
                let text = String::from_utf8_lossy(body);
                let snippet: String = text.chars().take(256).collect();
                self.sanitize_message(&snippet)
            });
        let req_id = parsed.as_ref().and_then(|e| e.request_id.clone());

        let error_code = classify_alidns_error(http_status, raw_code);
        let msg = if raw_code.is_empty() {
            format!("Alidns {action} failed with HTTP {http_status}: {raw_msg}")
        } else {
            format!("Alidns {action} failed ({raw_code}, HTTP {http_status}): {raw_msg}")
        };

        let mut err = CoreError::new(error_code, msg);
        if let Some(rid) = req_id {
            err = err.with_aws_request_id(rid);
        }
        if !raw_code.is_empty() {
            err = err.with_detail("provider_code", raw_code);
        }
        err
    }

    async fn describe_domain_records_raw(
        &self,
        zone: &str,
        rr: &str,
        record_type: Option<DnsRecordType>,
    ) -> CoreResult<Vec<AlidnsRecordItem>> {
        let mut all = Vec::new();
        for page in 1..=MAX_PAGINATION_PAGES {
            let mut params = BTreeMap::new();
            params.insert("DomainName".to_string(), zone.to_string());
            params.insert("RRKeyWord".to_string(), rr.to_string());
            params.insert("PageNumber".to_string(), page.to_string());
            params.insert("PageSize".to_string(), PAGE_SIZE_RECORDS.to_string());
            if let Some(rt) = record_type {
                params.insert("TypeKeyWord".to_string(), record_type_str(rt).to_string());
            }

            let resp: DescribeDomainRecordsResponse = self
                .call_rpc(Method::GET, "DescribeDomainRecords", params)
                .await?;
            let page_items = resp.domain_records.map(|dr| dr.record).unwrap_or_default();
            let page_count = page_items.len();

            for item in page_items {
                if item.domain_name.eq_ignore_ascii_case(zone) && item.rr.eq_ignore_ascii_case(rr) {
                    all.push(item);
                }
            }

            if page_count == 0
                || resp
                    .total_count
                    .is_none_or(|total| all.len() >= total || page * PAGE_SIZE_RECORDS >= total)
            {
                break;
            }
        }
        Ok(all)
    }

    async fn add_domain_record(
        &self,
        zone: &str,
        rr: &str,
        record_type: DnsRecordType,
        value: &str,
        ttl: i32,
    ) -> CoreResult<String> {
        let mut params = BTreeMap::new();
        params.insert("DomainName".to_string(), zone.to_string());
        params.insert("RR".to_string(), rr.to_string());
        params.insert("Type".to_string(), record_type_str(record_type).to_string());
        params.insert("Value".to_string(), value.to_string());
        params.insert("TTL".to_string(), ttl.to_string());
        params.insert("Line".to_string(), self.config.default_line.clone());

        let resp: MutateRecordResponse = self
            .call_rpc(Method::POST, "AddDomainRecord", params)
            .await?;
        Ok(resp.record_id)
    }

    async fn update_domain_record(
        &self,
        record_id: &str,
        rr: &str,
        record_type: DnsRecordType,
        value: &str,
        ttl: i32,
        line: &str,
    ) -> CoreResult<String> {
        let mut params = BTreeMap::new();
        params.insert("RecordId".to_string(), record_id.to_string());
        params.insert("RR".to_string(), rr.to_string());
        params.insert("Type".to_string(), record_type_str(record_type).to_string());
        params.insert("Value".to_string(), value.to_string());
        params.insert("TTL".to_string(), ttl.to_string());
        if !line.trim().is_empty() {
            params.insert("Line".to_string(), line.to_string());
        }

        let resp: MutateRecordResponse = self
            .call_rpc(Method::POST, "UpdateDomainRecord", params)
            .await?;
        Ok(resp.record_id)
    }

    async fn delete_domain_record(&self, record_id: &str) -> CoreResult<()> {
        let mut params = BTreeMap::new();
        params.insert("RecordId".to_string(), record_id.to_string());

        let _: MutateRecordResponse = self
            .call_rpc(Method::POST, "DeleteDomainRecord", params)
            .await?;
        Ok(())
    }
}

#[async_trait]
impl DnsProvider for AlidnsDnsProvider {
    fn kind(&self) -> DnsProviderKind {
        DnsProviderKind::Alidns
    }

    async fn list_zones(&self) -> CoreResult<Vec<DnsZoneInfo>> {
        let mut zones = Vec::new();
        for page in 1..=MAX_PAGINATION_PAGES {
            let mut params = BTreeMap::new();
            params.insert("PageNumber".to_string(), page.to_string());
            params.insert("PageSize".to_string(), PAGE_SIZE_ZONES.to_string());

            let resp: DescribeDomainsResponse = self
                .call_rpc(Method::GET, "DescribeDomains", params)
                .await?;
            let page_items = resp.domains.map(|d| d.domain).unwrap_or_default();
            let page_count = page_items.len();

            for dom in page_items {
                let norm_name = normalize_dns_name(&dom.domain_name).unwrap_or_else(|_| {
                    dom.domain_name
                        .trim()
                        .trim_end_matches('.')
                        .to_ascii_lowercase()
                });
                let zone_id = dom.domain_id.unwrap_or_else(|| norm_name.clone());
                zones.push(DnsZoneInfo {
                    zone_id,
                    zone_name: norm_name,
                });
            }

            if page_count == 0
                || resp
                    .total_count
                    .is_none_or(|total| zones.len() >= total || page * PAGE_SIZE_ZONES >= total)
            {
                break;
            }
        }
        Ok(zones)
    }

    async fn query_records(
        &self,
        zone: &str,
        fqdn: &str,
        record_types: &[DnsRecordType],
    ) -> CoreResult<Vec<DnsRemoteRecord>> {
        let (norm_zone, rr) = fqdn_to_rr(zone, fqdn)?;
        let filter_type = if record_types.len() == 1 {
            Some(record_types[0])
        } else {
            None
        };
        let raw_records = self
            .describe_domain_records_raw(&norm_zone, &rr, filter_type)
            .await?;

        let mut out = Vec::new();
        for rec in raw_records {
            let Some(rt) = parse_record_type(&rec.record_type) else {
                continue;
            };
            if !record_types.is_empty() && !record_types.contains(&rt) {
                continue;
            }
            let version = compute_record_version(&rec);
            out.push(DnsRemoteRecord {
                provider_record_id: Some(rec.record_id),
                fqdn: rr_to_fqdn(&norm_zone, &rec.rr)?,
                record_type: rt,
                value: rec.value,
                ttl: rec.ttl,
                proxied: None,
                version: Some(version),
            });
        }
        Ok(out)
    }

    async fn upsert_record_members(&self, req: &DnsUpsertRequest) -> CoreResult<DnsSyncResult> {
        let (norm_zone, rr) = fqdn_to_rr(&req.zone, &req.fqdn)?;
        let norm_fqdn = rr_to_fqdn(&norm_zone, &rr)?;
        validate_ttl(req.ttl)?;

        if req.desired_values.is_empty() {
            return Err(CoreError::new(
                ErrorCode::ValidationError,
                "upsert_record_members requires at least one desired value",
            ));
        }

        let desired_values = validate_and_dedup_values(req.record_type, &req.desired_values)?;

        // Query all record types on (norm_zone, rr) to detect CNAME conflicts and existing members.
        let all_at_rr = self
            .describe_domain_records_raw(&norm_zone, &rr, None)
            .await?;

        if let Some(cname_rec) = all_at_rr
            .iter()
            .find(|r| r.record_type.eq_ignore_ascii_case("CNAME"))
        {
            return Ok(DnsSyncResult {
                record_type: req.record_type,
                status: DnsSyncState::ConflictExternal,
                provider_record_id: Some(cname_rec.record_id.clone()),
                new_version: None,
                message: Some(format!(
                    "CNAME record at '{norm_fqdn}' conflicts with {:?} record",
                    req.record_type
                )),
            });
        }

        let target_type_str = record_type_str(req.record_type);
        let existing_same_type: Vec<AlidnsRecordItem> = all_at_rr
            .into_iter()
            .filter(|r| r.record_type.eq_ignore_ascii_case(target_type_str))
            .collect();

        if has_duplicate_values(req.record_type, &existing_same_type) {
            return Ok(DnsSyncResult {
                record_type: req.record_type,
                status: DnsSyncState::ConflictExternal,
                provider_record_id: existing_same_type.first().map(|r| r.record_id.clone()),
                new_version: Some(compute_recordset_version(&existing_same_type)),
                message: Some(format!(
                    "duplicate {:?} records detected at '{norm_fqdn}'",
                    req.record_type
                )),
            });
        }

        if let Some(ref expected) = req.expected_version {
            if !expected_version_matches(expected, &existing_same_type) {
                let current_ver = if existing_same_type.is_empty() {
                    None
                } else {
                    Some(compute_recordset_version(&existing_same_type))
                };
                return Ok(DnsSyncResult {
                    record_type: req.record_type,
                    status: DnsSyncState::ConflictExternal,
                    provider_record_id: existing_same_type.first().map(|r| r.record_id.clone()),
                    new_version: current_ver,
                    message: Some(format!(
                        "expected_version mismatch on '{norm_fqdn}': remote records changed externally"
                    )),
                });
            }
        }

        let mut primary_id: Option<String> = None;

        if existing_same_type.is_empty() {
            for val in &desired_values {
                let id = self
                    .add_domain_record(&norm_zone, &rr, req.record_type, val, req.ttl)
                    .await?;
                if primary_id.is_none() {
                    primary_id = Some(id);
                }
            }
        } else if existing_same_type.len() == 1 && desired_values.len() == 1 {
            let rec = &existing_same_type[0];
            let target_val = &desired_values[0];
            if ip_values_equal(req.record_type, &rec.value, target_val) && rec.ttl == req.ttl {
                primary_id = Some(rec.record_id.clone());
            } else {
                let line = if rec.line.trim().is_empty() {
                    self.config.default_line.as_str()
                } else {
                    rec.line.as_str()
                };
                let id = self
                    .update_domain_record(
                        &rec.record_id,
                        &rr,
                        req.record_type,
                        target_val,
                        req.ttl,
                        line,
                    )
                    .await?;
                primary_id = Some(id);
            }
        } else {
            // Shared / multi-member record set: preserve other existing members and do not guess
            // which record to overwrite if multiple unmatched records exist for a single desired value.
            let any_match = desired_values.iter().any(|dv| {
                existing_same_type
                    .iter()
                    .any(|er| ip_values_equal(req.record_type, &er.value, dv))
            });
            if existing_same_type.len() > 1 && desired_values.len() == 1 && !any_match {
                return Ok(DnsSyncResult {
                    record_type: req.record_type,
                    status: DnsSyncState::ConflictExternal,
                    provider_record_id: existing_same_type.first().map(|r| r.record_id.clone()),
                    new_version: Some(compute_recordset_version(&existing_same_type)),
                    message: Some(format!(
                        "multiple unmanaged {:?} records exist at '{norm_fqdn}'; refusing blind overwrite",
                        req.record_type
                    )),
                });
            }

            for dv in &desired_values {
                if let Some(existing) = existing_same_type
                    .iter()
                    .find(|er| ip_values_equal(req.record_type, &er.value, dv))
                {
                    if existing.ttl != req.ttl {
                        let line = if existing.line.trim().is_empty() {
                            self.config.default_line.as_str()
                        } else {
                            existing.line.as_str()
                        };
                        self.update_domain_record(
                            &existing.record_id,
                            &rr,
                            req.record_type,
                            dv,
                            req.ttl,
                            line,
                        )
                        .await?;
                    }
                    if primary_id.is_none() {
                        primary_id = Some(existing.record_id.clone());
                    }
                } else {
                    let id = self
                        .add_domain_record(&norm_zone, &rr, req.record_type, dv, req.ttl)
                        .await?;
                    if primary_id.is_none() {
                        primary_id = Some(id);
                    }
                }
            }
        }

        // Read back from provider to verify committed state & compute authoritative new_version.
        let readback = self
            .describe_domain_records_raw(&norm_zone, &rr, Some(req.record_type))
            .await?;
        let matching_after: Vec<AlidnsRecordItem> = readback
            .into_iter()
            .filter(|r| r.record_type.eq_ignore_ascii_case(target_type_str))
            .collect();
        if primary_id.is_none() {
            primary_id = matching_after
                .iter()
                .find(|r| {
                    desired_values
                        .iter()
                        .any(|dv| ip_values_equal(req.record_type, &r.value, dv))
                })
                .map(|r| r.record_id.clone());
        }
        let new_version = if matching_after.is_empty() {
            None
        } else {
            Some(compute_recordset_version(&matching_after))
        };

        Ok(DnsSyncResult {
            record_type: req.record_type,
            status: DnsSyncState::Synced,
            provider_record_id: primary_id,
            new_version,
            message: None,
        })
    }

    async fn withdraw_record_members(&self, req: &DnsWithdrawRequest) -> CoreResult<DnsSyncResult> {
        let (norm_zone, rr) = fqdn_to_rr(&req.zone, &req.fqdn)?;
        let norm_fqdn = rr_to_fqdn(&norm_zone, &rr)?;
        let remove_values = validate_and_dedup_values(req.record_type, &req.remove_values)?;

        let existing_same_type = self
            .describe_domain_records_raw(&norm_zone, &rr, Some(req.record_type))
            .await?;
        let target_type_str = record_type_str(req.record_type);
        let existing_same_type: Vec<AlidnsRecordItem> = existing_same_type
            .into_iter()
            .filter(|r| r.record_type.eq_ignore_ascii_case(target_type_str))
            .collect();

        if let Some(ref expected) = req.expected_version {
            if !expected_version_matches(expected, &existing_same_type) {
                let current_ver = if existing_same_type.is_empty() {
                    None
                } else {
                    Some(compute_recordset_version(&existing_same_type))
                };
                return Ok(DnsSyncResult {
                    record_type: req.record_type,
                    status: DnsSyncState::ConflictExternal,
                    provider_record_id: existing_same_type.first().map(|r| r.record_id.clone()),
                    new_version: current_ver,
                    message: Some(format!(
                        "expected_version mismatch during withdraw on '{norm_fqdn}'"
                    )),
                });
            }
        }

        if remove_values.is_empty() {
            let current_ver = if existing_same_type.is_empty() {
                None
            } else {
                Some(compute_recordset_version(&existing_same_type))
            };
            return Ok(DnsSyncResult {
                record_type: req.record_type,
                status: DnsSyncState::Withdrawn,
                provider_record_id: None,
                new_version: current_ver,
                message: Some("no target values specified to withdraw".to_string()),
            });
        }

        let mut deleted_ids = Vec::new();
        for rec in &existing_same_type {
            if remove_values
                .iter()
                .any(|rv| ip_values_equal(req.record_type, &rec.value, rv))
            {
                match self.delete_domain_record(&rec.record_id).await {
                    Ok(()) => deleted_ids.push(rec.record_id.clone()),
                    Err(e) if e.code == ErrorCode::NotFound => {
                        // Already deleted concurrently; treat withdrawal as idempotent.
                    }
                    Err(e) => return Err(e),
                }
            }
        }

        let remaining = self
            .describe_domain_records_raw(&norm_zone, &rr, Some(req.record_type))
            .await?;
        let remaining: Vec<AlidnsRecordItem> = remaining
            .into_iter()
            .filter(|r| r.record_type.eq_ignore_ascii_case(target_type_str))
            .collect();
        let new_version = if remaining.is_empty() {
            None
        } else {
            Some(compute_recordset_version(&remaining))
        };

        Ok(DnsSyncResult {
            record_type: req.record_type,
            status: DnsSyncState::Withdrawn,
            provider_record_id: deleted_ids.into_iter().next(),
            new_version,
            message: None,
        })
    }

    async fn health_check(&self) -> CoreResult<()> {
        let mut params = BTreeMap::new();
        params.insert("PageNumber".to_string(), "1".to_string());
        params.insert("PageSize".to_string(), "1".to_string());
        let _: DescribeDomainsResponse = self
            .call_rpc(Method::GET, "DescribeDomains", params)
            .await?;
        Ok(())
    }
}

// ============================================================================
// Alibaba Cloud POP RPC v2015-01-09 Canonical Signing & Percent Encoding
// ============================================================================

fn generate_signature_nonce() -> String {
    let mut bytes = [0_u8; 16];
    if SysRng.try_fill_bytes(&mut bytes).is_ok() {
        hex::encode(bytes)
    } else {
        cp_core::RequestId::new().0
    }
}

/// Alibaba Cloud POP RPC canonical percent-encoding (`RFC 3986` unreserved kept verbatim:
/// `A-Z`, `a-z`, `0-9`, `-`, `_`, `.`, `~`; everything else `%XX` uppercase hex).
#[must_use]
pub fn alidns_percent_encode(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for &byte in input.as_bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(byte as char);
            }
            _ => {
                let _ = write!(&mut out, "%{byte:02X}");
            }
        }
    }
    out
}

/// Build the canonical sorted query string (excluding `Signature`).
#[must_use]
pub fn build_canonical_query_string(params: &BTreeMap<String, String>) -> String {
    params
        .iter()
        .filter(|(k, _)| k.as_str() != "Signature")
        .map(|(k, v)| format!("{}={}", alidns_percent_encode(k), alidns_percent_encode(v)))
        .collect::<Vec<_>>()
        .join("&")
}

/// Build the Alibaba Cloud RPC `StringToSign`:
/// `HTTPMethod + "&" + percentEncode("/") + "&" + percentEncode(CanonicalizedQueryString)`.
#[must_use]
pub fn build_string_to_sign(http_method: &str, canonical_query: &str) -> String {
    format!(
        "{}&{}&{}",
        http_method.to_ascii_uppercase(),
        alidns_percent_encode("/"),
        alidns_percent_encode(canonical_query)
    )
}

/// Compute Alibaba Cloud RPC v1.0 HMAC-SHA1 signature (base64 encoded) using `access_key_secret + "&"`.
#[must_use]
pub fn compute_alidns_signature(access_key_secret: &str, string_to_sign: &str) -> String {
    let key = Zeroizing::new(format!("{access_key_secret}&").into_bytes());
    let mac = hmac_sha1(&key, string_to_sign.as_bytes());
    BASE64_STANDARD.encode(mac)
}

/// Assemble and sign an Alibaba Cloud Alidns RPC `v2015-01-09` query string with explicit
/// `timestamp` and `signature_nonce`.
#[must_use]
pub fn sign_rpc_query_with(
    access_key_id: &str,
    access_key_secret: &str,
    http_method: &str,
    action: &str,
    action_params: &BTreeMap<String, String>,
    timestamp: DateTime<Utc>,
    signature_nonce: &str,
) -> String {
    let mut params = action_params.clone();
    params.insert("Format".to_string(), "JSON".to_string());
    params.insert("Version".to_string(), ALIDNS_API_VERSION.to_string());
    params.insert("AccessKeyId".to_string(), access_key_id.to_string());
    params.insert(
        "SignatureMethod".to_string(),
        ALIDNS_SIGNATURE_METHOD.to_string(),
    );
    params.insert(
        "Timestamp".to_string(),
        timestamp.format("%Y-%m-%dT%H:%M:%SZ").to_string(),
    );
    params.insert(
        "SignatureVersion".to_string(),
        ALIDNS_SIGNATURE_VERSION.to_string(),
    );
    params.insert("SignatureNonce".to_string(), signature_nonce.to_string());
    params.insert("Action".to_string(), action.to_string());

    let canonical_query = build_canonical_query_string(&params);
    let string_to_sign = build_string_to_sign(http_method, &canonical_query);
    let signature = compute_alidns_signature(access_key_secret, &string_to_sign);

    format!(
        "{canonical_query}&Signature={}",
        alidns_percent_encode(&signature)
    )
}

// ============================================================================
// RR <-> FQDN Normalization & Validation
// ============================================================================

/// Normalize a DNS zone or FQDN (trim, strip trailing dot, ASCII lowercase, validate labels).
pub fn normalize_dns_name(raw: &str) -> CoreResult<String> {
    let trimmed = raw.trim().trim_end_matches('.').to_ascii_lowercase();
    if trimmed.is_empty() || trimmed.len() > 253 {
        return Err(CoreError::new(
            ErrorCode::ValidationError,
            format!("invalid DNS name '{raw}': length must be 1..=253"),
        ));
    }
    for label in trimmed.split('.') {
        if label.is_empty() || label.len() > 63 {
            return Err(CoreError::new(
                ErrorCode::ValidationError,
                format!("invalid DNS label in '{raw}'"),
            ));
        }
        if label.starts_with('-') || label.ends_with('-') {
            return Err(CoreError::new(
                ErrorCode::ValidationError,
                format!("DNS label '{label}' cannot start or end with '-'"),
            ));
        }
        if !label
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
        {
            return Err(CoreError::new(
                ErrorCode::ValidationError,
                format!("DNS label '{label}' contains invalid characters"),
            ));
        }
    }
    Ok(trimmed)
}

/// Split `fqdn` against `zone` into `(normalized_zone, rr)` enforcing label boundaries.
///
/// Apex (`fqdn == zone`) maps to `RR = "@"`. Subdomain `a.b.example.test` maps to `RR = "a.b"`.
pub fn fqdn_to_rr(zone: &str, fqdn: &str) -> CoreResult<(String, String)> {
    let norm_zone = normalize_dns_name(zone)?;
    let norm_fqdn = normalize_dns_name(fqdn)?;

    if norm_fqdn == norm_zone {
        return Ok((norm_zone, "@".to_string()));
    }
    let suffix = format!(".{norm_zone}");
    if let Some(rr) = norm_fqdn.strip_suffix(&suffix) {
        if rr.is_empty() {
            return Err(CoreError::new(
                ErrorCode::ValidationError,
                format!("empty RR prefix for '{fqdn}' in zone '{zone}'"),
            ));
        }
        return Ok((norm_zone, rr.to_string()));
    }

    Err(CoreError::new(
        ErrorCode::ValidationError,
        format!("FQDN '{norm_fqdn}' is outside zone '{norm_zone}'"),
    ))
}

/// Reconstruct a normalized FQDN from `zone` and Alidns `RR` (`@` or subdomain).
pub fn rr_to_fqdn(zone: &str, rr: &str) -> CoreResult<String> {
    let norm_zone = normalize_dns_name(zone)?;
    let trimmed_rr = rr.trim().trim_end_matches('.').to_ascii_lowercase();
    if trimmed_rr.is_empty() || trimmed_rr == "@" {
        return Ok(norm_zone);
    }
    normalize_dns_name(&format!("{trimmed_rr}.{norm_zone}"))
}

// ============================================================================
// Error Classification & Record Helpers
// ============================================================================

/// Classify an Alidns HTTP status & provider error `Code` into [`ErrorCode`].
#[must_use]
pub fn classify_alidns_error(http_status: u16, provider_code: &str) -> ErrorCode {
    if provider_code.starts_with("Throttling")
        || provider_code == "FlowControl"
        || provider_code == "TooManyRequests"
        || http_status == 429
    {
        return ErrorCode::ProviderThrottled;
    }

    if provider_code.starts_with("InvalidAccessKeyId")
        || provider_code == "SignatureDoesNotMatch"
        || provider_code == "IncompleteSignature"
        || provider_code.starts_with("Forbidden")
        || provider_code.starts_with("Unauthorized")
        || provider_code == "SubUserUnauthorized"
        || provider_code == "Ram.PermissionDeny"
        || http_status == 401
        || http_status == 403
    {
        return ErrorCode::ProviderAccessDenied;
    }

    if provider_code == "DomainRecordDuplicate"
        || provider_code == "DomainRecordConflict"
        || provider_code == "RecordForbidden.DNSChange"
        || provider_code == "ZoneConflict"
    {
        return ErrorCode::ResourceConflict;
    }

    if provider_code == "DomainRecordNotBelongToUser"
        || provider_code == "InvalidDomainName.NoExist"
        || provider_code.starts_with("EntityNotExists")
        || http_status == 404
    {
        return ErrorCode::NotFound;
    }

    if provider_code.starts_with("InvalidParameter")
        || provider_code == "MissingParameter"
        || provider_code.starts_with("InvalidDomainName")
        || provider_code.starts_with("InvalidRR")
        || provider_code.starts_with("InvalidType")
        || provider_code.starts_with("InvalidTTL")
        || provider_code == "InvalidAction"
    {
        return ErrorCode::ValidationError;
    }

    if (500..=599).contains(&http_status)
        || provider_code == "ServiceUnavailable"
        || provider_code == "InternalError"
    {
        return ErrorCode::ProviderTimeout;
    }

    if http_status == 409 {
        return ErrorCode::ResourceConflict;
    }
    if http_status == 400 || http_status == 422 {
        return ErrorCode::ValidationError;
    }

    ErrorCode::InternalError
}

const fn record_type_str(rt: DnsRecordType) -> &'static str {
    match rt {
        DnsRecordType::A => "A",
        DnsRecordType::AAAA => "AAAA",
    }
}

fn parse_record_type(raw: &str) -> Option<DnsRecordType> {
    if raw.eq_ignore_ascii_case("A") {
        Some(DnsRecordType::A)
    } else if raw.eq_ignore_ascii_case("AAAA") {
        Some(DnsRecordType::AAAA)
    } else {
        None
    }
}

fn validate_ttl(ttl: i32) -> CoreResult<()> {
    if (MIN_ALIDNS_TTL..=MAX_ALIDNS_TTL).contains(&ttl) {
        Ok(())
    } else {
        Err(CoreError::new(
            ErrorCode::ValidationError,
            format!("Alidns TTL must be between {MIN_ALIDNS_TTL} and {MAX_ALIDNS_TTL}, got {ttl}"),
        ))
    }
}

fn validate_and_dedup_values(
    record_type: DnsRecordType,
    values: &[String],
) -> CoreResult<Vec<String>> {
    let mut seen = HashSet::new();
    let mut out = Vec::with_capacity(values.len());
    for raw in values {
        let trimmed = raw.trim();
        let canonical = match record_type {
            DnsRecordType::A => {
                let ip: Ipv4Addr = trimmed.parse().map_err(|_| {
                    CoreError::new(
                        ErrorCode::ValidationError,
                        format!("invalid IPv4 address '{trimmed}' for A record"),
                    )
                })?;
                ip.to_string()
            }
            DnsRecordType::AAAA => {
                let ip: Ipv6Addr = trimmed.parse().map_err(|_| {
                    CoreError::new(
                        ErrorCode::ValidationError,
                        format!("invalid IPv6 address '{trimmed}' for AAAA record"),
                    )
                })?;
                ip.to_string()
            }
        };
        if seen.insert(canonical.clone()) {
            out.push(canonical);
        }
    }
    Ok(out)
}

fn ip_values_equal(record_type: DnsRecordType, a: &str, b: &str) -> bool {
    match record_type {
        DnsRecordType::A => match (a.trim().parse::<Ipv4Addr>(), b.trim().parse::<Ipv4Addr>()) {
            (Ok(x), Ok(y)) => x == y,
            _ => a.trim() == b.trim(),
        },
        DnsRecordType::AAAA => match (a.trim().parse::<Ipv6Addr>(), b.trim().parse::<Ipv6Addr>()) {
            (Ok(x), Ok(y)) => x == y,
            _ => a.trim().eq_ignore_ascii_case(b.trim()),
        },
    }
}

fn normalize_ip_for_cmp(record_type: DnsRecordType, raw: &str) -> String {
    match record_type {
        DnsRecordType::A => raw
            .trim()
            .parse::<Ipv4Addr>()
            .map_or_else(|_| raw.trim().to_string(), |ip| ip.to_string()),
        DnsRecordType::AAAA => raw
            .trim()
            .parse::<Ipv6Addr>()
            .map_or_else(|_| raw.trim().to_ascii_lowercase(), |ip| ip.to_string()),
    }
}

fn has_duplicate_values(record_type: DnsRecordType, records: &[AlidnsRecordItem]) -> bool {
    let mut seen = HashSet::new();
    for rec in records {
        if !seen.insert(normalize_ip_for_cmp(record_type, &rec.value)) {
            return true;
        }
    }
    false
}

fn compute_record_version(rec: &AlidnsRecordItem) -> String {
    let norm_val = rec
        .value
        .trim()
        .parse::<IpAddr>()
        .map_or_else(|_| rec.value.trim().to_string(), |ip| ip.to_string());
    format!("v1:{}:{norm_val}:{}", rec.record_id, rec.ttl)
}

fn compute_recordset_version(records: &[AlidnsRecordItem]) -> String {
    let mut parts: Vec<String> = records.iter().map(compute_record_version).collect();
    parts.sort();
    parts.join(",")
}

fn expected_version_matches(expected: &str, existing: &[AlidnsRecordItem]) -> bool {
    let exp = expected.trim();
    if existing.is_empty() {
        return exp.is_empty() || exp.eq_ignore_ascii_case("none");
    }
    if exp == compute_recordset_version(existing) {
        return true;
    }
    if existing.len() == 1 {
        let single = &existing[0];
        if exp == compute_record_version(single) || exp == single.record_id {
            return true;
        }
    }
    false
}

// ============================================================================
// Wire DTOs (Alidns RPC v2015-01-09 JSON)
// ============================================================================

#[derive(Debug, Deserialize)]
struct AlidnsErrorEnvelope {
    #[serde(rename = "RequestId")]
    request_id: Option<String>,
    #[serde(rename = "Code")]
    code: Option<String>,
    #[serde(rename = "Message")]
    message: Option<String>,
}

#[derive(Debug, Deserialize)]
struct DescribeDomainsResponse {
    #[serde(rename = "TotalCount")]
    total_count: Option<usize>,
    #[serde(rename = "Domains")]
    domains: Option<DomainsList>,
}

#[derive(Debug, Deserialize)]
struct DomainsList {
    #[serde(rename = "Domain", default)]
    domain: Vec<AlidnsDomainItem>,
}

#[derive(Debug, Deserialize)]
struct AlidnsDomainItem {
    #[serde(rename = "DomainName")]
    domain_name: String,
    #[serde(rename = "DomainId")]
    domain_id: Option<String>,
}

#[derive(Debug, Deserialize)]
struct DescribeDomainRecordsResponse {
    #[serde(rename = "TotalCount")]
    total_count: Option<usize>,
    #[serde(rename = "DomainRecords")]
    domain_records: Option<DomainRecordsList>,
}

#[derive(Debug, Deserialize)]
struct DomainRecordsList {
    #[serde(rename = "Record", default)]
    record: Vec<AlidnsRecordItem>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct AlidnsRecordItem {
    #[serde(rename = "RecordId")]
    record_id: String,
    #[serde(rename = "DomainName")]
    domain_name: String,
    #[serde(rename = "RR")]
    rr: String,
    #[serde(rename = "Type")]
    record_type: String,
    #[serde(rename = "Value")]
    value: String,
    #[serde(rename = "TTL")]
    ttl: i32,
    #[serde(rename = "Line", default)]
    line: String,
}

#[derive(Debug, Deserialize)]
struct MutateRecordResponse {
    #[serde(rename = "RecordId")]
    record_id: String,
}

// ============================================================================
// Pure-Rust RFC 3174 SHA-1 & RFC 2104 HMAC-SHA1
// ============================================================================

fn sha1_digest(data: &[u8]) -> [u8; 20] {
    let mut h: [u32; 5] = [
        0x6745_2301,
        0xEFCD_AB89,
        0x98BA_DCFE,
        0x1032_5476,
        0xC3D2_E1F0,
    ];

    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut padded = Vec::with_capacity(data.len() + 72);
    padded.extend_from_slice(data);
    padded.push(0x80);
    while padded.len() % 64 != 56 {
        padded.push(0);
    }
    padded.extend_from_slice(&bit_len.to_be_bytes());

    for chunk in padded.as_chunks::<64>().0 {
        let mut w = [0_u32; 80];
        for (i, word) in chunk.as_chunks::<4>().0.iter().enumerate() {
            w[i] = u32::from_be_bytes(*word);
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }

        let [mut a, mut b, mut c, mut d, mut e] = h;
        for (i, &wi) in w.iter().enumerate() {
            let (f, k) = match i {
                0..=19 => ((b & c) | ((!b) & d), 0x5A82_7999_u32),
                20..=39 => (b ^ c ^ d, 0x6ED9_EBA1_u32),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1B_BCDC_u32),
                _ => (b ^ c ^ d, 0xCA62_C1D6_u32),
            };
            let temp = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(wi);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = temp;
        }

        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
    }

    let mut out = [0_u8; 20];
    for (i, word) in h.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

fn hmac_sha1(key: &[u8], data: &[u8]) -> [u8; 20] {
    const BLOCK_SIZE: usize = 64;
    let mut normalized_key = Zeroizing::new([0_u8; BLOCK_SIZE]);
    if key.len() > BLOCK_SIZE {
        let hashed = sha1_digest(key);
        normalized_key[..20].copy_from_slice(&hashed);
    } else {
        normalized_key[..key.len()].copy_from_slice(key);
    }

    let mut ipad = Zeroizing::new(Vec::with_capacity(BLOCK_SIZE + data.len()));
    let mut opad = Zeroizing::new(Vec::with_capacity(BLOCK_SIZE + 20));
    for &b in normalized_key.iter() {
        ipad.push(b ^ 0x36);
        opad.push(b ^ 0x5C);
    }
    ipad.extend_from_slice(data);
    let inner = sha1_digest(&ipad);
    opad.extend_from_slice(&inner);
    sha1_digest(&opad)
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone;

    fn to_hex(bytes: &[u8]) -> String {
        let mut s = String::with_capacity(bytes.len() * 2);
        for b in bytes {
            let _ = write!(&mut s, "{b:02x}");
        }
        s
    }

    #[test]
    fn sha1_and_hmac_sha1_match_rfc_vectors() {
        assert_eq!(
            to_hex(&sha1_digest(b"abc")),
            "a9993e364706816aba3e25717850c26c9cd0d89d"
        );
        // RFC 2202 Test Case 2
        assert_eq!(
            to_hex(&hmac_sha1(b"Jefe", b"what do ya want for nothing?")),
            "effcdf6ae5eb2fa2d27416d5f184df9c259a7c79"
        );
    }

    #[test]
    fn percent_encode_follows_alidns_rpc_spec() {
        assert_eq!(alidns_percent_encode("abcABC123-_.~"), "abcABC123-_.~");
        assert_eq!(
            alidns_percent_encode("2026-01-01T00:00:00Z"),
            "2026-01-01T00%3A00%3A00Z"
        );
        assert_eq!(alidns_percent_encode("a b*c/d@e"), "a%20b%2Ac%2Fd%40e");
    }

    #[test]
    fn canonical_signing_deterministic_output() {
        let mut params = BTreeMap::new();
        params.insert("DomainName".to_string(), "example.test".to_string());
        params.insert("RR".to_string(), "@".to_string());
        let ts = Utc.with_ymd_and_hms(2026, 6, 1, 12, 0, 0).unwrap();
        let query = sign_rpc_query_with(
            "testid",
            "testsecret",
            "GET",
            "DescribeDomainRecords",
            &params,
            ts,
            "nonce-123",
        );
        assert!(query.contains("Action=DescribeDomainRecords"));
        assert!(query.contains("RR=%40"));
        assert!(query.contains("SignatureNonce=nonce-123"));
        assert!(query.contains("SignatureVersion=1.0"));
        assert!(query.contains("SignatureMethod=HMAC-SHA1"));
        assert!(query.contains("Version=2015-01-09"));
        assert!(query.contains("&Signature="));
        assert!(!query.contains("testsecret"));
    }

    #[test]
    fn fqdn_rr_splitting_and_boundary_validation() {
        assert_eq!(
            fqdn_to_rr("Example.Test.", "EXAMPLE.TEST.").unwrap(),
            ("example.test".to_string(), "@".to_string())
        );
        assert_eq!(
            fqdn_to_rr("example.test", "node1.sub.example.test").unwrap(),
            ("example.test".to_string(), "node1.sub".to_string())
        );
        assert!(fqdn_to_rr("example.test", "evil-example.test").is_err());
        assert!(fqdn_to_rr("example.test", "other.org").is_err());
        assert_eq!(rr_to_fqdn("example.test", "@").unwrap(), "example.test");
        assert_eq!(
            rr_to_fqdn("example.test", "node1").unwrap(),
            "node1.example.test"
        );
    }

    #[test]
    fn debug_and_errors_redact_access_key_secret() {
        let cfg = AlidnsConfig::new("LTAI5tKeyExample123", "super-secret-value-xyz");
        let provider = AlidnsDnsProvider::new(cfg.clone()).unwrap();
        let dbg_cfg = format!("{cfg:?}");
        let dbg_prov = format!("{provider:?}");
        assert!(!dbg_cfg.contains("super-secret-value-xyz"));
        assert!(!dbg_cfg.contains("LTAI5tKeyExample123"));
        assert!(dbg_cfg.contains("[REDACTED]"));
        assert!(!dbg_prov.contains("super-secret-value-xyz"));
    }

    #[test]
    fn error_classification_covers_throttling_and_auth() {
        assert_eq!(
            classify_alidns_error(400, "Throttling.User"),
            ErrorCode::ProviderThrottled
        );
        assert_eq!(
            classify_alidns_error(429, "Throttling"),
            ErrorCode::ProviderThrottled
        );
        assert!(ErrorCode::ProviderThrottled.is_retryable());

        assert_eq!(
            classify_alidns_error(404, "InvalidAccessKeyId.NotFound"),
            ErrorCode::ProviderAccessDenied
        );
        assert_eq!(
            classify_alidns_error(400, "SignatureDoesNotMatch"),
            ErrorCode::ProviderAccessDenied
        );
        assert!(!ErrorCode::ProviderAccessDenied.is_retryable());

        assert_eq!(
            classify_alidns_error(400, "DomainRecordDuplicate"),
            ErrorCode::ResourceConflict
        );
        assert_eq!(
            classify_alidns_error(404, "DomainRecordNotBelongToUser"),
            ErrorCode::NotFound
        );
    }
}
