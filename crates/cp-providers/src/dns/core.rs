//! Task D10: DNS core orchestrator, zone grant verification, dual-stack convergence,
//! strict conflict detection, wildcard/TTL validation, retry/backoff classification,
//! and `DnsProviderRegistry` trait dispatch (`DNS-01`, `DNS-02`).

use async_trait::async_trait;
use cp_core::{
    CoreError, CoreResult, DnsBindingStatus, DnsPropagationStatus, DnsProvider, DnsProviderId,
    DnsProviderKind, DnsRecordMode, DnsRecordType, DnsRemoteRecord, DnsSyncResult, DnsSyncState,
    DnsUpsertRequest, DnsWithdrawRequest, ErrorCode, GrantStatus,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::net::IpAddr;
use std::sync::{Arc, RwLock};
use std::time::Duration;

pub const MIN_DNS_TTL: i32 = 60;
pub const MAX_DNS_TTL: i32 = 86_400;
pub const DEFAULT_DNS_TTL: i32 = 120;
pub const MAX_FQDN_LEN: usize = 253;
pub const MAX_DNS_LABEL_LEN: usize = 63;

#[derive(Clone, Debug)]
pub struct CoreDnsModuleMarker;

impl CoreDnsModuleMarker {
    #[must_use]
    pub const fn task_id() -> &'static str {
        "D10"
    }
}

pub fn _check_core_dep(_kind: DnsProviderKind) {}

#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DnsOperation {
    Create,
    Update,
    Delete,
}

impl DnsOperation {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Create => "create",
            Self::Update => "update",
            Self::Delete => "delete",
        }
    }
}

/// Normalize and strictly validate an FQDN (`DNS-01`).
///
/// Rules:
/// - Trims whitespace, lowercases ASCII, strips a single trailing dot.
/// - Total length 1..=253 bytes, at least 2 labels.
/// - Each label is 1..=63 bytes, cannot start or end with `-`.
/// - Wildcard `*` is permitted ONLY as the exact leftmost label (`*.sub.example.test`).
pub fn normalize_and_validate_fqdn(raw: &str) -> CoreResult<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(
            CoreError::new(ErrorCode::ValidationError, "FQDN cannot be empty")
                .with_detail("fqdn", "empty"),
        );
    }
    let normalized = trimmed
        .strip_suffix('.')
        .unwrap_or(trimmed)
        .to_ascii_lowercase();

    if normalized.is_empty() || normalized.len() > MAX_FQDN_LEN {
        return Err(CoreError::new(
            ErrorCode::ValidationError,
            format!("FQDN length must be between 1 and {MAX_FQDN_LEN} characters"),
        )
        .with_detail("fqdn", "invalid length"));
    }

    if normalized.starts_with('.') || normalized.ends_with('.') || normalized.contains("..") {
        return Err(CoreError::new(
            ErrorCode::ValidationError,
            format!("FQDN '{raw}' contains empty labels"),
        )
        .with_detail("fqdn", "empty label"));
    }

    let labels: Vec<&str> = normalized.split('.').collect();
    if labels.len() < 2 {
        return Err(CoreError::new(
            ErrorCode::ValidationError,
            format!("FQDN '{raw}' must contain at least two DNS labels"),
        )
        .with_detail("fqdn", "insufficient labels"));
    }

    for (idx, label) in labels.iter().enumerate() {
        if label.is_empty() || label.len() > MAX_DNS_LABEL_LEN {
            return Err(CoreError::new(
                ErrorCode::ValidationError,
                format!("DNS label '{label}' must be 1..={MAX_DNS_LABEL_LEN} characters"),
            )
            .with_detail("fqdn", "invalid label length"));
        }

        if *label == "*" {
            if idx != 0 {
                return Err(CoreError::new(
                    ErrorCode::ValidationError,
                    format!("wildcard '*' is only allowed as the leftmost label in '{raw}'"),
                )
                .with_detail("fqdn", "invalid wildcard position"));
            }
            continue;
        }

        if label.contains('*') {
            return Err(CoreError::new(
                ErrorCode::ValidationError,
                format!("partial wildcard label '{label}' is invalid in '{raw}'"),
            )
            .with_detail("fqdn", "invalid wildcard label"));
        }

        if label.starts_with('-')
            || label.ends_with('-')
            || !label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        {
            return Err(CoreError::new(
                ErrorCode::ValidationError,
                format!("DNS label '{label}' contains invalid characters"),
            )
            .with_detail("fqdn", "invalid label characters"));
        }
    }

    if labels[0] == "*" && labels.len() < 3 {
        return Err(CoreError::new(
            ErrorCode::ValidationError,
            format!("wildcard FQDN '{raw}' must scope under a zone (e.g. '*.example.test')"),
        )
        .with_detail("fqdn", "invalid wildcard depth"));
    }

    Ok(normalized)
}

/// Normalize and validate a DNS zone name (no wildcard labels allowed).
pub fn normalize_and_validate_zone_name(raw: &str) -> CoreResult<String> {
    let norm = normalize_and_validate_fqdn(raw).map_err(|mut err| {
        for d in &mut err.details {
            d.field = "zone_name".to_string();
        }
        err
    })?;
    if norm.contains('*') {
        return Err(CoreError::new(
            ErrorCode::ValidationError,
            format!("DNS zone name '{raw}' cannot contain wildcards"),
        )
        .with_detail("zone_name", "wildcard not allowed in zone_name"));
    }
    Ok(norm)
}

/// Validate TTL against CloudPilot OpenAPI bounds (`60..=86400`).
pub fn validate_ttl(ttl: i32) -> CoreResult<i32> {
    if !(MIN_DNS_TTL..=MAX_DNS_TTL).contains(&ttl) {
        return Err(CoreError::new(
            ErrorCode::ValidationError,
            format!("TTL must be between {MIN_DNS_TTL} and {MAX_DNS_TTL} seconds"),
        )
        .with_detail("ttl", "out of range 60..=86400"));
    }
    Ok(ttl)
}

#[derive(Clone, Debug)]
pub struct ZoneGrantPolicy {
    pub zone_name: String,
    pub zone_enabled: bool,
    pub zone_allowed_suffixes: Vec<String>,
    pub zone_max_records: Option<i32>,
    pub grant_status: GrantStatus,
    pub grant_allowed_suffixes: Vec<String>,
    pub grant_max_records: i32,
    pub allowed_operations: Vec<String>,
}

/// Verify zone enablement, grant status, allowed operation, FQDN suffix label boundaries,
/// and per-grant/per-zone record count limits (`DNS-01`).
pub fn verify_zone_grant(
    policy: &ZoneGrantPolicy,
    fqdn: &str,
    op: DnsOperation,
    active_grant_records: i32,
    active_zone_records: i32,
) -> CoreResult<()> {
    let zone = normalize_and_validate_zone_name(&policy.zone_name)?;
    let fqdn_norm = normalize_and_validate_fqdn(fqdn)?;

    if !policy.zone_enabled {
        return Err(dns_unauthorized_error("DNS zone is currently disabled"));
    }
    if policy.grant_status != GrantStatus::Active {
        return Err(dns_unauthorized_error(
            "user DNS zone grant is revoked or frozen",
        ));
    }

    if !policy
        .allowed_operations
        .iter()
        .any(|o| o.eq_ignore_ascii_case(op.as_str()))
    {
        return Err(dns_unauthorized_error(format!(
            "operation '{}' is not permitted by this DNS zone grant",
            op.as_str()
        )));
    }

    if op == DnsOperation::Create {
        if active_grant_records >= policy.grant_max_records {
            return Err(dns_unauthorized_error(format!(
                "DNS zone grant record limit reached ({}/{})",
                active_grant_records, policy.grant_max_records
            )));
        }
        if let Some(zone_max) = policy.zone_max_records {
            if active_zone_records >= zone_max {
                return Err(dns_unauthorized_error(format!(
                    "DNS zone total record limit reached ({active_zone_records}/{zone_max})"
                )));
            }
        }
    }

    let relative = extract_relative_under_zone(&fqdn_norm, &zone).ok_or_else(|| {
        dns_unauthorized_error(format!(
            "FQDN '{fqdn_norm}' does not belong to authorized zone '{zone}'"
        ))
    })?;

    if !policy.zone_allowed_suffixes.is_empty()
        && !matches_any_suffix(relative, &zone, &policy.zone_allowed_suffixes)
    {
        return Err(dns_unauthorized_error(format!(
            "FQDN '{fqdn_norm}' violates zone allowed_suffixes constraints"
        )));
    }

    if !policy.grant_allowed_suffixes.is_empty()
        && !matches_any_suffix(relative, &zone, &policy.grant_allowed_suffixes)
    {
        return Err(dns_unauthorized_error(format!(
            "FQDN '{fqdn_norm}' is not within user's granted subdomain suffixes"
        )));
    }

    Ok(())
}

fn dns_unauthorized_error(message: impl Into<String>) -> CoreError {
    CoreError::new(ErrorCode::Forbidden, message).with_detail("zone", "DNS_ZONE_UNAUTHORIZED")
}

/// Extract the relative prefix before `.{zone}` (`""` if `fqdn == zone`), enforcing label boundaries.
fn extract_relative_under_zone<'a>(fqdn: &'a str, zone: &str) -> Option<&'a str> {
    if fqdn == zone {
        return Some("");
    }
    let suffix = format!(".{zone}");
    fqdn.strip_suffix(&suffix)
}

fn matches_any_suffix(relative: &str, zone: &str, allowed_suffixes: &[String]) -> bool {
    for raw in allowed_suffixes {
        let mut norm = raw.trim().to_ascii_lowercase();
        if norm == "@" || norm == "." {
            if relative.is_empty() {
                return true;
            }
            continue;
        }
        if norm == "*" {
            if !relative.is_empty() {
                return true;
            }
            continue;
        }
        if norm.starts_with("*.") {
            norm = norm.trim_start_matches("*.").to_string();
        }
        norm = norm.trim_matches('.').to_string();
        let zone_suffix = format!(".{zone}");
        if norm == zone {
            if relative.is_empty() {
                return true;
            }
            continue;
        }
        if let Some(stripped) = norm.strip_suffix(&zone_suffix) {
            norm = stripped.to_string();
        }
        if norm.is_empty() {
            continue;
        }
        // Label-boundary suffix match:
        // "ddns" matches "ddns" and "app.ddns" (and "*.ddns"), NOT "myddns".
        if relative == norm || relative.ends_with(&format!(".{norm}")) {
            return true;
        }
    }
    false
}

// =============================================================================
// Retry & Backoff Classification
// =============================================================================

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum DnsErrorClass {
    RetryableRateLimited { retry_after_secs: Option<u64> },
    RetryableTransient,
    NonRetryableAuth,
    NonRetryableConflict,
    NonRetryableValidation,
    NonRetryableEgress,
    NonRetryableOther,
}

impl DnsErrorClass {
    #[must_use]
    pub const fn is_retryable(self) -> bool {
        matches!(
            self,
            Self::RetryableRateLimited { .. } | Self::RetryableTransient
        )
    }
}

#[must_use]
pub fn classify_dns_error(err: &CoreError) -> DnsErrorClass {
    match err.code {
        ErrorCode::RateLimited | ErrorCode::ProviderThrottled => {
            let retry_after = err.details.iter().find_map(|d| {
                if d.field == "retry_after_secs" {
                    d.reason.parse::<u64>().ok()
                } else {
                    None
                }
            });
            DnsErrorClass::RetryableRateLimited {
                retry_after_secs: retry_after,
            }
        }
        ErrorCode::ProviderTimeout | ErrorCode::MaintenanceMode => {
            DnsErrorClass::RetryableTransient
        }
        ErrorCode::Unauthorized | ErrorCode::Forbidden | ErrorCode::ProviderAccessDenied => {
            DnsErrorClass::NonRetryableAuth
        }
        ErrorCode::ResourceConflict => DnsErrorClass::NonRetryableConflict,
        ErrorCode::ValidationError => DnsErrorClass::NonRetryableValidation,
        ErrorCode::EgressBlocked => DnsErrorClass::NonRetryableEgress,
        _ if err.retryable => DnsErrorClass::RetryableTransient,
        _ => DnsErrorClass::NonRetryableOther,
    }
}

#[derive(Clone, Copy, Debug)]
pub struct DnsRetryPolicy {
    pub max_attempts: u32,
    pub base_delay: Duration,
    pub max_delay: Duration,
}

impl Default for DnsRetryPolicy {
    fn default() -> Self {
        Self {
            max_attempts: 3,
            base_delay: Duration::from_millis(100),
            max_delay: Duration::from_secs(5),
        }
    }
}

#[must_use]
pub fn backoff_delay_for_attempt(
    attempt: u32,
    retry_after_secs: Option<u64>,
    policy: &DnsRetryPolicy,
) -> Duration {
    let exp_mult = 1u32.checked_shl(attempt.min(10)).unwrap_or(1024);
    let computed = policy
        .base_delay
        .saturating_mul(exp_mult)
        .min(policy.max_delay);
    match retry_after_secs {
        Some(secs) => computed
            .max(Duration::from_secs(secs))
            .min(policy.max_delay),
        None => computed,
    }
}

// =============================================================================
// DnsProviderRegistry & DnsProviderFactory
// =============================================================================

#[async_trait]
pub trait DnsProviderRegistry: Send + Sync {
    async fn resolve_provider(
        &self,
        provider_id: DnsProviderId,
    ) -> CoreResult<Arc<dyn DnsProvider>>;
}

#[async_trait]
pub trait DnsProviderFactory: Send + Sync {
    fn kind(&self) -> DnsProviderKind;
    async fn build_provider(
        &self,
        endpoint_url: Option<&str>,
        config_json: &Value,
        credentials: &BTreeMap<String, String>,
    ) -> CoreResult<Arc<dyn DnsProvider>>;
}

#[derive(Default)]
pub struct InMemoryDnsProviderRegistry {
    providers: RwLock<HashMap<DnsProviderId, Arc<dyn DnsProvider>>>,
}

impl std::fmt::Debug for InMemoryDnsProviderRegistry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let count = self.providers.read().map(|g| g.len()).unwrap_or(0);
        f.debug_struct("InMemoryDnsProviderRegistry")
            .field("provider_count", &count)
            .finish()
    }
}

impl InMemoryDnsProviderRegistry {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    pub fn register(&self, provider_id: DnsProviderId, provider: Arc<dyn DnsProvider>) {
        if let Ok(mut guard) = self.providers.write() {
            guard.insert(provider_id, provider);
        }
    }

    pub fn unregister(&self, provider_id: DnsProviderId) {
        if let Ok(mut guard) = self.providers.write() {
            guard.remove(&provider_id);
        }
    }

    #[must_use]
    pub fn contains(&self, provider_id: DnsProviderId) -> bool {
        self.providers
            .read()
            .map(|g| g.contains_key(&provider_id))
            .unwrap_or(false)
    }
}

#[async_trait]
impl DnsProviderRegistry for InMemoryDnsProviderRegistry {
    async fn resolve_provider(
        &self,
        provider_id: DnsProviderId,
    ) -> CoreResult<Arc<dyn DnsProvider>> {
        let guard = self.providers.read().map_err(|_| {
            CoreError::new(
                ErrorCode::InternalError,
                "DNS provider registry lock poisoned",
            )
        })?;
        guard.get(&provider_id).cloned().ok_or_else(|| {
            CoreError::new(
                ErrorCode::NotFound,
                format!("DNS provider adapter '{}' is not registered", provider_id.0),
            )
        })
    }
}

// =============================================================================
// Strict Record Conflict Detection
// =============================================================================

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ManagedRecordExpectation {
    pub record_type: DnsRecordType,
    pub provider_record_id: Option<String>,
    pub expected_value: Option<IpAddr>,
    pub last_known_value: Option<IpAddr>,
    pub is_managed: bool,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConflictKind {
    ExternalModification,
    UnmanagedRemoteRecord,
    DuplicateRemoteRecord,
    CnameConflict,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ConflictRecordDiff {
    pub record_type: String,
    pub expected_values: Vec<String>,
    pub remote_values: Vec<String>,
    pub reason: String,
    pub kind: ConflictKind,
}

#[derive(Clone, Debug)]
pub struct ConflictDetectionResult {
    pub has_conflict: bool,
    pub reason: Option<String>,
    pub diffs: Vec<ConflictRecordDiff>,
    pub unmanaged_values: HashMap<DnsRecordType, Vec<String>>,
    pub matched_versions: HashMap<DnsRecordType, String>,
}

/// Detect conflicts between expected managed records and actual remote records (`DNS-01`).
///
/// Rejects overwrite of existing non-managed records unless `adopt_existing` is true
/// (or `preserve_shared_recordset` is enabled when only co-existing members exist and none
/// of our managed records were externally altered).
pub fn detect_record_conflicts(
    fqdn: &str,
    record_type: DnsRecordType,
    desired_values: &[String],
    remote_records: &[DnsRemoteRecord],
    managed_expectations: &[ManagedRecordExpectation],
    adopt_existing: bool,
    preserve_shared_recordset: bool,
) -> ConflictDetectionResult {
    let fqdn_norm = fqdn.trim().trim_end_matches('.').to_ascii_lowercase();
    let matching_remote: Vec<&DnsRemoteRecord> = remote_records
        .iter()
        .filter(|r| {
            r.record_type == record_type
                && r.fqdn.trim().trim_end_matches('.').to_ascii_lowercase() == fqdn_norm
        })
        .collect();

    let mut diffs = Vec::new();
    let mut unmanaged_values: HashMap<DnsRecordType, Vec<String>> = HashMap::new();
    let mut matched_versions: HashMap<DnsRecordType, String> = HashMap::new();

    if let Some(ver) = matching_remote.iter().find_map(|r| r.version.clone()) {
        matched_versions.insert(record_type, ver);
    }

    // Check for duplicate remote records with identical values
    let mut seen_remote_vals = BTreeSet::new();
    let mut has_duplicate = false;
    for r in &matching_remote {
        if !seen_remote_vals.insert(r.value.clone()) {
            has_duplicate = true;
            break;
        }
    }
    if has_duplicate && !adopt_existing {
        let remote_vals: Vec<String> = matching_remote.iter().map(|r| r.value.clone()).collect();
        diffs.push(ConflictRecordDiff {
            record_type: record_type_str(record_type).to_string(),
            expected_values: desired_values.to_vec(),
            remote_values: remote_vals,
            reason: "duplicate remote records detected at target FQDN".to_string(),
            kind: ConflictKind::DuplicateRemoteRecord,
        });
    }

    let our_managed: Vec<&ManagedRecordExpectation> = managed_expectations
        .iter()
        .filter(|m| m.record_type == record_type && m.is_managed)
        .collect();

    let remote_vals_vec: Vec<String> = matching_remote.iter().map(|r| r.value.clone()).collect();

    if !our_managed.is_empty() {
        // Check if any managed provider_record_id was externally modified
        for m in &our_managed {
            if let Some(ref pid) = m.provider_record_id {
                if let Some(remote_rec) = matching_remote
                    .iter()
                    .find(|r| r.provider_record_id.as_deref() == Some(pid.as_str()))
                {
                    let expected_str = m.expected_value.map(|ip| ip.to_string());
                    let last_str = m.last_known_value.map(|ip| ip.to_string());
                    let matches_known = expected_str.as_deref() == Some(remote_rec.value.as_str())
                        || last_str.as_deref() == Some(remote_rec.value.as_str());
                    if !matches_known && !adopt_existing {
                        diffs.push(ConflictRecordDiff {
                            record_type: record_type_str(record_type).to_string(),
                            expected_values: desired_values.to_vec(),
                            remote_values: remote_vals_vec.clone(),
                            reason: format!(
                                "managed record '{pid}' was externally modified on provider"
                            ),
                            kind: ConflictKind::ExternalModification,
                        });
                    }
                }
            }
        }

        // Identify any remote values not owned by our managed set or desired set
        let known_vals: BTreeSet<String> = our_managed
            .iter()
            .flat_map(|m| {
                [m.expected_value, m.last_known_value]
                    .into_iter()
                    .flatten()
                    .map(|ip| ip.to_string())
            })
            .chain(desired_values.iter().cloned())
            .collect();

        let other_remote: Vec<String> = matching_remote
            .iter()
            .filter(|r| {
                let id_owned = r.provider_record_id.as_ref().is_some_and(|rid| {
                    our_managed
                        .iter()
                        .any(|m| m.provider_record_id.as_deref() == Some(rid.as_str()))
                });
                !id_owned && !known_vals.contains(&r.value)
            })
            .map(|r| r.value.clone())
            .collect();

        if !other_remote.is_empty() {
            if preserve_shared_recordset {
                unmanaged_values.insert(record_type, other_remote);
            } else if !adopt_existing {
                diffs.push(ConflictRecordDiff {
                    record_type: record_type_str(record_type).to_string(),
                    expected_values: desired_values.to_vec(),
                    remote_values: remote_vals_vec,
                    reason: "unexpected unmanaged remote record(s) exist for FQDN".to_string(),
                    kind: ConflictKind::UnmanagedRemoteRecord,
                });
            }
        }
    } else if !matching_remote.is_empty() && !adopt_existing {
        // First time syncing (no managed records stored yet), but remote already has records!
        let unmanaged: Vec<String> = matching_remote
            .iter()
            .filter(|r| !desired_values.contains(&r.value))
            .map(|r| r.value.clone())
            .collect();

        if preserve_shared_recordset && !unmanaged.is_empty() {
            unmanaged_values.insert(record_type, unmanaged);
        } else if !matching_remote.is_empty() {
            // Strict conflict detection: reject overwrite of existing non-managed record unless explicitly adopted
            diffs.push(ConflictRecordDiff {
                record_type: record_type_str(record_type).to_string(),
                expected_values: desired_values.to_vec(),
                remote_values: remote_vals_vec,
                reason:
                    "existing unmanaged DNS record found at target FQDN; explicit adoption required"
                        .to_string(),
                kind: ConflictKind::UnmanagedRemoteRecord,
            });
        }
    }

    let has_conflict = !diffs.is_empty();
    let reason = diffs.first().map(|d| d.reason.clone());
    ConflictDetectionResult {
        has_conflict,
        reason,
        diffs,
        unmanaged_values,
        matched_versions,
    }
}

// =============================================================================
// Dual-Stack Orchestration
// =============================================================================

#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DualstackMissingIpPolicy {
    Reject422,
    WarnAndRollback,
    WarnAndSkipMissing,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConflictResolutionMode {
    StrictReject,
    AdoptExisting,
    OverwriteRemote,
}

#[derive(Clone, Debug)]
pub struct ReconcileBindingRequest {
    pub zone: String,
    pub fqdn: String,
    pub record_mode: DnsRecordMode,
    pub ttl: i32,
    pub proxied: bool,
    pub ipv4: Option<IpAddr>,
    pub ipv6_addresses: Vec<IpAddr>,
    pub managed_records: Vec<ManagedRecordExpectation>,
    pub expected_version: Option<String>,
    pub dualstack_policy: DualstackMissingIpPolicy,
    pub rollback_on_partial_failure: bool,
    pub conflict_resolution: ConflictResolutionMode,
    pub preserve_shared_recordset: bool,
    pub retry_policy: DnsRetryPolicy,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DnsRecordSyncOutcome {
    pub record_type: DnsRecordType,
    pub status: DnsSyncState,
    pub provider_record_id: Option<String>,
    pub new_version: Option<String>,
    pub expected_values: Vec<String>,
    pub remote_values: Vec<String>,
    pub api_readback_ok: bool,
    pub message: Option<String>,
}

#[derive(Clone, Debug)]
pub struct ReconcileBindingOutcome {
    pub binding_status: DnsBindingStatus,
    pub propagation_status: DnsPropagationStatus,
    pub a_outcome: Option<DnsRecordSyncOutcome>,
    pub aaaa_outcome: Option<DnsRecordSyncOutcome>,
    pub rolled_back: bool,
    pub warnings: Vec<String>,
    pub conflict_diff: Option<Value>,
    pub last_error: Option<String>,
}

#[derive(Clone, Debug)]
pub struct WithdrawBindingRequest {
    pub zone: String,
    pub fqdn: String,
    pub record_mode: DnsRecordMode,
    pub managed_records: Vec<ManagedRecordExpectation>,
    pub preserve_shared_recordset: bool,
    pub expected_version: Option<String>,
    pub retry_policy: DnsRetryPolicy,
}

#[derive(Clone, Debug)]
pub struct WithdrawBindingOutcome {
    pub binding_status: DnsBindingStatus,
    pub a_outcome: Option<DnsRecordSyncOutcome>,
    pub aaaa_outcome: Option<DnsRecordSyncOutcome>,
    pub warnings: Vec<String>,
    pub last_error: Option<String>,
}

#[derive(Clone, Debug)]
pub struct InspectDiffRequest {
    pub zone: String,
    pub fqdn: String,
    pub record_mode: DnsRecordMode,
    pub ipv4: Option<IpAddr>,
    pub ipv6_addresses: Vec<IpAddr>,
    pub managed_records: Vec<ManagedRecordExpectation>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DnsDiffRecordEntry {
    pub record_type: String,
    pub expected_values: Vec<String>,
    pub remote_values: Vec<String>,
    pub in_sync: bool,
    pub api_readback_ok: bool,
    pub dns_propagated: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DnsDiffReport {
    pub fqdn: String,
    pub has_conflict: bool,
    pub conflict_reason: Option<String>,
    pub records: Vec<DnsDiffRecordEntry>,
}

/// Validate that instance IP addresses satisfy the requested [`DnsRecordMode`].
pub fn validate_instance_ips_for_mode(
    mode: DnsRecordMode,
    ipv4: Option<IpAddr>,
    ipv6_addresses: &[IpAddr],
    dualstack_policy: DualstackMissingIpPolicy,
) -> CoreResult<(Option<String>, Option<String>, Vec<String>)> {
    let mut v4 = ipv4.filter(IpAddr::is_ipv4).map(|ip| ip.to_string());
    let mut v6 = ipv6_addresses
        .iter()
        .find(|ip| ip.is_ipv6())
        .map(ToString::to_string);
    let mut warnings = Vec::new();

    match mode {
        DnsRecordMode::AOnly => {
            if v4.is_none() {
                return Err(CoreError::new(
                    ErrorCode::ValidationError,
                    "instance does not have a public IPv4 address for a_only DNS binding",
                )
                .with_detail("ipv4", "missing public IPv4"));
            }
            v6 = None;
        }
        DnsRecordMode::AaaaOnly => {
            if v6.is_none() {
                return Err(CoreError::new(
                    ErrorCode::ValidationError,
                    "instance does not have an IPv6 address for aaaa_only DNS binding",
                )
                .with_detail("ipv6", "missing IPv6"));
            }
            v4 = None;
        }
        DnsRecordMode::Dualstack => {
            if v4.is_none() && v6.is_none() {
                return Err(CoreError::new(
                    ErrorCode::ValidationError,
                    "instance has neither IPv4 nor IPv6 address for dualstack DNS binding",
                )
                .with_detail("ip", "missing both IPv4 and IPv6"));
            }
            if v4.is_none() || v6.is_none() {
                let missing_field = if v6.is_none() { "ipv6" } else { "ipv4" };
                let msg = format!(
                    "dualstack DNS binding requires both IPv4 and IPv6 addresses (missing {missing_field})"
                );
                match dualstack_policy {
                    DualstackMissingIpPolicy::Reject422 => {
                        return Err(CoreError::new(ErrorCode::ValidationError, msg)
                            .with_detail(missing_field, "missing address for dualstack"));
                    }
                    DualstackMissingIpPolicy::WarnAndRollback
                    | DualstackMissingIpPolicy::WarnAndSkipMissing => {
                        warnings.push(msg);
                    }
                }
            }
        }
    }

    Ok((v4, v6, warnings))
}

#[derive(Clone, Default)]
pub struct DnsOrchestrator {
    registry: Option<Arc<dyn DnsProviderRegistry>>,
    default_retry_policy: DnsRetryPolicy,
}

impl std::fmt::Debug for DnsOrchestrator {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DnsOrchestrator")
            .field("has_registry", &self.registry.is_some())
            .field("default_retry_policy", &self.default_retry_policy)
            .finish()
    }
}

impl DnsOrchestrator {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    #[must_use]
    pub fn with_registry(registry: Arc<dyn DnsProviderRegistry>) -> Self {
        Self {
            registry: Some(registry),
            default_retry_policy: DnsRetryPolicy::default(),
        }
    }

    #[must_use]
    pub const fn with_retry_policy(mut self, policy: DnsRetryPolicy) -> Self {
        self.default_retry_policy = policy;
        self
    }

    pub async fn resolve_provider(
        &self,
        provider_id: DnsProviderId,
    ) -> CoreResult<Arc<dyn DnsProvider>> {
        let Some(ref reg) = self.registry else {
            return Err(CoreError::new(
                ErrorCode::InternalError,
                "DNS provider registry is not configured",
            ));
        };
        reg.resolve_provider(provider_id).await
    }

    pub async fn test_provider_by_id(&self, provider_id: DnsProviderId) -> CoreResult<()> {
        let provider = self.resolve_provider(provider_id).await?;
        self.test_provider_connection(provider.as_ref()).await
    }

    pub async fn test_provider_connection(&self, provider: &dyn DnsProvider) -> CoreResult<()> {
        provider.health_check().await
    }

    /// Reconcile `A` and/or `AAAA` DNS records on the provider with strict conflict
    /// detection, retry/backoff, partial-failure rollback, and API readback.
    pub async fn reconcile_binding(
        &self,
        provider: &dyn DnsProvider,
        req: &ReconcileBindingRequest,
    ) -> CoreResult<ReconcileBindingOutcome> {
        let fqdn = normalize_and_validate_fqdn(&req.fqdn)?;
        let zone = normalize_and_validate_zone_name(&req.zone)?;
        let ttl = validate_ttl(req.ttl)?;

        let (v4_opt, v6_opt, mut warnings) = validate_instance_ips_for_mode(
            req.record_mode,
            req.ipv4,
            &req.ipv6_addresses,
            req.dualstack_policy,
        )?;

        // If Dualstack + WarnAndRollback and one IP is missing, withdraw any stale managed
        // records on the provider and report failure only on the missing stack.
        if req.record_mode == DnsRecordMode::Dualstack
            && (v4_opt.is_none() || v6_opt.is_none())
            && req.dualstack_policy == DualstackMissingIpPolicy::WarnAndRollback
        {
            let missing_v4 = v4_opt.is_none();
            let missing_v6 = v6_opt.is_none();
            let default_msg = if missing_v4 {
                "missing IPv4 address for dualstack binding"
            } else {
                "missing IPv6 address for dualstack binding"
            };
            let missing_msg = warnings
                .first()
                .cloned()
                .unwrap_or_else(|| default_msg.to_string());

            let (mut wd_a, mut wd_aaaa) = (None, None);
            if !req.managed_records.is_empty() {
                let wd = self
                    .withdraw_binding(
                        provider,
                        &WithdrawBindingRequest {
                            zone: zone.clone(),
                            fqdn: fqdn.clone(),
                            record_mode: DnsRecordMode::Dualstack,
                            managed_records: req.managed_records.clone(),
                            preserve_shared_recordset: req.preserve_shared_recordset,
                            expected_version: req.expected_version.clone(),
                            retry_policy: req.retry_policy,
                        },
                    )
                    .await?;
                warnings.extend(wd.warnings);
                wd_a = wd.a_outcome;
                wd_aaaa = wd.aaaa_outcome;
            }

            let a_outcome = if missing_v4 {
                Some(DnsRecordSyncOutcome {
                    record_type: DnsRecordType::A,
                    status: DnsSyncState::Failed,
                    provider_record_id: None,
                    new_version: None,
                    expected_values: Vec::new(),
                    remote_values: Vec::new(),
                    api_readback_ok: false,
                    message: Some(missing_msg.clone()),
                })
            } else {
                wd_a
            };

            let aaaa_outcome = if missing_v6 {
                Some(DnsRecordSyncOutcome {
                    record_type: DnsRecordType::AAAA,
                    status: DnsSyncState::Failed,
                    provider_record_id: None,
                    new_version: None,
                    expected_values: Vec::new(),
                    remote_values: Vec::new(),
                    api_readback_ok: false,
                    message: Some(missing_msg.clone()),
                })
            } else {
                wd_aaaa
            };

            return Ok(ReconcileBindingOutcome {
                binding_status: DnsBindingStatus::PartialFailure,
                propagation_status: DnsPropagationStatus::WriteFailed,
                a_outcome,
                aaaa_outcome,
                rolled_back: true,
                warnings,
                conflict_diff: None,
                last_error: Some(missing_msg),
            });
        }

        let mut query_types = Vec::new();
        if v4_opt.is_some() {
            query_types.push(DnsRecordType::A);
        }
        if v6_opt.is_some() {
            query_types.push(DnsRecordType::AAAA);
        }

        let remote_before =
            query_with_retry(provider, &zone, &fqdn, &query_types, &req.retry_policy).await?;

        let adopt_existing = matches!(
            req.conflict_resolution,
            ConflictResolutionMode::AdoptExisting | ConflictResolutionMode::OverwriteRemote
        );

        let mut all_diffs = Vec::new();
        let mut a_desired = v4_opt.clone().into_iter().collect::<Vec<_>>();
        let mut aaaa_desired = v6_opt.clone().into_iter().collect::<Vec<_>>();
        let mut a_version = req.expected_version.clone();
        let mut aaaa_version = req.expected_version.clone();

        if v4_opt.is_some() {
            let det = detect_record_conflicts(
                &fqdn,
                DnsRecordType::A,
                &a_desired,
                &remote_before,
                &req.managed_records,
                adopt_existing,
                req.preserve_shared_recordset,
            );
            if det.has_conflict {
                all_diffs.extend(det.diffs);
            } else if let Some(unmanaged) = det.unmanaged_values.get(&DnsRecordType::A) {
                for val in unmanaged {
                    if !a_desired.contains(val) {
                        a_desired.push(val.clone());
                    }
                }
            }
            if a_version.is_none() && adopt_existing {
                a_version = det.matched_versions.get(&DnsRecordType::A).cloned();
            }
        }

        if v6_opt.is_some() {
            let det = detect_record_conflicts(
                &fqdn,
                DnsRecordType::AAAA,
                &aaaa_desired,
                &remote_before,
                &req.managed_records,
                adopt_existing,
                req.preserve_shared_recordset,
            );
            if det.has_conflict {
                all_diffs.extend(det.diffs);
            } else if let Some(unmanaged) = det.unmanaged_values.get(&DnsRecordType::AAAA) {
                for val in unmanaged {
                    if !aaaa_desired.contains(val) {
                        aaaa_desired.push(val.clone());
                    }
                }
            }
            if aaaa_version.is_none() && adopt_existing {
                aaaa_version = det.matched_versions.get(&DnsRecordType::AAAA).cloned();
            }
        }

        if !all_diffs.is_empty() {
            let reason = all_diffs
                .first()
                .map(|d| d.reason.clone())
                .unwrap_or_else(|| "DNS conflict detected".to_string());
            let conflict_diff = json!({
                "fqdn": fqdn,
                "reason": reason,
                "records": all_diffs,
            });
            return Ok(ReconcileBindingOutcome {
                binding_status: DnsBindingStatus::Conflict,
                propagation_status: DnsPropagationStatus::Unknown,
                a_outcome: v4_opt.map(|ip| DnsRecordSyncOutcome {
                    record_type: DnsRecordType::A,
                    status: DnsSyncState::ConflictExternal,
                    provider_record_id: None,
                    new_version: None,
                    expected_values: vec![ip],
                    remote_values: filter_remote_values(&remote_before, DnsRecordType::A, &fqdn),
                    api_readback_ok: false,
                    message: Some(reason.clone()),
                }),
                aaaa_outcome: v6_opt.map(|ip| DnsRecordSyncOutcome {
                    record_type: DnsRecordType::AAAA,
                    status: DnsSyncState::ConflictExternal,
                    provider_record_id: None,
                    new_version: None,
                    expected_values: vec![ip],
                    remote_values: filter_remote_values(&remote_before, DnsRecordType::AAAA, &fqdn),
                    api_readback_ok: false,
                    message: Some(reason.clone()),
                }),
                rolled_back: false,
                warnings,
                conflict_diff: Some(conflict_diff),
                last_error: Some(reason),
            });
        }

        // Execute A and AAAA upserts independently
        let mut a_outcome = if let Some(ref v4) = v4_opt {
            let upsert_req = DnsUpsertRequest {
                zone: zone.clone(),
                fqdn: fqdn.clone(),
                record_type: DnsRecordType::A,
                desired_values: a_desired.clone(),
                ttl,
                proxied: req.proxied,
                expected_version: a_version,
            };
            Some(
                upsert_with_retry(
                    provider,
                    &upsert_req,
                    std::slice::from_ref(v4),
                    &req.retry_policy,
                )
                .await,
            )
        } else {
            None
        };

        let mut aaaa_outcome = if let Some(ref v6) = v6_opt {
            let upsert_req = DnsUpsertRequest {
                zone: zone.clone(),
                fqdn: fqdn.clone(),
                record_type: DnsRecordType::AAAA,
                desired_values: aaaa_desired.clone(),
                ttl,
                proxied: req.proxied,
                expected_version: aaaa_version,
            };
            Some(
                upsert_with_retry(
                    provider,
                    &upsert_req,
                    std::slice::from_ref(v6),
                    &req.retry_policy,
                )
                .await,
            )
        } else if req.record_mode == DnsRecordMode::Dualstack {
            // WarnAndSkipMissing case: AAAA was missing
            Some(DnsRecordSyncOutcome {
                record_type: DnsRecordType::AAAA,
                status: DnsSyncState::Failed,
                provider_record_id: None,
                new_version: None,
                expected_values: Vec::new(),
                remote_values: Vec::new(),
                api_readback_ok: false,
                message: Some("IPv6 address unavailable for dualstack AAAA record".to_string()),
            })
        } else {
            None
        };

        let a_ok = a_outcome
            .as_ref()
            .is_some_and(|o| o.status == DnsSyncState::Synced);
        let aaaa_ok = aaaa_outcome
            .as_ref()
            .is_some_and(|o| o.status == DnsSyncState::Synced);

        // Partial failure rollback for dual-stack if requested
        let mut rolled_back = false;
        if req.record_mode == DnsRecordMode::Dualstack && req.rollback_on_partial_failure {
            if a_ok && !aaaa_ok {
                if let Some(ref v4) = v4_opt {
                    let _ = withdraw_with_retry(
                        provider,
                        &DnsWithdrawRequest {
                            zone: zone.clone(),
                            fqdn: fqdn.clone(),
                            record_type: DnsRecordType::A,
                            remove_values: vec![v4.clone()],
                            expected_version: a_outcome
                                .as_ref()
                                .and_then(|o| o.new_version.clone()),
                        },
                        &req.retry_policy,
                    )
                    .await;
                    if let Some(ref mut ao) = a_outcome {
                        ao.status = DnsSyncState::Withdrawn;
                        ao.message = Some("rolled back A record after AAAA failure".to_string());
                    }
                    rolled_back = true;
                    warnings.push("AAAA sync failed; rolled back A record".to_string());
                }
            } else if aaaa_ok && !a_ok {
                if let Some(ref v6) = v6_opt {
                    let _ = withdraw_with_retry(
                        provider,
                        &DnsWithdrawRequest {
                            zone: zone.clone(),
                            fqdn: fqdn.clone(),
                            record_type: DnsRecordType::AAAA,
                            remove_values: vec![v6.clone()],
                            expected_version: aaaa_outcome
                                .as_ref()
                                .and_then(|o| o.new_version.clone()),
                        },
                        &req.retry_policy,
                    )
                    .await;
                    if let Some(ref mut a6) = aaaa_outcome {
                        a6.status = DnsSyncState::Withdrawn;
                        a6.message = Some("rolled back AAAA record after A failure".to_string());
                    }
                    rolled_back = true;
                    warnings.push("A sync failed; rolled back AAAA record".to_string());
                }
            }
        }

        // API readback verification for any synced records
        let mut any_readback_ok = false;
        let readback_types: Vec<DnsRecordType> = [
            a_outcome
                .as_ref()
                .filter(|o| o.status == DnsSyncState::Synced)
                .map(|_| DnsRecordType::A),
            aaaa_outcome
                .as_ref()
                .filter(|o| o.status == DnsSyncState::Synced)
                .map(|_| DnsRecordType::AAAA),
        ]
        .into_iter()
        .flatten()
        .collect();

        if !readback_types.is_empty() {
            if let Ok(readback_records) =
                query_with_retry(provider, &zone, &fqdn, &readback_types, &req.retry_policy).await
            {
                if let Some(ref mut ao) = a_outcome {
                    if ao.status == DnsSyncState::Synced {
                        let vals = filter_remote_values(&readback_records, DnsRecordType::A, &fqdn);
                        ao.api_readback_ok = ao.expected_values.iter().all(|v| vals.contains(v));
                        ao.remote_values = vals;
                        any_readback_ok |= ao.api_readback_ok;
                    }
                }
                if let Some(ref mut a6) = aaaa_outcome {
                    if a6.status == DnsSyncState::Synced {
                        let vals =
                            filter_remote_values(&readback_records, DnsRecordType::AAAA, &fqdn);
                        a6.api_readback_ok = a6.expected_values.iter().all(|v| vals.contains(v));
                        a6.remote_values = vals;
                        any_readback_ok |= a6.api_readback_ok;
                    }
                }
            }
        }

        let binding_status = compute_overall_binding_status(
            req.record_mode,
            a_outcome.as_ref(),
            aaaa_outcome.as_ref(),
            rolled_back,
        );
        let propagation_status = if binding_status == DnsBindingStatus::Synced && any_readback_ok {
            DnsPropagationStatus::WaitingCache
        } else if matches!(
            binding_status,
            DnsBindingStatus::Error | DnsBindingStatus::PartialFailure
        ) && !any_readback_ok
        {
            DnsPropagationStatus::WriteFailed
        } else if any_readback_ok {
            DnsPropagationStatus::WaitingCache
        } else {
            DnsPropagationStatus::Unknown
        };

        let last_error = [a_outcome.as_ref(), aaaa_outcome.as_ref()]
            .into_iter()
            .flatten()
            .filter(|o| o.status != DnsSyncState::Synced)
            .filter_map(|o| o.message.clone())
            .chain(warnings.iter().cloned())
            .next();

        Ok(ReconcileBindingOutcome {
            binding_status,
            propagation_status,
            a_outcome,
            aaaa_outcome,
            rolled_back,
            warnings,
            conflict_diff: None,
            last_error,
        })
    }

    /// Withdraw only explicitly managed records/members (preserving shared recordset members).
    pub async fn withdraw_binding(
        &self,
        provider: &dyn DnsProvider,
        req: &WithdrawBindingRequest,
    ) -> CoreResult<WithdrawBindingOutcome> {
        let fqdn = normalize_and_validate_fqdn(&req.fqdn)?;
        let zone = normalize_and_validate_zone_name(&req.zone)?;

        let mut query_types = Vec::new();
        if matches!(
            req.record_mode,
            DnsRecordMode::AOnly | DnsRecordMode::Dualstack
        ) {
            query_types.push(DnsRecordType::A);
        }
        if matches!(
            req.record_mode,
            DnsRecordMode::AaaaOnly | DnsRecordMode::Dualstack
        ) {
            query_types.push(DnsRecordType::AAAA);
        }

        let remote_before =
            query_with_retry(provider, &zone, &fqdn, &query_types, &req.retry_policy).await?;

        let mut a_outcome = None;
        let mut aaaa_outcome = None;
        let mut warnings = Vec::new();

        for rt in query_types {
            let managed_vals: Vec<String> = req
                .managed_records
                .iter()
                .filter(|m| m.record_type == rt && m.is_managed)
                .filter_map(|m| m.expected_value.or(m.last_known_value))
                .map(|ip| ip.to_string())
                .collect();

            if managed_vals.is_empty() {
                let outcome = DnsRecordSyncOutcome {
                    record_type: rt,
                    status: DnsSyncState::Withdrawn,
                    provider_record_id: None,
                    new_version: None,
                    expected_values: Vec::new(),
                    remote_values: filter_remote_values(&remote_before, rt, &fqdn),
                    api_readback_ok: true,
                    message: Some("no managed record values to withdraw".to_string()),
                };
                match rt {
                    DnsRecordType::A => a_outcome = Some(outcome),
                    DnsRecordType::AAAA => aaaa_outcome = Some(outcome),
                }
                continue;
            }

            let remote_vals = filter_remote_values(&remote_before, rt, &fqdn);
            let remaining: Vec<String> = if req.preserve_shared_recordset {
                remote_vals
                    .iter()
                    .filter(|v| !managed_vals.contains(v))
                    .cloned()
                    .collect()
            } else {
                Vec::new()
            };

            let res = if req.preserve_shared_recordset && !remaining.is_empty() {
                // Shared recordset: upsert only the remaining unmanaged members
                provider
                    .upsert_record_members(&DnsUpsertRequest {
                        zone: zone.clone(),
                        fqdn: fqdn.clone(),
                        record_type: rt,
                        desired_values: remaining,
                        ttl: DEFAULT_DNS_TTL,
                        proxied: false,
                        expected_version: req.expected_version.clone(),
                    })
                    .await
            } else {
                withdraw_with_retry(
                    provider,
                    &DnsWithdrawRequest {
                        zone: zone.clone(),
                        fqdn: fqdn.clone(),
                        record_type: rt,
                        remove_values: managed_vals.clone(),
                        expected_version: req.expected_version.clone(),
                    },
                    &req.retry_policy,
                )
                .await
            };

            let outcome = match res {
                Ok(sync_res) => DnsRecordSyncOutcome {
                    record_type: rt,
                    status: DnsSyncState::Withdrawn,
                    provider_record_id: sync_res.provider_record_id,
                    new_version: sync_res.new_version,
                    expected_values: Vec::new(),
                    remote_values: remote_vals,
                    api_readback_ok: true,
                    message: sync_res.message,
                },
                Err(err) => {
                    warnings.push(format!(
                        "failed withdrawing {}: {}",
                        record_type_str(rt),
                        err.message
                    ));
                    DnsRecordSyncOutcome {
                        record_type: rt,
                        status: DnsSyncState::Failed,
                        provider_record_id: None,
                        new_version: None,
                        expected_values: Vec::new(),
                        remote_values: remote_vals,
                        api_readback_ok: false,
                        message: Some(err.message),
                    }
                }
            };

            match rt {
                DnsRecordType::A => a_outcome = Some(outcome),
                DnsRecordType::AAAA => aaaa_outcome = Some(outcome),
            }
        }

        let any_failed = [a_outcome.as_ref(), aaaa_outcome.as_ref()]
            .into_iter()
            .flatten()
            .any(|o| o.status == DnsSyncState::Failed);
        let binding_status = if any_failed {
            DnsBindingStatus::PartialFailure
        } else {
            DnsBindingStatus::Withdrawn
        };
        let last_error = warnings.first().cloned();

        Ok(WithdrawBindingOutcome {
            binding_status,
            a_outcome,
            aaaa_outcome,
            warnings,
            last_error,
        })
    }

    /// Inspect live diff between expected instance IPs and remote provider records.
    pub async fn inspect_diff(
        &self,
        provider: &dyn DnsProvider,
        req: &InspectDiffRequest,
    ) -> CoreResult<DnsDiffReport> {
        let fqdn = normalize_and_validate_fqdn(&req.fqdn)?;
        let zone = normalize_and_validate_zone_name(&req.zone)?;

        let mut types = Vec::new();
        if matches!(
            req.record_mode,
            DnsRecordMode::AOnly | DnsRecordMode::Dualstack
        ) {
            types.push(DnsRecordType::A);
        }
        if matches!(
            req.record_mode,
            DnsRecordMode::AaaaOnly | DnsRecordMode::Dualstack
        ) {
            types.push(DnsRecordType::AAAA);
        }

        let remote = provider.query_records(&zone, &fqdn, &types).await?;
        let mut records = Vec::new();
        let mut has_conflict = false;
        let mut conflict_reason = None;

        for rt in types {
            let expected: Vec<String> = match rt {
                DnsRecordType::A => req
                    .ipv4
                    .filter(IpAddr::is_ipv4)
                    .map(|ip| vec![ip.to_string()])
                    .unwrap_or_default(),
                DnsRecordType::AAAA => req
                    .ipv6_addresses
                    .iter()
                    .find(|ip| ip.is_ipv6())
                    .map(|ip| vec![ip.to_string()])
                    .unwrap_or_default(),
            };
            let remote_vals = filter_remote_values(&remote, rt, &fqdn);
            let det = detect_record_conflicts(
                &fqdn,
                rt,
                &expected,
                &remote,
                &req.managed_records,
                false,
                false,
            );
            if det.has_conflict {
                has_conflict = true;
                if conflict_reason.is_none() {
                    conflict_reason = det.reason;
                }
            }
            let in_sync = !expected.is_empty() && expected.iter().all(|v| remote_vals.contains(v));
            records.push(DnsDiffRecordEntry {
                record_type: record_type_str(rt).to_string(),
                expected_values: expected,
                remote_values: remote_vals,
                in_sync,
                api_readback_ok: in_sync,
                dns_propagated: false,
            });
        }

        Ok(DnsDiffReport {
            fqdn,
            has_conflict,
            conflict_reason,
            records,
        })
    }
}

async fn query_with_retry(
    provider: &dyn DnsProvider,
    zone: &str,
    fqdn: &str,
    record_types: &[DnsRecordType],
    policy: &DnsRetryPolicy,
) -> CoreResult<Vec<DnsRemoteRecord>> {
    let attempts = policy.max_attempts.max(1);
    for attempt in 0..attempts {
        match provider.query_records(zone, fqdn, record_types).await {
            Ok(records) => return Ok(records),
            Err(err) => {
                let class = classify_dns_error(&err);
                if !class.is_retryable() || attempt + 1 >= attempts {
                    return Err(err);
                }
                let retry_after = match class {
                    DnsErrorClass::RetryableRateLimited { retry_after_secs } => retry_after_secs,
                    _ => None,
                };
                let delay = backoff_delay_for_attempt(attempt, retry_after, policy);
                if !delay.is_zero() {
                    tokio::time::sleep(delay).await;
                }
            }
        }
    }
    unreachable!("loop always returns")
}

async fn upsert_with_retry(
    provider: &dyn DnsProvider,
    req: &DnsUpsertRequest,
    own_expected: &[String],
    policy: &DnsRetryPolicy,
) -> DnsRecordSyncOutcome {
    let attempts = policy.max_attempts.max(1);
    for attempt in 0..attempts {
        match provider.upsert_record_members(req).await {
            Ok(res) => {
                return DnsRecordSyncOutcome {
                    record_type: req.record_type,
                    status: res.status,
                    provider_record_id: res.provider_record_id,
                    new_version: res.new_version,
                    expected_values: own_expected.to_vec(),
                    remote_values: Vec::new(),
                    api_readback_ok: false,
                    message: res.message,
                };
            }
            Err(err) => {
                let class = classify_dns_error(&err);
                if !class.is_retryable() || attempt + 1 >= attempts {
                    let status = if matches!(class, DnsErrorClass::NonRetryableConflict) {
                        DnsSyncState::ConflictExternal
                    } else {
                        DnsSyncState::Failed
                    };
                    return DnsRecordSyncOutcome {
                        record_type: req.record_type,
                        status,
                        provider_record_id: None,
                        new_version: None,
                        expected_values: own_expected.to_vec(),
                        remote_values: Vec::new(),
                        api_readback_ok: false,
                        message: Some(err.message),
                    };
                }
                let retry_after = match class {
                    DnsErrorClass::RetryableRateLimited { retry_after_secs } => retry_after_secs,
                    _ => None,
                };
                let delay = backoff_delay_for_attempt(attempt, retry_after, policy);
                if !delay.is_zero() {
                    tokio::time::sleep(delay).await;
                }
            }
        }
    }
    unreachable!("loop always returns")
}

async fn withdraw_with_retry(
    provider: &dyn DnsProvider,
    req: &DnsWithdrawRequest,
    policy: &DnsRetryPolicy,
) -> CoreResult<DnsSyncResult> {
    let attempts = policy.max_attempts.max(1);
    for attempt in 0..attempts {
        match provider.withdraw_record_members(req).await {
            Ok(res) => return Ok(res),
            Err(err) => {
                let class = classify_dns_error(&err);
                if !class.is_retryable() || attempt + 1 >= attempts {
                    return Err(err);
                }
                let retry_after = match class {
                    DnsErrorClass::RetryableRateLimited { retry_after_secs } => retry_after_secs,
                    _ => None,
                };
                let delay = backoff_delay_for_attempt(attempt, retry_after, policy);
                if !delay.is_zero() {
                    tokio::time::sleep(delay).await;
                }
            }
        }
    }
    unreachable!("loop always returns")
}

fn compute_overall_binding_status(
    mode: DnsRecordMode,
    a_outcome: Option<&DnsRecordSyncOutcome>,
    aaaa_outcome: Option<&DnsRecordSyncOutcome>,
    rolled_back: bool,
) -> DnsBindingStatus {
    if rolled_back {
        return DnsBindingStatus::PartialFailure;
    }
    match mode {
        DnsRecordMode::AOnly => match a_outcome.map(|o| o.status) {
            Some(DnsSyncState::Synced) => DnsBindingStatus::Synced,
            Some(DnsSyncState::ConflictExternal) => DnsBindingStatus::Conflict,
            Some(DnsSyncState::Withdrawn) => DnsBindingStatus::Withdrawn,
            _ => DnsBindingStatus::Error,
        },
        DnsRecordMode::AaaaOnly => match aaaa_outcome.map(|o| o.status) {
            Some(DnsSyncState::Synced) => DnsBindingStatus::Synced,
            Some(DnsSyncState::ConflictExternal) => DnsBindingStatus::Conflict,
            Some(DnsSyncState::Withdrawn) => DnsBindingStatus::Withdrawn,
            _ => DnsBindingStatus::Error,
        },
        DnsRecordMode::Dualstack => {
            let a_st = a_outcome.map(|o| o.status);
            let aaaa_st = aaaa_outcome.map(|o| o.status);
            match (a_st, aaaa_st) {
                (Some(DnsSyncState::Synced), Some(DnsSyncState::Synced)) => {
                    DnsBindingStatus::Synced
                }
                (Some(DnsSyncState::ConflictExternal), _)
                | (_, Some(DnsSyncState::ConflictExternal)) => DnsBindingStatus::Conflict,
                (Some(DnsSyncState::Synced), _) | (_, Some(DnsSyncState::Synced)) => {
                    DnsBindingStatus::PartialFailure
                }
                _ => DnsBindingStatus::Error,
            }
        }
    }
}

fn filter_remote_values(
    records: &[DnsRemoteRecord],
    record_type: DnsRecordType,
    fqdn: &str,
) -> Vec<String> {
    let fqdn_norm = fqdn.trim().trim_end_matches('.').to_ascii_lowercase();
    records
        .iter()
        .filter(|r| {
            r.record_type == record_type
                && r.fqdn.trim().trim_end_matches('.').to_ascii_lowercase() == fqdn_norm
        })
        .map(|r| r.value.clone())
        .collect()
}

const fn record_type_str(rt: DnsRecordType) -> &'static str {
    match rt {
        DnsRecordType::A => "A",
        DnsRecordType::AAAA => "AAAA",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use cp_core::DnsZoneInfo;
    use std::net::{Ipv4Addr, Ipv6Addr};
    use std::sync::Mutex;

    #[derive(Default)]
    struct InMemoryDnsProvider {
        records: Mutex<Vec<DnsRemoteRecord>>,
    }

    impl InMemoryDnsProvider {
        fn all_records(&self) -> Vec<DnsRemoteRecord> {
            self.records.lock().expect("dns lock").clone()
        }
    }

    #[async_trait]
    impl DnsProvider for InMemoryDnsProvider {
        fn kind(&self) -> DnsProviderKind {
            DnsProviderKind::Cloudflare
        }

        async fn list_zones(&self) -> CoreResult<Vec<DnsZoneInfo>> {
            Ok(Vec::new())
        }

        async fn query_records(
            &self,
            _zone: &str,
            fqdn: &str,
            record_types: &[DnsRecordType],
        ) -> CoreResult<Vec<DnsRemoteRecord>> {
            let norm = fqdn.trim().trim_end_matches(".").to_ascii_lowercase();
            let guard = self.records.lock().expect("dns lock");
            Ok(guard
                .iter()
                .filter(|r| {
                    r.fqdn.trim().trim_end_matches(".").to_ascii_lowercase() == norm
                        && record_types.contains(&r.record_type)
                })
                .cloned()
                .collect())
        }

        async fn upsert_record_members(&self, req: &DnsUpsertRequest) -> CoreResult<DnsSyncResult> {
            let norm = req.fqdn.trim().trim_end_matches(".").to_ascii_lowercase();
            let mut guard = self.records.lock().expect("dns lock");
            guard.retain(|r| {
                !(r.fqdn.trim().trim_end_matches(".").to_ascii_lowercase() == norm
                    && r.record_type == req.record_type)
            });
            for val in &req.desired_values {
                guard.push(DnsRemoteRecord {
                    provider_record_id: Some(format!(
                        "rec-{}-{val}",
                        record_type_str(req.record_type)
                    )),
                    fqdn: norm.clone(),
                    record_type: req.record_type,
                    value: val.clone(),
                    ttl: req.ttl,
                    proxied: Some(req.proxied),
                    version: Some("v1".to_string()),
                });
            }
            Ok(DnsSyncResult {
                record_type: req.record_type,
                status: DnsSyncState::Synced,
                provider_record_id: Some(format!("rec-{}", record_type_str(req.record_type))),
                new_version: Some("v1".to_string()),
                message: None,
            })
        }

        async fn withdraw_record_members(
            &self,
            req: &DnsWithdrawRequest,
        ) -> CoreResult<DnsSyncResult> {
            let norm = req.fqdn.trim().trim_end_matches(".").to_ascii_lowercase();
            let mut guard = self.records.lock().expect("dns lock");
            guard.retain(|r| {
                !(r.fqdn.trim().trim_end_matches(".").to_ascii_lowercase() == norm
                    && r.record_type == req.record_type
                    && req.remove_values.contains(&r.value))
            });
            Ok(DnsSyncResult {
                record_type: req.record_type,
                status: DnsSyncState::Withdrawn,
                provider_record_id: None,
                new_version: None,
                message: None,
            })
        }

        async fn health_check(&self) -> CoreResult<()> {
            Ok(())
        }
    }

    #[test]
    fn validate_instance_ips_for_mode_clears_unused_stack_on_single_stack_modes() {
        let v4 = Some(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 10)));
        let v6s = vec![IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1))];

        let (a_v4, a_v6, a_warn) = validate_instance_ips_for_mode(
            DnsRecordMode::AOnly,
            v4,
            &v6s,
            DualstackMissingIpPolicy::Reject422,
        )
        .expect("a_only should succeed");
        assert_eq!(a_v4.as_deref(), Some("198.51.100.10"));
        assert_eq!(a_v6, None, "a_only must drop IPv6");
        assert!(a_warn.is_empty());

        let (aaaa_v4, aaaa_v6, aaaa_warn) = validate_instance_ips_for_mode(
            DnsRecordMode::AaaaOnly,
            v4,
            &v6s,
            DualstackMissingIpPolicy::Reject422,
        )
        .expect("aaaa_only should succeed");
        assert_eq!(aaaa_v4, None, "aaaa_only must drop IPv4");
        assert_eq!(aaaa_v6.as_deref(), Some("2001:db8::1"));
        assert!(aaaa_warn.is_empty());

        let (ds_v4, ds_v6, ds_warn) = validate_instance_ips_for_mode(
            DnsRecordMode::Dualstack,
            v4,
            &v6s,
            DualstackMissingIpPolicy::Reject422,
        )
        .expect("dualstack should keep both");
        assert_eq!(ds_v4.as_deref(), Some("198.51.100.10"));
        assert_eq!(ds_v6.as_deref(), Some("2001:db8::1"));
        assert!(ds_warn.is_empty());
    }

    #[tokio::test]
    async fn single_stack_a_only_and_aaaa_only_on_dualstack_instance_leave_zero_records_on_withdraw(
    ) {
        let orch = DnsOrchestrator::new();
        let v4_ip = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 42));
        let v6_ip = IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 1, 0, 0, 0, 0, 42));

        // 1. a_only on dual-stack instance writes ONLY A and withdraw leaves 0 records
        let provider_a = InMemoryDnsProvider::default();
        let out_a = orch
            .reconcile_binding(
                &provider_a,
                &ReconcileBindingRequest {
                    zone: "example.com".to_string(),
                    fqdn: "a-only.example.com".to_string(),
                    record_mode: DnsRecordMode::AOnly,
                    ttl: 120,
                    proxied: false,
                    ipv4: Some(v4_ip),
                    ipv6_addresses: vec![v6_ip],
                    managed_records: Vec::new(),
                    expected_version: None,
                    dualstack_policy: DualstackMissingIpPolicy::Reject422,
                    rollback_on_partial_failure: true,
                    conflict_resolution: ConflictResolutionMode::StrictReject,
                    preserve_shared_recordset: true,
                    retry_policy: DnsRetryPolicy::default(),
                },
            )
            .await
            .expect("reconcile a_only");
        assert_eq!(out_a.binding_status, DnsBindingStatus::Synced);
        assert!(out_a.a_outcome.is_some());
        assert!(out_a.aaaa_outcome.is_none(), "a_only must never sync AAAA");
        let recs_a = provider_a.all_records();
        assert_eq!(recs_a.len(), 1);
        assert_eq!(recs_a[0].record_type, DnsRecordType::A);

        let wd_a = orch
            .withdraw_binding(
                &provider_a,
                &WithdrawBindingRequest {
                    zone: "example.com".to_string(),
                    fqdn: "a-only.example.com".to_string(),
                    record_mode: DnsRecordMode::AOnly,
                    managed_records: vec![ManagedRecordExpectation {
                        record_type: DnsRecordType::A,
                        provider_record_id: None,
                        expected_value: Some(v4_ip),
                        last_known_value: Some(v4_ip),
                        is_managed: true,
                    }],
                    preserve_shared_recordset: true,
                    expected_version: None,
                    retry_policy: DnsRetryPolicy::default(),
                },
            )
            .await
            .expect("withdraw a_only");
        assert_eq!(wd_a.binding_status, DnsBindingStatus::Withdrawn);
        assert!(
            provider_a.all_records().is_empty(),
            "withdraw a_only must leave 0 records"
        );

        // 2. aaaa_only on dual-stack instance writes ONLY AAAA and withdraw leaves 0 records
        let provider_aaaa = InMemoryDnsProvider::default();
        let out_aaaa = orch
            .reconcile_binding(
                &provider_aaaa,
                &ReconcileBindingRequest {
                    zone: "example.com".to_string(),
                    fqdn: "aaaa-only.example.com".to_string(),
                    record_mode: DnsRecordMode::AaaaOnly,
                    ttl: 120,
                    proxied: false,
                    ipv4: Some(v4_ip),
                    ipv6_addresses: vec![v6_ip],
                    managed_records: Vec::new(),
                    expected_version: None,
                    dualstack_policy: DualstackMissingIpPolicy::Reject422,
                    rollback_on_partial_failure: true,
                    conflict_resolution: ConflictResolutionMode::StrictReject,
                    preserve_shared_recordset: true,
                    retry_policy: DnsRetryPolicy::default(),
                },
            )
            .await
            .expect("reconcile aaaa_only");
        assert_eq!(out_aaaa.binding_status, DnsBindingStatus::Synced);
        assert!(out_aaaa.a_outcome.is_none(), "aaaa_only must never sync A");
        assert!(out_aaaa.aaaa_outcome.is_some());
        let recs_aaaa = provider_aaaa.all_records();
        assert_eq!(recs_aaaa.len(), 1);
        assert_eq!(recs_aaaa[0].record_type, DnsRecordType::AAAA);

        let wd_aaaa = orch
            .withdraw_binding(
                &provider_aaaa,
                &WithdrawBindingRequest {
                    zone: "example.com".to_string(),
                    fqdn: "aaaa-only.example.com".to_string(),
                    record_mode: DnsRecordMode::AaaaOnly,
                    managed_records: vec![ManagedRecordExpectation {
                        record_type: DnsRecordType::AAAA,
                        provider_record_id: None,
                        expected_value: Some(v6_ip),
                        last_known_value: Some(v6_ip),
                        is_managed: true,
                    }],
                    preserve_shared_recordset: true,
                    expected_version: None,
                    retry_policy: DnsRetryPolicy::default(),
                },
            )
            .await
            .expect("withdraw aaaa_only");
        assert_eq!(wd_aaaa.binding_status, DnsBindingStatus::Withdrawn);
        assert!(
            provider_aaaa.all_records().is_empty(),
            "withdraw aaaa_only must leave 0 records"
        );
    }
}
