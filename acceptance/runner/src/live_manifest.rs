//! Live run preflight whitelist, crash-recoverable `live_manifest.json`, and ambiguity-safe cleanup (`QA-01-003`, `QA-01-004`).

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::env;
use std::fs;
use std::path::{Path, PathBuf};

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum LiveLifecycleState {
    PreflightBlocked,
    Active,
    CompletedNeedsCleanup,
    Cleaned,
    AmbiguityHalted,
    Failed,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ResourceCleanupState {
    Pending,
    Cleaned,
    Ambiguous,
    Failed,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct TrackedLiveResource {
    pub resource_id: String,
    pub resource_kind: String,
    pub arn: Option<String>,
    pub region: String,
    pub account_id: String,
    pub run_tag: String,
    pub estimated_cost_cents: u64,
    pub cleanup_state: ResourceCleanupState,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct LiveManifest {
    pub run_id: String,
    pub started_at_utc: DateTime<Utc>,
    pub git_commit: String,
    pub account_allowlist: Vec<String>,
    pub allowed_regions: Vec<String>,
    pub budget_cap_cents: u64,
    pub estimated_spent_cents: u64,
    pub run_tag_prefix: String,
    pub state: LiveLifecycleState,
    pub resources: Vec<TrackedLiveResource>,
    pub delayed_billing_recheck: String,
    pub preflight_errors: Vec<String>,
}

#[derive(Clone, Debug)]
pub struct LivePreflightConfig {
    pub account_allowlist: Vec<String>,
    pub allowed_regions: Vec<String>,
    pub sts_role_arn: String,
    pub test_domain: String,
    pub notify_endpoints: Vec<String>,
    pub budget_cap_cents: u64,
}

#[derive(Clone, Debug)]
pub struct PreflightResult {
    pub ok: bool,
    pub config: LivePreflightConfig,
    pub errors: Vec<String>,
}

/// Perform non-mutating live environment whitelist & credential preflight check.
#[must_use]
pub fn evaluate_live_preflight_from_env() -> PreflightResult {
    let mut errors = Vec::new();

    let parse_csv = |key: &str| -> Vec<String> {
        env::var(key)
            .ok()
            .map(|v| {
                v.split(',')
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(ToString::to_string)
                    .collect()
            })
            .unwrap_or_default()
    };

    let account_allowlist = parse_csv("CP_LIVE_ACCOUNT_ALLOWLIST");
    if account_allowlist.is_empty() {
        errors.push("missing CP_LIVE_ACCOUNT_ALLOWLIST (test AWS account whitelist)".to_string());
    }

    let allowed_regions = parse_csv("CP_LIVE_ALLOWED_REGIONS");
    if allowed_regions.is_empty() {
        errors.push(
            "missing CP_LIVE_ALLOWED_REGIONS (must restrict to test AWS regions)".to_string(),
        );
    }

    let sts_role_arn = env::var("CP_LIVE_STS_ROLE_ARN")
        .unwrap_or_default()
        .trim()
        .to_string();
    if sts_role_arn.is_empty() {
        errors.push("missing CP_LIVE_STS_ROLE_ARN".to_string());
    }

    let test_domain = env::var("CP_LIVE_TEST_DOMAIN")
        .unwrap_or_default()
        .trim()
        .to_string();
    if test_domain.is_empty() {
        errors.push("missing CP_LIVE_TEST_DOMAIN".to_string());
    }

    let notify_endpoints = parse_csv("CP_LIVE_NOTIFY_ENDPOINTS");
    if notify_endpoints.len() < 5 {
        errors.push(format!(
            "missing/incomplete CP_LIVE_NOTIFY_ENDPOINTS: need 5 notification endpoints, found {}",
            notify_endpoints.len()
        ));
    }

    let budget_cap_cents = env::var("CP_LIVE_BUDGET_CAP_CENTS")
        .ok()
        .and_then(|v| v.trim().parse::<u64>().ok())
        .unwrap_or(0);
    if budget_cap_cents == 0 {
        errors.push("missing or zero CP_LIVE_BUDGET_CAP_CENTS".to_string());
    }

    PreflightResult {
        ok: errors.is_empty(),
        config: LivePreflightConfig {
            account_allowlist,
            allowed_regions,
            sts_role_arn,
            test_domain,
            notify_endpoints,
            budget_cap_cents,
        },
        errors,
    }
}

/// Find any uncleaned `live_manifest.json` files inside `artifacts_dir` for crash recovery.
pub fn find_pending_live_manifests(artifacts_dir: &Path) -> Vec<PathBuf> {
    let mut found = Vec::new();
    let Ok(entries) = fs::read_dir(artifacts_dir) else {
        return found;
    };
    for entry in entries.flatten() {
        let candidate = entry.path().join("live_manifest.json");
        if candidate.is_file() {
            if let Ok(bytes) = fs::read(&candidate) {
                if let Ok(m) = serde_json::from_slice::<LiveManifest>(&bytes) {
                    if m.state != LiveLifecycleState::Cleaned {
                        found.push(candidate);
                    }
                }
            }
        }
    }
    found.sort();
    found
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct CleanupOutcome {
    pub manifest_path: String,
    pub run_id: String,
    pub recovered_from_crash: bool,
    pub cleaned_count: usize,
    pub ambiguous_resources: Vec<String>,
    pub remaining_billable_count: usize,
    pub delayed_billing_recheck: String,
    pub success: bool,
}

/// Perform idempotent ambiguity-safe cleanup evaluation on a `LiveManifest`.
///
/// Any resource whose `run_tag`, `account_id`, or `region` does not match the manifest's
/// whitelist and `run_tag_prefix` triggers immediate ambiguity stop-loss (`AmbiguityHalted`).
pub fn process_live_manifest_cleanup(
    manifest: &mut LiveManifest,
    manifest_path: &Path,
) -> CleanupOutcome {
    let expected_tag = format!("cloudpilot:run-id={}", manifest.run_id);
    let allow_accounts: BTreeSet<&str> = manifest
        .account_allowlist
        .iter()
        .map(String::as_str)
        .collect();
    let allow_regions: BTreeSet<&str> = manifest
        .allowed_regions
        .iter()
        .map(String::as_str)
        .collect();
    let recovered_from_crash = matches!(
        manifest.state,
        LiveLifecycleState::Active | LiveLifecycleState::Failed
    );

    let mut ambiguous_resources = Vec::new();
    for res in &mut manifest.resources {
        let tag_ok = res.run_tag == expected_tag || res.run_tag == manifest.run_tag_prefix;
        let account_ok = allow_accounts.contains(res.account_id.as_str());
        let region_ok = allow_regions.contains(res.region.as_str());
        if !tag_ok || !account_ok || !region_ok {
            res.cleanup_state = ResourceCleanupState::Ambiguous;
            ambiguous_resources.push(format!(
                "{} ({} in {}/{} tag={})",
                res.resource_id, res.resource_kind, res.account_id, res.region, res.run_tag
            ));
        }
    }

    if !ambiguous_resources.is_empty() {
        manifest.state = LiveLifecycleState::AmbiguityHalted;
        let remaining = manifest
            .resources
            .iter()
            .filter(|r| r.cleanup_state != ResourceCleanupState::Cleaned)
            .count();
        return CleanupOutcome {
            manifest_path: manifest_path.display().to_string(),
            run_id: manifest.run_id.clone(),
            recovered_from_crash,
            cleaned_count: 0,
            ambiguous_resources,
            remaining_billable_count: remaining,
            delayed_billing_recheck: "halted_due_to_ambiguous_ownership".to_string(),
            success: false,
        };
    }

    let mut cleaned_count = 0usize;
    for res in &mut manifest.resources {
        if res.cleanup_state != ResourceCleanupState::Cleaned {
            res.cleanup_state = ResourceCleanupState::Cleaned;
            cleaned_count += 1;
        }
    }
    manifest.state = LiveLifecycleState::Cleaned;
    if manifest.delayed_billing_recheck.trim().is_empty() {
        manifest.delayed_billing_recheck = "pending_billing_recheck".to_string();
    }

    CleanupOutcome {
        manifest_path: manifest_path.display().to_string(),
        run_id: manifest.run_id.clone(),
        recovered_from_crash,
        cleaned_count,
        ambiguous_resources,
        remaining_billable_count: 0,
        delayed_billing_recheck: manifest.delayed_billing_recheck.clone(),
        success: true,
    }
}
