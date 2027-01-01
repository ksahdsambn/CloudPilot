//! Core data models for CloudPilot acceptance verification (`QA-01`).

use chrono::{DateTime, Utc};
use clap::ValueEnum;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fmt;

/// Normalized UTF-8 LF SHA-256 of `REQUIREMENTS.md`.
pub const EXPECTED_REQUIREMENTS_SHA256: &str =
    "11e6d6b7408c42738c00155713e4b6215e6cd71e0bc9a067ba3ade050f5a25a8";

pub const EXPECTED_REQUIREMENT_COUNT: usize = 27;
pub const EXPECTED_CASE_COUNT: usize = 173;
pub const EXPECTED_ENV_COMBINATION_COUNT: usize = 232;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum EnvKind {
    Local,
    Live,
    Operations,
    Performance,
}

impl EnvKind {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Local => "local",
            Self::Live => "live",
            Self::Operations => "operations",
            Self::Performance => "performance",
        }
    }

    #[must_use]
    pub const fn expected_verify_mode(self) -> VerifyMode {
        match self {
            Self::Local => VerifyMode::Local,
            Self::Live => VerifyMode::Live,
            Self::Operations => VerifyMode::Operations,
            Self::Performance => VerifyMode::Performance,
        }
    }
}

impl fmt::Display for EnvKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum VerifyMode {
    Local,
    Live,
    Operations,
    Performance,
    Cleanup,
    Release,
}

impl VerifyMode {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Local => "local",
            Self::Live => "live",
            Self::Operations => "operations",
            Self::Performance => "performance",
            Self::Cleanup => "cleanup",
            Self::Release => "release",
        }
    }
}

impl fmt::Display for VerifyMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ValueEnum)]
#[serde(rename_all = "lowercase")]
pub enum PerfMode {
    Smoke,
    Full,
}

impl PerfMode {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Smoke => "smoke",
            Self::Full => "full",
        }
    }
}

impl fmt::Display for PerfMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum CaseStatus {
    Pass,
    Fail,
    Blocked,
    Skipped,
    Pending,
}

impl CaseStatus {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pass => "PASS",
            Self::Fail => "FAIL",
            Self::Blocked => "BLOCKED",
            Self::Skipped => "SKIPPED",
            Self::Pending => "PENDING",
        }
    }

    #[must_use]
    pub const fn is_pass(self) -> bool {
        matches!(self, Self::Pass)
    }
}

impl fmt::Display for CaseStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RequirementsDoc {
    pub schema_version: String,
    pub requirements_file: String,
    pub requirements_normalization: String,
    pub requirements_sha256: String,
    #[serde(default)]
    pub upstream_repo: Option<String>,
    #[serde(default)]
    pub upstream_commit: Option<String>,
    #[serde(default)]
    pub deferred_backlog_section: Option<String>,
    pub requirement_ids: Vec<String>,
    pub total_cases: usize,
    pub total_env_combinations: usize,
    pub cases: Vec<RequirementCase>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RequirementCase {
    pub case_id: String,
    pub requirement_id: String,
    pub section: String,
    pub clause: String,
    pub preconditions: String,
    pub input: String,
    pub steps: Vec<String>,
    pub expected: String,
    pub required_envs: Vec<EnvKind>,
    pub test_id: String,
    pub evidence_type: String,
    #[serde(default)]
    pub owner_tasks: Vec<String>,
    #[serde(default)]
    pub reviewer_task: String,
    #[serde(default)]
    pub cross_module_loops: Vec<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct EnvironmentInfo {
    pub os: String,
    pub arch: String,
    pub hostname: String,
    pub isolated: bool,
    pub target_scope: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct ManifestDoc {
    pub run_id: String,
    pub mode: VerifyMode,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub perf_mode: Option<PerfMode>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub eligible_for_perf_release: Option<bool>,
    pub requirements_sha256: String,
    pub git_commit: String,
    pub cargo_lock_sha256: String,
    pub pnpm_lock_sha256: String,
    pub image_digests: BTreeMap<String, String>,
    pub environment: EnvironmentInfo,
    pub tool_versions: BTreeMap<String, String>,
    pub seed: u64,
    pub started_at_utc: DateTime<Utc>,
    pub finished_at_utc: DateTime<Utc>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub report_generated_at_utc: Option<DateTime<Utc>>,
    pub command: String,
    pub exit_code: i32,
    #[serde(default)]
    pub cleanup_verified: bool,
    #[serde(default)]
    pub open_defects: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sub_runs: Vec<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct RetestAttempt {
    pub attempt: u32,
    pub run_id: String,
    pub timestamp_utc: DateTime<Utc>,
    pub status: CaseStatus,
    pub actual_value: String,
    pub evidence_path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub git_commit: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cargo_lock_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pnpm_lock_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub notes: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct CaseResultRecord {
    pub case_id: String,
    pub requirement_id: String,
    pub required_env: EnvKind,
    pub status: CaseStatus,
    pub actual_value: String,
    pub evidence_path: String,
    #[serde(default)]
    pub retest_history: Vec<RetestAttempt>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub test_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub defect_id: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct ResultsDoc {
    pub run_id: String,
    pub mode: VerifyMode,
    pub git_commit: String,
    pub requirements_sha256: String,
    pub results: Vec<CaseResultRecord>,
}
