//! Artifact bundle generation (`manifest.json`, `results.json`, `report.md`, `evidence/`) and repo metadata helpers.

use crate::model::{
    CaseResultRecord, CaseStatus, EnvironmentInfo, ManifestDoc, ResultsDoc,
    EXPECTED_REQUIREMENTS_SHA256,
};
use crate::redact::{redact_secrets, verify_dir_redacted};
use crate::requirements::{compute_requirements_md_lf_sha256, file_sha256};
use anyhow::{Context, Result};
use chrono::{DateTime, TimeZone, Utc};
use std::collections::BTreeMap;
use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

#[derive(Clone, Debug)]
pub struct CandidateMetadata {
    pub git_commit: String,
    pub git_commit_timestamp_utc: Option<DateTime<Utc>>,
    pub requirements_sha256: String,
    pub cargo_lock_sha256: String,
    pub pnpm_lock_sha256: String,
    pub image_digests: BTreeMap<String, String>,
    pub environment: EnvironmentInfo,
    pub tool_versions: BTreeMap<String, String>,
}

fn run_capture(cwd: &Path, program: &str, args: &[&str]) -> Option<String> {
    let output = Command::new(program)
        .args(args)
        .current_dir(cwd)
        .output()
        .ok()?;
    if output.status.success() {
        let s = String::from_utf8_lossy(&output.stdout).trim().to_string();
        if s.is_empty() {
            None
        } else {
            Some(s)
        }
    } else {
        None
    }
}

/// Collect candidate commit, lockfile hashes, tool versions, and environment metadata.
pub fn collect_candidate_metadata(
    repo_root: &Path,
    target_scope: &str,
) -> Result<CandidateMetadata> {
    let requirements_sha256 = compute_requirements_md_lf_sha256(repo_root)
        .unwrap_or_else(|_| EXPECTED_REQUIREMENTS_SHA256.to_string());

    let git_commit = env::var("CP_CANDIDATE_COMMIT")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .or_else(|| run_capture(repo_root, "git", &["rev-parse", "HEAD"]))
        .unwrap_or_else(|| "unknown".to_string());

    let git_commit_timestamp_utc = run_capture(
        repo_root,
        "git",
        &["show", "-s", "--format=%ct", &git_commit],
    )
    .and_then(|s| s.parse::<i64>().ok())
    .and_then(|ts| Utc.timestamp_opt(ts, 0).single());

    let cargo_lock_path = repo_root.join("Cargo.lock");
    let cargo_lock_sha256 = if cargo_lock_path.exists() {
        file_sha256(&cargo_lock_path)?
    } else {
        "absent".to_string()
    };

    let pnpm_lock_path = repo_root.join("web").join("pnpm-lock.yaml");
    let pnpm_lock_sha256 = if pnpm_lock_path.exists() {
        file_sha256(&pnpm_lock_path)?
    } else {
        "absent".to_string()
    };

    let mut image_digests = BTreeMap::new();
    if let Ok(d) = env::var("CP_IMAGE_DIGEST_AMD64") {
        if !d.trim().is_empty() {
            image_digests.insert("linux/amd64".to_string(), d.trim().to_string());
        }
    }
    if let Ok(d) = env::var("CP_IMAGE_DIGEST_ARM64") {
        if !d.trim().is_empty() {
            image_digests.insert("linux/arm64".to_string(), d.trim().to_string());
        }
    }

    let hostname = run_capture(repo_root, "hostname", &[])
        .or_else(|| env::var("HOSTNAME").ok())
        .unwrap_or_else(|| "unknown".to_string());

    let environment = EnvironmentInfo {
        os: env::consts::OS.to_string(),
        arch: env::consts::ARCH.to_string(),
        hostname,
        isolated: env::var("CP_ISOLATED_ENV")
            .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
            .unwrap_or(true),
        target_scope: target_scope.to_string(),
    };

    let mut tool_versions = BTreeMap::new();
    if let Some(v) = run_capture(repo_root, "rustc", &["--version"]) {
        tool_versions.insert("rustc".to_string(), v);
    }
    if let Some(v) = run_capture(repo_root, "cargo", &["--version"]) {
        tool_versions.insert("cargo".to_string(), v);
    }
    if let Some(v) = run_capture(repo_root, "git", &["--version"]) {
        tool_versions.insert("git".to_string(), v);
    }
    if let Some(v) = run_capture(repo_root, "docker", &["--version"]) {
        tool_versions.insert("docker".to_string(), v);
    }

    Ok(CandidateMetadata {
        git_commit,
        git_commit_timestamp_utc,
        requirements_sha256,
        cargo_lock_sha256,
        pnpm_lock_sha256,
        image_digests,
        environment,
        tool_versions,
    })
}

/// Generate a default unique run ID such as `20261231T105500Z-local-f1ae826`.
#[must_use]
pub fn default_run_id(mode: &str, git_commit: &str) -> String {
    let ts = Utc::now().format("%Y%m%dT%H%M%SZ");
    let short_sha: String = git_commit.chars().take(7).collect();
    format!("{ts}-{mode}-{short_sha}")
}

/// Write a secret-redacted evidence file inside `<run_dir>/evidence/<rel_name>` and return its relative path (`evidence/<rel_name>`).
pub fn write_redacted_evidence(
    run_dir: &Path,
    file_name: &str,
    raw_content: &str,
) -> Result<String> {
    let evidence_dir = run_dir.join("evidence");
    fs::create_dir_all(&evidence_dir)
        .with_context(|| format!("creating {}", evidence_dir.display()))?;
    let safe_name = file_name.replace(['/', '\\'], "_");
    let dest = evidence_dir.join(&safe_name);
    let redacted = redact_secrets(raw_content);
    let final_content = if redacted.trim().is_empty() {
        "no output recorded\n".to_string()
    } else {
        redacted
    };
    fs::write(&dest, final_content.as_bytes())
        .with_context(|| format!("writing evidence {}", dest.display()))?;
    Ok(format!("evidence/{safe_name}"))
}

/// Persist `manifest.json`, `results.json`, `report.md` (all secret-redacted) and verify `evidence/` passes secret scan.
pub fn write_run_bundle(
    run_dir: &Path,
    manifest: &ManifestDoc,
    results: &ResultsDoc,
    report_markdown: &str,
) -> Result<PathBuf> {
    fs::create_dir_all(run_dir).with_context(|| format!("creating {}", run_dir.display()))?;
    let evidence_dir = run_dir.join("evidence");
    fs::create_dir_all(&evidence_dir)
        .with_context(|| format!("creating {}", evidence_dir.display()))?;

    let mut sanitized_results = results.clone();
    for rec in &mut sanitized_results.results {
        rec.actual_value = redact_secrets(&rec.actual_value);
        for attempt in &mut rec.retest_history {
            attempt.actual_value = redact_secrets(&attempt.actual_value);
            if let Some(notes) = &attempt.notes {
                attempt.notes = Some(redact_secrets(notes));
            }
        }
    }

    let results_json = serde_json::to_string_pretty(&sanitized_results)?;
    fs::write(run_dir.join("results.json"), format!("{results_json}\n"))
        .with_context(|| format!("writing results.json in {}", run_dir.display()))?;

    let redacted_report = redact_secrets(report_markdown);
    fs::write(run_dir.join("report.md"), redacted_report.as_bytes())
        .with_context(|| format!("writing report.md in {}", run_dir.display()))?;

    let manifest_json = serde_json::to_string_pretty(manifest)?;
    fs::write(run_dir.join("manifest.json"), format!("{manifest_json}\n"))
        .with_context(|| format!("writing manifest.json in {}", run_dir.display()))?;

    verify_dir_redacted(&evidence_dir)?;
    Ok(run_dir.to_path_buf())
}

/// Format a standard Markdown report for non-release runs (`local`, `live`, `operations`, `performance`, `cleanup`).
#[must_use]
pub fn format_run_report(
    manifest: &ManifestDoc,
    results: &[CaseResultRecord],
    notes: &[String],
) -> String {
    let mut pass = 0usize;
    let mut fail = 0usize;
    let mut blocked = 0usize;
    let mut skipped = 0usize;
    let mut pending = 0usize;

    for r in results {
        match r.status {
            CaseStatus::Pass => pass += 1,
            CaseStatus::Fail => fail += 1,
            CaseStatus::Blocked => blocked += 1,
            CaseStatus::Skipped => skipped += 1,
            CaseStatus::Pending => pending += 1,
        }
    }

    let mut out = String::new();
    out.push_str(&format!(
        "# CloudPilot Acceptance Report (`{}`)\n\n",
        manifest.mode
    ));
    out.push_str(&format!("- **Run ID**: `{}`\n", manifest.run_id));
    out.push_str(&format!("- **Mode**: `{}`\n", manifest.mode));
    if let Some(pm) = manifest.perf_mode {
        out.push_str(&format!("- **Performance Mode**: `{pm}`\n"));
    }
    if let Some(eligible) = manifest.eligible_for_perf_release {
        out.push_str(&format!("- **eligible_for_perf_release**: `{eligible}`\n"));
        if !eligible {
            out.push_str("\n> **WARNING**: `--mode smoke` is explicitly marked `eligible_for_perf_release: false` and CANNOT be used as final `PERF-01` release evidence.\n");
        }
    }
    out.push_str(&format!("- **Git Commit**: `{}`\n", manifest.git_commit));
    out.push_str(&format!(
        "- **Requirements SHA-256**: `{}`\n",
        manifest.requirements_sha256
    ));
    out.push_str(&format!(
        "- **Cargo.lock SHA-256**: `{}`\n",
        manifest.cargo_lock_sha256
    ));
    out.push_str(&format!(
        "- **pnpm-lock.yaml SHA-256**: `{}`\n",
        manifest.pnpm_lock_sha256
    ));
    out.push_str(&format!("- **Seed**: `{}`\n", manifest.seed));
    out.push_str(&format!(
        "- **Started At (UTC)**: `{}`\n",
        manifest.started_at_utc.to_rfc3339()
    ));
    out.push_str(&format!(
        "- **Finished At (UTC)**: `{}`\n",
        manifest.finished_at_utc.to_rfc3339()
    ));
    out.push_str(&format!("- **Exit Code**: `{}`\n", manifest.exit_code));
    out.push_str(&format!(
        "- **Cleanup Verified**: `{}`\n\n",
        manifest.cleanup_verified
    ));

    out.push_str("## Summary\n\n");
    out.push_str(&format!(
        "- Total evaluated combinations: `{}` (PASS: `{}`, FAIL: `{}`, BLOCKED: `{}`, SKIPPED: `{}`, PENDING: `{}`)\n\n",
        results.len(),
        pass,
        fail,
        blocked,
        skipped,
        pending
    ));

    if !notes.is_empty() {
        out.push_str("## Notes\n\n");
        for note in notes {
            out.push_str(&format!("- {note}\n"));
        }
        out.push('\n');
    }

    if !results.is_empty() {
        out.push_str("## Case Results\n\n");
        out.push_str("| Case ID | Requirement | Env | Status | Evidence | Actual |\n");
        out.push_str("| --- | --- | --- | --- | --- | --- |\n");
        for r in results {
            let actual_single_line = r.actual_value.replace('\n', " ");
            out.push_str(&format!(
                "| `{}` | `{}` | `{}` | `{}` | `{}` | {} |\n",
                r.case_id,
                r.requirement_id,
                r.required_env,
                r.status,
                r.evidence_path,
                actual_single_line
            ));
        }
    }

    out
}
