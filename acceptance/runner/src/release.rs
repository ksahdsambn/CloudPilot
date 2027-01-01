//! Strict `release` evidence integrity validator (`QA-01` / `G04` / `GG`).

use crate::live_manifest::{LiveLifecycleState, LiveManifest};
use crate::model::{
    CaseResultRecord, CaseStatus, EnvKind, ManifestDoc, PerfMode, ResultsDoc, VerifyMode,
};
use crate::redact::scan_for_unredacted_secrets;
use crate::requirements::{file_sha256, load_and_validate_requirements, ValidatedRequirements};
use chrono::{DateTime, Duration, TimeZone, Utc};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Component, Path, PathBuf};
use std::process::Command;

#[derive(Clone, Debug)]
pub struct ReleaseValidationOptions {
    pub repo_root: PathBuf,
    pub artifacts_dir: PathBuf,
    pub run_dirs: Vec<PathBuf>,
    pub candidate_commit: Option<String>,
    pub expected_cargo_lock_sha256: Option<String>,
    pub expected_pnpm_lock_sha256: Option<String>,
    pub expected_image_digests: Option<BTreeMap<String, String>>,
    pub max_report_age_hours: u64,
    pub now_utc: Option<DateTime<Utc>>,
    pub commit_timestamp_utc: Option<DateTime<Utc>>,
}

impl ReleaseValidationOptions {
    #[must_use]
    pub fn for_repo(repo_root: PathBuf, artifacts_dir: PathBuf) -> Self {
        Self {
            repo_root,
            artifacts_dir,
            run_dirs: Vec::new(),
            candidate_commit: None,
            expected_cargo_lock_sha256: None,
            expected_pnpm_lock_sha256: None,
            expected_image_digests: None,
            max_report_age_hours: 168,
            now_utc: None,
            commit_timestamp_utc: None,
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct RequirementGroupSummary {
    pub requirement_id: String,
    pub denominator: usize,
    pub numerator: usize,
    pub passed: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ReleaseValidationReport {
    pub passed: bool,
    pub candidate_commit: String,
    pub requirements_sha256: String,
    pub cargo_lock_sha256: String,
    pub pnpm_lock_sha256: String,
    pub image_digests: BTreeMap<String, String>,
    pub overall_denominator: usize,
    pub overall_numerator: usize,
    pub per_requirement: Vec<RequirementGroupSummary>,
    pub evaluated_runs: Vec<String>,
    pub cleanup_verified: bool,
    pub errors: Vec<String>,
    pub non_passing_cases: Vec<String>,
}

struct LoadedRun {
    dir: PathBuf,
    manifest: ManifestDoc,
    results: ResultsDoc,
}

fn validate_relative_evidence_path(run_dir: &Path, rel: &str) -> Result<PathBuf, String> {
    if rel.trim().is_empty() {
        return Err("empty evidence_path".to_string());
    }
    let p = Path::new(rel);
    if p.is_absolute() {
        return Err(format!(
            "evidence_path must be relative, got absolute: {rel}"
        ));
    }
    for comp in p.components() {
        if matches!(
            comp,
            Component::ParentDir | Component::RootDir | Component::Prefix(_)
        ) {
            return Err(format!("evidence_path escapes run directory: {rel}"));
        }
    }
    let full = run_dir.join(p);
    if !full.is_file() {
        return Err(format!("evidence file does not exist: {}", full.display()));
    }
    let bytes = fs::read(&full)
        .map_err(|e| format!("failed reading evidence file {}: {e}", full.display()))?;
    if bytes.is_empty() || bytes.iter().all(u8::is_ascii_whitespace) {
        return Err(format!("evidence file is empty: {rel}"));
    }
    let text = String::from_utf8_lossy(&bytes);
    let findings = scan_for_unredacted_secrets(rel, &text);
    if !findings.is_empty() {
        return Err(format!(
            "unredacted secret ({}) in evidence file {rel}",
            findings[0].kind
        ));
    }
    Ok(full)
}

fn resolve_git_commit(repo_root: &Path) -> Option<String> {
    let out = Command::new("git")
        .args(["rev-parse", "HEAD"])
        .current_dir(repo_root)
        .output()
        .ok()?;
    if out.status.success() {
        let s = String::from_utf8_lossy(&out.stdout).trim().to_string();
        if !s.is_empty() {
            return Some(s);
        }
    }
    None
}

fn resolve_git_commit_ts(repo_root: &Path, commit: &str) -> Option<DateTime<Utc>> {
    let out = Command::new("git")
        .args(["show", "-s", "--format=%ct", commit])
        .current_dir(repo_root)
        .output()
        .ok()?;
    if out.status.success() {
        let s = String::from_utf8_lossy(&out.stdout).trim().to_string();
        if let Ok(ts) = s.parse::<i64>() {
            return Utc.timestamp_opt(ts, 0).single();
        }
    }
    None
}

fn discover_run_dirs(artifacts_dir: &Path) -> Result<Vec<PathBuf>, String> {
    if !artifacts_dir.is_dir() {
        return Err(format!(
            "artifacts directory does not exist: {}",
            artifacts_dir.display()
        ));
    }
    let mut dirs = Vec::new();
    let entries = fs::read_dir(artifacts_dir)
        .map_err(|e| format!("failed to read {}: {e}", artifacts_dir.display()))?;
    for entry in entries.flatten() {
        let path = entry.path();
        if !path.is_dir() {
            continue;
        }
        let manifest_path = path.join("manifest.json");
        if manifest_path.is_file() {
            if let Ok(bytes) = fs::read(&manifest_path) {
                if let Ok(m) = serde_json::from_slice::<ManifestDoc>(&bytes) {
                    if m.mode == VerifyMode::Release {
                        continue;
                    }
                }
            }
        }
        dirs.push(path);
    }
    dirs.sort();
    Ok(dirs)
}

fn resolve_effective_case_status(
    rec: &CaseResultRecord,
    candidate_commit: &str,
    cargo_lock_sha: &str,
    pnpm_lock_sha: &str,
    run_dir: &Path,
    errors: &mut Vec<String>,
) -> CaseStatus {
    if let Some(defect) = &rec.defect_id {
        if !defect.trim().is_empty() {
            errors.push(format!(
                "case {} ({}) has unresolved defect_id {defect}",
                rec.case_id, rec.required_env
            ));
            return CaseStatus::Fail;
        }
    }

    if let Err(err) = validate_relative_evidence_path(run_dir, &rec.evidence_path) {
        errors.push(format!(
            "case {} ({}) invalid evidence: {err}",
            rec.case_id, rec.required_env
        ));
        return CaseStatus::Fail;
    }

    if rec.retest_history.is_empty() {
        return rec.status;
    }

    // Sort chronologically preserving original order on timestamp ties.
    let mut indexed: Vec<(usize, &crate::model::RetestAttempt)> =
        rec.retest_history.iter().enumerate().collect();
    indexed.sort_by(|(ia, a), (ib, b)| {
        a.timestamp_utc
            .cmp(&b.timestamp_utc)
            .then_with(|| ia.cmp(ib))
    });

    let (_, latest) = indexed[indexed.len() - 1];
    if latest.status != rec.status {
        errors.push(format!(
            "case {} ({}) status ({}) disagrees with latest retest_history status ({})",
            rec.case_id, rec.required_env, rec.status, latest.status
        ));
        return latest.status;
    }

    if let Some(c) = &latest.git_commit {
        if c != candidate_commit {
            errors.push(format!(
                "case {} ({}) latest retest git_commit mismatch: expected {candidate_commit}, got {c}",
                rec.case_id, rec.required_env
            ));
            return CaseStatus::Fail;
        }
    }
    if let Some(c) = &latest.cargo_lock_sha256 {
        if c != cargo_lock_sha {
            errors.push(format!(
                "case {} ({}) latest retest cargo_lock_sha256 mismatch",
                rec.case_id, rec.required_env
            ));
            return CaseStatus::Fail;
        }
    }
    if let Some(c) = &latest.pnpm_lock_sha256 {
        if c != pnpm_lock_sha {
            errors.push(format!(
                "case {} ({}) latest retest pnpm_lock_sha256 mismatch",
                rec.case_id, rec.required_env
            ));
            return CaseStatus::Fail;
        }
    }
    if let Err(err) = validate_relative_evidence_path(run_dir, &latest.evidence_path) {
        errors.push(format!(
            "case {} ({}) latest retest invalid evidence: {err}",
            rec.case_id, rec.required_env
        ));
        return CaseStatus::Fail;
    }

    latest.status
}

pub struct SystemClock;

impl cp_core::Clock for SystemClock {
    fn now_utc(&self) -> DateTime<Utc> {
        Utc::now()
    }
}

/// Execute strict release validation across candidate runs and `acceptance/requirements.json`.
#[must_use]
pub fn validate_release(opts: &ReleaseValidationOptions) -> ReleaseValidationReport {
    if let Some(fixed_now) = opts.now_utc {
        let clock = cp_sim::SimClock::new(fixed_now);
        validate_release_with_clock(opts, &clock)
    } else {
        let clock = SystemClock;
        validate_release_with_clock(opts, &clock)
    }
}

/// Execute strict release validation using an explicit `cp_core::Clock`.
#[must_use]
pub fn validate_release_with_clock(
    opts: &ReleaseValidationOptions,
    clock: &dyn cp_core::Clock,
) -> ReleaseValidationReport {
    let mut errors = Vec::new();
    let now_utc = clock.now_utc();

    let candidate_commit = opts
        .candidate_commit
        .clone()
        .or_else(|| resolve_git_commit(&opts.repo_root))
        .unwrap_or_else(|| "unknown".to_string());

    let commit_ts = opts
        .commit_timestamp_utc
        .or_else(|| resolve_git_commit_ts(&opts.repo_root, &candidate_commit));

    let cargo_lock_sha = opts.expected_cargo_lock_sha256.clone().unwrap_or_else(|| {
        file_sha256(&opts.repo_root.join("Cargo.lock")).unwrap_or_else(|_| "absent".to_string())
    });

    let pnpm_lock_sha = opts.expected_pnpm_lock_sha256.clone().unwrap_or_else(|| {
        file_sha256(&opts.repo_root.join("web").join("pnpm-lock.yaml"))
            .unwrap_or_else(|_| "absent".to_string())
    });

    let reqs: ValidatedRequirements = match load_and_validate_requirements(&opts.repo_root) {
        Ok(r) => r,
        Err(e) => {
            errors.push(format!("requirements validation failed: {e}"));
            return ReleaseValidationReport {
                passed: false,
                candidate_commit,
                requirements_sha256: String::new(),
                cargo_lock_sha256: cargo_lock_sha,
                pnpm_lock_sha256: pnpm_lock_sha,
                image_digests: BTreeMap::new(),
                overall_denominator: 0,
                overall_numerator: 0,
                per_requirement: Vec::new(),
                evaluated_runs: Vec::new(),
                cleanup_verified: false,
                errors,
                non_passing_cases: Vec::new(),
            };
        }
    };

    let candidate_run_dirs = if opts.run_dirs.is_empty() {
        match discover_run_dirs(&opts.artifacts_dir) {
            Ok(d) => d,
            Err(e) => {
                errors.push(e);
                Vec::new()
            }
        }
    } else {
        opts.run_dirs.clone()
    };

    if candidate_run_dirs.is_empty() {
        errors.push("no candidate acceptance run directories found".to_string());
    }

    let mut loaded_runs = Vec::new();
    for dir in &candidate_run_dirs {
        let manifest_path = dir.join("manifest.json");
        let results_path = dir.join("results.json");
        let report_path = dir.join("report.md");
        let evidence_dir = dir.join("evidence");

        if report_path.exists() && (!manifest_path.exists() || !results_path.exists()) {
            errors.push(format!(
                "report-only artifact directory rejected (report generation is not passing evidence): {}",
                dir.display()
            ));
            continue;
        }
        if !manifest_path.is_file() {
            errors.push(format!("missing manifest.json in {}", dir.display()));
            continue;
        }
        if !results_path.is_file() {
            errors.push(format!("missing results.json in {}", dir.display()));
            continue;
        }
        if !report_path.is_file() {
            errors.push(format!("missing report.md in {}", dir.display()));
            continue;
        }
        if !evidence_dir.is_dir() {
            errors.push(format!("missing evidence/ directory in {}", dir.display()));
            continue;
        }

        let report_text = match fs::read_to_string(&report_path) {
            Ok(s) if !s.trim().is_empty() => s,
            Ok(_) => {
                errors.push(format!("empty report.md in {}", dir.display()));
                continue;
            }
            Err(e) => {
                errors.push(format!(
                    "failed reading report.md in {}: {e}",
                    dir.display()
                ));
                continue;
            }
        };

        let results_raw = match fs::read_to_string(&results_path) {
            Ok(s) => s,
            Err(e) => {
                errors.push(format!(
                    "failed reading results.json in {}: {e}",
                    dir.display()
                ));
                continue;
            }
        };

        for finding in scan_for_unredacted_secrets("report.md", &report_text) {
            errors.push(format!(
                "unredacted secret ({}) in {}/report.md:{}",
                finding.kind,
                dir.display(),
                finding.line
            ));
        }
        for finding in scan_for_unredacted_secrets("results.json", &results_raw) {
            errors.push(format!(
                "unredacted secret ({}) in {}/results.json:{}",
                finding.kind,
                dir.display(),
                finding.line
            ));
        }

        let manifest: ManifestDoc = match fs::read(&manifest_path)
            .map_err(|e| e.to_string())
            .and_then(|b| serde_json::from_slice(&b).map_err(|e| e.to_string()))
        {
            Ok(m) => m,
            Err(e) => {
                errors.push(format!("invalid manifest.json in {}: {e}", dir.display()));
                continue;
            }
        };

        let results: ResultsDoc = match serde_json::from_str(&results_raw) {
            Ok(r) => r,
            Err(e) => {
                errors.push(format!("invalid results.json in {}: {e}", dir.display()));
                continue;
            }
        };

        // Check manifest <-> results <-> report linkage
        if results.run_id != manifest.run_id {
            errors.push(format!(
                "run_id mismatch in {}: manifest={} results={}",
                dir.display(),
                manifest.run_id,
                results.run_id
            ));
        }
        if results.mode != manifest.mode {
            errors.push(format!(
                "mode mismatch in {}: manifest={} results={}",
                dir.display(),
                manifest.mode,
                results.mode
            ));
        }
        if results.git_commit != manifest.git_commit {
            errors.push(format!(
                "git_commit mismatch between manifest and results in {}",
                dir.display()
            ));
        }
        if results.requirements_sha256 != manifest.requirements_sha256 {
            errors.push(format!(
                "requirements_sha256 mismatch between manifest and results in {}",
                dir.display()
            ));
        }
        if !report_text.contains(&manifest.run_id) || !report_text.contains(&manifest.git_commit) {
            errors.push(format!(
                "stale or mismatched report.md in {} (missing run_id {} or git_commit {})",
                dir.display(),
                manifest.run_id,
                manifest.git_commit
            ));
        }

        // Candidate commit & lockfile checks
        if manifest.requirements_sha256 != reqs.normalized_requirements_md_sha256 {
            errors.push(format!(
                "run {} requirements_sha256 mismatch: expected {}, got {}",
                manifest.run_id,
                reqs.normalized_requirements_md_sha256,
                manifest.requirements_sha256
            ));
        }
        if manifest.git_commit != candidate_commit {
            errors.push(format!(
                "run {} git_commit mismatch: expected {}, got {}",
                manifest.run_id, candidate_commit, manifest.git_commit
            ));
        }
        if manifest.cargo_lock_sha256 != cargo_lock_sha {
            errors.push(format!(
                "run {} cargo_lock_sha256 mismatch: expected {}, got {}",
                manifest.run_id, cargo_lock_sha, manifest.cargo_lock_sha256
            ));
        }
        if manifest.pnpm_lock_sha256 != pnpm_lock_sha {
            errors.push(format!(
                "run {} pnpm_lock_sha256 mismatch: expected {}, got {}",
                manifest.run_id, pnpm_lock_sha, manifest.pnpm_lock_sha256
            ));
        }

        // Open defects check
        if !manifest.open_defects.is_empty() {
            errors.push(format!(
                "run {} has open defects: {}",
                manifest.run_id,
                manifest.open_defects.join(", ")
            ));
        }

        // Staleness & timestamp sanity checks
        if manifest.finished_at_utc < manifest.started_at_utc {
            errors.push(format!(
                "run {} has finished_at_utc before started_at_utc",
                manifest.run_id
            ));
        }
        if manifest.finished_at_utc > now_utc + Duration::seconds(300) {
            errors.push(format!(
                "run {} finished_at_utc is in the future",
                manifest.run_id
            ));
        }
        let max_age = Duration::hours(opts.max_report_age_hours as i64);
        if now_utc - manifest.finished_at_utc > max_age {
            errors.push(format!(
                "run {} is stale (finished_at_utc={} exceeds max age {}h)",
                manifest.run_id,
                manifest.finished_at_utc.to_rfc3339(),
                opts.max_report_age_hours
            ));
        }
        if let Some(cts) = commit_ts {
            if manifest.finished_at_utc < cts - Duration::seconds(60) {
                errors.push(format!(
                    "run {} is stale relative to candidate commit timestamp ({} < {})",
                    manifest.run_id,
                    manifest.finished_at_utc.to_rfc3339(),
                    cts.to_rfc3339()
                ));
            }
        }
        if let Some(rgen) = manifest.report_generated_at_utc {
            if rgen < manifest.finished_at_utc - Duration::seconds(5) {
                errors.push(format!(
                    "run {} report_generated_at_utc precedes finished_at_utc",
                    manifest.run_id
                ));
            }
            if now_utc - rgen > max_age {
                errors.push(format!(
                    "run {} report_generated_at_utc is stale",
                    manifest.run_id
                ));
            }
        }

        // Check any live_manifest.json inside run dir is cleaned
        let live_manifest_path = dir.join("live_manifest.json");
        if live_manifest_path.is_file() {
            match fs::read(&live_manifest_path)
                .map_err(|e| e.to_string())
                .and_then(|b| serde_json::from_slice::<LiveManifest>(&b).map_err(|e| e.to_string()))
            {
                Ok(lm) if lm.state != LiveLifecycleState::Cleaned => {
                    errors.push(format!(
                        "run {} has uncleaned live_manifest.json (state={:?})",
                        manifest.run_id, lm.state
                    ));
                }
                Err(e) => {
                    errors.push(format!(
                        "run {} has unreadable live_manifest.json: {e}",
                        manifest.run_id
                    ));
                }
                _ => {}
            }
        }

        loaded_runs.push(LoadedRun {
            dir: dir.clone(),
            manifest,
            results,
        });
    }

    // Sort chronologically so newer retests deterministically supersede older runs.
    loaded_runs.sort_by(|a, b| {
        a.manifest
            .finished_at_utc
            .cmp(&b.manifest.finished_at_utc)
            .then_with(|| a.manifest.run_id.cmp(&b.manifest.run_id))
    });

    // Check image digest consistency across runs and against expected_image_digests
    let mut reference_digests: BTreeMap<String, String> =
        opts.expected_image_digests.clone().unwrap_or_default();
    let mut cleanup_verified = false;
    let mut evaluated_runs = Vec::new();
    let mut latest_combo_status: BTreeMap<(String, EnvKind), (CaseStatus, String)> =
        BTreeMap::new();

    for run in &loaded_runs {
        evaluated_runs.push(run.manifest.run_id.clone());

        if !run.manifest.image_digests.is_empty() {
            if reference_digests.is_empty() {
                reference_digests = run.manifest.image_digests.clone();
            } else if run.manifest.image_digests != reference_digests {
                errors.push(format!(
                    "run {} image_digests mismatch: expected {:?}, got {:?}",
                    run.manifest.run_id, reference_digests, run.manifest.image_digests
                ));
            }
        }

        if run.manifest.mode == VerifyMode::Operations {
            for arch in ["linux/amd64", "linux/arm64"] {
                match run.manifest.image_digests.get(arch) {
                    Some(d) if !d.trim().is_empty() => {}
                    _ => errors.push(format!(
                        "operations run {} missing non-empty image digest for {arch}",
                        run.manifest.run_id
                    )),
                }
            }
        }

        let is_smoke_perf = run.manifest.mode == VerifyMode::Performance
            && (run.manifest.perf_mode == Some(PerfMode::Smoke)
                || run.manifest.eligible_for_perf_release != Some(true));
        if is_smoke_perf {
            errors.push(format!(
                "performance run {} is smoke-mode or ineligible (eligible_for_perf_release={:?}); rejected for PERF-01 release evidence",
                run.manifest.run_id, run.manifest.eligible_for_perf_release
            ));
        }

        if run.manifest.mode == VerifyMode::Cleanup {
            if run.manifest.exit_code == 0 && run.manifest.cleanup_verified {
                cleanup_verified = true;
            } else {
                errors.push(format!(
                    "cleanup run {} did not pass cleanly (exit_code={}, cleanup_verified={})",
                    run.manifest.run_id, run.manifest.exit_code, run.manifest.cleanup_verified
                ));
            }
        }

        if run.manifest.mode != VerifyMode::Cleanup && run.results.results.is_empty() {
            errors.push(format!(
                "run {} ({}) contains 0 case results",
                run.manifest.run_id, run.manifest.mode
            ));
        }

        let mut seen_in_run = BTreeSet::new();
        for rec in &run.results.results {
            if !seen_in_run.insert((rec.case_id.clone(), rec.required_env)) {
                errors.push(format!(
                    "duplicate (case_id, required_env) in run {}: ({}, {})",
                    run.manifest.run_id, rec.case_id, rec.required_env
                ));
                continue;
            }

            let Some(expected_req_id) = reqs.combos.get(&(rec.case_id.clone(), rec.required_env))
            else {
                errors.push(format!(
                    "orphan or invalid (case_id, required_env) in run {}: ({}, {})",
                    run.manifest.run_id, rec.case_id, rec.required_env
                ));
                continue;
            };

            if expected_req_id != &rec.requirement_id {
                errors.push(format!(
                    "requirement_id mismatch for {} in run {}: expected {}, got {}",
                    rec.case_id, run.manifest.run_id, expected_req_id, rec.requirement_id
                ));
                continue;
            }

            if rec.required_env.expected_verify_mode() != run.manifest.mode {
                errors.push(format!(
                    "env/mode mismatch for ({}, {}) in run {} (mode={}): cannot credit cross-mode evidence",
                    rec.case_id, rec.required_env, run.manifest.run_id, run.manifest.mode
                ));
                continue;
            }

            let mut effective = resolve_effective_case_status(
                rec,
                &candidate_commit,
                &cargo_lock_sha,
                &pnpm_lock_sha,
                &run.dir,
                &mut errors,
            );

            if run.manifest.exit_code != 0 {
                if effective.is_pass() {
                    errors.push(format!(
                        "invalid exit_code={} in run {} while case ({}, {}) claims PASS",
                        run.manifest.exit_code, run.manifest.run_id, rec.case_id, rec.required_env
                    ));
                }
                effective = CaseStatus::Fail;
            }

            if is_smoke_perf {
                effective = CaseStatus::Fail;
            }

            latest_combo_status.insert(
                (rec.case_id.clone(), rec.required_env),
                (effective, run.manifest.run_id.clone()),
            );
        }
    }

    if !cleanup_verified {
        errors.push(
            "missing verified cleanup run (`cleanup_verified: true`, exit_code=0)".to_string(),
        );
    }

    let mut per_req_numerator: BTreeMap<String, usize> = reqs
        .doc
        .requirement_ids
        .iter()
        .map(|id| (id.clone(), 0usize))
        .collect();
    let mut non_passing_cases = Vec::new();
    let mut overall_numerator = 0usize;

    for ((case_id, env), req_id) in &reqs.combos {
        match latest_combo_status.get(&(case_id.clone(), *env)) {
            Some((CaseStatus::Pass, _run_id)) => {
                overall_numerator += 1;
                *per_req_numerator.entry(req_id.clone()).or_insert(0) += 1;
            }
            Some((status, run_id)) => {
                non_passing_cases.push(format!("{case_id} [{env}] -> {status} (run {run_id})"));
            }
            None => {
                non_passing_cases.push(format!("{case_id} [{env}] -> MISSING"));
            }
        }
    }

    let mut per_requirement = Vec::with_capacity(reqs.doc.requirement_ids.len());
    for req_id in &reqs.doc.requirement_ids {
        let denom = *reqs.per_req_denominator.get(req_id).unwrap_or(&0);
        let num = *per_req_numerator.get(req_id).unwrap_or(&0);
        let group_pass = denom > 0 && num == denom;
        if !group_pass {
            errors.push(format!("requirement {req_id} incomplete: {num}/{denom}"));
        }
        per_requirement.push(RequirementGroupSummary {
            requirement_id: req_id.clone(),
            denominator: denom,
            numerator: num,
            passed: group_pass,
        });
    }

    let passed = errors.is_empty()
        && cleanup_verified
        && reqs.total_denominator > 0
        && overall_numerator == reqs.total_denominator
        && per_requirement.iter().all(|g| g.passed);

    ReleaseValidationReport {
        passed,
        candidate_commit,
        requirements_sha256: reqs.normalized_requirements_md_sha256,
        cargo_lock_sha256: cargo_lock_sha,
        pnpm_lock_sha256: pnpm_lock_sha,
        image_digests: reference_digests,
        overall_denominator: reqs.total_denominator,
        overall_numerator,
        per_requirement,
        evaluated_runs,
        cleanup_verified,
        errors,
        non_passing_cases,
    }
}
