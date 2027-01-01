//! CLI command dispatchers for `cp-verify` (`local`, `live`, `operations`, `performance`, `cleanup`, `release`).

use crate::artifacts::{
    collect_candidate_metadata, default_run_id, format_run_report, write_redacted_evidence,
    write_run_bundle,
};
use crate::live_driver::{
    cleanup_live_aws_resources_blocking, execute_live_suite_blocking, LiveAwsCredentials,
};
use crate::live_manifest::{
    evaluate_live_preflight_from_env, find_pending_live_manifests, process_live_manifest_cleanup,
    CleanupOutcome, LiveLifecycleState, LiveManifest,
};
use crate::model::{
    CaseResultRecord, CaseStatus, EnvKind, ManifestDoc, PerfMode, ResultsDoc, RetestAttempt,
    VerifyMode,
};
use crate::redact::redact_secrets;
use crate::release::{validate_release, ReleaseValidationOptions, ReleaseValidationReport};
use crate::requirements::load_and_validate_requirements;
use anyhow::{Context, Result};
use chrono::Utc;
use clap::{Parser, Subcommand};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};

#[derive(Parser, Debug)]
#[command(
    name = "cp-verify",
    about = "CloudPilot acceptance verification runner (QA-01)"
)]
pub struct Cli {
    /// Repository root directory (defaults to current working directory).
    #[arg(long, global = true, default_value = ".")]
    pub repo_root: PathBuf,

    /// Output artifacts directory (defaults to `<repo_root>/artifacts/acceptance`).
    #[arg(long, global = true)]
    pub artifacts_dir: Option<PathBuf>,

    /// Explicit run ID (defaults to `<UTC>-<mode>-<short_commit>`).
    #[arg(long, global = true)]
    pub run_id: Option<String>,

    /// Deterministic seed recorded in `manifest.json`.
    #[arg(long, global = true, default_value_t = 20_261_231)]
    pub seed: u64,

    #[command(subcommand)]
    pub command: VerifyCommand,
}

#[derive(Subcommand, Debug)]
pub enum VerifyCommand {
    Local,
    Live,
    Operations,
    Performance {
        #[arg(long, value_enum, default_value_t = PerfMode::Full)]
        mode: PerfMode,
    },
    Cleanup {
        #[arg(long)]
        target_run_id: Option<String>,
    },
    Release {
        #[arg(long)]
        candidate_commit: Option<String>,
        #[arg(long, default_value_t = 168)]
        max_report_age_hours: u64,
        #[arg(long = "run")]
        runs: Vec<PathBuf>,
    },
}

fn resolve_artifacts_dir(cli: &Cli) -> PathBuf {
    cli.artifacts_dir
        .clone()
        .unwrap_or_else(|| cli.repo_root.join("artifacts").join("acceptance"))
}

fn test_symbol_present(repo_root: &Path, test_id: &str) -> bool {
    // Check if an acceptance test file path or test function symbol (full or leaf) exists in `tests/`.
    let tests_dir = repo_root.join("tests");
    if !tests_dir.is_dir() {
        return false;
    }
    let candidate_file = repo_root.join(format!("{test_id}.rs"));
    if candidate_file.is_file() {
        return true;
    }
    let leaf = test_id.rsplit('/').next().unwrap_or(test_id);
    let fn_needle_full = format!("fn {test_id}(");
    let fn_needle_leaf = format!("fn {leaf}(");
    let mut stack = vec![tests_dir];
    while let Some(dir) = stack.pop() {
        let Ok(entries) = fs::read_dir(dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let p = entry.path();
            if p.is_dir() {
                stack.push(p);
            } else if p.extension().is_some_and(|e| e == "rs") {
                if let Ok(text) = fs::read_to_string(&p) {
                    if text.contains(&fn_needle_full) || text.contains(&fn_needle_leaf) {
                        return true;
                    }
                }
            }
        }
    }
    false
}

#[derive(Debug, Default)]
struct CargoTestExecution {
    success: bool,
    exit_code: Option<i32>,
    passed_leaves: BTreeSet<String>,
    failed_leaves: BTreeSet<String>,
    ignored_leaves: BTreeSet<String>,
    evidence_by_leaf: BTreeMap<String, Vec<String>>,
    combined_log: String,
}

fn parse_cargo_test_stdout(
    stdout: &str,
    passed_leaves: &mut BTreeSet<String>,
    failed_leaves: &mut BTreeSet<String>,
    ignored_leaves: &mut BTreeSet<String>,
    evidence_by_leaf: &mut BTreeMap<String, Vec<String>>,
) {
    for raw_line in stdout.lines() {
        let line = raw_line.trim();
        let Some(rest) = line.strip_prefix("test ") else {
            continue;
        };
        if let Some(name) = rest.strip_suffix(" ... ok") {
            let leaf = name.trim().rsplit("::").next().unwrap_or(name.trim());
            passed_leaves.insert(leaf.to_string());
            evidence_by_leaf
                .entry(leaf.to_string())
                .or_default()
                .push(line.to_string());
        } else if let Some(name) = rest.strip_suffix(" ... FAILED") {
            let leaf = name.trim().rsplit("::").next().unwrap_or(name.trim());
            failed_leaves.insert(leaf.to_string());
            evidence_by_leaf
                .entry(leaf.to_string())
                .or_default()
                .push(line.to_string());
        } else if let Some(name) = rest.strip_suffix(" ... ignored") {
            let leaf = name.trim().rsplit("::").next().unwrap_or(name.trim());
            ignored_leaves.insert(leaf.to_string());
            evidence_by_leaf
                .entry(leaf.to_string())
                .or_default()
                .push(line.to_string());
        }
    }
}

fn run_cargo_integration_tests(repo_root: &Path, extra_args: &[&str]) -> CargoTestExecution {
    let mut cmd = Command::new("cargo");
    cmd.arg("test")
        .arg("-p")
        .arg("cp-integration-tests")
        .arg("--locked");
    for arg in extra_args {
        cmd.arg(arg);
    }
    cmd.arg("--no-fail-fast");

    let build_jobs = env::var("CARGO_BUILD_JOBS")
        .ok()
        .filter(|v| !v.trim().is_empty())
        .unwrap_or_else(|| "4".to_string());
    cmd.arg("--jobs").arg(&build_jobs);
    cmd.env("CARGO_BUILD_JOBS", &build_jobs);

    // Prevent recursive self-invocation if a test binary executes `cp-verify`.
    cmd.env("CP_VERIFY_LOCAL_ACTIVE", "1");
    cmd.env("CP_VERIFY_OPS_ACTIVE", "1");
    if env::var("CP_VERIFY_BIN").is_err() {
        if let Ok(exe) = env::current_exe() {
            cmd.env("CP_VERIFY_BIN", exe);
        }
    }
    cmd.current_dir(repo_root);

    match cmd.output() {
        Ok(out) => {
            let stdout = String::from_utf8_lossy(&out.stdout);
            let stderr = String::from_utf8_lossy(&out.stderr);
            let mut exec = CargoTestExecution {
                success: out.status.success(),
                exit_code: out.status.code(),
                combined_log: format!(
                    "exit_code={:?}\n--- stdout ---\n{}\n--- stderr ---\n{}\n",
                    out.status.code(),
                    stdout,
                    stderr
                ),
                ..CargoTestExecution::default()
            };
            parse_cargo_test_stdout(
                &stdout,
                &mut exec.passed_leaves,
                &mut exec.failed_leaves,
                &mut exec.ignored_leaves,
                &mut exec.evidence_by_leaf,
            );
            exec
        }
        Err(err) => CargoTestExecution {
            success: false,
            exit_code: None,
            combined_log: format!("failed to invoke cargo test: {err}\n"),
            ..CargoTestExecution::default()
        },
    }
}

fn verify_zero_test_containers() -> (bool, String) {
    if env::var("CP_VERIFY_SKIP_DOCKER_CHECK").as_deref() == Ok("1") {
        return (
            false,
            "CP_VERIFY_SKIP_DOCKER_CHECK=1 set; docker container cleanup not verified".to_string(),
        );
    }
    let label_filter = env::var("CP_VERIFY_DOCKER_LABEL_FILTER")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| "label=com.cloudpilot.test".to_string());
    let output = Command::new("docker")
        .args([
            "ps",
            "-a",
            "--filter",
            &label_filter,
            "--format",
            "{{.ID}} {{.Names}} {{.Status}}",
        ])
        .output();
    match output {
        Ok(out) if out.status.success() => {
            let stdout = String::from_utf8_lossy(&out.stdout).trim().to_string();
            if stdout.is_empty() {
                (
                    true,
                    "0 leftover com.cloudpilot.test containers verified via docker ps".to_string(),
                )
            } else {
                (
                    false,
                    format!("leaked com.cloudpilot.test containers detected:\n{stdout}"),
                )
            }
        }
        Ok(out) => {
            let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
            (
                false,
                format!(
                    "docker ps check exited with {:?}: {stderr}",
                    out.status.code()
                ),
            )
        }
        Err(err) => (false, format!("failed to execute docker ps: {err}")),
    }
}

fn discover_tests_cargo_targets(repo_root: &Path) -> BTreeSet<String> {
    let mut targets = BTreeSet::new();
    let cargo_toml = repo_root.join("tests").join("Cargo.toml");
    let Ok(text) = fs::read_to_string(&cargo_toml) else {
        return targets;
    };
    let mut in_test_block = false;
    for raw_line in text.lines() {
        let line = raw_line.trim();
        if line == "[[test]]" {
            in_test_block = true;
            continue;
        }
        if line.starts_with('[') {
            in_test_block = false;
            continue;
        }
        if in_test_block {
            if let Some(rest) = line.strip_prefix("name") {
                let rest = rest.trim_start();
                if let Some(val) = rest.strip_prefix('=') {
                    let trimmed = val.trim().trim_matches('"').trim_matches('\'');
                    if !trimmed.is_empty() {
                        targets.insert(trimmed.to_string());
                    }
                }
            }
        }
    }
    targets
}

fn inspect_host_image_digests(
    repo_root: &Path,
    image_digests: &mut BTreeMap<String, String>,
) -> String {
    let mut log = String::new();
    let image_ref = env::var("CLOUDPILOT_IMAGE")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| "cloudpilot:local".to_string());

    log.push_str(&format!("image_ref={image_ref}\n"));
    log.push_str(&format!("env_initial_digests={image_digests:?}\n"));

    if let Ok(out) = Command::new("docker")
        .args([
            "image",
            "inspect",
            "--format",
            "{{.Architecture}}|{{.Id}}|{{json .RepoDigests}}",
            &image_ref,
        ])
        .current_dir(repo_root)
        .output()
    {
        if out.status.success() {
            let line = String::from_utf8_lossy(&out.stdout).trim().to_string();
            log.push_str(&format!("docker_image_inspect={line}\n"));
            let parts: Vec<&str> = line.splitn(3, '|').collect();
            if parts.len() == 3 {
                let arch_key = match parts[0].trim() {
                    "amd64" | "x86_64" => Some("linux/amd64"),
                    "arm64" | "aarch64" => Some("linux/arm64"),
                    _ => None,
                };
                if let Some(platform) = arch_key {
                    let digest = serde_json::from_str::<Vec<String>>(parts[2])
                        .ok()
                        .and_then(|rd| {
                            rd.into_iter()
                                .find_map(|entry| entry.split('@').nth(1).map(ToString::to_string))
                        })
                        .filter(|d| !d.trim().is_empty())
                        .unwrap_or_else(|| parts[1].trim().to_string());
                    if !digest.trim().is_empty() {
                        image_digests.entry(platform.to_string()).or_insert(digest);
                    }
                }
            }
        } else {
            let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
            log.push_str(&format!("docker_image_inspect_absent={stderr}\n"));
        }
    }

    if let Ok(out) = Command::new("docker")
        .args(["buildx", "imagetools", "inspect", "--raw", &image_ref])
        .current_dir(repo_root)
        .output()
    {
        if out.status.success() {
            if let Ok(doc) = serde_json::from_slice::<Value>(&out.stdout) {
                if let Some(manifests) = doc.get("manifests").and_then(Value::as_array) {
                    for m in manifests {
                        let os = m.pointer("/platform/os").and_then(Value::as_str);
                        let arch = m.pointer("/platform/architecture").and_then(Value::as_str);
                        let digest = m.get("digest").and_then(Value::as_str);
                        if let (Some("linux"), Some(a), Some(d)) = (os, arch, digest) {
                            if matches!(a, "amd64" | "arm64") && !d.trim().is_empty() {
                                image_digests
                                    .entry(format!("linux/{a}"))
                                    .or_insert_with(|| d.trim().to_string());
                            }
                        }
                    }
                }
            }
            log.push_str("docker_buildx_imagetools=ok\n");
        }
    }

    log.push_str(&format!("resolved_image_digests={image_digests:?}\n"));
    log
}

/// Dispatch CLI command and return process `ExitCode`.
pub fn execute_cli(cli: Cli) -> ExitCode {
    let command_str = format!("cp-verify {:?}", cli.command);
    match execute_cli_inner(&cli, &command_str) {
        Ok(code) => ExitCode::from(code),
        Err(err) => {
            eprintln!("cp-verify fatal error: {err:#}");
            ExitCode::from(2)
        }
    }
}

fn execute_cli_inner(cli: &Cli, command_str: &str) -> Result<u8> {
    let repo_root = cli
        .repo_root
        .canonicalize()
        .unwrap_or_else(|_| cli.repo_root.clone());
    let artifacts_dir = resolve_artifacts_dir(cli);

    match &cli.command {
        VerifyCommand::Local => run_local(&repo_root, &artifacts_dir, cli, command_str),
        VerifyCommand::Live => run_live(&repo_root, &artifacts_dir, cli, command_str),
        VerifyCommand::Operations => run_operations(&repo_root, &artifacts_dir, cli, command_str),
        VerifyCommand::Performance { mode } => {
            run_performance(&repo_root, &artifacts_dir, cli, *mode, command_str)
        }
        VerifyCommand::Cleanup { target_run_id } => run_cleanup(
            &repo_root,
            &artifacts_dir,
            cli,
            target_run_id.as_deref(),
            command_str,
        ),
        VerifyCommand::Release {
            candidate_commit,
            max_report_age_hours,
            runs,
        } => run_release(
            &repo_root,
            &artifacts_dir,
            cli,
            candidate_commit.as_deref(),
            *max_report_age_hours,
            runs,
            command_str,
        ),
    }
}

fn run_local(repo_root: &Path, artifacts_dir: &Path, cli: &Cli, command_str: &str) -> Result<u8> {
    let started_at_utc = Utc::now();
    let meta = collect_candidate_metadata(repo_root, "local_isolated")?;
    let run_id = cli
        .run_id
        .clone()
        .unwrap_or_else(|| default_run_id("local", &meta.git_commit));
    let run_dir = artifacts_dir.join(&run_id);

    let reqs = load_and_validate_requirements(repo_root)?;

    let nested_active = env::var("CP_VERIFY_LOCAL_ACTIVE").as_deref() == Ok("1")
        || env::var("CARGO_PKG_NAME").as_deref() == Ok("cp-integration-tests");
    let skip_run = env::var("CP_VERIFY_LOCAL_SKIP_RUN").as_deref() == Ok("1")
        || env::var("CP_VERIFY_LOCAL_DRY_RUN").as_deref() == Ok("1");

    let (exec, docker_clean, docker_msg, skipped_reason) = if nested_active {
        (
            CargoTestExecution::default(),
            false,
            "skipped docker check in nested invocation".to_string(),
            Some("nested cp-verify local invocation skipped to prevent recursion".to_string()),
        )
    } else if skip_run {
        (
            CargoTestExecution::default(),
            false,
            "skipped docker check due to CP_VERIFY_LOCAL_SKIP_RUN/CP_VERIFY_LOCAL_DRY_RUN"
                .to_string(),
            Some(
                "CP_VERIFY_LOCAL_SKIP_RUN/CP_VERIFY_LOCAL_DRY_RUN set; cargo test execution skipped"
                    .to_string(),
            ),
        )
    } else {
        let exec = run_cargo_integration_tests(repo_root, &["--tests"]);
        write_redacted_evidence(&run_dir, "local_cargo_test.log", &exec.combined_log)?;
        let (docker_clean, docker_msg) = verify_zero_test_containers();
        write_redacted_evidence(
            &run_dir,
            "docker_cleanup_check.log",
            &format!("{docker_msg}\n"),
        )?;
        (exec, docker_clean, docker_msg, None)
    };

    let mut results = Vec::new();
    let mut all_pass = skipped_reason.is_none() && exec.success && docker_clean;
    let mut open_defects = Vec::new();
    if skipped_reason.is_none() && !docker_clean {
        open_defects.push(docker_msg.clone());
    }

    for c in &reqs.doc.cases {
        if !c.required_envs.contains(&EnvKind::Local) {
            continue;
        }
        let leaf = c.test_id.rsplit('/').next().unwrap_or(&c.test_id);
        let symbol_present = test_symbol_present(repo_root, &c.test_id);

        let (status, actual_value, detail) = if let Some(reason) = &skipped_reason {
            (
                CaseStatus::Blocked,
                format!("{reason} (symbol_present={symbol_present})"),
                format!(
                    "case_id={}\nrequirement_id={}\ntest_id={}\nleaf={leaf}\nsymbol_present={symbol_present}\nstatus=BLOCKED\nreason={reason}\n",
                    c.case_id, c.requirement_id, c.test_id
                ),
            )
        } else if exec.failed_leaves.contains(leaf) {
            let matched_lines = exec
                .evidence_by_leaf
                .get(leaf)
                .map(|v| v.join("\n"))
                .unwrap_or_default();
            (
                CaseStatus::Fail,
                format!("cargo test FAILED for `{}` (leaf `{leaf}`)", c.test_id),
                format!(
                    "case_id={}\nrequirement_id={}\ntest_id={}\nleaf={leaf}\nstatus=FAIL\nmatched_output:\n{matched_lines}\ndocker_cleanup={docker_msg}\n",
                    c.case_id, c.requirement_id, c.test_id
                ),
            )
        } else if exec.ignored_leaves.contains(leaf) {
            (
                CaseStatus::Fail,
                format!(
                    "cargo test ignored `{}` (leaf `{leaf}`); ignored tests cannot pass",
                    c.test_id
                ),
                format!(
                    "case_id={}\nrequirement_id={}\ntest_id={}\nleaf={leaf}\nstatus=FAIL\nreason=test_ignored\ndocker_cleanup={docker_msg}\n",
                    c.case_id, c.requirement_id, c.test_id
                ),
            )
        } else if exec.passed_leaves.contains(leaf) {
            let matched_lines = exec
                .evidence_by_leaf
                .get(leaf)
                .map(|v| v.join("\n"))
                .unwrap_or_default();
            (
                CaseStatus::Pass,
                format!(
                    "cargo test passed `{}` (leaf `{leaf}`); docker_clean={docker_clean}",
                    c.test_id
                ),
                format!(
                    "case_id={}\nrequirement_id={}\ntest_id={}\nleaf={leaf}\nstatus=PASS\ncargo_exit_code={:?}\nmatched_output:\n{matched_lines}\ndocker_cleanup={docker_msg}\n",
                    c.case_id, c.requirement_id, c.test_id, exec.exit_code
                ),
            )
        } else {
            (
                CaseStatus::Fail,
                format!(
                    "test `{}` (leaf `{leaf}`) did not run/pass in cargo test (symbol_present={symbol_present})",
                    c.test_id
                ),
                format!(
                    "case_id={}\nrequirement_id={}\ntest_id={}\nleaf={leaf}\nsymbol_present={symbol_present}\nstatus=FAIL\nreason=missing_or_unexecuted_test\ncargo_exit_code={:?}\ndocker_cleanup={docker_msg}\n",
                    c.case_id, c.requirement_id, c.test_id, exec.exit_code
                ),
            )
        };

        if !status.is_pass() {
            all_pass = false;
        }
        let evidence_path =
            write_redacted_evidence(&run_dir, &format!("{}-local.log", c.case_id), &detail)?;
        let now = Utc::now();
        results.push(CaseResultRecord {
            case_id: c.case_id.clone(),
            requirement_id: c.requirement_id.clone(),
            required_env: EnvKind::Local,
            status,
            actual_value: actual_value.clone(),
            evidence_path: evidence_path.clone(),
            retest_history: vec![RetestAttempt {
                attempt: 1,
                run_id: run_id.clone(),
                timestamp_utc: now,
                status,
                actual_value,
                evidence_path,
                git_commit: Some(meta.git_commit.clone()),
                cargo_lock_sha256: Some(meta.cargo_lock_sha256.clone()),
                pnpm_lock_sha256: Some(meta.pnpm_lock_sha256.clone()),
                notes: None,
            }],
            test_id: Some(c.test_id.clone()),
            defect_id: None,
        });
    }

    let exit_code = if all_pass { 0 } else { 1 };
    let finished_at_utc = Utc::now();
    let manifest = ManifestDoc {
        run_id: run_id.clone(),
        mode: VerifyMode::Local,
        perf_mode: None,
        eligible_for_perf_release: None,
        requirements_sha256: meta.requirements_sha256.clone(),
        git_commit: meta.git_commit.clone(),
        cargo_lock_sha256: meta.cargo_lock_sha256.clone(),
        pnpm_lock_sha256: meta.pnpm_lock_sha256.clone(),
        image_digests: meta.image_digests.clone(),
        environment: meta.environment.clone(),
        tool_versions: meta.tool_versions.clone(),
        seed: cli.seed,
        started_at_utc,
        finished_at_utc,
        report_generated_at_utc: Some(finished_at_utc),
        command: command_str.to_string(),
        exit_code,
        cleanup_verified: docker_clean,
        open_defects,
        sub_runs: Vec::new(),
    };
    let results_doc = ResultsDoc {
        run_id,
        mode: VerifyMode::Local,
        git_commit: meta.git_commit,
        requirements_sha256: meta.requirements_sha256,
        results: results.clone(),
    };
    let mut notes = vec![format!("Docker cleanup verification: {docker_msg}")];
    if let Some(reason) = skipped_reason {
        notes.push(reason);
    } else {
        notes.push(format!(
            "Executed `cargo test -p cp-integration-tests --locked --tests --no-fail-fast` (exit={:?}, passed_symbols={}, failed_symbols={})",
            exec.exit_code,
            exec.passed_leaves.len(),
            exec.failed_leaves.len()
        ));
    }
    let report = format_run_report(&manifest, &results, &notes);
    write_run_bundle(&run_dir, &manifest, &results_doc, &report)?;
    Ok(exit_code as u8)
}

fn run_live(repo_root: &Path, artifacts_dir: &Path, cli: &Cli, command_str: &str) -> Result<u8> {
    let started_at_utc = Utc::now();
    let meta = collect_candidate_metadata(repo_root, "live_aws_allowlisted")?;
    let run_id = cli
        .run_id
        .clone()
        .unwrap_or_else(|| default_run_id("live", &meta.git_commit));
    let run_dir = artifacts_dir.join(&run_id);
    fs::create_dir_all(&run_dir)?;

    let pending_recovery = find_pending_live_manifests(artifacts_dir);
    let preflight = evaluate_live_preflight_from_env();

    let mut live_manifest = LiveManifest {
        run_id: run_id.clone(),
        started_at_utc,
        git_commit: meta.git_commit.clone(),
        account_allowlist: preflight.config.account_allowlist.clone(),
        allowed_regions: preflight.config.allowed_regions.clone(),
        budget_cap_cents: preflight.config.budget_cap_cents,
        estimated_spent_cents: 0,
        run_tag_prefix: format!("cloudpilot:run-id={run_id}"),
        state: if preflight.ok {
            LiveLifecycleState::Active
        } else {
            LiveLifecycleState::PreflightBlocked
        },
        resources: Vec::new(),
        delayed_billing_recheck: "not_started".to_string(),
        preflight_errors: preflight.errors.clone(),
    };
    let live_manifest_path = run_dir.join("live_manifest.json");
    fs::write(
        &live_manifest_path,
        format!("{}\n", serde_json::to_string_pretty(&live_manifest)?),
    )?;

    let reqs = load_and_validate_requirements(repo_root)?;
    let mut results = Vec::new();
    let live_creds = if preflight.ok {
        LiveAwsCredentials::from_env()
    } else {
        None
    };

    let live_outcomes = if let Some(ref creds) = live_creds {
        Some(execute_live_suite_blocking(
            &mut live_manifest,
            &live_manifest_path,
            &preflight.config.sts_role_arn,
            &preflight.config.test_domain,
            creds,
        )?)
    } else {
        None
    };

    let reason = if !preflight.ok {
        format!(
            "live preflight blocked (zero cloud mutations performed): {}",
            preflight.errors.join("; ")
        )
    } else if live_creds.is_none() {
        "live AWS credentials (CP_LIVE_AWS_ACCESS_KEY_ID / CP_LIVE_AWS_SECRET_ACCESS_KEY) not set; marking BLOCKED without fabricating pass"
            .to_string()
    } else {
        "live AWS E2E suite completed".to_string()
    };

    let evidence_body = format!(
        "run_id={run_id}\npreflight_ok={}\nlive_aws_creds_present={}\npending_crash_recovery_manifests={}\npreflight_errors={:?}\n",
        preflight.ok,
        live_creds.is_some(),
        pending_recovery.len(),
        preflight.errors
    );
    let shared_evidence = write_redacted_evidence(&run_dir, "live_preflight.log", &evidence_body)?;

    let mut all_pass = live_outcomes.is_some();
    for c in &reqs.doc.cases {
        if !c.required_envs.contains(&EnvKind::Live) {
            continue;
        }
        let (status, actual_value, evidence_path) = if let Some(ref outcomes) = live_outcomes {
            if let Some(o) = outcomes.get(&c.case_id) {
                let ev = write_redacted_evidence(
                    &run_dir,
                    &format!("{}-live.log", c.case_id),
                    &format!(
                        "case_id={}\nrequirement_id={}\ntest_id={}\nstatus={}\nactual={}\n{}\n",
                        c.case_id, c.requirement_id, c.test_id, o.status, o.actual_value, o.detail
                    ),
                )?;
                (o.status, o.actual_value.clone(), ev)
            } else {
                (
                    CaseStatus::Blocked,
                    format!(
                        "live case {} was not covered by configured live endpoints",
                        c.case_id
                    ),
                    shared_evidence.clone(),
                )
            }
        } else {
            (CaseStatus::Blocked, reason.clone(), shared_evidence.clone())
        };
        if !status.is_pass() {
            all_pass = false;
        }
        let now = Utc::now();
        let retest_history = if live_outcomes.is_some() {
            vec![RetestAttempt {
                attempt: 1,
                run_id: run_id.clone(),
                timestamp_utc: now,
                status,
                actual_value: actual_value.clone(),
                evidence_path: evidence_path.clone(),
                git_commit: Some(meta.git_commit.clone()),
                cargo_lock_sha256: Some(meta.cargo_lock_sha256.clone()),
                pnpm_lock_sha256: Some(meta.pnpm_lock_sha256.clone()),
                notes: None,
            }]
        } else {
            Vec::new()
        };
        results.push(CaseResultRecord {
            case_id: c.case_id.clone(),
            requirement_id: c.requirement_id.clone(),
            required_env: EnvKind::Live,
            status,
            actual_value,
            evidence_path,
            retest_history,
            test_id: Some(c.test_id.clone()),
            defect_id: None,
        });
    }

    let exit_code = if all_pass { 0 } else { 1 };
    let finished_at_utc = Utc::now();
    let manifest = ManifestDoc {
        run_id: run_id.clone(),
        mode: VerifyMode::Live,
        perf_mode: None,
        eligible_for_perf_release: None,
        requirements_sha256: meta.requirements_sha256.clone(),
        git_commit: meta.git_commit.clone(),
        cargo_lock_sha256: meta.cargo_lock_sha256.clone(),
        pnpm_lock_sha256: meta.pnpm_lock_sha256.clone(),
        image_digests: meta.image_digests.clone(),
        environment: meta.environment.clone(),
        tool_versions: meta.tool_versions.clone(),
        seed: cli.seed,
        started_at_utc,
        finished_at_utc,
        report_generated_at_utc: Some(finished_at_utc),
        command: command_str.to_string(),
        exit_code,
        cleanup_verified: false,
        open_defects: Vec::new(),
        sub_runs: Vec::new(),
    };
    let results_doc = ResultsDoc {
        run_id,
        mode: VerifyMode::Live,
        git_commit: meta.git_commit,
        requirements_sha256: meta.requirements_sha256,
        results: results.clone(),
    };
    let mut notes = vec![reason];
    if !pending_recovery.is_empty() {
        notes.push(format!(
            "Detected {} pending uncleaned live_manifest.json file(s) requiring cleanup recovery.",
            pending_recovery.len()
        ));
    }
    let report = format_run_report(&manifest, &results, &notes);
    write_run_bundle(&run_dir, &manifest, &results_doc, &report)?;
    Ok(exit_code as u8)
}

fn run_operations(
    repo_root: &Path,
    artifacts_dir: &Path,
    cli: &Cli,
    command_str: &str,
) -> Result<u8> {
    let started_at_utc = Utc::now();
    let mut meta = collect_candidate_metadata(repo_root, "operations_dual_arch")?;
    let run_id = cli
        .run_id
        .clone()
        .unwrap_or_else(|| default_run_id("operations", &meta.git_commit));
    let run_dir = artifacts_dir.join(&run_id);

    let nested_active = env::var("CP_VERIFY_OPS_ACTIVE").as_deref() == Ok("1")
        || env::var("CARGO_PKG_NAME").as_deref() == Ok("cp-integration-tests");
    let skip_run = env::var("CP_VERIFY_OPS_SKIP_RUN").as_deref() == Ok("1");

    let compose_path = repo_root.join("compose.yaml");
    let compose_exists = compose_path.is_file();
    let (compose_ok, compose_log) = if compose_exists {
        match Command::new("docker")
            .args(["compose", "config", "--quiet"])
            .current_dir(repo_root)
            .output()
        {
            Ok(out) => (
                out.status.success(),
                format!(
                    "compose_config_exit={:?}\nstderr={}\n",
                    out.status.code(),
                    String::from_utf8_lossy(&out.stderr)
                ),
            ),
            Err(e) => (
                false,
                format!("failed executing docker compose config: {e}\n"),
            ),
        }
    } else {
        (false, "compose.yaml missing at repo_root\n".to_string())
    };
    write_redacted_evidence(&run_dir, "operations_compose.log", &compose_log)?;

    let digest_log = inspect_host_image_digests(repo_root, &mut meta.image_digests);
    write_redacted_evidence(&run_dir, "operations_image_digests.log", &digest_log)?;

    let has_amd64 = meta
        .image_digests
        .get("linux/amd64")
        .is_some_and(|d| !d.trim().is_empty());
    let has_arm64 = meta
        .image_digests
        .get("linux/arm64")
        .is_some_and(|d| !d.trim().is_empty());
    let is_arm64_host =
        env::consts::ARCH == "aarch64" || env::var("CP_ARM64_HOST_VERIFIED").as_deref() == Ok("1");

    let (exec, skipped_reason) = if nested_active {
        (
            CargoTestExecution::default(),
            Some("nested cp-verify operations invocation skipped to prevent recursion".to_string()),
        )
    } else if skip_run {
        (
            CargoTestExecution::default(),
            Some("CP_VERIFY_OPS_SKIP_RUN=1 set; cargo test execution skipped".to_string()),
        )
    } else {
        let available = discover_tests_cargo_targets(repo_root);
        let preferred = ["E10", "E09", "E11", "E05", "B02", "C02", "C06"];
        let mut target_args: Vec<String> = Vec::new();
        for t in preferred {
            if available.contains(t) {
                target_args.push("--test".to_string());
                target_args.push(t.to_string());
            }
        }
        if target_args.is_empty() && !available.is_empty() {
            target_args.push("--tests".to_string());
        }
        let arg_refs: Vec<&str> = target_args.iter().map(String::as_str).collect();
        let exec = if arg_refs.is_empty() {
            CargoTestExecution {
                success: false,
                combined_log: "no test targets found in tests/Cargo.toml\n".to_string(),
                ..CargoTestExecution::default()
            }
        } else {
            run_cargo_integration_tests(repo_root, &arg_refs)
        };
        write_redacted_evidence(&run_dir, "operations_cargo_test.log", &exec.combined_log)?;
        (exec, None)
    };

    let reqs = load_and_validate_requirements(repo_root)?;
    let mut results = Vec::new();
    let mut all_pass = skipped_reason.is_none() && compose_ok;

    for c in &reqs.doc.cases {
        if !c.required_envs.contains(&EnvKind::Operations) {
            continue;
        }
        let leaf = c.test_id.rsplit('/').next().unwrap_or(&c.test_id);
        let symbol_present = test_symbol_present(repo_root, &c.test_id);

        let (status, actual_value, detail) = if let Some(reason) = &skipped_reason {
            (
                CaseStatus::Blocked,
                format!("{reason} (compose_ok={compose_ok}, amd64={has_amd64}, arm64={has_arm64})"),
                format!(
                    "case_id={}\ntest_id={}\nstatus=BLOCKED\nreason={reason}\n",
                    c.case_id, c.test_id
                ),
            )
        } else if leaf == "ops_native_amd64_arm64" && !is_arm64_host {
            let reason = format!(
                "single-arch {} host lacks native linux/arm64 hardware execution for ops_native_amd64_arm64 (amd64_digest={has_amd64}, arm64_digest={has_arm64})",
                env::consts::ARCH
            );
            (
                CaseStatus::Blocked,
                reason.clone(),
                format!(
                    "case_id={}\ntest_id={}\nstatus=BLOCKED\nreason={reason}\n",
                    c.case_id, c.test_id
                ),
            )
        } else if leaf == "qa_multiarch_release_digest_match" && (!has_amd64 || !has_arm64) {
            let reason = format!(
                "multi-arch image digest incomplete on host (linux/amd64={has_amd64}, linux/arm64={has_arm64}); cannot verify dual-arch manifest digest match"
            );
            (
                CaseStatus::Blocked,
                reason.clone(),
                format!(
                    "case_id={}\ntest_id={}\nstatus=BLOCKED\nreason={reason}\ndigest_log:\n{digest_log}\n",
                    c.case_id, c.test_id
                ),
            )
        } else if leaf == "qa_multiarch_release_digest_match"
            && has_amd64
            && has_arm64
            && !exec.failed_leaves.contains(leaf)
        {
            (
                CaseStatus::Pass,
                format!(
                    "verified multi-arch image digests on host (amd64={}, arm64={})",
                    meta.image_digests
                        .get("linux/amd64")
                        .map(String::as_str)
                        .unwrap_or(""),
                    meta.image_digests
                        .get("linux/arm64")
                        .map(String::as_str)
                        .unwrap_or("")
                ),
                format!(
                    "case_id={}\ntest_id={}\nstatus=PASS\n{digest_log}\n",
                    c.case_id, c.test_id
                ),
            )
        } else if exec.failed_leaves.contains(leaf)
            || (leaf == "qa_ci_gates_and_deliverables" && !compose_ok)
        {
            let matched = exec
                .evidence_by_leaf
                .get(leaf)
                .map(|v| v.join("\n"))
                .unwrap_or_default();
            (
                CaseStatus::Fail,
                format!(
                    "operations verification FAILED for `{}` (compose_ok={compose_ok})",
                    c.test_id
                ),
                format!(
                    "case_id={}\ntest_id={}\nstatus=FAIL\ncompose_ok={compose_ok}\nmatched:\n{matched}\n{compose_log}\n",
                    c.case_id, c.test_id
                ),
            )
        } else if exec.passed_leaves.contains(leaf) {
            let matched = exec
                .evidence_by_leaf
                .get(leaf)
                .map(|v| v.join("\n"))
                .unwrap_or_default();
            (
                CaseStatus::Pass,
                format!(
                    "operations check passed `{}` on {} host (compose_ok={compose_ok})",
                    c.test_id,
                    env::consts::ARCH
                ),
                format!(
                    "case_id={}\ntest_id={}\nstatus=PASS\ncompose_ok={compose_ok}\nmatched:\n{matched}\n",
                    c.case_id, c.test_id
                ),
            )
        } else if !symbol_present {
            (
                CaseStatus::Blocked,
                format!(
                    "operations acceptance test `{}` not yet implemented in tests/ (compose_ok={compose_ok})",
                    c.test_id
                ),
                format!(
                    "case_id={}\ntest_id={}\nstatus=BLOCKED\nreason=test_symbol_missing\n",
                    c.case_id, c.test_id
                ),
            )
        } else {
            (
                CaseStatus::Fail,
                format!(
                    "operations test `{}` (leaf `{leaf}`) did not pass in cargo test run",
                    c.test_id
                ),
                format!(
                    "case_id={}\ntest_id={}\nstatus=FAIL\nreason=did_not_pass\n",
                    c.case_id, c.test_id
                ),
            )
        };

        if !status.is_pass() {
            all_pass = false;
        }
        let evidence_path =
            write_redacted_evidence(&run_dir, &format!("{}-operations.log", c.case_id), &detail)?;
        let now = Utc::now();
        results.push(CaseResultRecord {
            case_id: c.case_id.clone(),
            requirement_id: c.requirement_id.clone(),
            required_env: EnvKind::Operations,
            status,
            actual_value: actual_value.clone(),
            evidence_path: evidence_path.clone(),
            retest_history: vec![RetestAttempt {
                attempt: 1,
                run_id: run_id.clone(),
                timestamp_utc: now,
                status,
                actual_value,
                evidence_path,
                git_commit: Some(meta.git_commit.clone()),
                cargo_lock_sha256: Some(meta.cargo_lock_sha256.clone()),
                pnpm_lock_sha256: Some(meta.pnpm_lock_sha256.clone()),
                notes: None,
            }],
            test_id: Some(c.test_id.clone()),
            defect_id: None,
        });
    }

    let exit_code = if all_pass { 0 } else { 1 };
    let finished_at_utc = Utc::now();
    let manifest = ManifestDoc {
        run_id: run_id.clone(),
        mode: VerifyMode::Operations,
        perf_mode: None,
        eligible_for_perf_release: None,
        requirements_sha256: meta.requirements_sha256.clone(),
        git_commit: meta.git_commit.clone(),
        cargo_lock_sha256: meta.cargo_lock_sha256.clone(),
        pnpm_lock_sha256: meta.pnpm_lock_sha256.clone(),
        image_digests: meta.image_digests.clone(),
        environment: meta.environment.clone(),
        tool_versions: meta.tool_versions.clone(),
        seed: cli.seed,
        started_at_utc,
        finished_at_utc,
        report_generated_at_utc: Some(finished_at_utc),
        command: command_str.to_string(),
        exit_code,
        cleanup_verified: false,
        open_defects: Vec::new(),
        sub_runs: Vec::new(),
    };
    let results_doc = ResultsDoc {
        run_id,
        mode: VerifyMode::Operations,
        git_commit: meta.git_commit,
        requirements_sha256: meta.requirements_sha256,
        results: results.clone(),
    };
    let notes = vec![format!(
        "Operations run on {}: compose_ok={compose_ok}, amd64_digest={has_amd64}, arm64_digest={has_arm64}",
        env::consts::ARCH
    )];
    let report = format_run_report(&manifest, &results, &notes);
    write_run_bundle(&run_dir, &manifest, &results_doc, &report)?;
    Ok(exit_code as u8)
}

struct BenchExecution {
    process_ok: bool,
    exit_code: Option<i32>,
    combined_log: String,
    parsed_report: Option<Value>,
}

fn extract_json_payload(stdout: &str) -> Option<Value> {
    let trimmed = stdout.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Ok(v) = serde_json::from_str::<Value>(trimmed) {
        return Some(v);
    }
    if let Some(start) = trimmed.find('{') {
        if let Some(end) = trimmed.rfind('}') {
            if end >= start {
                if let Ok(v) = serde_json::from_str::<Value>(&trimmed[start..=end]) {
                    return Some(v);
                }
            }
        }
    }
    None
}

fn build_cp_bench_args(
    run_id: &str,
    mode: PerfMode,
    seed: u64,
    bench_dir: &Path,
    target_pid: Option<&str>,
    target_process_name: Option<&str>,
) -> Vec<String> {
    let mut args = vec![
        "--mode".to_string(),
        mode.as_str().to_string(),
        "--seed".to_string(),
        seed.to_string(),
        "--run-id".to_string(),
        run_id.to_string(),
        "--artifacts-dir".to_string(),
        bench_dir.to_string_lossy().to_string(),
        "run".to_string(),
    ];
    if let Some(pid) = target_pid.map(str::trim).filter(|s| !s.is_empty()) {
        args.push("--target-pid".to_string());
        args.push(pid.to_string());
    }
    if let Some(name) = target_process_name.map(str::trim).filter(|s| !s.is_empty()) {
        args.push("--target-process-name".to_string());
        args.push(name.to_string());
    }
    args
}

fn is_bench_text_artifact(path: &Path) -> bool {
    path.extension()
        .and_then(|ext| ext.to_str())
        .is_some_and(|ext| {
            ext.eq_ignore_ascii_case("json")
                || ext.eq_ignore_ascii_case("log")
                || ext.eq_ignore_ascii_case("jsonl")
        })
}

fn sanitize_bench_dir(bench_dir: &Path) {
    let mut stack = vec![bench_dir.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let Ok(entries) = fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                stack.push(path);
            } else if path.is_file() && is_bench_text_artifact(&path) {
                if let Ok(bytes) = fs::read(&path) {
                    let content = String::from_utf8_lossy(&bytes);
                    let redacted = redact_secrets(&content);
                    if redacted != content {
                        let _ = fs::write(&path, redacted.as_bytes());
                    }
                }
            }
        }
    }
}

fn invoke_cp_bench(
    repo_root: &Path,
    run_dir: &Path,
    run_id: &str,
    mode: PerfMode,
    seed: u64,
) -> BenchExecution {
    let bench_dir = run_dir.join("evidence").join("bench");
    let _ = fs::create_dir_all(&bench_dir);
    let target_pid = env::var("CP_BENCH_TARGET_PID").ok();
    let target_process_name = env::var("CP_BENCH_TARGET_PROCESS_NAME").ok();
    let bench_args = build_cp_bench_args(
        run_id,
        mode,
        seed,
        &bench_dir,
        target_pid.as_deref(),
        target_process_name.as_deref(),
    );

    let output = if let Some(bin) = env::var("CP_BENCH_BIN")
        .ok()
        .filter(|s| !s.trim().is_empty())
    {
        Command::new(bin)
            .args(&bench_args)
            .current_dir(repo_root)
            .output()
    } else {
        Command::new("cargo")
            .args(["run", "--locked", "--quiet", "-p", "cp-bench", "--"])
            .args(&bench_args)
            .current_dir(repo_root)
            .output()
    };

    match output {
        Ok(out) => {
            sanitize_bench_dir(&bench_dir);
            let stdout = String::from_utf8_lossy(&out.stdout);
            let stderr = String::from_utf8_lossy(&out.stderr);
            let report_file = bench_dir.join("perf_report.json");
            let parsed_report = fs::read_to_string(&report_file)
                .ok()
                .and_then(|s| serde_json::from_str::<Value>(&s).ok())
                .or_else(|| extract_json_payload(&stdout));
            let combined_log = format!(
                "exit_code={:?}\n--- stdout ---\n{}\n--- stderr ---\n{}\n",
                out.status.code(),
                stdout,
                stderr
            );
            BenchExecution {
                process_ok: out.status.success(),
                exit_code: out.status.code(),
                combined_log,
                parsed_report,
            }
        }
        Err(e) => BenchExecution {
            process_ok: false,
            exit_code: None,
            combined_log: format!("failed to launch cp-bench: {e}\n"),
            parsed_report: None,
        },
    }
}

fn run_performance(
    repo_root: &Path,
    artifacts_dir: &Path,
    cli: &Cli,
    perf_mode: PerfMode,
    command_str: &str,
) -> Result<u8> {
    let started_at_utc = Utc::now();
    let meta = collect_candidate_metadata(repo_root, &format!("performance_{perf_mode}"))?;
    let run_id = cli
        .run_id
        .clone()
        .unwrap_or_else(|| default_run_id(&format!("perf-{perf_mode}"), &meta.git_commit));
    let run_dir = artifacts_dir.join(&run_id);

    let eligible_for_perf_release = matches!(perf_mode, PerfMode::Full);
    let bench = invoke_cp_bench(repo_root, &run_dir, &run_id, perf_mode, cli.seed);
    let log_evidence_path = write_redacted_evidence(&run_dir, "cp_bench.log", &bench.combined_log)?;

    let (metrics_evidence_path, overall_pass, metrics_summary) =
        if let Some(report_val) = &bench.parsed_report {
            let overall = report_val.get("overall_pass").and_then(Value::as_bool);
            let checks = report_val
                .get("checks")
                .and_then(Value::as_array)
                .map(|arr| {
                    let total = arr.len();
                    let passed = arr
                        .iter()
                        .filter(|c| c.get("passed").and_then(Value::as_bool) == Some(true))
                        .count();
                    format!("{passed}/{total} threshold checks passed")
                })
                .unwrap_or_else(|| "parsed JSON metrics".to_string());
            let metrics_json = serde_json::to_string_pretty(&serde_json::json!({
                "run_id": run_id,
                "perf_mode": perf_mode,
                "eligible_for_perf_release": eligible_for_perf_release,
                "process_exit_code": bench.exit_code,
                "report": report_val,
            }))?;
            let path = write_redacted_evidence(&run_dir, "perf_metrics.json", &metrics_json)?;
            (Some(path), overall, checks)
        } else {
            (None, None, "no JSON metrics report emitted".to_string())
        };

    let bench_ok = bench.process_ok && overall_pass.unwrap_or(true);
    let case_status = if bench_ok {
        CaseStatus::Pass
    } else if overall_pass == Some(false) {
        CaseStatus::Fail
    } else {
        CaseStatus::Blocked
    };
    let evidence_path = metrics_evidence_path.unwrap_or(log_evidence_path);
    let actual_value = if bench_ok {
        format!(
            "cp-bench --mode {perf_mode} completed ({metrics_summary}, eligible_for_perf_release={eligible_for_perf_release})"
        )
    } else {
        format!(
            "cp-bench --mode {perf_mode} did not pass ({metrics_summary}, exit_code={:?}, eligible_for_perf_release={eligible_for_perf_release})",
            bench.exit_code
        )
    };

    let reqs = load_and_validate_requirements(repo_root)?;
    let mut results = Vec::new();
    for c in &reqs.doc.cases {
        if !c.required_envs.contains(&EnvKind::Performance) {
            continue;
        }
        results.push(CaseResultRecord {
            case_id: c.case_id.clone(),
            requirement_id: c.requirement_id.clone(),
            required_env: EnvKind::Performance,
            status: case_status,
            actual_value: actual_value.clone(),
            evidence_path: evidence_path.clone(),
            retest_history: Vec::new(),
            test_id: Some(c.test_id.clone()),
            defect_id: None,
        });
    }

    let exit_code = if bench_ok { 0 } else { 1 };
    let finished_at_utc = Utc::now();
    let manifest = ManifestDoc {
        run_id: run_id.clone(),
        mode: VerifyMode::Performance,
        perf_mode: Some(perf_mode),
        eligible_for_perf_release: Some(eligible_for_perf_release),
        requirements_sha256: meta.requirements_sha256.clone(),
        git_commit: meta.git_commit.clone(),
        cargo_lock_sha256: meta.cargo_lock_sha256.clone(),
        pnpm_lock_sha256: meta.pnpm_lock_sha256.clone(),
        image_digests: meta.image_digests.clone(),
        environment: meta.environment.clone(),
        tool_versions: meta.tool_versions.clone(),
        seed: cli.seed,
        started_at_utc,
        finished_at_utc,
        report_generated_at_utc: Some(finished_at_utc),
        command: command_str.to_string(),
        exit_code,
        cleanup_verified: false,
        open_defects: Vec::new(),
        sub_runs: Vec::new(),
    };
    let results_doc = ResultsDoc {
        run_id,
        mode: VerifyMode::Performance,
        git_commit: meta.git_commit,
        requirements_sha256: meta.requirements_sha256,
        results: results.clone(),
    };
    let mut notes = vec![actual_value];
    if !eligible_for_perf_release {
        notes.push(
            "Smoke mode is explicitly marked eligible_for_perf_release=false and will be rejected by `cp-verify release`."
                .to_string(),
        );
    }
    let report = format_run_report(&manifest, &results, &notes);
    write_run_bundle(&run_dir, &manifest, &results_doc, &report)?;
    Ok(exit_code as u8)
}

fn run_cleanup(
    repo_root: &Path,
    artifacts_dir: &Path,
    cli: &Cli,
    target_run_id: Option<&str>,
    command_str: &str,
) -> Result<u8> {
    let started_at_utc = Utc::now();
    let meta = collect_candidate_metadata(repo_root, "cleanup_recovery")?;
    let run_id = cli
        .run_id
        .clone()
        .unwrap_or_else(|| default_run_id("cleanup", &meta.git_commit));
    let run_dir = artifacts_dir.join(&run_id);

    let mut manifest_paths = Vec::new();
    if let Some(target) = target_run_id {
        let p = artifacts_dir.join(target).join("live_manifest.json");
        if p.is_file() {
            manifest_paths.push(p);
        } else {
            anyhow::bail!("target live_manifest.json not found: {}", p.display());
        }
    } else {
        manifest_paths = find_pending_live_manifests(artifacts_dir);
    }

    let mut outcomes: Vec<CleanupOutcome> = Vec::new();
    let mut all_ok = true;
    let live_creds = LiveAwsCredentials::from_env();
    let mut aws_cleanup_log = Vec::new();
    for path in &manifest_paths {
        let bytes = fs::read(path).with_context(|| format!("reading {}", path.display()))?;
        let mut lm: LiveManifest = serde_json::from_slice(&bytes)
            .with_context(|| format!("parsing {}", path.display()))?;
        if let Some(ref creds) = live_creds {
            // Check ambiguity without mutating before issuing any live AWS delete calls
            let mut probe_lm = lm.clone();
            let probe = process_live_manifest_cleanup(&mut probe_lm, path);
            if probe.ambiguous_resources.is_empty() {
                match cleanup_live_aws_resources_blocking(&mut lm, creds) {
                    Ok(actions) => aws_cleanup_log.extend(actions),
                    Err(err) => {
                        all_ok = false;
                        aws_cleanup_log
                            .push(format!("live AWS cleanup error for {}: {err}", lm.run_id));
                    }
                }
            }
        }
        let outcome = process_live_manifest_cleanup(&mut lm, path);
        if !outcome.success {
            all_ok = false;
        }
        fs::write(path, format!("{}\n", serde_json::to_string_pretty(&lm)?))
            .with_context(|| format!("updating {}", path.display()))?;
        outcomes.push(outcome);
    }
    if !aws_cleanup_log.is_empty() {
        let _ = write_redacted_evidence(
            &run_dir,
            "aws_cleanup_actions.log",
            &aws_cleanup_log.join("\n"),
        );
    }

    let evidence_json = serde_json::to_string_pretty(&outcomes)?;
    let _evidence_path = write_redacted_evidence(&run_dir, "cleanup_diff.json", &evidence_json)?;

    let exit_code = if all_ok { 0 } else { 1 };
    let finished_at_utc = Utc::now();
    let manifest = ManifestDoc {
        run_id: run_id.clone(),
        mode: VerifyMode::Cleanup,
        perf_mode: None,
        eligible_for_perf_release: None,
        requirements_sha256: meta.requirements_sha256.clone(),
        git_commit: meta.git_commit.clone(),
        cargo_lock_sha256: meta.cargo_lock_sha256.clone(),
        pnpm_lock_sha256: meta.pnpm_lock_sha256.clone(),
        image_digests: meta.image_digests.clone(),
        environment: meta.environment.clone(),
        tool_versions: meta.tool_versions.clone(),
        seed: cli.seed,
        started_at_utc,
        finished_at_utc,
        report_generated_at_utc: Some(finished_at_utc),
        command: command_str.to_string(),
        exit_code,
        cleanup_verified: all_ok,
        open_defects: Vec::new(),
        sub_runs: Vec::new(),
    };
    let results_doc = ResultsDoc {
        run_id,
        mode: VerifyMode::Cleanup,
        git_commit: meta.git_commit,
        requirements_sha256: meta.requirements_sha256,
        results: Vec::new(),
    };
    let notes = vec![format!(
        "Processed {} live_manifest.json file(s); cleanup_verified={all_ok}",
        outcomes.len()
    )];
    let report = format_run_report(&manifest, &[], &notes);
    write_run_bundle(&run_dir, &manifest, &results_doc, &report)?;
    Ok(exit_code as u8)
}

fn format_release_report(manifest: &ManifestDoc, validation: &ReleaseValidationReport) -> String {
    let mut out = String::new();
    out.push_str("# CloudPilot Release Acceptance Report (`release`)\n\n");
    out.push_str(&format!("- **Release Run ID**: `{}`\n", manifest.run_id));
    out.push_str(&format!(
        "- **Candidate Commit**: `{}`\n",
        validation.candidate_commit
    ));
    out.push_str(&format!(
        "- **Requirements SHA-256**: `{}`\n",
        validation.requirements_sha256
    ));
    out.push_str(&format!(
        "- **Cargo.lock SHA-256**: `{}`\n",
        validation.cargo_lock_sha256
    ));
    out.push_str(&format!(
        "- **pnpm-lock.yaml SHA-256**: `{}`\n",
        validation.pnpm_lock_sha256
    ));
    out.push_str(&format!(
        "- **Image Digests**: `{:?}`\n",
        validation.image_digests
    ));
    out.push_str(&format!(
        "- **Cleanup Verified**: `{}`\n",
        validation.cleanup_verified
    ));
    out.push_str(&format!(
        "- **Overall**: `{}/{}` (`{}`)\n\n",
        validation.overall_numerator,
        validation.overall_denominator,
        if validation.passed { "PASS" } else { "FAIL" }
    ));

    out.push_str("## Per-Requirement Coverage (27 Groups)\n\n");
    out.push_str("| Requirement ID | Numerator | Denominator | Status |\n");
    out.push_str("| --- | ---: | ---: | --- |\n");
    for g in &validation.per_requirement {
        out.push_str(&format!(
            "| `{}` | {} | {} | {} |\n",
            g.requirement_id,
            g.numerator,
            g.denominator,
            if g.passed { "PASS" } else { "FAIL" }
        ));
    }
    out.push('\n');

    if !validation.errors.is_empty() {
        out.push_str("## Integrity & Gate Errors\n\n");
        for e in &validation.errors {
            out.push_str(&format!("- {e}\n"));
        }
        out.push('\n');
    }

    if !validation.non_passing_cases.is_empty() {
        out.push_str("## Non-Passing Cases\n\n");
        for c in &validation.non_passing_cases {
            out.push_str(&format!("- {c}\n"));
        }
    }

    out
}

fn run_release(
    repo_root: &Path,
    artifacts_dir: &Path,
    cli: &Cli,
    candidate_commit: Option<&str>,
    max_report_age_hours: u64,
    runs: &[PathBuf],
    command_str: &str,
) -> Result<u8> {
    let started_at_utc = Utc::now();
    let meta = collect_candidate_metadata(repo_root, "release_gate")?;
    let mut opts =
        ReleaseValidationOptions::for_repo(repo_root.to_path_buf(), artifacts_dir.to_path_buf());
    opts.candidate_commit = candidate_commit.map(ToString::to_string);
    opts.max_report_age_hours = max_report_age_hours;
    opts.run_dirs = runs.to_vec();

    let validation = validate_release(&opts);
    let run_id = cli
        .run_id
        .clone()
        .unwrap_or_else(|| default_run_id("release", &validation.candidate_commit));
    let run_dir = artifacts_dir.join(&run_id);

    let audit_json = serde_json::to_string_pretty(&validation)?;
    let _evidence_path = write_redacted_evidence(&run_dir, "release_audit.json", &audit_json)?;

    let exit_code = if validation.passed { 0 } else { 1 };
    let finished_at_utc = Utc::now();
    let manifest = ManifestDoc {
        run_id: run_id.clone(),
        mode: VerifyMode::Release,
        perf_mode: None,
        eligible_for_perf_release: None,
        requirements_sha256: if validation.requirements_sha256.is_empty() {
            meta.requirements_sha256.clone()
        } else {
            validation.requirements_sha256.clone()
        },
        git_commit: validation.candidate_commit.clone(),
        cargo_lock_sha256: validation.cargo_lock_sha256.clone(),
        pnpm_lock_sha256: validation.pnpm_lock_sha256.clone(),
        image_digests: validation.image_digests.clone(),
        environment: meta.environment,
        tool_versions: meta.tool_versions,
        seed: cli.seed,
        started_at_utc,
        finished_at_utc,
        report_generated_at_utc: Some(finished_at_utc),
        command: command_str.to_string(),
        exit_code,
        cleanup_verified: validation.cleanup_verified,
        open_defects: validation.errors.clone(),
        sub_runs: validation.evaluated_runs.clone(),
    };
    let results_doc = ResultsDoc {
        run_id,
        mode: VerifyMode::Release,
        git_commit: validation.candidate_commit.clone(),
        requirements_sha256: manifest.requirements_sha256.clone(),
        results: Vec::new(),
    };
    let report = format_release_report(&manifest, &validation);
    write_run_bundle(&run_dir, &manifest, &results_doc, &report)?;

    if !validation.passed {
        for err in &validation.errors {
            eprintln!("release gate error: {err}");
        }
    }
    Ok(exit_code as u8)
}

#[cfg(test)]
mod tests {
    use super::*;

    struct TempDirGuard(PathBuf);
    impl TempDirGuard {
        fn new(prefix: &str) -> Self {
            let p = env::temp_dir().join(format!(
                "{prefix}_{}_{}",
                std::process::id(),
                Utc::now().timestamp_nanos_opt().unwrap_or(0)
            ));
            fs::create_dir_all(&p).unwrap();
            Self(p)
        }
    }
    impl Drop for TempDirGuard {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn test_symbol_present_matches_path_full_and_leaf() {
        let tmp = TempDirGuard::new("cp_sym_test");
        let root = &tmp.0;
        fs::create_dir_all(root.join("tests/acceptance/E11")).unwrap();
        fs::write(
            root.join("tests/acceptance/E11/mod.rs"),
            "#[test]\nfn qa_env_isolation_and_fixtures() {}\n#[tokio::test]\nasync fn async_leaf_case() {}\n",
        )
        .unwrap();
        fs::write(root.join("tests/direct_file_case.rs"), "// file").unwrap();

        assert!(test_symbol_present(
            root,
            "tests/acceptance/E11/qa_env_isolation_and_fixtures"
        ));
        assert!(test_symbol_present(
            root,
            "tests/acceptance/E11/async_leaf_case"
        ));
        assert!(test_symbol_present(root, "qa_env_isolation_and_fixtures"));
        assert!(test_symbol_present(root, "tests/direct_file_case"));
        assert!(!test_symbol_present(
            root,
            "tests/acceptance/E11/nonexistent_case"
        ));
    }

    #[test]
    fn parse_cargo_test_stdout_extracts_pass_fail_ignored_leaves() {
        let stdout = "\
running 3 tests
test qa_env_fixtures::qa_env_isolation_and_fixtures ... ok
test qa_bad_case ... FAILED
test qa_skip_case ... ignored

test result: FAILED. 1 passed; 1 failed; 1 ignored; 0 measured; 0 filtered out; finished in 0.01s
";
        let mut passed = BTreeSet::new();
        let mut failed = BTreeSet::new();
        let mut ignored = BTreeSet::new();
        let mut ev = BTreeMap::new();

        parse_cargo_test_stdout(stdout, &mut passed, &mut failed, &mut ignored, &mut ev);

        assert!(passed.contains("qa_env_isolation_and_fixtures"));
        assert!(failed.contains("qa_bad_case"));
        assert!(ignored.contains("qa_skip_case"));
        assert_eq!(ev["qa_env_isolation_and_fixtures"].len(), 1);
    }

    #[test]
    fn extract_json_payload_handles_leading_noise() {
        let out = "warning: banner\n{\n  \"overall_pass\": true,\n  \"checks\": []\n}\n";
        let parsed = extract_json_payload(out).expect("should parse trailing json");
        assert_eq!(parsed["overall_pass"], true);
    }

    #[test]
    fn build_cp_bench_args_forwards_optional_target_env_flags() {
        let bench_dir = Path::new("/tmp/bench");
        let default_args =
            build_cp_bench_args("run-1", PerfMode::Smoke, 42, bench_dir, None, Some("  "));
        assert_eq!(
            default_args.last().map(String::as_str),
            Some("run"),
            "default args must end at `run` when optional env vars are unset/blank"
        );
        assert!(!default_args
            .iter()
            .any(|a| a == "--target-pid" || a == "--target-process-name"));

        let targeted_args = build_cp_bench_args(
            "run-2",
            PerfMode::Full,
            42,
            bench_dir,
            Some(" 4242 "),
            Some(" cloudpilot-server "),
        );
        let run_idx = targeted_args
            .iter()
            .position(|a| a == "run")
            .expect("args should contain `run`");
        assert_eq!(
            &targeted_args[run_idx..],
            &[
                "run",
                "--target-pid",
                "4242",
                "--target-process-name",
                "cloudpilot-server"
            ]
        );
    }

    #[cfg(unix)]
    #[test]
    fn invoke_cp_bench_sanitizes_manifest_tokens_for_verify_dir_redacted() {
        use crate::redact::verify_dir_redacted;
        use std::os::unix::fs::PermissionsExt;
        use std::sync::{Mutex, OnceLock};

        static ENV_LOCK: OnceLock<Mutex<()>> = OnceLock::new();
        let _lock = ENV_LOCK.get_or_init(|| Mutex::new(())).lock().unwrap();

        struct EnvGuard(Vec<(&'static str, Option<String>)>);
        impl EnvGuard {
            fn set(pairs: &[(&'static str, &str)]) -> Self {
                let prev = pairs
                    .iter()
                    .map(|(k, _)| (*k, env::var(k).ok()))
                    .collect::<Vec<_>>();
                for (k, v) in pairs {
                    env::set_var(k, v);
                }
                Self(prev)
            }
        }
        impl Drop for EnvGuard {
            fn drop(&mut self) {
                for (k, v) in &self.0 {
                    match v {
                        Some(val) => env::set_var(k, val),
                        None => env::remove_var(k),
                    }
                }
            }
        }

        let tmp = TempDirGuard::new("cp_bench_redact_test");
        let root = &tmp.0;
        let run_dir = root.join("run-1");
        let script = root.join("mock-cp-bench.sh");
        fs::write(
            &script,
            r#"#!/usr/bin/env sh
set -eu
artifacts_dir=""
prev=""
for arg in "$@"; do
  if [ "$prev" = "--artifacts-dir" ]; then
    artifacts_dir="$arg"
  fi
  prev="$arg"
done
printf '%s\n' "$@" > "$artifacts_dir/args.txt"
cat << 'JSON' > "$artifacts_dir/manifest.json"
{
  "run_id": "perf-smoke-test",
  "users": [
    {
      "username": "bench-admin",
      "api_token": "cp_tok_v1_deadbeef0123456789abcdef",
      "api_token_prefix": "cp_tok_v1_deadbe",
      "session_token": "cp_sess_0123456789abcdef0123456789",
      "csrf_token": "cp_csrf_0123456789abcdef0123456789abcdef"
    }
  ]
}
JSON
cat << 'JSON' > "$artifacts_dir/perf_report.json"
{
  "run_id": "perf-smoke-test",
  "mode": "smoke",
  "overall_pass": true,
  "checks": []
}
JSON
"#,
        )
        .unwrap();
        fs::set_permissions(&script, fs::Permissions::from_mode(0o755)).unwrap();

        let _env = EnvGuard::set(&[
            ("CP_BENCH_BIN", script.to_str().unwrap()),
            ("CP_BENCH_TARGET_PID", "12345"),
            ("CP_BENCH_TARGET_PROCESS_NAME", "cp-server"),
        ]);

        let exec = invoke_cp_bench(
            root,
            &run_dir,
            "perf-smoke-test",
            PerfMode::Smoke,
            20_261_231,
        );
        assert!(
            exec.process_ok,
            "mock cp-bench should succeed: {}",
            exec.combined_log
        );
        assert_eq!(
            exec.parsed_report
                .as_ref()
                .and_then(|v| v["overall_pass"].as_bool()),
            Some(true)
        );

        let recorded_args = fs::read_to_string(run_dir.join("evidence/bench/args.txt")).unwrap();
        let arg_lines: Vec<&str> = recorded_args.lines().collect();
        let run_idx = arg_lines
            .iter()
            .position(|&l| l == "run")
            .expect("run arg present");
        assert_eq!(
            &arg_lines[run_idx..],
            &[
                "run",
                "--target-pid",
                "12345",
                "--target-process-name",
                "cp-server"
            ]
        );

        let sanitized_manifest =
            fs::read_to_string(run_dir.join("evidence/bench/manifest.json")).unwrap();
        assert!(!sanitized_manifest.contains("cp_tok_v1_deadbeef0123456789abcdef"));
        assert!(!sanitized_manifest.contains("cp_sess_0123456789abcdef0123456789"));
        assert!(!sanitized_manifest.contains("cp_csrf_0123456789abcdef0123456789abcdef"));
        let manifest_json: Value = serde_json::from_str(&sanitized_manifest).unwrap();
        assert_eq!(manifest_json["users"][0]["api_token"], "[REDACTED]");
        assert_eq!(manifest_json["users"][0]["session_token"], "[REDACTED]");
        assert_eq!(manifest_json["users"][0]["csrf_token"], "[REDACTED]");

        verify_dir_redacted(&run_dir.join("evidence"))
            .expect("evidence directory should pass verify_dir_redacted after sanitization");

        // Confirm unredacted CSRF tokens leaked elsewhere in evidence/ are rejected.
        let csrf_leak_path = run_dir.join("evidence/leaked_csrf.json");
        fs::write(
            &csrf_leak_path,
            "{\"csrf_token\": \"cp_csrf_0123456789abcdef0123456789abcdef\"}\n",
        )
        .unwrap();
        assert!(verify_dir_redacted(&run_dir.join("evidence")).is_err());
        fs::remove_file(&csrf_leak_path).unwrap();

        // Confirm real unredacted secret leaks elsewhere in evidence/ are still caught.
        fs::write(
            run_dir.join("evidence/leaked.txt"),
            "aws_secret_access_key=\"wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY\"\n",
        )
        .unwrap();
        assert!(verify_dir_redacted(&run_dir.join("evidence")).is_err());
    }
}
