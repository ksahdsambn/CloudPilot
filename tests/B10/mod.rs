//! Stage B task B10 integration & negative gate test suite (`QA-01`).

use chrono::{DateTime, Duration, Utc};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::OnceLock;
use tempfile::TempDir;

const EXPECTED_REQ_SHA256: &str =
    "11e6d6b7408c42738c00155713e4b6215e6cd71e0bc9a067ba3ade050f5a25a8";

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("tests/ parent should be repo root")
        .to_path_buf()
}

fn cp_verify_bin() -> &'static PathBuf {
    static BIN: OnceLock<PathBuf> = OnceLock::new();
    BIN.get_or_init(|| {
        let output = Command::new("cargo")
            .args([
                "build",
                "--locked",
                "--message-format=json",
                "-p",
                "cp-acceptance-runner",
                "--bin",
                "cp-verify",
            ])
            .current_dir(repo_root())
            .output()
            .expect("failed to build cp-verify");
        assert!(
            output.status.success(),
            "cargo build cp-verify failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        let stdout = String::from_utf8_lossy(&output.stdout);
        for line in stdout.lines() {
            if let Ok(v) = serde_json::from_str::<Value>(line) {
                if v.get("reason").and_then(Value::as_str) == Some("compiler-artifact")
                    && v.pointer("/target/name").and_then(Value::as_str) == Some("cp-verify")
                {
                    if let Some(exe) = v.get("executable").and_then(Value::as_str) {
                        return PathBuf::from(exe);
                    }
                }
            }
        }
        panic!("could not locate compiled cp-verify executable in cargo build output");
    })
}

fn run_cp_verify(args: &[&str]) -> Output {
    Command::new(cp_verify_bin())
        .args(args)
        .current_dir(repo_root())
        .output()
        .expect("failed to execute cp-verify")
}

#[derive(Clone)]
struct RepoMeta {
    git_commit: String,
    cargo_lock_sha256: String,
    pnpm_lock_sha256: String,
    requirements_sha256: String,
}

fn current_repo_meta() -> RepoMeta {
    static META: OnceLock<RepoMeta> = OnceLock::new();
    META.get_or_init(|| {
        let tmp = TempDir::new().expect("tempdir");
        let out = run_cp_verify(&[
            "--repo-root",
            repo_root().to_str().unwrap(),
            "--artifacts-dir",
            tmp.path().to_str().unwrap(),
            "--run-id",
            "meta-probe",
            "cleanup",
        ]);
        assert!(
            out.status.success(),
            "cleanup meta probe failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let manifest: Value = serde_json::from_slice(
            &fs::read(tmp.path().join("meta-probe").join("manifest.json")).unwrap(),
        )
        .unwrap();
        RepoMeta {
            git_commit: manifest["git_commit"].as_str().unwrap().to_string(),
            cargo_lock_sha256: manifest["cargo_lock_sha256"].as_str().unwrap().to_string(),
            pnpm_lock_sha256: manifest["pnpm_lock_sha256"].as_str().unwrap().to_string(),
            requirements_sha256: manifest["requirements_sha256"]
                .as_str()
                .unwrap()
                .to_string(),
        }
    })
    .clone()
}

fn load_requirements_cases() -> Vec<Value> {
    let raw = fs::read(repo_root().join("acceptance").join("requirements.json")).unwrap();
    let doc: Value = serde_json::from_slice(&raw).unwrap();
    doc["cases"].as_array().unwrap().clone()
}

struct SyntheticRunSpec<'a> {
    run_id: &'a str,
    mode: &'a str,
    perf_mode: Option<&'a str>,
    eligible_for_perf_release: Option<bool>,
    finished_at: DateTime<Utc>,
    exit_code: i32,
    cleanup_verified: bool,
    cases_for_env: Vec<(&'a str, &'a str, &'a str)>,
}

fn write_synthetic_run(
    artifacts_dir: &Path,
    meta: &RepoMeta,
    spec: SyntheticRunSpec<'_>,
) -> PathBuf {
    let SyntheticRunSpec {
        run_id,
        mode,
        perf_mode,
        eligible_for_perf_release,
        finished_at,
        exit_code,
        cleanup_verified,
        cases_for_env,
    } = spec;
    let run_dir = artifacts_dir.join(run_id);
    let evidence_dir = run_dir.join("evidence");
    fs::create_dir_all(&evidence_dir).unwrap();

    let started_at = finished_at - Duration::seconds(30);
    let mut results = Vec::new();
    for (case_id, req_id, env) in cases_for_env {
        let ev_name = format!("{case_id}-{env}.log");
        let ev_rel = format!("evidence/{ev_name}");
        fs::write(
            evidence_dir.join(&ev_name),
            format!(
                "case_id={case_id}\nenv={env}\nstatus=PASS\nAuthorization: Bearer [REDACTED]\n"
            ),
        )
        .unwrap();
        results.push(json!({
            "case_id": case_id,
            "requirement_id": req_id,
            "required_env": env,
            "status": "PASS",
            "actual_value": "verified pass",
            "evidence_path": ev_rel,
            "retest_history": [{
                "attempt": 1,
                "run_id": run_id,
                "timestamp_utc": finished_at.to_rfc3339(),
                "status": "PASS",
                "actual_value": "verified pass",
                "evidence_path": format!("evidence/{ev_name}"),
                "git_commit": meta.git_commit,
                "cargo_lock_sha256": meta.cargo_lock_sha256,
                "pnpm_lock_sha256": meta.pnpm_lock_sha256
            }]
        }));
    }

    if mode == "cleanup" {
        fs::write(
            evidence_dir.join("cleanup_diff.json"),
            "{\"remaining_billable_count\":0,\"ambiguous_resources\":[]}\n",
        )
        .unwrap();
    }

    let mut image_digests = BTreeMap::new();
    image_digests.insert(
        "linux/amd64",
        "sha256:1111111111111111111111111111111111111111111111111111111111111111",
    );
    image_digests.insert(
        "linux/arm64",
        "sha256:2222222222222222222222222222222222222222222222222222222222222222",
    );

    let mut manifest = json!({
        "run_id": run_id,
        "mode": mode,
        "requirements_sha256": meta.requirements_sha256,
        "git_commit": meta.git_commit,
        "cargo_lock_sha256": meta.cargo_lock_sha256,
        "pnpm_lock_sha256": meta.pnpm_lock_sha256,
        "image_digests": image_digests,
        "environment": {
            "os": "linux",
            "arch": "x86_64",
            "hostname": "ci-runner",
            "isolated": true,
            "target_scope": mode
        },
        "tool_versions": {
            "rustc": "rustc 1.100.1",
            "cargo": "cargo 1.100.1"
        },
        "seed": 20261231,
        "started_at_utc": started_at.to_rfc3339(),
        "finished_at_utc": finished_at.to_rfc3339(),
        "report_generated_at_utc": finished_at.to_rfc3339(),
        "command": format!("./scripts/verify {mode}"),
        "exit_code": exit_code,
        "cleanup_verified": cleanup_verified,
        "open_defects": []
    });
    if let Some(pm) = perf_mode {
        manifest["perf_mode"] = json!(pm);
    }
    if let Some(el) = eligible_for_perf_release {
        manifest["eligible_for_perf_release"] = json!(el);
    }

    let results_doc = json!({
        "run_id": run_id,
        "mode": mode,
        "git_commit": meta.git_commit,
        "requirements_sha256": meta.requirements_sha256,
        "results": results
    });

    let report_md = format!(
        "# Report\n\n- Run ID: `{run_id}`\n- Git Commit: `{}`\n- Mode: `{mode}`\n",
        meta.git_commit
    );

    fs::write(
        run_dir.join("manifest.json"),
        serde_json::to_string_pretty(&manifest).unwrap(),
    )
    .unwrap();
    fs::write(
        run_dir.join("results.json"),
        serde_json::to_string_pretty(&results_doc).unwrap(),
    )
    .unwrap();
    fs::write(run_dir.join("report.md"), report_md).unwrap();
    run_dir
}

fn build_valid_full_artifacts(artifacts_dir: &Path, meta: &RepoMeta) {
    let cases = load_requirements_cases();
    let now = Utc::now();

    let mut local_cases = Vec::new();
    let mut live_cases = Vec::new();
    let mut ops_cases = Vec::new();
    let mut perf_cases = Vec::new();

    for c in &cases {
        let cid = c["case_id"].as_str().unwrap().to_string();
        let rid = c["requirement_id"].as_str().unwrap().to_string();
        for env_val in c["required_envs"].as_array().unwrap() {
            let env = env_val.as_str().unwrap().to_string();
            match env.as_str() {
                "local" => local_cases.push((cid.clone(), rid.clone(), env)),
                "live" => live_cases.push((cid.clone(), rid.clone(), env)),
                "operations" => ops_cases.push((cid.clone(), rid.clone(), env)),
                "performance" => perf_cases.push((cid.clone(), rid.clone(), env)),
                other => panic!("unexpected env: {other}"),
            }
        }
    }

    fn as_refs(v: &[(String, String, String)]) -> Vec<(&str, &str, &str)> {
        v.iter()
            .map(|(a, b, c)| (a.as_str(), b.as_str(), c.as_str()))
            .collect()
    }

    write_synthetic_run(
        artifacts_dir,
        meta,
        SyntheticRunSpec {
            run_id: "run-local",
            mode: "local",
            perf_mode: None,
            eligible_for_perf_release: None,
            finished_at: now - Duration::seconds(10),
            exit_code: 0,
            cleanup_verified: false,
            cases_for_env: as_refs(&local_cases),
        },
    );
    write_synthetic_run(
        artifacts_dir,
        meta,
        SyntheticRunSpec {
            run_id: "run-live",
            mode: "live",
            perf_mode: None,
            eligible_for_perf_release: None,
            finished_at: now - Duration::seconds(8),
            exit_code: 0,
            cleanup_verified: false,
            cases_for_env: as_refs(&live_cases),
        },
    );
    write_synthetic_run(
        artifacts_dir,
        meta,
        SyntheticRunSpec {
            run_id: "run-operations",
            mode: "operations",
            perf_mode: None,
            eligible_for_perf_release: None,
            finished_at: now - Duration::seconds(6),
            exit_code: 0,
            cleanup_verified: false,
            cases_for_env: as_refs(&ops_cases),
        },
    );
    write_synthetic_run(
        artifacts_dir,
        meta,
        SyntheticRunSpec {
            run_id: "run-performance",
            mode: "performance",
            perf_mode: Some("full"),
            eligible_for_perf_release: Some(true),
            finished_at: now - Duration::seconds(4),
            exit_code: 0,
            cleanup_verified: false,
            cases_for_env: as_refs(&perf_cases),
        },
    );
    write_synthetic_run(
        artifacts_dir,
        meta,
        SyntheticRunSpec {
            run_id: "run-cleanup",
            mode: "cleanup",
            perf_mode: None,
            eligible_for_perf_release: None,
            finished_at: now - Duration::seconds(2),
            exit_code: 0,
            cleanup_verified: true,
            cases_for_env: Vec::new(),
        },
    );
}

fn run_release_against(repo: &Path, artifacts_dir: &Path, run_id: &str) -> Output {
    run_cp_verify(&[
        "--repo-root",
        repo.to_str().unwrap(),
        "--artifacts-dir",
        artifacts_dir.to_str().unwrap(),
        "--run-id",
        run_id,
        "release",
    ])
}

#[test]
fn b10_contract_stub_compiles() {
    let req_id = cp_core::RequestId::new();
    assert!(req_id.0.starts_with("req_"));
}

#[test]
fn verify_script_has_lf_and_executable_mode() {
    let script = repo_root().join("scripts").join("verify");
    assert!(script.is_file(), "scripts/verify must exist");

    let bytes = fs::read(&script).unwrap();
    assert!(
        !bytes.contains(&b'\r'),
        "scripts/verify must use LF line endings only"
    );
    let text = String::from_utf8(bytes).unwrap();
    assert!(text.starts_with("#!/usr/bin/env bash\n"));

    let mode = fs::metadata(&script).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o755, "verify script must have mode 0755");
}

#[test]
fn verify_script_dispatches_to_cp_verify() {
    let tmp = TempDir::new().unwrap();
    let script = repo_root().join("scripts").join("verify");
    let out = Command::new(&script)
        .env("CP_REPO_ROOT", repo_root())
        .env("CP_VERIFY_BIN", cp_verify_bin())
        .args([
            "--artifacts-dir",
            tmp.path().to_str().unwrap(),
            "--run-id",
            "script-dispatch",
            "cleanup",
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "verify script cleanup failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(tmp
        .path()
        .join("script-dispatch")
        .join("manifest.json")
        .is_file());
}

#[test]
fn subcommands_refuse_empty_or_pending_pass_and_write_artifacts() {
    let tmp = TempDir::new().unwrap();
    let repo = repo_root();

    for (run_id, args) in [
        ("sub-local", vec!["local"]),
        ("sub-live", vec!["live"]),
        ("sub-ops", vec!["operations"]),
        ("sub-perf-full", vec!["performance", "--mode", "full"]),
        ("sub-perf-smoke", vec!["performance", "--mode", "smoke"]),
    ] {
        let mut full_args = vec![
            "--repo-root",
            repo.to_str().unwrap(),
            "--artifacts-dir",
            tmp.path().to_str().unwrap(),
            "--run-id",
            run_id,
        ];
        full_args.extend(args);
        let out = run_cp_verify(&full_args);
        assert!(
            !out.status.success(),
            "subcommand {run_id} must exit non-zero while Stage E/F/B11 is unimplemented"
        );

        let dir = tmp.path().join(run_id);
        assert!(dir.join("manifest.json").is_file());
        assert!(dir.join("results.json").is_file());
        assert!(dir.join("report.md").is_file());
        assert!(dir.join("evidence").is_dir());

        let manifest: Value =
            serde_json::from_slice(&fs::read(dir.join("manifest.json")).unwrap()).unwrap();
        assert_eq!(manifest["requirements_sha256"], EXPECTED_REQ_SHA256);
        assert!(!manifest["git_commit"].as_str().unwrap().is_empty());
        assert!(!manifest["cargo_lock_sha256"].as_str().unwrap().is_empty());
        assert!(!manifest["pnpm_lock_sha256"].as_str().unwrap().is_empty());

        if run_id == "sub-perf-smoke" {
            assert_eq!(manifest["perf_mode"], "smoke");
            assert_eq!(manifest["eligible_for_perf_release"], false);
        } else if run_id == "sub-perf-full" {
            assert_eq!(manifest["perf_mode"], "full");
            assert_eq!(manifest["eligible_for_perf_release"], true);
        }
        if run_id == "sub-live" {
            let lm: Value =
                serde_json::from_slice(&fs::read(dir.join("live_manifest.json")).unwrap()).unwrap();
            assert_eq!(lm["state"], "preflight_blocked");
        }
    }
}

#[test]
fn cleanup_recovers_crashed_live_manifest_and_halts_on_ambiguity() {
    let tmp = TempDir::new().unwrap();
    let crashed_dir = tmp.path().join("crashed-live");
    fs::create_dir_all(&crashed_dir).unwrap();
    fs::write(
        crashed_dir.join("live_manifest.json"),
        serde_json::to_string_pretty(&json!({
            "run_id": "crashed-live",
            "started_at_utc": Utc::now().to_rfc3339(),
            "git_commit": "f1ae826db21748afdf865e9c8530747b3d52ab04",
            "account_allowlist": ["111122223333"],
            "allowed_regions": ["us-east-1"],
            "budget_cap_cents": 500,
            "estimated_spent_cents": 50,
            "run_tag_prefix": "cloudpilot:run-id=crashed-live",
            "state": "active",
            "resources": [{
                "resource_id": "i-test-1",
                "resource_kind": "lightsail_instance",
                "arn": "arn:aws:lightsail:us-east-1:111122223333:Instance/i-test-1",
                "region": "us-east-1",
                "account_id": "111122223333",
                "run_tag": "cloudpilot:run-id=crashed-live",
                "estimated_cost_cents": 50,
                "cleanup_state": "pending"
            }],
            "delayed_billing_recheck": "",
            "preflight_errors": []
        }))
        .unwrap(),
    )
    .unwrap();

    let out = run_cp_verify(&[
        "--repo-root",
        repo_root().to_str().unwrap(),
        "--artifacts-dir",
        tmp.path().to_str().unwrap(),
        "--run-id",
        "cleanup-1",
        "cleanup",
    ]);
    assert!(
        out.status.success(),
        "cleanup crash recovery failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let updated: Value =
        serde_json::from_slice(&fs::read(crashed_dir.join("live_manifest.json")).unwrap()).unwrap();
    assert_eq!(updated["state"], "cleaned");
    assert_eq!(updated["resources"][0]["cleanup_state"], "cleaned");

    // Now test ambiguity halt
    let ambig_dir = tmp.path().join("ambig-live");
    fs::create_dir_all(&ambig_dir).unwrap();
    fs::write(
        ambig_dir.join("live_manifest.json"),
        serde_json::to_string_pretty(&json!({
            "run_id": "ambig-live",
            "started_at_utc": Utc::now().to_rfc3339(),
            "git_commit": "f1ae826db21748afdf865e9c8530747b3d52ab04",
            "account_allowlist": ["111122223333"],
            "allowed_regions": ["us-east-1"],
            "budget_cap_cents": 500,
            "estimated_spent_cents": 50,
            "run_tag_prefix": "cloudpilot:run-id=ambig-live",
            "state": "active",
            "resources": [{
                "resource_id": "i-foreign-prod",
                "resource_kind": "lightsail_instance",
                "arn": null,
                "region": "us-east-1",
                "account_id": "999999999999",
                "run_tag": "cloudpilot:run-id=other-run",
                "estimated_cost_cents": 50,
                "cleanup_state": "pending"
            }],
            "delayed_billing_recheck": "",
            "preflight_errors": []
        }))
        .unwrap(),
    )
    .unwrap();

    let out2 = run_cp_verify(&[
        "--repo-root",
        repo_root().to_str().unwrap(),
        "--artifacts-dir",
        tmp.path().to_str().unwrap(),
        "--run-id",
        "cleanup-2",
        "cleanup",
    ]);
    assert!(
        !out2.status.success(),
        "cleanup MUST halt and exit non-zero on ambiguous resource ownership"
    );
    let updated2: Value =
        serde_json::from_slice(&fs::read(ambig_dir.join("live_manifest.json")).unwrap()).unwrap();
    assert_eq!(updated2["state"], "ambiguity_halted");
}

#[test]
fn release_passes_with_100_percent_232_of_232_valid_evidence() {
    let tmp = TempDir::new().unwrap();
    let meta = current_repo_meta();
    build_valid_full_artifacts(tmp.path(), &meta);

    let out = run_release_against(&repo_root(), tmp.path(), "release-pass");
    assert!(
        out.status.success(),
        "valid 232/232 release must exit 0, stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    let audit: Value = serde_json::from_slice(
        &fs::read(
            tmp.path()
                .join("release-pass")
                .join("evidence")
                .join("release_audit.json"),
        )
        .unwrap(),
    )
    .unwrap();
    assert_eq!(audit["passed"], true);
    assert_eq!(audit["overall_denominator"], 232);
    assert_eq!(audit["overall_numerator"], 232);
    assert_eq!(audit["per_requirement"].as_array().unwrap().len(), 27);
    assert_eq!(audit["cleanup_verified"], true);
}

#[test]
fn release_rejects_missing_requirement_id_and_zero_cases() {
    let repo_tmp = TempDir::new().unwrap();
    let art_tmp = TempDir::new().unwrap();
    let meta = current_repo_meta();
    build_valid_full_artifacts(art_tmp.path(), &meta);

    fs::copy(
        repo_root().join("REQUIREMENTS.md"),
        repo_tmp.path().join("REQUIREMENTS.md"),
    )
    .unwrap();
    fs::copy(
        repo_root().join("Cargo.lock"),
        repo_tmp.path().join("Cargo.lock"),
    )
    .unwrap();
    fs::create_dir_all(repo_tmp.path().join("web")).unwrap();
    fs::copy(
        repo_root().join("web").join("pnpm-lock.yaml"),
        repo_tmp.path().join("web").join("pnpm-lock.yaml"),
    )
    .unwrap();
    fs::create_dir_all(repo_tmp.path().join("acceptance")).unwrap();

    // 1) Missing requirement ID (only 26 IDs)
    let mut doc: Value = serde_json::from_slice(
        &fs::read(repo_root().join("acceptance").join("requirements.json")).unwrap(),
    )
    .unwrap();
    doc["requirement_ids"].as_array_mut().unwrap().pop();
    fs::write(
        repo_tmp.path().join("acceptance").join("requirements.json"),
        serde_json::to_string_pretty(&doc).unwrap(),
    )
    .unwrap();
    let out1 = run_cp_verify(&[
        "--repo-root",
        repo_tmp.path().to_str().unwrap(),
        "--artifacts-dir",
        art_tmp.path().to_str().unwrap(),
        "--run-id",
        "rel-missing-req",
        "release",
        "--candidate-commit",
        &meta.git_commit,
    ]);
    assert!(!out1.status.success(), "must reject missing requirement ID");

    // 2) Zero cases in requirements.json
    let mut doc_zero = serde_json::from_slice::<Value>(
        &fs::read(repo_root().join("acceptance").join("requirements.json")).unwrap(),
    )
    .unwrap();
    doc_zero["total_cases"] = json!(0);
    doc_zero["total_env_combinations"] = json!(0);
    doc_zero["cases"] = json!([]);
    fs::write(
        repo_tmp.path().join("acceptance").join("requirements.json"),
        serde_json::to_string_pretty(&doc_zero).unwrap(),
    )
    .unwrap();
    let out2 = run_cp_verify(&[
        "--repo-root",
        repo_tmp.path().to_str().unwrap(),
        "--artifacts-dir",
        art_tmp.path().to_str().unwrap(),
        "--run-id",
        "rel-zero-cases",
        "release",
        "--candidate-commit",
        &meta.git_commit,
    ]);
    assert!(!out2.status.success(), "must reject 0 cases");
}

#[test]
fn release_rejects_skipped_blocked_fail_pending_and_pass_then_fail_retest() {
    let meta = current_repo_meta();

    for status in ["SKIPPED", "BLOCKED", "FAIL", "PENDING"] {
        let tmp = TempDir::new().unwrap();
        build_valid_full_artifacts(tmp.path(), &meta);
        let res_path = tmp.path().join("run-local").join("results.json");
        let mut doc: Value = serde_json::from_slice(&fs::read(&res_path).unwrap()).unwrap();
        doc["results"][0]["status"] = json!(status);
        doc["results"][0]["retest_history"] = json!([]);
        fs::write(&res_path, serde_json::to_string_pretty(&doc).unwrap()).unwrap();

        let out = run_release_against(&repo_root(), tmp.path(), "rel-neg-status");
        assert!(
            !out.status.success(),
            "release MUST reject case with status {status}"
        );
    }

    // First PASS then FAIL in retest_history (with tampered top-level PASS)
    let tmp = TempDir::new().unwrap();
    build_valid_full_artifacts(tmp.path(), &meta);
    let res_path = tmp.path().join("run-local").join("results.json");
    let mut doc: Value = serde_json::from_slice(&fs::read(&res_path).unwrap()).unwrap();
    let ev = doc["results"][0]["evidence_path"]
        .as_str()
        .unwrap()
        .to_string();
    let t1 = (Utc::now() - Duration::minutes(12)).to_rfc3339();
    let t2 = (Utc::now() - Duration::minutes(9)).to_rfc3339();
    doc["results"][0]["retest_history"] = json!([
        {
            "attempt": 1,
            "run_id": "run-local",
            "timestamp_utc": t1,
            "status": "PASS",
            "actual_value": "first passed",
            "evidence_path": ev,
            "git_commit": meta.git_commit,
            "cargo_lock_sha256": meta.cargo_lock_sha256,
            "pnpm_lock_sha256": meta.pnpm_lock_sha256
        },
        {
            "attempt": 2,
            "run_id": "run-local",
            "timestamp_utc": t2,
            "status": "FAIL",
            "actual_value": "regressed on retest",
            "evidence_path": ev,
            "git_commit": meta.git_commit,
            "cargo_lock_sha256": meta.cargo_lock_sha256,
            "pnpm_lock_sha256": meta.pnpm_lock_sha256
        }
    ]);
    fs::write(&res_path, serde_json::to_string_pretty(&doc).unwrap()).unwrap();
    let out = run_release_against(&repo_root(), tmp.path(), "rel-pass-then-fail");
    assert!(
        !out.status.success(),
        "release MUST reject PASS followed by FAIL in retest_history"
    );
}

#[test]
fn release_rejects_empty_evidence_and_unredacted_secret() {
    let meta = current_repo_meta();

    // Empty evidence file
    let tmp = TempDir::new().unwrap();
    build_valid_full_artifacts(tmp.path(), &meta);
    let res_path = tmp.path().join("run-local").join("results.json");
    let doc: Value = serde_json::from_slice(&fs::read(&res_path).unwrap()).unwrap();
    let ev = doc["results"][0]["evidence_path"].as_str().unwrap();
    fs::write(tmp.path().join("run-local").join(ev), "").unwrap();
    let out = run_release_against(&repo_root(), tmp.path(), "rel-empty-ev");
    assert!(
        !out.status.success(),
        "release MUST reject empty evidence file"
    );

    // Unredacted secret in evidence file
    let tmp2 = TempDir::new().unwrap();
    build_valid_full_artifacts(tmp2.path(), &meta);
    fs::write(
        tmp2.path().join("run-local").join(ev),
        "leaked=AKIAIOSFODNN7EXAMPLE\n",
    )
    .unwrap();
    let out2 = run_release_against(&repo_root(), tmp2.path(), "rel-secret-ev");
    assert!(
        !out2.status.success(),
        "release MUST reject unredacted secret in evidence"
    );
}

#[test]
fn release_rejects_mismatched_commit_locks_req_sha_and_digests() {
    let meta = current_repo_meta();

    for (field, bad_val) in [
        (
            "git_commit",
            json!("0000000000000000000000000000000000000000"),
        ),
        ("cargo_lock_sha256", json!("deadbeef")),
        ("pnpm_lock_sha256", json!("deadbeef")),
        ("requirements_sha256", json!("deadbeef")),
        (
            "image_digests",
            json!({"linux/amd64": "sha256:9999", "linux/arm64": "sha256:8888"}),
        ),
    ] {
        let tmp = TempDir::new().unwrap();
        build_valid_full_artifacts(tmp.path(), &meta);
        let m_path = tmp.path().join("run-operations").join("manifest.json");
        let mut m: Value = serde_json::from_slice(&fs::read(&m_path).unwrap()).unwrap();
        m[field] = bad_val;
        fs::write(&m_path, serde_json::to_string_pretty(&m).unwrap()).unwrap();
        let out = run_release_against(&repo_root(), tmp.path(), "rel-mismatch");
        assert!(
            !out.status.success(),
            "release MUST reject mismatched {field}"
        );
    }
}

#[test]
fn release_rejects_stale_report_and_report_only_dir() {
    let meta = current_repo_meta();

    // 1) Stale finished_at_utc older than max-report-age-hours
    let tmp = TempDir::new().unwrap();
    build_valid_full_artifacts(tmp.path(), &meta);
    let m_path = tmp.path().join("run-local").join("manifest.json");
    let mut m: Value = serde_json::from_slice(&fs::read(&m_path).unwrap()).unwrap();
    let stale_ts = (Utc::now() - Duration::hours(10)).to_rfc3339();
    m["started_at_utc"] = json!((Utc::now() - Duration::hours(11)).to_rfc3339());
    m["finished_at_utc"] = json!(stale_ts);
    m["report_generated_at_utc"] = json!(stale_ts);
    fs::write(&m_path, serde_json::to_string_pretty(&m).unwrap()).unwrap();
    let out = run_cp_verify(&[
        "--repo-root",
        repo_root().to_str().unwrap(),
        "--artifacts-dir",
        tmp.path().to_str().unwrap(),
        "--run-id",
        "rel-stale",
        "release",
        "--max-report-age-hours",
        "1",
    ]);
    assert!(!out.status.success(), "release MUST reject stale report");

    // 2) Report-only directory (only report.md, no manifest.json / results.json)
    let tmp2 = TempDir::new().unwrap();
    build_valid_full_artifacts(tmp2.path(), &meta);
    let ro_dir = tmp2.path().join("report-only");
    fs::create_dir_all(&ro_dir).unwrap();
    fs::write(ro_dir.join("report.md"), "# Fake pass report\n").unwrap();
    let out2 = run_release_against(&repo_root(), tmp2.path(), "rel-report-only");
    assert!(
        !out2.status.success(),
        "release MUST reject report-only directory"
    );
}

#[test]
fn release_rejects_invalid_exit_code_smoke_perf_missing_cleanup_orphan_and_duplicate_case() {
    let meta = current_repo_meta();

    // 1) Invalid exit code (manifest.exit_code = 1 despite all PASS results)
    let tmp_exit = TempDir::new().unwrap();
    build_valid_full_artifacts(tmp_exit.path(), &meta);
    let m_path = tmp_exit.path().join("run-local").join("manifest.json");
    let mut m: Value = serde_json::from_slice(&fs::read(&m_path).unwrap()).unwrap();
    m["exit_code"] = json!(1);
    fs::write(&m_path, serde_json::to_string_pretty(&m).unwrap()).unwrap();
    let out_exit = run_release_against(&repo_root(), tmp_exit.path(), "rel-bad-exit");
    assert!(
        !out_exit.status.success(),
        "release MUST reject non-zero exit_code even if results say PASS"
    );

    // 2) Smoke mode performance run rejected for release
    let tmp_smoke = TempDir::new().unwrap();
    build_valid_full_artifacts(tmp_smoke.path(), &meta);
    let pm_path = tmp_smoke
        .path()
        .join("run-performance")
        .join("manifest.json");
    let mut pm: Value = serde_json::from_slice(&fs::read(&pm_path).unwrap()).unwrap();
    pm["perf_mode"] = json!("smoke");
    pm["eligible_for_perf_release"] = json!(false);
    fs::write(&pm_path, serde_json::to_string_pretty(&pm).unwrap()).unwrap();
    let out_smoke = run_release_against(&repo_root(), tmp_smoke.path(), "rel-smoke");
    assert!(
        !out_smoke.status.success(),
        "release MUST reject --mode smoke performance evidence"
    );

    // 3) Missing cleanup verification
    let tmp_cleanup = TempDir::new().unwrap();
    build_valid_full_artifacts(tmp_cleanup.path(), &meta);
    fs::remove_dir_all(tmp_cleanup.path().join("run-cleanup")).unwrap();
    let out_cleanup = run_release_against(&repo_root(), tmp_cleanup.path(), "rel-no-cleanup");
    assert!(
        !out_cleanup.status.success(),
        "release MUST reject missing cleanup verification"
    );

    // 4) Orphan case_id in results.json
    let tmp_orphan = TempDir::new().unwrap();
    build_valid_full_artifacts(tmp_orphan.path(), &meta);
    let res_path = tmp_orphan.path().join("run-local").join("results.json");
    let mut doc: Value = serde_json::from_slice(&fs::read(&res_path).unwrap()).unwrap();
    let mut extra = doc["results"][0].clone();
    extra["case_id"] = json!("CP-ORPHAN-999");
    doc["results"].as_array_mut().unwrap().push(extra);
    fs::write(&res_path, serde_json::to_string_pretty(&doc).unwrap()).unwrap();
    let out_orphan = run_release_against(&repo_root(), tmp_orphan.path(), "rel-orphan");
    assert!(
        !out_orphan.status.success(),
        "release MUST reject orphan case_id"
    );

    // 5) Duplicate case_id in results.json
    let tmp_dup = TempDir::new().unwrap();
    build_valid_full_artifacts(tmp_dup.path(), &meta);
    let res_path2 = tmp_dup.path().join("run-local").join("results.json");
    let mut doc2: Value = serde_json::from_slice(&fs::read(&res_path2).unwrap()).unwrap();
    let dup = doc2["results"][0].clone();
    doc2["results"].as_array_mut().unwrap().push(dup);
    fs::write(&res_path2, serde_json::to_string_pretty(&doc2).unwrap()).unwrap();
    let out_dup = run_release_against(&repo_root(), tmp_dup.path(), "rel-dup");
    assert!(
        !out_dup.status.success(),
        "release MUST reject duplicate (case_id, required_env)"
    );
}
