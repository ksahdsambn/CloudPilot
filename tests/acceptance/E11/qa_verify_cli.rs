use crate::helpers::{cp_verify_bin, repo_root, EXPECTED_REQ_SHA256};
use serde_json::{json, Value};
use std::collections::BTreeSet;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::Command;
use tempfile::TempDir;

fn setup_isolated_cargo_fixture(pass_all_local: bool, inject_secret_stdout: bool) -> TempDir {
    let real = repo_root();
    let tmp = TempDir::new().unwrap();
    let root = tmp.path();

    fs::copy(real.join("REQUIREMENTS.md"), root.join("REQUIREMENTS.md")).unwrap();
    fs::create_dir_all(root.join("acceptance")).unwrap();
    fs::copy(
        real.join("acceptance/requirements.json"),
        root.join("acceptance/requirements.json"),
    )
    .unwrap();
    fs::create_dir_all(root.join("web")).unwrap();
    fs::copy(
        real.join("web/pnpm-lock.yaml"),
        root.join("web/pnpm-lock.yaml"),
    )
    .unwrap();

    fs::write(
        root.join("Cargo.toml"),
        "[workspace]\nmembers = [\"tests\"]\n",
    )
    .unwrap();
    fs::write(
        root.join("Cargo.lock"),
        "# synthetic lockfile for isolated QA fixture\nversion = 4\n\n[[package]]\nname = \"cp-integration-tests\"\nversion = \"0.1.0\"\n",
    )
    .unwrap();

    fs::create_dir_all(root.join("tests")).unwrap();
    fs::write(
        root.join("tests/Cargo.toml"),
        "[package]\nname = \"cp-integration-tests\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[[test]]\nname = \"local_suite\"\npath = \"local_suite.rs\"\n",
    )
    .unwrap();

    let reqs: Value =
        serde_json::from_slice(&fs::read(real.join("acceptance/requirements.json")).unwrap())
            .unwrap();
    let mut leaves = BTreeSet::new();
    for c in reqs["cases"].as_array().unwrap() {
        let envs = c["required_envs"].as_array().unwrap();
        if envs.iter().any(|e| e.as_str() == Some("local")) {
            let tid = c["test_id"].as_str().unwrap();
            let leaf = tid.rsplit('/').next().unwrap_or(tid);
            leaves.insert(leaf.to_string());
        }
    }

    let mut test_src = String::new();
    let first_leaf = leaves.iter().next().cloned().unwrap_or_default();
    let synthetic_secret_key = format!("AKIA{}", "IOSFODNN7EXAMPLE");
    for leaf in &leaves {
        if !pass_all_local && *leaf == first_leaf {
            test_src.push_str(&format!(
                "#[test]\nfn {leaf}() {{\n    panic!(\"injected local failure\");\n}}\n\n"
            ));
        } else if inject_secret_stdout && *leaf == first_leaf {
            test_src.push_str(&format!(
                "#[test]\nfn {leaf}() {{\n    println!(\"aws_key={synthetic_secret_key}\");\n}}\n\n"
            ));
        } else {
            test_src.push_str(&format!("#[test]\nfn {leaf}() {{}}\n\n"));
        }
    }
    fs::write(root.join("tests/local_suite.rs"), test_src).unwrap();

    tmp
}

fn run_isolated_verify(repo: &Path, artifacts_dir: &Path, args: &[&str]) -> std::process::Output {
    let mut cmd = Command::new(cp_verify_bin());
    cmd.env_remove("CP_VERIFY_LOCAL_ACTIVE")
        .env_remove("CARGO_PKG_NAME")
        .env_remove("CP_VERIFY_LOCAL_SKIP_RUN")
        .env_remove("CP_VERIFY_LOCAL_DRY_RUN")
        .env_remove("CP_VERIFY_OPS_ACTIVE")
        .env_remove("CP_VERIFY_OPS_SKIP_RUN")
        .arg("--repo-root")
        .arg(repo)
        .arg("--artifacts-dir")
        .arg(artifacts_dir)
        .args(args)
        .current_dir(repo);
    cmd.output().expect("execute cp-verify")
}

#[test]
fn qa_verify_local_entrypoint() {
    // 1. Verify scripts/verify entrypoint exists, uses LF, and is 0755 executable.
    let verify_script = repo_root().join("scripts/verify");
    assert!(verify_script.is_file(), "scripts/verify must exist");
    let script_bytes = fs::read(&verify_script).unwrap();
    assert!(!script_bytes.contains(&b'\r'), "scripts/verify must be LF");
    let mode = fs::metadata(&verify_script).unwrap().permissions().mode() & 0o777;
    assert!(
        matches!(mode, 0o755 | 0o775),
        "scripts/verify must be executable (0755/0775), got {mode:o}"
    );

    // 2. Run real `cp-verify local` against an isolated Cargo fixture repo (all 162 local cases pass).
    let fixture = setup_isolated_cargo_fixture(true, true);
    let art_dir = TempDir::new().unwrap();
    let out = Command::new(cp_verify_bin())
        .env_remove("CP_VERIFY_LOCAL_ACTIVE")
        .env_remove("CARGO_PKG_NAME")
        .env_remove("CP_VERIFY_LOCAL_SKIP_RUN")
        .env_remove("CP_VERIFY_LOCAL_DRY_RUN")
        .env_remove("CP_VERIFY_OPS_ACTIVE")
        .env_remove("CP_VERIFY_OPS_SKIP_RUN")
        .env(
            "CP_VERIFY_DOCKER_LABEL_FILTER",
            "label=com.cloudpilot.test.e11_fixture",
        )
        .arg("--repo-root")
        .arg(fixture.path())
        .arg("--artifacts-dir")
        .arg(art_dir.path())
        .args(["--run-id", "qa-local-pass", "local"])
        .current_dir(fixture.path())
        .output()
        .expect("execute cp-verify");
    assert!(
        out.status.success(),
        "isolated cp-verify local must exit 0 when all tests pass and 0 docker containers leak; stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );

    let run_dir = art_dir.path().join("qa-local-pass");
    assert!(run_dir.join("manifest.json").is_file());
    assert!(run_dir.join("results.json").is_file());
    assert!(run_dir.join("report.md").is_file());
    assert!(run_dir.join("evidence").is_dir());
    assert!(run_dir.join("evidence/local_cargo_test.log").is_file());
    assert!(run_dir.join("evidence/docker_cleanup_check.log").is_file());

    let manifest: Value =
        serde_json::from_slice(&fs::read(run_dir.join("manifest.json")).unwrap()).unwrap();
    assert_eq!(manifest["mode"], "local");
    assert_eq!(manifest["exit_code"], 0);
    assert_eq!(manifest["cleanup_verified"], true);
    assert_eq!(manifest["requirements_sha256"], EXPECTED_REQ_SHA256);
    assert!(!manifest["cargo_lock_sha256"].as_str().unwrap().is_empty());
    assert!(!manifest["pnpm_lock_sha256"].as_str().unwrap().is_empty());
    assert_eq!(manifest["seed"], 20_261_231);

    let results: Value =
        serde_json::from_slice(&fs::read(run_dir.join("results.json")).unwrap()).unwrap();
    let arr = results["results"].as_array().unwrap();
    assert_eq!(
        arr.len(),
        162,
        "local run must evaluate all 162 local cases"
    );
    for rec in arr {
        assert_eq!(
            rec["status"], "PASS",
            "case {:?} should pass",
            rec["case_id"]
        );
        let ev_rel = rec["evidence_path"].as_str().unwrap();
        let ev_file = run_dir.join(ev_rel);
        assert!(ev_file.is_file(), "missing evidence {}", ev_file.display());
        let ev_text = fs::read_to_string(&ev_file).unwrap();
        assert!(!ev_text.trim().is_empty());
        assert!(!ev_text.contains(&format!("AKIA{}", "IOSFODNN7EXAMPLE")));
    }

    // 3. Negative check: when a test fails, `cp-verify local` exits non-zero and marks that case FAIL.
    let fail_fixture = setup_isolated_cargo_fixture(false, false);
    let art_fail = TempDir::new().unwrap();
    let fail_out = run_isolated_verify(
        fail_fixture.path(),
        art_fail.path(),
        &["--run-id", "qa-local-fail", "local"],
    );
    assert!(
        !fail_out.status.success(),
        "cp-verify local MUST exit non-zero when any local test fails"
    );
    let fail_results: Value = serde_json::from_slice(
        &fs::read(art_fail.path().join("qa-local-fail/results.json")).unwrap(),
    )
    .unwrap();
    assert!(fail_results["results"]
        .as_array()
        .unwrap()
        .iter()
        .any(|r| r["status"] == "FAIL"));
}

#[test]
fn qa_verify_live_preflight_and_blocked() {
    let real = repo_root();
    let tmp = TempDir::new().unwrap();

    // 1. Missing preflight whitelist env vars -> preflight_blocked, zero mutations, non-zero exit, all 40 live cases BLOCKED.
    let out_blocked = Command::new(cp_verify_bin())
        .env_remove("CP_LIVE_ACCOUNT_ALLOWLIST")
        .env_remove("CP_LIVE_ALLOWED_REGIONS")
        .env_remove("CP_LIVE_STS_ROLE_ARN")
        .env_remove("CP_LIVE_TEST_DOMAIN")
        .env_remove("CP_LIVE_NOTIFY_ENDPOINTS")
        .env_remove("CP_LIVE_BUDGET_CAP_CENTS")
        .args([
            "--repo-root",
            real.to_str().unwrap(),
            "--artifacts-dir",
            tmp.path().to_str().unwrap(),
            "--run-id",
            "qa-live-preflight-blocked",
            "live",
        ])
        .current_dir(&real)
        .output()
        .unwrap();
    assert!(
        !out_blocked.status.success(),
        "live with missing preflight must exit non-zero"
    );

    let lm_blocked: Value = serde_json::from_slice(
        &fs::read(
            tmp.path()
                .join("qa-live-preflight-blocked/live_manifest.json"),
        )
        .unwrap(),
    )
    .unwrap();
    assert_eq!(lm_blocked["state"], "preflight_blocked");
    assert!(
        !lm_blocked["preflight_errors"]
            .as_array()
            .unwrap()
            .is_empty(),
        "preflight_errors must explain missing allowlist fields"
    );

    let res_blocked: Value = serde_json::from_slice(
        &fs::read(tmp.path().join("qa-live-preflight-blocked/results.json")).unwrap(),
    )
    .unwrap();
    let live_cases = res_blocked["results"].as_array().unwrap();
    assert_eq!(live_cases.len(), 40);
    assert!(live_cases.iter().all(|c| c["status"] == "BLOCKED"));

    // 2. Valid preflight whitelist env vars -> live_manifest.json persisted BEFORE any mutation (`active`, `run_tag_prefix`),
    //    and missing external F01 live driver still marks BLOCKED with non-zero exit (never fake green).
    let out_active = Command::new(cp_verify_bin())
        .env("CP_LIVE_ACCOUNT_ALLOWLIST", "111122223333")
        .env("CP_LIVE_ALLOWED_REGIONS", "us-east-1,ap-southeast-1")
        .env(
            "CP_LIVE_STS_ROLE_ARN",
            "arn:aws:iam::111122223333:role/CloudPilotAcceptanceTest",
        )
        .env("CP_LIVE_TEST_DOMAIN", "test.cloudpilot.example")
        .env(
            "CP_LIVE_NOTIFY_ENDPOINTS",
            "telegram,bark,email,discord,webhook",
        )
        .env("CP_LIVE_BUDGET_CAP_CENTS", "500")
        .args([
            "--repo-root",
            real.to_str().unwrap(),
            "--artifacts-dir",
            tmp.path().to_str().unwrap(),
            "--run-id",
            "qa-live-active-blocked",
            "live",
        ])
        .current_dir(&real)
        .output()
        .unwrap();
    assert!(!out_active.status.success());

    let lm_active: Value = serde_json::from_slice(
        &fs::read(tmp.path().join("qa-live-active-blocked/live_manifest.json")).unwrap(),
    )
    .unwrap();
    assert_eq!(lm_active["state"], "active");
    assert_eq!(
        lm_active["run_tag_prefix"],
        "cloudpilot:run-id=qa-live-active-blocked"
    );
    assert_eq!(lm_active["budget_cap_cents"], 500);
}

#[test]
fn qa_verify_cleanup_recovery_and_audit() {
    let real = repo_root();
    let tmp = TempDir::new().unwrap();

    // 1. Crash recovery: active live_manifest.json from killed run
    let crashed_dir = tmp.path().join("crashed-run");
    fs::create_dir_all(&crashed_dir).unwrap();
    fs::write(
        crashed_dir.join("live_manifest.json"),
        serde_json::to_string_pretty(&json!({
            "run_id": "crashed-run",
            "started_at_utc": chrono::Utc::now().to_rfc3339(),
            "git_commit": "8da9b9b000000000000000000000000000000000",
            "account_allowlist": ["111122223333"],
            "allowed_regions": ["us-east-1"],
            "budget_cap_cents": 500,
            "estimated_spent_cents": 120,
            "run_tag_prefix": "cloudpilot:run-id=crashed-run",
            "state": "active",
            "resources": [
                {
                    "resource_id": "i-crashed-1",
                    "resource_kind": "lightsail_instance",
                    "arn": "arn:aws:lightsail:us-east-1:111122223333:Instance/i-crashed-1",
                    "region": "us-east-1",
                    "account_id": "111122223333",
                    "run_tag": "cloudpilot:run-id=crashed-run",
                    "estimated_cost_cents": 100,
                    "cleanup_state": "pending"
                },
                {
                    "resource_id": "ip-crashed-1",
                    "resource_kind": "static_ip",
                    "arn": "arn:aws:lightsail:us-east-1:111122223333:StaticIp/ip-crashed-1",
                    "region": "us-east-1",
                    "account_id": "111122223333",
                    "run_tag": "cloudpilot:run-id=crashed-run",
                    "estimated_cost_cents": 20,
                    "cleanup_state": "pending"
                }
            ],
            "delayed_billing_recheck": "",
            "preflight_errors": []
        }))
        .unwrap(),
    )
    .unwrap();

    // First cleanup recovers all 2 resources
    let out1 = run_isolated_verify(&real, tmp.path(), &["--run-id", "clean-1", "cleanup"]);
    assert!(
        out1.status.success(),
        "cleanup 1 failed: {}",
        String::from_utf8_lossy(&out1.stderr)
    );
    let diff1: Value = serde_json::from_slice(
        &fs::read(tmp.path().join("clean-1/evidence/cleanup_diff.json")).unwrap(),
    )
    .unwrap();
    assert_eq!(diff1[0]["recovered_from_crash"], true);
    assert_eq!(diff1[0]["cleaned_count"], 2);
    assert_eq!(diff1[0]["remaining_billable_count"], 0);
    assert_eq!(
        diff1[0]["delayed_billing_recheck"],
        "pending_billing_recheck"
    );

    // Second cleanup is idempotent (0 pending manifests)
    let out2 = run_isolated_verify(&real, tmp.path(), &["--run-id", "clean-2", "cleanup"]);
    assert!(out2.status.success());
    let m2: Value =
        serde_json::from_slice(&fs::read(tmp.path().join("clean-2/manifest.json")).unwrap())
            .unwrap();
    assert_eq!(m2["cleanup_verified"], true);

    // 2. Ambiguous resource ownership stop-loss (wrong region / account / tag) -> halts with zero mis-deletions
    let ambig_dir = tmp.path().join("ambig-run");
    fs::create_dir_all(&ambig_dir).unwrap();
    fs::write(
        ambig_dir.join("live_manifest.json"),
        serde_json::to_string_pretty(&json!({
            "run_id": "ambig-run",
            "started_at_utc": chrono::Utc::now().to_rfc3339(),
            "git_commit": "8da9b9b000000000000000000000000000000000",
            "account_allowlist": ["111122223333"],
            "allowed_regions": ["us-east-1"],
            "budget_cap_cents": 500,
            "estimated_spent_cents": 50,
            "run_tag_prefix": "cloudpilot:run-id=ambig-run",
            "state": "active",
            "resources": [
                {
                    "resource_id": "i-good",
                    "resource_kind": "lightsail_instance",
                    "arn": "arn:aws:lightsail:us-east-1:111122223333:Instance/i-good",
                    "region": "us-east-1",
                    "account_id": "111122223333",
                    "run_tag": "cloudpilot:run-id=ambig-run",
                    "estimated_cost_cents": 25,
                    "cleanup_state": "pending"
                },
                {
                    "resource_id": "i-foreign",
                    "resource_kind": "lightsail_instance",
                    "arn": "arn:aws:lightsail:eu-west-1:999988887777:Instance/i-foreign",
                    "region": "eu-west-1",
                    "account_id": "999988887777",
                    "run_tag": "cloudpilot:run-id=unrelated",
                    "estimated_cost_cents": 25,
                    "cleanup_state": "pending"
                }
            ],
            "delayed_billing_recheck": "",
            "preflight_errors": []
        }))
        .unwrap(),
    )
    .unwrap();

    let out_ambig = run_isolated_verify(&real, tmp.path(), &["--run-id", "clean-ambig", "cleanup"]);
    assert!(
        !out_ambig.status.success(),
        "cleanup MUST exit non-zero and halt on ambiguous ownership"
    );
    let updated_ambig: Value =
        serde_json::from_slice(&fs::read(ambig_dir.join("live_manifest.json")).unwrap()).unwrap();
    assert_eq!(updated_ambig["state"], "ambiguity_halted");
    assert_eq!(updated_ambig["resources"][0]["cleanup_state"], "pending");
    assert_eq!(updated_ambig["resources"][1]["cleanup_state"], "ambiguous");
}

#[test]
fn qa_verify_perf_ops_release_contracts() {
    let real = repo_root();
    let tmp = TempDir::new().unwrap();

    // 1. Performance contract: mock CP_BENCH_BIN returning valid PerfEvaluationReport JSON
    let mock_bench_pass = tmp.path().join("mock-bench-pass.sh");
    fs::write(
        &mock_bench_pass,
        r#"#!/usr/bin/env sh
set -eu
cat << 'JSON'
{
  "run_id": "perf-test",
  "mode": "full",
  "smoke_only": false,
  "acceptance_eligible": true,
  "overall_pass": true,
  "checks": [
    {
      "id": "PERF-READ-P95",
      "description": "list p95 <= 150ms",
      "measured": 42.5,
      "limit": 150.0,
      "operator": "<=",
      "unit": "ms",
      "passed": true
    }
  ],
  "failures": []
}
JSON
"#,
    )
    .unwrap();
    fs::set_permissions(&mock_bench_pass, fs::Permissions::from_mode(0o755)).unwrap();

    // Smoke mode sets eligible_for_perf_release=false
    let out_smoke = Command::new(cp_verify_bin())
        .env("CP_BENCH_BIN", &mock_bench_pass)
        .args([
            "--repo-root",
            real.to_str().unwrap(),
            "--artifacts-dir",
            tmp.path().to_str().unwrap(),
            "--run-id",
            "perf-smoke-ok",
            "performance",
            "--mode",
            "smoke",
        ])
        .current_dir(&real)
        .output()
        .unwrap();
    assert!(out_smoke.status.success());
    let smoke_manifest: Value =
        serde_json::from_slice(&fs::read(tmp.path().join("perf-smoke-ok/manifest.json")).unwrap())
            .unwrap();
    assert_eq!(smoke_manifest["perf_mode"], "smoke");
    assert_eq!(smoke_manifest["eligible_for_perf_release"], false);
    assert!(tmp
        .path()
        .join("perf-smoke-ok/evidence/perf_metrics.json")
        .is_file());

    // Full mode sets eligible_for_perf_release=true
    let out_full = Command::new(cp_verify_bin())
        .env("CP_BENCH_BIN", &mock_bench_pass)
        .args([
            "--repo-root",
            real.to_str().unwrap(),
            "--artifacts-dir",
            tmp.path().to_str().unwrap(),
            "--run-id",
            "perf-full-ok",
            "performance",
            "--mode",
            "full",
        ])
        .current_dir(&real)
        .output()
        .unwrap();
    assert!(out_full.status.success());
    let full_manifest: Value =
        serde_json::from_slice(&fs::read(tmp.path().join("perf-full-ok/manifest.json")).unwrap())
            .unwrap();
    assert_eq!(full_manifest["perf_mode"], "full");
    assert_eq!(full_manifest["eligible_for_perf_release"], true);

    // Failing threshold report (`overall_pass: false`) -> FAIL status & non-zero exit
    let mock_bench_fail = tmp.path().join("mock-bench-fail.sh");
    fs::write(
        &mock_bench_fail,
        r#"#!/usr/bin/env sh
set -eu
echo '{"run_id":"perf-fail","mode":"full","smoke_only":false,"acceptance_eligible":true,"overall_pass":false,"checks":[{"id":"PERF-READ-P95","description":"p95","measured":300.0,"limit":150.0,"operator":"<=","unit":"ms","passed":false}],"failures":["p95 exceeded"]}'
exit 1
"#,
    )
    .unwrap();
    fs::set_permissions(&mock_bench_fail, fs::Permissions::from_mode(0o755)).unwrap();
    let out_perf_fail = Command::new(cp_verify_bin())
        .env("CP_BENCH_BIN", &mock_bench_fail)
        .args([
            "--repo-root",
            real.to_str().unwrap(),
            "--artifacts-dir",
            tmp.path().to_str().unwrap(),
            "--run-id",
            "perf-full-fail",
            "performance",
            "--mode",
            "full",
        ])
        .current_dir(&real)
        .output()
        .unwrap();
    assert!(!out_perf_fail.status.success());
    let fail_perf_res: Value =
        serde_json::from_slice(&fs::read(tmp.path().join("perf-full-fail/results.json")).unwrap())
            .unwrap();
    assert!(fail_perf_res["results"]
        .as_array()
        .unwrap()
        .iter()
        .all(|r| r["status"] == "FAIL"));

    // 2. Operations contract on isolated fixture with compose.yaml & ops tests
    let ops_fixture = TempDir::new().unwrap();
    let ops_root = ops_fixture.path();
    fs::copy(
        real.join("REQUIREMENTS.md"),
        ops_root.join("REQUIREMENTS.md"),
    )
    .unwrap();
    fs::copy(real.join("compose.yaml"), ops_root.join("compose.yaml")).unwrap();
    fs::copy(real.join(".env.example"), ops_root.join(".env.example")).unwrap();
    fs::create_dir_all(ops_root.join("acceptance")).unwrap();
    fs::copy(
        real.join("acceptance/requirements.json"),
        ops_root.join("acceptance/requirements.json"),
    )
    .unwrap();
    fs::create_dir_all(ops_root.join("web")).unwrap();
    fs::copy(
        real.join("web/pnpm-lock.yaml"),
        ops_root.join("web/pnpm-lock.yaml"),
    )
    .unwrap();
    fs::write(
        ops_root.join("Cargo.toml"),
        "[workspace]\nmembers = [\"tests\"]\n",
    )
    .unwrap();
    fs::write(
        ops_root.join("Cargo.lock"),
        "version = 4\n\n[[package]]\nname = \"cp-integration-tests\"\nversion = \"0.1.0\"\n",
    )
    .unwrap();
    fs::create_dir_all(ops_root.join("tests")).unwrap();
    fs::write(
        ops_root.join("tests/Cargo.toml"),
        "[package]\nname = \"cp-integration-tests\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[[test]]\nname = \"E10\"\npath = \"ops_suite.rs\"\n",
    )
    .unwrap();

    let reqs: Value =
        serde_json::from_slice(&fs::read(real.join("acceptance/requirements.json")).unwrap())
            .unwrap();
    let mut ops_src = String::new();
    for c in reqs["cases"].as_array().unwrap() {
        if c["required_envs"]
            .as_array()
            .unwrap()
            .iter()
            .any(|e| e.as_str() == Some("operations"))
        {
            let tid = c["test_id"].as_str().unwrap();
            let leaf = tid.rsplit('/').next().unwrap_or(tid);
            ops_src.push_str(&format!("#[test]\nfn {leaf}() {{}}\n\n"));
        }
    }
    fs::write(ops_root.join("tests/ops_suite.rs"), ops_src).unwrap();

    let out_ops = Command::new(cp_verify_bin())
        .env_remove("CP_VERIFY_LOCAL_ACTIVE")
        .env_remove("CARGO_PKG_NAME")
        .env_remove("CP_VERIFY_OPS_ACTIVE")
        .env_remove("CP_VERIFY_OPS_SKIP_RUN")
        .env_remove("CP_IMAGE_DIGEST_ARM64")
        .env_remove("CP_ARM64_HOST_VERIFIED")
        .env(
            "CP_IMAGE_DIGEST_AMD64",
            "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        )
        .args([
            "--repo-root",
            ops_root.to_str().unwrap(),
            "--artifacts-dir",
            tmp.path().to_str().unwrap(),
            "--run-id",
            "ops-single-arch",
            "operations",
        ])
        .current_dir(ops_root)
        .output()
        .unwrap();

    // On single-arch x86_64 host without linux/arm64 digest, ops_native_amd64_arm64 & qa_multiarch_release_digest_match are BLOCKED (non-zero exit).
    if std::env::consts::ARCH != "aarch64" {
        assert!(!out_ops.status.success());
    }
    let ops_res: Value =
        serde_json::from_slice(&fs::read(tmp.path().join("ops-single-arch/results.json")).unwrap())
            .unwrap();
    let ops_arr = ops_res["results"].as_array().unwrap();
    assert_eq!(ops_arr.len(), 20);

    let pass_count = ops_arr.iter().filter(|r| r["status"] == "PASS").count();
    let blocked_ids: Vec<&str> = ops_arr
        .iter()
        .filter(|r| r["status"] == "BLOCKED")
        .map(|r| r["case_id"].as_str().unwrap())
        .collect();
    if std::env::consts::ARCH != "aarch64" {
        assert_eq!(pass_count, 18, "all 18 host-verifiable ops cases must pass");
        assert!(blocked_ids.contains(&"OPS-01-007"));
        assert!(blocked_ids.contains(&"QA-01-009"));
    }

    // 3. Release contract rejects incomplete evidence
    let out_rel_incomplete = Command::new(cp_verify_bin())
        .args([
            "--repo-root",
            real.to_str().unwrap(),
            "--artifacts-dir",
            tmp.path().to_str().unwrap(),
            "--run-id",
            "rel-incomplete",
            "release",
        ])
        .current_dir(&real)
        .output()
        .unwrap();
    assert!(!out_rel_incomplete.status.success());
}
