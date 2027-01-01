use crate::helpers::{
    build_valid_full_artifacts, current_repo_meta, repo_root, run_cp_verify, run_release_against,
};
use chrono::{Duration, Utc};
use serde_json::{json, Value};
use std::fs;
use tempfile::TempDir;

#[test]
fn qa_release_validator_negatives() {
    let meta = current_repo_meta();
    let real = repo_root();

    // Baseline: complete valid 232/232 artifacts PASS with exit code 0.
    {
        let tmp = TempDir::new().unwrap();
        build_valid_full_artifacts(tmp.path(), &meta);
        let out = run_release_against(&real, tmp.path(), "e11-rel-pass");
        assert!(
            out.status.success(),
            "baseline 232/232 release must pass: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let audit: Value = serde_json::from_slice(
            &fs::read(tmp.path().join("e11-rel-pass/evidence/release_audit.json")).unwrap(),
        )
        .unwrap();
        assert_eq!(audit["passed"], true);
        assert_eq!(audit["overall_denominator"], 232);
        assert_eq!(audit["overall_numerator"], 232);
        assert_eq!(audit["cleanup_verified"], true);
    }

    // (1) Missing requirement ID in acceptance/requirements.json
    {
        let repo_tmp = TempDir::new().unwrap();
        let art_tmp = TempDir::new().unwrap();
        build_valid_full_artifacts(art_tmp.path(), &meta);
        fs::copy(
            real.join("REQUIREMENTS.md"),
            repo_tmp.path().join("REQUIREMENTS.md"),
        )
        .unwrap();
        fs::copy(real.join("Cargo.lock"), repo_tmp.path().join("Cargo.lock")).unwrap();
        fs::create_dir_all(repo_tmp.path().join("web")).unwrap();
        fs::copy(
            real.join("web/pnpm-lock.yaml"),
            repo_tmp.path().join("web/pnpm-lock.yaml"),
        )
        .unwrap();
        fs::create_dir_all(repo_tmp.path().join("acceptance")).unwrap();
        let mut doc: Value =
            serde_json::from_slice(&fs::read(real.join("acceptance/requirements.json")).unwrap())
                .unwrap();
        doc["requirement_ids"].as_array_mut().unwrap().pop();
        fs::write(
            repo_tmp.path().join("acceptance/requirements.json"),
            serde_json::to_string_pretty(&doc).unwrap(),
        )
        .unwrap();

        let out = run_cp_verify(&[
            "--repo-root",
            repo_tmp.path().to_str().unwrap(),
            "--artifacts-dir",
            art_tmp.path().to_str().unwrap(),
            "--run-id",
            "e11-neg-missing-req",
            "release",
            "--candidate-commit",
            &meta.git_commit,
        ]);
        assert!(
            !out.status.success(),
            "(1) must reject missing requirement ID"
        );
    }

    // (2) SKIPPED / BLOCKED / FAIL / PENDING cases
    for status in ["SKIPPED", "BLOCKED", "FAIL", "PENDING"] {
        let tmp = TempDir::new().unwrap();
        build_valid_full_artifacts(tmp.path(), &meta);
        let p = tmp.path().join("run-local/results.json");
        let mut doc: Value = serde_json::from_slice(&fs::read(&p).unwrap()).unwrap();
        doc["results"][0]["status"] = json!(status);
        doc["results"][0]["retest_history"] = json!([]);
        fs::write(&p, serde_json::to_string_pretty(&doc).unwrap()).unwrap();
        let out = run_release_against(&real, tmp.path(), "e11-neg-status");
        assert!(!out.status.success(), "(2/7) must reject {status} status");
    }

    // (3) Empty evidence file
    {
        let tmp = TempDir::new().unwrap();
        build_valid_full_artifacts(tmp.path(), &meta);
        let p = tmp.path().join("run-local/results.json");
        let doc: Value = serde_json::from_slice(&fs::read(&p).unwrap()).unwrap();
        let ev = doc["results"][0]["evidence_path"].as_str().unwrap();
        fs::write(tmp.path().join("run-local").join(ev), "   \n").unwrap();
        let out = run_release_against(&real, tmp.path(), "e11-neg-empty-ev");
        assert!(!out.status.success(), "(3) must reject empty evidence file");
    }

    // (4) Version / commit / lockfile mismatch
    for (field, bad) in [
        (
            "git_commit",
            json!("0000000000000000000000000000000000000000"),
        ),
        ("cargo_lock_sha256", json!("bad-cargo-sha")),
        ("pnpm_lock_sha256", json!("bad-pnpm-sha")),
    ] {
        let tmp = TempDir::new().unwrap();
        build_valid_full_artifacts(tmp.path(), &meta);
        let mp = tmp.path().join("run-local/manifest.json");
        let mut m: Value = serde_json::from_slice(&fs::read(&mp).unwrap()).unwrap();
        m[field] = bad;
        fs::write(&mp, serde_json::to_string_pretty(&m).unwrap()).unwrap();
        let out = run_release_against(&real, tmp.path(), "e11-neg-ver");
        assert!(!out.status.success(), "(4) must reject {field} mismatch");
    }

    // (5) Stale report exceeding max_report_age_hours
    {
        let tmp = TempDir::new().unwrap();
        build_valid_full_artifacts(tmp.path(), &meta);
        let mp = tmp.path().join("run-local/manifest.json");
        let mut m: Value = serde_json::from_slice(&fs::read(&mp).unwrap()).unwrap();
        let stale = (Utc::now() - Duration::hours(12)).to_rfc3339();
        m["started_at_utc"] = json!((Utc::now() - Duration::hours(13)).to_rfc3339());
        m["finished_at_utc"] = json!(stale);
        m["report_generated_at_utc"] = json!(stale);
        fs::write(&mp, serde_json::to_string_pretty(&m).unwrap()).unwrap();
        let out = run_cp_verify(&[
            "--repo-root",
            real.to_str().unwrap(),
            "--artifacts-dir",
            tmp.path().to_str().unwrap(),
            "--run-id",
            "e11-neg-stale",
            "release",
            "--max-report-age-hours",
            "1",
        ]);
        assert!(!out.status.success(), "(5) must reject stale report");
    }

    // (6) First PASS then FAIL in retest_history without subsequent PASS retest
    {
        let tmp = TempDir::new().unwrap();
        build_valid_full_artifacts(tmp.path(), &meta);
        let p = tmp.path().join("run-local/results.json");
        let mut doc: Value = serde_json::from_slice(&fs::read(&p).unwrap()).unwrap();
        let ev = doc["results"][0]["evidence_path"]
            .as_str()
            .unwrap()
            .to_string();
        doc["results"][0]["retest_history"] = json!([
            {
                "attempt": 1,
                "run_id": "run-local",
                "timestamp_utc": (Utc::now() - Duration::minutes(10)).to_rfc3339(),
                "status": "PASS",
                "actual_value": "passed first",
                "evidence_path": ev,
                "git_commit": meta.git_commit,
                "cargo_lock_sha256": meta.cargo_lock_sha256,
                "pnpm_lock_sha256": meta.pnpm_lock_sha256
            },
            {
                "attempt": 2,
                "run_id": "run-local",
                "timestamp_utc": (Utc::now() - Duration::minutes(5)).to_rfc3339(),
                "status": "FAIL",
                "actual_value": "failed retest",
                "evidence_path": ev,
                "git_commit": meta.git_commit,
                "cargo_lock_sha256": meta.cargo_lock_sha256,
                "pnpm_lock_sha256": meta.pnpm_lock_sha256
            }
        ]);
        fs::write(&p, serde_json::to_string_pretty(&doc).unwrap()).unwrap();
        let out = run_release_against(&real, tmp.path(), "e11-neg-pass-then-fail");
        assert!(!out.status.success(), "(6) must reject PASS->FAIL retest");
    }

    // (8) Unresolved defect_id or open_defects
    {
        let tmp = TempDir::new().unwrap();
        build_valid_full_artifacts(tmp.path(), &meta);
        let p = tmp.path().join("run-local/results.json");
        let mut doc: Value = serde_json::from_slice(&fs::read(&p).unwrap()).unwrap();
        doc["results"][0]["defect_id"] = json!("DEF-001");
        fs::write(&p, serde_json::to_string_pretty(&doc).unwrap()).unwrap();
        let out = run_release_against(&real, tmp.path(), "e11-neg-defect");
        assert!(
            !out.status.success(),
            "(8) must reject unresolved defect_id"
        );
    }

    // (9) Report-only directory without manifest.json / results.json
    {
        let tmp = TempDir::new().unwrap();
        build_valid_full_artifacts(tmp.path(), &meta);
        let ro = tmp.path().join("report-only");
        fs::create_dir_all(&ro).unwrap();
        fs::write(ro.join("report.md"), "# Fake Pass\n").unwrap();
        let out = run_release_against(&real, tmp.path(), "e11-neg-report-only");
        assert!(
            !out.status.success(),
            "(9) must reject report-only artifact"
        );
    }

    // (10) Non-zero exit code, smoke perf, unredacted secret, uncleaned live_manifest, and denominator removal
    {
        let tmp_exit = TempDir::new().unwrap();
        build_valid_full_artifacts(tmp_exit.path(), &meta);
        let mp = tmp_exit.path().join("run-local/manifest.json");
        let mut m: Value = serde_json::from_slice(&fs::read(&mp).unwrap()).unwrap();
        m["exit_code"] = json!(1);
        fs::write(&mp, serde_json::to_string_pretty(&m).unwrap()).unwrap();
        assert!(!run_release_against(&real, tmp_exit.path(), "e11-neg-exit")
            .status
            .success());

        let tmp_smoke = TempDir::new().unwrap();
        build_valid_full_artifacts(tmp_smoke.path(), &meta);
        let pmp = tmp_smoke.path().join("run-performance/manifest.json");
        let mut pm: Value = serde_json::from_slice(&fs::read(&pmp).unwrap()).unwrap();
        pm["perf_mode"] = json!("smoke");
        pm["eligible_for_perf_release"] = json!(false);
        fs::write(&pmp, serde_json::to_string_pretty(&pm).unwrap()).unwrap();
        assert!(
            !run_release_against(&real, tmp_smoke.path(), "e11-neg-smoke")
                .status
                .success()
        );

        let tmp_sec = TempDir::new().unwrap();
        build_valid_full_artifacts(tmp_sec.path(), &meta);
        let rp = tmp_sec.path().join("run-local/results.json");
        let doc: Value = serde_json::from_slice(&fs::read(&rp).unwrap()).unwrap();
        let ev = doc["results"][0]["evidence_path"].as_str().unwrap();
        let secret_val = format!("AKIA{}", "IOSFODNN7EXAMPLE");
        fs::write(
            tmp_sec.path().join("run-local").join(ev),
            format!("key={secret_val}\n"),
        )
        .unwrap();
        assert!(
            !run_release_against(&real, tmp_sec.path(), "e11-neg-secret")
                .status
                .success()
        );

        let tmp_uncleaned = TempDir::new().unwrap();
        build_valid_full_artifacts(tmp_uncleaned.path(), &meta);
        fs::write(
            tmp_uncleaned.path().join("run-live/live_manifest.json"),
            serde_json::to_string_pretty(&json!({
                "run_id": "run-live",
                "started_at_utc": Utc::now().to_rfc3339(),
                "git_commit": meta.git_commit,
                "account_allowlist": ["111122223333"],
                "allowed_regions": ["us-east-1"],
                "budget_cap_cents": 500,
                "estimated_spent_cents": 10,
                "run_tag_prefix": "cloudpilot:run-id=run-live",
                "state": "active",
                "resources": [],
                "delayed_billing_recheck": "pending",
                "preflight_errors": []
            }))
            .unwrap(),
        )
        .unwrap();
        assert!(
            !run_release_against(&real, tmp_uncleaned.path(), "e11-neg-live-unclean")
                .status
                .success()
        );

        // Removing 1 case from results.json leaves 231/232 and MUST fail (denominator immutable)
        let tmp_drop = TempDir::new().unwrap();
        build_valid_full_artifacts(tmp_drop.path(), &meta);
        let dp = tmp_drop.path().join("run-local/results.json");
        let mut ddoc: Value = serde_json::from_slice(&fs::read(&dp).unwrap()).unwrap();
        ddoc["results"].as_array_mut().unwrap().pop();
        fs::write(&dp, serde_json::to_string_pretty(&ddoc).unwrap()).unwrap();
        assert!(!run_release_against(&real, tmp_drop.path(), "e11-neg-drop")
            .status
            .success());
    }
}

#[test]
fn qa_multiarch_release_digest_match() {
    let meta = current_repo_meta();
    let real = repo_root();

    // 1. Operations run missing linux/arm64 digest MUST be rejected by release validator.
    let tmp_missing_arm = TempDir::new().unwrap();
    build_valid_full_artifacts(tmp_missing_arm.path(), &meta);
    let ops_mp = tmp_missing_arm.path().join("run-operations/manifest.json");
    let mut ops_m: Value = serde_json::from_slice(&fs::read(&ops_mp).unwrap()).unwrap();
    ops_m["image_digests"] = json!({
        "linux/amd64": "sha256:1111111111111111111111111111111111111111111111111111111111111111"
    });
    fs::write(&ops_mp, serde_json::to_string_pretty(&ops_m).unwrap()).unwrap();
    let out_missing = run_release_against(&real, tmp_missing_arm.path(), "e11-neg-arm-digest");
    assert!(
        !out_missing.status.success(),
        "release MUST reject operations run missing linux/arm64 digest"
    );

    // 2. Digest mismatch across sub-runs (e.g. local vs operations) MUST be rejected.
    let tmp_mismatch = TempDir::new().unwrap();
    build_valid_full_artifacts(tmp_mismatch.path(), &meta);
    let ops_mp2 = tmp_mismatch.path().join("run-operations/manifest.json");
    let mut ops_m2: Value = serde_json::from_slice(&fs::read(&ops_mp2).unwrap()).unwrap();
    ops_m2["image_digests"]["linux/arm64"] =
        json!("sha256:9999999999999999999999999999999999999999999999999999999999999999");
    fs::write(&ops_mp2, serde_json::to_string_pretty(&ops_m2).unwrap()).unwrap();
    let out_mismatch = run_release_against(&real, tmp_mismatch.path(), "e11-neg-digest-mismatch");
    assert!(
        !out_mismatch.status.success(),
        "release MUST reject cross-run image_digests mismatch"
    );

    // 3. Matching multi-arch digests across runs passes release validator and records final commit + digests.
    let tmp_ok = TempDir::new().unwrap();
    build_valid_full_artifacts(tmp_ok.path(), &meta);
    let out_ok = run_release_against(&real, tmp_ok.path(), "e11-ok-digest-match");
    assert!(out_ok.status.success());
    let rel_manifest: Value = serde_json::from_slice(
        &fs::read(tmp_ok.path().join("e11-ok-digest-match/manifest.json")).unwrap(),
    )
    .unwrap();
    assert_eq!(rel_manifest["git_commit"], meta.git_commit);
    assert!(rel_manifest["image_digests"]["linux/amd64"].is_string());
    assert!(rel_manifest["image_digests"]["linux/arm64"].is_string());

    // 4. Verify Dockerfile supports multi-arch linux/amd64 & linux/arm64 without QEMU and compose supports digest pinning.
    let dockerfile = fs::read_to_string(real.join("Dockerfile")).unwrap();
    assert!(dockerfile.contains("linux/amd64"));
    assert!(dockerfile.contains("linux/arm64"));
    assert!(dockerfile.contains("--platform=$BUILDPLATFORM"));
    let compose = fs::read_to_string(real.join("compose.yaml")).unwrap();
    assert!(compose.contains("CLOUDPILOT_IMAGE"));
}
