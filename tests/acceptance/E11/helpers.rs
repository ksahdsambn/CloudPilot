use chrono::{DateTime, Duration, Utc};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::OnceLock;
use tempfile::TempDir;

pub const EXPECTED_REQ_SHA256: &str =
    "11e6d6b7408c42738c00155713e4b6215e6cd71e0bc9a067ba3ade050f5a25a8";

pub fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("tests/ parent must be repo root")
        .to_path_buf()
}

pub fn cp_verify_bin() -> &'static PathBuf {
    static BIN: OnceLock<PathBuf> = OnceLock::new();
    BIN.get_or_init(|| {
        if let Ok(p) = std::env::var("CP_VERIFY_BIN") {
            let path = PathBuf::from(p);
            if path.is_file() {
                return path;
            }
        }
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

pub fn run_cp_verify(args: &[&str]) -> Output {
    Command::new(cp_verify_bin())
        .args(args)
        .current_dir(repo_root())
        .output()
        .expect("failed to execute cp-verify")
}

#[derive(Clone)]
pub struct RepoMeta {
    pub git_commit: String,
    pub cargo_lock_sha256: String,
    pub pnpm_lock_sha256: String,
    pub requirements_sha256: String,
}

pub fn current_repo_meta() -> RepoMeta {
    static META: OnceLock<RepoMeta> = OnceLock::new();
    META.get_or_init(|| {
        let tmp = TempDir::new().expect("tempdir");
        let out = run_cp_verify(&[
            "--repo-root",
            repo_root().to_str().unwrap(),
            "--artifacts-dir",
            tmp.path().to_str().unwrap(),
            "--run-id",
            "e11-meta-probe",
            "cleanup",
        ]);
        assert!(
            out.status.success(),
            "cleanup meta probe failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let manifest: Value = serde_json::from_slice(
            &fs::read(tmp.path().join("e11-meta-probe").join("manifest.json")).unwrap(),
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

pub fn load_requirements_doc() -> Value {
    let raw = fs::read(repo_root().join("acceptance").join("requirements.json")).unwrap();
    serde_json::from_slice(&raw).unwrap()
}

pub fn load_requirements_cases() -> Vec<Value> {
    load_requirements_doc()["cases"].as_array().unwrap().clone()
}

pub struct SyntheticRunSpec<'a> {
    pub run_id: &'a str,
    pub mode: &'a str,
    pub perf_mode: Option<&'a str>,
    pub eligible_for_perf_release: Option<bool>,
    pub finished_at: DateTime<Utc>,
    pub exit_code: i32,
    pub cleanup_verified: bool,
    pub cases_for_env: Vec<(&'a str, &'a str, &'a str)>,
}

pub fn write_synthetic_run(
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

pub fn build_valid_full_artifacts(artifacts_dir: &Path, meta: &RepoMeta) {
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

pub fn run_release_against(repo: &Path, artifacts_dir: &Path, run_id: &str) -> Output {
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
