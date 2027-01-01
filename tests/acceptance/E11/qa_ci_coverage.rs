use crate::helpers::{current_repo_meta, load_requirements_doc, repo_root, EXPECTED_REQ_SHA256};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::process::Command;

#[test]
fn qa_ci_gates_and_deliverables() {
    let root = repo_root();

    // 1. Verify .github/workflows/ci.yml enforces all required CI gates.
    let ci_yml = fs::read_to_string(root.join(".github/workflows/ci.yml")).unwrap();
    for required_gate in [
        "cargo fmt --all --check",
        "cargo clippy --workspace --all-targets --locked -- -D warnings",
        "cargo test --workspace --locked",
        "codegen:api:check",
        "typecheck",
        "pnpm --dir web run build",
        "pnpm --dir web test",
        "compliance/audit_deps.py --require-docker",
        "docker compose config --quiet",
    ] {
        assert!(
            ci_yml.contains(required_gate),
            "ci.yml missing required gate `{required_gate}`"
        );
    }

    // 2. Verify required deliverables exist and are non-empty.
    let required_files = [
        "Cargo.toml",
        "Cargo.lock",
        "rust-toolchain.toml",
        "web/package.json",
        "web/pnpm-lock.yaml",
        "LICENSE",
        "NOTICE",
        "THIRD_PARTY_LICENSES",
        "docs/upstream/cloudfuse_MIT_LICENSE.txt",
        "docs/upstream/source_mapping.md",
        "Dockerfile",
        "compose.yaml",
        ".env.example",
        "deploy/Caddyfile.example",
        "deploy/nginx.conf.example",
        "deploy/compose.external-db.yaml",
        "deploy/README.md",
        "deploy/systemd/cloudpilot-soak.service.example",
        "scripts/verify",
        "scripts/init-secrets",
        "acceptance/requirements.json",
        "REQUIREMENTS.md",
    ];
    for rel in required_files {
        let path = root.join(rel);
        assert!(path.is_file(), "missing required deliverable: {rel}");
        assert!(
            fs::metadata(&path).unwrap().len() > 0,
            "deliverable must not be empty: {rel}"
        );
    }
    assert!(root.join("migrations").is_dir());
    assert!(fs::read_dir(root.join("migrations")).unwrap().count() >= 12);

    // 3. Verify zero real secrets in example configurations & compose.
    let akia_prefix = ["AKIA", "0"].concat();
    let priv_hdr = ["-----BEGIN ", "PRIVATE KEY-----"].concat();
    for cfg_rel in [
        ".env.example",
        "compose.yaml",
        "deploy/Caddyfile.example",
        "deploy/nginx.conf.example",
        "deploy/compose.external-db.yaml",
    ] {
        let text = fs::read_to_string(root.join(cfg_rel)).unwrap();
        assert!(
            !text.contains(&priv_hdr) && !text.contains(&akia_prefix),
            "secret pattern found in {cfg_rel}"
        );
    }

    // 4. Execute compliance source & docker checks + docker compose config --quiet.
    let audit_out = Command::new("python3")
        .args([
            "compliance/audit_deps.py",
            "--check",
            "source",
            "--require-docker",
            "--json",
        ])
        .current_dir(&root)
        .output()
        .expect("run audit_deps.py");
    assert!(
        audit_out.status.success(),
        "audit_deps.py source check failed: {}",
        String::from_utf8_lossy(&audit_out.stderr)
    );

    let docker_audit = Command::new("python3")
        .args([
            "compliance/audit_deps.py",
            "--check",
            "docker",
            "--require-docker",
            "--json",
        ])
        .current_dir(&root)
        .output()
        .expect("run audit_deps.py docker");
    assert!(
        docker_audit.status.success(),
        "audit_deps.py docker check failed: {}",
        String::from_utf8_lossy(&docker_audit.stderr)
    );

    let compose_out = Command::new("docker")
        .args(["compose", "config", "--quiet"])
        .current_dir(&root)
        .output()
        .expect("run docker compose config --quiet");
    assert!(
        compose_out.status.success(),
        "docker compose config --quiet failed: {}",
        String::from_utf8_lossy(&compose_out.stderr)
    );
}

#[test]
fn qa_requirements_coverage_audit() {
    let root = repo_root();

    // 1. Verify REQUIREMENTS.md normalized UTF-8 LF SHA-256 matches frozen baseline.
    let sha_out = Command::new("python3")
        .args([
            "-c",
            "import hashlib; raw=open('REQUIREMENTS.md','r',encoding='utf-8').read().replace('\\r\\n','\\n'); print(hashlib.sha256(raw.encode('utf-8')).hexdigest())",
        ])
        .current_dir(&root)
        .output()
        .expect("compute REQUIREMENTS.md sha256");
    assert!(sha_out.status.success());
    let actual_sha = String::from_utf8_lossy(&sha_out.stdout).trim().to_string();
    assert_eq!(
        actual_sha, EXPECTED_REQ_SHA256,
        "REQUIREMENTS.md normalized SHA-256 mismatch"
    );
    assert_eq!(current_repo_meta().requirements_sha256, EXPECTED_REQ_SHA256);

    // 2. Load and validate acceptance/requirements.json against all 27 requirement IDs & 232 combinations.
    let doc = load_requirements_doc();
    assert_eq!(doc["requirements_sha256"], EXPECTED_REQ_SHA256);

    let req_ids: Vec<String> = doc["requirement_ids"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap().to_string())
        .collect();
    assert_eq!(req_ids.len(), 27, "must have exactly 27 requirement IDs");

    let req_set: BTreeSet<String> = req_ids.iter().cloned().collect();
    assert_eq!(req_set.len(), 27, "requirement_ids must be unique");

    let cases = doc["cases"].as_array().unwrap();
    assert_eq!(cases.len(), 173);
    assert_eq!(doc["total_cases"], 173);
    assert_eq!(doc["total_env_combinations"], 232);

    let mut seen_case_ids = BTreeSet::new();
    let mut per_req_cases: BTreeMap<String, usize> =
        req_ids.iter().map(|id| (id.clone(), 0)).collect();
    let mut total_combos = 0usize;

    for c in cases {
        let cid = c["case_id"].as_str().unwrap();
        let rid = c["requirement_id"].as_str().unwrap();
        assert!(!cid.trim().is_empty());
        assert!(
            seen_case_ids.insert(cid.to_string()),
            "duplicate case_id {cid}"
        );
        assert!(
            req_set.contains(rid),
            "orphan case {cid} references unknown requirement_id {rid}"
        );
        assert!(!c["section"].as_str().unwrap().trim().is_empty());
        assert!(!c["clause"].as_str().unwrap().trim().is_empty());
        assert!(!c["preconditions"].as_str().unwrap().trim().is_empty());
        assert!(!c["input"].as_str().unwrap().trim().is_empty());
        assert!(!c["steps"].as_array().unwrap().is_empty());
        assert!(!c["expected"].as_str().unwrap().trim().is_empty());
        assert!(!c["test_id"].as_str().unwrap().trim().is_empty());
        assert!(!c["evidence_type"].as_str().unwrap().trim().is_empty());
        assert!(!c["owner_tasks"].as_array().unwrap().is_empty());
        assert!(!c["reviewer_task"].as_str().unwrap().trim().is_empty());

        let envs = c["required_envs"].as_array().unwrap();
        assert!(!envs.is_empty(), "case {cid} must require >= 1 env");
        let mut env_set = BTreeSet::new();
        for e in envs {
            let es = e.as_str().unwrap();
            assert!(
                matches!(es, "local" | "live" | "operations" | "performance"),
                "invalid env {es} on {cid}"
            );
            assert!(env_set.insert(es), "duplicate env {es} on {cid}");
            total_combos += 1;
        }
        *per_req_cases.get_mut(rid).unwrap() += 1;
    }

    assert_eq!(total_combos, 232);
    for (rid, count) in &per_req_cases {
        assert!(*count > 0, "requirement {rid} has 0 cases");
    }

    // 3. Reconcile upstream Stage A decompositions (88 + 85 == 173).
    let cases_1_8: Value =
        serde_json::from_slice(&fs::read(root.join("acceptance/spec/cases_1_8.json")).unwrap())
            .unwrap();
    let cases_9_15: Value =
        serde_json::from_slice(&fs::read(root.join("acceptance/ops/cases_9_15.json")).unwrap())
            .unwrap();
    assert_eq!(cases_1_8.as_array().unwrap().len(), 88);
    assert_eq!(cases_9_15.as_array().unwrap().len(), 85);

    // 4. Verify Section 16 deferred multi-cloud backlog items are NOT mixed into acceptance cases.
    for deferred_id in [
        "EC2-01", "ECS-01", "GCP-01", "AZURE-01", "VULTR-01", "DO-01",
    ] {
        assert!(!req_set.contains(deferred_id));
    }
}
