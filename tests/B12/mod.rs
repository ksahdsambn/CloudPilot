//! Stage B task B12 (`CF-01` License, Dependency, Cleanup & Outbound Network Audit)
//! integration test suite.

use serde_json::Value;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use tempfile::TempDir;

const EXPECTED_CLOUDFUSE_MIT_SHA256: &str =
    "fdd4dfea89674f5d482a1c66e16149b30b41b3afbdd68e20d3ba00fd5b659943";

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("tests/Cargo.toml has repo root parent")
        .to_path_buf()
}

fn audit_script() -> PathBuf {
    repo_root().join("compliance").join("audit_deps.py")
}

fn run_audit(args: &[&str]) -> Output {
    Command::new("python3")
        .arg(audit_script())
        .args(args)
        .output()
        .expect("failed to execute python3 compliance/audit_deps.py")
}

fn create_clean_fixture_repo() -> TempDir {
    let tmp = tempfile::tempdir().expect("create tempdir");
    let root = tmp.path();
    let real = repo_root();

    // Copy real license/upstream/lock/manifest files for clean baseline fixture.
    fs::create_dir_all(root.join("docs/upstream")).expect("mkdir docs/upstream");
    fs::create_dir_all(root.join("web")).expect("mkdir web");
    fs::create_dir_all(root.join("crates/cloudpilot/src/runtime")).expect("mkdir crates/runtime");
    fs::create_dir_all(root.join("crates/cp-providers/src/dns")).expect("mkdir dns");
    fs::create_dir_all(root.join("compliance")).expect("mkdir compliance");

    for rel in [
        "LICENSE",
        "NOTICE",
        "THIRD_PARTY_LICENSES",
        "rust-toolchain.toml",
        "docs/upstream/cloudfuse_MIT_LICENSE.txt",
        "docs/upstream/source_mapping.md",
        "compliance/policy.json",
        "web/package.json",
        "web/pnpm-lock.yaml",
        "crates/cp-providers/src/dns/cloudflare.rs",
        "crates/cloudpilot/src/runtime/mod.rs",
    ] {
        fs::copy(real.join(rel), root.join(rel)).expect("copy baseline fixture file");
    }

    // Minimal valid Cargo.toml + Cargo.lock for offline negative fixture mutations.
    fs::write(
        root.join("Cargo.toml"),
        r#"[workspace]
resolver = "2"
members = ["crates/cloudpilot"]

[workspace.package]
version = "0.1.0"
edition = "2021"
license = "Apache-2.0"

[workspace.dependencies]
tokio = "1.55"
aws-sdk-lightsail = "1.146"
"#,
    )
    .expect("write fixture Cargo.toml");

    fs::write(
        root.join("crates/cloudpilot/Cargo.toml"),
        r#"[package]
name = "cloudpilot"
version = "0.1.0"
edition = "2021"
license = "Apache-2.0"

[[bin]]
name = "cloudpilot"
path = "src/main.rs"

[dependencies]
tokio.workspace = true
aws-sdk-lightsail.workspace = true
"#,
    )
    .expect("write fixture cloudpilot Cargo.toml");

    fs::write(root.join("crates/cloudpilot/src/main.rs"), "fn main() {}\n")
        .expect("write fixture main.rs");

    fs::write(
        root.join("Cargo.lock"),
        r#"version = 3

[[package]]
name = "cloudpilot"
version = "0.1.0"
dependencies = [
 "tokio",
 "aws-sdk-lightsail",
]

[[package]]
name = "tokio"
version = "1.55.0"
source = "registry+https://github.com/rust-lang/crates.io-index"

[[package]]
name = "aws-sdk-lightsail"
version = "1.146.0"
source = "registry+https://github.com/rust-lang/crates.io-index"
"#,
    )
    .expect("write fixture Cargo.lock");

    tmp
}

#[test]
fn b12_contract_stub_compiles() {
    let req_id = cp_core::RequestId::new();
    assert!(req_id.0.starts_with("req_"));
}

#[test]
fn b12_cf01_live_workspace_compliance_audit_passes() {
    let root = repo_root();
    let root_str = root.to_str().expect("utf8 repo root");
    let out = run_audit(&["--repo-root", root_str, "--json"]);
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        out.status.success(),
        "live compliance audit failed (exit {:?}):\nstdout:\n{stdout}\nstderr:\n{stderr}",
        out.status.code()
    );

    let report: Value = serde_json::from_str(&stdout).expect("valid JSON audit report");
    assert_eq!(report["passed"], Value::Bool(true));
    assert_eq!(report["error_count"], Value::from(0));
    assert_eq!(
        report["checks"]["licenses"]["details"]["cloudfuse_mit_sha256"],
        Value::String(EXPECTED_CLOUDFUSE_MIT_SHA256.to_string())
    );
    assert!(
        report["checks"]["deps"]["details"]["resolved_x86_64-unknown-linux-gnu"]
            .as_u64()
            .unwrap_or(0)
            > 100
    );
    assert!(
        report["checks"]["deps"]["details"]["cloudpilot_tree_crates"]
            .as_u64()
            .unwrap_or(0)
            > 50
    );
}

#[test]
fn b12_cf01_scripts_have_lf_and_executable_bits() {
    let root = repo_root();
    for rel in ["compliance/audit_deps.py", "compliance/audit.sh"] {
        let p = root.join(rel);
        assert!(p.is_file(), "missing script {rel}");
        let bytes = fs::read(&p).expect("read script bytes");
        assert!(
            !bytes.windows(2).any(|w| w == b"\r\n"),
            "{rel} must use LF line endings, found CRLF"
        );
        let mode = fs::metadata(&p).expect("stat script").permissions().mode();
        assert_ne!(mode & 0o111, 0, "{rel} must have executable bit set");
    }
}

#[test]
fn b12_cf01_dual_license_and_optional_cloudflare_dns_isolation() {
    let root = repo_root();
    let license_txt = fs::read_to_string(root.join("LICENSE")).expect("read LICENSE");
    assert!(license_txt.contains("Apache License"));
    assert!(license_txt.contains("Version 2.0, January 2004"));

    let notice_txt = fs::read_to_string(root.join("NOTICE")).expect("read NOTICE");
    assert!(notice_txt.contains("Apache License, Version 2.0"));
    assert!(notice_txt.contains("3f2c97d1385a3899900b094575c923213d20c66e"));

    let mit_txt = fs::read_to_string(root.join("docs/upstream/cloudfuse_MIT_LICENSE.txt"))
        .expect("read cloudfuse_MIT_LICENSE.txt");
    let tpl_txt =
        fs::read_to_string(root.join("THIRD_PARTY_LICENSES")).expect("read THIRD_PARTY_LICENSES");
    assert!(tpl_txt.contains(mit_txt.trim()));

    let inv_txt = fs::read_to_string(root.join("compliance/THIRD_PARTY_LICENSES.json"))
        .expect("read THIRD_PARTY_LICENSES.json");
    let inv: Value = serde_json::from_str(&inv_txt).expect("valid inventory JSON");
    assert_eq!(
        inv["project_license"],
        Value::String("Apache-2.0".to_string())
    );
    assert_eq!(
        inv["upstream"]["mit_sha256"],
        Value::String(EXPECTED_CLOUDFUSE_MIT_SHA256.to_string())
    );
    assert!(inv["rust_crates_count"].as_u64().unwrap_or(0) > 100);
    assert!(inv["npm_packages_count"].as_u64().unwrap_or(0) > 50);

    // Optional Cloudflare DNS adapter compiles cleanly without Workers/Wasm.
    assert_eq!(
        cp_providers::dns::cloudflare::CloudflareDnsModuleMarker::task_id(),
        "D11"
    );
    assert_eq!(
        cp_core::DnsProviderKind::Cloudflare,
        cp_core::DnsProviderKind::Cloudflare
    );
}

#[test]
fn b12_cf01_clean_synthetic_fixture_passes() {
    let tmp = create_clean_fixture_repo();
    let root_str = tmp.path().to_str().expect("utf8 tmp");
    let out = run_audit(&["--repo-root", root_str, "--skip-cargo-commands", "--json"]);
    assert!(
        out.status.success(),
        "clean synthetic fixture should pass: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn b12_cf01_negative_rejects_banned_rust_crates_in_manifests_and_lockfile() {
    let banned_manifest_crates = [
        "worker",
        "worker-build",
        "wasm-bindgen",
        "web-sys",
        "js-sys",
        "d1",
        "aws-sdk-ec2",
        "aliyun-cdt",
        "google-cloud-compute",
        "azure_mgmt_compute",
        "vultr",
        "digitalocean",
    ];

    for crate_name in banned_manifest_crates {
        let tmp = create_clean_fixture_repo();
        let cargo_path = tmp.path().join("crates/cloudpilot/Cargo.toml");
        let mut content = fs::read_to_string(&cargo_path).expect("read Cargo.toml");
        content.push_str(&format!("{crate_name} = \"0.1\"\n"));
        fs::write(&cargo_path, content).expect("write mutated Cargo.toml");

        let root_str = tmp.path().to_str().expect("utf8 tmp");
        let out = run_audit(&[
            "--repo-root",
            root_str,
            "--check",
            "deps",
            "--skip-cargo-commands",
        ]);
        assert!(
            !out.status.success(),
            "banned crate {crate_name} in Cargo.toml was not rejected!"
        );
    }

    // Also test getrandom wasm_js feature rejection
    {
        let tmp = create_clean_fixture_repo();
        let cargo_path = tmp.path().join("crates/cloudpilot/Cargo.toml");
        let mut content = fs::read_to_string(&cargo_path).expect("read Cargo.toml");
        content.push_str("getrandom = { version = \"0.4\", features = [\"wasm_js\"] }\n");
        fs::write(&cargo_path, content).expect("write mutated Cargo.toml");

        let root_str = tmp.path().to_str().expect("utf8 tmp");
        let out = run_audit(&[
            "--repo-root",
            root_str,
            "--check",
            "deps",
            "--skip-cargo-commands",
        ]);
        assert!(!out.status.success(), "getrandom wasm_js must be rejected");
    }

    // Also test banned crates in Cargo.lock
    for lock_crate in [
        "worker",
        "worker-build",
        "d1",
        "aws-sdk-ec2",
        "aliyun-cdt",
        "vultr",
        "digitalocean",
    ] {
        let tmp = create_clean_fixture_repo();
        let lock_path = tmp.path().join("Cargo.lock");
        let mut lock = fs::read_to_string(&lock_path).expect("read Cargo.lock");
        lock.push_str(&format!(
            "\n[[package]]\nname = \"{lock_crate}\"\nversion = \"0.1.0\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\n"
        ));
        fs::write(&lock_path, lock).expect("write mutated Cargo.lock");

        let root_str = tmp.path().to_str().expect("utf8 tmp");
        let out = run_audit(&[
            "--repo-root",
            root_str,
            "--check",
            "deps",
            "--skip-cargo-commands",
        ]);
        assert!(
            !out.status.success(),
            "banned crate {lock_crate} in Cargo.lock was not rejected!"
        );
    }
}

#[test]
fn b12_cf01_negative_rejects_banned_crates_in_metadata_and_cloudpilot_tree() {
    let tmp = create_clean_fixture_repo();
    let root = tmp.path();
    let meta_path = root.join("bad_metadata.json");
    let tree_path = root.join("bad_tree.txt");

    let bad_meta = serde_json::json!({
        "workspace_members": ["cloudpilot 0.1.0"],
        "packages": [
            {
                "id": "cloudpilot 0.1.0",
                "name": "cloudpilot",
                "version": "0.1.0",
                "license": "Apache-2.0",
                "source": null
            },
            {
                "id": "wasm-bindgen 0.2.100",
                "name": "wasm-bindgen",
                "version": "0.2.100",
                "license": "MIT OR Apache-2.0",
                "source": "registry+https://github.com/rust-lang/crates.io-index"
            },
            {
                "id": "evil-copyleft 1.0.0",
                "name": "evil-copyleft",
                "version": "1.0.0",
                "license": "GPL-3.0-only",
                "source": "registry+https://github.com/rust-lang/crates.io-index"
            }
        ],
        "resolve": {
            "nodes": [
                {"id": "cloudpilot 0.1.0"},
                {"id": "wasm-bindgen 0.2.100"},
                {"id": "evil-copyleft 1.0.0"}
            ]
        }
    });
    fs::write(&meta_path, bad_meta.to_string()).expect("write bad_metadata.json");
    fs::write(
        &tree_path,
        "cloudpilot v0.1.0\nweb-sys v0.3.70\njs-sys v0.3.70\n",
    )
    .expect("write bad_tree.txt");

    let root_str = root.to_str().expect("utf8 tmp");
    let meta_str = meta_path.to_str().expect("utf8 meta");
    let tree_str = tree_path.to_str().expect("utf8 tree");

    let out = run_audit(&[
        "--repo-root",
        root_str,
        "--metadata-json",
        meta_str,
        "--tree-file",
        tree_str,
        "--json",
    ]);
    assert!(
        !out.status.success(),
        "banned metadata & tree crates + GPL-3.0 license must fail"
    );
    let report: Value =
        serde_json::from_str(&String::from_utf8_lossy(&out.stdout)).expect("valid JSON report");
    assert_eq!(report["checks"]["licenses"]["passed"], Value::Bool(false));
    assert_eq!(report["checks"]["deps"]["passed"], Value::Bool(false));
}

#[test]
fn b12_cf01_negative_rejects_banned_npm_packages() {
    let banned_npm = [
        "wrangler",
        "miniflare",
        "@cloudflare/workers-types",
        "@cloudflare/turnstile",
        "workerd",
    ];

    for pkg in banned_npm {
        // 1. Injected into web/package.json
        {
            let tmp = create_clean_fixture_repo();
            let pj_path = tmp.path().join("web/package.json");
            let mut pj: Value =
                serde_json::from_str(&fs::read_to_string(&pj_path).expect("read package.json"))
                    .expect("parse package.json");
            pj["devDependencies"][pkg] = Value::String("^1.0.0".to_string());
            fs::write(&pj_path, pj.to_string()).expect("write mutated package.json");

            let out = run_audit(&[
                "--repo-root",
                tmp.path().to_str().expect("utf8 tmp"),
                "--check",
                "deps",
                "--skip-cargo-commands",
            ]);
            assert!(
                !out.status.success(),
                "banned npm package {pkg} in web/package.json was not rejected!"
            );
        }

        // 2. Injected transitively into web/pnpm-lock.yaml
        {
            let tmp = create_clean_fixture_repo();
            let lock_path = tmp.path().join("web/pnpm-lock.yaml");
            let mut lock = fs::read_to_string(&lock_path).expect("read pnpm-lock.yaml");
            lock.push_str(&format!(
                "\n  '{pkg}@1.0.0':\n    resolution: {{integrity: sha512-fake==}}\n"
            ));
            fs::write(&lock_path, lock).expect("write mutated pnpm-lock.yaml");

            let out = run_audit(&[
                "--repo-root",
                tmp.path().to_str().expect("utf8 tmp"),
                "--check",
                "deps",
                "--skip-cargo-commands",
            ]);
            assert!(
                !out.status.success(),
                "banned npm package {pkg} in web/pnpm-lock.yaml was not rejected!"
            );
        }
    }
}

#[test]
fn b12_cf01_negative_rejects_banned_source_artifacts_and_secrets() {
    // 1. wrangler.toml filename
    {
        let tmp = create_clean_fixture_repo();
        fs::write(tmp.path().join("wrangler.toml"), "name = \"cloudfuse\"\n")
            .expect("write wrangler.toml");
        let out = run_audit(&[
            "--repo-root",
            tmp.path().to_str().expect("utf8 tmp"),
            "--check",
            "source",
        ]);
        assert!(!out.status.success(), "wrangler.toml must be rejected");
    }

    // 2. wasm32-unknown-unknown target in rust-toolchain.toml
    {
        let tmp = create_clean_fixture_repo();
        fs::write(
            tmp.path().join("rust-toolchain.toml"),
            "[toolchain]\nchannel = \"1.100.1\"\ntargets = [\"wasm32-unknown-unknown\"]\n",
        )
        .expect("write rust-toolchain.toml");
        let out = run_audit(&[
            "--repo-root",
            tmp.path().to_str().expect("utf8 tmp"),
            "--skip-cargo-commands",
        ]);
        assert!(
            !out.status.success(),
            "wasm32-unknown-unknown must be rejected"
        );
    }

    // 3. Turnstile token / D1Database / signing.rs / hardcoded AWS key
    for (rel, body) in [
        (
            "web/src/Login.vue",
            "<script src=\"https://challenges.cloudflare.com/turnstile/v0/api.js\"></script>\n",
        ),
        (
            "crates/cloudpilot/src/worker_entry.rs",
            "#[event(fetch)]\npub async fn main(db: D1Database) {}\n",
        ),
        (
            "crates/cp-providers/src/signing.rs",
            "pub fn sign_v4() {}\n",
        ),
        (
            "crates/cloudpilot/src/leaked.rs",
            "const AWS_KEY: &str = \"AKIAIOSFODNN7EXAMPLE\";\n",
        ),
    ] {
        let tmp = create_clean_fixture_repo();
        let target = tmp.path().join(rel);
        fs::create_dir_all(target.parent().expect("parent")).expect("mkdir parent");
        fs::write(&target, body).expect("write banned source fixture");

        let out = run_audit(&[
            "--repo-root",
            tmp.path().to_str().expect("utf8 tmp"),
            "--check",
            "source",
        ]);
        assert!(
            !out.status.success(),
            "banned source artifact {rel} was not rejected!"
        );
    }
}

#[test]
fn b12_cf01_negative_rejects_tampered_licenses() {
    // 1. Corrupt cloudfuse_MIT_LICENSE.txt SHA-256
    {
        let tmp = create_clean_fixture_repo();
        fs::write(
            tmp.path().join("docs/upstream/cloudfuse_MIT_LICENSE.txt"),
            "MIT License - tampered\n",
        )
        .expect("tamper MIT license");
        let out = run_audit(&[
            "--repo-root",
            tmp.path().to_str().expect("utf8 tmp"),
            "--check",
            "licenses",
            "--skip-cargo-commands",
        ]);
        assert!(
            !out.status.success(),
            "tampered cloudfuse_MIT_LICENSE.txt must be rejected"
        );
    }

    // 2. Corrupt NOTICE attribution
    {
        let tmp = create_clean_fixture_repo();
        fs::write(tmp.path().join("NOTICE"), "CloudPilot\n").expect("tamper NOTICE");
        let out = run_audit(&[
            "--repo-root",
            tmp.path().to_str().expect("utf8 tmp"),
            "--check",
            "licenses",
            "--skip-cargo-commands",
        ]);
        assert!(!out.status.success(), "incomplete NOTICE must be rejected");
    }

    // 3. .gitmodules leak
    {
        let tmp = create_clean_fixture_repo();
        fs::write(
            tmp.path().join(".gitmodules"),
            "[submodule \"cloudfuse\"]\n\tpath = upstream\n",
        )
        .expect("write .gitmodules");
        let out = run_audit(&[
            "--repo-root",
            tmp.path().to_str().expect("utf8 tmp"),
            "--check",
            "licenses",
            "--skip-cargo-commands",
        ]);
        assert!(!out.status.success(), ".gitmodules leak must be rejected");
    }
}

#[test]
fn b12_cf01_docker_and_compose_audit_positive_and_negative() {
    // Positive: Dockerfile copies all 4 license artifacts, compose.yaml has no CF requirements
    {
        let tmp = create_clean_fixture_repo();
        fs::write(
            tmp.path().join("Dockerfile"),
            r#"FROM debian:bookworm-slim
COPY LICENSE /LICENSE
COPY NOTICE /NOTICE
COPY docs/upstream/cloudfuse_MIT_LICENSE.txt /licenses/cloudfuse_MIT_LICENSE.txt
COPY THIRD_PARTY_LICENSES /licenses/THIRD_PARTY_LICENSES.txt
ENTRYPOINT ["/usr/local/bin/cloudpilot", "serve"]
"#,
        )
        .expect("write compliant Dockerfile");
        fs::write(
            tmp.path().join("compose.yaml"),
            "services:\n  cloudpilot:\n    image: cloudpilot:latest\n",
        )
        .expect("write compliant compose.yaml");

        let out = run_audit(&[
            "--repo-root",
            tmp.path().to_str().expect("utf8 tmp"),
            "--check",
            "docker",
            "--require-docker",
        ]);
        assert!(
            out.status.success(),
            "compliant Dockerfile + compose.yaml should pass: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    // Negative: Dockerfile missing NOTICE / THIRD_PARTY_LICENSES
    {
        let tmp = create_clean_fixture_repo();
        fs::write(
            tmp.path().join("Dockerfile"),
            "FROM debian:bookworm-slim\nCOPY LICENSE /LICENSE\n",
        )
        .expect("write incomplete Dockerfile");
        fs::write(
            tmp.path().join("compose.yaml"),
            "services:\n  cloudpilot:\n    environment:\n      CF_API_TOKEN: ${CF_API_TOKEN:?required}\n",
        )
        .expect("write bad compose.yaml");

        let out = run_audit(&[
            "--repo-root",
            tmp.path().to_str().expect("utf8 tmp"),
            "--check",
            "docker",
            "--require-docker",
        ]);
        assert!(
            !out.status.success(),
            "non-compliant Dockerfile and compose.yaml must fail"
        );
    }
}

#[test]
fn b12_cf01_outbound_audit_accepts_aws_and_rejects_cloudflare_when_disabled() {
    let tmp = create_clean_fixture_repo();
    let clean_log = tmp.path().join("egress_clean.jsonl");
    let dirty_log = tmp.path().join("egress_dirty.jsonl");

    fs::write(
        &clean_log,
        "{\"host\":\"lightsail.us-east-1.amazonaws.com\",\"status\":200}\n{\"host\":\"sts.amazonaws.com\",\"status\":200}\n",
    )
    .expect("write clean egress log");
    fs::write(
        &dirty_log,
        "{\"host\":\"lightsail.us-east-1.amazonaws.com\",\"status\":200}\n{\"url\":\"https://api.cloudflare.com/client/v4/zones\",\"status\":403}\n",
    )
    .expect("write dirty egress log");

    let root_str = tmp.path().to_str().expect("utf8 tmp");

    let clean_out = run_audit(&[
        "--repo-root",
        root_str,
        "--check",
        "outbound",
        "--outbound-log",
        clean_log.to_str().expect("utf8 clean"),
    ]);
    assert!(
        clean_out.status.success(),
        "clean AWS egress log should pass: {}",
        String::from_utf8_lossy(&clean_out.stderr)
    );

    let dirty_out = run_audit(&[
        "--repo-root",
        root_str,
        "--check",
        "outbound",
        "--outbound-log",
        dirty_log.to_str().expect("utf8 dirty"),
    ]);
    assert!(
        !dirty_out.status.success(),
        "egress log with api.cloudflare.com when CF DNS is disabled must fail"
    );
}
