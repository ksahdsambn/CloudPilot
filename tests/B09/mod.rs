//! Stage B task B09 integration test suite (`OPS-01` Docker, Compose & Cold-Start Secrets).

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("tests/ must have repo root parent")
        .to_path_buf()
}

fn read_utf8(rel: &str) -> String {
    let path = repo_root().join(rel);
    fs::read_to_string(&path).unwrap_or_else(|e| panic!("failed to read {}: {e}", path.display()))
}

#[test]
fn b09_deliverables_exist_and_use_lf_line_endings() {
    let files = [
        "Dockerfile",
        "compose.yaml",
        ".env.example",
        "scripts/init-secrets",
        "deploy/Caddyfile.example",
        "deploy/nginx.conf.example",
        "deploy/compose.external-db.yaml",
        "deploy/systemd/cloudpilot-soak.service.example",
        "deploy/README.md",
    ];

    for rel in files {
        let content = read_utf8(rel);
        assert!(!content.is_empty(), "{rel} must not be empty");
        assert!(
            !content.contains("\r\n"),
            "{rel} must use LF line endings (found CRLF)"
        );
    }

    let init_script = repo_root().join("scripts/init-secrets");
    let mode = fs::metadata(&init_script)
        .expect("stat init-secrets")
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(
        mode, 0o755,
        "scripts/init-secrets must have 0755 mode, got {mode:o}"
    );
}

#[test]
fn b09_dockerfile_enforces_pinned_multiarch_nonroot_and_clean_deps() {
    let df = read_utf8("Dockerfile");

    for required in [
        "--platform=$BUILDPLATFORM",
        "node:24.23.0-alpine@sha256:",
        "pnpm@10.28.1",
        "rust:1.100.1-alpine3.21@sha256:",
        "alpine:3.21@sha256:",
        "--frozen-lockfile",
        "--locked",
        "linux/amd64",
        "linux/arm64",
        "ca-certificates",
        "tzdata",
        "postgresql17-client",
        "NOTICE",
        "THIRD_PARTY_LICENSES",
        "10001",
        "USER 10001:10001",
        "EXPOSE 8080",
        "HEALTHCHECK",
        "/healthz",
        "web/dist",
    ] {
        assert!(df.contains(required), "Dockerfile missing `{required}`");
    }

    let lower = df.to_ascii_lowercase();
    for forbidden in ["wrangler", "workerd", "turnstile", "workers-types"] {
        assert!(
            !lower.contains(forbidden),
            "Dockerfile must not reference deprecated `{forbidden}`"
        );
    }
}

#[test]
fn b09_compose_enforces_nonroot_internal_postgres_and_restricted_secrets() {
    let compose = read_utf8("compose.yaml");

    for required in [
        "postgres:17-alpine@sha256:",
        "10001",
        "${CLOUDPILOT_BIND_HOST:-127.0.0.1}:${CLOUDPILOT_PORT:-8080}:8080",
        "./secrets/master_key",
        "./secrets/db_password",
        "./secrets/backup_key",
        "condition: service_healthy",
        "stop_grace_period:",
        "internal: true",
        "cloudpilot_pgdata:",
        "cloudpilot_data:",
        "cloudpilot_backups:",
        "profiles: [\"init\"]",
    ] {
        assert!(
            compose.contains(required),
            "compose.yaml missing `{required}`"
        );
    }

    // Verify postgres service section does not publish host ports.
    let pg_start = compose.find("  postgres:").expect("postgres service");
    let cp_start = compose.find("  cloudpilot:").expect("cloudpilot service");
    let pg_section = &compose[pg_start..cp_start];
    assert!(
        !pg_section.contains("ports:"),
        "postgres service must NOT publish any host ports"
    );
    assert!(
        !pg_section.contains("cloudpilot_egress"),
        "postgres service must only attach to internal network"
    );
}

#[test]
fn b09_env_example_and_deploy_docs_cover_required_contracts() {
    let env_ex = read_utf8(".env.example");
    for required in [
        "CLOUDPILOT_BIND_HOST=127.0.0.1",
        "CLOUDPILOT_PORT=8080",
        "CP_PUBLIC_ORIGIN=",
        "CP_COOKIE_SECURE=",
        "CP_TRUSTED_PROXIES=",
        "CP_DATABASE_URL=",
        "CP_DNS_ENABLED=false",
        "CP_NOTIFICATIONS_ENABLED=false",
    ] {
        assert!(
            env_ex.contains(required),
            ".env.example missing `{required}`"
        );
    }
    for forbidden in ["AKIA", "BEGIN PRIVATE KEY", "BEGIN RSA PRIVATE KEY"] {
        assert!(
            !env_ex.contains(forbidden),
            ".env.example must not contain real secret material `{forbidden}`"
        );
    }

    let readme = read_utf8("deploy/README.md");
    for required in [
        "./scripts/init-secrets",
        "docker compose config --quiet",
        "cloudpilot admin bootstrap",
        "localhost",
        "master_key",
        "backup_key",
        "Docker Engine",
        "Docker Compose",
    ] {
        assert!(
            readme.contains(required),
            "deploy/README.md missing `{required}`"
        );
    }
}

#[test]
fn b09_cold_start_init_secrets_idempotency_and_compose_config() {
    let temp = tempfile::tempdir().expect("create tempdir");
    let dir = temp.path();

    fs::create_dir_all(dir.join("scripts")).unwrap();
    fs::create_dir_all(dir.join("deploy")).unwrap();

    fs::copy(repo_root().join("compose.yaml"), dir.join("compose.yaml")).unwrap();
    fs::copy(repo_root().join(".env.example"), dir.join(".env")).unwrap();
    fs::copy(repo_root().join("Dockerfile"), dir.join("Dockerfile")).unwrap();
    fs::copy(
        repo_root().join("deploy/compose.external-db.yaml"),
        dir.join("deploy/compose.external-db.yaml"),
    )
    .unwrap();

    let init_dest = dir.join("scripts/init-secrets");
    fs::copy(repo_root().join("scripts/init-secrets"), &init_dest).unwrap();
    fs::set_permissions(&init_dest, fs::Permissions::from_mode(0o755)).unwrap();

    // 1. Validate `docker compose config --quiet` BEFORE ./scripts/init-secrets (missing ./secrets).
    let before = Command::new("docker")
        .args(["compose", "config", "--quiet"])
        .current_dir(dir)
        .output()
        .expect("run docker compose config --quiet before init-secrets");
    assert!(
        before.status.success(),
        "docker compose config --quiet failed before init-secrets: {}",
        String::from_utf8_lossy(&before.stderr)
    );

    // 2. Create a deterministic test `cloudpilot` CLI shim that simulates `cloudpilot secrets init --dir <dir>`.
    let mock_bin = dir.join("mock-cloudpilot.sh");
    fs::write(
        &mock_bin,
        r#"#!/usr/bin/env sh
set -eu
if [ "${1:-}" = "secrets" ] && [ "${2:-}" = "init" ] && [ "${3:-}" = "--dir" ]; then
    target_dir="$4"
    mkdir -p "$target_dir"
    chmod 0700 "$target_dir"
    for name in master_key db_password backup_key; do
        if [ ! -e "$target_dir/$name" ]; then
            umask 0377
            printf  %s-%s\n "$name" "$$" > "$target_dir/$name"
        fi
    done
    exit 0
fi
exit 1
"#,
    )
    .unwrap();
    fs::set_permissions(&mock_bin, fs::Permissions::from_mode(0o755)).unwrap();

    // First cold-start run of ./scripts/init-secrets
    let run1 = Command::new(&init_dest)
        .env("CLOUDPILOT_BIN", &mock_bin)
        .current_dir(dir)
        .output()
        .expect("run init-secrets first time");
    assert!(
        run1.status.success(),
        "first init-secrets failed: {}",
        String::from_utf8_lossy(&run1.stderr)
    );

    let secrets_dir = dir.join("secrets");
    let dir_mode = fs::metadata(&secrets_dir).unwrap().permissions().mode() & 0o777;
    assert_eq!(
        dir_mode, 0o700,
        "secrets dir must be 0700, got {dir_mode:o}"
    );

    let mut first_contents = Vec::new();
    for name in ["master_key", "db_password", "backup_key"] {
        let p = secrets_dir.join(name);
        assert!(p.exists(), "{name} must exist after init-secrets");
        let f_mode = fs::metadata(&p).unwrap().permissions().mode() & 0o777;
        assert_eq!(f_mode, 0o400, "{name} must be 0400, got {f_mode:o}");
        let bytes = fs::read(&p).unwrap();
        assert!(!bytes.is_empty(), "{name} must be non-empty");
        first_contents.push((name, bytes));
    }

    // Second run of ./scripts/init-secrets: MUST be idempotent and never overwrite existing keys.
    let run2 = Command::new(&init_dest)
        .env("CLOUDPILOT_BIN", &mock_bin)
        .current_dir(dir)
        .output()
        .expect("run init-secrets second time");
    assert!(
        run2.status.success(),
        "second init-secrets failed: {}",
        String::from_utf8_lossy(&run2.stderr)
    );

    for (name, expected_bytes) in first_contents {
        let actual = fs::read(secrets_dir.join(name)).unwrap();
        assert_eq!(
            actual, expected_bytes,
            "{name} was overwritten on repeated init-secrets run!"
        );
    }

    // 3. Validate `docker compose config --quiet` AFTER ./scripts/init-secrets.
    let after = Command::new("docker")
        .args(["compose", "config", "--quiet"])
        .current_dir(dir)
        .output()
        .expect("run docker compose config --quiet after init-secrets");
    assert!(
        after.status.success(),
        "docker compose config --quiet failed after init-secrets: {}",
        String::from_utf8_lossy(&after.stderr)
    );

    // 4. Validate external PostgreSQL override compose config.
    let ext = Command::new("docker")
        .args([
            "compose",
            "-f",
            "compose.yaml",
            "-f",
            "deploy/compose.external-db.yaml",
            "config",
            "--services",
        ])
        .current_dir(dir)
        .output()
        .expect("run external-db compose config");
    assert!(
        ext.status.success(),
        "external-db compose config failed: {}",
        String::from_utf8_lossy(&ext.stderr)
    );
    let services = String::from_utf8_lossy(&ext.stdout);
    assert_eq!(services.trim(), "cloudpilot");
}
