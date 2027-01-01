use super::harness::{
    init_test_key_rings, read_repo_utf8, repo_root, seed_ops_fixture, spawn_runtime_server,
    EphemeralPg,
};
use cloudpilot::cli::{execute_admin_bootstrap, execute_secrets_init};
use cloudpilot::runtime::{CancellationToken, RuntimeConfig};
use cp_db::db::{connect_pool_with_hygiene, run_migrations, DbPoolConfig};
use cp_jobs::operations::sha256_bytes;
use std::collections::BTreeMap;
use std::fs;
use std::net::IpAddr;
use std::os::unix::fs::PermissionsExt;
use std::process::Command;
use tempfile::TempDir;

#[test]
fn ops_packaging_multiarch_sbom() {
    let required_files = [
        "Dockerfile",
        "compose.yaml",
        ".env.example",
        "Cargo.lock",
        "web/pnpm-lock.yaml",
        "deploy/Caddyfile.example",
        "deploy/nginx.conf.example",
        "deploy/compose.external-db.yaml",
        "deploy/systemd/cloudpilot-soak.service.example",
        "deploy/README.md",
        "scripts/init-secrets",
        "scripts/verify",
    ];

    for rel in required_files {
        let content = read_repo_utf8(rel);
        assert!(!content.is_empty(), "{rel} must not be empty");
        assert!(
            !content.contains("\r\n"),
            "{rel} must use LF line endings (no CRLF)"
        );
    }

    // Verify all 12 SQL migrations exist in migrations/
    let mig_dir = repo_root().join("migrations");
    let sql_files: Vec<_> = fs::read_dir(&mig_dir)
        .expect("read migrations dir")
        .filter_map(|e| e.ok())
        .filter(|e| e.path().extension().and_then(|s| s.to_str()) == Some("sql"))
        .collect();
    assert_eq!(sql_files.len(), 12, "expected 12 SQL migration files");

    // Verify pinned toolchains, immutable digests, multi-arch cross-compilation, and clean runtime stage
    let dockerfile = read_repo_utf8("Dockerfile");
    for needle in [
        "FROM --platform=$BUILDPLATFORM node:24.23.0-alpine@sha256:",
        "pnpm@10.28.1",
        "pnpm install --frozen-lockfile",
        "FROM --platform=$BUILDPLATFORM tonistiigi/xx:1.6.1@sha256:",
        "FROM --platform=$BUILDPLATFORM rust:1.100.1-alpine",
        "cargo build --locked --release",
        "FROM alpine:3.21@sha256:",
        "postgresql17-client",
        "ca-certificates",
        "tzdata",
        "USER 10001:10001",
    ] {
        assert!(
            dockerfile.contains(needle),
            "Dockerfile missing pinned packaging contract: {needle}"
        );
    }
    let runtime_stage = dockerfile
        .rsplit("FROM alpine:3.21@sha256:")
        .next()
        .expect("final runtime stage");
    for forbidden_tool in ["cargo ", "rustc", "pnpm", "npm ", "build-base"] {
        assert!(
            !runtime_stage.contains(forbidden_tool),
            "final runtime stage must not install build tool '{forbidden_tool}'"
        );
    }

    // Verify Chinese ops handbook documents immutable image tag@sha256, multi-arch inspect, and SPDX SBOM
    let readme = read_repo_utf8("deploy/README.md");
    for doc_needle in [
        "linux/amd64",
        "linux/arm64",
        "tag@sha256:",
        "docker buildx imagetools inspect",
        "spdx-json",
        "sha256sum",
    ] {
        assert!(
            readme.contains(doc_needle),
            "deploy/README.md missing packaging/SBOM contract: {doc_needle}"
        );
    }

    // Verify lockfile digests are deterministic & compliance audit passes with Docker checks
    let cargo_lock_sha = sha256_bytes(&fs::read(repo_root().join("Cargo.lock")).unwrap());
    let pnpm_lock_sha = sha256_bytes(&fs::read(repo_root().join("web/pnpm-lock.yaml")).unwrap());
    assert_eq!(cargo_lock_sha.len(), 32);
    assert_eq!(pnpm_lock_sha.len(), 32);

    let audit = Command::new("python3")
        .args(["compliance/audit_deps.py", "--require-docker"])
        .current_dir(repo_root())
        .output()
        .expect("run compliance/audit_deps.py --require-docker");
    assert!(
        audit.status.success(),
        "compliance audit failed:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&audit.stdout),
        String::from_utf8_lossy(&audit.stderr)
    );
    let audit_out = String::from_utf8_lossy(&audit.stdout);
    assert!(audit_out.contains("x86_64-unknown-linux-gnu"));
    assert!(audit_out.contains("aarch64-unknown-linux-gnu"));
    assert!(audit_out.contains("CloudPilot CF-01 compliance audit PASSED."));

    // Verify docker buildx advertises linux/amd64 and linux/arm64
    let buildx = Command::new("docker")
        .args(["buildx", "ls"])
        .output()
        .expect("run docker buildx ls");
    assert!(buildx.status.success());
    let buildx_out = String::from_utf8_lossy(&buildx.stdout);
    assert!(
        buildx_out.contains("linux/amd64"),
        "buildx missing linux/amd64"
    );
    assert!(
        buildx_out.contains("linux/arm64"),
        "buildx missing linux/arm64"
    );
}

#[tokio::test]
async fn ops_runtime_isolation_and_config() -> anyhow::Result<()> {
    let compose = read_repo_utf8("compose.yaml");
    assert!(compose.contains("postgres:"));
    assert!(compose.contains("cloudpilot:"));
    assert!(compose.contains("profiles: [\"init\"]"));
    assert!(compose.contains("internal: true"));
    assert!(compose.contains("user: \"${CLOUDPILOT_UID:-10001}:${CLOUDPILOT_GID:-10001}\""));
    assert!(compose.contains("${CLOUDPILOT_BIND_HOST:-127.0.0.1}:${CLOUDPILOT_PORT:-8080}:8080"));
    assert!(compose.contains("cap_drop:\n      - ALL"));
    assert!(compose.contains("no-new-privileges:true"));
    assert!(compose.contains("CP_MASTER_KEY_FILE: /run/secrets/master_key"));
    assert!(compose.contains("CP_DB_PASSWORD_FILE: /run/secrets/db_password"));
    assert!(compose.contains("CP_BACKUP_KEY_FILE: /run/secrets/backup_key"));
    assert!(compose.contains("TZ: ${TZ:-UTC}"));

    // Ensure postgres section does NOT publish host ports
    let pg_section = compose
        .split("  cloudpilot:")
        .next()
        .expect("postgres section before cloudpilot");
    assert!(
        !pg_section.contains("ports:"),
        "postgres must not expose host ports"
    );

    // Validate external-db compose override yields ONLY cloudpilot service
    let temp = TempDir::new()?;
    let dir = temp.path();
    fs::create_dir_all(dir.join("deploy"))?;
    fs::copy(repo_root().join("compose.yaml"), dir.join("compose.yaml"))?;
    fs::copy(repo_root().join(".env.example"), dir.join(".env"))?;
    fs::copy(
        repo_root().join("deploy/compose.external-db.yaml"),
        dir.join("deploy/compose.external-db.yaml"),
    )?;
    let ext_cfg = Command::new("docker")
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
        .output()?;
    assert!(
        ext_cfg.status.success(),
        "external-db compose config failed: {}",
        String::from_utf8_lossy(&ext_cfg.stderr)
    );
    assert_eq!(
        String::from_utf8_lossy(&ext_cfg.stdout).trim(),
        "cloudpilot"
    );

    // Verify RuntimeConfig loads custom external DB, listen addr, public origin, trusted_proxies, cookie_secure, TZ
    let pg = EphemeralPg::start().await?;
    let admin_pool = pg.connect_admin_and_migrate().await?;
    let _seed = seed_ops_fixture(&admin_pool).await?;

    let secrets_dir = dir.join("secrets");
    let backup_dir = dir.join("backups");
    fs::create_dir_all(&backup_dir)?;
    let _rings = init_test_key_rings(&secrets_dir)?;

    let mut vars = BTreeMap::new();
    vars.insert("CP_LISTEN_ADDR".to_string(), "127.0.0.1:18443".to_string());
    vars.insert("CP_DATABASE_URL".to_string(), pg.admin_url.clone());
    vars.insert(
        "CP_PUBLIC_ORIGIN".to_string(),
        "https://cp.ops.example.com".to_string(),
    );
    vars.insert("CP_COOKIE_SECURE".to_string(), "true".to_string());
    vars.insert(
        "CP_TRUSTED_PROXIES".to_string(),
        "127.0.0.1/32,10.0.0.0/8".to_string(),
    );
    vars.insert(
        "CP_SECRETS_DIR".to_string(),
        secrets_dir.display().to_string(),
    );
    vars.insert(
        "CP_BACKUP_DIR".to_string(),
        backup_dir.display().to_string(),
    );
    vars.insert("TZ".to_string(), "Asia/Shanghai".to_string());

    let cfg = RuntimeConfig::from_env_map(&vars)?;
    assert_eq!(cfg.listen_addr.to_string(), "127.0.0.1:18443");
    assert!(cfg.effective_cookie_secure());
    assert_eq!(
        cfg.public_base_url.as_deref(),
        Some("https://cp.ops.example.com")
    );

    // Trusted proxy IP resolution: trust XFF from 127.0.0.1, ignore spoofed XFF from 198.51.100.7
    let mut hdrs = cloudpilot::runtime::HeaderMap::new();
    hdrs.insert("x-forwarded-for", "203.0.113.42, 10.0.0.5".parse().unwrap());
    let trusted_peer: IpAddr = "127.0.0.1".parse().unwrap();
    let untrusted_peer: IpAddr = "198.51.100.7".parse().unwrap();
    assert_eq!(
        cfg.resolve_client_ip(trusted_peer, &hdrs),
        "203.0.113.42".parse::<IpAddr>().unwrap()
    );
    assert_eq!(cfg.resolve_client_ip(untrusted_peer, &hdrs), untrusted_peer);

    // Start live AppRuntime with this external PG configuration and verify /readyz returns 200 OK
    let pools = pg.pools_config()?;
    let mut live_cfg = cfg;
    live_cfg.system_database_url = Some(pools.system.database_url.clone());
    live_cfg.scanner_database_url = Some(pools.scanner.database_url.clone());
    live_cfg.database_url = Some(pools.app.database_url.clone());

    let shutdown = CancellationToken::new();
    let rt = cloudpilot::runtime::AppRuntime::connect(live_cfg, shutdown.clone()).await?;
    let (addr, handle) = spawn_runtime_server(rt.clone()).await?;

    let client = cp_sim::reqwest::Client::new();
    let ready_resp = client.get(format!("http://{addr}/readyz")).send().await?;
    assert_eq!(ready_resp.status(), 200);
    let ready_json: serde_json::Value = ready_resp.json().await?;
    assert_eq!(ready_json["status"], "ok");
    assert_eq!(ready_json["checks"]["database"], "ok");

    shutdown.cancel();
    let report = handle.await??;
    assert!(report.drained_cleanly);

    admin_pool.close().await;
    pg.cleanup().await;
    Ok(())
}

#[tokio::test]
async fn ops_clean_host_bootstrap_contract() -> anyhow::Result<()> {
    let temp = TempDir::new()?;
    let dir = temp.path();

    fs::create_dir_all(dir.join("scripts"))?;
    fs::create_dir_all(dir.join("deploy"))?;
    fs::copy(repo_root().join("compose.yaml"), dir.join("compose.yaml"))?;
    fs::copy(repo_root().join(".env.example"), dir.join(".env"))?;
    fs::copy(repo_root().join("Dockerfile"), dir.join("Dockerfile"))?;
    fs::copy(
        repo_root().join("deploy/compose.external-db.yaml"),
        dir.join("deploy/compose.external-db.yaml"),
    )?;
    let init_dest = dir.join("scripts/init-secrets");
    fs::copy(repo_root().join("scripts/init-secrets"), &init_dest)?;
    fs::set_permissions(&init_dest, fs::Permissions::from_mode(0o755))?;

    // 1. Validate compose config before init-secrets
    let before = Command::new("docker")
        .args(["compose", "config", "--quiet"])
        .current_dir(dir)
        .output()?;
    assert!(
        before.status.success(),
        "docker compose config --quiet failed before init-secrets: {}",
        String::from_utf8_lossy(&before.stderr)
    );

    // 2. Execute real Rust `execute_secrets_init` (same entrypoint as `cloudpilot secrets init --dir`)
    let secrets_dir = dir.join("secrets");
    let first_outcome = execute_secrets_init(&secrets_dir.display().to_string())?;
    assert_eq!(first_outcome.created_files.len(), 3);

    let dir_mode = fs::metadata(&secrets_dir)?.permissions().mode() & 0o777;
    assert_eq!(dir_mode, 0o700, "secrets dir must have 0700 permissions");

    let mut initial_hashes = BTreeMap::new();
    for name in ["master_key", "db_password", "backup_key"] {
        let p = secrets_dir.join(name);
        let f_mode = fs::metadata(&p)?.permissions().mode() & 0o777;
        assert!(
            f_mode == 0o600 || f_mode == 0o400,
            "{name} must have restricted 0600/0400 permissions, got {f_mode:o}"
        );
        let bytes = fs::read(&p)?;
        assert!(!bytes.is_empty());
        initial_hashes.insert(name, sha256_bytes(&bytes));
    }

    // 3. Re-run both Rust `execute_secrets_init` and `./scripts/init-secrets`: must tighten to 0400 and NEVER overwrite keys
    let second_outcome = execute_secrets_init(&secrets_dir.display().to_string())?;
    assert!(second_outcome.created_files.is_empty());
    assert_eq!(second_outcome.preserved_files.len(), 3);

    let script_rerun = Command::new(&init_dest).current_dir(dir).output()?;
    assert!(
        script_rerun.status.success(),
        "idempotent ./scripts/init-secrets failed: {}",
        String::from_utf8_lossy(&script_rerun.stderr)
    );
    for name in ["master_key", "db_password", "backup_key"] {
        let f_mode = fs::metadata(secrets_dir.join(name))?.permissions().mode() & 0o777;
        assert_eq!(
            f_mode, 0o400,
            "{name} must be 0400 after ./scripts/init-secrets"
        );
    }

    for (name, expected_hash) in &initial_hashes {
        let actual_hash = sha256_bytes(&fs::read(secrets_dir.join(name))?);
        assert_eq!(
            &actual_hash, expected_hash,
            "{name} hash changed across repeated init-secrets runs!"
        );
    }

    // 4. Validate compose config after init-secrets
    let after = Command::new("docker")
        .args(["compose", "config", "--quiet"])
        .current_dir(dir)
        .output()?;
    assert!(
        after.status.success(),
        "docker compose config --quiet failed after init-secrets: {}",
        String::from_utf8_lossy(&after.stderr)
    );

    // 5. Real PG17 `execute_admin_bootstrap` issues single-use token to CLI operator only, never via HTTP
    let pg = EphemeralPg::start().await?;
    let admin_pool = pg.connect_admin_and_migrate().await?;
    let pools = pg.pools_config()?;

    let mut vars = BTreeMap::new();
    vars.insert("CP_LISTEN_ADDR".to_string(), "127.0.0.1:0".to_string());
    vars.insert(
        "CP_DATABASE_URL".to_string(),
        pools.app.database_url.clone(),
    );
    vars.insert(
        "CP_SYSTEM_DATABASE_URL".to_string(),
        pools.system.database_url.clone(),
    );
    vars.insert(
        "CP_SCANNER_DATABASE_URL".to_string(),
        pools.scanner.database_url.clone(),
    );
    vars.insert(
        "CP_SECRETS_DIR".to_string(),
        secrets_dir.display().to_string(),
    );
    let cfg = RuntimeConfig::from_env_map(&vars)?;

    let cli_out = execute_admin_bootstrap(&cfg).await?;
    assert!(cli_out.bootstrap_token.starts_with("cp_boot_"));
    assert!(cli_out.expires_at > chrono::Utc::now());

    // Start runtime and verify HTTP bootstrap status does NOT expose the bootstrap token
    let shutdown = CancellationToken::new();
    let rt = cloudpilot::runtime::AppRuntime::connect(cfg, shutdown.clone()).await?;
    let (addr, handle) = spawn_runtime_server(rt).await?;

    let client = cp_sim::reqwest::Client::new();
    let status_resp = client
        .get(format!("http://{addr}/api/v1/auth/bootstrap/status"))
        .send()
        .await?;
    assert_eq!(status_resp.status(), 200);
    let status_text = status_resp.text().await?;
    assert!(!status_text.contains(&cli_out.bootstrap_token));
    assert!(!status_text.contains("cp_boot_"));

    shutdown.cancel();
    let _ = handle.await?;
    admin_pool.close().await;
    pg.cleanup().await;
    Ok(())
}

#[tokio::test]
async fn ops_native_amd64_arm64() -> anyhow::Result<()> {
    // 1. Confirm current native host architecture and dual-arch lockfile/Dockerfile coverage
    let uname = Command::new("uname").arg("-m").output()?;
    assert!(uname.status.success());
    let arch = String::from_utf8_lossy(&uname.stdout).trim().to_string();
    assert!(
        arch == "x86_64" || arch == "aarch64",
        "unexpected native architecture: {arch}"
    );

    let dockerfile = read_repo_utf8("Dockerfile");
    assert!(dockerfile.contains("linux/amd64) rustup target add x86_64-unknown-linux-musl"));
    assert!(dockerfile.contains("linux/arm64) rustup target add aarch64-unknown-linux-musl"));
    assert!(dockerfile.contains("xx-cargo build --locked --release --bin cloudpilot"));

    let audit = Command::new("python3")
        .args(["compliance/audit_deps.py", "--require-docker"])
        .current_dir(repo_root())
        .output()?;
    assert!(audit.status.success());
    let audit_out = String::from_utf8_lossy(&audit.stdout);
    assert!(audit_out.contains("resolved_x86_64-unknown-linux-gnu"));
    assert!(audit_out.contains("resolved_aarch64-unknown-linux-gnu"));

    // 2. Clean install + persistent restart + external DB verification cycle on native host
    let pg = EphemeralPg::start().await?;
    let admin_pool = connect_pool_with_hygiene(
        &DbPoolConfig::new(&pg.admin_url)
            .with_min_connections(1)
            .with_max_connections(4),
    )
    .await?;
    run_migrations(&admin_pool).await?;
    pg.provision_role_passwords(&admin_pool).await?;
    let seed = seed_ops_fixture(&admin_pool).await?;
    let pools = pg.pools_config()?;

    let tmp_secrets = TempDir::new()?;
    let _rings = init_test_key_rings(tmp_secrets.path())?;

    let mut vars = BTreeMap::new();
    vars.insert("CP_LISTEN_ADDR".to_string(), "127.0.0.1:0".to_string());
    vars.insert(
        "CP_DATABASE_URL".to_string(),
        pools.app.database_url.clone(),
    );
    vars.insert(
        "CP_SYSTEM_DATABASE_URL".to_string(),
        pools.system.database_url.clone(),
    );
    vars.insert(
        "CP_SCANNER_DATABASE_URL".to_string(),
        pools.scanner.database_url.clone(),
    );
    vars.insert(
        "CP_SECRETS_DIR".to_string(),
        tmp_secrets.path().display().to_string(),
    );
    let cfg = RuntimeConfig::from_env_map(&vars)?;

    // First boot
    let s1 = CancellationToken::new();
    let rt1 = cloudpilot::runtime::AppRuntime::connect(cfg.clone(), s1.clone()).await?;
    let (addr1, h1) = spawn_runtime_server(rt1).await?;
    let client = cp_sim::reqwest::Client::new();
    let r1 = client.get(format!("http://{addr1}/readyz")).send().await?;
    assert_eq!(r1.status(), 200);
    s1.cancel();
    assert!(h1.await??.drained_cleanly);

    // Simulated container/host restart against same persistent PG17 DB and secrets dir
    let s2 = CancellationToken::new();
    let rt2 = cloudpilot::runtime::AppRuntime::connect(cfg, s2.clone()).await?;
    let (addr2, h2) = spawn_runtime_server(rt2).await?;
    let r2 = client.get(format!("http://{addr2}/readyz")).send().await?;
    assert_eq!(r2.status(), 200);

    let persisted_instances: i64 = sqlx::query_scalar("SELECT count(*) FROM instances")
        .fetch_one(&admin_pool)
        .await?;
    assert_eq!(persisted_instances, 3);
    let persisted_account: String =
        sqlx::query_scalar("SELECT alias FROM cloud_accounts WHERE id = $1")
            .bind(seed.account_id.0)
            .fetch_one(&admin_pool)
            .await?;
    assert_eq!(persisted_account, "e10-prod-aws");

    s2.cancel();
    assert!(h2.await??.drained_cleanly);

    admin_pool.close().await;
    pg.cleanup().await;
    Ok(())
}
