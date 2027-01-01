#![allow(dead_code)]

use chrono::{Duration as ChronoDuration, Utc};
use cp_core::{
    AccountId, AuthIdentityType, AuthPrincipal, AwsAccountId, Clock, CoreError, ErrorCode,
    InstanceId, InstancePowerState, IpAddressType, LightsailInstanceInfo, LightsailPortInfo, Role,
    SecretCipher, UserId, UserStatus,
};
use cp_db::db::{
    connect_pool_with_hygiene, run_migrations, DbPoolConfig, DbPools, DbPoolsConfig, DbRole,
};
use cp_db::repos::c04::{C04Repo, CreateAccountWithCredentialInput, NewCredentialBindingInput};
use cp_db::repos::d04::D04Repo;
use cp_http::common::async_trait;
use cp_http::common::axum::Router;
use cp_http::common::{
    serve_listener, AppState, AuthAuthenticator, AuthRequestMetadata, AuthenticatedSession,
    PresentedCredential,
};
use cp_http::routes::c12::C12CommandDeps;
use cp_http::routes::d04::{router_with_deps, D04HttpDeps};
use cp_jobs::commands::PgCommandBus;
use cp_jobs::jobs::hash_confirmation_token;
use cp_providers::aws::credentials::{encrypt_credential_payload, CloudCredentialSecretPayload};
use cp_providers::secrets::{AesGcmSecretCipher, KeyFilePolicy, MasterKeyRing};
use cp_sim::{SimAwsSuite, SimClock, WindowsAccessMode};
use serde_json::{json, Value};
use sqlx::postgres::PgPoolOptions;
use sqlx::PgPool;
use std::collections::BTreeMap;
use std::fs;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::Command;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tempfile::TempDir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use uuid::Uuid;

pub const TEST_ADMIN_PW: &str = "cp_d04_admin_pw";
pub const TEST_MIGRATOR_PW: &str = "cp_d04_migrator_pw";
pub const TEST_APP_PW: &str = "cp_d04_app_pw";
pub const TEST_SCANNER_PW: &str = "cp_d04_scanner_pw";
pub const TEST_SYSTEM_PW: &str = "cp_d04_system_pw";

pub struct EphemeralPg {
    container_name: Option<String>,
    external_base_url: Option<String>,
    external_db_name: Option<String>,
    pub admin_url: String,
    host_port: String,
    db_name: String,
}

impl EphemeralPg {
    pub async fn start() -> anyhow::Result<Self> {
        if let Ok(base_url) = std::env::var("CP_TEST_DATABASE_URL") {
            let db_name = format!("cp_d04_test_{}", Uuid::new_v4().simple());
            let admin_pool = PgPoolOptions::new()
                .max_connections(1)
                .acquire_timeout(Duration::from_secs(10))
                .connect(&base_url)
                .await?;
            sqlx::query(sqlx::AssertSqlSafe(format!(
                "CREATE DATABASE \"{db_name}\""
            )))
            .execute(&admin_pool)
            .await?;
            admin_pool.close().await;

            let (host_port, admin_url) = replace_db_in_url(&base_url, &db_name)?;
            let test_pool = PgPoolOptions::new()
                .max_connections(1)
                .connect(&admin_url)
                .await?;
            let version_num: i32 =
                sqlx::query_scalar("SELECT current_setting('server_version_num')::int")
                    .fetch_one(&test_pool)
                    .await?;
            test_pool.close().await;
            assert!(
                version_num >= 170_000,
                "expected PostgreSQL >= 17, got server_version_num={version_num}"
            );

            return Ok(Self {
                container_name: None,
                external_base_url: Some(base_url),
                external_db_name: Some(db_name.clone()),
                admin_url,
                host_port,
                db_name,
            });
        }

        let container_name = format!("cp-d04-pg17-{}", Uuid::new_v4().simple());
        let db_name = "cloudpilot_test".to_string();

        let output = Command::new("docker")
            .args([
                "run",
                "-d",
                "--name",
                &container_name,
                "--label",
                "com.cloudpilot.test=D04",
                "--label",
                "com.cloudpilot.ephemeral=true",
                "-e",
                "POSTGRES_USER=postgres",
                "-e",
                &format!("POSTGRES_PASSWORD={TEST_ADMIN_PW}"),
                "-e",
                &format!("POSTGRES_DB={db_name}"),
                "-p",
                "127.0.0.1::5432",
                "postgres:17-alpine",
                "-c",
                "max_connections=100",
                "-c",
                "fsync=off",
                "-c",
                "full_page_writes=off",
            ])
            .output()?;

        if !output.status.success() {
            anyhow::bail!(
                "failed to start ephemeral postgres:17-alpine container: {}",
                String::from_utf8_lossy(&output.stderr)
            );
        }

        let guard = Self {
            container_name: Some(container_name.clone()),
            external_base_url: None,
            external_db_name: None,
            admin_url: String::new(),
            host_port: String::new(),
            db_name: db_name.clone(),
        };

        let port_out = Command::new("docker")
            .args(["port", &container_name, "5432/tcp"])
            .output()?;
        if !port_out.status.success() {
            anyhow::bail!(
                "failed to resolve mapped port for {container_name}: {}",
                String::from_utf8_lossy(&port_out.stderr)
            );
        }
        let port_stdout = String::from_utf8_lossy(&port_out.stdout);
        let host_port = port_stdout
            .lines()
            .map(str::trim)
            .find(|l| !l.is_empty())
            .ok_or_else(|| anyhow::anyhow!("empty docker port output"))?
            .to_string();

        let admin_url = format!("postgres://postgres:{TEST_ADMIN_PW}@{host_port}/{db_name}");

        let start = Instant::now();
        loop {
            if let Ok(pool) = PgPoolOptions::new()
                .max_connections(1)
                .acquire_timeout(Duration::from_secs(2))
                .connect(&admin_url)
                .await
            {
                let version_res: Result<i32, _> =
                    sqlx::query_scalar("SELECT current_setting('server_version_num')::int")
                        .fetch_one(&pool)
                        .await;
                pool.close().await;
                if let Ok(version_num) = version_res {
                    assert!(
                        version_num >= 170_000,
                        "expected PostgreSQL >= 17, got server_version_num={version_num}"
                    );
                    break;
                }
            }
            if start.elapsed() > Duration::from_secs(30) {
                anyhow::bail!("timed out waiting for postgres:17-alpine ({host_port})");
            }
            std::thread::yield_now();
        }

        std::mem::forget(guard);
        Ok(Self {
            container_name: Some(container_name),
            external_base_url: None,
            external_db_name: None,
            admin_url,
            host_port,
            db_name,
        })
    }

    pub fn role_url(&self, role: DbRole, password: &str) -> anyhow::Result<String> {
        if let Some(ref base) = self.external_base_url {
            return replace_user_and_db_in_url(base, role.pg_role_name(), password, &self.db_name);
        }
        Ok(format!(
            "postgres://{}:{}@{}/{}",
            role.pg_role_name(),
            password,
            self.host_port,
            self.db_name
        ))
    }

    pub async fn connect_admin_and_migrate(&self) -> anyhow::Result<PgPool> {
        let admin_pool = connect_pool_with_hygiene(
            &DbPoolConfig::new(&self.admin_url)
                .with_min_connections(1)
                .with_max_connections(4),
        )
        .await?;
        run_migrations(&admin_pool).await?;
        self.provision_role_passwords(&admin_pool).await?;
        Ok(admin_pool)
    }

    pub async fn provision_role_passwords(&self, admin_pool: &PgPool) -> anyhow::Result<()> {
        for stmt in [
            format!("ALTER ROLE cp_migrator WITH PASSWORD '{TEST_MIGRATOR_PW}'"),
            format!("ALTER ROLE cp_app WITH PASSWORD '{TEST_APP_PW}'"),
            format!("ALTER ROLE cp_scanner WITH PASSWORD '{TEST_SCANNER_PW}'"),
            format!("ALTER ROLE cp_system WITH PASSWORD '{TEST_SYSTEM_PW}'"),
        ] {
            sqlx::query(sqlx::AssertSqlSafe(stmt))
                .execute(admin_pool)
                .await?;
        }
        Ok(())
    }

    pub fn pools_config(&self) -> anyhow::Result<DbPoolsConfig> {
        Ok(DbPoolsConfig::from_urls(
            self.role_url(DbRole::Migrator, TEST_MIGRATOR_PW)?,
            self.role_url(DbRole::App, TEST_APP_PW)?,
            self.role_url(DbRole::Scanner, TEST_SCANNER_PW)?,
            self.role_url(DbRole::System, TEST_SYSTEM_PW)?,
        ))
    }

    pub async fn cleanup(self) {
        if let (Some(base_url), Some(db_name)) = (
            self.external_base_url.as_deref(),
            self.external_db_name.as_deref(),
        ) {
            if let Ok(pool) = PgPoolOptions::new()
                .max_connections(1)
                .connect(base_url)
                .await
            {
                let _ = sqlx::query(
                    "SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname = $1 AND pid <> pg_backend_pid()",
                )
                .bind(db_name)
                .execute(&pool)
                .await;
                let _ = sqlx::query(sqlx::AssertSqlSafe(format!(
                    "DROP DATABASE IF EXISTS \"{db_name}\""
                )))
                .execute(&pool)
                .await;
                pool.close().await;
            }
        }
        drop(self);
    }
}

impl Drop for EphemeralPg {
    fn drop(&mut self) {
        if let Some(name) = self.container_name.take() {
            let _ = Command::new("docker")
                .args(["rm", "-f", "-v", &name])
                .output();
        }
    }
}

fn replace_db_in_url(url: &str, new_db: &str) -> anyhow::Result<(String, String)> {
    let without_scheme = url
        .strip_prefix("postgres://")
        .or_else(|| url.strip_prefix("postgresql://"))
        .ok_or_else(|| anyhow::anyhow!("unsupported postgres URL scheme"))?;
    let (auth_and_host, query) = match without_scheme.split_once('?') {
        Some((left, q)) => (left, Some(q)),
        None => (without_scheme, None),
    };
    let (authority, _old_db) = auth_and_host.split_once('/').unwrap_or((auth_and_host, ""));
    let host_port = authority
        .split_once('@')
        .map(|(_, hp)| hp)
        .unwrap_or(authority)
        .to_string();
    let rebuilt = match query {
        Some(q) => format!("postgres://{authority}/{new_db}?{q}"),
        None => format!("postgres://{authority}/{new_db}"),
    };
    Ok((host_port, rebuilt))
}

fn replace_user_and_db_in_url(
    url: &str,
    user: &str,
    password: &str,
    db: &str,
) -> anyhow::Result<String> {
    let (host_port, _) = replace_db_in_url(url, db)?;
    let query = url.split_once('?').map(|(_, q)| q);
    Ok(match query {
        Some(q) => format!("postgres://{user}:{password}@{host_port}/{db}?{q}"),
        None => format!("postgres://{user}:{password}@{host_port}/{db}"),
    })
}

pub fn make_test_cipher(dir: &Path) -> Arc<AesGcmSecretCipher> {
    let key_path = dir.join("master_key");
    let raw_key: [u8; 32] = [0x44; 32];
    fs::write(&key_path, raw_key).expect("write test master key");
    #[cfg(unix)]
    fs::set_permissions(&key_path, fs::Permissions::from_mode(0o400)).expect("chmod 0400");
    let ring = MasterKeyRing::from_file(1, &key_path, KeyFilePolicy::strict())
        .expect("load test master key");
    Arc::new(AesGcmSecretCipher::new(ring).expect("create cipher"))
}

pub fn make_temp_cipher() -> (TempDir, Arc<AesGcmSecretCipher>) {
    let tmp = TempDir::new().expect("tempdir");
    let cipher = make_test_cipher(tmp.path());
    (tmp, cipher)
}

pub fn make_principal(
    user_id: UserId,
    username: &str,
    role: Role,
    now: chrono::DateTime<Utc>,
    reauth_offset_secs: Option<i64>,
) -> AuthPrincipal {
    AuthPrincipal {
        user_id,
        external_id: Uuid::new_v4(),
        username: username.to_string(),
        role,
        status: UserStatus::Active,
        token_version: 1,
        identity_type: AuthIdentityType::ApiToken,
        session_id: None,
        api_token_id: None,
        scopes: vec!["*".to_string()],
        iana_timezone: "UTC".to_string(),
        mfa_verified: true,
        last_reauth_at: reauth_offset_secs.map(|s| now + ChronoDuration::seconds(s)),
    }
}

pub struct D04Fixture {
    pub admin: AuthPrincipal,
    pub member_a: AuthPrincipal,
    pub member_a_stale_reauth: AuthPrincipal,
    pub member_b: AuthPrincipal,
    pub readonly_u: AuthPrincipal,
    pub account_id: AccountId,
    pub aws_account_id: AwsAccountId,
    pub linux_inst_a: InstanceId,
    pub linux_cloud_a: String,
    pub win_default_inst_a: InstanceId,
    pub win_default_cloud_a: String,
    pub win_custom_inst_a: InstanceId,
    pub win_custom_cloud_a: String,
    pub ipv6_inst_a: InstanceId,
    pub ipv6_cloud_a: String,
    pub linux_inst_b: InstanceId,
    pub linux_cloud_b: String,
    pub linux_inst_ro: InstanceId,
    pub linux_cloud_ro: String,
}

pub async fn seed_d04_fixture(
    admin_pool: &PgPool,
    pools: &DbPools,
    cipher: &dyn SecretCipher,
    sim: &SimAwsSuite,
    now: chrono::DateTime<Utc>,
) -> anyhow::Result<D04Fixture> {
    let admin_id = UserId::new_v4();
    let member_a_id = UserId::new_v4();
    let member_b_id = UserId::new_v4();
    let readonly_id = UserId::new_v4();

    let mut tx = admin_pool.begin().await?;
    sqlx::query("SET LOCAL ROLE cp_migrator")
        .execute(&mut *tx)
        .await?;
    sqlx::query("SELECT set_config('app.system_scope', 'auth', true)")
        .execute(&mut *tx)
        .await?;

    for (uid, uname, role, mfa) in [
        (admin_id, "admin_d04", "super_admin", true),
        (member_a_id, "member_a_d04", "member", false),
        (member_b_id, "member_b_d04", "member", false),
        (readonly_id, "readonly_d04", "readonly", false),
    ] {
        sqlx::query(
            "INSERT INTO users (id, username, email, role, status, password_hash, mfa_required)
             VALUES ($1, $2, $3, $4, 'active', 'argon2id_placeholder', $5)",
        )
        .bind(uid.0)
        .bind(uname)
        .bind(format!("{uname}@example.test"))
        .bind(role)
        .bind(mfa)
        .execute(&mut *tx)
        .await?;
    }
    tx.commit().await?;

    let admin = make_principal(admin_id, "admin_d04", Role::SuperAdmin, now, Some(-10));
    let member_a = make_principal(member_a_id, "member_a_d04", Role::Member, now, Some(-10));
    let member_a_stale_reauth =
        make_principal(member_a_id, "member_a_d04", Role::Member, now, Some(-600));
    let member_b = make_principal(member_b_id, "member_b_d04", Role::Member, now, Some(-10));
    let readonly_u = make_principal(readonly_id, "readonly_d04", Role::Readonly, now, Some(-10));

    let account_id = AccountId::new_v4();
    let aws_account_id = AwsAccountId::parse("111122223333").unwrap();
    let cred_id = cp_core::CredentialId::new_v4();
    let enc_payload = encrypt_credential_payload(
        cipher,
        cred_id,
        &CloudCredentialSecretPayload::AccessKey {
            access_key_id: "AKIAIOSFODNN7EXAMPLE".to_string(),
            secret_access_key: "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY".to_string(),
        },
    )?;

    let c04_repo = C04Repo::new(pools.app.clone());
    c04_repo
        .create_account_with_credential(
            &admin,
            &CreateAccountWithCredentialInput {
                account_id,
                aws_account_id: aws_account_id.clone(),
                alias: "d04-shared-aws".to_string(),
                group_name: "default".to_string(),
                tags: BTreeMap::new(),
                credential: NewCredentialBindingInput {
                    credential_id: cred_id,
                    auth_mode: cp_core::CredentialKind::AccessKey,
                    label: "primary".to_string(),
                    access_key_id_masked: Some("AKIA...MPLE".to_string()),
                    role_arn: None,
                    source_credential_ref: None,
                    session_name: None,
                    session_duration_seconds: None,
                    encrypted_payload: enc_payload,
                    verified_caller_arn: "arn:aws:iam::111122223333:user/cp".to_string(),
                },
                initial_checks: vec![],
                request_id: "req_d04_seed".to_string(),
                source_ip: None,
            },
        )
        .await?;

    // Grants: admin, member_a (full actions incl firewall), member_b (NO firewall action to test grant check!), readonly_u
    let mut tx = admin_pool.begin().await?;
    sqlx::query("SET LOCAL ROLE cp_migrator")
        .execute(&mut *tx)
        .await?;
    sqlx::query(
        "SELECT set_config('app.current_user_id', $1, true), set_config('app.current_role', 'super_admin', true)",
    )
    .bind(admin_id.0.to_string())
    .execute(&mut *tx)
    .await?;

    let full_actions = vec![
        "create".to_string(),
        "start".to_string(),
        "stop".to_string(),
        "reboot".to_string(),
        "firewall".to_string(),
        "destroy".to_string(),
    ];
    let no_fw_actions = vec!["start".to_string(), "stop".to_string()];

    for (uid, actions, regions) in [
        (admin_id, &full_actions, None::<Vec<String>>),
        (
            member_a_id,
            &full_actions,
            Some(vec!["us-east-1".to_string(), "us-west-2".to_string()]),
        ),
        (
            member_b_id,
            &no_fw_actions,
            Some(vec!["us-east-1".to_string()]),
        ),
        (
            readonly_id,
            &full_actions,
            Some(vec!["us-east-1".to_string()]),
        ),
    ] {
        sqlx::query(
            "INSERT INTO user_account_grants (
                id, tenant_user_id, cloud_account_id, allowed_actions,
                allowed_regions, status, granted_by_user_id
            ) VALUES ($1, $2, $3, $4, $5, 'active', $6)",
        )
        .bind(Uuid::new_v4())
        .bind(uid.0)
        .bind(account_id.0)
        .bind(actions)
        .bind(regions)
        .bind(admin_id.0)
        .execute(&mut *tx)
        .await?;
    }

    let linux_inst_a = InstanceId::new_v4();
    let linux_cloud_a = format!("d04-lin-a-{}", &linux_inst_a.0.simple().to_string()[..8]);
    let win_default_inst_a = InstanceId::new_v4();
    let win_default_cloud_a = format!(
        "d04-win-def-{}",
        &win_default_inst_a.0.simple().to_string()[..8]
    );
    let win_custom_inst_a = InstanceId::new_v4();
    let win_custom_cloud_a = format!(
        "d04-win-cus-{}",
        &win_custom_inst_a.0.simple().to_string()[..8]
    );
    let ipv6_inst_a = InstanceId::new_v4();
    let ipv6_cloud_a = format!("d04-v6-a-{}", &ipv6_inst_a.0.simple().to_string()[..8]);
    let linux_inst_b = InstanceId::new_v4();
    let linux_cloud_b = format!("d04-lin-b-{}", &linux_inst_b.0.simple().to_string()[..8]);
    let linux_inst_ro = InstanceId::new_v4();
    let linux_cloud_ro = format!("d04-lin-ro-{}", &linux_inst_ro.0.simple().to_string()[..8]);

    let instances_seed = [
        (
            linux_inst_a,
            member_a_id,
            &linux_cloud_a,
            "linux",
            "ubuntu_24_04",
            "nano_3_0",
            "dualstack",
            json!({"key_pair_name": "custom-a-key"}),
        ),
        (
            win_default_inst_a,
            member_a_id,
            &win_default_cloud_a,
            "windows",
            "windows_server_2022",
            "small_win_3_0",
            "dualstack",
            json!({}),
        ),
        (
            win_custom_inst_a,
            member_a_id,
            &win_custom_cloud_a,
            "windows",
            "windows_server_2022",
            "small_win_3_0",
            "dualstack",
            json!({"key_pair_name": "my-win-rsa-key"}),
        ),
        (
            ipv6_inst_a,
            member_a_id,
            &ipv6_cloud_a,
            "linux",
            "ubuntu_24_04",
            "nano_ipv6_3_0",
            "ipv6",
            json!({}),
        ),
        (
            linux_inst_b,
            member_b_id,
            &linux_cloud_b,
            "linux",
            "ubuntu_24_04",
            "nano_3_0",
            "dualstack",
            json!({}),
        ),
        (
            linux_inst_ro,
            readonly_id,
            &linux_cloud_ro,
            "linux",
            "ubuntu_24_04",
            "nano_3_0",
            "dualstack",
            json!({}),
        ),
    ];

    for (iid, owner_id, cname, platform, bp, bundle, ip_type, tags) in instances_seed {
        let arn = format!(
            "arn:aws:lightsail:us-east-1:111122223333:Instance/{}",
            iid.0
        );
        let pub_v4: Option<cp_providers::egress::ipnet::IpNet> = if ip_type == "ipv6" {
            None
        } else {
            Some("198.51.100.42/32".parse().unwrap())
        };
        let v6_arr: Vec<cp_providers::egress::ipnet::IpNet> =
            vec!["2001:db8::42/128".parse().unwrap()];
        sqlx::query(
            "INSERT INTO instances (
                id, external_id, cloud_account_id, tenant_user_id, aws_account_id,
                region, availability_zone, cloud_name, display_alias, arn,
                resource_generation, cloud_created_at, platform, blueprint_id, bundle_id,
                power_state, lifecycle_state, ownership_status, ip_address_type,
                public_ipv4, ipv6_addresses, tags, version, last_synced_at
            ) VALUES (
                $1, $1, $2, $3, '111122223333',
                'us-east-1', 'us-east-1a', $4, $4, $5,
                1, $6, $7, $8, $9,
                'running', 'active', 'assigned', $10,
                $11, $12, $13, 1, $6
            )",
        )
        .bind(iid.0)
        .bind(account_id.0)
        .bind(owner_id.0)
        .bind(cname)
        .bind(arn)
        .bind(now - ChronoDuration::hours(2))
        .bind(platform)
        .bind(bp)
        .bind(bundle)
        .bind(ip_type)
        .bind(pub_v4)
        .bind(&v6_arr)
        .bind(tags)
        .execute(&mut *tx)
        .await?;
    }

    // Seed initial firewall rules on linux_inst_a: 22/TCP and 443/TCP (CP-VM04-002 preconditions)
    for (from_p, to_p) in [(22, 22), (443, 443)] {
        sqlx::query(
            "INSERT INTO firewall_rules (
                id, instance_id, tenant_user_id, cloud_account_id,
                protocol, from_port, to_port, cidrs, cidr_list_aliases,
                rule_source, sync_state, updated_at
            ) VALUES ($1, $2, $3, $4, 'tcp', $5, $6, ARRAY['0.0.0.0/0'], '{}', 'panel_managed', 'synced', $7)",
        )
        .bind(Uuid::new_v4())
        .bind(linux_inst_a.0)
        .bind(member_a_id.0)
        .bind(account_id.0)
        .bind(from_p)
        .bind(to_p)
        .bind(now)
        .execute(&mut *tx)
        .await?;
    }
    tx.commit().await?;

    // Seed matching instances in SimAwsSuite
    let seed_sim = |iid: InstanceId, cname: &str, ip_type: IpAddressType| LightsailInstanceInfo {
        name: cname.to_string(),
        arn: format!(
            "arn:aws:lightsail:us-east-1:111122223333:Instance/{}",
            iid.0
        ),
        created_at: now - ChronoDuration::hours(2),
        region: "us-east-1".to_string(),
        availability_zone: "us-east-1a".to_string(),
        blueprint_id: "ubuntu_24_04".to_string(),
        bundle_id: "nano_3_0".to_string(),
        state: InstancePowerState::Running,
        ip_address_type: ip_type,
        public_ipv4: if ip_type == IpAddressType::Ipv6 {
            None
        } else {
            Some(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 42)))
        },
        private_ipv4: Some(IpAddr::V4(Ipv4Addr::new(10, 0, 1, 12))),
        ipv6_addresses: vec![IpAddr::V6("2001:db8::42".parse::<Ipv6Addr>().unwrap())],
        is_static_ip: false,
        monthly_transfer_gb: Some(1024),
        tags: BTreeMap::new(),
    };
    sim.seed_instance(
        "111122223333",
        seed_sim(linux_inst_a, &linux_cloud_a, IpAddressType::Dualstack),
    );
    sim.seed_instance(
        "111122223333",
        seed_sim(
            win_default_inst_a,
            &win_default_cloud_a,
            IpAddressType::Dualstack,
        ),
    );
    sim.seed_instance(
        "111122223333",
        seed_sim(
            win_custom_inst_a,
            &win_custom_cloud_a,
            IpAddressType::Dualstack,
        ),
    );
    sim.seed_instance(
        "111122223333",
        seed_sim(ipv6_inst_a, &ipv6_cloud_a, IpAddressType::Ipv6),
    );
    sim.seed_instance(
        "111122223333",
        seed_sim(linux_inst_b, &linux_cloud_b, IpAddressType::Dualstack),
    );
    sim.seed_instance(
        "111122223333",
        seed_sim(linux_inst_ro, &linux_cloud_ro, IpAddressType::Dualstack),
    );

    // Seed SimAws ports on linux_cloud_a
    let sim_ctx = cp_core::CloudCallContext {
        account_id,
        aws_account_id: aws_account_id.clone(),
        region: "us-east-1".to_string(),
        credential_id: cred_id,
        credential_version: 1,
        request_id: cp_core::RequestId::new(),
    };
    cp_core::LightsailClient::put_instance_public_ports(
        sim,
        &sim_ctx,
        &linux_cloud_a,
        &[
            LightsailPortInfo {
                protocol: "tcp".to_string(),
                from_port: 22,
                to_port: 22,
                cidrs: vec!["0.0.0.0/0".to_string()],
                cidr_list_aliases: vec![],
            },
            LightsailPortInfo {
                protocol: "tcp".to_string(),
                from_port: 443,
                to_port: 443,
                cidrs: vec!["0.0.0.0/0".to_string()],
                cidr_list_aliases: vec![],
            },
        ],
    )
    .await?;

    sim.set_windows_access_mode(
        "111122223333",
        "us-east-1",
        &win_default_cloud_a,
        WindowsAccessMode::DefaultKeyPair {
            password: "WinRdpSecret!2026".to_string(),
        },
    );
    sim.set_windows_access_mode(
        "111122223333",
        "us-east-1",
        &win_custom_cloud_a,
        WindowsAccessMode::CustomKeyPair {
            key_pair_name: "my-win-rsa-key".to_string(),
            ciphertext: "BASE64_RSA_CIPHERTEXT_USER_CUSTOM".to_string(),
        },
    );
    sim.clear_recorded_calls();

    Ok(D04Fixture {
        admin,
        member_a,
        member_a_stale_reauth,
        member_b,
        readonly_u,
        account_id,
        aws_account_id,
        linux_inst_a,
        linux_cloud_a,
        win_default_inst_a,
        win_default_cloud_a,
        win_custom_inst_a,
        win_custom_cloud_a,
        ipv6_inst_a,
        ipv6_cloud_a,
        linux_inst_b,
        linux_cloud_b,
        linux_inst_ro,
        linux_cloud_ro,
    })
}

pub async fn seed_confirmation_token(
    admin_pool: &PgPool,
    user_id: UserId,
    raw_token: &str,
    action_type: &str,
    target_scope_digest_bytes: &[u8],
    params_digest_str: &str,
) -> anyhow::Result<()> {
    let token_hash = hash_confirmation_token(raw_token);
    let params_digest_bytes = cp_http::common::digest_str_to_bytes(params_digest_str)?;
    let mut tx = admin_pool.begin().await?;
    sqlx::query("SET LOCAL ROLE cp_migrator")
        .execute(&mut *tx)
        .await?;
    sqlx::query(
        "SELECT set_config('app.current_user_id', $1, true), set_config('app.current_role', 'super_admin', true)",
    )
    .bind(user_id.0.to_string())
    .execute(&mut *tx)
    .await?;

    sqlx::query(
        "INSERT INTO reauth_confirmations (
            user_id, token_hash, action_type, target_scope_digest, params_digest, expires_at
         ) VALUES ($1, $2, $3, $4, $5, $6)",
    )
    .bind(user_id.0)
    .bind(token_hash)
    .bind(action_type)
    .bind(target_scope_digest_bytes)
    .bind(params_digest_bytes)
    .bind(Utc::now() + ChronoDuration::minutes(5))
    .execute(&mut *tx)
    .await?;

    tx.commit().await?;
    Ok(())
}

#[derive(Clone)]
pub struct D04TestAuthenticator {
    pub admin: AuthPrincipal,
    pub member_a: AuthPrincipal,
    pub member_a_stale_reauth: AuthPrincipal,
    pub member_b: AuthPrincipal,
    pub readonly_u: AuthPrincipal,
}

#[async_trait]
impl AuthAuthenticator for D04TestAuthenticator {
    async fn authenticate(
        &self,
        credential: &PresentedCredential,
        _meta: &AuthRequestMetadata,
    ) -> cp_core::CoreResult<AuthenticatedSession> {
        match credential {
            PresentedCredential::BearerToken(t) if t == "tok_admin" => Ok(AuthenticatedSession {
                principal: self.admin.clone(),
                csrf_token: None,
            }),
            PresentedCredential::BearerToken(t) if t == "tok_member_a" => {
                Ok(AuthenticatedSession {
                    principal: self.member_a.clone(),
                    csrf_token: None,
                })
            }
            PresentedCredential::BearerToken(t) if t == "tok_member_a_stale" => {
                Ok(AuthenticatedSession {
                    principal: self.member_a_stale_reauth.clone(),
                    csrf_token: None,
                })
            }
            PresentedCredential::BearerToken(t) if t == "tok_member_b" => {
                Ok(AuthenticatedSession {
                    principal: self.member_b.clone(),
                    csrf_token: None,
                })
            }
            PresentedCredential::BearerToken(t) if t == "tok_readonly" => {
                Ok(AuthenticatedSession {
                    principal: self.readonly_u.clone(),
                    csrf_token: None,
                })
            }
            _ => Err(CoreError::new(
                ErrorCode::Unauthorized,
                "invalid test bearer token",
            )),
        }
    }
}

pub fn build_d04_test_router(
    pools: &DbPools,
    cipher: Arc<dyn SecretCipher>,
    sim: Arc<SimAwsSuite>,
    clock: Arc<SimClock>,
    fix: &D04Fixture,
) -> Router {
    let auth = Arc::new(D04TestAuthenticator {
        admin: fix.admin.clone(),
        member_a: fix.member_a.clone(),
        member_a_stale_reauth: fix.member_a_stale_reauth.clone(),
        member_b: fix.member_b.clone(),
        readonly_u: fix.readonly_u.clone(),
    });
    let app_state = AppState::default().with_authenticator(auth);
    let bus = Arc::new(
        PgCommandBus::new(pools.app.clone(), pools.system.clone())
            .with_clock(Arc::clone(&clock) as Arc<dyn Clock>),
    );
    let _c12 = C12CommandDeps::new(Arc::clone(&bus));
    let repo = D04Repo::new(pools.app.clone()).with_system_pool(pools.system.clone());
    let deps = D04HttpDeps::new(repo, bus, cipher)
        .with_lightsail(sim as Arc<dyn cp_core::LightsailClient>)
        .with_clock(clock as Arc<dyn Clock>);

    Router::new()
        .nest("/api/v1", router_with_deps(deps))
        .with_state(app_state)
}

pub struct RawHttpResponse {
    pub status: u16,
    pub headers: BTreeMap<String, String>,
    pub body: String,
}

impl RawHttpResponse {
    pub fn json(&self) -> Value {
        serde_json::from_str(&self.body).unwrap_or_else(|e| {
            panic!(
                "failed to decode JSON ({e}): status={} body={}",
                self.status, self.body
            )
        })
    }
}

pub async fn spawn_router(router: Router) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("local_addr");
    tokio::spawn(async move {
        let _ = serve_listener(listener, router).await;
    });
    addr
}

pub async fn send_http(
    addr: SocketAddr,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: &str,
) -> RawHttpResponse {
    let mut stream = TcpStream::connect(addr).await.expect("connect");
    let mut req = format!(
        "{method} {path} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\nContent-Length: {}\r\n",
        body.len()
    );
    for (k, v) in headers {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    req.push_str("\r\n");
    req.push_str(body);
    stream.write_all(req.as_bytes()).await.expect("write");

    let mut raw = String::new();
    stream.read_to_string(&mut raw).await.expect("read");
    let (head, resp_body) = raw.split_once("\r\n\r\n").expect("http split");
    let mut lines = head.lines();
    let status_line = lines.next().expect("status line");
    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .expect("status code")
        .parse()
        .expect("parse status");
    let mut resp_headers = BTreeMap::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            resp_headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
        }
    }
    let decoded_body = if resp_headers
        .get("transfer-encoding")
        .is_some_and(|v| v.eq_ignore_ascii_case("chunked"))
    {
        decode_chunked(resp_body)
    } else {
        resp_body.to_string()
    };
    RawHttpResponse {
        status,
        headers: resp_headers,
        body: decoded_body,
    }
}

fn decode_chunked(raw: &str) -> String {
    let mut out = String::new();
    let mut rest = raw;
    while let Some((size_line, after_size)) = rest.split_once("\r\n") {
        let size_hex = size_line.split(';').next().unwrap_or("").trim();
        let Ok(size) = usize::from_str_radix(size_hex, 16) else {
            break;
        };
        if size == 0 {
            break;
        }
        if after_size.len() < size {
            break;
        }
        out.push_str(&after_size[..size]);
        rest = after_size[size..].strip_prefix("\r\n").unwrap_or("");
    }
    out
}

pub fn valid_test_ed25519_pubkey(comment: &str) -> String {
    format!(
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIKurq6urq6urq6urq6urq6urq6urq6urq6urq6urq6ur {comment}"
    )
}

pub fn _unused_json_marker() -> Value {
    json!({})
}
