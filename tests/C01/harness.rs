use chrono::{TimeZone, Utc};
use cloudpilot::runtime::{Body, TowerServiceExt};
use cp_core::Clock;
use cp_db::db::{
    connect_pool_with_hygiene, run_migrations, DbPoolConfig, DbPools, DbPoolsConfig, DbRole,
};
use cp_db::repos::c01::C01Repo;
use cp_domain::identity::crypto::sha256_bytes;
use cp_domain::identity::{IdentityConfig, IdentityService};
use cp_http::common::axum::{body::to_bytes, Extension, Router};
use cp_http::common::http::{header::CONTENT_TYPE, HeaderMap, Method, Request, StatusCode};
use cp_http::common::{AppState, SESSION_COOKIE_NAME, X_CSRF_TOKEN_HEADER};
use cp_http::routes::build_router;
use cp_http::routes::c01::C01HttpState;
use cp_providers::secrets::{AesGcmSecretCipher, MasterKey, MasterKeyRing};
use cp_sim::SimClock;
use serde_json::{json, Value};
use sqlx::postgres::PgPoolOptions;
use sqlx::PgPool;
use std::process::Command;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tempfile::TempDir;
use uuid::Uuid;

pub const TEST_ADMIN_PW: &str = "cp_c01_admin_pw";
pub const TEST_MIGRATOR_PW: &str = "cp_c01_migrator_pw";
pub const TEST_APP_PW: &str = "cp_c01_app_pw";
pub const TEST_SCANNER_PW: &str = "cp_c01_scanner_pw";
pub const TEST_SYSTEM_PW: &str = "cp_c01_system_pw";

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
            let db_name = format!("cp_c01_test_{}", Uuid::new_v4().simple());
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

        let container_name = format!("cp-c01-pg17-{}", Uuid::new_v4().simple());
        let db_name = "cloudpilot_test".to_string();

        let output = Command::new("docker")
            .args([
                "run",
                "-d",
                "--name",
                &container_name,
                "--label",
                "com.cloudpilot.test=C01",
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
                "max_connections=120",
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

        let deadline = Instant::now() + Duration::from_secs(30);
        let mut last_err: Option<String>;
        loop {
            match PgPoolOptions::new()
                .max_connections(1)
                .acquire_timeout(Duration::from_secs(2))
                .connect(&admin_url)
                .await
            {
                Ok(pool) => {
                    let version_num: i32 =
                        sqlx::query_scalar("SELECT current_setting('server_version_num')::int")
                            .fetch_one(&pool)
                            .await?;
                    pool.close().await;
                    assert!(
                        version_num >= 170_000,
                        "expected PostgreSQL >= 17, got server_version_num={version_num}"
                    );
                    break;
                }
                Err(e) => {
                    last_err = Some(e.to_string());
                    if Instant::now() >= deadline {
                        anyhow::bail!(
                            "postgres:17-alpine container {container_name} failed readiness in 30s: {:?}",
                            last_err
                        );
                    }
                    tokio::time::sleep(Duration::from_millis(250)).await;
                }
            }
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

    pub async fn connect_admin_and_migrate(&self) -> anyhow::Result<PgPool> {
        let admin_pool = connect_pool_with_hygiene(
            &DbPoolConfig::new(&self.admin_url)
                .with_min_connections(1)
                .with_max_connections(8),
        )
        .await?;
        run_migrations(&admin_pool).await?;
        self.provision_role_passwords(&admin_pool).await?;
        Ok(admin_pool)
    }

    pub async fn provision_role_passwords(&self, admin_pool: &PgPool) -> anyhow::Result<()> {
        for (role, pw) in [
            ("cp_migrator", TEST_MIGRATOR_PW),
            ("cp_app", TEST_APP_PW),
            ("cp_scanner", TEST_SCANNER_PW),
            ("cp_system", TEST_SYSTEM_PW),
        ] {
            let escaped = pw.replace('\'', "''");
            sqlx::query(sqlx::AssertSqlSafe(format!(
                "ALTER ROLE {role} WITH LOGIN PASSWORD '{escaped}'"
            )))
            .execute(admin_pool)
            .await?;
        }
        Ok(())
    }

    pub fn role_url(&self, role: DbRole, password: &str) -> anyhow::Result<String> {
        Ok(format!(
            "postgres://{}:{password}@{}/{}",
            role.pg_role_name(),
            self.host_port,
            self.db_name
        ))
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
        if let (Some(base_url), Some(db_name)) = (&self.external_base_url, &self.external_db_name) {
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
        if let Some(ref name) = self.container_name {
            let _ = Command::new("docker")
                .args(["rm", "-f", name])
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .status();
        }
    }
}

fn replace_db_in_url(base_url: &str, new_db: &str) -> anyhow::Result<(String, String)> {
    let without_scheme = base_url
        .strip_prefix("postgres://")
        .or_else(|| base_url.strip_prefix("postgresql://"))
        .ok_or_else(|| anyhow::anyhow!("expected postgres:// URL"))?;
    let (auth_and_host, rest) = without_scheme
        .split_once('/')
        .ok_or_else(|| anyhow::anyhow!("URL missing /dbname"))?;
    let query = rest.split_once('?').map(|(_, q)| q);
    let host_port = auth_and_host
        .rsplit_once('@')
        .map(|(_, h)| h)
        .unwrap_or(auth_and_host)
        .to_string();
    let new_url = match query {
        Some(q) => format!("postgres://{auth_and_host}/{new_db}?{q}"),
        None => format!("postgres://{auth_and_host}/{new_db}"),
    };
    Ok((host_port, new_url))
}

pub struct C01TestEnv {
    pub pg: EphemeralPg,
    pub admin_pool: PgPool,
    pub pools: DbPools,
    pub clock: Arc<SimClock>,
    pub service: Arc<IdentityService>,
    pub router: Router,
}

impl C01TestEnv {
    pub async fn start() -> anyhow::Result<Self> {
        let pg = EphemeralPg::start().await?;
        let admin_pool = pg.connect_admin_and_migrate().await?;
        let pools = DbPools::connect_and_verify(&pg.pools_config()?).await?;

        let clock = Arc::new(SimClock::new(
            Utc.with_ymd_and_hms(2026, 12, 31, 12, 0, 0).unwrap(),
        ));
        let master_key = MasterKey::generate()?;
        let ring = MasterKeyRing::from_keys(1, [(1, master_key)])?;
        let cipher = Arc::new(AesGcmSecretCipher::new(ring)?);

        let repo = C01Repo::new(pools.app.clone()).with_system_pool(pools.system.clone());
        let service = Arc::new(
            IdentityService::new(
                repo,
                cipher,
                clock.clone() as Arc<dyn Clock>,
                IdentityConfig::default(),
            )?
            .with_hmac_key(vec![0x42u8; 32])?,
        );
        let c01_state = Arc::new(C01HttpState::new(Arc::clone(&service)));

        let app_state = AppState::default()
            .with_authenticator(c01_state.authenticator())
            .with_allowed_origins(vec!["https://localhost".to_string()]);
        let router = build_router(app_state).layer(Extension(Arc::clone(&c01_state)));

        Ok(Self {
            pg,
            admin_pool,
            pools,
            clock,
            service,
            router,
        })
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn request(
        &self,
        method: Method,
        uri: &str,
        cookie: Option<&str>,
        csrf: Option<&str>,
        origin: Option<&str>,
        extra_headers: &[(&str, &str)],
        body: Option<Value>,
    ) -> anyhow::Result<(StatusCode, HeaderMap, Value)> {
        let mut builder = Request::builder().method(method).uri(uri);
        if let Some(c) = cookie {
            builder = builder.header("cookie", format!("{SESSION_COOKIE_NAME}={c}"));
        }
        if let Some(t) = csrf {
            builder = builder.header(&X_CSRF_TOKEN_HEADER, t);
        }
        if let Some(orig) = origin {
            builder = builder.header("origin", orig);
        }
        for (k, v) in extra_headers {
            builder = builder.header(*k, *v);
        }

        let req = match body {
            Some(v) => {
                builder = builder.header(CONTENT_TYPE, "application/json");
                builder.body(Body::from(serde_json::to_vec(&v)?))?
            }
            None => builder.body(Body::empty())?,
        };

        let resp = self.router.clone().oneshot(req).await?;
        let status = resp.status();
        let headers = resp.headers().clone();
        let bytes = to_bytes(resp.into_body(), 1024 * 1024).await?;
        let parsed = if bytes.is_empty() {
            Value::Null
        } else {
            serde_json::from_slice(&bytes)
                .unwrap_or_else(|_| Value::String(String::from_utf8_lossy(&bytes).to_string()))
        };
        Ok((status, headers, parsed))
    }

    pub async fn shutdown(self) {
        self.pools.close().await;
        self.admin_pool.close().await;
        self.pg.cleanup().await;
    }
}

pub fn extract_session_cookie_pair(headers: &HeaderMap) -> Option<(String, String)> {
    let mut raw_cookie_line = None;
    for val in headers.get_all("set-cookie") {
        if let Ok(s) = val.to_str() {
            if s.starts_with(&format!("{SESSION_COOKIE_NAME}=")) {
                raw_cookie_line = Some(s.to_string());
                break;
            }
        }
    }
    let line = raw_cookie_line?;
    let val = line
        .split(';')
        .next()?
        .strip_prefix(&format!("{SESSION_COOKIE_NAME}="))?
        .to_string();
    Some((val, line))
}

pub fn b64url_encode(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::with_capacity((input.len() * 4).div_ceil(3));
    let mut i = 0;
    while i < input.len() {
        let b0 = input[i];
        let b1 = if i + 1 < input.len() { input[i + 1] } else { 0 };
        let b2 = if i + 2 < input.len() { input[i + 2] } else { 0 };
        out.push(TABLE[(b0 >> 2) as usize] as char);
        out.push(TABLE[(((b0 & 0x03) << 4) | (b1 >> 4)) as usize] as char);
        if i + 1 < input.len() {
            out.push(TABLE[(((b1 & 0x0f) << 2) | (b2 >> 6)) as usize] as char);
        }
        if i + 2 < input.len() {
            out.push(TABLE[(b2 & 0x3f) as usize] as char);
        }
        i += 3;
    }
    out
}

/// Pure-Rust + OpenSSL CLI P-256 software WebAuthn authenticator for genuine cryptographic testing.
pub struct SoftWebAuthnKey {
    _dir: TempDir,
    key_pem_path: std::path::PathBuf,
    pub cred_id: Vec<u8>,
    pub pub_x: [u8; 32],
    pub pub_y: [u8; 32],
    pub sign_count: u32,
}

impl SoftWebAuthnKey {
    pub fn generate() -> anyhow::Result<Self> {
        let dir = TempDir::new()?;
        let key_pem_path = dir.path().join("key.pem");
        let gen = Command::new("openssl")
            .args([
                "ecparam",
                "-name",
                "prime256v1",
                "-genkey",
                "-noout",
                "-out",
                key_pem_path.to_str().unwrap(),
            ])
            .output()?;
        anyhow::ensure!(
            gen.status.success(),
            "openssl ecparam failed: {}",
            String::from_utf8_lossy(&gen.stderr)
        );

        let pub_der = Command::new("openssl")
            .args([
                "ec",
                "-in",
                key_pem_path.to_str().unwrap(),
                "-pubout",
                "-outform",
                "DER",
            ])
            .output()?;
        anyhow::ensure!(pub_der.status.success(), "openssl ec -pubout failed");
        let der = pub_der.stdout;
        anyhow::ensure!(der.len() >= 65 && der[der.len() - 65] == 0x04);
        let xy = &der[der.len() - 64..];
        let mut pub_x = [0u8; 32];
        let mut pub_y = [0u8; 32];
        pub_x.copy_from_slice(&xy[..32]);
        pub_y.copy_from_slice(&xy[32..]);

        Ok(Self {
            _dir: dir,
            key_pem_path,
            cred_id: Uuid::new_v4().as_bytes().to_vec(),
            pub_x,
            pub_y,
            sign_count: 0,
        })
    }

    pub fn make_registration_response(&self, options: &Value) -> anyhow::Result<Value> {
        let challenge = options["publicKey"]["challenge"]
            .as_str()
            .ok_or_else(|| anyhow::anyhow!("missing challenge"))?;
        let client_data = json!({
            "type": "webauthn.create",
            "challenge": challenge,
            "origin": "https://localhost",
            "crossOrigin": false
        });
        let client_data_bytes = serde_json::to_vec(&client_data)?;

        let mut auth_data = Vec::new();
        auth_data.extend_from_slice(&sha256_bytes(b"localhost")); // rpIdHash
        auth_data.push(0x45); // flags: UP(0x01) | UV(0x04) | AT(0x40)
        auth_data.extend_from_slice(&0u32.to_be_bytes()); // signCount
        auth_data.extend_from_slice(&[0u8; 16]); // aaguid
        auth_data.extend_from_slice(&(self.cred_id.len() as u16).to_be_bytes());
        auth_data.extend_from_slice(&self.cred_id);

        // CBOR map(5) for ES256: { 1: 2, 3: -7, -1: 1, -2: x_32, -3: y_32 }
        let mut cose_key = Vec::new();
        cose_key.push(0xa5); // map(5)
        cose_key.extend_from_slice(&[0x01, 0x02]); // 1: 2 (EC2)
        cose_key.extend_from_slice(&[0x03, 0x26]); // 3: -7 (ES256)
        cose_key.extend_from_slice(&[0x20, 0x01]); // -1: 1 (P-256)
        cose_key.extend_from_slice(&[0x21, 0x58, 0x20]); // -2: bytes(32)
        cose_key.extend_from_slice(&self.pub_x);
        cose_key.extend_from_slice(&[0x22, 0x58, 0x20]); // -3: bytes(32)
        cose_key.extend_from_slice(&self.pub_y);
        auth_data.extend_from_slice(&cose_key);

        // CBOR map(3): { "fmt": "none", "attStmt": {}, "authData": bstr }
        let mut att_obj = Vec::new();
        att_obj.push(0xa3);
        att_obj.extend_from_slice(&[0x63]); // text(3) "fmt"
        att_obj.extend_from_slice(b"fmt");
        att_obj.extend_from_slice(&[0x64]); // text(4) "none"
        att_obj.extend_from_slice(b"none");
        att_obj.extend_from_slice(&[0x67]); // text(7) "attStmt"
        att_obj.extend_from_slice(b"attStmt");
        att_obj.push(0xa0); // map(0)
        att_obj.extend_from_slice(&[0x68]); // text(8) "authData"
        att_obj.extend_from_slice(b"authData");
        if auth_data.len() < 256 {
            att_obj.push(0x58);
            att_obj.push(auth_data.len() as u8);
        } else {
            att_obj.push(0x59);
            att_obj.extend_from_slice(&(auth_data.len() as u16).to_be_bytes());
        }
        att_obj.extend_from_slice(&auth_data);

        let cred_b64 = b64url_encode(&self.cred_id);
        Ok(json!({
            "id": cred_b64,
            "rawId": cred_b64,
            "type": "public-key",
            "extensions": {},
            "response": {
                "clientDataJSON": b64url_encode(&client_data_bytes),
                "attestationObject": b64url_encode(&att_obj)
            }
        }))
    }

    pub fn make_assertion_response(&mut self, options: &Value) -> anyhow::Result<Value> {
        let challenge = options["publicKey"]["challenge"]
            .as_str()
            .ok_or_else(|| anyhow::anyhow!("missing challenge"))?;
        self.sign_count += 1;

        let client_data = json!({
            "type": "webauthn.get",
            "challenge": challenge,
            "origin": "https://localhost",
            "crossOrigin": false
        });
        let client_data_bytes = serde_json::to_vec(&client_data)?;

        let mut auth_data = Vec::with_capacity(37);
        auth_data.extend_from_slice(&sha256_bytes(b"localhost"));
        auth_data.push(0x05); // flags: UP | UV
        auth_data.extend_from_slice(&self.sign_count.to_be_bytes());

        let mut to_sign = Vec::with_capacity(auth_data.len() + 32);
        to_sign.extend_from_slice(&auth_data);
        to_sign.extend_from_slice(&sha256_bytes(&client_data_bytes));

        let msg_path = self._dir.path().join("assertion_msg.bin");
        std::fs::write(&msg_path, &to_sign)?;
        let sig_out = Command::new("openssl")
            .args([
                "dgst",
                "-sha256",
                "-sign",
                self.key_pem_path.to_str().unwrap(),
                msg_path.to_str().unwrap(),
            ])
            .output()?;
        anyhow::ensure!(sig_out.status.success(), "openssl dgst -sign failed");

        let cred_b64 = b64url_encode(&self.cred_id);
        Ok(json!({
            "id": cred_b64,
            "rawId": cred_b64,
            "type": "public-key",
            "extensions": {},
            "response": {
                "clientDataJSON": b64url_encode(&client_data_bytes),
                "authenticatorData": b64url_encode(&auth_data),
                "signature": b64url_encode(&sig_out.stdout),
                "userHandle": Value::Null
            }
        }))
    }
}
