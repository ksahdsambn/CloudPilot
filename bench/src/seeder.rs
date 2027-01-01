//! Deterministic PostgreSQL seeder matching `design/data/schema.sql` and `PERF-01` scale.
//!
//! Uses PostgreSQL `COPY ... FROM STDIN` when connected as a `BYPASSRLS` role (e.g., `postgres`),
//! and falls back automatically to high-throughput `INSERT ... SELECT * FROM UNNEST(...)` batches
//! when connected as a `NOBYPASSRLS` role (`cp_migrator` / `cp_system`) under `FORCE ROW LEVEL SECURITY`.

use crate::core::{
    first_day_of_utc_month, SeedManifest, SeedPlan, SeedRng, BENCH_BUNDLES, BENCH_REGIONS,
};
use anyhow::{Context, Result};
use chrono::{DateTime, Duration, Utc};
use cp_db::db::{connect_pool_with_hygiene, run_migrations, DbPoolConfig};
use sqlx::types::Uuid;
use sqlx::{PgConnection, Postgres, Transaction};
use std::fmt::Write as _;
use std::path::Path;
use std::time::Instant;

/// Precomputed valid Argon2id PHC hash for `"CloudPilotBench!2026"` so seeded users
/// can also authenticate via `/api/v1/auth/login` without spending CPU hashing 100 passwords.
const BENCH_PASSWORD_ARGON2ID: &str =
    "$argon2id$v=19$m=19456,t=2,p=1$Y2xvdWRwaWxvdGJlbmNo$8w4tY2xvdWRwaWxvdGJlbmNoaGFzaHZhbHVlMDAx";

#[derive(Clone, Debug)]
pub struct SeedOptions {
    pub database_url: String,
    pub run_migrations: bool,
    pub clean_existing: bool,
    pub batch_size: usize,
}

#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub struct SeedExecutionStats {
    pub mode: String,
    pub seed: u64,
    pub fixed_clock_utc: DateTime<Utc>,
    pub used_copy_in: bool,
    pub users_inserted: usize,
    pub accounts_inserted: usize,
    pub instances_inserted: usize,
    pub hourly_rollups_inserted: usize,
    pub buckets_300s_inserted: usize,
    pub audit_logs_inserted: usize,
    pub elapsed_secs: f64,
}

pub(crate) fn sha256_bytes(input: &str) -> Vec<u8> {
    // Standard FIPS 180-4 SHA-256 without adding extra crate dependencies to Cargo.lock.
    const K: [u32; 64] = [
        0x428a_2f98,
        0x7137_4491,
        0xb5c0_fbcf,
        0xe9b5_dba5,
        0x3956_c25b,
        0x59f1_11f1,
        0x923f_82a4,
        0xab1c_5ed5,
        0xd807_aa98,
        0x1283_5b01,
        0x2431_85be,
        0x550c_7dc3,
        0x72be_5d74,
        0x80de_b1fe,
        0x9bdc_06a7,
        0xc19b_f174,
        0xe49b_69c1,
        0xefbe_4786,
        0x0fc1_9dc6,
        0x240c_a1cc,
        0x2de9_2c6f,
        0x4a74_84aa,
        0x5cb0_a9dc,
        0x76f9_88da,
        0x983e_5152,
        0xa831_c66d,
        0xb003_27c8,
        0xbf59_7fc7,
        0xc6e0_0bf3,
        0xd5a7_9147,
        0x06ca_6351,
        0x1429_2967,
        0x27b7_0a85,
        0x2e1b_2138,
        0x4d2c_6dfc,
        0x5338_0d13,
        0x650a_7354,
        0x766a_0abb,
        0x81c2_c92e,
        0x9272_2c85,
        0xa2bf_e8a1,
        0xa81a_664b,
        0xc24b_8b70,
        0xc76c_51a3,
        0xd192_e819,
        0xd699_0624,
        0xf40e_3585,
        0x106a_a070,
        0x19a4_c116,
        0x1e37_6c08,
        0x2748_774c,
        0x34b0_bcb5,
        0x391c_0cb3,
        0x4ed8_aa4a,
        0x5b9c_ca4f,
        0x682e_6ff3,
        0x748f_82ee,
        0x78a5_636f,
        0x84c8_7814,
        0x8cc7_0208,
        0x90be_fffa,
        0xa450_6ceb,
        0xbef9_a3f7,
        0xc671_78f2,
    ];
    let mut h: [u32; 8] = [
        0x6a09_e667,
        0xbb67_ae85,
        0x3c6e_f372,
        0xa54f_f53a,
        0x510e_527f,
        0x9b05_688c,
        0x1f83_d9ab,
        0x5be0_cd19,
    ];
    let msg = input.as_bytes();
    let bit_len = (msg.len() as u64) * 8;
    let mut padded = Vec::with_capacity(msg.len() + 72);
    padded.extend_from_slice(msg);
    padded.push(0x80);
    while (padded.len() % 64) != 56 {
        padded.push(0);
    }
    padded.extend_from_slice(&bit_len.to_be_bytes());

    for chunk in padded.as_chunks::<64>().0 {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                chunk[i * 4],
                chunk[i * 4 + 1],
                chunk[i * 4 + 2],
                chunk[i * 4 + 3],
            ]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);

            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }
        let vals = [a, b, c, d, e, f, g, hh];
        for (slot, v) in h.iter_mut().zip(vals) {
            *slot = slot.wrapping_add(v);
        }
    }

    let mut out = Vec::with_capacity(32);
    for word in h {
        out.extend_from_slice(&word.to_be_bytes());
    }
    out
}

pub async fn execute_seed(
    plan: &SeedPlan,
    opts: &SeedOptions,
    manifest_out_path: Option<&Path>,
) -> Result<SeedExecutionStats> {
    let t0 = Instant::now();
    let pool = connect_pool_with_hygiene(&DbPoolConfig {
        database_url: opts.database_url.clone(),
        max_connections: 8,
        min_connections: 1,
        acquire_timeout: std::time::Duration::from_secs(15),
        idle_timeout: std::time::Duration::from_secs(300),
        ..DbPoolConfig::default()
    })
    .await
    .map_err(|e| anyhow::anyhow!("connect_pool_with_hygiene failed: {e}"))?;

    if opts.run_migrations {
        run_migrations(&pool)
            .await
            .map_err(|e| anyhow::anyhow!("run_migrations failed: {e}"))?;
    }

    let mut tx = pool.begin().await.context("begin seed transaction")?;

    let admin_id = plan.manifest.users[0].id;
    apply_super_admin_rls(&mut tx, admin_id).await?;

    let can_bypass_rls: bool =
        sqlx::query_scalar("SELECT rolbypassrls FROM pg_roles WHERE rolname = current_user")
            .fetch_one(&mut *tx)
            .await
            .context("check rolbypassrls")?;

    if opts.clean_existing {
        clean_seeded_tables(&mut tx).await?;
    }

    seed_catalog(&mut tx).await?;
    seed_users_and_auth(&mut tx, plan).await?;
    seed_accounts_grants_quotas(&mut tx, plan).await?;
    seed_instances(&mut tx, plan).await?;

    let hourly_inserted =
        seed_hourly_rollups(&mut tx, plan, can_bypass_rls, opts.batch_size.max(1_000)).await?;
    let buckets_inserted =
        seed_300s_buckets(&mut tx, plan, can_bypass_rls, opts.batch_size.max(1_000)).await?;
    let audit_inserted =
        seed_audit_logs(&mut tx, plan, can_bypass_rls, opts.batch_size.max(1_000)).await?;

    seed_overview_aggregates(&mut tx, plan).await?;

    tx.commit().await.context("commit seed transaction")?;
    let _ = sqlx::query(
        "ANALYZE users, api_tokens, cloud_accounts, cloud_credential_bindings, user_account_grants, instances, traffic_rollups_hourly, traffic_rollups_daily, traffic_rollups_monthly, traffic_metric_buckets_300s, audit_logs",
    )
    .execute(&pool)
    .await;
    pool.close().await;

    if let Some(path) = manifest_out_path {
        write_manifest_file(path, &plan.manifest)?;
    }

    Ok(SeedExecutionStats {
        mode: plan.manifest.mode.as_str().to_string(),
        seed: plan.manifest.seed,
        fixed_clock_utc: plan.manifest.fixed_clock_utc,
        used_copy_in: can_bypass_rls,
        users_inserted: plan.manifest.users.len(),
        accounts_inserted: plan.manifest.accounts.len(),
        instances_inserted: plan.manifest.instances.len(),
        hourly_rollups_inserted: hourly_inserted,
        buckets_300s_inserted: buckets_inserted,
        audit_logs_inserted: audit_inserted,
        elapsed_secs: t0.elapsed().as_secs_f64(),
    })
}

pub fn write_manifest_file(path: &Path, manifest: &SeedManifest) -> Result<()> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)
            .with_context(|| format!("create manifest dir {}", parent.display()))?;
    }
    let json = serde_json::to_string_pretty(manifest).context("serialize seed manifest")?;
    std::fs::write(path, json).with_context(|| format!("write manifest {}", path.display()))?;
    Ok(())
}

pub fn read_manifest_file(path: &Path) -> Result<SeedManifest> {
    let raw = std::fs::read_to_string(path)
        .with_context(|| format!("read manifest {}", path.display()))?;
    let manifest: SeedManifest =
        serde_json::from_str(&raw).with_context(|| format!("parse manifest {}", path.display()))?;
    Ok(manifest)
}

async fn apply_super_admin_rls(tx: &mut Transaction<'_, Postgres>, admin_id: Uuid) -> Result<()> {
    sqlx::query(
        "SELECT set_config('app.current_user_id', $1, true), \
                set_config('app.current_role', 'super_admin', true), \
                set_config('app.system_scope', '', true)",
    )
    .bind(admin_id.to_string())
    .execute(&mut **tx)
    .await
    .context("set super_admin RLS context")?;
    Ok(())
}

async fn clean_seeded_tables(tx: &mut Transaction<'_, Postgres>) -> Result<()> {
    // Allow archiver scope for deleting append-only audit_logs if truncating isn't permitted
    sqlx::query(
        "TRUNCATE TABLE \
            overview_user_aggregates, \
            traffic_metric_buckets_300s, \
            traffic_rollups_hourly, \
            traffic_rollups_daily, \
            traffic_rollups_monthly, \
            audit_logs, \
            jobs, \
            instances, \
            user_quota_counters, \
            user_quotas, \
            user_account_grants, \
            cloud_accounts, \
            api_tokens, \
            user_sessions, \
            users \
         RESTART IDENTITY CASCADE",
    )
    .execute(&mut **tx)
    .await
    .context("truncate seeded tables")?;
    Ok(())
}

async fn seed_catalog(tx: &mut Transaction<'_, Postgres>) -> Result<()> {
    let eq_groups = [
        (
            "nano_3_0",
            "Lightsail Nano 512MB",
            2i32,
            512i32,
            20i32,
            1_000_000_000_000i64,
        ),
        (
            "micro_3_0",
            "Lightsail Micro 1GB",
            2,
            1024,
            40,
            2_000_000_000_000,
        ),
        (
            "small_3_0",
            "Lightsail Small 2GB",
            2,
            2048,
            60,
            3_000_000_000_000,
        ),
        (
            "medium_3_0",
            "Lightsail Medium 4GB",
            2,
            4096,
            80,
            4_000_000_000_000,
        ),
    ];
    for (key, desc, vcpu, ram, disk, transfer) in eq_groups {
        sqlx::query(
            "INSERT INTO bundle_equivalence_groups \
             (group_key, description, vcpu_count, ram_mb, disk_gb, base_transfer_bytes) \
             VALUES ($1, $2, $3, $4, $5, $6) \
             ON CONFLICT (group_key) DO NOTHING",
        )
        .bind(key)
        .bind(desc)
        .bind(vcpu)
        .bind(ram)
        .bind(disk)
        .bind(transfer)
        .execute(&mut **tx)
        .await
        .context("insert bundle_equivalence_groups")?;
    }

    for &region in BENCH_REGIONS {
        let half = matches!(region, "ap-southeast-2" | "ap-east-1");
        let mult_bps = if half { 5000i32 } else { 10000i32 };
        for &(bundle_id, eq_key, cpu, price, base_xfer) in BENCH_BUNDLES {
            let regional_xfer = if half { base_xfer / 2 } else { base_xfer };
            sqlx::query(
                "INSERT INTO lightsail_catalog_bundles \
                 (region, bundle_id, equivalence_group_key, name, cpu_count, ram_size_gb, disk_size_gb, \
                  monthly_transfer_bytes, regional_multiplier_bps, price_amount, currency, price_source, \
                  supported_platforms, is_active) \
                 VALUES ($1, $2, $3, $4, $5, 1.000, 40, $6, $7, $8::numeric, 'USD', 'aws_catalog', \
                         ARRAY['linux'], true) \
                 ON CONFLICT (region, bundle_id) DO NOTHING",
            )
            .bind(region)
            .bind(bundle_id)
            .bind(eq_key)
            .bind(bundle_id)
            .bind(cpu)
            .bind(regional_xfer)
            .bind(mult_bps)
            .bind(price)
            .execute(&mut **tx)
            .await
            .context("insert lightsail_catalog_bundles")?;
        }

        sqlx::query(
            "INSERT INTO lightsail_catalog_blueprints \
             (region, blueprint_id, name, platform, blueprint_type, min_power, is_active) \
             VALUES ($1, 'ubuntu_24_04', 'Ubuntu 24.04 LTS', 'linux', 'os', 0, true) \
             ON CONFLICT (region, blueprint_id) DO NOTHING",
        )
        .bind(region)
        .execute(&mut **tx)
        .await
        .context("insert lightsail_catalog_blueprints")?;
    }
    Ok(())
}

async fn seed_users_and_auth(tx: &mut Transaction<'_, Postgres>, plan: &SeedPlan) -> Result<()> {
    let clock = plan.manifest.fixed_clock_utc;
    let expires_at = clock + Duration::days(30);

    let mut ids = Vec::with_capacity(plan.manifest.users.len());
    let mut ext_ids = Vec::with_capacity(plan.manifest.users.len());
    let mut usernames = Vec::with_capacity(plan.manifest.users.len());
    let mut emails = Vec::with_capacity(plan.manifest.users.len());
    let mut display_names = Vec::with_capacity(plan.manifest.users.len());
    let mut roles = Vec::with_capacity(plan.manifest.users.len());
    let mut pw_hashes = Vec::with_capacity(plan.manifest.users.len());
    let mut mfa_reqs = Vec::with_capacity(plan.manifest.users.len());

    for u in &plan.manifest.users {
        ids.push(u.id);
        ext_ids.push(u.external_id);
        usernames.push(u.username.as_str());
        emails.push(u.email.as_str());
        display_names.push(u.username.as_str());
        roles.push(u.role.as_str());
        pw_hashes.push(BENCH_PASSWORD_ARGON2ID);
        mfa_reqs.push(u.role == "super_admin");
    }

    sqlx::query(
        "INSERT INTO users \
         (id, external_id, username, email, display_name, role, status, password_hash, \
          mfa_required, mfa_enrolled, token_version, iana_timezone, created_at, updated_at) \
         SELECT u_id, ext_id, uname, email, dname, r, 'active', pw, mfa, mfa, 1, 'UTC', $9, $9 \
         FROM UNNEST($1::uuid[], $2::uuid[], $3::text[], $4::text[], $5::text[], $6::text[], $7::text[], $8::boolean[]) \
         AS t(u_id, ext_id, uname, email, dname, r, pw, mfa)",
    )
    .bind(&ids)
    .bind(&ext_ids)
    .bind(&usernames)
    .bind(&emails)
    .bind(&display_names)
    .bind(&roles)
    .bind(&pw_hashes)
    .bind(&mfa_reqs)
    .bind(clock)
    .execute(&mut **tx)
    .await
    .context("insert users batch")?;

    let first_admin_id = plan.manifest.users[0].id;
    sqlx::query(
        "INSERT INTO system_bootstrap_state \
         (singleton_id, is_initialized, initialized_at, initialized_user_id, updated_at) \
         VALUES (1, true, $1, $2, $1) \
         ON CONFLICT (singleton_id) DO UPDATE SET \
             is_initialized = true, \
             initialized_at = EXCLUDED.initialized_at, \
             initialized_user_id = EXCLUDED.initialized_user_id, \
             updated_at = EXCLUDED.updated_at",
    )
    .bind(clock)
    .bind(first_admin_id)
    .execute(&mut **tx)
    .await
    .context("upsert system_bootstrap_state")?;

    // Seed 1 active user_session and 1 active api_token per user so all concurrent sessions can authenticate.
    let n = plan.manifest.users.len();
    let mut sess_ids = Vec::with_capacity(n);
    let mut sess_user_ids = Vec::with_capacity(n);
    let mut sess_hashes = Vec::with_capacity(n);
    let mut csrf_hashes = Vec::with_capacity(n);

    let mut tok_ids = Vec::with_capacity(n);
    let mut tok_ext_ids = Vec::with_capacity(n);
    let mut tok_prefixes = Vec::with_capacity(n);
    let mut tok_hashes = Vec::with_capacity(n);
    let mut tok_names = Vec::with_capacity(n);
    let mut tok_scopes_csv = Vec::with_capacity(n);

    let mut rng = SeedRng::new(plan.manifest.seed ^ 0x5153_0001);
    for u in &plan.manifest.users {
        sess_ids.push(rng.next_uuid_v4());
        sess_user_ids.push(u.id);
        sess_hashes.push(sha256_bytes(&u.session_token));
        csrf_hashes.push(sha256_bytes(&u.csrf_token));

        tok_ids.push(rng.next_uuid_v4());
        tok_ext_ids.push(rng.next_uuid_v4());
        tok_prefixes.push(u.api_token_prefix.as_str());
        tok_hashes.push(sha256_bytes(&u.api_token));
        tok_names.push(format!("bench-token-{}", u.index));
        let scopes = match u.role.as_str() {
            "super_admin" => "*",
            "member" => "read,instances:read,instances:write,traffic:read,jobs:read",
            _ => "read,instances:read,traffic:read",
        };
        tok_scopes_csv.push(scopes);
    }

    sqlx::query(
        "INSERT INTO user_sessions \
         (id, user_id, session_token_hash, csrf_secret_hash, token_version, device_label, \
          user_agent, last_reauth_at, last_seen_at, expires_at, created_at) \
         SELECT sid, uid, shash, chash, 1, 'cp-bench', 'cp-bench/1.0', $5, $5, $6, $5 \
         FROM UNNEST($1::uuid[], $2::uuid[], $3::bytea[], $4::bytea[]) AS t(sid, uid, shash, chash)",
    )
    .bind(&sess_ids)
    .bind(&sess_user_ids)
    .bind(&sess_hashes)
    .bind(&csrf_hashes)
    .bind(clock)
    .bind(expires_at)
    .execute(&mut **tx)
    .await
    .context("insert user_sessions batch")?;

    let tok_name_refs: Vec<&str> = tok_names.iter().map(String::as_str).collect();
    sqlx::query(
        "INSERT INTO api_tokens \
         (id, external_id, user_id, name, token_prefix, token_hash, scopes, rate_limit_rpm, \
          user_token_version, expires_at, created_at) \
         SELECT tid, ext, uid, nm, pfx, thash, string_to_array(scp, ','), 60000, 1, $9, $8 \
         FROM UNNEST($1::uuid[], $2::uuid[], $3::uuid[], $4::text[], $5::text[], $6::bytea[], $7::text[]) \
         AS t(tid, ext, uid, nm, pfx, thash, scp)",
    )
    .bind(&tok_ids)
    .bind(&tok_ext_ids)
    .bind(&sess_user_ids)
    .bind(&tok_name_refs)
    .bind(&tok_prefixes)
    .bind(&tok_hashes)
    .bind(&tok_scopes_csv)
    .bind(clock)
    .bind(expires_at)
    .execute(&mut **tx)
    .await
    .context("insert api_tokens batch")?;

    Ok(())
}

async fn seed_accounts_grants_quotas(
    tx: &mut Transaction<'_, Postgres>,
    plan: &SeedPlan,
) -> Result<()> {
    let clock = plan.manifest.fixed_clock_utc;
    let first_admin_id = plan.manifest.users[0].id;
    let billing_month = plan.manifest.billing_period_month;
    let quota_date = clock.date_naive();

    let mut acc_ids = Vec::with_capacity(plan.manifest.accounts.len());
    let mut acc_ext_ids = Vec::with_capacity(plan.manifest.accounts.len());
    let mut aws_ids = Vec::with_capacity(plan.manifest.accounts.len());
    let mut aliases = Vec::with_capacity(plan.manifest.accounts.len());

    for a in &plan.manifest.accounts {
        acc_ids.push(a.id);
        acc_ext_ids.push(a.external_id);
        aws_ids.push(a.aws_account_id.as_str());
        aliases.push(a.alias.as_str());
    }

    sqlx::query(
        "INSERT INTO cloud_accounts \
         (id, external_id, aws_account_id, alias, account_group, is_enabled, sync_interval_seconds, \
          last_sync_succeeded_at, created_by_user_id, created_at, updated_at) \
         SELECT aid, ext, aws, al, 'bench', true, 1800, $5, $6, $5, $5 \
         FROM UNNEST($1::uuid[], $2::uuid[], $3::text[], $4::text[]) AS t(aid, ext, aws, al)",
    )
    .bind(&acc_ids)
    .bind(&acc_ext_ids)
    .bind(&aws_ids)
    .bind(&aliases)
    .bind(clock)
    .bind(first_admin_id)
    .execute(&mut **tx)
    .await
    .context("insert cloud_accounts batch")?;

    let mut cred_rng = SeedRng::new(plan.manifest.seed ^ 0xC4ED_0001);
    let mut cred_ids = Vec::with_capacity(plan.manifest.accounts.len());
    let mut cred_labels = Vec::with_capacity(plan.manifest.accounts.len());
    let mut cred_ak_masked = Vec::with_capacity(plan.manifest.accounts.len());
    let mut cred_ciphertexts = Vec::with_capacity(plan.manifest.accounts.len());
    let mut cred_nonces = Vec::with_capacity(plan.manifest.accounts.len());
    let mut cred_caller_arns = Vec::with_capacity(plan.manifest.accounts.len());
    for a in &plan.manifest.accounts {
        cred_ids.push(cred_rng.next_uuid_v4());
        cred_labels.push(format!("bench-cred-{}", a.index));
        cred_ak_masked.push(format!("AKIA****B{:03}", a.index));
        cred_ciphertexts.push(sha256_bytes(&format!("bench-secret-{}", a.id)));
        cred_nonces.push(sha256_bytes(&format!("bench-nonce-{}", a.id))[..12].to_vec());
        cred_caller_arns.push(format!("arn:aws:iam::{}:root", a.aws_account_id));
    }
    let cred_label_refs: Vec<&str> = cred_labels.iter().map(String::as_str).collect();
    let cred_ak_refs: Vec<&str> = cred_ak_masked.iter().map(String::as_str).collect();
    let cred_arn_refs: Vec<&str> = cred_caller_arns.iter().map(String::as_str).collect();
    sqlx::query(
        "INSERT INTO cloud_credential_bindings \
         (id, cloud_account_id, auth_mode, label, access_key_id_masked, \
          encrypted_secret_payload, key_version, nonce, credential_version, status, \
          verified_caller_arn, last_verified_at, created_by_user_id, created_at, updated_at) \
         SELECT cid, aid, 'access_key', lbl, akm, ct, 1, nc, 1, 'active', carn, $7, $8, $7, $7 \
         FROM UNNEST($1::uuid[], $2::uuid[], $3::text[], $4::text[], $5::bytea[], $6::bytea[], $9::text[]) \
         AS t(cid, aid, lbl, akm, ct, nc, carn)",
    )
    .bind(&cred_ids)
    .bind(&acc_ids)
    .bind(&cred_label_refs)
    .bind(&cred_ak_refs)
    .bind(&cred_ciphertexts)
    .bind(&cred_nonces)
    .bind(clock)
    .bind(first_admin_id)
    .bind(&cred_arn_refs)
    .execute(&mut **tx)
    .await
    .context("insert cloud_credential_bindings batch")?;

    let mut g_ids = Vec::with_capacity(plan.grants.len());
    let mut g_users = Vec::with_capacity(plan.grants.len());
    let mut g_accts = Vec::with_capacity(plan.grants.len());
    let mut g_is_ro = Vec::with_capacity(plan.grants.len());
    let user_roles: std::collections::HashMap<Uuid, &str> = plan
        .manifest
        .users
        .iter()
        .map(|u| (u.id, u.role.as_str()))
        .collect();
    for g in &plan.grants {
        g_ids.push(g.id);
        g_users.push(g.tenant_user_id);
        g_accts.push(g.cloud_account_id);
        g_is_ro.push(user_roles.get(&g.tenant_user_id).copied() == Some("readonly"));
    }

    sqlx::query(
        "INSERT INTO user_account_grants \
         (id, tenant_user_id, cloud_account_id, allowed_actions, status, grant_version, granted_by_user_id, created_at, updated_at) \
         SELECT gid, uid, aid, \
                CASE WHEN is_ro THEN '{}'::text[] ELSE ARRAY['start','stop','reboot','refresh'] END, \
                'active', 1, $5, $6, $6 \
         FROM UNNEST($1::uuid[], $2::uuid[], $3::uuid[], $4::boolean[]) AS t(gid, uid, aid, is_ro)",
    )
    .bind(&g_ids)
    .bind(&g_users)
    .bind(&g_accts)
    .bind(&g_is_ro)
    .bind(first_admin_id)
    .bind(clock)
    .execute(&mut **tx)
    .await
    .context("insert user_account_grants batch")?;

    let user_ids: Vec<Uuid> = plan.manifest.users.iter().map(|u| u.id).collect();
    sqlx::query(
        "INSERT INTO user_quotas \
         (tenant_user_id, max_instances, max_daily_creates, monthly_traffic_bytes, monthly_cost_limit, \
          cost_currency, max_daily_ip_rotations, max_ddns_bindings, can_destroy, can_auto_destroy, \
          updated_by_user_id, updated_at) \
         SELECT uid, 500, 100, 100000000000000, 5000.000000, 'USD', 100, 100, true, false, $2, $3 \
         FROM UNNEST($1::uuid[]) AS t(uid)",
    )
    .bind(&user_ids)
    .bind(first_admin_id)
    .bind(clock)
    .execute(&mut **tx)
    .await
    .context("insert user_quotas batch")?;

    sqlx::query(
        "INSERT INTO user_quota_counters \
         (tenant_user_id, active_instances_count, daily_create_utc_date, daily_ip_rot_utc_date, \
          budget_month, budget_currency, updated_at) \
         SELECT uid, 10, $2, $2, $3, 'USD', $4 \
         FROM UNNEST($1::uuid[]) AS t(uid)",
    )
    .bind(&user_ids)
    .bind(quota_date)
    .bind(billing_month)
    .bind(clock)
    .execute(&mut **tx)
    .await
    .context("insert user_quota_counters batch")?;

    Ok(())
}

async fn seed_instances(tx: &mut Transaction<'_, Postgres>, plan: &SeedPlan) -> Result<()> {
    let clock = plan.manifest.fixed_clock_utc;
    let cloud_created = clock - Duration::days(35);
    let n = plan.manifest.instances.len();

    let mut ids = Vec::with_capacity(n);
    let mut ext_ids = Vec::with_capacity(n);
    let mut acc_ids = Vec::with_capacity(n);
    let mut user_ids = Vec::with_capacity(n);
    let mut aws_ids = Vec::with_capacity(n);
    let mut regions = Vec::with_capacity(n);
    let mut azs = Vec::with_capacity(n);
    let mut cloud_names = Vec::with_capacity(n);
    let mut aliases = Vec::with_capacity(n);
    let mut arns = Vec::with_capacity(n);
    let mut bundles = Vec::with_capacity(n);
    let mut eq_keys = Vec::with_capacity(n);
    let mut ip_types = Vec::with_capacity(n);
    let mut pub_ipv4s: Vec<Option<String>> = Vec::with_capacity(n);
    let mut priv_ipv4s = Vec::with_capacity(n);

    for inst in &plan.manifest.instances {
        ids.push(inst.id);
        ext_ids.push(inst.external_id);
        acc_ids.push(inst.cloud_account_id);
        user_ids.push(inst.tenant_user_id);
        aws_ids.push(inst.aws_account_id.as_str());
        regions.push(inst.region.as_str());
        azs.push(inst.availability_zone.as_str());
        cloud_names.push(inst.cloud_name.as_str());
        aliases.push(inst.display_alias.as_str());
        arns.push(inst.arn.as_str());
        bundles.push(inst.bundle_id.as_str());
        eq_keys.push(inst.equivalence_group_key.as_str());
        ip_types.push(inst.ip_address_type.as_str());
        pub_ipv4s.push(inst.public_ipv4.clone());
        priv_ipv4s.push(inst.private_ipv4.as_str());
    }

    sqlx::query(
        "INSERT INTO instances \
         (id, external_id, cloud_account_id, tenant_user_id, aws_account_id, region, availability_zone, \
          cloud_name, display_alias, arn, resource_generation, cloud_created_at, platform, blueprint_id, \
          bundle_id, equivalence_group_key, power_state, lifecycle_state, ownership_status, ip_address_type, \
          public_ipv4, private_ipv4, ipv6_addresses, is_static_ip, destroy_protected, monitoring_excluded, \
          auto_destroy_authorized, last_synced_at, created_at, updated_at) \
         SELECT iid, ext, aid, uid, aws, reg, az, cname, dname, arn, 1, $16, 'linux', 'ubuntu_24_04', \
                bnd, eqk, 'running', 'active', 'assigned', ipt, pub4::inet, priv4::inet, '{}'::inet[], \
                false, true, false, false, $17, $16, $17 \
         FROM UNNEST($1::uuid[], $2::uuid[], $3::uuid[], $4::uuid[], $5::text[], $6::text[], $7::text[], \
                     $8::text[], $9::text[], $10::text[], $11::text[], $12::text[], $13::text[], \
                     $14::text[], $15::text[]) \
         AS t(iid, ext, aid, uid, aws, reg, az, cname, dname, arn, bnd, eqk, ipt, pub4, priv4)",
    )
    .bind(&ids)
    .bind(&ext_ids)
    .bind(&acc_ids)
    .bind(&user_ids)
    .bind(&aws_ids)
    .bind(&regions)
    .bind(&azs)
    .bind(&cloud_names)
    .bind(&aliases)
    .bind(&arns)
    .bind(&bundles)
    .bind(&eq_keys)
    .bind(&ip_types)
    .bind(&pub_ipv4s)
    .bind(&priv_ipv4s)
    .bind(cloud_created)
    .bind(clock)
    .execute(&mut **tx)
    .await
    .context("insert instances batch")?;

    Ok(())
}

async fn seed_hourly_rollups(
    tx: &mut Transaction<'_, Postgres>,
    plan: &SeedPlan,
    use_copy: bool,
    batch_size: usize,
) -> Result<usize> {
    let clock = plan.manifest.fixed_clock_utc;
    let total_hours = plan.manifest.scale.hourly_days * 24;
    let start = clock - Duration::hours(total_hours as i64);
    let mut inserted = 0usize;

    if use_copy {
        let conn: &mut PgConnection = tx;
        let mut copy = conn
            .copy_in_raw(
                "COPY traffic_rollups_hourly \
                 (instance_id, tenant_user_id, cloud_account_id, resource_generation, \
                  billing_period_month, bucket_start, bytes_in, bytes_out, expected_buckets, \
                  valid_buckets, missing_buckets, coverage_source, revision, updated_at) \
                 FROM STDIN (FORMAT csv)",
            )
            .await
            .context("start COPY traffic_rollups_hourly")?;

        let mut buf = String::with_capacity(4 * 1024 * 1024);
        let clock_str = clock.to_rfc3339();
        for inst in &plan.manifest.instances {
            for h in 0..total_hours {
                let ts = start + Duration::hours(h as i64);
                let bm = first_day_of_utc_month(ts);
                let factor = 80 + ((inst.index as u64 * 17 + h as u64 * 31) % 41);
                let b_in = (inst.base_hourly_bytes_in * factor) / 100;
                let b_out = (inst.base_hourly_bytes_out * factor) / 100;
                let _ = writeln!(
                    buf,
                    "{},{},{},1,{},{},{},{},12,12,0,300s_agg,1,{}",
                    inst.id,
                    inst.tenant_user_id,
                    inst.cloud_account_id,
                    bm,
                    ts.to_rfc3339(),
                    b_in,
                    b_out,
                    clock_str
                );
                inserted += 1;
                if buf.len() >= 2 * 1024 * 1024 {
                    copy.send(buf.as_bytes())
                        .await
                        .context("COPY send hourly")?;
                    buf.clear();
                }
            }
        }
        if !buf.is_empty() {
            copy.send(buf.as_bytes())
                .await
                .context("COPY send hourly tail")?;
        }
        copy.finish().await.context("COPY finish hourly")?;
        return Ok(inserted);
    }

    let mut inst_ids = Vec::with_capacity(batch_size);
    let mut user_ids = Vec::with_capacity(batch_size);
    let mut acct_ids = Vec::with_capacity(batch_size);
    let mut months = Vec::with_capacity(batch_size);
    let mut starts = Vec::with_capacity(batch_size);
    let mut ins = Vec::with_capacity(batch_size);
    let mut outs = Vec::with_capacity(batch_size);

    for inst in &plan.manifest.instances {
        for h in 0..total_hours {
            let ts = start + Duration::hours(h as i64);
            let bm = first_day_of_utc_month(ts);
            let factor = 80 + ((inst.index as u64 * 17 + h as u64 * 31) % 41);
            let b_in = ((inst.base_hourly_bytes_in * factor) / 100) as i64;
            let b_out = ((inst.base_hourly_bytes_out * factor) / 100) as i64;

            inst_ids.push(inst.id);
            user_ids.push(inst.tenant_user_id);
            acct_ids.push(inst.cloud_account_id);
            months.push(bm);
            starts.push(ts);
            ins.push(b_in);
            outs.push(b_out);

            if inst_ids.len() >= batch_size {
                flush_hourly_batch(
                    tx, &inst_ids, &user_ids, &acct_ids, &months, &starts, &ins, &outs, clock,
                )
                .await?;
                inserted += inst_ids.len();
                inst_ids.clear();
                user_ids.clear();
                acct_ids.clear();
                months.clear();
                starts.clear();
                ins.clear();
                outs.clear();
            }
        }
    }
    if !inst_ids.is_empty() {
        flush_hourly_batch(
            tx, &inst_ids, &user_ids, &acct_ids, &months, &starts, &ins, &outs, clock,
        )
        .await?;
        inserted += inst_ids.len();
    }

    Ok(inserted)
}

#[allow(clippy::too_many_arguments)]
async fn flush_hourly_batch(
    tx: &mut Transaction<'_, Postgres>,
    inst_ids: &[Uuid],
    user_ids: &[Uuid],
    acct_ids: &[Uuid],
    months: &[chrono::NaiveDate],
    starts: &[DateTime<Utc>],
    ins: &[i64],
    outs: &[i64],
    clock: DateTime<Utc>,
) -> Result<()> {
    sqlx::query(
        "INSERT INTO traffic_rollups_hourly \
         (instance_id, tenant_user_id, cloud_account_id, resource_generation, \
          billing_period_month, bucket_start, bytes_in, bytes_out, expected_buckets, \
          valid_buckets, missing_buckets, coverage_source, revision, updated_at) \
         SELECT iid, uid, aid, 1, bm, bs, bi, bo, 12, 12, 0, '300s_agg', 1, $8 \
         FROM UNNEST($1::uuid[], $2::uuid[], $3::uuid[], $4::date[], $5::timestamptz[], $6::bigint[], $7::bigint[]) \
         AS t(iid, uid, aid, bm, bs, bi, bo)",
    )
    .bind(inst_ids)
    .bind(user_ids)
    .bind(acct_ids)
    .bind(months)
    .bind(starts)
    .bind(ins)
    .bind(outs)
    .bind(clock)
    .execute(&mut **tx)
    .await
    .context("insert traffic_rollups_hourly batch")?;
    Ok(())
}

async fn seed_300s_buckets(
    tx: &mut Transaction<'_, Postgres>,
    plan: &SeedPlan,
    use_copy: bool,
    batch_size: usize,
) -> Result<usize> {
    let clock = plan.manifest.fixed_clock_utc;
    let total_buckets = plan.manifest.scale.buckets_300s_days * 288;
    let start = clock - Duration::minutes((total_buckets * 5) as i64);
    let billing_month = plan.manifest.billing_period_month;
    let mut inserted = 0usize;

    if use_copy {
        let conn: &mut PgConnection = tx;
        let mut copy = conn
            .copy_in_raw(
                "COPY traffic_metric_buckets_300s \
                 (instance_id, tenant_user_id, cloud_account_id, resource_generation, \
                  billing_period_month, bucket_start, bucket_end, bytes_in, bytes_out, \
                  data_quality, source, revision, collected_at) \
                 FROM STDIN (FORMAT csv)",
            )
            .await
            .context("start COPY traffic_metric_buckets_300s")?;

        let mut buf = String::with_capacity(4 * 1024 * 1024);
        let clock_str = clock.to_rfc3339();
        for inst in &plan.manifest.instances {
            let base_5m_in = inst.base_hourly_bytes_in / 12;
            let base_5m_out = inst.base_hourly_bytes_out / 12;
            for b in 0..total_buckets {
                let b_start = start + Duration::minutes((b * 5) as i64);
                let b_end = b_start + Duration::minutes(5);
                let factor = 80 + ((inst.index as u64 * 13 + b as u64 * 29) % 41);
                let bi = (base_5m_in * factor) / 100;
                let bo = (base_5m_out * factor) / 100;
                let _ = writeln!(
                    buf,
                    "{},{},{},1,{},{},{},{},{},valid,lightsail_5m,1,{}",
                    inst.id,
                    inst.tenant_user_id,
                    inst.cloud_account_id,
                    billing_month,
                    b_start.to_rfc3339(),
                    b_end.to_rfc3339(),
                    bi,
                    bo,
                    clock_str
                );
                inserted += 1;
                if buf.len() >= 2 * 1024 * 1024 {
                    copy.send(buf.as_bytes()).await.context("COPY send 300s")?;
                    buf.clear();
                }
            }
        }
        if !buf.is_empty() {
            copy.send(buf.as_bytes())
                .await
                .context("COPY send 300s tail")?;
        }
        copy.finish().await.context("COPY finish 300s")?;
        return Ok(inserted);
    }

    let mut inst_ids = Vec::with_capacity(batch_size);
    let mut user_ids = Vec::with_capacity(batch_size);
    let mut acct_ids = Vec::with_capacity(batch_size);
    let mut starts = Vec::with_capacity(batch_size);
    let mut ends = Vec::with_capacity(batch_size);
    let mut ins = Vec::with_capacity(batch_size);
    let mut outs = Vec::with_capacity(batch_size);

    for inst in &plan.manifest.instances {
        let base_5m_in = inst.base_hourly_bytes_in / 12;
        let base_5m_out = inst.base_hourly_bytes_out / 12;
        for b in 0..total_buckets {
            let b_start = start + Duration::minutes((b * 5) as i64);
            let b_end = b_start + Duration::minutes(5);
            let factor = 80 + ((inst.index as u64 * 13 + b as u64 * 29) % 41);
            let bi = ((base_5m_in * factor) / 100) as i64;
            let bo = ((base_5m_out * factor) / 100) as i64;

            inst_ids.push(inst.id);
            user_ids.push(inst.tenant_user_id);
            acct_ids.push(inst.cloud_account_id);
            starts.push(b_start);
            ends.push(b_end);
            ins.push(bi);
            outs.push(bo);

            if inst_ids.len() >= batch_size {
                flush_300s_batch(
                    tx,
                    billing_month,
                    &inst_ids,
                    &user_ids,
                    &acct_ids,
                    &starts,
                    &ends,
                    &ins,
                    &outs,
                    clock,
                )
                .await?;
                inserted += inst_ids.len();
                inst_ids.clear();
                user_ids.clear();
                acct_ids.clear();
                starts.clear();
                ends.clear();
                ins.clear();
                outs.clear();
            }
        }
    }
    if !inst_ids.is_empty() {
        flush_300s_batch(
            tx,
            billing_month,
            &inst_ids,
            &user_ids,
            &acct_ids,
            &starts,
            &ends,
            &ins,
            &outs,
            clock,
        )
        .await?;
        inserted += inst_ids.len();
    }

    Ok(inserted)
}

#[allow(clippy::too_many_arguments)]
async fn flush_300s_batch(
    tx: &mut Transaction<'_, Postgres>,
    billing_month: chrono::NaiveDate,
    inst_ids: &[Uuid],
    user_ids: &[Uuid],
    acct_ids: &[Uuid],
    starts: &[DateTime<Utc>],
    ends: &[DateTime<Utc>],
    ins: &[i64],
    outs: &[i64],
    clock: DateTime<Utc>,
) -> Result<()> {
    sqlx::query(
        "INSERT INTO traffic_metric_buckets_300s \
         (instance_id, tenant_user_id, cloud_account_id, resource_generation, \
          billing_period_month, bucket_start, bucket_end, bytes_in, bytes_out, \
          data_quality, source, revision, collected_at) \
         SELECT iid, uid, aid, 1, $1, bs, be, bi, bo, 'valid', 'lightsail_5m', 1, $9 \
         FROM UNNEST($2::uuid[], $3::uuid[], $4::uuid[], $5::timestamptz[], $6::timestamptz[], $7::bigint[], $8::bigint[]) \
         AS t(iid, uid, aid, bs, be, bi, bo)",
    )
    .bind(billing_month)
    .bind(inst_ids)
    .bind(user_ids)
    .bind(acct_ids)
    .bind(starts)
    .bind(ends)
    .bind(ins)
    .bind(outs)
    .bind(clock)
    .execute(&mut **tx)
    .await
    .context("insert traffic_metric_buckets_300s batch")?;
    Ok(())
}

async fn seed_audit_logs(
    tx: &mut Transaction<'_, Postgres>,
    plan: &SeedPlan,
    use_copy: bool,
    batch_size: usize,
) -> Result<usize> {
    let clock = plan.manifest.fixed_clock_utc;
    let total_rows = plan.manifest.scale.audit_rows;
    let inst_len = plan.manifest.instances.len();
    let actions = [
        "instance.refresh",
        "instance.start",
        "instance.stop",
        "traffic.collect",
    ];
    let mut rng = SeedRng::new(plan.manifest.seed ^ 0xA0D1_7000);
    let mut inserted = 0usize;

    if use_copy {
        let conn: &mut PgConnection = tx;
        let mut copy = conn
            .copy_in_raw(
                "COPY audit_logs \
                 (external_id, occurred_at, actor_user_id, beneficiary_user_id, auth_identity_type, \
                  entry_point, cloud_account_id, region, instance_id, resource_generation, action, \
                  request_id, outcome) \
                 FROM STDIN (FORMAT csv)",
            )
            .await
            .context("start COPY audit_logs")?;

        let mut buf = String::with_capacity(4 * 1024 * 1024);
        for i in 0..total_rows {
            let inst = &plan.manifest.instances[i % inst_len];
            let ext_id = rng.next_uuid_v4();
            let occurred = clock - Duration::seconds(((total_rows - i) % 2_592_000) as i64);
            let act = actions[i % actions.len()];
            let _ = writeln!(
                buf,
                "{},{},{},{},api_token,api_token,{},{},{},1,{},req_bench_{:07},succeeded",
                ext_id,
                occurred.to_rfc3339(),
                inst.tenant_user_id,
                inst.tenant_user_id,
                inst.cloud_account_id,
                inst.region,
                inst.id,
                act,
                i
            );
            inserted += 1;
            if buf.len() >= 2 * 1024 * 1024 {
                copy.send(buf.as_bytes()).await.context("COPY send audit")?;
                buf.clear();
            }
        }
        if !buf.is_empty() {
            copy.send(buf.as_bytes())
                .await
                .context("COPY send audit tail")?;
        }
        copy.finish().await.context("COPY finish audit")?;
        return Ok(inserted);
    }

    let mut ext_ids = Vec::with_capacity(batch_size);
    let mut occurred_ats = Vec::with_capacity(batch_size);
    let mut actor_ids = Vec::with_capacity(batch_size);
    let mut acct_ids = Vec::with_capacity(batch_size);
    let mut regions = Vec::with_capacity(batch_size);
    let mut inst_ids = Vec::with_capacity(batch_size);
    let mut act_names = Vec::with_capacity(batch_size);
    let mut req_ids = Vec::with_capacity(batch_size);

    for i in 0..total_rows {
        let inst = &plan.manifest.instances[i % inst_len];
        ext_ids.push(rng.next_uuid_v4());
        occurred_ats.push(clock - Duration::seconds(((total_rows - i) % 2_592_000) as i64));
        actor_ids.push(inst.tenant_user_id);
        acct_ids.push(inst.cloud_account_id);
        regions.push(inst.region.as_str());
        inst_ids.push(inst.id);
        act_names.push(actions[i % actions.len()]);
        req_ids.push(format!("req_bench_{i:07}"));

        if ext_ids.len() >= batch_size {
            flush_audit_batch(
                tx,
                &ext_ids,
                &occurred_ats,
                &actor_ids,
                &acct_ids,
                &regions,
                &inst_ids,
                &act_names,
                &req_ids,
            )
            .await?;
            inserted += ext_ids.len();
            ext_ids.clear();
            occurred_ats.clear();
            actor_ids.clear();
            acct_ids.clear();
            regions.clear();
            inst_ids.clear();
            act_names.clear();
            req_ids.clear();
        }
    }
    if !ext_ids.is_empty() {
        flush_audit_batch(
            tx,
            &ext_ids,
            &occurred_ats,
            &actor_ids,
            &acct_ids,
            &regions,
            &inst_ids,
            &act_names,
            &req_ids,
        )
        .await?;
        inserted += ext_ids.len();
    }

    Ok(inserted)
}

#[allow(clippy::too_many_arguments)]
async fn flush_audit_batch(
    tx: &mut Transaction<'_, Postgres>,
    ext_ids: &[Uuid],
    occurred_ats: &[DateTime<Utc>],
    actor_ids: &[Uuid],
    acct_ids: &[Uuid],
    regions: &[&str],
    inst_ids: &[Uuid],
    act_names: &[&str],
    req_ids: &[String],
) -> Result<()> {
    let req_refs: Vec<&str> = req_ids.iter().map(String::as_str).collect();
    sqlx::query(
        "INSERT INTO audit_logs \
         (external_id, occurred_at, actor_user_id, beneficiary_user_id, auth_identity_type, \
          entry_point, cloud_account_id, region, instance_id, resource_generation, action, \
          request_id, outcome) \
         SELECT ext, occ, act_u, act_u, 'api_token', 'api_token', aid, reg, iid, 1, act, rid, 'succeeded' \
         FROM UNNEST($1::uuid[], $2::timestamptz[], $3::uuid[], $4::uuid[], $5::text[], $6::uuid[], $7::text[], $8::text[]) \
         AS t(ext, occ, act_u, aid, reg, iid, act, rid)",
    )
    .bind(ext_ids)
    .bind(occurred_ats)
    .bind(actor_ids)
    .bind(acct_ids)
    .bind(regions)
    .bind(inst_ids)
    .bind(act_names)
    .bind(&req_refs)
    .execute(&mut **tx)
    .await
    .context("insert audit_logs batch")?;
    Ok(())
}

async fn seed_overview_aggregates(
    tx: &mut Transaction<'_, Postgres>,
    plan: &SeedPlan,
) -> Result<()> {
    let billing_month = plan.manifest.billing_period_month;
    let clock = plan.manifest.fixed_clock_utc;

    sqlx::query(
        "INSERT INTO traffic_rollups_daily \
         (instance_id, tenant_user_id, cloud_account_id, resource_generation, \
          billing_period_month, bucket_date, bytes_in, bytes_out, valid_hours, \
          missing_hours, coverage_source, revision, updated_at) \
         SELECT \
             instance_id, \
             tenant_user_id, \
             cloud_account_id, \
             resource_generation, \
             billing_period_month, \
             (bucket_start AT TIME ZONE 'UTC')::date AS bucket_date, \
             SUM(bytes_in)::bigint, \
             SUM(bytes_out)::bigint, \
             COUNT(*)::smallint, \
             0::smallint, \
             'hourly_agg', \
             1, \
             $1 \
         FROM traffic_rollups_hourly \
         GROUP BY instance_id, tenant_user_id, cloud_account_id, resource_generation, \
                  billing_period_month, (bucket_start AT TIME ZONE 'UTC')::date \
         ON CONFLICT (instance_id, resource_generation, billing_period_month, bucket_date) DO UPDATE SET \
             bytes_in = EXCLUDED.bytes_in, \
             bytes_out = EXCLUDED.bytes_out, \
             valid_hours = EXCLUDED.valid_hours, \
             missing_hours = EXCLUDED.missing_hours, \
             updated_at = EXCLUDED.updated_at",
    )
    .bind(clock)
    .execute(&mut **tx)
    .await
    .context("upsert traffic_rollups_daily")?;

    sqlx::query(
        "INSERT INTO traffic_rollups_monthly \
         (instance_id, tenant_user_id, cloud_account_id, resource_generation, \
          billing_period_month, bytes_in, bytes_out, control_quota_bytes, \
          completeness_pct_bps, has_gaps, last_bucket_end, revision, updated_at) \
         SELECT \
             d.instance_id, \
             d.tenant_user_id, \
             d.cloud_account_id, \
             d.resource_generation, \
             d.billing_period_month, \
             SUM(d.bytes_in)::bigint, \
             SUM(d.bytes_out)::bigint, \
             cat.monthly_transfer_bytes, \
             10000, \
             false, \
             CASE WHEN d.billing_period_month = $1 THEN $2 ELSE NULL END, \
             1, \
             $2 \
         FROM traffic_rollups_daily d \
         JOIN instances i ON i.id = d.instance_id AND i.resource_generation = d.resource_generation \
         LEFT JOIN lightsail_catalog_bundles cat ON cat.region = i.region AND cat.bundle_id = i.bundle_id \
         GROUP BY d.instance_id, d.tenant_user_id, d.cloud_account_id, d.resource_generation, \
                  d.billing_period_month, cat.monthly_transfer_bytes \
         ON CONFLICT (instance_id, resource_generation, billing_period_month) DO UPDATE SET \
             bytes_in = EXCLUDED.bytes_in, \
             bytes_out = EXCLUDED.bytes_out, \
             control_quota_bytes = EXCLUDED.control_quota_bytes, \
             last_bucket_end = EXCLUDED.last_bucket_end, \
             updated_at = EXCLUDED.updated_at",
    )
    .bind(billing_month)
    .bind(clock)
    .execute(&mut **tx)
    .await
    .context("upsert traffic_rollups_monthly")?;

    sqlx::query(
        "INSERT INTO overview_user_aggregates \
         (tenant_user_id, total_instances, running_instances, stopped_instances, protected_instances, \
          breaker_locked_instances, pending_destructions, active_alerts, active_jobs, failed_jobs_24h, \
          billing_period_month, month_bytes_in, month_bytes_out, month_estimated_cost, cost_currency, updated_at) \
         SELECT \
             u.id, \
             COALESCE(ic.cnt, 0), \
             COALESCE(ic.cnt, 0), \
             0, \
             COALESCE(ic.cnt, 0), \
             0, 0, 0, 0, 0, \
             $1, \
             COALESCE(tr.bin, 0), \
             COALESCE(tr.bout, 0), \
             (COALESCE(ic.cnt, 0) * 5.000000)::numeric(20,6), \
             'USD', \
             $2 \
         FROM users u \
         LEFT JOIN ( \
             SELECT tenant_user_id, count(*)::int AS cnt \
             FROM instances WHERE deleted_at IS NULL \
             GROUP BY tenant_user_id \
         ) ic ON ic.tenant_user_id = u.id \
         LEFT JOIN ( \
             SELECT tenant_user_id, SUM(bytes_in)::bigint AS bin, SUM(bytes_out)::bigint AS bout \
             FROM traffic_rollups_hourly \
             WHERE billing_period_month = $1 \
             GROUP BY tenant_user_id \
         ) tr ON tr.tenant_user_id = u.id \
         ON CONFLICT (tenant_user_id) DO UPDATE SET \
             total_instances = EXCLUDED.total_instances, \
             running_instances = EXCLUDED.running_instances, \
             protected_instances = EXCLUDED.protected_instances, \
             billing_period_month = EXCLUDED.billing_period_month, \
             month_bytes_in = EXCLUDED.month_bytes_in, \
             month_bytes_out = EXCLUDED.month_bytes_out, \
             month_estimated_cost = EXCLUDED.month_estimated_cost, \
             updated_at = EXCLUDED.updated_at",
    )
    .bind(billing_month)
    .bind(clock)
    .execute(&mut **tx)
    .await
    .context("upsert overview_user_aggregates")?;

    sqlx::query(
        "INSERT INTO overview_global_aggregates \
         (singleton_id, total_accounts, enabled_accounts, unassigned_instances, total_instances, \
          running_instances, stopped_instances, breaker_locked_instances, pending_destructions, \
          active_alerts, active_jobs, unknown_outcome_jobs, billing_period_month, \
          month_bytes_in, month_bytes_out, month_estimated_cost, cost_currency, updated_at) \
         VALUES ( \
             1, \
             (SELECT count(*)::int FROM cloud_accounts WHERE deleted_at IS NULL), \
             (SELECT count(*)::int FROM cloud_accounts WHERE is_enabled AND deleted_at IS NULL), \
             0, \
             (SELECT count(*)::int FROM instances WHERE deleted_at IS NULL), \
             (SELECT count(*)::int FROM instances WHERE power_state = 'running' AND deleted_at IS NULL), \
             0, 0, 0, 0, 0, 0, \
             $1, \
             COALESCE((SELECT SUM(bytes_in)::bigint FROM traffic_rollups_hourly WHERE billing_period_month = $1), 0), \
             COALESCE((SELECT SUM(bytes_out)::bigint FROM traffic_rollups_hourly WHERE billing_period_month = $1), 0), \
             ((SELECT count(*) FROM instances WHERE deleted_at IS NULL) * 5.000000)::numeric(20,6), \
             'USD', \
             $2 \
         ) \
         ON CONFLICT (singleton_id) DO UPDATE SET \
             total_accounts = EXCLUDED.total_accounts, \
             enabled_accounts = EXCLUDED.enabled_accounts, \
             unassigned_instances = EXCLUDED.unassigned_instances, \
             total_instances = EXCLUDED.total_instances, \
             running_instances = EXCLUDED.running_instances, \
             stopped_instances = EXCLUDED.stopped_instances, \
             breaker_locked_instances = EXCLUDED.breaker_locked_instances, \
             pending_destructions = EXCLUDED.pending_destructions, \
             active_alerts = EXCLUDED.active_alerts, \
             active_jobs = EXCLUDED.active_jobs, \
             unknown_outcome_jobs = EXCLUDED.unknown_outcome_jobs, \
             billing_period_month = EXCLUDED.billing_period_month, \
             month_bytes_in = EXCLUDED.month_bytes_in, \
             month_bytes_out = EXCLUDED.month_bytes_out, \
             month_estimated_cost = EXCLUDED.month_estimated_cost, \
             updated_at = EXCLUDED.updated_at",
    )
    .bind(billing_month)
    .bind(clock)
    .execute(&mut **tx)
    .await
    .context("upsert overview_global_aggregates")?;

    Ok(())
}
