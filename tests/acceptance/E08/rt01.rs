use crate::common::{make_principal, read_utf8, repo_root, ApiSession, E08AppEnv, EphemeralPg};
use chrono::{Duration as ChronoDuration, TimeZone, Utc};
use cp_core::{
    AccountId, AuditEntryPoint, AuditLogEntry, AuditOutcome, AuthIdentityType, Currency,
    InstanceId, JobId, Money, RequestId, Role, UserId,
};
use cp_db::db::{begin_rls_tx, DbContext};
use cp_db::repos::c07::{C07Repo, LoginAuthMethod, LoginOutcome, NewCloudApiLog, NewLoginAuditLog};
use cp_domain::audit::CloudApiOutcome;
use cp_domain::metering::core::units::{gb_to_bytes, tb_to_bytes};
use cp_sim::reqwest::{Method, StatusCode};
use serde_json::Value;
use sqlx::Row;
use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;
use std::process::Command;
use uuid::Uuid;

#[tokio::test]
async fn b01_rt01_workspace_acyclic_and_same_origin() -> anyhow::Result<()> {
    let root = repo_root();
    let out = Command::new("cargo")
        .args(["metadata", "--locked", "--format-version=1", "--no-deps"])
        .current_dir(&root)
        .output()?;
    anyhow::ensure!(
        out.status.success(),
        "cargo metadata failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let meta: Value = serde_json::from_slice(&out.stdout)?;
    let packages = meta["packages"]
        .as_array()
        .ok_or_else(|| anyhow::anyhow!("missing packages in cargo metadata"))?;

    let expected_crates = [
        "cp-core",
        "cp-db",
        "cp-providers",
        "cp-domain",
        "cp-jobs",
        "cp-http",
        "cloudpilot",
    ];
    let expected_set: BTreeSet<&str> = expected_crates.into_iter().collect();

    let mut deps_map: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for pkg in packages {
        let name = pkg["name"].as_str().unwrap_or("");
        if !expected_set.contains(name) {
            continue;
        }
        let mut internal_deps = BTreeSet::new();
        if let Some(deps) = pkg["dependencies"].as_array() {
            for dep in deps {
                let dname = dep["name"].as_str().unwrap_or("");
                let kind = dep["kind"].as_str();
                if expected_set.contains(dname) && kind.is_none() {
                    internal_deps.insert(dname.to_string());
                }
            }
        }
        deps_map.insert(name.to_string(), internal_deps);
    }

    assert_eq!(deps_map.len(), 7, "all 7 workspace crates must exist");
    // Enforce exact layered DAG rules (strictly acyclic):
    assert!(deps_map["cp-core"].is_empty());
    assert_eq!(deps_map["cp-db"], BTreeSet::from(["cp-core".to_string()]));
    assert_eq!(
        deps_map["cp-providers"],
        BTreeSet::from(["cp-core".to_string()])
    );
    assert!(deps_map["cp-domain"].is_subset(&BTreeSet::from([
        "cp-core".to_string(),
        "cp-db".to_string(),
        "cp-providers".to_string(),
    ])));
    assert!(deps_map["cp-jobs"].is_subset(&BTreeSet::from([
        "cp-core".to_string(),
        "cp-db".to_string(),
        "cp-providers".to_string(),
        "cp-domain".to_string(),
    ])));
    assert!(deps_map["cp-http"].is_subset(&BTreeSet::from([
        "cp-core".to_string(),
        "cp-db".to_string(),
        "cp-providers".to_string(),
        "cp-domain".to_string(),
        "cp-jobs".to_string(),
    ])));

    // Kahn's topological sort confirms zero dependency cycles.
    let mut in_deg: BTreeMap<String, usize> = deps_map.keys().map(|k| (k.clone(), 0)).collect();
    for deps in deps_map.values() {
        for d in deps {
            *in_deg.get_mut(d).unwrap() += 1;
        }
    }
    let mut queue: Vec<String> = in_deg
        .iter()
        .filter_map(|(k, v)| if *v == 0 { Some(k.clone()) } else { None })
        .collect();
    let mut visited = 0usize;
    while let Some(node) = queue.pop() {
        visited += 1;
        for d in &deps_map[&node] {
            let e = in_deg.get_mut(d).unwrap();
            *e -= 1;
            if *e == 0 {
                queue.push(d.clone());
            }
        }
    }
    assert_eq!(visited, 7, "workspace dependency graph must be acyclic");

    // Verify Dockerfile final runtime stage has zero Node.js runtime and embeds static frontend.
    let dockerfile = read_utf8("Dockerfile");
    let final_stage = dockerfile.rsplit("FROM ").next().unwrap_or(&dockerfile);
    let final_lower = final_stage.to_ascii_lowercase();
    assert!(!final_lower.contains("nodejs"));
    assert!(!final_lower.contains("pnpm"));
    assert!(!final_lower.contains("npm "));
    assert!(final_lower.contains("cloudpilot"));

    // Verify live AppRuntime same-origin endpoints (/healthz + /api/v1/system/info).
    let initial_time = Utc::now() - ChronoDuration::seconds(40);
    let env = E08AppEnv::start_with_dns(initial_time, false).await?;
    let mut sess = ApiSession::new(env.base_url.clone())?;
    let (st_hz, _) = sess.req(Method::GET, "/healthz", &[], None).await?;
    assert_eq!(st_hz, StatusCode::OK);
    let (st_info_pre, _) = sess
        .req(Method::GET, "/api/v1/system/info", &[], None)
        .await?;
    assert_eq!(st_info_pre, StatusCode::SERVICE_UNAVAILABLE);
    sess.bootstrap_and_login_super_admin(
        &env,
        "rt01admin",
        "rt01@cloudpilot.test",
        "AdminPass!2026#Rt01",
    )
    .await?;
    let (st_info, info) = sess
        .req(Method::GET, "/api/v1/system/info", &[], None)
        .await?;
    assert_eq!(
        st_info,
        StatusCode::OK,
        "expected 200 after bootstrap: {info}"
    );
    let (st_rz, rz_body) = sess.req(Method::GET, "/readyz", &[], None).await?;
    assert_eq!(
        st_rz,
        StatusCode::OK,
        "expected /readyz 200 after bootstrap: {rz_body}"
    );
    assert_eq!(rz_body["bootstrapped"], true);
    assert!(info["version"].is_string());
    env.shutdown().await?;
    Ok(())
}

#[test]
fn c07_rt01_time_bytes_currency_and_opaque_ids() {
    // 1. Opaque non-sequential external IDs.
    let u1 = UserId::new_v4();
    let u2 = UserId::new_v4();
    let i1 = InstanceId::new_v4();
    let j1 = JobId::new_v7();
    let r1 = RequestId::new();
    let r2 = RequestId::new();
    assert_ne!(u1, u2);
    assert_ne!(r1.0, r2.0);
    assert!(r1.0.starts_with("req_"));
    assert!(u1.to_string().parse::<i64>().is_err());
    assert!(i1.to_string().parse::<i64>().is_err());
    assert!(j1.to_string().parse::<i64>().is_err());

    // 2. Integer bytes conversions (decimal GB/TB exactness).
    assert_eq!(gb_to_bytes(1).unwrap(), 1_000_000_000);
    assert_eq!(tb_to_bytes(1).unwrap(), 1_000_000_000_000);

    // 3. Fixed-point per-currency money prohibits cross-currency addition.
    let usd_a = Money::new(1_250_000, 6, Currency::USD).unwrap();
    let usd_b = Money::new(750_000, 6, Currency::USD).unwrap();
    let eur = Money::new(500_000, 6, Currency::parse("EUR").unwrap()).unwrap();

    let usd_sum = usd_a.checked_add(&usd_b).unwrap();
    assert_eq!(usd_sum.amount_minor, 2_000_000);
    assert_eq!(usd_sum.currency, Currency::USD);
    assert!(usd_a.checked_add(&eur).is_err());

    // 4. UTC instant converts cleanly to IANA timezone.
    let utc_dt = Utc.with_ymd_and_hms(2026, 7, 1, 0, 0, 0).unwrap();
    let tz = cp_domain::schedule::cron::validate_iana_timezone("America/New_York").unwrap();
    let local = utc_dt.with_timezone(&tz);
    assert_eq!(
        local.format("%Y-%m-%d %H:%M").to_string(),
        "2026-06-30 20:00"
    );
}

#[tokio::test]
async fn b02_rt01_account_dedup_tombstone_and_generation() -> anyhow::Result<()> {
    let pg = EphemeralPg::start().await?;
    let (admin_pool, pools) = pg.connect_pools_and_migrate().await?;

    let admin_id = UserId::new_v4();
    let user_a_id = UserId::new_v4();
    let user_no_grant_id = UserId::new_v4();
    let account_id = Uuid::new_v4();
    let inst_gen1_id = Uuid::new_v4();

    let mut tx = admin_pool.begin().await?;
    sqlx::query("SET LOCAL ROLE cp_migrator")
        .execute(&mut *tx)
        .await?;
    sqlx::query("SELECT set_config('app.system_scope', 'auth', true)")
        .execute(&mut *tx)
        .await?;
    sqlx::query(
        "INSERT INTO users (id, username, email, role, status, password_hash, mfa_required)
         VALUES ($1, 'e08_b02_admin', 'e08_b02_a@example.test', 'super_admin', 'active', 'hash', true),
                ($2, 'e08_b02_user', 'e08_b02_u@example.test', 'member', 'active', 'hash', false),
                ($3, 'e08_b02_nogrant', 'e08_b02_ng@example.test', 'member', 'active', 'hash', false)",
    )
    .bind(admin_id.0)
    .bind(user_a_id.0)
    .bind(user_no_grant_id.0)
    .execute(&mut *tx)
    .await?;
    sqlx::query(
        "SELECT set_config('app.current_user_id', $1, true),
                set_config('app.current_role', 'super_admin', true),
                set_config('app.system_scope', '', true)",
    )
    .bind(admin_id.0.to_string())
    .execute(&mut *tx)
    .await?;

    sqlx::query(
        "INSERT INTO cloud_accounts (id, aws_account_id, alias, created_by_user_id)
         VALUES ($1, '123456789012', 'primary-aws', $2)",
    )
    .bind(account_id)
    .bind(admin_id.0)
    .execute(&mut *tx)
    .await?;
    sqlx::query(
        "INSERT INTO user_account_grants (tenant_user_id, cloud_account_id, allowed_actions, status, granted_by_user_id)
         VALUES ($1, $2, ARRAY['create', 'start', 'stop', 'delete'], 'active', $3)",
    )
    .bind(user_a_id.0)
    .bind(account_id)
    .bind(admin_id.0)
    .execute(&mut *tx)
    .await?;
    sqlx::query(
        "INSERT INTO instances (
            id, cloud_account_id, tenant_user_id, aws_account_id, region,
            cloud_name, display_alias, arn, resource_generation, platform,
            blueprint_id, bundle_id, ownership_status, power_state, lifecycle_state
         ) VALUES (
            $1, $2, $3, '123456789012', 'us-east-1',
            'e08-rebuild-box', 'e08-box-g1', $4, 1, 'linux',
            'ubuntu_24_04', 'nano_3_0', 'assigned', 'running', 'active'
         )",
    )
    .bind(inst_gen1_id)
    .bind(account_id)
    .bind(user_a_id.0)
    .bind(format!(
        "arn:aws:lightsail:us-east-1:123456789012:Instance/{inst_gen1_id}"
    ))
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;

    let admin_principal = make_principal(admin_id, "e08_b02_admin", Role::SuperAdmin);

    // 1. Same AWS Account ID cannot duplicate in cloud_accounts; multiple credentials bind to same account.
    let mut admin_tx = pools.begin_rls_tx(&admin_principal).await?;
    let dup_acc = sqlx::query(
        "INSERT INTO cloud_accounts (id, aws_account_id, alias, created_by_user_id)
         VALUES ($1, '123456789012', 'dup-aws', $2)",
    )
    .bind(Uuid::new_v4())
    .bind(admin_id.0)
    .execute(&mut *admin_tx)
    .await;
    assert!(dup_acc.is_err());
    admin_tx.rollback().await?;

    let mut admin_tx = pools.begin_rls_tx(&admin_principal).await?;
    let ak1 = ["AKIA", "000000000001"].concat();
    let ak2 = ["AKIA", "000000000002"].concat();
    for (idx, ak) in [(1, ak1), (2, ak2)] {
        sqlx::query(
            "INSERT INTO cloud_credential_bindings (
                cloud_account_id, auth_mode, label, access_key_id_masked, key_version, created_by_user_id
             ) VALUES ($1, 'access_key', $2, $3, 1, $4)",
        )
        .bind(account_id)
        .bind(format!("cred-{idx}"))
        .bind(ak)
        .bind(admin_id.0)
        .execute(&mut *admin_tx)
        .await?;
    }
    let cred_cnt: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM cloud_credential_bindings WHERE cloud_account_id = $1",
    )
    .bind(account_id)
    .fetch_one(&mut *admin_tx)
    .await?;
    assert_eq!(cred_cnt, 2);
    admin_tx.commit().await?;

    // 2. Grants separated from resource ownership (fk_instances_owner_grant blocks ungranted user).
    let mut sys_tx = pools.begin_worker_tx().await?;
    let missing_grant = sqlx::query(
        "INSERT INTO instances (
            id, cloud_account_id, tenant_user_id, aws_account_id, region,
            cloud_name, display_alias, resource_generation, platform,
            blueprint_id, bundle_id, ownership_status
         ) VALUES ($1, $2, $3, '123456789012', 'us-east-1', 'ungranted', 'ungranted', 1, 'linux', 'ubuntu_24_04', 'nano_3_0', 'assigned')",
    )
    .bind(Uuid::new_v4())
    .bind(account_id)
    .bind(user_no_grant_id.0)
    .execute(&mut *sys_tx)
    .await;
    assert!(missing_grant.is_err());
    sys_tx.rollback().await?;

    // 3. Soft-delete tombstone + ownership history + rebuild with generation = 2.
    let mut sys_tx = pools.begin_worker_tx().await?;
    sqlx::query(
        "UPDATE instances SET deleted_at = now(), power_state = 'deleted', lifecycle_state = 'deleted', tombstone_reason = 'user_destroy' WHERE id = $1",
    )
    .bind(inst_gen1_id)
    .execute(&mut *sys_tx)
    .await?;
    sqlx::query(
        "INSERT INTO instance_ownership_history (
            instance_id, cloud_account_id, resource_generation, from_user_id, to_user_id, transition_type, actor_user_id, reason
         ) VALUES ($1, $2, 1, $3, NULL, 'deleted_tombstone', $3, 'user_destroy')",
    )
    .bind(inst_gen1_id)
    .bind(account_id)
    .bind(user_a_id.0)
    .execute(&mut *sys_tx)
    .await?;

    let inst_gen2_id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO instances (
            id, cloud_account_id, tenant_user_id, aws_account_id, region,
            cloud_name, display_alias, arn, resource_generation, platform,
            blueprint_id, bundle_id, ownership_status, power_state, lifecycle_state
         ) VALUES (
            $1, $2, $3, '123456789012', 'us-east-1',
            'e08-rebuild-box', 'e08-box-g2', $4, 2, 'linux',
            'ubuntu_24_04', 'nano_3_0', 'assigned', 'running', 'active'
         )",
    )
    .bind(inst_gen2_id)
    .bind(account_id)
    .bind(user_a_id.0)
    .bind(format!(
        "arn:aws:lightsail:us-east-1:123456789012:Instance/{inst_gen2_id}"
    ))
    .execute(&mut *sys_tx)
    .await?;

    let rows = sqlx::query(
        "SELECT resource_generation, deleted_at IS NOT NULL AS is_tombstone
         FROM instances WHERE cloud_account_id = $1 AND cloud_name = 'e08-rebuild-box'
         ORDER BY resource_generation ASC",
    )
    .bind(account_id)
    .fetch_all(&mut *sys_tx)
    .await?;
    assert_eq!(rows.len(), 2);
    assert_eq!(rows[0].get::<i64, _>("resource_generation"), 1);
    assert!(rows[0].get::<bool, _>("is_tombstone"));
    assert_eq!(rows[1].get::<i64, _>("resource_generation"), 2);
    assert!(!rows[1].get::<bool, _>("is_tombstone"));
    sys_tx.commit().await?;

    pools.close().await;
    admin_pool.close().await;
    pg.cleanup().await;
    Ok(())
}

#[tokio::test]
async fn c07_rt01_unique_constraints_and_append_only_audit() -> anyhow::Result<()> {
    let pg = EphemeralPg::start().await?;
    let (admin_pool, pools) = pg.connect_pools_and_migrate().await?;

    let admin_id = UserId::new_v4();
    let account_id = Uuid::new_v4();
    let inst_id = Uuid::new_v4();

    let mut tx = admin_pool.begin().await?;
    sqlx::query("SET LOCAL ROLE cp_migrator")
        .execute(&mut *tx)
        .await?;
    sqlx::query("SELECT set_config('app.system_scope', 'auth', true)")
        .execute(&mut *tx)
        .await?;
    sqlx::query(
        "INSERT INTO users (id, username, email, role, status, password_hash, mfa_required)
         VALUES ($1, 'e08_rt06_admin', 'e08_rt06@example.test', 'super_admin', 'active', 'hash', true)",
    )
    .bind(admin_id.0)
    .execute(&mut *tx)
    .await?;
    sqlx::query(
        "SELECT set_config('app.current_user_id', $1, true),
                set_config('app.current_role', 'super_admin', true),
                set_config('app.system_scope', '', true)",
    )
    .bind(admin_id.0.to_string())
    .execute(&mut *tx)
    .await?;
    sqlx::query(
        "INSERT INTO cloud_accounts (id, aws_account_id, alias, created_by_user_id)
         VALUES ($1, '123456789012', 'rt06-aws', $2)",
    )
    .bind(account_id)
    .bind(admin_id.0)
    .execute(&mut *tx)
    .await?;
    sqlx::query(
        "INSERT INTO user_account_grants (tenant_user_id, cloud_account_id, allowed_actions, status, granted_by_user_id)
         VALUES ($1, $2, ARRAY['create', 'start', 'stop', 'delete'], 'active', $1)",
    )
    .bind(admin_id.0)
    .bind(account_id)
    .execute(&mut *tx)
    .await?;
    sqlx::query(
        "INSERT INTO instances (
            id, cloud_account_id, tenant_user_id, aws_account_id, region,
            cloud_name, display_alias, arn, resource_generation, platform,
            blueprint_id, bundle_id, ownership_status
         ) VALUES ($1, $2, $3, '123456789012', 'us-east-1', 'rt06-box', 'rt06', $4, 1, 'linux', 'ubuntu_24_04', 'nano_3_0', 'assigned')",
    )
    .bind(inst_id)
    .bind(account_id)
    .bind(admin_id.0)
    .bind(format!("arn:aws:lightsail:us-east-1:123456789012:Instance/{inst_id}"))
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;

    // 1. Unique constraint on 300s metric buckets prevents duplicate bucket insertion.
    let month = chrono::NaiveDate::from_ymd_opt(2026, 6, 1).unwrap();
    let b_start = Utc.with_ymd_and_hms(2026, 6, 1, 0, 0, 0).unwrap();
    let b_end = b_start + ChronoDuration::minutes(5);

    let mut sys_tx = pools.begin_worker_tx().await?;
    sqlx::query(
        "INSERT INTO traffic_metric_buckets_300s (
            instance_id, tenant_user_id, cloud_account_id, resource_generation,
            billing_period_month, bucket_start, bucket_end, bytes_in, bytes_out
         ) VALUES ($1, $2, $3, 1, $4, $5, $6, 100, 200)",
    )
    .bind(inst_id)
    .bind(admin_id.0)
    .bind(account_id)
    .bind(month)
    .bind(b_start)
    .bind(b_end)
    .execute(&mut *sys_tx)
    .await?;

    let dup_bucket = sqlx::query(
        "INSERT INTO traffic_metric_buckets_300s (
            instance_id, tenant_user_id, cloud_account_id, resource_generation,
            billing_period_month, bucket_start, bucket_end, bytes_in, bytes_out
         ) VALUES ($1, $2, $3, 1, $4, $5, $6, 100, 200)",
    )
    .bind(inst_id)
    .bind(admin_id.0)
    .bind(account_id)
    .bind(month)
    .bind(b_start)
    .bind(b_end)
    .execute(&mut *sys_tx)
    .await;
    assert!(
        dup_bucket.is_err(),
        "duplicate 300s metric bucket must fail unique constraint"
    );
    sys_tx.rollback().await?;

    // 2. Append-only enforcement on audit_logs, cloud_api_logs, login_audit_logs against cp_app.
    let repo = C07Repo::new(pools.app.clone()).with_system_pool(pools.system.clone());
    let admin_ctx = DbContext::for_user(admin_id, Role::SuperAdmin);
    let audit_row = repo
        .append_audit_with_ctx(
            admin_ctx.clone(),
            &AuditLogEntry {
                occurred_at: Utc::now(),
                actor_user_id: Some(admin_id),
                beneficiary_user_id: Some(admin_id),
                auth_identity_type: AuthIdentityType::Session,
                source_ip: Some("203.0.113.10".parse::<IpAddr>()?),
                entry_point: AuditEntryPoint::Ui,
                cloud_account_id: Some(AccountId::from(account_id)),
                region: Some("us-east-1".to_string()),
                instance_id: Some(InstanceId::from(inst_id)),
                resource_generation: Some(1),
                action: "instance.start".to_string(),
                policy_id: None,
                threshold_evidence: None,
                before_state: None,
                after_state: None,
                request_id: Some("req_rt06_1".to_string()),
                aws_request_id: Some("aws-rt06-1".to_string()),
                job_id: None,
                attempt_count: 1,
                duration_ms: Some(10),
                outcome: AuditOutcome::Succeeded,
                error_code: None,
            },
        )
        .await?;
    let cloud_row = repo
        .append_cloud_api_log(
            admin_ctx.clone(),
            &NewCloudApiLog {
                occurred_at: Utc::now(),
                request_id: Some("req_rt06_1".to_string()),
                job_id: None,
                cloud_account_id: Some(AccountId::from(account_id)),
                region: Some("us-east-1".to_string()),
                service_name: "lightsail".to_string(),
                operation: "StartInstance".to_string(),
                aws_request_id: Some("aws-rt06-1".to_string()),
                http_status: Some(200),
                duration_ms: 25,
                throttled: false,
                outcome: CloudApiOutcome::Succeeded,
                error_code: None,
            },
        )
        .await?;
    let login_row = repo
        .append_login_audit_log(
            DbContext::auth_scope(),
            &NewLoginAuditLog {
                occurred_at: Utc::now(),
                user_id: Some(admin_id),
                username_attempted: "e08_rt06_admin".to_string(),
                auth_method: LoginAuthMethod::Password,
                source_ip: Some("203.0.113.10".parse::<IpAddr>()?),
                user_agent: "e08-test".to_string(),
                outcome: LoginOutcome::Succeeded,
                failure_reason: None,
            },
        )
        .await?;

    let admin_principal = make_principal(admin_id, "e08_rt06_admin", Role::SuperAdmin);
    for sql in [
        format!(
            "UPDATE audit_logs SET action = 'tampered' WHERE id = {}",
            audit_row.id
        ),
        format!("DELETE FROM audit_logs WHERE id = {}", audit_row.id),
        format!(
            "UPDATE cloud_api_logs SET operation = 'tampered' WHERE id = {}",
            cloud_row.id
        ),
        format!("DELETE FROM cloud_api_logs WHERE id = {}", cloud_row.id),
        format!(
            "UPDATE login_audit_logs SET outcome = 'failed' WHERE id = {}",
            login_row.id
        ),
        format!("DELETE FROM login_audit_logs WHERE id = {}", login_row.id),
    ] {
        let mut rls_tx = begin_rls_tx(&pools.app, &admin_principal).await?;
        let res = sqlx::query(sqlx::AssertSqlSafe(sql.clone()))
            .execute(&mut *rls_tx)
            .await;
        assert!(res.is_err(), "cp_app must be denied on: {sql}");
        rls_tx.rollback().await?;
    }

    pools.close().await;
    admin_pool.close().await;
    pg.cleanup().await;
    Ok(())
}
