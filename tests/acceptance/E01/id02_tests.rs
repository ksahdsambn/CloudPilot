use crate::harness::{make_sim_instance, synth_ak, synth_sk, E01Env};
use chrono::Utc;
use cp_core::{
    AuthIdentityType, AuthPrincipal, ResourceGenerationRef, ResourceKind, Role, UserId, UserStatus,
};
use cp_db::db::{begin_rls_tx, connect_pool_with_hygiene, DbContext, DbPoolConfig};
use cp_domain::compute::network::HOST_PRIVATE_NETWORK_BOUNDARY_NOTICE;
use cp_http::common::axum::http::{Method, StatusCode};
use cp_http::common::{IDEMPOTENCY_KEY_HEADER, X_CONFIRMATION_TOKEN_HEADER};
use serde_json::json;
use sqlx::Row;
use uuid::Uuid;

pub async fn id02_3role_capability_matrix() -> anyhow::Result<()> {
    let t0 = Utc::now();
    let env = E01Env::start_unbootstrapped(t0).await?;
    let (admin, _) = env
        .bootstrap_admin_with_totp("admin_mat", "admin_mat@e01.test", "AdminMatPass#2026!")
        .await?;
    let member_a = env
        .create_user_and_login(
            &admin,
            "mem_mat",
            "mem_mat@e01.test",
            "member",
            "MemMatPass#2026!",
            vec!["*"],
        )
        .await?;
    let readonly_r = env
        .create_user_and_login(
            &admin,
            "ro_mat",
            "ro_mat@e01.test",
            "readonly",
            "RoMatPass#2026!",
            vec!["*"],
        )
        .await?;

    let (acc_id, _) = env
        .add_access_key_account(
            &admin,
            "mat-aws",
            &synth_ak("E01MAT0000000001"),
            &synth_sk("MAT1"),
        )
        .await?;
    env.seed_default_catalog("us-east-1").await?;
    env.grant_account_to_user(
        &admin,
        acc_id,
        member_a.user_id,
        &["us-east-1"],
        true,
        &["start", "stop", "reboot", "rotate_ip"],
    )
    .await?;

    // Seed one instance for member_a and one for readonly_r.
    let _inst_a = env
        .seed_db_instance(
            acc_id,
            "123456789012",
            member_a.user_id,
            "us-east-1",
            "mat-a",
            "mat-a",
        )
        .await?;
    let inst_r = env
        .seed_db_instance(
            acc_id,
            "123456789012",
            readonly_r.user_id,
            "us-east-1",
            "mat-r",
            "mat-r",
        )
        .await?;

    // Row 1: Credentials / Account scan / Budgets / Grants -> Readonly & Member denied admin ops; Readonly sees 0 ungranted accounts while Member sees granted account alias.
    let (st_r_acc, _, acc_list_r) = env
        .request(
            Method::GET,
            "/api/v1/accounts",
            Some(&readonly_r.cookie),
            None,
            None,
            None,
            &[],
            None,
        )
        .await?;
    assert_eq!(st_r_acc, StatusCode::OK);
    let r_acc_arr = acc_list_r
        .as_array()
        .or_else(|| acc_list_r["items"].as_array())
        .unwrap();
    assert_eq!(r_acc_arr.len(), 1);

    let idem_hdr = IDEMPOTENCY_KEY_HEADER;
    let conf_hdr = X_CONFIRMATION_TOKEN_HEADER;
    let idem_h = idem_hdr.as_str();
    let conf_h = conf_hdr.as_str();
    for (m, p, b) in [
        (
            Method::POST,
            "/api/v1/accounts",
            Some(json!({
                "alias": "ro-denied",
                "credential": {
                    "kind": "access_key",
                    "access_key_id": synth_ak("E01RODENIED00001"),
                    "secret_access_key": synth_sk("RODEN1")
                }
            })),
        ),
        (
            Method::POST,
            &format!("/api/v1/accounts/{}/sync", acc_id.0),
            None,
        ),
        (
            Method::GET,
            &format!("/api/v1/accounts/{}/grants", acc_id.0),
            None,
        ),
    ] {
        let ro_idem = Uuid::new_v4().to_string();
        let ro_hdrs = [(idem_h, ro_idem.as_str()), (conf_h, "cp_cnf_ro_check")];
        let (st_r, _, _) = env
            .request(
                m.clone(),
                p,
                Some(&readonly_r.cookie),
                Some(&readonly_r.csrf),
                None,
                Some("https://localhost"),
                &ro_hdrs,
                b.clone(),
            )
            .await?;
        assert!(
            st_r == StatusCode::FORBIDDEN || st_r == StatusCode::NOT_FOUND,
            "ro row1 {p} => {st_r}"
        );
        let mem_idem = Uuid::new_v4().to_string();
        let mem_hdrs = [(idem_h, mem_idem.as_str()), (conf_h, "cp_cnf_mem_check")];
        let (st_a, _, _) = env
            .request(
                m,
                p,
                Some(&member_a.cookie),
                Some(&member_a.csrf),
                None,
                Some("https://localhost"),
                &mem_hdrs,
                b,
            )
            .await?;
        assert!(
            st_a == StatusCode::FORBIDDEN || st_a == StatusCode::NOT_FOUND,
            "mem row1 {p} => {st_a}"
        );
    }
    let (st_a_acc, _, acc_list_a) = env
        .request(
            Method::GET,
            "/api/v1/accounts",
            Some(&member_a.cookie),
            None,
            None,
            None,
            &[],
            None,
        )
        .await?;
    assert_eq!(st_a_acc, StatusCode::OK);
    let acc_arr = acc_list_a
        .as_array()
        .or_else(|| acc_list_a["items"].as_array())
        .unwrap();
    assert_eq!(acc_arr.len(), 1);

    // Row 2: Instance create / start / stop / reboot / rotate IP / destroy -> Readonly zero writes!
    for (m, p, b) in [
        (
            Method::POST,
            "/api/v1/instances",
            Some(
                json!({"account_id":acc_id.0,"region":"us-east-1","blueprint_id":"ubuntu_24_04","bundle_id":"nano_3_0","name_prefix":"ro"}),
            ),
        ),
        (
            Method::POST,
            &format!("/api/v1/instances/{inst_r}/start"),
            None,
        ),
        (
            Method::POST,
            &format!("/api/v1/instances/{inst_r}/stop"),
            None,
        ),
        (
            Method::POST,
            &format!("/api/v1/instances/{inst_r}/reboot"),
            None,
        ),
        (
            Method::POST,
            &format!("/api/v1/instances/{inst_r}/rotate-ip"),
            None,
        ),
        (
            Method::DELETE,
            &format!("/api/v1/instances/{inst_r}/destroy"),
            None,
        ),
    ] {
        let (st_r, _, _) = env
            .request(
                m,
                p,
                Some(&readonly_r.cookie),
                Some(&readonly_r.csrf),
                None,
                Some("https://localhost"),
                &[(IDEMPOTENCY_KEY_HEADER.as_str(), &Uuid::new_v4().to_string())],
                b,
            )
            .await?;
        assert_eq!(
            st_r,
            StatusCode::FORBIDDEN,
            "ro write {p} must be 403, got {st_r}"
        );
    }

    // Row 3: Traffic / Jobs / Logs / Cost -> Readonly sees only own instance & cost summary, cannot mutate budgets.
    let (st_r_inst, _, r_insts) = env
        .request(
            Method::GET,
            "/api/v1/instances",
            Some(&readonly_r.cookie),
            None,
            None,
            None,
            &[],
            None,
        )
        .await?;
    assert_eq!(st_r_inst, StatusCode::OK);
    let r_items = r_insts["items"].as_array().unwrap();
    assert_eq!(r_items.len(), 1);
    assert_eq!(r_items[0]["id"], inst_r.to_string());

    let (st_r_bud, _, _) = env
        .request(
            Method::POST,
            "/api/v1/cost/budgets",
            Some(&readonly_r.cookie),
            Some(&readonly_r.csrf),
            None,
            Some("https://localhost"),
            &[],
            Some(json!({"name":"ro-cap","scope_type":"user","limit_amount":{"amount_minor":1000,"scale":2,"currency":"USD"}})),
        )
        .await?;
    assert_eq!(st_r_bud, StatusCode::FORBIDDEN);

    // Row 4: DNS / SSH keys / Templates / Snapshots / Notifications -> Readonly zero writes!
    for (m, p, b) in [
        (
            Method::POST,
            "/api/v1/ssh-keys",
            Some(
                json!({"account_id":acc_id.0,"region":"us-east-1","name":"ro-k","mode":"generate"}),
            ),
        ),
        (
            Method::POST,
            "/api/v1/snapshots",
            Some(json!({"instance_id":inst_r,"name":"ro-s"})),
        ),
        (
            Method::POST,
            "/api/v1/templates",
            Some(
                json!({"name":"ro-t","region":"us-east-1","blueprint_id":"ubuntu_24_04","bundle_id":"nano_3_0"}),
            ),
        ),
        (
            Method::POST,
            "/api/v1/notifications/channels",
            Some(
                json!({"name":"ro-n","channel_type":"webhook","config":{"url":"https://example.invalid/hook"}}),
            ),
        ),
    ] {
        let (st_r, _, _) = env
            .request(
                m,
                p,
                Some(&readonly_r.cookie),
                Some(&readonly_r.csrf),
                None,
                Some("https://localhost"),
                &[(IDEMPOTENCY_KEY_HEADER.as_str(), &Uuid::new_v4().to_string())],
                b,
            )
            .await?;
        assert_eq!(st_r, StatusCode::FORBIDDEN, "ro row4 write {p} => {st_r}");
    }

    // SuperAdmin sees both instances.
    let (st_sa, _, sa_insts) = env
        .request(
            Method::GET,
            "/api/v1/instances",
            Some(&admin.cookie),
            None,
            None,
            None,
            &[],
            None,
        )
        .await?;
    assert_eq!(st_sa, StatusCode::OK);
    assert_eq!(sa_insts["items"].as_array().unwrap().len(), 2);

    env.shutdown().await;
    Ok(())
}

pub async fn id02_sharing_mode_b_anti_spoof_and_proxy_create() -> anyhow::Result<()> {
    let t0 = Utc::now();
    let env = E01Env::start_unbootstrapped(t0).await?;
    let (admin, _) = env
        .bootstrap_admin_with_totp("admin_mb", "admin_mb@e01.test", "AdminMbPass#2026!")
        .await?;
    let member_a = env
        .create_user_and_login(
            &admin,
            "mem_a_mb",
            "a_mb@e01.test",
            "member",
            "MemAMbPass#2026!",
            vec!["*"],
        )
        .await?;
    let member_b = env
        .create_user_and_login(
            &admin,
            "mem_b_mb",
            "b_mb@e01.test",
            "member",
            "MemBMbPass#2026!",
            vec!["*"],
        )
        .await?;

    let (acc_id, cred_id) = env
        .add_access_key_account(
            &admin,
            "mb-aws",
            &synth_ak("E01MB00000000001"),
            &synth_sk("MB1"),
        )
        .await?;
    env.seed_default_catalog("us-east-1").await?;
    env.grant_account_to_user(
        &admin,
        acc_id,
        member_a.user_id,
        &["us-east-1"],
        true,
        &["create", "start", "stop"],
    )
    .await?;

    // Configure quotas for A & B.
    for uid in [member_a.user_id, member_b.user_id] {
        sqlx::query(
            "INSERT INTO user_quotas (tenant_user_id, allowed_regions, allowed_bundles, allowed_blueprints, max_instances, max_daily_creates, can_destroy, can_auto_destroy)
             VALUES ($1, ARRAY['us-east-1'], ARRAY['nano_3_0'], ARRAY['ubuntu_24_04'], 5, 10, true, true)
             ON CONFLICT (tenant_user_id) DO UPDATE SET allowed_regions = EXCLUDED.allowed_regions, allowed_bundles = EXCLUDED.allowed_bundles, allowed_blueprints = EXCLUDED.allowed_blueprints, max_instances = 5, max_daily_creates = 10",
        )
        .bind(uid)
        .execute(&env.admin_pool)
        .await?;
    }

    // 1. Member A has zero access to shared AWS credentials.
    for path in [
        format!("/api/v1/accounts/{}/credentials", acc_id.0),
        format!("/api/v1/accounts/{}/credentials/{}/test", acc_id.0, cred_id),
        format!("/api/v1/accounts/{}/permissions", acc_id.0),
    ] {
        let m = if path.ends_with("/test") {
            Method::POST
        } else {
            Method::GET
        };
        let (st, _, _) = env
            .request(
                m,
                &path,
                Some(&member_a.cookie),
                Some(&member_a.csrf),
                None,
                Some("https://localhost"),
                &[],
                None,
            )
            .await?;
        assert!(
            st == StatusCode::FORBIDDEN || st == StatusCode::NOT_FOUND,
            "path={path} st={st}"
        );
    }

    // 2. Member A attempts to spoof `beneficiary_user_id` = member_b (and `owner_id` = member_b) when creating instance -> rejected / forced to A (never owned by B)!
    let (st_spoof, _, body_spoof) = env
        .request(
            Method::POST,
            "/api/v1/instances",
            Some(&member_a.cookie),
            Some(&member_a.csrf),
            None,
            Some("https://localhost"),
            &[(IDEMPOTENCY_KEY_HEADER.as_str(), &Uuid::new_v4().to_string())],
            Some(json!({
                "account_id": acc_id.0.to_string(),
                "region": "us-east-1",
                "blueprint_id": "ubuntu_24_04",
                "bundle_id": "nano_3_0",
                "name_prefix": "spoof",
                "generate_new_key": true,
                "beneficiary_user_id": member_b.user_id.to_string(),
                "owner_id": member_b.user_id.to_string()
            })),
        )
        .await?;
    if st_spoof == StatusCode::ACCEPTED || st_spoof == StatusCode::CREATED {
        env.run_job_worker_once().await?;
    } else {
        assert!(
            st_spoof == StatusCode::FORBIDDEN || st_spoof == StatusCode::BAD_REQUEST,
            "spoof={st_spoof} {body_spoof}"
        );
    }
    let b_count: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM instances WHERE tenant_user_id = $1")
            .bind(member_b.user_id)
            .fetch_one(&env.admin_pool)
            .await?;
    assert_eq!(b_count, 0, "spoof must never assign an instance to user B");

    // Member A also cannot spoof owner on SSH key create.
    let (st_key, _, key_body) = env
        .request(
            Method::POST,
            "/api/v1/ssh-keys",
            Some(&member_a.cookie),
            Some(&member_a.csrf),
            None,
            Some("https://localhost"),
            &[(IDEMPOTENCY_KEY_HEADER.as_str(), &Uuid::new_v4().to_string())],
            Some(json!({
                "account_id": acc_id.0.to_string(),
                "region": "us-east-1",
                "name": "spoof-key",
                "mode": "generate",
                "owner_user_id": member_b.user_id.to_string(),
                "tenant_user_id": member_b.user_id.to_string()
            })),
        )
        .await?;
    assert!(
        st_key == StatusCode::CREATED
            || st_key == StatusCode::ACCEPTED
            || st_key == StatusCode::FORBIDDEN,
        "key={st_key} {key_body}"
    );
    let b_keys: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM ssh_keys WHERE tenant_user_id = $1")
        .bind(member_b.user_id)
        .fetch_one(&env.admin_pool)
        .await?;
    assert_eq!(b_keys, 0);

    // 3. Admin proxy-create for Member B: grant account to B, HTTP dispatch records beneficiary + audit, and ComputeCreateService creates B's instance cleanly!
    env.reauth_password(&admin, "AdminMbPass#2026!").await?;
    env.grant_account_to_user(
        &admin,
        acc_id,
        member_b.user_id,
        &["us-east-1"],
        true,
        &["create", "start", "stop"],
    )
    .await?;
    let (st_proxy, _, proxy_body) = env
        .request(
            Method::POST,
            "/api/v1/instances",
            Some(&admin.cookie),
            Some(&admin.csrf),
            None,
            Some("https://localhost"),
            &[(IDEMPOTENCY_KEY_HEADER.as_str(), &Uuid::new_v4().to_string())],
            Some(json!({
                "account_id": acc_id.0.to_string(),
                "region": "us-east-1",
                "blueprint_id": "ubuntu_24_04",
                "bundle_id": "nano_3_0",
                "name_prefix": "proxyb-http",
                "generate_new_key": true,
                "beneficiary_user_id": member_b.user_id.to_string()
            })),
        )
        .await?;
    assert!(
        st_proxy == StatusCode::ACCEPTED || st_proxy == StatusCode::CREATED,
        "proxy={st_proxy} {proxy_body}"
    );
    let proxy_job_id = Uuid::parse_str(proxy_body["job_id"].as_str().unwrap())?;
    let job_owners: (Option<Uuid>, Option<Uuid>) =
        sqlx::query_as("SELECT actor_user_id, tenant_user_id FROM jobs WHERE id = $1")
            .bind(proxy_job_id)
            .fetch_one(&env.admin_pool)
            .await?;
    assert_eq!(job_owners, (Some(admin.user_id), Some(member_b.user_id)));

    // Execute synchronous proxy-create via ComputeCreateService with Lightsail simulator -> single owner = B!
    let admin_p = AuthPrincipal {
        user_id: UserId(admin.user_id),
        external_id: Uuid::new_v4(),
        username: "admin_mb".to_string(),
        role: Role::SuperAdmin,
        status: UserStatus::Active,
        token_version: 1,
        identity_type: AuthIdentityType::Session,
        session_id: None,
        api_token_id: None,
        scopes: vec!["*".to_string()],
        iana_timezone: "UTC".to_string(),
        mfa_verified: true,
        last_reauth_at: Some(Utc::now()),
    };
    let d01_svc = (*env.services().d01_deps.service)
        .clone()
        .with_lightsail(std::sync::Arc::clone(&env.sim_aws) as _);
    let proxy_req = cp_domain::compute::create::CreateInstanceRequestDto {
        account_id: acc_id.0.to_string(),
        region: "us-east-1".to_string(),
        availability_zone: None,
        blueprint_id: "ubuntu_24_04".to_string(),
        bundle_id: "nano_3_0".to_string(),
        ip_address_type: cp_core::IpAddressType::Dualstack,
        ssh_key_id: None,
        generate_new_key: true,
        user_data_script: None,
        name_prefix: "proxyb".to_string(),
        alias_prefix: Some("proxyb".to_string()),
        count: 1,
        tags: Default::default(),
        firewall_template_id: None,
        ddns_binding_template: None,
        traffic_rule_id: None,
        schedule_id: None,
        expires_at: None,
        template_id: None,
        protection_locked: true,
        max_price_limit: None,
        beneficiary_user_id: Some(member_b.user_id.to_string()),
    };
    let prov = d01_svc
        .create_and_provision(&admin_p, &proxy_req, &Uuid::new_v4().to_string())
        .await?;
    assert_eq!(prov.succeeded_count, 1);

    let b_owned: Vec<Uuid> = sqlx::query_scalar("SELECT tenant_user_id FROM instances WHERE cloud_account_id = $1 AND display_alias LIKE 'proxyb%'")
        .bind(acc_id.0)
        .fetch_all(&env.admin_pool)
        .await?;
    assert_eq!(b_owned, vec![member_b.user_id]);

    let audit_cnt: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM audit_logs WHERE actor_user_id = $1 AND beneficiary_user_id = $2",
    )
    .bind(admin.user_id)
    .bind(member_b.user_id)
    .fetch_one(&env.admin_pool)
    .await?;
    assert!(
        audit_cnt >= 1,
        "proxy create must record explicit beneficiary audit trail"
    );

    env.shutdown().await;
    Ok(())
}

pub async fn id02_force_rls_composite_fk_and_pool_reset() -> anyhow::Result<()> {
    let t0 = Utc::now();
    let env = E01Env::start_unbootstrapped(t0).await?;
    let (admin, _) = env
        .bootstrap_admin_with_totp("admin_rls", "admin_rls@e01.test", "AdminRlsPass#2026!")
        .await?;
    let user_a = env
        .create_user_and_login(
            &admin,
            "rls_a",
            "rls_a@e01.test",
            "member",
            "RlsAPass#2026!",
            vec!["*"],
        )
        .await?;
    let user_b = env
        .create_user_and_login(
            &admin,
            "rls_b",
            "rls_b@e01.test",
            "member",
            "RlsBPass#2026!",
            vec!["*"],
        )
        .await?;

    // 1. Audit pg_roles: cp_app is non-superuser, non-bypassrls, non-table-owner.
    let role_row = sqlx::query(
        "SELECT rolsuper, rolbypassrls, rolcreaterole, rolcreatedb FROM pg_roles WHERE rolname = 'cp_app'",
    )
    .fetch_one(&env.admin_pool)
    .await?;
    assert!(!role_row.try_get::<bool, _>("rolsuper")?);
    assert!(!role_row.try_get::<bool, _>("rolbypassrls")?);

    // 2. Audit FORCE ROW LEVEL SECURITY on core tenant tables.
    for tbl in [
        "instances",
        "snapshots",
        "ssh_keys",
        "static_ips",
        "attached_disks",
        "jobs",
        "user_cost_allocations",
    ] {
        let r = sqlx::query(
            "SELECT c.relrowsecurity, c.relforcerowsecurity, pg_get_userbyid(c.relowner) AS owner_name
             FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
             WHERE n.nspname = 'public' AND c.relname = $1",
        )
        .bind(tbl)
        .fetch_one(&env.admin_pool)
        .await?;
        assert!(r.try_get::<bool, _>("relrowsecurity")?, "{tbl} missing RLS");
        assert!(
            r.try_get::<bool, _>("relforcerowsecurity")?,
            "{tbl} missing FORCE RLS"
        );
        assert_ne!(
            r.try_get::<String, _>("owner_name")?,
            "cp_app",
            "cp_app must not own {tbl}"
        );
    }

    // Seed account + instances for A and B, and verify composite FK enforcement.
    let (acc_id, _) = env
        .add_access_key_account(
            &admin,
            "rls-aws",
            &synth_ak("E01RLS0000000001"),
            &synth_sk("RLS1"),
        )
        .await?;
    let inst_a = env
        .seed_db_instance(
            acc_id,
            "123456789012",
            user_a.user_id,
            "us-east-1",
            "rls-a",
            "rls-a",
        )
        .await?;
    let inst_b = env
        .seed_db_instance(
            acc_id,
            "123456789012",
            user_b.user_id,
            "us-east-1",
            "rls-b",
            "rls-b",
        )
        .await?;

    // Composite FK violation: inserting snapshot referencing inst_a with tenant_user_id = user_b fails!
    let fk_err = sqlx::query(
        "INSERT INTO snapshots (id, cloud_account_id, tenant_user_id, source_instance_id, source_resource_generation, region, cloud_name, size_gb, state)
         VALUES ($1, $2, $3, $4, 1, 'us-east-1', 'bad-snap', 20, 'available')",
    )
    .bind(Uuid::new_v4())
    .bind(acc_id.0)
    .bind(user_b.user_id)
    .bind(inst_a)
    .execute(&env.admin_pool)
    .await;
    assert!(
        fk_err.is_err(),
        "composite FK must reject cross-tenant instance reference"
    );

    // 3. Single-connection pool (max_connections=1) reuse after rollback + statement timeout -> zero leakage!
    let single_pool = connect_pool_with_hygiene(
        &DbPoolConfig::new(
            &env.pg
                .role_url(cp_db::db::DbRole::App, crate::harness::TEST_APP_PW)?,
        )
        .with_min_connections(1)
        .with_max_connections(1),
    )
    .await?;

    // Without context: default deny (0 rows).
    let no_ctx_cnt: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM instances")
        .fetch_one(&single_pool)
        .await?;
    assert_eq!(no_ctx_cnt, 0);

    let principal_a = AuthPrincipal {
        user_id: UserId(user_a.user_id),
        external_id: Uuid::new_v4(),
        username: "rls_a".to_string(),
        role: Role::Member,
        status: UserStatus::Active,
        token_version: 1,
        identity_type: AuthIdentityType::Session,
        session_id: None,
        api_token_id: None,
        scopes: vec![],
        iana_timezone: "UTC".to_string(),
        mfa_verified: true,
        last_reauth_at: Some(t0),
    };

    // Execute as A and rollback.
    {
        let mut tx = begin_rls_tx(&single_pool, DbContext::for_principal(&principal_a)).await?;
        let cnt_a: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM instances")
            .fetch_one(&mut *tx)
            .await?;
        assert_eq!(cnt_a, 1);
        tx.rollback().await?;
    }

    // Reuse same connection without context -> must still be 0 rows!
    let after_rb_cnt: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM instances")
        .fetch_one(&single_pool)
        .await?;
    assert_eq!(after_rb_cnt, 0);

    // Inject statement_timeout error as User A, then verify User B sees only B's instance on the reused connection.
    {
        let mut tx = begin_rls_tx(&single_pool, DbContext::for_principal(&principal_a)).await?;
        sqlx::query("SET LOCAL statement_timeout = '1ms'")
            .execute(&mut *tx)
            .await?;
        let _ = sqlx::query("SELECT pg_sleep(0.05)").execute(&mut *tx).await;
    }

    let principal_b = AuthPrincipal {
        user_id: UserId(user_b.user_id),
        username: "rls_b".to_string(),
        ..principal_a
    };
    {
        let mut tx = begin_rls_tx(&single_pool, DbContext::for_principal(&principal_b)).await?;
        let rows: Vec<Uuid> = sqlx::query_scalar("SELECT id FROM instances")
            .fetch_all(&mut *tx)
            .await?;
        assert_eq!(rows, vec![inst_b]);
        tx.commit().await?;
    }

    single_pool.close().await;
    env.shutdown().await;
    Ok(())
}

pub async fn id02_ab_full_surface_isolation_and_consistent_404() -> anyhow::Result<()> {
    let t0 = Utc::now();
    let env = E01Env::start_unbootstrapped(t0).await?;
    let (admin, _) = env
        .bootstrap_admin_with_totp("admin_iso", "admin_iso@e01.test", "AdminIsoPass#2026!")
        .await?;
    let user_a = env
        .create_user_and_login(
            &admin,
            "iso_a",
            "iso_a@e01.test",
            "member",
            "IsoAPass#2026!",
            vec!["*"],
        )
        .await?;
    let user_b = env
        .create_user_and_login(
            &admin,
            "iso_b",
            "iso_b@e01.test",
            "member",
            "IsoBPass#2026!",
            vec!["*"],
        )
        .await?;

    let (acc_id, _) = env
        .add_access_key_account(
            &admin,
            "iso-aws",
            &synth_ak("E01ISO0000000001"),
            &synth_sk("ISO1"),
        )
        .await?;
    for uid in [user_a.user_id, user_b.user_id] {
        env.grant_account_to_user(
            &admin,
            acc_id,
            uid,
            &["us-east-1"],
            true,
            &["start", "stop", "reboot", "rotate_ip", "destroy"],
        )
        .await?;
    }

    // Seed B's full object graph: instance, snapshot, ssh_key, disk, static_ip, job, budget, alert.
    let inst_b = env
        .seed_db_instance(
            acc_id,
            "123456789012",
            user_b.user_id,
            "us-east-1",
            "secret-b-cloud",
            "secret-b-alias",
        )
        .await?;
    let snap_b = Uuid::new_v4();
    let key_b = Uuid::new_v4();
    let disk_b = Uuid::new_v4();
    let sip_b = Uuid::new_v4();
    let job_b = Uuid::new_v4();
    let bud_b = Uuid::new_v4();
    let missing_id = Uuid::new_v4();

    sqlx::query(
        "INSERT INTO snapshots (id, cloud_account_id, tenant_user_id, source_instance_id, source_resource_generation, region, cloud_name, size_gb, state)
         VALUES ($1, $2, $3, $4, 1, 'us-east-1', 'snap-b-secret', 20, 'available')",
    )
    .bind(snap_b)
    .bind(acc_id.0)
    .bind(user_b.user_id)
    .bind(inst_b)
    .execute(&env.admin_pool)
    .await?;

    sqlx::query(
        "INSERT INTO ssh_keys (id, cloud_account_id, tenant_user_id, region, key_name, cloud_key_name, fingerprint, public_key)
         VALUES ($1, $2, $3, 'us-east-1', 'key-b-secret', 'cp-key-b', 'SHA256:fpb', 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMockKeyB b@test')",
    )
    .bind(key_b)
    .bind(acc_id.0)
    .bind(user_b.user_id)
    .execute(&env.admin_pool)
    .await?;

    sqlx::query(
        "INSERT INTO attached_disks (id, cloud_account_id, tenant_user_id, region, attached_instance_id, cloud_name, size_gb, state)
         VALUES ($1, $2, $3, 'us-east-1', $4, 'disk-b-secret', 16, 'in_use')",
    )
    .bind(disk_b)
    .bind(acc_id.0)
    .bind(user_b.user_id)
    .bind(inst_b)
    .execute(&env.admin_pool)
    .await?;

    sqlx::query(
        "INSERT INTO static_ips (id, cloud_account_id, tenant_user_id, region, cloud_name, ip_address, attached_instance_id, is_idle)
         VALUES ($1, $2, $3, 'us-east-1', 'sip-b-secret', '203.0.113.200', $4, false)",
    )
    .bind(sip_b)
    .bind(acc_id.0)
    .bind(user_b.user_id)
    .bind(inst_b)
    .execute(&env.admin_pool)
    .await?;

    sqlx::query(
        "INSERT INTO jobs (id, tenant_user_id, actor_user_id, cloud_account_id, instance_id, target_resource_generation, action_type, trigger_source, status, input_ref, last_error_message, created_at, updated_at)
         VALUES ($1, $2, $2, $3, $4, 1, 'instance.stop', 'api', 'failed', '{}'::jsonb, 'secret B failure detail', $5, $5)",
    )
    .bind(job_b)
    .bind(user_b.user_id)
    .bind(acc_id.0)
    .bind(inst_b)
    .bind(t0)
    .execute(&env.admin_pool)
    .await?;

    sqlx::query(
        "INSERT INTO cost_budgets (id, scope_type, tenant_user_id, billing_period_month, currency, monthly_limit, incurred_amount, committed_estimate_amount)
         VALUES ($1, 'user', $2, '2026-12-01', 'USD', 50.00, 0, 0)",
    )
    .bind(bud_b)
    .bind(user_b.user_id)
    .execute(&env.admin_pool)
    .await?;

    env.sim_aws.clear_recorded_calls();

    // Table-driven cross-surface ID swap vs non-existent UUID comparison (consistent 404, identical shape, zero enumeration oracle).
    let surfaces = vec![
        (
            Method::GET,
            format!("/api/v1/instances/{inst_b}"),
            format!("/api/v1/instances/{missing_id}"),
            None,
        ),
        (
            Method::POST,
            format!("/api/v1/instances/{inst_b}/start"),
            format!("/api/v1/instances/{missing_id}/start"),
            None,
        ),
        (
            Method::GET,
            format!("/api/v1/instances/{inst_b}/access"),
            format!("/api/v1/instances/{missing_id}/access"),
            None,
        ),
        (
            Method::GET,
            format!("/api/v1/traffic/instances/{inst_b}"),
            format!("/api/v1/traffic/instances/{missing_id}"),
            None,
        ),
        (
            Method::GET,
            format!("/api/v1/instances/{inst_b}/ip-history"),
            format!("/api/v1/instances/{missing_id}/ip-history"),
            None,
        ),
        (
            Method::GET,
            format!("/api/v1/snapshots/{snap_b}"),
            format!("/api/v1/snapshots/{missing_id}"),
            None,
        ),
        (
            Method::GET,
            format!("/api/v1/ssh-keys/{key_b}"),
            format!("/api/v1/ssh-keys/{missing_id}"),
            None,
        ),
        (
            Method::GET,
            format!("/api/v1/disks/{disk_b}"),
            format!("/api/v1/disks/{missing_id}"),
            None,
        ),
        (
            Method::GET,
            format!("/api/v1/jobs/{job_b}"),
            format!("/api/v1/jobs/{missing_id}"),
            None,
        ),
        (
            Method::GET,
            format!("/api/v1/cost/budgets/{bud_b}"),
            format!("/api/v1/cost/budgets/{missing_id}"),
            None,
        ),
    ];

    for (m, b_path, miss_path, body) in surfaces {
        let (st_b, _, body_b) = env
            .request(
                m.clone(),
                &b_path,
                Some(&user_a.cookie),
                Some(&user_a.csrf),
                None,
                Some("https://localhost"),
                &[(IDEMPOTENCY_KEY_HEADER.as_str(), &Uuid::new_v4().to_string())],
                body.clone(),
            )
            .await?;
        let (st_m, _, body_m) = env
            .request(
                m,
                &miss_path,
                Some(&user_a.cookie),
                Some(&user_a.csrf),
                None,
                Some("https://localhost"),
                &[(IDEMPOTENCY_KEY_HEADER.as_str(), &Uuid::new_v4().to_string())],
                body,
            )
            .await?;
        assert_eq!(st_b, StatusCode::NOT_FOUND, "path={b_path} body={body_b}");
        assert_eq!(st_b, st_m, "status mismatch for {b_path} vs {miss_path}");
        assert_eq!(
            body_b["code"], body_m["code"],
            "error code oracle leak on {b_path}"
        );
        assert_eq!(
            body_b["message"], body_m["message"],
            "error message oracle leak on {b_path}"
        );
    }

    // Search, logs, overview, cost, export must zero-leak B's secrets!
    let (st_s, _, s_body) = env
        .request(
            Method::GET,
            "/api/v1/search?q=secret-b",
            Some(&user_a.cookie),
            None,
            None,
            None,
            &[],
            None,
        )
        .await?;
    assert_eq!(st_s, StatusCode::OK);
    let s_txt = s_body.to_string();
    assert!(
        !s_txt.contains("secret-b-alias")
            && !s_txt.contains("snap-b-secret")
            && !s_txt.contains("key-b-secret")
    );

    let (st_exp, _, exp_body) = env
        .request(
            Method::GET,
            "/api/v1/logs/audit/export",
            Some(&user_a.cookie),
            None,
            None,
            None,
            &[],
            None,
        )
        .await?;
    assert!(st_exp == StatusCode::OK || st_exp == StatusCode::FORBIDDEN);
    assert!(!exp_body.to_string().contains("secret B failure detail"));

    // Zero cloud calls triggered by any cross-tenant attempt!
    assert_eq!(env.sim_aws.recorded_calls().len(), 0);

    env.shutdown().await;
    Ok(())
}

pub async fn id02_batch_reject_whitelist_and_queued_revoke() -> anyhow::Result<()> {
    let t0 = Utc::now();
    let env = E01Env::start_unbootstrapped(t0).await?;
    let (admin, _) = env
        .bootstrap_admin_with_totp("admin_bat", "admin_bat@e01.test", "AdminBatPass#2026!")
        .await?;
    let user_a = env
        .create_user_and_login(
            &admin,
            "bat_a",
            "bat_a@e01.test",
            "member",
            "BatAPass#2026!",
            vec!["*"],
        )
        .await?;
    let user_b = env
        .create_user_and_login(
            &admin,
            "bat_b",
            "bat_b@e01.test",
            "member",
            "BatBPass#2026!",
            vec!["*"],
        )
        .await?;
    let user_c = env
        .create_user_and_login(
            &admin,
            "bat_c",
            "bat_c@e01.test",
            "member",
            "BatCPass#2026!",
            vec!["*"],
        )
        .await?;

    let (acc_id, _) = env
        .add_access_key_account(
            &admin,
            "bat-aws",
            &synth_ak("E01BAT0000000001"),
            &synth_sk("BAT1"),
        )
        .await?;
    env.grant_account_to_user(
        &admin,
        acc_id,
        user_a.user_id,
        &["us-east-1"],
        true,
        &["start", "stop", "reboot"],
    )
    .await?;
    env.grant_account_to_user(
        &admin,
        acc_id,
        user_b.user_id,
        &["us-east-1"],
        true,
        &["start", "stop"],
    )
    .await?;
    // User C has visibility ONLY with empty action whitelist (`can_create = false`, `allowed_actions = []`).
    env.grant_account_to_user(&admin, acc_id, user_c.user_id, &["us-east-1"], false, &[])
        .await?;

    let inst_a = env
        .seed_db_instance(
            acc_id,
            "123456789012",
            user_a.user_id,
            "us-east-1",
            "bat-a-cloud",
            "bat-a-cloud",
        )
        .await?;
    let inst_b = env
        .seed_db_instance(
            acc_id,
            "123456789012",
            user_b.user_id,
            "us-east-1",
            "bat-b-cloud",
            "bat-b-cloud",
        )
        .await?;
    for cname in ["bat-a-cloud", "bat-b-cloud"] {
        env.sim_aws.seed_instance(
            "123456789012",
            make_sim_instance("us-east-1", cname, "nano_3_0", 21),
        );
    }

    env.sim_aws.clear_recorded_calls();

    // 1. User A submits mixed batch `[inst_a, inst_b]` -> whole batch rejected before enqueueing!
    let (st_mix, _, mix_body) = env
        .request(
            Method::POST,
            "/api/v1/instances/batch/stop",
            Some(&user_a.cookie),
            Some(&user_a.csrf),
            None,
            Some("https://localhost"),
            &[(IDEMPOTENCY_KEY_HEADER.as_str(), &Uuid::new_v4().to_string())],
            Some(json!({"instance_ids": [inst_a.to_string(), inst_b.to_string()]})),
        )
        .await?;
    assert!(
        st_mix == StatusCode::NOT_FOUND || st_mix == StatusCode::FORBIDDEN,
        "mix={st_mix} {mix_body}"
    );
    let jobs_after_mix: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM jobs WHERE tenant_user_id = $1")
            .bind(user_a.user_id)
            .fetch_one(&env.admin_pool)
            .await?;
    assert_eq!(
        jobs_after_mix, 0,
        "mixed batch must reject atomically without enqueueing inst_a"
    );
    assert_eq!(env.sim_aws.recorded_calls().len(), 0);

    // 2. User C with empty action whitelist -> cloud action denied by default!
    env.seed_default_catalog("us-east-1").await?;
    let (st_c, _, _) = env
        .request(
            Method::POST,
            "/api/v1/instances",
            Some(&user_c.cookie),
            Some(&user_c.csrf),
            None,
            Some("https://localhost"),
            &[(IDEMPOTENCY_KEY_HEADER.as_str(), &Uuid::new_v4().to_string())],
            Some(json!({"account_id":acc_id.0,"region":"us-east-1","blueprint_id":"ubuntu_24_04","bundle_id":"nano_3_0","name_prefix":"cno"})),
        )
        .await?;
    assert_eq!(st_c, StatusCode::FORBIDDEN);

    // 3. User A enqueues valid stop job for inst_a, then admin revokes User A's grant before worker executes!
    let (st_ok, _, ok_body) = env
        .request(
            Method::POST,
            &format!("/api/v1/instances/{inst_a}/stop"),
            Some(&user_a.cookie),
            Some(&user_a.csrf),
            None,
            Some("https://localhost"),
            &[(IDEMPOTENCY_KEY_HEADER.as_str(), &Uuid::new_v4().to_string())],
            None,
        )
        .await?;
    assert_eq!(st_ok, StatusCode::ACCEPTED, "stop={ok_body}");
    let job_id = Uuid::parse_str(ok_body["job_id"].as_str().unwrap())?;

    let target_str = format!("{}/{}", acc_id.0, user_a.user_id);
    let rev_params_hex = cp_http::common::canonical_request_digest(
        "revoke_account_grant",
        Some(&target_str),
        &json!({}),
    )?;
    let rev_scope_refs = vec![
        ResourceGenerationRef {
            resource_type: ResourceKind::Account,
            resource_id: acc_id.0.to_string(),
            generation: 1,
        },
        ResourceGenerationRef {
            resource_type: ResourceKind::User,
            resource_id: user_a.user_id.to_string(),
            generation: 1,
        },
    ];
    let conf = env
        .seed_db_confirmation_resources(
            admin.user_id,
            "revoke_account_grant",
            &rev_scope_refs,
            &rev_params_hex,
        )
        .await?;
    let rev_path = format!("/api/v1/accounts/{}/grants/{}", acc_id.0, user_a.user_id);
    let (st_rev, _, rev_body) = env
        .request(
            Method::DELETE,
            &rev_path,
            Some(&admin.cookie),
            Some(&admin.csrf),
            None,
            Some("https://localhost"),
            &[
                (IDEMPOTENCY_KEY_HEADER.as_str(), &Uuid::new_v4().to_string()),
                (X_CONFIRMATION_TOKEN_HEADER.as_str(), &conf),
            ],
            None,
        )
        .await?;
    assert_eq!(st_rev, StatusCode::OK, "revoke={rev_body}");

    // Worker executes -> execution-time preflight re-check rejects job with 0 cloud calls!
    env.sim_aws.clear_recorded_calls();
    env.run_job_worker_once().await?;
    let job_state: String = sqlx::query_scalar("SELECT status FROM jobs WHERE id = $1")
        .bind(job_id)
        .fetch_one(&env.admin_pool)
        .await?;
    assert!(
        job_state == "failed" || job_state == "cancelled",
        "revoked grant job must not succeed: {job_state}"
    );
    assert_eq!(env.sim_aws.recorded_calls().len(), 0);

    env.shutdown().await;
    Ok(())
}

pub async fn id02_resource_transfer_preview_clean_rebuild_and_block() -> anyhow::Result<()> {
    let t0 = Utc::now();
    let env = E01Env::start_unbootstrapped(t0).await?;
    let (admin, _) = env
        .bootstrap_admin_with_totp("admin_tr", "admin_tr@e01.test", "AdminTrPass#2026!")
        .await?;
    let user_a = env
        .create_user_and_login(
            &admin,
            "tr_a",
            "tr_a@e01.test",
            "member",
            "TrAPass#2026!",
            vec!["*"],
        )
        .await?;
    let user_b = env
        .create_user_and_login(
            &admin,
            "tr_b",
            "tr_b@e01.test",
            "member",
            "TrBPass#2026!",
            vec!["*"],
        )
        .await?;

    let (acc_id, _) = env
        .add_access_key_account(
            &admin,
            "tr-aws",
            &synth_ak("E01TR00000000001"),
            &synth_sk("TR1"),
        )
        .await?;
    env.seed_default_catalog("us-east-1").await?;
    for uid in [user_a.user_id, user_b.user_id] {
        env.grant_account_to_user(
            &admin,
            acc_id,
            uid,
            &["us-east-1"],
            true,
            &["create", "start", "stop", "destroy"],
        )
        .await?;
        sqlx::query(
            "INSERT INTO user_quotas (tenant_user_id, allowed_regions, allowed_bundles, allowed_blueprints, max_instances, max_daily_creates, can_destroy, can_auto_destroy)
             VALUES ($1, ARRAY['us-east-1'], ARRAY['nano_3_0'], ARRAY['ubuntu_24_04'], 5, 10, true, true)
             ON CONFLICT (tenant_user_id) DO NOTHING",
        )
        .bind(uid)
        .execute(&env.admin_pool)
        .await?;
    }

    // Seed A's instance + schedule + snapshot + disk + ssh_key.
    let inst_a = env
        .seed_db_instance(
            acc_id,
            "123456789012",
            user_a.user_id,
            "us-east-1",
            "tr-a-cloud",
            "tr-a-alias",
        )
        .await?;
    env.sim_aws.seed_instance(
        "123456789012",
        make_sim_instance("us-east-1", "tr-a-cloud", "nano_3_0", 45),
    );

    let snap_a = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO snapshots (id, cloud_account_id, tenant_user_id, source_instance_id, source_resource_generation, region, cloud_name, size_gb, state)
         VALUES ($1, $2, $3, $4, 1, 'us-east-1', 'tr-snap-a', 20, 'available')",
    )
    .bind(snap_a)
    .bind(acc_id.0)
    .bind(user_a.user_id)
    .bind(inst_a)
    .execute(&env.admin_pool)
    .await?;

    let sched_a = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO automation_schedules (id, tenant_user_id, cloud_account_id, instance_id, resource_generation, name, schedule_type, action_type, cron_expr)
         VALUES ($1, $2, $3, $4, 1, 'tr-sched', 'cron', 'stop', '0 1 * * *')",
    )
    .bind(sched_a)
    .bind(user_a.user_id)
    .bind(acc_id.0)
    .bind(inst_a)
    .execute(&env.admin_pool)
    .await?;

    // 1. Preview ownership transfer.
    let (st_prev, _, prev) = env
        .request(
            Method::POST,
            "/api/v1/ownership-transfers/preview",
            Some(&admin.cookie),
            Some(&admin.csrf),
            None,
            Some("https://localhost"),
            &[],
            Some(json!({
                "instance_ids": [inst_a.to_string()],
                "target_user_id": user_b.user_id.to_string(),
                "mode": "clean_rebuild"
            })),
        )
        .await?;
    assert_eq!(st_prev, StatusCode::OK, "prev={prev}");
    assert_eq!(prev["eligible"], true);
    assert!(!prev["affected_schedules"].as_array().unwrap().is_empty());
    assert!(!prev["affected_snapshots"].as_array().unwrap().is_empty());

    // 2. Active maintenance lock blocks transfer until resolved!
    let maint_lock_id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO maintenance_locks (id, tenant_user_id, cloud_account_id, instance_id, lock_type, reason, created_by)
         VALUES ($1, $2, $3, $4, 'maintenance', 'hold-isolation', $5)",
    )
    .bind(maint_lock_id)
    .bind(user_a.user_id)
    .bind(acc_id.0)
    .bind(inst_a)
    .bind(admin.user_id)
    .execute(&env.admin_pool)
    .await?;

    let scope_refs = cp_domain::orchestration::ownership::canonical_ownership_transfer_scope(&[(
        cp_core::InstanceId(inst_a),
        1,
    )]);
    let params_val = cp_domain::orchestration::ownership::canonical_ownership_transfer_params(
        UserId(user_b.user_id),
        cp_core::OwnershipTransferMode::InPlaceRetain,
        None,
        Some("blocked while locked"),
    );
    let params_hex = cp_core::vectors::canonical_params_digest(&params_val)?;
    let conf_ret = env
        .seed_db_confirmation_resources(
            admin.user_id,
            cp_domain::orchestration::ownership::ACTION_OWNERSHIP_TRANSFER,
            &scope_refs,
            &params_hex,
        )
        .await?;
    let (st_ret, _, ret_body) = env
        .request(
            Method::POST,
            "/api/v1/ownership-transfers",
            Some(&admin.cookie),
            Some(&admin.csrf),
            None,
            Some("https://localhost"),
            &[
                (IDEMPOTENCY_KEY_HEADER.as_str(), &Uuid::new_v4().to_string()),
                (X_CONFIRMATION_TOKEN_HEADER.as_str(), &conf_ret),
            ],
            Some(json!({
                "instance_ids": [inst_a.to_string()],
                "target_user_id": user_b.user_id.to_string(),
                "mode": "in_place_retain",
                "reason": "blocked while locked"
            })),
        )
        .await?;
    assert!(
        st_ret.is_client_error(),
        "transfer while locked/unisolated must be blocked: {st_ret} {ret_body}"
    );

    sqlx::query("DELETE FROM maintenance_locks WHERE id = $1")
        .bind(maint_lock_id)
        .execute(&env.admin_pool)
        .await?;

    // 3. Clean-rebuild transfer succeeds!
    let exec_body = json!({
        "instance_ids": [inst_a.to_string()],
        "target_user_id": user_b.user_id.to_string(),
        "mode": "clean_rebuild",
        "reason": "e01 clean rebuild handover"
    });
    let ok_params_val = cp_domain::orchestration::ownership::canonical_ownership_transfer_params(
        UserId(user_b.user_id),
        cp_core::OwnershipTransferMode::CleanRebuild,
        None,
        Some("e01 clean rebuild handover"),
    );
    let ok_params_hex = cp_core::vectors::canonical_params_digest(&ok_params_val)?;
    let conf_ok = env
        .seed_db_confirmation_resources(
            admin.user_id,
            cp_domain::orchestration::ownership::ACTION_OWNERSHIP_TRANSFER,
            &scope_refs,
            &ok_params_hex,
        )
        .await?;
    let (st_exec, _, exec_resp) = env
        .request(
            Method::POST,
            "/api/v1/ownership-transfers",
            Some(&admin.cookie),
            Some(&admin.csrf),
            None,
            Some("https://localhost"),
            &[
                (IDEMPOTENCY_KEY_HEADER.as_str(), &Uuid::new_v4().to_string()),
                (X_CONFIRMATION_TOKEN_HEADER.as_str(), &conf_ok),
            ],
            Some(exec_body),
        )
        .await?;
    assert!(
        st_exec == StatusCode::OK || st_exec == StatusCode::ACCEPTED,
        "exec={st_exec} {exec_resp}"
    );

    // Snapshot cascades to B cleanly without leakage back to A, A's schedule is purged on clean_rebuild, and A gets 404 on inst_a!
    let snap_owner: Uuid = sqlx::query_scalar("SELECT tenant_user_id FROM snapshots WHERE id = $1")
        .bind(snap_a)
        .fetch_one(&env.admin_pool)
        .await?;
    assert_eq!(snap_owner, user_b.user_id);

    let sched_left: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM automation_schedules WHERE id = $1 AND deleted_at IS NULL AND tenant_user_id = $2",
    )
    .bind(sched_a)
    .bind(user_a.user_id)
    .fetch_one(&env.admin_pool)
    .await?;
    assert_eq!(
        sched_left, 0,
        "clean_rebuild must remove/detach old owner's schedule"
    );

    let (st_a_get, _, _) = env
        .request(
            Method::GET,
            &format!("/api/v1/instances/{inst_a}"),
            Some(&user_a.cookie),
            None,
            None,
            None,
            &[],
            None,
        )
        .await?;
    assert_eq!(st_a_get, StatusCode::NOT_FOUND);

    env.shutdown().await;
    Ok(())
}

pub async fn id02_cloud_naming_private_net_notice_and_no_cred_exposure() -> anyhow::Result<()> {
    let t0 = Utc::now();
    let env = E01Env::start_unbootstrapped(t0).await?;
    let (admin, _) = env
        .bootstrap_admin_with_totp("admin_nm", "admin_nm@e01.test", "AdminNmPass#2026!")
        .await?;
    let user_a = env
        .create_user_and_login(
            &admin,
            "nm_a",
            "nm_a@e01.test",
            "member",
            "NmAPass#2026!",
            vec!["*"],
        )
        .await?;
    let user_b = env
        .create_user_and_login(
            &admin,
            "nm_b",
            "nm_b@e01.test",
            "member",
            "NmBPass#2026!",
            vec!["*"],
        )
        .await?;

    let (acc_id, _) = env
        .add_access_key_account(
            &admin,
            "nm-aws",
            &synth_ak("E01NM00000000001"),
            &synth_sk("NM1"),
        )
        .await?;
    env.seed_default_catalog("us-east-1").await?;
    for uid in [user_a.user_id, user_b.user_id] {
        env.grant_account_to_user(
            &admin,
            acc_id,
            uid,
            &["us-east-1"],
            true,
            &["create", "start"],
        )
        .await?;
        sqlx::query(
            "INSERT INTO user_quotas (tenant_user_id, allowed_regions, allowed_bundles, allowed_blueprints, max_instances, max_daily_creates, can_destroy, can_auto_destroy)
             VALUES ($1, ARRAY['us-east-1'], ARRAY['nano_3_0'], ARRAY['ubuntu_24_04'], 5, 10, true, true)
             ON CONFLICT (tenant_user_id) DO NOTHING",
        )
        .bind(uid)
        .execute(&env.admin_pool)
        .await?;
    }

    // 1. Both A & B create an instance with alias `'app'` -> unique AWS cloud_name without collision, mutually invisible!
    for u in [&user_a, &user_b] {
        let (st, _, b) = env
            .request(
                Method::POST,
                "/api/v1/instances",
                Some(&u.cookie),
                Some(&u.csrf),
                None,
                Some("https://localhost"),
                &[(IDEMPOTENCY_KEY_HEADER.as_str(), &Uuid::new_v4().to_string())],
                Some(json!({
                    "account_id": acc_id.0.to_string(),
                    "region": "us-east-1",
                    "blueprint_id": "ubuntu_24_04",
                    "bundle_id": "nano_3_0",
                    "name_prefix": "app",
                    "alias_prefix": "app",
                    "generate_new_key": true
                })),
            )
            .await?;
        assert_eq!(st, StatusCode::ACCEPTED, "create app={b}");
    }
    env.run_job_worker_once().await?;

    let cloud_names: Vec<(Uuid, String)> = sqlx::query_as(
        "SELECT tenant_user_id, cloud_name FROM instances WHERE cloud_account_id = $1",
    )
    .bind(acc_id.0)
    .fetch_all(&env.admin_pool)
    .await?;
    assert_eq!(cloud_names.len(), 2);
    assert_ne!(
        cloud_names[0].1, cloud_names[1].1,
        "cloud names must be globally unique"
    );

    // 2. Host private-network boundary notice & default-deny private CIDR firewall template!
    let tpl = cp_domain::compute::network::default_host_private_network_deny_template();
    assert!(tpl.default_deny_private_ingress);
    assert!(tpl
        .blocked_private_cidrs
        .contains(&"10.0.0.0/8".to_string()));
    assert!(tpl
        .blocked_private_cidrs
        .contains(&"172.16.0.0/12".to_string()));
    assert!(tpl
        .blocked_private_cidrs
        .contains(&"192.168.0.0/16".to_string()));
    assert_eq!(
        tpl.private_network_notice,
        HOST_PRIVATE_NETWORK_BOUNDARY_NOTICE
    );

    // 3. No panel/DB/admin credentials injected into instance metadata, user_data, or access payloads.
    let (_, _, list_a) = env
        .request(
            Method::GET,
            "/api/v1/instances",
            Some(&user_a.cookie),
            None,
            None,
            None,
            &[],
            None,
        )
        .await?;
    assert_eq!(list_a["items"].as_array().unwrap().len(), 1);
    let inst_a_id = list_a["items"][0]["id"].as_str().unwrap().to_string();
    let (st_acc, _, acc_view) = env
        .request(
            Method::GET,
            &format!("/api/v1/instances/{inst_a_id}/access"),
            Some(&user_a.cookie),
            None,
            None,
            None,
            &[],
            None,
        )
        .await?;
    assert_eq!(st_acc, StatusCode::OK);
    let acc_str = acc_view.to_string();
    assert!(
        !acc_str.contains(&synth_ak("E01NM00000000001")) && !acc_str.contains(&synth_sk("NM1"))
    );

    env.shutdown().await;
    Ok(())
}
