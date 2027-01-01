//! Stage D task D01 real PG17 + `SimAwsSuite` integration test suite (`CF-02` / `VM-01`).

mod harness;

use cp_core::{Clock, ErrorCode, IpAddressType, LightsailClient, Role};
use cp_db::db::{begin_rls_tx, DbPools};
use cp_db::repos::c02::C02Repo;
use cp_db::repos::c03::C03Repo;
use cp_db::repos::d01::D01Repo;
use cp_domain::compute::create::{
    BlueprintCatalogItemDto, BundleCatalogItemDto, ComputeCreateService, CreateInstanceRequestDto,
    InstancePreviewResponseDto, LaunchTemplateDto,
};
use cp_http::common::axum::Extension;
use cp_http::common::{serve_listener, with_request_id_layer, AppState, AuthAuthenticator};
use cp_http::routes::build_router;
use cp_http::routes::c12::C12CommandDeps;
use cp_http::routes::d01::{AsyncAcceptedDto, D01HttpDeps};
use cp_jobs::commands::PgCommandBus;
use cp_sim::{SimAwsSuite, SimFault};
use harness::{
    make_api_token_principal, make_session_principal, make_test_cipher, seed_d01_fixture,
    send_http_request, D01SeedFixture, EphemeralPg, TokenMapAuthenticator,
};
use serde_json::{json, Value};
use sqlx::{PgPool, Row};
use std::collections::{BTreeMap, HashMap};
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::net::TcpListener;
use tokio::sync::Barrier;
use tokio::task::JoinSet;
use uuid::Uuid;

async fn setup_env() -> anyhow::Result<(
    EphemeralPg,
    PgPool,
    DbPools,
    D01SeedFixture,
    Arc<SimAwsSuite>,
)> {
    let pg = EphemeralPg::start().await?;
    let admin_pool = pg.connect_admin_and_migrate().await?;
    let pools_cfg = pg.pools_config()?;
    let pools = DbPools::connect_and_verify(&pools_cfg).await?;
    let fix = seed_d01_fixture(&admin_pool).await?;
    let aws = Arc::new(SimAwsSuite::new(chrono::Utc::now()));
    Ok((pg, admin_pool, pools, fix, aws))
}

fn build_service(pools: &DbPools, aws: Arc<SimAwsSuite>) -> anyhow::Result<ComputeCreateService> {
    let d01_repo = D01Repo::new(pools.app.clone()).with_system_pool(pools.system.clone());
    let c02_repo = C02Repo::new(pools.app.clone()).with_system_pool(pools.system.clone());
    let c03_repo = C03Repo::new(pools.app.clone());
    let cipher = make_test_cipher()?;
    let ls: Arc<dyn LightsailClient> = aws.clone();
    let clock: Arc<dyn Clock> = Arc::new(aws.clock.clone());
    Ok(ComputeCreateService::new(d01_repo, c02_repo, c03_repo)
        .with_lightsail(ls)
        .with_cipher(cipher)
        .with_clock(clock))
}

async fn spawn_http_server(
    pools: &DbPools,
    fix: &D01SeedFixture,
    aws: Arc<SimAwsSuite>,
) -> anyhow::Result<(SocketAddr, tokio::task::JoinHandle<()>)> {
    let mut tokens = HashMap::new();
    tokens.insert(
        "tok_admin".to_string(),
        make_api_token_principal(
            fix.admin_id,
            "admin_d01",
            Role::SuperAdmin,
            fix.tok_admin_id,
        ),
    );
    tokens.insert(
        "tok_a".to_string(),
        make_api_token_principal(fix.user_a_id, "user_a_d01", Role::Member, fix.tok_a_id),
    );
    tokens.insert(
        "tok_b".to_string(),
        make_api_token_principal(fix.user_b_id, "user_b_d01", Role::Member, fix.tok_b_id),
    );
    tokens.insert(
        "tok_ro".to_string(),
        make_api_token_principal(fix.readonly_id, "user_r_d01", Role::Readonly, fix.tok_ro_id),
    );
    let auth: Arc<dyn AuthAuthenticator> = Arc::new(TokenMapAuthenticator {
        tokens: Arc::new(tokens),
    });
    let svc = Arc::new(build_service(pools, aws)?);
    let bus = Arc::new(PgCommandBus::from_pools(pools));
    let c12_deps = C12CommandDeps::new(Arc::clone(&bus));
    let d01_deps = D01HttpDeps::from_service(svc).with_command_bus(bus);

    let app = with_request_id_layer(
        build_router(AppState::default().with_authenticator(auth))
            .layer(Extension(c12_deps))
            .layer(Extension(d01_deps)),
    );
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let handle = tokio::spawn(async move {
        let _ = serve_listener(listener, app).await;
    });
    Ok((addr, handle))
}

#[tokio::test]
async fn d01_single_and_batch_creation_dualstack_tags_and_firewall() -> anyhow::Result<()> {
    let (pg, _admin_pool, pools, fix, aws) = setup_env().await?;
    let svc = build_service(&pools, aws.clone())?;
    let user_a = make_session_principal(fix.user_a_id, "user_a_d01", Role::Member);

    // 1. Single Linux instance creation with explicit SSH key, firewall template, dual-stack default,
    //    and attempted client tag spoofing (`ManagedBy` / `OwnerID` must be overwritten by server).
    let mut user_tags = BTreeMap::new();
    user_tags.insert("env".to_string(), "prod".to_string());
    user_tags.insert("ManagedBy".to_string(), "Spoofed".to_string());
    user_tags.insert("OwnerID".to_string(), Uuid::new_v4().to_string());

    let single_req = CreateInstanceRequestDto {
        account_id: fix.account_a_id.to_string(),
        region: "us-east-1".to_string(),
        availability_zone: Some("us-east-1a".to_string()),
        blueprint_id: "ubuntu_24_04".to_string(),
        bundle_id: "nano_3_0".to_string(),
        ip_address_type: IpAddressType::Dualstack,
        ssh_key_id: Some(fix.ssh_key_a_id.to_string()),
        generate_new_key: false,
        user_data_script: Some("#!/bin/bash\necho hello\n".to_string()),
        name_prefix: "web-node".to_string(),
        alias_prefix: Some("alpha-web".to_string()),
        count: 1,
        tags: user_tags,
        firewall_template_id: Some(fix.firewall_tpl_id.to_string()),
        ddns_binding_template: Some(json!({"zone": "example.test", "mode": "dualstack"})),
        traffic_rule_id: None,
        schedule_id: None,
        expires_at: None,
        template_id: None,
        protection_locked: true,
        max_price_limit: None,
        beneficiary_user_id: None,
    };

    let single_res = svc
        .create_and_provision(&user_a, &single_req, "d01-single-1")
        .await?;
    assert_eq!(single_res.status, "succeeded");
    assert_eq!(single_res.succeeded_count, 1);
    assert_eq!(single_res.failed_count, 0);
    let inst_id = single_res.items[0]
        .instance_id
        .expect("instance_id persisted");

    // Verify authoritative DB row (dual-stack IPv4 + IPv6, authoritative tags, protection lock, firewall rules).
    let mut tx = begin_rls_tx(&pools.app, &user_a).await?;
    let row = sqlx::query(
        "SELECT cloud_name, display_alias, ip_address_type, host(public_ipv4) AS pub_v4,
                cardinality(ipv6_addresses) AS v6_cnt, destroy_protected, tags
         FROM instances WHERE id = $1",
    )
    .bind(inst_id.0)
    .fetch_one(&mut *tx)
    .await?;

    let ip_type: String = row.try_get("ip_address_type")?;
    let pub_v4: Option<String> = row.try_get("pub_v4")?;
    let v6_cnt: i32 = row.try_get("v6_cnt")?;
    let protected: bool = row.try_get("destroy_protected")?;
    let tags: Value = row.try_get("tags")?;
    assert_eq!(ip_type, "dualstack");
    assert!(pub_v4.is_some(), "expected public IPv4");
    assert!(v6_cnt >= 1, "expected IPv6 address on dualstack instance");
    assert!(protected);
    assert_eq!(tags["ManagedBy"], "CloudPilot");
    assert_eq!(tags["OwnerID"], fix.user_a_id.0.to_string());
    assert_eq!(tags["AccountID"], fix.account_a_id.to_string());
    assert_eq!(tags["ResourceID"], inst_id.0.to_string());
    assert_eq!(tags["env"], "prod");
    assert_eq!(tags["IntentDdns"], "pending");

    let fw_count: i64 =
        sqlx::query_scalar("SELECT count(*) FROM firewall_rules WHERE instance_id = $1")
            .bind(inst_id.0)
            .fetch_one(&mut *tx)
            .await?;
    assert_eq!(fw_count, 2);
    tx.commit().await?;

    // 2. Batch creation (count = 2) with `generate_new_key = true`.
    let batch_req = CreateInstanceRequestDto {
        ssh_key_id: None,
        generate_new_key: true,
        name_prefix: "worker".to_string(),
        alias_prefix: Some("worker-node".to_string()),
        count: 2,
        firewall_template_id: None,
        ddns_binding_template: None,
        ..single_req
    };
    let batch_res = svc
        .create_and_provision(&user_a, &batch_req, "d01-batch-2")
        .await?;
    assert_eq!(batch_res.status, "succeeded");
    assert_eq!(batch_res.succeeded_count, 2);
    assert_ne!(batch_res.items[0].cloud_name, batch_res.items[1].cloud_name);
    assert_eq!(batch_res.items[0].display_alias, "worker-node-01");
    assert_eq!(batch_res.items[1].display_alias, "worker-node-02");

    // Verify Lightsail calls recorded in SimAwsSuite.
    let calls = aws.recorded_calls();
    assert!(calls.iter().any(|c| c.operation == "CreateInstances"));
    assert!(calls.iter().any(|c| c.operation == "CreateKeyPair"));
    assert!(calls
        .iter()
        .any(|c| c.operation == "PutInstancePublicPorts"));
    assert!(calls.iter().any(|c| c.operation == "TagResource"));

    pg.cleanup().await;
    Ok(())
}

#[tokio::test]
async fn d01_launch_template_crud_encryption_rls_and_clone() -> anyhow::Result<()> {
    let (pg, _admin_pool, pools, fix, aws) = setup_env().await?;
    let (addr, server_handle) = spawn_http_server(&pools, &fix, aws).await?;

    let secret_script = "#!/bin/bash\nexport API_SECRET='top-secret-token-xyz'\n";
    let create_body = json!({
        "name": "ubuntu-web-tpl",
        "account_id": fix.account_a_id.to_string(),
        "region": "us-east-1",
        "blueprint_id": "ubuntu_24_04",
        "bundle_id": "nano_3_0",
        "ip_address_type": "dualstack",
        "startup_script": secret_script,
        "firewall_template_id": fix.firewall_tpl_id.to_string()
    })
    .to_string();

    // 1. Readonly cannot create template (403).
    let ro_resp = send_http_request(
        addr,
        "POST",
        "/api/v1/templates",
        &[("Authorization", "Bearer tok_ro")],
        Some(&create_body),
    )
    .await?;
    assert_eq!(ro_resp.status, 403);

    // 2. User A creates template (201), startup script encrypted at rest and never returned.
    let created = send_http_request(
        addr,
        "POST",
        "/api/v1/templates",
        &[
            ("Authorization", "Bearer tok_a"),
            ("Idempotency-Key", "tpl-create-1"),
        ],
        Some(&create_body),
    )
    .await?;
    assert_eq!(created.status, 201, "body={}", created.body);
    assert!(!created.body.contains("top-secret-token-xyz"));
    let tpl_dto: LaunchTemplateDto = serde_json::from_str(&created.body)?;
    assert_eq!(tpl_dto.version, 1);
    assert!(tpl_dto.has_startup_script);
    assert!(tpl_dto.startup_script_sha256.is_some());
    assert_eq!(tpl_dto.ip_address_type, IpAddressType::Dualstack);

    // Idempotent replay on POST /api/v1/templates
    let replayed = send_http_request(
        addr,
        "POST",
        "/api/v1/templates",
        &[
            ("Authorization", "Bearer tok_a"),
            ("Idempotency-Key", "tpl-create-1"),
        ],
        Some(&create_body),
    )
    .await?;
    assert_eq!(replayed.status, 201);
    assert_eq!(
        replayed
            .headers
            .get("x-idempotency-replayed")
            .map(String::as_str),
        Some("true")
    );
    let replayed_dto: LaunchTemplateDto = serde_json::from_str(&replayed.body)?;
    assert_eq!(replayed_dto.id, tpl_dto.id);

    // Verify ciphertext in PG17 is actually encrypted (not equal to plaintext).
    let user_a = make_session_principal(fix.user_a_id, "user_a_d01", Role::Member);
    let mut a_tx = begin_rls_tx(&pools.app, &user_a).await?;
    let enc_bytes: Vec<u8> =
        sqlx::query_scalar("SELECT encrypted_startup_script FROM instance_templates WHERE id = $1")
            .bind(Uuid::parse_str(&tpl_dto.id)?)
            .fetch_one(&mut *a_tx)
            .await?;
    assert_ne!(enc_bytes, secret_script.as_bytes());
    a_tx.commit().await?;

    // 3. Forced RLS: User B cannot see/update/delete User A's template (404).
    let b_get = send_http_request(
        addr,
        "GET",
        &format!("/api/v1/templates/{}", tpl_dto.id),
        &[("Authorization", "Bearer tok_b")],
        None,
    )
    .await?;
    assert_eq!(b_get.status, 404);

    let b_list = send_http_request(
        addr,
        "GET",
        "/api/v1/templates",
        &[("Authorization", "Bearer tok_b")],
        None,
    )
    .await?;
    assert_eq!(b_list.status, 200);
    let b_list_val: Value = serde_json::from_str(&b_list.body)?;
    assert_eq!(b_list_val["items"].as_array().unwrap().len(), 0);

    // 4. PATCH /api/v1/templates/{id} bumps version to 2.
    let patch_body = json!({
        "name": "ubuntu-web-tpl-v2",
        "account_id": fix.account_a_id.to_string(),
        "region": "us-east-1",
        "blueprint_id": "ubuntu_24_04",
        "bundle_id": "micro_3_0",
        "ip_address_type": "dualstack"
    })
    .to_string();
    let patched = send_http_request(
        addr,
        "PATCH",
        &format!("/api/v1/templates/{}", tpl_dto.id),
        &[("Authorization", "Bearer tok_a")],
        Some(&patch_body),
    )
    .await?;
    assert_eq!(patched.status, 200);
    let patched_dto: LaunchTemplateDto = serde_json::from_str(&patched.body)?;
    assert_eq!(patched_dto.version, 2);
    assert_eq!(patched_dto.bundle_id, "micro_3_0");
    assert!(patched_dto.has_startup_script);

    // 5. Super-admin creates shared template authorized ONLY for user_a; user_a can clone it, user_b gets 404.
    let shared_body = json!({
        "name": "admin-gold-image",
        "account_id": fix.account_a_id.to_string(),
        "region": "us-east-1",
        "blueprint_id": "ubuntu_24_04",
        "bundle_id": "nano_3_0",
        "is_admin_shared": true,
        "authorized_user_ids": [fix.user_a_id.0.to_string()],
        "startup_script": "#!/bin/sh\necho gold\n"
    })
    .to_string();
    let shared_resp = send_http_request(
        addr,
        "POST",
        "/api/v1/templates",
        &[("Authorization", "Bearer tok_admin")],
        Some(&shared_body),
    )
    .await?;
    assert_eq!(shared_resp.status, 201, "body={}", shared_resp.body);
    let shared_tpl: LaunchTemplateDto = serde_json::from_str(&shared_resp.body)?;

    let b_shared = send_http_request(
        addr,
        "GET",
        &format!("/api/v1/templates/{}", shared_tpl.id),
        &[("Authorization", "Bearer tok_b")],
        None,
    )
    .await?;
    assert_eq!(b_shared.status, 404);

    let a_clone = send_http_request(
        addr,
        "POST",
        &format!("/api/v1/templates/{}/clone", shared_tpl.id),
        &[("Authorization", "Bearer tok_a")],
        None,
    )
    .await?;
    assert_eq!(a_clone.status, 201, "body={}", a_clone.body);
    let cloned_tpl: LaunchTemplateDto = serde_json::from_str(&a_clone.body)?;
    assert_eq!(cloned_tpl.owner_user_id, fix.user_a_id.0.to_string());
    assert!(!cloned_tpl.is_admin_shared);
    assert_eq!(cloned_tpl.version, 1);
    assert!(cloned_tpl.has_startup_script);

    // 6. DELETE /api/v1/templates/{id}
    let del_resp = send_http_request(
        addr,
        "DELETE",
        &format!("/api/v1/templates/{}", tpl_dto.id),
        &[("Authorization", "Bearer tok_a")],
        None,
    )
    .await?;
    assert_eq!(del_resp.status, 200);
    let after_del = send_http_request(
        addr,
        "GET",
        &format!("/api/v1/templates/{}", tpl_dto.id),
        &[("Authorization", "Bearer tok_a")],
        None,
    )
    .await?;
    assert_eq!(after_del.status, 404);

    server_handle.abort();
    pg.cleanup().await;
    Ok(())
}

#[tokio::test]
async fn d01_concurrent_quota_exhaustion_race_protection() -> anyhow::Result<()> {
    let (pg, _admin_pool, pools, fix, aws) = setup_env().await?;
    let svc = Arc::new(build_service(&pools, aws)?);
    // user_b has max_instances = 2
    let user_b = make_session_principal(fix.user_b_id, "user_b_d01", Role::Member);

    let barrier = Arc::new(Barrier::new(5));
    let mut join_set = JoinSet::new();

    for idx in 0..5 {
        let svc_c = Arc::clone(&svc);
        let u_c = user_b.clone();
        let b_c = Arc::clone(&barrier);
        let acc_id = fix.account_a_id.to_string();
        let key_id = fix.ssh_key_b_id.to_string();

        join_set.spawn(async move {
            b_c.wait().await;
            let req = CreateInstanceRequestDto {
                account_id: acc_id,
                region: "us-east-1".to_string(),
                availability_zone: Some("us-east-1a".to_string()),
                blueprint_id: "ubuntu_24_04".to_string(),
                bundle_id: "nano_3_0".to_string(),
                ip_address_type: IpAddressType::Dualstack,
                ssh_key_id: Some(key_id),
                generate_new_key: false,
                user_data_script: None,
                name_prefix: format!("race-{idx}"),
                alias_prefix: None,
                count: 1,
                tags: BTreeMap::new(),
                firewall_template_id: None,
                ddns_binding_template: None,
                traffic_rule_id: None,
                schedule_id: None,
                expires_at: None,
                template_id: None,
                protection_locked: true,
                max_price_limit: None,
                beneficiary_user_id: None,
            };
            svc_c
                .create_and_provision(&u_c, &req, &format!("race-idem-{idx}"))
                .await
        });
    }

    let mut ok_count = 0usize;
    let mut quota_rejected = 0usize;
    while let Some(res) = join_set.join_next().await {
        match res? {
            Ok(outcome) => {
                assert_eq!(outcome.succeeded_count, 1);
                ok_count += 1;
            }
            Err(err) => {
                assert_eq!(
                    err.code,
                    ErrorCode::QuotaExceeded,
                    "unexpected err: {err:?}"
                );
                quota_rejected += 1;
            }
        }
    }

    assert_eq!(ok_count, 2);
    assert_eq!(quota_rejected, 3);

    let mut tx = begin_rls_tx(&pools.app, &user_b).await?;
    let active: i32 = sqlx::query_scalar(
        "SELECT active_instances_count FROM user_quota_counters WHERE tenant_user_id = $1",
    )
    .bind(fix.user_b_id.0)
    .fetch_one(&mut *tx)
    .await?;
    let reserved: i32 = sqlx::query_scalar(
        "SELECT reserved_instances_count FROM user_quota_counters WHERE tenant_user_id = $1",
    )
    .bind(fix.user_b_id.0)
    .fetch_one(&mut *tx)
    .await?;
    let db_inst_cnt: i64 =
        sqlx::query_scalar("SELECT count(*) FROM instances WHERE tenant_user_id = $1")
            .bind(fix.user_b_id.0)
            .fetch_one(&mut *tx)
            .await?;
    tx.commit().await?;

    assert_eq!(active, 2);
    assert_eq!(reserved, 0);
    assert_eq!(db_inst_cnt, 2);

    pg.cleanup().await;
    Ok(())
}

#[tokio::test]
async fn d01_http_catalog_preview_authz_idempotency_and_ssh_enforcement() -> anyhow::Result<()> {
    let (pg, _admin_pool, pools, fix, aws) = setup_env().await?;
    let (addr, server_handle) = spawn_http_server(&pools, &fix, aws).await?;

    // 1. Catalog endpoints (/catalog/* and /instances/* aliases).
    let bundles_resp = send_http_request(
        addr,
        "GET",
        &format!(
            "/api/v1/instances/bundles?account_id={}&region=us-east-1&platform=linux",
            fix.account_a_id
        ),
        &[("Authorization", "Bearer tok_a")],
        None,
    )
    .await?;
    assert_eq!(bundles_resp.status, 200, "body={}", bundles_resp.body);
    let bundles: Vec<BundleCatalogItemDto> = serde_json::from_str(&bundles_resp.body)?;
    // user_a grant allows only nano_3_0 and micro_3_0 (not small_3_0)
    assert_eq!(bundles.len(), 2);

    let bps_resp = send_http_request(
        addr,
        "GET",
        &format!(
            "/api/v1/instances/blueprints?account_id={}&region=us-east-1&platform=linux",
            fix.account_a_id
        ),
        &[("Authorization", "Bearer tok_a")],
        None,
    )
    .await?;
    assert_eq!(bps_resp.status, 200);
    let bps: Vec<BlueprintCatalogItemDto> = serde_json::from_str(&bps_resp.body)?;
    assert_eq!(bps.len(), 1);
    assert_eq!(bps[0].blueprint_id, "ubuntu_24_04");

    // Unauthorized account on catalog -> 403.
    let unauth_cat = send_http_request(
        addr,
        "GET",
        &format!(
            "/api/v1/catalog/bundles?account_id={}",
            fix.account_ungranted_id
        ),
        &[("Authorization", "Bearer tok_a")],
        None,
    )
    .await?;
    assert_eq!(unauth_cat.status, 403);

    // 2. Preview endpoint & unauthorized region/account/bundle/max_price_limit checks.
    let valid_req = json!({
        "account_id": fix.account_a_id.to_string(),
        "region": "us-east-1",
        "blueprint_id": "ubuntu_24_04",
        "bundle_id": "nano_3_0",
        "ssh_key_id": fix.ssh_key_a_id.to_string(),
        "name_prefix": "preview-vm",
        "count": 2
    });
    let prev_ok = send_http_request(
        addr,
        "POST",
        "/api/v1/instances/preview",
        &[("Authorization", "Bearer tok_a")],
        Some(&valid_req.to_string()),
    )
    .await?;
    assert_eq!(prev_ok.status, 200, "body={}", prev_ok.body);
    let prev_dto: InstancePreviewResponseDto = serde_json::from_str(&prev_ok.body)?;
    assert!(prev_dto.eligible);
    assert_eq!(
        prev_dto.estimated_monthly_cost.to_decimal().to_string(),
        "10.000000"
    );

    // Unauthorized region -> 403
    let bad_region = json!({
        "account_id": fix.account_a_id.to_string(),
        "region": "eu-west-1",
        "blueprint_id": "ubuntu_24_04",
        "bundle_id": "nano_3_0",
        "ssh_key_id": fix.ssh_key_a_id.to_string(),
        "name_prefix": "bad-reg",
        "count": 1
    });
    let r_bad_reg = send_http_request(
        addr,
        "POST",
        "/api/v1/instances",
        &[("Authorization", "Bearer tok_a")],
        Some(&bad_region.to_string()),
    )
    .await?;
    assert_eq!(r_bad_reg.status, 403);

    // Unauthorized account -> 403
    let bad_acc = json!({
        "account_id": fix.account_ungranted_id.to_string(),
        "region": "us-east-1",
        "blueprint_id": "ubuntu_24_04",
        "bundle_id": "nano_3_0",
        "ssh_key_id": fix.ssh_key_a_id.to_string(),
        "name_prefix": "bad-acc",
        "count": 1
    });
    let r_bad_acc = send_http_request(
        addr,
        "POST",
        "/api/v1/instances",
        &[("Authorization", "Bearer tok_a")],
        Some(&bad_acc.to_string()),
    )
    .await?;
    assert_eq!(r_bad_acc.status, 403);

    // Linux without ssh_key_id and generate_new_key=false -> 422
    let no_ssh = json!({
        "account_id": fix.account_a_id.to_string(),
        "region": "us-east-1",
        "blueprint_id": "ubuntu_24_04",
        "bundle_id": "nano_3_0",
        "name_prefix": "no-ssh",
        "count": 1
    });
    let r_no_ssh = send_http_request(
        addr,
        "POST",
        "/api/v1/instances",
        &[("Authorization", "Bearer tok_a")],
        Some(&no_ssh.to_string()),
    )
    .await?;
    assert_eq!(r_no_ssh.status, 422);

    // Linux using user_b's ssh_key_id -> 404 (no oracle, never falls back)
    let foreign_ssh = json!({
        "account_id": fix.account_a_id.to_string(),
        "region": "us-east-1",
        "blueprint_id": "ubuntu_24_04",
        "bundle_id": "nano_3_0",
        "ssh_key_id": fix.ssh_key_b_id.to_string(),
        "name_prefix": "foreign-ssh",
        "count": 1
    });
    let r_foreign_ssh = send_http_request(
        addr,
        "POST",
        "/api/v1/instances",
        &[("Authorization", "Bearer tok_a")],
        Some(&foreign_ssh.to_string()),
    )
    .await?;
    assert_eq!(r_foreign_ssh.status, 404);

    // Readonly user -> 403
    let r_ro = send_http_request(
        addr,
        "POST",
        "/api/v1/instances",
        &[("Authorization", "Bearer tok_ro")],
        Some(&valid_req.to_string()),
    )
    .await?;
    assert_eq!(r_ro.status, 403);

    // 3. POST /api/v1/instances idempotency replay & 409 conflict.
    let create_payload = json!({
        "account_id": fix.account_a_id.to_string(),
        "region": "us-east-1",
        "blueprint_id": "ubuntu_24_04",
        "bundle_id": "nano_3_0",
        "ssh_key_id": fix.ssh_key_a_id.to_string(),
        "name_prefix": "http-vm",
        "count": 1
    })
    .to_string();

    let first = send_http_request(
        addr,
        "POST",
        "/api/v1/instances",
        &[
            ("Authorization", "Bearer tok_a"),
            ("Idempotency-Key", "http-create-idem-1"),
        ],
        Some(&create_payload),
    )
    .await?;
    assert_eq!(first.status, 202, "body={}", first.body);
    let first_dto: AsyncAcceptedDto = serde_json::from_str(&first.body)?;
    assert!(first_dto.job_id.is_some());
    assert!(first_dto.batch_id.is_some());

    // Exact replay returns same job_id & batch_id + X-Idempotency-Replayed: true
    let replay = send_http_request(
        addr,
        "POST",
        "/api/v1/instances",
        &[
            ("Authorization", "Bearer tok_a"),
            ("Idempotency-Key", "http-create-idem-1"),
        ],
        Some(&create_payload),
    )
    .await?;
    assert_eq!(replay.status, 202, "body={}", replay.body);
    assert_eq!(
        replay
            .headers
            .get("x-idempotency-replayed")
            .map(String::as_str),
        Some("true")
    );
    let replay_dto: AsyncAcceptedDto = serde_json::from_str(&replay.body)?;
    assert_eq!(replay_dto.job_id, first_dto.job_id);
    assert_eq!(replay_dto.batch_id, first_dto.batch_id);

    // Different payload with same Idempotency-Key -> 409 Conflict
    let conflict_payload = json!({
        "account_id": fix.account_a_id.to_string(),
        "region": "us-east-1",
        "blueprint_id": "ubuntu_24_04",
        "bundle_id": "micro_3_0",
        "ssh_key_id": fix.ssh_key_a_id.to_string(),
        "name_prefix": "http-vm",
        "count": 1
    })
    .to_string();
    let conflict = send_http_request(
        addr,
        "POST",
        "/api/v1/instances",
        &[
            ("Authorization", "Bearer tok_a"),
            ("Idempotency-Key", "http-create-idem-1"),
        ],
        Some(&conflict_payload),
    )
    .await?;
    assert_eq!(conflict.status, 409, "body={}", conflict.body);

    server_handle.abort();
    pg.cleanup().await;
    Ok(())
}

#[tokio::test]
async fn d01_lightsail_failure_rollback_partial_and_timeout_reconcile() -> anyhow::Result<()> {
    let (pg, _admin_pool, pools, fix, aws) = setup_env().await?;
    let svc = build_service(&pools, aws.clone())?;
    let user_a = make_session_principal(fix.user_a_id, "user_a_d01", Role::Member);

    let base_req = CreateInstanceRequestDto {
        account_id: fix.account_a_id.to_string(),
        region: "us-east-1".to_string(),
        availability_zone: Some("us-east-1a".to_string()),
        blueprint_id: "ubuntu_24_04".to_string(),
        bundle_id: "nano_3_0".to_string(),
        ip_address_type: IpAddressType::Dualstack,
        ssh_key_id: Some(fix.ssh_key_a_id.to_string()),
        generate_new_key: false,
        user_data_script: None,
        name_prefix: "fail-vm".to_string(),
        alias_prefix: None,
        count: 1,
        tags: BTreeMap::new(),
        firewall_template_id: None,
        ddns_binding_template: None,
        traffic_rule_id: None,
        schedule_id: None,
        expires_at: None,
        template_id: None,
        protection_locked: true,
        max_price_limit: None,
        beneficiary_user_id: None,
    };

    // 1. Full failure -> releases all reserved quota.
    aws.inject_fault("CreateInstances", SimFault::AccessDenied);
    let fail_res = svc
        .create_and_provision(&user_a, &base_req, "d01-fail-all")
        .await?;
    assert_eq!(fail_res.status, "failed");
    assert_eq!(fail_res.succeeded_count, 0);
    assert_eq!(fail_res.failed_count, 1);

    let mut tx = begin_rls_tx(&pools.app, &user_a).await?;
    let res_status: String =
        sqlx::query_scalar("SELECT status FROM quota_reservations WHERE id = $1")
            .bind(fail_res.quota_reservation_id.0)
            .fetch_one(&mut *tx)
            .await?;
    let (active, reserved): (i32, i32) = sqlx::query_as(
        "SELECT active_instances_count, reserved_instances_count
         FROM user_quota_counters WHERE tenant_user_id = $1",
    )
    .bind(fix.user_a_id.0)
    .fetch_one(&mut *tx)
    .await?;
    assert_eq!(res_status, "released");
    assert_eq!(active, 0);
    assert_eq!(reserved, 0);
    tx.commit().await?;

    // 2. Partial batch failure (count = 2): 1 succeeds, 1 fails -> commits 1, releases 1.
    let partial_req = CreateInstanceRequestDto {
        name_prefix: "partial-vm".to_string(),
        count: 2,
        ..base_req.clone()
    };
    aws.inject_fault("CreateInstances", SimFault::AccessDenied);
    let partial_res = svc
        .create_and_provision(&user_a, &partial_req, "d01-partial-2")
        .await?;
    assert_eq!(partial_res.status, "partial_success");
    assert_eq!(partial_res.succeeded_count, 1);
    assert_eq!(partial_res.failed_count, 1);

    let mut tx = begin_rls_tx(&pools.app, &user_a).await?;
    let partial_q_status: String =
        sqlx::query_scalar("SELECT status FROM quota_reservations WHERE id = $1")
            .bind(partial_res.quota_reservation_id.0)
            .fetch_one(&mut *tx)
            .await?;
    let (active2, reserved2): (i32, i32) = sqlx::query_as(
        "SELECT active_instances_count, reserved_instances_count
         FROM user_quota_counters WHERE tenant_user_id = $1",
    )
    .bind(fix.user_a_id.0)
    .fetch_one(&mut *tx)
    .await?;
    assert_eq!(partial_q_status, "partially_released");
    assert_eq!(active2, 1);
    assert_eq!(reserved2, 0);
    tx.commit().await?;

    // 3. TimeoutUnknownOutcome -> holds quota in reconciling_unknown; reconcile absent -> releases quota.
    aws.inject_fault("CreateInstances", SimFault::TimeoutUnknownOutcome);
    let timeout_req = CreateInstanceRequestDto {
        name_prefix: "timeout-vm".to_string(),
        count: 1,
        ..base_req
    };
    let timeout_res = svc
        .create_and_provision(&user_a, &timeout_req, "d01-timeout-1")
        .await?;
    assert_eq!(timeout_res.status, "reconciling_unknown");
    assert_eq!(timeout_res.unknown_count, 1);

    let mut tx = begin_rls_tx(&pools.app, &user_a).await?;
    let t_q_status: String =
        sqlx::query_scalar("SELECT status FROM quota_reservations WHERE id = $1")
            .bind(timeout_res.quota_reservation_id.0)
            .fetch_one(&mut *tx)
            .await?;
    let reserved_held: i32 = sqlx::query_scalar(
        "SELECT reserved_instances_count FROM user_quota_counters WHERE tenant_user_id = $1",
    )
    .bind(fix.user_a_id.0)
    .fetch_one(&mut *tx)
    .await?;
    assert_eq!(t_q_status, "reconciling_unknown");
    assert_eq!(
        reserved_held, 1,
        "unknown outcome must hold quota reservation"
    );
    tx.commit().await?;

    let prepared = svc.prepare_create_command(&user_a, &timeout_req).await?;
    let reconciled = svc
        .reconcile_unknown_plan(
            &user_a,
            timeout_res.batch_id,
            timeout_res.items[0].plan_id,
            fix.aws_account_id.clone(),
            &prepared,
        )
        .await?;
    assert_eq!(reconciled.step_state, "failed");

    let mut tx = begin_rls_tx(&pools.app, &user_a).await?;
    let reserved_after: i32 = sqlx::query_scalar(
        "SELECT reserved_instances_count FROM user_quota_counters WHERE tenant_user_id = $1",
    )
    .bind(fix.user_a_id.0)
    .fetch_one(&mut *tx)
    .await?;
    assert_eq!(reserved_after, 0);
    tx.commit().await?;

    pg.cleanup().await;
    Ok(())
}
