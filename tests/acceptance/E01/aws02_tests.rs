use crate::harness::{make_sim_instance, synth_ak, synth_sk, E01Env};
use chrono::Utc;
use cp_core::{AwsAccountId, CloudCallContext, LightsailClient, RequestId, ServiceQuotaItem};
use cp_http::common::axum::http::{Method, StatusCode};
use cp_http::common::IDEMPOTENCY_KEY_HEADER;
use cp_providers::aws::inventory::{
    is_incremental_sync_due, DEFAULT_SYNC_INTERVAL_SECONDS, QUOTA_CODE_RUNNING_VCPUS,
    QUOTA_CODE_STATIC_IPS,
};
use cp_sim::{
    BudgetsSimulatorMode, CostSimulatorMode, CreditsSimulatorMode, FaultTarget, SimFault,
};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use uuid::Uuid;

fn ctx_for(acc_id: cp_core::AccountId, region: &str) -> CloudCallContext {
    CloudCallContext {
        account_id: acc_id,
        aws_account_id: AwsAccountId("123456789012".to_string()),
        region: region.to_string(),
        credential_id: cp_core::CredentialId::new_v4(),
        credential_version: 1,
        request_id: RequestId::new(),
    }
}

pub async fn aws02_multiregion_paginated_sync_and_30m_reconcile() -> anyhow::Result<()> {
    let t0 = Utc::now();
    let env = E01Env::start_unbootstrapped(t0).await?;
    let (admin, _) = env
        .bootstrap_admin_with_totp("admin_sync", "admin_sync@e01.test", "AdminSyncPass#2026!")
        .await?;
    let (acc_id, _) = env
        .add_access_key_account(
            &admin,
            "sync-aws",
            &synth_ak("E01SYNC000000001"),
            &synth_sk("SYNC1"),
        )
        .await?;

    // Force multi-page pagination (page_size=2) across 2 regions: 5 in us-east-1 (3 pages), 3 in us-west-2 (2 pages).
    env.sim_aws.set_page_size(2);
    for i in 1..=5 {
        let mut inst = make_sim_instance("us-east-1", &format!("e1-inst-{i}"), "nano_3_0", i as u8);
        inst.arn = format!("arn:aws:lightsail:us-east-1:123456789012:Instance/e1-inst-{i}");
        env.sim_aws.seed_instance("123456789012", inst);
    }
    for i in 1..=3 {
        let mut inst = make_sim_instance(
            "us-west-2",
            &format!("w2-inst-{i}"),
            "nano_3_0",
            (20 + i) as u8,
        );
        inst.arn = format!("arn:aws:lightsail:us-west-2:123456789012:Instance/w2-inst-{i}");
        env.sim_aws.seed_instance("123456789012", inst);
    }

    // 1. Trigger manual sync via HTTP.
    let (st_sync, _, sync_body) = env
        .request(
            Method::POST,
            &format!("/api/v1/accounts/{}/sync", acc_id.0),
            Some(&admin.cookie),
            Some(&admin.csrf),
            None,
            Some("https://localhost"),
            &[(IDEMPOTENCY_KEY_HEADER.as_str(), &Uuid::new_v4().to_string())],
            None,
        )
        .await?;
    assert!(
        st_sync == StatusCode::OK || st_sync == StatusCode::ACCEPTED,
        "sync={st_sync} {sync_body}"
    );

    let (st_stat, _, status_body) = env
        .request(
            Method::GET,
            &format!("/api/v1/accounts/{}/sync-status", acc_id.0),
            Some(&admin.cookie),
            None,
            None,
            None,
            &[],
            None,
        )
        .await?;
    assert_eq!(st_stat, StatusCode::OK, "status={status_body}");
    let regions_prog = status_body["regions"].as_array().unwrap();
    let e1_prog = regions_prog
        .iter()
        .find(|r| r["region"] == "us-east-1")
        .unwrap();
    let w2_prog = regions_prog
        .iter()
        .find(|r| r["region"] == "us-west-2")
        .unwrap();
    assert_eq!(e1_prog["status"], "succeeded");
    assert_eq!(w2_prog["status"], "succeeded");
    assert!(e1_prog["last_success_at"].is_string());

    let synced_cnt: i64 = sqlx::query_scalar(
        "SELECT COUNT(DISTINCT cloud_name) FROM instances WHERE cloud_account_id = $1 AND deleted_at IS NULL",
    )
    .bind(acc_id.0)
    .fetch_one(&env.admin_pool)
    .await?;
    assert_eq!(
        synced_cnt, 8,
        "all 8 instances across both regions must sync without dupes or omissions"
    );

    // 2. Seed another instance, verify 30m default incremental reconcile interval transitions to due & sync discovers it!
    assert_eq!(DEFAULT_SYNC_INTERVAL_SECONDS, 1800);
    assert!(!is_incremental_sync_due(
        Some(t0),
        DEFAULT_SYNC_INTERVAL_SECONDS,
        t0 + chrono::Duration::minutes(20)
    ));
    let mut late = make_sim_instance("us-east-1", "e1-inst-late", "nano_3_0", 99);
    late.arn = "arn:aws:lightsail:us-east-1:123456789012:Instance/e1-inst-late".to_string();
    env.sim_aws.seed_instance("123456789012", late);
    env.advance_secs(30 * 60 + 1);
    assert!(is_incremental_sync_due(
        Some(t0),
        DEFAULT_SYNC_INTERVAL_SECONDS,
        t0 + chrono::Duration::seconds(30 * 60 + 1)
    ));

    let (st_rec, _, rec_body) = env
        .request(
            Method::POST,
            &format!("/api/v1/accounts/{}/sync", acc_id.0),
            Some(&admin.cookie),
            Some(&admin.csrf),
            None,
            Some("https://localhost"),
            &[(IDEMPOTENCY_KEY_HEADER.as_str(), &Uuid::new_v4().to_string())],
            None,
        )
        .await?;
    assert!(
        st_rec == StatusCode::OK || st_rec == StatusCode::ACCEPTED,
        "reconcile sync={st_rec} {rec_body}"
    );

    let synced_after_30m: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM instances WHERE cloud_account_id = $1 AND cloud_name = 'e1-inst-late'",
    )
    .bind(acc_id.0)
    .fetch_one(&env.admin_pool)
    .await?;
    assert_eq!(synced_after_30m, 1);

    env.shutdown().await;
    Ok(())
}

pub async fn aws02_unassigned_list_and_db_authoritative_tags() -> anyhow::Result<()> {
    let t0 = Utc::now();
    let env = E01Env::start_unbootstrapped(t0).await?;
    let (admin, _) = env
        .bootstrap_admin_with_totp("admin_un", "admin_un@e01.test", "AdminUnPass#2026!")
        .await?;
    let user_a = env
        .create_user_and_login(
            &admin,
            "un_a",
            "un_a@e01.test",
            "member",
            "UnAPass#2026!",
            vec!["*"],
        )
        .await?;
    let user_b = env
        .create_user_and_login(
            &admin,
            "un_b",
            "un_b@e01.test",
            "member",
            "UnBPass#2026!",
            vec!["*"],
        )
        .await?;

    let (acc_id, _) = env
        .add_access_key_account(
            &admin,
            "un-aws",
            &synth_ak("E01UN00000000001"),
            &synth_sk("UN1"),
        )
        .await?;
    for uid in [user_a.user_id, user_b.user_id] {
        env.grant_account_to_user(
            &admin,
            acc_id,
            uid,
            &["us-east-1"],
            true,
            &["start", "stop"],
        )
        .await?;
    }

    // Seed pre-existing unmanaged instance `pre_inst` AND User A's instance `instA` in cloud.
    let mut pre_inst = make_sim_instance("us-east-1", "pre_inst", "nano_3_0", 60);
    pre_inst.arn = "arn:aws:lightsail:us-east-1:123456789012:Instance/pre_inst".to_string();
    env.sim_aws.seed_instance("123456789012", pre_inst);

    let mut inst_a = make_sim_instance("us-east-1", "instA-cloud", "nano_3_0", 61);
    inst_a.arn = "arn:aws:lightsail:us-east-1:123456789012:Instance/instA-cloud".to_string();
    inst_a.tags = BTreeMap::from([
        ("ManagedBy".to_string(), "CloudPilot".to_string()),
        ("OwnerID".to_string(), user_a.user_id.to_string()),
    ]);
    env.sim_aws.seed_instance("123456789012", inst_a);

    let inst_a_id = env
        .seed_db_instance(
            acc_id,
            "123456789012",
            user_a.user_id,
            "us-east-1",
            "instA-cloud",
            "instA",
        )
        .await?;

    // Sync discovers pre_inst as unassigned.
    let (st_sync, _, _) = env
        .request(
            Method::POST,
            &format!("/api/v1/accounts/{}/sync", acc_id.0),
            Some(&admin.cookie),
            Some(&admin.csrf),
            None,
            Some("https://localhost"),
            &[(IDEMPOTENCY_KEY_HEADER.as_str(), &Uuid::new_v4().to_string())],
            None,
        )
        .await?;
    assert!(st_sync == StatusCode::OK || st_sync == StatusCode::ACCEPTED);

    // 1. Unassigned list visible ONLY to SuperAdmin; Member A/B denied (403) and cannot see pre_inst!
    for u in [&user_a, &user_b] {
        let (st_u, _, _) = env
            .request(
                Method::GET,
                "/api/v1/unassigned-resources",
                Some(&u.cookie),
                None,
                None,
                None,
                &[],
                None,
            )
            .await?;
        assert_eq!(st_u, StatusCode::FORBIDDEN);
        let (st_l, _, l_body) = env
            .request(
                Method::GET,
                "/api/v1/instances",
                Some(&u.cookie),
                None,
                None,
                None,
                &[],
                None,
            )
            .await?;
        assert_eq!(st_l, StatusCode::OK);
        assert!(!l_body.to_string().contains("pre_inst"));
    }

    let (st_un, _, un_list) = env
        .request(
            Method::GET,
            "/api/v1/unassigned-resources",
            Some(&admin.cookie),
            None,
            None,
            None,
            &[],
            None,
        )
        .await?;
    assert_eq!(st_un, StatusCode::OK, "un_list={un_list}");
    let items = un_list["items"].as_array().unwrap();
    let pre_row = items
        .iter()
        .find(|r| r["cloud_name"] == "pre_inst")
        .expect("pre_inst in unassigned");
    let pre_id = pre_row["id"].as_str().unwrap().to_string();

    // 2. Externally tamper OwnerID tag in AWS cloud on instA-cloud to user_b -> DB ownership MUST stay with User A!
    env.sim_aws
        .tag_resource(
            &ctx_for(acc_id, "us-east-1"),
            "instA-cloud",
            &BTreeMap::from([("OwnerID".to_string(), user_b.user_id.to_string())]),
        )
        .await?;
    let _ = env
        .request(
            Method::POST,
            &format!("/api/v1/accounts/{}/sync", acc_id.0),
            Some(&admin.cookie),
            Some(&admin.csrf),
            None,
            Some("https://localhost"),
            &[(IDEMPOTENCY_KEY_HEADER.as_str(), &Uuid::new_v4().to_string())],
            None,
        )
        .await?;
    let owner_after_tamper: Uuid =
        sqlx::query_scalar("SELECT tenant_user_id FROM instances WHERE id = $1")
            .bind(inst_a_id)
            .fetch_one(&env.admin_pool)
            .await?;
    assert_eq!(
        owner_after_tamper, user_a.user_id,
        "external cloud tag tamper must NOT alter DB ownership"
    );

    // 3. Admin claims pre_inst for User B -> User B now sees pre_inst!
    let (st_claim, _, claim_body) = env
        .request(
            Method::POST,
            &format!("/api/v1/unassigned-resources/{pre_id}/claim"),
            Some(&admin.cookie),
            Some(&admin.csrf),
            None,
            Some("https://localhost"),
            &[(IDEMPOTENCY_KEY_HEADER.as_str(), &Uuid::new_v4().to_string())],
            Some(json!({"owner_user_id": user_b.user_id.to_string(), "alias": "b-claimed"})),
        )
        .await?;
    assert_eq!(st_claim, StatusCode::OK, "claim={claim_body}");

    let (st_b_list, _, b_list) = env
        .request(
            Method::GET,
            "/api/v1/instances",
            Some(&user_b.cookie),
            None,
            None,
            None,
            &[],
            None,
        )
        .await?;
    assert_eq!(st_b_list, StatusCode::OK);
    assert!(b_list.to_string().contains("b-claimed"));

    env.shutdown().await;
    Ok(())
}

pub async fn aws02_suspected_missing_and_region_fault_safety() -> anyhow::Result<()> {
    let t0 = Utc::now();
    let env = E01Env::start_unbootstrapped(t0).await?;
    let (admin, _) = env
        .bootstrap_admin_with_totp("admin_flt", "admin_flt@e01.test", "AdminFltPass#2026!")
        .await?;
    let (acc_id, _) = env
        .add_access_key_account(
            &admin,
            "flt-aws",
            &synth_ak("E01FLT0000000001"),
            &synth_sk("FLT1"),
        )
        .await?;

    for (reg, name, oct) in [
        ("us-east-1", "e1-keep", 70),
        ("us-east-1", "e1-gone", 71),
        ("us-west-2", "w2-keep", 72),
    ] {
        let mut inst = make_sim_instance(reg, name, "nano_3_0", oct);
        inst.arn = format!("arn:aws:lightsail:{reg}:123456789012:Instance/{name}");
        env.sim_aws.seed_instance("123456789012", inst);
    }

    // Initial full sync.
    let (st0, _, _) = env
        .request(
            Method::POST,
            &format!("/api/v1/accounts/{}/sync", acc_id.0),
            Some(&admin.cookie),
            Some(&admin.csrf),
            None,
            Some("https://localhost"),
            &[(IDEMPOTENCY_KEY_HEADER.as_str(), &Uuid::new_v4().to_string())],
            None,
        )
        .await?;
    assert!(st0 == StatusCode::OK || st0 == StatusCode::ACCEPTED);

    // 1. Inject AccessDenied on us-west-2 GetInstances -> w2-keep MUST stay intact (zero accidental purge), error surfaced!
    env.sim_aws.inject_scoped_fault(
        FaultTarget::operation("GetInstances").with_region("us-west-2"),
        SimFault::AccessDenied,
    );
    env.advance_secs(60);
    let _ = env
        .request(
            Method::POST,
            &format!("/api/v1/accounts/{}/sync", acc_id.0),
            Some(&admin.cookie),
            Some(&admin.csrf),
            None,
            Some("https://localhost"),
            &[(IDEMPOTENCY_KEY_HEADER.as_str(), &Uuid::new_v4().to_string())],
            None,
        )
        .await?;

    let w2_deleted: Option<chrono::DateTime<Utc>> = sqlx::query_scalar(
        "SELECT deleted_at FROM instances WHERE cloud_account_id = $1 AND cloud_name = 'w2-keep'",
    )
    .bind(acc_id.0)
    .fetch_one(&env.admin_pool)
    .await?;
    assert!(
        w2_deleted.is_none(),
        "region fault must preserve existing instances"
    );

    let (_, _, stat) = env
        .request(
            Method::GET,
            &format!("/api/v1/accounts/{}/sync-status", acc_id.0),
            Some(&admin.cookie),
            None,
            None,
            None,
            &[],
            None,
        )
        .await?;
    let w2_st = stat["regions"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["region"] == "us-west-2")
        .unwrap();
    assert_eq!(w2_st["status"], "failed");

    // 2. Two-phase missing verification: delete `e1-gone` in cloud, inject transient Throttle on `GetInstance` -> `suspected_missing`!
    env.sim_aws
        .delete_instance(&ctx_for(acc_id, "us-east-1"), "e1-gone", false)
        .await?;
    env.sim_aws.inject_scoped_fault(
        FaultTarget::operation("GetInstance").with_target("e1-gone"),
        SimFault::Throttle,
    );
    env.advance_secs(60);
    let _ = env
        .request(
            Method::POST,
            &format!("/api/v1/accounts/{}/sync", acc_id.0),
            Some(&admin.cookie),
            Some(&admin.csrf),
            None,
            Some("https://localhost"),
            &[(IDEMPOTENCY_KEY_HEADER.as_str(), &Uuid::new_v4().to_string())],
            None,
        )
        .await?;

    let phase1: (String, Option<chrono::DateTime<Utc>>) = sqlx::query_as(
        "SELECT lifecycle_state, deleted_at FROM instances WHERE cloud_account_id = $1 AND cloud_name = 'e1-gone'",
    )
    .bind(acc_id.0)
    .fetch_one(&env.admin_pool)
    .await?;
    assert_eq!(phase1.0, "suspected_missing");
    assert!(phase1.1.is_none());

    // Next sync without GetInstance fault -> confirms missing and archives cleanly!
    env.advance_secs(60);
    let _ = env
        .request(
            Method::POST,
            &format!("/api/v1/accounts/{}/sync", acc_id.0),
            Some(&admin.cookie),
            Some(&admin.csrf),
            None,
            Some("https://localhost"),
            &[(IDEMPOTENCY_KEY_HEADER.as_str(), &Uuid::new_v4().to_string())],
            None,
        )
        .await?;
    let phase2: (String, Option<chrono::DateTime<Utc>>) = sqlx::query_as(
        "SELECT lifecycle_state, deleted_at FROM instances WHERE cloud_account_id = $1 AND cloud_name = 'e1-gone'",
    )
    .bind(acc_id.0)
    .fetch_one(&env.admin_pool)
    .await?;
    assert_eq!(phase2.0, "deleted");
    assert!(phase2.1.is_some());

    env.shutdown().await;
    Ok(())
}

pub async fn aws02_service_quotas_dual_preflight_and_req_id() -> anyhow::Result<()> {
    let t0 = Utc::now();
    let env = E01Env::start_unbootstrapped(t0).await?;
    let (admin, _) = env
        .bootstrap_admin_with_totp("admin_sq", "admin_sq@e01.test", "AdminSqPass#2026!")
        .await?;
    let user_a = env
        .create_user_and_login(
            &admin,
            "sq_a",
            "sq_a@e01.test",
            "member",
            "SqAPass#2026!",
            vec!["*"],
        )
        .await?;

    let (acc_id, _) = env
        .add_access_key_account(
            &admin,
            "sq-aws",
            &synth_ak("E01SQ00000000001"),
            &synth_sk("SQ1"),
        )
        .await?;
    env.seed_default_catalog("us-east-1").await?;
    env.grant_account_to_user(
        &admin,
        acc_id,
        user_a.user_id,
        &["us-east-1"],
        true,
        &["create", "start"],
    )
    .await?;

    // Generous user quota (10 instances) so cloud ServiceQuota is the binding constraint.
    sqlx::query(
        "INSERT INTO user_quotas (tenant_user_id, allowed_regions, allowed_bundles, allowed_blueprints, max_instances, max_daily_creates, can_destroy, can_auto_destroy)
         VALUES ($1, ARRAY['us-east-1'], ARRAY['nano_3_0'], ARRAY['ubuntu_24_04'], 10, 20, true, true)
         ON CONFLICT (tenant_user_id) DO UPDATE SET max_instances = 10, max_daily_creates = 20",
    )
    .bind(user_a.user_id)
    .execute(&env.admin_pool)
    .await?;

    // R1 (us-east-1): ServiceQuota = 2 running vCPUs; R2 (us-west-2): ListServiceQuotas AccessDenied!
    env.sim_aws.seed_service_quota(
        "123456789012",
        "us-east-1",
        "lightsail",
        ServiceQuotaItem {
            quota_code: QUOTA_CODE_RUNNING_VCPUS.to_string(),
            quota_name: "Running instance vCPUs per Region".to_string(),
            value: Some(2.0),
            adjustable: true,
        },
    );
    env.sim_aws.seed_service_quota(
        "123456789012",
        "us-east-1",
        "lightsail",
        ServiceQuotaItem {
            quota_code: QUOTA_CODE_STATIC_IPS.to_string(),
            quota_name: "Static IPs per Region".to_string(),
            value: Some(5.0),
            adjustable: true,
        },
    );
    env.sim_aws.inject_scoped_fault(
        FaultTarget::operation("ListServiceQuotas").with_region("us-west-2"),
        SimFault::AccessDenied,
    );
    let mut w2 = make_sim_instance("us-west-2", "w2-sq", "nano_3_0", 80);
    w2.arn = "arn:aws:lightsail:us-west-2:123456789012:Instance/w2-sq".to_string();
    env.sim_aws.seed_instance("123456789012", w2);

    let _ = env
        .request(
            Method::POST,
            &format!("/api/v1/accounts/{}/sync", acc_id.0),
            Some(&admin.cookie),
            Some(&admin.csrf),
            None,
            Some("https://localhost"),
            &[(IDEMPOTENCY_KEY_HEADER.as_str(), &Uuid::new_v4().to_string())],
            None,
        )
        .await?;

    // 1. Verify R1 known (2.0) and R2 explicitly marked `unknown` (limit_value = null)!
    let (st_q, _, q_body) = env
        .request(
            Method::GET,
            &format!("/api/v1/accounts/{}/quotas", acc_id.0),
            Some(&admin.cookie),
            None,
            None,
            None,
            &[],
            None,
        )
        .await?;
    assert_eq!(st_q, StatusCode::OK);
    let quotas = q_body["quotas"].as_array().unwrap();
    let e1_vcpu = quotas
        .iter()
        .find(|q| q["region"] == "us-east-1" && q["quota_code"] == QUOTA_CODE_RUNNING_VCPUS)
        .unwrap();
    assert_eq!(e1_vcpu["is_unknown"], false);
    assert_eq!(e1_vcpu["limit_value"], 2.0);
    let w2_vcpu = quotas
        .iter()
        .find(|q| q["region"] == "us-west-2" && q["quota_code"] == QUOTA_CODE_RUNNING_VCPUS)
        .unwrap();
    assert_eq!(w2_vcpu["is_unknown"], true);
    assert_eq!(w2_vcpu["status"], "unknown");
    assert!(w2_vcpu["limit_value"].is_null());

    // 2. Dual preflight: user quota permits 2 instances (4 vCPUs), but R1 ServiceQuota (2 vCPUs) intercepts BEFORE cloud creation!
    let (st_prev, _, prev) = env
        .request(
            Method::POST,
            "/api/v1/instances/preview",
            Some(&user_a.cookie),
            Some(&user_a.csrf),
            None,
            Some("https://localhost"),
            &[],
            Some(json!({
                "account_id": acc_id.0.to_string(),
                "region": "us-east-1",
                "blueprint_id": "ubuntu_24_04",
                "bundle_id": "nano_3_0",
                "generate_new_key": true,
                "name_prefix": "over-sq",
                "count": 2
            })),
        )
        .await?;
    assert_eq!(st_prev, StatusCode::OK, "prev={prev}");
    assert_eq!(prev["eligible"], false);
    assert_eq!(prev["aws_service_quota_ok"], false);

    let (st_cr, _, cr_err) = env
        .request(
            Method::POST,
            "/api/v1/instances",
            Some(&user_a.cookie),
            Some(&user_a.csrf),
            None,
            Some("https://localhost"),
            &[(IDEMPOTENCY_KEY_HEADER.as_str(), &Uuid::new_v4().to_string())],
            Some(json!({
                "account_id": acc_id.0.to_string(),
                "region": "us-east-1",
                "blueprint_id": "ubuntu_24_04",
                "bundle_id": "nano_3_0",
                "generate_new_key": true,
                "name_prefix": "over-sq",
                "count": 2
            })),
        )
        .await?;
    assert_eq!(st_cr, StatusCode::CONFLICT, "cr_err={cr_err}");

    // 3. Single instance (2 vCPUs <= 2) passes preflight; inject cloud CreateInstances error -> raw AWS error & RequestId preserved!
    env.sim_aws.inject_scoped_fault(
        FaultTarget::operation("CreateInstances"),
        SimFault::Transient5xx("CloudServiceLimitExceeded: aws-req-id-998877".to_string()),
    );
    let (st_go, _, go_body) = env
        .request(
            Method::POST,
            "/api/v1/instances",
            Some(&user_a.cookie),
            Some(&user_a.csrf),
            None,
            Some("https://localhost"),
            &[(IDEMPOTENCY_KEY_HEADER.as_str(), &Uuid::new_v4().to_string())],
            Some(json!({
                "account_id": acc_id.0.to_string(),
                "region": "us-east-1",
                "blueprint_id": "ubuntu_24_04",
                "bundle_id": "nano_3_0",
                "generate_new_key": true,
                "name_prefix": "sq-fail",
                "count": 1
            })),
        )
        .await?;
    assert_eq!(st_go, StatusCode::ACCEPTED, "go={go_body}");
    env.run_job_worker_once().await?;

    let err_msg: String = sqlx::query_scalar(
        "SELECT COALESCE(NULLIF(last_error_message, ''), cloud_result::text, '') FROM jobs WHERE tenant_user_id = $1 ORDER BY created_at DESC LIMIT 1",
    )
    .bind(user_a.user_id)
    .fetch_one(&env.admin_pool)
    .await?;
    assert!(
        err_msg.contains("aws-req-id-998877") || err_msg.contains("CloudServiceLimitExceeded"),
        "raw AWS error / RequestId must be preserved: {err_msg}"
    );

    env.shutdown().await;
    Ok(())
}

pub async fn e01_aws02_provider_limit_blocked_no_estimate_sub() -> anyhow::Result<()> {
    let t0 = Utc::now();
    let env = E01Env::start_unbootstrapped(t0).await?;
    let (admin, _) = env
        .bootstrap_admin_with_totp("admin_blk", "admin_blk@e01.test", "AdminBlkPass#2026!")
        .await?;

    // Inject provider permission denials on ServiceQuotas, CostExplorer, and Billing Credits.
    env.sim_aws.inject_scoped_fault(
        FaultTarget::operation("ListServiceQuotas"),
        SimFault::AccessDenied,
    );
    env.sim_aws
        .set_cost_mode("123456789012", CostSimulatorMode::PermissionDenied);
    env.sim_aws
        .set_credits_mode("123456789012", CreditsSimulatorMode::PermissionDenied);
    env.sim_aws
        .set_budgets_mode("123456789012", BudgetsSimulatorMode::PermissionDenied);

    let (acc_id, _) = env
        .add_access_key_account(
            &admin,
            "blk-aws",
            &synth_ak("E01BLK0000000001"),
            &synth_sk("BLK1"),
        )
        .await?;

    // 1. Permission matrix surfaces explicit `missing` / blocked evidence + remediation guidance (never fakes verified).
    let (st_perm, _, perm) = env
        .request(
            Method::GET,
            &format!("/api/v1/accounts/{}/permissions", acc_id.0),
            Some(&admin.cookie),
            None,
            None,
            None,
            &[],
            None,
        )
        .await?;
    assert_eq!(st_perm, StatusCode::OK);
    let checks = perm["checks"].as_array().unwrap();
    let blocked_checks: Vec<&Value> = checks
        .iter()
        .filter(|c| c["status"] == "missing" || c["status"] == "unverified")
        .collect();
    assert!(
        !blocked_checks.is_empty(),
        "provider denials must stay blocked in permission matrix: {perm}"
    );

    // 2. ServiceQuotas blocked -> `unknown` with `limit_value = null` (NEVER substitutes fake 0 or estimated limit!).
    let mut e1 = make_sim_instance("us-east-1", "e1-blk", "nano_3_0", 90);
    e1.arn = "arn:aws:lightsail:us-east-1:123456789012:Instance/e1-blk".to_string();
    env.sim_aws.seed_instance("123456789012", e1);
    for _ in 0..32 {
        env.sim_aws.inject_scoped_fault(
            FaultTarget::operation("ListServiceQuotas"),
            SimFault::AccessDenied,
        );
    }

    let _ = env
        .request(
            Method::POST,
            &format!("/api/v1/accounts/{}/sync", acc_id.0),
            Some(&admin.cookie),
            Some(&admin.csrf),
            None,
            Some("https://localhost"),
            &[(IDEMPOTENCY_KEY_HEADER.as_str(), &Uuid::new_v4().to_string())],
            None,
        )
        .await?;

    let (st_q, _, q_body) = env
        .request(
            Method::GET,
            &format!("/api/v1/accounts/{}/quotas", acc_id.0),
            Some(&admin.cookie),
            None,
            None,
            None,
            &[],
            None,
        )
        .await?;
    assert_eq!(st_q, StatusCode::OK);
    for q in q_body["quotas"].as_array().unwrap() {
        assert_eq!(q["is_unknown"], true);
        assert_eq!(q["status"], "unknown");
        assert!(
            q["limit_value"].is_null(),
            "blocked quota must be null, never faked: {q}"
        );
    }

    // 3. Cost & Credits refresh under PermissionDenied -> Credits stay `permission_denied` (NEVER fabricated 0!), Cost reports permission_denied/delayed note transparently.
    let (st_ref, _, _) = env
        .request(
            Method::POST,
            "/api/v1/cost/refresh",
            Some(&admin.cookie),
            Some(&admin.csrf),
            None,
            Some("https://localhost"),
            &[(IDEMPOTENCY_KEY_HEADER.as_str(), &Uuid::new_v4().to_string())],
            Some(json!({})),
        )
        .await?;
    assert!(st_ref == StatusCode::ACCEPTED || st_ref == StatusCode::OK);

    let (st_cr, _, cr_body) = env
        .request(
            Method::GET,
            "/api/v1/cost/credits",
            Some(&admin.cookie),
            None,
            None,
            None,
            &[],
            None,
        )
        .await?;
    assert_eq!(st_cr, StatusCode::OK);
    assert_eq!(cr_body["availability"], "permission_denied", "cr={cr_body}");
    assert!(cr_body["credits"].as_array().unwrap().is_empty());

    let (st_sum, _, sum_body) = env
        .request(
            Method::GET,
            "/api/v1/cost/summary",
            Some(&admin.cookie),
            None,
            None,
            None,
            &[],
            None,
        )
        .await?;
    assert_eq!(st_sum, StatusCode::OK);
    assert_ne!(
        sum_body["availability"], "available",
        "denied Cost Explorer must not impersonate verified available data: {sum_body}"
    );

    env.shutdown().await;
    Ok(())
}
