use crate::harness::{synth_ak, synth_sk, E01Env};
use chrono::{Datelike, Days, NaiveDate, TimeZone, Utc};
use cp_core::{AuthIdentityType, AuthPrincipal, Currency, Money, Role, UserId, UserStatus};
use cp_db::repos::c03::C03Repo;
use cp_domain::quotas::{
    PartialReservationResolution, QuotaReservationItem, QuotaReservationRequest,
    QuotaReservationService, QuotaReservationStatus, QuotaViolationCode, UpdateUserQuotaCommand,
};
use cp_http::common::axum::http::{Method, StatusCode};
use cp_http::common::IDEMPOTENCY_KEY_HEADER;
use serde_json::json;
use std::sync::Arc;
use tokio::sync::Barrier;
use tokio::task::JoinSet;
use uuid::Uuid;

fn usd(dollars: i64) -> Money {
    Money::new(dollars * 100, 2, Currency::USD).unwrap()
}

fn eur(euros: i64) -> Money {
    Money::new(euros * 100, 2, Currency::parse("EUR").unwrap()).unwrap()
}

fn member_principal(user_id: Uuid, username: &str) -> AuthPrincipal {
    AuthPrincipal {
        user_id: UserId(user_id),
        external_id: Uuid::new_v4(),
        username: username.to_string(),
        role: Role::Member,
        status: UserStatus::Active,
        token_version: 1,
        identity_type: AuthIdentityType::Session,
        session_id: None,
        api_token_id: None,
        scopes: vec![],
        iana_timezone: "UTC".to_string(),
        mfa_verified: true,
        last_reauth_at: Some(Utc::now()),
    }
}

fn admin_principal(user_id: Uuid, username: &str) -> AuthPrincipal {
    AuthPrincipal {
        user_id: UserId(user_id),
        external_id: Uuid::new_v4(),
        username: username.to_string(),
        role: Role::SuperAdmin,
        status: UserStatus::Active,
        token_version: 1,
        identity_type: AuthIdentityType::Session,
        session_id: None,
        api_token_id: None,
        scopes: vec![],
        iana_timezone: "UTC".to_string(),
        mfa_verified: true,
        last_reauth_at: Some(Utc::now()),
    }
}

pub async fn id03_14_dimensions_unified_quota_path() -> anyhow::Result<()> {
    let t0 = Utc::now();
    let month_start =
        NaiveDate::from_ymd_opt(t0.date_naive().year(), t0.date_naive().month(), 1).unwrap();
    let next_midnight = (t0.date_naive() + Days::new(1))
        .and_hms_opt(0, 0, 0)
        .unwrap()
        .and_utc();
    let env = E01Env::start_unbootstrapped(t0).await?;
    let (admin, _) = env
        .bootstrap_admin_with_totp("admin_q14", "admin_q14@e01.test", "AdminQ14Pass#2026!")
        .await?;
    let user_a = env
        .create_user_and_login(
            &admin,
            "q14_a",
            "q14_a@e01.test",
            "member",
            "Q14APass#2026!",
            vec!["*"],
        )
        .await?;
    let (acc1, _) = env
        .add_access_key_account(
            &admin,
            "q14-aws1",
            &synth_ak("E01Q14A000000001"),
            &synth_sk("Q14A"),
        )
        .await?;
    let acc2_id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO cloud_accounts (id, aws_account_id, alias, account_group, is_enabled, created_by_user_id)
         VALUES ($1, '222233334444', 'q14-aws2', 'default', true, $2)",
    )
    .bind(acc2_id)
    .bind(admin.user_id)
    .execute(&env.admin_pool)
    .await?;
    let acc2 = cp_core::AccountId(acc2_id);
    env.seed_default_catalog("us-east-1").await?;
    env.grant_account_to_user(
        &admin,
        acc1,
        user_a.user_id,
        &["us-east-1", "us-west-2"],
        true,
        &["create", "start", "stop", "rotate_ip", "destroy"],
    )
    .await?;

    let uid_a = UserId(user_a.user_id);
    let admin_p = admin_principal(admin.user_id, "admin_q14");
    let mem_a_p = member_principal(user_a.user_id, "q14_a");
    let q_svc = QuotaReservationService::with_clock(
        C03Repo::new(env.pools.app.clone()),
        Arc::clone(&env.clock),
    );

    let valid_until = t0 + chrono::Duration::days(7);
    let summary = q_svc
        .update_user_quotas(
            &admin_p,
            uid_a,
            UpdateUserQuotaCommand {
                allowed_account_ids: Some(vec![acc1.0.to_string()]),
                allowed_regions: Some(vec!["us-east-1".to_string()]),
                allowed_bundles: Some(vec!["nano_3_0".to_string()]),
                allowed_blueprints: Some(vec!["ubuntu_24_04".to_string()]),
                max_instances: Some(Some(2)),
                daily_create_limit: Some(Some(3)),
                monthly_traffic_bytes_limit: Some(Some(1_000_000)),
                monthly_budget: Some(Some(usd(12))),
                max_instance_price: Some(Some(usd(5))),
                daily_ip_rotation_limit: Some(Some(1)),
                max_ddns_records: Some(Some(1)),
                allow_destroy: Some(false),
                allow_auto_destroy: Some(false),
                valid_until: Some(Some(valid_until)),
            },
            "req_e01_q14",
        )
        .await?;
    assert_eq!(summary.instances.limit, Some(2));
    assert_eq!(summary.daily_creates.reset_at, Some(next_midnight));

    // Check /api/v1/me/quotas HTTP endpoint exposes used, reserved, remaining, reset_at.
    let (st_me, _, me_q) = env
        .request(
            Method::GET,
            "/api/v1/me/quotas",
            Some(&user_a.cookie),
            None,
            None,
            None,
            &[],
            None,
        )
        .await?;
    assert_eq!(st_me, StatusCode::OK);
    assert_eq!(me_q["instances"]["limit"], 2);
    assert_eq!(me_q["instances"]["remaining"], 2);
    assert_eq!(me_q["allow_destroy"], false);
    assert_eq!(me_q["allow_auto_destroy"], false);

    // Verify HTTP direct create traverses unified quota gate!
    let (st_http_bad_reg, _, _) = env
        .request(
            Method::POST,
            "/api/v1/instances",
            Some(&user_a.cookie),
            Some(&user_a.csrf),
            None,
            Some("https://localhost"),
            &[(IDEMPOTENCY_KEY_HEADER.as_str(), &Uuid::new_v4().to_string())],
            Some(json!({
                "account_id": acc1.0.to_string(),
                "region": "us-west-2",
                "blueprint_id": "ubuntu_24_04",
                "bundle_id": "nano_3_0",
                "generate_new_key": true,
                "name_prefix": "badreg"
            })),
        )
        .await?;
    assert_eq!(st_http_bad_reg, StatusCode::CONFLICT);

    // Check all 14 dimensions systematically via QuotaReservationService:
    // 1. Account
    assert_eq!(
        q_svc
            .reserve(
                &mem_a_p,
                QuotaReservationRequest::create_instance(
                    uid_a,
                    acc2,
                    "d1",
                    "us-east-1",
                    "nano_3_0",
                    "ubuntu_24_04",
                    Some(usd(5))
                )
            )
            .await
            .unwrap_err()
            .violation(),
        Some(QuotaViolationCode::QuotaExceededAccount)
    );
    // 2. Region
    assert_eq!(
        q_svc
            .reserve(
                &mem_a_p,
                QuotaReservationRequest::create_instance(
                    uid_a,
                    acc1,
                    "d2",
                    "ap-southeast-1",
                    "nano_3_0",
                    "ubuntu_24_04",
                    Some(usd(5))
                )
            )
            .await
            .unwrap_err()
            .violation(),
        Some(QuotaViolationCode::QuotaExceededRegion)
    );
    // 3. Bundle
    assert_eq!(
        q_svc
            .reserve(
                &mem_a_p,
                QuotaReservationRequest::create_instance(
                    uid_a,
                    acc1,
                    "d3",
                    "us-east-1",
                    "large_3_0",
                    "ubuntu_24_04",
                    Some(usd(5))
                )
            )
            .await
            .unwrap_err()
            .violation(),
        Some(QuotaViolationCode::QuotaExceededBundle)
    );
    // 4. Blueprint
    assert_eq!(
        q_svc
            .reserve(
                &mem_a_p,
                QuotaReservationRequest::create_instance(
                    uid_a,
                    acc1,
                    "d4",
                    "us-east-1",
                    "nano_3_0",
                    "debian_12",
                    Some(usd(5))
                )
            )
            .await
            .unwrap_err()
            .violation(),
        Some(QuotaViolationCode::QuotaExceededBlueprint)
    );
    // 5. Max per-instance price
    assert_eq!(
        q_svc
            .reserve(
                &mem_a_p,
                QuotaReservationRequest::create_instance(
                    uid_a,
                    acc1,
                    "d5",
                    "us-east-1",
                    "nano_3_0",
                    "ubuntu_24_04",
                    Some(usd(7))
                )
            )
            .await
            .unwrap_err()
            .violation(),
        Some(QuotaViolationCode::QuotaExceededPrice)
    );
    // 6. Snapshot restore & template clone & max_instances=2
    let r_rest = q_svc
        .reserve(
            &mem_a_p,
            QuotaReservationRequest::restore_snapshot(
                uid_a,
                acc1,
                "d6",
                "us-east-1",
                "nano_3_0",
                "ubuntu_24_04",
                Some(usd(5)),
            ),
        )
        .await?;
    q_svc.commit(&mem_a_p, r_rest.reservation_id).await?;
    let r_clone = q_svc
        .reserve(
            &mem_a_p,
            QuotaReservationRequest::clone_instance(
                uid_a,
                acc1,
                "d6b",
                "us-east-1",
                "nano_3_0",
                "ubuntu_24_04",
                Some(usd(5)),
            ),
        )
        .await?;
    q_svc.commit(&mem_a_p, r_clone.reservation_id).await?;
    assert_eq!(
        q_svc
            .reserve(
                &mem_a_p,
                QuotaReservationRequest::create_instance(
                    uid_a,
                    acc1,
                    "d6c",
                    "us-east-1",
                    "nano_3_0",
                    "ubuntu_24_04",
                    Some(usd(5))
                )
            )
            .await
            .unwrap_err()
            .violation(),
        Some(QuotaViolationCode::QuotaExceededInstanceCount)
    );
    // 7. Monthly budget ($12 limit, 2x$5=$10 used, bumping max_instances to 5 -> 3rd $5 exceeds $12!)
    q_svc
        .update_user_quotas(
            &admin_p,
            uid_a,
            UpdateUserQuotaCommand {
                max_instances: Some(Some(5)),
                ..Default::default()
            },
            "req_bump",
        )
        .await?;
    assert_eq!(
        q_svc
            .reserve(
                &mem_a_p,
                QuotaReservationRequest::create_instance(
                    uid_a,
                    acc1,
                    "d7",
                    "us-east-1",
                    "nano_3_0",
                    "ubuntu_24_04",
                    Some(usd(5))
                )
            )
            .await
            .unwrap_err()
            .violation(),
        Some(QuotaViolationCode::QuotaExceededBudget)
    );
    // 8. Daily creates (limit=3, 2 used; 3rd $1 succeeds, 4th rejected by daily_creates)
    let r3 = q_svc
        .reserve(
            &mem_a_p,
            QuotaReservationRequest::create_instance(
                uid_a,
                acc1,
                "d8a",
                "us-east-1",
                "nano_3_0",
                "ubuntu_24_04",
                Some(usd(1)),
            ),
        )
        .await?;
    q_svc.commit(&mem_a_p, r3.reservation_id).await?;
    assert_eq!(
        q_svc
            .reserve(
                &mem_a_p,
                QuotaReservationRequest::create_instance(
                    uid_a,
                    acc1,
                    "d8b",
                    "us-east-1",
                    "nano_3_0",
                    "ubuntu_24_04",
                    Some(usd(1))
                )
            )
            .await
            .unwrap_err()
            .violation(),
        Some(QuotaViolationCode::QuotaExceededDailyCreates)
    );
    // 9. Daily IP rotations (limit=1 -> 1st succeeds, 2nd rejected)
    let rip = q_svc
        .reserve(
            &mem_a_p,
            QuotaReservationRequest::rotate_ip(uid_a, Some(acc1), "ip1", 1),
        )
        .await?;
    q_svc.commit(&mem_a_p, rip.reservation_id).await?;
    assert_eq!(
        q_svc
            .reserve(
                &mem_a_p,
                QuotaReservationRequest::rotate_ip(uid_a, Some(acc1), "ip2", 1)
            )
            .await
            .unwrap_err()
            .violation(),
        Some(QuotaViolationCode::QuotaExceededIpRotation)
    );
    // 10. Max DDNS records (limit=1 -> 1st succeeds, 2nd rejected)
    let rddns = q_svc
        .reserve(
            &mem_a_p,
            QuotaReservationRequest::bind_ddns(uid_a, Some(acc1), "ddns1", 1),
        )
        .await?;
    q_svc.commit(&mem_a_p, rddns.reservation_id).await?;
    assert_eq!(
        q_svc
            .reserve(
                &mem_a_p,
                QuotaReservationRequest::bind_ddns(uid_a, Some(acc1), "ddns2", 1)
            )
            .await
            .unwrap_err()
            .violation(),
        Some(QuotaViolationCode::QuotaExceededDdns)
    );
    // 11. Monthly traffic bytes
    q_svc
        .update_user_quotas(
            &admin_p,
            uid_a,
            UpdateUserQuotaCommand {
                daily_create_limit: Some(Some(10)),
                ..Default::default()
            },
            "req_bump_dc",
        )
        .await?;
    let inst_id = env
        .seed_db_instance(
            acc1,
            "123456789012",
            user_a.user_id,
            "us-east-1",
            "q14-inst",
            "q14-inst",
        )
        .await?;
    sqlx::query(
        "INSERT INTO traffic_rollups_monthly (
            instance_id, tenant_user_id, cloud_account_id, resource_generation, billing_period_month, bytes_in, bytes_out
         ) VALUES ($1, $2, $3, 1, $4, 0, 1000001)",
    )
    .bind(inst_id)
    .bind(user_a.user_id)
    .bind(acc1.0)
    .bind(month_start)
    .execute(&env.admin_pool)
    .await?;
    assert_eq!(
        q_svc
            .reserve(
                &mem_a_p,
                QuotaReservationRequest::create_instance(
                    uid_a,
                    acc1,
                    "d11",
                    "us-east-1",
                    "nano_3_0",
                    "ubuntu_24_04",
                    Some(usd(1))
                )
            )
            .await
            .unwrap_err()
            .violation(),
        Some(QuotaViolationCode::QuotaExceededTraffic)
    );
    // 12 & 13. allow_destroy = false, allow_auto_destroy = false -> HTTP destroy rejected!
    let (st_del, _, _) = env
        .request(
            Method::DELETE,
            &format!("/api/v1/instances/{inst_id}/destroy"),
            Some(&user_a.cookie),
            Some(&user_a.csrf),
            None,
            Some("https://localhost"),
            &[(IDEMPOTENCY_KEY_HEADER.as_str(), &Uuid::new_v4().to_string())],
            None,
        )
        .await?;
    assert_eq!(st_del, StatusCode::FORBIDDEN);
    // 14. valid_until expired -> UserExpired!
    env.advance_secs(8 * 86400);
    assert_eq!(
        q_svc
            .reserve(
                &mem_a_p,
                QuotaReservationRequest::create_instance(
                    uid_a,
                    acc1,
                    "d14",
                    "us-east-1",
                    "nano_3_0",
                    "ubuntu_24_04",
                    Some(usd(1))
                )
            )
            .await
            .unwrap_err()
            .violation(),
        Some(QuotaViolationCode::UserExpired)
    );

    env.shutdown().await;
    Ok(())
}

pub async fn id03_20_concurrent_1_slot_and_unknown_retain() -> anyhow::Result<()> {
    let t0 = Utc.with_ymd_and_hms(2026, 12, 31, 12, 0, 0).unwrap();
    let env = E01Env::start_unbootstrapped(t0).await?;
    let (admin, _) = env
        .bootstrap_admin_with_totp("admin_q20", "admin_q20@e01.test", "AdminQ20Pass#2026!")
        .await?;
    let user_a = env
        .create_user_and_login(
            &admin,
            "q20_a",
            "q20_a@e01.test",
            "member",
            "Q20APass#2026!",
            vec!["*"],
        )
        .await?;
    let (acc_id, _) = env
        .add_access_key_account(
            &admin,
            "q20-aws",
            &synth_ak("E01Q200000000001"),
            &synth_sk("Q20"),
        )
        .await?;

    let uid_a = UserId(user_a.user_id);
    let admin_p = admin_principal(admin.user_id, "admin_q20");
    let mem_p = member_principal(user_a.user_id, "q20_a");
    let q_svc = Arc::new(QuotaReservationService::with_clock(
        C03Repo::new(env.pools.app.clone()),
        Arc::clone(&env.clock),
    ));

    q_svc
        .update_user_quotas(
            &admin_p,
            uid_a,
            UpdateUserQuotaCommand {
                allowed_account_ids: Some(vec![acc_id.0.to_string()]),
                allowed_regions: Some(vec!["us-east-1".to_string()]),
                allowed_bundles: Some(vec!["nano_3_0".to_string()]),
                allowed_blueprints: Some(vec!["ubuntu_24_04".to_string()]),
                max_instances: Some(Some(3)),
                daily_create_limit: Some(Some(50)),
                monthly_budget: Some(Some(usd(500))),
                max_instance_price: Some(Some(usd(10))),
                ..Default::default()
            },
            "req_q20_setup",
        )
        .await?;

    // Occupy 2 of 3 slots -> strictly 1 slot remaining!
    for i in 0..2 {
        let r = q_svc
            .reserve(
                &mem_p,
                QuotaReservationRequest::create_instance(
                    uid_a,
                    acc_id,
                    format!("pre-{i}"),
                    "us-east-1",
                    "nano_3_0",
                    "ubuntu_24_04",
                    Some(usd(5)),
                ),
            )
            .await?;
        q_svc.commit(&mem_p, r.reservation_id).await?;
    }

    // 20 concurrent reservation requests behind a Barrier (mixing valid + bad region).
    let barrier = Arc::new(Barrier::new(20));
    let mut set = JoinSet::new();
    for i in 0..20 {
        let svc = Arc::clone(&q_svc);
        let p = mem_p.clone();
        let b = Arc::clone(&barrier);
        set.spawn(async move {
            b.wait().await;
            let region = if i == 19 { "eu-west-1" } else { "us-east-1" };
            svc.reserve(
                &p,
                QuotaReservationRequest::create_instance(
                    uid_a,
                    acc_id,
                    format!("conc-{i}"),
                    region,
                    "nano_3_0",
                    "ubuntu_24_04",
                    Some(usd(5)),
                ),
            )
            .await
        });
    }
    let mut successes = 0usize;
    while let Some(res) = set.join_next().await {
        if let Ok(outcome) = res? {
            assert_eq!(outcome.status, QuotaReservationStatus::Reserved);
            successes += 1;
        }
    }
    assert_eq!(
        successes, 1,
        "20 concurrent requests with 1 slot remaining must yield at most 1 reservation"
    );

    // Batch of 2: 1 confirmed failure releases its slot, 1 unknown outcome retains its reservation!
    q_svc
        .update_user_quotas(
            &admin_p,
            uid_a,
            UpdateUserQuotaCommand {
                max_instances: Some(Some(10)),
                ..Default::default()
            },
            "req_q20_bump",
        )
        .await?;
    let batch_req = QuotaReservationRequest::for_instance_op(
        cp_domain::quotas::QuotaActionType::CreateInstance,
        uid_a,
        acc_id,
        "batch-partial-unknown",
        vec![
            QuotaReservationItem {
                region: "us-east-1".to_string(),
                bundle_id: "nano_3_0".to_string(),
                blueprint_id: "ubuntu_24_04".to_string(),
                unit_monthly_price: Some(usd(5)),
                count: 1,
            },
            QuotaReservationItem {
                region: "us-east-1".to_string(),
                bundle_id: "nano_3_0".to_string(),
                blueprint_id: "ubuntu_24_04".to_string(),
                unit_monthly_price: Some(usd(5)),
                count: 1,
            },
        ],
    );
    let batch_res = q_svc.reserve(&mem_p, batch_req).await?;
    let resolved = q_svc
        .resolve_partial(
            &mem_p,
            batch_res.reservation_id,
            PartialReservationResolution::for_instance_batch(0, 1, 1, usd(5).to_decimal()),
        )
        .await?;
    assert_eq!(resolved.status, QuotaReservationStatus::ReconcilingUnknown);
    assert_eq!(
        resolved.instances_delta, 1,
        "unknown-outcome item must retain 1 reserved slot"
    );

    let summary = q_svc.get_user_quota_summary(&mem_p, uid_a).await?.unwrap();
    assert_eq!(summary.instances.reserved, 2);

    env.shutdown().await;
    Ok(())
}

pub async fn id03_slot_lifecycle_and_utc_day_month_reset() -> anyhow::Result<()> {
    let t0 = Utc.with_ymd_and_hms(2026, 12, 31, 23, 59, 45).unwrap();
    let env = E01Env::start_unbootstrapped(t0).await?;
    let (admin, _) = env
        .bootstrap_admin_with_totp("admin_rst", "admin_rst@e01.test", "AdminRstPass#2026!")
        .await?;
    let user_a = env
        .create_user_and_login(
            &admin,
            "rst_a",
            "rst_a@e01.test",
            "member",
            "RstAPass#2026!",
            vec!["*"],
        )
        .await?;
    let (acc_id, _) = env
        .add_access_key_account(
            &admin,
            "rst-aws",
            &synth_ak("E01RST0000000001"),
            &synth_sk("RST"),
        )
        .await?;

    let uid_a = UserId(user_a.user_id);
    let admin_p = admin_principal(admin.user_id, "admin_rst");
    let mem_p = member_principal(user_a.user_id, "rst_a");
    let q_svc = QuotaReservationService::with_clock(
        C03Repo::new(env.pools.app.clone()),
        Arc::clone(&env.clock),
    );
    q_svc
        .update_user_quotas(
            &admin_p,
            uid_a,
            UpdateUserQuotaCommand {
                allowed_account_ids: Some(vec![acc_id.0.to_string()]),
                allowed_regions: Some(vec!["us-east-1".to_string()]),
                allowed_bundles: Some(vec!["nano_3_0".to_string()]),
                allowed_blueprints: Some(vec!["ubuntu_24_04".to_string()]),
                max_instances: Some(Some(2)),
                daily_create_limit: Some(Some(2)),
                monthly_traffic_bytes_limit: Some(Some(1000)),
                allow_destroy: Some(true),
                ..Default::default()
            },
            "req_rst_setup",
        )
        .await?;

    let r1 = q_svc
        .reserve(
            &mem_p,
            QuotaReservationRequest::create_instance(
                uid_a,
                acc_id,
                "c1",
                "us-east-1",
                "nano_3_0",
                "ubuntu_24_04",
                None,
            ),
        )
        .await?;
    q_svc.commit(&mem_p, r1.reservation_id).await?;
    let r2 = q_svc
        .reserve(
            &mem_p,
            QuotaReservationRequest::create_instance(
                uid_a,
                acc_id,
                "c2",
                "us-east-1",
                "nano_3_0",
                "ubuntu_24_04",
                None,
            ),
        )
        .await?;
    q_svc.commit(&mem_p, r2.reservation_id).await?;

    // Deleting 1 instance frees 1 active slot WITHOUT refunding daily_creates_used!
    q_svc.confirm_instance_deleted(&mem_p, uid_a, 1).await?;
    let sum_mid = q_svc.get_user_quota_summary(&mem_p, uid_a).await?.unwrap();
    assert_eq!(sum_mid.instances.used, 1);
    assert_eq!(
        sum_mid.daily_creates.used, 2,
        "delete must NOT refund daily create count"
    );

    // At 23:59:55 UTC: daily limit reached -> rejected!
    env.advance_secs(10);
    let err = q_svc
        .reserve(
            &mem_p,
            QuotaReservationRequest::create_instance(
                uid_a,
                acc_id,
                "c3",
                "us-east-1",
                "nano_3_0",
                "ubuntu_24_04",
                None,
            ),
        )
        .await
        .unwrap_err();
    assert_eq!(
        err.violation(),
        Some(QuotaViolationCode::QuotaExceededDailyCreates)
    );

    // Seed monthly traffic usage in Dec 2026 before midnight crossover.
    let inst_rst = env
        .seed_db_instance(
            acc_id,
            "123456789012",
            user_a.user_id,
            "us-east-1",
            "rst-cloud",
            "rst",
        )
        .await?;
    sqlx::query(
        "INSERT INTO traffic_rollups_monthly (
            instance_id, tenant_user_id, cloud_account_id, resource_generation, billing_period_month, bytes_in, bytes_out
         ) VALUES ($1, $2, $3, 1, '2026-12-01', 0, 900)",
    )
    .bind(inst_rst)
    .bind(user_a.user_id)
    .bind(acc_id.0)
    .execute(&env.admin_pool)
    .await?;

    // Advance past UTC 00:00:05 on 2027-01-01 (crosses both UTC day and UTC month boundary!)
    env.advance_secs(10);
    let sum_new = q_svc.get_user_quota_summary(&mem_p, uid_a).await?.unwrap();
    assert_eq!(
        sum_new.daily_creates.used, 0,
        "daily creates must reset at UTC midnight"
    );
    assert_eq!(
        sum_new.monthly_traffic_bytes.used, 0,
        "monthly traffic must reset at UTC month boundary"
    );

    let r3 = q_svc
        .reserve(
            &mem_p,
            QuotaReservationRequest::create_instance(
                uid_a,
                acc_id,
                "c4",
                "us-east-1",
                "nano_3_0",
                "ubuntu_24_04",
                None,
            ),
        )
        .await?;
    assert_eq!(r3.status, QuotaReservationStatus::Reserved);

    env.shutdown().await;
    Ok(())
}

pub async fn id03_currency_budget_dedup_and_committed_spend() -> anyhow::Result<()> {
    let t0 = Utc::now();
    let month_start =
        NaiveDate::from_ymd_opt(t0.date_naive().year(), t0.date_naive().month(), 1).unwrap();
    let env = E01Env::start_unbootstrapped(t0).await?;
    let (admin, _) = env
        .bootstrap_admin_with_totp("admin_cur", "admin_cur@e01.test", "AdminCurPass#2026!")
        .await?;
    let user_a = env
        .create_user_and_login(
            &admin,
            "cur_a",
            "cur_a@e01.test",
            "member",
            "CurAPass#2026!",
            vec!["*"],
        )
        .await?;
    let (acc_id, _) = env
        .add_access_key_account(
            &admin,
            "cur-aws",
            &synth_ak("E01CUR0000000001"),
            &synth_sk("CUR"),
        )
        .await?;

    let uid_a = UserId(user_a.user_id);
    let admin_p = admin_principal(admin.user_id, "admin_cur");
    let mem_p = member_principal(user_a.user_id, "cur_a");
    let q_svc = QuotaReservationService::with_clock(
        C03Repo::new(env.pools.app.clone()),
        Arc::clone(&env.clock),
    );
    q_svc
        .update_user_quotas(
            &admin_p,
            uid_a,
            UpdateUserQuotaCommand {
                allowed_account_ids: Some(vec![acc_id.0.to_string()]),
                allowed_regions: Some(vec!["us-east-1".to_string()]),
                allowed_bundles: Some(vec!["nano_3_0".to_string(), "micro_3_0".to_string()]),
                allowed_blueprints: Some(vec!["ubuntu_24_04".to_string()]),
                max_instances: Some(Some(10)),
                daily_create_limit: Some(Some(20)),
                monthly_budget: Some(Some(usd(20))),
                ..Default::default()
            },
            "req_cur_setup",
        )
        .await?;

    let r1 = q_svc
        .reserve(
            &mem_p,
            QuotaReservationRequest::create_instance(
                uid_a,
                acc_id,
                "billed-1",
                "us-east-1",
                "nano_3_0",
                "ubuntu_24_04",
                Some(usd(5)),
            ),
        )
        .await?;
    q_svc.commit(&mem_p, r1.reservation_id).await?;
    let r2 = q_svc
        .reserve(
            &mem_p,
            QuotaReservationRequest::create_instance(
                uid_a,
                acc_id,
                "unbilled-2",
                "us-east-1",
                "micro_3_0",
                "ubuntu_24_04",
                Some(usd(10)),
            ),
        )
        .await?;
    q_svc.commit(&mem_p, r2.reservation_id).await?;

    // Seed deduplicated billed ($5) + estimated ($5 on inst1, $10 on inst2) + separate EUR budget!
    let inst1 = env
        .seed_db_instance(
            acc_id,
            "123456789012",
            user_a.user_id,
            "us-east-1",
            "bill-1",
            "bill-1",
        )
        .await?;
    let inst2 = env
        .seed_db_instance(
            acc_id,
            "123456789012",
            user_a.user_id,
            "us-east-1",
            "bill-2",
            "bill-2",
        )
        .await?;
    sqlx::query(
        "INSERT INTO user_cost_allocations (
            tenant_user_id, cloud_account_id, instance_id, resource_generation,
            billing_period_month, currency, allocated_amount, is_estimated
         ) VALUES
         ($1, $2, $3, 1, $5, 'USD', 5.000000, true),
         ($1, $2, $3, 1, $5, 'USD', 5.000000, false),
         ($1, $2, $4, 1, $5, 'USD', 10.000000, true)",
    )
    .bind(user_a.user_id)
    .bind(acc_id.0)
    .bind(inst1)
    .bind(inst2)
    .bind(month_start)
    .execute(&env.admin_pool)
    .await?;

    sqlx::query(
        "INSERT INTO cost_budgets (
            scope_type, tenant_user_id, billing_period_month, currency,
            monthly_limit, incurred_amount, committed_estimate_amount
         ) VALUES ('user', $1, $2, 'EUR', 50.000000, 12.000000, 8.000000)",
    )
    .bind(user_a.user_id)
    .bind(month_start)
    .execute(&env.admin_pool)
    .await?;

    // Remaining USD budget is $20 - ($5 billed + $10 unbilled) = $5 (no double deduction!).
    let summary = q_svc.get_user_quota_summary(&mem_p, uid_a).await?.unwrap();
    assert_eq!(
        summary
            .monthly_budget_billed
            .as_ref()
            .map(Money::to_decimal),
        Some(usd(5).to_decimal())
    );
    assert_eq!(
        summary
            .monthly_budget_committed_estimate
            .as_ref()
            .map(Money::to_decimal),
        Some(usd(10).to_decimal())
    );
    assert_eq!(
        summary
            .monthly_budget_remaining
            .as_ref()
            .map(Money::to_decimal),
        Some(usd(5).to_decimal())
    );

    let eur_cur = Currency::parse("EUR").unwrap();
    let eur_sum = summary
        .currency_budgets
        .iter()
        .find(|b| b.currency == eur_cur)
        .expect("EUR summary");
    assert_eq!(eur_sum.billed_cost.to_decimal(), eur(12).to_decimal());
    assert_eq!(
        eur_sum.committed_estimated_cost.to_decimal(),
        eur(8).to_decimal()
    );
    assert_eq!(
        eur_sum.remaining_cost.as_ref().map(Money::to_decimal),
        Some(eur(30).to_decimal())
    );

    // Requesting $6 USD instance -> rejected by QuotaExceededBudget!
    let err_6 = q_svc
        .reserve(
            &mem_p,
            QuotaReservationRequest::create_instance(
                uid_a,
                acc_id,
                "over-6",
                "us-east-1",
                "micro_3_0",
                "ubuntu_24_04",
                Some(usd(6)),
            ),
        )
        .await
        .unwrap_err();
    assert_eq!(
        err_6.violation(),
        Some(QuotaViolationCode::QuotaExceededBudget)
    );

    // HTTP /api/v1/me/quotas separates delayed AWS bill vs committed estimated spend across currencies.
    let (st, _, body) = env
        .request(
            Method::GET,
            "/api/v1/me/quotas",
            Some(&user_a.cookie),
            None,
            None,
            None,
            &[],
            None,
        )
        .await?;
    assert_eq!(st, StatusCode::OK);
    let cb = body["currency_budgets"].as_array().unwrap();
    assert!(cb.len() >= 2);
    let usd_dto = cb.iter().find(|c| c["currency"] == "USD").unwrap();
    assert_ne!(usd_dto["billed_cost"], usd_dto["committed_estimated_cost"]);

    env.shutdown().await;
    Ok(())
}
