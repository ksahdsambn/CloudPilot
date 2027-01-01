use crate::harness::{synth_ak, synth_sk, E01Env};
use chrono::{Datelike, Duration as ChronoDuration, NaiveDate, Utc};
use cp_core::{
    BillingCreditItem, CostDataStatus, CostQueryRow, Currency, InstanceId, Money, UserId,
};
use cp_db::repos::d22::UserCostAllocationInput;
use cp_http::common::axum::http::{Method, StatusCode};
use cp_http::common::IDEMPOTENCY_KEY_HEADER;
use cp_sim::{BudgetsSimulatorMode, CostSimulatorMode, CreditsSimulatorMode};
use serde_json::json;
use uuid::Uuid;

fn usd_str(s: &str) -> Money {
    Money::from_decimal(s.parse().unwrap(), Currency::USD).unwrap()
}

/// `COST-01-005`: Regular user cost isolation, attribution-period split across transfer,
/// and transparent estimation basis + unallocated item disclosure without leaking account totals or credits.
pub async fn cost_user_isolation_attribution() -> anyhow::Result<()> {
    let now = Utc::now();
    let month_start =
        NaiveDate::from_ymd_opt(now.date_naive().year(), now.date_naive().month(), 1).unwrap();
    let env = E01Env::start_unbootstrapped(now).await?;
    let (admin, _) = env
        .bootstrap_admin_with_totp("admin_cost", "admin_cost@e01.test", "AdminCostPass#2026!")
        .await?;
    let user_a = env
        .create_user_and_login(
            &admin,
            "cost_a",
            "cost_a@e01.test",
            "member",
            "CostAPass#2026!",
            vec!["*"],
        )
        .await?;
    let user_b = env
        .create_user_and_login(
            &admin,
            "cost_b",
            "cost_b@e01.test",
            "member",
            "CostBPass#2026!",
            vec!["*"],
        )
        .await?;

    let raw_ak = synth_ak("E01COST000000001");
    let raw_sk = synth_sk("COST1");
    let (acc_id, _) = env
        .add_access_key_account(&admin, "cost-shared", &raw_ak, &raw_sk)
        .await?;
    env.seed_default_catalog("us-east-1").await?;
    for uid in [user_a.user_id, user_b.user_id] {
        env.grant_account_to_user(
            &admin,
            acc_id,
            uid,
            &["us-east-1"],
            true,
            &["create", "start", "stop"],
        )
        .await?;
    }

    // Seed account-wide AWS Cost Explorer bill ($99.50 total including shared network/snapshots) + $420 AWS Activate Credit.
    env.sim_aws.set_cost_mode(
        "123456789012",
        CostSimulatorMode::Available {
            rows: vec![
                CostQueryRow {
                    period_start: month_start,
                    period_end: month_start + ChronoDuration::days(1),
                    service_name: "Amazon Lightsail".to_string(),
                    amount: Some(usd_str("65.00")),
                    status: CostDataStatus::Available,
                },
                CostQueryRow {
                    period_start: month_start,
                    period_end: month_start + ChronoDuration::days(1),
                    service_name: "Amazon Lightsail Shared Snapshots & Data Transfer".to_string(),
                    amount: Some(usd_str("34.50")),
                    status: CostDataStatus::Available,
                },
            ],
            forecast: Some(usd_str("140.00")),
        },
    );
    env.sim_aws.set_credits_mode(
        "123456789012",
        CreditsSimulatorMode::Available(vec![BillingCreditItem {
            credit_source_id: "cred-secret-activate".to_string(),
            credit_name: "OrgSecretCredits-420".to_string(),
            balance_type: "credit".to_string(),
            remaining_amount: Some(usd_str("420.00")),
            payer_account_id: cp_core::AwsAccountId("999900001111".to_string()),
            expires_at: Some(now + ChronoDuration::days(30)),
        }]),
    );
    env.sim_aws
        .set_budgets_mode("123456789012", BudgetsSimulatorMode::Empty);

    // Trigger admin cost refresh.
    let (st_ref, _, ref_body) = env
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
    assert!(
        st_ref == StatusCode::ACCEPTED || st_ref == StatusCode::OK,
        "ref={ref_body}"
    );

    // Seed instances for A (transferred at mid-month -> generation 1 for A, generation 2 for B) and B's own instance.
    let inst_transferred = env
        .seed_db_instance(
            acc_id,
            "123456789012",
            user_b.user_id,
            "us-east-1",
            "tr-cost-inst",
            "tr-cost-inst",
        )
        .await?;
    sqlx::query("UPDATE instances SET resource_generation = 2 WHERE id = $1")
        .bind(inst_transferred)
        .execute(&env.admin_pool)
        .await?;
    let inst_b = env
        .seed_db_instance(
            acc_id,
            "123456789012",
            user_b.user_id,
            "us-east-1",
            "b-cost-inst",
            "b-cost-inst",
        )
        .await?;

    // Record attribution-period cost allocations:
    // User A gets $2.50 (gen=1 pre-transfer period, estimated by attributed hours/bundle ratio) with transparent unallocated note.
    // User B gets $52.50 (post-transfer + B's instance).
    let d22_repo = &env.services().d22_services.repo;
    d22_repo
        .replace_user_cost_allocations(
            None,
            &[
                UserCostAllocationInput {
                    tenant_user_id: UserId(user_a.user_id),
                    cloud_account_id: acc_id,
                    instance_id: Some(InstanceId(inst_transferred)),
                    resource_generation: Some(1),
                    billing_period_month: month_start,
                    allocated_amount: Some(usd_str("2.50")),
                    currency: Currency::USD,
                    is_estimated: true,
                    estimation_basis: "attributed_hours_and_bundle_ratio".to_string(),
                    unallocated_note: "Shared snapshot & data transfer overage ($34.50) not individually attributable; excluded from member total.".to_string(),
                },
                UserCostAllocationInput {
                    tenant_user_id: UserId(user_b.user_id),
                    cloud_account_id: acc_id,
                    instance_id: Some(InstanceId(inst_b)),
                    resource_generation: Some(1),
                    billing_period_month: month_start,
                    allocated_amount: Some(usd_str("52.50")),
                    currency: Currency::USD,
                    is_estimated: true,
                    estimation_basis: "attributed_hours_and_bundle_ratio".to_string(),
                    unallocated_note: "Shared snapshot & data transfer overage excluded.".to_string(),
                },
            ],
        )
        .await?;

    // Create personal budget for User A ($10) and User B ($80 secret name).
    let (st_ba, _, _) = env
        .request(
            Method::POST,
            "/api/v1/cost/budgets",
            Some(&user_a.cookie),
            Some(&user_a.csrf),
            None,
            Some("https://localhost"),
            &[(IDEMPOTENCY_KEY_HEADER.as_str(), &Uuid::new_v4().to_string())],
            Some(json!({
                "name": "user-a-personal-budget",
                "scope_type": "user",
                "limit_amount": {"amount_minor": 1000, "scale": 2, "currency": "USD"},
                "alert_percentages": [80],
                "pause_create_on_exceeded": false
            })),
        )
        .await?;
    assert_eq!(st_ba, StatusCode::CREATED);

    let (st_bb, _, _) = env
        .request(
            Method::POST,
            "/api/v1/cost/budgets",
            Some(&user_b.cookie),
            Some(&user_b.csrf),
            None,
            Some("https://localhost"),
            &[(IDEMPOTENCY_KEY_HEADER.as_str(), &Uuid::new_v4().to_string())],
            Some(json!({
                "name": "user-b-secret-budget",
                "scope_type": "user",
                "limit_amount": {"amount_minor": 8000, "scale": 2, "currency": "USD"},
                "alert_percentages": [80],
                "pause_create_on_exceeded": false
            })),
        )
        .await?;
    assert_eq!(st_bb, StatusCode::CREATED);

    // 1. User A queries /cost/summary, /cost/credits, /cost/budgets:
    let (st_sa, _, sum_a) = env
        .request(
            Method::GET,
            "/api/v1/cost/summary",
            Some(&user_a.cookie),
            None,
            None,
            None,
            &[],
            None,
        )
        .await?;
    assert_eq!(st_sa, StatusCode::OK, "sum_a={sum_a}");
    let sum_a_txt = sum_a.to_string();
    // Zero leakage of account-wide bill ($99.50 / $65.00), User B spend ($52.50), or admin keys!
    assert!(
        !sum_a_txt.contains("99.5") && !sum_a_txt.contains("65.0") && !sum_a_txt.contains("52.5")
    );
    assert!(!sum_a_txt.contains(&raw_ak) && !sum_a_txt.contains(&raw_sk));
    let cur_a = &sum_a["currency_summaries"][0];
    let spend_a: Money = serde_json::from_value(cur_a["current_month_spend"].clone())?;
    assert_eq!(spend_a.to_decimal(), usd_str("2.50").to_decimal());
    assert!(cur_a["unallocated_spend"].is_null());
    let scope_note = cur_a["scope_note"].as_str().unwrap();
    assert!(scope_note.contains("attributed_hours_and_bundle_ratio"));
    assert!(scope_note.contains("Shared snapshot & data transfer overage"));

    // User A cannot see account-wide credits ($420)!
    let (st_ca, _, cred_a) = env
        .request(
            Method::GET,
            "/api/v1/cost/credits",
            Some(&user_a.cookie),
            None,
            None,
            None,
            &[],
            None,
        )
        .await?;
    assert_eq!(st_ca, StatusCode::OK);
    assert_eq!(cred_a["availability"], "permission_denied");
    assert!(cred_a["credits"].as_array().unwrap().is_empty());
    assert!(!cred_a.to_string().contains("OrgSecretCredits-420"));

    // User A only sees own budget, not B's!
    let (st_la, _, bud_a) = env
        .request(
            Method::GET,
            "/api/v1/cost/budgets",
            Some(&user_a.cookie),
            None,
            None,
            None,
            &[],
            None,
        )
        .await?;
    assert_eq!(st_la, StatusCode::OK);
    let b_items = bud_a["items"].as_array().unwrap();
    assert_eq!(b_items.len(), 1);
    assert_eq!(b_items[0]["name"], "user-a-personal-budget");
    assert!(!bud_a.to_string().contains("user-b-secret-budget"));

    // 2. Contrast with SuperAdmin view: sees account-wide totals, unallocated remainder, and credits!
    let (st_sad, _, sum_adm) = env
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
    assert_eq!(st_sad, StatusCode::OK, "sum_adm={sum_adm}");
    let spend_adm: Money =
        serde_json::from_value(sum_adm["currency_summaries"][0]["current_month_spend"].clone())?;
    assert_eq!(spend_adm.to_decimal(), usd_str("99.50").to_decimal());
    assert!(!sum_adm["currency_summaries"][0]["unallocated_spend"].is_null());

    let (st_cad, _, cred_adm) = env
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
    assert_eq!(st_cad, StatusCode::OK);
    assert_eq!(cred_adm["availability"], "available");
    assert!(cred_adm.to_string().contains("OrgSecretCredits-420"));

    env.shutdown().await;
    Ok(())
}
