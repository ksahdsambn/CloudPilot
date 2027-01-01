//! Stage D task D22 (`COST-01`, `COST-02`) real PostgreSQL 17 + `SimAwsSuite` integration test suite.

mod harness;

use chrono::{Datelike, Duration as ChronoDuration, NaiveDate, Utc};
use cp_core::{
    AuthIdentityType, AwsBudgetItem, BillingCreditItem, CostDataStatus, CostQueryRow, CostRepo,
    Currency, Role,
};
use cp_db::db::DbPools;
use cp_db::repos::d22::{D22Repo, UserCostAllocationInput};
use cp_http::common::{with_request_id_layer, AppState, AuthAuthenticator, IDEMPOTENCY_KEY_HEADER};
use cp_http::routes::build_router;
use cp_http::routes::c12::C12CommandDeps;
use cp_http::routes::d22::{D22HttpServices, StaticCostClientsResolver};
use cp_jobs::commands::PgCommandBus;
use cp_providers::cost::{
    can_execute_cost_based_destruction, deduplicate_credits, evaluate_credit_alerts,
    money_from_decimal_str, money_to_decimal_string, subtract_spend_from_credits,
    threshold_reached, utilization_bps, CostClientBundle,
};
use cp_sim::{
    BudgetsSimulatorMode, CostSimulatorMode, CreditsSimulatorMode, SimAwsSuite, SimClock,
};
use harness::{
    make_principal, seed_cost_fixture, send_http, spawn_router, EphemeralPg, TestAuthenticator,
};
use serde_json::json;
use std::sync::Arc;

#[test]
fn d22_micro_usd_exactness_and_credits_fefo_expiry() {
    let a = money_from_decimal_str("0.10", Currency::USD).unwrap();
    let b = money_from_decimal_str("0.20", Currency::USD).unwrap();
    let sum = a.checked_add(&b).unwrap();
    assert_eq!(sum.amount_minor, 300_000);
    assert_eq!(money_to_decimal_string(&sum), "0.300000");

    let limit = money_from_decimal_str("10.00", Currency::USD).unwrap();
    let just_under = money_from_decimal_str("7.999999", Currency::USD).unwrap();
    let exact_80 = money_from_decimal_str("8.000000", Currency::USD).unwrap();
    assert!(!threshold_reached(&just_under, &limit, 80).unwrap());
    assert!(threshold_reached(&exact_80, &limit, 80).unwrap());
    assert_eq!(utilization_bps(&exact_80, &limit).unwrap(), 8000);

    let now = Utc::now();
    let payer = cp_core::AwsAccountId("999988887777".to_string());
    let deduped = deduplicate_credits(&[
        BillingCreditItem {
            credit_source_id: "c-shared".to_string(),
            credit_name: "Consolidated Promo".to_string(),
            balance_type: "credit".to_string(),
            remaining_amount: Some(money_from_decimal_str("12.50", Currency::USD).unwrap()),
            payer_account_id: payer.clone(),
            expires_at: Some(now + ChronoDuration::days(7)),
        },
        BillingCreditItem {
            credit_source_id: "c-shared".to_string(),
            credit_name: "Consolidated Promo".to_string(),
            balance_type: "credit".to_string(),
            remaining_amount: Some(money_from_decimal_str("12.50", Currency::USD).unwrap()),
            payer_account_id: payer.clone(),
            expires_at: Some(now + ChronoDuration::days(7)),
        },
    ]);
    assert_eq!(deduped.len(), 1);

    let acc = cp_core::AccountId::new_v4();
    let mut balances = vec![
        cp_core::CreditBalanceEntity {
            cloud_account_id: acc,
            payer_account_id: payer.clone(),
            credit_source_id: "c-expired".to_string(),
            credit_name: "Expired".to_string(),
            balance_type: "credit".to_string(),
            remaining_amount: Some(money_from_decimal_str("50.00", Currency::USD).unwrap()),
            is_shared: true,
            expires_at: Some(now - ChronoDuration::days(1)),
            data_status: CostDataStatus::Available,
            fetched_at: now,
        },
        cp_core::CreditBalanceEntity {
            cloud_account_id: acc,
            payer_account_id: payer,
            credit_source_id: "c-active".to_string(),
            credit_name: "Active".to_string(),
            balance_type: "credit".to_string(),
            remaining_amount: Some(money_from_decimal_str("4.00", Currency::USD).unwrap()),
            is_shared: true,
            expires_at: Some(now + ChronoDuration::days(5)),
            data_status: CostDataStatus::Available,
            fetched_at: now,
        },
    ];

    let spend = money_from_decimal_str("6.50", Currency::USD).unwrap();
    let sub = subtract_spend_from_credits(&spend, &mut balances, now).unwrap();
    assert_eq!(sub.covered_by_credits.amount_minor, 4_000_000);
    assert_eq!(sub.net_cash_owed.amount_minor, 2_500_000);
    assert_eq!(sub.depleted_credit_ids, vec!["c-active".to_string()]);
    assert_eq!(
        balances[0].remaining_amount.unwrap().amount_minor,
        50_000_000
    );

    let low_thresh = money_from_decimal_str("5.00", Currency::USD).unwrap();
    let alerts = evaluate_credit_alerts(&balances, now, 14, Some(&low_thresh));
    assert!(alerts.iter().any(|a| a.credit_source_id == "c-expired"));
    assert!(alerts.iter().any(|a| a.credit_source_id == "c-active"));
    assert!(!can_execute_cost_based_destruction(
        CostDataStatus::Unavailable
    ));
}

#[tokio::test]
async fn d22_sim_aws_sync_dedup_credits_fallback_and_refresh_rate_limit() -> anyhow::Result<()> {
    let pg = EphemeralPg::start().await?;
    let admin_pool = pg.connect_admin_and_migrate().await?;
    let seed = seed_cost_fixture(&admin_pool).await?;
    let pools = DbPools::connect_and_verify(&pg.pools_config()?).await?;

    let now = Utc::now();
    let clock = Arc::new(SimClock::new(now));
    let sim = Arc::new(SimAwsSuite::new(now));

    let cur_month_start =
        NaiveDate::from_ymd_opt(now.date_naive().year(), now.date_naive().month(), 1).unwrap();
    let day1 = cur_month_start;

    // acc_1: Available Cost Explorer + Shared Credit + AWS Budget
    sim.set_cost_mode(
        &seed.aws_acc_1.0,
        CostSimulatorMode::Available {
            rows: vec![
                CostQueryRow {
                    period_start: day1,
                    period_end: day1 + ChronoDuration::days(1),
                    service_name: "Amazon Lightsail".to_string(),
                    amount: Some(money_from_decimal_str("5.00", Currency::USD)?),
                    status: CostDataStatus::Available,
                },
                CostQueryRow {
                    period_start: day1,
                    period_end: day1 + ChronoDuration::days(1),
                    service_name: "Amazon Route 53".to_string(),
                    amount: Some(money_from_decimal_str("1.50", Currency::USD)?),
                    status: CostDataStatus::Available,
                },
            ],
            forecast: Some(money_from_decimal_str("18.25", Currency::USD)?),
        },
    );
    sim.set_credits_mode(
        &seed.aws_acc_1.0,
        CreditsSimulatorMode::Available(vec![BillingCreditItem {
            credit_source_id: "cred-consolidated-1".to_string(),
            credit_name: "AWS Activate $100".to_string(),
            balance_type: "credit".to_string(),
            remaining_amount: Some(money_from_decimal_str("42.00", Currency::USD)?),
            payer_account_id: seed.payer_aws_id.clone(),
            expires_at: Some(now + ChronoDuration::days(10)),
        }]),
    );
    sim.set_budgets_mode(
        &seed.aws_acc_1.0,
        BudgetsSimulatorMode::Available(vec![AwsBudgetItem {
            budget_name: "AWS-Lightsail-Cap".to_string(),
            limit_amount: Some(money_from_decimal_str("50.00", Currency::USD)?),
            actual_spend: Some(money_from_decimal_str("6.50", Currency::USD)?),
            forecasted_spend: Some(money_from_decimal_str("18.25", Currency::USD)?),
        }]),
    );

    // acc_2: PermissionDenied on CE, same consolidated credit duplicated by payer, Empty budgets -> Lightsail fallback $7.00
    sim.set_cost_mode(&seed.aws_acc_2.0, CostSimulatorMode::PermissionDenied);
    sim.set_credits_mode(
        &seed.aws_acc_2.0,
        CreditsSimulatorMode::Available(vec![BillingCreditItem {
            credit_source_id: "cred-consolidated-1".to_string(),
            credit_name: "AWS Activate $100".to_string(),
            balance_type: "credit".to_string(),
            remaining_amount: Some(money_from_decimal_str("42.00", Currency::USD)?),
            payer_account_id: seed.payer_aws_id.clone(),
            expires_at: Some(now + ChronoDuration::days(10)),
        }]),
    );
    sim.set_budgets_mode(&seed.aws_acc_2.0, BudgetsSimulatorMode::Empty);

    let repo = D22Repo::with_pools(
        pools.app.clone(),
        pools.scanner.clone(),
        pools.system.clone(),
    );
    let d22_svc = Arc::new(
        D22HttpServices::new(repo.clone())
            .with_clock(clock.clone())
            .with_clients_resolver(Arc::new(StaticCostClientsResolver::new(
                CostClientBundle::from_shared(sim.clone()),
            )))
            .with_refresh_cooldown_secs(300),
    );
    let bus = Arc::new(PgCommandBus::from_pools(&pools));
    let c12_deps = C12CommandDeps::new(bus);

    let admin_p = make_principal(
        seed.admin_id,
        "admin_d22",
        Role::SuperAdmin,
        AuthIdentityType::ApiToken,
        vec!["*".into()],
        Some(seed.admin_tok_id),
    );
    let auth: Arc<dyn AuthAuthenticator> =
        Arc::new(TestAuthenticator::default().with_token("tok-admin", admin_p.clone()));
    let router = with_request_id_layer(
        build_router(AppState::default().with_authenticator(auth))
            .layer(cp_http::common::axum::Extension(d22_svc))
            .layer(cp_http::common::axum::Extension(c12_deps)),
    );
    let addr = spawn_router(router).await?;

    // 1. Trigger manual refresh with Idempotency-Key
    let (st, _hdrs, body) = send_http(
        addr,
        "POST",
        "/api/v1/cost/refresh",
        &[
            ("Authorization", "Bearer tok-admin"),
            (IDEMPOTENCY_KEY_HEADER.as_str(), "refresh-key-1"),
        ],
        Some(&json!({})),
    )
    .await?;
    assert_eq!(st, 202, "body={body}");
    assert_eq!(body["status"], "succeeded");

    // 2. Replay same Idempotency-Key -> 202 with X-Idempotency-Replayed: true (bypasses cooldown!)
    let (st_rep, hdrs_rep, _) = send_http(
        addr,
        "POST",
        "/api/v1/cost/refresh",
        &[
            ("Authorization", "Bearer tok-admin"),
            (IDEMPOTENCY_KEY_HEADER.as_str(), "refresh-key-1"),
        ],
        Some(&json!({})),
    )
    .await?;
    assert_eq!(st_rep, 202);
    assert_eq!(
        hdrs_rep.get("x-idempotency-replayed").map(String::as_str),
        Some("true")
    );

    // 3. New Idempotency-Key inside cooldown -> 429 TooManyRequests with Retry-After
    let (st_rl, hdrs_rl, _) = send_http(
        addr,
        "POST",
        "/api/v1/cost/refresh",
        &[
            ("Authorization", "Bearer tok-admin"),
            (IDEMPOTENCY_KEY_HEADER.as_str(), "refresh-key-2"),
        ],
        Some(&json!({})),
    )
    .await?;
    assert_eq!(st_rl, 429);
    assert!(hdrs_rl.contains_key("retry-after"));

    // 4. Verify acc_1 CostSummaryResponse has CE spend + forecast + daily trend
    let (st_sum1, _, sum1) = send_http(
        addr,
        "GET",
        &format!("/api/v1/cost/summary?account_id={}", seed.acc_1_id.0),
        &[("Authorization", "Bearer tok-admin")],
        None,
    )
    .await?;
    assert_eq!(st_sum1, 200, "sum1={sum1}");
    assert_eq!(sum1["availability"], "available");
    assert_eq!(
        sum1["currency_summaries"][0]["current_month_spend"]["amount_minor"],
        6_500_000
    );
    assert_eq!(
        sum1["currency_summaries"][0]["forecast_spend"]["amount_minor"],
        18_250_000
    );
    assert!(!sum1["daily_trend"].as_array().unwrap().is_empty());

    // 5. Verify acc_2 preserves PermissionDenied (never zero-filled as available!) while Lightsail fallback is recorded
    let (st_sum2, _, sum2) = send_http(
        addr,
        "GET",
        &format!("/api/v1/cost/summary?account_id={}", seed.acc_2_id.0),
        &[("Authorization", "Bearer tok-admin")],
        None,
    )
    .await?;
    assert_eq!(st_sum2, 200, "sum2={sum2}");
    assert_eq!(sum2["availability"], "permission_denied");
    assert_eq!(
        sum2["currency_summaries"][0]["lightsail_spend"]["amount_minor"],
        7_000_000
    );

    // 6. Verify Credits deduplicated across acc_1 and acc_2 (same payer_account_id) -> 1 credit item!
    let (st_cred, _, cred_body) = send_http(
        addr,
        "GET",
        "/api/v1/cost/credits",
        &[("Authorization", "Bearer tok-admin")],
        None,
    )
    .await?;
    assert_eq!(st_cred, 200, "cred={cred_body}");
    assert_eq!(cred_body["availability"], "available");
    assert_eq!(cred_body["credits"].as_array().unwrap().len(), 1);
    assert_eq!(
        cred_body["credits"][0]["remaining_amount"]["amount_minor"],
        42_000_000
    );

    // 7. Verify expiring credit alert was enqueued once into notification_outbox
    let outbox_cnt: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM notification_outbox WHERE event_type = 'cost.credit_expiring'",
    )
    .fetch_one(&admin_pool)
    .await?;
    assert_eq!(outbox_cnt, 1);

    // 8. Verify AWS Budget appears in admin listBudgets
    let (st_b, _, b_body) = send_http(
        addr,
        "GET",
        "/api/v1/cost/budgets",
        &[("Authorization", "Bearer tok-admin")],
        None,
    )
    .await?;
    assert_eq!(st_b, 200);
    assert!(b_body["items"]
        .as_array()
        .unwrap()
        .iter()
        .any(|b| b["name"] == "AWS-Lightsail-Cap" && b["source"] == "aws_budgets"));

    pools.close().await;
    admin_pool.close().await;
    pg.cleanup().await;
    Ok(())
}

#[tokio::test]
async fn d22_budget_threshold_alerts_deduped_and_pause_create() -> anyhow::Result<()> {
    let pg = EphemeralPg::start().await?;
    let admin_pool = pg.connect_admin_and_migrate().await?;
    let seed = seed_cost_fixture(&admin_pool).await?;
    let pools = DbPools::connect_and_verify(&pg.pools_config()?).await?;

    let now = Utc::now();
    let month_start =
        NaiveDate::from_ymd_opt(now.date_naive().year(), now.date_naive().month(), 1).unwrap();
    let clock = Arc::new(SimClock::new(now));
    let sim = Arc::new(SimAwsSuite::new(now));

    let repo = D22Repo::with_pools(
        pools.app.clone(),
        pools.scanner.clone(),
        pools.system.clone(),
    );
    // Seed Alice's allocation at $8.50 (85% of $10.00 limit)
    repo.replace_user_cost_allocations(
        None,
        &[UserCostAllocationInput {
            tenant_user_id: seed.alice_id,
            cloud_account_id: seed.acc_1_id,
            instance_id: Some(seed.alice_instance_id),
            resource_generation: Some(1),
            billing_period_month: month_start,
            allocated_amount: Some(money_from_decimal_str("8.50", Currency::USD)?),
            currency: Currency::USD,
            is_estimated: true,
            estimation_basis: "lightsail_bundle".to_string(),
            unallocated_note: String::new(),
        }],
    )
    .await?;

    let d22_svc = Arc::new(
        D22HttpServices::new(repo.clone())
            .with_clock(clock.clone())
            .with_clients_resolver(Arc::new(StaticCostClientsResolver::new(
                CostClientBundle::from_shared(sim.clone()),
            )))
            .with_refresh_cooldown_secs(0),
    );
    let bus = Arc::new(PgCommandBus::from_pools(&pools));
    let c12_deps = C12CommandDeps::new(bus);

    let admin_p = make_principal(
        seed.admin_id,
        "admin_d22",
        Role::SuperAdmin,
        AuthIdentityType::ApiToken,
        vec!["*".into()],
        Some(seed.admin_tok_id),
    );
    let alice_p = make_principal(
        seed.alice_id,
        "alice_d22",
        Role::Member,
        AuthIdentityType::ApiToken,
        vec!["*".into()],
        Some(seed.alice_tok_id),
    );
    let auth: Arc<dyn AuthAuthenticator> = Arc::new(
        TestAuthenticator::default()
            .with_token("tok-admin", admin_p.clone())
            .with_token("tok-alice", alice_p.clone()),
    );
    let router = with_request_id_layer(
        build_router(AppState::default().with_authenticator(auth))
            .layer(cp_http::common::axum::Extension(d22_svc))
            .layer(cp_http::common::axum::Extension(c12_deps)),
    );
    let addr = spawn_router(router).await?;

    // Alice creates her own budget ($10.00 limit, alert at [50, 80, 100], pause_create_on_exceeded = true)
    let (st, _, created) = send_http(
        addr,
        "POST",
        "/api/v1/cost/budgets",
        &[
            ("Authorization", "Bearer tok-alice"),
            (IDEMPOTENCY_KEY_HEADER.as_str(), "create-alice-budget"),
        ],
        Some(&json!({
            "name": "Alice Monthly Cap",
            "scope_type": "user",
            "scope_id": seed.alice_id.0,
            "limit_amount": { "amount_minor": 10000000, "scale": 6, "currency": "USD" },
            "alert_percentages": [50, 80, 100],
            "pause_create_on_exceeded": true
        })),
    )
    .await?;
    assert_eq!(st, 201, "created={created}");
    let budget_id = created["id"].as_str().unwrap().to_string();

    // Since Alice already has $8.50 committed estimate, 50% and 80% alerts fire immediately (once each)!
    let outbox_cnt1: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM notification_outbox WHERE event_type = 'cost.budget_threshold'",
    )
    .fetch_one(&admin_pool)
    .await?;
    assert_eq!(outbox_cnt1, 2);

    // Not yet >= 100%, so create is NOT paused
    assert!(repo
        .is_create_paused_by_budget(&alice_p, now)
        .await?
        .is_none());

    // Trigger refresh TWICE more -> alerts MUST NOT duplicate!
    for idx in 0..2 {
        let (st_r, _, _) = send_http(
            addr,
            "POST",
            "/api/v1/cost/refresh",
            &[
                ("Authorization", "Bearer tok-admin"),
                (
                    IDEMPOTENCY_KEY_HEADER.as_str(),
                    &format!("refresh-dedupe-{idx}"),
                ),
            ],
            Some(&json!({})),
        )
        .await?;
        assert_eq!(st_r, 202);
    }

    let outbox_cnt2: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM notification_outbox WHERE event_type = 'cost.budget_threshold'",
    )
    .fetch_one(&admin_pool)
    .await?;
    assert_eq!(
        outbox_cnt2, 2,
        "duplicate threshold alerts must be suppressed"
    );

    // Push Alice's spend to $10.50 -> 100% threshold triggers once + pause_create activates!
    repo.replace_user_cost_allocations(
        None,
        &[UserCostAllocationInput {
            tenant_user_id: seed.alice_id,
            cloud_account_id: seed.acc_1_id,
            instance_id: Some(seed.alice_instance_id),
            resource_generation: Some(1),
            billing_period_month: month_start,
            allocated_amount: Some(money_from_decimal_str("10.50", Currency::USD)?),
            currency: Currency::USD,
            is_estimated: true,
            estimation_basis: "lightsail_bundle".to_string(),
            unallocated_note: String::new(),
        }],
    )
    .await?;

    let (st_r3, _, _) = send_http(
        addr,
        "POST",
        "/api/v1/cost/refresh",
        &[
            ("Authorization", "Bearer tok-admin"),
            (IDEMPOTENCY_KEY_HEADER.as_str(), "refresh-exceeded-1"),
        ],
        Some(&json!({})),
    )
    .await?;
    assert_eq!(st_r3, 202);

    let outbox_cnt3: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM notification_outbox
         WHERE event_type = 'cost.budget_threshold' AND tenant_user_id = $1",
    )
    .bind(seed.alice_id.0)
    .fetch_one(&admin_pool)
    .await?;
    assert_eq!(outbox_cnt3, 3);
    let audit_alert_cnt: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM audit_logs
         WHERE action = 'cost.alert.triggered' AND policy_id = $1::uuid",
    )
    .bind(&budget_id)
    .fetch_one(&admin_pool)
    .await?;
    assert_eq!(audit_alert_cnt, 3);
    assert!(repo
        .is_create_paused_by_budget(&alice_p, now)
        .await?
        .is_some());

    // Verify GET /cost/budgets/{id} preserves name & alert_percentages
    let (st_g, _, got) = send_http(
        addr,
        "GET",
        &format!("/api/v1/cost/budgets/{budget_id}"),
        &[("Authorization", "Bearer tok-alice")],
        None,
    )
    .await?;
    assert_eq!(st_g, 200);
    assert_eq!(got["name"], "Alice Monthly Cap");
    assert_eq!(got["alert_percentages"], json!([50, 80, 100]));

    pools.close().await;
    admin_pool.close().await;
    pg.cleanup().await;
    Ok(())
}

#[tokio::test]
async fn d22_forced_rls_isolation_and_rbac_matrix() -> anyhow::Result<()> {
    let pg = EphemeralPg::start().await?;
    let admin_pool = pg.connect_admin_and_migrate().await?;
    let seed = seed_cost_fixture(&admin_pool).await?;
    let pools = DbPools::connect_and_verify(&pg.pools_config()?).await?;

    let now = Utc::now();
    let clock = Arc::new(SimClock::new(now));
    let sim = Arc::new(SimAwsSuite::new(now));
    sim.set_cost_mode(
        &seed.aws_acc_1.0,
        CostSimulatorMode::Available {
            rows: vec![CostQueryRow {
                period_start: NaiveDate::from_ymd_opt(
                    now.date_naive().year(),
                    now.date_naive().month(),
                    1,
                )
                .unwrap(),
                period_end: NaiveDate::from_ymd_opt(
                    now.date_naive().year(),
                    now.date_naive().month(),
                    1,
                )
                .unwrap()
                    + ChronoDuration::days(1),
                service_name: "Amazon Lightsail".to_string(),
                amount: Some(money_from_decimal_str("25.00", Currency::USD)?),
                status: CostDataStatus::Available,
            }],
            forecast: Some(money_from_decimal_str("30.00", Currency::USD)?),
        },
    );
    sim.set_credits_mode(
        &seed.aws_acc_1.0,
        CreditsSimulatorMode::Available(vec![BillingCreditItem {
            credit_source_id: "cred-secret".to_string(),
            credit_name: "Admin Private Credit".to_string(),
            balance_type: "credit".to_string(),
            remaining_amount: Some(money_from_decimal_str("100.00", Currency::USD)?),
            payer_account_id: seed.payer_aws_id.clone(),
            expires_at: None,
        }]),
    );

    let repo = D22Repo::with_pools(
        pools.app.clone(),
        pools.scanner.clone(),
        pools.system.clone(),
    );
    let d22_svc = Arc::new(
        D22HttpServices::new(repo.clone())
            .with_clock(clock.clone())
            .with_clients_resolver(Arc::new(StaticCostClientsResolver::new(
                CostClientBundle::from_shared(sim.clone()),
            )))
            .with_refresh_cooldown_secs(0),
    );
    let bus = Arc::new(PgCommandBus::from_pools(&pools));
    let c12_deps = C12CommandDeps::new(bus);

    let admin_p = make_principal(
        seed.admin_id,
        "admin_d22",
        Role::SuperAdmin,
        AuthIdentityType::ApiToken,
        vec!["*".into()],
        Some(seed.admin_tok_id),
    );
    let alice_p = make_principal(
        seed.alice_id,
        "alice_d22",
        Role::Member,
        AuthIdentityType::ApiToken,
        vec!["*".into()],
        Some(seed.alice_tok_id),
    );
    let bob_p = make_principal(
        seed.bob_id,
        "bob_d22",
        Role::Member,
        AuthIdentityType::ApiToken,
        vec!["*".into()],
        Some(seed.bob_tok_id),
    );
    let viewer_p = make_principal(
        seed.viewer_id,
        "viewer_d22",
        Role::Readonly,
        AuthIdentityType::ApiToken,
        vec!["*".into()],
        Some(seed.viewer_tok_id),
    );
    let alice_ro_tok = make_principal(
        seed.alice_id,
        "alice_d22",
        Role::Member,
        AuthIdentityType::ApiToken,
        vec!["cost:read".into()],
        Some(seed.alice_ro_tok_id),
    );

    let auth: Arc<dyn AuthAuthenticator> = Arc::new(
        TestAuthenticator::default()
            .with_token("tok-admin", admin_p.clone())
            .with_token("tok-alice", alice_p.clone())
            .with_token("tok-bob", bob_p.clone())
            .with_token("tok-viewer", viewer_p.clone())
            .with_token("tok-alice-ro", alice_ro_tok),
    );
    let router = with_request_id_layer(
        build_router(AppState::default().with_authenticator(auth))
            .layer(cp_http::common::axum::Extension(d22_svc))
            .layer(cp_http::common::axum::Extension(c12_deps)),
    );
    let addr = spawn_router(router).await?;

    // Admin refreshes cost & credits
    let (st_r, _, _) = send_http(
        addr,
        "POST",
        "/api/v1/cost/refresh",
        &[("Authorization", "Bearer tok-admin")],
        Some(&json!({})),
    )
    .await?;
    assert_eq!(st_r, 202);

    // 1. Direct CostRepo Forced RLS: member sees 0 raw cost_snapshots and 0 raw credit_balances
    assert!(repo
        .list_cost_snapshots(&alice_p, seed.acc_1_id)
        .await?
        .is_empty());
    assert!(repo.list_credits(&alice_p, seed.acc_1_id).await?.is_empty());
    assert!(!repo
        .list_cost_snapshots(&admin_p, seed.acc_1_id)
        .await?
        .is_empty());
    assert!(!repo.list_credits(&admin_p, seed.acc_1_id).await?.is_empty());

    // 2. Member summary: Alice sees ONLY her $5.00 attributed instance, NOT admin's $25.00 or Bob's $7.00
    let (st_asum, _, asum) = send_http(
        addr,
        "GET",
        "/api/v1/cost/summary",
        &[("Authorization", "Bearer tok-alice")],
        None,
    )
    .await?;
    assert_eq!(st_asum, 200);
    assert_eq!(
        asum["currency_summaries"][0]["current_month_spend"]["amount_minor"],
        5_000_000
    );
    assert_eq!(
        asum["currency_summaries"][0]["lightsail_spend"]["amount_minor"],
        5_000_000
    );

    // Alice querying ungranted acc_2 returns empty (no leakage)
    let (st_a2, _, a2sum) = send_http(
        addr,
        "GET",
        &format!("/api/v1/cost/summary?account_id={}", seed.acc_2_id.0),
        &[("Authorization", "Bearer tok-alice")],
        None,
    )
    .await?;
    assert_eq!(st_a2, 200);
    assert!(a2sum["currency_summaries"].as_array().unwrap().is_empty());

    // 3. Member credits: masked PermissionDenied with zero private credit leakage
    let (st_ac, _, ac) = send_http(
        addr,
        "GET",
        "/api/v1/cost/credits",
        &[("Authorization", "Bearer tok-alice")],
        None,
    )
    .await?;
    assert_eq!(st_ac, 200);
    assert_eq!(ac["availability"], "permission_denied");
    assert!(ac["credits"].as_array().unwrap().is_empty());

    // 4. Member cannot trigger /cost/refresh or create global/account/other-user budgets
    let (st_mref, _, _) = send_http(
        addr,
        "POST",
        "/api/v1/cost/refresh",
        &[("Authorization", "Bearer tok-alice")],
        Some(&json!({})),
    )
    .await?;
    assert_eq!(st_mref, 403);

    for bad_body in [
        json!({
            "name": "Bad Global",
            "scope_type": "global",
            "limit_amount": { "amount_minor": 1000000, "scale": 6, "currency": "USD" }
        }),
        json!({
            "name": "Bad Account",
            "scope_type": "account",
            "scope_id": seed.acc_1_id.0,
            "limit_amount": { "amount_minor": 1000000, "scale": 6, "currency": "USD" }
        }),
        json!({
            "name": "Bad Other User",
            "scope_type": "user",
            "scope_id": seed.bob_id.0,
            "limit_amount": { "amount_minor": 1000000, "scale": 6, "currency": "USD" }
        }),
    ] {
        let (st_bad, _, _) = send_http(
            addr,
            "POST",
            "/api/v1/cost/budgets",
            &[("Authorization", "Bearer tok-alice")],
            Some(&bad_body),
        )
        .await?;
        assert_eq!(st_bad, 403);
    }

    // 5. Alice creates her own budget; Bob cannot view, update, or delete it (404 via Forced RLS)
    let (st_ab, _, ab) = send_http(
        addr,
        "POST",
        "/api/v1/cost/budgets",
        &[("Authorization", "Bearer tok-alice")],
        Some(&json!({
            "name": "Alice Personal",
            "scope_type": "user",
            "limit_amount": { "amount_minor": 15000000, "scale": 6, "currency": "USD" }
        })),
    )
    .await?;
    assert_eq!(st_ab, 201);
    let alice_budget_id = ab["id"].as_str().unwrap();

    let (st_bget, _, _) = send_http(
        addr,
        "GET",
        &format!("/api/v1/cost/budgets/{alice_budget_id}"),
        &[("Authorization", "Bearer tok-bob")],
        None,
    )
    .await?;
    assert_eq!(st_bget, 404);

    let (st_bpatch, _, _) = send_http(
        addr,
        "PATCH",
        &format!("/api/v1/cost/budgets/{alice_budget_id}"),
        &[("Authorization", "Bearer tok-bob")],
        Some(&json!({
            "name": "Hijack",
            "scope_type": "user",
            "limit_amount": { "amount_minor": 1000000, "scale": 6, "currency": "USD" }
        })),
    )
    .await?;
    assert_eq!(st_bpatch, 404);

    let (st_bdel, _, _) = send_http(
        addr,
        "DELETE",
        &format!("/api/v1/cost/budgets/{alice_budget_id}"),
        &[("Authorization", "Bearer tok-bob")],
        None,
    )
    .await?;
    assert_eq!(st_bdel, 404);

    // 6. Readonly role and read-only API token cannot write
    let (st_vget, _, _) = send_http(
        addr,
        "GET",
        "/api/v1/cost/summary",
        &[("Authorization", "Bearer tok-viewer")],
        None,
    )
    .await?;
    assert_eq!(st_vget, 200);

    let (st_vpost, _, _) = send_http(
        addr,
        "POST",
        "/api/v1/cost/budgets",
        &[("Authorization", "Bearer tok-viewer")],
        Some(&json!({
            "name": "Readonly Attempt",
            "scope_type": "user",
            "limit_amount": { "amount_minor": 1000000, "scale": 6, "currency": "USD" }
        })),
    )
    .await?;
    assert_eq!(st_vpost, 403);

    let (st_tok_r, _, _) = send_http(
        addr,
        "GET",
        "/api/v1/cost/summary",
        &[("Authorization", "Bearer tok-alice-ro")],
        None,
    )
    .await?;
    assert_eq!(st_tok_r, 200);

    let (st_tok_w, _, _) = send_http(
        addr,
        "POST",
        "/api/v1/cost/budgets",
        &[("Authorization", "Bearer tok-alice-ro")],
        Some(&json!({
            "name": "RO Token Write",
            "scope_type": "user",
            "limit_amount": { "amount_minor": 1000000, "scale": 6, "currency": "USD" }
        })),
    )
    .await?;
    assert_eq!(st_tok_w, 403);

    // Alice can update and delete her own budget
    let (st_apatch, _, apatched) = send_http(
        addr,
        "PATCH",
        &format!("/api/v1/cost/budgets/{alice_budget_id}"),
        &[("Authorization", "Bearer tok-alice")],
        Some(&json!({
            "name": "Alice Renamed",
            "scope_type": "user",
            "limit_amount": { "amount_minor": 20000000, "scale": 6, "currency": "USD" },
            "alert_percentages": [75, 100]
        })),
    )
    .await?;
    assert_eq!(st_apatch, 200);
    assert_eq!(apatched["name"], "Alice Renamed");
    assert_eq!(apatched["alert_percentages"], json!([75, 100]));

    let (st_adel, _, adel) = send_http(
        addr,
        "DELETE",
        &format!("/api/v1/cost/budgets/{alice_budget_id}"),
        &[("Authorization", "Bearer tok-alice")],
        None,
    )
    .await?;
    assert_eq!(st_adel, 200);
    assert_eq!(adel["deleted"], true);

    // Verify Idempotency-Key conflict returns 409
    let (st_c1, _, _) = send_http(
        addr,
        "POST",
        "/api/v1/cost/budgets",
        &[
            ("Authorization", "Bearer tok-alice"),
            (IDEMPOTENCY_KEY_HEADER.as_str(), "conflict-key-1"),
        ],
        Some(&json!({
            "name": "Budget A",
            "scope_type": "user",
            "limit_amount": { "amount_minor": 10000000, "scale": 6, "currency": "USD" }
        })),
    )
    .await?;
    assert_eq!(st_c1, 201);

    let (st_c2, _, _) = send_http(
        addr,
        "POST",
        "/api/v1/cost/budgets",
        &[
            ("Authorization", "Bearer tok-alice"),
            (IDEMPOTENCY_KEY_HEADER.as_str(), "conflict-key-1"),
        ],
        Some(&json!({
            "name": "Budget B Different",
            "scope_type": "user",
            "limit_amount": { "amount_minor": 10000000, "scale": 6, "currency": "USD" }
        })),
    )
    .await?;
    assert_eq!(st_c2, 409);

    pools.close().await;
    admin_pool.close().await;
    pg.cleanup().await;
    Ok(())
}

#[tokio::test]
async fn d22_is_create_paused_by_budget_respects_account_and_global_scopes_for_members(
) -> anyhow::Result<()> {
    let pg = EphemeralPg::start().await?;
    let admin_pool = pg.connect_admin_and_migrate().await?;
    let seed = seed_cost_fixture(&admin_pool).await?;
    let pools = DbPools::connect_and_verify(&pg.pools_config()?).await?;

    let now = Utc::now();
    let month_start =
        NaiveDate::from_ymd_opt(now.date_naive().year(), now.date_naive().month(), 1).unwrap();
    let repo = D22Repo::with_pools(
        pools.app.clone(),
        pools.scanner.clone(),
        pools.system.clone(),
    );

    let alice_p = make_principal(
        seed.alice_id,
        "alice_d22",
        Role::Member,
        AuthIdentityType::ApiToken,
        vec!["*".into()],
        Some(seed.alice_tok_id),
    );
    let bob_p = make_principal(
        seed.bob_id,
        "bob_d22",
        Role::Member,
        AuthIdentityType::ApiToken,
        vec!["*".into()],
        Some(seed.bob_tok_id),
    );

    // Seed an account-scoped budget on acc_1 (granted to Alice, NOT Bob) with pause_create_on_exceed = true
    let acc1_budget_id: uuid::Uuid = sqlx::query_scalar(
        "INSERT INTO cost_budgets (
            scope_type, cloud_account_id, billing_period_month, currency,
            monthly_limit, incurred_amount, committed_estimate_amount, pause_create_on_exceed
         ) VALUES ('account', $1, $2, 'USD', 10.000000, 12.000000, 0, true)
         RETURNING id",
    )
    .bind(seed.acc_1_id.0)
    .bind(month_start)
    .fetch_one(&admin_pool)
    .await?;

    // Alice (granted acc_1) sees pause; Bob (only granted acc_2) does not
    assert!(repo
        .is_create_paused_by_budget(&alice_p, now)
        .await?
        .is_some());
    assert!(repo
        .is_create_paused_by_budget(&bob_p, now)
        .await?
        .is_none());

    // Disable pause on acc_1 -> neither Alice nor Bob is paused
    sqlx::query("UPDATE cost_budgets SET pause_create_on_exceed = false WHERE id = $1")
        .bind(acc1_budget_id)
        .execute(&admin_pool)
        .await?;
    assert!(repo
        .is_create_paused_by_budget(&alice_p, now)
        .await?
        .is_none());
    assert!(repo
        .is_create_paused_by_budget(&bob_p, now)
        .await?
        .is_none());

    // Exceeded global budget with pause_create_on_exceed = true pauses both Alice and Bob
    sqlx::query(
        "INSERT INTO cost_budgets (
            scope_type, billing_period_month, currency,
            monthly_limit, incurred_amount, committed_estimate_amount, pause_create_on_exceed
         ) VALUES ('global', $1, 'USD', 15.000000, 16.000000, 0, true)",
    )
    .bind(month_start)
    .execute(&admin_pool)
    .await?;

    assert!(repo
        .is_create_paused_by_budget(&alice_p, now)
        .await?
        .is_some());
    assert!(repo
        .is_create_paused_by_budget(&bob_p, now)
        .await?
        .is_some());

    pools.close().await;
    admin_pool.close().await;
    pg.cleanup().await;
    Ok(())
}
