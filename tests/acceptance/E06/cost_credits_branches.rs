use super::harness::{
    make_principal, seed_e06_fixture, send_http, spawn_router, EphemeralPg, TestAuthenticator,
};
use chrono::{Datelike, Duration as ChronoDuration, NaiveDate, Utc};
use cp_core::{AuthIdentityType, BillingCreditItem, CostDataStatus, CostQueryRow, Currency, Role};
use cp_db::db::DbPools;
use cp_db::repos::d22::D22Repo;
use cp_http::common::axum::Extension;
use cp_http::common::{with_request_id_layer, AppState, AuthAuthenticator, IDEMPOTENCY_KEY_HEADER};
use cp_http::routes::build_router;
use cp_http::routes::c12::C12CommandDeps;
use cp_http::routes::d22::{D22HttpServices, StaticCostClientsResolver};
use cp_jobs::commands::PgCommandBus;
use cp_providers::cost::{money_from_decimal_str, CostClientBundle};
use cp_sim::{CostSimulatorMode, CreditsSimulatorMode, SimAwsSuite, SimClock};
use serde_json::json;
use std::sync::Arc;

#[tokio::test]
async fn cost_credits_branches() -> anyhow::Result<()> {
    let pg = EphemeralPg::start().await?;
    let admin_pool = pg.connect_admin_and_migrate().await?;
    let seed = seed_e06_fixture(&admin_pool).await?;
    let pools = DbPools::connect_and_verify(&pg.pools_config()?).await?;

    let now = Utc::now();
    let cur_month =
        NaiveDate::from_ymd_opt(now.date_naive().year(), now.date_naive().month(), 1).unwrap();
    let clock = Arc::new(SimClock::new(now));
    let sim = Arc::new(SimAwsSuite::new(now));

    // Cost Explorer stays available across all 3 Billing:GetCredits branches
    sim.set_cost_mode(
        &seed.aws_acc_1.0,
        CostSimulatorMode::Available {
            rows: vec![CostQueryRow {
                period_start: cur_month,
                period_end: cur_month + ChronoDuration::days(1),
                service_name: "Amazon Lightsail".to_string(),
                amount: Some(money_from_decimal_str("5.00", Currency::USD)?),
                status: CostDataStatus::Available,
            }],
            forecast: None,
        },
    );

    let repo = D22Repo::with_pools(
        pools.app.clone(),
        pools.scanner.clone(),
        pools.system.clone(),
    );
    let d22_svc = Arc::new(
        D22HttpServices::new(repo)
            .with_clock(clock.clone())
            .with_clients_resolver(Arc::new(StaticCostClientsResolver::new(
                CostClientBundle::from_shared(sim.clone()),
            )))
            .with_refresh_cooldown_secs(0),
    );
    let c12_deps = C12CommandDeps::new(Arc::new(PgCommandBus::from_pools(&pools)));
    let admin_p = make_principal(
        seed.admin_id,
        "admin_e06",
        Role::SuperAdmin,
        AuthIdentityType::ApiToken,
        vec!["*".into()],
        Some(seed.admin_tok_id),
    );
    let auth: Arc<dyn AuthAuthenticator> =
        Arc::new(TestAuthenticator::default().with_token("tok-admin", admin_p));
    let router = with_request_id_layer(
        build_router(AppState::default().with_authenticator(auth))
            .layer(Extension(d22_svc))
            .layer(Extension(c12_deps)),
    );
    let addr = spawn_router(router).await?;

    // Branch 1: Positive credit balance
    let exp = now + ChronoDuration::days(30);
    sim.set_credits_mode(
        &seed.aws_acc_1.0,
        CreditsSimulatorMode::Available(vec![BillingCreditItem {
            credit_source_id: "cred-pos-1".to_string(),
            credit_name: "AWS Promotional Credit".to_string(),
            balance_type: "credit".to_string(),
            remaining_amount: Some(money_from_decimal_str("75.50", Currency::USD)?),
            payer_account_id: seed.payer_aws_id.clone(),
            expires_at: Some(exp),
        }]),
    );
    let (st1, _, _) = send_http(
        addr,
        "POST",
        "/api/v1/cost/refresh",
        &[
            ("Authorization", "Bearer tok-admin"),
            (IDEMPOTENCY_KEY_HEADER.as_str(), "cred-branch-pos"),
        ],
        Some(&json!({ "account_id": seed.acc_1_id.0 })),
    )
    .await?;
    assert_eq!(st1, 202);
    let (stc1, _, c1) = send_http(
        addr,
        "GET",
        "/api/v1/cost/credits",
        &[("Authorization", "Bearer tok-admin")],
        None,
    )
    .await?;
    assert_eq!(stc1, 200);
    assert_eq!(c1["availability"], "available");
    let item = &c1["credits"][0];
    assert_eq!(item["remaining_amount"]["amount_minor"], 75_500_000);
    assert!(item["expires_at"].as_str().is_some());
    assert!(item["shared_status"].as_str().is_some());
    assert!(item["applicable_products"].is_array());

    // Branch 2: Empty credits (returns empty list cleanly, not an error)
    sqlx::query("TRUNCATE TABLE credit_balances")
        .execute(&admin_pool)
        .await?;
    sim.set_credits_mode(&seed.aws_acc_1.0, CreditsSimulatorMode::Empty);
    let (st2, _, _) = send_http(
        addr,
        "POST",
        "/api/v1/cost/refresh",
        &[
            ("Authorization", "Bearer tok-admin"),
            (IDEMPOTENCY_KEY_HEADER.as_str(), "cred-branch-empty"),
        ],
        Some(&json!({ "account_id": seed.acc_1_id.0 })),
    )
    .await?;
    assert_eq!(st2, 202);
    let (stc2, _, c2) = send_http(
        addr,
        "GET",
        "/api/v1/cost/credits",
        &[("Authorization", "Bearer tok-admin")],
        None,
    )
    .await?;
    assert_eq!(stc2, 200);
    assert_eq!(c2["availability"], "empty");
    assert_eq!(c2["credits"].as_array().unwrap().len(), 0);

    // Branch 3: AccessDeniedException -> marked permission_denied, NOT zero-filled, cost summary unaffected
    sqlx::query("TRUNCATE TABLE credit_balances")
        .execute(&admin_pool)
        .await?;
    sim.set_credits_mode(&seed.aws_acc_1.0, CreditsSimulatorMode::PermissionDenied);
    let (st3, _, _) = send_http(
        addr,
        "POST",
        "/api/v1/cost/refresh",
        &[
            ("Authorization", "Bearer tok-admin"),
            (IDEMPOTENCY_KEY_HEADER.as_str(), "cred-branch-denied"),
        ],
        Some(&json!({ "account_id": seed.acc_1_id.0 })),
    )
    .await?;
    assert_eq!(st3, 202);
    let (stc3, _, c3) = send_http(
        addr,
        "GET",
        "/api/v1/cost/credits",
        &[("Authorization", "Bearer tok-admin")],
        None,
    )
    .await?;
    assert_eq!(stc3, 200);
    assert_eq!(c3["availability"], "permission_denied");
    assert!(c3["availability_note"].as_str().is_some());
    assert!(c3["credits"].as_array().unwrap().is_empty());

    let (st_sum, _, sum) = send_http(
        addr,
        "GET",
        &format!("/api/v1/cost/summary?account_id={}", seed.acc_1_id.0),
        &[("Authorization", "Bearer tok-admin")],
        None,
    )
    .await?;
    assert_eq!(st_sum, 200);
    assert_eq!(sum["availability"], "available");

    pools.close().await;
    admin_pool.close().await;
    pg.cleanup().await;
    Ok(())
}
