use super::harness::{
    make_principal, seed_e06_fixture, send_http, spawn_router, EphemeralPg, TestAuthenticator,
};
use chrono::Utc;
use cp_core::{AuthIdentityType, AwsBudgetItem, Currency, Role};
use cp_db::db::DbPools;
use cp_db::repos::d22::D22Repo;
use cp_http::common::axum::Extension;
use cp_http::common::{with_request_id_layer, AppState, AuthAuthenticator, IDEMPOTENCY_KEY_HEADER};
use cp_http::routes::build_router;
use cp_http::routes::c12::C12CommandDeps;
use cp_http::routes::d22::{D22HttpServices, StaticCostClientsResolver};
use cp_jobs::commands::PgCommandBus;
use cp_providers::cost::{money_from_decimal_str, CostClientBundle};
use cp_sim::{
    BudgetsSimulatorMode, CostSimulatorMode, CreditsSimulatorMode, SimAwsSuite, SimClock,
};
use serde_json::{json, Value};
use std::sync::Arc;

#[tokio::test]
async fn cost_budgets_no_zero_fill() -> anyhow::Result<()> {
    let pg = EphemeralPg::start().await?;
    let admin_pool = pg.connect_admin_and_migrate().await?;
    let seed = seed_e06_fixture(&admin_pool).await?;
    let pools = DbPools::connect_and_verify(&pg.pools_config()?).await?;

    let now = Utc::now();
    let clock = Arc::new(SimClock::new(now));
    let sim = Arc::new(SimAwsSuite::new(now));

    // Configure AWS Budget on acc_1 while Cost Explorer & Credits are Unavailable / PermissionDenied
    sim.set_budgets_mode(
        &seed.aws_acc_1.0,
        BudgetsSimulatorMode::Available(vec![AwsBudgetItem {
            budget_name: "AWS-Prod-Budget".to_string(),
            limit_amount: Some(money_from_decimal_str("100.00", Currency::USD)?),
            actual_spend: Some(money_from_decimal_str("25.00", Currency::USD)?),
            forecasted_spend: Some(money_from_decimal_str("40.00", Currency::USD)?),
        }]),
    );
    sim.set_cost_mode(&seed.aws_acc_1.0, CostSimulatorMode::Unavailable);
    sim.set_credits_mode(&seed.aws_acc_1.0, CreditsSimulatorMode::PermissionDenied);
    sim.set_cost_mode(&seed.aws_acc_2.0, CostSimulatorMode::PermissionDenied);
    sim.set_credits_mode(&seed.aws_acc_2.0, CreditsSimulatorMode::Unavailable);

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

    // Sync AWS Budgets + unavailable/denied CE/Credits
    let (st_ref, _, _) = send_http(
        addr,
        "POST",
        "/api/v1/cost/refresh",
        &[
            ("Authorization", "Bearer tok-admin"),
            (IDEMPOTENCY_KEY_HEADER.as_str(), "budgets-no-zero-fill"),
        ],
        Some(&json!({})),
    )
    .await?;
    assert_eq!(st_ref, 202);

    // Create independent Panel budget
    let (st_pb, _, pb) = send_http(
        addr,
        "POST",
        "/api/v1/cost/budgets",
        &[("Authorization", "Bearer tok-admin")],
        Some(&json!({
            "name": "Panel Global Cap",
            "scope_type": "global",
            "limit_amount": { "amount_minor": 60000000, "scale": 6, "currency": "USD" },
            "alert_percentages": [80, 100],
            "pause_create_on_exceeded": false
        })),
    )
    .await?;
    assert_eq!(st_pb, 201, "pb={pb}");

    // Verify AWS Budgets and Panel Budgets are listed separately with accurate amounts
    let (st_list, _, list) = send_http(
        addr,
        "GET",
        "/api/v1/cost/budgets",
        &[("Authorization", "Bearer tok-admin")],
        None,
    )
    .await?;
    assert_eq!(st_list, 200);
    let items = list["items"].as_array().unwrap();
    let aws_b = items
        .iter()
        .find(|b| b["name"] == "AWS-Prod-Budget")
        .expect("aws budget present");
    assert_eq!(aws_b["source"], "aws_budgets");
    assert_eq!(aws_b["limit_amount"]["amount_minor"], 100_000_000);
    assert_eq!(aws_b["actual_spend"]["amount_minor"], 25_000_000);
    let panel_b = items
        .iter()
        .find(|b| b["name"] == "Panel Global Cap")
        .expect("panel budget present");
    assert_eq!(panel_b["source"], "panel");
    assert_eq!(panel_b["limit_amount"]["amount_minor"], 60_000_000);

    // Verify unavailable/permission-denied Cost & Credits NEVER zero-fill unknown values as 0/available
    let (st_sum, _, sum) = send_http(
        addr,
        "GET",
        &format!("/api/v1/cost/summary?account_id={}", seed.acc_1_id.0),
        &[("Authorization", "Bearer tok-admin")],
        None,
    )
    .await?;
    assert_eq!(st_sum, 200);
    assert_ne!(sum["availability"], "available");
    assert!(
        sum["availability"] == "unavailable" || sum["availability"] == "permission_denied",
        "unexpected availability={}",
        sum["availability"]
    );
    assert!(sum["availability_note"].as_str().is_some());
    for bd in sum["breakdowns"].as_array().unwrap_or(&vec![]) {
        if bd["data_status"] != "available" && bd["cost_source"] == "cost_explorer" {
            assert_eq!(
                bd["amount"],
                Value::Null,
                "unknown/denied cost_explorer breakdown must be null, never 0"
            );
        }
    }

    let (st_cred, _, cred) = send_http(
        addr,
        "GET",
        "/api/v1/cost/credits",
        &[("Authorization", "Bearer tok-admin")],
        None,
    )
    .await?;
    assert_eq!(st_cred, 200);
    assert_ne!(cred["availability"], "available");
    assert!(cred["credits"].as_array().unwrap().is_empty());

    pools.close().await;
    admin_pool.close().await;
    pg.cleanup().await;
    Ok(())
}
