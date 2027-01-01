use super::harness::{
    make_principal, seed_e06_fixture, send_http, spawn_router, EphemeralPg, TestAuthenticator,
};
use chrono::{Datelike, Duration as ChronoDuration, NaiveDate, Utc};
use cp_core::{AuthIdentityType, CostDataStatus, CostQueryRow, Currency, Role};
use cp_db::db::DbPools;
use cp_db::repos::d22::D22Repo;
use cp_http::common::axum::Extension;
use cp_http::common::{with_request_id_layer, AppState, AuthAuthenticator, IDEMPOTENCY_KEY_HEADER};
use cp_http::routes::build_router;
use cp_http::routes::c12::C12CommandDeps;
use cp_http::routes::d22::{D22HttpServices, StaticCostClientsResolver};
use cp_jobs::commands::PgCommandBus;
use cp_providers::cost::{
    can_execute_cost_based_destruction, money_from_decimal_str, CostClientBundle,
};
use cp_sim::{CostSimulatorMode, SimAwsSuite, SimClock};
use serde_json::json;
use std::sync::Arc;

#[tokio::test]
async fn cost_delayed_billing_no_destroy() -> anyhow::Result<()> {
    let pg = EphemeralPg::start().await?;
    let admin_pool = pg.connect_admin_and_migrate().await?;
    let seed = seed_e06_fixture(&admin_pool).await?;
    let pools = DbPools::connect_and_verify(&pg.pools_config()?).await?;

    let now = Utc::now();
    let cur_month =
        NaiveDate::from_ymd_opt(now.date_naive().year(), now.date_naive().month(), 1).unwrap();
    let clock = Arc::new(SimClock::new(now));
    let sim = Arc::new(SimAwsSuite::new(now));

    // Simulate >48h delayed Cost Explorer data even while estimated spend exceeds budget
    sim.set_cost_mode(
        &seed.aws_acc_1.0,
        CostSimulatorMode::Delayed {
            rows: vec![CostQueryRow {
                period_start: cur_month,
                period_end: cur_month + ChronoDuration::days(1),
                service_name: "Amazon Lightsail".to_string(),
                amount: Some(money_from_decimal_str("250.00", Currency::USD)?),
                status: CostDataStatus::Delayed,
            }],
            forecast: Some(money_from_decimal_str("500.00", Currency::USD)?),
        },
    );
    sim.set_cost_mode(&seed.aws_acc_2.0, CostSimulatorMode::Unavailable);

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

    // Trigger refresh while billing data is delayed
    let (st_ref, _, _) = send_http(
        addr,
        "POST",
        "/api/v1/cost/refresh",
        &[
            ("Authorization", "Bearer tok-admin"),
            (IDEMPOTENCY_KEY_HEADER.as_str(), "delayed-billing-1"),
        ],
        Some(&json!({ "account_id": seed.acc_1_id.0 })),
    )
    .await?;
    assert_eq!(st_ref, 202);

    // 1. Summary surfaces `delayed` status and warning note
    let (st_sum, _, sum) = send_http(
        addr,
        "GET",
        &format!("/api/v1/cost/summary?account_id={}", seed.acc_1_id.0),
        &[("Authorization", "Bearer tok-admin")],
        None,
    )
    .await?;
    assert_eq!(st_sum, 200);
    assert_eq!(sum["availability"], "delayed");
    let note = sum["availability_note"].as_str().unwrap_or("");
    assert!(!note.is_empty());

    // 2. Hard safety gate: cost-based destruction is ALWAYS prohibited when billing is delayed/missing
    for status in [
        CostDataStatus::Delayed,
        CostDataStatus::Unavailable,
        CostDataStatus::Empty,
        CostDataStatus::PermissionDenied,
        CostDataStatus::Available,
    ] {
        assert!(!can_execute_cost_based_destruction(status));
    }

    // 3. Zero DeleteInstance calls and zero instance_delete jobs enqueued
    let destroy_jobs: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM jobs WHERE action_type::text LIKE '%delete%'")
            .fetch_one(&admin_pool)
            .await?;
    assert_eq!(destroy_jobs, 0);

    let delete_calls = sim
        .recorded_calls()
        .iter()
        .filter(|c| c.operation == "DeleteInstance")
        .count();
    assert_eq!(
        delete_calls, 0,
        "DeleteInstance must NEVER be triggered on delayed billing"
    );

    pools.close().await;
    admin_pool.close().await;
    pg.cleanup().await;
    Ok(())
}
