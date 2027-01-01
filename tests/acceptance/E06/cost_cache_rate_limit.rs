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
use cp_providers::cost::{money_from_decimal_str, CostClientBundle};
use cp_sim::{CostSimulatorMode, SimAwsSuite, SimClock};
use serde_json::json;
use std::sync::Arc;

#[tokio::test]
async fn cost_cache_rate_limit() -> anyhow::Result<()> {
    let pg = EphemeralPg::start().await?;
    let admin_pool = pg.connect_admin_and_migrate().await?;
    let seed = seed_e06_fixture(&admin_pool).await?;
    let pools = DbPools::connect_and_verify(&pg.pools_config()?).await?;

    let now = Utc::now();
    let cur_month =
        NaiveDate::from_ymd_opt(now.date_naive().year(), now.date_naive().month(), 1).unwrap();
    let clock = Arc::new(SimClock::new(now));
    let sim = Arc::new(SimAwsSuite::new(now));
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
            forecast: Some(money_from_decimal_str("12.00", Currency::USD)?),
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
            .with_refresh_cooldown_secs(300),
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

    // 1. First manual refresh succeeds (202)
    let (st1, _, _) = send_http(
        addr,
        "POST",
        "/api/v1/cost/refresh",
        &[
            ("Authorization", "Bearer tok-admin"),
            (IDEMPOTENCY_KEY_HEADER.as_str(), "rl-refresh-1"),
        ],
        Some(&json!({ "account_id": seed.acc_1_id.0 })),
    )
    .await?;
    assert_eq!(st1, 202);
    let ce_calls_after_first = sim
        .recorded_calls()
        .iter()
        .filter(|c| c.service == "ce")
        .count();
    assert!(ce_calls_after_first > 0);

    // 2. Opening summary multiple times hits DB daily cache with 0 extra CE calls & exposes query cost notice
    for _ in 0..3 {
        let (st_sum, _, sum) = send_http(
            addr,
            "GET",
            &format!("/api/v1/cost/summary?account_id={}", seed.acc_1_id.0),
            &[("Authorization", "Bearer tok-admin")],
            None,
        )
        .await?;
        assert_eq!(st_sum, 200);
        let notice = sum["estimated_query_cost_notice"].as_str().unwrap_or("");
        assert!(
            notice.contains("$0.01") && notice.contains("GetCostAndUsage"),
            "missing AWS API cost notice: {notice}"
        );
    }
    let ce_calls_after_reads = sim
        .recorded_calls()
        .iter()
        .filter(|c| c.service == "ce")
        .count();
    assert_eq!(
        ce_calls_after_reads, ce_calls_after_first,
        "summary reads must hit cache without extra AWS CE calls"
    );

    // 3. Rapid manual refresh within cooldown -> 429 with Retry-After and 0 extra CE calls
    let (st_rl, hdrs_rl, body_rl) = send_http(
        addr,
        "POST",
        "/api/v1/cost/refresh",
        &[
            ("Authorization", "Bearer tok-admin"),
            (IDEMPOTENCY_KEY_HEADER.as_str(), "rl-refresh-2"),
        ],
        Some(&json!({ "account_id": seed.acc_1_id.0 })),
    )
    .await?;
    assert_eq!(st_rl, 429, "body={body_rl}");
    assert!(hdrs_rl.contains_key("retry-after"));
    let ce_calls_after_rl = sim
        .recorded_calls()
        .iter()
        .filter(|c| c.service == "ce")
        .count();
    assert_eq!(ce_calls_after_rl, ce_calls_after_first);

    // 4. Advance SimClock past 300s cooldown -> manual refresh succeeds again
    clock.advance(ChronoDuration::seconds(301));
    let (st_after, _, _) = send_http(
        addr,
        "POST",
        "/api/v1/cost/refresh",
        &[
            ("Authorization", "Bearer tok-admin"),
            (IDEMPOTENCY_KEY_HEADER.as_str(), "rl-refresh-3"),
        ],
        Some(&json!({ "account_id": seed.acc_1_id.0 })),
    )
    .await?;
    assert_eq!(st_after, 202);

    pools.close().await;
    admin_pool.close().await;
    pg.cleanup().await;
    Ok(())
}
