use super::harness::{
    make_principal, seed_e06_fixture, send_http, spawn_router, EphemeralPg, TestAuthenticator,
};
use chrono::{Datelike, Duration as ChronoDuration, NaiveDate, Utc};
use cp_core::{
    AuthIdentityType, CloudCallContext, CostDataStatus, CostExplorerClient, CostQueryRow,
    CredentialId, Currency, RequestId, Role,
};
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
use uuid::Uuid;

#[tokio::test]
async fn cost_explorer_reconcile() -> anyhow::Result<()> {
    let pg = EphemeralPg::start().await?;
    let admin_pool = pg.connect_admin_and_migrate().await?;
    let seed = seed_e06_fixture(&admin_pool).await?;
    let pools = DbPools::connect_and_verify(&pg.pools_config()?).await?;

    let now = chrono::DateTime::parse_from_rfc3339("2026-06-15T12:00:00Z")?.with_timezone(&Utc);
    let cur_month =
        NaiveDate::from_ymd_opt(now.date_naive().year(), now.date_naive().month(), 1).unwrap();
    let next_month = NaiveDate::from_ymd_opt(2026, 7, 1).unwrap();
    let prev_month = if cur_month.month() == 1 {
        NaiveDate::from_ymd_opt(cur_month.year() - 1, 12, 1).unwrap()
    } else {
        NaiveDate::from_ymd_opt(cur_month.year(), cur_month.month() - 1, 1).unwrap()
    };

    let clock = Arc::new(SimClock::new(now));
    let sim = Arc::new(SimAwsSuite::new(now));
    let raw_rows = vec![
        CostQueryRow {
            period_start: cur_month,
            period_end: next_month,
            service_name: "Amazon Lightsail".to_string(),
            amount: Some(money_from_decimal_str("12.340000", Currency::USD)?),
            status: CostDataStatus::Available,
        },
        CostQueryRow {
            period_start: cur_month + ChronoDuration::days(1),
            period_end: cur_month + ChronoDuration::days(2),
            service_name: "Amazon Route 53".to_string(),
            amount: Some(money_from_decimal_str("1.500000", Currency::USD)?),
            status: CostDataStatus::Available,
        },
        CostQueryRow {
            period_start: prev_month,
            period_end: cur_month,
            service_name: "Amazon Lightsail".to_string(),
            amount: Some(money_from_decimal_str("9.750000", Currency::USD)?),
            status: CostDataStatus::Available,
        },
    ];
    let forecast_amt = money_from_decimal_str("24.800000", Currency::USD)?;
    sim.set_cost_mode(
        &seed.aws_acc_1.0,
        CostSimulatorMode::Available {
            rows: raw_rows.clone(),
            forecast: Some(forecast_amt),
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

    let (st_ref, _, _) = send_http(
        addr,
        "POST",
        "/api/v1/cost/refresh",
        &[
            ("Authorization", "Bearer tok-admin"),
            (IDEMPOTENCY_KEY_HEADER.as_str(), "e06-ce-reconcile-1"),
        ],
        Some(&json!({ "account_id": seed.acc_1_id.0 })),
    )
    .await?;
    assert_eq!(st_ref, 202);

    // Query raw AWS CostExplorer directly for UTC reconciliation
    let ctx = CloudCallContext {
        account_id: seed.acc_1_id,
        aws_account_id: seed.aws_acc_1.clone(),
        region: "us-east-1".to_string(),
        credential_id: CredentialId(Uuid::new_v4()),
        credential_version: 1,
        request_id: RequestId::new(),
    };

    let raw_cur_rows = sim
        .get_cost_and_usage(&ctx, cur_month, next_month, "MONTHLY")
        .await?;
    let raw_cur_sum_minor: i64 = raw_cur_rows
        .iter()
        .filter_map(|r| r.amount.map(|m| m.amount_minor))
        .sum();
    let raw_lightsail_minor: i64 = raw_cur_rows
        .iter()
        .filter(|r| r.service_name == "Amazon Lightsail")
        .filter_map(|r| r.amount.map(|m| m.amount_minor))
        .sum();
    let (raw_fc, _) = sim
        .get_cost_forecast(&ctx, now.date_naive(), next_month)
        .await?;

    let period_param = format!("{:04}-{:02}", cur_month.year(), cur_month.month());
    let (st_sum, _, sum) = send_http(
        addr,
        "GET",
        &format!(
            "/api/v1/cost/summary?account_id={}&period={period_param}&region=global",
            seed.acc_1_id.0
        ),
        &[("Authorization", "Bearer tok-admin")],
        None,
    )
    .await?;
    assert_eq!(st_sum, 200, "sum={sum}");
    assert_eq!(sum["period"], period_param);
    assert_eq!(sum["availability"], "available");
    assert!(sum["updated_at"].as_str().is_some());

    let cs = &sum["currency_summaries"][0];
    assert_eq!(cs["currency"], "USD");
    assert_eq!(cs["current_month_spend"]["amount_minor"], raw_cur_sum_minor);
    assert_eq!(cs["last_month_spend"]["amount_minor"], 9_750_000);
    assert_eq!(cs["lightsail_spend"]["amount_minor"], raw_lightsail_minor);
    assert_eq!(
        cs["forecast_spend"]["amount_minor"],
        raw_fc.unwrap().amount_minor
    );
    assert!(!sum["daily_trend"].as_array().unwrap().is_empty());

    pools.close().await;
    admin_pool.close().await;
    pg.cleanup().await;
    Ok(())
}
