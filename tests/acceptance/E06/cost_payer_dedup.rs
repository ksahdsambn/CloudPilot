use super::harness::{
    make_principal, seed_e06_fixture, send_http, spawn_router, EphemeralPg, TestAuthenticator,
};
use chrono::{Duration as ChronoDuration, Utc};
use cp_core::{AuthIdentityType, BillingCreditItem, Currency, Role};
use cp_db::db::DbPools;
use cp_db::repos::d22::D22Repo;
use cp_http::common::axum::Extension;
use cp_http::common::{with_request_id_layer, AppState, AuthAuthenticator, IDEMPOTENCY_KEY_HEADER};
use cp_http::routes::build_router;
use cp_http::routes::c12::C12CommandDeps;
use cp_http::routes::d22::{D22HttpServices, StaticCostClientsResolver};
use cp_jobs::commands::PgCommandBus;
use cp_providers::cost::{deduplicate_credits, money_from_decimal_str, CostClientBundle};
use cp_sim::{CreditsSimulatorMode, SimAwsSuite, SimClock};
use serde_json::json;
use std::sync::Arc;

#[tokio::test]
async fn cost_payer_dedup() -> anyhow::Result<()> {
    let pg = EphemeralPg::start().await?;
    let admin_pool = pg.connect_admin_and_migrate().await?;
    let seed = seed_e06_fixture(&admin_pool).await?;
    let pools = DbPools::connect_and_verify(&pg.pools_config()?).await?;

    let now = Utc::now();
    let clock = Arc::new(SimClock::new(now));
    let sim = Arc::new(SimAwsSuite::new(now));

    let shared_credit = BillingCreditItem {
        credit_source_id: "cred-payer-shared-99".to_string(),
        credit_name: "Consolidated Payer Credit".to_string(),
        balance_type: "credit".to_string(),
        remaining_amount: Some(money_from_decimal_str("42.00", Currency::USD)?),
        payer_account_id: seed.payer_aws_id.clone(),
        expires_at: Some(now + ChronoDuration::days(30)),
    };
    let personal_credit = BillingCreditItem {
        credit_source_id: "cred-acc2-dedicated".to_string(),
        credit_name: "Member 2 Dedicated Credit".to_string(),
        balance_type: "credit".to_string(),
        remaining_amount: Some(money_from_decimal_str("8.00", Currency::USD)?),
        payer_account_id: seed.aws_acc_2.clone(),
        expires_at: Some(now + ChronoDuration::days(30)),
    };

    // Pure function dedup check
    let deduped = deduplicate_credits(&[shared_credit.clone(), shared_credit.clone()]);
    assert_eq!(deduped.len(), 1);

    // Both member accounts A1 and A2 report the same payer-level credit; A2 also has its own credit
    sim.set_credits_mode(
        &seed.aws_acc_1.0,
        CreditsSimulatorMode::Available(vec![shared_credit.clone()]),
    );
    sim.set_credits_mode(
        &seed.aws_acc_2.0,
        CreditsSimulatorMode::Available(vec![shared_credit, personal_credit]),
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
            (IDEMPOTENCY_KEY_HEADER.as_str(), "payer-dedup-sync"),
        ],
        Some(&json!({})),
    )
    .await?;
    assert_eq!(st_ref, 202);

    let (st_cred, _, cred) = send_http(
        addr,
        "GET",
        "/api/v1/cost/credits",
        &[("Authorization", "Bearer tok-admin")],
        None,
    )
    .await?;
    assert_eq!(st_cred, 200);
    let list = cred["credits"].as_array().unwrap();
    assert_eq!(
        list.len(),
        2,
        "shared credit must be deduplicated 1x: {cred}"
    );

    let total_minor: i64 = list
        .iter()
        .map(|c| c["remaining_amount"]["amount_minor"].as_i64().unwrap())
        .sum();
    assert_eq!(
        total_minor, 50_000_000,
        "42.00 + 8.00 = 50.00 (no 2x count)"
    );

    pools.close().await;
    admin_pool.close().await;
    pg.cleanup().await;
    Ok(())
}
