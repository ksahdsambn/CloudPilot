use super::harness::{
    make_principal, make_test_cipher, seed_e06_fixture, send_http, spawn_router, EphemeralPg,
    TestAuthenticator,
};
use chrono::{Datelike, Duration as ChronoDuration, NaiveDate, Utc};
use cp_core::{AuthIdentityType, BillingCreditItem, Clock, Currency, LightsailClient, Role};
use cp_db::db::DbPools;
use cp_db::repos::c02::C02Repo;
use cp_db::repos::c03::C03Repo;
use cp_db::repos::d01::D01Repo;
use cp_db::repos::d22::{D22Repo, UserCostAllocationInput};
use cp_domain::compute::create::ComputeCreateService;
use cp_http::common::axum::Extension;
use cp_http::common::{with_request_id_layer, AppState, AuthAuthenticator, IDEMPOTENCY_KEY_HEADER};
use cp_http::routes::build_router;
use cp_http::routes::c12::C12CommandDeps;
use cp_http::routes::d01::D01HttpDeps;
use cp_http::routes::d22::{D22HttpServices, StaticCostClientsResolver};
use cp_jobs::commands::PgCommandBus;
use cp_providers::cost::{
    evaluate_budget_thresholds, money_from_decimal_str, BudgetEvaluationInput, CostClientBundle,
};
use cp_sim::{CreditsSimulatorMode, SimAwsSuite, SimClock};
use serde_json::json;
use std::sync::Arc;
use uuid::Uuid;

#[tokio::test]
async fn cost_budget_alerts_pause_toggle() -> anyhow::Result<()> {
    let pg = EphemeralPg::start().await?;
    let admin_pool = pg.connect_admin_and_migrate().await?;
    let seed = seed_e06_fixture(&admin_pool).await?;
    let pools = DbPools::connect_and_verify(&pg.pools_config()?).await?;

    let now = Utc::now();
    let month_start =
        NaiveDate::from_ymd_opt(now.date_naive().year(), now.date_naive().month(), 1).unwrap();
    let clock = Arc::new(SimClock::new(now));
    let sim = Arc::new(SimAwsSuite::new(now));

    // Seed prerequisite rows so real POST /api/v1/instances can reserve quotas and enqueue jobs
    let ssh_key_id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO cloud_credential_bindings (
            id, cloud_account_id, auth_mode, label, access_key_id_masked, key_version, credential_version, status, created_by_user_id
         ) VALUES (gen_random_uuid(), $1, 'access_key', 'e06-cred', 'AKIA****1234', 1, 1, 'active', $2)",
    )
    .bind(seed.acc_1_id.0)
    .bind(seed.admin_id.0)
    .execute(&admin_pool)
    .await?;

    sqlx::query(
        "INSERT INTO cloud_region_sync_states (cloud_account_id, region, availability_zones, sync_status)
         VALUES ($1, 'us-east-1', ARRAY['us-east-1a', 'us-east-1b'], 'succeeded')",
    )
    .bind(seed.acc_1_id.0)
    .execute(&admin_pool)
    .await?;

    sqlx::query(
        "INSERT INTO cloud_service_quotas (cloud_account_id, region, quota_code, quota_name, limit_value, used_value, is_unknown)
         VALUES ($1, 'us-east-1', 'L-D8F9C32A', 'Running Instances', 20, 0, false),
                ($1, 'us-east-1', 'L-4259AF9B', 'Running vCPUs', 20, 0, false)",
    )
    .bind(seed.acc_1_id.0)
    .execute(&admin_pool)
    .await?;

    sqlx::query(
        "INSERT INTO lightsail_catalog_blueprints (
            region, blueprint_id, name, platform, blueprint_type, min_power, is_active
         ) VALUES ('us-east-1', 'ubuntu_24_04', 'Ubuntu 24.04 LTS', 'linux', 'os', 500, true)
         ON CONFLICT (region, blueprint_id) DO NOTHING",
    )
    .execute(&admin_pool)
    .await?;

    sqlx::query(
        "INSERT INTO ssh_keys (id, tenant_user_id, cloud_account_id, region, key_name, cloud_key_name, fingerprint, public_key)
         VALUES ($1, $2, $3, 'us-east-1', 'alice-e06-key', 'cp-e06-alice-key', 'fp:e0:6a:01', 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIA alice_e06')",
    )
    .bind(ssh_key_id)
    .bind(seed.alice_id.0)
    .bind(seed.acc_1_id.0)
    .execute(&admin_pool)
    .await?;

    sqlx::query(
        "INSERT INTO notification_channels (
            id, tenant_user_id, scope, channel_type, name,
            encrypted_secrets, key_version, nonce, is_enabled
         ) VALUES
            (gen_random_uuid(), $1, 'user', 'telegram', 'Alice Cost Alerts', E'\\\\x01', 1, E'\\\\x01', true),
            (gen_random_uuid(), NULL, 'system_fault', 'telegram', 'Admin Credit Alerts', E'\\\\x01', 1, E'\\\\x01', true)",
    )
    .bind(seed.alice_id.0)
    .execute(&admin_pool)
    .await?;

    // Seed a low ($3.00 < $5.00) and soon-to-expire (5 days < 7 days) credit
    sim.set_credits_mode(
        &seed.aws_acc_1.0,
        CreditsSimulatorMode::Available(vec![BillingCreditItem {
            credit_source_id: "cred-low-soon".to_string(),
            credit_name: "Low & Expiring Credit".to_string(),
            balance_type: "credit".to_string(),
            remaining_amount: Some(money_from_decimal_str("3.00", Currency::USD)?),
            payer_account_id: seed.payer_aws_id.clone(),
            expires_at: Some(now + ChronoDuration::days(5)),
        }]),
    );

    let repo = D22Repo::with_pools(
        pools.app.clone(),
        pools.scanner.clone(),
        pools.system.clone(),
    );
    // Seed Alice's allocation at $8.50 (85% of $10.00)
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
            .with_credit_low_balance_threshold(Some(money_from_decimal_str("5.00", Currency::USD)?))
            .with_credit_expiry_warn_days(7)
            .with_refresh_cooldown_secs(0),
    );
    let bus =
        Arc::new(PgCommandBus::from_pools(&pools).with_clock(clock.clone() as Arc<dyn Clock>));
    let c12_deps = C12CommandDeps::new(Arc::clone(&bus));

    let d01_repo = D01Repo::new(pools.app.clone()).with_system_pool(pools.system.clone());
    let c02_repo = C02Repo::new(pools.app.clone()).with_system_pool(pools.system.clone());
    let c03_repo = C03Repo::new(pools.app.clone());
    let ls_client: Arc<dyn LightsailClient> = sim.clone();
    let compute_svc = Arc::new(
        ComputeCreateService::new(d01_repo, c02_repo, c03_repo)
            .with_lightsail(ls_client)
            .with_cipher(make_test_cipher())
            .with_clock(clock.clone() as Arc<dyn Clock>),
    );
    let d01_deps = D01HttpDeps::from_service(compute_svc).with_command_bus(bus);

    let admin_p = make_principal(
        seed.admin_id,
        "admin_e06",
        Role::SuperAdmin,
        AuthIdentityType::ApiToken,
        vec!["*".into()],
        Some(seed.admin_tok_id),
    );
    let alice_p = make_principal(
        seed.alice_id,
        "alice_e06",
        Role::Member,
        AuthIdentityType::ApiToken,
        vec!["*".into()],
        Some(seed.alice_tok_id),
    );
    let auth: Arc<dyn AuthAuthenticator> = Arc::new(
        TestAuthenticator::default()
            .with_token("tok-admin", admin_p)
            .with_token("tok-alice", alice_p.clone()),
    );
    let router = with_request_id_layer(
        build_router(AppState::default().with_authenticator(auth))
            .layer(Extension(d22_svc))
            .layer(Extension(d01_deps))
            .layer(Extension(c12_deps)),
    );
    let addr = spawn_router(router).await?;

    // 1. Create user budget ($10.00, [80, 100], pause_create_on_exceeded = true) -> 80% fires once
    let (st_b, _, b_body) = send_http(
        addr,
        "POST",
        "/api/v1/cost/budgets",
        &[("Authorization", "Bearer tok-alice")],
        Some(&json!({
            "name": "Alice Toggle Budget",
            "scope_type": "user",
            "scope_id": seed.alice_id.0,
            "limit_amount": { "amount_minor": 10000000, "scale": 6, "currency": "USD" },
            "alert_percentages": [80, 100],
            "pause_create_on_exceeded": true,
            "credit_expiry_warn_days": 7
        })),
    )
    .await?;
    assert_eq!(st_b, 201, "budget={b_body}");
    let budget_id = b_body["id"].as_str().unwrap().to_string();

    // Refresh twice -> low-credit & expiring-credit alerts fire and dedupe cleanly
    for idx in 0..2 {
        let (st_r, _, _) = send_http(
            addr,
            "POST",
            "/api/v1/cost/refresh",
            &[
                ("Authorization", "Bearer tok-admin"),
                (
                    IDEMPOTENCY_KEY_HEADER.as_str(),
                    &format!("pause-toggle-ref-{idx}"),
                ),
            ],
            Some(&json!({ "account_id": seed.acc_1_id.0 })),
        )
        .await?;
        assert_eq!(st_r, 202);
    }

    let budget_alerts_80: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM notification_outbox WHERE event_type = 'cost.budget_threshold'",
    )
    .fetch_one(&admin_pool)
    .await?;
    assert_eq!(budget_alerts_80, 1);

    let low_cred_alerts: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM notification_outbox WHERE event_type = 'cost.credit_low_balance'",
    )
    .fetch_one(&admin_pool)
    .await?;
    assert_eq!(low_cred_alerts, 1);

    let exp_cred_alerts: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM notification_outbox WHERE event_type = 'cost.credit_expiring'",
    )
    .fetch_one(&admin_pool)
    .await?;
    assert_eq!(exp_cred_alerts, 1);

    // 2. Push spend to $10.50 (105% of $10.00) with pause_create_on_exceeded = true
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
            (IDEMPOTENCY_KEY_HEADER.as_str(), "pause-toggle-ref-exceed"),
        ],
        Some(&json!({ "account_id": seed.acc_1_id.0 })),
    )
    .await?;
    assert_eq!(st_r3, 202);

    let budget_alerts_audit: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM audit_logs WHERE action = 'cost.alert.triggered' AND policy_id = $1::uuid",
    )
    .bind(&budget_id)
    .fetch_one(&admin_pool)
    .await?;
    assert_eq!(
        budget_alerts_audit, 2,
        "80% and 100% triggers must each fire once without duplicates"
    );

    let budget_alerts_outbox: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM notification_outbox WHERE event_type = 'cost.budget_threshold' AND tenant_user_id = $1",
    )
    .bind(seed.alice_id.0)
    .fetch_one(&admin_pool)
    .await?;
    assert_eq!(budget_alerts_outbox, 2);

    // Real POST /api/v1/instances MUST be rejected (403/422) with budget-exceeded reason when pause_create_on_exceeded=true
    let create_req_body = json!({
        "account_id": seed.acc_1_id.0,
        "region": "us-east-1",
        "blueprint_id": "ubuntu_24_04",
        "bundle_id": "nano_3_0",
        "ssh_key_id": ssh_key_id,
        "name_prefix": "budget-paused-vm",
        "count": 1
    });
    let (st_blocked, _, err_blocked) = send_http(
        addr,
        "POST",
        "/api/v1/instances",
        &[
            ("Authorization", "Bearer tok-alice"),
            (IDEMPOTENCY_KEY_HEADER.as_str(), "create-when-paused"),
        ],
        Some(&create_req_body),
    )
    .await?;
    assert!(
        st_blocked == 403 || st_blocked == 409 || st_blocked == 422,
        "expected 403/409/422 when pause_create_on_exceeded=true, got {st_blocked}: {err_blocked}"
    );
    let err_txt = err_blocked.to_string().to_ascii_lowercase();
    assert!(
        err_txt.contains("budget") || err_txt.contains("quota"),
        "error message must mention budget/quota: {err_blocked}"
    );

    // 3. Toggle pause_create_on_exceeded = false -> alert-only, real POST /api/v1/instances SUCCEEDS!
    let (st_patch, _, patched) = send_http(
        addr,
        "PATCH",
        &format!("/api/v1/cost/budgets/{budget_id}"),
        &[("Authorization", "Bearer tok-alice")],
        Some(&json!({
            "name": "Alice Toggle Budget",
            "scope_type": "user",
            "scope_id": seed.alice_id.0,
            "limit_amount": { "amount_minor": 10000000, "scale": 6, "currency": "USD" },
            "alert_percentages": [80, 100],
            "pause_create_on_exceeded": false,
            "credit_expiry_warn_days": 7
        })),
    )
    .await?;
    assert_eq!(st_patch, 200, "patch={patched}");
    assert_eq!(patched["pause_create_on_exceeded"], false);

    assert!(repo
        .is_create_paused_by_budget(&alice_p, now)
        .await?
        .is_none());

    let (st_allowed, _, allowed_body) = send_http(
        addr,
        "POST",
        "/api/v1/instances",
        &[
            ("Authorization", "Bearer tok-alice"),
            (IDEMPOTENCY_KEY_HEADER.as_str(), "create-when-alert-only"),
        ],
        Some(&create_req_body),
    )
    .await?;
    assert!(
        st_allowed == 201 || st_allowed == 202,
        "expected 201/202 when pause_create_on_exceeded=false (alert-only), got {st_allowed}: {allowed_body}"
    );

    let eval_off = evaluate_budget_thresholds(&BudgetEvaluationInput {
        budget_id,
        budget_name: "Alice Toggle Budget".to_string(),
        scope_type: "user".to_string(),
        tenant_user_id: Some(seed.alice_id),
        cloud_account_id: None,
        billing_period_month: month_start,
        currency: Currency::USD,
        limit: money_from_decimal_str("10.00", Currency::USD)?,
        mtd_actual_spend: None,
        committed_estimate_spend: money_from_decimal_str("10.50", Currency::USD)?,
        forecast_spend: None,
        alert_percentages: vec![80, 100],
        pause_create_on_exceed: false,
    })?;
    assert!(!eval_off.should_pause_create);
    assert!(!eval_off.triggers.is_empty());

    pools.close().await;
    admin_pool.close().await;
    pg.cleanup().await;
    Ok(())
}
