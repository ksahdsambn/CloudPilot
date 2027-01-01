//! Stage D task D34 integration test suite (`UI-01`, `COST-01`, `TRF-01..03`).
//!
//! Real PostgreSQL 17 (Forced RLS on `cp_app`) + `SimClock` integration suite covering:
//! 1. `build_router(AppState::default())` route safety (zero overlapping method routes), 401/403/422, API token `read` scope, `X-Request-Id`
//! 2. `super_admin` (`global` vs `personal`) vs `member` vs `readonly` isolation & zero cross-tenant leakage
//! 3. Non-zero-filled `PermissionDenied`/`Unavailable`/`Delayed`/`Empty` cost & credits, non-zero-filled missing/stale traffic windows, and instant `SimClock` freshness transition
//! 4. 3-level traffic ledger, budgets, credit expiry, breaker locks, destruction countdowns, recent jobs, `OverviewRepo` trait, and OpenAPI schema parity

mod harness;

use chrono::{DateTime, Datelike, Duration as ChronoDuration, NaiveDate, TimeZone, Utc};
use cloudpilot::runtime::TowerServiceExt;
use cp_core::{BreakerLockStatus, BucketStatus, Clock, DestructionState, JobState, OverviewRepo};
use cp_db::repos::d34::{D34Repo, OverviewScope};
use cp_domain::overview::TrafficFreshnessStatus;
use cp_http::common::http::StatusCode;
use cp_http::common::{with_request_id_layer, AppState, X_REQUEST_ID_HEADER};
use cp_http::routes::build_router;
use harness::D34TestEnv;
use serde_json::Value;
use std::sync::Arc;

fn dt(y: i32, m: u32, d: u32, h: u32, min: u32, s: u32) -> DateTime<Utc> {
    Utc.with_ymd_and_hms(y, m, d, h, min, s).unwrap()
}

fn d(y: i32, m: u32, day: u32) -> NaiveDate {
    NaiveDate::from_ymd_opt(y, m, day).unwrap()
}

fn month(y: i32, m: u32) -> NaiveDate {
    NaiveDate::from_ymd_opt(y, m, 1).unwrap()
}

fn next_month(month_start: NaiveDate) -> NaiveDate {
    let (y, m) = if month_start.month() == 12 {
        (month_start.year() + 1, 1)
    } else {
        (month_start.year(), month_start.month() + 1)
    };
    NaiveDate::from_ymd_opt(y, m, 1).unwrap()
}

#[tokio::test]
async fn t01_build_router_safety_auth_scope_and_validation() -> anyhow::Result<()> {
    // 1. Verify full build_router(AppState::default()) compiles & merges with ZERO overlapping method routes.
    let bare_router = with_request_id_layer(build_router(AppState::default()));
    let unauth_req = cp_http::common::http::Request::builder()
        .method(cp_http::common::http::Method::GET)
        .uri("/api/v1/overview")
        .body(cloudpilot::runtime::Body::empty())?;
    let unauth_resp = bare_router.clone().oneshot(unauth_req).await?;
    assert_eq!(unauth_resp.status(), StatusCode::UNAUTHORIZED);
    assert!(unauth_resp.headers().contains_key(X_REQUEST_ID_HEADER));

    let env = D34TestEnv::start_at(dt(2026, 12, 15, 12, 0, 0)).await?;

    // 2. Unauthenticated -> 401
    let (st, hdrs, _) = env.get_overview_http(None, None).await?;
    assert_eq!(st, StatusCode::UNAUTHORIZED);
    assert!(hdrs.contains_key(X_REQUEST_ID_HEADER));

    // 3. API token missing `read` scope (`dns:read` only) -> 403
    let (st, _, body) = env
        .get_overview_http(Some("tok_alice_dns_only"), None)
        .await?;
    assert_eq!(st, StatusCode::FORBIDDEN, "body: {body}");

    // 4. API token with explicit `read` scope -> 200 personal
    let (st, hdrs, body) = env.get_overview_http(Some("tok_alice_read"), None).await?;
    assert_eq!(st, StatusCode::OK, "body: {body}");
    assert!(hdrs.contains_key(X_REQUEST_ID_HEADER));
    assert_eq!(body["scope"], "personal");

    // 5. Invalid `scope` query parameter -> 422 ValidationError
    let (st, _, _) = env
        .get_overview_http(Some("tok_admin"), Some("tenant_all"))
        .await?;
    assert_eq!(st, StatusCode::UNPROCESSABLE_ENTITY);

    // 6. Member & Readonly CANNOT request `scope=global` -> 403 Forbidden
    let (st, _, _) = env
        .get_overview_http(Some("tok_alice"), Some("global"))
        .await?;
    assert_eq!(st, StatusCode::FORBIDDEN);

    let (st, _, _) = env
        .get_overview_http(Some("tok_ro"), Some("global"))
        .await?;
    assert_eq!(st, StatusCode::FORBIDDEN);

    env.cleanup().await;
    Ok(())
}

#[tokio::test]
async fn t02_role_and_scope_isolation_and_rls_zero_leakage() -> anyhow::Result<()> {
    let wall_now = Utc::now();
    let now = dt(wall_now.year(), wall_now.month(), 15, 12, 0, 0);
    let m = month(wall_now.year(), wall_now.month());
    let next_m = next_month(m);
    let env = D34TestEnv::start_at(now).await?;

    let acct = env.seed_cloud_account("111122223333", "main-aws").await?;
    env.seed_catalog_bundle("us-east-1", "nano_3_0", "nano_3_0", Some("5.00"))
        .await?;
    env.seed_catalog_bundle("us-east-1", "micro_3_0", "micro_3_0", Some("7.00"))
        .await?;

    // Alice owns 2 instances: 1 running + breaker locked, 1 stopped + unmonitored
    let alice_inst_1 = env
        .seed_instance(
            acct,
            "111122223333",
            Some(env.users.alice.user_id),
            "us-east-1",
            "alice-web-1",
            "nano_3_0",
            "nano_3_0",
            "running",
            "active",
            false,
            true,
        )
        .await?;
    let _alice_inst_2 = env
        .seed_instance(
            acct,
            "111122223333",
            Some(env.users.alice.user_id),
            "us-east-1",
            "alice-box-2",
            "nano_3_0",
            "nano_3_0",
            "stopped",
            "active",
            true,
            false,
        )
        .await?;

    // Bob owns 1 running instance, plus 1 unassigned instance exists in account
    let bob_inst = env
        .seed_instance(
            acct,
            "111122223333",
            Some(env.users.bob.user_id),
            "us-east-1",
            "bob-secret-box",
            "micro_3_0",
            "micro_3_0",
            "running",
            "active",
            false,
            false,
        )
        .await?;
    let _unassigned_inst = env
        .seed_instance(
            acct,
            "111122223333",
            None,
            "us-east-1",
            "unassigned-node",
            "micro_3_0",
            "micro_3_0",
            "unknown",
            "suspected_missing",
            false,
            false,
        )
        .await?;

    // Traffic: Alice 3 GiB, Bob 9 GiB, Shared Pool 12 GiB / 512 GiB
    env.seed_user_quota(env.users.alice.user_id, Some(100_000_000_000))
        .await?;
    env.insert_bucket_300s(
        alice_inst_1,
        Some(env.users.alice.user_id),
        acct,
        m,
        now - ChronoDuration::minutes(5),
        Some(1_000_000_000),
        Some(2_000_000_000),
        BucketStatus::Valid,
    )
    .await?;
    env.insert_bucket_300s(
        bob_inst,
        Some(env.users.bob.user_id),
        acct,
        m,
        now - ChronoDuration::minutes(5),
        Some(4_000_000_000),
        Some(5_000_000_000),
        BucketStatus::Valid,
    )
    .await?;
    env.seed_shared_pool_ledger(
        acct,
        "us-east-1",
        "nano_3_0",
        m,
        Some(512_000_000_000),
        5_000_000_000,
        7_000_000_000,
    )
    .await?;

    // Global Cost Explorer ($99.00) & Credit ($150.00) — MUST NEVER leak to member/readonly or personal scope
    env.seed_cost_snapshot(
        acct,
        "AmazonLightsail",
        m,
        next_m,
        "monthly",
        Some("99.00"),
        "available",
        "cost_explorer",
    )
    .await?;
    env.seed_credit_balance(
        acct,
        "111122223333",
        "cred_secret_pool",
        "Admin Enterprise Credit",
        Some("150.00"),
        Some(now + ChronoDuration::days(30)),
        "available",
    )
    .await?;

    // User allocations: Alice $10.00, Bob $42.00
    env.seed_user_cost_allocation(
        env.users.alice.user_id,
        acct,
        Some(alice_inst_1),
        m,
        Some("10.00"),
        "instance_hours",
    )
    .await?;
    env.seed_user_cost_allocation(
        env.users.bob.user_id,
        acct,
        Some(bob_inst),
        m,
        Some("42.00"),
        "instance_hours",
    )
    .await?;

    // Alerts & jobs for Alice vs Bob
    env.seed_breaker_lock(
        alice_inst_1,
        env.users.alice.user_id,
        acct,
        m,
        BreakerLockStatus::Active,
    )
    .await?;
    env.seed_destruction_countdown(
        bob_inst,
        env.users.bob.user_id,
        acct,
        DestructionState::CountdownWaiting,
        Some(now + ChronoDuration::hours(2)),
    )
    .await?;
    env.seed_job(
        Some(env.users.alice.user_id),
        Some(acct),
        Some(alice_inst_1),
        "instance.stop",
        JobState::Succeeded,
    )
    .await?;
    env.seed_job(
        Some(env.users.bob.user_id),
        Some(acct),
        Some(bob_inst),
        "instance.destroy",
        JobState::Running,
    )
    .await?;

    // --- 1. Alice (member) personal scope ---
    let (st, _, alice_body) = env
        .get_overview_http(Some("tok_alice"), Some("personal"))
        .await?;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(alice_body["scope"], "personal");
    assert_eq!(alice_body["instance_counts"]["total"], 2);
    assert_eq!(alice_body["instance_counts"]["running"], 1);
    assert_eq!(alice_body["instance_counts"]["stopped"], 1);
    assert_eq!(alice_body["instance_counts"]["locked"], 1);
    assert_eq!(alice_body["instance_counts"]["pending_destruction"], 0);
    assert_eq!(
        alice_body["traffic_summary"]["total_used_bytes"],
        3_000_000_000_i64
    );
    assert_eq!(
        alice_body["traffic_summary"]["total_quota_bytes"],
        100_000_000_000_i64
    );
    assert_eq!(alice_body["cost_summary"]["availability"], "available");
    assert_eq!(
        alice_body["cost_summary"]["currency_summaries"][0]["current_month_spend"]["amount_minor"],
        10_000_000
    );
    // Credits strictly masked as permission_denied without zero-filling!
    assert_eq!(
        alice_body["credits_summary"]["availability"],
        "permission_denied"
    );
    assert_eq!(
        alice_body["credits_summary"]["credits"]
            .as_array()
            .unwrap()
            .len(),
        0
    );
    // Zero leakage of Bob's countdown, Bob's job, or global $99 cost
    let alice_json = alice_body.to_string();
    assert!(!alice_json.contains("bob-secret-box"));
    assert!(!alice_json.contains("Admin Enterprise Credit"));
    assert!(!alice_json.contains("instance.destroy"));
    assert_eq!(alice_body["recent_jobs"].as_array().unwrap().len(), 1);
    assert_eq!(alice_body["recent_jobs"][0]["job_type"], "instance.stop");

    // --- 2. Bob (member) personal scope ---
    let (st, _, bob_body) = env.get_overview_http(Some("tok_bob"), None).await?;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(bob_body["scope"], "personal");
    assert_eq!(bob_body["instance_counts"]["total"], 1);
    assert_eq!(bob_body["instance_counts"]["pending_destruction"], 1);
    assert_eq!(
        bob_body["traffic_summary"]["total_used_bytes"],
        9_000_000_000_i64
    );
    assert_eq!(
        bob_body["cost_summary"]["currency_summaries"][0]["current_month_spend"]["amount_minor"],
        42_000_000
    );
    assert!(!bob_body.to_string().contains("alice-web-1"));
    assert_eq!(bob_body["recent_jobs"].as_array().unwrap().len(), 1);
    assert_eq!(bob_body["recent_jobs"][0]["job_type"], "instance.destroy");

    // --- 3. Readonly user (bob_ro) with no resources of their own ---
    let (st, _, ro_body) = env
        .get_overview_http(Some("tok_ro"), Some("personal"))
        .await?;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(ro_body["scope"], "personal");
    assert_eq!(ro_body["instance_counts"]["total"], 0);
    assert_eq!(ro_body["traffic_summary"]["total_used_bytes"], 0);
    assert_eq!(ro_body["cost_summary"]["availability"], "empty");
    assert_eq!(
        ro_body["credits_summary"]["availability"],
        "permission_denied"
    );
    assert_eq!(ro_body["pending_alerts"].as_array().unwrap().len(), 0);
    assert_eq!(ro_body["recent_jobs"].as_array().unwrap().len(), 0);

    // --- 4. SuperAdmin global scope ---
    let (st, _, admin_global) = env
        .get_overview_http(Some("tok_admin"), Some("global"))
        .await?;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(admin_global["scope"], "global");
    assert_eq!(admin_global["instance_counts"]["total"], 4); // 2 alice + 1 bob + 1 unassigned
    assert_eq!(admin_global["instance_counts"]["running"], 2);
    assert_eq!(admin_global["instance_counts"]["stopped"], 1);
    assert_eq!(admin_global["instance_counts"]["locked"], 1);
    assert_eq!(admin_global["instance_counts"]["pending_destruction"], 1);
    assert_eq!(
        admin_global["traffic_summary"]["total_used_bytes"],
        12_000_000_000_i64
    );
    assert_eq!(
        admin_global["traffic_summary"]["total_quota_bytes"],
        512_000_000_000_i64
    );
    assert_eq!(admin_global["cost_summary"]["availability"], "available");
    assert_eq!(
        admin_global["cost_summary"]["currency_summaries"][0]["current_month_spend"]
            ["amount_minor"],
        99_000_000
    );
    assert_eq!(admin_global["credits_summary"]["availability"], "available");
    assert_eq!(
        admin_global["credits_summary"]["credits"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    assert_eq!(admin_global["recent_jobs"].as_array().unwrap().len(), 2);

    // --- 5. SuperAdmin personal scope (strictly excludes Alice/Bob/global cost/credits!) ---
    let (st, _, admin_personal) = env
        .get_overview_http(Some("tok_admin"), Some("personal"))
        .await?;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(admin_personal["scope"], "personal");
    assert_eq!(admin_personal["instance_counts"]["total"], 0);
    assert_eq!(admin_personal["traffic_summary"]["total_used_bytes"], 0);
    assert_eq!(admin_personal["cost_summary"]["availability"], "empty");
    assert!(admin_personal.get("credits_summary").is_none());
    assert_eq!(admin_personal["recent_jobs"].as_array().unwrap().len(), 0);

    // --- 6. OverviewRepo trait verification (SystemClock default + injected SimClock + rollover) ---
    let trait_summary = env.d34_repo.get_overview(&env.users.alice).await?;
    assert_eq!(trait_summary.total_instances, 2);
    assert_eq!(trait_summary.running_instances, 1);
    assert_eq!(trait_summary.breaker_locked_instances, 1);
    assert_eq!(trait_summary.month_bytes_in, 1_000_000_000);
    assert_eq!(trait_summary.month_bytes_out, 2_000_000_000);
    assert_eq!(trait_summary.month_estimated_cost.amount_minor, 10_000_000);

    let clock_dyn: Arc<dyn Clock> = Arc::clone(&env.clock) as Arc<dyn Clock>;
    let clocked_repo = D34Repo::with_clock(env.pools.app.clone(), clock_dyn);
    let clocked_summary = clocked_repo.get_overview(&env.users.alice).await?;
    assert_eq!(clocked_summary.total_instances, 2);
    assert_eq!(clocked_summary.running_instances, 1);
    assert_eq!(clocked_summary.breaker_locked_instances, 1);
    assert_eq!(clocked_summary.month_bytes_in, 1_000_000_000);
    assert_eq!(clocked_summary.month_bytes_out, 2_000_000_000);
    assert_eq!(
        clocked_summary.month_estimated_cost.amount_minor,
        10_000_000
    );
    assert_eq!(clocked_summary.updated_at, now);

    let service_summary = env
        .overview_service
        .get_overview_summary(&env.users.alice)
        .await?;
    assert_eq!(service_summary.month_bytes_in, 1_000_000_000);
    assert_eq!(service_summary.month_bytes_out, 2_000_000_000);
    assert_eq!(
        service_summary.month_estimated_cost.amount_minor,
        10_000_000
    );
    assert_eq!(service_summary.updated_at, now);

    // Advance SimClock across month/year rollover while SystemClock remains in `m`:
    // both D34Repo::with_clock and OverviewService must isolate the new month deterministically.
    let rolled_at = dt(next_m.year(), next_m.month(), 1, 0, 5, 0);
    env.clock.set(rolled_at);
    let rolled_summary = clocked_repo.get_overview(&env.users.alice).await?;
    assert_eq!(rolled_summary.total_instances, 2);
    assert_eq!(rolled_summary.month_bytes_in, 0);
    assert_eq!(rolled_summary.month_bytes_out, 0);
    // Personal scope without a `next_m` allocation falls back to Lightsail catalog estimate (2 * $5.00).
    assert_eq!(rolled_summary.month_estimated_cost.amount_minor, 10_000_000);
    assert_eq!(rolled_summary.updated_at, rolled_at);

    let rolled_admin_summary = clocked_repo.get_overview(&env.users.admin).await?;
    assert_eq!(rolled_admin_summary.month_bytes_in, 0);
    assert_eq!(rolled_admin_summary.month_bytes_out, 0);
    assert_eq!(rolled_admin_summary.month_estimated_cost.amount_minor, 0);
    assert_eq!(rolled_admin_summary.updated_at, rolled_at);

    let rolled_service_summary = env
        .overview_service
        .get_overview_summary(&env.users.alice)
        .await?;
    assert_eq!(rolled_service_summary.month_bytes_in, 0);
    assert_eq!(rolled_service_summary.month_bytes_out, 0);
    assert_eq!(
        rolled_service_summary.month_estimated_cost.amount_minor,
        10_000_000
    );
    assert_eq!(rolled_service_summary.updated_at, rolled_at);

    env.cleanup().await;
    Ok(())
}

#[tokio::test]
async fn t03_non_zero_filled_cost_and_missing_stale_traffic_with_sim_clock() -> anyhow::Result<()> {
    let t0 = dt(2026, 12, 10, 12, 0, 0);
    let m = month(2026, 12);
    let env = D34TestEnv::start_at(t0).await?;

    let acct = env
        .seed_cloud_account("222233334444", "billing-edge")
        .await?;
    let alice_inst = env
        .seed_instance(
            acct,
            "222233334444",
            Some(env.users.alice.user_id),
            "us-east-1",
            "alice-gap-box",
            "unpriced_bundle",
            "unpriced_group",
            "running",
            "active",
            false,
            false,
        )
        .await?;

    // 1. PermissionDenied cost & credits (never zero-filled!)
    env.seed_cost_snapshot(
        acct,
        "AmazonLightsail",
        m,
        month(2027, 1),
        "monthly",
        None,
        "permission_denied",
        "cost_explorer",
    )
    .await?;
    env.seed_credit_balance(
        acct,
        "222233334444",
        "__status_denied",
        "AccessDenied",
        None,
        None,
        "permission_denied",
    )
    .await?;

    let _ = env
        .overview_service
        .get_overview(&env.users.admin, OverviewScope::Global)
        .await?;
    let (st, _, body) = env
        .get_overview_http(Some("tok_admin"), Some("global"))
        .await?;
    assert_eq!(st, StatusCode::OK, "body: {body}");
    assert_eq!(body["cost_summary"]["availability"], "permission_denied");
    assert_eq!(
        body["cost_summary"]["currency_summaries"]
            .as_array()
            .unwrap()
            .len(),
        0
    );
    assert_eq!(
        body["cost_summary"]["daily_trend"]
            .as_array()
            .unwrap()
            .len(),
        0
    );
    assert_eq!(body["credits_summary"]["availability"], "permission_denied");
    assert_eq!(
        body["credits_summary"]["credits"].as_array().unwrap().len(),
        0
    );

    // 2. Unavailable cost -> never zero-filled
    env.seed_cost_snapshot(
        acct,
        "AmazonLightsail",
        m,
        month(2027, 1),
        "monthly",
        None,
        "unavailable",
        "cost_explorer",
    )
    .await?;
    let _ = env
        .overview_service
        .get_overview(&env.users.admin, OverviewScope::Global)
        .await?;
    let (st, _, body) = env
        .get_overview_http(Some("tok_admin"), Some("global"))
        .await?;
    assert_eq!(st, StatusCode::OK, "body: {body}");
    assert_eq!(body["cost_summary"]["availability"], "unavailable");
    assert_eq!(
        body["cost_summary"]["currency_summaries"]
            .as_array()
            .unwrap()
            .len(),
        0
    );

    // 3. Delayed cost -> explicit delayed status
    env.seed_cost_snapshot(
        acct,
        "AmazonLightsail",
        m,
        month(2027, 1),
        "monthly",
        Some("12.00"),
        "delayed",
        "cost_explorer",
    )
    .await?;
    let _ = env
        .overview_service
        .get_overview(&env.users.admin, OverviewScope::Global)
        .await?;
    let (st, _, body) = env
        .get_overview_http(Some("tok_admin"), Some("global"))
        .await?;
    assert_eq!(st, StatusCode::OK, "body: {body}");
    assert_eq!(body["cost_summary"]["availability"], "delayed");

    // 4. Member with missing catalog bundle price & NULL allocation -> `unavailable`, NOT $0
    env.seed_user_cost_allocation(
        env.users.alice.user_id,
        acct,
        Some(alice_inst),
        m,
        None,
        "missing_catalog",
    )
    .await?;
    let (st, _, alice_body) = env
        .get_overview_http(Some("tok_alice"), Some("personal"))
        .await?;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(alice_body["cost_summary"]["availability"], "unavailable");
    assert_eq!(
        alice_body["cost_summary"]["currency_summaries"]
            .as_array()
            .unwrap()
            .len(),
        0
    );

    // 5. Missing traffic window (Day 10 valid, Day 11 missing -> Day 11 MUST be `null`, never 0!)
    //    and instant SimClock transition from Fresh -> Stale (zero sleep!)
    let valid_start = t0 - ChronoDuration::minutes(5);
    env.insert_bucket_300s(
        alice_inst,
        Some(env.users.alice.user_id),
        acct,
        m,
        valid_start,
        Some(1_500_000_000),
        Some(1_500_000_000),
        BucketStatus::Valid,
    )
    .await?;

    let dash_fresh = env
        .overview_service
        .get_overview(&env.users.alice, OverviewScope::Personal)
        .await?;
    assert_eq!(
        dash_fresh.traffic.freshness.status,
        TrafficFreshnessStatus::Fresh
    );
    assert!(!dash_fresh.traffic.freshness.stale);
    assert_eq!(dash_fresh.traffic.trend.len(), 1);
    assert_eq!(dash_fresh.traffic.trend[0].bytes, Some(3_000_000_000));

    // Advance SimClock by 1200s (> 900s default stale_after_seconds) instantaneously!
    env.clock.advance(ChronoDuration::seconds(1200));
    let dash_stale = env
        .overview_service
        .get_overview(&env.users.alice, OverviewScope::Personal)
        .await?;
    assert_eq!(
        dash_stale.traffic.freshness.status,
        TrafficFreshnessStatus::Stale
    );
    assert!(dash_stale.traffic.freshness.stale);
    assert!(dash_stale
        .pending_alerts
        .iter()
        .any(|a| a["kind"] == "traffic_freshness"));

    // Insert a missing-bucket day (Dec 11) and verify trend[1].bytes is JSON `null` (not 0)
    env.insert_bucket_300s(
        alice_inst,
        Some(env.users.alice.user_id),
        acct,
        m,
        dt(2026, 12, 11, 0, 0, 0),
        None,
        None,
        BucketStatus::Missing,
    )
    .await?;
    let (st, _, body) = env
        .get_overview_http(Some("tok_alice"), Some("personal"))
        .await?;
    assert_eq!(st, StatusCode::OK);
    let trend = body["traffic_summary"]["trend"].as_array().unwrap();
    assert_eq!(trend.len(), 2);
    assert_eq!(trend[0]["date"], "2026-12-10");
    assert_eq!(trend[0]["bytes"], 3_000_000_000_i64);
    assert_eq!(trend[0]["completeness"], "complete");
    assert_eq!(trend[1]["date"], "2026-12-11");
    assert_eq!(trend[1]["bytes"], Value::Null);
    assert_eq!(trend[1]["completeness"], "missing");

    env.cleanup().await;
    Ok(())
}

#[tokio::test]
async fn t04_3_level_traffic_budgets_alerts_and_openapi_schema_parity() -> anyhow::Result<()> {
    let now = dt(2026, 12, 20, 10, 0, 0);
    let m = month(2026, 12);
    let env = D34TestEnv::start_at(now).await?;

    let acct = env.seed_cloud_account("333344445555", "prod-eu").await?;
    let inst = env
        .seed_instance(
            acct,
            "333344445555",
            Some(env.users.alice.user_id),
            "eu-central-1",
            "eu-app-1",
            "nano_3_0",
            "nano_3_0",
            "running",
            "active",
            false,
            true,
        )
        .await?;

    // 3-level traffic + pending verification ledger
    env.insert_bucket_300s(
        inst,
        Some(env.users.alice.user_id),
        acct,
        m,
        now - ChronoDuration::minutes(5),
        Some(250_000_000),
        Some(750_000_000),
        BucketStatus::Valid,
    )
    .await?;
    env.seed_shared_pool_ledger(
        acct,
        "eu-central-1",
        "nano_3_0",
        m,
        Some(1_024_000_000_000),
        250_000_000,
        750_000_000,
    )
    .await?;
    env.seed_pending_verification(
        acct,
        inst,
        m,
        now - ChronoDuration::minutes(10),
        &[env.users.alice.user_id],
    )
    .await?;

    // Cost daily + monthly + expiring credit (in 5 days) + exceeded global budget
    env.seed_cost_snapshot(
        acct,
        "AmazonLightsail",
        d(2026, 12, 19),
        d(2026, 12, 20),
        "daily",
        Some("3.25"),
        "available",
        "cost_explorer",
    )
    .await?;
    env.seed_cost_snapshot(
        acct,
        "AmazonLightsail",
        m,
        month(2027, 1),
        "monthly",
        Some("65.00"),
        "available",
        "cost_explorer",
    )
    .await?;
    env.seed_credit_balance(
        acct,
        "333344445555",
        "cred_expiring",
        "Expiring Startup Credit",
        Some("50.00"),
        Some(now + ChronoDuration::days(5)),
        "available",
    )
    .await?;
    env.seed_cost_budget(
        "global",
        None,
        None,
        m,
        "50.00",
        Some("65.00"),
        "0.00",
        true,
    )
    .await?;

    // Active breaker, active countdown, unknown_outcome job, retrying job, failed notification
    let cd_id = env
        .seed_destruction_countdown(
            inst,
            env.users.alice.user_id,
            acct,
            DestructionState::CountdownWaiting,
            Some(now + ChronoDuration::minutes(30)),
        )
        .await?;
    env.seed_breaker_lock(
        inst,
        env.users.alice.user_id,
        acct,
        m,
        BreakerLockStatus::Active,
    )
    .await?;
    env.seed_job(
        Some(env.users.alice.user_id),
        Some(acct),
        Some(inst),
        "instance.start",
        JobState::UnknownOutcome,
    )
    .await?;
    env.seed_job(
        Some(env.users.alice.user_id),
        Some(acct),
        Some(inst),
        "instance.stop",
        JobState::Retrying,
    )
    .await?;
    env.seed_failed_notification(
        env.users.alice.user_id,
        "Telegram channel timeout",
        "Failed after 5 retries",
    )
    .await?;

    // Domain service check for 3-level traffic ledger
    let dash = env
        .overview_service
        .get_overview(&env.users.admin, OverviewScope::Global)
        .await?;
    assert_eq!(
        dash.traffic.freshness.status,
        TrafficFreshnessStatus::PendingVerification
    );
    let pools = dash.traffic.ledger_levels.shared_pools.as_ref().unwrap();
    assert_eq!(pools.pool_count, 1);
    assert_eq!(pools.pending_verification_ledger_count, 1);

    // HTTP OpenAPI schema parity check
    let (st, hdrs, body) = env
        .get_overview_http(Some("tok_admin"), Some("global"))
        .await?;
    assert_eq!(st, StatusCode::OK);
    assert!(hdrs.contains_key(X_REQUEST_ID_HEADER));

    // Top-level required fields in OpenAPI OverviewResponse
    for key in [
        "scope",
        "instance_counts",
        "traffic_summary",
        "cost_summary",
        "credits_summary",
        "pending_alerts",
        "recent_jobs",
        "generated_at",
    ] {
        assert!(
            body.get(key).is_some(),
            "missing required top-level field: {key}"
        );
    }

    // instance_counts required fields
    let ic = &body["instance_counts"];
    for key in [
        "total",
        "running",
        "stopped",
        "locked",
        "pending_destruction",
    ] {
        assert!(ic[key].is_i64(), "instance_counts.{key} must be integer");
    }

    // traffic_summary required fields
    let ts = &body["traffic_summary"];
    assert_eq!(ts["total_used_bytes"], 1_000_000_000_i64);
    assert_eq!(ts["total_quota_bytes"], 1_024_000_000_000_i64);
    assert!(ts["trend"].is_array());

    // cost_summary required fields + daily_trend
    let cs = &body["cost_summary"];
    for key in [
        "period",
        "availability",
        "currency_summaries",
        "daily_trend",
        "updated_at",
    ] {
        assert!(cs.get(key).is_some(), "missing cost_summary.{key}");
    }
    assert_eq!(cs["daily_trend"].as_array().unwrap().len(), 1);
    assert_eq!(cs["daily_trend"][0]["date"], "2026-12-19");
    assert_eq!(cs["daily_trend"][0]["amount"]["amount_minor"], 3_250_000);
    assert_eq!(cs["daily_trend"][0]["amount"]["scale"], 6);
    assert_eq!(cs["daily_trend"][0]["amount"]["currency"], "USD");

    // pending_alerts contains all alert kinds + countdown_id for OverviewView cancel action
    let alerts = body["pending_alerts"].as_array().unwrap();
    let kinds: Vec<&str> = alerts.iter().filter_map(|a| a["kind"].as_str()).collect();
    for expected in [
        "destruction_countdown",
        "circuit_breaker",
        "job_attention",
        "cost_budget",
        "credit_expiry",
        "traffic_freshness",
        "notification_delivery",
    ] {
        assert!(
            kinds.contains(&expected),
            "expected alert kind '{expected}' in {kinds:?}"
        );
    }
    let cd_alert = alerts
        .iter()
        .find(|a| a["kind"] == "destruction_countdown")
        .unwrap();
    assert_eq!(cd_alert["countdown_id"], cd_id.to_string());
    assert_eq!(cd_alert["route"], "/traffic/countdowns");

    // recent_jobs OpenAPI JobSummary parity
    let jobs = body["recent_jobs"].as_array().unwrap();
    assert_eq!(jobs.len(), 2);
    for job in jobs {
        for key in [
            "id",
            "job_type",
            "status",
            "attempt_count",
            "max_attempts",
            "created_at",
            "updated_at",
        ] {
            assert!(job.get(key).is_some(), "missing recent_jobs[].{key}");
        }
    }
    let retrying = jobs.iter().find(|j| j["status"] == "retrying").unwrap();
    assert!(retrying["next_retry_at"].is_string());

    env.cleanup().await;
    Ok(())
}
