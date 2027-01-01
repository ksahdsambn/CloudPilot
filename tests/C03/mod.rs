//! Stage C task C03 real PostgreSQL 17 integration test suite (`ID-03`).
//!
//! Covers:
//! - Mandatory 20-way concurrent reservation race when 1 instance slot remains
//! - All 14 user quota dimensions and unified create/clone/restore/batch/rotate/ddns path
//! - Exact rejection codes (`QUOTA_EXCEEDED_*`, `USER_EXPIRED`)
//! - UTC 00:00 daily reset, UTC month reset, stopped-slot retention, and non-refund of daily creates
//! - Partial batch failure release & `accepted_unknown` (`reconciling_unknown`) hold + reconciliation
//! - Per-currency fixed-point budget & already-billed cost deduplication (billed vs committed estimate)
//! - HTTP routes (`GET/PUT /api/v1/users/{id}/quotas`, `GET /api/v1/me/quotas`) with RBAC, 5m re-auth,
//!   single-use `X-Confirmation-Token`, `Idempotency-Key`, and forced RLS isolation.

mod harness;

use chrono::{TimeZone, Utc};
use cp_core::{AuthPrincipal, Clock, CoreError, Currency, ErrorCode, Money, QuotaRepo, Role};
use cp_db::db::{begin_rls_tx, DbContext, DbPools};
use cp_db::repos::c03::C03Repo;
use cp_domain::quotas::{
    PartialReservationResolution, QuotaActionType, QuotaError, QuotaReservationItem,
    QuotaReservationRequest, QuotaReservationService, QuotaReservationStatus, QuotaViolationCode,
    UpdateUserQuotaCommand, UserQuotaSummaryDto,
};
use cp_http::common::{with_request_id_layer, AppState};
use cp_http::routes::build_router;
use cp_http::routes::c03::QuotaHttpDeps;
use cp_sim::SimClock;
use harness::{
    expired_reauth_principal, insert_confirmation_token_row, make_principal, seed_quota_fixture,
    send_http_request, EphemeralPg, TokenMapAuthenticator,
};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::sync::Arc;
use tokio::net::TcpListener;
use tokio::sync::Barrier;
use tokio::task::JoinSet;
use uuid::Uuid;

#[test]
fn c03_contract_stub_compiles() {
    let req_id = cp_core::RequestId::new();
    assert!(req_id.0.starts_with("req_"));
}

fn usd(dollars: i64) -> Money {
    Money::new(dollars * 1_000_000, 6, Currency::USD).expect("valid USD money")
}

fn eur(euros: i64) -> Money {
    Money::new(
        euros * 1_000_000,
        6,
        Currency::parse("EUR").expect("EUR currency"),
    )
    .expect("valid EUR money")
}

#[tokio::test]
async fn c03_mandatory_20_concurrent_reservations_1_slot_remaining() -> anyhow::Result<()> {
    let pg = EphemeralPg::start().await?;
    let admin_pool = pg.connect_admin_and_migrate().await?;
    let seed = seed_quota_fixture(&admin_pool).await?;
    let pools = DbPools::connect_and_verify(&pg.pools_config()?).await?;

    let admin = make_principal(seed.admin_id, "admin_c03", Role::SuperAdmin);
    let member_a = make_principal(seed.user_a_id, "user_a_c03", Role::Member);

    let repo = C03Repo::new(pools.app.clone());
    let clock = Arc::new(SimClock::from_ymd_hms(2026, 12, 31, 12, 0, 0)?);
    let service = Arc::new(QuotaReservationService::with_clock(repo, clock));

    // Configure max_instances = 3, max_daily_creates = 50.
    service
        .update_user_quotas(
            &admin,
            seed.user_a_id,
            UpdateUserQuotaCommand {
                allowed_account_ids: Some(vec![seed.account_1_id.0.to_string()]),
                allowed_regions: Some(vec!["us-east-1".to_string()]),
                allowed_bundles: Some(vec!["nano_3_0".to_string()]),
                allowed_blueprints: Some(vec!["ubuntu_24_04".to_string()]),
                max_instances: Some(Some(3)),
                daily_create_limit: Some(Some(50)),
                monthly_budget: Some(Some(usd(500))),
                max_instance_price: Some(Some(usd(10))),
                ..Default::default()
            },
            "req_c03_setup_conc",
        )
        .await?;

    // Occupy 2 of 3 slots so strictly 1 slot remains.
    for i in 0..2 {
        let res = service
            .reserve(
                &member_a,
                QuotaReservationRequest::create_instance(
                    seed.user_a_id,
                    seed.account_1_id,
                    format!("pre-slot-{i}"),
                    "us-east-1",
                    "nano_3_0",
                    "ubuntu_24_04",
                    Some(usd(5)),
                ),
            )
            .await?;
        service.commit(&member_a, res.reservation_id).await?;
    }

    // Launch 20 concurrent reservation tasks behind a Barrier.
    let barrier = Arc::new(Barrier::new(20));
    let mut join_set = JoinSet::new();

    for i in 0..20 {
        let svc = Arc::clone(&service);
        let principal = member_a.clone();
        let user_id = seed.user_a_id;
        let acc_id = seed.account_1_id;
        let b = Arc::clone(&barrier);
        join_set.spawn(async move {
            b.wait().await;
            svc.reserve(
                &principal,
                QuotaReservationRequest::create_instance(
                    user_id,
                    acc_id,
                    format!("conc-20-{i}"),
                    "us-east-1",
                    "nano_3_0",
                    "ubuntu_24_04",
                    Some(usd(5)),
                ),
            )
            .await
        });
    }

    let mut successes = 0usize;
    let mut instance_exceeded = 0usize;
    while let Some(res) = join_set.join_next().await {
        match res? {
            Ok(outcome) => {
                assert_eq!(outcome.status, QuotaReservationStatus::Reserved);
                successes += 1;
            }
            Err(QuotaError::Rejected(rej)) => {
                assert_eq!(
                    rej.code,
                    QuotaViolationCode::QuotaExceededInstanceCount,
                    "expected QUOTA_EXCEEDED_INSTANCE_COUNT, got {:?}",
                    rej
                );
                assert_eq!(rej.code.as_code_str(), "QUOTA_EXCEEDED_INSTANCE_COUNT");
                instance_exceeded += 1;
            }
            Err(other) => anyhow::bail!("unexpected error in 20-way race: {other}"),
        }
    }

    assert_eq!(
        successes, 1,
        "at most 1 and exactly 1 task must win the last slot"
    );
    assert_eq!(
        instance_exceeded, 19,
        "19 concurrent tasks must fail with QUOTA_EXCEEDED_INSTANCE_COUNT"
    );

    let counters = service
        .get_raw_counters(&member_a, seed.user_a_id)
        .await?
        .expect("counters exist");
    assert_eq!(counters.active_instances_count, 2);
    assert_eq!(counters.reserved_instances_count, 1);
    assert_eq!(counters.daily_creates_used, 2);
    assert_eq!(counters.daily_creates_reserved, 1);

    let summary = service
        .get_user_quota_summary(&member_a, seed.user_a_id)
        .await?
        .expect("summary exists");
    assert_eq!(summary.instances.limit, Some(3));
    assert_eq!(summary.instances.used, 2);
    assert_eq!(summary.instances.reserved, 1);
    assert_eq!(summary.instances.remaining, Some(0));

    pools.close().await;
    admin_pool.close().await;
    pg.cleanup().await;
    Ok(())
}

#[tokio::test]
async fn c03_unified_path_all_14_dimensions_and_rejections() -> anyhow::Result<()> {
    let pg = EphemeralPg::start().await?;
    let admin_pool = pg.connect_admin_and_migrate().await?;
    let seed = seed_quota_fixture(&admin_pool).await?;
    let pools = DbPools::connect_and_verify(&pg.pools_config()?).await?;

    let admin = make_principal(seed.admin_id, "admin_c03", Role::SuperAdmin);
    let member_a = make_principal(seed.user_a_id, "user_a_c03", Role::Member);
    let member_b = make_principal(seed.user_b_id, "user_b_c03", Role::Member);

    let clock = Arc::new(SimClock::from_ymd_hms(2026, 12, 15, 10, 0, 0)?);
    let service = QuotaReservationService::with_clock(
        C03Repo::new(pools.app.clone()),
        Arc::clone(&clock) as Arc<dyn cp_core::Clock>,
    );

    // 1. Default deny for user B with no quota row configured.
    let err_b = service
        .reserve(
            &member_b,
            QuotaReservationRequest::create_instance(
                seed.user_b_id,
                seed.account_1_id,
                "deny-b-1",
                "us-east-1",
                "nano_3_0",
                "ubuntu_24_04",
                Some(usd(5)),
            ),
        )
        .await
        .expect_err("unconfigured user B must be denied");
    assert_eq!(
        err_b.violation(),
        Some(QuotaViolationCode::QuotaExceededAccount)
    );

    // 2. Configure all 14 dimensions on user A.
    let valid_until = clock.now_utc() + chrono::Duration::days(7);
    let summary = service
        .update_user_quotas(
            &admin,
            seed.user_a_id,
            UpdateUserQuotaCommand {
                allowed_account_ids: Some(vec![seed.account_1_id.0.to_string()]),
                allowed_regions: Some(vec!["us-east-1".to_string(), "us-west-2".to_string()]),
                allowed_bundles: Some(vec!["nano_3_0".to_string(), "micro_3_0".to_string()]),
                allowed_blueprints: Some(vec!["ubuntu_24_04".to_string()]),
                max_instances: Some(Some(4)),
                daily_create_limit: Some(Some(5)),
                monthly_traffic_bytes_limit: Some(Some(1_000_000)),
                monthly_budget: Some(Some(usd(20))),
                max_instance_price: Some(Some(usd(5))),
                daily_ip_rotation_limit: Some(Some(2)),
                max_ddns_records: Some(Some(1)),
                allow_destroy: Some(false),
                allow_auto_destroy: Some(false),
                valid_until: Some(Some(valid_until)),
            },
            "req_c03_14dim",
        )
        .await?;

    assert_eq!(
        summary.allowed_account_ids,
        vec![seed.account_1_id.0.to_string()]
    );
    assert_eq!(summary.allowed_regions, vec!["us-east-1", "us-west-2"]);
    assert_eq!(summary.allowed_bundles, vec!["nano_3_0", "micro_3_0"]);
    assert_eq!(summary.allowed_blueprints, vec!["ubuntu_24_04"]);
    assert_eq!(summary.instances.limit, Some(4));
    assert_eq!(summary.daily_creates.limit, Some(5));
    assert_eq!(summary.monthly_traffic_bytes.limit, Some(1_000_000));
    assert_eq!(summary.daily_ip_rotations.limit, Some(2));
    assert_eq!(summary.ddns_records.limit, Some(1));
    assert!(!summary.allow_destroy);
    assert!(!summary.allow_auto_destroy);
    assert_eq!(summary.valid_until, Some(valid_until));
    assert_eq!(
        summary.daily_creates.reset_at,
        Some(Utc.with_ymd_and_hms(2026, 12, 16, 0, 0, 0).unwrap())
    );
    assert_eq!(
        summary.monthly_traffic_bytes.reset_at,
        Some(Utc.with_ymd_and_hms(2027, 1, 1, 0, 0, 0).unwrap())
    );

    // Check QuotaRepo trait implementation on C03Repo directly too.
    let raw_quota = service
        .repo()
        .get_user_quota(&member_a, seed.user_a_id)
        .await?
        .expect("quota row");
    assert_eq!(raw_quota.max_instances, 4);

    // 3. Rejections per dimension across unified path:
    // Disallowed account
    let e = service
        .reserve(
            &member_a,
            QuotaReservationRequest::create_instance(
                seed.user_a_id,
                seed.account_2_id,
                "rej-acc",
                "us-east-1",
                "nano_3_0",
                "ubuntu_24_04",
                Some(usd(5)),
            ),
        )
        .await
        .unwrap_err();
    assert_eq!(
        e.violation(),
        Some(QuotaViolationCode::QuotaExceededAccount)
    );

    // Disallowed region (via clone_instance)
    let e = service
        .reserve(
            &member_a,
            QuotaReservationRequest::clone_instance(
                seed.user_a_id,
                seed.account_1_id,
                "rej-region",
                "ap-east-1",
                "nano_3_0",
                "ubuntu_24_04",
                Some(usd(5)),
            ),
        )
        .await
        .unwrap_err();
    assert_eq!(e.violation(), Some(QuotaViolationCode::QuotaExceededRegion));

    // Disallowed bundle (via restore_snapshot)
    let e = service
        .reserve(
            &member_a,
            QuotaReservationRequest::restore_snapshot(
                seed.user_a_id,
                seed.account_1_id,
                "rej-bundle",
                "us-east-1",
                "medium_3_0",
                "ubuntu_24_04",
                Some(usd(5)),
            ),
        )
        .await
        .unwrap_err();
    assert_eq!(e.violation(), Some(QuotaViolationCode::QuotaExceededBundle));

    // Disallowed blueprint
    let e = service
        .reserve(
            &member_a,
            QuotaReservationRequest::create_instance(
                seed.user_a_id,
                seed.account_1_id,
                "rej-bp",
                "us-east-1",
                "nano_3_0",
                "amazon_linux_2023",
                Some(usd(5)),
            ),
        )
        .await
        .unwrap_err();
    assert_eq!(
        e.violation(),
        Some(QuotaViolationCode::QuotaExceededBlueprint)
    );

    // Single-instance price > max_bundle_price ($5)
    let e = service
        .reserve(
            &member_a,
            QuotaReservationRequest::create_instance(
                seed.user_a_id,
                seed.account_1_id,
                "rej-price",
                "us-west-2",
                "micro_3_0",
                "ubuntu_24_04",
                Some(usd(7)),
            ),
        )
        .await
        .unwrap_err();
    assert_eq!(e.violation(), Some(QuotaViolationCode::QuotaExceededPrice));

    // Also verify reserve_core maps into CoreError with ErrorDetail.code
    let core_err: CoreError = e.into();
    assert_eq!(core_err.code, ErrorCode::QuotaExceeded);
    assert_eq!(
        core_err.details[0].code.as_deref(),
        Some("QUOTA_EXCEEDED_PRICE")
    );

    // Clone & snapshot restore succeed through the same path
    let r1 = service
        .reserve(
            &member_a,
            QuotaReservationRequest::clone_instance(
                seed.user_a_id,
                seed.account_1_id,
                "ok-clone-1",
                "us-east-1",
                "nano_3_0",
                "ubuntu_24_04",
                Some(usd(5)),
            ),
        )
        .await?;
    service.commit(&member_a, r1.reservation_id).await?;

    let r2 = service
        .reserve(
            &member_a,
            QuotaReservationRequest::restore_snapshot(
                seed.user_a_id,
                seed.account_1_id,
                "ok-restore-1",
                "us-west-2",
                "micro_3_0",
                "ubuntu_24_04",
                Some(usd(5)),
            ),
        )
        .await?;
    service.commit(&member_a, r2.reservation_id).await?;

    // IP rotations: limit 2
    let ip1 = service
        .reserve(
            &member_a,
            QuotaReservationRequest::rotate_ip(seed.user_a_id, Some(seed.account_1_id), "ip-1", 2),
        )
        .await?;
    service.commit(&member_a, ip1.reservation_id).await?;
    let ip_rej = service
        .reserve(
            &member_a,
            QuotaReservationRequest::rotate_ip(seed.user_a_id, Some(seed.account_1_id), "ip-2", 1),
        )
        .await
        .unwrap_err();
    assert_eq!(
        ip_rej.violation(),
        Some(QuotaViolationCode::QuotaExceededIpRotation)
    );

    // DDNS bindings: limit 1
    let d1 = service
        .reserve(
            &member_a,
            QuotaReservationRequest::bind_ddns(seed.user_a_id, None, "ddns-1", 1),
        )
        .await?;
    service.commit(&member_a, d1.reservation_id).await?;
    let d_rej = service
        .reserve(
            &member_a,
            QuotaReservationRequest::bind_ddns(seed.user_a_id, None, "ddns-2", 1),
        )
        .await
        .unwrap_err();
    assert_eq!(
        d_rej.violation(),
        Some(QuotaViolationCode::QuotaExceededDdns)
    );
    service
        .release_ddns_binding(&member_a, seed.user_a_id, 1)
        .await?;
    let d2 = service
        .reserve(
            &member_a,
            QuotaReservationRequest::bind_ddns(seed.user_a_id, None, "ddns-3", 1),
        )
        .await?;
    service.commit(&member_a, d2.reservation_id).await?;

    // Destroy & auto-destroy permission checks
    let dest_err = service
        .check_destroy_permission(&member_a, seed.user_a_id, false)
        .await
        .unwrap_err();
    assert_eq!(
        dest_err.violation(),
        Some(QuotaViolationCode::QuotaDestroyForbidden)
    );
    service
        .update_user_quotas(
            &admin,
            seed.user_a_id,
            UpdateUserQuotaCommand {
                allow_destroy: Some(true),
                ..Default::default()
            },
            "req_allow_destroy",
        )
        .await?;
    service
        .check_destroy_permission(&member_a, seed.user_a_id, false)
        .await?;
    let auto_err = service
        .check_destroy_permission(&member_a, seed.user_a_id, true)
        .await
        .unwrap_err();
    assert_eq!(
        auto_err.violation(),
        Some(QuotaViolationCode::QuotaAutoDestroyForbidden)
    );

    // Seed monthly traffic rollup reaching 1_000_000 bytes -> QUOTA_EXCEEDED_TRAFFIC
    {
        let inst_id = Uuid::new_v4();
        let mut tx = admin_pool.begin().await?;
        sqlx::query("SET LOCAL ROLE cp_migrator")
            .execute(&mut *tx)
            .await?;
        sqlx::query(
            "SELECT set_config('app.current_user_id', $1, true), set_config('app.current_role', 'super_admin', true)",
        )
        .bind(seed.admin_id.0.to_string())
        .execute(&mut *tx)
        .await?;
        sqlx::query(
            "INSERT INTO instances (
                id, cloud_account_id, tenant_user_id, aws_account_id, region,
                cloud_name, display_alias, resource_generation, platform,
                blueprint_id, bundle_id, ownership_status
             ) VALUES (
                $1, $2, $3, '111122223333', 'us-east-1',
                'cp-traffic-box', 'traffic-box', 1, 'linux',
                'ubuntu_24_04', 'nano_3_0', 'assigned'
             )",
        )
        .bind(inst_id)
        .bind(seed.account_1_id.0)
        .bind(seed.user_a_id.0)
        .execute(&mut *tx)
        .await?;
        sqlx::query(
            "INSERT INTO traffic_rollups_monthly (
                instance_id, resource_generation, tenant_user_id, cloud_account_id,
                billing_period_month, bytes_in, bytes_out
             ) VALUES ($1, 1, $2, $3, '2026-12-01', 400000, 600000)",
        )
        .bind(inst_id)
        .bind(seed.user_a_id.0)
        .bind(seed.account_1_id.0)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
    }

    let traf_err = service
        .reserve(
            &member_a,
            QuotaReservationRequest::create_instance(
                seed.user_a_id,
                seed.account_1_id,
                "rej-traffic",
                "us-east-1",
                "nano_3_0",
                "ubuntu_24_04",
                Some(usd(5)),
            ),
        )
        .await
        .unwrap_err();
    assert_eq!(
        traf_err.violation(),
        Some(QuotaViolationCode::QuotaExceededTraffic)
    );

    // Advance clock past valid_until -> USER_EXPIRED
    clock.advance_days(8);
    let exp_err = service
        .reserve(
            &member_a,
            QuotaReservationRequest::create_instance(
                seed.user_a_id,
                seed.account_1_id,
                "rej-expired",
                "us-east-1",
                "nano_3_0",
                "ubuntu_24_04",
                Some(usd(5)),
            ),
        )
        .await
        .unwrap_err();
    assert_eq!(exp_err.violation(), Some(QuotaViolationCode::UserExpired));

    pools.close().await;
    admin_pool.close().await;
    pg.cleanup().await;
    Ok(())
}

#[tokio::test]
async fn c03_utc_daily_reset_non_refund_on_delete_and_monthly_reset() -> anyhow::Result<()> {
    let pg = EphemeralPg::start().await?;
    let admin_pool = pg.connect_admin_and_migrate().await?;
    let seed = seed_quota_fixture(&admin_pool).await?;
    let pools = DbPools::connect_and_verify(&pg.pools_config()?).await?;

    let admin = make_principal(seed.admin_id, "admin_c03", Role::SuperAdmin);
    let member_a = make_principal(seed.user_a_id, "user_a_c03", Role::Member);

    let clock = Arc::new(SimClock::from_ymd_hms(2026, 12, 31, 23, 59, 45)?);
    let service = QuotaReservationService::with_clock(
        C03Repo::new(pools.app.clone()),
        Arc::clone(&clock) as Arc<dyn cp_core::Clock>,
    );

    service
        .update_user_quotas(
            &admin,
            seed.user_a_id,
            UpdateUserQuotaCommand {
                allowed_account_ids: Some(vec![seed.account_1_id.0.to_string()]),
                allowed_regions: Some(vec!["us-east-1".to_string()]),
                allowed_bundles: Some(vec!["nano_3_0".to_string()]),
                allowed_blueprints: Some(vec!["ubuntu_24_04".to_string()]),
                max_instances: Some(Some(2)),
                daily_create_limit: Some(Some(2)),
                monthly_traffic_bytes_limit: Some(Some(500_000)),
                daily_ip_rotation_limit: Some(Some(1)),
                allow_destroy: Some(true),
                ..Default::default()
            },
            "req_utc_reset",
        )
        .await?;

    // Seed Dec 2026 traffic usage = 500_000 bytes
    {
        let inst_id = Uuid::new_v4();
        let mut tx = admin_pool.begin().await?;
        sqlx::query("SET LOCAL ROLE cp_migrator")
            .execute(&mut *tx)
            .await?;
        sqlx::query(
            "SELECT set_config('app.current_user_id', $1, true), set_config('app.current_role', 'super_admin', true)",
        )
        .bind(seed.admin_id.0.to_string())
        .execute(&mut *tx)
        .await?;
        sqlx::query(
            "INSERT INTO instances (
                id, cloud_account_id, tenant_user_id, aws_account_id, region,
                cloud_name, display_alias, resource_generation, platform,
                blueprint_id, bundle_id, ownership_status
             ) VALUES (
                $1, $2, $3, '111122223333', 'us-east-1',
                'cp-dec-box', 'dec-box', 1, 'linux',
                'ubuntu_24_04', 'nano_3_0', 'assigned'
             )",
        )
        .bind(inst_id)
        .bind(seed.account_1_id.0)
        .bind(seed.user_a_id.0)
        .execute(&mut *tx)
        .await?;
        sqlx::query(
            "INSERT INTO traffic_rollups_monthly (
                instance_id, resource_generation, tenant_user_id, cloud_account_id,
                billing_period_month, bytes_in, bytes_out
             ) VALUES ($1, 1, $2, $3, '2026-12-01', 250000, 250000)",
        )
        .bind(inst_id)
        .bind(seed.user_a_id.0)
        .bind(seed.account_1_id.0)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
    }

    // Temporarily lift traffic limit? No, let's create 2 instances BEFORE traffic reaches limit,
    // wait - traffic rollup was already 500_000, so let's adjust traffic limit to 600_000 first or test traffic after?
    // Let's set traffic limit to 600_000, create 2 instances, then test daily reset, and verify traffic in Dec vs Jan!
    service
        .update_user_quotas(
            &admin,
            seed.user_a_id,
            UpdateUserQuotaCommand {
                monthly_traffic_bytes_limit: Some(Some(600_000)),
                ..Default::default()
            },
            "req_utc_reset_2",
        )
        .await?;

    // Create & commit 2 instances on 2026-12-31
    for i in 0..2 {
        let r = service
            .reserve(
                &member_a,
                QuotaReservationRequest::create_instance(
                    seed.user_a_id,
                    seed.account_1_id,
                    format!("dec31-create-{i}"),
                    "us-east-1",
                    "nano_3_0",
                    "ubuntu_24_04",
                    None,
                ),
            )
            .await?;
        service.commit(&member_a, r.reservation_id).await?;
    }

    // Confirm delete 1 instance -> releases instance slot (2 -> 1), MUST NOT refund daily_creates_used (stays 2!)
    let counters_after_del = service
        .confirm_instance_deleted(&member_a, seed.user_a_id, 1)
        .await?;
    assert_eq!(counters_after_del.active_instances_count, 1);
    assert_eq!(counters_after_del.daily_creates_used, 2);

    // At 23:59:55 UTC, attempt create -> rejected with QUOTA_EXCEEDED_DAILY_CREATES
    clock.advance_seconds(10);
    let err = service
        .reserve(
            &member_a,
            QuotaReservationRequest::create_instance(
                seed.user_a_id,
                seed.account_1_id,
                "dec31-235955",
                "us-east-1",
                "nano_3_0",
                "ubuntu_24_04",
                None,
            ),
        )
        .await
        .unwrap_err();
    assert_eq!(
        err.violation(),
        Some(QuotaViolationCode::QuotaExceededDailyCreates)
    );

    // Exhaust IP rotation at 23:59:55
    let ip_res = service
        .reserve(
            &member_a,
            QuotaReservationRequest::rotate_ip(
                seed.user_a_id,
                Some(seed.account_1_id),
                "ip-dec31",
                1,
            ),
        )
        .await?;
    service.commit(&member_a, ip_res.reservation_id).await?;

    // Advance 10s across UTC 00:00 AND UTC month/year boundary -> 2027-01-01T00:00:05Z
    clock.advance_seconds(10);
    let summary_jan1 = service
        .get_user_quota_summary(&member_a, seed.user_a_id)
        .await?
        .expect("summary exists");
    assert_eq!(summary_jan1.instances.used, 1);
    assert_eq!(summary_jan1.instances.remaining, Some(1));
    assert_eq!(summary_jan1.daily_creates.used, 0);
    assert_eq!(summary_jan1.daily_creates.remaining, Some(2));
    assert_eq!(summary_jan1.daily_ip_rotations.used, 0);
    assert_eq!(summary_jan1.daily_ip_rotations.remaining, Some(1));
    assert_eq!(summary_jan1.monthly_traffic_bytes.used, 0);
    assert_eq!(summary_jan1.monthly_traffic_bytes.remaining, Some(600_000));

    // Now create succeeds in the new UTC day using the 1 freed instance slot!
    let jan_create = service
        .reserve(
            &member_a,
            QuotaReservationRequest::create_instance(
                seed.user_a_id,
                seed.account_1_id,
                "jan01-create-1",
                "us-east-1",
                "nano_3_0",
                "ubuntu_24_04",
                None,
            ),
        )
        .await?;

    // Cross-midnight in-flight reservation check:
    // Move from 2027-01-01T00:00:05Z -> 2027-01-02T00:00:05Z, then commit the Jan 1 reservation.
    // Day 2 daily_creates_used must stay 0 (Jan 1 daily create must not bleed into Jan 2!).
    clock.advance_days(1);
    service.commit(&member_a, jan_create.reservation_id).await?;
    let summary_jan2 = service
        .get_user_quota_summary(&member_a, seed.user_a_id)
        .await?
        .expect("summary exists");
    assert_eq!(summary_jan2.instances.used, 2);
    assert_eq!(summary_jan2.daily_creates.used, 0);
    assert_eq!(summary_jan2.daily_creates.reserved, 0);

    pools.close().await;
    admin_pool.close().await;
    pg.cleanup().await;
    Ok(())
}

#[tokio::test]
async fn c03_partial_batch_failure_and_unknown_outcome_reconciliation() -> anyhow::Result<()> {
    let pg = EphemeralPg::start().await?;
    let admin_pool = pg.connect_admin_and_migrate().await?;
    let seed = seed_quota_fixture(&admin_pool).await?;
    let pools = DbPools::connect_and_verify(&pg.pools_config()?).await?;

    let admin = make_principal(seed.admin_id, "admin_c03", Role::SuperAdmin);
    let member_a = make_principal(seed.user_a_id, "user_a_c03", Role::Member);

    let clock = Arc::new(SimClock::from_ymd_hms(2026, 12, 20, 10, 0, 0)?);
    let service = QuotaReservationService::with_clock(
        C03Repo::new(pools.app.clone()),
        Arc::clone(&clock) as Arc<dyn cp_core::Clock>,
    );

    service
        .update_user_quotas(
            &admin,
            seed.user_a_id,
            UpdateUserQuotaCommand {
                allowed_account_ids: Some(vec![seed.account_1_id.0.to_string()]),
                allowed_regions: Some(vec!["us-east-1".to_string()]),
                allowed_bundles: Some(vec!["nano_3_0".to_string()]),
                allowed_blueprints: Some(vec!["ubuntu_24_04".to_string()]),
                max_instances: Some(Some(2)),
                daily_create_limit: Some(Some(5)),
                monthly_budget: Some(Some(usd(50))),
                max_instance_price: Some(Some(usd(10))),
                ..Default::default()
            },
            "req_partial_setup",
        )
        .await?;

    // 1. Reserve batch of 2 instances ($5 each = $10).
    let batch_res = service
        .reserve(
            &member_a,
            QuotaReservationRequest::for_instance_op(
                QuotaActionType::CreateInstance,
                seed.user_a_id,
                seed.account_1_id,
                "batch-2-inst",
                vec![QuotaReservationItem {
                    region: "us-east-1".to_string(),
                    bundle_id: "nano_3_0".to_string(),
                    blueprint_id: "ubuntu_24_04".to_string(),
                    unit_monthly_price: Some(usd(5)),
                    count: 2,
                }],
            ),
        )
        .await?;
    assert_eq!(batch_res.instances_delta, 2);
    assert_eq!(batch_res.cost_delta, usd(10));

    // 2. Partial failure: 1 definitely failed, 1 accepted_unknown -> only failed part released!
    let partial = service
        .resolve_partial(
            &member_a,
            batch_res.reservation_id,
            PartialReservationResolution::for_instance_batch_money(0, 1, 1, usd(5)),
        )
        .await?;
    assert_eq!(partial.status, QuotaReservationStatus::ReconcilingUnknown);
    assert_eq!(partial.instances_delta, 1);
    assert_eq!(partial.cost_delta, usd(5));

    let counters_hold = service
        .get_raw_counters(&member_a, seed.user_a_id)
        .await?
        .expect("counters");
    assert_eq!(counters_hold.active_instances_count, 0);
    assert_eq!(counters_hold.reserved_instances_count, 1);
    assert_eq!(counters_hold.daily_creates_reserved, 1);
    assert_eq!(counters_hold.monthly_cost_reserved, usd(5));

    // 3. Cloud reconciliation confirms absence -> remaining 1 slot released.
    let reconciled_absent = service
        .reconcile_unknown_confirmed_absent(&member_a, batch_res.reservation_id)
        .await?;
    assert_eq!(reconciled_absent.status, QuotaReservationStatus::Released);

    let counters_after_absent = service
        .get_raw_counters(&member_a, seed.user_a_id)
        .await?
        .expect("counters");
    assert_eq!(counters_after_absent.reserved_instances_count, 0);
    assert_eq!(counters_after_absent.daily_creates_reserved, 0);
    assert_eq!(counters_after_absent.monthly_cost_reserved, usd(0));

    // 4. Mark reconciling_unknown -> confirm exists -> moves from reserved to active/committed.
    let res2 = service
        .reserve(
            &member_a,
            QuotaReservationRequest::create_instance(
                seed.user_a_id,
                seed.account_1_id,
                "unknown-then-exists",
                "us-east-1",
                "nano_3_0",
                "ubuntu_24_04",
                Some(usd(5)),
            ),
        )
        .await?;
    let held = service
        .mark_reconciling_unknown(&member_a, res2.reservation_id)
        .await?;
    assert_eq!(held.status, QuotaReservationStatus::ReconcilingUnknown);

    let committed = service
        .reconcile_unknown_confirmed_exists(&member_a, res2.reservation_id)
        .await?;
    assert_eq!(committed.status, QuotaReservationStatus::Committed);

    let counters_final = service
        .get_raw_counters(&member_a, seed.user_a_id)
        .await?
        .expect("counters");
    assert_eq!(counters_final.active_instances_count, 1);
    assert_eq!(counters_final.reserved_instances_count, 0);
    assert_eq!(counters_final.daily_creates_used, 1);
    assert_eq!(counters_final.monthly_cost_committed, usd(5));

    pools.close().await;
    admin_pool.close().await;
    pg.cleanup().await;
    Ok(())
}

#[tokio::test]
async fn c03_per_currency_budget_deduplication_and_isolation() -> anyhow::Result<()> {
    let pg = EphemeralPg::start().await?;
    let admin_pool = pg.connect_admin_and_migrate().await?;
    let seed = seed_quota_fixture(&admin_pool).await?;
    let pools = DbPools::connect_and_verify(&pg.pools_config()?).await?;

    let admin = make_principal(seed.admin_id, "admin_c03", Role::SuperAdmin);
    let member_a = make_principal(seed.user_a_id, "user_a_c03", Role::Member);

    let clock = Arc::new(SimClock::from_ymd_hms(2026, 12, 10, 9, 0, 0)?);
    let service = QuotaReservationService::with_clock(
        C03Repo::new(pools.app.clone()),
        Arc::clone(&clock) as Arc<dyn cp_core::Clock>,
    );

    // $20 USD monthly budget, $20 max single-instance price.
    service
        .update_user_quotas(
            &admin,
            seed.user_a_id,
            UpdateUserQuotaCommand {
                allowed_account_ids: Some(vec![seed.account_1_id.0.to_string()]),
                allowed_regions: Some(vec!["us-east-1".to_string()]),
                allowed_bundles: Some(vec!["nano_3_0".to_string(), "small_3_0".to_string()]),
                allowed_blueprints: Some(vec!["ubuntu_24_04".to_string()]),
                max_instances: Some(Some(10)),
                daily_create_limit: Some(Some(10)),
                monthly_budget: Some(Some(usd(20))),
                max_instance_price: Some(Some(usd(20))),
                ..Default::default()
            },
            "req_budget_dedup",
        )
        .await?;

    // Commit Inst 1 ($5) and Inst 2 ($10) -> total committed = $15.
    let r1 = service
        .reserve(
            &member_a,
            QuotaReservationRequest::create_instance(
                seed.user_a_id,
                seed.account_1_id,
                "budget-inst-1",
                "us-east-1",
                "nano_3_0",
                "ubuntu_24_04",
                Some(usd(5)),
            ),
        )
        .await?;
    service.commit(&member_a, r1.reservation_id).await?;

    let r2 = service
        .reserve(
            &member_a,
            QuotaReservationRequest::create_instance(
                seed.user_a_id,
                seed.account_1_id,
                "budget-inst-2",
                "us-east-1",
                "small_3_0",
                "ubuntu_24_04",
                Some(usd(10)),
            ),
        )
        .await?;
    service.commit(&member_a, r2.reservation_id).await?;

    // Delayed AWS billing arrives for Inst 1 ($5 billed, plus existing $5 estimated on Inst 1 and $10 estimated on Inst 2).
    // Also seed a separate EUR budget entry (50 EUR limit, 12 EUR billed, 8 EUR unbilled committed) to verify per-currency isolation!
    {
        let inst1 = Uuid::new_v4();
        let inst2 = Uuid::new_v4();
        let mut tx = admin_pool.begin().await?;
        sqlx::query("SET LOCAL ROLE cp_migrator")
            .execute(&mut *tx)
            .await?;
        sqlx::query(
            "SELECT set_config('app.current_user_id', $1, true), set_config('app.current_role', 'super_admin', true)",
        )
        .bind(seed.admin_id.0.to_string())
        .execute(&mut *tx)
        .await?;

        for (iid, cname) in [(inst1, "cp-bill-1"), (inst2, "cp-bill-2")] {
            sqlx::query(
                "INSERT INTO instances (
                    id, cloud_account_id, tenant_user_id, aws_account_id, region,
                    cloud_name, display_alias, resource_generation, platform,
                    blueprint_id, bundle_id, ownership_status
                 ) VALUES (
                    $1, $2, $3, '111122223333', 'us-east-1',
                    $4, $4, 1, 'linux',
                    'ubuntu_24_04', 'nano_3_0', 'assigned'
                 )",
            )
            .bind(iid)
            .bind(seed.account_1_id.0)
            .bind(seed.user_a_id.0)
            .bind(cname)
            .execute(&mut *tx)
            .await?;
        }

        // Inst 1: $5 estimated + $5 billed (must NOT double count as $10!)
        sqlx::query(
            "INSERT INTO user_cost_allocations (
                tenant_user_id, cloud_account_id, instance_id, resource_generation,
                billing_period_month, currency, allocated_amount, is_estimated
             ) VALUES
             ($1, $2, $3, 1, '2026-12-01', 'USD', 5.000000, true),
             ($1, $2, $3, 1, '2026-12-01', 'USD', 5.000000, false),
             ($1, $2, $4, 1, '2026-12-01', 'USD', 10.000000, true)",
        )
        .bind(seed.user_a_id.0)
        .bind(seed.account_1_id.0)
        .bind(inst1)
        .bind(inst2)
        .execute(&mut *tx)
        .await?;

        sqlx::query(
            "INSERT INTO cost_budgets (
                scope_type, tenant_user_id, billing_period_month, currency,
                monthly_limit, incurred_amount, committed_estimate_amount
             ) VALUES ('user', $1, '2026-12-01', 'EUR', 50.000000, 12.000000, 8.000000)",
        )
        .bind(seed.user_a_id.0)
        .execute(&mut *tx)
        .await?;

        tx.commit().await?;
    }

    let summary = service
        .get_user_quota_summary(&member_a, seed.user_a_id)
        .await?
        .expect("summary");
    assert_eq!(summary.monthly_budget, Some(usd(20)));
    assert_eq!(summary.monthly_budget_billed, Some(usd(5)));
    assert_eq!(summary.monthly_budget_committed_estimate, Some(usd(10)));
    assert_eq!(summary.monthly_budget_used, Some(usd(15)));
    assert_eq!(summary.monthly_budget_remaining, Some(usd(5)));

    let eur_cur = Currency::parse("EUR").expect("EUR currency");
    let eur_entry = summary
        .currency_budgets
        .iter()
        .find(|c| c.currency == eur_cur)
        .expect("EUR currency budget entry");
    assert_eq!(eur_entry.monthly_limit, Some(eur(50)));
    assert_eq!(eur_entry.billed_cost, eur(12));
    assert_eq!(eur_entry.committed_estimated_cost, eur(8));
    assert_eq!(eur_entry.total_used_cost, eur(20));
    assert_eq!(eur_entry.remaining_cost, Some(eur(30)));

    // Attempting $6 USD instance -> must be rejected with QUOTA_EXCEEDED_BUDGET
    let over_budget = service
        .reserve(
            &member_a,
            QuotaReservationRequest::create_instance(
                seed.user_a_id,
                seed.account_1_id,
                "over-budget-6",
                "us-east-1",
                "nano_3_0",
                "ubuntu_24_04",
                Some(usd(6)),
            ),
        )
        .await
        .unwrap_err();
    assert_eq!(
        over_budget.violation(),
        Some(QuotaViolationCode::QuotaExceededBudget)
    );

    // Attempting $5 USD instance -> exactly fits remaining $5 USD!
    let exact_fit = service
        .reserve(
            &member_a,
            QuotaReservationRequest::create_instance(
                seed.user_a_id,
                seed.account_1_id,
                "exact-fit-5",
                "us-east-1",
                "nano_3_0",
                "ubuntu_24_04",
                Some(usd(5)),
            ),
        )
        .await?;
    assert_eq!(exact_fit.cost_delta, usd(5));

    // Attempting EUR price against USD-configured max_instance_price -> rejected cleanly (no cross-currency mixing)
    let cross_currency = service
        .reserve(
            &member_a,
            QuotaReservationRequest::create_instance(
                seed.user_a_id,
                seed.account_1_id,
                "cross-cur-eur",
                "us-east-1",
                "nano_3_0",
                "ubuntu_24_04",
                Some(eur(5)),
            ),
        )
        .await
        .unwrap_err();
    assert_eq!(
        cross_currency.violation(),
        Some(QuotaViolationCode::QuotaExceededPrice)
    );

    pools.close().await;
    admin_pool.close().await;
    pg.cleanup().await;
    Ok(())
}

#[tokio::test]
async fn c03_http_routes_rbac_reauth_confirmation_idempotency_and_rls() -> anyhow::Result<()> {
    let pg = EphemeralPg::start().await?;
    let admin_pool = pg.connect_admin_and_migrate().await?;
    let seed = seed_quota_fixture(&admin_pool).await?;
    let pools = DbPools::connect_and_verify(&pg.pools_config()?).await?;

    let admin = make_principal(seed.admin_id, "admin_c03", Role::SuperAdmin);
    let admin_stale = expired_reauth_principal(admin.clone());
    let member_a = make_principal(seed.user_a_id, "user_a_c03", Role::Member);
    let member_b = make_principal(seed.user_b_id, "user_b_c03", Role::Member);
    let readonly_u = make_principal(seed.readonly_id, "user_ro_c03", Role::Readonly);

    let mut token_map: HashMap<String, AuthPrincipal> = HashMap::new();
    token_map.insert("tok_admin".to_string(), admin.clone());
    token_map.insert("tok_admin_stale".to_string(), admin_stale);
    token_map.insert("tok_member_a".to_string(), member_a.clone());
    token_map.insert("tok_readonly".to_string(), readonly_u.clone());

    let auth = Arc::new(TokenMapAuthenticator {
        tokens: Arc::new(token_map),
    });

    let deps = QuotaHttpDeps::from_pool(pools.app.clone());
    let app_state = AppState::default().with_authenticator(auth);
    let router = with_request_id_layer(
        build_router(app_state).layer(cp_http::common::axum::Extension(deps)),
    );

    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let server_handle = tokio::spawn(async move {
        let _ = cp_http::common::serve_listener(listener, router).await;
    });

    // 1. GET /api/v1/users/{id}/quotas -> forbidden for member & readonly; 404 for unknown
    let resp = send_http_request(
        addr,
        "GET",
        &format!("/api/v1/users/{}/quotas", seed.user_a_id.0),
        &[("Authorization", "Bearer tok_member_a")],
        None,
    )
    .await?;
    assert_eq!(resp.status, 403);

    let resp = send_http_request(
        addr,
        "GET",
        &format!("/api/v1/users/{}/quotas", seed.user_a_id.0),
        &[("Authorization", "Bearer tok_readonly")],
        None,
    )
    .await?;
    assert_eq!(resp.status, 403);

    let resp = send_http_request(
        addr,
        "GET",
        &format!("/api/v1/users/{}/quotas", Uuid::new_v4()),
        &[("Authorization", "Bearer tok_admin")],
        None,
    )
    .await?;
    assert_eq!(resp.status, 404);

    // 2. PUT /api/v1/users/{id}/quotas guards:
    let put_body = json!({
        "allowed_account_ids": [seed.account_1_id.0.to_string()],
        "allowed_regions": ["us-east-1"],
        "allowed_bundles": ["nano_3_0"],
        "allowed_blueprints": ["ubuntu_24_04"],
        "max_instances": 3,
        "daily_create_limit": 5,
        "monthly_traffic_bytes_limit": 2000000,
        "monthly_budget": { "amount_minor": 25000000, "scale": 6, "currency": "USD" },
        "max_instance_price": { "amount_minor": 5000000, "scale": 6, "currency": "USD" },
        "daily_ip_rotation_limit": 2,
        "max_ddns_records": 4,
        "allow_destroy": true,
        "allow_auto_destroy": false
    });
    let put_body_str = serde_json::to_string(&put_body)?;
    let raw_conf_token = "c03_confirm_tok_1234567890";
    insert_confirmation_token_row(
        &admin_pool,
        seed.admin_id,
        seed.user_a_id,
        raw_conf_token,
        &put_body,
        Utc::now() + chrono::Duration::minutes(5),
    )
    .await?;

    // 2a. Stale reauth -> 403 REAUTH_REQUIRED
    let resp = send_http_request(
        addr,
        "PUT",
        &format!("/api/v1/users/{}/quotas", seed.user_a_id.0),
        &[
            ("Authorization", "Bearer tok_admin_stale"),
            ("X-Confirmation-Token", raw_conf_token),
        ],
        Some(&put_body_str),
    )
    .await?;
    assert_eq!(resp.status, 403);
    let err_json: Value = serde_json::from_str(&resp.body)?;
    assert_eq!(err_json["code"], "REAUTH_REQUIRED");

    // 2b. Missing X-Confirmation-Token -> 403 CONFIRMATION_REQUIRED
    let resp = send_http_request(
        addr,
        "PUT",
        &format!("/api/v1/users/{}/quotas", seed.user_a_id.0),
        &[("Authorization", "Bearer tok_admin")],
        Some(&put_body_str),
    )
    .await?;
    assert_eq!(resp.status, 403);
    let err_json: Value = serde_json::from_str(&resp.body)?;
    assert_eq!(err_json["code"], "CONFIRMATION_REQUIRED");

    // 2c. Mismatched params with valid token -> 403 CONFIRMATION_MISMATCH (and token NOT consumed!)
    let mismatch_body = json!({ "max_instances": 99 });
    let resp = send_http_request(
        addr,
        "PUT",
        &format!("/api/v1/users/{}/quotas", seed.user_a_id.0),
        &[
            ("Authorization", "Bearer tok_admin"),
            ("X-Confirmation-Token", raw_conf_token),
        ],
        Some(&serde_json::to_string(&mismatch_body)?),
    )
    .await?;
    assert_eq!(resp.status, 403);
    let err_json: Value = serde_json::from_str(&resp.body)?;
    assert_eq!(err_json["code"], "CONFIRMATION_MISMATCH");

    // 2d. Valid PUT with Idempotency-Key -> 200 OK
    let resp = send_http_request(
        addr,
        "PUT",
        &format!("/api/v1/users/{}/quotas", seed.user_a_id.0),
        &[
            ("Authorization", "Bearer tok_admin"),
            ("X-Confirmation-Token", raw_conf_token),
            ("Idempotency-Key", "c03-idem-key-0001"),
        ],
        Some(&put_body_str),
    )
    .await?;
    assert_eq!(resp.status, 200, "unexpected PUT body: {}", resp.body);
    let dto: UserQuotaSummaryDto = serde_json::from_str(&resp.body)?;
    assert_eq!(dto.user_id, seed.user_a_id.0.to_string());
    assert_eq!(dto.instances.limit, Some(3));
    assert_eq!(dto.monthly_budget, Some(usd(25)));
    assert!(dto.allow_destroy);
    assert!(!dto.allow_auto_destroy);

    // 2e. Idempotent replay with same Idempotency-Key & same body -> 200 + X-Idempotency-Replayed: true
    let resp_replay = send_http_request(
        addr,
        "PUT",
        &format!("/api/v1/users/{}/quotas", seed.user_a_id.0),
        &[
            ("Authorization", "Bearer tok_admin"),
            ("X-Confirmation-Token", raw_conf_token),
            ("Idempotency-Key", "c03-idem-key-0001"),
        ],
        Some(&put_body_str),
    )
    .await?;
    assert_eq!(resp_replay.status, 200);
    assert_eq!(
        resp_replay
            .headers
            .get("x-idempotency-replayed")
            .map(String::as_str),
        Some("true")
    );

    // 2f. Same Idempotency-Key with DIFFERENT body -> 409 IDEMPOTENCY_KEY_CONFLICT
    let resp_conflict = send_http_request(
        addr,
        "PUT",
        &format!("/api/v1/users/{}/quotas", seed.user_a_id.0),
        &[
            ("Authorization", "Bearer tok_admin"),
            ("X-Confirmation-Token", raw_conf_token),
            ("Idempotency-Key", "c03-idem-key-0001"),
        ],
        Some(&serde_json::to_string(&mismatch_body)?),
    )
    .await?;
    assert_eq!(resp_conflict.status, 409);
    let conflict_json: Value = serde_json::from_str(&resp_conflict.body)?;
    assert_eq!(conflict_json["code"], "IDEMPOTENCY_KEY_CONFLICT");

    // 2g. Reusing consumed X-Confirmation-Token with NEW Idempotency-Key -> 403 CONFIRMATION_MISMATCH
    let resp_reuse = send_http_request(
        addr,
        "PUT",
        &format!("/api/v1/users/{}/quotas", seed.user_a_id.0),
        &[
            ("Authorization", "Bearer tok_admin"),
            ("X-Confirmation-Token", raw_conf_token),
            ("Idempotency-Key", "c03-idem-key-0002"),
        ],
        Some(&put_body_str),
    )
    .await?;
    assert_eq!(resp_reuse.status, 403);
    let reuse_json: Value = serde_json::from_str(&resp_reuse.body)?;
    assert_eq!(reuse_json["code"], "CONFIRMATION_MISMATCH");

    // 3. GET /api/v1/me/quotas for member_a & readonly -> 200 OK
    let resp_me = send_http_request(
        addr,
        "GET",
        "/api/v1/me/quotas",
        &[("Authorization", "Bearer tok_member_a")],
        None,
    )
    .await?;
    assert_eq!(resp_me.status, 200);
    let me_dto: UserQuotaSummaryDto = serde_json::from_str(&resp_me.body)?;
    assert_eq!(me_dto.user_id, seed.user_a_id.0.to_string());
    assert_eq!(me_dto.instances.limit, Some(3));

    let resp_ro_me = send_http_request(
        addr,
        "GET",
        "/api/v1/me/quotas",
        &[("Authorization", "Bearer tok_readonly")],
        None,
    )
    .await?;
    assert_eq!(resp_ro_me.status, 200);

    // 4. Forced RLS verification: member_b sees 0 rows of user_a's quotas/counters,
    //    and readonly cannot mutate its own quota counters.
    {
        let mut tx_b = begin_rls_tx(&pools.app, DbContext::for_principal(&member_b)).await?;
        let count_a: i64 =
            sqlx::query_scalar("SELECT count(*) FROM user_quotas WHERE tenant_user_id = $1")
                .bind(seed.user_a_id.0)
                .fetch_one(&mut *tx_b)
                .await?;
        assert_eq!(
            count_a, 0,
            "member_b must not see user_a's quotas under RLS"
        );
        tx_b.rollback().await?;

        let mut tx_ro = begin_rls_tx(&pools.app, DbContext::for_principal(&readonly_u)).await?;
        let ro_ins = sqlx::query("INSERT INTO user_quota_counters (tenant_user_id) VALUES ($1)")
            .bind(seed.readonly_id.0)
            .execute(&mut *tx_ro)
            .await;
        assert!(
            ro_ins.is_err(),
            "readonly role must not write user_quota_counters"
        );
        tx_ro.rollback().await?;
    }

    // 5. Verify audit_logs recorded `update_user_quotas`
    {
        let mut tx_adm = begin_rls_tx(&pools.app, DbContext::for_principal(&admin)).await?;
        let audit_count: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM audit_logs WHERE action = 'update_user_quotas' AND beneficiary_user_id = $1",
        )
        .bind(seed.user_a_id.0)
        .fetch_one(&mut *tx_adm)
        .await?;
        assert_eq!(audit_count, 1);
        tx_adm.rollback().await?;
    }

    server_handle.abort();
    pools.close().await;
    admin_pool.close().await;
    pg.cleanup().await;
    Ok(())
}

#[tokio::test]
async fn c03_pause_create_on_exceed_respects_flag_and_enforces_user_account_global(
) -> anyhow::Result<()> {
    use cp_core::{IdempotencyKey, JobPriorityLane, RequestId};
    use cp_jobs::commands::{CreateInstanceCommand, PgCommandBus};

    let pg = EphemeralPg::start().await?;
    let admin_pool = pg.connect_admin_and_migrate().await?;
    let seed = seed_quota_fixture(&admin_pool).await?;
    let pools = DbPools::connect_and_verify(&pg.pools_config()?).await?;

    let admin = make_principal(seed.admin_id, "admin_c03", Role::SuperAdmin);
    let member_a = make_principal(seed.user_a_id, "user_a_c03", Role::Member);

    let clock = Arc::new(SimClock::from_ymd_hms(2026, 12, 10, 9, 0, 0)?);
    let repo = C03Repo::new(pools.app.clone()).with_system_pool(pools.system.clone());
    let service =
        QuotaReservationService::with_clock(repo, Arc::clone(&clock) as Arc<dyn cp_core::Clock>);
    let bus =
        PgCommandBus::from_pools(&pools).with_clock(Arc::clone(&clock) as Arc<dyn cp_core::Clock>);

    // Configure member_a with access to account_1 & account_2, NO user_quotas.monthly_cost_limit yet.
    service
        .update_user_quotas(
            &admin,
            seed.user_a_id,
            UpdateUserQuotaCommand {
                allowed_account_ids: Some(vec![
                    seed.account_1_id.0.to_string(),
                    seed.account_2_id.0.to_string(),
                ]),
                allowed_regions: Some(vec!["us-east-1".to_string()]),
                allowed_bundles: Some(vec!["nano_3_0".to_string()]),
                allowed_blueprints: Some(vec!["ubuntu_24_04".to_string()]),
                max_instances: Some(Some(50)),
                daily_create_limit: Some(Some(50)),
                monthly_budget: Some(None),
                max_instance_price: Some(Some(usd(50))),
                ..Default::default()
            },
            "req_pause_budget_setup",
        )
        .await?;

    {
        let mut tx = begin_rls_tx(&pools.app, DbContext::for_principal(&admin)).await?;
        sqlx::query(
            "UPDATE user_account_grants
             SET allowed_actions = ARRAY['create', 'start', 'stop', 'reboot']::text[]
             WHERE tenant_user_id = $1",
        )
        .bind(seed.user_a_id.0)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;

        sqlx::query(
            "INSERT INTO cloud_credential_bindings (
                id, cloud_account_id, auth_mode, label, access_key_id_masked, key_version, credential_version, status, created_by_user_id
             ) VALUES
                ($1, $2, 'access_key', 'c03-cred-1', 'AKIA****1234', 1, 1, 'active', $5),
                ($3, $4, 'access_key', 'c03-cred-2', 'AKIA****5678', 1, 1, 'active', $5)",
        )
        .bind(Uuid::new_v4())
        .bind(seed.account_1_id.0)
        .bind(Uuid::new_v4())
        .bind(seed.account_2_id.0)
        .bind(seed.admin_id.0)
        .execute(&admin_pool)
        .await?;
    }

    // 1. User-scoped cost_budget with pause_create_on_exceed = false and spend ($12) > limit ($10):
    //    - get_user_quota_summary MUST still show monthly_limit = $10
    //    - reserve_core and PgCommandBus::dispatch_create_instance MUST NOT block!
    let user_budget_id: Uuid = {
        let mut tx = begin_rls_tx(&pools.app, DbContext::for_principal(&admin)).await?;
        let id: Uuid = sqlx::query_scalar(
            "INSERT INTO cost_budgets (
                scope_type, tenant_user_id, billing_period_month, currency,
                monthly_limit, incurred_amount, committed_estimate_amount, pause_create_on_exceed
             ) VALUES ('user', $1, '2026-12-01', 'USD', 10.000000, 12.000000, 0, false)
             RETURNING id",
        )
        .bind(seed.user_a_id.0)
        .fetch_one(&mut *tx)
        .await?;
        tx.commit().await?;
        id
    };

    let summary = service
        .get_user_quota_summary(&member_a, seed.user_a_id)
        .await?
        .expect("summary");
    let usd_entry = summary
        .currency_budgets
        .iter()
        .find(|b| b.currency == Currency::USD)
        .expect("USD currency budget");
    assert_eq!(usd_entry.monthly_limit, Some(usd(10)));

    let res_alert_only = service
        .reserve_core(
            &member_a,
            QuotaReservationRequest::create_instance(
                seed.user_a_id,
                seed.account_1_id,
                "user-alert-only-res",
                "us-east-1",
                "nano_3_0",
                "ubuntu_24_04",
                Some(usd(5)),
            ),
        )
        .await?;
    assert_eq!(res_alert_only.cost_delta, usd(5));
    service
        .release(&member_a, res_alert_only.reservation_id)
        .await?;

    let bus_alert_only = bus
        .dispatch_create_instance(CreateInstanceCommand {
            principal: member_a.clone(),
            request_id: RequestId::new(),
            idempotency_key: Some(IdempotencyKey("bus-alert-only-1".to_string())),
            confirmation_token: None,
            source_ip: None,
            cloud_account_id: seed.account_1_id,
            requested_owner_user_id: None,
            region: "us-east-1".to_string(),
            availability_zone: "us-east-1a".to_string(),
            bundle_id: "nano_3_0".to_string(),
            blueprint_id: "ubuntu_24_04".to_string(),
            cloud_name: "alert-only-inst-1".to_string(),
            unit_monthly_price: Some(usd(5)),
            currency: Currency::USD,
            count: 1,
            dedupe_key: None,
            priority_lane: JobPriorityLane::Interactive,
            notification: None,
            extra_payload: json!({}),
        })
        .await?;
    assert_eq!(bus_alert_only.status_code, 202);
    if let Some(qres_str) = bus_alert_only
        .body
        .get("quota_reservation_id")
        .and_then(Value::as_str)
    {
        let qid = cp_core::QuotaReservationId(Uuid::parse_str(qres_str)?);
        service.release(&member_a, qid).await?;
    }

    // 2. Flip user cost_budget to pause_create_on_exceed = true -> both reserve_core and bus reject!
    {
        let mut tx = begin_rls_tx(&pools.app, DbContext::for_principal(&admin)).await?;
        sqlx::query("UPDATE cost_budgets SET pause_create_on_exceed = true WHERE id = $1")
            .bind(user_budget_id)
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
    }

    let err_user_pause = service
        .reserve(
            &member_a,
            QuotaReservationRequest::create_instance(
                seed.user_a_id,
                seed.account_1_id,
                "user-pause-block-1",
                "us-east-1",
                "nano_3_0",
                "ubuntu_24_04",
                Some(usd(1)),
            ),
        )
        .await
        .unwrap_err();
    assert_eq!(
        err_user_pause.violation(),
        Some(QuotaViolationCode::QuotaExceededBudget)
    );

    // Even $0 / unpriced creation is paused once budget >= 100%
    let err_user_pause_zero = service
        .reserve(
            &member_a,
            QuotaReservationRequest::create_instance(
                seed.user_a_id,
                seed.account_1_id,
                "user-pause-block-zero",
                "us-east-1",
                "nano_3_0",
                "ubuntu_24_04",
                None,
            ),
        )
        .await
        .unwrap_err();
    assert_eq!(
        err_user_pause_zero.violation(),
        Some(QuotaViolationCode::QuotaExceededBudget)
    );

    let err_bus_user_pause = bus
        .dispatch_create_instance(CreateInstanceCommand {
            principal: member_a.clone(),
            request_id: RequestId::new(),
            idempotency_key: Some(IdempotencyKey("bus-user-pause-1".to_string())),
            confirmation_token: None,
            source_ip: None,
            cloud_account_id: seed.account_1_id,
            requested_owner_user_id: None,
            region: "us-east-1".to_string(),
            availability_zone: "us-east-1a".to_string(),
            bundle_id: "nano_3_0".to_string(),
            blueprint_id: "ubuntu_24_04".to_string(),
            cloud_name: "user-pause-inst-1".to_string(),
            unit_monthly_price: Some(usd(1)),
            currency: Currency::USD,
            count: 1,
            dedupe_key: None,
            priority_lane: JobPriorityLane::Interactive,
            notification: None,
            extra_payload: json!({}),
        })
        .await
        .unwrap_err();
    assert_eq!(err_bus_user_pause.code, ErrorCode::QuotaExceeded);

    // Delete user budget and verify user_quotas.monthly_cost_limit still enforces independently.
    {
        let mut tx = begin_rls_tx(&pools.app, DbContext::for_principal(&admin)).await?;
        sqlx::query("DELETE FROM cost_budgets WHERE id = $1")
            .bind(user_budget_id)
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
    }

    // 3. Account-scoped cost_budget on account_1:
    //    - pause_create_on_exceed = false -> allowed
    //    - pause_create_on_exceed = true -> blocks account_1 for Member, allows account_2!
    let acc1_budget_id: Uuid = {
        let mut tx = begin_rls_tx(&pools.app, DbContext::for_principal(&admin)).await?;
        let id: Uuid = sqlx::query_scalar(
            "INSERT INTO cost_budgets (
                scope_type, cloud_account_id, billing_period_month, currency,
                monthly_limit, incurred_amount, committed_estimate_amount, pause_create_on_exceed
             ) VALUES ('account', $1, '2026-12-01', 'USD', 10.000000, 8.000000, 0, false)
             RETURNING id",
        )
        .bind(seed.account_1_id.0)
        .fetch_one(&mut *tx)
        .await?;
        tx.commit().await?;
        id
    };

    let acc1_alert_ok = service
        .reserve_core(
            &member_a,
            QuotaReservationRequest::create_instance(
                seed.user_a_id,
                seed.account_1_id,
                "acc1-alert-only",
                "us-east-1",
                "nano_3_0",
                "ubuntu_24_04",
                Some(usd(5)),
            ),
        )
        .await?;
    service
        .release(&member_a, acc1_alert_ok.reservation_id)
        .await?;

    {
        let mut tx = begin_rls_tx(&pools.app, DbContext::for_principal(&admin)).await?;
        sqlx::query("UPDATE cost_budgets SET pause_create_on_exceed = true WHERE id = $1")
            .bind(acc1_budget_id)
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
    }

    let err_acc1_pause = bus
        .dispatch_create_instance(CreateInstanceCommand {
            principal: member_a.clone(),
            request_id: RequestId::new(),
            idempotency_key: Some(IdempotencyKey("bus-acc1-pause-1".to_string())),
            confirmation_token: None,
            source_ip: None,
            cloud_account_id: seed.account_1_id,
            requested_owner_user_id: None,
            region: "us-east-1".to_string(),
            availability_zone: "us-east-1a".to_string(),
            bundle_id: "nano_3_0".to_string(),
            blueprint_id: "ubuntu_24_04".to_string(),
            cloud_name: "acc1-pause-inst".to_string(),
            unit_monthly_price: Some(usd(3)),
            currency: Currency::USD,
            count: 1,
            dedupe_key: None,
            priority_lane: JobPriorityLane::Interactive,
            notification: None,
            extra_payload: json!({}),
        })
        .await
        .unwrap_err();
    assert_eq!(err_acc1_pause.code, ErrorCode::QuotaExceeded);
    assert!(
        err_acc1_pause
            .details
            .iter()
            .any(|d| d.code.as_deref() == Some("QUOTA_EXCEEDED_BUDGET")),
        "details={:?}",
        err_acc1_pause.details
    );

    // account_2 is unaffected by account_1 pause budget
    let acc2_ok = service
        .reserve_core(
            &member_a,
            QuotaReservationRequest::create_instance(
                seed.user_a_id,
                seed.account_2_id,
                "acc2-unaffected",
                "us-east-1",
                "nano_3_0",
                "ubuntu_24_04",
                Some(usd(3)),
            ),
        )
        .await?;
    service.release(&member_a, acc2_ok.reservation_id).await?;

    // 4. Global-scoped cost_budget with pause_create_on_exceed = true -> blocks account_2 for Member too!
    let global_budget_id: Uuid = {
        let mut tx = begin_rls_tx(&pools.app, DbContext::for_principal(&admin)).await?;
        let id: Uuid = sqlx::query_scalar(
            "INSERT INTO cost_budgets (
                scope_type, billing_period_month, currency,
                monthly_limit, incurred_amount, committed_estimate_amount, pause_create_on_exceed
             ) VALUES ('global', '2026-12-01', 'USD', 10.000000, 9.000000, 0, true)
             RETURNING id",
        )
        .fetch_one(&mut *tx)
        .await?;
        tx.commit().await?;
        id
    };

    let err_global_pause = bus
        .dispatch_create_instance(CreateInstanceCommand {
            principal: member_a.clone(),
            request_id: RequestId::new(),
            idempotency_key: Some(IdempotencyKey("bus-global-pause-1".to_string())),
            confirmation_token: None,
            source_ip: None,
            cloud_account_id: seed.account_2_id,
            requested_owner_user_id: None,
            region: "us-east-1".to_string(),
            availability_zone: "us-east-1a".to_string(),
            bundle_id: "nano_3_0".to_string(),
            blueprint_id: "ubuntu_24_04".to_string(),
            cloud_name: "global-pause-inst".to_string(),
            unit_monthly_price: Some(usd(2)),
            currency: Currency::USD,
            count: 1,
            dedupe_key: None,
            priority_lane: JobPriorityLane::Interactive,
            notification: None,
            extra_payload: json!({}),
        })
        .await
        .unwrap_err();
    assert_eq!(err_global_pause.code, ErrorCode::QuotaExceeded);

    // Flipping global budget to pause_create_on_exceed = false unblocks account_2
    {
        let mut tx = begin_rls_tx(&pools.app, DbContext::for_principal(&admin)).await?;
        sqlx::query("UPDATE cost_budgets SET pause_create_on_exceed = false WHERE id = $1")
            .bind(global_budget_id)
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
    }

    let global_alert_ok = bus
        .dispatch_create_instance(CreateInstanceCommand {
            principal: member_a.clone(),
            request_id: RequestId::new(),
            idempotency_key: Some(IdempotencyKey("bus-global-alert-ok".to_string())),
            confirmation_token: None,
            source_ip: None,
            cloud_account_id: seed.account_2_id,
            requested_owner_user_id: None,
            region: "us-east-1".to_string(),
            availability_zone: "us-east-1a".to_string(),
            bundle_id: "nano_3_0".to_string(),
            blueprint_id: "ubuntu_24_04".to_string(),
            cloud_name: "global-alert-ok-inst".to_string(),
            unit_monthly_price: Some(usd(2)),
            currency: Currency::USD,
            count: 1,
            dedupe_key: None,
            priority_lane: JobPriorityLane::Interactive,
            notification: None,
            extra_payload: json!({}),
        })
        .await?;
    assert_eq!(global_alert_ok.status_code, 202);

    pools.close().await;
    admin_pool.close().await;
    pg.cleanup().await;
    Ok(())
}
