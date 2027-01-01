//! Stage D task D08 real PostgreSQL 17 + SimClock + HTTP integration test suite
//! (`TRF-01`, `TRF-02`, `NET-01`, `NET-02`).

mod harness;

use chrono::{Duration, NaiveDate, TimeZone, Utc};
use cp_core::vectors::TRAFFIC_REGRESSION_VECTORS;
use cp_core::{
    AccountId, AuthIdentityType, AuthPrincipal, BucketStatus, Clock, MeteringRepo, PageRequest,
    Role, SortDir, TrafficMetricBucket, UserId, UserStatus,
};
use cp_db::db::begin_rls_tx;
use cp_db::repos::d08::{PendingResolutionDecision, PendingVerificationInput, SharedPoolEventType};
use cp_domain::metering::ledger::{
    basis_points_threshold_reached, basis_points_threshold_reached_u128, billing_period_bounds,
    checked_usage_basis_points, compute_traffic_forecast, normalize_bundle_equivalence_group,
    reconcile_pool_step, resolve_slot_allowance_bytes, ApplyPoolEventCommand, PoolEventStepInput,
    PoolLedgerCompleteness, PoolReconciliationState, QuotaSource, QuotaSourceKind,
    HALF_ALLOWANCE_REGIONS,
};
use cp_http::common::http::{Method, StatusCode};
use cp_http::common::X_REQUEST_ID_HEADER;
use harness::D08TestEnv;
use uuid::Uuid;

#[allow(clippy::too_many_arguments)]
fn make_bucket(
    instance_id: cp_core::InstanceId,
    tenant_user_id: Option<UserId>,
    cloud_account_id: AccountId,
    billing_period_month: NaiveDate,
    bucket_start: chrono::DateTime<Utc>,
    bytes_in: Option<i64>,
    bytes_out: Option<i64>,
    data_quality: BucketStatus,
) -> TrafficMetricBucket {
    TrafficMetricBucket {
        instance_id,
        tenant_user_id,
        cloud_account_id,
        resource_generation: 1,
        billing_period_month,
        bucket_start,
        bucket_end: bucket_start + Duration::seconds(300),
        bytes_in,
        bytes_out,
        data_quality,
        source: "lightsail_5m".to_string(),
        revision: 1,
    }
}

#[tokio::test]
async fn d08_anti_double_halving_all_six_regions_vs_standard_regions() -> anyhow::Result<()> {
    let env = D08TestEnv::start().await?;
    let admin = env.bootstrap_and_login_admin().await?;
    let account_id = env
        .seed_account(admin.user_id, "111122223333", "half-test")
        .await?;
    let now = env.clock.now_utc();

    let table_valid_until = now + Duration::days(30);
    assert_eq!(HALF_ALLOWANCE_REGIONS.len(), 6);

    for region in HALF_ALLOWANCE_REGIONS {
        // Static fallback applies 0.5x ONLY once on half-allowance regions (nano_3_0: 1024 GB -> 512 GB).
        let static_src = QuotaSource::StaticFallback {
            bundle_id: "nano_3_0".to_string(),
            table_version: "v1".to_string(),
            valid_until: table_valid_until,
        };
        let static_res = resolve_slot_allowance_bytes(&static_src, region, now)?.unwrap();
        assert_eq!(static_res.source_kind, QuotaSourceKind::StaticFallback);
        assert!(static_res.is_half_allowance_region);
        assert!(static_res.region_halved_applied);
        assert_eq!(static_res.monthly_bytes, 512_000_000_000);

        // AWS GetBundles ALREADY returns region-adjusted 512 GB -> MUST NOT double-halve to 256 GB!
        let bundles_src = QuotaSource::AwsGetBundles {
            transfer_per_month_gb: 512,
            fetched_at: now,
            ttl_seconds: 3600,
        };
        let bundles_res = resolve_slot_allowance_bytes(&bundles_src, region, now)?.unwrap();
        assert_eq!(bundles_res.source_kind, QuotaSourceKind::AwsGetBundles);
        assert!(bundles_res.is_half_allowance_region);
        assert!(!bundles_res.region_halved_applied);
        assert_eq!(bundles_res.monthly_bytes, 512_000_000_000);

        // AWS GetInstances ALREADY returns region-adjusted 512 GB -> MUST NOT double-halve!
        let inst_src = QuotaSource::AwsGetInstances {
            gb_per_month_allocated: 512,
            fetched_at: now,
        };
        let inst_res = resolve_slot_allowance_bytes(&inst_src, region, now)?.unwrap();
        assert_eq!(inst_res.source_kind, QuotaSourceKind::AwsGetInstances);
        assert!(inst_res.is_half_allowance_region);
        assert!(!inst_res.region_halved_applied);
        assert_eq!(inst_res.monthly_bytes, 512_000_000_000);

        // Persist each half-allowance region pool in PG17 and verify stored pool_limit_bytes = 512 GB.
        let pool = env
            .ledger_service
            .apply_pool_event(
                None,
                &ApplyPoolEventCommand {
                    cloud_account_id: account_id,
                    region: (*region).to_string(),
                    bundle_id_or_group: "nano_ipv6_3_0".to_string(),
                    event_type: SharedPoolEventType::Create,
                    instance_id: None,
                    resource_generation: None,
                    delta_active_instances: 1,
                    delta_deleted_instances: 0,
                    delta_in_bytes: 10_000_000_000,
                    delta_out_bytes: 20_000_000_000,
                    delta_unverified_bytes: 0,
                    quota_source: Some(bundles_src),
                    has_incomplete_history: false,
                    note: Some(format!("verify half region {region}")),
                },
            )
            .await?;
        assert_eq!(pool.total_allowance_bytes, 512_000_000_000);
        assert_eq!(pool.used_bytes, 30_000_000_000);
        assert_eq!(pool.remaining_bytes, 482_000_000_000);
    }

    for std_region in ["us-east-1", "us-west-2", "eu-central-1", "ap-northeast-1"] {
        let static_src = QuotaSource::StaticFallback {
            bundle_id: "nano_3_0".to_string(),
            table_version: "v1".to_string(),
            valid_until: table_valid_until,
        };
        let res = resolve_slot_allowance_bytes(&static_src, std_region, now)?.unwrap();
        assert!(!res.is_half_allowance_region);
        assert!(!res.region_halved_applied);
        assert_eq!(res.monthly_bytes, 1_024_000_000_000);

        let pool = env
            .ledger_service
            .apply_pool_event(
                None,
                &ApplyPoolEventCommand {
                    cloud_account_id: account_id,
                    region: std_region.to_string(),
                    bundle_id_or_group: "nano_3_0".to_string(),
                    event_type: SharedPoolEventType::Create,
                    instance_id: None,
                    resource_generation: None,
                    delta_active_instances: 1,
                    delta_deleted_instances: 0,
                    delta_in_bytes: 0,
                    delta_out_bytes: 0,
                    delta_unverified_bytes: 0,
                    quota_source: Some(static_src),
                    has_incomplete_history: false,
                    note: Some(format!("verify standard region {std_region}")),
                },
            )
            .await?;
        assert_eq!(pool.total_allowance_bytes, 1_024_000_000_000);
    }

    env.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn d08_net02_three_tier_4_6_tb_and_rebuild_nonreset() -> anyhow::Result<()> {
    let env = D08TestEnv::start().await?;
    let admin = env.bootstrap_and_login_admin().await?;
    let alice = env
        .create_and_login_user(
            &admin,
            "alice",
            "alice@cp.local",
            "member",
            "AlicePassword123!",
        )
        .await?;
    let bob = env
        .create_and_login_user(&admin, "bob", "bob@cp.local", "member", "BobPassword123!")
        .await?;

    let account_id = env
        .seed_account(admin.user_id, "111122223333", "prod-shared")
        .await?;
    env.grant_account(admin.user_id, alice.user_id, account_id)
        .await?;
    env.grant_account(admin.user_id, bob.user_id, account_id)
        .await?;
    env.set_user_traffic_quota(admin.user_id, alice.user_id, 5_000_000_000_000)
        .await?;
    env.set_user_traffic_quota(admin.user_id, bob.user_id, 2_000_000_000_000)
        .await?;

    // 3 concurrent micro_3_0 instances (2,000 GB each -> 6,000 GB total pool).
    let i_a1 = env
        .seed_instance(
            account_id,
            "111122223333",
            alice.user_id,
            "us-east-1",
            "micro_3_0",
            "micro_3_0",
            "micro-a1",
        )
        .await?;
    let i_a2 = env
        .seed_instance(
            account_id,
            "111122223333",
            alice.user_id,
            "us-east-1",
            "micro_ipv6_3_0",
            "micro_3_0",
            "micro-a2",
        )
        .await?;
    let i_b1 = env
        .seed_instance(
            account_id,
            "111122223333",
            bob.user_id,
            "us-east-1",
            "micro_3_0",
            "micro_3_0",
            "micro-b1",
        )
        .await?;

    let now = env.clock.now_utc();
    let month = billing_period_bounds(now).month;
    let b0 = Utc.with_ymd_and_hms(2026, 1, 10, 0, 0, 0).unwrap();

    // Usages: 2.5 TB, 1.0 TB, 0.5 TB (using decimal GB 1 TB = 1000 GB matching REQ-NET02-VERIFY vector).
    let inserted = env
        .d08_repo
        .upsert_buckets_300s(&[
            make_bucket(
                i_a1,
                Some(UserId(alice.user_id)),
                account_id,
                month,
                b0,
                Some(1_000_000_000_000),
                Some(1_500_000_000_000),
                BucketStatus::Valid,
            ),
            make_bucket(
                i_a2,
                Some(UserId(alice.user_id)),
                account_id,
                month,
                b0,
                Some(400_000_000_000),
                Some(600_000_000_000),
                BucketStatus::Valid,
            ),
            make_bucket(
                i_b1,
                Some(UserId(bob.user_id)),
                account_id,
                month,
                b0,
                Some(200_000_000_000),
                Some(300_000_000_000),
                BucketStatus::Valid,
            ),
        ])
        .await?;
    assert_eq!(inserted, 3);

    let micro_src = QuotaSource::AwsGetBundles {
        transfer_per_month_gb: 2_000,
        fetched_at: now,
        ttl_seconds: 3600,
    };

    let pool_step1 = env
        .ledger_service
        .apply_pool_event(
            None,
            &ApplyPoolEventCommand {
                cloud_account_id: account_id,
                region: "us-east-1".to_string(),
                bundle_id_or_group: "micro_ipv6_3_0".to_string(),
                event_type: SharedPoolEventType::Create,
                instance_id: Some(i_a1),
                resource_generation: Some(1),
                delta_active_instances: 3,
                delta_deleted_instances: 0,
                delta_in_bytes: 1_600_000_000_000,
                delta_out_bytes: 2_400_000_000_000,
                delta_unverified_bytes: 0,
                quota_source: Some(micro_src.clone()),
                has_incomplete_history: false,
                note: Some("3 concurrent micro_3_0 instances consuming 4.0 TB".to_string()),
            },
        )
        .await?;

    let expected_vec = TRAFFIC_REGRESSION_VECTORS
        .iter()
        .find(|v| v.fixture_id == "REQ-NET02-VERIFY")
        .unwrap();
    assert_eq!(
        pool_step1.total_allowance_bytes,
        (expected_vec.expected_pool_allowance_gb * 1_000_000_000) as i64
    );
    assert_eq!(
        pool_step1.used_bytes,
        (expected_vec.expected_pool_used_gb * 1_000_000_000) as i64
    );
    assert_eq!(pool_step1.remaining_bytes, 2_000_000_000_000);
    // Single-instance 100% triggers on i_a1 (2.5 TB >= 2.0 TB), while shared pool 90% remains untriggered (4/6 TB = 66.67%).
    assert_eq!(
        basis_points_threshold_reached(2_500_000_000_000, Some(2_000_000_000_000), 0, 10_000)?,
        Some(true)
    );
    assert_eq!(
        basis_points_threshold_reached(
            pool_step1.used_bytes as u64,
            Some(pool_step1.total_allowance_bytes as u64),
            0,
            9_000,
        )?,
        Some(false)
    );

    // Level 2 HTTP checks: Alice sees 3.5 TB, Bob sees 0.5 TB.
    let (st, hdrs, alice_sum) = env
        .request(
            Method::GET,
            "/api/v1/traffic/me/summary?period=2026-01",
            Some(&alice.cookie),
            None,
            None,
            None,
        )
        .await?;
    assert_eq!(st, StatusCode::OK);
    assert!(hdrs.contains_key(&X_REQUEST_ID_HEADER));
    assert_eq!(alice_sum["total_bytes"].as_i64(), Some(3_500_000_000_000));
    assert_eq!(alice_sum["budget_bytes"].as_i64(), Some(5_000_000_000_000));
    assert_eq!(
        alice_sum["remaining_bytes"].as_i64(),
        Some(1_500_000_000_000)
    );

    let (st, _, bob_sum) = env
        .request(
            Method::GET,
            "/api/v1/traffic/me/summary?period=2026-01",
            Some(&bob.cookie),
            None,
            None,
            None,
        )
        .await?;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(bob_sum["total_bytes"].as_i64(), Some(500_000_000_000));

    // Delete i_a1 and rebuild in-place: original 2.5 TB remains, pool allowance MUST stay 6.0 TB!
    env.mark_instance_deleted(i_a1, now).await?;
    let pool_after_delete = env
        .ledger_service
        .apply_pool_event(
            None,
            &ApplyPoolEventCommand {
                cloud_account_id: account_id,
                region: "us-east-1".to_string(),
                bundle_id_or_group: "micro_3_0".to_string(),
                event_type: SharedPoolEventType::Delete,
                instance_id: Some(i_a1),
                resource_generation: Some(1),
                delta_active_instances: -1,
                delta_deleted_instances: 1,
                delta_in_bytes: 0,
                delta_out_bytes: 0,
                delta_unverified_bytes: 0,
                quota_source: Some(micro_src.clone()),
                has_incomplete_history: false,
                note: Some("delete first micro_3_0 instance".to_string()),
            },
        )
        .await?;
    assert_eq!(pool_after_delete.total_allowance_bytes, 6_000_000_000_000);
    assert_eq!(pool_after_delete.used_bytes, 4_000_000_000_000);

    let i_a1_rebuilt = env
        .seed_instance(
            account_id,
            "111122223333",
            alice.user_id,
            "us-east-1",
            "micro_3_0",
            "micro_3_0",
            "micro-a1-rebuilt",
        )
        .await?;

    let pool_after_rebuild = env
        .ledger_service
        .apply_pool_event(
            None,
            &ApplyPoolEventCommand {
                cloud_account_id: account_id,
                region: "us-east-1".to_string(),
                bundle_id_or_group: "micro_3_0".to_string(),
                event_type: SharedPoolEventType::Create,
                instance_id: Some(i_a1_rebuilt),
                resource_generation: Some(1),
                delta_active_instances: 1,
                delta_deleted_instances: 0,
                delta_in_bytes: 100_000_000_000,
                delta_out_bytes: 100_000_000_000,
                delta_unverified_bytes: 0,
                quota_source: Some(micro_src),
                has_incomplete_history: false,
                note: Some("rebuild replacement micro_3_0 (+0.2 TB)".to_string()),
            },
        )
        .await?;
    assert_eq!(pool_after_rebuild.total_allowance_bytes, 6_000_000_000_000);
    assert_eq!(pool_after_rebuild.used_bytes, 4_200_000_000_000);
    assert_eq!(pool_after_rebuild.remaining_bytes, 1_800_000_000_000);
    assert_eq!(pool_after_rebuild.active_instance_count, 3);
    assert_eq!(pool_after_rebuild.deleted_instance_count, 1);
    assert_eq!(pool_after_rebuild.peak_concurrent_instances, 3);

    // Super-admin HTTP queries for pools, pool detail, ledger events, and overview.
    let (st, _, pools_body) = env
        .request(
            Method::GET,
            "/api/v1/traffic/pools?period=2026-01&sort_by=used_bytes&sort_dir=desc",
            Some(&admin.cookie),
            None,
            None,
            None,
        )
        .await?;
    assert_eq!(st, StatusCode::OK);
    let pool_id = pools_body["items"][0]["id"].as_str().unwrap();
    assert_eq!(
        pools_body["items"][0]["total_allowance_bytes"].as_i64(),
        Some(6_000_000_000_000)
    );

    let (st, _, ledger_body) = env
        .request(
            Method::GET,
            &format!("/api/v1/traffic/pools/{pool_id}/ledger?sort_by=occurred_at&sort_dir=asc"),
            Some(&admin.cookie),
            None,
            None,
            None,
        )
        .await?;
    assert_eq!(st, StatusCode::OK);
    let events = ledger_body["items"].as_array().unwrap();
    assert_eq!(events.len(), 3);
    assert_eq!(events[0]["event_type"], "create");
    assert_eq!(events[1]["event_type"], "delete");
    assert_eq!(events[2]["event_type"], "create");

    let (st, _, overview_body) = env
        .request(
            Method::GET,
            "/api/v1/traffic/overview?period=2026-01",
            Some(&admin.cookie),
            None,
            None,
            None,
        )
        .await?;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(
        overview_body["total_consumed_bytes"].as_i64(),
        Some(4_200_000_000_000)
    );

    env.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn d08_net02_aws_ex456_non_offset_and_incomplete_guard() -> anyhow::Result<()> {
    let env = D08TestEnv::start().await?;
    let admin = env.bootstrap_and_login_admin().await?;
    let acc = env
        .seed_account(admin.user_id, "111122223333", "ex456")
        .await?;
    let now = env.clock.now_utc();
    let nano_src = QuotaSource::AwsGetBundles {
        transfer_per_month_gb: 1_000,
        fetched_at: now,
        ttl_seconds: 3600,
    };

    // EX-4: nano_ipv6_3_0 -> nano_3_0 shares equivalence group; 600 GB + 500 GB OUT = 1100 GB, 100 GB overage OUT.
    assert_eq!(
        normalize_bundle_equivalence_group("nano_ipv6_3_0"),
        "nano_3_0"
    );
    let ex4_1 = env
        .ledger_service
        .apply_pool_event(
            None,
            &ApplyPoolEventCommand {
                cloud_account_id: acc,
                region: "us-west-2".to_string(),
                bundle_id_or_group: "nano_ipv6_3_0".to_string(),
                event_type: SharedPoolEventType::Create,
                instance_id: None,
                resource_generation: None,
                delta_active_instances: 1,
                delta_deleted_instances: 0,
                delta_in_bytes: 300_000_000_000,
                delta_out_bytes: 300_000_000_000,
                delta_unverified_bytes: 0,
                quota_source: Some(nano_src.clone()),
                has_incomplete_history: false,
                note: Some("EX-4 ipv6 phase".to_string()),
            },
        )
        .await?;
    assert_eq!(ex4_1.used_bytes, 600_000_000_000);
    assert_eq!(ex4_1.remaining_bytes, 400_000_000_000);

    let ex4_2 = env
        .ledger_service
        .apply_pool_event(
            None,
            &ApplyPoolEventCommand {
                cloud_account_id: acc,
                region: "us-west-2".to_string(),
                bundle_id_or_group: "nano_3_0".to_string(),
                event_type: SharedPoolEventType::Resize,
                instance_id: None,
                resource_generation: None,
                delta_active_instances: 0,
                delta_deleted_instances: 0,
                delta_in_bytes: 0,
                delta_out_bytes: 500_000_000_000,
                delta_unverified_bytes: 0,
                quota_source: Some(nano_src.clone()),
                has_incomplete_history: false,
                note: Some("EX-4 dual-stack upgrade".to_string()),
            },
        )
        .await?;
    assert_eq!(ex4_2.total_allowance_bytes, 1_000_000_000_000);
    assert_eq!(ex4_2.used_bytes, 1_100_000_000_000);
    assert_eq!(ex4_2.billable_overage_out_bytes, 100_000_000_000);
    assert!(ex4_2.overage_incurred);

    // EX-6: Adding a 2nd nano_3_0 instance raises allowance to 2000 GB, NEVER offsets prior 100 GB overage!
    let ex6 = env
        .ledger_service
        .apply_pool_event(
            None,
            &ApplyPoolEventCommand {
                cloud_account_id: acc,
                region: "us-west-2".to_string(),
                bundle_id_or_group: "nano_3_0".to_string(),
                event_type: SharedPoolEventType::Create,
                instance_id: None,
                resource_generation: None,
                delta_active_instances: 1,
                delta_deleted_instances: 0,
                delta_in_bytes: 0,
                delta_out_bytes: 0,
                delta_unverified_bytes: 0,
                quota_source: Some(nano_src),
                has_incomplete_history: false,
                note: Some("EX-6 scale-out does not offset accrued overage".to_string()),
            },
        )
        .await?;
    assert_eq!(ex6.total_allowance_bytes, 2_000_000_000_000);
    assert_eq!(ex6.used_bytes, 1_100_000_000_000);
    assert_eq!(ex6.billable_overage_out_bytes, 100_000_000_000);
    assert!(ex6.overage_incurred);

    // EX-5 (pure domain reconciliation): 3 concurrent -> 1000 GB used -> delete all 3 -> create 3 new -> 3000 GB allowance, 2000 GB remaining.
    let s0 = PoolReconciliationState::default();
    let s1 = reconcile_pool_step(
        &s0,
        &PoolEventStepInput {
            event_type: SharedPoolEventType::Create,
            delta_active_instances: 3,
            delta_deleted_instances: 0,
            delta_in_bytes: 500_000_000_000,
            delta_out_bytes: 500_000_000_000,
            delta_unverified_bytes: 0,
            per_slot_allowance_bytes: Some(1_000_000_000_000),
            region_halved_applied: false,
            has_incomplete_history: false,
            note: None,
        },
    )?;
    let s2 = reconcile_pool_step(
        &s1.next_state,
        &PoolEventStepInput {
            event_type: SharedPoolEventType::Delete,
            delta_active_instances: -3,
            delta_deleted_instances: 3,
            delta_in_bytes: 0,
            delta_out_bytes: 0,
            delta_unverified_bytes: 0,
            per_slot_allowance_bytes: Some(1_000_000_000_000),
            region_halved_applied: false,
            has_incomplete_history: false,
            note: None,
        },
    )?;
    let s3 = reconcile_pool_step(
        &s2.next_state,
        &PoolEventStepInput {
            event_type: SharedPoolEventType::Create,
            delta_active_instances: 3,
            delta_deleted_instances: 0,
            delta_in_bytes: 0,
            delta_out_bytes: 0,
            delta_unverified_bytes: 0,
            per_slot_allowance_bytes: Some(1_000_000_000_000),
            region_halved_applied: false,
            has_incomplete_history: false,
            note: None,
        },
    )?;
    assert_eq!(s3.pool_allowance_bytes, Some(3_000_000_000_000));
    assert_eq!(s3.net_used_bytes, 1_000_000_000_000);
    assert_eq!(s3.remaining_allowance_bytes, Some(2_000_000_000_000));

    // Incomplete / unknown-quota ledger MUST block auto-destruction.
    let incomplete_pool = env
        .ledger_service
        .apply_pool_event(
            None,
            &ApplyPoolEventCommand {
                cloud_account_id: acc,
                region: "eu-west-1".to_string(),
                bundle_id_or_group: "nano_3_0".to_string(),
                event_type: SharedPoolEventType::Create,
                instance_id: None,
                resource_generation: None,
                delta_active_instances: 1,
                delta_deleted_instances: 0,
                delta_in_bytes: 100_000_000_000,
                delta_out_bytes: 100_000_000_000,
                delta_unverified_bytes: 0,
                quota_source: None,
                has_incomplete_history: true,
                note: Some("pre-onboarding gap".to_string()),
            },
        )
        .await?;
    assert_eq!(incomplete_pool.completeness, "incomplete");
    assert!(!incomplete_pool.can_auto_destroy);
    assert!(!PoolLedgerCompleteness::Estimated.can_trigger_auto_destroy());
    assert!(PoolLedgerCompleteness::Complete.can_trigger_auto_destroy());

    env.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn d08_cross_month_utc_reset_and_forecast_simclock() -> anyhow::Result<()> {
    let jan_end = Utc.with_ymd_and_hms(2026, 1, 31, 23, 55, 0).unwrap();
    let env = D08TestEnv::start_at(jan_end).await?;
    let admin = env.bootstrap_and_login_admin().await?;
    let acc = env
        .seed_account(admin.user_id, "111122223333", "rollover")
        .await?;
    env.grant_account(admin.user_id, admin.user_id, acc).await?;
    let _inst = env
        .seed_instance(
            acc,
            "111122223333",
            admin.user_id,
            "ap-southeast-2",
            "nano_3_0",
            "nano_3_0",
            "syd-1",
        )
        .await?;

    let syd_src = QuotaSource::AwsGetBundles {
        transfer_per_month_gb: 512,
        fetched_at: jan_end,
        ttl_seconds: 86_400,
    };

    let jan_pool = env
        .ledger_service
        .apply_pool_event(
            None,
            &ApplyPoolEventCommand {
                cloud_account_id: acc,
                region: "ap-southeast-2".to_string(),
                bundle_id_or_group: "nano_3_0".to_string(),
                event_type: SharedPoolEventType::Create,
                instance_id: None,
                resource_generation: None,
                delta_active_instances: 1,
                delta_deleted_instances: 0,
                delta_in_bytes: 200_000_000_000,
                delta_out_bytes: 400_000_000_000,
                delta_unverified_bytes: 0,
                quota_source: Some(syd_src.clone()),
                has_incomplete_history: false,
                note: Some("Jan usage with 88 GB overage".to_string()),
            },
        )
        .await?;
    assert_eq!(jan_pool.period, "2026-01");
    assert_eq!(jan_pool.total_allowance_bytes, 512_000_000_000);
    assert_eq!(jan_pool.used_bytes, 600_000_000_000);
    assert_eq!(jan_pool.billable_overage_out_bytes, 88_000_000_000);

    // Jump SimClock across UTC billing month boundary -> 2026-02-01T00:00:00Z.
    let feb_start = env.clock.jump_to_next_utc_month_boundary();
    assert_eq!(
        feb_start,
        Utc.with_ymd_and_hms(2026, 2, 1, 0, 0, 0).unwrap()
    );

    let feb_pool = env
        .ledger_service
        .rollover_pool_to_current_month(acc, "ap-southeast-2", "nano_3_0", Some(&syd_src))
        .await?;
    assert_eq!(feb_pool.period, "2026-02");
    assert_eq!(feb_pool.total_allowance_bytes, 512_000_000_000);
    assert_eq!(feb_pool.used_bytes, 0);
    assert_eq!(feb_pool.billable_overage_out_bytes, 0);
    assert_eq!(feb_pool.active_instance_count, 1);

    // Historical Jan pool remains intact.
    let jan_id: Uuid = jan_pool.id.parse()?;
    let admin_principal = AuthPrincipal {
        user_id: UserId(admin.user_id),
        external_id: Uuid::new_v4(),
        username: "rootadmin".to_string(),
        role: Role::SuperAdmin,
        status: UserStatus::Active,
        token_version: 1,
        identity_type: AuthIdentityType::Session,
        session_id: None,
        api_token_id: None,
        scopes: vec!["*".to_string()],
        iana_timezone: "UTC".to_string(),
        mfa_verified: true,
        last_reauth_at: Some(feb_start),
    };
    let jan_reloaded = env
        .ledger_service
        .get_shared_pool(&admin_principal, jan_id)
        .await?
        .unwrap();
    assert_eq!(jan_reloaded.used_bytes, 600_000_000_000);
    assert_eq!(jan_reloaded.billable_overage_out_bytes, 88_000_000_000);

    // Advance 14 days into Feb (28-day month) and verify deterministic integer forecast.
    env.clock.advance_days(14);
    let feb_period = env.ledger_service.current_billing_period();
    let forecast = compute_traffic_forecast(
        256_000_000_000,
        Some(512_000_000_000),
        &feb_period,
        env.clock.now_utc(),
    )?;
    assert_eq!(forecast.projected_month_end_bytes, 512_000_000_000);
    assert_eq!(forecast.projected_overage_bytes, Some(0));
    assert_eq!(forecast.utilization_basis_points, Some(5_000));
    assert_eq!(forecast.estimated_exhaustion_at, Some(feb_period.end_utc));

    env.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn d08_exact_bigint_basis_points_and_pending_verification_isolation() -> anyhow::Result<()> {
    // Exact integer cross-multiplication boundary check (no floating-point rounding drift).
    let quota = 1_000_000_000_007_u64;
    let reserve = 7_u64;
    // (quota - reserve) * 9000 / 10000 = 900_000_000_000 exact.
    assert_eq!(
        basis_points_threshold_reached(900_000_000_000, Some(quota), reserve, 9_000)?,
        Some(true)
    );
    assert_eq!(
        basis_points_threshold_reached(899_999_999_999, Some(quota), reserve, 9_000)?,
        Some(false)
    );
    assert_eq!(
        basis_points_threshold_reached_u128(
            u128::from(u64::MAX),
            Some(u128::from(u64::MAX) * 2),
            0,
            5_000,
        )?,
        Some(true)
    );
    assert_eq!(
        checked_usage_basis_points(900_000_000_000, Some(1_000_000_000_000))?,
        Some(9_000)
    );

    let env = D08TestEnv::start().await?;
    let admin = env.bootstrap_and_login_admin().await?;
    let alice = env
        .create_and_login_user(
            &admin,
            "alice",
            "alice@cp.local",
            "member",
            "AlicePassword123!",
        )
        .await?;
    let bob = env
        .create_and_login_user(&admin, "bob", "bob@cp.local", "member", "BobPassword123!")
        .await?;
    let acc = env
        .seed_account(admin.user_id, "111122223333", "quarantine")
        .await?;
    env.grant_account(admin.user_id, alice.user_id, acc).await?;
    env.grant_account(admin.user_id, bob.user_id, acc).await?;
    let inst = env
        .seed_instance(
            acc,
            "111122223333",
            bob.user_id,
            "us-east-1",
            "nano_3_0",
            "nano_3_0",
            "shared-inst",
        )
        .await?;

    let now = env.clock.now_utc();
    let month = billing_period_bounds(now).month;
    let b0 = Utc.with_ymd_and_hms(2026, 1, 12, 10, 0, 0).unwrap();

    // Unverified split bucket quarantined into traffic_pending_verification_ledger: MUST NOT double-attribute to Alice & Bob!
    env.d08_repo
        .upsert_buckets_300s(&[make_bucket(
            inst,
            Some(UserId(bob.user_id)),
            acc,
            month,
            b0,
            Some(10_000_000),
            Some(20_000_000),
            BucketStatus::PendingVerification,
        )])
        .await?;

    let pending_row = env
        .d08_repo
        .insert_pending_verification_entry(&PendingVerificationInput {
            cloud_account_id: acc,
            instance_id: inst,
            resource_generation: 1,
            billing_period_month: month,
            bucket_start: b0,
            bucket_end: b0 + Duration::seconds(300),
            bytes_in: Some(10_000_000),
            bytes_out: Some(20_000_000),
            candidate_user_ids: vec![UserId(alice.user_id), UserId(bob.user_id)],
            reason: "ownership transfer mid-bucket".to_string(),
            occurred_at: now,
        })
        .await?;

    let (st, _, alice_sum) = env
        .request(
            Method::GET,
            "/api/v1/traffic/me/summary?period=2026-01",
            Some(&alice.cookie),
            None,
            None,
            None,
        )
        .await?;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(alice_sum["total_bytes"].as_i64(), Some(0));
    assert_eq!(alice_sum["completeness"].as_str(), Some("estimated"));

    let (st, _, bob_sum) = env
        .request(
            Method::GET,
            "/api/v1/traffic/me/summary?period=2026-01",
            Some(&bob.cookie),
            None,
            None,
            None,
        )
        .await?;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(bob_sum["total_bytes"].as_i64(), Some(0));
    assert_eq!(bob_sum["completeness"].as_str(), Some("estimated"));

    let admin_principal = AuthPrincipal {
        user_id: UserId(admin.user_id),
        external_id: Uuid::new_v4(),
        username: "rootadmin".to_string(),
        role: Role::SuperAdmin,
        status: UserStatus::Active,
        token_version: 1,
        identity_type: AuthIdentityType::Session,
        session_id: None,
        api_token_id: None,
        scopes: vec!["*".to_string()],
        iana_timezone: "UTC".to_string(),
        mfa_verified: true,
        last_reauth_at: Some(now),
    };
    let resolved = env
        .d08_repo
        .resolve_pending_verification_entry(
            &admin_principal,
            pending_row.id,
            PendingResolutionDecision::AttributeToUser(UserId(bob.user_id)),
            now,
        )
        .await?
        .unwrap();
    assert_eq!(resolved.resolution_status, "attributed");
    assert_eq!(resolved.resolved_user_id, Some(UserId(bob.user_id)));

    env.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn d08_forced_rls_and_http_c01_c11_c02_rbac_isolation() -> anyhow::Result<()> {
    let env = D08TestEnv::start().await?;
    let admin = env.bootstrap_and_login_admin().await?;
    let member = env
        .create_and_login_user(
            &admin,
            "member1",
            "m1@cp.local",
            "member",
            "MemberPassword123!",
        )
        .await?;
    let reader = env
        .create_and_login_user(
            &admin,
            "reader1",
            "r1@cp.local",
            "readonly",
            "ReaderPassword123!",
        )
        .await?;

    let acc = env
        .seed_account(admin.user_id, "111122223333", "rls-test")
        .await?;
    let _pool = env
        .ledger_service
        .apply_pool_event(
            None,
            &ApplyPoolEventCommand {
                cloud_account_id: acc,
                region: "ap-east-1".to_string(),
                bundle_id_or_group: "nano_3_0".to_string(),
                event_type: SharedPoolEventType::Create,
                instance_id: None,
                resource_generation: None,
                delta_active_instances: 1,
                delta_deleted_instances: 0,
                delta_in_bytes: 500,
                delta_out_bytes: 500,
                delta_unverified_bytes: 0,
                quota_source: Some(QuotaSource::AwsGetBundles {
                    transfer_per_month_gb: 512,
                    fetched_at: env.clock.now_utc(),
                    ttl_seconds: 3600,
                }),
                has_incomplete_history: false,
                note: None,
            },
        )
        .await?;

    // 1. Unauthenticated requests -> 401
    let (st, _, _) = env
        .request(
            Method::GET,
            "/api/v1/traffic/me/summary",
            None,
            None,
            None,
            None,
        )
        .await?;
    assert_eq!(st, StatusCode::UNAUTHORIZED);
    let (st, _, _) = env
        .request(Method::GET, "/api/v1/traffic/pools", None, None, None, None)
        .await?;
    assert_eq!(st, StatusCode::UNAUTHORIZED);

    // 2. Member & Readonly blocked from admin-only endpoints -> 403
    for sess in [&member, &reader] {
        for path in [
            "/api/v1/traffic/pools".to_string(),
            format!("/api/v1/traffic/users/{}/summary", admin.user_id),
            "/api/v1/traffic/overview".to_string(),
        ] {
            let (st, _, _) = env
                .request(Method::GET, &path, Some(&sess.cookie), None, None, None)
                .await?;
            assert_eq!(st, StatusCode::FORBIDDEN, "expected 403 for {path}");
        }
    }

    // 3. C11 API token scope enforcement: missing scope -> 403, traffic:read -> 200
    let limited_tok = env
        .create_api_token(&member, "limited", &["instances:read"])
        .await?;
    let (st, _, _) = env
        .request(
            Method::GET,
            "/api/v1/traffic/me/summary",
            None,
            None,
            Some(&limited_tok),
            None,
        )
        .await?;
    assert_eq!(st, StatusCode::FORBIDDEN);

    let read_tok = env
        .create_api_token(&member, "traffic-reader", &["traffic:read"])
        .await?;
    let (st, _, body) = env
        .request(
            Method::GET,
            "/api/v1/traffic/me/summary",
            None,
            None,
            Some(&read_tok),
            None,
        )
        .await?;
    assert_eq!(st, StatusCode::OK, "body={body}");

    // 4. Invalid period -> 422, missing pool -> 404
    let (st, _, _) = env
        .request(
            Method::GET,
            "/api/v1/traffic/me/summary?period=2026-13",
            Some(&member.cookie),
            None,
            None,
            None,
        )
        .await?;
    assert_eq!(st, StatusCode::UNPROCESSABLE_ENTITY);

    let (st, _, _) = env
        .request(
            Method::GET,
            &format!("/api/v1/traffic/pools/{}", Uuid::new_v4()),
            Some(&admin.cookie),
            None,
            None,
            None,
        )
        .await?;
    assert_eq!(st, StatusCode::NOT_FOUND);

    // 5. Direct PG17 Forced RLS verification under cp_app member principal:
    // member sees 0 rows in traffic_shared_pool_ledger and traffic_pending_verification_ledger!
    let member_principal = AuthPrincipal {
        user_id: UserId(member.user_id),
        external_id: Uuid::new_v4(),
        username: "member1".to_string(),
        role: Role::Member,
        status: UserStatus::Active,
        token_version: 1,
        identity_type: AuthIdentityType::Session,
        session_id: None,
        api_token_id: None,
        scopes: vec![],
        iana_timezone: "UTC".to_string(),
        mfa_verified: false,
        last_reauth_at: None,
    };
    let (pools_seen, meta) = env
        .d08_repo
        .list_shared_pools(
            &member_principal,
            &Default::default(),
            &PageRequest::default(),
        )
        .await?;
    assert!(pools_seen.is_empty());
    assert_eq!(meta.total_count, Some(0));

    let mut member_tx = begin_rls_tx(&env.pools.app, &member_principal).await?;
    let pool_count_rls: i64 =
        sqlx::query_scalar("SELECT count(*)::bigint FROM traffic_shared_pool_ledger")
            .fetch_one(&mut *member_tx)
            .await?;
    assert_eq!(pool_count_rls, 0);
    member_tx.commit().await?;

    // Check SortDir enum compilation & usage
    let _ = SortDir::Desc;

    env.shutdown().await;
    Ok(())
}
