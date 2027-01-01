use super::harness::{dt, month_date, E03Env};
use chrono::Duration as ChronoDuration;
use cp_core::{
    BucketStatus, DestructionState, DestructionTriggerPath, InstancePowerState, MeteringRepo, Role,
    TrafficMetricBucket, TrafficScopeType,
};
use cp_db::repos::d08::{D08Repo, SharedPoolEventType};
use cp_db::repos::d30::{CreateCountdownInput, CreateCountdownOutcome};
use cp_domain::metering::core::{
    is_half_allowance_region, normalize_bundle_equivalence_group, QuotaSource, QuotaSourceKind,
    HALF_ALLOWANCE_REGIONS,
};
use cp_domain::metering::ledger::{
    reconcile_pool_step, resolve_slot_allowance_bytes, ApplyPoolEventCommand, PoolEventStepInput,
    PoolLedgerCompleteness, PoolReconciliationState,
};
use cp_domain::policies::destruction::system_scheduler_principal;
use cp_http::common::http::{Method, StatusCode};
use serde_json::json;
use uuid::Uuid;

/// CP-NET02-001: Instance, User, and AWS Shared Pool three-tier ledgers (`4.0 / 6.0 TB`),
/// dual-stack & IPv6 equivalence grouping, delete + in-place rebuild non-reset & non-doubling,
/// and cross-account / cross-region / non-equivalent isolation.
pub async fn run_net02_three_tier_4_6_tb_and_rebuild_nonreset() -> anyhow::Result<()> {
    let now = dt(2027, 2, 15, 12, 0, 0);
    let env = E03Env::start_at(now).await?;
    let admin = env.bootstrap_admin().await?;
    let alice = env
        .create_and_login_user(
            &admin,
            "alice",
            "alice@cp.local",
            Role::Member,
            "AlicePass123!",
        )
        .await?;
    let bob = env
        .create_and_login_user(
            &admin,
            "bob",
            "bob@cp.local",
            Role::Member,
            "BobPassword123!",
        )
        .await?;

    let aws_acc_1 = "111122223333";
    let aws_acc_2 = "444455556666";
    let acct1 = env
        .seed_cloud_account(&admin, aws_acc_1, "prod-net02-1")
        .await?;
    let acct2 = env
        .seed_cloud_account(&admin, aws_acc_2, "prod-net02-2")
        .await?;
    env.grant_account(&admin, acct1, alice.user_id, None, vec!["read".to_string()])
        .await?;
    env.grant_account(&admin, acct1, bob.user_id, None, vec!["read".to_string()])
        .await?;

    env.seed_bundle_catalog("us-east-1", "micro_3_0", 2_000)
        .await?;
    env.seed_bundle_catalog("us-east-1", "micro_ipv6_3_0", 2_000)
        .await?;
    env.seed_bundle_catalog("us-west-2", "micro_3_0", 2_000)
        .await?;
    env.seed_bundle_catalog("us-east-1", "small_3_0", 3_000)
        .await?;

    let eq_group = normalize_bundle_equivalence_group("micro_ipv6_3_0");
    assert_eq!(
        eq_group,
        normalize_bundle_equivalence_group("micro_3_0"),
        "dual-stack & IPv6-only bundles must share equivalence group"
    );

    // 3 equivalent 2 TB instances in acct1 / us-east-1: 2.5 TB (Alice), 1.0 TB (Alice), 0.5 TB (Bob) -> 4.0 / 6.0 TB
    let inst1 = env
        .seed_instance_both(
            acct1,
            aws_acc_1,
            Some(alice.user_id),
            "us-east-1",
            "pool-inst-1",
            "micro_3_0",
            &eq_group,
            InstancePowerState::Running,
            true,
            false,
            dt(2027, 2, 1, 0, 0, 0),
        )
        .await?;
    let inst2 = env
        .seed_instance_both(
            acct1,
            aws_acc_1,
            Some(alice.user_id),
            "us-east-1",
            "pool-inst-2",
            "micro_ipv6_3_0",
            &eq_group,
            InstancePowerState::Running,
            true,
            false,
            dt(2027, 2, 1, 0, 0, 0),
        )
        .await?;
    let inst3 = env
        .seed_instance_both(
            acct1,
            aws_acc_1,
            Some(bob.user_id),
            "us-east-1",
            "pool-inst-3",
            "micro_3_0",
            &eq_group,
            InstancePowerState::Running,
            true,
            false,
            dt(2027, 2, 1, 0, 0, 0),
        )
        .await?;

    let d08_repo = D08Repo::with_pools(
        env.pools.app.clone(),
        env.pools.scanner.clone(),
        env.pools.system.clone(),
    );
    let month = month_date(2027, 2);
    let b0 = dt(2027, 2, 15, 10, 0, 0);
    let b0_inst1 = TrafficMetricBucket {
        instance_id: inst1.id,
        tenant_user_id: Some(alice.user_id),
        cloud_account_id: acct1,
        resource_generation: 1,
        billing_period_month: month,
        bucket_start: b0,
        bucket_end: b0 + ChronoDuration::seconds(300),
        bytes_in: Some(1_000_000_000_000),
        bytes_out: Some(1_500_000_000_000),
        data_quality: BucketStatus::Valid,
        source: "lightsail_5m".to_string(),
        revision: 1,
    };
    d08_repo
        .upsert_buckets_300s(&[
            b0_inst1.clone(),
            TrafficMetricBucket {
                instance_id: inst2.id,
                tenant_user_id: Some(alice.user_id),
                cloud_account_id: acct1,
                resource_generation: 1,
                billing_period_month: month,
                bucket_start: b0,
                bucket_end: b0 + ChronoDuration::seconds(300),
                bytes_in: Some(400_000_000_000),
                bytes_out: Some(600_000_000_000),
                data_quality: BucketStatus::Valid,
                source: "lightsail_5m".to_string(),
                revision: 1,
            },
            TrafficMetricBucket {
                instance_id: inst3.id,
                tenant_user_id: Some(bob.user_id),
                cloud_account_id: acct1,
                resource_generation: 1,
                billing_period_month: month,
                bucket_start: b0,
                bucket_end: b0 + ChronoDuration::seconds(300),
                bytes_in: Some(200_000_000_000),
                bytes_out: Some(300_000_000_000),
                data_quality: BucketStatus::Valid,
                source: "lightsail_5m".to_string(),
                revision: 1,
            },
        ])
        .await?;

    let src_2tb = QuotaSource::AwsGetBundles {
        transfer_per_month_gb: 2_000,
        fetched_at: now,
        ttl_seconds: 3600,
    };
    let ledger = &env.services().d08_services.ledger;
    for (id, in_b, out_b) in [
        (inst1.id, 1_000_000_000_000_u64, 1_500_000_000_000_u64),
        (inst2.id, 400_000_000_000_u64, 600_000_000_000_u64),
        (inst3.id, 200_000_000_000_u64, 300_000_000_000_u64),
    ] {
        ledger
            .apply_pool_event(
                None,
                &ApplyPoolEventCommand {
                    cloud_account_id: acct1,
                    region: "us-east-1".to_string(),
                    bundle_id_or_group: eq_group.clone(),
                    event_type: SharedPoolEventType::Create,
                    instance_id: Some(id),
                    resource_generation: Some(1),
                    delta_active_instances: 1,
                    delta_deleted_instances: 0,
                    delta_in_bytes: in_b,
                    delta_out_bytes: out_b,
                    delta_unverified_bytes: 0,
                    quota_source: Some(src_2tb.clone()),
                    has_incomplete_history: false,
                    note: Some("3 concurrent 2TB instances".to_string()),
                },
            )
            .await?;
    }

    // Verify Shared Pool 4.0 / 6.0 TB and 90% pool rule NOT triggered while inst1 (2.5 TB > 2.0 TB) triggers instance rule
    let (st_pools, _, pools_body) = env
        .request(
            Method::GET,
            "/api/v1/traffic/pools?period=2027-02",
            Some(&admin),
            None,
            None,
            None,
            None,
        )
        .await?;
    assert_eq!(st_pools, StatusCode::OK, "pools: {pools_body}");
    let pool_dto = &pools_body["items"][0];
    let pool_id: String = pool_dto["id"].as_str().unwrap().to_string();
    assert_eq!(pool_dto["total_allowance_bytes"], 6_000_000_000_000_i64);
    assert_eq!(pool_dto["used_bytes"], 4_000_000_000_000_i64);
    assert_eq!(pool_dto["utilization_basis_points"], 6_666);

    // Create 90% pool rule & 90% inst1 rule: inst1 triggers, pool does NOT trigger
    let (_, _, pool_rule) = env
        .request(
            Method::POST,
            "/api/v1/traffic/rules",
            Some(&admin),
            None,
            None,
            None,
            Some(json!({
                "scope_type": "shared_pool",
                "scope_id": pool_id,
                "tiers": [
                    { "tier_order": 1, "threshold_kind": "percent_bps", "threshold_value": 9000, "action_mode": "notify_only" }
                ]
            })),
        )
        .await?;
    let pool_rule_id = cp_core::TrafficRuleId(pool_rule["id"].as_str().unwrap().parse()?);
    let eval_pool = env
        .eval_rule(
            &admin.principal(),
            pool_rule_id,
            TrafficScopeType::SharedPool,
            &pool_id,
            None,
            acct1,
            4_000_000_000_000,
            Some(6_000_000_000_000),
            Some(b0_inst1.clone()),
            None,
            0,
            dt(2027, 2, 1, 0, 0, 0),
        )
        .await?;
    assert!(eval_pool.triggered_actions.is_empty());

    let (_, _, inst_rule) = env
        .request(
            Method::POST,
            "/api/v1/traffic/rules",
            Some(&alice),
            None,
            None,
            None,
            Some(json!({
                "scope_type": "instance",
                "scope_id": inst1.id.0.to_string(),
                "tiers": [
                    { "tier_order": 1, "threshold_kind": "percent_bps", "threshold_value": 9000, "action_mode": "notify_only" }
                ]
            })),
        )
        .await?;
    let inst_rule_id = cp_core::TrafficRuleId(inst_rule["id"].as_str().unwrap().parse()?);
    let eval_inst = env
        .eval_rule(
            &alice.principal(),
            inst_rule_id,
            TrafficScopeType::Instance,
            &inst1.id.0.to_string(),
            Some(inst1.id),
            acct1,
            2_500_000_000_000,
            Some(2_000_000_000_000),
            Some(b0_inst1),
            None,
            0,
            dt(2027, 2, 1, 0, 0, 0),
        )
        .await?;
    assert_eq!(eval_inst.triggered_actions.len(), 1);

    // User tier isolation: Alice sees ONLY her own 3.5 TB share, 403 on overview & Bob's summary
    let (st_me, _, alice_me) = env
        .request(
            Method::GET,
            "/api/v1/traffic/me/summary?period=2027-02",
            Some(&alice),
            None,
            None,
            None,
            None,
        )
        .await?;
    assert_eq!(st_me, StatusCode::OK);
    assert_eq!(alice_me["total_bytes"], 3_500_000_000_000_i64);

    let (st_ov_mem, _, _) = env
        .request(
            Method::GET,
            "/api/v1/traffic/overview?period=2027-02",
            Some(&alice),
            None,
            None,
            None,
            None,
        )
        .await?;
    assert_eq!(st_ov_mem, StatusCode::FORBIDDEN);
    let (st_bob_mem, _, _) = env
        .request(
            Method::GET,
            &format!(
                "/api/v1/traffic/users/{}/summary?period=2027-02",
                bob.user_id.0
            ),
            Some(&alice),
            None,
            None,
            None,
            None,
        )
        .await?;
    assert_eq!(st_bob_mem, StatusCode::FORBIDDEN);

    // Delete inst1 and rebuild same-spec instance in place (0.2 TB usage):
    // 2.5 TB remains counted, allowance remains 6.0 TB (NO doubling), used becomes 4.2 TB!
    ledger
        .apply_pool_event(
            None,
            &ApplyPoolEventCommand {
                cloud_account_id: acct1,
                region: "us-east-1".to_string(),
                bundle_id_or_group: eq_group.clone(),
                event_type: SharedPoolEventType::Delete,
                instance_id: Some(inst1.id),
                resource_generation: Some(1),
                delta_active_instances: -1,
                delta_deleted_instances: 1,
                delta_in_bytes: 0,
                delta_out_bytes: 0,
                delta_unverified_bytes: 0,
                quota_source: Some(src_2tb.clone()),
                has_incomplete_history: false,
                note: Some("delete inst1".to_string()),
            },
        )
        .await?;
    let rebuilt = ledger
        .apply_pool_event(
            None,
            &ApplyPoolEventCommand {
                cloud_account_id: acct1,
                region: "us-east-1".to_string(),
                bundle_id_or_group: eq_group.clone(),
                event_type: SharedPoolEventType::Create,
                instance_id: None,
                resource_generation: Some(2),
                delta_active_instances: 1,
                delta_deleted_instances: 0,
                delta_in_bytes: 100_000_000_000,
                delta_out_bytes: 100_000_000_000,
                delta_unverified_bytes: 0,
                quota_source: Some(src_2tb.clone()),
                has_incomplete_history: false,
                note: Some("rebuild same-spec in place".to_string()),
            },
        )
        .await?;
    assert_eq!(rebuilt.total_allowance_bytes, 6_000_000_000_000);
    assert_eq!(rebuilt.used_bytes, 4_200_000_000_000);
    assert_eq!(rebuilt.peak_concurrent_instances, 3);

    // Isolation: cross-account (acct2), cross-region (us-west-2), non-equivalent bundle (small_3_0)
    // each get independent pools
    ledger
        .apply_pool_event(
            None,
            &ApplyPoolEventCommand {
                cloud_account_id: acct2,
                region: "us-east-1".to_string(),
                bundle_id_or_group: eq_group.clone(),
                event_type: SharedPoolEventType::Create,
                instance_id: None,
                resource_generation: None,
                delta_active_instances: 1,
                delta_deleted_instances: 0,
                delta_in_bytes: 10_000,
                delta_out_bytes: 10_000,
                delta_unverified_bytes: 0,
                quota_source: Some(src_2tb.clone()),
                has_incomplete_history: false,
                note: Some("cross-account isolation".to_string()),
            },
        )
        .await?;
    ledger
        .apply_pool_event(
            None,
            &ApplyPoolEventCommand {
                cloud_account_id: acct1,
                region: "us-west-2".to_string(),
                bundle_id_or_group: eq_group.clone(),
                event_type: SharedPoolEventType::Create,
                instance_id: None,
                resource_generation: None,
                delta_active_instances: 1,
                delta_deleted_instances: 0,
                delta_in_bytes: 20_000,
                delta_out_bytes: 20_000,
                delta_unverified_bytes: 0,
                quota_source: Some(src_2tb),
                has_incomplete_history: false,
                note: Some("cross-region isolation".to_string()),
            },
        )
        .await?;
    ledger
        .apply_pool_event(
            None,
            &ApplyPoolEventCommand {
                cloud_account_id: acct1,
                region: "us-east-1".to_string(),
                bundle_id_or_group: "small_3_0".to_string(),
                event_type: SharedPoolEventType::Create,
                instance_id: None,
                resource_generation: None,
                delta_active_instances: 1,
                delta_deleted_instances: 0,
                delta_in_bytes: 30_000,
                delta_out_bytes: 30_000,
                delta_unverified_bytes: 0,
                quota_source: Some(QuotaSource::AwsGetBundles {
                    transfer_per_month_gb: 3_000,
                    fetched_at: now,
                    ttl_seconds: 3600,
                }),
                has_incomplete_history: false,
                note: Some("non-equivalent bundle isolation".to_string()),
            },
        )
        .await?;

    let (_, _, all_pools) = env
        .request(
            Method::GET,
            "/api/v1/traffic/pools?period=2027-02",
            Some(&admin),
            None,
            None,
            None,
            None,
        )
        .await?;
    assert_eq!(all_pools["items"].as_array().unwrap().len(), 4);

    // Verify ledger audit events for the original pool
    let (st_led, _, led_body) = env
        .request(
            Method::GET,
            &format!("/api/v1/traffic/pools/{pool_id}/ledger"),
            Some(&admin),
            None,
            None,
            None,
            None,
        )
        .await?;
    assert_eq!(st_led, StatusCode::OK);
    assert_eq!(led_body["items"].as_array().unwrap().len(), 5);

    env.cleanup().await?;
    Ok(())
}

/// CP-NET02-002: Half-allowance regions & anti-double-halving invariant, AWS transfer doc EX4/EX5/EX6
/// non-offset regression fixtures, and incomplete/estimated history blocking auto-destruction +
/// audited admin backfill.
pub async fn run_net02_aws_ex456_non_offset_and_incomplete_guard() -> anyhow::Result<()> {
    let now = dt(2027, 2, 15, 12, 0, 0);
    let env = E03Env::start_at(now).await?;
    let admin = env.bootstrap_admin().await?;
    let alice = env
        .create_and_login_user(
            &admin,
            "alice",
            "alice@cp.local",
            Role::Member,
            "AlicePass123!",
        )
        .await?;
    let aws_acc = "111122223333";
    let acct = env
        .seed_cloud_account(&admin, aws_acc, "prod-net02-ex456")
        .await?;
    env.grant_account(&admin, acct, alice.user_id, None, vec!["read".to_string()])
        .await?;

    // 1. Half-allowance regions vs standard regions + anti-double-halving on AWS API sources
    assert_eq!(HALF_ALLOWANCE_REGIONS.len(), 6);
    for region in HALF_ALLOWANCE_REGIONS {
        assert!(is_half_allowance_region(region));
        let aws_src = QuotaSource::AwsGetBundles {
            transfer_per_month_gb: 500,
            fetched_at: now,
            ttl_seconds: 3600,
        };
        let res = resolve_slot_allowance_bytes(&aws_src, region, now)?.unwrap();
        assert_eq!(res.source_kind, QuotaSourceKind::AwsGetBundles);
        assert_eq!(res.monthly_bytes, 500_000_000_000);
        assert!(!res.region_halved_applied);

        let fb_src = QuotaSource::StaticFallback {
            bundle_id: "nano_3_0".to_string(),
            table_version: "2026-01".to_string(),
            valid_until: now + ChronoDuration::days(30),
        };
        let fb = resolve_slot_allowance_bytes(&fb_src, region, now)?.unwrap();
        assert!(fb.region_halved_applied);
        assert_eq!(fb.monthly_bytes, 512_000_000_000);
    }
    assert!(!is_half_allowance_region("us-east-1"));

    // 2. AWS Examples 4 & 6: overage accrued before adding another equivalent instance is NEVER offset!
    let ledger = &env.services().d08_services.ledger;
    let nano_src = QuotaSource::AwsGetBundles {
        transfer_per_month_gb: 1_000,
        fetched_at: now,
        ttl_seconds: 3600,
    };
    let ex4_1 = ledger
        .apply_pool_event(
            None,
            &ApplyPoolEventCommand {
                cloud_account_id: acct,
                region: "us-west-2".to_string(),
                bundle_id_or_group: "nano_3_0".to_string(),
                event_type: SharedPoolEventType::Create,
                instance_id: None,
                resource_generation: None,
                delta_active_instances: 1,
                delta_deleted_instances: 0,
                delta_in_bytes: 0,
                delta_out_bytes: 600_000_000_000,
                delta_unverified_bytes: 0,
                quota_source: Some(nano_src.clone()),
                has_incomplete_history: false,
                note: Some("EX-4 initial 600GB".to_string()),
            },
        )
        .await?;
    assert!(!ex4_1.overage_incurred);
    assert_eq!(ex4_1.billable_overage_out_bytes, 0);

    let ex4_2 = ledger
        .apply_pool_event(
            None,
            &ApplyPoolEventCommand {
                cloud_account_id: acct,
                region: "us-west-2".to_string(),
                bundle_id_or_group: "nano_3_0".to_string(),
                event_type: SharedPoolEventType::BucketReconcile,
                instance_id: None,
                resource_generation: None,
                delta_active_instances: 0,
                delta_deleted_instances: 0,
                delta_in_bytes: 0,
                delta_out_bytes: 500_000_000_000,
                delta_unverified_bytes: 0,
                quota_source: Some(nano_src.clone()),
                has_incomplete_history: false,
                note: Some("EX-4 500GB more -> 100GB overage".to_string()),
            },
        )
        .await?;
    assert!(ex4_2.overage_incurred);
    assert_eq!(ex4_2.used_bytes, 1_100_000_000_000);
    assert_eq!(ex4_2.billable_overage_out_bytes, 100_000_000_000);

    let ex6 = ledger
        .apply_pool_event(
            None,
            &ApplyPoolEventCommand {
                cloud_account_id: acct,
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
                quota_source: Some(nano_src.clone()),
                has_incomplete_history: false,
                note: Some("EX-6 add 2nd instance: prior 100GB overage NOT offset".to_string()),
            },
        )
        .await?;
    assert_eq!(ex6.total_allowance_bytes, 2_000_000_000_000);
    assert_eq!(ex6.billable_overage_out_bytes, 100_000_000_000);
    assert!(ex6.overage_incurred);

    // 3. AWS Example 5: 3 concurrent -> 1000 GB used -> delete all 3 -> create 3 new -> 3000 GB allowance, 2000 GB remaining
    let s1 = reconcile_pool_step(
        &PoolReconciliationState::default(),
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

    // 4. Incomplete/estimated history blocks auto-destroy AND admin backfill creates auditable ledger entry
    let inst_inc = env
        .seed_instance_both(
            acct,
            aws_acc,
            Some(alice.user_id),
            "eu-west-1",
            "net02-incomplete",
            "nano_3_0",
            "nano_3_0",
            InstancePowerState::Running,
            false,
            true,
            now,
        )
        .await?;
    let inc_pool = ledger
        .apply_pool_event(
            None,
            &ApplyPoolEventCommand {
                cloud_account_id: acct,
                region: "eu-west-1".to_string(),
                bundle_id_or_group: "nano_3_0".to_string(),
                event_type: SharedPoolEventType::Create,
                instance_id: Some(inst_inc.id),
                resource_generation: Some(1),
                delta_active_instances: 1,
                delta_deleted_instances: 0,
                delta_in_bytes: 100_000_000_000,
                delta_out_bytes: 100_000_000_000,
                delta_unverified_bytes: 0,
                quota_source: Some(nano_src.clone()),
                has_incomplete_history: true,
                note: Some("pre-onboarding gap".to_string()),
            },
        )
        .await?;
    assert_eq!(inc_pool.completeness, "incomplete");
    assert!(!inc_pool.can_auto_destroy);
    assert!(!PoolLedgerCompleteness::Estimated.can_trigger_auto_destroy());

    // Create a shared-pool rule and stage countdown -> execute_countdown MUST block auto-destroy on incomplete pool ledger!
    env.seed_telegram_critical_channel(None, "system_fault", "sys-tg")
        .await?;
    env.seed_telegram_critical_channel(Some(alice.user_id), "user", "alice-tg")
        .await?;
    env.seed_telegram_critical_channel(Some(admin.user_id), "user", "admin-tg")
        .await?;
    env.reauth(&admin).await?;
    let rule_payload = json!({
        "scope_type": "shared_pool",
        "scope_id": inc_pool.id,
        "selection_order": "highest_usage",
        "max_affected_instances": 1,
        "auto_destroy_enabled": true,
        "tiers": [
            { "tier_order": 1, "threshold_kind": "percent_bps", "threshold_value": 9000, "action_mode": "destroy_notify" }
        ]
    });
    let tok_r = env
        .issue_confirmation(&admin, "traffic_rule.create", &[], &rule_payload)
        .await?;
    let (st_r, _, rule_body) = env
        .request(
            Method::POST,
            "/api/v1/traffic/rules",
            Some(&admin),
            None,
            Some(&tok_r),
            None,
            Some(rule_payload),
        )
        .await?;
    assert_eq!(st_r, StatusCode::CREATED, "pool rule: {rule_body}");
    let rule_uuid: Uuid = rule_body["id"].as_str().unwrap().parse()?;

    let grant_payload = json!({
        "instance_id": inst_inc.id.0.to_string(),
        "authorized": true
    });
    let grant_confirm_params = json!({
        "pool_or_rule_id": inc_pool.id,
        "instance_id": inst_inc.id.0.to_string(),
        "authorized": true,
    });
    let tok_g = env
        .issue_confirmation(
            &admin,
            "traffic_pool.auto_destroy_grant",
            &[],
            &grant_confirm_params,
        )
        .await?;
    let (st_g, _, grant_resp) = env
        .request(
            Method::POST,
            &format!("/api/v1/traffic/pools/{}/auto-destroy-grants", inc_pool.id),
            Some(&admin),
            None,
            Some(&tok_g),
            None,
            Some(grant_payload),
        )
        .await?;
    assert_eq!(st_g, StatusCode::OK, "pool grant: {grant_resp}");

    let sys = system_scheduler_principal();
    let CreateCountdownOutcome::Created(dc) = env
        .services()
        .d30_deps
        .service
        .repo()
        .create_countdown(
            &sys,
            CreateCountdownInput {
                instance_id: inst_inc.id,
                tenant_user_id: alice.user_id,
                cloud_account_id: acct,
                resource_generation: 1,
                trigger_path: DestructionTriggerPath::TrafficThreshold,
                policy_id: Some(rule_uuid),
                policy_version: 1,
                schedule_version: 1,
                initial_status: DestructionState::PendingPreNotice,
                snapshot_before_destroy: false,
                evidence_sealed_at: Some(now),
                evidence_payload: json!({ "countdown_minutes": 30 }),
                event_dedupe_key: Some("e03-net02-incomplete-guard".to_string()),
                request_id: None,
                now,
            },
        )
        .await?
    else {
        unreachable!();
    };
    let dc_wait = env
        .services()
        .d30_deps
        .service
        .dispatch_pre_notice(dc.id, Some(30), None, None)
        .await?;
    env.advance_clock(ChronoDuration::minutes(31));
    let out = env
        .services()
        .d30_deps
        .service
        .execute_countdown(&sys, dc_wait.id, Some(dc_wait.version), None)
        .await?;
    assert!(!out.executed_cloud_delete);
    assert_eq!(
        out.countdown.status,
        DestructionState::WaitingManualVerification
    );

    // Admin backfill adjustment recorded in pool ledger for auditability
    ledger
        .apply_pool_event(
            Some(&admin.principal()),
            &ApplyPoolEventCommand {
                cloud_account_id: acct,
                region: "eu-west-1".to_string(),
                bundle_id_or_group: "nano_3_0".to_string(),
                event_type: SharedPoolEventType::BucketReconcile,
                instance_id: Some(inst_inc.id),
                resource_generation: Some(1),
                delta_active_instances: 0,
                delta_deleted_instances: 0,
                delta_in_bytes: 50_000_000_000,
                delta_out_bytes: 50_000_000_000,
                delta_unverified_bytes: 0,
                quota_source: Some(nano_src),
                has_incomplete_history: false,
                note: Some("admin backfill from AWS billing CSV".to_string()),
            },
        )
        .await?;

    let (_, _, led_body) = env
        .request(
            Method::GET,
            &format!("/api/v1/traffic/pools/{}/ledger", inc_pool.id),
            Some(&admin),
            None,
            None,
            None,
            None,
        )
        .await?;
    assert!(led_body["items"]
        .as_array()
        .unwrap()
        .iter()
        .any(|e| e["event_type"] == "bucket_reconcile"));

    env.cleanup().await?;
    Ok(())
}
