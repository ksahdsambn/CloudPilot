use super::harness::{dt, month_date, E03Env};
use chrono::Duration as ChronoDuration;
use cp_core::{
    AuthIdentityType, AuthPrincipal, BreakerLockStatus, BucketStatus, Clock, ErrorCode,
    InstancePowerState, LightsailBlueprintInfo, MeteringRepo, Role, ScheduleActionKind,
    TrafficMetricBucket, TrafficRuleActionMode, TrafficRuleId, TrafficScopeType,
    TrafficTierThresholdKind, TrafficUnit, TriggerSource, UserStatus,
};
use cp_db::db::begin_worker_tx;
use cp_db::repos::d07::D07Repo;
use cp_db::repos::d08::SharedPoolEventType;
use cp_db::repos::d28::{D28Repo, TripBreakerInput};
use cp_domain::metering::core::billing_period_bounds;
use cp_domain::metering::ledger::ApplyPoolEventCommand;
use cp_domain::policies::traffic::{
    convert_aws_plan_tb_bytes, convert_units_bytes, default_recommended_tiers,
    evaluate_tier_breached_u128, ControlledStartEvalResult, SafeUnlockRequest,
    TrafficEvaluatedAction,
};
use cp_domain::schedule::rules::{evaluate_schedule_lock_priority, ScheduleLockSnapshot};
use cp_http::common::http::{Method, StatusCode};
use cp_http::routes::d28::{
    ACTION_BREAKER_UNLOCK, ACTION_CONTROLLED_START, ACTION_POOL_AUTO_DESTROY_GRANT,
    ACTION_TRAFFIC_RULE_CREATE,
};
use cp_jobs::commands::ScheduledPolicyCommand;
use serde_json::json;
use uuid::Uuid;

/// CP-NET03-001: Recommended 70/85/90/95 template (95% stop opt-in), ascending & bounds validation
/// (0/negative/descending/reserve>=quota/bp=0 or 10001), decimal vs binary byte conversions, and
/// independent disable toggle.
pub async fn run_net03_templates_units_and_bounds_validation() -> anyhow::Result<()> {
    // 1. Default templates: 70/85/90 notify enabled, 95 stop disabled by default
    let defaults = default_recommended_tiers();
    assert_eq!(defaults.len(), 4);
    assert!(defaults[0].enabled && defaults[0].threshold_value == 7_000);
    assert!(defaults[1].enabled && defaults[1].threshold_value == 8_500);
    assert!(defaults[2].enabled && defaults[2].threshold_value == 9_000);
    assert!(!defaults[3].enabled && defaults[3].action_mode == TrafficRuleActionMode::Stop);

    // 2. Exact decimal vs binary integer byte conversion
    assert_eq!(convert_units_bytes(1, TrafficUnit::GB)?, 1_000_000_000);
    assert_eq!(convert_units_bytes(1, TrafficUnit::GiB)?, 1_073_741_824);
    assert_eq!(convert_units_bytes(1, TrafficUnit::TB)?, 1_000_000_000_000);
    assert_eq!(convert_units_bytes(1, TrafficUnit::TiB)?, 1_099_511_627_776);
    assert_eq!(convert_aws_plan_tb_bytes(1)?, 1_024_000_000_000);

    let now = dt(2027, 2, 10, 12, 0, 0);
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
        .seed_cloud_account(&admin, aws_acc, "prod-net03-1")
        .await?;
    env.grant_account(&admin, acct, alice.user_id, None, vec!["read".to_string()])
        .await?;
    let inst = env
        .seed_instance_both(
            acct,
            aws_acc,
            Some(alice.user_id),
            "us-east-1",
            "net03-tpl-1",
            "nano_3_0",
            "nano_3_0",
            InstancePowerState::Running,
            true,
            false,
            now,
        )
        .await?;

    // 3. Invalid payloads MUST be rejected (422 VALIDATION_ERROR)
    let invalid_cases = vec![
        // Zero threshold
        json!({
            "scope_type": "instance",
            "scope_id": inst.id.0.to_string(),
            "tiers": [{ "tier_order": 1, "threshold_kind": "absolute_bytes", "threshold_value": 0, "action_mode": "notify_only" }]
        }),
        // Negative threshold
        json!({
            "scope_type": "instance",
            "scope_id": inst.id.0.to_string(),
            "tiers": [{ "tier_order": 1, "threshold_kind": "absolute_bytes", "threshold_value": -100, "action_mode": "notify_only" }]
        }),
        // Descending thresholds
        json!({
            "scope_type": "instance",
            "scope_id": inst.id.0.to_string(),
            "tiers": [
                { "tier_order": 1, "threshold_kind": "percent_bps", "threshold_value": 9000, "action_mode": "notify_only" },
                { "tier_order": 2, "threshold_kind": "percent_bps", "threshold_value": 8500, "action_mode": "stop" }
            ]
        }),
        // bp = 0 or 10001
        json!({
            "scope_type": "instance",
            "scope_id": inst.id.0.to_string(),
            "tiers": [{ "tier_order": 1, "threshold_kind": "percent_bps", "threshold_value": 10001, "action_mode": "notify_only" }]
        }),
        // reserve_bytes >= control_limit_bytes
        json!({
            "scope_type": "instance",
            "scope_id": inst.id.0.to_string(),
            "control_limit_bytes": 1_000_000,
            "reserve_bytes": 1_000_000,
            "tiers": [{ "tier_order": 1, "threshold_kind": "percent_bps", "threshold_value": 9000, "action_mode": "notify_only" }]
        }),
    ];
    for bad in invalid_cases {
        let (st, _, body) = env
            .request(
                Method::POST,
                "/api/v1/traffic/rules",
                Some(&alice),
                None,
                None,
                None,
                Some(bad),
            )
            .await?;
        assert_eq!(st, StatusCode::UNPROCESSABLE_ENTITY, "expected 422: {body}");
        assert_eq!(body["code"], "VALIDATION_ERROR");
    }

    // 4. Create valid rule, then toggle enabled=false -> evaluation yields no actions
    let (st_ok, _, created) = env
        .request(
            Method::POST,
            "/api/v1/traffic/rules",
            Some(&alice),
            None,
            None,
            None,
            Some(json!({
                "scope_type": "instance",
                "scope_id": inst.id.0.to_string(),
                "control_limit_bytes": 1_000_000_000_i64,
                "tiers": [
                    { "tier_order": 1, "threshold_kind": "percent_bps", "threshold_value": 7000, "action_mode": "notify_only" },
                    { "tier_order": 2, "threshold_kind": "percent_bps", "threshold_value": 8500, "action_mode": "notify_only" },
                    { "tier_order": 3, "threshold_kind": "percent_bps", "threshold_value": 9000, "action_mode": "notify_only" },
                    { "tier_order": 4, "threshold_kind": "percent_bps", "threshold_value": 9500, "action_mode": "stop" }
                ]
            })),
        )
        .await?;
    assert_eq!(st_ok, StatusCode::CREATED, "create rule: {created}");
    let rule_id_str = created["id"].as_str().unwrap();
    let rule_id = TrafficRuleId(rule_id_str.parse()?);

    let (st_dis, _, dis_body) = env
        .request(
            Method::PATCH,
            &format!("/api/v1/traffic/rules/{rule_id_str}"),
            Some(&alice),
            None,
            None,
            None,
            Some(json!({
                "scope_type": "instance",
                "scope_id": inst.id.0.to_string(),
                "enabled": false,
                "control_limit_bytes": 1_000_000_000_i64,
                "tiers": [
                    { "tier_order": 1, "threshold_kind": "percent_bps", "threshold_value": 7000, "action_mode": "notify_only" },
                    { "tier_order": 2, "threshold_kind": "percent_bps", "threshold_value": 8500, "action_mode": "notify_only" },
                    { "tier_order": 3, "threshold_kind": "percent_bps", "threshold_value": 9000, "action_mode": "notify_only" },
                    { "tier_order": 4, "threshold_kind": "percent_bps", "threshold_value": 9500, "action_mode": "stop" }
                ]
            })),
        )
        .await?;
    assert_eq!(st_dis, StatusCode::OK, "disable rule: {dis_body}");
    assert_eq!(dis_body["enabled"], false);

    let eval_dis = env
        .eval_rule(
            &alice.principal(),
            rule_id,
            TrafficScopeType::Instance,
            &inst.id.0.to_string(),
            Some(inst.id),
            acct,
            999_000_000,
            Some(1_000_000_000),
            None,
            None,
            0,
            now,
        )
        .await?;
    assert!(eval_dis.triggered_actions.is_empty());

    env.cleanup().await?;
    Ok(())
}

/// CP-NET03-002: Wide `u128` basis-points cross-multiplication exact to 1 byte (no rounding early
/// trigger), tier-jump alert merging, and generation/event deduplication.
pub async fn run_net03_wide_int_bp_1byte_boundary_and_dedup() -> anyhow::Result<()> {
    // 1. 1 TiB @ 9000 bps (90.0%) -> 989_560_464_998 does NOT trigger, 989_560_464_999 DOES trigger
    let tib = convert_units_bytes(1, TrafficUnit::TiB)? as u128;
    assert_eq!(
        evaluate_tier_breached_u128(
            989_560_464_998,
            Some(tib),
            0,
            TrafficTierThresholdKind::PercentBps,
            9000,
        )?,
        Some(false)
    );
    assert_eq!(
        evaluate_tier_breached_u128(
            989_560_464_999,
            Some(tib),
            0,
            TrafficTierThresholdKind::PercentBps,
            9000,
        )?,
        Some(true)
    );

    // Also test with non-zero reserve and large u128 values near u64::MAX without overflow
    let quota_r = 1_000_000_000_007_u128;
    let reserve_r = 7_u128;
    assert_eq!(
        evaluate_tier_breached_u128(
            899_999_999_999,
            Some(quota_r),
            reserve_r,
            TrafficTierThresholdKind::PercentBps,
            9000,
        )?,
        Some(false)
    );
    assert_eq!(
        evaluate_tier_breached_u128(
            900_000_000_000,
            Some(quota_r),
            reserve_r,
            TrafficTierThresholdKind::PercentBps,
            9000,
        )?,
        Some(true)
    );
    assert_eq!(
        evaluate_tier_breached_u128(
            u128::from(u64::MAX),
            Some(u128::from(u64::MAX) * 2),
            0,
            TrafficTierThresholdKind::PercentBps,
            5000,
        )?,
        Some(true)
    );

    let now = dt(2027, 2, 10, 12, 0, 0);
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
        .seed_cloud_account(&admin, aws_acc, "prod-net03-2")
        .await?;
    env.grant_account(&admin, acct, alice.user_id, None, vec!["read".to_string()])
        .await?;
    let inst = env
        .seed_instance_both(
            acct,
            aws_acc,
            Some(alice.user_id),
            "us-east-1",
            "net03-bp-1",
            "nano_3_0",
            "nano_3_0",
            InstancePowerState::Running,
            true,
            false,
            now,
        )
        .await?;

    let tib_i64 = convert_units_bytes(1, TrafficUnit::TiB)?;
    let (_, _, rule_body) = env
        .request(
            Method::POST,
            "/api/v1/traffic/rules",
            Some(&alice),
            None,
            None,
            None,
            Some(json!({
                "scope_type": "instance",
                "scope_id": inst.id.0.to_string(),
                "control_limit_bytes": tib_i64,
                "tiers": [
                    { "tier_order": 1, "threshold_kind": "percent_bps", "threshold_value": 7000, "action_mode": "notify_only" },
                    { "tier_order": 2, "threshold_kind": "percent_bps", "threshold_value": 8500, "action_mode": "notify_only" },
                    { "tier_order": 3, "threshold_kind": "percent_bps", "threshold_value": 9000, "action_mode": "notify_only" }
                ]
            })),
        )
        .await?;
    let rule_id = TrafficRuleId(rule_body["id"].as_str().unwrap().parse()?);

    // 2. One-step jump across 70% & 85% (86% used) -> merged notify; minus 1 byte below 90% does NOT trigger tier 3
    let b1 = dt(2027, 2, 10, 12, 0, 0);
    let d07_repo = D07Repo::with_scanner_pool(env.pools.app.clone(), env.pools.scanner.clone());
    let b1_bkt = TrafficMetricBucket {
        instance_id: inst.id,
        tenant_user_id: Some(alice.user_id),
        cloud_account_id: acct,
        resource_generation: 1,
        billing_period_month: billing_period_bounds(now).month,
        bucket_start: b1,
        bucket_end: b1 + ChronoDuration::seconds(300),
        bytes_in: Some(0),
        bytes_out: Some(989_560_464_998),
        data_quality: BucketStatus::Valid,
        source: "lightsail_5m".to_string(),
        revision: 1,
    };
    d07_repo
        .upsert_buckets_300s(std::slice::from_ref(&b1_bkt))
        .await?;
    let eval_minus1 = env
        .eval_rule(
            &alice.principal(),
            rule_id,
            TrafficScopeType::Instance,
            &inst.id.0.to_string(),
            Some(inst.id),
            acct,
            989_560_464_998,
            Some(tib_i64 as u64),
            Some(b1_bkt.clone()),
            None,
            0,
            now,
        )
        .await?;
    let notify_tiers: Vec<i16> = eval_minus1
        .triggered_actions
        .iter()
        .filter_map(|a| match a {
            TrafficEvaluatedAction::Notify { tier_orders, .. } => Some(tier_orders.clone()),
            _ => None,
        })
        .flatten()
        .collect();
    assert!(
        notify_tiers.contains(&1) && notify_tiers.contains(&2) && !notify_tiers.contains(&3),
        "tier 1+2 merged, tier 3 NOT triggered at -1 byte: {notify_tiers:?}"
    );

    // Re-evaluating the same event/bucket is deduplicated (no duplicate notification)
    let eval_dup = env
        .eval_rule(
            &alice.principal(),
            rule_id,
            TrafficScopeType::Instance,
            &inst.id.0.to_string(),
            Some(inst.id),
            acct,
            989_560_464_998,
            Some(tib_i64 as u64),
            Some(b1_bkt),
            eval_minus1.last_confirmed_bucket_end,
            eval_minus1.consecutive_confirmations,
            now,
        )
        .await?;
    assert!(eval_dup.duplicate_bucket_ignored);
    assert!(eval_dup.triggered_actions.is_empty());

    // Exact boundary 989_560_464_999 on next distinct 300s bucket triggers tier 3!
    let b2 = b1 + ChronoDuration::seconds(300);
    let b2_bkt = TrafficMetricBucket {
        instance_id: inst.id,
        tenant_user_id: Some(alice.user_id),
        cloud_account_id: acct,
        resource_generation: 1,
        billing_period_month: billing_period_bounds(now).month,
        bucket_start: b2,
        bucket_end: b2 + ChronoDuration::seconds(300),
        bytes_in: Some(0),
        bytes_out: Some(1),
        data_quality: BucketStatus::Valid,
        source: "lightsail_5m".to_string(),
        revision: 1,
    };
    d07_repo
        .upsert_buckets_300s(std::slice::from_ref(&b2_bkt))
        .await?;
    let eval_exact = env
        .eval_rule(
            &alice.principal(),
            rule_id,
            TrafficScopeType::Instance,
            &inst.id.0.to_string(),
            Some(inst.id),
            acct,
            989_560_464_999,
            Some(tib_i64 as u64),
            Some(b2_bkt),
            eval_minus1.last_confirmed_bucket_end,
            eval_minus1.consecutive_confirmations,
            now,
        )
        .await?;
    assert!(eval_exact.triggered_actions.iter().any(|a| matches!(
        a,
        TrafficEvaluatedAction::Notify { tier_orders, .. } if tier_orders.contains(&3)
    )));

    env.cleanup().await?;
    Ok(())
}

/// CP-NET03-003: Actions, reserve buffer, accelerate_collection, block_create_on_exceed, user &
/// pool scope validation (missing order/max_affected rejected), pool auto-destroy admin-only + per-instance grant.
pub async fn run_net03_scope_max_impact_and_pool_admin_only() -> anyhow::Result<()> {
    let now = dt(2027, 2, 10, 12, 0, 0);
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
        .seed_cloud_account(&admin, aws_acc, "prod-net03-3")
        .await?;
    env.grant_account(
        &admin,
        acct,
        alice.user_id,
        None,
        vec![
            "read".to_string(),
            "create".to_string(),
            "start".to_string(),
            "stop".to_string(),
        ],
    )
    .await?;
    env.seed_bundle_catalog("us-east-1", "nano_3_0", 1_000)
        .await?;
    env.sim.seed_blueprint(
        "us-east-1",
        LightsailBlueprintInfo {
            blueprint_id: "ubuntu_22_04".to_string(),
            name: "Ubuntu 22.04".to_string(),
            platform: cp_core::InstancePlatform::Linux,
            blueprint_type: "os".to_string(),
            min_power: 500,
            is_active: true,
        },
    );

    let inst = env
        .seed_instance_both(
            acct,
            aws_acc,
            Some(alice.user_id),
            "us-east-1",
            "net03-scope-1",
            "nano_3_0",
            "nano_3_0",
            InstancePowerState::Running,
            false,
            true,
            now,
        )
        .await?;

    let ledger = &env.services().d08_services.ledger;
    let pool = ledger
        .apply_pool_event(
            None,
            &ApplyPoolEventCommand {
                cloud_account_id: acct,
                region: "us-east-1".to_string(),
                bundle_id_or_group: "nano_3_0".to_string(),
                event_type: SharedPoolEventType::Create,
                instance_id: Some(inst.id),
                resource_generation: Some(1),
                delta_active_instances: 1,
                delta_deleted_instances: 0,
                delta_in_bytes: 0,
                delta_out_bytes: 0,
                delta_unverified_bytes: 0,
                quota_source: None,
                has_incomplete_history: false,
                note: Some("seed pool".to_string()),
            },
        )
        .await?;

    env.seed_telegram_critical_channel(Some(alice.user_id), "user", "alice-tg")
        .await?;
    env.seed_telegram_critical_channel(None, "system_fault", "admin-tg")
        .await?;

    // 1. Member Alice tries to create shared_pool auto-destroy rule -> 403 Forbidden
    env.reauth(&alice).await?;
    let pool_auto_payload = json!({
        "scope_type": "shared_pool",
        "scope_id": pool.id,
        "selection_order": "highest_usage",
        "max_affected_instances": 1,
        "auto_destroy_enabled": true,
        "tiers": [
            { "tier_order": 1, "threshold_kind": "percent_bps", "threshold_value": 9000, "action_mode": "destroy_notify" }
        ]
    });
    let tok_alice_pool = env
        .issue_confirmation(&alice, ACTION_TRAFFIC_RULE_CREATE, &[], &pool_auto_payload)
        .await?;
    let (st_mem_pool, _, _) = env
        .request(
            Method::POST,
            "/api/v1/traffic/rules",
            Some(&alice),
            None,
            Some(&tok_alice_pool),
            None,
            Some(pool_auto_payload.clone()),
        )
        .await?;
    assert_eq!(st_mem_pool, StatusCode::FORBIDDEN);

    // 2. Missing selection_order / max_affected_instances on mutating pool rule -> 422 ValidationError
    env.reauth(&admin).await?;
    let missing_bounds = json!({
        "scope_type": "shared_pool",
        "scope_id": pool.id,
        "tiers": [
            { "tier_order": 1, "threshold_kind": "percent_bps", "threshold_value": 9500, "action_mode": "stop" }
        ]
    });
    let (st_miss, _, miss_body) = env
        .request(
            Method::POST,
            "/api/v1/traffic/rules",
            Some(&admin),
            None,
            None,
            None,
            Some(missing_bounds),
        )
        .await?;
    assert_eq!(
        st_miss,
        StatusCode::UNPROCESSABLE_ENTITY,
        "missing bounds: {miss_body}"
    );

    // 3. Admin creates shared_pool auto-destroy rule + per-instance explicit grant (member cannot grant -> 403)
    let tok_adm_pool = env
        .issue_confirmation(&admin, ACTION_TRAFFIC_RULE_CREATE, &[], &pool_auto_payload)
        .await?;
    let (st_adm_pool, _, pool_rule_body) = env
        .request(
            Method::POST,
            "/api/v1/traffic/rules",
            Some(&admin),
            None,
            Some(&tok_adm_pool),
            None,
            Some(pool_auto_payload),
        )
        .await?;
    assert_eq!(
        st_adm_pool,
        StatusCode::CREATED,
        "admin pool rule: {pool_rule_body}"
    );
    assert_eq!(pool_rule_body["auto_destroy_enabled"], true);

    let grant_payload = json!({ "authorized": true });
    let grant_confirm_params = json!({
        "pool_or_rule_id": pool.id,
        "instance_id": inst.id.0.to_string(),
        "authorized": true,
    });
    let tok_alice_grant = env
        .issue_confirmation(
            &alice,
            ACTION_POOL_AUTO_DESTROY_GRANT,
            &[],
            &grant_confirm_params,
        )
        .await?;
    let (st_mem_grant, _, _) = env
        .request(
            Method::PUT,
            &format!(
                "/api/v1/traffic/pools/{}/auto-destroy-grants/{}",
                pool.id, inst.id.0
            ),
            Some(&alice),
            None,
            Some(&tok_alice_grant),
            None,
            Some(grant_payload.clone()),
        )
        .await?;
    assert_eq!(st_mem_grant, StatusCode::FORBIDDEN);

    let tok_adm_grant = env
        .issue_confirmation(
            &admin,
            ACTION_POOL_AUTO_DESTROY_GRANT,
            &[],
            &grant_confirm_params,
        )
        .await?;
    let (st_adm_grant, _, grant_body) = env
        .request(
            Method::PUT,
            &format!(
                "/api/v1/traffic/pools/{}/auto-destroy-grants/{}",
                pool.id, inst.id.0
            ),
            Some(&admin),
            None,
            Some(&tok_adm_grant),
            None,
            Some(grant_payload),
        )
        .await?;
    assert_eq!(
        st_adm_grant,
        StatusCode::OK,
        "admin pool grant: {grant_body}"
    );
    assert_eq!(grant_body["authorized"], true);
    assert_eq!(grant_body["instance_id"], inst.id.0.to_string());

    // 4. Accelerate collection + reserve_bytes + block_create_on_exceed blocks new instance creation when breached!
    let (st_blk_rule, _, blk_rule_body) = env
        .request(
            Method::POST,
            "/api/v1/traffic/rules",
            Some(&alice),
            None,
            None,
            None,
            Some(json!({
                "scope_type": "user",
                "scope_id": alice.user_id.0.to_string(),
                "selection_order": "highest_usage",
                "max_affected_instances": 1,
                "control_limit_bytes": 1_000_000_i64,
                "reserve_bytes": 100_000_i64,
                "accelerate_collection": true,
                "block_create_on_exceed": true,
                "tiers": [
                    { "tier_order": 1, "threshold_kind": "percent_bps", "threshold_value": 9000, "action_mode": "stop" }
                ]
            })),
        )
        .await?;
    assert_eq!(
        st_blk_rule,
        StatusCode::CREATED,
        "user rule: {blk_rule_body}"
    );
    let user_rule_id = TrafficRuleId(blk_rule_body["id"].as_str().unwrap().parse()?);
    let d07_repo = D07Repo::with_scanner_pool(env.pools.app.clone(), env.pools.scanner.clone());
    let b0 = dt(2027, 2, 10, 12, 0, 0);
    let b0_blk = TrafficMetricBucket {
        instance_id: inst.id,
        tenant_user_id: Some(alice.user_id),
        cloud_account_id: acct,
        resource_generation: 1,
        billing_period_month: billing_period_bounds(now).month,
        bucket_start: b0,
        bucket_end: b0 + ChronoDuration::seconds(300),
        bytes_in: Some(0),
        bytes_out: Some(850_000),
        data_quality: BucketStatus::Valid,
        source: "lightsail_5m".to_string(),
        revision: 1,
    };
    d07_repo
        .upsert_buckets_300s(std::slice::from_ref(&b0_blk))
        .await?;
    // (1_000_000 - 100_000) * 90% = 810_000 <= 850_000 -> Throttle(accelerate_collection + block_create_on_exceed)!
    let eval_blk = env
        .eval_rule(
            &alice.principal(),
            user_rule_id,
            TrafficScopeType::User,
            &alice.user_id.0.to_string(),
            Some(inst.id),
            acct,
            850_000,
            Some(1_000_000),
            Some(b0_blk),
            None,
            0,
            now,
        )
        .await?;
    assert!(eval_blk.triggered_actions.iter().any(|a| matches!(
        a,
        TrafficEvaluatedAction::Throttle {
            accelerate_collection: true,
            block_create_on_exceed: true,
            ..
        }
    )));

    // Trip breaker with rule_id -> POST /api/v1/instances is blocked with BREAKER_LOCKED!
    let d28_repo = D28Repo::with_pools(env.pools.app.clone(), env.pools.system.clone());
    d28_repo
        .trip_breaker_lock(&TripBreakerInput {
            scope_type: "user".to_string(),
            instance_id: Some(inst.id),
            tenant_user_id: Some(alice.user_id),
            cloud_account_id: acct,
            resource_generation: Some(1),
            billing_period_month: month_date(2027, 2),
            consecutive_confirmations: 3,
            last_confirmed_bucket_end: Some(b0 + ChronoDuration::seconds(300)),
            evidence_sealed: json!({ "used_bytes": 850_000 }),
            tripped_at: now,
            enqueue_force_stop: false,
            rule_id: Some(user_rule_id),
            policy_version: Some(1),
            request_id: None,
        })
        .await?;

    let (st_create, _, create_body) = env
        .request(
            Method::POST,
            "/api/v1/instances",
            Some(&alice),
            None,
            None,
            Some("e03-blocked-create-1"),
            Some(json!({
                "account_id": acct.0.to_string(),
                "region": "us-east-1",
                "blueprint_id": "ubuntu_22_04",
                "bundle_id": "nano_3_0",
                "generate_new_key": true,
                "name_prefix": "blocked-vm",
                "count": 1
            })),
        )
        .await?;
    assert_eq!(
        st_create,
        StatusCode::FORBIDDEN,
        "create blocked: {create_body}"
    );
    assert_eq!(create_body["code"], "BREAKER_LOCKED");

    env.cleanup().await?;
    Ok(())
}

/// CP-NET03-004: Persistent circuit breaker blocks ALL 6 launch entrypoints (manual, schedule, batch,
/// OpenAPI, keep-alive/reboot/system, rotate-ip), external console start re-stops & alerts,
/// multi-lock co-existence preserves manual_lock until all locks clear, and cross-month no-data
/// 15-minute controlled start permit re-stops on missing data or clears on complete valid sample.
pub async fn run_net03_circuit_breaker_lock_and_15m_permit() -> anyhow::Result<()> {
    let dec_now = dt(2027, 12, 28, 23, 50, 0);
    let env = E03Env::start_at(dec_now).await?;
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
        .seed_cloud_account(&admin, aws_acc, "prod-net03-4")
        .await?;
    env.grant_account(
        &admin,
        acct,
        alice.user_id,
        None,
        vec![
            "read".to_string(),
            "start".to_string(),
            "stop".to_string(),
            "reboot".to_string(),
            "rotate_ip".to_string(),
        ],
    )
    .await?;

    let inst1 = env
        .seed_instance_both(
            acct,
            aws_acc,
            Some(alice.user_id),
            "us-east-1",
            "net03-brk-1",
            "nano_3_0",
            "nano_3_0",
            InstancePowerState::Stopped,
            true,
            false,
            dec_now - ChronoDuration::days(10),
        )
        .await?;
    let inst2 = env
        .seed_instance_both(
            acct,
            aws_acc,
            Some(alice.user_id),
            "us-east-1",
            "net03-brk-2",
            "nano_3_0",
            "nano_3_0",
            InstancePowerState::Stopped,
            true,
            false,
            dec_now - ChronoDuration::days(10),
        )
        .await?;

    // Create schedule BEFORE breaker trips so we verify scheduled run-now is blocked once tripped
    let (st_sched_c, _, sched_c) = env
        .request(
            Method::POST,
            "/api/v1/schedules",
            Some(&alice),
            None,
            None,
            None,
            Some(json!({
                "name": "sched-start-brk",
                "kind": "daily",
                "action": "start",
                "cron_expr": "0 8 * * *",
                "timezone": "UTC",
                "target_instance_ids": [inst1.id.0.to_string()]
            })),
        )
        .await?;
    assert_eq!(st_sched_c, StatusCode::CREATED, "create sched: {sched_c}");
    let sched_id = sched_c["id"].as_str().unwrap().to_string();

    // Create rule & trip breaker on inst1 and inst2 in 2026-12
    let (_, _, rule_body) = env
        .request(
            Method::POST,
            "/api/v1/traffic/rules",
            Some(&admin),
            None,
            None,
            None,
            Some(json!({
                "scope_type": "instance",
                "scope_id": inst1.id.0.to_string(),
                "control_limit_bytes": 900_000_000_i64,
                "admin_ceiling_bytes": 1_000_000_000_i64,
                "tiers": [
                    { "tier_order": 1, "threshold_kind": "percent_bps", "threshold_value": 9500, "action_mode": "stop" }
                ]
            })),
        )
        .await?;
    let rule1_id = TrafficRuleId(rule_body["id"].as_str().unwrap().parse()?);

    let d28_repo = D28Repo::with_pools(env.pools.app.clone(), env.pools.system.clone());
    let (brk1, _) = d28_repo
        .trip_breaker_lock(&TripBreakerInput {
            scope_type: "instance".to_string(),
            instance_id: Some(inst1.id),
            tenant_user_id: Some(alice.user_id),
            cloud_account_id: acct,
            resource_generation: Some(1),
            billing_period_month: month_date(2027, 12),
            consecutive_confirmations: 3,
            last_confirmed_bucket_end: Some(dec_now),
            evidence_sealed: json!({ "used_bytes": 960_000_000_i64, "threshold_bytes": 855_000_000_i64 }),
            tripped_at: dec_now,
            enqueue_force_stop: true,
            rule_id: Some(rule1_id),
            policy_version: Some(1),
            request_id: None,
        })
        .await?;
    let (brk2, _) = d28_repo
        .trip_breaker_lock(&TripBreakerInput {
            scope_type: "instance".to_string(),
            instance_id: Some(inst2.id),
            tenant_user_id: Some(alice.user_id),
            cloud_account_id: acct,
            resource_generation: Some(1),
            billing_period_month: month_date(2027, 12),
            consecutive_confirmations: 3,
            last_confirmed_bucket_end: Some(dec_now),
            evidence_sealed: json!({ "used_bytes": 960_000_000_i64, "threshold_bytes": 900_000_000_i64 }),
            tripped_at: dec_now,
            enqueue_force_stop: false,
            rule_id: None,
            policy_version: None,
            request_id: None,
        })
        .await?;

    // 1. ALL 6 launch entrypoints MUST be blocked by persistent breaker lock:
    // (a) Manual UI/Session start
    let (st_manual, _, body_manual) = env
        .request(
            Method::POST,
            &format!("/api/v1/instances/{}/start", inst1.id.0),
            Some(&alice),
            None,
            None,
            None,
            Some(json!({})),
        )
        .await?;
    assert_eq!(st_manual, StatusCode::FORBIDDEN, "manual: {body_manual}");
    assert_eq!(body_manual["code"], "BREAKER_LOCKED");

    // (b) Scheduled start (`POST /api/v1/schedules/{id}/run-now` + pure domain lock evaluation)
    let (st_sched_run, _, body_sched_run) = env
        .request(
            Method::POST,
            &format!("/api/v1/schedules/{sched_id}/run-now"),
            Some(&alice),
            None,
            None,
            None,
            None,
        )
        .await?;
    assert_eq!(
        st_sched_run,
        StatusCode::FORBIDDEN,
        "sched run-now: {body_sched_run}"
    );
    assert_eq!(body_sched_run["code"], "BREAKER_LOCKED");
    let sched_eval = evaluate_schedule_lock_priority(
        ScheduleActionKind::Start,
        &ScheduleLockSnapshot {
            instance_id: inst1.id,
            cloud_account_id: acct,
            tenant_user_id: Some(alice.user_id),
            resource_generation: 1,
            lifecycle_state: cp_core::InstanceLifecycleState::Active,
            power_state: InstancePowerState::Stopped,
            deleted_at: None,
            monitoring_excluded: false,
            destroy_protected: true,
            auto_destroy_authorized: false,
            circuit_breaker_locked: true,
            has_active_breaker_lock: true,
            manual_lock: false,
            manual_lock_expires_at: None,
            has_active_manual_stop_lock: false,
            has_active_maintenance_lock: false,
            account_enabled: true,
            user_status: UserStatus::Active,
            user_can_destroy: true,
            user_can_auto_destroy: false,
            grant_active: true,
            grant_allows_action: true,
            is_super_admin_owner: false,
        },
        dec_now,
    );
    assert!(!sched_eval.allowed);
    assert_eq!(sched_eval.error_code, Some(ErrorCode::BreakerLocked));

    // (c) Batch start (`POST /api/v1/instances/batch/start`)
    let (st_batch, _, body_batch) = env
        .request(
            Method::POST,
            "/api/v1/instances/batch/start",
            Some(&alice),
            None,
            None,
            None,
            Some(json!({ "instance_ids": [inst1.id.0.to_string()] })),
        )
        .await?;
    assert_eq!(st_batch, StatusCode::FORBIDDEN, "batch: {body_batch}");
    assert_eq!(body_batch["code"], "BREAKER_LOCKED");

    // (d) OpenAPI token start
    let api_tok = env
        .create_api_token(&alice, "e03-brk-tok", &["instances:write"])
        .await?;
    let (st_api, _, body_api) = env
        .request(
            Method::POST,
            &format!("/api/v1/instances/{}/start", inst1.id.0),
            None,
            Some(&api_tok),
            None,
            None,
            Some(json!({})),
        )
        .await?;
    assert_eq!(st_api, StatusCode::FORBIDDEN, "openapi: {body_api}");
    assert_eq!(body_api["code"], "BREAKER_LOCKED");

    // (e) Keep-alive / reboot / system auto-start (`POST /api/v1/instances/{id}/reboot` + SystemSync PgCommandBus)
    let (st_reb, _, body_reb) = env
        .request(
            Method::POST,
            &format!("/api/v1/instances/{}/reboot", inst1.id.0),
            Some(&alice),
            None,
            None,
            None,
            Some(json!({})),
        )
        .await?;
    assert_eq!(st_reb, StatusCode::FORBIDDEN, "reboot: {body_reb}");
    assert_eq!(body_reb["code"], "BREAKER_LOCKED");

    let sys_err = env
        .services()
        .c12_deps
        .bus
        .dispatch_scheduled_command(ScheduledPolicyCommand {
            principal: AuthPrincipal {
                user_id: alice.user_id,
                external_id: Uuid::new_v4(),
                username: "system-keepalive".to_string(),
                role: Role::Member,
                status: UserStatus::Active,
                token_version: 1,
                identity_type: AuthIdentityType::System,
                session_id: None,
                api_token_id: None,
                scopes: vec!["*".to_string()],
                iana_timezone: "UTC".to_string(),
                mfa_verified: true,
                last_reauth_at: Some(dec_now),
            },
            request_id: cp_core::RequestId::new(),
            dedupe_key: "e03-keepalive-start-1".to_string(),
            action: "compute.start".to_string(),
            instance_id: inst1.id,
            expected_generation: 1,
            policy_id: rule1_id.0,
            policy_version: 1,
            expected_grant_version: None,
            trigger_source: TriggerSource::SystemSync,
            notification: None,
            params: json!({ "instance_id": inst1.id.0, "reason": "keep-alive auto start" }),
        })
        .await
        .expect_err("system keep-alive start must be blocked");
    assert_eq!(sys_err.code, ErrorCode::BreakerLocked);

    // (f) Rotate IP (`POST /api/v1/instances/{id}/rotate-ip`)
    let (st_rot, _, body_rot) = env
        .request(
            Method::POST,
            &format!("/api/v1/instances/{}/rotate-ip", inst1.id.0),
            Some(&alice),
            None,
            None,
            None,
            Some(json!({})),
        )
        .await?;
    assert_eq!(st_rot, StatusCode::CONFLICT, "rotate-ip: {body_rot}");
    assert_eq!(body_rot["code"], "BREAKER_LOCKED");

    // 2. External console start observed -> ReStopping + Priority-0 emergency stop job!
    {
        let mut tx = begin_worker_tx(&env.pools.system).await?;
        sqlx::query("UPDATE instances SET power_state = 'running' WHERE id = $1")
            .bind(inst1.id.0)
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
    }
    let (restopped, restop_job) = env
        .services()
        .d28_services
        .policy
        .handle_external_start_observed(brk1.id)
        .await?
        .expect("external start must trigger re-stop");
    assert_eq!(restopped.lock_status, BreakerLockStatus::ReStopping);
    assert!(restop_job.is_some());
    d28_repo
        .complete_re_stop(brk1.id, restopped.version, env.clock.now_utc())
        .await?;
    {
        let mut tx = begin_worker_tx(&env.pools.system).await?;
        sqlx::query("UPDATE instances SET power_state = 'stopped' WHERE id = $1")
            .bind(inst1.id.0)
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
    }

    // 3. Multi-lock co-existence: set manual_lock = true on inst1, verify breaker unlock preserves manual_lock
    {
        let mut tx = begin_worker_tx(&env.pools.system).await?;
        sqlx::query("UPDATE instances SET manual_lock = true WHERE id = $1")
            .bind(inst1.id.0)
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
    }

    // Advance SimClock across UTC month boundary to 2027-01-01 00:10:00Z and keep sessions valid
    let jan_now = dt(2028, 1, 1, 0, 10, 0);
    env.set_clock(jan_now);
    {
        let mut tx = begin_worker_tx(&env.pools.system).await?;
        sqlx::query("UPDATE user_sessions SET expires_at = $1, last_reauth_at = $2")
            .bind(jan_now + ChronoDuration::days(7))
            .bind(jan_now)
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
    }

    // Without new-month valid sample, breaker unlock is rejected (409 Conflict)
    let unlock_err = env
        .services()
        .d28_services
        .policy
        .safe_unlock_breaker(
            &alice.principal(),
            brk1.id,
            &SafeUnlockRequest {
                reason: "new month no sample yet".to_string(),
                new_control_limit_bytes: None,
                threshold_adjusted: false,
                request_id: None,
                source_ip: None,
            },
        )
        .await
        .expect_err("must reject unlock without valid new-month sample");
    assert_eq!(unlock_err.code, ErrorCode::ResourceConflict);

    // Seed valid 2027-01 sample on inst1 -> unlock succeeds, while manual_lock stays true!
    let d07_repo = D07Repo::with_scanner_pool(env.pools.app.clone(), env.pools.scanner.clone());
    let jan_b0 = dt(2028, 1, 1, 0, 0, 0);
    d07_repo
        .upsert_buckets_300s(&[TrafficMetricBucket {
            instance_id: inst1.id,
            tenant_user_id: Some(alice.user_id),
            cloud_account_id: acct,
            resource_generation: 1,
            billing_period_month: month_date(2028, 1),
            bucket_start: jan_b0,
            bucket_end: jan_b0 + ChronoDuration::seconds(300),
            bytes_in: Some(1024),
            bytes_out: Some(1024),
            data_quality: BucketStatus::Valid,
            source: "lightsail_5m".to_string(),
            revision: 1,
        }])
        .await?;
    env.reauth(&alice).await?;
    let unlock_params = json!({
        "id": brk1.id.0.to_string(),
        "reason": "new month valid sample present",
        "new_control_limit_bytes": serde_json::Value::Null,
        "threshold_adjusted": false,
    });
    let tok_unlock = env
        .issue_confirmation(&alice, ACTION_BREAKER_UNLOCK, &[], &unlock_params)
        .await?;
    let (st_unlk, _, unlk_body) = env
        .request(
            Method::POST,
            &format!("/api/v1/traffic/breakers/{}/unlock", brk1.id.0),
            Some(&alice),
            None,
            Some(&tok_unlock),
            None,
            Some(json!({ "reason": "new month valid sample present" })),
        )
        .await?;
    assert_eq!(st_unlk, StatusCode::OK, "unlock: {unlk_body}");
    assert_eq!(unlk_body["status"], "released");

    let (brk_flag, man_flag): (bool, bool) =
        sqlx::query_as("SELECT circuit_breaker_locked, manual_lock FROM instances WHERE id = $1")
            .bind(inst1.id.0)
            .fetch_one(&env.admin_pool)
            .await?;
    assert!(!brk_flag);
    assert!(
        man_flag,
        "manual_lock MUST remain intact after breaker unlock"
    );

    // 4. Cross-month no-data 15-minute controlled start permit on inst2 (NO 2027-01 sample yet):
    let cs_params = json!({ "id": brk2.id.0.to_string(), "reason": "admin cross-month permit" });
    let tok_alice_cs = env
        .issue_confirmation(&alice, ACTION_CONTROLLED_START, &[], &cs_params)
        .await?;
    let (st_mem_cs, _, _) = env
        .request(
            Method::POST,
            &format!("/api/v1/traffic/breakers/{}/controlled-start", brk2.id.0),
            Some(&alice),
            None,
            Some(&tok_alice_cs),
            None,
            Some(json!({ "reason": "admin cross-month permit" })),
        )
        .await?;
    assert_eq!(st_mem_cs, StatusCode::FORBIDDEN);

    env.reauth(&admin).await?;
    let tok_admin_cs = env
        .issue_confirmation(&admin, ACTION_CONTROLLED_START, &[], &cs_params)
        .await?;
    let (st_adm_cs, _, cs_resp) = env
        .request(
            Method::POST,
            &format!("/api/v1/traffic/breakers/{}/controlled-start", brk2.id.0),
            Some(&admin),
            None,
            Some(&tok_admin_cs),
            Some("e03-cs-1"),
            Some(json!({ "reason": "admin cross-month permit" })),
        )
        .await?;
    assert_eq!(
        st_adm_cs,
        StatusCode::ACCEPTED,
        "controlled start: {cs_resp}"
    );
    assert_eq!(cs_resp["lock_status"], "controlled_start_pending");
    let permit_id: Uuid = cs_resp["permit_id"].as_str().unwrap().parse()?;

    let mon = env
        .services()
        .d28_services
        .policy
        .activate_controlled_start_monitoring(brk2.id, permit_id)
        .await?;
    assert_eq!(
        mon.lock_status,
        BreakerLockStatus::ControlledStartMonitoring
    );

    // Case A: +16m WITHOUT complete new sample -> ReStoppedTimeoutMissingSample (never auto-releases!)
    env.advance_clock(ChronoDuration::minutes(16));
    let timeout_res = env
        .services()
        .d28_services
        .policy
        .evaluate_controlled_start_window(brk2.id, 0, Some(900_000_000))
        .await?;
    match timeout_res {
        ControlledStartEvalResult::ReStoppedTimeoutMissingSample { breaker, job_id } => {
            assert_eq!(breaker.lock_status, BreakerLockStatus::ReStopping);
            assert!(job_id.is_some());
        }
        other => panic!("expected ReStoppedTimeoutMissingSample, got {other:?}"),
    }

    let brk2_active = d28_repo
        .complete_re_stop(
            brk2.id,
            d28_repo
                .get_breaker_lock_system(brk2.id)
                .await?
                .unwrap()
                .version,
            env.clock.now_utc(),
        )
        .await?;
    assert_eq!(brk2_active.lock_status, BreakerLockStatus::Active);

    // Case B: Re-issue controlled start, advance +4m WITH complete valid 300s sample -> VerifiedCleared!
    let out2 = env
        .services()
        .d28_services
        .policy
        .issue_controlled_start(
            &admin.principal(),
            brk2.id,
            "retry with metrics",
            None,
            None,
        )
        .await?;
    env.services()
        .d28_services
        .policy
        .activate_controlled_start_monitoring(brk2.id, out2.permit.permit_id)
        .await?;
    env.advance_clock(ChronoDuration::minutes(4));
    let b_ok = dt(2028, 1, 1, 0, 25, 0);
    d07_repo
        .upsert_buckets_300s(&[TrafficMetricBucket {
            instance_id: inst2.id,
            tenant_user_id: Some(alice.user_id),
            cloud_account_id: acct,
            resource_generation: 1,
            billing_period_month: month_date(2028, 1),
            bucket_start: b_ok,
            bucket_end: b_ok + ChronoDuration::seconds(300),
            bytes_in: Some(4096),
            bytes_out: Some(4096),
            data_quality: BucketStatus::Valid,
            source: "lightsail_5m".to_string(),
            revision: 1,
        }])
        .await?;
    let clear_res = env
        .services()
        .d28_services
        .policy
        .evaluate_controlled_start_window(brk2.id, 8192, Some(900_000_000))
        .await?;
    match clear_res {
        ControlledStartEvalResult::VerifiedCleared { breaker } => {
            assert_eq!(breaker.lock_status, BreakerLockStatus::Clear);
        }
        other => panic!("expected VerifiedCleared, got {other:?}"),
    }

    env.cleanup().await?;
    Ok(())
}
