use super::harness::{dt, E03Env};
use chrono::Duration as ChronoDuration;
use cp_core::{
    BucketStatus, Clock, DestructionState, DestructionTriggerPath, ErrorCode, InstancePowerState,
    MeteringRepo, Role, TrafficMetricBucket, TrafficRuleId, TrafficScopeType,
};
use cp_db::repos::d07::D07Repo;
use cp_db::repos::d08::SharedPoolEventType;
use cp_db::repos::d30::{CreateCountdownInput, CreateCountdownOutcome};
use cp_domain::metering::core::billing_period_bounds;
use cp_domain::metering::ledger::ApplyPoolEventCommand;
use cp_domain::policies::destruction::{system_scheduler_principal, TrafficTriggerInput};
use cp_domain::policies::traffic::TrafficEvaluatedAction;
use cp_http::common::http::{Method, StatusCode};
use cp_http::routes::d28::ACTION_TRAFFIC_RULE_CREATE;
use cp_sim::{FaultTarget, HttpFault, SimFault};
use serde_json::json;
use std::sync::Arc;
use uuid::Uuid;

/// CP-NET03-005: Auto-destroy default OFF (stop/notify only), enabling requires 5m reauth + preview,
/// 3 consecutive distinct complete 300s samples (same bucket 3x counts as 1), all-channel failure
/// pauses auto-destroy with in-app alert, and >=1 verifiable receipt starts 30m (5/30/60/custom)
/// cancellable countdown with receipt_id/accepted_at/deadline.
pub async fn run_net03_autodestroy_toggle_3samples_receipt_countdown() -> anyhow::Result<()> {
    let now = dt(2027, 1, 15, 12, 0, 0);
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
        .seed_cloud_account(&admin, aws_acc, "prod-net03-5")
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
            "destroy".to_string(),
        ],
    )
    .await?;

    let inst_off = env
        .seed_instance_both(
            acct,
            aws_acc,
            Some(alice.user_id),
            "us-east-1",
            "net03-off",
            "nano_3_0",
            "nano_3_0",
            InstancePowerState::Running,
            false,
            true,
            now - ChronoDuration::days(1),
        )
        .await?;
    let inst_on = env
        .seed_instance_both(
            acct,
            aws_acc,
            Some(alice.user_id),
            "us-east-1",
            "net03-on",
            "nano_3_0",
            "nano_3_0",
            InstancePowerState::Running,
            false,
            true,
            now - ChronoDuration::days(1),
        )
        .await?;

    env.seed_telegram_critical_channel(None, "system_fault", "sys-tg")
        .await?;
    env.seed_telegram_critical_channel(Some(alice.user_id), "user", "alice-tg")
        .await?;

    // 1. OFF side: default rule (auto_destroy_enabled=false) only stops/notifies, NEVER creates countdown
    let (st_off, _, off_rule) = env
        .request(
            Method::POST,
            "/api/v1/traffic/rules",
            Some(&alice),
            None,
            None,
            None,
            Some(json!({
                "scope_type": "instance",
                "scope_id": inst_off.id.0.to_string(),
                "control_limit_bytes": 1_000_000_000_i64,
                "tiers": [
                    { "tier_order": 1, "threshold_kind": "percent_bps", "threshold_value": 9500, "action_mode": "stop" }
                ]
            })),
        )
        .await?;
    assert_eq!(st_off, StatusCode::CREATED);
    assert_eq!(off_rule["auto_destroy_enabled"], false);
    let off_rule_id = TrafficRuleId(off_rule["id"].as_str().unwrap().parse()?);
    let d07_repo = D07Repo::with_scanner_pool(env.pools.app.clone(), env.pools.scanner.clone());
    for i in 0..3 {
        let bs = dt(2027, 1, 15, 12, i * 5, 0);
        let bkt = TrafficMetricBucket {
            instance_id: inst_off.id,
            tenant_user_id: Some(alice.user_id),
            cloud_account_id: acct,
            resource_generation: 1,
            billing_period_month: billing_period_bounds(now).month,
            bucket_start: bs,
            bucket_end: bs + ChronoDuration::seconds(300),
            bytes_in: Some(0),
            bytes_out: Some(330_000_000),
            data_quality: BucketStatus::Valid,
            source: "lightsail_5m".to_string(),
            revision: 1,
        };
        d07_repo
            .upsert_buckets_300s(std::slice::from_ref(&bkt))
            .await?;
        let out = env
            .eval_rule(
                &alice.principal(),
                off_rule_id,
                TrafficScopeType::Instance,
                &inst_off.id.0.to_string(),
                Some(inst_off.id),
                acct,
                990_000_000,
                Some(1_000_000_000),
                Some(bkt),
                None,
                i as i16,
                now - ChronoDuration::days(1),
            )
            .await?;
        assert!(!out
            .triggered_actions
            .iter()
            .any(|a| matches!(a, TrafficEvaluatedAction::DestroyCountdown { .. })));
    }

    // 2. ON side: enabling auto-destroy without 5-minute reauth/confirmation is rejected
    let on_payload = json!({
        "scope_type": "instance",
        "scope_id": inst_on.id.0.to_string(),
        "control_limit_bytes": 1_000_000_000_i64,
        "auto_destroy_enabled": true,
        "countdown_minutes": 30,
        "tiers": [
            { "tier_order": 1, "threshold_kind": "percent_bps", "threshold_value": 9000, "action_mode": "notify_only" },
            { "tier_order": 2, "threshold_kind": "percent_bps", "threshold_value": 9500, "action_mode": "destroy_notify" }
        ]
    });
    let (st_no_conf, _, _) = env
        .request(
            Method::POST,
            "/api/v1/traffic/rules",
            Some(&alice),
            None,
            None,
            None,
            Some(on_payload.clone()),
        )
        .await?;
    assert_eq!(st_no_conf, StatusCode::FORBIDDEN);

    env.reauth(&alice).await?;
    let tok_on = env
        .issue_confirmation(&alice, ACTION_TRAFFIC_RULE_CREATE, &[], &on_payload)
        .await?;
    let (st_on, _, on_rule) = env
        .request(
            Method::POST,
            "/api/v1/traffic/rules",
            Some(&alice),
            None,
            Some(&tok_on),
            None,
            Some(on_payload),
        )
        .await?;
    assert_eq!(st_on, StatusCode::CREATED, "on rule: {on_rule}");
    let on_rule_id = TrafficRuleId(on_rule["id"].as_str().unwrap().parse()?);
    let on_rule_uuid: Uuid = on_rule["id"].as_str().unwrap().parse()?;

    // 3. Reading SAME 300s bucket 3x counts as ONLY 1 confirmation (cannot cheat!)
    let b0 = dt(2027, 1, 15, 12, 0, 0);
    let b0_bkt = TrafficMetricBucket {
        instance_id: inst_on.id,
        tenant_user_id: Some(alice.user_id),
        cloud_account_id: acct,
        resource_generation: 1,
        billing_period_month: billing_period_bounds(now).month,
        bucket_start: b0,
        bucket_end: b0 + ChronoDuration::seconds(300),
        bytes_in: Some(0),
        bytes_out: Some(960_000_000),
        data_quality: BucketStatus::Valid,
        source: "lightsail_5m".to_string(),
        revision: 1,
    };
    d07_repo
        .upsert_buckets_300s(std::slice::from_ref(&b0_bkt))
        .await?;
    let ev1 = env
        .eval_rule(
            &alice.principal(),
            on_rule_id,
            TrafficScopeType::Instance,
            &inst_on.id.0.to_string(),
            Some(inst_on.id),
            acct,
            960_000_000,
            Some(1_000_000_000),
            Some(b0_bkt.clone()),
            None,
            0,
            now - ChronoDuration::days(1),
        )
        .await?;
    assert_eq!(ev1.consecutive_confirmations, 1);
    for _ in 0..2 {
        let ev_dup = env
            .eval_rule(
                &alice.principal(),
                on_rule_id,
                TrafficScopeType::Instance,
                &inst_on.id.0.to_string(),
                Some(inst_on.id),
                acct,
                960_000_000,
                Some(1_000_000_000),
                Some(b0_bkt.clone()),
                ev1.last_confirmed_bucket_end,
                ev1.consecutive_confirmations,
                now - ChronoDuration::days(1),
            )
            .await?;
        assert!(ev_dup.duplicate_bucket_ignored);
        assert_eq!(ev_dup.consecutive_confirmations, 1);
        assert!(!ev_dup
            .triggered_actions
            .iter()
            .any(|a| matches!(a, TrafficEvaluatedAction::DestroyCountdown { .. })));
    }

    // Feed 2nd & 3rd distinct complete 300s buckets -> consecutive_confirmations == 3 -> DestroyCountdown triggered!
    let b1 = b0 + ChronoDuration::seconds(300);
    let b2 = b1 + ChronoDuration::seconds(300);
    let b1_bkt = TrafficMetricBucket {
        instance_id: inst_on.id,
        tenant_user_id: Some(alice.user_id),
        cloud_account_id: acct,
        resource_generation: 1,
        billing_period_month: billing_period_bounds(now).month,
        bucket_start: b1,
        bucket_end: b1 + ChronoDuration::seconds(300),
        bytes_in: Some(0),
        bytes_out: Some(1_000),
        data_quality: BucketStatus::Valid,
        source: "lightsail_5m".to_string(),
        revision: 1,
    };
    let b2_bkt = TrafficMetricBucket {
        instance_id: inst_on.id,
        tenant_user_id: Some(alice.user_id),
        cloud_account_id: acct,
        resource_generation: 1,
        billing_period_month: billing_period_bounds(now).month,
        bucket_start: b2,
        bucket_end: b2 + ChronoDuration::seconds(300),
        bytes_in: Some(0),
        bytes_out: Some(1_000),
        data_quality: BucketStatus::Valid,
        source: "lightsail_5m".to_string(),
        revision: 1,
    };
    d07_repo
        .upsert_buckets_300s(&[b1_bkt.clone(), b2_bkt.clone()])
        .await?;
    let ev2 = env
        .eval_rule(
            &alice.principal(),
            on_rule_id,
            TrafficScopeType::Instance,
            &inst_on.id.0.to_string(),
            Some(inst_on.id),
            acct,
            960_001_000,
            Some(1_000_000_000),
            Some(b1_bkt),
            ev1.last_confirmed_bucket_end,
            ev1.consecutive_confirmations,
            now - ChronoDuration::days(1),
        )
        .await?;
    assert_eq!(ev2.consecutive_confirmations, 2);
    assert!(!ev2
        .triggered_actions
        .iter()
        .any(|a| matches!(a, TrafficEvaluatedAction::DestroyCountdown { .. })));

    let ev3 = env
        .eval_rule(
            &alice.principal(),
            on_rule_id,
            TrafficScopeType::Instance,
            &inst_on.id.0.to_string(),
            Some(inst_on.id),
            acct,
            960_002_000,
            Some(1_000_000_000),
            Some(b2_bkt),
            ev2.last_confirmed_bucket_end,
            ev2.consecutive_confirmations,
            now - ChronoDuration::days(1),
        )
        .await?;
    assert_eq!(ev3.consecutive_confirmations, 3);
    assert!(ev3
        .triggered_actions
        .iter()
        .any(|a| matches!(a, TrafficEvaluatedAction::DestroyCountdown { .. })));

    // 4. All notification channels fail -> pauses auto-destroy (`WaitingManualVerification`) + in-app alert
    let CreateCountdownOutcome::Created(dc_fail) = env
        .services()
        .d30_deps
        .service
        .stage_from_traffic_evaluation(
            &ev3,
            TrafficTriggerInput {
                instance_id: inst_on.id,
                policy_id: on_rule_uuid,
                policy_version: 1,
                scope_type: TrafficScopeType::Instance,
                used_bytes: 960_002_000,
                threshold_bytes: Some(950_000_000),
                consecutive_confirmations: 3,
                required_confirmations: 3,
                countdown_minutes: 30,
                snapshot_before_destroy: false,
                is_post_stop_delay: false,
                instance_stopped_at: None,
                post_stop_delay_sec: None,
                sealed_billing_cycle: None,
                has_monitoring_gap_since_stop: false,
                restarted_since_stop: false,
                event_dedupe_key: "e03-net03-005:all-fail".to_string(),
                request_id: None,
            },
        )
        .await?
        .unwrap()
    else {
        unreachable!();
    };
    env.tg_mock.inject_fault(HttpFault::ServerError5xx {
        status: 500,
        body: Some(json!({ "ok": false, "description": "upstream down" })),
    });
    let paused = env
        .services()
        .d30_deps
        .service
        .dispatch_pre_notice(dc_fail.id, None, None, None)
        .await?;
    assert_eq!(paused.status, DestructionState::WaitingManualVerification);
    assert!(!paused.notice_accepted);
    assert_eq!(
        paused
            .evidence_payload
            .get("pre_notice_paused_reason")
            .and_then(|v| v.as_str()),
        Some("all_channels_failed")
    );
    assert_eq!(
        env.sim
            .recorded_calls()
            .iter()
            .filter(|c| c.operation == "DeleteInstance")
            .count(),
        0
    );

    // 5. Channel returns verifiable receipt -> starts 30m countdown (also verify custom 45m & 5/60 options)
    // Clear the paused countdown first so a fresh countdown can stage on inst_on
    env.services()
        .d30_deps
        .service
        .repo()
        .cancel_countdown(
            &admin.principal(),
            paused.id,
            Some(paused.version),
            "test cleanup before receipt ok",
            None,
            None,
            env.clock.now_utc(),
        )
        .await?;
    let CreateCountdownOutcome::Created(dc_ok) = env
        .services()
        .d30_deps
        .service
        .stage_from_traffic_evaluation(
            &ev3,
            TrafficTriggerInput {
                instance_id: inst_on.id,
                policy_id: on_rule_uuid,
                policy_version: 1,
                scope_type: TrafficScopeType::Instance,
                used_bytes: 960_002_000,
                threshold_bytes: Some(950_000_000),
                consecutive_confirmations: 3,
                required_confirmations: 3,
                countdown_minutes: 30,
                snapshot_before_destroy: false,
                is_post_stop_delay: false,
                instance_stopped_at: None,
                post_stop_delay_sec: None,
                sealed_billing_cycle: None,
                has_monitoring_gap_since_stop: false,
                restarted_since_stop: false,
                event_dedupe_key: "e03-net03-005:receipt-ok".to_string(),
                request_id: None,
            },
        )
        .await?
        .unwrap()
    else {
        unreachable!();
    };
    let dc_wait = env
        .services()
        .d30_deps
        .service
        .dispatch_pre_notice(dc_ok.id, Some(30), None, None)
        .await?;
    assert_eq!(dc_wait.status, DestructionState::CountdownWaiting);
    assert!(dc_wait.notice_accepted);
    assert!(dc_wait
        .notice_receipt_id
        .as_deref()
        .is_some_and(|s| !s.is_empty()));
    assert!(dc_wait.notice_accepted_at.is_some());
    let deadline = dc_wait.scheduled_destroy_at.unwrap();
    assert_eq!(
        (deadline - dc_wait.notice_accepted_at.unwrap()).num_minutes(),
        30
    );

    // Also verify configurable countdown windows (5, 60, custom 45) via rule update
    for mins in [5_i32, 60_i32, 45_i32] {
        let custom_payload = json!({
            "scope_type": "instance",
            "scope_id": inst_on.id.0.to_string(),
            "control_limit_bytes": 1_000_000_000_i64,
            "auto_destroy_enabled": true,
            "countdown_minutes": mins,
            "tiers": [
                { "tier_order": 1, "threshold_kind": "percent_bps", "threshold_value": 9000, "action_mode": "notify_only" },
                { "tier_order": 2, "threshold_kind": "percent_bps", "threshold_value": 9500, "action_mode": "destroy_notify" }
            ]
        });
        let custom_confirm_params = json!({
            "id": on_rule_uuid.to_string(),
            "body": custom_payload,
        });
        let tok_c = env
            .issue_confirmation(
                &alice,
                cp_http::routes::d28::ACTION_TRAFFIC_RULE_UPDATE,
                &[],
                &custom_confirm_params,
            )
            .await?;
        let (st_c, _, body_c) = env
            .request(
                Method::PATCH,
                &format!("/api/v1/traffic/rules/{on_rule_uuid}"),
                Some(&alice),
                None,
                Some(&tok_c),
                None,
                Some(custom_payload),
            )
            .await?;
        assert_eq!(st_c, StatusCode::OK, "countdown {mins}m: {body_c}");
        assert_eq!(body_c["countdown_minutes"], mins);
    }

    env.cleanup().await?;
    Ok(())
}

/// CP-NET03-006: Cancel suppresses same-event re-entry, extend updates deadline/version, all 9
/// pre-execution verification checks abort/pause on failure, and cancel vs commit version CAS
/// mutex guarantees zero race inconsistency.
pub async fn run_net03_cancel_suppress_9check_and_commit_mutex() -> anyhow::Result<()> {
    let now = dt(2027, 1, 15, 12, 0, 0);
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
        .seed_cloud_account(&admin, aws_acc, "prod-net03-6")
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
            "destroy".to_string(),
        ],
    )
    .await?;
    env.seed_telegram_critical_channel(None, "system_fault", "sys-tg")
        .await?;
    env.seed_telegram_critical_channel(Some(alice.user_id), "user", "alice-tg")
        .await?;

    let sys = system_scheduler_principal();
    let d30_repo = env.services().d30_deps.service.repo().clone();
    let d30_svc = Arc::clone(&env.services().d30_deps.service);

    let inst = env
        .seed_instance_both(
            acct,
            aws_acc,
            Some(alice.user_id),
            "us-east-1",
            "net03-9check",
            "nano_3_0",
            "nano_3_0",
            InstancePowerState::Running,
            false,
            true,
            now - ChronoDuration::days(1),
        )
        .await?;

    // 1. Extend + Cancel + Suppress re-entry on same event_dedupe_key
    let dedupe_key = "e03-net03-006:suppress-event".to_string();
    let CreateCountdownOutcome::Created(dc1) = d30_repo
        .create_countdown(
            &sys,
            CreateCountdownInput {
                instance_id: inst.id,
                tenant_user_id: alice.user_id,
                cloud_account_id: acct,
                resource_generation: 1,
                trigger_path: DestructionTriggerPath::TrafficThreshold,
                policy_id: None,
                policy_version: 1,
                schedule_version: 1,
                initial_status: DestructionState::PendingPreNotice,
                snapshot_before_destroy: false,
                evidence_sealed_at: Some(now),
                evidence_payload: json!({ "countdown_minutes": 30 }),
                event_dedupe_key: Some(dedupe_key.clone()),
                request_id: None,
                now,
            },
        )
        .await?
    else {
        unreachable!();
    };
    let dc1_wait = d30_svc
        .dispatch_pre_notice(dc1.id, Some(30), None, None)
        .await?;
    let (st_ext, _, ext_body) = env
        .request(
            Method::POST,
            &format!("/api/v1/destruction-countdowns/{}/extend", dc1_wait.id.0),
            Some(&alice),
            None,
            None,
            None,
            Some(json!({ "extend_minutes": 60, "expected_version": dc1_wait.version, "reason": "extend check" })),
        )
        .await?;
    assert_eq!(st_ext, StatusCode::OK, "extend: {ext_body}");
    let v_after_ext = ext_body["version"].as_i64().unwrap();

    let (st_can, _, can_body) = env
        .request(
            Method::POST,
            &format!("/api/v1/destruction-countdowns/{}/cancel", dc1_wait.id.0),
            Some(&alice),
            None,
            None,
            None,
            Some(json!({ "expected_version": v_after_ext, "reason": "user cancelled" })),
        )
        .await?;
    assert_eq!(st_can, StatusCode::OK, "cancel: {can_body}");
    assert_eq!(can_body["status"], "cancelled");

    let re_entry = d30_repo
        .create_countdown(
            &sys,
            CreateCountdownInput {
                instance_id: inst.id,
                tenant_user_id: alice.user_id,
                cloud_account_id: acct,
                resource_generation: 1,
                trigger_path: DestructionTriggerPath::TrafficThreshold,
                policy_id: None,
                policy_version: 1,
                schedule_version: 1,
                initial_status: DestructionState::PendingPreNotice,
                snapshot_before_destroy: false,
                evidence_sealed_at: Some(now),
                evidence_payload: json!({ "countdown_minutes": 30 }),
                event_dedupe_key: Some(dedupe_key),
                request_id: None,
                now,
            },
        )
        .await?;
    assert!(matches!(
        re_entry,
        CreateCountdownOutcome::SuppressedDuplicate(_)
    ));

    // 2. All 9 pre-execution verification checks abort/pause with ZERO DeleteInstance!
    // Create a traffic rule on inst for policy version check
    env.reauth(&alice).await?;
    let r_payload = json!({
        "scope_type": "instance",
        "scope_id": inst.id.0.to_string(),
        "auto_destroy_enabled": true,
        "tiers": [{ "tier_order": 1, "threshold_kind": "percent_bps", "threshold_value": 9500, "action_mode": "destroy_notify" }]
    });
    let tok_r = env
        .issue_confirmation(&alice, ACTION_TRAFFIC_RULE_CREATE, &[], &r_payload)
        .await?;
    let (_, _, r_body) = env
        .request(
            Method::POST,
            "/api/v1/traffic/rules",
            Some(&alice),
            None,
            Some(&tok_r),
            None,
            Some(r_payload),
        )
        .await?;
    let rule_uuid: Uuid = r_body["id"].as_str().unwrap().parse()?;

    let pool = env
        .services()
        .d08_services
        .ledger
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
                has_incomplete_history: true,
                note: Some("incomplete pool for check 7".to_string()),
            },
        )
        .await?;
    env.reauth(&admin).await?;
    let pool_r_payload = json!({
        "scope_type": "shared_pool",
        "scope_id": pool.id,
        "selection_order": "highest_usage",
        "max_affected_instances": 1,
        "auto_destroy_enabled": true,
        "tiers": [{ "tier_order": 1, "threshold_kind": "percent_bps", "threshold_value": 9500, "action_mode": "destroy_notify" }]
    });
    let tok_pr = env
        .issue_confirmation(&admin, ACTION_TRAFFIC_RULE_CREATE, &[], &pool_r_payload)
        .await?;
    let (st_pr, _, pr_body) = env
        .request(
            Method::POST,
            "/api/v1/traffic/rules",
            Some(&admin),
            None,
            Some(&tok_pr),
            None,
            Some(pool_r_payload),
        )
        .await?;
    anyhow::ensure!(
        st_pr == StatusCode::CREATED,
        "pool rule failed: {st_pr} {pr_body}"
    );
    let pool_rule_uuid: Uuid = pr_body["id"].as_str().unwrap().parse()?;

    // Helper closure-style staging -> perturbation during countdown -> execute_countdown
    let stage_waiting = |tag: String,
                         trigger_path: DestructionTriggerPath,
                         policy_id: Option<Uuid>,
                         policy_ver: i64,
                         snap: bool,
                         evidence: serde_json::Value| {
        let d30_repo = d30_repo.clone();
        let d30_svc = Arc::clone(&d30_svc);
        let clock = Arc::clone(&env.clock);
        let inst_id = inst.id;
        let user_id = alice.user_id;
        async move {
            let sys = system_scheduler_principal();
            let t = clock.now_utc();
            let CreateCountdownOutcome::Created(dc) = d30_repo
                .create_countdown(
                    &sys,
                    CreateCountdownInput {
                        instance_id: inst_id,
                        tenant_user_id: user_id,
                        cloud_account_id: acct,
                        resource_generation: 1,
                        trigger_path,
                        policy_id,
                        policy_version: policy_ver,
                        schedule_version: 1,
                        initial_status: DestructionState::PendingPreNotice,
                        snapshot_before_destroy: snap,
                        evidence_sealed_at: Some(t),
                        evidence_payload: evidence,
                        event_dedupe_key: Some(format!("e03-9check:{tag}")),
                        request_id: None,
                        now: t,
                    },
                )
                .await?
            else {
                unreachable!();
            };
            let wait = d30_svc
                .dispatch_pre_notice(dc.id, Some(30), None, None)
                .await?;
            anyhow::ensure!(
                wait.status == DestructionState::CountdownWaiting,
                "expected CountdownWaiting after dispatch_pre_notice for {tag}, got {:?} ({:?})",
                wait.status,
                wait.evidence_payload
            );
            Ok::<_, anyhow::Error>((wait.id, wait.version))
        }
    };
    let execute_waiting = |(id, version): (cp_core::DestructionCountdownId, i64)| {
        let d30_svc = Arc::clone(&d30_svc);
        let clock = Arc::clone(&env.clock);
        async move {
            let sys = system_scheduler_principal();
            clock.advance(ChronoDuration::minutes(31));
            d30_svc
                .execute_countdown(&sys, id, Some(version), None)
                .await
        }
    };

    // Check 1: Ownership / user status inactive
    let w1 = stage_waiting(
        "1-ownership".into(),
        DestructionTriggerPath::TrafficThreshold,
        Some(rule_uuid),
        1,
        false,
        json!({ "countdown_minutes": 30 }),
    )
    .await?;
    sqlx::query("UPDATE users SET status = 'disabled' WHERE id = $1")
        .bind(alice.user_id.0)
        .execute(&env.admin_pool)
        .await?;
    let o1 = execute_waiting(w1).await?;
    assert!(!o1.executed_cloud_delete);
    assert_eq!(
        o1.blocked_reason.as_deref(),
        Some("owner_user_inactive_or_revoked")
    );
    sqlx::query("UPDATE users SET status = 'active' WHERE id = $1")
        .bind(alice.user_id.0)
        .execute(&env.admin_pool)
        .await?;

    // Check 2: Credentials / cloud account disabled
    let w2 = stage_waiting(
        "2-creds".into(),
        DestructionTriggerPath::TrafficThreshold,
        Some(rule_uuid),
        1,
        false,
        json!({ "countdown_minutes": 30 }),
    )
    .await?;
    sqlx::query("UPDATE cloud_accounts SET is_enabled = false WHERE id = $1")
        .bind(acct.0)
        .execute(&env.admin_pool)
        .await?;
    let o2 = execute_waiting(w2).await?;
    assert!(!o2.executed_cloud_delete);
    assert_eq!(
        o2.blocked_reason.as_deref(),
        Some("cloud_account_or_credential_unavailable")
    );
    sqlx::query("UPDATE cloud_accounts SET is_enabled = true WHERE id = $1")
        .bind(acct.0)
        .execute(&env.admin_pool)
        .await?;

    // Check 3: Protection lock (`destroy_protected = true`)
    let w3 = stage_waiting(
        "3-prot".into(),
        DestructionTriggerPath::TrafficThreshold,
        Some(rule_uuid),
        1,
        false,
        json!({ "countdown_minutes": 30 }),
    )
    .await?;
    sqlx::query("UPDATE instances SET destroy_protected = true WHERE id = $1")
        .bind(inst.id.0)
        .execute(&env.admin_pool)
        .await?;
    let o3 = execute_waiting(w3).await?;
    assert!(!o3.executed_cloud_delete);
    assert_eq!(o3.blocked_reason.as_deref(), Some("protection_locked"));
    sqlx::query("UPDATE instances SET destroy_protected = false WHERE id = $1")
        .bind(inst.id.0)
        .execute(&env.admin_pool)
        .await?;

    // Check 4: Policy version mismatch
    let w4 = stage_waiting(
        "4-policy-ver".into(),
        DestructionTriggerPath::TrafficThreshold,
        Some(rule_uuid),
        99,
        false,
        json!({ "countdown_minutes": 30 }),
    )
    .await?;
    let o4 = execute_waiting(w4).await?;
    assert!(!o4.executed_cloud_delete);
    assert_eq!(
        o4.blocked_reason.as_deref(),
        Some("traffic_policy_version_changed")
    );

    // Check 5: Billing period changed (PostStopDelay across UTC month boundary)
    let w5 = stage_waiting(
        "5-billing-cycle".into(),
        DestructionTriggerPath::PostStopDelay,
        Some(rule_uuid),
        1,
        false,
        json!({ "countdown_minutes": 30, "sealed_billing_cycle": "2026-12-01" }),
    )
    .await?;
    sqlx::query("UPDATE instances SET power_state = 'stopped' WHERE id = $1")
        .bind(inst.id.0)
        .execute(&env.admin_pool)
        .await?;
    let o5 = execute_waiting(w5).await?;
    assert!(!o5.executed_cloud_delete);
    assert_eq!(
        o5.blocked_reason.as_deref(),
        Some("post_stop_billing_cycle_changed")
    );
    sqlx::query("UPDATE instances SET power_state = 'running' WHERE id = $1")
        .bind(inst.id.0)
        .execute(&env.admin_pool)
        .await?;

    // Check 6: Permission (`auto_destroy_authorized = false`)
    let w6 = stage_waiting(
        "6-perm".into(),
        DestructionTriggerPath::TrafficThreshold,
        Some(rule_uuid),
        1,
        false,
        json!({ "countdown_minutes": 30 }),
    )
    .await?;
    sqlx::query("UPDATE instances SET auto_destroy_authorized = false WHERE id = $1")
        .bind(inst.id.0)
        .execute(&env.admin_pool)
        .await?;
    let o6 = execute_waiting(w6).await?;
    assert!(!o6.executed_cloud_delete);
    assert_eq!(
        o6.blocked_reason.as_deref(),
        Some("auto_destroy_not_authorized")
    );
    sqlx::query("UPDATE instances SET auto_destroy_authorized = true WHERE id = $1")
        .bind(inst.id.0)
        .execute(&env.admin_pool)
        .await?;

    // Check 7: Freshness / incomplete pool ledger (tested on shared_pool scope rule)
    let w7 = stage_waiting(
        "7-freshness-pool".into(),
        DestructionTriggerPath::TrafficThreshold,
        Some(pool_rule_uuid),
        1,
        false,
        json!({ "countdown_minutes": 30 }),
    )
    .await?;
    let o7 = execute_waiting(w7).await?;
    assert!(!o7.executed_cloud_delete);
    assert_eq!(
        o7.countdown.status,
        DestructionState::WaitingManualVerification
    );
    d30_repo
        .cancel_countdown(
            &admin.principal(),
            o7.countdown.id,
            Some(o7.countdown.version),
            "cleanup after check 7",
            None,
            None,
            env.clock.now_utc(),
        )
        .await?;

    // Check 8: ARN mismatch (cloud replaced)
    let w8 = stage_waiting(
        "8-arn".into(),
        DestructionTriggerPath::TrafficThreshold,
        Some(rule_uuid),
        1,
        false,
        json!({ "countdown_minutes": 30 }),
    )
    .await?;
    let mut replaced = env
        .sim
        .inspect_instance_direct(aws_acc, "us-east-1", "net03-9check")
        .unwrap();
    let orig_arn = replaced.arn.clone();
    replaced.arn = format!("arn:aws:lightsail:us-east-1:{aws_acc}:Instance/replaced-999");
    env.sim.seed_instance(aws_acc, replaced.clone());
    let o8 = execute_waiting(w8).await?;
    assert!(!o8.executed_cloud_delete);
    assert_eq!(
        o8.countdown.status,
        DestructionState::WaitingManualVerification
    );
    d30_repo
        .cancel_countdown(
            &admin.principal(),
            o8.countdown.id,
            Some(o8.countdown.version),
            "cleanup after check 8",
            None,
            None,
            env.clock.now_utc(),
        )
        .await?;
    replaced.arn = orig_arn;
    env.sim.seed_instance(aws_acc, replaced);

    // Check 9: Pre-destroy snapshot failure aborts
    let w9 = stage_waiting(
        "9-snap".into(),
        DestructionTriggerPath::TrafficThreshold,
        Some(rule_uuid),
        1,
        true,
        json!({ "countdown_minutes": 30 }),
    )
    .await?;
    env.sim.inject_scoped_fault(
        FaultTarget::operation("CreateInstanceSnapshot"),
        SimFault::AccessDenied,
    );
    let o9 = execute_waiting(w9).await?;
    assert!(!o9.executed_cloud_delete);
    assert_eq!(o9.countdown.status, DestructionState::SnapshotFailedAborted);

    // Zero DeleteInstance calls across ALL 9 checks!
    assert_eq!(
        env.sim
            .recorded_calls()
            .iter()
            .filter(|c| c.operation == "DeleteInstance")
            .count(),
        0
    );

    // 3. Cancel vs Commit version CAS mutex race:
    // Refresh sessions to match current SimClock before HTTP requests
    let cur_now = env.clock.now_utc();
    sqlx::query("UPDATE user_sessions SET expires_at = $1, last_reauth_at = $2")
        .bind(cur_now + ChronoDuration::days(7))
        .bind(cur_now)
        .execute(&env.admin_pool)
        .await?;

    let CreateCountdownOutcome::Created(dc_race) = d30_repo
        .create_countdown(
            &sys,
            CreateCountdownInput {
                instance_id: inst.id,
                tenant_user_id: alice.user_id,
                cloud_account_id: acct,
                resource_generation: 1,
                trigger_path: DestructionTriggerPath::TrafficThreshold,
                policy_id: Some(rule_uuid),
                policy_version: 1,
                schedule_version: 1,
                initial_status: DestructionState::PendingPreNotice,
                snapshot_before_destroy: false,
                evidence_sealed_at: Some(cur_now),
                evidence_payload: json!({ "countdown_minutes": 30 }),
                event_dedupe_key: Some("e03-9check:race".to_string()),
                request_id: None,
                now: cur_now,
            },
        )
        .await?
    else {
        unreachable!();
    };
    let dc_race_wait = d30_svc
        .dispatch_pre_notice(dc_race.id, Some(30), None, None)
        .await?;
    env.advance_clock(ChronoDuration::minutes(31));

    // Concurrent SKIP LOCKED claim: exactly 1 worker claims it
    let (cl1, cl2) = tokio::join!(
        d30_repo.claim_due_countdowns(env.clock.now_utc(), 10),
        d30_repo.claim_due_countdowns(env.clock.now_utc(), 10)
    );
    assert_eq!(cl1?.len() + cl2?.len(), 1);

    let claimed = d30_repo
        .get_countdown_system(dc_race_wait.id)
        .await?
        .unwrap();
    assert_eq!(claimed.status, DestructionState::PreCommitVerifying);

    // Concurrent race between commit CAS (PreCommitVerifying -> Committing) and HTTP cancel!
    let commit_fut = d30_repo.transition_state_cas(
        &sys,
        claimed.id,
        &[DestructionState::PreCommitVerifying],
        DestructionState::Committing,
        claimed.version,
        Some(json!({ "action_intent_written": true })),
        None,
        None,
        cp_core::AuditOutcome::Intent,
        None,
        env.clock.now_utc(),
    );
    let cancel_path = format!("/api/v1/destruction-countdowns/{}/cancel", claimed.id.0);
    let cancel_fut = env.request(
        Method::POST,
        &cancel_path,
        Some(&alice),
        None,
        None,
        None,
        Some(json!({ "expected_version": claimed.version, "reason": "concurrent cancel" })),
    );
    let (commit_res, cancel_res) = tokio::join!(commit_fut, cancel_fut);
    let (st_cancel_race, _, _) = cancel_res?;
    match commit_res {
        Ok(committed) => {
            assert_eq!(committed.status, DestructionState::Committing);
            // When commit won, cancel MUST fail with 409 Conflict (never claim cancelled!)
            assert_eq!(st_cancel_race, StatusCode::CONFLICT);
        }
        Err(e) => {
            assert_eq!(e.code, ErrorCode::ResourceConflict);
            assert_eq!(st_cancel_race, StatusCode::OK);
        }
    }

    // Also verify UnknownOutcomeReconciling explicitly rejects cancel with 409 Conflict
    let inst_unk = env
        .seed_instance_both(
            acct,
            aws_acc,
            Some(alice.user_id),
            "us-east-1",
            "net03-unk",
            "nano_3_0",
            "nano_3_0",
            InstancePowerState::Running,
            false,
            true,
            env.clock.now_utc() - ChronoDuration::days(1),
        )
        .await?;
    let CreateCountdownOutcome::Created(dc_unk) = d30_repo
        .create_countdown(
            &sys,
            CreateCountdownInput {
                instance_id: inst_unk.id,
                tenant_user_id: alice.user_id,
                cloud_account_id: acct,
                resource_generation: 1,
                trigger_path: DestructionTriggerPath::TrafficThreshold,
                policy_id: Some(rule_uuid),
                policy_version: 1,
                schedule_version: 1,
                initial_status: DestructionState::PendingPreNotice,
                snapshot_before_destroy: false,
                evidence_sealed_at: Some(env.clock.now_utc()),
                evidence_payload: json!({ "countdown_minutes": 30 }),
                event_dedupe_key: Some("e03-9check:unk".to_string()),
                request_id: None,
                now: env.clock.now_utc(),
            },
        )
        .await?
    else {
        unreachable!();
    };
    let dc_unk_wait = d30_svc
        .dispatch_pre_notice(dc_unk.id, Some(30), None, None)
        .await?;
    let dc_unk_pre = d30_repo
        .claim_countdown_for_execution(
            &sys,
            dc_unk_wait.id,
            Some(dc_unk_wait.version),
            env.clock.now_utc(),
        )
        .await?;
    let dc_unk_comm = d30_repo
        .transition_state_cas(
            &sys,
            dc_unk_pre.id,
            &[DestructionState::PreCommitVerifying],
            DestructionState::Committing,
            dc_unk_pre.version,
            None,
            None,
            None,
            cp_core::AuditOutcome::Intent,
            None,
            env.clock.now_utc(),
        )
        .await?;
    let dc_unk_rec = d30_repo
        .transition_state_cas(
            &sys,
            dc_unk_comm.id,
            &[DestructionState::Committing],
            DestructionState::UnknownOutcomeReconciling,
            dc_unk_comm.version,
            None,
            None,
            None,
            cp_core::AuditOutcome::UnknownOutcome,
            None,
            env.clock.now_utc(),
        )
        .await?;
    assert_eq!(
        dc_unk_rec.status,
        DestructionState::UnknownOutcomeReconciling
    );
    let (st_unk_cancel, _, body_unk_cancel) = env
        .request(
            Method::POST,
            &format!("/api/v1/destruction-countdowns/{}/cancel", dc_unk_rec.id.0),
            Some(&alice),
            None,
            None,
            None,
            None,
        )
        .await?;
    assert_eq!(
        st_unk_cancel,
        StatusCode::CONFLICT,
        "unknown cancel: {body_unk_cancel}"
    );

    env.cleanup().await?;
    Ok(())
}
