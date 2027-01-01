//! Stage E04 Acceptance Tests for `NET-03` (`CP-NET03-007`, `CP-NET03-008`):
//! - Post-stop delay destruction: editor trap rejection, 3-sample evidence vs insufficient
//!   downgrade, monitoring-gap / restart / month-rollover cancellation.
//! - Pure-expiry destruction: traffic/billing-cycle exemption across UTC month boundary,
//!   `max(expires_at, countdown_end)`, schedule extend/cancel invalidation, two-gate distinction
//!   (`auto_destroy_authorized` && `!destroy_protected`), manual VM-03 separation & audit trail.

use crate::harness::E04Env;
use chrono::{DateTime, Duration as ChronoDuration, NaiveDate, TimeZone, Utc};
use cp_core::{
    Clock, DestructionState, DestructionTriggerPath, ErrorCode, InstancePowerState,
    ResourceGenerationRef, ResourceKind, TrafficRuleActionMode, TrafficScopeType,
};
use cp_db::db::begin_worker_tx;
use cp_db::repos::d30::CreateCountdownOutcome;
use cp_domain::compute::destroy::canonical_destroy_confirmation_params;
use cp_domain::policies::destruction::{PureExpiryTriggerInput, TrafficTriggerInput};
use cp_domain::policies::traffic::{PolicyEvaluationOutcome, TrafficEvaluatedAction};
use cp_domain::schedule::rules::SCHEDULE_EXPIRE_DESTROY_CONFIRM_ACTION;
use cp_http::common::http::{Method, StatusCode};
use cp_http::routes::d28::ACTION_TRAFFIC_RULE_CREATE;
use serde_json::json;
use uuid::Uuid;

fn utc(y: i32, m: u32, d: u32, hh: u32, mm: u32, ss: u32) -> DateTime<Utc> {
    Utc.with_ymd_and_hms(y, m, d, hh, mm, ss).unwrap()
}

fn month(y: i32, m: u32) -> NaiveDate {
    NaiveDate::from_ymd_opt(y, m, 1).unwrap()
}

fn destroy_eval(mode: TrafficRuleActionMode, confirmations: i16) -> PolicyEvaluationOutcome {
    PolicyEvaluationOutcome {
        stale: false,
        valid_new_sample: true,
        duplicate_bucket_ignored: false,
        consecutive_confirmations: confirmations,
        last_confirmed_bucket_end: None,
        can_auto_destroy: true,
        auto_destroy_blocked_reason: None,
        cooldown_suppressed_tiers: vec![],
        deduplicated_tiers: vec![],
        triggered_actions: vec![TrafficEvaluatedAction::DestroyCountdown {
            tier_order: 2,
            action_mode: mode,
            snapshot_before_destroy: false,
            post_stop_delay_sec: Some(600),
            countdown_minutes: 15,
            consecutive_confirmations: confirmations,
        }],
    }
}

#[tokio::test]
async fn d30_net03_post_stop_delay_evidence_and_cancel() -> anyhow::Result<()> {
    let env = E04Env::start_at(utc(2026, 12, 10, 12, 0, 0)).await?;
    let acct = env
        .seed_cloud_account_with_cred("111122223333", "e04-net03-post-stop")
        .await?;
    let inst = env
        .seed_instance(
            acct,
            "111122223333",
            Some(env.users.alice.user_id),
            "us-east-1",
            "e04-post-stop-1",
            false,
            true,
            InstancePowerState::Stopped,
        )
        .await?;
    env.seed_telegram_channel(
        env.users.alice.user_id,
        "alice-tg-crit",
        vec!["*".to_string()],
        cp_core::NotificationSeverity::Info,
    )
    .await?;

    // 1. Policy editor / HTTP validator rejects "stop then higher destroy" trap (unreachable once stopped),
    //    while accepting `stop_then_delay_destroy`.
    let trap_http_body = json!({
        "scope_type": "instance",
        "scope_id": inst.0.to_string(),
        "enabled": true,
        "auto_destroy_enabled": true,
        "countdown_minutes": 15,
        "authorized_instance_ids": [inst.0.to_string()],
        "tiers": [
            {
                "tier_order": 1,
                "threshold_kind": "percent_bps",
                "threshold_value": 8500,
                "action_mode": "stop",
                "enabled": true
            },
            {
                "tier_order": 2,
                "threshold_kind": "percent_bps",
                "threshold_value": 9500,
                "action_mode": "destroy_notify",
                "enabled": true
            }
        ]
    });
    let trap_tok = env
        .prep_confirm(
            &env.users.alice,
            ACTION_TRAFFIC_RULE_CREATE,
            &[],
            &trap_http_body,
        )
        .await?;
    let (st_trap, _, trap_json) = env
        .request(
            Method::POST,
            "/api/v1/traffic/rules",
            "tok_alice",
            Some(&trap_tok),
            Some("idem-e04-trap"),
            Some(trap_http_body),
        )
        .await?;
    assert!(
        st_trap == StatusCode::BAD_REQUEST || st_trap == StatusCode::UNPROCESSABLE_ENTITY,
        "expected validation rejection, got {st_trap}: {trap_json}"
    );
    assert!(
        trap_json.to_string().contains("cannot trigger"),
        "expected unreachable stop-then-higher-destroy hint in {trap_json}"
    );

    // Valid stop_then_delay_destroy rule via HTTP POST /api/v1/traffic-rules
    let valid_rule_body = json!({
        "scope_type": "instance",
        "scope_id": inst.0.to_string(),
        "enabled": true,
        "auto_destroy_enabled": true,
        "countdown_minutes": 15,
        "post_stop_destroy_delay_sec": 600,
        "consecutive_required": 3,
        "authorized_instance_ids": [inst.0.to_string()],
        "tiers": [
            {
                "tier_order": 1,
                "threshold_kind": "percent_bps",
                "threshold_value": 8500,
                "action_mode": "stop",
                "enabled": true
            },
            {
                "tier_order": 2,
                "threshold_kind": "percent_bps",
                "threshold_value": 9500,
                "action_mode": "stop_then_delay_destroy",
                "enabled": true,
                "delay_after_stop_minutes": 10
            }
        ]
    });
    let valid_tok = env
        .prep_confirm(
            &env.users.alice,
            ACTION_TRAFFIC_RULE_CREATE,
            &[],
            &valid_rule_body,
        )
        .await?;
    let (st_ok, _, rule_json) = env
        .request(
            Method::POST,
            "/api/v1/traffic/rules",
            "tok_alice",
            Some(&valid_tok),
            Some("idem-e04-valid-delay-rule"),
            Some(valid_rule_body),
        )
        .await?;
    assert_eq!(st_ok, StatusCode::CREATED, "rule resp: {rule_json}");
    let policy_id = Uuid::parse_str(rule_json["id"].as_str().unwrap())?;

    // Check D03 precheck visibility on stopped instance before any countdown
    let (st_pre, _, pre_json) = env
        .request(
            Method::GET,
            &format!("/api/v1/instances/{}/destroy-precheck", inst.0),
            "tok_alice",
            None,
            None,
            None,
        )
        .await?;
    assert_eq!(st_pre, StatusCode::OK);
    assert_eq!(pre_json["power_state"], "stopped");
    assert_eq!(pre_json["can_destroy"], true);

    // 2a. Insufficient pre-stop confirmations (1 < 3) -> downgraded to WaitingManualVerification.
    let stopped_at = env.clock.now_utc() - ChronoDuration::seconds(700);
    let insuf = env
        .service
        .stage_from_traffic_evaluation(
            &destroy_eval(TrafficRuleActionMode::StopThenDelayDestroy, 1),
            TrafficTriggerInput {
                instance_id: inst,
                policy_id,
                policy_version: 1,
                scope_type: TrafficScopeType::Instance,
                used_bytes: 950_000_000_000,
                threshold_bytes: Some(900_000_000_000),
                consecutive_confirmations: 1,
                required_confirmations: 3,
                countdown_minutes: 15,
                snapshot_before_destroy: false,
                is_post_stop_delay: true,
                instance_stopped_at: Some(stopped_at),
                post_stop_delay_sec: Some(600),
                sealed_billing_cycle: Some(month(2026, 12)),
                has_monitoring_gap_since_stop: false,
                restarted_since_stop: false,
                event_dedupe_key: "post_stop:insuf-1".to_string(),
                request_id: None,
            },
        )
        .await?
        .expect("should stage waiting_manual_verification");
    let CreateCountdownOutcome::Created(dc_insuf) = insuf else {
        unreachable!();
    };
    assert_eq!(dc_insuf.status, DestructionState::WaitingManualVerification);
    assert_eq!(dc_insuf.trigger_path, DestructionTriggerPath::PostStopDelay);
    assert!(dc_insuf.evidence_sealed_at.is_none());
    env.service
        .cancel_countdown(
            &env.users.alice,
            dc_insuf.id,
            None,
            "clear insuf",
            None,
            None,
        )
        .await?;

    // 2b. Monitoring gap or restart since stop blocks staging immediately.
    let gap_err = env
        .service
        .stage_from_traffic_evaluation(
            &destroy_eval(TrafficRuleActionMode::StopThenDelayDestroy, 3),
            TrafficTriggerInput {
                instance_id: inst,
                policy_id,
                policy_version: 1,
                scope_type: TrafficScopeType::Instance,
                used_bytes: 950_000_000_000,
                threshold_bytes: Some(900_000_000_000),
                consecutive_confirmations: 3,
                required_confirmations: 3,
                countdown_minutes: 15,
                snapshot_before_destroy: false,
                is_post_stop_delay: true,
                instance_stopped_at: Some(stopped_at),
                post_stop_delay_sec: Some(600),
                sealed_billing_cycle: Some(month(2026, 12)),
                has_monitoring_gap_since_stop: true,
                restarted_since_stop: false,
                event_dedupe_key: "post_stop:gap".to_string(),
                request_id: None,
            },
        )
        .await
        .expect_err("monitoring gap must abort post-stop delay");
    assert_eq!(gap_err.code, ErrorCode::ResourceConflict);

    // 2c. Before post_stop_delay_sec has elapsed -> returns Ok(None) (no premature countdown).
    let not_elapsed = env
        .service
        .stage_from_traffic_evaluation(
            &destroy_eval(TrafficRuleActionMode::StopThenDelayDestroy, 3),
            TrafficTriggerInput {
                instance_id: inst,
                policy_id,
                policy_version: 1,
                scope_type: TrafficScopeType::Instance,
                used_bytes: 950_000_000_000,
                threshold_bytes: Some(900_000_000_000),
                consecutive_confirmations: 3,
                required_confirmations: 3,
                countdown_minutes: 15,
                snapshot_before_destroy: false,
                is_post_stop_delay: true,
                instance_stopped_at: Some(env.clock.now_utc() - ChronoDuration::seconds(300)),
                post_stop_delay_sec: Some(600),
                sealed_billing_cycle: Some(month(2026, 12)),
                has_monitoring_gap_since_stop: false,
                restarted_since_stop: false,
                event_dedupe_key: "post_stop:early-window".to_string(),
                request_id: None,
            },
        )
        .await?;
    assert!(not_elapsed.is_none());

    // 3a. Staged with 3 sealed confirmations; instance restarts during countdown -> immediate Cancel!
    let CreateCountdownOutcome::Created(dc_restart) = env
        .service
        .stage_from_traffic_evaluation(
            &destroy_eval(TrafficRuleActionMode::StopThenDelayDestroy, 3),
            TrafficTriggerInput {
                instance_id: inst,
                policy_id,
                policy_version: 1,
                scope_type: TrafficScopeType::Instance,
                used_bytes: 950_000_000_000,
                threshold_bytes: Some(900_000_000_000),
                consecutive_confirmations: 3,
                required_confirmations: 3,
                countdown_minutes: 15,
                snapshot_before_destroy: false,
                is_post_stop_delay: true,
                instance_stopped_at: Some(stopped_at),
                post_stop_delay_sec: Some(600),
                sealed_billing_cycle: Some(month(2026, 12)),
                has_monitoring_gap_since_stop: false,
                restarted_since_stop: false,
                event_dedupe_key: "post_stop:restart-cancel".to_string(),
                request_id: None,
            },
        )
        .await?
        .unwrap()
    else {
        unreachable!();
    };
    assert!(dc_restart.evidence_sealed_at.is_some());
    let _ = env
        .service
        .dispatch_pre_notice(dc_restart.id, Some(15), None, None)
        .await?;

    {
        let mut wtx = begin_worker_tx(&env.pools.system).await?;
        sqlx::query("UPDATE instances SET power_state = 'running' WHERE id = $1")
            .bind(inst.0)
            .execute(&mut *wtx)
            .await?;
        wtx.commit().await?;
    }
    env.advance_clock(ChronoDuration::minutes(16));
    let restart_outcomes = env.service.process_due_countdowns(10).await?;
    assert_eq!(restart_outcomes.len(), 1);
    assert!(!restart_outcomes[0].executed_cloud_delete);
    assert_eq!(
        restart_outcomes[0].countdown.status,
        DestructionState::Cancelled
    );
    assert_eq!(
        restart_outcomes[0].blocked_reason.as_deref(),
        Some("post_stop_instance_restarted")
    );
    assert_eq!(
        env.sim_aws
            .recorded_calls()
            .iter()
            .filter(|c| c.operation == "DeleteInstance")
            .count(),
        0
    );

    // 3b. Staged in Dec 2026, clock crosses UTC month boundary into Jan 2027 -> immediate Cancel!
    {
        let mut wtx = begin_worker_tx(&env.pools.system).await?;
        sqlx::query("UPDATE instances SET power_state = 'stopped' WHERE id = $1")
            .bind(inst.0)
            .execute(&mut *wtx)
            .await?;
        wtx.commit().await?;
    }
    env.set_clock(utc(2026, 12, 31, 23, 50, 0));
    let CreateCountdownOutcome::Created(dc_rollover) = env
        .service
        .stage_from_traffic_evaluation(
            &destroy_eval(TrafficRuleActionMode::StopThenDelayDestroy, 3),
            TrafficTriggerInput {
                instance_id: inst,
                policy_id,
                policy_version: 1,
                scope_type: TrafficScopeType::Instance,
                used_bytes: 950_000_000_000,
                threshold_bytes: Some(900_000_000_000),
                consecutive_confirmations: 3,
                required_confirmations: 3,
                countdown_minutes: 15,
                snapshot_before_destroy: false,
                is_post_stop_delay: true,
                instance_stopped_at: Some(utc(2026, 12, 31, 23, 30, 0)),
                post_stop_delay_sec: Some(600),
                sealed_billing_cycle: Some(month(2026, 12)),
                has_monitoring_gap_since_stop: false,
                restarted_since_stop: false,
                event_dedupe_key: "post_stop:month-rollover".to_string(),
                request_id: None,
            },
        )
        .await?
        .unwrap()
    else {
        unreachable!();
    };
    let _ = env
        .service
        .dispatch_pre_notice(dc_rollover.id, Some(15), None, None)
        .await?;
    env.advance_clock(ChronoDuration::minutes(20)); // -> 2027-01-01 00:10:00Z
    let rollover_outcomes = env.service.process_due_countdowns(10).await?;
    assert_eq!(rollover_outcomes.len(), 1);
    assert!(!rollover_outcomes[0].executed_cloud_delete);
    assert_eq!(
        rollover_outcomes[0].countdown.status,
        DestructionState::Cancelled
    );
    assert_eq!(
        rollover_outcomes[0].blocked_reason.as_deref(),
        Some("post_stop_billing_cycle_changed")
    );
    assert_eq!(
        env.sim_aws
            .recorded_calls()
            .iter()
            .filter(|c| c.operation == "DeleteInstance")
            .count(),
        0
    );

    // 4. Happy path: 3 sealed confirmations, same billing cycle (Jan 2027), continuous stopped,
    //    delay elapsed -> completes cloud deletion (`DeleteInstance == 1`).
    let CreateCountdownOutcome::Created(dc_ok) = env
        .service
        .stage_from_traffic_evaluation(
            &destroy_eval(TrafficRuleActionMode::StopThenDelayDestroy, 3),
            TrafficTriggerInput {
                instance_id: inst,
                policy_id,
                policy_version: 1,
                scope_type: TrafficScopeType::Instance,
                used_bytes: 950_000_000_000,
                threshold_bytes: Some(900_000_000_000),
                consecutive_confirmations: 3,
                required_confirmations: 3,
                countdown_minutes: 15,
                snapshot_before_destroy: false,
                is_post_stop_delay: true,
                instance_stopped_at: Some(utc(2027, 1, 1, 0, 0, 0)),
                post_stop_delay_sec: Some(600),
                sealed_billing_cycle: Some(month(2027, 1)),
                has_monitoring_gap_since_stop: false,
                restarted_since_stop: false,
                event_dedupe_key: "post_stop:complete".to_string(),
                request_id: None,
            },
        )
        .await?
        .unwrap()
    else {
        unreachable!();
    };
    let dc_waiting = env
        .service
        .dispatch_pre_notice(dc_ok.id, Some(15), None, None)
        .await?;
    assert_eq!(dc_waiting.status, DestructionState::CountdownWaiting);

    // Verify GET countdown via HTTP reflects sealed evidence + trigger_path
    let (st_get, _, dc_http) = env
        .request(
            Method::GET,
            &format!("/api/v1/destruction-countdowns/{}", dc_ok.id.0),
            "tok_alice",
            None,
            None,
            None,
        )
        .await?;
    assert_eq!(st_get, StatusCode::OK);
    assert_eq!(dc_http["trigger_path"], "post_stop_delay");

    env.advance_clock(ChronoDuration::minutes(16));
    let ok_outcomes = env.service.process_due_countdowns(10).await?;
    assert_eq!(ok_outcomes.len(), 1);
    assert!(ok_outcomes[0].executed_cloud_delete);
    assert_eq!(ok_outcomes[0].countdown.status, DestructionState::Completed);
    assert_eq!(
        env.sim_aws
            .recorded_calls()
            .iter()
            .filter(|c| c.operation == "DeleteInstance")
            .count(),
        1
    );

    let audits = env.audit_actions_for_instance(inst).await?;
    assert!(audits
        .iter()
        .any(|(a, _, _)| a == "auto_destroy.post_stop_delay_satisfied"));

    env.cleanup().await;
    Ok(())
}

#[tokio::test]
async fn d30_net03_pure_expiry_and_two_gate_distinction() -> anyhow::Result<()> {
    // Start 10 minutes before UTC month boundary (2026-12-31 23:50:00Z).
    let env = E04Env::start_at(utc(2026, 12, 31, 23, 50, 0)).await?;
    let acct = env
        .seed_cloud_account_with_cred("222233334444", "e04-net03-expiry")
        .await?;

    // Seed instances covering two-gate combinations and manual vs auto separation.
    let inst_expiry = env
        .seed_instance(
            acct,
            "222233334444",
            Some(env.users.alice.user_id),
            "us-east-1",
            "e04-expiry-ok",
            false, // destroy_protected = false
            true,  // auto_destroy_authorized = true
            InstancePowerState::Running,
        )
        .await?;
    let inst_prot_only = env
        .seed_instance(
            acct,
            "222233334444",
            Some(env.users.alice.user_id),
            "us-east-1",
            "e04-gate-prot",
            true, // destroy_protected = true
            true, // auto_destroy_authorized = true
            InstancePowerState::Running,
        )
        .await?;
    let inst_unauth_only = env
        .seed_instance(
            acct,
            "222233334444",
            Some(env.users.alice.user_id),
            "us-east-1",
            "e04-gate-unauth",
            false, // destroy_protected = false
            false, // auto_destroy_authorized = false
            InstancePowerState::Running,
        )
        .await?;
    let inst_manual = env
        .seed_instance(
            acct,
            "222233334444",
            Some(env.users.alice.user_id),
            "us-east-1",
            "e04-manual-vm03",
            false,
            true, // auto_destroy_authorized = true, yet manual VM-03 STILL requires X-Confirmation-Token!
            InstancePowerState::Running,
        )
        .await?;

    env.seed_telegram_channel(
        env.users.alice.user_id,
        "alice-tg-expiry",
        vec!["*".to_string()],
        cp_core::NotificationSeverity::Info,
    )
    .await?;

    // 1. Two-gate distinction: BOTH auto_destroy_authorized=true AND destroy_protected=false are required.
    let err_prot = env
        .service
        .stage_from_pure_expiry(PureExpiryTriggerInput {
            instance_id: inst_prot_only,
            schedule_id: Uuid::new_v4(),
            schedule_version: 1,
            expires_at: env.clock.now_utc(),
            missed_window_seconds: Some(600),
            countdown_minutes: Some(15),
            snapshot_before_destroy: false,
            request_id: None,
        })
        .await
        .expect_err("destroy_protected=true must block auto-destroy");
    assert_eq!(err_prot.code, ErrorCode::ResourceConflict);

    let err_unauth = env
        .service
        .stage_from_pure_expiry(PureExpiryTriggerInput {
            instance_id: inst_unauth_only,
            schedule_id: Uuid::new_v4(),
            schedule_version: 1,
            expires_at: env.clock.now_utc(),
            missed_window_seconds: Some(600),
            countdown_minutes: Some(15),
            snapshot_before_destroy: false,
            request_id: None,
        })
        .await
        .expect_err("auto_destroy_authorized=false must block auto-destroy");
    assert_eq!(err_unauth.code, ErrorCode::ResourceConflict);

    // 2. Manual VM-03 separation: even with auto_destroy_authorized=true & destroy_protected=false,
    //    manual DELETE /destroy without X-Confirmation-Token is rejected!
    let manual_body = json!({
        "expected_generation": 1,
        "snapshot_before_destroy": false,
        "cleanup_dns": true,
        "cleanup_static_ip": false,
        "release_static_ip": false,
        "cleanup_disk_ids": [],
        "force_auto_destroy": false,
        "reason": "manual vm03 test"
    });
    let (st_no_tok, _, no_tok_json) = env
        .request(
            Method::POST,
            &format!("/api/v1/instances/{}/destroy", inst_manual.0),
            "tok_alice",
            None,
            Some("idem-e04-manual-no-tok"),
            Some(manual_body.clone()),
        )
        .await?;
    assert_ne!(
        st_no_tok,
        StatusCode::OK,
        "manual destroy without VM-03 confirmation must be denied: {no_tok_json}"
    );
    assert_eq!(
        env.sim_aws
            .recorded_calls()
            .iter()
            .filter(|c| c.operation == "DeleteInstance")
            .count(),
        0
    );

    // With valid VM-03 confirmation token -> manual destroy succeeds and records `instance.destroy_intent`.
    let confirm_params =
        canonical_destroy_confirmation_params(inst_manual, false, true, false, false, &[], false);
    let cnf_manual = env
        .prep_confirm(
            &env.users.alice,
            "destroy",
            &[ResourceGenerationRef {
                resource_type: ResourceKind::Instance,
                resource_id: inst_manual.0.to_string(),
                generation: 1,
            }],
            &confirm_params,
        )
        .await?;
    let (st_man_ok, _, man_ok_json) = env
        .request(
            Method::POST,
            &format!("/api/v1/instances/{}/destroy", inst_manual.0),
            "tok_alice",
            Some(&cnf_manual),
            Some("idem-e04-manual-ok"),
            Some(manual_body),
        )
        .await?;
    assert_eq!(
        st_man_ok,
        StatusCode::OK,
        "manual destroy failed: {man_ok_json}"
    );

    // 3. Create real D09 expires_at / expire_destroy schedule; test max(expires_at, countdown_end)
    //    and immediate invalidation on schedule extend!
    let exp_at_initial = utc(2027, 1, 1, 0, 50, 0); // now + 60m (> 15m countdown)
    let sched_req = json!({
        "name": "e04-pure-expiry",
        "kind": "expires_at",
        "action": "expire_destroy",
        "run_at": exp_at_initial,
        "timezone": "UTC",
        "target_instance_ids": [inst_expiry.0.to_string()],
        "remind_before_minutes": [30],
        "enabled": true
    });
    let cnf_sched = env
        .prep_confirm(
            &env.users.alice,
            SCHEDULE_EXPIRE_DESTROY_CONFIRM_ACTION,
            &[ResourceGenerationRef {
                resource_type: ResourceKind::Instance,
                resource_id: inst_expiry.0.to_string(),
                generation: 1,
            }],
            &sched_req,
        )
        .await?;
    let (st_sc, _, sc_json) = env
        .request(
            Method::POST,
            "/api/v1/schedules",
            "tok_alice",
            Some(&cnf_sched),
            Some("idem-e04-create-exp-sched"),
            Some(sched_req),
        )
        .await?;
    assert_eq!(st_sc, StatusCode::CREATED, "schedule create: {sc_json}");
    let sched_id = Uuid::parse_str(sc_json["id"].as_str().unwrap())?;

    // Stage PureExpiry where expires_at (now+60m) > countdown (15m) -> deadline MUST be expires_at!
    let CreateCountdownOutcome::Created(dc_max_exp) = env
        .service
        .stage_from_pure_expiry(PureExpiryTriggerInput {
            instance_id: inst_expiry,
            schedule_id: sched_id,
            schedule_version: 1,
            expires_at: exp_at_initial,
            missed_window_seconds: Some(600),
            countdown_minutes: Some(15),
            snapshot_before_destroy: false,
            request_id: None,
        })
        .await?
    else {
        unreachable!();
    };
    let dc_waiting_1 = env
        .service
        .dispatch_pre_notice(dc_max_exp.id, Some(15), Some(exp_at_initial), None)
        .await?;
    assert_eq!(dc_waiting_1.scheduled_destroy_at, Some(exp_at_initial));

    // Extend schedule via HTTP -> bumps version to 2 and IMMEDIATELY invalidates prior countdown!
    let (st_ext, _, ext_json) = env
        .request(
            Method::POST,
            &format!("/api/v1/schedules/{sched_id}/extend"),
            "tok_alice",
            None,
            Some("idem-e04-extend-exp"),
            Some(json!({
                "extend_minutes": 120,
                "expected_version": 1,
                "reason": "keep alive past midnight"
            })),
        )
        .await?;
    assert_eq!(st_ext, StatusCode::OK, "extend resp: {ext_json}");
    assert_eq!(ext_json["version"], 2);

    let dc_after_extend = env
        .d30_repo
        .get_countdown(&env.users.alice, dc_max_exp.id)
        .await?
        .expect("old countdown record");
    assert_eq!(
        dc_after_extend.status,
        DestructionState::Cancelled,
        "extending expiry schedule must immediately cancel prior countdown"
    );

    // Advance clock past old expiry -> zero due executions, DeleteInstance stays 1!
    env.set_clock(exp_at_initial + ChronoDuration::minutes(1)); // 2027-01-01 00:51:00Z (crossed UTC month!)
    let inv_outcomes = env.service.process_due_countdowns(10).await?;
    assert!(
        inv_outcomes.is_empty(),
        "invalidated countdown must not execute: {inv_outcomes:?}"
    );
    // DeleteInstance count still 1 (only from inst_manual earlier, 0 from inst_expiry).
    assert_eq!(
        env.sim_aws
            .recorded_calls()
            .iter()
            .filter(|c| c.operation == "DeleteInstance")
            .count(),
        1
    );

    // 4. Now stage PureExpiry at schedule_version=2 across UTC month boundary with ZERO traffic rules/samples:
    //    when expires_at (now - 1m) < now + countdown (15m), max(expires_at, countdown_end) = now + 15m!
    let exp_v2 = env.clock.now_utc() - ChronoDuration::minutes(1);
    let CreateCountdownOutcome::Created(dc_v2) = env
        .service
        .stage_from_pure_expiry(PureExpiryTriggerInput {
            instance_id: inst_expiry,
            schedule_id: sched_id,
            schedule_version: 2,
            expires_at: exp_v2,
            missed_window_seconds: Some(600),
            countdown_minutes: Some(15),
            snapshot_before_destroy: false,
            request_id: None,
        })
        .await?
    else {
        unreachable!();
    };
    let expected_deadline = env.clock.now_utc() + ChronoDuration::minutes(15);
    let dc_waiting_2 = env
        .service
        .dispatch_pre_notice(dc_v2.id, Some(15), Some(exp_v2), None)
        .await?;
    assert_eq!(dc_waiting_2.scheduled_destroy_at, Some(expected_deadline));

    // Advance across countdown -> PureExpiry completes cleanly without any traffic rule or pool ledger!
    env.advance_clock(ChronoDuration::minutes(16));
    let final_outcomes = env.service.process_due_countdowns(10).await?;
    assert_eq!(final_outcomes.len(), 1);
    assert!(final_outcomes[0].executed_cloud_delete);
    assert_eq!(
        final_outcomes[0].countdown.status,
        DestructionState::Completed
    );

    // 5. Permission revocation & protection toggle checks:
    //    (a) Revoking auto_destroy_authorized via HTTP PATCH /protection blocks auto-destruction;
    //    (b) Revoking Bob's account grant blocks countdown execution (`owner_user_inactive_or_revoked`/grant).
    let inst_perm = env
        .seed_instance(
            acct,
            "222233334444",
            Some(env.users.bob.user_id),
            "us-east-1",
            "e04-perm-revoke",
            false,
            true,
            InstancePowerState::Running,
        )
        .await?;
    env.seed_telegram_channel(
        env.users.bob.user_id,
        "bob-tg-perm",
        vec!["*".to_string()],
        cp_core::NotificationSeverity::Info,
    )
    .await?;

    let (st_revoke_auto, _, rev_json) = env
        .request(
            Method::PATCH,
            &format!("/api/v1/instances/{}/protection", inst_perm.0),
            "tok_admin",
            None,
            Some("idem-e04-revoke-auto"),
            Some(json!({ "auto_destroy_authorized": false })),
        )
        .await?;
    assert_eq!(st_revoke_auto, StatusCode::OK, "revoke auto: {rev_json}");
    let rev_err = env
        .service
        .stage_from_pure_expiry(PureExpiryTriggerInput {
            instance_id: inst_perm,
            schedule_id: Uuid::new_v4(),
            schedule_version: 1,
            expires_at: env.clock.now_utc(),
            missed_window_seconds: Some(600),
            countdown_minutes: Some(15),
            snapshot_before_destroy: false,
            request_id: None,
        })
        .await
        .expect_err("revoked auto_destroy_authorized must block");
    assert_eq!(rev_err.code, ErrorCode::ResourceConflict);

    // Re-enable auto_destroy_authorized in DB for grant-revocation check on inst_traffic,
    // and run a TrafficThreshold destruction to verify separate audit distinction from PureExpiry!
    let inst_traffic = env
        .seed_instance(
            acct,
            "222233334444",
            Some(env.users.alice.user_id),
            "us-east-1",
            "e04-traffic-audit",
            false,
            true,
            InstancePowerState::Running,
        )
        .await?;
    let CreateCountdownOutcome::Created(dc_trf) = env
        .service
        .stage_from_traffic_evaluation(
            &destroy_eval(TrafficRuleActionMode::DestroyNotify, 3),
            TrafficTriggerInput {
                instance_id: inst_traffic,
                policy_id: Uuid::new_v4(),
                policy_version: 1,
                scope_type: TrafficScopeType::Instance,
                used_bytes: 950_000_000_000,
                threshold_bytes: Some(900_000_000_000),
                consecutive_confirmations: 3,
                required_confirmations: 3,
                countdown_minutes: 15,
                snapshot_before_destroy: false,
                is_post_stop_delay: false,
                instance_stopped_at: None,
                post_stop_delay_sec: None,
                sealed_billing_cycle: None,
                has_monitoring_gap_since_stop: false,
                restarted_since_stop: false,
                event_dedupe_key: "traffic:e04-audit-sep".to_string(),
                request_id: None,
            },
        )
        .await?
        .unwrap()
    else {
        unreachable!();
    };
    let _ = env
        .service
        .dispatch_pre_notice(dc_trf.id, Some(15), None, None)
        .await?;
    env.advance_clock(ChronoDuration::minutes(16));
    let trf_outcomes = env.service.process_due_countdowns(10).await?;
    assert_eq!(trf_outcomes.len(), 1);
    assert!(trf_outcomes[0].executed_cloud_delete);

    // Revoke Bob's user status mid-countdown -> pre-commit gate cancels with `owner_user_inactive_or_revoked`
    {
        let mut wtx = begin_worker_tx(&env.pools.system).await?;
        sqlx::query("UPDATE instances SET auto_destroy_authorized = true WHERE id = $1")
            .bind(inst_perm.0)
            .execute(&mut *wtx)
            .await?;
        wtx.commit().await?;
    }
    let CreateCountdownOutcome::Created(dc_rev_user) = env
        .service
        .stage_from_pure_expiry(PureExpiryTriggerInput {
            instance_id: inst_perm,
            schedule_id: Uuid::new_v4(),
            schedule_version: 1,
            expires_at: env.clock.now_utc(),
            missed_window_seconds: Some(600),
            countdown_minutes: Some(15),
            snapshot_before_destroy: false,
            request_id: None,
        })
        .await?
    else {
        unreachable!();
    };
    let dc_rev_waiting = env
        .service
        .dispatch_pre_notice(dc_rev_user.id, Some(15), None, None)
        .await?;
    assert_eq!(dc_rev_waiting.status, DestructionState::CountdownWaiting);
    let res = sqlx::query("UPDATE users SET status = 'disabled' WHERE id = $1")
        .bind(env.users.bob.user_id.0)
        .execute(&env.admin_pool)
        .await?;
    assert_eq!(res.rows_affected(), 1);
    env.advance_clock(ChronoDuration::minutes(16));
    let rev_outcomes = env.service.process_due_countdowns(10).await?;
    assert_eq!(rev_outcomes.len(), 1);
    assert!(!rev_outcomes[0].executed_cloud_delete);
    assert_eq!(
        rev_outcomes[0].countdown.status,
        DestructionState::Cancelled
    );
    assert_eq!(
        rev_outcomes[0].blocked_reason.as_deref(),
        Some("owner_user_inactive_or_revoked")
    );

    // Verify separate audit trail among manual VM-03, PureExpiry, and TrafficThreshold destruction!
    let manual_audits = env.audit_actions_for_instance(inst_manual).await?;
    let expiry_audits = env.audit_actions_for_instance(inst_expiry).await?;
    let traffic_audits = env.audit_actions_for_instance(inst_traffic).await?;
    assert!(manual_audits
        .iter()
        .any(|(a, _, ep)| a == "instance.destroy_intent" && ep == "api_token"));
    assert!(!manual_audits
        .iter()
        .any(|(a, _, _)| a.starts_with("auto_destroy.")));
    assert!(expiry_audits
        .iter()
        .any(|(a, _, _)| a == "auto_destroy.expiry_triggered"));
    assert!(!expiry_audits
        .iter()
        .any(|(a, _, _)| a == "auto_destroy.traffic_triggered"));
    assert!(traffic_audits
        .iter()
        .any(|(a, _, _)| a == "auto_destroy.traffic_triggered"));
    assert!(!traffic_audits
        .iter()
        .any(|(a, _, _)| a == "auto_destroy.expiry_triggered"));

    env.cleanup().await;
    Ok(())
}
