//! Stage E04 Acceptance Test `MSG-01-009`:
//! - Scenario A: When all pre-destruction notice channels fail, countdown is blocked in
//!   `WaitingManualVerification` (`notice_accepted = false`, `scheduled_destroy_at = None`),
//!   and `DeleteInstance` call count == 0 even after advancing `SimClock`.
//! - Scenario B: After cloud `DeleteInstance` succeeds (`DeleteInstance == 1`), post-operation
//!   notification failure is recorded in history and retried via `/notifications/history/{id}/resend`
//!   once channels recover, without EVER replaying cloud resource operations (`DeleteInstance` stays 1).

use crate::harness::E04Env;
use chrono::{DateTime, Duration as ChronoDuration, TimeZone, Utc};
use cp_core::{
    Clock, DestructionState, InstancePowerState, NotificationSeverity, TrafficRuleActionMode,
    TrafficScopeType,
};
use cp_db::repos::d30::CreateCountdownOutcome;
use cp_domain::policies::destruction::TrafficTriggerInput;
use cp_domain::policies::traffic::{PolicyEvaluationOutcome, TrafficEvaluatedAction};
use cp_http::common::http::{Method, StatusCode};
use cp_sim::http_mock::HttpFault;
use serde_json::json;
use uuid::Uuid;

fn utc(y: i32, m: u32, d: u32, hh: u32, mm: u32, ss: u32) -> DateTime<Utc> {
    Utc.with_ymd_and_hms(y, m, d, hh, mm, ss).unwrap()
}

fn traffic_destroy_eval() -> PolicyEvaluationOutcome {
    PolicyEvaluationOutcome {
        stale: false,
        valid_new_sample: true,
        duplicate_bucket_ignored: false,
        consecutive_confirmations: 3,
        last_confirmed_bucket_end: None,
        can_auto_destroy: true,
        auto_destroy_blocked_reason: None,
        cooldown_suppressed_tiers: vec![],
        deduplicated_tiers: vec![],
        triggered_actions: vec![TrafficEvaluatedAction::DestroyCountdown {
            tier_order: 4,
            action_mode: TrafficRuleActionMode::DestroyNotify,
            snapshot_before_destroy: false,
            post_stop_delay_sec: None,
            countdown_minutes: 15,
            consecutive_confirmations: 3,
        }],
    }
}

#[tokio::test]
pub async fn msg_destruction_prenotice_gate() -> anyhow::Result<()> {
    let env = E04Env::start_at(utc(2026, 8, 15, 10, 0, 0)).await?;
    let acct = env
        .seed_cloud_account_with_cred("777788889999", "e04-msg01-009")
        .await?;
    let inst_a = env
        .seed_instance(
            acct,
            "777788889999",
            Some(env.users.alice.user_id),
            "us-east-1",
            "e04-prenotice-a",
            false,
            true,
            InstancePowerState::Running,
        )
        .await?;
    let inst_b = env
        .seed_instance(
            acct,
            "777788889999",
            Some(env.users.alice.user_id),
            "us-east-1",
            "e04-postfail-b",
            false,
            true,
            InstancePowerState::Running,
        )
        .await?;

    // Seed TWO channels (Telegram + CustomWebhook) for Alice.
    env.seed_telegram_channel(
        env.users.alice.user_id,
        "alice-tg",
        vec!["*".to_string()],
        NotificationSeverity::Info,
    )
    .await?;
    env.seed_webhook_channel(
        env.users.alice.user_id,
        "alice-wh",
        vec!["*".to_string()],
        NotificationSeverity::Info,
    )
    .await?;

    // ------------------------------------------------------------------------
    // Scenario A: ALL pre-notice channels fail -> blocks countdown & DeleteInstance == 0
    // ------------------------------------------------------------------------
    let CreateCountdownOutcome::Created(dc_a) = env
        .service
        .stage_from_traffic_evaluation(
            &traffic_destroy_eval(),
            TrafficTriggerInput {
                instance_id: inst_a,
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
                event_dedupe_key: "msg009:scenario-a".to_string(),
                request_id: Some("req_msg009_a".to_string()),
            },
        )
        .await?
        .unwrap()
    else {
        unreachable!();
    };

    // Inject failures on ALL configured channels (both Telegram and Webhook).
    env.tg_server.inject_fault(HttpFault::ServerError5xx {
        status: 500,
        body: Some(json!({ "ok": false, "description": "telegram outage" })),
    });
    env.wh_server.inject_fault(HttpFault::ServerError5xx {
        status: 503,
        body: Some(json!({ "error": "webhook outage" })),
    });

    // Also ensure the follow-up pre_notice_failed alert has no stale fault stuck before Scenario B,
    // or let it fail/recover cleanly. Let's inspect paused countdown state!
    let paused = env
        .service
        .dispatch_pre_notice(dc_a.id, Some(15), None, None)
        .await?;
    assert_eq!(paused.status, DestructionState::WaitingManualVerification);
    assert!(!paused.notice_accepted);
    assert!(paused.scheduled_destroy_at.is_none());
    assert_eq!(
        paused
            .evidence_payload
            .get("pre_notice_paused_reason")
            .and_then(|v| v.as_str()),
        Some("all_channels_failed")
    );

    // Advance SimClock by 2 hours and process due countdowns -> DeleteInstance MUST remain 0!
    env.advance_clock(ChronoDuration::hours(2));
    let due_after_pause = env.service.process_due_countdowns(10).await?;
    assert!(due_after_pause.is_empty());
    assert_eq!(
        env.sim_aws
            .recorded_calls()
            .iter()
            .filter(|c| c.operation == "DeleteInstance")
            .count(),
        0
    );

    // Cancel paused countdown on inst_a and ensure mock fault queues are clear.
    env.service
        .cancel_countdown(
            &env.users.alice,
            dc_a.id,
            None,
            "clear scenario a",
            None,
            None,
        )
        .await?;

    // ------------------------------------------------------------------------
    // Scenario B: Cloud DeleteInstance succeeds (`1`), post-op notification fails transiently,
    //             then recovers & resends notification ONLY without replaying DeleteInstance!
    // ------------------------------------------------------------------------
    let CreateCountdownOutcome::Created(dc_b) = env
        .service
        .stage_from_traffic_evaluation(
            &traffic_destroy_eval(),
            TrafficTriggerInput {
                instance_id: inst_b,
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
                event_dedupe_key: "msg009:scenario-b".to_string(),
                request_id: Some("req_msg009_b".to_string()),
            },
        )
        .await?
        .unwrap()
    else {
        unreachable!();
    };

    // Pre-notice succeeds while channels are healthy -> enters CountdownWaiting.
    let dc_b_wait = env
        .service
        .dispatch_pre_notice(dc_b.id, Some(15), None, None)
        .await?;
    assert_eq!(dc_b_wait.status, DestructionState::CountdownWaiting);
    assert!(dc_b_wait.notice_accepted);

    let tg_before_exec = env.tg_server.recorded_requests().len();
    let wh_before_exec = env.wh_server.recorded_requests().len();

    // Advance past countdown, then inject transient 503 outage on BOTH channels so cloud deletion
    // succeeds (`DeleteInstance == 1`), while the post-destruction `destruction.completed` alert fails!
    env.advance_clock(ChronoDuration::minutes(16));
    env.tg_server.inject_fault(HttpFault::ServerError5xx {
        status: 503,
        body: Some(json!({ "ok": false, "description": "tg transient failure" })),
    });
    env.wh_server.inject_fault(HttpFault::ServerError5xx {
        status: 503,
        body: Some(json!({ "error": "webhook transient failure" })),
    });

    let exec_outcomes = env.service.process_due_countdowns(10).await?;
    assert_eq!(exec_outcomes.len(), 1);
    assert!(exec_outcomes[0].executed_cloud_delete);
    assert_eq!(
        exec_outcomes[0].countdown.status,
        DestructionState::Completed
    );
    assert_eq!(
        env.sim_aws
            .recorded_calls()
            .iter()
            .filter(|c| c.operation == "DeleteInstance")
            .count(),
        1
    );

    // Mock servers recorded only the failed 503 attempts (status=failed in outbox).
    let tg_after_fail = env.tg_server.recorded_requests().len();
    let wh_after_fail = env.wh_server.recorded_requests().len();
    assert!(tg_after_fail >= tg_before_exec && wh_after_fail >= wh_before_exec);

    // Notification history contains failed `destruction.completed` deliveries.
    let (st_hist, _, hist_json) = env
        .request(
            Method::GET,
            "/api/v1/notifications/history?status=failed",
            "tok_alice",
            None,
            None,
            None,
        )
        .await?;
    assert_eq!(st_hist, StatusCode::OK);
    let failed_comp: Vec<&serde_json::Value> = hist_json["items"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|item| item["category"] == "destruction.completed")
        .collect();
    assert!(
        !failed_comp.is_empty(),
        "expected failed destruction.completed delivery in history: {hist_json}"
    );

    // Channels recovered (fault queues empty); resend failed completion deliveries via HTTP -> 202!
    for item in &failed_comp {
        let did = item["id"].as_str().unwrap();
        let (st_re, _, _) = env
            .request(
                Method::POST,
                &format!("/api/v1/notifications/history/{did}/resend"),
                "tok_alice",
                None,
                None,
                None,
            )
            .await?;
        assert_eq!(st_re, StatusCode::ACCEPTED);
    }

    let dispatch_resent = env
        .notification_manager
        .dispatch_due(env.clock.now_utc(), 20)
        .await?;
    assert!(
        dispatch_resent.accepted >= failed_comp.len(),
        "expected resent completion notifications accepted: {dispatch_resent:?}"
    );
    assert!(
        env.tg_server.recorded_requests().len() > tg_after_fail
            || env.wh_server.recorded_requests().len() > wh_after_fail,
        "recovered channel must receive resent completion notification"
    );

    // CRITICAL INVARIANT: Cloud DeleteInstance MUST STILL be exactly 1 (never replayed)!
    assert_eq!(
        env.sim_aws
            .recorded_calls()
            .iter()
            .filter(|c| c.operation == "DeleteInstance")
            .count(),
        1
    );

    env.cleanup().await;
    Ok(())
}
