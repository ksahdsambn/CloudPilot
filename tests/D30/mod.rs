//! Stage D task D30 integration test suite (`TRF-03`, `SCH-01`, `VM-03`).
//! Real PG17 (Forced RLS) + `SimAwsSuite` + `SimClock` + `D16` `MockTelegramServer` (zero-wait).

mod harness;

use chrono::{DateTime, Duration as ChronoDuration, NaiveDate, TimeZone, Utc};
use cp_core::{
    Clock, DestructionState, DestructionTriggerPath, ErrorCode, InstancePowerState,
    TrafficRuleActionMode, TrafficScopeType,
};
use cp_db::db::begin_worker_tx;
use cp_db::repos::d08::{SharedPoolEventType, UpsertSharedPoolInput};
use cp_db::repos::d28::EMERGENCY_CHANNEL_MISSING_CODE;
use cp_db::repos::d30::{CreateCountdownInput, CreateCountdownOutcome};
use cp_domain::metering::ledger::PoolLedgerCompleteness;
use cp_domain::policies::destruction::{
    canonical_execute_countdown_confirmation_params, system_scheduler_principal,
    PureExpiryTriggerInput, TrafficTriggerInput,
};
use cp_domain::policies::traffic::{PolicyEvaluationOutcome, TrafficEvaluatedAction};
use cp_http::common::http::{Method, StatusCode};
use cp_http::common::{AppState, X_IDEMPOTENCY_REPLAYED_HEADER};
use cp_http::routes::build_router;
use cp_http::routes::d30::ACTION_COUNTDOWN_EXECUTE;
use cp_sim::http_mock::HttpFault;
use cp_sim::{FaultTarget, SimFault};
use harness::D30TestEnv;
use serde_json::json;
use uuid::Uuid;

fn dt(y: i32, m: u32, d: u32, h: u32, min: u32, s: u32) -> DateTime<Utc> {
    Utc.with_ymd_and_hms(y, m, d, h, min, s).unwrap()
}

fn month(y: i32, m: u32) -> NaiveDate {
    NaiveDate::from_ymd_opt(y, m, 1).unwrap()
}

#[tokio::test]
async fn t01_build_router_panic_free_and_12_states_full_lifecycle() -> anyhow::Result<()> {
    // Verify full merged `/api/v1` router builds with ZERO route overlap panics.
    let _merged = build_router(AppState::default());

    // Compile-time & enum coverage check for all 12 canonical `DestructionState` variants.
    let all_12 = [
        DestructionState::PendingPreNotice,
        DestructionState::CountdownWaiting,
        DestructionState::PreCommitVerifying,
        DestructionState::SnapshottingPrereq,
        DestructionState::Committing,
        DestructionState::DeletingCloud,
        DestructionState::CleaningUpDependents,
        DestructionState::Completed,
        DestructionState::Cancelled,
        DestructionState::SnapshotFailedAborted,
        DestructionState::WaitingManualVerification,
        DestructionState::UnknownOutcomeReconciling,
    ];
    assert_eq!(all_12.len(), 12);

    let env = D30TestEnv::start_at(dt(2026, 12, 10, 12, 0, 0)).await?;
    let acct = env
        .seed_cloud_account_with_cred("111122223333", "prod-d30")
        .await?;
    let inst = env
        .seed_instance(
            acct,
            "111122223333",
            Some(env.users.alice.user_id),
            "us-east-1",
            "d30-alice-1",
            false,
            true,
            InstancePowerState::Running,
        )
        .await?;
    env.seed_telegram_critical_channel(env.users.alice.user_id)
        .await?;

    let policy_id = Uuid::new_v4();
    let eval = PolicyEvaluationOutcome {
        stale: false,
        valid_new_sample: true,
        duplicate_bucket_ignored: false,
        consecutive_confirmations: 3,
        last_confirmed_bucket_end: Some(env.clock.now_utc()),
        can_auto_destroy: true,
        auto_destroy_blocked_reason: None,
        cooldown_suppressed_tiers: vec![],
        deduplicated_tiers: vec![],
        triggered_actions: vec![TrafficEvaluatedAction::DestroyCountdown {
            tier_order: 4,
            action_mode: TrafficRuleActionMode::SnapshotThenDestroy,
            snapshot_before_destroy: true,
            post_stop_delay_sec: None,
            countdown_minutes: 30,
            consecutive_confirmations: 3,
        }],
    };

    let staged = env
        .service
        .stage_from_traffic_evaluation(
            &eval,
            TrafficTriggerInput {
                instance_id: inst,
                policy_id,
                policy_version: 1,
                scope_type: TrafficScopeType::Instance,
                used_bytes: 950_000_000_000,
                threshold_bytes: Some(900_000_000_000),
                consecutive_confirmations: 3,
                required_confirmations: 3,
                countdown_minutes: 30,
                snapshot_before_destroy: true,
                is_post_stop_delay: false,
                instance_stopped_at: None,
                post_stop_delay_sec: None,
                sealed_billing_cycle: None,
                has_monitoring_gap_since_stop: false,
                restarted_since_stop: false,
                event_dedupe_key: "traffic:d30-t01:gen1".to_string(),
                request_id: Some("req_t01_stage".to_string()),
            },
        )
        .await?
        .expect("staged countdown");
    let dc_pending = match staged {
        CreateCountdownOutcome::Created(r) => r,
        other => anyhow::bail!("expected Created countdown, got {other:?}"),
    };
    assert_eq!(dc_pending.status, DestructionState::PendingPreNotice);
    assert!(!dc_pending.notice_accepted);

    // Dispatch critical pre-notice through D16 MockTelegramServer -> verifies receipt -> CountdownWaiting.
    let dc_waiting = env
        .service
        .dispatch_pre_notice(
            dc_pending.id,
            None,
            None,
            Some("req_t01_notice".to_string()),
        )
        .await?;
    assert_eq!(dc_waiting.status, DestructionState::CountdownWaiting);
    assert!(dc_waiting.notice_accepted);
    assert!(dc_waiting
        .notice_receipt_id
        .as_deref()
        .is_some_and(|r| r.starts_with("tg-")));
    assert_eq!(
        dc_waiting.scheduled_destroy_at,
        Some(dc_waiting.notice_accepted_at.unwrap() + ChronoDuration::minutes(30))
    );
    assert_eq!(env.tg_server.recorded_requests().len(), 1);

    // Before deadline, `process_due_countdowns` claims nothing.
    let early = env.service.process_due_countdowns(10).await?;
    assert!(early.is_empty());

    // Advance SimClock past 30-minute deadline -> SKIP LOCKED claim -> Snapshot -> Commit -> Delete -> Tombstone -> Completed.
    env.advance_clock(ChronoDuration::minutes(31));
    let outcomes = env.service.process_due_countdowns(10).await?;
    assert_eq!(outcomes.len(), 1);
    let out = &outcomes[0];
    assert!(out.executed_cloud_delete);
    assert_eq!(out.countdown.status, DestructionState::Completed);
    assert!(out.pre_destroy_snapshot_id.is_some());
    assert_eq!(
        out.countdown
            .evidence_payload
            .get("action_intent_written")
            .and_then(|v| v.as_bool()),
        Some(true)
    );

    // Verify SimAwsSuite call sequence: GetInstance -> CreateInstanceSnapshot (1x) -> DeleteInstance (1x).
    let calls = env.sim_aws.recorded_calls();
    assert_eq!(
        calls
            .iter()
            .filter(|c| c.operation == "CreateInstanceSnapshot")
            .count(),
        1
    );
    assert_eq!(
        calls
            .iter()
            .filter(|c| c.operation == "DeleteInstance")
            .count(),
        1
    );
    assert!(env
        .sim_aws
        .inspect_instance_direct("111122223333", "us-east-1", "d30-alice-1")
        .is_none());

    // Verify instance tombstoned in DB.
    let deleted_at: Option<DateTime<Utc>> =
        sqlx::query_scalar("SELECT deleted_at FROM instances WHERE id = $1")
            .bind(inst.0)
            .fetch_one(&env.admin_pool)
            .await?;
    assert!(deleted_at.is_some());

    env.cleanup().await;
    Ok(())
}

#[tokio::test]
async fn t02_pre_notice_all_failed_pauses_and_missing_channel_blocks() -> anyhow::Result<()> {
    let env = D30TestEnv::start_at(dt(2026, 12, 10, 12, 0, 0)).await?;
    let acct = env
        .seed_cloud_account_with_cred("111122223333", "prod-d30-2")
        .await?;
    let inst = env
        .seed_instance(
            acct,
            "111122223333",
            Some(env.users.alice.user_id),
            "us-east-1",
            "d30-alice-2",
            false,
            true,
            InstancePowerState::Running,
        )
        .await?;

    let eval = PolicyEvaluationOutcome {
        stale: false,
        valid_new_sample: true,
        duplicate_bucket_ignored: false,
        consecutive_confirmations: 3,
        last_confirmed_bucket_end: Some(env.clock.now_utc()),
        can_auto_destroy: true,
        auto_destroy_blocked_reason: None,
        cooldown_suppressed_tiers: vec![],
        deduplicated_tiers: vec![],
        triggered_actions: vec![TrafficEvaluatedAction::DestroyCountdown {
            tier_order: 4,
            action_mode: TrafficRuleActionMode::DestroyNotify,
            snapshot_before_destroy: false,
            post_stop_delay_sec: None,
            countdown_minutes: 30,
            consecutive_confirmations: 3,
        }],
    };

    // 1. No critical notification channel -> blocked with EMERGENCY_CHANNEL_MISSING.
    let err = env
        .service
        .stage_from_traffic_evaluation(
            &eval,
            TrafficTriggerInput {
                instance_id: inst,
                policy_id: Uuid::new_v4(),
                policy_version: 1,
                scope_type: TrafficScopeType::Instance,
                used_bytes: 950_000_000_000,
                threshold_bytes: None,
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
                event_dedupe_key: "traffic:d30-t02:missing-chan".to_string(),
                request_id: None,
            },
        )
        .await
        .expect_err("must block without critical channel");
    assert_eq!(err.code, ErrorCode::ResourceConflict);
    assert!(err
        .details
        .iter()
        .any(|d| d.code.as_deref() == Some(EMERGENCY_CHANNEL_MISSING_CODE)));

    // 2. Seed Telegram channel, then inject 500 fault so ALL pre-notice channels fail -> WaitingManualVerification.
    env.seed_telegram_critical_channel(env.users.alice.user_id)
        .await?;
    let CreateCountdownOutcome::Created(dc) = env
        .service
        .stage_from_traffic_evaluation(
            &eval,
            TrafficTriggerInput {
                instance_id: inst,
                policy_id: Uuid::new_v4(),
                policy_version: 1,
                scope_type: TrafficScopeType::Instance,
                used_bytes: 950_000_000_000,
                threshold_bytes: None,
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
                event_dedupe_key: "traffic:d30-t02:all-fail".to_string(),
                request_id: None,
            },
        )
        .await?
        .unwrap()
    else {
        unreachable!();
    };

    env.tg_server.inject_fault(HttpFault::ServerError5xx {
        status: 500,
        body: Some(json!({ "ok": false, "description": "telegram down" })),
    });
    let paused = env
        .service
        .dispatch_pre_notice(dc.id, None, None, None)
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
        env.sim_aws
            .recorded_calls()
            .iter()
            .filter(|c| c.operation == "DeleteInstance")
            .count(),
        0
    );

    env.cleanup().await;
    Ok(())
}

#[tokio::test]
async fn t03_cancel_extend_cas_race_stale_job_invalidation_and_suppression() -> anyhow::Result<()> {
    let env = D30TestEnv::start_at(dt(2026, 12, 10, 12, 0, 0)).await?;
    let acct = env
        .seed_cloud_account_with_cred("111122223333", "prod-d30-3")
        .await?;
    let inst = env
        .seed_instance(
            acct,
            "111122223333",
            Some(env.users.alice.user_id),
            "us-east-1",
            "d30-alice-3",
            false,
            true,
            InstancePowerState::Running,
        )
        .await?;
    env.seed_telegram_critical_channel(env.users.alice.user_id)
        .await?;

    let sys = system_scheduler_principal();
    let dedupe_key = "traffic:d30-t03:event-1".to_string();
    let CreateCountdownOutcome::Created(dc1) = env
        .d30_repo
        .create_countdown(
            &sys,
            CreateCountdownInput {
                instance_id: inst,
                tenant_user_id: env.users.alice.user_id,
                cloud_account_id: acct,
                resource_generation: 1,
                trigger_path: DestructionTriggerPath::TrafficThreshold,
                policy_id: None,
                policy_version: 1,
                schedule_version: 1,
                initial_status: DestructionState::PendingPreNotice,
                snapshot_before_destroy: false,
                evidence_sealed_at: Some(env.clock.now_utc()),
                evidence_payload: json!({ "countdown_minutes": 30 }),
                event_dedupe_key: Some(dedupe_key.clone()),
                request_id: None,
                now: env.clock.now_utc(),
            },
        )
        .await?
    else {
        unreachable!();
    };

    let dc_wait = env
        .service
        .dispatch_pre_notice(dc1.id, Some(30), None, None)
        .await?;
    assert_eq!(dc_wait.status, DestructionState::CountdownWaiting);
    let job_id_1 = env
        .seed_queued_destroy_job(env.users.alice.user_id, acct, inst, dc_wait.id.0)
        .await?;

    // Extend via HTTP `/api/v1/destruction-countdowns/{id}/extend` with valid version -> bumps version & invalidates stale job.
    let (st_ext, _, ext_body) = env
        .request(
            Method::POST,
            &format!("/api/v1/destruction-countdowns/{}/extend", dc_wait.id.0),
            "tok_alice",
            None,
            Some("idem-extend-1"),
            Some(json!({
                "extend_minutes": 60,
                "expected_version": dc_wait.version,
                "reason": "investigating traffic spike"
            })),
        )
        .await?;
    assert_eq!(st_ext, StatusCode::OK, "extend body: {ext_body}");
    let new_ver = ext_body["version"].as_i64().unwrap();
    assert_eq!(new_ver, dc_wait.version + 1);

    let job_status_1: String = sqlx::query_scalar("SELECT status FROM jobs WHERE id = $1")
        .bind(job_id_1)
        .fetch_one(&env.admin_pool)
        .await?;
    assert_eq!(job_status_1, "cancelled");

    // Stale version on extend -> 409 Conflict.
    let (st_stale, _, _) = env
        .request(
            Method::POST,
            &format!("/api/v1/destruction-countdowns/{}/extend", dc_wait.id.0),
            "tok_alice",
            None,
            None,
            Some(json!({
                "extend_minutes": 15,
                "expected_version": dc_wait.version,
            })),
        )
        .await?;
    assert_eq!(st_stale, StatusCode::CONFLICT);

    // Cancel via `/api/v1/traffic/countdowns/{id}/cancel` with current version -> Cancelled + invalidates new stale job.
    let job_id_2 = env
        .seed_queued_destroy_job(env.users.alice.user_id, acct, inst, dc_wait.id.0)
        .await?;
    let (st_cancel, _, cancel_body) = env
        .request(
            Method::POST,
            &format!("/api/v1/traffic/countdowns/{}/cancel", dc_wait.id.0),
            "tok_alice",
            None,
            Some("idem-cancel-1"),
            Some(json!({
                "expected_version": new_ver,
                "reason": "resolved manually"
            })),
        )
        .await?;
    assert_eq!(st_cancel, StatusCode::OK, "cancel body: {cancel_body}");
    assert_eq!(cancel_body["status"], "cancelled");

    let job_status_2: String = sqlx::query_scalar("SELECT status FROM jobs WHERE id = $1")
        .bind(job_id_2)
        .fetch_one(&env.admin_pool)
        .await?;
    assert_eq!(job_status_2, "cancelled");

    // Re-trigger with the SAME event_dedupe_key MUST be suppressed (`SuppressedDuplicate`).
    let re_trigger = env
        .d30_repo
        .create_countdown(
            &sys,
            CreateCountdownInput {
                instance_id: inst,
                tenant_user_id: env.users.alice.user_id,
                cloud_account_id: acct,
                resource_generation: 1,
                trigger_path: DestructionTriggerPath::TrafficThreshold,
                policy_id: None,
                policy_version: 1,
                schedule_version: 1,
                initial_status: DestructionState::PendingPreNotice,
                snapshot_before_destroy: false,
                evidence_sealed_at: Some(env.clock.now_utc()),
                evidence_payload: json!({ "countdown_minutes": 30 }),
                event_dedupe_key: Some(dedupe_key),
                request_id: None,
                now: env.clock.now_utc(),
            },
        )
        .await?;
    assert!(matches!(
        re_trigger,
        CreateCountdownOutcome::SuppressedDuplicate(_)
    ));

    // Once a countdown enters `Committing` or `UnknownOutcomeReconciling`, cancel & extend MUST return 409 Conflict.
    let CreateCountdownOutcome::Created(dc2) = env
        .d30_repo
        .create_countdown(
            &sys,
            CreateCountdownInput {
                instance_id: inst,
                tenant_user_id: env.users.alice.user_id,
                cloud_account_id: acct,
                resource_generation: 1,
                trigger_path: DestructionTriggerPath::TrafficThreshold,
                policy_id: None,
                policy_version: 1,
                schedule_version: 1,
                initial_status: DestructionState::PendingPreNotice,
                snapshot_before_destroy: false,
                evidence_sealed_at: Some(env.clock.now_utc()),
                evidence_payload: json!({ "countdown_minutes": 30 }),
                event_dedupe_key: Some("traffic:d30-t03:event-2".to_string()),
                request_id: None,
                now: env.clock.now_utc(),
            },
        )
        .await?
    else {
        unreachable!();
    };
    let dc2_wait = env
        .service
        .dispatch_pre_notice(dc2.id, Some(30), None, None)
        .await?;
    env.advance_clock(ChronoDuration::minutes(31));

    // Dual concurrent SKIP LOCKED claims: total claimed across both workers == 1.
    let (c1, c2) = tokio::join!(
        env.d30_repo.claim_due_countdowns(env.clock.now_utc(), 10),
        env.d30_repo.claim_due_countdowns(env.clock.now_utc(), 10)
    );
    let claimed_total = c1?.len() + c2?.len();
    assert_eq!(claimed_total, 1);

    let claimed = env
        .d30_repo
        .get_countdown_system(dc2_wait.id)
        .await?
        .unwrap();
    assert_eq!(claimed.status, DestructionState::PreCommitVerifying);
    let committed = env
        .d30_repo
        .transition_state_cas(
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
        )
        .await?;
    assert_eq!(committed.status, DestructionState::Committing);

    let (st_cancel_commit, _, _) = env
        .request(
            Method::POST,
            &format!("/api/v1/destruction-countdowns/{}/cancel", dc2.id.0),
            "tok_alice",
            None,
            None,
            None,
        )
        .await?;
    assert_eq!(st_cancel_commit, StatusCode::CONFLICT);

    env.cleanup().await;
    Ok(())
}

#[tokio::test]
async fn t04_gates_maintenance_lock_protection_ledger_pool_grant_and_expiry_paths(
) -> anyhow::Result<()> {
    let env = D30TestEnv::start_at(dt(2026, 12, 10, 12, 0, 0)).await?;
    let acct = env
        .seed_cloud_account_with_cred("111122223333", "prod-d30-4")
        .await?;
    let inst = env
        .seed_instance(
            acct,
            "111122223333",
            Some(env.users.alice.user_id),
            "us-east-1",
            "d30-alice-4",
            false,
            true,
            InstancePowerState::Running,
        )
        .await?;
    env.seed_telegram_critical_channel(env.users.alice.user_id)
        .await?;

    // 1. Admin creates a MaintenanceLock via HTTP -> Member CANNOT release it (403); Admin CAN release (200); double release -> 409.
    let (st_ml_create, _, ml_body) = env
        .request(
            Method::POST,
            "/api/v1/maintenance-locks",
            "tok_admin",
            None,
            Some("idem-ml-create"),
            Some(json!({
                "instance_id": inst.0.to_string(),
                "lock_type": "maintenance",
                "reason": "kernel upgrade window",
                "expires_at": (env.clock.now_utc() + ChronoDuration::hours(2)).to_rfc3339()
            })),
        )
        .await?;
    assert_eq!(st_ml_create, StatusCode::CREATED, "ml body: {ml_body}");
    let lock_id = ml_body["id"].as_str().unwrap().to_string();

    // Member cannot release admin-created maintenance lock -> 403 Forbidden.
    let (st_ml_403, _, _) = env
        .request(
            Method::POST,
            &format!("/api/v1/maintenance-locks/{lock_id}/release"),
            "tok_alice",
            None,
            None,
            None,
        )
        .await?;
    assert_eq!(st_ml_403, StatusCode::FORBIDDEN);

    // While MaintenanceLock is active, countdown execution is blocked & paused in WaitingManualVerification.
    let sys = system_scheduler_principal();
    let CreateCountdownOutcome::Created(dc_lock) = env
        .d30_repo
        .create_countdown(
            &sys,
            CreateCountdownInput {
                instance_id: inst,
                tenant_user_id: env.users.alice.user_id,
                cloud_account_id: acct,
                resource_generation: 1,
                trigger_path: DestructionTriggerPath::PureExpiry,
                policy_id: None,
                policy_version: 1,
                schedule_version: 1,
                initial_status: DestructionState::PendingPreNotice,
                snapshot_before_destroy: false,
                evidence_sealed_at: Some(env.clock.now_utc()),
                evidence_payload: json!({ "countdown_minutes": 10 }),
                event_dedupe_key: Some("expiry:lock-test".to_string()),
                request_id: None,
                now: env.clock.now_utc(),
            },
        )
        .await?
    else {
        unreachable!();
    };
    let _dc_lock_wait = env
        .service
        .dispatch_pre_notice(dc_lock.id, Some(10), None, None)
        .await?;
    env.advance_clock(ChronoDuration::minutes(11));
    let lock_outcomes = env.service.process_due_countdowns(10).await?;
    assert_eq!(lock_outcomes.len(), 1);
    assert!(!lock_outcomes[0].executed_cloud_delete);
    assert_eq!(
        lock_outcomes[0].countdown.status,
        DestructionState::WaitingManualVerification
    );
    assert_eq!(
        lock_outcomes[0].blocked_reason.as_deref(),
        Some("maintenance_lock_active")
    );
    // Cancel paused countdown so instance can test next scenarios cleanly.
    env.service
        .cancel_countdown(
            &env.users.admin,
            dc_lock.id,
            None,
            "clear lock test",
            None,
            None,
        )
        .await?;

    // Admin releases lock -> 200 OK; second release -> 409 Conflict.
    let (st_ml_rel, _, rel_body) = env
        .request(
            Method::POST,
            &format!("/api/v1/maintenance-locks/{lock_id}/release"),
            "tok_admin",
            None,
            Some("idem-ml-rel"),
            None,
        )
        .await?;
    assert_eq!(st_ml_rel, StatusCode::OK, "rel body: {rel_body}");
    assert_eq!(rel_body["active"], false);

    let (st_ml_409, _, _) = env
        .request(
            Method::POST,
            &format!("/api/v1/maintenance-locks/{lock_id}/release"),
            "tok_admin",
            None,
            None,
            None,
        )
        .await?;
    assert_eq!(st_ml_409, StatusCode::CONFLICT);

    // 2. destroy_protected = true blocks PureExpiry & Traffic triggers.
    let mut wtx = begin_worker_tx(&env.pools.system).await?;
    sqlx::query("UPDATE instances SET destroy_protected = true WHERE id = $1")
        .bind(inst.0)
        .execute(&mut *wtx)
        .await?;
    wtx.commit().await?;

    let prot_err = env
        .service
        .stage_from_pure_expiry(PureExpiryTriggerInput {
            instance_id: inst,
            schedule_id: Uuid::new_v4(),
            schedule_version: 1,
            expires_at: env.clock.now_utc(),
            missed_window_seconds: Some(600),
            countdown_minutes: Some(30),
            snapshot_before_destroy: false,
            request_id: None,
        })
        .await
        .expect_err("destroy_protected must block");
    assert_eq!(prot_err.code, ErrorCode::ResourceConflict);

    // Unlock protection for remaining checks.
    let mut wtx2 = begin_worker_tx(&env.pools.system).await?;
    sqlx::query("UPDATE instances SET destroy_protected = false WHERE id = $1")
        .bind(inst.0)
        .execute(&mut *wtx2)
        .await?;
    wtx2.commit().await?;

    // 3. SharedPool: PoolLedgerCompleteness::Estimated (!can_trigger_auto_destroy()) blocks even when grant exists.
    assert!(!PoolLedgerCompleteness::Estimated.can_trigger_auto_destroy());
    assert!(PoolLedgerCompleteness::Complete.can_trigger_auto_destroy());
    let pool_rule_id = Uuid::new_v4();
    let mut wtx3 = begin_worker_tx(&env.pools.system).await?;
    sqlx::query(
        "INSERT INTO traffic_rules (
            id, scope_type, cloud_account_id, region, equivalence_group_key,
            policy_version, enabled, updated_by_user_id
         ) VALUES ($1, 'shared_pool', $2, 'us-east-1', 'nano_3_0', 1, true, $3)",
    )
    .bind(pool_rule_id)
    .bind(acct.0)
    .bind(env.users.admin.user_id.0)
    .execute(&mut *wtx3)
    .await?;
    sqlx::query(
        "INSERT INTO traffic_pool_auto_destroy_grants (
            traffic_rule_id, instance_id, tenant_user_id, cloud_account_id,
            resource_generation, authorized, authorized_by_user_id
         ) VALUES ($1, $2, $3, $4, 1, true, $5)",
    )
    .bind(pool_rule_id)
    .bind(inst.0)
    .bind(env.users.alice.user_id.0)
    .bind(acct.0)
    .bind(env.users.admin.user_id.0)
    .execute(&mut *wtx3)
    .await?;
    wtx3.commit().await?;

    env.d08_repo
        .upsert_shared_pool_and_event(
            None,
            &UpsertSharedPoolInput {
                cloud_account_id: acct,
                region: "us-east-1".to_string(),
                equivalence_group_key: "nano_3_0".to_string(),
                billing_period_month: month(2026, 12),
                pool_limit_bytes: Some(1_000_000_000_000),
                is_quota_known: true,
                active_instance_count: 1,
                deleted_instance_count: 0,
                peak_concurrent_instances: 1,
                consumed_in_bytes: 500_000_000_000,
                consumed_out_bytes: 450_000_000_000,
                billable_overage_out_bytes: 0,
                unverified_bytes: 1_000_000,
                event_type: SharedPoolEventType::BucketReconcile,
                instance_id: Some(inst),
                resource_generation: Some(1),
                delta_allowance_bytes: 0,
                delta_used_bytes: 0,
                note: Some("d30_test".to_string()),
                calculation_basis: "sum_300s_buckets".to_string(),
                completeness: "estimated".to_string(),
                actor_user_id: Some(env.users.admin.user_id),
                occurred_at: env.clock.now_utc(),
            },
        )
        .await?;

    let pool_eval = PolicyEvaluationOutcome {
        stale: false,
        valid_new_sample: true,
        duplicate_bucket_ignored: false,
        consecutive_confirmations: 3,
        last_confirmed_bucket_end: Some(env.clock.now_utc()),
        can_auto_destroy: true,
        auto_destroy_blocked_reason: None,
        cooldown_suppressed_tiers: vec![],
        deduplicated_tiers: vec![],
        triggered_actions: vec![TrafficEvaluatedAction::DestroyCountdown {
            tier_order: 4,
            action_mode: TrafficRuleActionMode::DestroyNotify,
            snapshot_before_destroy: false,
            post_stop_delay_sec: None,
            countdown_minutes: 30,
            consecutive_confirmations: 3,
        }],
    };
    let est_err = env
        .service
        .stage_from_traffic_evaluation(
            &pool_eval,
            TrafficTriggerInput {
                instance_id: inst,
                policy_id: pool_rule_id,
                policy_version: 1,
                scope_type: TrafficScopeType::SharedPool,
                used_bytes: 950_000_000_000,
                threshold_bytes: None,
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
                event_dedupe_key: "pool:estimated-blocked".to_string(),
                request_id: None,
            },
        )
        .await
        .expect_err("estimated ledger must block shared pool auto-destroy");
    assert_eq!(est_err.code, ErrorCode::ResourceConflict);

    // 4. Path 2 (`PostStopDelay`): early stop (< 3 samples) -> WaitingManualVerification (`AD-17`).
    let early_stop_out = env
        .service
        .stage_from_traffic_evaluation(
            &pool_eval,
            TrafficTriggerInput {
                instance_id: inst,
                policy_id: Uuid::new_v4(),
                policy_version: 1,
                scope_type: TrafficScopeType::Instance,
                used_bytes: 950_000_000_000,
                threshold_bytes: None,
                consecutive_confirmations: 2,
                required_confirmations: 3,
                countdown_minutes: 30,
                snapshot_before_destroy: false,
                is_post_stop_delay: true,
                instance_stopped_at: Some(env.clock.now_utc() - ChronoDuration::minutes(30)),
                post_stop_delay_sec: Some(600),
                sealed_billing_cycle: Some(month(2026, 12)),
                has_monitoring_gap_since_stop: false,
                restarted_since_stop: false,
                event_dedupe_key: "post_stop:early".to_string(),
                request_id: None,
            },
        )
        .await?
        .unwrap();
    let CreateCountdownOutcome::Created(dc_early) = early_stop_out else {
        unreachable!();
    };
    assert_eq!(dc_early.status, DestructionState::WaitingManualVerification);
    env.service
        .cancel_countdown(&env.users.admin, dc_early.id, None, "clear", None, None)
        .await?;

    // 5. Path 3 (`PureExpiry`): missed window > 10m -> WaitingManualVerification (`AD-18`).
    let CreateCountdownOutcome::Created(dc_missed) = env
        .service
        .stage_from_pure_expiry(PureExpiryTriggerInput {
            instance_id: inst,
            schedule_id: Uuid::new_v4(),
            schedule_version: 1,
            expires_at: env.clock.now_utc() - ChronoDuration::minutes(15),
            missed_window_seconds: Some(600),
            countdown_minutes: Some(30),
            snapshot_before_destroy: false,
            request_id: None,
        })
        .await?
    else {
        unreachable!();
    };
    assert_eq!(
        dc_missed.status,
        DestructionState::WaitingManualVerification
    );
    assert_eq!(
        env.sim_aws
            .recorded_calls()
            .iter()
            .filter(|c| c.operation == "DeleteInstance")
            .count(),
        0
    );

    env.cleanup().await;
    Ok(())
}

#[tokio::test]
async fn t05_snapshot_abort_and_unknown_outcome_reconciliation_single_attempt() -> anyhow::Result<()>
{
    let env = D30TestEnv::start_at(dt(2026, 12, 10, 12, 0, 0)).await?;
    let acct = env
        .seed_cloud_account_with_cred("111122223333", "prod-d30-5")
        .await?;
    let inst_snap = env
        .seed_instance(
            acct,
            "111122223333",
            Some(env.users.alice.user_id),
            "us-east-1",
            "d30-snap-fail",
            false,
            true,
            InstancePowerState::Running,
        )
        .await?;
    let inst_timeout_gone = env
        .seed_instance(
            acct,
            "111122223333",
            Some(env.users.alice.user_id),
            "us-east-1",
            "d30-timeout-gone",
            false,
            true,
            InstancePowerState::Running,
        )
        .await?;
    let inst_timeout_alive = env
        .seed_instance(
            acct,
            "111122223333",
            Some(env.users.alice.user_id),
            "us-east-1",
            "d30-timeout-alive",
            false,
            true,
            InstancePowerState::Running,
        )
        .await?;
    env.seed_telegram_critical_channel(env.users.alice.user_id)
        .await?;

    let sys = system_scheduler_principal();

    // 1. Pre-destroy snapshot fails -> SnapshotFailedAborted, ZERO DeleteInstance calls!
    let CreateCountdownOutcome::Created(dc_snap) = env
        .d30_repo
        .create_countdown(
            &sys,
            CreateCountdownInput {
                instance_id: inst_snap,
                tenant_user_id: env.users.alice.user_id,
                cloud_account_id: acct,
                resource_generation: 1,
                trigger_path: DestructionTriggerPath::TrafficThreshold,
                policy_id: None,
                policy_version: 1,
                schedule_version: 1,
                initial_status: DestructionState::PendingPreNotice,
                snapshot_before_destroy: true,
                evidence_sealed_at: Some(env.clock.now_utc()),
                evidence_payload: json!({ "countdown_minutes": 10 }),
                event_dedupe_key: Some("snap-abort".to_string()),
                request_id: None,
                now: env.clock.now_utc(),
            },
        )
        .await?
    else {
        unreachable!();
    };
    let dc_snap_wait = env
        .service
        .dispatch_pre_notice(dc_snap.id, Some(10), None, None)
        .await?;

    env.sim_aws.inject_scoped_fault(
        FaultTarget::operation("CreateInstanceSnapshot"),
        SimFault::AccessDenied,
    );
    let snap_res = env
        .service
        .execute_countdown(&sys, dc_snap_wait.id, Some(dc_snap_wait.version), None)
        .await?;
    assert!(!snap_res.executed_cloud_delete);
    assert_eq!(
        snap_res.countdown.status,
        DestructionState::SnapshotFailedAborted
    );
    assert_eq!(
        env.sim_aws
            .recorded_calls()
            .iter()
            .filter(|c| c.operation == "DeleteInstance")
            .count(),
        0
    );

    // 2. DeleteInstance TimeoutAfterCloudCommit -> UnknownOutcomeReconciling -> CleaningUpDependents -> Completed (1 DeleteInstance call!).
    env.sim_aws.clear_recorded_calls();
    let CreateCountdownOutcome::Created(dc_gone) = env
        .d30_repo
        .create_countdown(
            &sys,
            CreateCountdownInput {
                instance_id: inst_timeout_gone,
                tenant_user_id: env.users.alice.user_id,
                cloud_account_id: acct,
                resource_generation: 1,
                trigger_path: DestructionTriggerPath::PureExpiry,
                policy_id: None,
                policy_version: 1,
                schedule_version: 1,
                initial_status: DestructionState::PendingPreNotice,
                snapshot_before_destroy: false,
                evidence_sealed_at: Some(env.clock.now_utc()),
                evidence_payload: json!({ "countdown_minutes": 10 }),
                event_dedupe_key: Some("timeout-gone".to_string()),
                request_id: None,
                now: env.clock.now_utc(),
            },
        )
        .await?
    else {
        unreachable!();
    };
    let dc_gone_wait = env
        .service
        .dispatch_pre_notice(dc_gone.id, Some(10), None, None)
        .await?;
    env.sim_aws.inject_scoped_fault(
        FaultTarget::operation("DeleteInstance"),
        SimFault::TimeoutAfterCloudCommit,
    );
    let gone_res = env
        .service
        .execute_countdown(&sys, dc_gone_wait.id, Some(dc_gone_wait.version), None)
        .await?;
    assert!(gone_res.reconciled_after_timeout);
    assert!(gone_res.executed_cloud_delete);
    assert_eq!(gone_res.countdown.status, DestructionState::Completed);
    assert_eq!(
        env.sim_aws
            .recorded_calls()
            .iter()
            .filter(|c| c.operation == "DeleteInstance")
            .count(),
        1
    );

    // 3. DeleteInstance TimeoutUnknownOutcome (instance still alive in AWS) -> UnknownOutcomeReconciling -> WaitingManualVerification (1 DeleteInstance call!).
    env.sim_aws.clear_recorded_calls();
    let CreateCountdownOutcome::Created(dc_alive) = env
        .d30_repo
        .create_countdown(
            &sys,
            CreateCountdownInput {
                instance_id: inst_timeout_alive,
                tenant_user_id: env.users.alice.user_id,
                cloud_account_id: acct,
                resource_generation: 1,
                trigger_path: DestructionTriggerPath::PureExpiry,
                policy_id: None,
                policy_version: 1,
                schedule_version: 1,
                initial_status: DestructionState::PendingPreNotice,
                snapshot_before_destroy: false,
                evidence_sealed_at: Some(env.clock.now_utc()),
                evidence_payload: json!({ "countdown_minutes": 10 }),
                event_dedupe_key: Some("timeout-alive".to_string()),
                request_id: None,
                now: env.clock.now_utc(),
            },
        )
        .await?
    else {
        unreachable!();
    };
    let dc_alive_wait = env
        .service
        .dispatch_pre_notice(dc_alive.id, Some(10), None, None)
        .await?;
    env.sim_aws.inject_scoped_fault(
        FaultTarget::operation("DeleteInstance"),
        SimFault::TimeoutUnknownOutcome,
    );
    let alive_res = env
        .service
        .execute_countdown(&sys, dc_alive_wait.id, Some(dc_alive_wait.version), None)
        .await?;
    assert!(alive_res.reconciled_after_timeout);
    assert!(!alive_res.executed_cloud_delete);
    assert_eq!(
        alive_res.countdown.status,
        DestructionState::WaitingManualVerification
    );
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

#[tokio::test]
async fn t06_rls_rbac_reauth_confirmation_token_and_idempotency() -> anyhow::Result<()> {
    let env = D30TestEnv::start_at(dt(2026, 12, 10, 12, 0, 0)).await?;
    let acct = env
        .seed_cloud_account_with_cred("111122223333", "prod-d30-6")
        .await?;
    let inst_alice = env
        .seed_instance(
            acct,
            "111122223333",
            Some(env.users.alice.user_id),
            "us-east-1",
            "d30-rls-alice",
            false,
            true,
            InstancePowerState::Running,
        )
        .await?;
    env.seed_telegram_critical_channel(env.users.alice.user_id)
        .await?;

    let sys = system_scheduler_principal();
    let CreateCountdownOutcome::Created(dc) = env
        .d30_repo
        .create_countdown(
            &sys,
            CreateCountdownInput {
                instance_id: inst_alice,
                tenant_user_id: env.users.alice.user_id,
                cloud_account_id: acct,
                resource_generation: 1,
                trigger_path: DestructionTriggerPath::PureExpiry,
                policy_id: None,
                policy_version: 1,
                schedule_version: 1,
                initial_status: DestructionState::PendingPreNotice,
                snapshot_before_destroy: false,
                evidence_sealed_at: Some(env.clock.now_utc()),
                evidence_payload: json!({ "countdown_minutes": 30 }),
                event_dedupe_key: Some("rls-rbac-test".to_string()),
                request_id: None,
                now: env.clock.now_utc(),
            },
        )
        .await?
    else {
        unreachable!();
    };
    let dc_wait = env
        .service
        .dispatch_pre_notice(dc.id, Some(30), None, None)
        .await?;

    // Forced RLS: Bob gets empty list & 404 on Alice's countdown.
    let (st_bob_list, _, bob_list_body) = env
        .request(
            Method::GET,
            "/api/v1/destruction-countdowns",
            "tok_bob",
            None,
            None,
            None,
        )
        .await?;
    assert_eq!(st_bob_list, StatusCode::OK);
    assert_eq!(bob_list_body["items"].as_array().unwrap().len(), 0);

    let (st_bob_get, _, _) = env
        .request(
            Method::GET,
            &format!("/api/v1/destruction-countdowns/{}", dc_wait.id.0),
            "tok_bob",
            None,
            None,
            None,
        )
        .await?;
    assert_eq!(st_bob_get, StatusCode::NOT_FOUND);

    // SuperAdmin sees Alice's countdown.
    let (st_adm_get, _, adm_body) = env
        .request(
            Method::GET,
            &format!("/api/v1/traffic/countdowns/{}", dc_wait.id.0),
            "tok_admin",
            None,
            None,
            None,
        )
        .await?;
    assert_eq!(st_adm_get, StatusCode::OK);
    assert_eq!(adm_body["id"], dc_wait.id.0.to_string());

    // Readonly: GET succeeds, mutating endpoints return 403 Forbidden.
    let (st_ro_get, _, _) = env
        .request(
            Method::GET,
            "/api/v1/maintenance-locks",
            "tok_readonly",
            None,
            None,
            None,
        )
        .await?;
    assert_eq!(st_ro_get, StatusCode::OK);

    let (st_ro_cancel, _, _) = env
        .request(
            Method::POST,
            &format!("/api/v1/destruction-countdowns/{}/cancel", dc_wait.id.0),
            "tok_readonly",
            None,
            None,
            None,
        )
        .await?;
    assert_eq!(st_ro_cancel, StatusCode::FORBIDDEN);

    let (st_ro_ml, _, _) = env
        .request(
            Method::POST,
            "/api/v1/maintenance-locks",
            "tok_readonly",
            None,
            None,
            Some(json!({
                "instance_id": inst_alice.0.to_string(),
                "lock_type": "manual_stop",
                "reason": "ro test"
            })),
        )
        .await?;
    assert_eq!(st_ro_ml, StatusCode::FORBIDDEN);

    // Idempotency-Key replay & 409 conflict on /extend.
    let (st_ex1, _, body_ex1) = env
        .request(
            Method::POST,
            &format!("/api/v1/destruction-countdowns/{}/extend", dc_wait.id.0),
            "tok_alice",
            None,
            Some("idem-rls-ext-1"),
            Some(json!({
                "extend_minutes": 15,
                "expected_version": dc_wait.version,
                "reason": "first"
            })),
        )
        .await?;
    assert_eq!(st_ex1, StatusCode::OK);

    let (st_ex_replay, hdr_replay, body_replay) = env
        .request(
            Method::POST,
            &format!("/api/v1/destruction-countdowns/{}/extend", dc_wait.id.0),
            "tok_alice",
            None,
            Some("idem-rls-ext-1"),
            Some(json!({
                "extend_minutes": 15,
                "expected_version": dc_wait.version,
                "reason": "first"
            })),
        )
        .await?;
    assert_eq!(st_ex_replay, StatusCode::OK);
    assert_eq!(
        hdr_replay
            .get(X_IDEMPOTENCY_REPLAYED_HEADER.as_str())
            .and_then(|v| v.to_str().ok()),
        Some("true")
    );
    assert_eq!(body_replay["version"], body_ex1["version"]);

    let (st_ex_conflict, _, _) = env
        .request(
            Method::POST,
            &format!("/api/v1/destruction-countdowns/{}/extend", dc_wait.id.0),
            "tok_alice",
            None,
            Some("idem-rls-ext-1"),
            Some(json!({
                "extend_minutes": 30,
                "expected_version": dc_wait.version,
                "reason": "tampered"
            })),
        )
        .await?;
    assert_eq!(st_ex_conflict, StatusCode::CONFLICT);

    let v_after_ext = body_ex1["version"].as_i64().unwrap();

    // `/traffic/countdowns/{id}/execute` requires 5-min reauth + X-Confirmation-Token.
    let (st_no_tok, _, _) = env
        .request(
            Method::POST,
            &format!("/api/v1/traffic/countdowns/{}/execute", dc_wait.id.0),
            "tok_alice",
            None,
            None,
            Some(json!({ "expected_version": v_after_ext })),
        )
        .await?;
    assert_eq!(st_no_tok, StatusCode::FORBIDDEN);

    let params = canonical_execute_countdown_confirmation_params(dc_wait.id, Some(v_after_ext));
    let confirm_tok = env
        .prep_confirm(&env.users.alice, ACTION_COUNTDOWN_EXECUTE, &[], &params)
        .await?;

    // Expired reauth (> 5m) -> rejected (403).
    env.set_user_reauth(
        "tok_alice",
        Some(env.clock.now_utc() - ChronoDuration::minutes(6)),
    );
    let (st_stale_reauth, _, _) = env
        .request(
            Method::POST,
            &format!("/api/v1/traffic/countdowns/{}/execute", dc_wait.id.0),
            "tok_alice",
            Some(&confirm_tok),
            None,
            Some(json!({ "expected_version": v_after_ext })),
        )
        .await?;
    assert_eq!(st_stale_reauth, StatusCode::FORBIDDEN);

    // Valid reauth + valid X-Confirmation-Token -> 200 OK & Completed!
    env.set_user_reauth("tok_alice", Some(env.clock.now_utc()));
    let (st_exec_ok, _, exec_body) = env
        .request(
            Method::POST,
            &format!("/api/v1/traffic/countdowns/{}/execute", dc_wait.id.0),
            "tok_alice",
            Some(&confirm_tok),
            Some("idem-exec-1"),
            Some(json!({ "expected_version": v_after_ext })),
        )
        .await?;
    assert_eq!(st_exec_ok, StatusCode::OK, "exec body: {exec_body}");
    assert_eq!(exec_body["executed_cloud_delete"], true);
    assert_eq!(exec_body["countdown"]["status"], "completed");

    // Verify audit_logs contains countdown events.
    let audit_cnt: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM audit_logs WHERE instance_id = $1 AND action LIKE 'auto_destroy.%'",
    )
    .bind(inst_alice.0)
    .fetch_one(&env.admin_pool)
    .await?;
    assert!(audit_cnt >= 4);

    env.cleanup().await;
    Ok(())
}
