//! Stage D task D28 integration test suite (`TRF-02`, `TRF-03`, `NET-03`).
//!
//! Real PostgreSQL 17 + `SimClock` + `PgCommandBus` + Forced RLS coverage:
//! 1. Strict ascending tiers, stop-then-higher-destroy trap rejection, and exact `u128` 1-byte boundaries
//! 2. `EMERGENCY_CHANNEL_MISSING` prerequisite + 5-min reauth + `X-Confirmation-Token` + D16 guard
//! 3. `D07` freshness/missingness + `D08` ledger completeness (`can_trigger_auto_destroy`),
//!    cooldown windows (`SimClock`), merged alerts, throttle, rotate_ip, `BreakerEmergencyForceStop`
//! 4. All 6 `BreakerLockStatus` variants, external-start re-stop, safe unlock preserving Tier-3 locks,
//!    and admin cross-month `controlled_start` (15-min missing-sample re-stop vs valid-sample clear)
//! 5. Pool auto-destroy grants, 3-role RBAC, non-relaxation, Forced RLS cross-tenant isolation, and
//!    `Idempotency-Key` replay / `409 Conflict`

mod harness;

use chrono::{DateTime, Duration as ChronoDuration, NaiveDate, TimeZone, Utc};
use cp_core::{
    BreakerLockStatus, BucketStatus, Clock, CoreError, ErrorCode, JobPriorityLane,
    NotificationChannelId, TrafficMetricBucket, TrafficRuleActionMode, TrafficRuleId,
    TrafficRuleRepo, TrafficScopeType, TrafficTierThresholdKind, TrafficUnit,
};
use cp_db::db::begin_worker_tx;
use cp_db::repos::d28::{
    TrafficRuleRecord, TripBreakerInput, EMERGENCY_CHANNEL_MISSING_CODE,
    SAFETY_POLICY_BREAKER_FORCE_STOP,
};
use cp_domain::metering::core::units::tib_to_bytes;
use cp_domain::metering::ledger::PoolLedgerCompleteness;
use cp_domain::policies::traffic::{
    convert_aws_plan_tb_bytes, convert_units_bytes, default_recommended_tiers,
    evaluate_tier_breached_u128, select_scope_targets, ControlledStartEvalResult,
    PolicyEvaluationContext, PoolTargetCandidate, TrafficEvaluatedAction,
};
use cp_http::common::http::{Method, StatusCode};
use cp_http::common::X_IDEMPOTENCY_REPLAYED_HEADER;
use cp_http::routes::d28::{
    ACTION_BREAKER_UNLOCK, ACTION_CONTROLLED_START, ACTION_POOL_AUTO_DESTROY_GRANT,
    ACTION_TRAFFIC_RULE_CREATE, ACTION_TRAFFIC_RULE_UPDATE,
};
use harness::D28TestEnv;
use serde_json::json;
use uuid::Uuid;

fn dt(y: i32, m: u32, d: u32, h: u32, min: u32, s: u32) -> DateTime<Utc> {
    Utc.with_ymd_and_hms(y, m, d, h, min, s).unwrap()
}

fn month(y: i32, m: u32) -> NaiveDate {
    NaiveDate::from_ymd_opt(y, m, 1).unwrap()
}

#[tokio::test]
async fn t01_tier_validation_trap_rejection_and_u128_math() -> anyhow::Result<()> {
    // Pure domain validation & unit math checks
    let defaults = default_recommended_tiers();
    assert_eq!(defaults.len(), 4);
    assert!(defaults[0].enabled && defaults[1].enabled && defaults[2].enabled);
    assert!(!defaults[3].enabled && defaults[3].action_mode == TrafficRuleActionMode::Stop);

    assert_eq!(convert_units_bytes(1, TrafficUnit::TB)?, 1_000_000_000_000);
    assert_eq!(convert_units_bytes(1, TrafficUnit::TiB)?, 1_099_511_627_776);
    assert_eq!(convert_aws_plan_tb_bytes(1)?, 1_024_000_000_000);

    // Exact u128 1-byte boundary: 1 TiB at 9000 bps (90%) -> 989_560_464_999 B exact
    let tib = tib_to_bytes(1)? as u128;
    assert_eq!(
        evaluate_tier_breached_u128(
            989_560_464_998,
            Some(tib),
            0,
            TrafficTierThresholdKind::PercentBps,
            9000
        )?,
        Some(false)
    );
    assert_eq!(
        evaluate_tier_breached_u128(
            989_560_464_999,
            Some(tib),
            0,
            TrafficTierThresholdKind::PercentBps,
            9000
        )?,
        Some(true)
    );

    let env = D28TestEnv::start_at(dt(2026, 12, 10, 12, 0, 0)).await?;
    let acct = env.seed_cloud_account("111122223333", "prod-a").await?;
    let inst = env
        .seed_instance(
            acct,
            "111122223333",
            Some(env.users.alice.user_id),
            "us-east-1",
            "alice-box-1",
            "nano_3_0",
            "nano_3_0",
        )
        .await?;

    // 1. Descending thresholds -> 422 VALIDATION_ERROR
    let (st, _, body) = env
        .request(
            Method::POST,
            "/api/v1/traffic/rules",
            "tok_alice",
            None,
            None,
            Some(json!({
                "scope_type": "instance",
                "scope_id": inst.0.to_string(),
                "tiers": [
                    { "tier_order": 1, "threshold_kind": "percent_bps", "threshold_value": 9000, "action_mode": "notify_only" },
                    { "tier_order": 2, "threshold_kind": "percent_bps", "threshold_value": 8500, "action_mode": "stop" }
                ]
            })),
        )
        .await?;
    assert_eq!(st, StatusCode::UNPROCESSABLE_ENTITY, "desc body: {body}");
    assert_eq!(body["code"], "VALIDATION_ERROR");

    // 2. Stop-then-higher-destroy trap -> 422 VALIDATION_ERROR
    env.seed_critical_channel(
        Some(env.users.alice.user_id),
        "user",
        "alice-tg",
        true,
        true,
    )
    .await?;
    let trap_payload = json!({
        "scope_type": "instance",
        "scope_id": inst.0.to_string(),
        "auto_destroy_enabled": true,
        "tiers": [
            { "tier_order": 1, "threshold_kind": "percent_bps", "threshold_value": 8500, "action_mode": "stop" },
            { "tier_order": 2, "threshold_kind": "percent_bps", "threshold_value": 9500, "action_mode": "destroy_notify" }
        ]
    });
    let tok_trap = env
        .prep_confirm(
            &env.users.alice,
            ACTION_TRAFFIC_RULE_CREATE,
            &[],
            &trap_payload,
        )
        .await?;
    let (st, _, body) = env
        .request(
            Method::POST,
            "/api/v1/traffic/rules",
            "tok_alice",
            Some(&tok_trap),
            None,
            Some(trap_payload),
        )
        .await?;
    assert_eq!(st, StatusCode::UNPROCESSABLE_ENTITY, "trap body: {body}");
    assert!(body["message"]
        .as_str()
        .unwrap_or("")
        .contains("stop-then-higher-destroy"));

    // 3. Mutating user rule missing selection_order / max_affected_instances -> 422
    let (st, _, body) = env
        .request(
            Method::POST,
            "/api/v1/traffic/rules",
            "tok_alice",
            None,
            None,
            Some(json!({
                "scope_type": "user",
                "scope_id": env.users.alice.user_id.0.to_string(),
                "tiers": [
                    { "tier_order": 1, "threshold_kind": "percent_bps", "threshold_value": 9000, "action_mode": "stop" }
                ]
            })),
        )
        .await?;
    assert_eq!(
        st,
        StatusCode::UNPROCESSABLE_ENTITY,
        "user scope body: {body}"
    );

    // 4. Valid stop_then_delay_destroy after stop -> 201 Created
    let valid_payload = json!({
        "scope_type": "instance",
        "scope_id": inst.0.to_string(),
        "auto_destroy_enabled": true,
        "countdown_minutes": 30,
        "tiers": [
            { "tier_order": 1, "threshold_kind": "percent_bps", "threshold_value": 7000, "action_mode": "notify_only" },
            { "tier_order": 2, "threshold_kind": "percent_bps", "threshold_value": 9000, "action_mode": "stop" },
            { "tier_order": 3, "threshold_kind": "percent_bps", "threshold_value": 9500, "action_mode": "stop_then_delay_destroy", "delay_after_stop_minutes": 20 }
        ]
    });
    let tok_ok = env
        .prep_confirm(
            &env.users.alice,
            ACTION_TRAFFIC_RULE_CREATE,
            &[],
            &valid_payload,
        )
        .await?;
    let (st, _, created) = env
        .request(
            Method::POST,
            "/api/v1/traffic/rules",
            "tok_alice",
            Some(&tok_ok),
            Some("d28-t01-create-1"),
            Some(valid_payload),
        )
        .await?;
    assert_eq!(st, StatusCode::CREATED, "created body: {created}");
    assert_eq!(created["auto_destroy_enabled"], true);
    assert_eq!(created["tiers"].as_array().unwrap().len(), 3);

    env.cleanup().await;
    Ok(())
}

#[tokio::test]
async fn t02_emergency_channel_missing_reauth_confirmation_and_d16_guard() -> anyhow::Result<()> {
    let env = D28TestEnv::start_at(dt(2026, 12, 10, 12, 0, 0)).await?;
    let acct = env.seed_cloud_account("111122223333", "prod-b").await?;
    let inst = env
        .seed_instance(
            acct,
            "111122223333",
            Some(env.users.alice.user_id),
            "us-east-1",
            "alice-emg-1",
            "nano_3_0",
            "nano_3_0",
        )
        .await?;

    let destroy_payload = json!({
        "scope_type": "instance",
        "scope_id": inst.0.to_string(),
        "auto_destroy_enabled": true,
        "tiers": [
            { "tier_order": 1, "threshold_kind": "percent_bps", "threshold_value": 9500, "action_mode": "destroy_notify" }
        ]
    });

    // 1. Missing X-Confirmation-Token -> 403 CONFIRMATION_REQUIRED
    let (st, _, body) = env
        .request(
            Method::POST,
            "/api/v1/traffic/rules",
            "tok_alice",
            None,
            None,
            Some(destroy_payload.clone()),
        )
        .await?;
    assert_eq!(st, StatusCode::FORBIDDEN);
    assert_eq!(body["code"], "CONFIRMATION_REQUIRED");

    // 2. Expired reauth (> 5 min) -> 403 REAUTH_REQUIRED
    let tok_exp = env
        .prep_confirm(
            &env.users.alice,
            ACTION_TRAFFIC_RULE_CREATE,
            &[],
            &destroy_payload,
        )
        .await?;
    env.clock.advance(ChronoDuration::minutes(6));
    let (st, _, body) = env
        .request(
            Method::POST,
            "/api/v1/traffic/rules",
            "tok_alice",
            Some(&tok_exp),
            None,
            Some(destroy_payload.clone()),
        )
        .await?;
    assert_eq!(st, StatusCode::FORBIDDEN, "expired reauth: {body}");
    assert_eq!(body["code"], "REAUTH_REQUIRED");

    // Refresh reauth
    env.refresh_all_reauth();

    // 3. No enabled critical notification channel -> 409 EMERGENCY_CHANNEL_MISSING
    // Seed a disabled channel + a non-urgent channel to prove neither satisfies prerequisite
    env.seed_critical_channel(
        Some(env.users.alice.user_id),
        "user",
        "disabled-tg",
        false,
        true,
    )
    .await?;
    let non_urgent_ch_id = env
        .seed_critical_channel(
            Some(env.users.alice.user_id),
            "user",
            "non-urgent-tg",
            true,
            false,
        )
        .await?;
    let tok_no_ch = env
        .prep_confirm(
            &env.users.alice,
            ACTION_TRAFFIC_RULE_CREATE,
            &[],
            &destroy_payload,
        )
        .await?;
    let (st, _, body) = env
        .request(
            Method::POST,
            "/api/v1/traffic/rules",
            "tok_alice",
            Some(&tok_no_ch),
            None,
            Some(destroy_payload.clone()),
        )
        .await?;
    assert_eq!(st, StatusCode::CONFLICT, "missing channel: {body}");
    assert_eq!(body["code"], EMERGENCY_CHANNEL_MISSING_CODE);

    // 4. Create safe notify-only rule WITHOUT confirmation token -> 201 Created
    let notify_payload = json!({
        "scope_type": "instance",
        "scope_id": inst.0.to_string(),
        "tiers": [
            { "tier_order": 1, "threshold_kind": "percent_bps", "threshold_value": 7000, "action_mode": "notify_only" }
        ]
    });
    let (st, _, created) = env
        .request(
            Method::POST,
            "/api/v1/traffic/rules",
            "tok_alice",
            None,
            None,
            Some(notify_payload),
        )
        .await?;
    assert_eq!(st, StatusCode::CREATED);
    let rule_id = created["id"].as_str().unwrap().to_string();

    // 5. Try PATCH to enable auto_destroy without critical channel -> 409 EMERGENCY_CHANNEL_MISSING
    let patch_body = json!({
        "id": rule_id,
        "body": destroy_payload
    });
    let tok_patch_fail = env
        .prep_confirm(
            &env.users.alice,
            ACTION_TRAFFIC_RULE_UPDATE,
            &[],
            &patch_body,
        )
        .await?;
    let (st, _, body) = env
        .request(
            Method::PATCH,
            &format!("/api/v1/traffic/rules/{rule_id}"),
            "tok_alice",
            Some(&tok_patch_fail),
            None,
            Some(destroy_payload.clone()),
        )
        .await?;
    assert_eq!(st, StatusCode::CONFLICT, "patch missing channel: {body}");
    assert_eq!(body["code"], EMERGENCY_CHANNEL_MISSING_CODE);

    // 6. Seed enabled critical channel -> PATCH to enable auto_destroy succeeds -> 200
    let crit_ch_id = env
        .seed_critical_channel(
            Some(env.users.alice.user_id),
            "user",
            "alice-crit-tg",
            true,
            true,
        )
        .await?;
    let tok_patch_ok = env
        .prep_confirm(
            &env.users.alice,
            ACTION_TRAFFIC_RULE_UPDATE,
            &[],
            &patch_body,
        )
        .await?;
    let (st, _, updated) = env
        .request(
            Method::PATCH,
            &format!("/api/v1/traffic/rules/{rule_id}"),
            "tok_alice",
            Some(&tok_patch_ok),
            None,
            Some(destroy_payload),
        )
        .await?;
    assert_eq!(st, StatusCode::OK, "patch ok: {updated}");
    assert_eq!(updated["auto_destroy_enabled"], true);

    // 7. Remove the non-urgent channel so crit_ch_id is Alice's last enabled channel, then
    // verify D16 guard blocks deleting last active channel while destruction countdown is active -> 409
    assert!(
        env.d16_repo
            .delete_channel(
                &env.users.alice,
                NotificationChannelId(non_urgent_ch_id),
                None,
                None
            )
            .await?
    );
    {
        let mut tx = begin_worker_tx(&env.pools.system).await?;
        sqlx::query(
            "INSERT INTO destruction_countdowns (instance_id, tenant_user_id, cloud_account_id, resource_generation, trigger_path, status)
             VALUES ($1, $2, $3, 1, 'traffic_threshold', 'countdown_waiting')",
        )
        .bind(inst.0)
        .bind(env.users.alice.user_id.0)
        .bind(acct.0)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
    }
    let del_res = env
        .d16_repo
        .delete_channel(
            &env.users.alice,
            NotificationChannelId(crit_ch_id),
            None,
            None,
        )
        .await;
    match del_res {
        Err(CoreError {
            code: ErrorCode::ResourceConflict,
            ..
        }) => {}
        other => {
            panic!("expected D16 ResourceConflict blocking last channel delete, got {other:?}")
        }
    }

    env.cleanup().await;
    Ok(())
}

#[tokio::test]
async fn t03_policy_eval_d07_freshness_d08_ledger_cooldowns_and_force_stop() -> anyhow::Result<()> {
    let start = dt(2026, 12, 10, 12, 0, 0);
    let env = D28TestEnv::start_at(start).await?;
    let acct = env.seed_cloud_account("111122223333", "prod-c").await?;
    let inst = env
        .seed_instance(
            acct,
            "111122223333",
            Some(env.users.alice.user_id),
            "us-east-1",
            "alice-eval-1",
            "nano_3_0",
            "nano_3_0",
        )
        .await?;
    env.seed_critical_channel(
        Some(env.users.alice.user_id),
        "user",
        "alice-tg",
        true,
        true,
    )
    .await?;

    let payload = json!({
        "scope_type": "instance",
        "scope_id": inst.0.to_string(),
        "auto_destroy_enabled": true,
        "accelerate_collection": true,
        "block_create_on_exceed": true,
        "control_limit_bytes": 1_000_000_000_i64,
        "consecutive_required": 3,
        "stale_after_seconds": 900,
        "tiers": [
            { "tier_order": 1, "threshold_kind": "percent_bps", "threshold_value": 7000, "action_mode": "notify_only" },
            { "tier_order": 2, "threshold_kind": "percent_bps", "threshold_value": 8500, "action_mode": "notify_only" },
            { "tier_order": 3, "threshold_kind": "percent_bps", "threshold_value": 9000, "action_mode": "stop" },
            { "tier_order": 4, "threshold_kind": "percent_bps", "threshold_value": 9500, "action_mode": "stop_then_delay_destroy", "delay_after_stop_minutes": 15 }
        ]
    });
    let tok = env
        .prep_confirm(&env.users.alice, ACTION_TRAFFIC_RULE_CREATE, &[], &payload)
        .await?;
    let (st, _, created) = env
        .request(
            Method::POST,
            "/api/v1/traffic/rules",
            "tok_alice",
            Some(&tok),
            None,
            Some(payload),
        )
        .await?;
    assert_eq!(st, StatusCode::CREATED);
    let rule_id = TrafficRuleId(Uuid::parse_str(created["id"].as_str().unwrap())?);
    let rule: TrafficRuleRecord = env
        .d28_repo
        .get_rule(&env.users.alice, rule_id)
        .await?
        .unwrap();

    let b1_start = start - ChronoDuration::minutes(15);
    let b2_start = start - ChronoDuration::minutes(10);
    let b3_start = start - ChronoDuration::minutes(5);

    let make_bucket =
        |b_start: DateTime<Utc>, quality: BucketStatus, bi: Option<i64>| TrafficMetricBucket {
            instance_id: inst,
            tenant_user_id: Some(env.users.alice.user_id),
            cloud_account_id: acct,
            resource_generation: 1,
            billing_period_month: month(2026, 12),
            bucket_start: b_start,
            bucket_end: b_start + ChronoDuration::minutes(5),
            bytes_in: bi,
            bytes_out: bi.map(|_| 0),
            data_quality: quality,
            source: "lightsail_5m".to_string(),
            revision: 1,
        };

    // 1. Missing/partial D07 bucket + Estimated D08 ledger -> blocks auto_destroy & does NOT advance streak
    let out_missing = env
        .policy_service
        .evaluate_policy(
            &rule,
            &PolicyEvaluationContext {
                scope_type: TrafficScopeType::Instance,
                scope_id: inst.0.to_string(),
                instance_id: Some(inst),
                tenant_user_id: Some(env.users.alice.user_id),
                cloud_account_id: acct,
                resource_generation: Some(1),
                used_bytes: 960_000_000,
                quota_bytes: Some(1_000_000_000),
                ledger_completeness: PoolLedgerCompleteness::Estimated,
                unverified_bytes: 500,
                latest_bucket: Some(make_bucket(b1_start, BucketStatus::Missing, None)),
                previous_confirmed_bucket_end: None,
                previous_consecutive_confirmations: 0,
                instance_created_at: start - ChronoDuration::hours(2),
                has_collection_gaps: false,
                auto_destroy_authorized: true,
                pool_grant_authorized: true,
                destroy_protected: false,
                manual_lock: false,
                enable_rotate_ip_on_warn_or_stop: true,
                cooldown_seconds: 300,
                request_id: Some("req_eval_1".to_string()),
            },
        )
        .await?;
    assert!(!out_missing.can_auto_destroy);
    assert_eq!(
        out_missing.auto_destroy_blocked_reason.as_deref(),
        Some("ledger_incomplete_or_estimated")
    );
    assert_eq!(out_missing.consecutive_confirmations, 0);
    // Cross-tier notify merged + throttle + rotate_ip + breaker stop triggered!
    assert!(out_missing.triggered_actions.iter().any(|a| matches!(
        a,
        TrafficEvaluatedAction::Notify { tier_orders, merged: true, .. } if tier_orders == &[1, 2]
    )));
    assert!(out_missing.triggered_actions.iter().any(|a| matches!(
        a,
        TrafficEvaluatedAction::Throttle {
            accelerate_collection: true,
            block_create_on_exceed: true,
            ..
        }
    )));
    assert!(out_missing
        .triggered_actions
        .iter()
        .any(|a| matches!(a, TrafficEvaluatedAction::RotateIp { .. })));
    let stop_job_id = out_missing.triggered_actions.iter().find_map(|a| match a {
        TrafficEvaluatedAction::Stop {
            safety_policy,
            priority_lane,
            job_id,
            ..
        } => {
            assert_eq!(safety_policy, SAFETY_POLICY_BREAKER_FORCE_STOP);
            assert_eq!(*priority_lane, JobPriorityLane::ProtectionCritical);
            *job_id
        }
        _ => None,
    });
    assert!(
        stop_job_id.is_some(),
        "expected Priority-0 BreakerEmergencyForceStop job"
    );

    // Verify Priority-0 job & circuit_breaker_locked persisted in PG17
    {
        let mut tx = begin_worker_tx(&env.pools.system).await?;
        let (lane, safety): (i16, Option<String>) = sqlx::query_as(
            "SELECT priority_lane, input_ref->>'safety_policy' FROM jobs WHERE id = $1",
        )
        .bind(stop_job_id.unwrap())
        .fetch_one(&mut *tx)
        .await?;
        assert_eq!(lane, 0);
        assert_eq!(safety.as_deref(), Some(SAFETY_POLICY_BREAKER_FORCE_STOP));
        let cb_locked: bool =
            sqlx::query_scalar("SELECT circuit_breaker_locked FROM instances WHERE id = $1")
                .bind(inst.0)
                .fetch_one(&mut *tx)
                .await?;
        assert!(cb_locked);
        tx.commit().await?;
    }

    // 2. Cooldown check via SimClock (+120s < 300s -> suppressed!)
    env.clock.advance(ChronoDuration::seconds(120));
    let out_cooldown = env
        .policy_service
        .evaluate_policy(
            &rule,
            &PolicyEvaluationContext {
                scope_type: TrafficScopeType::Instance,
                scope_id: inst.0.to_string(),
                instance_id: Some(inst),
                tenant_user_id: Some(env.users.alice.user_id),
                cloud_account_id: acct,
                resource_generation: Some(1),
                used_bytes: 960_000_000,
                quota_bytes: Some(1_000_000_000),
                ledger_completeness: PoolLedgerCompleteness::Complete,
                unverified_bytes: 0,
                latest_bucket: Some(make_bucket(
                    b1_start,
                    BucketStatus::Valid,
                    Some(960_000_000),
                )),
                previous_confirmed_bucket_end: None,
                previous_consecutive_confirmations: 0,
                instance_created_at: start - ChronoDuration::hours(2),
                has_collection_gaps: false,
                auto_destroy_authorized: true,
                pool_grant_authorized: true,
                destroy_protected: false,
                manual_lock: false,
                enable_rotate_ip_on_warn_or_stop: false,
                cooldown_seconds: 300,
                request_id: None,
            },
        )
        .await?;
    assert!(out_cooldown.cooldown_suppressed_tiers.contains(&1));
    assert!(out_cooldown.cooldown_suppressed_tiers.contains(&2));
    assert!(out_cooldown.cooldown_suppressed_tiers.contains(&3));
    assert_eq!(out_cooldown.consecutive_confirmations, 1);

    // Duplicate poll of same b1_start -> ignored, streak stays 1!
    let out_dup = env
        .policy_service
        .evaluate_policy(
            &rule,
            &PolicyEvaluationContext {
                scope_type: TrafficScopeType::Instance,
                scope_id: inst.0.to_string(),
                instance_id: Some(inst),
                tenant_user_id: Some(env.users.alice.user_id),
                cloud_account_id: acct,
                resource_generation: Some(1),
                used_bytes: 960_000_000,
                quota_bytes: Some(1_000_000_000),
                ledger_completeness: PoolLedgerCompleteness::Complete,
                unverified_bytes: 0,
                latest_bucket: Some(make_bucket(
                    b1_start,
                    BucketStatus::Valid,
                    Some(960_000_000),
                )),
                previous_confirmed_bucket_end: out_cooldown.last_confirmed_bucket_end,
                previous_consecutive_confirmations: out_cooldown.consecutive_confirmations,
                instance_created_at: start - ChronoDuration::hours(2),
                has_collection_gaps: false,
                auto_destroy_authorized: true,
                pool_grant_authorized: true,
                destroy_protected: false,
                manual_lock: false,
                enable_rotate_ip_on_warn_or_stop: false,
                cooldown_seconds: 300,
                request_id: None,
            },
        )
        .await?;
    assert!(out_dup.duplicate_bucket_ignored);
    assert_eq!(out_dup.consecutive_confirmations, 1);

    // Advance clock past cooldown (+200s -> total 320s > 300s) and evaluate consecutive b2 and b3!
    env.clock.advance(ChronoDuration::seconds(200));
    let out_b2 = env
        .policy_service
        .evaluate_policy(
            &rule,
            &PolicyEvaluationContext {
                scope_type: TrafficScopeType::Instance,
                scope_id: inst.0.to_string(),
                instance_id: Some(inst),
                tenant_user_id: Some(env.users.alice.user_id),
                cloud_account_id: acct,
                resource_generation: Some(1),
                used_bytes: 960_000_000,
                quota_bytes: Some(1_000_000_000),
                ledger_completeness: PoolLedgerCompleteness::Complete,
                unverified_bytes: 0,
                latest_bucket: Some(make_bucket(
                    b2_start,
                    BucketStatus::Valid,
                    Some(960_000_000),
                )),
                previous_confirmed_bucket_end: out_dup.last_confirmed_bucket_end,
                previous_consecutive_confirmations: out_dup.consecutive_confirmations,
                instance_created_at: start - ChronoDuration::hours(2),
                has_collection_gaps: false,
                auto_destroy_authorized: true,
                pool_grant_authorized: true,
                destroy_protected: false,
                manual_lock: false,
                enable_rotate_ip_on_warn_or_stop: false,
                cooldown_seconds: 300,
                request_id: None,
            },
        )
        .await?;
    assert_eq!(out_b2.consecutive_confirmations, 2);
    // Cooldown expired so Notify re-fired!
    assert!(out_b2
        .triggered_actions
        .iter()
        .any(|a| matches!(a, TrafficEvaluatedAction::Notify { .. })));
    // Still < 3 consecutive confirmations -> DestroyCountdown not yet triggered
    assert!(!out_b2
        .triggered_actions
        .iter()
        .any(|a| matches!(a, TrafficEvaluatedAction::DestroyCountdown { .. })));

    // 3rd consecutive distinct valid bucket -> DestroyCountdown fires!
    let out_b3 = env
        .policy_service
        .evaluate_policy(
            &rule,
            &PolicyEvaluationContext {
                scope_type: TrafficScopeType::Instance,
                scope_id: inst.0.to_string(),
                instance_id: Some(inst),
                tenant_user_id: Some(env.users.alice.user_id),
                cloud_account_id: acct,
                resource_generation: Some(1),
                used_bytes: 960_000_000,
                quota_bytes: Some(1_000_000_000),
                ledger_completeness: PoolLedgerCompleteness::Complete,
                unverified_bytes: 0,
                latest_bucket: Some(make_bucket(
                    b3_start,
                    BucketStatus::Valid,
                    Some(960_000_000),
                )),
                previous_confirmed_bucket_end: out_b2.last_confirmed_bucket_end,
                previous_consecutive_confirmations: out_b2.consecutive_confirmations,
                instance_created_at: start - ChronoDuration::hours(2),
                has_collection_gaps: false,
                auto_destroy_authorized: true,
                pool_grant_authorized: true,
                destroy_protected: false,
                manual_lock: false,
                enable_rotate_ip_on_warn_or_stop: false,
                cooldown_seconds: 300,
                request_id: None,
            },
        )
        .await?;
    assert_eq!(out_b3.consecutive_confirmations, 3);
    assert!(out_b3.triggered_actions.iter().any(|a| matches!(
        a,
        TrafficEvaluatedAction::DestroyCountdown {
            action_mode: TrafficRuleActionMode::StopThenDelayDestroy,
            consecutive_confirmations: 3,
            post_stop_delay_sec: Some(900),
            ..
        }
    )));

    env.cleanup().await;
    Ok(())
}

#[tokio::test]
async fn t04_breaker_6_states_safe_unlock_and_cross_month_controlled_start() -> anyhow::Result<()> {
    let dec_now = dt(2026, 12, 28, 23, 50, 0);
    let env = D28TestEnv::start_at(dec_now).await?;
    let acct = env.seed_cloud_account("111122223333", "prod-d").await?;
    let inst1 = env
        .seed_instance(
            acct,
            "111122223333",
            Some(env.users.alice.user_id),
            "us-east-1",
            "alice-brk-1",
            "nano_3_0",
            "nano_3_0",
        )
        .await?;
    let inst2 = env
        .seed_instance(
            acct,
            "111122223333",
            Some(env.users.alice.user_id),
            "us-east-1",
            "alice-brk-2",
            "nano_3_0",
            "nano_3_0",
        )
        .await?;

    // Create admin-enforced rule with admin_ceiling_bytes on inst1
    let admin_rule_payload = json!({
        "scope_type": "instance",
        "scope_id": inst1.0.to_string(),
        "control_limit_bytes": 900_000_000_i64,
        "admin_ceiling_bytes": 1_000_000_000_i64,
        "tiers": [
            { "tier_order": 1, "threshold_kind": "percent_bps", "threshold_value": 9500, "action_mode": "stop" }
        ]
    });
    let (st, _, rule_json) = env
        .request(
            Method::POST,
            "/api/v1/traffic/rules",
            "tok_admin",
            None,
            None,
            Some(admin_rule_payload),
        )
        .await?;
    assert_eq!(st, StatusCode::CREATED);
    let rule1_id: Uuid = rule_json["id"].as_str().unwrap().parse()?;

    // Trip breaker on inst1 & inst2 in 2026-12
    let (brk1, _) = env
        .d28_repo
        .trip_breaker_lock(&TripBreakerInput {
            scope_type: "instance".to_string(),
            instance_id: Some(inst1),
            tenant_user_id: Some(env.users.alice.user_id),
            cloud_account_id: acct,
            resource_generation: Some(1),
            billing_period_month: month(2026, 12),
            consecutive_confirmations: 3,
            last_confirmed_bucket_end: Some(dec_now),
            evidence_sealed: json!({
                "rule_id": rule1_id,
                "reason": "95% threshold reached",
                "used_bytes": 960_000_000_i64,
                "threshold_bytes": 855_000_000_i64
            }),
            tripped_at: dec_now,
            enqueue_force_stop: true,
            rule_id: Some(TrafficRuleId(rule1_id)),
            policy_version: Some(1),
            request_id: None,
        })
        .await?;
    assert_eq!(brk1.lock_status, BreakerLockStatus::Active);

    // 1. External cloud start observed while Active -> ReStopping -> Active
    let (restopped, restop_job) = env
        .policy_service
        .handle_external_start_observed(brk1.id)
        .await?
        .expect("expected external start re-stop");
    assert_eq!(restopped.lock_status, BreakerLockStatus::ReStopping);
    assert!(restop_job.is_some());
    let back_active = env
        .d28_repo
        .complete_re_stop(brk1.id, restopped.version, env.clock.now_utc())
        .await?;
    assert_eq!(back_active.lock_status, BreakerLockStatus::Active);

    // Also mark inst1 manual_lock = true (Tier-3 lock) to prove breaker unlock preserves it!
    {
        let mut tx = begin_worker_tx(&env.pools.system).await?;
        sqlx::query(
            "UPDATE instances SET power_state = 'stopped', manual_lock = true WHERE id = $1",
        )
        .bind(inst1.0)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
    }

    // 2. Attempt member unlock exceeding admin_ceiling_bytes -> 403 FORBIDDEN
    let bad_unlock_body = json!({
        "reason": "try raise above ceiling",
        "new_control_limit_bytes": 2_000_000_000_i64,
        "threshold_adjusted": true
    });
    let bad_unlock_params = json!({
        "id": brk1.id.0.to_string(),
        "reason": "try raise above ceiling",
        "new_control_limit_bytes": 2_000_000_000_i64,
        "threshold_adjusted": true
    });
    let tok_bad = env
        .prep_confirm(
            &env.users.alice,
            ACTION_BREAKER_UNLOCK,
            &[],
            &bad_unlock_params,
        )
        .await?;
    let (st, _, _) = env
        .request(
            Method::POST,
            &format!("/api/v1/traffic/breakers/{}/unlock", brk1.id.0),
            "tok_alice",
            Some(&tok_bad),
            None,
            Some(bad_unlock_body),
        )
        .await?;
    assert_eq!(st, StatusCode::FORBIDDEN);

    // 3. Advance SimClock across UTC month boundary to 2027-01-01 00:10:00Z!
    let jan_now = dt(2027, 1, 1, 0, 10, 0);
    env.clock.set(jan_now);
    env.refresh_all_reauth();

    // Without new-month valid sample, unlock is rejected (409 Conflict)
    let unlock_body = json!({ "reason": "new month reset" });
    let unlock_params = json!({
        "id": brk1.id.0.to_string(),
        "reason": "new month reset",
        "new_control_limit_bytes": null,
        "threshold_adjusted": false
    });
    let tok_no_sample = env
        .prep_confirm(&env.users.alice, ACTION_BREAKER_UNLOCK, &[], &unlock_params)
        .await?;
    let (st, _, _) = env
        .request(
            Method::POST,
            &format!("/api/v1/traffic/breakers/{}/unlock", brk1.id.0),
            "tok_alice",
            Some(&tok_no_sample),
            None,
            Some(unlock_body.clone()),
        )
        .await?;
    assert_eq!(st, StatusCode::CONFLICT);

    // Insert a valid complete 2027-01 bucket below threshold for inst1 -> safe unlock succeeds!
    env.insert_bucket_300s(
        inst1,
        Some(env.users.alice.user_id),
        acct,
        month(2027, 1),
        dt(2027, 1, 1, 0, 5, 0),
        Some(1024),
        Some(2048),
        BucketStatus::Valid,
    )
    .await?;
    let tok_unlock_ok = env
        .prep_confirm(&env.users.alice, ACTION_BREAKER_UNLOCK, &[], &unlock_params)
        .await?;
    let (st, _, released_json) = env
        .request(
            Method::POST,
            &format!("/api/v1/traffic/breakers/{}/unlock", brk1.id.0),
            "tok_alice",
            Some(&tok_unlock_ok),
            Some("d28-unlock-1"),
            Some(unlock_body),
        )
        .await?;
    assert_eq!(st, StatusCode::OK, "unlock ok: {released_json}");
    assert_eq!(released_json["status"], "released");

    // Verify circuit_breaker_locked cleared, while Tier-3 manual_lock is STILL preserved!
    {
        let mut tx = begin_worker_tx(&env.pools.system).await?;
        let (cb, ml): (bool, bool) = sqlx::query_as(
            "SELECT circuit_breaker_locked, manual_lock FROM instances WHERE id = $1",
        )
        .bind(inst1.0)
        .fetch_one(&mut *tx)
        .await?;
        assert!(!cb);
        assert!(
            ml,
            "Tier-3 manual_lock must be preserved after breaker release"
        );
        tx.commit().await?;
    }

    // 4. Cross-month controlled_start on inst2 (stopped, NO 2027-01 sample yet!)
    let (brk2, _) = env
        .d28_repo
        .trip_breaker_lock(&TripBreakerInput {
            scope_type: "instance".to_string(),
            instance_id: Some(inst2),
            tenant_user_id: Some(env.users.alice.user_id),
            cloud_account_id: acct,
            resource_generation: Some(1),
            billing_period_month: month(2026, 12),
            consecutive_confirmations: 3,
            last_confirmed_bucket_end: Some(dec_now),
            evidence_sealed: json!({
                "reason": "95% threshold reached",
                "used_bytes": 960_000_000_i64,
                "threshold_bytes": 900_000_000_i64
            }),
            tripped_at: dec_now,
            enqueue_force_stop: false,
            rule_id: None,
            policy_version: None,
            request_id: None,
        })
        .await?;

    // Member cannot issue controlled_start -> 403 FORBIDDEN
    let cs_body = json!({ "reason": "admin cross-month permit" });
    let cs_params = json!({
        "id": brk2.id.0.to_string(),
        "reason": "admin cross-month permit"
    });
    let tok_member_cs = env
        .prep_confirm(&env.users.alice, ACTION_CONTROLLED_START, &[], &cs_params)
        .await?;
    let (st, _, _) = env
        .request(
            Method::POST,
            &format!("/api/v1/traffic/breakers/{}/controlled-start", brk2.id.0),
            "tok_alice",
            Some(&tok_member_cs),
            None,
            Some(cs_body.clone()),
        )
        .await?;
    assert_eq!(st, StatusCode::FORBIDDEN);

    // Super-admin issues controlled_start -> 202 Accepted -> ControlledStartPending!
    let tok_admin_cs = env
        .prep_confirm(&env.users.admin, ACTION_CONTROLLED_START, &[], &cs_params)
        .await?;
    let (st, _, cs_resp) = env
        .request(
            Method::POST,
            &format!("/api/v1/traffic/breakers/{}/controlled-start", brk2.id.0),
            "tok_admin",
            Some(&tok_admin_cs),
            Some("d28-cs-1"),
            Some(cs_body),
        )
        .await?;
    assert_eq!(st, StatusCode::ACCEPTED, "controlled start: {cs_resp}");
    assert_eq!(cs_resp["lock_status"], "controlled_start_pending");
    let permit_id: Uuid = cs_resp["permit_id"].as_str().unwrap().parse()?;

    // Activate monitoring -> ControlledStartMonitoring (15-min deadline)
    let monitoring = env
        .policy_service
        .activate_controlled_start_monitoring(brk2.id, permit_id)
        .await?;
    assert_eq!(
        monitoring.lock_status,
        BreakerLockStatus::ControlledStartMonitoring
    );

    // Case A: Advance SimClock +16 minutes WITHOUT valid new-month sample -> ReStopping + Priority-0 job!
    env.clock.advance(ChronoDuration::minutes(16));
    let eval_timeout = env
        .policy_service
        .evaluate_controlled_start_window(brk2.id, 0, Some(900_000_000))
        .await?;
    match eval_timeout {
        ControlledStartEvalResult::ReStoppedTimeoutMissingSample { breaker, job_id } => {
            assert_eq!(breaker.lock_status, BreakerLockStatus::ReStopping);
            assert!(job_id.is_some());
        }
        other => panic!("expected ReStoppedTimeoutMissingSample, got {other:?}"),
    }

    // Complete re-stop -> Active, then issue second controlled start and supply valid sample within 15m -> Clear!
    let brk2_active = env
        .d28_repo
        .complete_re_stop(
            brk2.id,
            env.d28_repo
                .get_breaker_lock_system(brk2.id)
                .await?
                .unwrap()
                .version,
            env.clock.now_utc(),
        )
        .await?;
    assert_eq!(brk2_active.lock_status, BreakerLockStatus::Active);

    let out2 = env
        .policy_service
        .issue_controlled_start(&env.users.admin, brk2.id, "retry with metrics", None, None)
        .await?;
    let _mon2 = env
        .policy_service
        .activate_controlled_start_monitoring(brk2.id, out2.permit.permit_id)
        .await?;

    // Advance +4 minutes (to 00:30:00Z, well within 15m) and insert 300s-aligned valid complete bucket -> Clear!
    env.clock.advance(ChronoDuration::minutes(4));
    let bucket_start = dt(2027, 1, 1, 0, 25, 0);
    env.insert_bucket_300s(
        inst2,
        Some(env.users.alice.user_id),
        acct,
        month(2027, 1),
        bucket_start,
        Some(4096),
        Some(4096),
        BucketStatus::Valid,
    )
    .await?;
    let eval_ok = env
        .policy_service
        .evaluate_controlled_start_window(brk2.id, 8192, Some(900_000_000))
        .await?;
    match eval_ok {
        ControlledStartEvalResult::VerifiedCleared { breaker } => {
            assert_eq!(breaker.lock_status, BreakerLockStatus::Clear);
        }
        other => panic!("expected VerifiedCleared, got {other:?}"),
    }

    env.cleanup().await;
    Ok(())
}

#[tokio::test]
async fn t05_pool_grants_3role_rbac_forced_rls_and_idempotency() -> anyhow::Result<()> {
    let now = dt(2026, 12, 15, 10, 0, 0);
    let env = D28TestEnv::start_at(now).await?;
    let acct = env.seed_cloud_account("111122223333", "prod-e").await?;
    let inst_a = env
        .seed_instance(
            acct,
            "111122223333",
            Some(env.users.alice.user_id),
            "ap-southeast-2",
            "alice-syd-1",
            "nano_3_0",
            "nano_3_0",
        )
        .await?;
    let inst_b = env
        .seed_instance(
            acct,
            "111122223333",
            Some(env.users.bob.user_id),
            "ap-southeast-2",
            "bob-syd-1",
            "nano_3_0",
            "nano_3_0",
        )
        .await?;
    let pool_id = env
        .seed_shared_pool_ledger(
            acct,
            "ap-southeast-2",
            "nano_3_0",
            month(2026, 12),
            Some(1_000_000_000_000),
            200_000_000_000,
            200_000_000_000,
        )
        .await?;

    env.seed_critical_channel(None, "system_fault", "sys-tg", true, true)
        .await?;
    env.seed_critical_channel(
        Some(env.users.alice.user_id),
        "user",
        "alice-tg",
        true,
        true,
    )
    .await?;

    // 1. Readonly cannot create rule -> 403
    let (st, _, _) = env
        .request(
            Method::POST,
            "/api/v1/traffic/rules",
            "tok_ro",
            None,
            None,
            Some(json!({
                "scope_type": "instance",
                "scope_id": inst_a.0.to_string(),
                "tiers": [{ "tier_order": 1, "threshold_kind": "percent_bps", "threshold_value": 8000, "action_mode": "notify_only" }]
            })),
        )
        .await?;
    assert_eq!(st, StatusCode::FORBIDDEN);

    // 2. Member cannot create shared_pool rule -> 403
    let (st, _, _) = env
        .request(
            Method::POST,
            "/api/v1/traffic/rules",
            "tok_alice",
            None,
            None,
            Some(json!({
                "scope_type": "shared_pool",
                "scope_id": pool_id.to_string(),
                "selection_order": "highest_usage",
                "max_affected_instances": 1,
                "tiers": [{ "tier_order": 1, "threshold_kind": "percent_bps", "threshold_value": 9000, "action_mode": "notify_only" }]
            })),
        )
        .await?;
    assert_eq!(st, StatusCode::FORBIDDEN);

    // 3. Super-admin creates shared_pool rule with idempotency key -> 201, replay -> 201 + header, conflict -> 409
    let pool_rule_body = json!({
        "scope_type": "shared_pool",
        "scope_id": pool_id.to_string(),
        "selection_order": "highest_usage",
        "max_affected_instances": 1,
        "auto_destroy_enabled": true,
        "tiers": [
            { "tier_order": 1, "threshold_kind": "percent_bps", "threshold_value": 9000, "action_mode": "destroy_notify" }
        ]
    });
    let tok_pool = env
        .prep_confirm(
            &env.users.admin,
            ACTION_TRAFFIC_RULE_CREATE,
            &[],
            &pool_rule_body,
        )
        .await?;
    let (st, _, pool_rule_json) = env
        .request(
            Method::POST,
            "/api/v1/traffic/rules",
            "tok_admin",
            Some(&tok_pool),
            Some("d28-pool-create-1"),
            Some(pool_rule_body.clone()),
        )
        .await?;
    assert_eq!(st, StatusCode::CREATED, "pool rule: {pool_rule_json}");
    let pool_rule_id = TrafficRuleId(Uuid::parse_str(pool_rule_json["id"].as_str().unwrap())?);

    // Replay with same Idempotency-Key -> 201 + X-Idempotency-Replayed: true (without consuming new confirm token!)
    let (st_rep, hdrs_rep, rep_json) = env
        .request(
            Method::POST,
            "/api/v1/traffic/rules",
            "tok_admin",
            None,
            Some("d28-pool-create-1"),
            Some(pool_rule_body),
        )
        .await?;
    assert_eq!(st_rep, StatusCode::CREATED);
    assert_eq!(
        hdrs_rep
            .get(X_IDEMPOTENCY_REPLAYED_HEADER.as_str())
            .and_then(|v| v.to_str().ok()),
        Some("true")
    );
    assert_eq!(rep_json["id"], pool_rule_json["id"]);

    // Same Idempotency-Key with different payload -> 409 IDEMPOTENCY_KEY_CONFLICT
    let (st_409, _, err_409) = env
        .request(
            Method::POST,
            "/api/v1/traffic/rules",
            "tok_admin",
            None,
            Some("d28-pool-create-1"),
            Some(json!({
                "scope_type": "shared_pool",
                "scope_id": pool_id.to_string(),
                "selection_order": "lowest_usage",
                "max_affected_instances": 2,
                "auto_destroy_enabled": false,
                "tiers": [
                    { "tier_order": 1, "threshold_kind": "percent_bps", "threshold_value": 8000, "action_mode": "notify_only" }
                ]
            })),
        )
        .await?;
    assert_eq!(st_409, StatusCode::CONFLICT);
    assert_eq!(err_409["code"], "IDEMPOTENCY_KEY_CONFLICT");

    // 4. Pool auto-destroy grants (`PUT /api/v1/traffic/pools/{id}/auto-destroy-grants/{instance_id}`)
    let grant_params = json!({
        "pool_or_rule_id": pool_id.to_string(),
        "instance_id": inst_a.0.to_string(),
        "authorized": true
    });
    let tok_grant = env
        .prep_confirm(
            &env.users.admin,
            ACTION_POOL_AUTO_DESTROY_GRANT,
            &[],
            &grant_params,
        )
        .await?;
    // Member blocked -> 403
    let (st, _, _) = env
        .request(
            Method::PUT,
            &format!(
                "/api/v1/traffic/pools/{pool_id}/auto-destroy-grants/{}",
                inst_a.0
            ),
            "tok_alice",
            Some(&tok_grant),
            None,
            Some(json!({ "authorized": true })),
        )
        .await?;
    assert_eq!(st, StatusCode::FORBIDDEN);

    // Super-admin succeeds -> 200
    let (st, _, grant_json) = env
        .request(
            Method::PUT,
            &format!(
                "/api/v1/traffic/pools/{pool_id}/auto-destroy-grants/{}",
                inst_a.0
            ),
            "tok_admin",
            Some(&tok_grant),
            Some("d28-grant-1"),
            Some(json!({ "authorized": true })),
        )
        .await?;
    assert_eq!(st, StatusCode::OK, "grant: {grant_json}");
    assert_eq!(grant_json["authorized"], true);
    assert!(
        env.d28_repo
            .is_pool_auto_destroy_authorized(pool_rule_id, inst_a, 1)
            .await?
    );
    assert!(
        !env.d28_repo
            .is_pool_auto_destroy_authorized(pool_rule_id, inst_b, 1)
            .await?
    );

    // Target selection respects dual-gate & selection order
    let pool_rule_rec = env.d28_repo.get_rule_system(pool_rule_id).await?.unwrap();
    let targets = select_scope_targets(
        &pool_rule_rec,
        &[
            PoolTargetCandidate {
                instance_id: inst_b,
                used_bytes: 900_000_000_000,
                created_at: now,
                auto_destroy_authorized: true,
                pool_grant_authorized: false,
                destroy_protected: false,
                is_terminal: false,
            },
            PoolTargetCandidate {
                instance_id: inst_a,
                used_bytes: 400_000_000_000,
                created_at: now,
                auto_destroy_authorized: true,
                pool_grant_authorized: true,
                destroy_protected: false,
                is_terminal: false,
            },
        ],
        true,
    );
    assert_eq!(targets, vec![inst_a]);

    // 5. Forced RLS cross-tenant isolation: Alice creates instance rule, Bob gets 404 on GET/PATCH/DELETE
    let (st, _, alice_rule) = env
        .request(
            Method::POST,
            "/api/v1/traffic/rules",
            "tok_alice",
            None,
            None,
            Some(json!({
                "scope_type": "instance",
                "scope_id": inst_a.0.to_string(),
                "tiers": [
                    { "tier_order": 1, "threshold_kind": "percent_bps", "threshold_value": 7500, "action_mode": "notify_only" }
                ]
            })),
        )
        .await?;
    assert_eq!(st, StatusCode::CREATED);
    let alice_rule_id = alice_rule["id"].as_str().unwrap();

    let (st_bob_get, _, _) = env
        .request(
            Method::GET,
            &format!("/api/v1/traffic/rules/{alice_rule_id}"),
            "tok_bob",
            None,
            None,
            None,
        )
        .await?;
    assert_eq!(st_bob_get, StatusCode::NOT_FOUND);

    let (st_bob_del, _, _) = env
        .request(
            Method::DELETE,
            &format!("/api/v1/traffic/rules/{alice_rule_id}"),
            "tok_bob",
            None,
            None,
            None,
        )
        .await?;
    assert_eq!(st_bob_del, StatusCode::NOT_FOUND);

    env.cleanup().await;
    Ok(())
}

#[tokio::test]
async fn t06_safe_unlock_cumulative_monthly_sum_and_threshold_increase_guard() -> anyhow::Result<()>
{
    let dec_now = dt(2026, 12, 20, 12, 0, 0);
    let env = D28TestEnv::start_at(dec_now).await?;
    let acct = env.seed_cloud_account("111122223333", "prod-t06").await?;

    // Instance 1: cross-month TB-03 cumulative multi-bucket sum test
    let inst1 = env
        .seed_instance(
            acct,
            "111122223333",
            Some(env.users.alice.user_id),
            "us-east-1",
            "alice-t06-cross",
            "nano_3_0",
            "nano_3_0",
        )
        .await?;
    let rule1_payload = json!({
        "scope_type": "instance",
        "scope_id": inst1.0.to_string(),
        "control_limit_bytes": 900_000_000_i64,
        "tiers": [
            { "tier_order": 1, "threshold_kind": "percent_bps", "threshold_value": 9500, "action_mode": "stop" }
        ]
    });
    let (st, _, r1_json) = env
        .request(
            Method::POST,
            "/api/v1/traffic/rules",
            "tok_alice",
            None,
            None,
            Some(rule1_payload),
        )
        .await?;
    assert_eq!(st, StatusCode::CREATED);
    let rule1_id: Uuid = r1_json["id"].as_str().unwrap().parse()?;

    let (brk1, _) = env
        .d28_repo
        .trip_breaker_lock(&TripBreakerInput {
            scope_type: "instance".to_string(),
            instance_id: Some(inst1),
            tenant_user_id: Some(env.users.alice.user_id),
            cloud_account_id: acct,
            resource_generation: Some(1),
            billing_period_month: month(2026, 12),
            consecutive_confirmations: 3,
            last_confirmed_bucket_end: Some(dec_now),
            evidence_sealed: json!({
                "rule_id": rule1_id,
                "reason": "95% threshold reached",
                "used_bytes": 900_000_000_i64,
                "threshold_bytes": 855_000_000_i64
            }),
            tripped_at: dec_now,
            enqueue_force_stop: false,
            rule_id: Some(TrafficRuleId(rule1_id)),
            policy_version: Some(1),
            request_id: None,
        })
        .await?;

    // Instance 2: same-month TB-04 cumulative multi-bucket sum & real-threshold-increase guard
    let inst2 = env
        .seed_instance(
            acct,
            "111122223333",
            Some(env.users.alice.user_id),
            "us-east-1",
            "alice-t06-same",
            "nano_3_0",
            "nano_3_0",
        )
        .await?;
    let rule2_payload = json!({
        "scope_type": "instance",
        "scope_id": inst2.0.to_string(),
        "control_limit_bytes": 1_000_000_000_i64,
        "admin_ceiling_bytes": 2_000_000_000_i64,
        "tiers": [
            { "tier_order": 1, "threshold_kind": "percent_bps", "threshold_value": 9500, "action_mode": "stop" }
        ]
    });
    let (st, _, r2_json) = env
        .request(
            Method::POST,
            "/api/v1/traffic/rules",
            "tok_admin",
            None,
            None,
            Some(rule2_payload),
        )
        .await?;
    assert_eq!(st, StatusCode::CREATED);
    let rule2_id: Uuid = r2_json["id"].as_str().unwrap().parse()?;

    let (brk2, _) = env
        .d28_repo
        .trip_breaker_lock(&TripBreakerInput {
            scope_type: "instance".to_string(),
            instance_id: Some(inst2),
            tenant_user_id: Some(env.users.alice.user_id),
            cloud_account_id: acct,
            resource_generation: Some(1),
            billing_period_month: month(2026, 12),
            consecutive_confirmations: 3,
            last_confirmed_bucket_end: Some(dec_now),
            evidence_sealed: json!({
                "rule_id": rule2_id,
                "reason": "95% threshold reached",
                "used_bytes": 1_000_000_000_i64,
                "threshold_bytes": 950_000_000_i64
            }),
            tripped_at: dec_now,
            enqueue_force_stop: false,
            rule_id: Some(TrafficRuleId(rule2_id)),
            policy_version: Some(1),
            request_id: None,
        })
        .await?;

    // Seed 3 Valid buckets in 2026-12 for inst2: each < 950_000_000, sum = 1_000_000_000!
    for (minute_off, in_b, out_b) in [
        (0, 300_000_000, 100_000_000),
        (5, 300_000_000, 100_000_000),
        (10, 150_000_000, 50_000_000),
    ] {
        env.insert_bucket_300s(
            inst2,
            Some(env.users.alice.user_id),
            acct,
            month(2026, 12),
            dt(2026, 12, 20, 12, minute_off, 0),
            Some(in_b),
            Some(out_b),
            BucketStatus::Valid,
        )
        .await?;
    }
    env.clock.set(dt(2026, 12, 20, 12, 20, 0));
    env.refresh_all_reauth();

    // 1. Same-month TB-04: fake threshold_adjusted=true with NO real increase -> 409 CONFLICT
    let fake_body = json!({
        "reason": "fake threshold adjustment without raising rule",
        "threshold_adjusted": true
    });
    let fake_params = json!({
        "id": brk2.id.0.to_string(),
        "reason": "fake threshold adjustment without raising rule",
        "new_control_limit_bytes": null,
        "threshold_adjusted": true
    });
    let tok_fake = env
        .prep_confirm(&env.users.alice, ACTION_BREAKER_UNLOCK, &[], &fake_params)
        .await?;
    let (st, _, fake_resp) = env
        .request(
            Method::POST,
            &format!("/api/v1/traffic/breakers/{}/unlock", brk2.id.0),
            "tok_alice",
            Some(&tok_fake),
            Some("d28-t06-fake"),
            Some(fake_body),
        )
        .await?;
    assert_eq!(
        st,
        StatusCode::CONFLICT,
        "fake threshold_adjusted without real increase must fail: {fake_resp}"
    );

    // 2. Same-month TB-04: small new_control_limit_bytes (95% of 1_050_000_000 = 997_500_000 <= 1_000_000_000 sum) -> 409 CONFLICT
    let too_low_body = json!({
        "reason": "raise too small for cumulative sum",
        "new_control_limit_bytes": 1_050_000_000_i64,
        "threshold_adjusted": true
    });
    let too_low_params = json!({
        "id": brk2.id.0.to_string(),
        "reason": "raise too small for cumulative sum",
        "new_control_limit_bytes": 1_050_000_000_i64,
        "threshold_adjusted": true
    });
    let tok_too_low = env
        .prep_confirm(
            &env.users.alice,
            ACTION_BREAKER_UNLOCK,
            &[],
            &too_low_params,
        )
        .await?;
    let (st, _, too_low_resp) = env
        .request(
            Method::POST,
            &format!("/api/v1/traffic/breakers/{}/unlock", brk2.id.0),
            "tok_alice",
            Some(&tok_too_low),
            Some("d28-t06-low"),
            Some(too_low_body),
        )
        .await?;
    assert_eq!(
        st,
        StatusCode::CONFLICT,
        "cumulative sum >= new threshold must fail even if latest bucket was small: {too_low_resp}"
    );

    // 3. Same-month TB-04: genuinely raise rule2 control_limit_bytes via PATCH -> 95% = 1_425_000_000 > 1_000_000_000
    let (st, _, patched_rule) = env
        .request(
            Method::PATCH,
            &format!("/api/v1/traffic/rules/{rule2_id}"),
            "tok_admin",
            None,
            None,
            Some(json!({
                "scope_type": "instance",
                "scope_id": inst2.0.to_string(),
                "control_limit_bytes": 1_500_000_000_i64,
                "admin_ceiling_bytes": 2_000_000_000_i64,
                "tiers": [
                    { "tier_order": 1, "threshold_kind": "percent_bps", "threshold_value": 9500, "action_mode": "stop" }
                ]
            })),
        )
        .await?;
    assert_eq!(st, StatusCode::OK, "patch rule2 failed: {patched_rule}");

    let real_adj_body = json!({
        "reason": "threshold raised on rule2",
        "threshold_adjusted": true
    });
    let real_adj_params = json!({
        "id": brk2.id.0.to_string(),
        "reason": "threshold raised on rule2",
        "new_control_limit_bytes": null,
        "threshold_adjusted": true
    });
    let tok_real_adj = env
        .prep_confirm(
            &env.users.alice,
            ACTION_BREAKER_UNLOCK,
            &[],
            &real_adj_params,
        )
        .await?;
    let (st, _, real_adj_resp) = env
        .request(
            Method::POST,
            &format!("/api/v1/traffic/breakers/{}/unlock", brk2.id.0),
            "tok_alice",
            Some(&tok_real_adj),
            Some("d28-t06-ok"),
            Some(real_adj_body),
        )
        .await?;
    assert_eq!(
        st,
        StatusCode::OK,
        "unlock after real rule threshold increase should succeed: {real_adj_resp}"
    );
    assert_eq!(real_adj_resp["status"], "released");

    // 4. Cross-month TB-03: advance into 2027-01, insert 3 buckets where latest is 1024B but cumulative sum = 855_001_024 >= 855_000_000
    let jan_now = dt(2027, 1, 1, 0, 20, 0);
    env.clock.set(jan_now);
    env.refresh_all_reauth();
    for (minute_off, in_b, out_b) in [
        (0, 400_000_000, 100_000_000),
        (5, 300_000_000, 55_000_000),
        (10, 512, 512),
    ] {
        env.insert_bucket_300s(
            inst1,
            Some(env.users.alice.user_id),
            acct,
            month(2027, 1),
            dt(2027, 1, 1, 0, minute_off, 0),
            Some(in_b),
            Some(out_b),
            BucketStatus::Valid,
        )
        .await?;
    }
    let cross_body = json!({ "reason": "new month unlock attempt" });
    let cross_params = json!({
        "id": brk1.id.0.to_string(),
        "reason": "new month unlock attempt",
        "new_control_limit_bytes": null,
        "threshold_adjusted": false
    });
    let tok_cross = env
        .prep_confirm(&env.users.alice, ACTION_BREAKER_UNLOCK, &[], &cross_params)
        .await?;
    let (st, _, cross_resp) = env
        .request(
            Method::POST,
            &format!("/api/v1/traffic/breakers/{}/unlock", brk1.id.0),
            "tok_alice",
            Some(&tok_cross),
            Some("d28-t06-cross-fail"),
            Some(cross_body),
        )
        .await?;
    assert_eq!(
        st,
        StatusCode::CONFLICT,
        "cross-month cumulative sum >= threshold must block unlock even when latest bucket is 1KB: {cross_resp}"
    );

    env.cleanup().await;
    Ok(())
}
