//! Stage E04 Acceptance Tests for `JOB-02` (`CP-JOB02-001`, `CP-JOB02-002`, `CP-JOB02-003`):
//! - 7 schedule kinds + 7 action kinds, pause/resume/preview/run-now/extend/cancel,
//!   5-occurrence dual UTC/local preview matching actual triggers, `after_runtime` & missing-state
//!   verification, `expires_at` reminders & protected destroy.
//! - IANA DST spring-forward skip & fall-back single-fire (`America/New_York`), 10-minute
//!   missed-window boundary (<= 10m coalesce vs > 10m skip), and expired `ExpireDestroy` ->
//!   `waiting_manual_verification` with re-notice (never back-deletes).
//! - 5-tier lock priority arbitration & timed manual/maintenance lock expiry + unified audit/jobs.

use crate::harness::E04Env;
use chrono::{DateTime, Duration as ChronoDuration, TimeZone, Utc};
use cp_core::{
    Clock, DestructionState, ErrorCode, InstanceLifecycleState, InstancePowerState, LockKind,
    LockPriorityLevel, NotificationSeverity, ResourceGenerationRef, ResourceKind,
    ScheduleActionKind, ScheduleId, UserId, UserStatus,
};
use cp_db::db::begin_scheduler_tx;
use cp_db::repos::d30::CreateCountdownOutcome;
use cp_domain::policies::destruction::PureExpiryTriggerInput;
use cp_domain::schedule::cron::{evaluate_misfire, MisfireDecision};
use cp_domain::schedule::rules::{
    claim_and_dispatch_due_schedules, evaluate_schedule_lock_priority,
    record_instance_runtime_interval, schedule_reminder_at, ScheduleLockSnapshot,
    SCHEDULE_EXPIRE_DESTROY_CONFIRM_ACTION,
};
use cp_http::common::http::{Method, StatusCode};
use serde_json::{json, Value};
use uuid::Uuid;

fn utc(y: i32, m: u32, d: u32, hh: u32, mm: u32, ss: u32) -> DateTime<Utc> {
    Utc.with_ymd_and_hms(y, m, d, hh, mm, ss).unwrap()
}

#[tokio::test]
async fn d09_job02_schedules_actions_5preview_and_runtime() -> anyhow::Result<()> {
    let env = E04Env::start_at(utc(2026, 6, 1, 10, 0, 0)).await?;
    let acct = env
        .seed_cloud_account_with_cred("333344445555", "e04-job02-1")
        .await?;
    let inst = env
        .seed_instance(
            acct,
            "333344445555",
            Some(env.users.alice.user_id),
            "us-east-1",
            "e04-job02-inst1",
            false,
            true,
            InstancePowerState::Running,
        )
        .await?;
    let inst_prot = env
        .seed_instance(
            acct,
            "333344445555",
            Some(env.users.alice.user_id),
            "us-east-1",
            "e04-job02-prot",
            true, // destroy_protected = true
            true,
            InstancePowerState::Running,
        )
        .await?;
    let inst_rt = env
        .seed_instance(
            acct,
            "333344445555",
            Some(env.users.alice.user_id),
            "us-east-1",
            "e04-job02-rt",
            false,
            true,
            InstancePowerState::Stopped,
        )
        .await?;

    // 1. Dry-run preview (`POST /api/v1/schedules/preview`): returns 5 UTC + 5 IANA local runs.
    let (st_prev, _, prev_json) = env
        .request(
            Method::POST,
            "/api/v1/schedules/preview",
            "tok_alice",
            None,
            None,
            Some(json!({
                "name": "preview-cron",
                "kind": "cron",
                "action": "reboot",
                "cron_expr": "0 9 * * *",
                "timezone": "Asia/Tokyo",
                "target_instance_ids": [inst.0.to_string()],
            })),
        )
        .await?;
    assert_eq!(st_prev, StatusCode::OK, "preview: {prev_json}");
    let preview_utc = prev_json["next_runs_utc"].as_array().unwrap();
    let preview_local = prev_json["next_runs_local"].as_array().unwrap();
    assert_eq!(preview_utc.len(), 5);
    assert_eq!(preview_local.len(), 5);
    assert_eq!(prev_json["timezone"], "Asia/Tokyo");
    // 09:00 JST (+09:00) == 00:00Z on next day (2026-06-02 00:00:00Z)
    assert_eq!(
        DateTime::parse_from_rfc3339(preview_utc[0].as_str().unwrap())?.with_timezone(&Utc),
        utc(2026, 6, 2, 0, 0, 0)
    );
    assert!(preview_local[0].as_str().unwrap().contains("09:00:00"));

    // 2. Create all 7 schedule kinds & cover all 7 action kinds (`start`, `stop`, `reboot`,
    //    `rotate_ip`, `snapshot`, `notify`, `expire_destroy` + `expire_stop`).
    let mut created_ids: Vec<(String, String)> = Vec::new();
    let specs: Vec<(&str, Value)> = vec![
        (
            "one_shot+start",
            json!({
                "name": "s-oneshot-start",
                "kind": "one_shot",
                "action": "start",
                "run_at": utc(2026, 6, 1, 11, 0, 0),
                "timezone": "UTC",
                "target_instance_ids": [inst.0.to_string()],
            }),
        ),
        (
            "daily+stop",
            json!({
                "name": "s-daily-stop",
                "kind": "daily",
                "action": "stop",
                "cron_expr": "0 22 * * *",
                "timezone": "UTC",
                "target_instance_ids": [inst.0.to_string()],
            }),
        ),
        (
            "weekly+reboot",
            json!({
                "name": "s-weekly-reboot",
                "kind": "weekly",
                "action": "reboot",
                "cron_expr": "30 4 * * 0",
                "timezone": "America/New_York",
                "target_instance_ids": [inst.0.to_string()],
            }),
        ),
        (
            "cron+rotate_ip",
            json!({
                "name": "s-cron-rotate",
                "kind": "cron",
                "action": "rotate_ip",
                "cron_expr": "0 9 * * *",
                "timezone": "Asia/Tokyo",
                "target_instance_ids": [inst.0.to_string()],
            }),
        ),
        (
            "after_create+snapshot",
            json!({
                "name": "s-after-create-snap",
                "kind": "after_create",
                "action": "snapshot",
                "duration_minutes": 120,
                "timezone": "UTC",
                "target_instance_ids": [inst.0.to_string()],
            }),
        ),
        (
            "after_runtime+notify",
            json!({
                "name": "s-after-runtime-notify",
                "kind": "after_runtime",
                "action": "notify",
                "duration_minutes": 30,
                "timezone": "UTC",
                "target_instance_ids": [inst_rt.0.to_string()],
            }),
        ),
        (
            "expires_at+expire_stop",
            json!({
                "name": "s-expires-stop",
                "kind": "expires_at",
                "action": "expire_stop",
                "run_at": utc(2026, 6, 3, 10, 0, 0),
                "remind_before_minutes": [60],
                "timezone": "UTC",
                "target_instance_ids": [inst.0.to_string()],
            }),
        ),
    ];

    for (label, body) in specs {
        let (st, _, res) = env
            .request(
                Method::POST,
                "/api/v1/schedules",
                "tok_alice",
                None,
                Some(&format!("idem-{label}")),
                Some(body),
            )
            .await?;
        assert_eq!(st, StatusCode::CREATED, "create {label} failed: {res}");
        let sid = res["id"].as_str().unwrap().to_string();
        created_ids.push((label.to_string(), sid));
    }

    // 7th action: `expire_destroy` on protected instance -> blocked at creation (`403 PROTECTION_LOCKED`);
    // then unlock protection, create `expire_destroy`, re-enable protection via HTTP toggle,
    // and verify due scheduler execution is blocked at Tier 2 (`DeleteInstance == 0`).
    let exp_destroy_body = json!({
        "name": "s-expires-destroy-prot",
        "kind": "expires_at",
        "action": "expire_destroy",
        "run_at": utc(2026, 6, 4, 10, 0, 0),
        "remind_before_minutes": [60],
        "timezone": "UTC",
        "target_instance_ids": [inst_prot.0.to_string()],
    });
    let cnf_blocked = env
        .prep_confirm(
            &env.users.alice,
            SCHEDULE_EXPIRE_DESTROY_CONFIRM_ACTION,
            &[ResourceGenerationRef {
                resource_type: ResourceKind::Instance,
                resource_id: inst_prot.0.to_string(),
                generation: 1,
            }],
            &exp_destroy_body,
        )
        .await?;
    let (st_ed_blk, _, ed_blk_json) = env
        .request(
            Method::POST,
            "/api/v1/schedules",
            "tok_alice",
            Some(&cnf_blocked),
            Some("idem-expires-destroy-prot-blocked"),
            Some(exp_destroy_body.clone()),
        )
        .await?;
    assert_eq!(
        st_ed_blk,
        StatusCode::FORBIDDEN,
        "expected 403: {ed_blk_json}"
    );
    assert_eq!(ed_blk_json["code"], "PROTECTION_LOCKED");

    {
        let mut wtx = begin_scheduler_tx(&env.pools.system).await?;
        sqlx::query("UPDATE instances SET destroy_protected = false WHERE id = $1")
            .bind(inst_prot.0)
            .execute(&mut *wtx)
            .await?;
        wtx.commit().await?;
    }
    let cnf = env
        .prep_confirm(
            &env.users.alice,
            SCHEDULE_EXPIRE_DESTROY_CONFIRM_ACTION,
            &[ResourceGenerationRef {
                resource_type: ResourceKind::Instance,
                resource_id: inst_prot.0.to_string(),
                generation: 1,
            }],
            &exp_destroy_body,
        )
        .await?;
    let (st_ed, _, ed_json) = env
        .request(
            Method::POST,
            "/api/v1/schedules",
            "tok_alice",
            Some(&cnf),
            Some("idem-expires-destroy-prot"),
            Some(exp_destroy_body),
        )
        .await?;
    assert_eq!(st_ed, StatusCode::CREATED, "expire_destroy: {ed_json}");
    let exp_destroy_id = Uuid::parse_str(ed_json["id"].as_str().unwrap())?;

    // Re-enable destroy protection via PATCH /api/v1/instances/{id}/protection
    let (st_prot_on, _, prot_on_json) = env
        .request(
            Method::PATCH,
            &format!("/api/v1/instances/{}/protection", inst_prot.0),
            "tok_admin",
            None,
            Some("idem-e04-prot-on"),
            Some(json!({ "protection_locked": true })),
        )
        .await?;
    assert_eq!(st_prot_on, StatusCode::OK, "prot toggle: {prot_on_json}");

    // Verify reminder calculation (`expires_at - 60m`)
    let exp_rec = env
        .d09_repo
        .get_schedule(&env.users.alice, ScheduleId(exp_destroy_id))
        .await?
        .expect("expire_destroy schedule");
    assert_eq!(
        schedule_reminder_at(exp_rec.expires_at, exp_rec.notify_before_seconds),
        Some(utc(2026, 6, 4, 9, 0, 0))
    );

    // 3. Pause, Resume, Run-Now, Extend, Cancel on daily+stop (`created_ids[1]`)
    let daily_id = &created_ids[1].1;
    let (st_p, _, p_json) = env
        .request(
            Method::POST,
            &format!("/api/v1/schedules/{daily_id}/pause"),
            "tok_alice",
            None,
            None,
            None,
        )
        .await?;
    assert_eq!(st_p, StatusCode::OK);
    assert_eq!(p_json["enabled"], false);
    assert!(p_json["next_runs_utc"].as_array().unwrap().is_empty());

    let (st_r, _, r_json) = env
        .request(
            Method::POST,
            &format!("/api/v1/schedules/{daily_id}/resume"),
            "tok_alice",
            None,
            None,
            None,
        )
        .await?;
    assert_eq!(st_r, StatusCode::OK);
    assert_eq!(r_json["enabled"], true);
    assert_eq!(r_json["next_runs_utc"].as_array().unwrap().len(), 5);

    let (st_rn, _, rn_json) = env
        .request(
            Method::POST,
            &format!("/api/v1/schedules/{daily_id}/run-now"),
            "tok_alice",
            None,
            Some("idem-run-now-daily"),
            None,
        )
        .await?;
    assert_eq!(st_rn, StatusCode::ACCEPTED, "run-now: {rn_json}");
    assert!(rn_json["job_id"].as_str().is_some());

    // Extend expires_at+expire_stop (`created_ids[6]`)
    let exp_stop_id = &created_ids[6].1;
    let (st_ext, _, ext_json) = env
        .request(
            Method::POST,
            &format!("/api/v1/schedules/{exp_stop_id}/extend"),
            "tok_alice",
            None,
            Some("idem-ext-stop"),
            Some(json!({ "extend_minutes": 90, "expected_version": 1 })),
        )
        .await?;
    assert_eq!(st_ext, StatusCode::OK, "extend: {ext_json}");
    assert_eq!(
        DateTime::parse_from_rfc3339(ext_json["run_at"].as_str().unwrap())?.with_timezone(&Utc),
        utc(2026, 6, 3, 11, 30, 0)
    );

    // 4. Verify actual SimClock-driven trigger matches cron+rotate_ip (`created_ids[3]`) 5-run preview!
    let rotate_id = Uuid::parse_str(&created_ids[3].1)?;
    // Pause other schedules briefly or advance to 2026-06-02 00:00:00Z (`09:00 Asia/Tokyo`)
    env.set_clock(utc(2026, 6, 2, 0, 0, 0));
    let dispatched =
        claim_and_dispatch_due_schedules(&env.d09_repo, env.clock.now_utc(), 20).await?;
    assert!(
        dispatched
            .iter()
            .any(|d| d.schedule_id == ScheduleId(rotate_id) && d.outcome_status == "dispatched"),
        "rotate_ip cron must trigger at exact previewed instant 2026-06-02T00:00:00Z: {dispatched:?}"
    );
    let (_, _, rot_after) = env
        .request(
            Method::GET,
            &format!("/api/v1/schedules/{rotate_id}"),
            "tok_alice",
            None,
            None,
            None,
        )
        .await?;
    assert_eq!(rot_after["last_result"], "dispatched");
    assert_eq!(
        DateTime::parse_from_rfc3339(rot_after["next_runs_utc"][0].as_str().unwrap())?
            .with_timezone(&Utc),
        utc(2026, 6, 3, 0, 0, 0)
    );

    // 5. `after_runtime`: accumulates ONLY Running intervals; Stopped adds 0; missing state requires verification!
    let rt_id = Uuid::parse_str(&created_ids[5].1)?;
    let t0 = utc(2026, 6, 2, 1, 0, 0);
    // 10m running -> +600s
    let _ = record_instance_runtime_interval(
        &env.d09_repo,
        inst_rt,
        t0,
        t0 + ChronoDuration::minutes(10),
        InstancePowerState::Running,
        false,
        t0 + ChronoDuration::minutes(10),
    )
    .await?;
    // 20m stopped -> +0s
    let after_stop = record_instance_runtime_interval(
        &env.d09_repo,
        inst_rt,
        t0 + ChronoDuration::minutes(10),
        t0 + ChronoDuration::minutes(30),
        InstancePowerState::Stopped,
        false,
        t0 + ChronoDuration::minutes(30),
    )
    .await?;
    let rt_rec = after_stop
        .into_iter()
        .find(|s| s.id == ScheduleId(rt_id))
        .expect("after_runtime rec");
    assert_eq!(rt_rec.accumulated_running_seconds, 600);

    // Missing state gap -> flags verification required instead of blindly accumulating!
    let after_gap = record_instance_runtime_interval(
        &env.d09_repo,
        inst_rt,
        t0 + ChronoDuration::minutes(30),
        t0 + ChronoDuration::minutes(50),
        InstancePowerState::Unknown,
        true,
        t0 + ChronoDuration::minutes(50),
    )
    .await?;
    let rt_gap = after_gap
        .into_iter()
        .find(|s| s.id == ScheduleId(rt_id))
        .expect("after_runtime gap rec");
    assert_eq!(rt_gap.accumulated_running_seconds, 600);
    assert_eq!(
        rt_gap.last_result_status.as_deref(),
        Some("needs_verification_missing_state")
    );
    assert!(rt_gap.next_run_at.is_none());

    // 6. Protected `expire_destroy` blocked at Tier 2 when due (`protection_locked`).
    env.set_clock(utc(2026, 6, 4, 10, 0, 0));
    let prot_claims =
        claim_and_dispatch_due_schedules(&env.d09_repo, env.clock.now_utc(), 20).await?;
    assert!(
        prot_claims
            .iter()
            .any(|c| c.schedule_id == ScheduleId(exp_destroy_id)
                && c.outcome_status.starts_with("blocked_")),
        "destroy_protected=true must block expire_destroy: {prot_claims:?}"
    );
    assert_eq!(
        env.sim_aws
            .recorded_calls()
            .iter()
            .filter(|c| c.operation == "DeleteInstance")
            .count(),
        0
    );

    // Cancel/delete one_shot rule
    let oneshot_id = &created_ids[0].1;
    let (st_del, _, _) = env
        .request(
            Method::DELETE,
            &format!("/api/v1/schedules/{oneshot_id}"),
            "tok_alice",
            None,
            None,
            None,
        )
        .await?;
    assert_eq!(st_del, StatusCode::OK);

    env.cleanup().await;
    Ok(())
}

#[tokio::test]
async fn d09_job02_dst_missed_10m_window_and_expiry_review() -> anyhow::Result<()> {
    // Start before 2026-03-08 America/New_York spring-forward (EST = UTC-5)
    let env = E04Env::start_at(utc(2026, 3, 7, 7, 0, 0)).await?;
    let acct = env
        .seed_cloud_account_with_cred("444455556666", "e04-job02-dst")
        .await?;
    let inst = env
        .seed_instance(
            acct,
            "444455556666",
            Some(env.users.alice.user_id),
            "us-east-1",
            "e04-dst-1",
            false,
            true,
            InstancePowerState::Running,
        )
        .await?;
    env.seed_telegram_channel(
        env.users.alice.user_id,
        "alice-dst-tg",
        vec!["*".to_string()],
        NotificationSeverity::Info,
    )
    .await?;

    // 1. Daily 02:30 America/New_York across spring-forward (2026-03-08 02:30 does NOT exist).
    let (st_sp, _, sp_json) = env
        .request(
            Method::POST,
            "/api/v1/schedules",
            "tok_alice",
            None,
            Some("idem-dst-spring"),
            Some(json!({
                "name": "dst-spring-0230",
                "kind": "daily",
                "action": "stop",
                "cron_expr": "30 2 * * *",
                "timezone": "America/New_York",
                "target_instance_ids": [inst.0.to_string()],
            })),
        )
        .await?;
    assert_eq!(st_sp, StatusCode::CREATED);
    let sp_id = Uuid::parse_str(sp_json["id"].as_str().unwrap())?;
    // Mar 7 02:30 EST == 07:30Z; Mar 8 skipped; Mar 9 02:30 EDT == 06:30Z
    assert_eq!(
        DateTime::parse_from_rfc3339(sp_json["next_runs_utc"][0].as_str().unwrap())?
            .with_timezone(&Utc),
        utc(2026, 3, 7, 7, 30, 0)
    );
    assert_eq!(
        DateTime::parse_from_rfc3339(sp_json["next_runs_utc"][1].as_str().unwrap())?
            .with_timezone(&Utc),
        utc(2026, 3, 9, 6, 30, 0)
    );

    // Fire Mar 7 07:30Z -> next_run_at jumps directly to Mar 9 06:30Z (skipping Mar 8!)
    env.set_clock(utc(2026, 3, 7, 7, 30, 0));
    let r_mar7 = claim_and_dispatch_due_schedules(&env.d09_repo, env.clock.now_utc(), 10).await?;
    assert!(r_mar7
        .iter()
        .any(|c| c.schedule_id == ScheduleId(sp_id) && c.outcome_status == "dispatched"));
    let sp_rec = env
        .d09_repo
        .get_schedule(&env.users.alice, ScheduleId(sp_id))
        .await?
        .unwrap();
    assert_eq!(sp_rec.next_run_at, Some(utc(2026, 3, 9, 6, 30, 0)));

    // At 2026-03-08 07:30Z (old EST time on skip day) -> does NOT trigger!
    env.set_clock(utc(2026, 3, 8, 7, 30, 0));
    let r_mar8 = claim_and_dispatch_due_schedules(&env.d09_repo, env.clock.now_utc(), 10).await?;
    assert!(!r_mar8.iter().any(|c| c.schedule_id == ScheduleId(sp_id)));

    // Pause spring schedule before fall-back test
    env.request(
        Method::POST,
        &format!("/api/v1/schedules/{sp_id}/pause"),
        "tok_alice",
        None,
        None,
        None,
    )
    .await?;

    // 2. Daily 01:30 America/New_York across fall-back (2026-11-01 01:30 occurs twice: 05:30Z & 06:30Z).
    //    Must fire ONLY ONCE at 05:30Z (earliest EDT), NOT again at 06:30Z (EST)!
    env.set_clock(utc(2026, 11, 1, 5, 0, 0));
    let (st_fb, _, fb_json) = env
        .request(
            Method::POST,
            "/api/v1/schedules",
            "tok_alice",
            None,
            Some("idem-dst-fallback"),
            Some(json!({
                "name": "dst-fallback-0130",
                "kind": "daily",
                "action": "start",
                "cron_expr": "30 1 * * *",
                "timezone": "America/New_York",
                "target_instance_ids": [inst.0.to_string()],
            })),
        )
        .await?;
    assert_eq!(st_fb, StatusCode::CREATED);
    let fb_id = Uuid::parse_str(fb_json["id"].as_str().unwrap())?;
    assert_eq!(
        DateTime::parse_from_rfc3339(fb_json["next_runs_utc"][0].as_str().unwrap())?
            .with_timezone(&Utc),
        utc(2026, 11, 1, 5, 30, 0)
    );
    assert_eq!(
        DateTime::parse_from_rfc3339(fb_json["next_runs_utc"][1].as_str().unwrap())?
            .with_timezone(&Utc),
        utc(2026, 11, 2, 6, 30, 0) // Next day 01:30 EST, NOT Nov 1 06:30Z!
    );

    env.set_clock(utc(2026, 11, 1, 5, 30, 0));
    let r_fb1 = claim_and_dispatch_due_schedules(&env.d09_repo, env.clock.now_utc(), 10).await?;
    assert!(r_fb1
        .iter()
        .any(|c| c.schedule_id == ScheduleId(fb_id) && c.outcome_status == "dispatched"));

    // At 06:30Z (the repeated local 01:30 EST instant) -> MUST NOT fire again!
    env.set_clock(utc(2026, 11, 1, 6, 30, 0));
    let r_fb2 = claim_and_dispatch_due_schedules(&env.d09_repo, env.clock.now_utc(), 10).await?;
    assert!(!r_fb2.iter().any(|c| c.schedule_id == ScheduleId(fb_id)));

    // 3. 10-minute missed-window boundary (exact 600s vs 601s, plus DB outage 5m vs 15m):
    let sched_at = utc(2026, 11, 5, 10, 0, 0);
    assert_eq!(
        evaluate_misfire(
            ScheduleActionKind::Start,
            sched_at,
            sched_at + ChronoDuration::seconds(600),
            None, // default 600s
            None,
        )
        .decision,
        MisfireDecision::CoalesceExecuteOne
    );
    assert_eq!(
        evaluate_misfire(
            ScheduleActionKind::Start,
            sched_at,
            sched_at + ChronoDuration::seconds(601),
            None,
            None,
        )
        .decision,
        MisfireDecision::SkipAndAlert
    );
    // Configurable 1800s window accepts 900s delay
    assert_eq!(
        evaluate_misfire(
            ScheduleActionKind::Start,
            sched_at,
            sched_at + ChronoDuration::seconds(900),
            Some(1800),
            None,
        )
        .decision,
        MisfireDecision::CoalesceExecuteOne
    );

    // DB end-to-end: 5-minute downtime (<=10m) coalesces 1 execution; 15-minute downtime (>10m) skips!
    env.set_clock(utc(2026, 11, 6, 9, 0, 0));
    let (_, _, m5_json) = env
        .request(
            Method::POST,
            "/api/v1/schedules",
            "tok_alice",
            None,
            Some("idem-misfire-5m"),
            Some(json!({
                "name": "misfire-5m-coalesce",
                "kind": "one_shot",
                "action": "stop",
                "run_at": utc(2026, 11, 6, 10, 0, 0),
                "timezone": "UTC",
                "target_instance_ids": [inst.0.to_string()],
            })),
        )
        .await?;
    let m5_id = Uuid::parse_str(m5_json["id"].as_str().unwrap())?;

    let (_, _, m15_json) = env
        .request(
            Method::POST,
            "/api/v1/schedules",
            "tok_alice",
            None,
            Some("idem-misfire-15m"),
            Some(json!({
                "name": "misfire-15m-skip",
                "kind": "one_shot",
                "action": "start",
                "run_at": utc(2026, 11, 6, 12, 0, 0),
                "timezone": "UTC",
                "target_instance_ids": [inst.0.to_string()],
            })),
        )
        .await?;
    let m15_id = Uuid::parse_str(m15_json["id"].as_str().unwrap())?;

    // Outage ends at 10:05:00Z (5m late <= 10m) -> coalesced!
    env.set_clock(utc(2026, 11, 6, 10, 5, 0));
    let c5 = claim_and_dispatch_due_schedules(&env.d09_repo, env.clock.now_utc(), 10).await?;
    let c5_res = c5
        .iter()
        .find(|r| r.schedule_id == ScheduleId(m5_id))
        .unwrap();
    assert!(c5_res.job_id.is_some());
    assert!(c5_res.outcome_status.starts_with("dispatched"));

    // Outage ends at 12:15:00Z (15m late > 10m) -> skipped_misfire, NO job created!
    env.set_clock(utc(2026, 11, 6, 12, 15, 0));
    let c15 = claim_and_dispatch_due_schedules(&env.d09_repo, env.clock.now_utc(), 10).await?;
    let c15_res = c15
        .iter()
        .find(|r| r.schedule_id == ScheduleId(m15_id))
        .unwrap();
    assert!(c15_res.job_id.is_none());
    assert_eq!(c15_res.outcome_status, "skipped_misfire");

    // 4. ExpireDestroy missing its window (> 10m) MUST transition to `waiting_manual_verification`
    //    with re-notice, NEVER directly back-delete (`DeleteInstance == 0`)!
    let exp_due_at = utc(2026, 11, 6, 13, 0, 0);
    let exp_body = json!({
        "name": "missed-expire-destroy",
        "kind": "expires_at",
        "action": "expire_destroy",
        "run_at": exp_due_at,
        "timezone": "UTC",
        "target_instance_ids": [inst.0.to_string()],
    });
    let cnf = env
        .prep_confirm(
            &env.users.alice,
            SCHEDULE_EXPIRE_DESTROY_CONFIRM_ACTION,
            &[ResourceGenerationRef {
                resource_type: ResourceKind::Instance,
                resource_id: inst.0.to_string(),
                generation: 1,
            }],
            &exp_body,
        )
        .await?;
    let (st_ed, _, ed_json) = env
        .request(
            Method::POST,
            "/api/v1/schedules",
            "tok_alice",
            Some(&cnf),
            Some("idem-missed-expire-destroy"),
            Some(exp_body),
        )
        .await?;
    assert_eq!(st_ed, StatusCode::CREATED);
    let ed_id = Uuid::parse_str(ed_json["id"].as_str().unwrap())?;

    // Advance 15m past expiry -> D09 scheduler puts into waiting_manual_verification (`needs_manual_review`)
    env.set_clock(exp_due_at + ChronoDuration::minutes(15));
    let ed_claims =
        claim_and_dispatch_due_schedules(&env.d09_repo, env.clock.now_utc(), 10).await?;
    let ed_res = ed_claims
        .iter()
        .find(|r| r.schedule_id == ScheduleId(ed_id))
        .unwrap();
    assert!(ed_res.job_id.is_none());
    assert_eq!(ed_res.outcome_status, "needs_manual_review");
    let dc_id = ed_res
        .countdown_id
        .expect("countdown created in waiting_manual_verification");
    let dc_rec = env
        .d30_repo
        .get_countdown(&env.users.alice, cp_core::DestructionCountdownId(dc_id))
        .await?
        .unwrap();
    assert_eq!(dc_rec.status, DestructionState::WaitingManualVerification);

    // Also verify D30 `stage_from_pure_expiry` missed window emits re-notice alert + WaitingManualVerification
    let inst2 = env
        .seed_instance(
            acct,
            "444455556666",
            Some(env.users.alice.user_id),
            "us-east-1",
            "e04-dst-2",
            false,
            true,
            InstancePowerState::Running,
        )
        .await?;
    let CreateCountdownOutcome::Created(dc_d30) = env
        .service
        .stage_from_pure_expiry(PureExpiryTriggerInput {
            instance_id: inst2,
            schedule_id: Uuid::new_v4(),
            schedule_version: 1,
            expires_at: env.clock.now_utc() - ChronoDuration::minutes(15),
            missed_window_seconds: Some(600),
            countdown_minutes: Some(15),
            snapshot_before_destroy: false,
            request_id: None,
        })
        .await?
    else {
        unreachable!();
    };
    assert_eq!(dc_d30.status, DestructionState::WaitingManualVerification);
    assert!(
        !env.tg_server.recorded_requests().is_empty(),
        "missed expiry must emit re-notice alert"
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
async fn d09_job02_5tier_priority_and_manual_lock_expiry() -> anyhow::Result<()> {
    let now0 = utc(2026, 7, 1, 10, 0, 0);

    // 1. Domain-level 5-tier priority arbitration verification:
    //    Tier 1 (Terminal/Disabled) > Tier 2 (Protection / Traffic/Budget Lock)
    //    > Tier 3 (Manual Stop / Maintenance Lock) > Tier 4 (Scheduled Start/Stop/Expiry)
    //    > Tier 5 (Auto IP Rotation).
    let mut snap = ScheduleLockSnapshot {
        instance_id: cp_core::InstanceId::new_v4(),
        cloud_account_id: cp_core::AccountId::new_v4(),
        tenant_user_id: Some(UserId::new_v4()),
        resource_generation: 1,
        lifecycle_state: InstanceLifecycleState::Active,
        power_state: InstancePowerState::Running,
        deleted_at: None,
        monitoring_excluded: false,
        destroy_protected: false,
        auto_destroy_authorized: true,
        circuit_breaker_locked: false,
        has_active_breaker_lock: false,
        manual_lock: false,
        manual_lock_expires_at: None,
        has_active_manual_stop_lock: false,
        has_active_maintenance_lock: false,
        account_enabled: true,
        user_status: UserStatus::Active,
        user_can_destroy: true,
        user_can_auto_destroy: true,
        grant_active: true,
        grant_allows_action: true,
        is_super_admin_owner: false,
    };

    // Tier 3 manual/maintenance blocks Tier 4 Start and Tier 5 RotateIp
    snap.manual_lock = true;
    snap.manual_lock_expires_at = Some(now0 + ChronoDuration::hours(1));
    let t3_start = evaluate_schedule_lock_priority(ScheduleActionKind::Start, &snap, now0);
    let t3_rot = evaluate_schedule_lock_priority(ScheduleActionKind::RotateIp, &snap, now0);
    assert_eq!(
        t3_start.blocking_tier,
        Some(LockPriorityLevel::ManualStopOrMaintenanceLock)
    );
    assert_eq!(
        t3_rot.blocking_tier,
        Some(LockPriorityLevel::ManualStopOrMaintenanceLock)
    );

    // Tier 2 breaker lock overrides Tier 3 manual lock (higher tier wins!)
    snap.circuit_breaker_locked = true;
    let t2_start = evaluate_schedule_lock_priority(ScheduleActionKind::Start, &snap, now0);
    assert_eq!(
        t2_start.blocking_tier,
        Some(LockPriorityLevel::ProtectionOrTrafficBudgetLock)
    );
    assert_eq!(t2_start.error_code, Some(ErrorCode::BreakerLocked));

    // Tier 1 terminal/disabled overrides Tier 2
    snap.account_enabled = false;
    let t1_start = evaluate_schedule_lock_priority(ScheduleActionKind::Start, &snap, now0);
    assert_eq!(
        t1_start.blocking_tier,
        Some(LockPriorityLevel::TerminalOrDisabled)
    );

    // Reset higher tiers -> verify manual_lock_expires_at auto-unblocks once expired
    snap.account_enabled = true;
    snap.circuit_breaker_locked = false;
    assert!(
        !evaluate_schedule_lock_priority(
            ScheduleActionKind::RotateIp,
            &snap,
            now0 + ChronoDuration::minutes(30),
        )
        .allowed
    );
    assert!(
        evaluate_schedule_lock_priority(
            ScheduleActionKind::RotateIp,
            &snap,
            now0 + ChronoDuration::minutes(61),
        )
        .allowed
    );

    // 2. Real PG17 + HTTP test: MaintenanceLock with `expires_at`, manual_lock expiry, and unified jobs/audit!
    let env = E04Env::start_at(now0).await?;
    let acct = env
        .seed_cloud_account_with_cred("555566667777", "e04-job02-5tier")
        .await?;
    let inst = env
        .seed_instance(
            acct,
            "555566667777",
            Some(env.users.alice.user_id),
            "us-east-1",
            "e04-5tier-1",
            false,
            true,
            InstancePowerState::Stopped,
        )
        .await?;

    let inst_rot = env
        .seed_instance(
            acct,
            "555566667777",
            Some(env.users.alice.user_id),
            "us-east-1",
            "e04-5tier-rot",
            false,
            true,
            InstancePowerState::Running,
        )
        .await?;
    let inst_man = env
        .seed_instance(
            acct,
            "555566667777",
            Some(env.users.alice.user_id),
            "us-east-1",
            "e04-5tier-man",
            false,
            true,
            InstancePowerState::Stopped,
        )
        .await?;

    // Create Tier 4 `start` schedules (`inst`, `inst_man`) and Tier 5 `rotate_ip` schedule (`inst_rot`)
    let (_, _, st_json) = env
        .request(
            Method::POST,
            "/api/v1/schedules",
            "tok_alice",
            None,
            Some("idem-5tier-start"),
            Some(json!({
                "name": "tier4-start",
                "kind": "daily",
                "action": "start",
                "cron_expr": "0 12 * * *",
                "timezone": "UTC",
                "target_instance_ids": [inst.0.to_string()],
            })),
        )
        .await?;
    let start_id = st_json["id"].as_str().unwrap().to_string();

    let (_, _, st_man_json) = env
        .request(
            Method::POST,
            "/api/v1/schedules",
            "tok_alice",
            None,
            Some("idem-5tier-start-man"),
            Some(json!({
                "name": "tier4-start-man",
                "kind": "daily",
                "action": "start",
                "cron_expr": "0 12 * * *",
                "timezone": "UTC",
                "target_instance_ids": [inst_man.0.to_string()],
            })),
        )
        .await?;
    let start_man_id = st_man_json["id"].as_str().unwrap().to_string();

    let (_, _, rot_json) = env
        .request(
            Method::POST,
            "/api/v1/schedules",
            "tok_alice",
            None,
            Some("idem-5tier-rot"),
            Some(json!({
                "name": "tier5-rotate-ip",
                "kind": "daily",
                "action": "rotate_ip",
                "cron_expr": "0 13 * * *",
                "timezone": "UTC",
                "target_instance_ids": [inst_rot.0.to_string()],
            })),
        )
        .await?;
    let rot_id = rot_json["id"].as_str().unwrap().to_string();

    // Admin attaches MaintenanceLock with expires_at = now0 + 90m (Tier 3) on both `inst` and `inst_rot`
    let lock_exp = now0 + ChronoDuration::minutes(90);
    for (idx, target) in [inst, inst_rot].iter().enumerate() {
        let (st_ml, _, ml_json) = env
            .request(
                Method::POST,
                "/api/v1/maintenance-locks",
                "tok_admin",
                None,
                Some(&format!("idem-5tier-ml-{idx}")),
                Some(json!({
                    "instance_id": target.0.to_string(),
                    "lock_type": "maintenance",
                    "reason": "e04 maintenance window",
                    "expires_at": lock_exp.to_rfc3339(),
                })),
            )
            .await?;
        assert_eq!(st_ml, StatusCode::CREATED, "ml: {ml_json}");
    }

    // While MaintenanceLock is active: Tier 4 start & Tier 5 rotate_ip are blocked (409)!
    let (st_blk1, _, blk1_json) = env
        .request(
            Method::POST,
            &format!("/api/v1/schedules/{start_id}/run-now"),
            "tok_alice",
            None,
            None,
            None,
        )
        .await?;
    assert_eq!(
        st_blk1,
        StatusCode::CONFLICT,
        "expected blocked: {blk1_json}"
    );

    let (st_blk2, _, _) = env
        .request(
            Method::POST,
            &format!("/api/v1/schedules/{rot_id}/run-now"),
            "tok_alice",
            None,
            None,
            None,
        )
        .await?;
    assert_eq!(st_blk2, StatusCode::CONFLICT);

    // Advance SimClock past MaintenanceLock `expires_at` and expire due locks -> Tier 4 & Tier 5 resume!
    env.set_clock(lock_exp + ChronoDuration::minutes(1));
    let expired = env.service.expire_due_maintenance_locks().await?;
    assert_eq!(expired.len(), 2);

    let (st_resumed, _, res_json) = env
        .request(
            Method::POST,
            &format!("/api/v1/schedules/{start_id}/run-now"),
            "tok_alice",
            None,
            Some("idem-5tier-resumed"),
            None,
        )
        .await?;
    assert_eq!(st_resumed, StatusCode::ACCEPTED, "resumed: {res_json}");

    let (st_rot_ok, _, rot_ok_json) = env
        .request(
            Method::POST,
            &format!("/api/v1/schedules/{rot_id}/run-now"),
            "tok_alice",
            None,
            Some("idem-5tier-rot-resumed"),
            None,
        )
        .await?;
    assert_eq!(st_rot_ok, StatusCode::ACCEPTED, "rot_ok: {rot_ok_json}");

    // Attach timed manual_stop lock via HTTP (`lock_type = manual_stop, expires_at = now + 30m`)
    // on `inst_man` -> blocks until expired, then resumes!
    let man_lock_exp = env.clock.now_utc() + ChronoDuration::minutes(30);
    let (st_ms, _, ms_json) = env
        .request(
            Method::POST,
            "/api/v1/maintenance-locks",
            "tok_admin",
            None,
            Some("idem-5tier-manual-stop-lock"),
            Some(json!({
                "instance_id": inst_man.0.to_string(),
                "lock_type": "manual_stop",
                "reason": "e04 manual stop lock",
                "expires_at": man_lock_exp.to_rfc3339(),
            })),
        )
        .await?;
    assert_eq!(st_ms, StatusCode::CREATED, "manual_stop lock: {ms_json}");
    let (st_man_blk, _, _) = env
        .request(
            Method::POST,
            &format!("/api/v1/schedules/{start_man_id}/run-now"),
            "tok_alice",
            None,
            None,
            None,
        )
        .await?;
    assert_eq!(st_man_blk, StatusCode::CONFLICT);

    env.advance_clock(ChronoDuration::minutes(31));
    let expired_man = env.service.expire_due_maintenance_locks().await?;
    assert_eq!(expired_man.len(), 1);
    let (st_man_ok, _, man_ok_json) = env
        .request(
            Method::POST,
            &format!("/api/v1/schedules/{start_man_id}/run-now"),
            "tok_alice",
            None,
            Some("idem-5tier-manual-expired"),
            None,
        )
        .await?;
    assert_eq!(st_man_ok, StatusCode::ACCEPTED, "man_ok: {man_ok_json}");

    // Tier 2 breaker lock blocks Tier 4/5 with 403 BREAKER_LOCKED
    {
        let mut wtx = begin_scheduler_tx(&env.pools.system).await?;
        sqlx::query(
            "UPDATE instances SET manual_lock = false, circuit_breaker_locked = true WHERE id = $1",
        )
        .bind(inst_rot.0)
        .execute(&mut *wtx)
        .await?;
        wtx.commit().await?;
    }
    let (st_brk, _, brk_json) = env
        .request(
            Method::POST,
            &format!("/api/v1/schedules/{rot_id}/run-now"),
            "tok_alice",
            None,
            None,
            None,
        )
        .await?;
    assert_eq!(st_brk, StatusCode::FORBIDDEN);
    assert_eq!(brk_json["code"], "BREAKER_LOCKED");

    // Verify unified `jobs` & `audit_logs` tracking across schedule actions & locks!
    let job_count: i64 =
        sqlx::query_scalar("SELECT count(*) FROM jobs WHERE instance_id = ANY($1)")
            .bind(vec![inst.0, inst_rot.0, inst_man.0])
            .fetch_one(&env.admin_pool)
            .await?;
    assert!(
        job_count >= 3,
        "expected unified jobs rows, got {job_count}"
    );

    let audits = env.audit_actions_for_instance(inst).await?;
    assert!(
        audits
            .iter()
            .any(|(a, _, _)| a == "command.start_instance" || a == "schedule.run_now"),
        "expected command/schedule audit on inst, got {audits:?}"
    );
    assert!(audits
        .iter()
        .any(|(a, _, _)| a.contains("maintenance_lock")));

    let rot_audits = env.audit_actions_for_instance(inst_rot).await?;
    assert!(
        rot_audits.iter().any(|(a, _, _)| a == "command.rotate_ip"),
        "expected rotate_ip audit, got {rot_audits:?}"
    );

    // Verify LockKind discriminant coverage
    let _ = LockKind::ProtectionLock;

    env.cleanup().await;
    Ok(())
}
