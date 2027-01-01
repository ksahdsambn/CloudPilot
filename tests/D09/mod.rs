//! Stage D task D09 integration test suite (`SCH-01`, `JOB-02`).
//!
//! Real PostgreSQL 17 + `SimClock` tests covering:
//! - DST spring-forward skip & fall-back single-fire across `cron`, `daily`, `weekly`
//! - All 7 schedule kinds (`one_shot`, `daily`, `weekly`, `cron`, `after_create`, `after_runtime`, `expires_at`)
//! - Optimistic version CAS conflicts (`409`) on `extend` / `update` & invalidation of pending destructions
//! - `SKIP LOCKED` concurrent scheduler claim & run-once `dedupe_key` idempotency
//! - `after_runtime` actual running accumulation + missing-state verification + `expires_at` reminders
//! - `expire_destroy` protection, `auto_destroy_authorized`, reauth & `C11` confirmation token
//! - 5-tier lock priority hierarchy (`breaker`, `manual_stop`, `maintenance`)
//! - Tenant RLS isolation & `readonly` role blocking (HTTP & PostgreSQL Forced RLS)
//! - HTTP `Idempotency-Key` replay / conflict & `run-now` via `PgCommandBus`

mod harness;

use chrono::{DateTime, Duration as ChronoDuration, TimeZone, Utc};
use cp_core::vectors::canonical_params_digest;
use cp_core::{
    AuthPrincipal, Clock, CoreError, ErrorCode, InstanceId, InstanceLifecycleState,
    InstancePowerState, LockKind, LockPriorityLevel, ResourceGenerationRef, ResourceKind, Role,
    ScheduleActionKind, ScheduleId, ScheduleKind, ScheduleRepo, UserId, UserStatus,
};
use cp_db::db::{begin_rls_tx, begin_scheduler_tx, DbPools};
use cp_db::repos::c11::C11Repo;
use cp_db::repos::d09::D09Repo;
use cp_domain::access::{AccessRequestMeta, AccessService, IssueConfirmationInput};
use cp_domain::schedule::cron::{
    compute_next_runs_for_spec, preview_next_5, validate_iana_timezone, ScheduleTriggerSpec,
};
use cp_domain::schedule::rules::{
    accumulate_runtime_interval, claim_and_dispatch_due_schedules, evaluate_schedule_lock_priority,
    preview_schedule_spec, process_claimed_schedule_in_tx, record_instance_runtime_interval,
    schedule_reminder_at, ScheduleLockSnapshot, ScheduleSpecInput,
    SCHEDULE_EXPIRE_DESTROY_CONFIRM_ACTION,
};
use cp_http::common::{
    async_trait, serve_listener, with_request_id_layer, AppState, AuthAuthenticator,
    AuthRequestMetadata, AuthenticatedSession, PresentedCredential, IDEMPOTENCY_KEY_HEADER,
    X_CONFIRMATION_TOKEN_HEADER, X_IDEMPOTENCY_REPLAYED_HEADER,
};
use cp_http::routes::build_router;
use cp_http::routes::c12::C12CommandDeps;
use cp_http::routes::d09::D09HttpDeps;
use cp_jobs::commands::PgCommandBus;
use cp_providers::egress::reqwest::{self, Method};
use cp_sim::SimClock;
use harness::{make_session_principal, seed_d09_fixture, EphemeralPg};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::sync::{Arc, RwLock};
use tokio::net::TcpListener;
use uuid::Uuid;

fn utc(y: i32, m: u32, d: u32, hh: u32, mm: u32, ss: u32) -> DateTime<Utc> {
    Utc.with_ymd_and_hms(y, m, d, hh, mm, ss).unwrap()
}

struct DynamicTokenAuthenticator {
    tokens: RwLock<HashMap<String, AuthPrincipal>>,
    clock: Arc<dyn Clock>,
}

#[async_trait]
impl AuthAuthenticator for DynamicTokenAuthenticator {
    async fn authenticate(
        &self,
        credential: &PresentedCredential,
        _meta: &AuthRequestMetadata,
    ) -> Result<AuthenticatedSession, CoreError> {
        let PresentedCredential::BearerToken(tok) = credential else {
            return Err(CoreError::new(
                ErrorCode::Unauthorized,
                "expected bearer token",
            ));
        };
        let guard = self.tokens.read().expect("tokens lock");
        let mut principal = guard
            .get(tok)
            .cloned()
            .ok_or_else(|| CoreError::new(ErrorCode::Unauthorized, "invalid bearer token"))?;
        if principal.last_reauth_at.is_some() {
            principal.last_reauth_at = Some(self.clock.now_utc());
        }
        Ok(AuthenticatedSession {
            principal,
            csrf_token: None,
        })
    }
}

async fn spawn_d09_api_server(
    auth: Arc<DynamicTokenAuthenticator>,
    d09_deps: D09HttpDeps,
    c12_deps: C12CommandDeps,
) -> anyhow::Result<(String, tokio::task::JoinHandle<()>)> {
    let state = AppState::default().with_authenticator(auth);
    let app = with_request_id_layer(
        build_router(state)
            .layer(cp_http::common::axum::Extension(d09_deps))
            .layer(cp_http::common::axum::Extension(c12_deps)),
    );
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let handle = tokio::spawn(async move {
        let _ = serve_listener(listener, app).await;
    });
    Ok((format!("http://{addr}"), handle))
}

#[test]
fn d09_dst_spring_forward_fall_back_and_all_7_kinds() {
    // 1. Fixed offset strings like UTC+8 must be rejected; IANA zones required.
    assert!(validate_iana_timezone("UTC+8").is_err());
    assert!(validate_iana_timezone("America/New_York").is_ok());

    // 2. Spring-forward in America/New_York: 2026-03-08 02:00 jumps to 03:00 (02:30 does not exist).
    let before_spring = utc(2026, 3, 7, 12, 0, 0);
    let cron_preview = preview_next_5("30 2 * * *", "America/New_York", before_spring).unwrap();
    assert_eq!(cron_preview.next_runs_utc.len(), 5);
    assert_eq!(
        cron_preview.next_runs_utc[0],
        utc(2026, 3, 9, 6, 30, 0), // 2026-03-09 02:30 EDT (-04:00); Mar 8 skipped!
    );
    assert!(
        cron_preview
            .dst_notes
            .iter()
            .any(|n| n.contains("spring-forward")),
        "expected spring-forward DST note, got {:?}",
        cron_preview.dst_notes
    );

    // Daily schedule anchored at 02:30 EST also skips Mar 8 cleanly.
    let daily_preview = preview_schedule_spec(
        &ScheduleSpecInput {
            name: "daily-dst-spring",
            kind: ScheduleKind::Daily,
            action: ScheduleActionKind::Stop,
            cron_expr: None,
            iana_timezone: "America/New_York",
            run_at_utc: Some(utc(2026, 3, 7, 7, 30, 0)), // 02:30 EST
            duration_minutes: None,
            misfire_window_seconds: None,
            remind_before_minutes: None,
            enabled: true,
        },
        before_spring,
        None,
        0,
    )
    .unwrap();
    assert_eq!(daily_preview.next_runs_utc[0], utc(2026, 3, 9, 6, 30, 0));

    // 3. Fall-back in America/New_York: 2026-11-01 01:30 occurs twice; must fire ONLY ONCE at earliest (-04:00 = 05:30Z).
    let before_fallback = utc(2026, 11, 1, 4, 0, 0);
    let weekly_preview = preview_schedule_spec(
        &ScheduleSpecInput {
            name: "weekly-dst-fallback",
            kind: ScheduleKind::Weekly,
            action: ScheduleActionKind::Start,
            cron_expr: None,
            iana_timezone: "America/New_York",
            run_at_utc: Some(utc(2026, 10, 25, 5, 30, 0)), // Sunday 01:30 EDT
            duration_minutes: None,
            misfire_window_seconds: None,
            remind_before_minutes: None,
            enabled: true,
        },
        before_fallback,
        None,
        0,
    )
    .unwrap();
    assert_eq!(weekly_preview.next_runs_utc[0], utc(2026, 11, 1, 5, 30, 0));
    // Next occurrence must be 1 week later (2026-11-08 06:30Z EST), NOT 06:30Z on Nov 1!
    assert_eq!(weekly_preview.next_runs_utc[1], utc(2026, 11, 8, 6, 30, 0));
    assert!(weekly_preview.occurrences[0].dst_ambiguous);

    // 4. one_shot, after_create, after_runtime, expires_at math with SimClock
    let clock = SimClock::new(utc(2026, 6, 1, 10, 0, 0));
    let oneshot = compute_next_runs_for_spec(
        &ScheduleTriggerSpec {
            kind: ScheduleKind::OneShot,
            cron_expr: None,
            iana_timezone: "UTC",
            run_at_utc: Some(utc(2026, 6, 1, 12, 0, 0)),
            duration_seconds: None,
            accumulated_running_seconds: 0,
            expires_at: None,
            anchor_created_at: None,
            is_instance_running: true,
            missing_runtime_state: false,
            is_preview: false,
        },
        clock.now_utc(),
        5,
    )
    .unwrap();
    assert_eq!(oneshot.next_runs_utc, vec![utc(2026, 6, 1, 12, 0, 0)]);

    let after_create = compute_next_runs_for_spec(
        &ScheduleTriggerSpec {
            kind: ScheduleKind::AfterCreate,
            cron_expr: None,
            iana_timezone: "UTC",
            run_at_utc: None,
            duration_seconds: Some(3600),
            accumulated_running_seconds: 0,
            expires_at: None,
            anchor_created_at: Some(utc(2026, 6, 1, 9, 30, 0)),
            is_instance_running: true,
            missing_runtime_state: false,
            is_preview: false,
        },
        clock.now_utc(),
        5,
    )
    .unwrap();
    assert_eq!(after_create.next_runs_utc, vec![utc(2026, 6, 1, 10, 30, 0)]);

    // after_runtime: paused when stopped, requires verification when state missing
    let rt_stopped = compute_next_runs_for_spec(
        &ScheduleTriggerSpec {
            kind: ScheduleKind::AfterRuntime,
            cron_expr: None,
            iana_timezone: "UTC",
            run_at_utc: None,
            duration_seconds: Some(1800),
            accumulated_running_seconds: 600,
            expires_at: None,
            anchor_created_at: None,
            is_instance_running: false,
            missing_runtime_state: false,
            is_preview: false,
        },
        clock.now_utc(),
        5,
    )
    .unwrap();
    assert!(rt_stopped.next_runs_utc.is_empty());

    let acc1 = accumulate_runtime_interval(
        0,
        1800,
        utc(2026, 6, 1, 10, 0, 0),
        utc(2026, 6, 1, 10, 20, 0),
        InstancePowerState::Running,
        false,
    )
    .unwrap();
    assert_eq!(acc1.new_accumulated_seconds, 1200);
    assert!(!acc1.threshold_reached);

    let acc_stopped = accumulate_runtime_interval(
        acc1.new_accumulated_seconds,
        1800,
        utc(2026, 6, 1, 10, 20, 0),
        utc(2026, 6, 1, 10, 40, 0),
        InstancePowerState::Stopped,
        false,
    )
    .unwrap();
    assert_eq!(acc_stopped.new_accumulated_seconds, 1200);

    let acc_missing = accumulate_runtime_interval(
        acc_stopped.new_accumulated_seconds,
        1800,
        utc(2026, 6, 1, 10, 40, 0),
        utc(2026, 6, 1, 11, 0, 0),
        InstancePowerState::Unknown,
        true,
    )
    .unwrap();
    assert!(acc_missing.needs_verification);
    assert_eq!(acc_missing.new_accumulated_seconds, 1200);

    let exp_at = utc(2026, 6, 2, 10, 0, 0);
    assert_eq!(
        schedule_reminder_at(Some(exp_at), Some(3600)),
        Some(utc(2026, 6, 2, 9, 0, 0))
    );
}

#[test]
fn d09_lock_priority_and_expire_destroy_rules() {
    let now = utc(2026, 6, 1, 12, 0, 0);
    let mut snap = ScheduleLockSnapshot {
        instance_id: InstanceId::new_v4(),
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

    assert!(evaluate_schedule_lock_priority(ScheduleActionKind::ExpireDestroy, &snap, now).allowed);

    // Protection lock blocks expire_destroy at Tier 2
    snap.destroy_protected = true;
    let prot_eval = evaluate_schedule_lock_priority(ScheduleActionKind::ExpireDestroy, &snap, now);
    assert!(!prot_eval.allowed);
    assert_eq!(prot_eval.blocking_lock, Some(LockKind::ProtectionLock));
    assert_eq!(prot_eval.error_code, Some(ErrorCode::ProtectionLocked));
    snap.destroy_protected = false;

    // Breaker lock blocks start & rotate_ip at Tier 2, but allows stop
    snap.circuit_breaker_locked = true;
    let brk_start = evaluate_schedule_lock_priority(ScheduleActionKind::Start, &snap, now);
    assert_eq!(brk_start.error_code, Some(ErrorCode::BreakerLocked));
    assert!(evaluate_schedule_lock_priority(ScheduleActionKind::Stop, &snap, now).allowed);
    snap.circuit_breaker_locked = false;

    // Manual stop lock blocks start & rotate_ip at Tier 3
    snap.manual_lock = true;
    snap.manual_lock_expires_at = Some(now + ChronoDuration::hours(2));
    let man_eval = evaluate_schedule_lock_priority(ScheduleActionKind::RotateIp, &snap, now);
    assert!(!man_eval.allowed);
    assert_eq!(
        man_eval.blocking_tier,
        Some(LockPriorityLevel::ManualStopOrMaintenanceLock)
    );
    // Once manual_lock_expires_at elapses, start is allowed
    assert!(
        evaluate_schedule_lock_priority(
            ScheduleActionKind::Start,
            &snap,
            now + ChronoDuration::hours(3),
        )
        .allowed
    );
    snap.manual_lock = false;

    // Tier 1 terminal state overrides everything
    snap.lifecycle_state = InstanceLifecycleState::Deleted;
    let term_eval = evaluate_schedule_lock_priority(ScheduleActionKind::Stop, &snap, now);
    assert!(!term_eval.allowed);
    assert_eq!(
        term_eval.blocking_tier,
        Some(LockPriorityLevel::TerminalOrDisabled)
    );
}

#[tokio::test]
async fn d09_pg17_full_scheduler_and_http_e2e() -> anyhow::Result<()> {
    let pg = EphemeralPg::start().await?;
    let res = run_pg17_e2e(&pg).await;
    pg.cleanup().await;
    res
}

async fn run_pg17_e2e(pg: &EphemeralPg) -> anyhow::Result<()> {
    let sim_clock = Arc::new(SimClock::new(utc(2026, 3, 7, 12, 0, 0)));
    let clock_trait: Arc<dyn Clock> = sim_clock.clone();

    let admin_pool = pg.connect_admin_and_migrate().await?;
    let fix = seed_d09_fixture(&admin_pool, sim_clock.now_utc()).await?;
    let pools_cfg = pg.pools_config()?;
    let pools = DbPools::connect_and_verify(&pools_cfg).await?;

    let d09_repo = D09Repo::with_pools(pools.app.clone(), pools.system.clone());
    let bus = Arc::new(PgCommandBus::from_pools(&pools).with_clock(clock_trait.clone()));
    let c11_repo = C11Repo::new(pools.app.clone()).with_system_pool(pools.system.clone());
    let access_svc = AccessService::new(c11_repo, clock_trait.clone());

    let user_a = make_session_principal(
        fix.user_a_id,
        "user_a_d09",
        Role::Member,
        &clock_trait,
        true,
    );
    let user_a_no_reauth = make_session_principal(
        fix.user_a_id,
        "user_a_d09",
        Role::Member,
        &clock_trait,
        false,
    );
    let user_b = make_session_principal(
        fix.user_b_id,
        "user_b_d09",
        Role::Member,
        &clock_trait,
        true,
    );
    let readonly_u = make_session_principal(
        fix.readonly_id,
        "user_r_d09",
        Role::Readonly,
        &clock_trait,
        true,
    );

    let mut token_map = HashMap::new();
    token_map.insert("tok_a".to_string(), user_a.clone());
    token_map.insert("tok_a_noreauth".to_string(), user_a_no_reauth.clone());
    token_map.insert("tok_b".to_string(), user_b.clone());
    token_map.insert("tok_ro".to_string(), readonly_u.clone());
    let auth = Arc::new(DynamicTokenAuthenticator {
        tokens: RwLock::new(token_map),
        clock: clock_trait.clone(),
    });

    let d09_deps = D09HttpDeps::new(d09_repo.clone())
        .with_clock(clock_trait.clone())
        .with_command_bus(bus.clone());
    let c12_deps = C12CommandDeps::new(bus.clone());

    let (base_url, server_handle) = spawn_d09_api_server(auth, d09_deps, c12_deps).await?;
    let http = reqwest::Client::new();

    // A. Dry-run Preview & DST Edge Cases (plus readonly allowed on preview)
    let preview_resp = http
        .post(format!("{base_url}/api/v1/schedules/preview"))
        .bearer_auth("tok_ro")
        .json(&json!({
            "name": "dst-spring-preview",
            "kind": "cron",
            "action": "stop",
            "cron_expr": "30 2 * * *",
            "timezone": "America/New_York",
            "target_instance_ids": [fix.inst_a_unprotected_id.to_string()],
        }))
        .send()
        .await?;
    assert_eq!(preview_resp.status(), 200);
    let preview_json: Value = preview_resp.json().await?;
    assert_eq!(preview_json["timezone"], "America/New_York");
    assert_eq!(preview_json["next_runs_utc"].as_array().unwrap().len(), 5);
    assert_eq!(preview_json["next_runs_utc"][0], "2026-03-09T06:30:00Z");

    let bad_tz_resp = http
        .post(format!("{base_url}/api/v1/schedules/preview"))
        .bearer_auth("tok_a")
        .json(&json!({
            "name": "bad-tz",
            "kind": "cron",
            "action": "stop",
            "cron_expr": "0 9 * * *",
            "timezone": "UTC+8",
            "target_instance_ids": [fix.inst_a_unprotected_id.to_string()],
        }))
        .send()
        .await?;
    assert_eq!(bad_tz_resp.status(), 422);

    // B. Create + Idempotency-Key Replay/Conflict + Pause/Resume
    let create_body = json!({
        "name": "nightly-stop",
        "kind": "cron",
        "action": "stop",
        "cron_expr": "0 23 * * *",
        "timezone": "UTC",
        "target_instance_ids": [fix.inst_a_unprotected_id.to_string()],
        "enabled": true,
    });
    let create_r1 = http
        .post(format!("{base_url}/api/v1/schedules"))
        .bearer_auth("tok_a")
        .header(IDEMPOTENCY_KEY_HEADER.as_str(), "d09-create-k1")
        .json(&create_body)
        .send()
        .await?;
    assert_eq!(create_r1.status(), 201);
    assert!(create_r1
        .headers()
        .get(&X_IDEMPOTENCY_REPLAYED_HEADER)
        .is_none());
    let s1_json: Value = create_r1.json().await?;
    let s1_id = s1_json["id"].as_str().unwrap().to_string();
    assert_eq!(s1_json["version"], 1);
    assert_eq!(s1_json["enabled"], true);
    assert_eq!(s1_json["next_runs_utc"].as_array().unwrap().len(), 5);

    let create_r2 = http
        .post(format!("{base_url}/api/v1/schedules"))
        .bearer_auth("tok_a")
        .header(IDEMPOTENCY_KEY_HEADER.as_str(), "d09-create-k1")
        .json(&create_body)
        .send()
        .await?;
    assert_eq!(create_r2.status(), 201);
    assert_eq!(
        create_r2
            .headers()
            .get(&X_IDEMPOTENCY_REPLAYED_HEADER)
            .and_then(|v| v.to_str().ok()),
        Some("true")
    );
    let s1_replay: Value = create_r2.json().await?;
    assert_eq!(s1_replay["id"], s1_id);

    let mut different_body = create_body.clone();
    different_body["name"] = json!("nightly-stop-mutated");
    let create_conflict = http
        .post(format!("{base_url}/api/v1/schedules"))
        .bearer_auth("tok_a")
        .header(IDEMPOTENCY_KEY_HEADER.as_str(), "d09-create-k1")
        .json(&different_body)
        .send()
        .await?;
    assert_eq!(create_conflict.status(), 409);

    let pause_resp = http
        .post(format!("{base_url}/api/v1/schedules/{s1_id}/pause"))
        .bearer_auth("tok_a")
        .send()
        .await?;
    assert_eq!(pause_resp.status(), 200);
    let pause_json: Value = pause_resp.json().await?;
    assert_eq!(pause_json["enabled"], false);
    assert_eq!(pause_json["version"], 2);

    let resume_resp = http
        .post(format!("{base_url}/api/v1/schedules/{s1_id}/resume"))
        .bearer_auth("tok_a")
        .send()
        .await?;
    assert_eq!(resume_resp.status(), 200);
    let resume_json: Value = resume_resp.json().await?;
    assert_eq!(resume_json["enabled"], true);
    assert_eq!(resume_json["version"], 3);

    // C. Optimistic Version CAS Conflicts on Extend & Update + Countdown Invalidation
    let exp_initial = sim_clock.now_utc() + ChronoDuration::hours(2);
    let exp_create_resp = http
        .post(format!("{base_url}/api/v1/schedules"))
        .bearer_auth("tok_a")
        .json(&json!({
            "name": "expiry-stop-rule",
            "kind": "expires_at",
            "action": "expire_stop",
            "run_at": exp_initial,
            "timezone": "UTC",
            "target_instance_ids": [fix.inst_a_unprotected_id.to_string()],
            "remind_before_minutes": [60],
        }))
        .send()
        .await?;
    assert_eq!(exp_create_resp.status(), 201);
    let exp_json: Value = exp_create_resp.json().await?;
    let exp_id = Uuid::parse_str(exp_json["id"].as_str().unwrap())?;
    assert_eq!(exp_json["version"], 1);

    let (seeded_dc_id, seeded_job_id): (Uuid, Uuid) = {
        let mut wtx = begin_scheduler_tx(&pools.system).await?;
        let dc_id: Uuid = sqlx::query_scalar(
            "INSERT INTO destruction_countdowns (
                instance_id, tenant_user_id, cloud_account_id, resource_generation,
                trigger_path, policy_id, policy_version, schedule_version, status
             ) VALUES ($1, $2, $3, 1, 'pure_expiry', $4, 1, 1, 'countdown_waiting')
             RETURNING id",
        )
        .bind(fix.inst_a_unprotected_id)
        .bind(fix.user_a_id.0)
        .bind(fix.account_id)
        .bind(exp_id)
        .fetch_one(&mut *wtx)
        .await?;

        let jid: Uuid = sqlx::query_scalar(
            "INSERT INTO jobs (
                tenant_user_id, actor_user_id, cloud_account_id, instance_id,
                target_resource_generation, policy_version, action_type, trigger_source,
                status, input_ref
             ) VALUES ($1, $1, $2, $3, 1, 1, 'stop_instance', 'schedule', 'queued', $4)
             RETURNING id",
        )
        .bind(fix.user_a_id.0)
        .bind(fix.account_id)
        .bind(fix.inst_a_unprotected_id)
        .bind(json!({ "policy_id": exp_id, "schedule_version": 1 }))
        .fetch_one(&mut *wtx)
        .await?;
        wtx.commit().await?;
        (dc_id, jid)
    };

    let extend_ok = http
        .post(format!("{base_url}/api/v1/schedules/{exp_id}/extend"))
        .bearer_auth("tok_a")
        .header(IDEMPOTENCY_KEY_HEADER.as_str(), "d09-extend-k1")
        .json(&json!({
            "extend_minutes": 60,
            "expected_version": 1,
            "reason": "need 1 more hour",
        }))
        .send()
        .await?;
    assert_eq!(extend_ok.status(), 200);
    let extended_json: Value = extend_ok.json().await?;
    assert_eq!(extended_json["version"], 2);
    let new_run_at: DateTime<Utc> =
        DateTime::parse_from_rfc3339(extended_json["run_at"].as_str().unwrap())?
            .with_timezone(&Utc);
    assert_eq!(new_run_at, exp_initial + ChronoDuration::minutes(60));

    let extend_replay = http
        .post(format!("{base_url}/api/v1/schedules/{exp_id}/extend"))
        .bearer_auth("tok_a")
        .header(IDEMPOTENCY_KEY_HEADER.as_str(), "d09-extend-k1")
        .json(&json!({
            "extend_minutes": 60,
            "expected_version": 1,
            "reason": "need 1 more hour",
        }))
        .send()
        .await?;
    assert_eq!(extend_replay.status(), 200);
    assert_eq!(
        extend_replay
            .headers()
            .get(&X_IDEMPOTENCY_REPLAYED_HEADER)
            .and_then(|v| v.to_str().ok()),
        Some("true")
    );
    let extend_replay_json: Value = extend_replay.json().await?;
    assert_eq!(extend_replay_json["version"], 2);

    {
        let mut wtx = begin_scheduler_tx(&pools.system).await?;
        let dc_status: String =
            sqlx::query_scalar("SELECT status FROM destruction_countdowns WHERE id = $1")
                .bind(seeded_dc_id)
                .fetch_one(&mut *wtx)
                .await?;
        assert_eq!(dc_status, "cancelled");
        let job_status: String = sqlx::query_scalar("SELECT status FROM jobs WHERE id = $1")
            .bind(seeded_job_id)
            .fetch_one(&mut *wtx)
            .await?;
        assert_eq!(job_status, "cancelled");
        wtx.commit().await?;
    }

    let extend_cas_conflict = http
        .post(format!("{base_url}/api/v1/schedules/{exp_id}/extend"))
        .bearer_auth("tok_a")
        .json(&json!({
            "extend_minutes": 30,
            "expected_version": 1,
            "reason": "stale client",
        }))
        .send()
        .await?;
    assert_eq!(extend_cas_conflict.status(), 409);

    let patch_cas_conflict = http
        .patch(format!("{base_url}/api/v1/schedules/{exp_id}"))
        .bearer_auth("tok_a")
        .json(&json!({
            "name": "stale-patch",
            "kind": "expires_at",
            "action": "expire_stop",
            "run_at": exp_initial + ChronoDuration::hours(5),
            "timezone": "UTC",
            "target_instance_ids": [fix.inst_a_unprotected_id.to_string()],
            "expected_version": 1,
        }))
        .send()
        .await?;
    assert_eq!(patch_cas_conflict.status(), 409);

    // D. expire_destroy Protection/Auth/Reauth/Confirmation & Missed-Window Safety
    let destroy_at = sim_clock.now_utc() + ChronoDuration::hours(1);

    let prot_req = http
        .post(format!("{base_url}/api/v1/schedules"))
        .bearer_auth("tok_a")
        .json(&json!({
            "name": "destroy-protected",
            "kind": "expires_at",
            "action": "expire_destroy",
            "run_at": destroy_at,
            "timezone": "UTC",
            "target_instance_ids": [fix.inst_a_protected_id.to_string()],
        }))
        .send()
        .await?;
    assert_eq!(prot_req.status(), 403);
    let prot_err: Value = prot_req.json().await?;
    assert_eq!(prot_err["code"], "PROTECTION_LOCKED");

    let unauth_req = http
        .post(format!("{base_url}/api/v1/schedules"))
        .bearer_auth("tok_a")
        .json(&json!({
            "name": "destroy-unauth",
            "kind": "expires_at",
            "action": "expire_destroy",
            "run_at": destroy_at,
            "timezone": "UTC",
            "target_instance_ids": [fix.inst_a_unauth_destroy_id.to_string()],
        }))
        .send()
        .await?;
    assert_eq!(unauth_req.status(), 403);

    let ed_body = json!({
        "name": "destroy-valid",
        "kind": "expires_at",
        "action": "expire_destroy",
        "run_at": destroy_at,
        "timezone": "UTC",
        "target_instance_ids": [fix.inst_a_unprotected_id.to_string()],
    });
    let no_reauth_req = http
        .post(format!("{base_url}/api/v1/schedules"))
        .bearer_auth("tok_a_noreauth")
        .json(&ed_body)
        .send()
        .await?;
    assert_eq!(no_reauth_req.status(), 403);
    let no_reauth_err: Value = no_reauth_req.json().await?;
    assert_eq!(no_reauth_err["code"], "REAUTH_REQUIRED");

    let no_conf_req = http
        .post(format!("{base_url}/api/v1/schedules"))
        .bearer_auth("tok_a")
        .json(&ed_body)
        .send()
        .await?;
    assert_eq!(no_conf_req.status(), 403);
    let no_conf_err: Value = no_conf_req.json().await?;
    assert_eq!(no_conf_err["code"], "CONFIRMATION_REQUIRED");

    let ed_params_digest = canonical_params_digest(&ed_body)?;
    let ed_issued = access_svc
        .issue_confirmation(
            &user_a,
            IssueConfirmationInput {
                action: SCHEDULE_EXPIRE_DESTROY_CONFIRM_ACTION.to_string(),
                resources: vec![ResourceGenerationRef {
                    resource_type: ResourceKind::Instance,
                    resource_id: fix.inst_a_unprotected_id.to_string(),
                    generation: 1,
                }],
                params_digest: ed_params_digest,
            },
            &AccessRequestMeta::default(),
        )
        .await?;
    let ed_tok = ed_issued.confirmation_token.to_string();

    let ed_ok = http
        .post(format!("{base_url}/api/v1/schedules"))
        .bearer_auth("tok_a")
        .header(X_CONFIRMATION_TOKEN_HEADER.as_str(), &ed_tok)
        .json(&ed_body)
        .send()
        .await?;
    assert_eq!(ed_ok.status(), 201);
    let ed_json: Value = ed_ok.json().await?;
    let ed_id = Uuid::parse_str(ed_json["id"].as_str().unwrap())?;

    let ed_replay_tok = http
        .post(format!("{base_url}/api/v1/schedules"))
        .bearer_auth("tok_a")
        .header(X_CONFIRMATION_TOKEN_HEADER.as_str(), &ed_tok)
        .json(&ed_body)
        .send()
        .await?;
    assert_eq!(ed_replay_tok.status(), 403);

    // E. SKIP LOCKED Concurrent Claim & Run-Once Idempotency + Missed expire_destroy
    let _ = http
        .post(format!("{base_url}/api/v1/schedules/{s1_id}/pause"))
        .bearer_auth("tok_a")
        .send()
        .await?;
    let _ = http
        .post(format!("{base_url}/api/v1/schedules/{exp_id}/pause"))
        .bearer_auth("tok_a")
        .send()
        .await?;
    let _ = http
        .post(format!("{base_url}/api/v1/schedules/{ed_id}/pause"))
        .bearer_auth("tok_a")
        .send()
        .await?;

    let due_time = sim_clock.now_utc() + ChronoDuration::minutes(5);
    let sched_c1: Value = http
        .post(format!("{base_url}/api/v1/schedules"))
        .bearer_auth("tok_a")
        .json(&json!({
            "name": "concurrent-claim-1",
            "kind": "one_shot",
            "action": "snapshot",
            "run_at": due_time,
            "timezone": "UTC",
            "target_instance_ids": [fix.inst_a_unprotected_id.to_string()],
        }))
        .send()
        .await?
        .json()
        .await?;
    let sched_c2: Value = http
        .post(format!("{base_url}/api/v1/schedules"))
        .bearer_auth("tok_b")
        .json(&json!({
            "name": "concurrent-claim-2",
            "kind": "one_shot",
            "action": "snapshot",
            "run_at": due_time + ChronoDuration::seconds(1),
            "timezone": "UTC",
            "target_instance_ids": [fix.inst_b_id.to_string()],
        }))
        .send()
        .await?
        .json()
        .await?;
    let c1_id = ScheduleId(Uuid::parse_str(sched_c1["id"].as_str().unwrap())?);
    let c2_id = ScheduleId(Uuid::parse_str(sched_c2["id"].as_str().unwrap())?);

    sim_clock.jump_to(due_time + ChronoDuration::seconds(10));
    let claim_now = sim_clock.now_utc();

    let due_list = d09_repo.list_due_schedules(claim_now, 10).await?;
    assert!(due_list.iter().any(|s| s.id == c1_id));
    assert!(due_list.iter().any(|s| s.id == c2_id));

    let mut tx1 = begin_scheduler_tx(&pools.system).await?;
    let claimed_tx1 = D09Repo::claim_due_in_tx(&mut tx1, claim_now, 1).await?;
    assert_eq!(claimed_tx1.len(), 1);
    assert_eq!(claimed_tx1[0].0.id, c1_id);

    let claimed_tx2 = claim_and_dispatch_due_schedules(&d09_repo, claim_now, 10).await?;
    assert_eq!(claimed_tx2.len(), 1);
    assert_eq!(claimed_tx2[0].schedule_id, c2_id);
    assert!(claimed_tx2[0].job_id.is_some());
    assert!(!claimed_tx2[0].deduplicated);

    let res_tx1 = process_claimed_schedule_in_tx(
        &mut tx1,
        &claimed_tx1[0].0,
        claimed_tx1[0].1.as_ref(),
        claim_now,
    )
    .await?;
    assert_eq!(res_tx1.schedule_id, c1_id);
    assert!(res_tx1.job_id.is_some());
    tx1.commit().await?;

    let second_pass = claim_and_dispatch_due_schedules(&d09_repo, claim_now, 10).await?;
    assert!(second_pass.is_empty());

    let _ = http
        .post(format!("{base_url}/api/v1/schedules/{ed_id}/resume"))
        .bearer_auth("tok_a")
        .send()
        .await?;
    sim_clock.jump_to(destroy_at + ChronoDuration::minutes(20));
    let ed_claim = claim_and_dispatch_due_schedules(&d09_repo, sim_clock.now_utc(), 10).await?;
    assert_eq!(ed_claim.len(), 1);
    assert_eq!(ed_claim[0].schedule_id, ScheduleId(ed_id));
    assert!(ed_claim[0].job_id.is_none());
    let dc_id = ed_claim[0].countdown_id.expect("expected countdown_id");
    {
        let mut wtx = begin_scheduler_tx(&pools.system).await?;
        let dc_status: String =
            sqlx::query_scalar("SELECT status FROM destruction_countdowns WHERE id = $1")
                .bind(dc_id)
                .fetch_one(&mut *wtx)
                .await?;
        assert_eq!(dc_status, "waiting_manual_verification");
        let del_jobs: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM jobs WHERE instance_id = $1 AND action_type = 'delete_instance'",
        )
        .bind(fix.inst_a_unprotected_id)
        .fetch_one(&mut *wtx)
        .await?;
        assert_eq!(del_jobs, 0);
        wtx.commit().await?;
    }

    // F. after_runtime Accumulation & expires_at Reminders
    let rt_resp = http
        .post(format!("{base_url}/api/v1/schedules"))
        .bearer_auth("tok_a")
        .json(&json!({
            "name": "runtime-stop-30m",
            "kind": "after_runtime",
            "action": "stop",
            "duration_minutes": 30,
            "timezone": "UTC",
            "target_instance_ids": [fix.inst_a_unprotected_id.to_string()],
        }))
        .send()
        .await?;
    assert_eq!(rt_resp.status(), 201);
    let rt_json: Value = rt_resp.json().await?;
    let rt_id = ScheduleId(Uuid::parse_str(rt_json["id"].as_str().unwrap())?);

    let t0 = sim_clock.now_utc();
    let after_stop = record_instance_runtime_interval(
        &d09_repo,
        InstanceId(fix.inst_a_unprotected_id),
        t0,
        t0 + ChronoDuration::minutes(10),
        InstancePowerState::Stopped,
        false,
        t0 + ChronoDuration::minutes(10),
    )
    .await?;
    assert_eq!(after_stop[0].accumulated_running_seconds, 0);
    assert!(after_stop[0].next_run_at.is_none());

    let t1 = t0 + ChronoDuration::minutes(10);
    let after_20m = record_instance_runtime_interval(
        &d09_repo,
        InstanceId(fix.inst_a_unprotected_id),
        t1,
        t1 + ChronoDuration::minutes(20),
        InstancePowerState::Running,
        false,
        t1 + ChronoDuration::minutes(20),
    )
    .await?;
    assert_eq!(after_20m[0].accumulated_running_seconds, 1200);
    assert!(after_20m[0].next_run_at.is_none());

    let t2 = t1 + ChronoDuration::minutes(20);
    let after_gap = record_instance_runtime_interval(
        &d09_repo,
        InstanceId(fix.inst_a_unprotected_id),
        t2,
        t2 + ChronoDuration::minutes(15),
        InstancePowerState::Unknown,
        true,
        t2 + ChronoDuration::minutes(15),
    )
    .await?;
    assert_eq!(after_gap[0].accumulated_running_seconds, 1200);
    assert_eq!(
        after_gap[0].last_result_status.as_deref(),
        Some("needs_verification_missing_state")
    );

    let t3 = t2 + ChronoDuration::minutes(15);
    let t4 = t3 + ChronoDuration::minutes(10);
    sim_clock.jump_to(t4);
    let after_30m = record_instance_runtime_interval(
        &d09_repo,
        InstanceId(fix.inst_a_unprotected_id),
        t3,
        t4,
        InstancePowerState::Running,
        false,
        t4,
    )
    .await?;
    assert_eq!(after_30m[0].accumulated_running_seconds, 1800);
    assert_eq!(after_30m[0].next_run_at, Some(t4));

    let rt_claimed = claim_and_dispatch_due_schedules(&d09_repo, t4, 10).await?;
    assert_eq!(rt_claimed.len(), 1);
    assert_eq!(rt_claimed[0].schedule_id, rt_id);
    assert!(rt_claimed[0].job_id.is_some());

    let rem_exp_at = t4 + ChronoDuration::minutes(90);
    let rem_resp = http
        .post(format!("{base_url}/api/v1/schedules"))
        .bearer_auth("tok_a")
        .json(&json!({
            "name": "reminder-expiry",
            "kind": "expires_at",
            "action": "expire_stop",
            "run_at": rem_exp_at,
            "timezone": "UTC",
            "target_instance_ids": [fix.inst_a_unprotected_id.to_string()],
            "remind_before_minutes": [60],
        }))
        .send()
        .await?;
    assert_eq!(rem_resp.status(), 201);
    let rem_json: Value = rem_resp.json().await?;
    let rem_id = ScheduleId(Uuid::parse_str(rem_json["id"].as_str().unwrap())?);
    assert!(d09_repo.list_due_expiry_reminders(t4, 10).await?.is_empty());
    sim_clock.jump_to(rem_exp_at - ChronoDuration::minutes(30));
    let due_rems = d09_repo
        .list_due_expiry_reminders(sim_clock.now_utc(), 10)
        .await?;
    assert!(due_rems.iter().any(|r| r.id == rem_id));

    // G. run-now via PgCommandBus + 5-Tier Lock Blocking
    let start_sched: Value = http
        .post(format!("{base_url}/api/v1/schedules"))
        .bearer_auth("tok_a")
        .json(&json!({
            "name": "morning-start",
            "kind": "daily",
            "action": "start",
            "cron_expr": "0 8 * * *",
            "timezone": "UTC",
            "target_instance_ids": [fix.inst_a_unprotected_id.to_string()],
        }))
        .send()
        .await?
        .json()
        .await?;
    let start_id = start_sched["id"].as_str().unwrap().to_string();

    let run_now_r1 = http
        .post(format!("{base_url}/api/v1/schedules/{start_id}/run-now"))
        .bearer_auth("tok_a")
        .header(IDEMPOTENCY_KEY_HEADER.as_str(), "d09-run-now-k1")
        .send()
        .await?;
    assert_eq!(run_now_r1.status(), 202);
    let rn1_json: Value = run_now_r1.json().await?;
    let rn_job_id = rn1_json["job_id"].as_str().unwrap().to_string();

    let run_now_r2 = http
        .post(format!("{base_url}/api/v1/schedules/{start_id}/run-now"))
        .bearer_auth("tok_a")
        .header(IDEMPOTENCY_KEY_HEADER.as_str(), "d09-run-now-k1")
        .send()
        .await?;
    assert_eq!(run_now_r2.status(), 202);
    assert_eq!(
        run_now_r2
            .headers()
            .get(&X_IDEMPOTENCY_REPLAYED_HEADER)
            .and_then(|v| v.to_str().ok()),
        Some("true")
    );
    let rn2_json: Value = run_now_r2.json().await?;
    assert_eq!(rn2_json["job_id"], rn_job_id);

    {
        let mut wtx = begin_scheduler_tx(&pools.system).await?;
        sqlx::query("UPDATE instances SET manual_lock = true WHERE id = $1")
            .bind(fix.inst_a_unprotected_id)
            .execute(&mut *wtx)
            .await?;
        wtx.commit().await?;
    }
    let blocked_manual = http
        .post(format!("{base_url}/api/v1/schedules/{start_id}/run-now"))
        .bearer_auth("tok_a")
        .send()
        .await?;
    assert_eq!(blocked_manual.status(), 409);

    {
        let mut wtx = begin_scheduler_tx(&pools.system).await?;
        sqlx::query(
            "UPDATE instances SET manual_lock = false, circuit_breaker_locked = true WHERE id = $1",
        )
        .bind(fix.inst_a_unprotected_id)
        .execute(&mut *wtx)
        .await?;
        wtx.commit().await?;
    }
    let blocked_breaker = http
        .post(format!("{base_url}/api/v1/schedules/{start_id}/run-now"))
        .bearer_auth("tok_a")
        .send()
        .await?;
    assert_eq!(blocked_breaker.status(), 403);
    let brk_json: Value = blocked_breaker.json().await?;
    assert_eq!(brk_json["code"], "BREAKER_LOCKED");

    // H. Tenant RLS Isolation & Readonly Blocking (HTTP + Direct PG17 RLS)
    let b_sched: Value = http
        .post(format!("{base_url}/api/v1/schedules"))
        .bearer_auth("tok_b")
        .json(&json!({
            "name": "tenant-b-secret-sched",
            "kind": "daily",
            "action": "stop",
            "cron_expr": "0 2 * * *",
            "timezone": "UTC",
            "target_instance_ids": [fix.inst_b_id.to_string()],
        }))
        .send()
        .await?
        .json()
        .await?;
    let b_sched_id = b_sched["id"].as_str().unwrap().to_string();

    let a_list: Value = http
        .get(format!("{base_url}/api/v1/schedules"))
        .bearer_auth("tok_a")
        .send()
        .await?
        .json()
        .await?;
    let a_ids: Vec<&str> = a_list["items"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|v| v["id"].as_str())
        .collect();
    assert!(!a_ids.contains(&b_sched_id.as_str()));

    for (method, path) in [
        (Method::GET, format!("/api/v1/schedules/{b_sched_id}")),
        (Method::DELETE, format!("/api/v1/schedules/{b_sched_id}")),
        (
            Method::POST,
            format!("/api/v1/schedules/{b_sched_id}/pause"),
        ),
        (
            Method::POST,
            format!("/api/v1/schedules/{b_sched_id}/resume"),
        ),
    ] {
        let resp = http
            .request(method, format!("{base_url}{path}"))
            .bearer_auth("tok_a")
            .send()
            .await?;
        assert_eq!(resp.status(), 404);
    }

    {
        let mut rls_tx = begin_rls_tx(&pools.app, &user_a).await?;
        let count: i64 =
            sqlx::query_scalar("SELECT count(*) FROM automation_schedules WHERE id = $1")
                .bind(Uuid::parse_str(&b_sched_id)?)
                .fetch_one(&mut *rls_tx)
                .await?;
        assert_eq!(count, 0);
        rls_tx.commit().await?;
    }

    let ro_create = http
        .post(format!("{base_url}/api/v1/schedules"))
        .bearer_auth("tok_ro")
        .json(&create_body)
        .send()
        .await?;
    assert_eq!(ro_create.status(), 403);

    let ro_pause = http
        .post(format!("{base_url}/api/v1/schedules/{s1_id}/pause"))
        .bearer_auth("tok_ro")
        .send()
        .await?;
    assert_eq!(ro_pause.status(), 403);

    let ro_extend = http
        .post(format!("{base_url}/api/v1/schedules/{exp_id}/extend"))
        .bearer_auth("tok_ro")
        .json(&json!({ "extend_minutes": 15, "expected_version": 2 }))
        .send()
        .await?;
    assert_eq!(ro_extend.status(), 403);

    let ro_del = http
        .delete(format!("{base_url}/api/v1/schedules/{s1_id}"))
        .bearer_auth("tok_ro")
        .send()
        .await?;
    assert_eq!(ro_del.status(), 403);

    {
        let mut ro_tx = begin_rls_tx(&pools.app, &readonly_u).await?;
        let db_err = sqlx::query(
            "INSERT INTO automation_schedules (
                tenant_user_id, cloud_account_id, instance_id, resource_generation,
                name, schedule_type, action_type, iana_timezone
             ) VALUES ($1, $2, $3, 1, 'rls-bypass-attempt', 'one_shot', 'stop', 'UTC')",
        )
        .bind(fix.readonly_id.0)
        .bind(fix.account_id)
        .bind(fix.inst_a_unprotected_id)
        .execute(&mut *ro_tx)
        .await
        .expect_err("PostgreSQL Forced RLS must block readonly INSERT");
        let code = db_err
            .as_database_error()
            .and_then(|d| d.code().map(|c| c.to_string()));
        assert_eq!(code.as_deref(), Some("42501"));
        ro_tx.rollback().await.ok();
    }

    let del_ok = http
        .delete(format!("{base_url}/api/v1/schedules/{s1_id}"))
        .bearer_auth("tok_a")
        .send()
        .await?;
    assert_eq!(del_ok.status(), 200);
    let del_json: Value = del_ok.json().await?;
    assert_eq!(del_json["deleted"], true);

    let get_deleted = http
        .get(format!("{base_url}/api/v1/schedules/{s1_id}"))
        .bearer_auth("tok_a")
        .send()
        .await?;
    assert_eq!(get_deleted.status(), 404);

    server_handle.abort();
    pools.close().await;
    admin_pool.close().await;
    Ok(())
}
