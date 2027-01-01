mod harness;

use chrono::{DateTime, Duration as ChronoDuration, Timelike, Utc};
use cloudpilot::runtime::{serve_on_listener, CancellationToken};
use cp_core::{
    Clock, CommandBus, CommandEnvelope, InstancePowerState, IpAddressType, ResourceGenerationRef,
    ResourceKind, Role,
};
use cp_domain::compute::destroy::canonical_protection_confirmation_params;
use cp_domain::orchestration::lifecycle::LifecycleTickOptions;
use cp_http::common::http::{Method, StatusCode};
use cp_jobs::jobs::JobWorker;
use cp_providers::aws::credentials::{mutation_retry_config, read_only_retry_config};
use cp_providers::aws::{AwsLightsailClient, AwsSdkCredentialSource, ResolvedAwsSdkCredentials};
use cp_sim::MetricSeriesMode;
use harness::D32Env;
use serde_json::{json, Value};
use sqlx::Row;
use std::sync::Arc;
use tokio::net::TcpListener;
use uuid::Uuid;

fn aligned_initial_time() -> DateTime<Utc> {
    let base = Utc::now() - ChronoDuration::hours(2);
    let aligned_ts = (base.timestamp() / 300) * 300;
    DateTime::<Utc>::from_timestamp(aligned_ts, 0)
        .unwrap_or(base)
        .with_nanosecond(0)
        .unwrap_or(base)
}

#[tokio::test]
async fn live_app_runtime_router_serves_all_d01_to_d32_endpoints_without_503() -> anyhow::Result<()>
{
    let env = D32Env::setup(aligned_initial_time()).await?;
    let inst_id = env
        .seed_direct_instance(env.member_a_id, "d32-smoke-1", "198.51.100.10", true, false)
        .await?;

    // Check D01..D10, D16, D22, D28, D29, D30, D32 routes through live AppRuntime router (none may 503!).
    let member_gets = [
        "/api/v1/catalog/bundles",
        "/api/v1/templates",
        "/api/v1/instances",
        "/api/v1/ssh-keys",
        "/api/v1/static-ips",
        "/api/v1/disks",
        "/api/v1/firewall-templates",
        "/api/v1/snapshots",
        "/api/v1/snapshot-policies",
        "/api/v1/schedules",
        "/api/v1/dns/providers",
        "/api/v1/dns/bindings",
        "/api/v1/notifications/channels",
        "/api/v1/traffic/me/summary",
        "/api/v1/traffic/rules",
        "/api/v1/traffic/breakers",
        "/api/v1/ip-rotation-policies",
        "/api/v1/destruction-countdowns",
        "/api/v1/maintenance-locks",
        "/api/v1/cost/summary",
        "/api/v1/cost/budgets",
    ];
    for path in member_gets {
        let (st, body) = env
            .send_bearer(Method::GET, path, &env.member_a_token, None, None, None)
            .await?;
        assert_ne!(
            st,
            StatusCode::SERVICE_UNAVAILABLE,
            "GET {path} returned 503 unconfigured: {body}"
        );
        assert!(st.is_success(), "GET {path} expected 2xx, got {st}: {body}");
    }

    // Instance-scoped D02 / D03 / D04 / D05 / D07 routes
    for path in [
        format!("/api/v1/instances/{}", inst_id.0),
        format!("/api/v1/instances/{}/destroy-precheck", inst_id.0),
        format!("/api/v1/instances/{}/access", inst_id.0),
        format!("/api/v1/instances/{}/firewall", inst_id.0),
        format!("/api/v1/traffic/instances/{}", inst_id.0),
    ] {
        let (st, body) = env
            .send_bearer(Method::GET, &path, &env.member_a_token, None, None, None)
            .await?;
        assert_ne!(
            st,
            StatusCode::SERVICE_UNAVAILABLE,
            "GET {path} returned 503"
        );
        assert!(st.is_success(), "GET {path} expected 2xx, got {st}: {body}");
    }

    // D08 admin traffic overview + D32 orchestration status + tick
    for path in [
        "/api/v1/traffic/overview",
        "/api/v1/traffic/pools",
        "/api/v1/system/orchestration/status",
    ] {
        let (st, body) = env
            .send_bearer(Method::GET, path, &env.admin_token, None, None, None)
            .await?;
        assert!(st.is_success(), "admin GET {path} failed {st}: {body}");
    }

    // Non-admin must be forbidden from D32 orchestration endpoints
    let (st_forb, _) = env
        .send_bearer(
            Method::POST,
            "/api/v1/system/orchestration/tick",
            &env.member_a_token,
            None,
            None,
            Some(json!({})),
        )
        .await?;
    assert_eq!(st_forb, StatusCode::FORBIDDEN);

    let (st_tick, tick_body) = env
        .send_bearer(
            Method::POST,
            "/api/v1/system/orchestration/tick",
            &env.admin_token,
            None,
            None,
            Some(json!({ "batch_limit": 10 })),
        )
        .await?;
    assert_eq!(st_tick, StatusCode::OK, "tick response: {tick_body}");

    // Verify D04 require_read_scope + audit_logs on ssh-key download-private
    let (st_kp, kp_body) = env
        .send_bearer(
            Method::POST,
            "/api/v1/ssh-keys",
            &env.member_a_token,
            Some("d32-kp-1"),
            None,
            Some(json!({
                "name": "d32-key-1",
                "account_id": env.account_id.0.to_string(),
                "region": "us-east-1",
                "mode": "generate"
            })),
        )
        .await?;
    assert_eq!(st_kp, StatusCode::CREATED, "create ssh key: {kp_body}");
    let kp_id = kp_body["id"].as_str().expect("ssh key id");

    let (st_dl, _) = env
        .send_bearer(
            Method::POST,
            &format!("/api/v1/ssh-keys/{kp_id}/download-private"),
            &env.member_a_token,
            None,
            None,
            None,
        )
        .await?;
    assert_eq!(st_dl, StatusCode::OK);

    let audit_cnt: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM audit_logs WHERE action = 'ssh_key.download_private' AND actor_user_id = $1",
    )
    .bind(env.member_a_id)
    .fetch_one(&env.admin_pool)
    .await?;
    assert_eq!(audit_cnt, 1, "D04 download-private must emit audit_logs");

    env.cleanup().await;
    Ok(())
}

#[tokio::test]
async fn end_to_end_lifecycle_create_meter_ledger_policy_notice_countdown_destroy_tombstone(
) -> anyhow::Result<()> {
    let env = D32Env::setup(aligned_initial_time()).await?;
    let svc = env
        .runtime
        .services
        .as_ref()
        .expect("RuntimeServices initialized");

    // 1. Create instance via D01 POST /api/v1/instances (member_a session + confirmation token).
    let create_payload = json!({
        "account_id": env.account_id.0.to_string(),
        "region": "us-east-1",
        "availability_zone": "us-east-1a",
        "bundle_id": "nano_3_0",
        "blueprint_id": "ubuntu_24_04",
        "name_prefix": "d32-e2e",
        "alias_prefix": "d32-e2e",
        "count": 1,
        "generate_new_key": true,
        "ip_address_type": "dualstack",
        "protection_locked": true
    });
    let (st_create, b_create) = env
        .send_bearer(
            Method::POST,
            "/api/v1/instances",
            &env.member_a_token,
            Some("d32-e2e-create-1"),
            None,
            Some(create_payload),
        )
        .await?;
    assert_eq!(st_create, StatusCode::ACCEPTED, "create: {b_create}");
    let batch_id = b_create["batch_id"].as_str().expect("batch_id");

    // Run JobWorker once to execute create_instance batch via PreflightJobExecutor -> ComputeCreateService -> SimAwsSuite.
    let worker = JobWorker::new(
        "d32-e2e-worker",
        svc.job_queue.clone(),
        Arc::clone(&svc.job_executor),
    );
    let worked = worker.run_once(&env.shutdown).await?;
    assert!(worked, "worker must claim and execute create_instance job");

    let job_row = sqlx::query(
        "SELECT id, status, last_error_code, last_error_message, batch_id
         FROM jobs ORDER BY created_at DESC LIMIT 1",
    )
    .fetch_one(&env.admin_pool)
    .await?;
    assert_eq!(
        job_row.get::<String, _>("status"),
        "succeeded",
        "create_instance job failed: code={:?} msg={:?} batch_id={:?}",
        job_row.get::<Option<String>, _>("last_error_code"),
        job_row.get::<Option<String>, _>("last_error_message"),
        job_row.get::<Option<Uuid>, _>("batch_id"),
    );

    let inst_row = sqlx::query(
        "SELECT id, cloud_name, resource_generation, ip_address_type, destroy_protected
         FROM instances
         WHERE tenant_user_id = $1 AND deleted_at IS NULL
         ORDER BY created_at DESC LIMIT 1",
    )
    .bind(env.member_a_id)
    .fetch_one(&env.admin_pool)
    .await?;
    let inst_id = cp_core::InstanceId(inst_row.get("id"));
    let cloud_name: String = inst_row.get("cloud_name");
    let inst_gen: i64 = inst_row.get("resource_generation");
    assert_eq!(inst_row.get::<String, _>("ip_address_type"), "dualstack");
    assert!(inst_row.get::<bool, _>("destroy_protected"));

    let sim_inst = env
        .sim_aws
        .inspect_instance_direct(&env.aws_account_id, "us-east-1", &cloud_name)
        .expect("instance created in SimAwsSuite");
    assert_eq!(sim_inst.ip_address_type, IpAddressType::Dualstack);

    let active_quota: i32 = sqlx::query_scalar(
        "SELECT active_instances_count FROM user_quota_counters WHERE tenant_user_id = $1",
    )
    .bind(env.member_a_id)
    .fetch_one(&env.admin_pool)
    .await?;
    assert_eq!(
        active_quota, 1,
        "quota counter incremented after create batch {batch_id}"
    );

    // 2. Unlock protection & authorize auto-destroy via D03 PATCH /api/v1/instances/{id}/protection (super_admin + confirmation token)
    let unlock_params = canonical_protection_confirmation_params(inst_id, Some(false), Some(true));
    let unlock_tok = env
        .insert_confirmation_token(
            env.admin_id,
            "unlock_protection",
            &[ResourceGenerationRef {
                resource_type: ResourceKind::Instance,
                resource_id: inst_id.0.to_string(),
                generation: inst_gen,
            }],
            &unlock_params,
        )
        .await?;
    let (st_prot, b_prot) = env
        .send_admin_session(
            Method::PATCH,
            &format!("/api/v1/instances/{}/protection", inst_id.0),
            Some("d32-unlock-1"),
            Some(&unlock_tok),
            Some(json!({
                "protection_locked": false,
                "auto_destroy_authorized": true
            })),
        )
        .await?;
    assert_eq!(st_prot, StatusCode::OK, "unlock protection: {b_prot}");
    assert_eq!(b_prot["destroy_protected"], false);
    assert_eq!(b_prot["auto_destroy_authorized"], true);

    // 3. Create D28 traffic rule with SnapshotThenDestroy (3 consecutive buckets, 20 GB threshold, 10 min countdown)
    let rule_payload = json!({
        "scope_type": "instance",
        "scope_id": inst_id.0.to_string(),
        "auto_destroy_enabled": true,
        "countdown_minutes": 10,
        "snapshot_before_destroy": true,
        "consecutive_required": 3,
        "stale_after_seconds": 900,
        "enabled": true,
        "tiers": [
            {
                "tier_order": 1,
                "threshold_kind": "absolute_bytes",
                "threshold_value": 20_000_000_000_i64,
                "action_mode": "snapshot_then_destroy",
                "enabled": true
            }
        ]
    });
    let rule_tok = env
        .insert_confirmation_token(
            env.member_a_id,
            cp_http::routes::d28::ACTION_TRAFFIC_RULE_CREATE,
            &[],
            &rule_payload,
        )
        .await?;
    let (st_rule, b_rule) = env
        .send_session(
            Method::POST,
            "/api/v1/traffic/rules",
            Some("d32-rule-1"),
            Some(&rule_tok),
            Some(rule_payload),
        )
        .await?;
    assert_eq!(
        st_rule,
        StatusCode::CREATED,
        "create traffic rule: {b_rule}"
    );

    // 4. D16 last-emergency-channel delete & disable guard MUST block with 409 when D28 auto-destroy rule exists!
    let ch_target = [ResourceGenerationRef {
        resource_type: ResourceKind::User,
        resource_id: env.tg_channel_id.to_string(),
        generation: 1,
    }];
    let del_tok = env
        .insert_confirmation_token(
            env.member_a_id,
            "notification_channel.delete",
            &ch_target,
            &json!({}),
        )
        .await?;
    let (st_del_ch, b_del_ch) = env
        .send_session(
            Method::DELETE,
            &format!("/api/v1/notifications/channels/{}", env.tg_channel_id),
            Some("d32-del-last-ch"),
            Some(&del_tok),
            None,
        )
        .await?;
    assert_eq!(
        st_del_ch,
        StatusCode::CONFLICT,
        "must block deleting last emergency channel when D28 auto_destroy rule exists: {b_del_ch}"
    );

    let dis_body = json!({ "enabled": false });
    let dis_tok = env
        .insert_confirmation_token(
            env.member_a_id,
            "notification_channel.update",
            &ch_target,
            &dis_body,
        )
        .await?;
    let (st_dis_ch, b_dis_ch) = env
        .send_session(
            Method::PATCH,
            &format!("/api/v1/notifications/channels/{}", env.tg_channel_id),
            Some("d32-dis-last-ch"),
            Some(&dis_tok),
            Some(dis_body),
        )
        .await?;
    assert_eq!(
        st_dis_ch,
        StatusCode::CONFLICT,
        "must block disabling last emergency channel when D28 auto_destroy rule exists: {b_dis_ch}"
    );

    // 5. Feed 3 consecutive 300s metering buckets (>= 10 GB out + 1 GB in per bucket => >20 GB after 2 buckets, streak=3 on tick 3!)
    env.sim_aws.set_metric_mode(
        &env.aws_account_id,
        "us-east-1",
        &cloud_name,
        "NetworkIn",
        MetricSeriesMode::Normal {
            bytes_per_bucket: 1_000_000_000.0,
        },
    );
    env.sim_aws.set_metric_mode(
        &env.aws_account_id,
        "us-east-1",
        &cloud_name,
        "NetworkOut",
        MetricSeriesMode::Normal {
            bytes_per_bucket: 10_000_000_000.0,
        },
    );

    // Ensure created_at is at least 15 minutes in the past relative to tick 1..3 so buckets are non-stale
    env.sim_clock.advance_minutes(20);
    let r1 = svc
        .lifecycle_orchestrator
        .run_lifecycle_tick(LifecycleTickOptions::default())
        .await?;
    assert!(r1.metering_collected >= 1, "tick 1 metering: {r1:?}");
    assert!(r1.ledger_pools_reconciled >= 1, "tick 1 ledger: {r1:?}");
    assert_eq!(r1.countdowns_staged, 0, "streak=1 must not trigger yet");

    env.sim_clock.advance_seconds(300);
    let r2 = svc
        .lifecycle_orchestrator
        .run_lifecycle_tick(LifecycleTickOptions::default())
        .await?;
    assert_eq!(r2.countdowns_staged, 0, "streak=2 must not trigger yet");

    env.sim_clock.advance_seconds(300);
    let r3 = svc
        .lifecycle_orchestrator
        .run_lifecycle_tick(LifecycleTickOptions::default())
        .await?;
    assert_eq!(
        r3.countdowns_staged, 1,
        "tick 3 (streak=3) must stage countdown: {r3:?}"
    );
    assert_eq!(
        r3.pre_notices_dispatched, 1,
        "tick 3 must dispatch D16 critical pre-notice: {r3:?}"
    );
    assert_eq!(
        env.tg_server.recorded_requests().len(),
        1,
        "MockTelegramServer must receive pre-destruction notice"
    );

    // Verify D08 shared pool ledger reflects collected bytes
    let (st_pool, b_pool) = env
        .send_bearer(
            Method::GET,
            "/api/v1/traffic/pools",
            &env.admin_token,
            None,
            None,
            None,
        )
        .await?;
    assert_eq!(st_pool, StatusCode::OK);
    let pools_arr = b_pool["items"].as_array().expect("pools items array");
    assert!(!pools_arr.is_empty());
    assert!(
        pools_arr[0]["used_bytes"].as_i64().unwrap_or(0) > 20_000_000_000,
        "D08 pool ledger must reflect 300s metering bytes: {b_pool}"
    );

    // 6. Advance SimClock past 10-minute countdown -> tick 4 executes pre-destroy snapshot + DeleteInstance + Tombstone + Quota release!
    env.sim_clock.advance_minutes(11);
    let r4 = svc
        .lifecycle_orchestrator
        .run_lifecycle_tick(LifecycleTickOptions::default())
        .await?;
    assert_eq!(
        r4.countdowns_processed, 1,
        "tick 4 must process due countdown: {r4:?}"
    );

    // Verify instance tombstoned in DB, deleted in SimAwsSuite, pre-destroy snapshot created, quota released!
    let inst_after = sqlx::query("SELECT lifecycle_state, deleted_at FROM instances WHERE id = $1")
        .bind(inst_id.0)
        .fetch_one(&env.admin_pool)
        .await?;
    assert_eq!(inst_after.get::<String, _>("lifecycle_state"), "deleted");
    assert!(inst_after
        .get::<Option<DateTime<Utc>>, _>("deleted_at")
        .is_some());

    assert!(
        env.sim_aws
            .inspect_instance_direct(&env.aws_account_id, "us-east-1", &cloud_name)
            .is_none(),
        "instance must be deleted in SimAwsSuite"
    );
    assert_eq!(
        env.sim_aws
            .inspect_snapshots_direct(&env.aws_account_id, "us-east-1")
            .len(),
        1,
        "pre-destroy snapshot must be created"
    );

    let quota_after: i32 = sqlx::query_scalar(
        "SELECT active_instances_count FROM user_quota_counters WHERE tenant_user_id = $1",
    )
    .bind(env.member_a_id)
    .fetch_one(&env.admin_pool)
    .await?;
    assert_eq!(quota_after, 0, "quota slot must be released after destroy");

    let dc_status: String =
        sqlx::query_scalar("SELECT status FROM destruction_countdowns WHERE instance_id = $1")
            .bind(inst_id.0)
            .fetch_one(&env.admin_pool)
            .await?;
    assert_eq!(dc_status, "completed");

    env.cleanup().await;
    Ok(())
}

#[tokio::test]
async fn ip_rotation_dns_sync_schedule_snapshot_retention_and_maintenance_lock_stop(
) -> anyhow::Result<()> {
    let env = D32Env::setup(aligned_initial_time()).await?;
    let svc = env
        .runtime
        .services
        .as_ref()
        .expect("RuntimeServices initialized");
    let now = env.sim_clock.now_utc();

    let inst_a = env
        .seed_direct_instance(env.member_a_id, "d32-rot-1", "198.51.100.20", true, false)
        .await?;
    let inst_b = env
        .seed_direct_instance(env.member_a_id, "d32-lock-1", "198.51.100.30", true, false)
        .await?;

    // 1. Create D10 DNS binding for inst_a
    let (st_dns, b_dns) = env
        .send_bearer(
            Method::POST,
            "/api/v1/dns/bindings",
            &env.member_a_token,
            Some("d32-dns-bind-1"),
            None,
            Some(json!({
                "instance_id": inst_a.0.to_string(),
                "zone_id": env.dns_zone_id.to_string(),
                "fqdn": "rot.example.test",
                "record_mode": "a_only",
                "ttl": 60,
                "auto_withdraw_on_stop": true
            })),
        )
        .await?;
    assert_eq!(st_dns, StatusCode::CREATED, "create dns binding: {b_dns}");

    // 2. Seed due D29 IP rotation policy, due D09 schedule, and due D06 snapshot policy (with old snapshot to prune!)
    let rot_pol_id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO ip_rotation_policies (
            id, instance_id, tenant_user_id, cloud_account_id, resource_generation,
            is_enabled, interval_mode, cron_expr, iana_timezone, next_run_at
         ) VALUES ($1, $2, $3, $4, 1, true, 'cron', '0 * * * *', 'UTC', $5)",
    )
    .bind(rot_pol_id)
    .bind(inst_a.0)
    .bind(env.member_a_id)
    .bind(env.account_id.0)
    .bind(now - ChronoDuration::minutes(1))
    .execute(&env.admin_pool)
    .await?;

    let sched_id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO automation_schedules (
            id, tenant_user_id, cloud_account_id, instance_id, resource_generation, name,
            schedule_type, action_type, cron_expr, iana_timezone, is_paused, next_run_at
         ) VALUES ($1, $2, $3, $4, 1, 'd32-sched', 'cron', 'reboot', '0 * * * *', 'UTC', false, $5)",
    )
    .bind(sched_id)
    .bind(env.member_a_id)
    .bind(env.account_id.0)
    .bind(inst_b.0)
    .bind(now - ChronoDuration::minutes(1))
    .execute(&env.admin_pool)
    .await?;

    let snap_pol_id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO snapshot_policies (
            id, tenant_user_id, cloud_account_id, instance_id,
            cron_expr, timezone, retain_count, retain_days, enabled, next_run_at
         ) VALUES ($1, $2, $3, $4, '0 * * * *', 'UTC', 1, 7, true, $5)",
    )
    .bind(snap_pol_id)
    .bind(env.member_a_id)
    .bind(env.account_id.0)
    .bind(inst_b.0)
    .bind(now - ChronoDuration::minutes(1))
    .execute(&env.admin_pool)
    .await?;

    // Seed an older regular snapshot so retention pruning deletes it when the new snapshot is created
    sqlx::query(
        "INSERT INTO snapshots (
            tenant_user_id, cloud_account_id, region, source_instance_id, source_resource_generation,
            cloud_name, state, is_pre_destroy, retention_days, created_at
         ) VALUES ($1, $2, 'us-east-1', $3, 1, 'old-snap-d32', 'available', false, 7, $4)",
    )
    .bind(env.member_a_id)
    .bind(env.account_id.0)
    .bind(inst_b.0)
    .bind(now - ChronoDuration::days(10))
    .execute(&env.admin_pool)
    .await?;

    // Run one lifecycle tick
    let report = svc
        .lifecycle_orchestrator
        .run_lifecycle_tick(LifecycleTickOptions {
            run_metering: false,
            run_ledger: false,
            run_policies: false,
            run_countdowns: false,
            ..LifecycleTickOptions::default()
        })
        .await?;
    assert!(
        report.ip_rotations_triggered >= 1,
        "D29 scheduled IP rotation must run: {report:?}"
    );
    assert!(
        report.schedules_dispatched >= 1,
        "D09 scheduled claim must dispatch: {report:?}"
    );
    assert!(
        report.snapshot_policies_run >= 1,
        "D06 snapshot policy must run: {report:?}"
    );

    // Verify D29 rotated IP and D10 updated DNS
    let new_ip: String =
        sqlx::query_scalar("SELECT host(public_ipv4) FROM instances WHERE id = $1")
            .bind(inst_a.0)
            .fetch_one(&env.admin_pool)
            .await?;
    assert_ne!(new_ip, "198.51.100.20", "D29 must assign a new public IPv4");
    assert!(
        env.sim_dns
            .recorded_calls()
            .iter()
            .any(|c| c.service == "dns" && c.operation == "UpsertRecordMembers"),
        "D10 DNS binding must be updated after IP rotation"
    );

    // Verify D06 retention pruned old-snap-d32
    let old_deleted: Option<DateTime<Utc>> =
        sqlx::query_scalar("SELECT deleted_at FROM snapshots WHERE cloud_name = 'old-snap-d32'")
            .fetch_one(&env.admin_pool)
            .await?;
    assert!(old_deleted.is_some(), "expired old snapshot must be pruned");

    // 3. MaintenanceLock StopInstance check + breaker_emergency_force_stop bypass in PgCommandBus & PreflightJobExecutor
    sqlx::query(
        "INSERT INTO maintenance_locks (
            tenant_user_id, cloud_account_id, instance_id, lock_type, reason, created_by
         ) VALUES ($1, $2, $3, 'maintenance', 'd32-window', $4)",
    )
    .bind(env.member_a_id)
    .bind(env.account_id.0)
    .bind(inst_b.0)
    .bind(env.admin_id)
    .execute(&env.admin_pool)
    .await?;

    // Normal HTTP stop is blocked by MaintenanceLock with 409
    let (st_stop_blocked, b_stop_blocked) = env
        .send_bearer(
            Method::POST,
            &format!("/api/v1/instances/{}/stop", inst_b.0),
            &env.member_a_token,
            Some("d32-stop-blocked"),
            None,
            Some(json!({ "expected_generation": 1 })),
        )
        .await?;
    assert_eq!(st_stop_blocked, StatusCode::CONFLICT, "{b_stop_blocked}");

    // Also direct PgCommandBus normal stop is rejected
    let member_p = cp_core::AuthPrincipal {
        user_id: cp_core::UserId(env.member_a_id),
        external_id: env.member_a_id,
        username: "member_a_d32".to_string(),
        role: Role::Member,
        status: cp_core::UserStatus::Active,
        token_version: 1,
        identity_type: cp_core::AuthIdentityType::ApiToken,
        session_id: None,
        api_token_id: None,
        scopes: vec!["*".to_string()],
        iana_timezone: "UTC".to_string(),
        mfa_verified: false,
        last_reauth_at: None,
    };
    let bus_err = svc
        .c12_deps
        .bus
        .dispatch(CommandEnvelope {
            principal: member_p,
            request_id: cp_core::RequestId::new(),
            idempotency_key: None,
            confirmation_token: None,
            action: "stop".to_string(),
            target_resources: vec![ResourceGenerationRef {
                resource_type: ResourceKind::Instance,
                resource_id: inst_b.0.to_string(),
                generation: 1,
            }],
            payload: json!({}),
        })
        .await
        .unwrap_err();
    assert_eq!(bus_err.code, cp_core::ErrorCode::ResourceConflict);

    // D28 trip_breaker_lock enqueues stop_instance with safety_policy = breaker_emergency_force_stop -> PreflightJobExecutor executes despite MaintenanceLock!
    let rule_id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO traffic_rules (
            id, scope_type, tenant_user_id, cloud_account_id, instance_id, enabled, policy_version
         ) VALUES ($1, 'instance', $2, $3, $4, true, 1)",
    )
    .bind(rule_id)
    .bind(env.member_a_id)
    .bind(env.account_id.0)
    .bind(inst_b.0)
    .execute(&env.admin_pool)
    .await?;

    let (_, force_job_id_opt) = svc
        .d28_services
        .policy
        .repo()
        .trip_breaker_lock(&cp_db::repos::d28::TripBreakerInput {
            scope_type: "instance".to_string(),
            instance_id: Some(inst_b),
            tenant_user_id: Some(cp_core::UserId(env.member_a_id)),
            cloud_account_id: env.account_id,
            resource_generation: Some(1),
            billing_period_month: env.sim_clock.utc_billing_month(),
            consecutive_confirmations: 3,
            last_confirmed_bucket_end: Some(now),
            evidence_sealed: json!({ "rule_id": rule_id, "reason": "d32_emergency_stop" }),
            tripped_at: now,
            enqueue_force_stop: true,
            rule_id: Some(cp_core::TrafficRuleId(rule_id)),
            policy_version: Some(1),
            request_id: Some("req_d32_force_stop".to_string()),
        })
        .await?;
    let force_job_id = force_job_id_opt.expect("force stop job enqueued");

    // Claim and run pending jobs (first job may be the scheduled reboot from inst_b which is blocked by MaintenanceLock, then the Priority-0 force stop!)
    let worker = JobWorker::new(
        "d32-force-worker",
        svc.job_queue.clone(),
        Arc::clone(&svc.job_executor),
    );
    while worker.run_once(&env.shutdown).await? {}

    let force_status: String = sqlx::query_scalar("SELECT status FROM jobs WHERE id = $1")
        .bind(force_job_id.0)
        .fetch_one(&env.admin_pool)
        .await?;
    assert_eq!(
        force_status, "succeeded",
        "breaker_emergency_force_stop must succeed despite MaintenanceLock"
    );
    assert_eq!(
        env.sim_aws
            .inspect_instance_direct(&env.aws_account_id, "us-east-1", "d32-lock-1")
            .unwrap()
            .state,
        InstancePowerState::Stopped
    );

    // 4. Verify serve_on_listener graceful shutdown drains JobWorker, LeaseReaper, and LifecycleOrchestrator cleanly
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let rt_shutdown = CancellationToken::new();
    let srv_runtime = env.runtime.clone();
    let (tx, rx) = tokio::sync::oneshot::channel();
    let srv_handle =
        tokio::spawn(async move { serve_on_listener(listener, srv_runtime, Some(tx)).await });
    let _addr = rx.await?;
    env.shutdown.cancel();
    rt_shutdown.cancel();
    let shutdown_report = srv_handle.await??;
    assert!(shutdown_report.drained_cleanly);

    env.cleanup().await;
    Ok(())
}

#[test]
fn aws_lightsail_client_retry_and_timeout_contracts() {
    assert_eq!(mutation_retry_config().max_attempts(), 1);
    assert_eq!(read_only_retry_config().max_attempts(), 4);

    struct DummyCreds;
    #[cp_http::common::async_trait]
    impl AwsSdkCredentialSource for DummyCreds {
        async fn resolve_sdk_credentials(
            &self,
            _ctx: &cp_core::CloudCallContext,
        ) -> cp_core::CoreResult<ResolvedAwsSdkCredentials> {
            Ok(ResolvedAwsSdkCredentials::Workload)
        }
    }
    let client = AwsLightsailClient::with_credential_source(Arc::new(DummyCreds), "us-east-1");
    let dbg = format!("{client:?}");
    assert!(dbg.contains("has_credential_source: true"));
    let _ = Role::Member;
    let _ = Value::Null;
}
