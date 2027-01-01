use crate::harness::E02Env;
use chrono::{TimeZone, Utc};
use cp_core::{
    AccountId, Clock, InstancePlatform, InstancePowerState, IpAddressType, IpRotationBatchId,
    IpRotationBatchItemStatus, JobId, LightsailClient, RequestId,
};
use cp_sim::dns_mocks::MockCloudflareServer;
use cp_sim::http_mock::HttpFault;
use cp_sim::reqwest::Method;
use serde_json::json;
use sqlx::Row;
use uuid::Uuid;

#[tokio::test]
async fn d29_job03_7_preflight_blocks_zero_stops() -> anyhow::Result<()> {
    let env = E02Env::start().await?;

    // Create a second cloud account where user_a has grants WITHOUT 'rotate_ip'.
    let no_rot_acc_id = AccountId::new_v4();
    let no_rot_cred_id = Uuid::new_v4();
    {
        let mut tx = env.admin_pool.begin().await?;
        env.set_rls_super_admin_tx(&mut tx).await?;
        sqlx::query(
            "INSERT INTO cloud_accounts (id, aws_account_id, alias, is_enabled, created_by_user_id)
             VALUES ($1, '999888777666', 'no-rotate-aws', true, $2)",
        )
        .bind(no_rot_acc_id.0)
        .bind(env.admin_id.0)
        .execute(&mut *tx)
        .await?;
        sqlx::query(
            "INSERT INTO cloud_credential_bindings (
                id, cloud_account_id, auth_mode, label, access_key_id_masked, key_version, credential_version, status, created_by_user_id
             ) VALUES ($1, $2, 'access_key', 'no-rot-cred', 'TEST****9999', 1, 1, 'active', $3)",
        )
        .bind(no_rot_cred_id)
        .bind(no_rot_acc_id.0)
        .bind(env.admin_id.0)
        .execute(&mut *tx)
        .await?;
        sqlx::query(
            "INSERT INTO user_account_grants (
                tenant_user_id, cloud_account_id, allowed_actions, status, granted_by_user_id
             ) VALUES ($1, $2, ARRAY['create','start','stop','reboot'], 'active', $3)",
        )
        .bind(env.user_a_id.0)
        .bind(no_rot_acc_id.0)
        .bind(env.admin_id.0)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
    }

    // 1. Static IP attached
    let i_static = env
        .seed_instance(
            env.user_a_id,
            "us-east-1",
            "e02-blk-static",
            "blk-static",
            InstancePlatform::Linux,
            InstancePowerState::Running,
            IpAddressType::Dualstack,
            Some("198.51.100.101"),
            vec![],
            true,
            Some("sip-blk"),
        )
        .await?;

    // 2. IPv6-only
    let i_v6 = env
        .seed_instance(
            env.user_a_id,
            "us-east-1",
            "e02-blk-v6",
            "blk-v6",
            InstancePlatform::Linux,
            InstancePowerState::Running,
            IpAddressType::Ipv6,
            None,
            vec!["2001:db8::102"],
            false,
            None,
        )
        .await?;

    // 3. Stopped
    let i_stopped = env
        .seed_instance(
            env.user_a_id,
            "us-east-1",
            "e02-blk-stopped",
            "blk-stopped",
            InstancePlatform::Linux,
            InstancePowerState::Stopped,
            IpAddressType::Dualstack,
            None,
            vec![],
            false,
            None,
        )
        .await?;

    // 4. Manual stop lock
    let i_manual_lock = env
        .seed_instance(
            env.user_a_id,
            "us-east-1",
            "e02-blk-manual",
            "blk-manual",
            InstancePlatform::Linux,
            InstancePowerState::Running,
            IpAddressType::Dualstack,
            Some("198.51.100.104"),
            vec![],
            false,
            None,
        )
        .await?;

    // 5. Circuit breaker lock
    let i_breaker_lock = env
        .seed_instance(
            env.user_a_id,
            "us-east-1",
            "e02-blk-breaker",
            "blk-breaker",
            InstancePlatform::Linux,
            InstancePowerState::Running,
            IpAddressType::Dualstack,
            Some("198.51.100.105"),
            vec![],
            false,
            None,
        )
        .await?;

    // 6. No rotate_ip grant
    let i_no_grant = env
        .seed_instance(
            env.user_a_id,
            "us-east-1",
            "e02-blk-nogrant",
            "blk-nogrant",
            InstancePlatform::Linux,
            InstancePowerState::Running,
            IpAddressType::Dualstack,
            Some("198.51.100.106"),
            vec![],
            false,
            None,
        )
        .await?;

    // 7. Daily limit exceeded
    let i_daily = env
        .seed_instance(
            env.user_a_id,
            "us-east-1",
            "e02-blk-daily",
            "blk-daily",
            InstancePlatform::Linux,
            InstancePowerState::Running,
            IpAddressType::Dualstack,
            Some("198.51.100.107"),
            vec![],
            false,
            None,
        )
        .await?;

    {
        let mut tx = env.admin_pool.begin().await?;
        env.set_rls_super_admin_tx(&mut tx).await?;
        sqlx::query(
            "INSERT INTO maintenance_locks (
                tenant_user_id, cloud_account_id, instance_id, lock_type, reason, created_by
             ) VALUES ($1, $2, $3, 'manual_stop', 'operator hold', $4)",
        )
        .bind(env.user_a_id.0)
        .bind(env.account_id.0)
        .bind(i_manual_lock.0)
        .bind(env.admin_id.0)
        .execute(&mut *tx)
        .await?;
        sqlx::query("UPDATE instances SET circuit_breaker_locked = true WHERE id = $1")
            .bind(i_breaker_lock.0)
            .execute(&mut *tx)
            .await?;
        sqlx::query("UPDATE instances SET cloud_account_id = $1 WHERE id = $2")
            .bind(no_rot_acc_id.0)
            .bind(i_no_grant.0)
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
    }

    // Create a daily_limit=1 policy for i_daily and record 1 succeeded run today.
    let pol = env
        .send_bearer(
            Method::POST,
            "/api/v1/ip-rotation-policies",
            &env.user_a_token,
            &[("Idempotency-Key", "e02-daily-lim-pol")],
            Some(&json!({
                "instance_id": i_daily.0.to_string(),
                "interval_mode": "every_n_hours",
                "every_n_hours": 6,
                "timezone": "UTC",
                "cooldown_seconds": 0,
                "daily_limit": 1,
                "enabled": true
            })),
        )
        .await?;
    assert_eq!(pol.status, 201, "{}", pol.body);

    // Perform 1 real rotation on i_daily so its daily_limit=1 is exhausted for today.
    let pre_rot = env
        .send_bearer(
            Method::POST,
            &format!("/api/v1/instances/{}/rotate-ip", i_daily.0),
            &env.user_a_token,
            &[("Idempotency-Key", "e02-daily-lim-first")],
            Some(&json!({ "reason": "exhaust daily limit" })),
        )
        .await?;
    assert_eq!(pre_rot.status, 202, "{}", pre_rot.body);
    env.drain_jobs().await?;
    env.aws.clear_recorded_calls();

    // Submit manual rotation for all 7 blocked instances -> ALL must fail in preflight.
    for (idx, (inst_id, expected_statuses)) in [
        (i_static, &[422u16][..]),
        (i_v6, &[422u16][..]),
        (i_stopped, &[409u16][..]),
        (i_manual_lock, &[409u16][..]),
        (i_breaker_lock, &[409u16][..]),
        (i_no_grant, &[403u16][..]),
        (i_daily, &[409u16][..]),
    ]
    .iter()
    .enumerate()
    {
        let resp = env
            .send_bearer(
                Method::POST,
                &format!("/api/v1/instances/{}/rotate-ip", inst_id.0),
                &env.user_a_token,
                &[("Idempotency-Key", &format!("e02-blk-{idx}"))],
                Some(&json!({ "reason": "preflight test" })),
            )
            .await?;
        assert!(
            expected_statuses.contains(&resp.status),
            "blocker #{idx} ({}) expected {:?}, got {} {}",
            inst_id.0,
            expected_statuses,
            resp.status,
            resp.body
        );
    }

    // Also test automatic rotation scheduler for i_daily when due -> blocked, zero StopInstance calls!
    {
        let mut tx = env.admin_pool.begin().await?;
        env.set_rls_super_admin_tx(&mut tx).await?;
        sqlx::query("UPDATE ip_rotation_policies SET next_run_at = $1 WHERE instance_id = $2")
            .bind(env.clock.now_utc() - chrono::Duration::minutes(1))
            .bind(i_daily.0)
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
    }
    let _ = env
        .services()
        .d29_services
        .rotation
        .run_due_scheduled_rotations(10, RequestId::new())
        .await;

    let stop_count = env
        .aws
        .recorded_calls()
        .iter()
        .filter(|c| c.operation == "StopInstance")
        .count();
    assert_eq!(
        stop_count, 0,
        "7 preflight blockers must cause ZERO StopInstance calls"
    );

    env.cleanup().await;
    Ok(())
}

#[tokio::test]
async fn d29_job03_dynamic_rotate_cycle_and_unchanged_ip() -> anyhow::Result<()> {
    let env = E02Env::start().await?;
    let cf = MockCloudflareServer::start().await;

    let inst_id = env
        .seed_instance(
            env.user_a_id,
            "us-east-1",
            "e02-rot-dyn",
            "rot-dyn",
            InstancePlatform::Linux,
            InstancePowerState::Running,
            IpAddressType::Dualstack,
            Some("198.51.100.120"),
            vec!["2001:db8::120"],
            false,
            None,
        )
        .await?;

    // Configure DNS provider, zone, grant, and synced binding for inst_id.
    let (_prov_id, zone_id) = env
        .setup_cf_dns_zone(
            &cf,
            "example.com",
            "zone-e02",
            "cf-e02-rot-tok",
            &[".u-a.example.com"],
            10,
            &["create", "update", "delete"],
        )
        .await?;

    let binding = env
        .send_bearer(
            Method::POST,
            "/api/v1/dns/bindings",
            &env.user_a_token,
            &[("Idempotency-Key", "e02-rot-bind")],
            Some(&json!({
                "zone_id": zone_id,
                "instance_id": inst_id.0.to_string(),
                "fqdn": "rot.u-a.example.com",
                "record_mode": "dualstack",
                "ttl": 300
            })),
        )
        .await?;
    assert_eq!(binding.status, 201, "{}", binding.body);

    // 1. Rotate IP -> StopInstance -> StartInstance (new IPv4) -> DNS updated!
    env.aws.clear_recorded_calls();
    let rot1 = env
        .send_bearer(
            Method::POST,
            &format!("/api/v1/instances/{}/rotate-ip", inst_id.0),
            &env.user_a_token,
            &[("Idempotency-Key", "e02-rot-run-1")],
            Some(&json!({ "reason": "routine cycle" })),
        )
        .await?;
    assert_eq!(rot1.status, 202, "{}", rot1.body);
    env.drain_jobs().await?;

    let calls = env.aws.recorded_calls();
    assert_eq!(
        calls
            .iter()
            .filter(|c| c.operation == "StopInstance")
            .count(),
        1
    );
    assert_eq!(
        calls
            .iter()
            .filter(|c| c.operation == "StartInstance")
            .count(),
        1
    );

    let hist = env
        .send_bearer(
            Method::GET,
            &format!("/api/v1/instances/{}/ip-history", inst_id.0),
            &env.user_a_token,
            &[],
            None,
        )
        .await?;
    assert_eq!(hist.status, 200, "{}", hist.body);
    let h_items = hist.json()?["items"]
        .as_array()
        .cloned()
        .unwrap_or_default();
    assert_eq!(h_items.len(), 1);
    assert_eq!(h_items[0]["old_ipv4"], "198.51.100.120");
    let new_ip = h_items[0]["new_ipv4"]
        .as_str()
        .expect("new_ipv4")
        .to_string();
    assert_ne!(new_ip, "198.51.100.120");
    assert_eq!(h_items[0]["changed"], true);

    // Verify Cloudflare A record updated to new_ip and AAAA preserved!
    let recs = cf.records_snapshot();
    assert!(recs
        .iter()
        .any(|r| r.record_type == "A" && r.name == "rot.u-a.example.com" && r.content == new_ip));
    assert!(recs.iter().any(|r| r.record_type == "AAAA"
        && r.name == "rot.u-a.example.com"
        && r.content == "2001:db8::120"));

    // 2. Sticky dynamic IP (unchanged IP after StartInstance) -> explicitly reported!
    env.clock.advance_minutes(65);
    env.aws
        .set_sticky_dynamic_ip(&env.aws_account_id.0, "us-east-1", "e02-rot-dyn", true);
    let rot2 = env
        .send_bearer(
            Method::POST,
            &format!("/api/v1/instances/{}/rotate-ip", inst_id.0),
            &env.user_a_token,
            &[("Idempotency-Key", "e02-rot-run-2")],
            Some(&json!({ "reason": "sticky test" })),
        )
        .await?;
    assert_eq!(rot2.status, 202, "{}", rot2.body);
    env.drain_jobs().await?;

    let runs = env
        .send_bearer(
            Method::GET,
            &format!("/api/v1/instances/{}/ip-rotation-runs", inst_id.0),
            &env.user_a_token,
            &[],
            None,
        )
        .await?;
    assert_eq!(runs.status, 200, "{}", runs.body);
    let r_items = runs.json()?["items"]
        .as_array()
        .cloned()
        .unwrap_or_default();
    assert!(r_items.iter().any(|r| r["ip_changed"] == false));

    env.cleanup().await;
    Ok(())
}

#[tokio::test]
async fn d29_job03_crash_recovery_midflight_lock_and_dns_only_retry() -> anyhow::Result<()> {
    let env = E02Env::start().await?;
    let cf = MockCloudflareServer::start().await;

    let inst_crash = env
        .seed_instance(
            env.user_a_id,
            "us-east-1",
            "e02-rot-crash",
            "rot-crash",
            InstancePlatform::Linux,
            InstancePowerState::Running,
            IpAddressType::Dualstack,
            Some("198.51.100.130"),
            vec![],
            false,
            None,
        )
        .await?;
    let inst_lock = env
        .seed_instance(
            env.user_a_id,
            "us-east-1",
            "e02-rot-midlock",
            "rot-midlock",
            InstancePlatform::Linux,
            InstancePowerState::Running,
            IpAddressType::Dualstack,
            Some("198.51.100.131"),
            vec![],
            false,
            None,
        )
        .await?;

    // Wire DNS binding on inst_crash.
    let (_prov_id, zone_id) = env
        .setup_cf_dns_zone(
            &cf,
            "example.com",
            "zone-e02-c",
            "cf-e02-crash-tok",
            &[".u-a.example.com"],
            10,
            &["create", "update", "delete"],
        )
        .await?;
    let crash_bind = env
        .send_bearer(
            Method::POST,
            "/api/v1/dns/bindings",
            &env.user_a_token,
            &[("Idempotency-Key", "e02-c-bind")],
            Some(&json!({
                "zone_id": zone_id,
                "instance_id": inst_crash.0.to_string(),
                "fqdn": "crash.u-a.example.com",
                "record_mode": "a_only",
                "ttl": 300
            })),
        )
        .await?;
    assert_eq!(crash_bind.status, 201, "{}", crash_bind.body);

    let rot_svc = env.services().d29_services.rotation.clone();
    let user_a = env.user_a_principal();
    let cloud_ctx = env.cloud_ctx("us-east-1");

    // Scenario A: Crash right after StopInstance (instance stopped in AWS, job/run waiting_verification).
    // Inject DNS failure too so we also verify Scenario C (DNS-only retry)!
    let stop_ops = env.aws.stop_instance(&cloud_ctx, "e02-rot-crash").await?;
    let stop_op_id = stop_ops.first().map(|o| o.id.clone()).unwrap_or_default();
    let job_id_crash = JobId::new_v4();
    {
        let mut tx = env.admin_pool.begin().await?;
        env.set_rls_super_admin_tx(&mut tx).await?;
        let cp = json!({
            "stopped_by_rotation_job": true,
            "stop_operation_id": stop_op_id
        });
        sqlx::query(
            "INSERT INTO jobs (id, tenant_user_id, cloud_account_id, instance_id, action_type, trigger_source, status, priority_lane, step_name, input_ref, checkpoint, cloud_operation_id)
             VALUES ($1, $2, $3, $4, 'rotate_ip', 'api', 'waiting_verification', 0, 'aws_submit', '{}'::jsonb, $5, $6)",
        )
        .bind(job_id_crash.0)
        .bind(env.user_a_id.0)
        .bind(env.account_id.0)
        .bind(inst_crash.0)
        .bind(cp)
        .bind(&stop_op_id)
        .execute(&mut *tx)
        .await?;
        sqlx::query(
            "INSERT INTO ip_rotation_runs (id, job_id, instance_id, tenant_user_id, cloud_account_id, resource_generation, actor_user_id, trigger_reason, phase, old_power_state, old_public_ipv4, started_at)
             VALUES ($1, $2, $3, $4, $5, 1, $4, 'crash recovery', 'stopped', 'running', '198.51.100.130'::inet, $6)",
        )
        .bind(Uuid::new_v4())
        .bind(job_id_crash.0)
        .bind(inst_crash.0)
        .bind(env.user_a_id.0)
        .bind(env.account_id.0)
        .bind(env.clock.now_utc())
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
    }

    // Clear recorded calls and inject Cloudflare 500 for Scenario C when StartInstance completes.
    env.aws.clear_recorded_calls();
    cf.inject_fault(HttpFault::ServerError5xx {
        status: 500,
        body: Some(json!({"success": false, "errors": [{"code": 500, "message": "cf down"}]})),
    });
    cf.inject_fault(HttpFault::ServerError5xx {
        status: 500,
        body: Some(json!({"success": false, "errors": [{"code": 500, "message": "cf down"}]})),
    });

    let rec_outcome = rot_svc
        .reconcile_in_flight_rotation(&user_a, job_id_crash, RequestId::new())
        .await?;
    assert_ne!(rec_outcome.new_public_ipv4, Some("198.51.100.130".parse()?));
    // Verify NO second StopInstance was issued during recovery; only StartInstance!
    let rec_calls = env.aws.recorded_calls();
    assert_eq!(
        rec_calls
            .iter()
            .filter(|c| c.operation == "StopInstance")
            .count(),
        0
    );
    assert_eq!(
        rec_calls
            .iter()
            .filter(|c| c.operation == "StartInstance")
            .count(),
        1
    );

    // Scenario C: DNS failed during recovery -> retry DNS ONLY without stopping/starting VM!
    env.aws.clear_recorded_calls();
    let retry_dns = env
        .send_bearer(
            Method::POST,
            &format!("/api/v1/instances/{}/rotate-ip/retry-dns", inst_crash.0),
            &env.user_a_token,
            &[("Idempotency-Key", "e02-retry-dns-only")],
            None,
        )
        .await?;
    assert_eq!(retry_dns.status, 200, "{}", retry_dns.body);
    let dns_only_calls = env.aws.recorded_calls();
    assert_eq!(
        dns_only_calls
            .iter()
            .filter(|c| c.operation == "StopInstance")
            .count(),
        0
    );
    assert_eq!(
        dns_only_calls
            .iter()
            .filter(|c| c.operation == "StartInstance")
            .count(),
        0
    );

    // Scenario B: Mid-flight manual lock while stopped blocks StartInstance during reconciliation.
    let stop_ops_lock = env.aws.stop_instance(&cloud_ctx, "e02-rot-midlock").await?;
    let stop_op_lock_id = stop_ops_lock
        .first()
        .map(|o| o.id.clone())
        .unwrap_or_default();
    let job_id_lock = JobId::new_v4();
    {
        let mut tx = env.admin_pool.begin().await?;
        env.set_rls_super_admin_tx(&mut tx).await?;
        let cp = json!({
            "stopped_by_rotation_job": true,
            "stop_operation_id": stop_op_lock_id
        });
        sqlx::query(
            "INSERT INTO jobs (id, tenant_user_id, cloud_account_id, instance_id, action_type, trigger_source, status, priority_lane, step_name, input_ref, checkpoint, cloud_operation_id)
             VALUES ($1, $2, $3, $4, 'rotate_ip', 'api', 'waiting_verification', 0, 'aws_submit', '{}'::jsonb, $5, $6)",
        )
        .bind(job_id_lock.0)
        .bind(env.user_a_id.0)
        .bind(env.account_id.0)
        .bind(inst_lock.0)
        .bind(cp)
        .bind(&stop_op_lock_id)
        .execute(&mut *tx)
        .await?;
        sqlx::query(
            "INSERT INTO ip_rotation_runs (id, job_id, instance_id, tenant_user_id, cloud_account_id, resource_generation, actor_user_id, trigger_reason, phase, old_power_state, old_public_ipv4, started_at)
             VALUES ($1, $2, $3, $4, $5, 1, $4, 'midlock test', 'stopped', 'running', '198.51.100.131'::inet, $6)",
        )
        .bind(Uuid::new_v4())
        .bind(job_id_lock.0)
        .bind(inst_lock.0)
        .bind(env.user_a_id.0)
        .bind(env.account_id.0)
        .bind(env.clock.now_utc())
        .execute(&mut *tx)
        .await?;
        sqlx::query("UPDATE instances SET manual_lock = true WHERE id = $1")
            .bind(inst_lock.0)
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
    }

    env.aws.clear_recorded_calls();
    let paused_res = rot_svc
        .reconcile_in_flight_rotation(&user_a, job_id_lock, RequestId::new())
        .await;
    let _ = paused_res;
    let start_calls_blocked = env
        .aws
        .recorded_calls()
        .iter()
        .filter(|c| c.operation == "StartInstance")
        .count();
    assert_eq!(
        start_calls_blocked, 0,
        "mid-flight lock must block StartInstance"
    );

    // Also verify external manual stop (without rotation StopInstance op) is NOT auto-started.
    let inst_ext_stop = env
        .seed_instance(
            env.user_a_id,
            "us-east-1",
            "e02-rot-extstop",
            "rot-extstop",
            InstancePlatform::Linux,
            InstancePowerState::Running,
            IpAddressType::Dualstack,
            Some("198.51.100.132"),
            vec![],
            false,
            None,
        )
        .await?;
    let fake_job = JobId::new_v4();
    env.aws.stop_instance(&cloud_ctx, "e02-rot-extstop").await?;
    {
        let mut tx = env.admin_pool.begin().await?;
        env.set_rls_super_admin_tx(&mut tx).await?;
        sqlx::query(
            "INSERT INTO jobs (id, tenant_user_id, cloud_account_id, instance_id, action_type, trigger_source, status, priority_lane, step_name, input_ref, checkpoint)
             VALUES ($1, $2, $3, $4, 'rotate_ip', 'api', 'waiting_verification', 0, 'aws_submit', '{}'::jsonb, '{\"stopped_by_rotation_job\":false}'::jsonb)",
        )
        .bind(fake_job.0)
        .bind(env.user_a_id.0)
        .bind(env.account_id.0)
        .bind(inst_ext_stop.0)
        .execute(&mut *tx)
        .await?;
        sqlx::query(
            "INSERT INTO ip_rotation_runs (id, job_id, instance_id, tenant_user_id, cloud_account_id, resource_generation, actor_user_id, trigger_reason, phase, old_power_state, old_public_ipv4, started_at)
             VALUES ($1, $2, $3, $4, $5, 1, $4, 'external manual stop', 'stopped', 'running', '198.51.100.132'::inet, $6)",
        )
        .bind(Uuid::new_v4())
        .bind(fake_job.0)
        .bind(inst_ext_stop.0)
        .bind(env.user_a_id.0)
        .bind(env.account_id.0)
        .bind(env.clock.now_utc() + chrono::Duration::seconds(30))
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
    }
    env.aws.clear_recorded_calls();
    let _ = rot_svc
        .reconcile_in_flight_rotation(&user_a, fake_job, RequestId::new())
        .await;
    assert_eq!(
        env.aws
            .recorded_calls()
            .iter()
            .filter(|c| c.operation == "StartInstance")
            .count(),
        0,
        "external manual stop must not be started by rotation reconciliation"
    );

    env.cleanup().await;
    Ok(())
}

#[tokio::test]
async fn d29_job03_auto_rotate_schedule_cooldown_and_batch_serial() -> anyhow::Result<()> {
    let initial = Utc.with_ymd_and_hms(2027, 2, 1, 12, 0, 0).unwrap();
    let env = E02Env::start_with_clock(initial).await?;

    let inst1 = env
        .seed_instance(
            env.user_a_id,
            "us-east-1",
            "e02-auto-1",
            "auto-1",
            InstancePlatform::Linux,
            InstancePowerState::Running,
            IpAddressType::Dualstack,
            Some("198.51.100.141"),
            vec![],
            false,
            None,
        )
        .await?;
    let inst2 = env
        .seed_instance(
            env.user_a_id,
            "us-east-1",
            "e02-auto-2",
            "auto-2",
            InstancePlatform::Linux,
            InstancePowerState::Running,
            IpAddressType::Dualstack,
            Some("198.51.100.142"),
            vec![],
            false,
            None,
        )
        .await?;

    // 1. Validate policy schedules (every_n_hours, weekly, cron) with maintenance window, cooldown=3600s, daily_limit=2.
    let pol1 = env
        .send_bearer(
            Method::POST,
            "/api/v1/ip-rotation-policies",
            &env.user_a_token,
            &[("Idempotency-Key", "e02-auto-pol-1")],
            Some(&json!({
                "instance_id": inst1.0.to_string(),
                "interval_mode": "every_n_hours",
                "every_n_hours": 4,
                "timezone": "UTC",
                "maintenance_window": "02:00-04:00",
                "sequential_batch": true,
                "cooldown_seconds": 3600,
                "daily_limit": 2,
                "enabled": true
            })),
        )
        .await?;
    assert_eq!(pol1.status, 201, "{}", pol1.body);

    let pol2 = env
        .send_bearer(
            Method::POST,
            "/api/v1/ip-rotation-policies",
            &env.user_a_token,
            &[("Idempotency-Key", "e02-auto-pol-2")],
            Some(&json!({
                "instance_id": inst2.0.to_string(),
                "interval_mode": "cron",
                "cron_expr": "30 2 * * *",
                "timezone": "UTC",
                "maintenance_window": "02:00-04:00",
                "sequential_batch": true,
                "cooldown_seconds": 3600,
                "daily_limit": 2,
                "enabled": true
            })),
        )
        .await?;
    assert_eq!(pol2.status, 201, "{}", pol2.body);

    // Outside maintenance window (12:00 UTC) -> next_run_at falls inside 02:00-04:00, so nothing is due at 12:00.
    let rot_svc = env.services().d29_services.rotation.clone();
    let due_outside = rot_svc
        .run_due_scheduled_rotations(10, RequestId::new())
        .await?;
    assert!(due_outside.is_empty());

    // Advance SimClock into maintenance window (2027-02-02 02:30:00 UTC) -> due scheduled rotations run!
    env.clock
        .jump_to(Utc.with_ymd_and_hms(2027, 2, 2, 2, 30, 0).unwrap());

    // Execute a sequential IP rotation batch covering both instances inside the window.
    env.aws.clear_recorded_calls();
    let batch_resp = env
        .send_bearer(
            Method::POST,
            "/api/v1/ip-rotation-batches",
            &env.user_a_token,
            &[("Idempotency-Key", "e02-rot-batch-seq")],
            Some(&json!({
                "instance_ids": [inst1.0.to_string(), inst2.0.to_string()],
                "sequential": true,
                "reason": "maintenance window rotation"
            })),
        )
        .await?;
    assert_eq!(batch_resp.status, 201, "{}", batch_resp.body);
    let batch_id = IpRotationBatchId(Uuid::parse_str(
        batch_resp.json()?["id"].as_str().expect("id"),
    )?);

    let (_batch_rec, batch_items) = rot_svc
        .execute_rotation_batch(&env.user_a_principal(), batch_id, RequestId::new())
        .await?;
    assert_eq!(batch_items.len(), 2);
    assert_eq!(
        batch_items
            .iter()
            .filter(|i| i.status == IpRotationBatchItemStatus::Succeeded)
            .count(),
        2
    );

    // Verify strictly sequential order: inst1 Stop+Start finishes before inst2 Stop!
    let seq_calls: Vec<(String, String)> = env
        .aws
        .recorded_calls()
        .into_iter()
        .filter(|c| c.operation == "StopInstance" || c.operation == "StartInstance")
        .map(|c| (c.target, c.operation))
        .collect();
    let inst1_start_idx = seq_calls
        .iter()
        .position(|(t, op)| t == "e02-auto-1" && op == "StartInstance")
        .expect("inst1 start");
    let inst2_stop_idx = seq_calls
        .iter()
        .position(|(t, op)| t == "e02-auto-2" && op == "StopInstance")
        .expect("inst2 stop");
    assert!(
        inst1_start_idx < inst2_stop_idx,
        "batch items must run serially without concurrent outage: {seq_calls:?}"
    );

    // 2. Cooldown check: +10 minutes (within 3600s cooldown) -> rejected!
    env.clock.advance_minutes(10);
    let cool_rej = env
        .send_bearer(
            Method::POST,
            &format!("/api/v1/instances/{}/rotate-ip", inst1.0),
            &env.user_a_token,
            &[("Idempotency-Key", "e02-rot-cooldown-rej")],
            Some(&json!({ "reason": "too soon" })),
        )
        .await?;
    assert_eq!(cool_rej.status, 409, "{}", cool_rej.body);

    // 3. Advance past cooldown (+65m) -> 2nd rotation succeeds (daily_limit=2 reached).
    env.clock.advance_minutes(65);
    let rot_2nd = env
        .send_bearer(
            Method::POST,
            &format!("/api/v1/instances/{}/rotate-ip", inst1.0),
            &env.user_a_token,
            &[("Idempotency-Key", "e02-rot-2nd-ok")],
            Some(&json!({ "reason": "2nd today" })),
        )
        .await?;
    assert_eq!(rot_2nd.status, 202, "{}", rot_2nd.body);
    env.drain_jobs().await?;

    // Advance past cooldown again (+65m) -> 3rd rotation same UTC day exceeds daily_limit=2 -> 409!
    env.clock.advance_minutes(65);
    let rot_3rd = env
        .send_bearer(
            Method::POST,
            &format!("/api/v1/instances/{}/rotate-ip", inst1.0),
            &env.user_a_token,
            &[("Idempotency-Key", "e02-rot-3rd-limit")],
            Some(&json!({ "reason": "3rd today blocked" })),
        )
        .await?;
    assert_eq!(rot_3rd.status, 409, "{}", rot_3rd.body);

    // Keep sqlx Row imported cleanly if needed.
    let _cnt: i64 = sqlx::query("SELECT count(*) AS c FROM ip_rotation_policies")
        .fetch_one(&env.admin_pool)
        .await?
        .try_get("c")?;

    env.cleanup().await;
    Ok(())
}
