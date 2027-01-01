use super::harness::{dt, E03Env};
use chrono::Duration as ChronoDuration;
use cp_core::{
    BucketStatus, DestructionState, DestructionTriggerPath, DnsBindingId, DnsProviderId,
    DnsZoneGrantId, InstancePowerState, MeteringRepo, ResourceGenerationRef, ResourceKind, Role,
    StaticIpId, TrafficMetricBucket,
};
use cp_db::db::{begin_rls_tx, begin_worker_tx, DbContext};
use cp_db::repos::d07::D07Repo;
use cp_db::repos::d30::{CreateCountdownInput, CreateCountdownOutcome};
use cp_domain::compute::destroy::{
    canonical_batch_destroy_confirmation_params, canonical_destroy_confirmation_params,
    canonical_protection_confirmation_params,
};
use cp_domain::metering::core::billing_period_bounds;
use cp_domain::policies::destruction::system_scheduler_principal;
use cp_http::common::http::Method;
use cp_http::common::http::StatusCode;
use cp_sim::{FaultTarget, SimFault};
use serde_json::json;
use uuid::Uuid;

/// CP-VM03-001: Remove monitoring is admin-only, previews DNS/protection, preserves cloud instance,
/// ownership, historical traffic/cost, disables auto policies, excludes from sync scan, and allows
/// explicit re-monitoring.
pub async fn run_vm03_remove_monitoring_admin_only_and_preserve() -> anyhow::Result<()> {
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
        .seed_cloud_account(&admin, aws_acc, "prod-vm03-1")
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

    let inst = env
        .seed_instance_both(
            acct,
            aws_acc,
            Some(alice.user_id),
            "us-east-1",
            "vm03-inst-a",
            "nano_3_0",
            "nano_3_0",
            InstancePowerState::Running,
            true,
            false,
            now - ChronoDuration::days(5),
        )
        .await?;

    // Seed DDNS binding, automation schedule, snapshot policy, and historical traffic bucket
    let dns_provider_id = DnsProviderId::new_v4();
    let dns_grant_id = DnsZoneGrantId::new_v4();
    let dns_binding_id = DnsBindingId::new_v4();
    {
        let mut tx = begin_rls_tx(
            &env.pools.app,
            DbContext::for_user(admin.user_id, Role::SuperAdmin),
        )
        .await?;
        sqlx::query(
            "INSERT INTO dns_providers (id, owner_user_id, provider_type, name, config_json, encrypted_secrets, key_version, nonce)
             VALUES ($1, $2, 'custom_webhook', 'wh-vm03', '{}'::jsonb, $3, 1, $4)",
        )
        .bind(dns_provider_id.0)
        .bind(admin.user_id.0)
        .bind(vec![1u8, 2, 3, 4])
        .bind(vec![0u8; 12])
        .execute(&mut *tx)
        .await?;
        sqlx::query(
            "INSERT INTO dns_zone_grants (id, dns_provider_id, tenant_user_id, zone_name, granted_by_user_id)
             VALUES ($1, $2, $3, 'example.test', $4)",
        )
        .bind(dns_grant_id.0)
        .bind(dns_provider_id.0)
        .bind(alice.user_id.0)
        .bind(admin.user_id.0)
        .execute(&mut *tx)
        .await?;
        sqlx::query(
            "INSERT INTO dns_bindings (id, tenant_user_id, cloud_account_id, instance_id, resource_generation, dns_provider_id, dns_zone_grant_id, fqdn, record_mode, status, withdraw_on_stop_or_delete)
             VALUES ($1, $2, $3, $4, 1, $5, $6, 'vm03a.example.test', 'dualstack', 'synced', true)",
        )
        .bind(dns_binding_id.0)
        .bind(alice.user_id.0)
        .bind(acct.0)
        .bind(inst.id.0)
        .bind(dns_provider_id.0)
        .bind(dns_grant_id.0)
        .execute(&mut *tx)
        .await?;
        sqlx::query(
            "INSERT INTO automation_schedules (tenant_user_id, cloud_account_id, instance_id, resource_generation, name, schedule_type, action_type, next_run_at, is_paused)
             VALUES ($1, $2, $3, 1, 'sched-vm03-a', 'daily', 'stop', $4, false)",
        )
        .bind(alice.user_id.0)
        .bind(acct.0)
        .bind(inst.id.0)
        .bind(now + ChronoDuration::hours(1))
        .execute(&mut *tx)
        .await?;
        sqlx::query(
            "INSERT INTO snapshot_policies (tenant_user_id, cloud_account_id, instance_id, cron_expr, retain_count, retain_days, enabled)
             VALUES ($1, $2, $3, '0 3 * * *', 3, 7, true)",
        )
        .bind(alice.user_id.0)
        .bind(acct.0)
        .bind(inst.id.0)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
    }

    let d07_repo = D07Repo::with_scanner_pool(env.pools.app.clone(), env.pools.scanner.clone());
    d07_repo
        .upsert_buckets_300s(&[TrafficMetricBucket {
            instance_id: inst.id,
            tenant_user_id: Some(alice.user_id),
            cloud_account_id: acct,
            resource_generation: 1,
            billing_period_month: billing_period_bounds(now).month,
            bucket_start: dt(2027, 2, 10, 11, 50, 0),
            bucket_end: dt(2027, 2, 10, 11, 55, 0),
            bytes_in: Some(10_000),
            bytes_out: Some(25_000),
            data_quality: BucketStatus::Valid,
            source: "lightsail_5m".to_string(),
            revision: 1,
        }])
        .await?;

    // 1. Regular user Alice attempts remove monitoring -> 403 Forbidden
    let (st_mem, _, _) = env
        .request(
            Method::POST,
            &format!("/api/v1/instances/{}/unmonitor", inst.id.0),
            Some(&alice),
            None,
            None,
            None,
            Some(json!({ "withdraw_dns": true, "reason": "member attempt" })),
        )
        .await?;
    assert_eq!(st_mem, StatusCode::FORBIDDEN);

    // 2. Admin previews protection & managed DNS via destroy-precheck
    let (st_pre, _, pre_body) = env
        .request(
            Method::GET,
            &format!("/api/v1/instances/{}/destroy-precheck", inst.id.0),
            Some(&admin),
            None,
            None,
            None,
            None,
        )
        .await?;
    assert_eq!(st_pre, StatusCode::OK, "precheck: {pre_body}");
    assert_eq!(pre_body["destroy_protected"], true);
    assert_eq!(
        pre_body["dependent_dns_bindings"].as_array().unwrap().len(),
        1
    );

    // Admin confirms remove monitoring
    let (st_adm, _, unmon_body) = env
        .request(
            Method::POST,
            &format!("/api/v1/instances/{}/unmonitor", inst.id.0),
            Some(&admin),
            None,
            None,
            Some("e03-vm03-unmon-1"),
            Some(json!({ "withdraw_dns": true, "reason": "hand over to manual ops" })),
        )
        .await?;
    assert_eq!(st_adm, StatusCode::OK, "unmonitor: {unmon_body}");
    assert_eq!(unmon_body["cloud_instance_retained"], true);
    assert_eq!(unmon_body["instance"]["monitoring_excluded"], true);
    assert_eq!(unmon_body["instance"]["lifecycle_state"], "unmonitored");
    assert_eq!(
        unmon_body["instance"]["tenant_user_id"].as_str(),
        Some(alice.user_id.0.to_string().as_str())
    );

    // 3. AWS instance continues running; DeleteInstance NEVER called; ownership & historical traffic preserved; auto policies disabled
    let cloud_inst = env
        .sim
        .inspect_instance_direct(aws_acc, "us-east-1", "vm03-inst-a")
        .expect("cloud instance must survive unmonitor");
    assert_eq!(cloud_inst.state, InstancePowerState::Running);
    assert_eq!(
        env.sim
            .recorded_calls()
            .iter()
            .filter(|c| c.operation == "DeleteInstance")
            .count(),
        0
    );

    let (st_traf, _, traf_body) = env
        .request(
            Method::GET,
            &format!("/api/v1/traffic/instances/{}?preset=this_month", inst.id.0),
            Some(&alice),
            None,
            None,
            None,
            None,
        )
        .await?;
    assert_eq!(st_traf, StatusCode::OK, "historical traffic: {traf_body}");
    assert_eq!(traf_body["total_bytes"], 35_000);

    {
        let mut tx = begin_worker_tx(&env.pools.system).await?;
        let sched_paused: bool =
            sqlx::query_scalar("SELECT is_paused FROM automation_schedules WHERE instance_id = $1")
                .bind(inst.id.0)
                .fetch_one(&mut *tx)
                .await?;
        assert!(
            sched_paused,
            "automation schedule must be paused on unmonitor"
        );
        let snap_enabled: bool =
            sqlx::query_scalar("SELECT enabled FROM snapshot_policies WHERE instance_id = $1")
                .bind(inst.id.0)
                .fetch_one(&mut *tx)
                .await?;
        assert!(
            !snap_enabled,
            "snapshot policy must be disabled on unmonitor"
        );
        tx.commit().await?;
    }

    // Trigger region sync scan: unmonitored instance MUST remain excluded and NOT auto-re-adopted!
    let (st_sync, _, sync_body) = env
        .request(
            Method::POST,
            &format!("/api/v1/accounts/{}/sync", acct.0),
            Some(&admin),
            None,
            None,
            Some("e03-vm03-sync-1"),
            None,
        )
        .await?;
    assert!(
        st_sync == StatusCode::OK || st_sync == StatusCode::ACCEPTED,
        "sync: {st_sync} {sync_body}"
    );
    env.drain_jobs().await?;

    let (st_get, _, inst_after_sync) = env
        .request(
            Method::GET,
            &format!("/api/v1/instances/{}", inst.id.0),
            Some(&admin),
            None,
            None,
            None,
            None,
        )
        .await?;
    assert_eq!(st_get, StatusCode::OK);
    assert_eq!(inst_after_sync["monitored"], false);

    // Explicit re-monitor restores active monitoring
    let (st_remon, _, remon_body) = env
        .request(
            Method::POST,
            &format!("/api/v1/instances/{}/re-monitor", inst.id.0),
            Some(&admin),
            None,
            None,
            Some("e03-vm03-remon-1"),
            None,
        )
        .await?;
    assert_eq!(st_remon, StatusCode::OK, "re-monitor: {remon_body}");
    assert_eq!(remon_body["monitoring_excluded"], false);
    assert_eq!(remon_body["lifecycle_state"], "active");

    env.cleanup().await?;
    Ok(())
}

/// CP-VM03-002: Delete protection defaults ON, blocks manual/batch/auto-destroy, rejects unauthorized
/// unprotect, allows authorized 5-minute reauth unprotect (audited), then allows destroy.
pub async fn run_vm03_delete_protection_toggle_both_sides() -> anyhow::Result<()> {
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
        .seed_cloud_account(&admin, aws_acc, "prod-vm03-2")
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

    // Seed newly adopted instance with default destroy_protected = true
    let inst = env
        .seed_instance_both(
            acct,
            aws_acc,
            Some(alice.user_id),
            "us-east-1",
            "vm03-prot-a",
            "nano_3_0",
            "nano_3_0",
            InstancePowerState::Running,
            true,
            false,
            now,
        )
        .await?;

    // Verify default destroy protection is ON via API
    let (st_get, _, get_body) = env
        .request(
            Method::GET,
            &format!("/api/v1/instances/{}", inst.id.0),
            Some(&alice),
            None,
            None,
            None,
            None,
        )
        .await?;
    assert_eq!(st_get, StatusCode::OK);
    assert_eq!(get_body["protection_locked"], true);

    // ON side: 1) manual destroy blocked
    env.reauth(&admin).await?;
    let destroy_params =
        canonical_destroy_confirmation_params(inst.id, false, true, false, false, &[], false);
    let tok_manual = env
        .issue_confirmation(
            &admin,
            "destroy",
            &[ResourceGenerationRef {
                resource_type: ResourceKind::Instance,
                resource_id: inst.id.0.to_string(),
                generation: 1,
            }],
            &destroy_params,
        )
        .await?;
    let (st_man, _, body_man) = env
        .request(
            Method::DELETE,
            &format!("/api/v1/instances/{}/destroy", inst.id.0),
            Some(&admin),
            None,
            Some(&tok_manual),
            None,
            Some(json!({})),
        )
        .await?;
    assert_eq!(st_man, StatusCode::FORBIDDEN, "manual blocked: {body_man}");
    assert_eq!(body_man["code"], "PROTECTION_LOCKED");

    // ON side: 2) batch destroy blocked
    let batch_params =
        canonical_batch_destroy_confirmation_params(false, true, false, false, false);
    let tok_batch = env
        .issue_confirmation(
            &admin,
            "destroy",
            &[ResourceGenerationRef {
                resource_type: ResourceKind::Instance,
                resource_id: inst.id.0.to_string(),
                generation: 1,
            }],
            &batch_params,
        )
        .await?;
    let (st_batch, _, body_batch) = env
        .request(
            Method::POST,
            "/api/v1/batches/destroy",
            Some(&admin),
            None,
            Some(&tok_batch),
            None,
            Some(json!({ "instance_ids": [inst.id.0.to_string()] })),
        )
        .await?;
    assert_eq!(
        st_batch,
        StatusCode::FORBIDDEN,
        "batch blocked: {body_batch}"
    );
    assert_eq!(body_batch["code"], "PROTECTION_LOCKED");

    // ON side: 3) auto-destroy countdown blocked when protection is ON
    env.seed_telegram_critical_channel(Some(alice.user_id), "user", "alice-tg")
        .await?;
    let sys = system_scheduler_principal();
    let CreateCountdownOutcome::Created(dc) = env
        .services()
        .d30_deps
        .service
        .repo()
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
                event_dedupe_key: Some("e03-vm03-prot-auto".to_string()),
                request_id: None,
                now,
            },
        )
        .await?
    else {
        unreachable!();
    };
    let dc_wait = env
        .services()
        .d30_deps
        .service
        .dispatch_pre_notice(dc.id, Some(30), None, None)
        .await?;
    env.advance_clock(ChronoDuration::minutes(31));
    let auto_out = env
        .services()
        .d30_deps
        .service
        .execute_countdown(&sys, dc_wait.id, Some(dc_wait.version), None)
        .await?;
    assert!(!auto_out.executed_cloud_delete);
    assert_eq!(auto_out.countdown.status, DestructionState::Cancelled);
    assert_eq!(
        auto_out.blocked_reason.as_deref(),
        Some("protection_locked")
    );

    // User without unprotect permission (Member Alice) cannot toggle protection OFF -> 403
    env.reauth(&alice).await?;
    let prot_params = canonical_protection_confirmation_params(inst.id, Some(false), Some(true));
    let tok_alice_prot = env
        .issue_confirmation(
            &alice,
            "unlock_protection",
            &[ResourceGenerationRef {
                resource_type: ResourceKind::Instance,
                resource_id: inst.id.0.to_string(),
                generation: 1,
            }],
            &prot_params,
        )
        .await?;
    let (st_alice_prot, _, _) = env
        .request(
            Method::PATCH,
            &format!("/api/v1/instances/{}/protection", inst.id.0),
            Some(&alice),
            None,
            Some(&tok_alice_prot),
            None,
            Some(json!({ "destroy_protected": false, "auto_destroy_authorized": true })),
        )
        .await?;
    assert_eq!(st_alice_prot, StatusCode::FORBIDDEN);

    // Admin with 5-minute reauth & confirmation unlocks protection -> audited & allows destroy
    env.reauth(&admin).await?;
    let tok_adm_prot = env
        .issue_confirmation(
            &admin,
            "unlock_protection",
            &[ResourceGenerationRef {
                resource_type: ResourceKind::Instance,
                resource_id: inst.id.0.to_string(),
                generation: 1,
            }],
            &prot_params,
        )
        .await?;
    let (st_unlock, _, unlock_body) = env
        .request(
            Method::PATCH,
            &format!("/api/v1/instances/{}/protection", inst.id.0),
            Some(&admin),
            None,
            Some(&tok_adm_prot),
            Some("e03-vm03-unlock-1"),
            Some(json!({ "destroy_protected": false, "auto_destroy_authorized": true })),
        )
        .await?;
    assert_eq!(st_unlock, StatusCode::OK, "unlock: {unlock_body}");
    assert_eq!(unlock_body["destroy_protected"], false);

    // Verify audit log recorded protection unlock
    let audit_cnt: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM audit_logs WHERE instance_id = $1 AND outcome = 'succeeded'",
    )
    .bind(inst.id.0)
    .fetch_one(&env.admin_pool)
    .await?;
    assert!(audit_cnt >= 1);

    // OFF side: destroy now succeeds!
    let tok_destroy_ok = env
        .issue_confirmation(
            &admin,
            "destroy",
            &[ResourceGenerationRef {
                resource_type: ResourceKind::Instance,
                resource_id: inst.id.0.to_string(),
                generation: 1,
            }],
            &destroy_params,
        )
        .await?;
    let (st_del, _, del_body) = env
        .request(
            Method::DELETE,
            &format!("/api/v1/instances/{}/destroy", inst.id.0),
            Some(&admin),
            None,
            Some(&tok_destroy_ok),
            Some("e03-vm03-del-ok"),
            Some(json!({})),
        )
        .await?;
    assert_eq!(st_del, StatusCode::OK, "destroy after unlock: {del_body}");
    assert!(env
        .sim
        .inspect_instance_direct(aws_acc, "us-east-1", "vm03-prot-a")
        .is_none());

    env.cleanup().await?;
    Ok(())
}

/// CP-VM03-003: Pre-destroy snapshot failure aborts with zero deletion; normal destroy runs snapshot ->
/// DeleteInstance -> cloud disappearance verify -> cleanup; cleanup failure retries ONLY cleanup without
/// replaying DeleteInstance and preserves historical traffic/cost/audit.
pub async fn run_vm03_destroy_snapshot_abort_and_cleanup_retry() -> anyhow::Result<()> {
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
        .seed_cloud_account(&admin, aws_acc, "prod-vm03-3")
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

    let inst_snap = env
        .seed_instance_both(
            acct,
            aws_acc,
            Some(alice.user_id),
            "us-east-1",
            "vm03-snap-fail",
            "nano_3_0",
            "nano_3_0",
            InstancePowerState::Running,
            false,
            true,
            now - ChronoDuration::days(2),
        )
        .await?;

    let inst_clean = env
        .seed_instance_both(
            acct,
            aws_acc,
            Some(alice.user_id),
            "us-east-1",
            "vm03-clean-ok",
            "nano_3_0",
            "nano_3_0",
            InstancePowerState::Running,
            false,
            true,
            now - ChronoDuration::days(2),
        )
        .await?;

    // Seed static IP + historical traffic on inst_clean
    let sip_id = StaticIpId::new_v4();
    {
        let mut tx = begin_rls_tx(
            &env.pools.app,
            DbContext::for_user(admin.user_id, Role::SuperAdmin),
        )
        .await?;
        sqlx::query(
            "INSERT INTO static_ips (id, tenant_user_id, cloud_account_id, region, cloud_name, arn, ip_address, attached_instance_id, is_idle, lifecycle_state)
             VALUES ($1, $2, $3, 'us-east-1', 'sip-vm03-clean', $4, '198.51.100.77', $5, false, 'active')",
        )
        .bind(sip_id.0)
        .bind(alice.user_id.0)
        .bind(acct.0)
        .bind(format!("arn:aws:lightsail:us-east-1:{aws_acc}:StaticIp/{}", sip_id.0))
        .bind(inst_clean.id.0)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
    }
    // Seed matching static IP in SimAwsSuite
    let ctx_sim = cp_core::CloudCallContext {
        account_id: acct,
        aws_account_id: cp_core::AwsAccountId(aws_acc.to_string()),
        region: "us-east-1".to_string(),
        credential_id: cp_core::CredentialId::new_v4(),
        credential_version: 1,
        request_id: cp_core::RequestId::new(),
    };
    cp_core::LightsailClient::allocate_static_ip(&*env.sim, &ctx_sim, "sip-vm03-clean").await?;
    cp_core::LightsailClient::attach_static_ip(
        &*env.sim,
        &ctx_sim,
        "sip-vm03-clean",
        "vm03-clean-ok",
    )
    .await?;

    let d07_repo = D07Repo::with_scanner_pool(env.pools.app.clone(), env.pools.scanner.clone());
    d07_repo
        .upsert_buckets_300s(&[TrafficMetricBucket {
            instance_id: inst_clean.id,
            tenant_user_id: Some(alice.user_id),
            cloud_account_id: acct,
            resource_generation: 1,
            billing_period_month: billing_period_bounds(now).month,
            bucket_start: dt(2027, 2, 10, 11, 50, 0),
            bucket_end: dt(2027, 2, 10, 11, 55, 0),
            bytes_in: Some(12_345),
            bytes_out: Some(67_890),
            data_quality: BucketStatus::Valid,
            source: "lightsail_5m".to_string(),
            revision: 1,
        }])
        .await?;

    // 1. Pre-destroy snapshot failure aborts immediately -> ZERO DeleteInstance, instance intact
    env.sim.inject_scoped_fault(
        FaultTarget::operation("CreateInstanceSnapshot").with_target("snap-abort-e03"),
        SimFault::AccessDenied,
    );
    env.reauth(&alice).await?;
    let snap_params =
        canonical_destroy_confirmation_params(inst_snap.id, true, true, false, false, &[], false);
    let tok_snap = env
        .issue_confirmation(
            &alice,
            "destroy",
            &[ResourceGenerationRef {
                resource_type: ResourceKind::Instance,
                resource_id: inst_snap.id.0.to_string(),
                generation: 1,
            }],
            &snap_params,
        )
        .await?;
    let (st_snap, _, _) = env
        .request(
            Method::DELETE,
            &format!("/api/v1/instances/{}/destroy", inst_snap.id.0),
            Some(&alice),
            None,
            Some(&tok_snap),
            None,
            Some(json!({ "snapshot_before_destroy": true, "snapshot_name": "snap-abort-e03" })),
        )
        .await?;
    assert_eq!(st_snap, StatusCode::FORBIDDEN);
    assert!(env
        .sim
        .inspect_instance_direct(aws_acc, "us-east-1", "vm03-snap-fail")
        .is_some());
    assert_eq!(
        env.sim
            .recorded_calls()
            .iter()
            .filter(|c| c.operation == "DeleteInstance")
            .count(),
        0
    );

    // 2. Normal snapshot + DeleteInstance succeeds, but ReleaseStaticIp fails -> partial cleanup -> retry ONLY cleanup
    env.sim.clear_recorded_calls();
    env.sim.inject_scoped_fault(
        FaultTarget::operation("ReleaseStaticIp").with_target("sip-vm03-clean"),
        SimFault::AccessDenied,
    );
    let clean_params =
        canonical_destroy_confirmation_params(inst_clean.id, true, true, true, true, &[], false);
    let tok_clean = env
        .issue_confirmation(
            &alice,
            "destroy",
            &[ResourceGenerationRef {
                resource_type: ResourceKind::Instance,
                resource_id: inst_clean.id.0.to_string(),
                generation: 1,
            }],
            &clean_params,
        )
        .await?;
    let (st_clean, _, body_clean) = env
        .request(
            Method::DELETE,
            &format!("/api/v1/instances/{}/destroy", inst_clean.id.0),
            Some(&alice),
            None,
            Some(&tok_clean),
            Some("e03-vm03-clean-1"),
            Some(json!({
                "snapshot_before_destroy": true,
                "snapshot_name": "snap-ok-e03",
                "cleanup_dns": true,
                "cleanup_static_ip": true,
                "release_static_ip": true
            })),
        )
        .await?;
    assert_eq!(st_clean, StatusCode::OK, "destroy partial: {body_clean}");
    let dr = &body_clean["destroy_result"];
    assert_eq!(dr["partial_cleanup_pending"], true);
    assert_eq!(dr["final_state"], "cleaning_up_dependents");
    assert_eq!(dr["cleanup"]["failed_steps"][0]["step"], "static_ip");
    assert!(env
        .sim
        .inspect_instance_direct(aws_acc, "us-east-1", "vm03-clean-ok")
        .is_none());

    // Verify call order: CreateInstanceSnapshot -> DeleteInstance -> GetInstance (verify gone)
    let ops: Vec<String> = env
        .sim
        .recorded_calls()
        .iter()
        .map(|c| c.operation.clone())
        .collect();
    let snap_pos = ops
        .iter()
        .position(|o| o == "CreateInstanceSnapshot")
        .unwrap();
    let del_pos = ops.iter().position(|o| o == "DeleteInstance").unwrap();
    assert!(snap_pos < del_pos, "snapshot must precede DeleteInstance");
    assert_eq!(
        ops.iter()
            .filter(|o| o.as_str() == "DeleteInstance")
            .count(),
        1
    );

    // Retry failed cleanup -> releases static IP, NEVER calls DeleteInstance again!
    let (st_retry, _, body_retry) = env
        .request(
            Method::POST,
            &format!("/api/v1/instances/{}/cleanup-retry", inst_clean.id.0),
            Some(&alice),
            None,
            None,
            Some("e03-vm03-retry-1"),
            None,
        )
        .await?;
    assert_eq!(st_retry, StatusCode::OK, "retry cleanup: {body_retry}");
    assert_eq!(body_retry["partial_cleanup_pending"], false);
    assert_eq!(body_retry["final_state"], "completed");
    assert_eq!(
        env.sim
            .recorded_calls()
            .iter()
            .filter(|c| c.operation == "DeleteInstance")
            .count(),
        1
    );

    // Historical traffic & audit preserved for tombstoned instance
    let (st_me, _, me_body) = env
        .request(
            Method::GET,
            "/api/v1/traffic/me/summary?period=2027-02",
            Some(&alice),
            None,
            None,
            None,
            None,
        )
        .await?;
    assert_eq!(st_me, StatusCode::OK, "me traffic: {me_body}");
    assert_eq!(me_body["total_bytes"], 80_235);
    let bucket_bytes: i64 = sqlx::query_scalar(
        "SELECT COALESCE(SUM(bytes_in + bytes_out), 0)::bigint FROM traffic_metric_buckets_300s WHERE instance_id = $1",
    )
    .bind(inst_clean.id.0)
    .fetch_one(&env.admin_pool)
    .await?;
    assert_eq!(bucket_bytes, 80_235);
    let audit_cnt: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM audit_logs WHERE instance_id = $1 AND outcome = 'succeeded'",
    )
    .bind(inst_clean.id.0)
    .fetch_one(&env.admin_pool)
    .await?;
    assert!(audit_cnt >= 1);

    env.cleanup().await?;
    Ok(())
}

/// CP-VM03-004: Pre-execution ARN/createdAt/tag re-check detects same-name external replacement and
/// aborts with zero accidental delete; unknown DeleteInstance timeout reconciles read-only first.
pub async fn run_vm03_arn_check_same_name_replace_and_unknown_delete() -> anyhow::Result<()> {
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
        .seed_cloud_account(&admin, aws_acc, "prod-vm03-4")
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

    // Scenario A: same-name external replacement (ARN2, createdAt=T2)
    let t1 = now - ChronoDuration::days(3);
    let t2 = now - ChronoDuration::minutes(10);
    let inst_a = env
        .seed_instance_both(
            acct,
            aws_acc,
            Some(alice.user_id),
            "us-east-1",
            "vm03-same-name",
            "nano_3_0",
            "nano_3_0",
            InstancePowerState::Running,
            false,
            true,
            t1,
        )
        .await?;

    let mut replaced = env
        .sim
        .inspect_instance_direct(aws_acc, "us-east-1", "vm03-same-name")
        .unwrap();
    replaced.arn = format!(
        "arn:aws:lightsail:us-east-1:{aws_acc}:Instance/rebuilt-{}",
        Uuid::new_v4().simple()
    );
    replaced.created_at = t2;
    env.sim.seed_instance(aws_acc, replaced.clone());

    env.reauth(&alice).await?;
    let a_params =
        canonical_destroy_confirmation_params(inst_a.id, false, true, false, false, &[], false);
    let tok_a = env
        .issue_confirmation(
            &alice,
            "destroy",
            &[ResourceGenerationRef {
                resource_type: ResourceKind::Instance,
                resource_id: inst_a.id.0.to_string(),
                generation: 1,
            }],
            &a_params,
        )
        .await?;
    let (st_a, _, body_a) = env
        .request(
            Method::DELETE,
            &format!("/api/v1/instances/{}/destroy", inst_a.id.0),
            Some(&alice),
            None,
            Some(&tok_a),
            None,
            Some(json!({})),
        )
        .await?;
    assert_eq!(st_a, StatusCode::CONFLICT, "same-name replace: {body_a}");
    assert_eq!(body_a["code"], "RESOURCE_CONFLICT");
    assert_eq!(
        env.sim
            .recorded_calls()
            .iter()
            .filter(|c| c.operation == "DeleteInstance")
            .count(),
        0
    );
    assert!(env
        .sim
        .inspect_instance_direct(aws_acc, "us-east-1", "vm03-same-name")
        .is_some());

    // Scenario B: DeleteInstance response lost/timed out -> read-only reconciliation checks cloud first
    let inst_b = env
        .seed_instance_both(
            acct,
            aws_acc,
            Some(alice.user_id),
            "us-east-1",
            "vm03-unknown-del",
            "nano_3_0",
            "nano_3_0",
            InstancePowerState::Running,
            false,
            true,
            t1,
        )
        .await?;
    env.sim.clear_recorded_calls();
    env.sim.inject_scoped_fault(
        FaultTarget::operation("DeleteInstance").with_target("vm03-unknown-del"),
        SimFault::TimeoutUnknownOutcome,
    );
    let b_params =
        canonical_destroy_confirmation_params(inst_b.id, false, true, false, false, &[], false);
    let tok_b = env
        .issue_confirmation(
            &alice,
            "destroy",
            &[ResourceGenerationRef {
                resource_type: ResourceKind::Instance,
                resource_id: inst_b.id.0.to_string(),
                generation: 1,
            }],
            &b_params,
        )
        .await?;
    let (st_b, _, _) = env
        .request(
            Method::DELETE,
            &format!("/api/v1/instances/{}/destroy", inst_b.id.0),
            Some(&alice),
            None,
            Some(&tok_b),
            None,
            Some(json!({})),
        )
        .await?;
    assert_eq!(st_b, StatusCode::CONFLICT);
    // Must call DeleteInstance AT MOST ONCE, then read-only GetInstance to inspect actual state!
    let b_ops: Vec<String> = env
        .sim
        .recorded_calls()
        .iter()
        .filter(|c| c.target == "vm03-unknown-del")
        .map(|c| c.operation.clone())
        .collect();
    assert_eq!(
        b_ops
            .iter()
            .filter(|o| o.as_str() == "DeleteInstance")
            .count(),
        1
    );
    assert!(b_ops.last().is_some_and(|o| o == "GetInstance"));

    let (st_ds, _, ds_body) = env
        .request(
            Method::GET,
            &format!("/api/v1/instances/{}/destruction-state", inst_b.id.0),
            Some(&alice),
            None,
            None,
            None,
            None,
        )
        .await?;
    assert_eq!(st_ds, StatusCode::OK);
    assert_eq!(
        ds_body["latest_execution"]["status"],
        "waiting_manual_verification"
    );

    env.cleanup().await?;
    Ok(())
}
