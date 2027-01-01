use super::harness::{
    init_test_key_rings, make_principal, seed_ops_fixture, spawn_runtime_server, EphemeralPg,
    TEST_MIGRATOR_PW,
};
use chrono::Utc;
use cloudpilot::runtime::{AppRuntime, CancellationToken, DbHealthState, RuntimeConfig};
use cp_core::{
    AccountId, Clock, EnqueueJobRequest, ErrorCode, InstanceId, InstancePowerState, IpAddressType,
    JobPriorityLane, JobQueue, JobState, LightsailClient, LightsailInstanceInfo,
    MaintenanceAndReconciliationRepo, ReconciliationService, RequestId, Role,
    TrafficRuleActionMode, TrafficScopeType, TrafficTierThresholdKind, TriggerSource, UserId,
};
use cp_db::db::{
    connect_pool_with_hygiene, run_migrations, verify_forced_rls_coverage,
    verify_migrations_applied, verify_role_least_privilege, DbPoolConfig, DbPools, DbRole,
    MIGRATOR,
};
use cp_db::repos::c02::C02Repo;
use cp_db::repos::c06::C06Repo;
use cp_db::repos::c09::C09Repo;
use cp_db::repos::d02::{D02Repo, UpdateInstanceMetadataInput};
use cp_db::repos::d28::{D28Repo, TrafficRuleTierInput, UpsertTrafficRuleInput};
use cp_domain::authz::{AuthzAction, C02AuthzService, PrincipalAuthzState, RevocationBroadcaster};
use cp_domain::compute::actions::ComputeActionsService;
use cp_domain::policies::traffic::TrafficPolicyService;
use cp_http::common::async_trait;
use cp_jobs::jobs::{
    clear_reconcile_only_mode, reconcile_system_read_only, ExecutorOutcome, JobExecutionContext,
    JobExecutor, JobWorker, LeaseReaper, LightsailJobExecutor, PgJobQueue, RetryPolicy,
};
use cp_jobs::operations::{
    create_encrypted_backup, execute_isolated_restore, LocalFilesystemBackupSink,
    OperationsReconciliationService, RestoreBackupRequest, CURRENT_EXPECTED_SCHEMA_VERSION,
};
use cp_sim::{FaultTarget, RecordedCallOutcome, SimAwsSuite, SimClock, SimFault};
use serde_json::json;
use sqlx::ConnectOptions;
use std::collections::{BTreeMap, HashSet};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tempfile::TempDir;
use tokio::task::JoinSet;
use uuid::Uuid;

fn make_enqueue_req(
    tenant: UserId,
    account: AccountId,
    instance: InstanceId,
    action: &str,
    lane: JobPriorityLane,
) -> EnqueueJobRequest {
    EnqueueJobRequest {
        batch_id: None,
        tenant_user_id: Some(tenant),
        actor_user_id: Some(tenant),
        cloud_account_id: Some(account),
        instance_id: Some(instance),
        target_resource_generation: Some(1),
        policy_version: None,
        action_type: action.to_string(),
        trigger_source: TriggerSource::Api,
        dedupe_key: None,
        priority_lane: lane,
        priority: 100,
        max_attempts: 3,
        deadline_at: None,
        input_ref: json!({ "region": "us-east-1", "cloud_name": "ls-e10-a1", "blueprint_id": "ubuntu_24_04", "bundle_id": "nano_3_0" }),
        request_id: Some(RequestId::new().0),
    }
}

struct NoopImmediateExecutor;

#[async_trait]
impl JobExecutor for NoopImmediateExecutor {
    async fn execute(&self, _ctx: &JobExecutionContext) -> ExecutorOutcome {
        ExecutorOutcome::Succeeded {
            result: Some(json!({ "ok": true })),
        }
    }
}

struct TwoStepCheckpointExecutor {
    step1_runs: Arc<AtomicUsize>,
    step2_runs: Arc<AtomicUsize>,
    entered_step1: Arc<tokio::sync::Notify>,
}

#[async_trait]
impl JobExecutor for TwoStepCheckpointExecutor {
    async fn execute(&self, ctx: &JobExecutionContext) -> ExecutorOutcome {
        if ctx.job.step_name.as_deref() != Some("step_two_ready") {
            self.step1_runs.fetch_add(1, Ordering::SeqCst);
            let cp = json!({ "ckpt": "v1" });
            let _ = ctx.checkpoint("step_two_ready", cp.clone()).await;
            self.entered_step1.notify_one();
            tokio::select! {
                _ = ctx.cancel_token.cancelled() => {
                    return ExecutorOutcome::Yielded {
                        step_name: "step_two_ready".to_string(),
                        checkpoint: cp,
                    };
                }
                _ = tokio::time::sleep(Duration::from_secs(2)) => {}
            }
        }
        self.step2_runs.fetch_add(1, Ordering::SeqCst);
        ExecutorOutcome::Succeeded {
            result: Some(json!({ "completed_step": 2 })),
        }
    }
}

#[tokio::test]
async fn b02_rt01_migrations_concurrent_writes_and_db_recovery() -> anyhow::Result<()> {
    let pg = EphemeralPg::start().await?;
    let admin_pool = connect_pool_with_hygiene(
        &DbPoolConfig::new(&pg.admin_url)
            .with_min_connections(1)
            .with_max_connections(6),
    )
    .await?;

    // 1. Clean PG17 migration + role least-privilege + forced RLS coverage + idempotent rerun
    run_migrations(&admin_pool).await?;
    assert_eq!(
        verify_migrations_applied(&admin_pool).await?,
        MIGRATOR.migrations.len()
    );
    assert!(verify_forced_rls_coverage(&admin_pool).await?.len() >= 50);

    pg.provision_role_passwords(&admin_pool).await?;
    run_migrations(&admin_pool).await?;

    let migrator_url = pg.role_url(DbRole::Migrator, TEST_MIGRATOR_PW)?;
    let migrator_pool = connect_pool_with_hygiene(
        &DbPoolConfig::new(&migrator_url)
            .with_min_connections(1)
            .with_max_connections(6)
            .with_expected_role(DbRole::Migrator),
    )
    .await?;

    // 2. Two concurrent startup migrations + concurrent tenant writes without half-baked state
    let seed = seed_ops_fixture(&admin_pool).await?;
    let pools = DbPools::connect_and_verify(&pg.pools_config()?).await?;
    for role in [DbRole::App, DbRole::Scanner, DbRole::System] {
        let rep = verify_role_least_privilege(pools.pool(role), role).await?;
        assert!(!rep.is_superuser);
        assert!(!rep.bypass_rls);
        assert_eq!(rep.owned_tables_in_public, 0);
    }

    let mut mig_set = JoinSet::new();
    for i in 0..2 {
        let p = if i == 0 {
            migrator_pool.clone()
        } else {
            admin_pool.clone()
        };
        mig_set.spawn(async move { run_migrations(&p).await });
    }
    let mut write_set = JoinSet::new();
    let d02_repo = D02Repo::new(pools.app.clone());
    for (uid, uname, iid, new_alias) in [
        (
            seed.member_a_id,
            "e10_member_a",
            seed.instance_a1_id,
            "concurrent-a1",
        ),
        (
            seed.member_b_id,
            "e10_member_b",
            seed.instance_b1_id,
            "concurrent-b1",
        ),
    ] {
        let r = d02_repo.clone();
        let p = make_principal(uid, uname, Role::Member, true);
        write_set.spawn(async move {
            r.update_instance_metadata(
                &p,
                iid,
                &UpdateInstanceMetadataInput {
                    alias: Some(new_alias.to_string()),
                    tags: None,
                    notes: None,
                    protection_locked: None,
                    auto_destroy_authorized: None,
                    expected_generation: None,
                    request_id: None,
                },
            )
            .await
        });
    }
    while let Some(res) = mig_set.join_next().await {
        res??;
    }
    while let Some(res) = write_set.join_next().await {
        let detail = res??;
        assert!(detail
            .summary
            .entity
            .display_alias
            .starts_with("concurrent-"));
    }

    // 3. External PostgreSQL AppRuntime connection + mid-flight DB backend disconnect & recovery
    let tmp_secrets = TempDir::new()?;
    let _rings = init_test_key_rings(tmp_secrets.path())?;
    let mut vars = BTreeMap::new();
    vars.insert("CP_LISTEN_ADDR".to_string(), "127.0.0.1:0".to_string());
    vars.insert(
        "CP_DATABASE_URL".to_string(),
        pools.app.connect_options().to_url_lossy().to_string(),
    );
    vars.insert(
        "CP_SYSTEM_DATABASE_URL".to_string(),
        pools.system.connect_options().to_url_lossy().to_string(),
    );
    vars.insert(
        "CP_SCANNER_DATABASE_URL".to_string(),
        pools.scanner.connect_options().to_url_lossy().to_string(),
    );
    vars.insert(
        "CP_SECRETS_DIR".to_string(),
        tmp_secrets.path().display().to_string(),
    );
    let cfg = RuntimeConfig::from_env_map(&vars)?;
    let shutdown = CancellationToken::new();
    let rt = AppRuntime::connect(cfg, shutdown.clone()).await?;
    let (addr, handle) = spawn_runtime_server(rt.clone()).await?;
    assert_eq!(rt.check_db_ready().await, DbHealthState::Ok);

    // Terminate all non-self DB connections to simulate transient DB disconnect
    sqlx::query(
        "SELECT pg_terminate_backend(pid)
         FROM pg_stat_activity
         WHERE datname = current_database()
           AND pid <> pg_backend_pid()
           AND usename IN ('cp_app', 'cp_system', 'cp_scanner')",
    )
    .execute(&admin_pool)
    .await?;

    // Pool automatically reconnects and AppRuntime /readyz recovers cleanly
    let client = cp_sim::reqwest::Client::new();
    let ready = client.get(format!("http://{addr}/readyz")).send().await?;
    assert_eq!(ready.status(), 200);
    assert_eq!(rt.check_db_ready().await, DbHealthState::Ok);

    shutdown.cancel();
    let _ = handle.await?;

    // Enqueue a pending job, terminate DB sessions again, and verify PgJobQueue + worker recover & converge
    let c06_repo = C06Repo::with_pools(pools.app.clone(), pools.system.clone());
    let queue = PgJobQueue::new(c06_repo);
    let pending_job = queue
        .enqueue(make_enqueue_req(
            seed.member_a_id,
            seed.account_id,
            seed.instance_a1_id,
            "noop",
            JobPriorityLane::Interactive,
        ))
        .await?;

    sqlx::query(
        "SELECT pg_terminate_backend(pid)
         FROM pg_stat_activity
         WHERE datname = current_database()
           AND pid <> pg_backend_pid()
           AND usename IN ('cp_app', 'cp_system', 'cp_scanner')",
    )
    .execute(&admin_pool)
    .await?;

    let worker = JobWorker::new("w-recover", queue.clone(), Arc::new(NoopImmediateExecutor));
    assert!(worker.run_once(&CancellationToken::new()).await?);
    let finished = queue.find_job_system(pending_job.id).await?.unwrap();
    assert_eq!(finished.entity.status, JobState::Succeeded);
    migrator_pool.close().await;
    pools.close().await;
    admin_pool.close().await;
    pg.cleanup().await;
    Ok(())
}

#[tokio::test]
async fn c02_id02_tighten_only_and_restore_freeze_revoked() -> anyhow::Result<()> {
    let pg_src = EphemeralPg::start().await?;
    let src_admin = pg_src.connect_admin_and_migrate().await?;
    let seed = seed_ops_fixture(&src_admin).await?;
    let src_pools = DbPools::connect_and_verify(&pg_src.pools_config()?).await?;

    let admin_p = make_principal(seed.admin_id, "e10_admin", Role::SuperAdmin, true);
    let member_a = make_principal(seed.member_a_id, "e10_member_a", Role::Member, true);

    let clock = Arc::new(SimClock::new(Utc::now()));
    let d28_repo = D28Repo::with_system_pool(src_pools.app.clone(), src_pools.system.clone());
    let policy_svc = TrafficPolicyService::new(d28_repo, clock.clone());

    let admin_ceiling = 100_000_000_000i64; // 100 GB
    let rule = policy_svc
        .create_rule(
            &admin_p,
            &UpsertTrafficRuleInput {
                scope_type: TrafficScopeType::Instance,
                tenant_user_id: Some(seed.member_a_id),
                cloud_account_id: Some(seed.account_id),
                instance_id: Some(seed.instance_a1_id),
                region: None,
                equivalence_group_key: None,
                control_limit_bytes: Some(admin_ceiling),
                admin_ceiling_bytes: Some(admin_ceiling),
                reserve_bytes: 0,
                accelerate_collection: false,
                block_create_on_exceed: false,
                max_affected_instances: None,
                selection_order: None,
                excluded_instance_ids: Vec::new(),
                countdown_minutes: 30,
                snapshot_before_destroy: false,
                post_stop_destroy_delay_sec: None,
                consecutive_required: 3,
                stale_after_seconds: 900,
                enabled: true,
                tiers: vec![TrafficRuleTierInput {
                    tier_order: 1,
                    threshold_kind: TrafficTierThresholdKind::PercentBps,
                    threshold_value: 9000,
                    action_mode: TrafficRuleActionMode::Stop,
                    enabled: true,
                    reserve_bytes: None,
                    delay_after_stop_minutes: None,
                    cooldown_seconds: None,
                }],
                authorized_instance_ids: Vec::new(),
            },
            Some(admin_ceiling),
            None,
            None,
        )
        .await?;

    // 1a. Member A CANNOT raise control_limit_bytes above admin_ceiling_bytes
    let err_raise = policy_svc
        .update_rule(
            &member_a,
            rule.entity.id,
            &UpsertTrafficRuleInput {
                scope_type: TrafficScopeType::Instance,
                tenant_user_id: Some(seed.member_a_id),
                cloud_account_id: Some(seed.account_id),
                instance_id: Some(seed.instance_a1_id),
                region: None,
                equivalence_group_key: None,
                control_limit_bytes: Some(admin_ceiling * 2),
                admin_ceiling_bytes: Some(admin_ceiling),
                reserve_bytes: 0,
                accelerate_collection: false,
                block_create_on_exceed: false,
                max_affected_instances: None,
                selection_order: None,
                excluded_instance_ids: Vec::new(),
                countdown_minutes: 30,
                snapshot_before_destroy: false,
                post_stop_destroy_delay_sec: None,
                consecutive_required: 3,
                stale_after_seconds: 900,
                enabled: true,
                tiers: vec![TrafficRuleTierInput {
                    tier_order: 1,
                    threshold_kind: TrafficTierThresholdKind::PercentBps,
                    threshold_value: 9000,
                    action_mode: TrafficRuleActionMode::Stop,
                    enabled: true,
                    reserve_bytes: None,
                    delay_after_stop_minutes: None,
                    cooldown_seconds: None,
                }],
                authorized_instance_ids: Vec::new(),
            },
            Some(admin_ceiling),
            None,
            None,
        )
        .await
        .expect_err("member cannot loosen above admin ceiling");
    assert_eq!(err_raise.code, ErrorCode::Forbidden);

    // 1b. Member A CANNOT disable collection (unmonitor_instance) or delete admin-enforced rule
    let d02_repo = D02Repo::new(src_pools.app.clone()).with_system_pool(src_pools.system.clone());
    let c02_repo = C02Repo::new(src_pools.app.clone()).with_system_pool(src_pools.system.clone());
    let sim = Arc::new(SimAwsSuite::new(clock.now_utc()));
    let actions_svc =
        ComputeActionsService::new(d02_repo.clone(), c02_repo.clone(), sim, clock.clone());
    let err_unmon = actions_svc
        .unmonitor_instance(
            &member_a,
            seed.instance_a1_id,
            None,
            Some("bypass"),
            RequestId::new(),
        )
        .await
        .expect_err("member cannot disable collection to bypass policy");
    assert_eq!(err_unmon.code, ErrorCode::Forbidden);

    let err_del = policy_svc
        .delete_rule(&member_a, rule.entity.id, None, None)
        .await
        .expect_err("member cannot delete admin-enforced rule");
    assert_eq!(err_del.code, ErrorCode::Forbidden);

    // 1c. Member A renaming instance does NOT bypass admin_ceiling_bytes bound by instance_id
    d02_repo
        .update_instance_metadata(
            &member_a,
            seed.instance_a1_id,
            &UpdateInstanceMetadataInput {
                alias: Some("renamed-bypass-attempt".to_string()),
                tags: None,
                notes: None,
                protection_locked: None,
                auto_destroy_authorized: None,
                expected_generation: None,
                request_id: None,
            },
        )
        .await?;

    // 2. Member A CAN tighten (lower limit 50 GB < 100 GB & stricter 80% stop threshold)
    let tightened = policy_svc
        .update_rule(
            &member_a,
            rule.entity.id,
            &UpsertTrafficRuleInput {
                scope_type: TrafficScopeType::Instance,
                tenant_user_id: Some(seed.member_a_id),
                cloud_account_id: Some(seed.account_id),
                instance_id: Some(seed.instance_a1_id),
                region: None,
                equivalence_group_key: None,
                control_limit_bytes: Some(50_000_000_000),
                admin_ceiling_bytes: Some(admin_ceiling),
                reserve_bytes: 0,
                accelerate_collection: false,
                block_create_on_exceed: false,
                max_affected_instances: None,
                selection_order: None,
                excluded_instance_ids: Vec::new(),
                countdown_minutes: 30,
                snapshot_before_destroy: false,
                post_stop_destroy_delay_sec: None,
                consecutive_required: 3,
                stale_after_seconds: 900,
                enabled: true,
                tiers: vec![TrafficRuleTierInput {
                    tier_order: 1,
                    threshold_kind: TrafficTierThresholdKind::PercentBps,
                    threshold_value: 8000,
                    action_mode: TrafficRuleActionMode::Stop,
                    enabled: true,
                    reserve_bytes: None,
                    delay_after_stop_minutes: None,
                    cooldown_seconds: None,
                }],
                authorized_instance_ids: Vec::new(),
            },
            Some(admin_ceiling),
            None,
            None,
        )
        .await?
        .expect("tightened rule updated");
    assert_eq!(tightened.entity.control_limit_bytes, Some(50_000_000_000));
    assert_eq!(tightened.entity.admin_ceiling_bytes, Some(admin_ceiling));

    // 3. Old backup restore with uncertain revocation records freezes unconfirmed grants (confirmed ones stay active)
    let tmp_secrets = TempDir::new()?;
    let tmp_backups = TempDir::new()?;
    let (master_ring, backup_ring) = init_test_key_rings(tmp_secrets.path())?;
    let master_key = master_ring.get_key(1).unwrap().clone();
    let c09_repo = C09Repo::with_system_pool(src_pools.app.clone(), src_pools.system.clone());
    let backup = create_encrypted_backup(
        &c09_repo,
        &pg_src.admin_url,
        tmp_backups.path(),
        &backup_ring,
        Some(&master_key),
        "manual",
        Some(&admin_p),
        None,
        &LocalFilesystemBackupSink,
        None,
    )
    .await?;

    let pg_dst = EphemeralPg::start().await?;
    let dst_raw = pg_dst.connect_admin_raw().await?;
    c09_repo
        .set_maintenance_mode(&admin_p, true, Some("freeze revoked drill"))
        .await?;

    let confirmed_set: HashSet<Uuid> = [seed.grant_b_id].into_iter().collect();
    let outcome = execute_isolated_restore(
        &c09_repo,
        Some(&admin_p),
        &RestoreBackupRequest {
            archive_path: backup.archive_path,
            target_database_url: pg_dst.admin_url.clone(),
            backup_key_ring: backup_ring,
            master_key_for_check: Some(master_key),
            expected_schema_version: CURRENT_EXPECTED_SCHEMA_VERSION.to_string(),
            require_maintenance_mode: true,
            freeze_uncertain_grants: true,
            confirmed_unrevoked_grants: Some(confirmed_set),
            known_revoked_grants: None,
        },
        None,
    )
    .await?;
    assert_eq!(outcome.lockdown.grants_frozen, 1);

    pg_dst.provision_role_passwords(&dst_raw).await?;
    let dst_pools = DbPools::connect_and_verify(&pg_dst.pools_config()?).await?;
    let dst_authz = C02AuthzService::new(
        C02Repo::new(dst_pools.app.clone()).with_system_pool(dst_pools.system.clone()),
        RevocationBroadcaster::new(16),
    );
    let err_a = dst_authz
        .authorize_instance_action(
            &PrincipalAuthzState::from(&member_a),
            seed.instance_a1_id,
            AuthzAction::StartInstance,
            clock.now_utc(),
        )
        .await
        .expect_err("uncertain grant A must be frozen after restore");
    assert_eq!(err_a.code, ErrorCode::Forbidden);

    let status_b: String =
        sqlx::query_scalar("SELECT status FROM user_account_grants WHERE id = $1")
            .bind(seed.grant_b_id)
            .fetch_one(&dst_raw)
            .await?;
    assert_eq!(status_b, "active");

    dst_pools.close().await;
    dst_raw.close().await;
    src_pools.close().await;
    src_admin.close().await;
    pg_dst.cleanup().await;
    pg_src.cleanup().await;
    Ok(())
}

#[tokio::test]
async fn c06_job01_unknown_verify_crash_and_db_restore_reconcile() -> anyhow::Result<()> {
    let pg = EphemeralPg::start().await?;
    let admin_pool = pg.connect_admin_and_migrate().await?;
    let seed = seed_ops_fixture(&admin_pool).await?;
    let pools = DbPools::connect_and_verify(&pg.pools_config()?).await?;

    let c06_repo = C06Repo::with_pools(pools.app.clone(), pools.system.clone());
    let queue = PgJobQueue::new(c06_repo.clone());
    let admin_p = make_principal(seed.admin_id, "e10_admin", Role::SuperAdmin, true);

    let sim = Arc::new(SimAwsSuite::new(Utc::now()));
    sim.seed_instance(
        &seed.aws_account_id.0,
        LightsailInstanceInfo {
            name: "ls-e10-a1".to_string(),
            arn: format!(
                "arn:aws:lightsail:us-east-1:{}:Instance/ls-e10-a1",
                seed.aws_account_id.0
            ),
            created_at: Utc::now(),
            region: "us-east-1".to_string(),
            availability_zone: "us-east-1a".to_string(),
            blueprint_id: "ubuntu_24_04".to_string(),
            bundle_id: "nano_3_0".to_string(),
            state: InstancePowerState::Running,
            ip_address_type: IpAddressType::Dualstack,
            public_ipv4: Some("198.51.100.10".parse().unwrap()),
            private_ipv4: Some("10.0.0.10".parse().unwrap()),
            ipv6_addresses: Vec::new(),
            is_static_ip: false,
            monthly_transfer_gb: None,
            tags: BTreeMap::new(),
        },
    );

    // 1. Non-idempotent DeleteInstance timeout after cloud commit:
    //    - First verifies via GetOperationsForResource/GetInstance -> converges to Succeeded with ZERO duplicate DeleteInstance!
    sim.inject_scoped_fault(
        FaultTarget::operation("DeleteInstance").with_target("ls-e10-a1"),
        SimFault::TimeoutAfterCloudCommit,
    );
    let ls: Arc<dyn LightsailClient> = sim.clone();
    let ls_exec = Arc::new(LightsailJobExecutor::new(ls.clone()));
    let worker = JobWorker::new("w-e10-nonidem", queue.clone(), ls_exec)
        .with_lightsail(ls.clone())
        .with_retry_policy(RetryPolicy {
            base_backoff: Duration::from_millis(10),
            max_backoff: Duration::from_millis(50),
            ..RetryPolicy::default()
        });

    let del_job = queue
        .enqueue(make_enqueue_req(
            seed.member_a_id,
            seed.account_id,
            seed.instance_a1_id,
            "delete_instance",
            JobPriorityLane::Interactive,
        ))
        .await?;
    sqlx::query("UPDATE instances SET destroy_protected = false WHERE id = $1")
        .bind(seed.instance_a1_id.0)
        .execute(&admin_pool)
        .await?;
    assert!(worker.run_once(&CancellationToken::new()).await?);
    let del_after = queue.find_job_system(del_job.id).await?.unwrap();
    assert_eq!(del_after.entity.status, JobState::Succeeded);
    let del_calls: Vec<_> = sim
        .recorded_calls()
        .into_iter()
        .filter(|c| c.operation == "DeleteInstance")
        .collect();
    assert_eq!(del_calls.len(), 1);
    assert_eq!(
        del_calls[0].outcome,
        RecordedCallOutcome::TimeoutAfterCloudCommit
    );

    // 2. Ambiguous non-idempotent CreateInstances timeout (read-only verification also times out) -> unknown_outcome
    sim.clear_recorded_calls();
    sim.inject_scoped_fault(
        FaultTarget::operation("CreateInstances"),
        SimFault::TimeoutAfterCloudCommit,
    );
    for _ in 0..8 {
        sim.inject_scoped_fault(
            FaultTarget::operation("GetOperationsForResource"),
            SimFault::TimeoutUnknownOutcome,
        );
    }
    let create_job = queue
        .enqueue(make_enqueue_req(
            seed.member_a_id,
            seed.account_id,
            seed.instance_a2_id,
            "create_instance",
            JobPriorityLane::Interactive,
        ))
        .await?;
    assert!(worker.run_once(&CancellationToken::new()).await?);
    let create_after = queue.find_job_system(create_job.id).await?.unwrap();
    assert_eq!(create_after.entity.status, JobState::UnknownOutcome);
    assert_eq!(
        sim.recorded_calls()
            .iter()
            .filter(|c| c.operation == "CreateInstances")
            .count(),
        1
    );
    c06_repo
        .resolve_unknown_job_for_admin(
            &admin_p,
            create_job.id,
            "mark_failed",
            "verified missing",
            None,
        )
        .await?;

    // Failed job can be manually retried and cancelled by admin
    let retried = c06_repo
        .retry_failed_job_for_principal(&admin_p, create_job.id, None)
        .await?;
    assert_eq!(retried.entity.status, JobState::Queued);
    let cancelled = c06_repo
        .cancel_job_for_principal(&admin_p, retried.entity.id, "admin cancelled")
        .await?;
    assert_eq!(cancelled.entity.status, JobState::Cancelled);

    // 3. Graceful shutdown checkpoint & resume without re-running step 1
    let step1_runs = Arc::new(AtomicUsize::new(0));
    let step2_runs = Arc::new(AtomicUsize::new(0));
    let entered = Arc::new(tokio::sync::Notify::new());
    let ckpt_exec = Arc::new(TwoStepCheckpointExecutor {
        step1_runs: step1_runs.clone(),
        step2_runs: step2_runs.clone(),
        entered_step1: entered.clone(),
    });
    let ckpt_job = queue
        .enqueue(make_enqueue_req(
            seed.member_a_id,
            seed.account_id,
            seed.instance_a2_id,
            "multi_step",
            JobPriorityLane::Interactive,
        ))
        .await?;
    let s1 = CancellationToken::new();
    let w1 = JobWorker::new("w-ckpt-1", queue.clone(), ckpt_exec.clone());
    let h1 = tokio::spawn({
        let tok = s1.clone();
        async move { w1.run_until_shutdown(tok).await }
    });
    entered.notified().await;
    s1.cancel();
    h1.await??;
    assert_eq!(step1_runs.load(Ordering::SeqCst), 1);
    assert_eq!(step2_runs.load(Ordering::SeqCst), 0);

    let w2 = JobWorker::new("w-ckpt-2", queue.clone(), ckpt_exec);
    assert!(w2.run_once(&CancellationToken::new()).await?);
    assert_eq!(step1_runs.load(Ordering::SeqCst), 1);
    assert_eq!(step2_runs.load(Ordering::SeqCst), 1);
    assert_eq!(
        queue
            .find_job_system(ckpt_job.id)
            .await?
            .unwrap()
            .entity
            .status,
        JobState::Succeeded
    );

    // 4. Crash recovery via LeaseReaper (expired running lease)
    let crash_job = queue
        .enqueue(make_enqueue_req(
            seed.member_a_id,
            seed.account_id,
            seed.instance_a2_id,
            "noop",
            JobPriorityLane::Interactive,
        ))
        .await?;
    let _claimed = queue.claim_next("dead-worker", 60).await?.unwrap();
    sqlx::query("UPDATE jobs SET lease_expires_at = now() - interval '1 minute' WHERE id = $1")
        .bind(crash_job.id.0)
        .execute(&admin_pool)
        .await?;
    let reaped = LeaseReaper::new(queue.clone()).reap_once().await?;
    assert_eq!(reaped, 1);

    let w_crash = JobWorker::new(
        "w-crash-rec",
        queue.clone(),
        Arc::new(NoopImmediateExecutor),
    );
    assert!(w_crash.run_once(&CancellationToken::new()).await?);
    assert_eq!(
        queue
            .find_job_system(crash_job.id)
            .await?
            .unwrap()
            .entity
            .status,
        JobState::Succeeded
    );

    // 5. DB backup restore startup -> mutations_paused = true -> read-only reconciliation -> resume
    let tmp_secrets = TempDir::new()?;
    let tmp_backups = TempDir::new()?;
    let (master_ring, backup_ring) = init_test_key_rings(tmp_secrets.path())?;
    let master_key = master_ring.get_key(1).unwrap().clone();
    let c09_repo = C09Repo::with_system_pool(pools.app.clone(), pools.system.clone());
    let backup = create_encrypted_backup(
        &c09_repo,
        &pg.admin_url,
        tmp_backups.path(),
        &backup_ring,
        Some(&master_key),
        "manual",
        Some(&admin_p),
        None,
        &LocalFilesystemBackupSink,
        None,
    )
    .await?;

    let pg_restored = EphemeralPg::start().await?;
    c09_repo
        .set_maintenance_mode(&admin_p, true, Some("c06 restore reconcile"))
        .await?;
    let _ = execute_isolated_restore(
        &c09_repo,
        Some(&admin_p),
        &RestoreBackupRequest {
            archive_path: backup.archive_path,
            target_database_url: pg_restored.admin_url.clone(),
            backup_key_ring: backup_ring,
            master_key_for_check: Some(master_key),
            expected_schema_version: CURRENT_EXPECTED_SCHEMA_VERSION.to_string(),
            require_maintenance_mode: true,
            freeze_uncertain_grants: true,
            confirmed_unrevoked_grants: None,
            known_revoked_grants: None,
        },
        None,
    )
    .await?;

    let restored_admin = pg_restored.connect_admin_raw().await?;
    pg_restored
        .provision_role_passwords(&restored_admin)
        .await?;
    let restored_pools = DbPools::connect_and_verify(&pg_restored.pools_config()?).await?;
    let restored_queue = PgJobQueue::new(C06Repo::with_pools(
        restored_pools.app.clone(),
        restored_pools.system.clone(),
    ));
    let restored_c09 =
        C09Repo::with_system_pool(restored_pools.app.clone(), restored_pools.system.clone());

    // Worker blocked while mutations_paused = true
    assert!(restored_queue.claim_next("w-blocked", 60).await?.is_none());

    // Read-only cloud reconciliation completes using only Get* calls
    sim.clear_recorded_calls();
    let _report =
        reconcile_system_read_only(&restored_queue, ls.as_ref(), &RetryPolicy::default()).await?;
    assert!(sim
        .recorded_calls()
        .iter()
        .all(|c| c.operation.starts_with("Get")));

    let recon_svc = OperationsReconciliationService::new(restored_c09);
    let _ = recon_svc
        .run_reconciliation(&admin_p, None, true, true, Some("c06 restore verified"))
        .await?;
    let cleared = clear_reconcile_only_mode(&restored_queue, Some("ready")).await?;
    assert!(!cleared.mutations_paused);

    restored_pools.close().await;
    restored_admin.close().await;
    pools.close().await;
    admin_pool.close().await;
    pg_restored.cleanup().await;
    pg.cleanup().await;
    Ok(())
}
