mod harness;

use chrono::Utc;
use cp_core::vectors::canonical_params_digest;
use cp_core::{
    AccountId, AuthIdentityType, CommandBus, CommandEnvelope, Currency, ErrorCode, IdempotencyKey,
    InstanceId, InstancePowerState, JobPriorityLane, Money, NotificationSeverity, RequestId,
    ResourceGenerationRef, ResourceKind, Role, TriggerSource, UserId,
};
use cp_db::db::{begin_worker_tx, DbPools};
use cp_db::repos::c11::C11Repo;
use cp_domain::access::{AccessRequestMeta, AccessService, IssueConfirmationInput};
use cp_http::common::{
    AuthContext, ExtractedRequestId, OptionalConfirmationToken, OptionalIdempotencyKey,
    X_IDEMPOTENCY_REPLAYED_HEADER,
};
use cp_http::routes::c12::dispatch_http_command;
use cp_jobs::commands::{
    execute_claimed_job_with_preflight, execute_with_preflight, mutation_sdk_max_attempts,
    reconcile_waiting_job_with_quota, CreateInstanceCommand, InstanceActionCommand,
    OutboxNotificationSpec, PgCommandBus, PreflightExecutionOutcome, ReconcileWithQuotaOutcome,
    ScheduledPolicyCommand, SdkMutationPolicy,
};
use cp_jobs::jobs::PgJobQueue;
use cp_providers::aws::credentials::SystemClock;
use cp_sim::{FaultTarget, RecordedCallOutcome, SimAwsSuite, SimFault};
use harness::{make_session_principal, make_sim_instance, seed_c12_fixture, EphemeralPg};
use serde_json::json;
use sqlx::{PgPool, Row};
use std::sync::Arc;
use uuid::Uuid;

async fn setup_env() -> anyhow::Result<(EphemeralPg, PgPool, DbPools, harness::C12SeedFixture)> {
    let pg = EphemeralPg::start().await?;
    let admin_pool = pg.connect_admin_and_migrate().await?;
    let pools_cfg = pg.pools_config()?;
    let pools = DbPools::connect_and_verify(&pools_cfg).await?;
    let fix = seed_c12_fixture(&admin_pool).await?;
    Ok((pg, admin_pool, pools, fix))
}

async fn count_audit_for_req(system_pool: &PgPool, request_id: &str) -> anyhow::Result<i64> {
    let mut tx = begin_worker_tx(system_pool).await?;
    let cnt: i64 = sqlx::query_scalar("SELECT count(*) FROM audit_logs WHERE request_id = $1")
        .bind(request_id)
        .fetch_one(&mut *tx)
        .await?;
    tx.commit().await?;
    Ok(cnt)
}

async fn count_jobs_for_req(system_pool: &PgPool, request_id: &str) -> anyhow::Result<i64> {
    let mut tx = begin_worker_tx(system_pool).await?;
    let cnt: i64 = sqlx::query_scalar("SELECT count(*) FROM jobs WHERE request_id = $1")
        .bind(request_id)
        .fetch_one(&mut *tx)
        .await?;
    tx.commit().await?;
    Ok(cnt)
}

async fn count_outbox_for_event(system_pool: &PgPool, event_id: Uuid) -> anyhow::Result<i64> {
    let mut tx = begin_worker_tx(system_pool).await?;
    let cnt: i64 =
        sqlx::query_scalar("SELECT count(*) FROM notification_outbox WHERE event_id = $1")
            .bind(event_id)
            .fetch_one(&mut *tx)
            .await?;
    tx.commit().await?;
    Ok(cnt)
}

async fn count_idem_for_key(
    system_pool: &PgPool,
    actor_id: UserId,
    key: &str,
) -> anyhow::Result<i64> {
    let mut tx = begin_worker_tx(system_pool).await?;
    let cnt: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM idempotency_keys WHERE actor_user_id = $1 AND idempotency_key = $2",
    )
    .bind(actor_id.0)
    .bind(key)
    .fetch_one(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(cnt)
}

async fn count_quota_res_for_key(
    system_pool: &PgPool,
    tenant_id: UserId,
    key: &str,
) -> anyhow::Result<i64> {
    let mut tx = begin_worker_tx(system_pool).await?;
    let cnt: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM quota_reservations WHERE tenant_user_id = $1 AND idempotency_key = $2",
    )
    .bind(tenant_id.0)
    .bind(key)
    .fetch_one(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(cnt)
}

#[tokio::test]
async fn atomic_tx_rollback_on_quota_failure_and_bad_confirmation() -> anyhow::Result<()> {
    let (pg, admin_pool, pools, fix) = setup_env().await?;
    let bus = PgCommandBus::from_pools(&pools);
    let user_a = make_session_principal(fix.user_a_id, "user_a_c12", Role::Member, true);

    // 1. First create succeeds (uses user_a's max_instances = 1 slot).
    let ok_ev_id = Uuid::new_v4();
    let ok_req = RequestId::new();
    let first = bus
        .dispatch_create_instance(CreateInstanceCommand {
            principal: user_a.clone(),
            request_id: ok_req.clone(),
            idempotency_key: Some(IdempotencyKey("k_create_ok".to_string())),
            confirmation_token: None,
            source_ip: None,
            cloud_account_id: AccountId(fix.account_id),
            requested_owner_user_id: None,
            region: "us-east-1".to_string(),
            availability_zone: "us-east-1a".to_string(),
            bundle_id: "nano_3_0".to_string(),
            blueprint_id: "ubuntu_24_04".to_string(),
            cloud_name: "vm-first".to_string(),
            unit_monthly_price: Some(Money::new(5_000_000, 6, Currency::USD)?),
            currency: Currency::USD,
            count: 1,
            dedupe_key: None,
            priority_lane: JobPriorityLane::Interactive,
            notification: Some(OutboxNotificationSpec {
                channel_id: fix.channel_a_id,
                event_id: Some(ok_ev_id),
                event_type: "instance.create_requested".to_string(),
                severity: NotificationSeverity::Info,
                dedupe_key: Some("notif_ok_1".to_string()),
                payload_redacted: json!({"cloud_name": "vm-first"}),
                max_attempts: 3,
            }),
            extra_payload: json!({}),
        })
        .await?;
    assert_eq!(first.status_code, 202);
    assert!(first.job_id.is_some());
    assert!(first.quota_reservation_id.is_some());
    assert!(first.outbox_id.is_some());

    // 2. Second create exceeds max_instances = 1 -> MUST rollback EVERYTHING!
    let fail_req = RequestId::new();
    let fail_ev_id = Uuid::new_v4();
    let err = bus
        .dispatch_create_instance(CreateInstanceCommand {
            principal: user_a.clone(),
            request_id: fail_req.clone(),
            idempotency_key: Some(IdempotencyKey("k_quota_fail".to_string())),
            confirmation_token: None,
            source_ip: None,
            cloud_account_id: AccountId(fix.account_id),
            requested_owner_user_id: None,
            region: "us-east-1".to_string(),
            availability_zone: "us-east-1a".to_string(),
            bundle_id: "nano_3_0".to_string(),
            blueprint_id: "ubuntu_24_04".to_string(),
            cloud_name: "vm-second".to_string(),
            unit_monthly_price: Some(Money::new(5_000_000, 6, Currency::USD)?),
            currency: Currency::USD,
            count: 1,
            dedupe_key: None,
            priority_lane: JobPriorityLane::Interactive,
            notification: Some(OutboxNotificationSpec {
                channel_id: fix.channel_a_id,
                event_id: Some(fail_ev_id),
                event_type: "instance.create_requested".to_string(),
                severity: NotificationSeverity::Info,
                dedupe_key: Some("notif_fail_quota".to_string()),
                payload_redacted: json!({"cloud_name": "vm-second"}),
                max_attempts: 3,
            }),
            extra_payload: json!({}),
        })
        .await
        .unwrap_err();
    assert_eq!(err.code, ErrorCode::QuotaExceeded);
    assert_eq!(count_audit_for_req(&pools.system, &fail_req.0).await?, 0);
    assert_eq!(count_jobs_for_req(&pools.system, &fail_req.0).await?, 0);
    assert_eq!(count_outbox_for_event(&pools.system, fail_ev_id).await?, 0);
    assert_eq!(
        count_idem_for_key(&pools.system, fix.user_a_id, "k_quota_fail").await?,
        0
    );
    assert_eq!(
        count_quota_res_for_key(&pools.system, fix.user_a_id, "k_quota_fail").await?,
        0
    );

    // 3. Invalid X-Confirmation-Token on high-risk `destroy` -> MUST rollback EVERYTHING!
    let bad_conf_req = RequestId::new();
    let bad_conf_ev = Uuid::new_v4();
    let bad_conf_err = bus
        .dispatch_instance_action(InstanceActionCommand {
            principal: user_a.clone(),
            request_id: bad_conf_req.clone(),
            idempotency_key: Some(IdempotencyKey("k_bad_conf".to_string())),
            confirmation_token: Some("cp_cnf_invalid_token_xyz".to_string()),
            source_ip: None,
            action: "destroy".to_string(),
            instance_id: InstanceId(fix.instance_a1_id),
            expected_generation: 1,
            expected_arn: None,
            dedupe_key: None,
            priority_lane: JobPriorityLane::ProtectionCritical,
            notification: Some(OutboxNotificationSpec {
                channel_id: fix.channel_a_id,
                event_id: Some(bad_conf_ev),
                event_type: "instance.destroy_requested".to_string(),
                severity: NotificationSeverity::High,
                dedupe_key: Some("notif_bad_conf".to_string()),
                payload_redacted: json!({}),
                max_attempts: 3,
            }),
            params: json!({}),
        })
        .await
        .unwrap_err();
    assert_eq!(bad_conf_err.code, ErrorCode::ConfirmationMismatch);
    assert_eq!(
        count_audit_for_req(&pools.system, &bad_conf_req.0).await?,
        0
    );
    assert_eq!(count_jobs_for_req(&pools.system, &bad_conf_req.0).await?, 0);
    assert_eq!(count_outbox_for_event(&pools.system, bad_conf_ev).await?, 0);
    assert_eq!(
        count_idem_for_key(&pools.system, fix.user_a_id, "k_bad_conf").await?,
        0
    );

    // 4. Issue valid single-use confirmation via C11 AccessService, succeed once, then replay fails!
    let c11_repo = C11Repo::new(pools.app.clone()).with_system_pool(pools.system.clone());
    let access = AccessService::new(c11_repo, Arc::new(SystemClock));
    let destroy_payload = json!({
        "instance_id": fix.instance_a1_id,
        "priority_lane": "protection_critical",
    });
    let params_digest = canonical_params_digest(&destroy_payload)?;
    let target_ref = ResourceGenerationRef {
        resource_type: ResourceKind::Instance,
        resource_id: fix.instance_a1_id.to_string(),
        generation: 1,
    };
    let issued = access
        .issue_confirmation(
            &user_a,
            IssueConfirmationInput {
                action: "destroy".to_string(),
                resources: vec![target_ref.clone()],
                params_digest,
            },
            &AccessRequestMeta::default(),
        )
        .await?;
    let raw_conf = issued.confirmation_token.to_string();

    let destroy_ok = bus
        .dispatch_instance_action(InstanceActionCommand {
            principal: user_a.clone(),
            request_id: RequestId::new(),
            idempotency_key: Some(IdempotencyKey("k_destroy_ok".to_string())),
            confirmation_token: Some(raw_conf.clone()),
            source_ip: None,
            action: "destroy".to_string(),
            instance_id: InstanceId(fix.instance_a1_id),
            expected_generation: 1,
            expected_arn: None,
            dedupe_key: None,
            priority_lane: JobPriorityLane::ProtectionCritical,
            notification: None,
            params: json!({}),
        })
        .await?;
    assert_eq!(destroy_ok.status_code, 202);

    // Reusing the SAME single-use confirmation token with a new idempotency key fails & leaves 0 rows!
    let replay_conf_req = RequestId::new();
    let replay_conf_err = bus
        .dispatch_instance_action(InstanceActionCommand {
            principal: user_a.clone(),
            request_id: replay_conf_req.clone(),
            idempotency_key: Some(IdempotencyKey("k_destroy_replay_conf".to_string())),
            confirmation_token: Some(raw_conf),
            source_ip: None,
            action: "destroy".to_string(),
            instance_id: InstanceId(fix.instance_a1_id),
            expected_generation: 1,
            expected_arn: None,
            dedupe_key: None,
            priority_lane: JobPriorityLane::ProtectionCritical,
            notification: None,
            params: json!({}),
        })
        .await
        .unwrap_err();
    assert_eq!(replay_conf_err.code, ErrorCode::ConfirmationMismatch);
    assert_eq!(
        count_audit_for_req(&pools.system, &replay_conf_req.0).await?,
        0
    );
    assert_eq!(
        count_jobs_for_req(&pools.system, &replay_conf_req.0).await?,
        0
    );
    assert_eq!(
        count_idem_for_key(&pools.system, fix.user_a_id, "k_destroy_replay_conf").await?,
        0
    );

    // 5. Confirmation valid, but job insert fails due to active dedupe_key conflict ->
    //    confirmation token MUST NOT be consumed (rolled back!) and idempotency key MUST NOT wedge!
    let dup_payload = json!({
        "instance_id": fix.instance_a1_id,
        "dedupe_key": "dup_active_lock",
        "priority_lane": "protection_critical",
    });
    {
        let mut wtx = begin_worker_tx(&pools.system).await?;
        sqlx::query(
            "INSERT INTO jobs (tenant_user_id, actor_user_id, action_type, trigger_source, dedupe_key, status)
             VALUES ($1, $1, 'delete_instance', 'api', 'dup_active_lock', 'queued')",
        )
        .bind(fix.user_a_id.0)
        .execute(&mut *wtx)
        .await?;
        wtx.commit().await?;
    }
    let unlock_digest = canonical_params_digest(&dup_payload)?;
    let unlock_conf = access
        .issue_confirmation(
            &user_a,
            IssueConfirmationInput {
                action: "destroy".to_string(),
                resources: vec![ResourceGenerationRef {
                    resource_type: ResourceKind::Instance,
                    resource_id: fix.instance_a1_id.to_string(),
                    generation: 1,
                }],
                params_digest: unlock_digest,
            },
            &AccessRequestMeta::default(),
        )
        .await?;

    let dedupe_fail_req = RequestId::new();
    let dedupe_err = bus
        .dispatch_instance_action(InstanceActionCommand {
            principal: user_a.clone(),
            request_id: dedupe_fail_req.clone(),
            idempotency_key: Some(IdempotencyKey("k_dedupe_fail".to_string())),
            confirmation_token: Some(unlock_conf.confirmation_token.to_string()),
            source_ip: None,
            action: "destroy".to_string(),
            instance_id: InstanceId(fix.instance_a1_id),
            expected_generation: 1,
            expected_arn: None,
            dedupe_key: Some("dup_active_lock".to_string()),
            priority_lane: JobPriorityLane::ProtectionCritical,
            notification: None,
            params: json!({}),
        })
        .await
        .unwrap_err();
    assert_eq!(dedupe_err.code, ErrorCode::ResourceConflict);
    assert_eq!(
        count_idem_for_key(&pools.system, fix.user_a_id, "k_dedupe_fail").await?,
        0
    );
    // Verify confirmation token is still unconsumed (`consumed_at IS NULL`)!
    {
        let mut wtx = begin_worker_tx(&pools.system).await?;
        let token_hash = cp_jobs::jobs::hash_confirmation_token(&unlock_conf.confirmation_token);
        let consumed: Option<chrono::DateTime<Utc>> = sqlx::query_scalar(
            "SELECT consumed_at FROM reauth_confirmations WHERE token_hash = $1",
        )
        .bind(token_hash)
        .fetch_one(&mut *wtx)
        .await?;
        wtx.commit().await?;
        assert!(
            consumed.is_none(),
            "rolled back TX must leave consumed_at NULL"
        );
    }

    pools.close().await;
    admin_pool.close().await;
    pg.cleanup().await;
    Ok(())
}

#[tokio::test]
async fn idempotency_replay_and_409_digest_mismatch() -> anyhow::Result<()> {
    let (pg, admin_pool, pools, fix) = setup_env().await?;
    let bus = PgCommandBus::from_pools(&pools);
    let user_a = make_session_principal(fix.user_a_id, "user_a_c12", Role::Member, true);

    let env1 = CommandEnvelope {
        principal: user_a.clone(),
        request_id: RequestId::new(),
        idempotency_key: Some(IdempotencyKey("k_idem_replay".to_string())),
        confirmation_token: None,
        action: "start_instance".to_string(),
        target_resources: vec![ResourceGenerationRef {
            resource_type: ResourceKind::Instance,
            resource_id: fix.instance_a1_id.to_string(),
            generation: 1,
        }],
        payload: json!({ "instance_id": fix.instance_a1_id, "note": "first" }),
    };

    let out1 = bus.dispatch(env1.clone()).await?;
    assert_eq!(out1.status_code, 202);
    assert!(!out1.replayed);
    assert!(out1.job_id.is_some());

    // Replay exact same key + params + action -> replayed: true, same job_id!
    let mut env2 = env1.clone();
    env2.request_id = RequestId::new();
    let out2 = bus.dispatch(env2).await?;
    assert_eq!(out2.status_code, 202);
    assert!(out2.replayed);
    assert_eq!(out2.job_id, out1.job_id);

    // Same key, different params -> 409 IdempotencyKeyConflict!
    let mut env_diff_params = env1.clone();
    env_diff_params.request_id = RequestId::new();
    env_diff_params.payload = json!({ "instance_id": fix.instance_a1_id, "note": "tampered" });
    let err_params = bus.dispatch(env_diff_params).await.unwrap_err();
    assert_eq!(err_params.code, ErrorCode::IdempotencyKeyConflict);
    assert_eq!(err_params.http_status(), 409);

    // Same key, different action -> 409 IdempotencyKeyConflict!
    let mut env_diff_action = env1;
    env_diff_action.request_id = RequestId::new();
    env_diff_action.action = "stop_instance".to_string();
    let err_action = bus.dispatch(env_diff_action).await.unwrap_err();
    assert_eq!(err_action.code, ErrorCode::IdempotencyKeyConflict);
    assert_eq!(err_action.http_status(), 409);

    // Only 1 job row was created!
    let mut wtx = begin_worker_tx(&pools.system).await?;
    let total_jobs: i64 = sqlx::query_scalar("SELECT count(*) FROM jobs WHERE instance_id = $1")
        .bind(fix.instance_a1_id)
        .fetch_one(&mut *wtx)
        .await?;
    wtx.commit().await?;
    assert_eq!(total_jobs, 1);

    pools.close().await;
    admin_pool.close().await;
    pg.cleanup().await;
    Ok(())
}

#[tokio::test]
async fn reconcile_only_blocks_command_submission_with_503() -> anyhow::Result<()> {
    let (pg, admin_pool, pools, fix) = setup_env().await?;
    let bus = PgCommandBus::from_pools(&pools);
    let user_a = make_session_principal(fix.user_a_id, "user_a_c12", Role::Member, true);

    // Enable reconcile_only (mutations_paused = true).
    bus.c06_repo()
        .set_mutations_paused(true, Some("post_restore_reconciliation"))
        .await?;

    let req_id = RequestId::new();
    let paused_err = bus
        .dispatch_instance_action(InstanceActionCommand {
            principal: user_a.clone(),
            request_id: req_id.clone(),
            idempotency_key: Some(IdempotencyKey("k_paused_503".to_string())),
            confirmation_token: None,
            source_ip: None,
            action: "start_instance".to_string(),
            instance_id: InstanceId(fix.instance_a1_id),
            expected_generation: 1,
            expected_arn: None,
            dedupe_key: None,
            priority_lane: JobPriorityLane::Interactive,
            notification: None,
            params: json!({}),
        })
        .await
        .unwrap_err();
    assert_eq!(paused_err.code, ErrorCode::MaintenanceMode);
    assert_eq!(paused_err.http_status(), 503);
    assert_eq!(count_jobs_for_req(&pools.system, &req_id.0).await?, 0);
    assert_eq!(count_audit_for_req(&pools.system, &req_id.0).await?, 0);
    assert_eq!(
        count_idem_for_key(&pools.system, fix.user_a_id, "k_paused_503").await?,
        0
    );

    // Resume mutations -> submission succeeds cleanly!
    bus.c06_repo().set_mutations_paused(false, None).await?;
    let ok = bus
        .dispatch_instance_action(InstanceActionCommand {
            principal: user_a,
            request_id: RequestId::new(),
            idempotency_key: Some(IdempotencyKey("k_resumed_ok".to_string())),
            confirmation_token: None,
            source_ip: None,
            action: "start_instance".to_string(),
            instance_id: InstanceId(fix.instance_a1_id),
            expected_generation: 1,
            expected_arn: None,
            dedupe_key: None,
            priority_lane: JobPriorityLane::Interactive,
            notification: None,
            params: json!({}),
        })
        .await?;
    assert_eq!(ok.status_code, 202);

    pools.close().await;
    admin_pool.close().await;
    pg.cleanup().await;
    Ok(())
}
#[tokio::test]
async fn execution_preflight_blocks_mutated_state_with_zero_aws_calls() -> anyhow::Result<()> {
    let (pg, admin_pool, pools, fix) = setup_env().await?;
    let bus = PgCommandBus::from_pools(&pools);
    let user_a = make_session_principal(fix.user_a_id, "user_a_c12", Role::Member, true);
    let sim = SimAwsSuite::new(Utc::now());
    sim.seed_instance(
        &fix.aws_account_id.0,
        make_sim_instance(
            "cp-c12-a1",
            fix.instance_a1_id,
            &fix.aws_account_id.0,
            InstancePowerState::Running,
        ),
    );
    sim.seed_instance(
        &fix.aws_account_id.0,
        make_sim_instance(
            "cp-c12-a2",
            fix.instance_a2_protected_id,
            &fix.aws_account_id.0,
            InstancePowerState::Running,
        ),
    );

    // Case 1: resource_generation bumped AFTER enqueue -> 0 AWS calls!
    let out1 = bus
        .dispatch_instance_action(InstanceActionCommand {
            principal: user_a.clone(),
            request_id: RequestId::new(),
            idempotency_key: None,
            confirmation_token: None,
            source_ip: None,
            action: "start_instance".to_string(),
            instance_id: InstanceId(fix.instance_a1_id),
            expected_generation: 1,
            expected_arn: None,
            dedupe_key: None,
            priority_lane: JobPriorityLane::Interactive,
            notification: None,
            params: json!({}),
        })
        .await?;
    {
        let mut wtx = begin_worker_tx(&pools.system).await?;
        sqlx::query("UPDATE instances SET resource_generation = 2 WHERE id = $1")
            .bind(fix.instance_a1_id)
            .execute(&mut *wtx)
            .await?;
        wtx.commit().await?;
    }
    let res1 = execute_with_preflight(&bus, "w1", &sim, SdkMutationPolicy::default())
        .await?
        .expect("job should be claimed");
    match res1 {
        PreflightExecutionOutcome::FailedPreIntent { error, .. } => {
            assert_eq!(error.code, ErrorCode::ResourceConflict);
        }
        other => panic!("expected FailedPreIntent for generation bump, got {other:?}"),
    }
    assert_eq!(sim.recorded_calls().len(), 0, "must make 0 AWS calls");

    // Reset generation to 1 for next sub-test.
    {
        let mut wtx = begin_worker_tx(&pools.system).await?;
        sqlx::query("UPDATE instances SET resource_generation = 1 WHERE id = $1")
            .bind(fix.instance_a1_id)
            .execute(&mut *wtx)
            .await?;
        wtx.commit().await?;
    }

    // Case 2: destroy_protected enabled AFTER enqueue -> 0 AWS calls!
    let c11_repo = C11Repo::new(pools.app.clone()).with_system_pool(pools.system.clone());
    let access = AccessService::new(c11_repo, Arc::new(SystemClock));
    let destroy_payload = json!({
        "instance_id": fix.instance_a1_id,
        "priority_lane": "protection_critical",
    });
    let conf = access
        .issue_confirmation(
            &user_a,
            IssueConfirmationInput {
                action: "destroy".to_string(),
                resources: vec![ResourceGenerationRef {
                    resource_type: ResourceKind::Instance,
                    resource_id: fix.instance_a1_id.to_string(),
                    generation: 1,
                }],
                params_digest: canonical_params_digest(&destroy_payload)?,
            },
            &AccessRequestMeta::default(),
        )
        .await?;
    let _out2 = bus
        .dispatch_instance_action(InstanceActionCommand {
            principal: user_a.clone(),
            request_id: RequestId::new(),
            idempotency_key: None,
            confirmation_token: Some(conf.confirmation_token.to_string()),
            source_ip: None,
            action: "destroy".to_string(),
            instance_id: InstanceId(fix.instance_a1_id),
            expected_generation: 1,
            expected_arn: None,
            dedupe_key: None,
            priority_lane: JobPriorityLane::ProtectionCritical,
            notification: None,
            params: json!({}),
        })
        .await?;
    {
        let mut wtx = begin_worker_tx(&pools.system).await?;
        sqlx::query("UPDATE instances SET destroy_protected = true WHERE id = $1")
            .bind(fix.instance_a1_id)
            .execute(&mut *wtx)
            .await?;
        wtx.commit().await?;
    }
    let res2 = execute_with_preflight(&bus, "w1", &sim, SdkMutationPolicy::default())
        .await?
        .expect("job should be claimed");
    match res2 {
        PreflightExecutionOutcome::FailedPreIntent { error, .. } => {
            assert_eq!(error.code, ErrorCode::ProtectionLocked);
        }
        other => panic!("expected FailedPreIntent for protection lock, got {other:?}"),
    }
    assert_eq!(sim.recorded_calls().len(), 0, "must make 0 AWS calls");

    // Case 3: Scheduled job whose policy_version changed after enqueue -> 0 AWS calls!
    let sched_id = Uuid::new_v4();
    {
        let mut wtx = begin_worker_tx(&pools.system).await?;
        sqlx::query(
            "INSERT INTO automation_schedules (
                id, tenant_user_id, cloud_account_id, instance_id, resource_generation,
                name, schedule_type, action_type, schedule_version, is_paused
             ) VALUES ($1, $2, $3, $4, 1, 'nightly-stop', 'daily', 'stop', 1, false)",
        )
        .bind(sched_id)
        .bind(fix.user_a_id.0)
        .bind(fix.account_id)
        .bind(fix.instance_a1_id)
        .execute(&mut *wtx)
        .await?;
        wtx.commit().await?;
    }
    let mut sched_principal = user_a.clone();
    sched_principal.identity_type = AuthIdentityType::Scheduler;
    let _out3 = bus
        .dispatch_scheduled_command(ScheduledPolicyCommand {
            principal: sched_principal,
            request_id: RequestId::new(),
            dedupe_key: format!("sched:{sched_id}:1"),
            action: "stop_instance".to_string(),
            instance_id: InstanceId(fix.instance_a1_id),
            expected_generation: 1,
            policy_id: sched_id,
            policy_version: 1,
            expected_grant_version: Some(1),
            trigger_source: TriggerSource::Schedule,
            notification: None,
            params: json!({}),
        })
        .await?;
    {
        let mut wtx = begin_worker_tx(&pools.system).await?;
        sqlx::query("UPDATE automation_schedules SET schedule_version = 2 WHERE id = $1")
            .bind(sched_id)
            .execute(&mut *wtx)
            .await?;
        wtx.commit().await?;
    }
    let res3 = execute_with_preflight(&bus, "w1", &sim, SdkMutationPolicy::default())
        .await?
        .expect("job should be claimed");
    match res3 {
        PreflightExecutionOutcome::FailedPreIntent { error, .. } => {
            assert_eq!(error.code, ErrorCode::ResourceConflict);
        }
        other => panic!("expected FailedPreIntent for policy version bump, got {other:?}"),
    }
    assert_eq!(sim.recorded_calls().len(), 0, "must make 0 AWS calls");

    // Case 3b: Credential binding disabled AFTER enqueue -> 0 AWS calls!
    let _out_cred = bus
        .dispatch_instance_action(InstanceActionCommand {
            principal: user_a.clone(),
            request_id: RequestId::new(),
            idempotency_key: None,
            confirmation_token: None,
            source_ip: None,
            action: "start_instance".to_string(),
            instance_id: InstanceId(fix.instance_a1_id),
            expected_generation: 1,
            expected_arn: None,
            dedupe_key: None,
            priority_lane: JobPriorityLane::Interactive,
            notification: None,
            params: json!({ "credential_id": fix.credential_id }),
        })
        .await?;
    {
        let mut atx = admin_pool.begin().await?;
        sqlx::query("UPDATE cloud_credential_bindings SET status = 'disabled' WHERE id = $1")
            .bind(fix.credential_id)
            .execute(&mut *atx)
            .await?;
        atx.commit().await?;
    }
    let res_cred = execute_with_preflight(&bus, "w1", &sim, SdkMutationPolicy::default())
        .await?
        .expect("job should be claimed");
    match res_cred {
        PreflightExecutionOutcome::FailedPreIntent { error, .. } => {
            assert_eq!(error.code, ErrorCode::ProviderAccessDenied);
        }
        other => panic!("expected FailedPreIntent for disabled credential, got {other:?}"),
    }
    assert_eq!(sim.recorded_calls().len(), 0, "must make 0 AWS calls");
    {
        let mut atx = admin_pool.begin().await?;
        sqlx::query("UPDATE cloud_credential_bindings SET status = 'active' WHERE id = $1")
            .bind(fix.credential_id)
            .execute(&mut *atx)
            .await?;
        atx.commit().await?;
    }

    // Case 4: User revoked (status = 'disabled' & token_version bumped) AFTER enqueue -> 0 AWS calls!
    let _out4 = bus
        .dispatch_instance_action(InstanceActionCommand {
            principal: user_a.clone(),
            request_id: RequestId::new(),
            idempotency_key: None,
            confirmation_token: None,
            source_ip: None,
            action: "stop_instance".to_string(),
            instance_id: InstanceId(fix.instance_a1_id),
            expected_generation: 1,
            expected_arn: None,
            dedupe_key: None,
            priority_lane: JobPriorityLane::Interactive,
            notification: None,
            params: json!({}),
        })
        .await?;
    {
        let mut atx = admin_pool.begin().await?;
        let res = sqlx::query(
            "UPDATE users SET status = 'disabled', token_version = token_version + 1 WHERE id = $1",
        )
        .bind(fix.user_a_id.0)
        .execute(&mut *atx)
        .await?;
        assert_eq!(res.rows_affected(), 1);
        atx.commit().await?;
    }
    let res4 = execute_with_preflight(&bus, "w1", &sim, SdkMutationPolicy::default())
        .await?
        .expect("job should be claimed");
    match res4 {
        PreflightExecutionOutcome::FailedPreIntent { error, .. } => {
            assert_eq!(error.code, ErrorCode::Unauthorized);
        }
        other => panic!("expected FailedPreIntent for user revocation, got {other:?}"),
    }
    assert_eq!(sim.recorded_calls().len(), 0, "must make 0 AWS calls");

    let _ = out1;
    pools.close().await;
    admin_pool.close().await;
    pg.cleanup().await;
    Ok(())
}

#[tokio::test]
async fn timeout_after_cloud_commit_single_attempt_parks_and_reconciles_quota() -> anyhow::Result<()>
{
    assert_eq!(
        mutation_sdk_max_attempts(),
        1,
        "SDK implicit retry MUST be disabled for non-idempotent mutations"
    );

    let (pg, admin_pool, pools, fix) = setup_env().await?;
    let bus = PgCommandBus::from_pools(&pools);
    let user_a = make_session_principal(fix.user_a_id, "user_a_c12", Role::Member, true);
    let sim = SimAwsSuite::new(Utc::now());

    // 1. Dispatch create_instance through PgCommandBus -> reserves 1 instance, 1 daily create, $5.00 USD.
    let outcome = bus
        .dispatch_create_instance(CreateInstanceCommand {
            principal: user_a.clone(),
            request_id: RequestId::new(),
            idempotency_key: Some(IdempotencyKey("k_timeout_commit".to_string())),
            confirmation_token: None,
            source_ip: None,
            cloud_account_id: AccountId(fix.account_id),
            requested_owner_user_id: None,
            region: "us-east-1".to_string(),
            availability_zone: "us-east-1a".to_string(),
            bundle_id: "nano_3_0".to_string(),
            blueprint_id: "ubuntu_24_04".to_string(),
            cloud_name: "vm-timeout-commit".to_string(),
            unit_monthly_price: Some(Money::new(5_000_000, 6, Currency::USD)?),
            currency: Currency::USD,
            count: 1,
            dedupe_key: None,
            priority_lane: JobPriorityLane::Interactive,
            notification: None,
            extra_payload: json!({}),
        })
        .await?;
    let job_id = outcome.job_id.expect("job_id");
    let qres_id = outcome.quota_reservation_id.expect("quota_reservation_id");

    // 2. Inject TimeoutAfterCloudCommit on CreateInstances.
    sim.inject_scoped_fault(
        FaultTarget::operation("CreateInstances"),
        SimFault::TimeoutAfterCloudCommit,
    );

    let exec_res = execute_with_preflight(&bus, "w-timeout", &sim, SdkMutationPolicy::default())
        .await?
        .expect("job should be claimed");

    match exec_res {
        PreflightExecutionOutcome::ParkedWaitingVerification {
            job_id: jid,
            quota_reservation_id,
            error,
            ..
        } => {
            assert_eq!(jid, job_id);
            assert_eq!(quota_reservation_id, Some(qres_id));
            assert_eq!(error.code, ErrorCode::ProviderTimeout);
        }
        other => panic!("expected ParkedWaitingVerification, got {other:?}"),
    }

    // Verify SimAwsSuite recorded EXACTLY 1 CreateInstances call (zero SDK implicit retries!).
    let create_calls: Vec<_> = sim
        .recorded_calls()
        .into_iter()
        .filter(|c| c.operation == "CreateInstances")
        .collect();
    assert_eq!(
        create_calls.len(),
        1,
        "SDK must invoke CreateInstances exactly once"
    );
    assert_eq!(
        create_calls[0].outcome,
        RecordedCallOutcome::TimeoutAfterCloudCommit
    );

    // Verify job is parked in waiting_verification with action_intent_written = true,
    // and quota reservation is held in reconciling_unknown!
    {
        let mut wtx = begin_worker_tx(&pools.system).await?;
        let job_row = sqlx::query(
            "SELECT status, action_intent_written, action_intent_id FROM jobs WHERE id = $1",
        )
        .bind(job_id.0)
        .fetch_one(&mut *wtx)
        .await?;
        assert_eq!(job_row.get::<String, _>("status"), "waiting_verification");
        assert!(job_row.get::<bool, _>("action_intent_written"));
        assert!(job_row
            .get::<Option<String>, _>("action_intent_id")
            .is_some());

        let qres_status: String =
            sqlx::query_scalar("SELECT status FROM quota_reservations WHERE id = $1")
                .bind(qres_id.0)
                .fetch_one(&mut *wtx)
                .await?;
        assert_eq!(qres_status, "reconciling_unknown");

        let cnt_row = sqlx::query(
            "SELECT active_instances_count, reserved_instances_count, daily_creates_used, daily_creates_reserved
             FROM user_quota_counters WHERE tenant_user_id = $1",
        )
        .bind(fix.user_a_id.0)
        .fetch_one(&mut *wtx)
        .await?;
        assert_eq!(cnt_row.get::<i32, _>("active_instances_count"), 0);
        assert_eq!(cnt_row.get::<i32, _>("reserved_instances_count"), 1);
        assert_eq!(cnt_row.get::<i32, _>("daily_creates_reserved"), 1);
        wtx.commit().await?;
    }

    // Attempting to re-execute a job past action_intent_written MUST NOT re-call CreateInstances!
    let queue = PgJobQueue::new(bus.c06_repo().clone());
    let parked_job = queue.find_job_system(job_id).await?.unwrap().entity;
    let re_exec = execute_claimed_job_with_preflight(
        &bus,
        &queue,
        &parked_job,
        &sim,
        SdkMutationPolicy::default(),
    )
    .await?;
    assert!(matches!(
        re_exec,
        PreflightExecutionOutcome::ParkedWaitingVerification { .. }
    ));
    assert_eq!(
        sim.recorded_calls()
            .iter()
            .filter(|c| c.operation == "CreateInstances")
            .count(),
        1,
        "must never replay CreateInstances after action_intent_written"
    );

    // 3. Read-only reconciliation finds instance created on AWS -> commits quota & succeeds job!
    let rec_res = reconcile_waiting_job_with_quota(&bus, job_id, &sim).await?;
    assert!(matches!(
        rec_res,
        ReconcileWithQuotaOutcome::ConfirmedSucceeded { .. }
    ));

    {
        let mut wtx = begin_worker_tx(&pools.system).await?;
        let job_status: String = sqlx::query_scalar("SELECT status FROM jobs WHERE id = $1")
            .bind(job_id.0)
            .fetch_one(&mut *wtx)
            .await?;
        assert_eq!(job_status, "succeeded");

        let qres_status: String =
            sqlx::query_scalar("SELECT status FROM quota_reservations WHERE id = $1")
                .bind(qres_id.0)
                .fetch_one(&mut *wtx)
                .await?;
        assert_eq!(qres_status, "committed");

        let cnt_row = sqlx::query(
            "SELECT active_instances_count, reserved_instances_count, daily_creates_used, daily_creates_reserved
             FROM user_quota_counters WHERE tenant_user_id = $1",
        )
        .bind(fix.user_a_id.0)
        .fetch_one(&mut *wtx)
        .await?;
        assert_eq!(cnt_row.get::<i32, _>("active_instances_count"), 1);
        assert_eq!(cnt_row.get::<i32, _>("reserved_instances_count"), 0);
        assert_eq!(cnt_row.get::<i32, _>("daily_creates_used"), 1);
        assert_eq!(cnt_row.get::<i32, _>("daily_creates_reserved"), 0);
        wtx.commit().await?;
    }

    // 4. Now test pre-commit TimeoutUnknownOutcome on user_b: AWS did NOT create ->
    //    reconciliation confirms absent and RELEASES quota reservation!
    let user_b = make_session_principal(fix.user_b_id, "user_b_c12", Role::Member, true);
    let b_out = bus
        .dispatch_create_instance(CreateInstanceCommand {
            principal: user_b,
            request_id: RequestId::new(),
            idempotency_key: Some(IdempotencyKey("k_timeout_precommit".to_string())),
            confirmation_token: None,
            source_ip: None,
            cloud_account_id: AccountId(fix.account_id),
            requested_owner_user_id: None,
            region: "us-east-1".to_string(),
            availability_zone: "us-east-1a".to_string(),
            bundle_id: "nano_3_0".to_string(),
            blueprint_id: "ubuntu_24_04".to_string(),
            cloud_name: "vm-timeout-absent".to_string(),
            unit_monthly_price: Some(Money::new(5_000_000, 6, Currency::USD)?),
            currency: Currency::USD,
            count: 1,
            dedupe_key: None,
            priority_lane: JobPriorityLane::Interactive,
            notification: None,
            extra_payload: json!({}),
        })
        .await?;
    let b_job_id = b_out.job_id.unwrap();
    let b_qres_id = b_out.quota_reservation_id.unwrap();
    sim.inject_scoped_fault(
        FaultTarget::operation("CreateInstances"),
        SimFault::TimeoutUnknownOutcome,
    );
    let b_exec = execute_with_preflight(&bus, "w-timeout-b", &sim, SdkMutationPolicy::default())
        .await?
        .unwrap();
    assert!(matches!(
        b_exec,
        PreflightExecutionOutcome::ParkedWaitingVerification { .. }
    ));
    let b_rec = reconcile_waiting_job_with_quota(&bus, b_job_id, &sim).await?;
    assert!(matches!(
        b_rec,
        ReconcileWithQuotaOutcome::StillUnknown { .. }
    ));
    {
        let mut wtx = begin_worker_tx(&pools.system).await?;
        let b_status: String = sqlx::query_scalar("SELECT status FROM jobs WHERE id = $1")
            .bind(b_job_id.0)
            .fetch_one(&mut *wtx)
            .await?;
        assert_eq!(b_status, "unknown_outcome");
        let qres_status: String =
            sqlx::query_scalar("SELECT status FROM quota_reservations WHERE id = $1")
                .bind(b_qres_id.0)
                .fetch_one(&mut *wtx)
                .await?;
        assert_eq!(qres_status, "reconciling_unknown");
        let reserved: i32 = sqlx::query_scalar(
            "SELECT reserved_instances_count FROM user_quota_counters WHERE tenant_user_id = $1",
        )
        .bind(fix.user_b_id.0)
        .fetch_one(&mut *wtx)
        .await?;
        assert_eq!(reserved, 1, "quota must stay held while unknown_outcome");
        wtx.commit().await?;
    }

    // Once admin/reconciler confirms creation was absent, quota reservation is released!
    let admin_p = make_session_principal(fix.admin_id, "admin_c12", Role::SuperAdmin, true);
    bus.quota_service_for_principal(&admin_p)
        .reconcile_unknown_confirmed_absent(&admin_p, b_qres_id)
        .await?;
    {
        let mut wtx = begin_worker_tx(&pools.system).await?;
        let qres_status: String =
            sqlx::query_scalar("SELECT status FROM quota_reservations WHERE id = $1")
                .bind(b_qres_id.0)
                .fetch_one(&mut *wtx)
                .await?;
        assert_eq!(qres_status, "released");
        let reserved: i32 = sqlx::query_scalar(
            "SELECT reserved_instances_count FROM user_quota_counters WHERE tenant_user_id = $1",
        )
        .bind(fix.user_b_id.0)
        .fetch_one(&mut *wtx)
        .await?;
        assert_eq!(reserved, 0);
        wtx.commit().await?;
    }

    pools.close().await;
    admin_pool.close().await;
    pg.cleanup().await;
    Ok(())
}

#[tokio::test]
async fn api_token_scope_intersection_no_oracle_and_http_helper() -> anyhow::Result<()> {
    let (pg, admin_pool, pools, fix) = setup_env().await?;
    let bus = PgCommandBus::from_pools(&pools);

    // 1. Read-scoped API token attempting mutating start_instance -> 403 Forbidden.
    let mut read_tok_principal =
        make_session_principal(fix.user_a_id, "user_a_c12", Role::Member, true);
    read_tok_principal.identity_type = AuthIdentityType::ApiToken;
    read_tok_principal.scopes = vec!["instances:read".to_string()];

    let err_scope = bus
        .dispatch_instance_action(InstanceActionCommand {
            principal: read_tok_principal,
            request_id: RequestId::new(),
            idempotency_key: None,
            confirmation_token: None,
            source_ip: None,
            action: "start_instance".to_string(),
            instance_id: InstanceId(fix.instance_a1_id),
            expected_generation: 1,
            expected_arn: None,
            dedupe_key: None,
            priority_lane: JobPriorityLane::Interactive,
            notification: None,
            params: json!({}),
        })
        .await
        .unwrap_err();
    assert_eq!(err_scope.code, ErrorCode::Forbidden);

    // 1b. Readonly principal cannot dispatch mutations -> 403 Forbidden; admin_id is super_admin.
    let readonly_p = make_session_principal(fix.readonly_id, "user_r_c12", Role::Readonly, true);
    let err_ro = bus
        .dispatch_instance_action(InstanceActionCommand {
            principal: readonly_p,
            request_id: RequestId::new(),
            idempotency_key: None,
            confirmation_token: None,
            source_ip: None,
            action: "start_instance".to_string(),
            instance_id: InstanceId(fix.instance_a1_id),
            expected_generation: 1,
            expected_arn: None,
            dedupe_key: None,
            priority_lane: JobPriorityLane::Interactive,
            notification: None,
            params: json!({}),
        })
        .await
        .unwrap_err();
    assert_eq!(err_ro.code, ErrorCode::Forbidden);
    assert_ne!(fix.admin_id, fix.user_a_id);

    // 2. Member attempting action on another user's instance -> 404 NotFound (zero existence oracle).
    let user_a = make_session_principal(fix.user_a_id, "user_a_c12", Role::Member, true);
    let err_oracle = bus
        .dispatch_instance_action(InstanceActionCommand {
            principal: user_a.clone(),
            request_id: RequestId::new(),
            idempotency_key: None,
            confirmation_token: None,
            source_ip: None,
            action: "start_instance".to_string(),
            instance_id: InstanceId(fix.instance_b1_id),
            expected_generation: 1,
            expected_arn: None,
            dedupe_key: None,
            priority_lane: JobPriorityLane::Interactive,
            notification: None,
            params: json!({}),
        })
        .await
        .unwrap_err();
    assert_eq!(err_oracle.code, ErrorCode::NotFound);

    // 3. Transferring instance -> 409 ResourceConflict.
    {
        let mut wtx = begin_worker_tx(&pools.system).await?;
        sqlx::query("UPDATE instances SET lifecycle_state = 'transferring' WHERE id = $1")
            .bind(fix.instance_a1_id)
            .execute(&mut *wtx)
            .await?;
        wtx.commit().await?;
    }
    let err_transfer = bus
        .dispatch_instance_action(InstanceActionCommand {
            principal: user_a.clone(),
            request_id: RequestId::new(),
            idempotency_key: None,
            confirmation_token: None,
            source_ip: None,
            action: "start_instance".to_string(),
            instance_id: InstanceId(fix.instance_a1_id),
            expected_generation: 1,
            expected_arn: None,
            dedupe_key: None,
            priority_lane: JobPriorityLane::Interactive,
            notification: None,
            params: json!({}),
        })
        .await
        .unwrap_err();
    assert_eq!(err_transfer.code, ErrorCode::ResourceConflict);

    // Restore active state and verify HTTP dispatch helper + X-Idempotency-Replayed header.
    {
        let mut wtx = begin_worker_tx(&pools.system).await?;
        sqlx::query("UPDATE instances SET lifecycle_state = 'active' WHERE id = $1")
            .bind(fix.instance_a1_id)
            .execute(&mut *wtx)
            .await?;
        wtx.commit().await?;
    }

    let target_ref = vec![ResourceGenerationRef {
        resource_type: ResourceKind::Instance,
        resource_id: fix.instance_a1_id.to_string(),
        generation: 1,
    }];
    let resp1 = dispatch_http_command(
        &bus,
        AuthContext {
            principal: user_a.clone(),
            request_id: RequestId::new(),
            source_ip: None,
            user_agent: Some("c12-test".to_string()),
            authenticated_at: Utc::now(),
        },
        ExtractedRequestId(RequestId::new()),
        OptionalIdempotencyKey(Some(IdempotencyKey("k_http_1".to_string()))),
        OptionalConfirmationToken(None),
        "start_instance",
        target_ref.clone(),
        json!({ "instance_id": fix.instance_a1_id }),
    )
    .await
    .map_err(|e| anyhow::anyhow!("http dispatch failed: {:?}", e))?;
    assert_eq!(resp1.status(), 202);
    assert!(resp1
        .headers()
        .get(&X_IDEMPOTENCY_REPLAYED_HEADER)
        .is_none());

    let resp2 = dispatch_http_command(
        &bus,
        AuthContext {
            principal: user_a,
            request_id: RequestId::new(),
            source_ip: None,
            user_agent: Some("c12-test".to_string()),
            authenticated_at: Utc::now(),
        },
        ExtractedRequestId(RequestId::new()),
        OptionalIdempotencyKey(Some(IdempotencyKey("k_http_1".to_string()))),
        OptionalConfirmationToken(None),
        "start_instance",
        target_ref,
        json!({ "instance_id": fix.instance_a1_id }),
    )
    .await
    .map_err(|e| anyhow::anyhow!("http replay failed: {:?}", e))?;
    assert_eq!(resp2.status(), 202);
    assert_eq!(
        resp2
            .headers()
            .get(&X_IDEMPOTENCY_REPLAYED_HEADER)
            .and_then(|v| v.to_str().ok()),
        Some("true")
    );

    pools.close().await;
    admin_pool.close().await;
    pg.cleanup().await;
    Ok(())
}
#[tokio::test]
async fn idempotency_replay_rejects_revoked_or_narrowed_grant_403() -> anyhow::Result<()> {
    let (pg, admin_pool, pools, fix) = setup_env().await?;
    let bus = PgCommandBus::from_pools(&pools);
    let user_a = make_session_principal(fix.user_a_id, "user_a_c12", Role::Member, true);

    // 1. Single-instance command succeeds with Idempotency-Key.
    let env = CommandEnvelope {
        principal: user_a.clone(),
        request_id: RequestId::new(),
        idempotency_key: Some(IdempotencyKey("k_grant_narrow_1".to_string())),
        confirmation_token: None,
        action: "start_instance".to_string(),
        target_resources: vec![ResourceGenerationRef {
            resource_type: ResourceKind::Instance,
            resource_id: fix.instance_a1_id.to_string(),
            generation: 1,
        }],
        payload: json!({ "instance_id": fix.instance_a1_id }),
    };
    let first = bus.dispatch(env.clone()).await?;
    assert_eq!(first.status_code, 202);
    assert!(!first.replayed);

    // 2. Narrow grant to remove 'start' action -> replay MUST reject 403 Forbidden!
    {
        let mut atx = admin_pool.begin().await?;
        let res = sqlx::query(
            "UPDATE user_account_grants
             SET allowed_actions = ARRAY['stop', 'reboot'], grant_version = grant_version + 1
             WHERE tenant_user_id = $1 AND cloud_account_id = $2",
        )
        .bind(fix.user_a_id.0)
        .bind(fix.account_id)
        .execute(&mut *atx)
        .await?;
        assert_eq!(res.rows_affected(), 1);
        atx.commit().await?;
    }

    let mut replay_narrowed = env.clone();
    replay_narrowed.request_id = RequestId::new();
    let err_narrow = bus.dispatch(replay_narrowed).await.unwrap_err();
    assert_eq!(err_narrow.code, ErrorCode::Forbidden);
    assert_eq!(err_narrow.http_status(), 403);

    // 3. Batch action succeeds when grant allows 'stop', then grant is revoked -> batch replay returns 403!
    let batch_env = CommandEnvelope {
        principal: user_a.clone(),
        request_id: RequestId::new(),
        idempotency_key: Some(IdempotencyKey("k_batch_revoke_replay".to_string())),
        confirmation_token: None,
        action: "batch".to_string(),
        target_resources: Vec::new(),
        payload: json!({
            "action": "stop_instance",
            "instance_ids": [fix.instance_a1_id, fix.instance_a2_protected_id],
            "sequential": false,
        }),
    };
    let batch_first = bus.dispatch(batch_env.clone()).await?;
    assert_eq!(batch_first.status_code, 202);
    assert!(!batch_first.replayed);

    {
        let mut atx = admin_pool.begin().await?;
        let res = sqlx::query(
            "UPDATE user_account_grants
             SET status = 'revoked', grant_version = grant_version + 1
             WHERE tenant_user_id = $1 AND cloud_account_id = $2",
        )
        .bind(fix.user_a_id.0)
        .bind(fix.account_id)
        .execute(&mut *atx)
        .await?;
        assert_eq!(res.rows_affected(), 1);
        atx.commit().await?;
    }

    let mut batch_replay = batch_env;
    batch_replay.request_id = RequestId::new();
    let err_batch_revoked = bus.dispatch(batch_replay).await.unwrap_err();
    assert_eq!(err_batch_revoked.code, ErrorCode::Forbidden);
    assert_eq!(err_batch_revoked.http_status(), 403);

    pools.close().await;
    admin_pool.close().await;
    pg.cleanup().await;
    Ok(())
}

#[tokio::test]
async fn batch_rotate_ip_creates_per_child_quota_reservations_with_mixed_outcomes(
) -> anyhow::Result<()> {
    let (pg, admin_pool, pools, fix) = setup_env().await?;
    let bus = PgCommandBus::from_pools(&pools);
    let user_a = make_session_principal(fix.user_a_id, "user_a_c12", Role::Member, true);
    let sim = SimAwsSuite::new(Utc::now());
    sim.seed_instance(
        &fix.aws_account_id.0,
        make_sim_instance(
            "cp-c12-a1",
            fix.instance_a1_id,
            &fix.aws_account_id.0,
            InstancePowerState::Running,
        ),
    );
    sim.seed_instance(
        &fix.aws_account_id.0,
        make_sim_instance(
            "cp-c12-a2",
            fix.instance_a2_protected_id,
            &fix.aws_account_id.0,
            InstancePowerState::Running,
        ),
    );

    // Dispatch a 2-target rotate_ip batch using payload.instance_ids (empty target_resources)
    // to prove batch quota count = 2 and 2 independent per-child quota_reservations are created.
    let batch_out = bus
        .dispatch_typed(CommandEnvelope {
            principal: user_a,
            request_id: RequestId::new(),
            idempotency_key: Some(IdempotencyKey("k_batch_rot_2".to_string())),
            confirmation_token: None,
            action: "batch".to_string(),
            target_resources: Vec::new(),
            payload: json!({
                "action": "rotate_ip",
                "instance_ids": [fix.instance_a1_id, fix.instance_a2_protected_id],
                "sequential": true,
            }),
        })
        .await?;
    assert_eq!(batch_out.status_code, 202);
    let batch_id = batch_out.batch_id.expect("batch_id");

    // Verify 2 distinct quota_reservations rows + daily_ip_rotations_reserved == 2.
    let (job_1_id, job_2_id, qres_1_id, qres_2_id) = {
        let mut wtx = begin_worker_tx(&pools.system).await?;
        let reserved: i32 = sqlx::query_scalar(
            "SELECT daily_ip_rotations_reserved FROM user_quota_counters WHERE tenant_user_id = $1",
        )
        .bind(fix.user_a_id.0)
        .fetch_one(&mut *wtx)
        .await?;
        assert_eq!(
            reserved, 2,
            "must reserve 2 daily IP rotations for 2-target batch"
        );

        let rows = sqlx::query(
            "SELECT id, instance_id, input_ref FROM jobs WHERE batch_id = $1 ORDER BY created_at ASC",
        )
        .bind(batch_id.0)
        .fetch_all(&mut *wtx)
        .await?;
        assert_eq!(rows.len(), 2);

        let j1 = cp_core::JobId(rows[0].get("id"));
        let j2 = cp_core::JobId(rows[1].get("id"));
        let r1_str = rows[0]
            .get::<serde_json::Value, _>("input_ref")
            .get("quota_reservation_id")
            .and_then(|v| v.as_str())
            .expect("child 1 quota_reservation_id")
            .to_string();
        let r2_str = rows[1]
            .get::<serde_json::Value, _>("input_ref")
            .get("quota_reservation_id")
            .and_then(|v| v.as_str())
            .expect("child 2 quota_reservation_id")
            .to_string();
        assert_ne!(
            r1_str, r2_str,
            "each child job must have its own quota_reservation_id"
        );
        wtx.commit().await?;
        (
            j1,
            j2,
            cp_core::QuotaReservationId(Uuid::parse_str(&r1_str)?),
            cp_core::QuotaReservationId(Uuid::parse_str(&r2_str)?),
        )
    };

    // Inject TimeoutAfterCloudCommit ONLY on the second target (cp-c12-a2) so child 1 succeeds
    // and child 2 parks in waiting_verification -> mixed outcomes!
    sim.inject_scoped_fault(
        FaultTarget::operation("StopInstance").with_target("cp-c12-a2"),
        SimFault::TimeoutAfterCloudCommit,
    );

    let o1 = execute_with_preflight(&bus, "w-batch-1", &sim, SdkMutationPolicy::default())
        .await?
        .expect("child 1 claimed");
    let o2 = execute_with_preflight(&bus, "w-batch-2", &sim, SdkMutationPolicy::default())
        .await?
        .expect("child 2 claimed");

    assert!(
        matches!(o1, PreflightExecutionOutcome::Succeeded { job_id, .. } if job_id == job_1_id)
    );
    assert!(matches!(
        o2,
        PreflightExecutionOutcome::ParkedWaitingVerification { job_id, .. } if job_id == job_2_id
    ));

    // Verify qres_1 is 'committed' (used = 1) while qres_2 stays 'reconciling_unknown' (reserved = 1)!
    {
        let mut wtx = begin_worker_tx(&pools.system).await?;
        let s1: String = sqlx::query_scalar("SELECT status FROM quota_reservations WHERE id = $1")
            .bind(qres_1_id.0)
            .fetch_one(&mut *wtx)
            .await?;
        let s2: String = sqlx::query_scalar("SELECT status FROM quota_reservations WHERE id = $1")
            .bind(qres_2_id.0)
            .fetch_one(&mut *wtx)
            .await?;
        assert_eq!(s1, "committed");
        assert_eq!(s2, "reconciling_unknown");

        let cnt = sqlx::query(
            "SELECT daily_ip_rotations_used, daily_ip_rotations_reserved
             FROM user_quota_counters WHERE tenant_user_id = $1",
        )
        .bind(fix.user_a_id.0)
        .fetch_one(&mut *wtx)
        .await?;
        assert_eq!(cnt.get::<i32, _>("daily_ip_rotations_used"), 1);
        assert_eq!(cnt.get::<i32, _>("daily_ip_rotations_reserved"), 1);
        wtx.commit().await?;
    }

    pools.close().await;
    admin_pool.close().await;
    pg.cleanup().await;
    Ok(())
}

#[tokio::test]
async fn deleted_or_missing_policy_id_fails_closed_with_zero_aws_calls() -> anyhow::Result<()> {
    let (pg, admin_pool, pools, fix) = setup_env().await?;
    let bus = PgCommandBus::from_pools(&pools);
    let mut sched_p = make_session_principal(fix.user_a_id, "user_a_c12", Role::Member, true);
    sched_p.identity_type = AuthIdentityType::Scheduler;

    let sim = SimAwsSuite::new(Utc::now());
    sim.seed_instance(
        &fix.aws_account_id.0,
        make_sim_instance(
            "cp-c12-a1",
            fix.instance_a1_id,
            &fix.aws_account_id.0,
            InstancePowerState::Running,
        ),
    );

    // Enqueue a scheduled job pointing to a non-existent / deleted policy_id.
    let missing_policy_id = Uuid::new_v4();
    let _out = bus
        .dispatch_scheduled_command(ScheduledPolicyCommand {
            principal: sched_p,
            request_id: RequestId::new(),
            dedupe_key: format!("sched:missing:{missing_policy_id}"),
            action: "stop_instance".to_string(),
            instance_id: InstanceId(fix.instance_a1_id),
            expected_generation: 1,
            policy_id: missing_policy_id,
            policy_version: 1,
            expected_grant_version: Some(1),
            trigger_source: TriggerSource::Schedule,
            notification: None,
            params: json!({
                // Attempted spoof flags in input_ref must NOT bypass DB fail-closed check!
                "current_policy_version": 1,
                "policy_enabled": true,
            }),
        })
        .await?;

    let exec_res = execute_with_preflight(&bus, "w-policy-fc", &sim, SdkMutationPolicy::default())
        .await?
        .expect("job claimed");
    match exec_res {
        PreflightExecutionOutcome::FailedPreIntent { error, .. } => {
            assert_eq!(error.code, ErrorCode::ResourceConflict);
        }
        other => panic!("expected FailedPreIntent for missing policy_id, got {other:?}"),
    }
    assert_eq!(
        sim.recorded_calls().len(),
        0,
        "missing/deleted policy_id must fail closed with 0 AWS calls"
    );

    pools.close().await;
    admin_pool.close().await;
    pg.cleanup().await;
    Ok(())
}
