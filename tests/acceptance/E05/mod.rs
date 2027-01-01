//! Stage E acceptance task E05 integration test suite (`RT-01`, `JOB-01`, `LOG-01-003`).

mod harness;
mod log_append_only_immutability;

use chrono::{Duration as ChronoDuration, NaiveDate, TimeZone, Utc};
use cloudpilot::runtime::{
    BudgetError, BudgetScope, CancellationToken, ConcurrencyBudgetConfig, ConcurrencyBudgets,
    WorkLane,
};
use cp_core::vectors::canonical_params_digest;
use cp_core::{
    AccountId, AwsAccountId, Clock, CoreError, CredentialId, Currency, EnqueueJobRequest,
    ErrorCode, IdempotencyKey, InstanceId, InstancePowerState, JobCheckpointUpdate, JobId,
    JobPriorityLane, JobQueue, JobState, LightsailClient, Money, RequestId, Role,
    ScheduleActionKind, ScheduleKind, TriggerSource,
};
use cp_db::db::{begin_worker_tx, DbPools};
use cp_db::repos::c06::C06Repo;
use cp_db::repos::d09::{ClaimFinalizeAction, D09Repo, ScheduleRecord};
use cp_db::repos::d28::{D28Repo, RecordThresholdEventInput};
use cp_domain::schedule::cron::ScheduleTriggerKey;
use cp_http::common::{
    async_trait, canonical_request_digest, IDEMPOTENCY_KEY_HEADER, X_CONFIRMATION_TOKEN_HEADER,
    X_IDEMPOTENCY_REPLAYED_HEADER,
};
use cp_jobs::commands::{
    execute_claimed_job_with_preflight, mutation_sdk_max_attempts,
    reconcile_waiting_job_with_quota, CreateInstanceCommand, PgCommandBus,
    PreflightExecutionOutcome, ReconcileWithQuotaOutcome, SdkMutationPolicy,
};
use cp_jobs::jobs::{
    classify_error, compute_backoff_with_jitter, compute_next_retry_at, ErrorDisposition,
    ExecutorOutcome, JobExecutionContext, JobExecutor, JobWorker, LeaseReaper,
    LightsailJobExecutor, PgJobQueue, RetryPolicy,
};
use cp_providers::aws::credentials::{
    mutation_retry_config, read_only_retry_config, MUTATION_TIMEOUT, READ_ONLY_TIMEOUT,
};
use cp_sim::reqwest::{Method, StatusCode};
use cp_sim::{FaultTarget, RecordedCallOutcome, SimAwsSuite, SimFault};
use harness::{
    make_principal, make_sim_instance, seed_e05_db_fixture, seed_traffic_aggregate_for_instance,
    E05LiveEnv, EphemeralPg, SseReader,
};
use serde_json::{json, Value};
use sqlx::Row;
use std::collections::HashSet;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use uuid::Uuid;

#[test]
fn e05_contract_stub_compiles() {
    let req_id = cp_core::RequestId::new();
    assert!(req_id.0.starts_with("req_"));
}

#[tokio::test]
async fn b01_rt01_local_reads_coalesce_and_budget_priority() -> anyhow::Result<()> {
    let t0 = Utc::now() - ChronoDuration::seconds(35);
    let mut env = E05LiveEnv::start(t0).await?;
    let (mut admin_api, _) = env.bootstrap_admin_session().await?;

    let admin_id: Uuid =
        sqlx::query_scalar("SELECT id FROM users WHERE username = 'e05_admin' LIMIT 1")
            .fetch_one(&env.admin_pool)
            .await?;

    // Onboard Mode 1 AWS account through live HTTP API.
    let mode1_digest = canonical_request_digest(
        "account.create",
        None,
        &json!({
            "alias": "e05-rt01-account",
            "group_name": "prod-e05",
            "tags": { "env": "e05" },
            "credential": {
                "kind": "access_key",
                "label": "e05-ak",
                "access_key_id": "AKIAEXAMPLEE05000001",
                "role_arn": "",
                "source_credential_id": "",
                "session_name": "",
                "session_duration_seconds": 3600,
                "has_secret": true,
                "has_external_id": false,
            }
        }),
    )?;
    let conf_tok = admin_api
        .issue_confirmation("account.create", vec![], mode1_digest)
        .await?;
    let (st_acc, acc_body) = admin_api
        .req(
            Method::POST,
            "/api/v1/accounts",
            &[
                (X_CONFIRMATION_TOKEN_HEADER.as_str(), conf_tok.as_str()),
                (IDEMPOTENCY_KEY_HEADER.as_str(), "e05-b01-acc-create"),
            ],
            Some(json!({
                "alias": "e05-rt01-account",
                "group_name": "prod-e05",
                "tags": { "env": "e05" },
                "credential": {
                    "kind": "access_key",
                    "label": "e05-ak",
                    "access_key_id": "AKIAEXAMPLEE05000001",
                    "secret_access_key": "SimSecretKey!E05B01",
                }
            })),
        )
        .await?;
    anyhow::ensure!(
        st_acc == StatusCode::CREATED,
        "account create failed {st_acc}: {acc_body}"
    );
    let account_id = Uuid::parse_str(acc_body["id"].as_str().unwrap())?;

    // Seed 100 instances + local catalog + local traffic aggregates in PostgreSQL.
    let mut inst_ids = Vec::with_capacity(100);
    {
        let mut tx = env.admin_pool.begin().await?;
        sqlx::query("SET LOCAL ROLE cp_migrator")
            .execute(&mut *tx)
            .await?;
        sqlx::query(
            "SELECT set_config('app.current_user_id', $1, true),
                    set_config('app.current_role', 'super_admin', true)",
        )
        .bind(admin_id.to_string())
        .execute(&mut *tx)
        .await?;

        sqlx::query(
            "INSERT INTO user_account_grants (tenant_user_id, cloud_account_id, allowed_actions, status, granted_by_user_id)
             VALUES ($1, $2, ARRAY['create', 'start', 'stop', 'reboot', 'destroy', 'rotate_ip'], 'active', $1)
             ON CONFLICT DO NOTHING",
        )
        .bind(admin_id)
        .bind(account_id)
        .execute(&mut *tx)
        .await?;

        sqlx::query(
            "INSERT INTO lightsail_catalog_bundles (
                region, bundle_id, name, cpu_count, ram_size_gb, disk_size_gb,
                monthly_transfer_bytes, price_amount, currency, supported_platforms
             ) VALUES ('us-east-1', 'nano_3_0', 'Nano 3.0', 2, 0.500, 20, 1099511627776, 5.000000, 'USD', ARRAY['linux'])
             ON CONFLICT (region, bundle_id) DO NOTHING",
        )
        .execute(&mut *tx)
        .await?;

        for idx in 0..100usize {
            let iid = Uuid::new_v4();
            let cname = format!("cp-b01-{idx:03}");
            sqlx::query(
                "INSERT INTO instances (
                    id, cloud_account_id, tenant_user_id, aws_account_id, region,
                    cloud_name, display_alias, arn, resource_generation, platform,
                    blueprint_id, bundle_id, ownership_status, power_state, lifecycle_state,
                    destroy_protected
                 ) VALUES (
                    $1, $2, $3, '123456789012', 'us-east-1',
                    $4, $5, $6, 1, 'linux',
                    'ubuntu_24_04', 'nano_3_0', 'assigned', 'running', 'active',
                    false
                 )",
            )
            .bind(iid)
            .bind(account_id)
            .bind(admin_id)
            .bind(&cname)
            .bind(format!("alias-b01-{idx:03}"))
            .bind(format!(
                "arn:aws:lightsail:us-east-1:123456789012:Instance/{iid}"
            ))
            .execute(&mut *tx)
            .await?;
            env.sim_aws.seed_instance(
                "123456789012",
                make_sim_instance(&cname, iid, "123456789012", InstancePowerState::Running),
            );
            inst_ids.push(iid);
        }
        tx.commit().await?;
    }
    seed_traffic_aggregate_for_instance(
        &env.admin_pool,
        account_id,
        cp_core::UserId(admin_id),
        inst_ids[0],
        t0,
    )
    .await?;

    // Arm deterministic slow-cloud gate on GetInstances and spawn an account sync request
    // so the simulated slow AWS call stays in-flight while local reads & coalescing run.
    let gate = env.slow_lightsail.arm_operation("GetInstances");
    let first_sync_client = admin_api.client.clone();
    let first_sync_cookie = admin_api.cookie.clone().expect("session cookie");
    let first_sync_csrf = admin_api.csrf_token.clone().expect("csrf");
    let first_sync_url = format!("{}/api/v1/accounts/{account_id}/sync", env.base_url);
    let first_sync_origin = env.base_url.clone();
    let first_sync_task = tokio::spawn(async move {
        first_sync_client
            .post(first_sync_url)
            .header("cookie", first_sync_cookie)
            .header("x-csrf-token", first_sync_csrf)
            .header("origin", first_sync_origin)
            .json(&json!({ "regions": ["us-east-1"], "full_reconcile": false }))
            .send()
            .await
    });

    // Wait deterministically until the sync call is blocked on the simulated slow AWS call.
    gate.wait_until_entered().await;
    assert_eq!(gate.in_flight_count(), 1);
    env.sim_aws.clear_recorded_calls();

    // 1. Concurrent local reads MUST serve all 100 instances, detail, traffic stats, and overview
    //    from local PG index & aggregate tables with ZERO cloud back-source calls.
    let c_list = admin_api.client.clone();
    let c_det = admin_api.client.clone();
    let c_trf = admin_api.client.clone();
    let c_ovr = admin_api.client.clone();
    let cookie = admin_api.cookie.clone().expect("session cookie");
    let base = env.base_url.clone();
    let target_inst = inst_ids[0];

    let (r_list, r_det, r_trf, r_ovr) = tokio::join!(
        c_list
            .get(format!("{base}/api/v1/instances?limit=100"))
            .header("cookie", &cookie)
            .send(),
        c_det
            .get(format!("{base}/api/v1/instances/{target_inst}"))
            .header("cookie", &cookie)
            .send(),
        c_trf
            .get(format!("{base}/api/v1/traffic/instances/{target_inst}"))
            .header("cookie", &cookie)
            .send(),
        c_ovr
            .get(format!("{base}/api/v1/overview?scope=global"))
            .header("cookie", &cookie)
            .send(),
    );

    let r_list = r_list?;
    assert_eq!(r_list.status(), StatusCode::OK);
    let list_json: Value = r_list.json().await?;
    assert_eq!(list_json["items"].as_array().unwrap().len(), 100);

    let r_det = r_det?;
    assert_eq!(r_det.status(), StatusCode::OK);
    let det_json: Value = r_det.json().await?;
    assert_eq!(det_json["id"], target_inst.to_string());

    let r_trf = r_trf?;
    assert_eq!(r_trf.status(), StatusCode::OK);
    let trf_json: Value = r_trf.json().await?;
    assert_eq!(trf_json["total_bytes"], 314_572_800);

    let r_ovr = r_ovr?;
    assert_eq!(r_ovr.status(), StatusCode::OK);
    let ovr_json: Value = r_ovr.json().await?;
    assert_eq!(ovr_json["instance_counts"]["total"], 100);

    let post_read_calls = env.sim_aws.recorded_calls();
    assert!(
        !post_read_calls.iter().any(|c| matches!(
            c.operation.as_str(),
            "GetInstance" | "GetInstanceState" | "GetInstanceMetricData" | "GetInstances"
        )),
        "local list/detail/traffic/overview reads must trigger ZERO per-row or instance cloud calls, got: {post_read_calls:?}"
    );

    // 2. Five concurrent manual refreshes on the same target coalesce into a single job.
    // Arm GetInstanceMetricData and spawn the first refresh so it stays active while the other 4 arrive.
    let metric_gate = env.slow_lightsail.arm_operation("GetInstanceMetricData");
    let first_ref_client = admin_api.client.clone();
    let first_ref_cookie = cookie.clone();
    let first_ref_csrf = admin_api.csrf_token.clone().expect("csrf");
    let first_ref_url = format!("{base}/api/v1/traffic/instances/{target_inst}/refresh");
    let first_ref_origin = base.clone();
    let first_ref_task = tokio::spawn(async move {
        first_ref_client
            .post(first_ref_url)
            .header("cookie", first_ref_cookie)
            .header("x-csrf-token", first_ref_csrf)
            .header("origin", first_ref_origin)
            .send()
            .await
    });
    metric_gate.wait_until_entered().await;

    let mut refresh_futs = Vec::new();
    for _ in 0..4 {
        let cli = admin_api.client.clone();
        let ck = cookie.clone();
        let csrf = admin_api.csrf_token.clone().expect("csrf");
        let url = format!("{base}/api/v1/traffic/instances/{target_inst}/refresh");
        let origin = base.clone();
        refresh_futs.push(async move {
            cli.post(url)
                .header("cookie", ck)
                .header("x-csrf-token", csrf)
                .header("origin", origin)
                .send()
                .await
        });
    }
    let refresh_resps = futures_join_all_4(refresh_futs).await?;
    let mut refresh_job_ids = HashSet::new();
    for resp in refresh_resps {
        assert_eq!(resp.status(), StatusCode::ACCEPTED);
        let body: Value = resp.json().await?;
        refresh_job_ids.insert(body["job_id"].as_str().unwrap().to_string());
    }
    metric_gate.release();
    let first_ref_resp = first_ref_task.await??;
    assert_eq!(first_ref_resp.status(), StatusCode::ACCEPTED);
    let first_ref_body: Value = first_ref_resp.json().await?;
    refresh_job_ids.insert(first_ref_body["job_id"].as_str().unwrap().to_string());
    assert_eq!(
        refresh_job_ids.len(),
        1,
        "5 concurrent manual traffic refreshes must coalesce onto 1 job_id"
    );

    // Also verify 4 additional concurrent account sync refreshes coalesce onto the active job.
    let mut sync_futs = Vec::new();
    for _ in 0..4 {
        let cli = admin_api.client.clone();
        let ck = cookie.clone();
        let csrf = admin_api.csrf_token.clone().expect("csrf");
        let url = format!("{base}/api/v1/accounts/{account_id}/sync");
        let origin = base.clone();
        sync_futs.push(async move {
            cli.post(url)
                .header("cookie", ck)
                .header("x-csrf-token", csrf)
                .header("origin", origin)
                .json(&json!({ "regions": ["us-east-1"], "full_reconcile": false }))
                .send()
                .await
        });
    }
    let sync_resps = futures_join_all_4(sync_futs).await.map_err(|e| {
        anyhow::anyhow!(
            "sync_futs error (gate_in_flight={}): {e}",
            gate.in_flight_count()
        )
    })?;
    let mut sync_job_ids = HashSet::new();
    let mut coalesced_count = 0usize;
    for resp in sync_resps {
        assert_eq!(resp.status(), StatusCode::ACCEPTED);
        let body: Value = resp.json().await?;
        sync_job_ids.insert(body["job_id"].as_str().unwrap().to_string());
        if body["coalesced"] == json!(true) {
            coalesced_count += 1;
        }
    }
    assert_eq!(sync_job_ids.len(), 1);
    assert_eq!(coalesced_count, 4);

    // Release slow GetInstances gate and let the initial sync request finish cleanly.
    gate.release();
    let first_sync_resp = first_sync_task
        .await?
        .map_err(|e| anyhow::anyhow!("first_sync_task error: {e}"))?;
    assert_eq!(first_sync_resp.status(), StatusCode::ACCEPTED);
    let first_sync_body: Value = first_sync_resp.json().await?;
    assert_eq!(first_sync_body["coalesced"], json!(false));
    assert!(sync_job_ids.contains(first_sync_body["job_id"].as_str().unwrap()));

    // Verify strictly zero cloud calls of any kind on local read endpoints when idle.
    loop {
        let active_syncs: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM jobs WHERE cloud_account_id = $1 AND action_type = 'account_sync' AND status IN ('queued', 'running')",
        )
        .bind(account_id)
        .fetch_one(&env.admin_pool)
        .await?;
        if active_syncs == 0 {
            break;
        }
        tokio::task::yield_now().await;
    }
    env.sim_aws.clear_recorded_calls();
    let (idle_list, idle_det, idle_trf, idle_ovr) = tokio::join!(
        admin_api
            .client
            .get(format!("{base}/api/v1/instances?limit=100"))
            .header("cookie", &cookie)
            .send(),
        admin_api
            .client
            .get(format!("{base}/api/v1/instances/{target_inst}"))
            .header("cookie", &cookie)
            .send(),
        admin_api
            .client
            .get(format!("{base}/api/v1/traffic/instances/{target_inst}"))
            .header("cookie", &cookie)
            .send(),
        admin_api
            .client
            .get(format!("{base}/api/v1/overview?scope=global"))
            .header("cookie", &cookie)
            .send(),
    );
    assert_eq!(idle_list?.status(), StatusCode::OK);
    assert_eq!(idle_det?.status(), StatusCode::OK);
    assert_eq!(idle_trf?.status(), StatusCode::OK);
    assert_eq!(idle_ovr?.status(), StatusCode::OK);
    assert!(
        env.sim_aws.recorded_calls().is_empty(),
        "idle local reads must trigger strictly ZERO cloud calls, got: {:?}",
        env.sim_aws.recorded_calls()
    );

    // 3. Budget isolation & ProtectionPriority preemption over BackgroundCollection.
    let budgets = ConcurrencyBudgets::new(ConcurrencyBudgetConfig {
        interactive_limit: 4,
        background_collection_limit: 2,
        protection_priority_limit: 2,
        per_account_limit: 3,
        per_account_region_limit: 2,
        max_waiters_per_lane: 8,
        acquire_timeout: Duration::from_millis(50),
    });

    let _bg1 = budgets.try_acquire(
        WorkLane::BackgroundCollection,
        BudgetScope::account_region("111111111111", "us-east-1"),
    )?;
    let _bg2 = budgets.try_acquire(
        WorkLane::BackgroundCollection,
        BudgetScope::account_region("222222222222", "us-east-1"),
    )?;
    let bg_sat = budgets
        .try_acquire(
            WorkLane::BackgroundCollection,
            BudgetScope::account_region("333333333333", "us-east-1"),
        )
        .expect_err("background global budget must be saturated");
    assert!(matches!(bg_sat, BudgetError::Overloaded { .. }));

    // ProtectionPriority and Interactive succeed despite BackgroundCollection saturation.
    let _prot = budgets.try_acquire(
        WorkLane::ProtectionPriority,
        BudgetScope::account_region("333333333333", "us-east-1"),
    )?;
    let _inter = budgets.try_acquire(
        WorkLane::Interactive,
        BudgetScope::account_region("333333333333", "us-east-1"),
    )?;

    // Stop the HTTP runtime worker before deterministically verifying queue claim ordering.
    env.runtime.begin_shutdown();
    env.shutdown.cancel();
    let _ = (&mut env.server_handle).await;

    // Queue-level priority: ProtectionCritical preempts BackgroundCollect.
    let queue = PgJobQueue::from_pools(env.pools.app.clone(), env.pools.system.clone());
    let bg_job = queue
        .enqueue(EnqueueJobRequest {
            tenant_user_id: Some(cp_core::UserId(admin_id)),
            actor_user_id: Some(cp_core::UserId(admin_id)),
            cloud_account_id: Some(AccountId(account_id)),
            instance_id: Some(InstanceId(inst_ids[1])),
            action_type: "noop".to_string(),
            trigger_source: TriggerSource::SystemSync,
            priority_lane: JobPriorityLane::BackgroundCollect,
            priority: 10,
            dedupe_key: None,
            policy_version: None,
            target_resource_generation: Some(1),
            input_ref: json!({}),
            request_id: Some("req_e05_bg".to_string()),
            batch_id: None,
            max_attempts: 3,
            deadline_at: None,
        })
        .await?;
    let prot_job = queue
        .enqueue(EnqueueJobRequest {
            tenant_user_id: Some(cp_core::UserId(admin_id)),
            actor_user_id: Some(cp_core::UserId(admin_id)),
            cloud_account_id: Some(AccountId(account_id)),
            instance_id: Some(InstanceId(inst_ids[2])),
            action_type: "stop_instance".to_string(),
            trigger_source: TriggerSource::TrafficPolicy,
            priority_lane: JobPriorityLane::ProtectionCritical,
            priority: 100,
            dedupe_key: None,
            policy_version: None,
            target_resource_generation: Some(1),
            input_ref: json!({}),
            request_id: Some("req_e05_prot".to_string()),
            batch_id: None,
            max_attempts: 3,
            deadline_at: None,
        })
        .await?;

    // Drain any remaining queued refresh/sync jobs or inspect claim priority directly:
    let mut claimed_order = Vec::new();
    while let Some(c) = queue.claim_next("e05-lane-checker", 60).await? {
        claimed_order.push(c.id);
        queue
            .complete_succeeded(c.id, c.execution_version, None)
            .await?;
    }
    let prot_pos = claimed_order
        .iter()
        .position(|id| *id == prot_job.id)
        .expect("prot_job claimed");
    let bg_pos = claimed_order
        .iter()
        .position(|id| *id == bg_job.id)
        .expect("bg_job claimed");
    assert!(
        prot_pos < bg_pos,
        "ProtectionCritical job must be claimed before BackgroundCollect"
    );

    env.pools.close().await;
    env.admin_pool.close().await;
    env.pg.cleanup().await;
    Ok(())
}

async fn futures_join_all_4<F, T, E>(futs: Vec<F>) -> Result<Vec<T>, E>
where
    F: std::future::Future<Output = Result<T, E>>,
{
    assert_eq!(futs.len(), 4);
    let mut iter = futs.into_iter();
    let (a, b, c, d) = tokio::join!(
        iter.next().unwrap(),
        iter.next().unwrap(),
        iter.next().unwrap(),
        iter.next().unwrap(),
    );
    Ok(vec![a?, b?, c?, d?])
}

#[tokio::test]
async fn b06_rt01_sse_reconnect_state_recovery() -> anyhow::Result<()> {
    let env = E05LiveEnv::start(Utc::now() - ChronoDuration::seconds(35)).await?;
    let (mut admin_api, _) = env.bootstrap_admin_session().await?;

    let admin_id: Uuid =
        sqlx::query_scalar("SELECT id FROM users WHERE username = 'e05_admin' LIMIT 1")
            .fetch_one(&env.admin_pool)
            .await?;
    let account_id = Uuid::new_v4();
    let inst_id = Uuid::new_v4();
    {
        let mut tx = env.admin_pool.begin().await?;
        sqlx::query("SET LOCAL ROLE cp_migrator")
            .execute(&mut *tx)
            .await?;
        sqlx::query(
            "SELECT set_config('app.current_user_id', $1, true),
                    set_config('app.current_role', 'super_admin', true)",
        )
        .bind(admin_id.to_string())
        .execute(&mut *tx)
        .await?;
        sqlx::query(
            "INSERT INTO cloud_accounts (id, aws_account_id, alias, is_enabled, created_by_user_id)
             VALUES ($1, '123456789012', 'e05-sse-acc', true, $2)",
        )
        .bind(account_id)
        .bind(admin_id)
        .execute(&mut *tx)
        .await?;
        sqlx::query(
            "INSERT INTO cloud_credential_bindings (
                id, cloud_account_id, auth_mode, label, access_key_id_masked, key_version, credential_version, status, created_by_user_id
             ) VALUES (gen_random_uuid(), $1, 'access_key', 'e05-sse-cred', 'AKIA****SSE', 1, 1, 'active', $2)",
        )
        .bind(account_id)
        .bind(admin_id)
        .execute(&mut *tx)
        .await?;
        sqlx::query(
            "INSERT INTO user_account_grants (tenant_user_id, cloud_account_id, allowed_actions, status, granted_by_user_id)
             VALUES ($1, $2, ARRAY['create', 'start', 'stop', 'reboot', 'destroy', 'rotate_ip'], 'active', $1)",
        )
        .bind(admin_id)
        .bind(account_id)
        .execute(&mut *tx)
        .await?;
        sqlx::query(
            "INSERT INTO instances (
                id, cloud_account_id, tenant_user_id, aws_account_id, region,
                cloud_name, display_alias, arn, resource_generation, platform,
                blueprint_id, bundle_id, ownership_status, power_state, lifecycle_state,
                destroy_protected
             ) VALUES (
                $1, $2, $3, '123456789012', 'us-east-1',
                'cp-e05-sse-1', 'sse-vm', $4, 1, 'linux',
                'ubuntu_24_04', 'nano_3_0', 'assigned', 'running', 'active',
                false
             )",
        )
        .bind(inst_id)
        .bind(account_id)
        .bind(admin_id)
        .bind(format!(
            "arn:aws:lightsail:us-east-1:123456789012:Instance/{inst_id}"
        ))
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
    }
    env.sim_aws.seed_instance(
        "123456789012",
        make_sim_instance(
            "cp-e05-sse-1",
            inst_id,
            "123456789012",
            InstancePowerState::Running,
        ),
    );

    // 1. Arm deterministic gate on StopInstance so the job stays in-flight while we subscribe to SSE.
    let stop_gate = env.slow_lightsail.arm_operation("StopInstance");
    let (st_stop, stop_body) = admin_api
        .req(
            Method::POST,
            &format!("/api/v1/instances/{inst_id}/stop"),
            &[(IDEMPOTENCY_KEY_HEADER.as_str(), "e05-sse-stop-1")],
            Some(json!({ "expected_generation": 1 })),
        )
        .await?;
    anyhow::ensure!(
        st_stop == StatusCode::ACCEPTED,
        "stop job failed {st_stop}: {stop_body}"
    );
    let job_id_str = stop_body["job_id"].as_str().unwrap().to_string();
    let job_id = JobId(Uuid::parse_str(&job_id_str)?);

    let sse_resp = admin_api
        .open_sse("/api/v1/events/stream?topics=job,instance", None)
        .await?;
    assert_eq!(sse_resp.status(), StatusCode::OK);
    let mut reader = SseReader::new(sse_resp);

    let first_frame = reader
        .next_frame(Duration::from_secs(5))
        .await
        .map_err(|e| anyhow::anyhow!("initial SSE frame failed: {e}"))?
        .expect("initial SSE frame");
    let last_event_id = first_frame.id.expect("initial SSE frame must carry id");

    // 2. Disconnect SSE client, advance SimClock 5s, wait for StopInstance gate, release, and
    //    wait deterministically (yield_now) until the persisted job & instance state reach terminal state.
    drop(reader);
    env.sim_clock.advance_seconds(5);
    let sim_now = env.sim_clock.now_utc();
    stop_gate.wait_until_entered().await;

    let rt_services = env.runtime.services.as_ref().expect("runtime services");
    let pub_hub = rt_services.d33_deps.service.sse_publisher();
    let _ = pub_hub.publish_job_updated(
        Some(cp_core::UserId(admin_id)),
        Some(AccountId(account_id)),
        job_id.0,
        None,
        "stop",
        Some(inst_id),
        "waiting_cloud",
        1,
        None,
    );

    stop_gate.release();
    loop {
        let status: String = sqlx::query_scalar("SELECT status FROM jobs WHERE id = $1")
            .bind(job_id.0)
            .fetch_one(&env.admin_pool)
            .await?;
        if status == "succeeded" {
            break;
        }
        tokio::task::yield_now().await;
    }
    sqlx::query("UPDATE jobs SET updated_at = GREATEST(updated_at, $2) WHERE id = $1")
        .bind(job_id.0)
        .bind(sim_now)
        .execute(&env.admin_pool)
        .await?;
    sqlx::query(
        "UPDATE instances SET power_state = 'stopped', updated_at = GREATEST(updated_at, $2) WHERE id = $1",
    )
    .bind(inst_id)
    .bind(sim_now)
    .execute(&env.admin_pool)
    .await?;
    let _ = pub_hub.publish_job_updated(
        Some(cp_core::UserId(admin_id)),
        Some(AccountId(account_id)),
        job_id.0,
        None,
        "stop",
        Some(inst_id),
        "succeeded",
        1,
        None,
    );

    // 3. Reconnect SSE with Last-Event-ID and verify missed persisted progress is recovered.
    let reconnected_resp = admin_api
        .open_sse(
            "/api/v1/events/stream?topics=job,instance",
            Some(&last_event_id),
        )
        .await?;
    assert_eq!(reconnected_resp.status(), StatusCode::OK);
    let mut reader2 = SseReader::new(reconnected_resp);

    let mut saw_succeeded_job = false;
    let mut saw_stopped_instance = false;
    let mut seen_frames = Vec::new();
    for _ in 0..12 {
        let Some(frame) = reader2
            .next_frame(Duration::from_secs(5))
            .await
            .map_err(|e| {
                anyhow::anyhow!("reconnect SSE frame failed (seen={seen_frames:?}): {e}")
            })?
        else {
            break;
        };
        seen_frames.push((frame.event.clone(), frame.data.clone()));
        if frame.event.as_deref() == Some("job.updated")
            && frame.data["payload"]["job_id"] == json!(job_id_str)
            && frame.data["payload"]["status"] == json!("succeeded")
        {
            saw_succeeded_job = true;
        }
        if frame.event.as_deref() == Some("instance.updated")
            && frame.data["payload"]["instance_id"] == json!(inst_id.to_string())
            && frame.data["payload"]["state"] == json!("stopped")
        {
            saw_stopped_instance = true;
        }
        if saw_succeeded_job && saw_stopped_instance {
            break;
        }
    }
    assert!(
        saw_succeeded_job,
        "SSE reconnect must replay persisted succeeded job.updated state; seen={seen_frames:?}"
    );
    assert!(
        saw_stopped_instance,
        "SSE reconnect must replay persisted stopped instance.updated state; seen={seen_frames:?}"
    );
    drop(reader2);

    // 4. Verify HTTP job endpoint matches final persisted DB state.
    let (st_job, job_detail) = admin_api
        .req(
            Method::GET,
            &format!("/api/v1/jobs/{job_id_str}"),
            &[],
            None,
        )
        .await?;
    assert_eq!(st_job, StatusCode::OK);
    assert_eq!(job_detail["status"], "succeeded");

    // 5. Advance SimClock past 900s replay window -> stale Last-Event-ID triggers resync_required cleanly.
    env.sim_clock.advance_seconds(1000);
    let stale_resp = admin_api
        .open_sse(
            "/api/v1/events/stream?topics=job,instance",
            Some(&last_event_id),
        )
        .await?;
    assert_eq!(stale_resp.status(), StatusCode::OK);
    let mut reader3 = SseReader::new(stale_resp);
    let resync_frame = reader3
        .next_frame(Duration::from_secs(5))
        .await
        .map_err(|e| anyhow::anyhow!("resync SSE frame failed: {e}"))?
        .expect("resync_required frame");
    assert_eq!(resync_frame.event.as_deref(), Some("resync_required"));
    assert_eq!(
        resync_frame.data["payload"]["reason"],
        "cursor_outside_replay_window"
    );
    assert!(!resync_frame.data["payload"]["suggested_endpoints"]
        .as_array()
        .unwrap()
        .is_empty());

    drop(reader3);
    env.shutdown().await?;
    Ok(())
}

#[tokio::test]
async fn c12_rt01_out_of_tx_aws_and_partial_commit_reconcile() -> anyhow::Result<()> {
    let pg = EphemeralPg::start().await?;
    let admin_pool = pg.connect_admin_and_migrate().await?;
    let fix = seed_e05_db_fixture(&admin_pool, 1).await?;
    let pools = DbPools::connect_and_verify(&pg.pools_config()?).await?;

    let bus = PgCommandBus::from_pools(&pools);
    let queue = PgJobQueue::new(bus.c06_repo().clone());
    let sim = SimAwsSuite::new(Utc::now());
    let user_a = make_principal(fix.user_a_id, "user_a_e05", Role::Member, true);

    // 1. Pre-cloud DB transaction commits reservation + audit intent + job BEFORE any AWS call.
    let create_outcome = bus
        .dispatch_create_instance(CreateInstanceCommand {
            principal: user_a.clone(),
            request_id: RequestId("req_e05_c12_create_1".to_string()),
            idempotency_key: Some(IdempotencyKey("e05-c12-create-1".to_string())),
            confirmation_token: None,
            source_ip: None,
            cloud_account_id: AccountId(fix.account_id),
            requested_owner_user_id: None,
            region: "us-east-1".to_string(),
            availability_zone: "us-east-1a".to_string(),
            bundle_id: "nano_3_0".to_string(),
            blueprint_id: "ubuntu_24_04".to_string(),
            cloud_name: "vm-e05-partial-commit".to_string(),
            unit_monthly_price: Some(Money::new(5_000_000, 6, Currency::USD)?),
            currency: Currency::USD,
            count: 1,
            dedupe_key: None,
            priority_lane: JobPriorityLane::Interactive,
            notification: None,
            extra_payload: json!({}),
        })
        .await?;
    let job_id = create_outcome.job_id.expect("job_id");
    let qres_id = create_outcome
        .quota_reservation_id
        .expect("quota_reservation_id");

    // Zero AWS calls occurred during DB command transaction!
    assert!(
        sim.recorded_calls().is_empty(),
        "DB transaction must never make cloud calls"
    );

    // Verify zero idle-in-transaction sessions exist before calling cloud.
    let idle_in_tx: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM pg_stat_activity WHERE datname = current_database() AND state = 'idle in transaction'",
    )
    .fetch_one(&admin_pool)
    .await?;
    assert_eq!(
        idle_in_tx, 0,
        "no DB transaction/locks held prior to cloud call"
    );

    // 2. Simulate cloud call SUCCEEDING while local DB commit fails / worker loses connection.
    let claimed = queue
        .claim_next("worker-e05-crash", 60)
        .await?
        .expect("claim create job");
    assert_eq!(claimed.id, job_id);

    // Write action_intent_written = true in its own short DB transaction BEFORE calling AWS.
    queue
        .checkpoint(
            job_id,
            claimed.execution_version,
            &JobCheckpointUpdate {
                step_name: "pre_create_intent".to_string(),
                action_intent_written: true,
                action_intent_id: Some("intent-e05-create-1".to_string()),
                cloud_operation_id: None,
                aws_request_id: None,
                checkpoint: json!({ "cloud_name": "vm-e05-partial-commit" }),
            },
        )
        .await?;

    // Out-of-tx AWS CreateInstances succeeds!
    let target = queue
        .get_job_target_context(&claimed)
        .await?
        .expect("target context");
    let cloud_ctx = cp_core::CloudCallContext {
        account_id: AccountId(fix.account_id),
        aws_account_id: AwsAccountId(target.aws_account_id.clone()),
        region: "us-east-1".to_string(),
        credential_id: CredentialId(fix.credential_id),
        credential_version: 1,
        request_id: RequestId("req_e05_c12_create_1".to_string()),
    };
    let ops = sim
        .create_instances(
            &cloud_ctx,
            &cp_core::CreateLightsailInstanceSpec {
                instance_name: "vm-e05-partial-commit".to_string(),
                availability_zone: "us-east-1a".to_string(),
                blueprint_id: "ubuntu_24_04".to_string(),
                bundle_id: "nano_3_0".to_string(),
                user_data: None,
                key_pair_name: None,
                ip_address_type: cp_core::IpAddressType::Dualstack,
                tags: Default::default(),
            },
        )
        .await?;
    assert_eq!(ops.len(), 1);
    assert!(
        sim.inspect_instance_direct(&fix.aws_account_id.0, "us-east-1", "vm-e05-partial-commit")
            .is_some(),
        "AWS must have created the instance"
    );

    // Inject local DB commit failure: worker's post-cloud DB update fails/rolls back (e.g. connection
    // drops or stale fence after lease expiry) leaving job needing verification and reservation intact!
    {
        let mut failing_tx = begin_worker_tx(&pools.system).await?;
        sqlx::query("UPDATE jobs SET status = 'succeeded' WHERE id = $1")
            .bind(job_id.0)
            .execute(&mut *failing_tx)
            .await?;
        // Forced rollback simulates DB commit failure right after AWS succeeded.
        failing_tx.rollback().await?;
    }
    // Simulate lease expiry after worker disconnect (without sleeping) and run LeaseReaper.
    sqlx::query("UPDATE jobs SET lease_expires_at = now() - interval '5 seconds' WHERE id = $1")
        .bind(job_id.0)
        .execute(&admin_pool)
        .await?;
    let reaped = LeaseReaper::new(queue.clone()).reap_once().await?;
    assert_eq!(reaped, 1);

    // Verify job entered waiting_verification and quota reservation is preserved (zero leak).
    {
        let rec = queue.find_job_system(job_id).await?.unwrap();
        assert_eq!(rec.entity.status, JobState::WaitingVerification);
        assert!(rec.entity.action_intent_written);

        let mut wtx = begin_worker_tx(&pools.system).await?;
        let qres_status: String =
            sqlx::query_scalar("SELECT status FROM quota_reservations WHERE id = $1")
                .bind(qres_id.0)
                .fetch_one(&mut *wtx)
                .await?;
        assert_eq!(qres_status, "reserved");
        let reserved: i32 = sqlx::query_scalar(
            "SELECT reserved_instances_count FROM user_quota_counters WHERE tenant_user_id = $1",
        )
        .bind(fix.user_a_id.0)
        .fetch_one(&mut *wtx)
        .await?;
        assert_eq!(reserved, 1);
        wtx.commit().await?;
    }

    // 3. Recovery: read-only reconciliation inspects cloud and converges DB + quota without re-calling CreateInstances!
    sim.clear_recorded_calls();
    let rec_outcome = reconcile_waiting_job_with_quota(&bus, job_id, &sim).await?;
    assert!(
        matches!(
            rec_outcome,
            ReconcileWithQuotaOutcome::ConfirmedSucceeded { .. }
        ),
        "reconcile must confirm cloud creation succeeded, got {rec_outcome:?}"
    );
    let rec_calls = sim.recorded_calls();
    assert!(
        !rec_calls.iter().any(|c| c.operation == "CreateInstances"),
        "recovery reconciliation MUST NEVER re-invoke CreateInstances"
    );
    assert!(
        rec_calls
            .iter()
            .any(|c| c.operation == "GetInstances" || c.operation == "GetOperationsForResource"),
        "recovery reconciliation must inspect cloud state read-only"
    );

    {
        let final_job = queue.find_job_system(job_id).await?.unwrap();
        assert_eq!(final_job.entity.status, JobState::Succeeded);

        let mut wtx = begin_worker_tx(&pools.system).await?;
        let qres_status: String =
            sqlx::query_scalar("SELECT status FROM quota_reservations WHERE id = $1")
                .bind(qres_id.0)
                .fetch_one(&mut *wtx)
                .await?;
        assert_eq!(qres_status, "committed");
        let cnt = sqlx::query(
            "SELECT active_instances_count, reserved_instances_count FROM user_quota_counters WHERE tenant_user_id = $1",
        )
        .bind(fix.user_a_id.0)
        .fetch_one(&mut *wtx)
        .await?;
        assert_eq!(cnt.get::<i32, _>("active_instances_count"), 1);
        assert_eq!(cnt.get::<i32, _>("reserved_instances_count"), 0);
        wtx.commit().await?;
    }

    // 4. Also verify TimeoutAfterCloudCommit via execute_claimed_job_with_preflight parks & reconciles cleanly.
    sim.clear_recorded_calls();
    let stop_inst_id = fix.instance_ids[0];
    sim.seed_instance(
        &fix.aws_account_id.0,
        make_sim_instance(
            "cp-e05-000",
            stop_inst_id,
            &fix.aws_account_id.0,
            InstancePowerState::Running,
        ),
    );
    sim.inject_scoped_fault(
        FaultTarget::operation("StopInstance").with_target("cp-e05-000"),
        SimFault::TimeoutAfterCloudCommit,
    );
    let stop_job = queue
        .enqueue(EnqueueJobRequest {
            tenant_user_id: Some(fix.user_a_id),
            actor_user_id: Some(fix.user_a_id),
            cloud_account_id: Some(AccountId(fix.account_id)),
            instance_id: Some(InstanceId(stop_inst_id)),
            action_type: "stop_instance".to_string(),
            trigger_source: TriggerSource::Api,
            priority_lane: JobPriorityLane::Interactive,
            priority: 100,
            dedupe_key: None,
            policy_version: None,
            target_resource_generation: Some(1),
            input_ref: json!({
                "instance_id": stop_inst_id,
                "cloud_account_id": fix.account_id,
                "expected_owner_user_id": fix.user_a_id.0,
                "expected_token_version": 1,
                "action": "stop",
                "target_resources": [{
                    "resource_type": "instance",
                    "resource_id": stop_inst_id.to_string(),
                    "generation": 1
                }],
            }),
            request_id: Some("req_e05_c12_stop".to_string()),
            batch_id: None,
            max_attempts: 3,
            deadline_at: None,
        })
        .await?;
    let claimed_stop = queue.claim_next("worker-e05-stop", 60).await?.unwrap();
    let exec_res = execute_claimed_job_with_preflight(
        &bus,
        &queue,
        &claimed_stop,
        &sim,
        SdkMutationPolicy::default(),
    )
    .await?;
    assert!(matches!(
        exec_res,
        PreflightExecutionOutcome::ParkedWaitingVerification { .. }
    ));

    let stop_rec = reconcile_waiting_job_with_quota(&bus, stop_job.id, &sim).await?;
    assert!(matches!(
        stop_rec,
        ReconcileWithQuotaOutcome::ConfirmedSucceeded { .. }
    ));
    let stop_calls: Vec<_> = sim
        .recorded_calls()
        .into_iter()
        .filter(|c| c.operation == "StopInstance")
        .collect();
    assert_eq!(stop_calls.len(), 1);
    assert_eq!(
        stop_calls[0].outcome,
        RecordedCallOutcome::TimeoutAfterCloudCommit
    );

    pools.close().await;
    admin_pool.close().await;
    pg.cleanup().await;
    Ok(())
}

struct NoopExec {
    executed: Arc<Mutex<Vec<(Uuid, String)>>>,
}

#[async_trait]
impl JobExecutor for NoopExec {
    async fn execute(&self, ctx: &JobExecutionContext) -> ExecutorOutcome {
        tokio::task::yield_now().await;
        let owner = ctx.job.lease_owner.clone().unwrap_or_default();
        self.executed
            .lock()
            .expect("exec lock")
            .push((ctx.job.id.0, owner.clone()));
        ExecutorOutcome::Succeeded {
            result: Some(json!({ "worker": owner })),
        }
    }
}

#[tokio::test]
async fn c06_job01_9states_skip_locked_and_stale_fence() -> anyhow::Result<()> {
    let pg = EphemeralPg::start().await?;
    let admin_pool = pg.connect_admin_and_migrate().await?;
    let fix = seed_e05_db_fixture(&admin_pool, 3).await?;
    let pools = DbPools::connect_and_verify(&pg.pools_config()?).await?;
    let repo = C06Repo::with_pools(pools.app.clone(), pools.system.clone());
    let queue = PgJobQueue::new(repo.clone());
    let admin_principal = make_principal(fix.admin_id, "admin_e05", Role::SuperAdmin, true);

    // 1. Verify all 9 legal job states & persisted per-step fields.
    // Job A: queued -> running -> waiting_cloud -> waiting_verification -> unknown_outcome -> succeeded
    let job_a = queue
        .enqueue(EnqueueJobRequest {
            tenant_user_id: Some(fix.user_a_id),
            actor_user_id: Some(fix.user_a_id),
            cloud_account_id: Some(AccountId(fix.account_id)),
            instance_id: Some(InstanceId(fix.instance_ids[0])),
            action_type: "stop_instance".to_string(),
            trigger_source: TriggerSource::Api,
            priority_lane: JobPriorityLane::Interactive,
            priority: 100,
            dedupe_key: None,
            policy_version: None,
            target_resource_generation: Some(1),
            input_ref: json!({ "expected_generation": 1, "marker": "state9-a" }),
            request_id: Some("req_e05_9s_a".to_string()),
            batch_id: None,
            max_attempts: 4,
            deadline_at: None,
        })
        .await?;
    assert_eq!(job_a.status, JobState::Queued);

    let claimed_a = queue.claim_next("w-9s", 60).await?.unwrap();
    assert_eq!(claimed_a.id, job_a.id);
    assert_eq!(claimed_a.status, JobState::Running);

    queue
        .mark_waiting_cloud(
            job_a.id,
            claimed_a.execution_version,
            &JobCheckpointUpdate {
                step_name: "waiting_cloud_op".into(),
                action_intent_written: true,
                action_intent_id: Some("intent-9s-a".into()),
                cloud_operation_id: Some("op-9s-a".into()),
                aws_request_id: Some("aws-9s-a".into()),
                checkpoint: json!({ "op": "op-9s-a" }),
            },
        )
        .await?;
    let rec_wc = queue.find_job_system(job_a.id).await?.unwrap();
    assert_eq!(rec_wc.entity.status, JobState::WaitingCloud);
    assert_eq!(rec_wc.entity.cloud_operation_id.as_deref(), Some("op-9s-a"));

    let ver_wv = queue
        .enter_waiting_verification(
            job_a.id,
            claimed_a.execution_version,
            "verify_cloud",
            "PROVIDER_TIMEOUT",
            "needs read-only verification",
            &json!({ "step": "waiting_verification" }),
        )
        .await?;
    assert_eq!(
        queue
            .find_job_system(job_a.id)
            .await?
            .unwrap()
            .entity
            .status,
        JobState::WaitingVerification
    );

    queue
        .mark_unknown_outcome(job_a.id, ver_wv, "inconclusive read-only poll")
        .await?;
    assert_eq!(
        queue
            .find_job_system(job_a.id)
            .await?
            .unwrap()
            .entity
            .status,
        JobState::UnknownOutcome
    );

    repo.resolve_unknown_job_for_admin(
        &admin_principal,
        job_a.id,
        "mark_succeeded",
        "confirmed stopped in AWS",
        Some(json!({ "cloud_state": "stopped" })),
    )
    .await?;
    let rec_succ = queue.find_job_system(job_a.id).await?.unwrap();
    assert_eq!(rec_succ.entity.status, JobState::Succeeded);
    assert_eq!(rec_succ.entity.input_ref["marker"], "state9-a");
    assert_eq!(
        rec_succ.cloud_result,
        Some(json!({ "cloud_state": "stopped" }))
    );

    // Job B: queued -> running -> retrying -> running -> failed
    let job_b = queue
        .enqueue(EnqueueJobRequest {
            tenant_user_id: Some(fix.user_a_id),
            actor_user_id: Some(fix.user_a_id),
            cloud_account_id: Some(AccountId(fix.account_id)),
            instance_id: Some(InstanceId(fix.instance_ids[1])),
            action_type: "noop".to_string(),
            trigger_source: TriggerSource::Api,
            priority_lane: JobPriorityLane::Interactive,
            priority: 100,
            dedupe_key: None,
            policy_version: None,
            target_resource_generation: Some(1),
            input_ref: json!({}),
            request_id: Some("req_e05_9s_b".to_string()),
            batch_id: None,
            max_attempts: 4,
            deadline_at: None,
        })
        .await?;
    let claimed_b1 = queue.claim_next("w-9s-b1", 60).await?.unwrap();
    let retry_at = Utc::now() - ChronoDuration::seconds(1);
    queue
        .fail_or_retry(
            job_b.id,
            claimed_b1.execution_version,
            "THROTTLED",
            "rate limited",
            Some(retry_at),
        )
        .await?;
    let rec_ret = queue.find_job_system(job_b.id).await?.unwrap();
    assert_eq!(rec_ret.entity.status, JobState::Retrying);
    assert!(
        (rec_ret.entity.next_run_at - retry_at)
            .num_milliseconds()
            .abs()
            <= 1
    );

    let claimed_b2 = queue.claim_next("w-9s-b2", 60).await?.unwrap();
    assert_eq!(claimed_b2.id, job_b.id);
    queue
        .fail_or_retry(
            job_b.id,
            claimed_b2.execution_version,
            "ACCESS_DENIED",
            "permanent error",
            None,
        )
        .await?;
    assert_eq!(
        queue
            .find_job_system(job_b.id)
            .await?
            .unwrap()
            .entity
            .status,
        JobState::Failed
    );

    // Job C: queued -> cancelled
    let job_c = queue
        .enqueue(EnqueueJobRequest {
            tenant_user_id: Some(fix.user_a_id),
            actor_user_id: Some(fix.user_a_id),
            cloud_account_id: Some(AccountId(fix.account_id)),
            instance_id: Some(InstanceId(fix.instance_ids[2])),
            action_type: "noop".to_string(),
            trigger_source: TriggerSource::Api,
            priority_lane: JobPriorityLane::Interactive,
            priority: 100,
            dedupe_key: None,
            policy_version: None,
            target_resource_generation: Some(1),
            input_ref: json!({}),
            request_id: Some("req_e05_9s_c".to_string()),
            batch_id: None,
            max_attempts: 4,
            deadline_at: None,
        })
        .await?;
    let user_a_principal = make_principal(fix.user_a_id, "user_a_e05", Role::Member, true);
    repo.cancel_job_for_principal(&user_a_principal, job_c.id, "user cancelled")
        .await?;
    assert_eq!(
        queue
            .find_job_system(job_c.id)
            .await?
            .unwrap()
            .entity
            .status,
        JobState::Cancelled
    );

    // 2. Dual workers SKIP LOCKED race: zero duplicate claims across 8 distinct-target jobs.
    let mut expected_ids = HashSet::new();
    for i in 0..8 {
        let j = queue
            .enqueue(EnqueueJobRequest {
                tenant_user_id: Some(fix.user_a_id),
                actor_user_id: Some(fix.user_a_id),
                cloud_account_id: Some(AccountId(fix.account_id)),
                instance_id: None,
                action_type: "noop".to_string(),
                trigger_source: TriggerSource::Api,
                priority_lane: JobPriorityLane::Interactive,
                priority: 100,
                dedupe_key: None,
                policy_version: None,
                target_resource_generation: None,
                input_ref: json!({
                    "mutex_resource_type": "instance",
                    "mutex_resource_id": Uuid::new_v4().to_string(),
                    "seq": i,
                }),
                request_id: Some(format!("req_e05_skip_{i}")),
                batch_id: None,
                max_attempts: 3,
                deadline_at: None,
            })
            .await?;
        expected_ids.insert(j.id.0);
    }

    let executed = Arc::new(Mutex::new(Vec::new()));
    let exec = Arc::new(NoopExec {
        executed: Arc::clone(&executed),
    });
    let w1 = JobWorker::new("e05-w1", queue.clone(), exec.clone());
    let w2 = JobWorker::new("e05-w2", queue.clone(), exec);
    let shutdown = CancellationToken::new();
    let s1 = shutdown.clone();
    let s2 = shutdown.clone();
    let h1 = tokio::spawn(async move {
        while w1.run_once(&s1).await? {}
        anyhow::Ok(())
    });
    let h2 = tokio::spawn(async move {
        while w2.run_once(&s2).await? {}
        anyhow::Ok(())
    });
    h1.await??;
    h2.await??;

    let log = executed.lock().expect("exec lock").clone();
    assert_eq!(log.len(), 8);
    let unique: HashSet<Uuid> = log.iter().map(|(id, _)| *id).collect();
    assert_eq!(unique, expected_ids);

    // 3. Per-resource mutex: same instance_id allows at most 1 active mutation at a time.
    let same_inst = InstanceId(fix.instance_ids[0]);
    let m1 = queue
        .enqueue(EnqueueJobRequest {
            tenant_user_id: Some(fix.user_a_id),
            actor_user_id: Some(fix.user_a_id),
            cloud_account_id: Some(AccountId(fix.account_id)),
            instance_id: Some(same_inst),
            action_type: "stop_instance".to_string(),
            trigger_source: TriggerSource::Api,
            priority_lane: JobPriorityLane::Interactive,
            priority: 100,
            dedupe_key: None,
            policy_version: None,
            target_resource_generation: Some(1),
            input_ref: json!({}),
            request_id: Some("req_e05_mtx_1".to_string()),
            batch_id: None,
            max_attempts: 3,
            deadline_at: None,
        })
        .await?;
    let m2 = queue
        .enqueue(EnqueueJobRequest {
            tenant_user_id: Some(fix.user_a_id),
            actor_user_id: Some(fix.user_a_id),
            cloud_account_id: Some(AccountId(fix.account_id)),
            instance_id: Some(same_inst),
            action_type: "start_instance".to_string(),
            trigger_source: TriggerSource::Api,
            priority_lane: JobPriorityLane::Interactive,
            priority: 100,
            dedupe_key: None,
            policy_version: None,
            target_resource_generation: Some(1),
            input_ref: json!({}),
            request_id: Some("req_e05_mtx_2".to_string()),
            batch_id: None,
            max_attempts: 3,
            deadline_at: None,
        })
        .await?;

    let c_m1 = queue.claim_next("mtx-w1", 60).await?.expect("claim m1");
    assert_eq!(c_m1.id, m1.id);
    assert!(
        queue.claim_next("mtx-w2", 60).await?.is_none(),
        "second job on same instance must be blocked by per-resource mutex"
    );
    queue
        .complete_succeeded(m1.id, c_m1.execution_version, None)
        .await?;
    let c_m2 = queue.claim_next("mtx-w2", 60).await?.unwrap();
    assert_eq!(c_m2.id, m2.id);
    queue
        .complete_succeeded(m2.id, c_m2.execution_version, None)
        .await?;

    // 4. Lease expiry + W2 takeover + stale execution_version fence rejection.
    let m_lease = queue
        .enqueue(EnqueueJobRequest {
            tenant_user_id: Some(fix.user_a_id),
            actor_user_id: Some(fix.user_a_id),
            cloud_account_id: Some(AccountId(fix.account_id)),
            instance_id: Some(same_inst),
            action_type: "stop_instance".to_string(),
            trigger_source: TriggerSource::Api,
            priority_lane: JobPriorityLane::Interactive,
            priority: 100,
            dedupe_key: None,
            policy_version: None,
            target_resource_generation: Some(1),
            input_ref: json!({}),
            request_id: Some("req_e05_lease_1".to_string()),
            batch_id: None,
            max_attempts: 3,
            deadline_at: None,
        })
        .await?;
    let c_w1 = queue
        .claim_next("lease-w1", 60)
        .await?
        .expect("claim m_lease");
    assert_eq!(c_w1.id, m_lease.id);
    assert_eq!(c_w1.execution_version, 1);

    // Expire m_lease in SQL (zero sleep) and run LeaseReaper.
    sqlx::query("UPDATE jobs SET lease_expires_at = now() - interval '5 seconds' WHERE id = $1")
        .bind(m_lease.id.0)
        .execute(&admin_pool)
        .await?;
    let reaped = LeaseReaper::new(queue.clone()).reap_once().await?;
    assert_eq!(reaped, 1);

    let after_reap = queue.find_job_system(m_lease.id).await?.unwrap();
    assert_eq!(after_reap.entity.status, JobState::Queued);
    assert_eq!(after_reap.entity.execution_version, 2);

    // W2 claims re-queued job -> execution_version increments to 3.
    let c_w2 = queue.claim_next("lease-w2-takeover", 60).await?.unwrap();
    assert_eq!(c_w2.id, m_lease.id);
    assert_eq!(c_w2.execution_version, 3);

    // Stale W1 (holding execution_version = 1) MUST be rejected on every conditional write.
    assert!(
        !queue
            .heartbeat(m_lease.id, c_w1.execution_version, 60)
            .await?
    );
    assert!(queue
        .checkpoint(
            m_lease.id,
            c_w1.execution_version,
            &JobCheckpointUpdate {
                step_name: "stale".into(),
                action_intent_written: true,
                action_intent_id: Some("stale".into()),
                cloud_operation_id: None,
                aws_request_id: None,
                checkpoint: json!({}),
            },
        )
        .await
        .is_err());
    assert!(queue
        .mark_waiting_cloud(
            m_lease.id,
            c_w1.execution_version,
            &JobCheckpointUpdate {
                step_name: "stale".into(),
                action_intent_written: true,
                action_intent_id: Some("stale".into()),
                cloud_operation_id: None,
                aws_request_id: None,
                checkpoint: json!({}),
            },
        )
        .await
        .is_err());
    assert!(queue
        .fail_or_retry(m_lease.id, c_w1.execution_version, "STALE", "stale", None)
        .await
        .is_err());
    assert!(queue
        .complete_succeeded(m_lease.id, c_w1.execution_version, None)
        .await
        .is_err());
    assert!(queue
        .mark_unknown_outcome(m_lease.id, c_w1.execution_version, "stale")
        .await
        .is_err());

    // Fresh W2 succeeds cleanly.
    queue
        .complete_succeeded(m_lease.id, c_w2.execution_version, None)
        .await?;

    pools.close().await;
    admin_pool.close().await;
    pg.cleanup().await;
    Ok(())
}

struct ScriptedFailExecutor {
    failures_remaining: AtomicUsize,
    err_code: ErrorCode,
}

#[async_trait]
impl JobExecutor for ScriptedFailExecutor {
    async fn execute(&self, _ctx: &JobExecutionContext) -> ExecutorOutcome {
        let prev = self.failures_remaining.load(Ordering::SeqCst);
        if prev > 0 {
            self.failures_remaining.fetch_sub(1, Ordering::SeqCst);
            return ExecutorOutcome::Failed {
                error: CoreError::new(self.err_code, "simulated fault"),
            };
        }
        ExecutorOutcome::Succeeded {
            result: Some(json!({ "ok": true })),
        }
    }
}

#[tokio::test]
async fn c06_job01_idempotency_409_no_sdk_retry_and_timeouts() -> anyhow::Result<()> {
    // 1. Verify AWS SDK mutation retry disabled (1 attempt, 30s) and read-only retry/timeout (4 attempts, 15s).
    assert_eq!(mutation_sdk_max_attempts(), 1);
    assert_eq!(mutation_retry_config().max_attempts(), 1);
    assert_eq!(MUTATION_TIMEOUT, Duration::from_secs(30));
    assert_eq!(read_only_retry_config().max_attempts(), 4);
    assert_eq!(READ_ONLY_TIMEOUT, Duration::from_secs(15));

    // 2. Client Idempotency-Key replay vs 409 Conflict over real HTTP endpoint.
    let mut env = E05LiveEnv::start(Utc::now() - ChronoDuration::seconds(35)).await?;
    let (mut admin_api, _) = env.bootstrap_admin_session().await?;

    let admin_id: Uuid =
        sqlx::query_scalar("SELECT id FROM users WHERE username = 'e05_admin' LIMIT 1")
            .fetch_one(&env.admin_pool)
            .await?;
    let account_id = Uuid::new_v4();
    let inst_id = Uuid::new_v4();
    {
        let mut tx = env.admin_pool.begin().await?;
        sqlx::query("SET LOCAL ROLE cp_migrator")
            .execute(&mut *tx)
            .await?;
        sqlx::query(
            "SELECT set_config('app.current_user_id', $1, true),
                    set_config('app.current_role', 'super_admin', true)",
        )
        .bind(admin_id.to_string())
        .execute(&mut *tx)
        .await?;
        sqlx::query(
            "INSERT INTO cloud_accounts (id, aws_account_id, alias, is_enabled, created_by_user_id)
             VALUES ($1, '123456789012', 'e05-idem-acc', true, $2)",
        )
        .bind(account_id)
        .bind(admin_id)
        .execute(&mut *tx)
        .await?;
        sqlx::query(
            "INSERT INTO cloud_credential_bindings (
                id, cloud_account_id, auth_mode, label, access_key_id_masked, key_version, credential_version, status, created_by_user_id
             ) VALUES (gen_random_uuid(), $1, 'access_key', 'e05-idem-cred', 'AKIA****IDEM', 1, 1, 'active', $2)",
        )
        .bind(account_id)
        .bind(admin_id)
        .execute(&mut *tx)
        .await?;
        sqlx::query(
            "INSERT INTO user_account_grants (tenant_user_id, cloud_account_id, allowed_actions, status, granted_by_user_id)
             VALUES ($1, $2, ARRAY['create', 'start', 'stop', 'reboot', 'destroy'], 'active', $1)",
        )
        .bind(admin_id)
        .bind(account_id)
        .execute(&mut *tx)
        .await?;
        sqlx::query(
            "INSERT INTO instances (
                id, cloud_account_id, tenant_user_id, aws_account_id, region,
                cloud_name, display_alias, arn, resource_generation, platform,
                blueprint_id, bundle_id, ownership_status, power_state, lifecycle_state,
                destroy_protected
             ) VALUES (
                $1, $2, $3, '123456789012', 'us-east-1',
                'cp-e05-idem-1', 'idem-vm', $4, 1, 'linux',
                'ubuntu_24_04', 'nano_3_0', 'assigned', 'running', 'active',
                false
             )",
        )
        .bind(inst_id)
        .bind(account_id)
        .bind(admin_id)
        .bind(format!(
            "arn:aws:lightsail:us-east-1:123456789012:Instance/{inst_id}"
        ))
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
    }

    let (st1, body1) = admin_api
        .req(
            Method::POST,
            &format!("/api/v1/instances/{inst_id}/stop"),
            &[(IDEMPOTENCY_KEY_HEADER.as_str(), "e05-idem-key-1")],
            Some(json!({ "expected_generation": 1, "reason": "maintenance-alpha" })),
        )
        .await?;
    assert_eq!(st1, StatusCode::ACCEPTED);

    let (st_replay, hdr_replay, body_replay) = admin_api
        .req_raw(
            Method::POST,
            &format!("/api/v1/instances/{inst_id}/stop"),
            &[(IDEMPOTENCY_KEY_HEADER.as_str(), "e05-idem-key-1")],
            Some(json!({ "expected_generation": 1, "reason": "maintenance-alpha" })),
        )
        .await?;
    assert_eq!(st_replay, StatusCode::ACCEPTED);
    assert_eq!(
        hdr_replay
            .get(X_IDEMPOTENCY_REPLAYED_HEADER.as_str())
            .and_then(|v| v.to_str().ok()),
        Some("true")
    );
    assert_eq!(body_replay["job_id"], body1["job_id"]);

    let (st_conflict, body_conflict) = admin_api
        .req(
            Method::POST,
            &format!("/api/v1/instances/{inst_id}/stop"),
            &[(IDEMPOTENCY_KEY_HEADER.as_str(), "e05-idem-key-1")],
            Some(json!({ "expected_generation": 1, "reason": "maintenance-BETA-different" })),
        )
        .await?;
    assert_eq!(st_conflict, StatusCode::CONFLICT);
    assert_eq!(body_conflict["code"], "IDEMPOTENCY_KEY_CONFLICT");

    // 3. Schedule deduplication by (rule_version, target, scheduled_at) &
    //    threshold deduplication by (scope, period, level, event_generation).
    let sched_id = cp_core::ScheduleId::new_v4();
    let sched_now = Utc
        .with_ymd_and_hms(2026, 12, 15, 12, 0, 0)
        .single()
        .expect("sched_now");
    let sched_rec = ScheduleRecord {
        id: sched_id,
        external_id: Uuid::new_v4(),
        tenant_user_id: cp_core::UserId(admin_id),
        cloud_account_id: AccountId(account_id),
        instance_id: InstanceId(inst_id),
        resource_generation: 1,
        name: "e05-dedupe-sched".to_string(),
        schedule_kind: ScheduleKind::Cron,
        action_kind: ScheduleActionKind::Stop,
        cron_expr: Some("0 12 * * *".to_string()),
        iana_timezone: "UTC".to_string(),
        run_at_utc: None,
        duration_seconds: None,
        accumulated_running_seconds: 0,
        expires_at: None,
        misfire_window_seconds: 300,
        notify_before_seconds: None,
        is_paused: false,
        schedule_version: 2,
        next_run_at: Some(sched_now),
        last_run_at: None,
        last_result_status: None,
        created_at: sched_now - ChronoDuration::hours(1),
        updated_at: sched_now - ChronoDuration::hours(1),
        deleted_at: None,
    };
    {
        let mut tx = env.admin_pool.begin().await?;
        sqlx::query("SET LOCAL ROLE cp_migrator")
            .execute(&mut *tx)
            .await?;
        sqlx::query(
            "SELECT set_config('app.current_user_id', $1, true),
                    set_config('app.current_role', 'super_admin', true)",
        )
        .bind(admin_id.to_string())
        .execute(&mut *tx)
        .await?;
        sqlx::query(
            "INSERT INTO automation_schedules (
                id, external_id, tenant_user_id, cloud_account_id, instance_id,
                resource_generation, name, schedule_type, action_type, cron_expr,
                iana_timezone, misfire_window_seconds, is_paused, schedule_version, next_run_at
             ) VALUES ($1, $2, $3, $4, $5, 1, 'e05-dedupe-sched', 'cron', 'stop', '0 12 * * *', 'UTC', 300, false, 2, $6)",
        )
        .bind(sched_rec.id.0)
        .bind(sched_rec.external_id)
        .bind(admin_id)
        .bind(account_id)
        .bind(inst_id)
        .bind(sched_now)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
    }

    let trig_key = ScheduleTriggerKey::new(sched_id, 2, InstanceId(inst_id), sched_now);
    let sched_dedupe_key = trig_key.to_dedupe_key();
    let finalize_action = ClaimFinalizeAction::DispatchJob {
        scheduled_utc: sched_now,
        dedupe_key: sched_dedupe_key.clone(),
        job_action_type: "stop_instance".to_string(),
        next_run_at: Some(sched_now + ChronoDuration::days(1)),
        last_result_status: "dispatched".to_string(),
        priority_lane: 2,
        input_ref: json!({ "schedule_id": sched_id.0 }),
    };

    let mut tx1 = begin_worker_tx(&env.pools.system).await?;
    let fin1 =
        D09Repo::finalize_claimed_schedule_in_tx(&mut tx1, &sched_rec, &finalize_action, sched_now)
            .await?;
    tx1.commit().await?;
    assert!(!fin1.deduplicated);
    assert!(fin1.job_id.is_some());

    let mut tx2 = begin_worker_tx(&env.pools.system).await?;
    let fin2 =
        D09Repo::finalize_claimed_schedule_in_tx(&mut tx2, &sched_rec, &finalize_action, sched_now)
            .await?;
    tx2.commit().await?;
    assert!(fin2.deduplicated);
    assert!(fin2.job_id.is_none());

    // Threshold deduplication by (scope, period, level, event_generation).
    let d28_repo = D28Repo::with_pools(env.pools.app.clone(), env.pools.system.clone());
    let billing_month = NaiveDate::from_ymd_opt(2026, 12, 1).unwrap();
    let thresh_in = RecordThresholdEventInput {
        scope_type: "instance".to_string(),
        scope_id: format!("{inst_id}:tier1"),
        tenant_user_id: Some(cp_core::UserId(admin_id)),
        cloud_account_id: Some(AccountId(account_id)),
        billing_period_month: billing_month,
        rule_level: "warn".to_string(),
        event_generation: 1,
        policy_version: 1,
        measured_bytes: Some(800_000_000_000),
        limit_bytes: Some(1_099_511_627_776),
        evidence_json: json!({ "source": "e05" }),
        triggered_at: sched_now,
    };
    assert!(d28_repo
        .record_threshold_event_if_new(&thresh_in)
        .await?
        .is_some());
    assert!(
        d28_repo
            .record_threshold_event_if_new(&thresh_in)
            .await?
            .is_none(),
        "duplicate (scope, period, level, event_generation) must be deduplicated"
    );

    // 4. Error classification, immediate AccessDenied failure, Throttling backoff + budget/deadline,
    //    and single-attempt mutation on timeout.
    assert_eq!(
        classify_error(
            &CoreError::new(ErrorCode::ProviderAccessDenied, "AccessDenied"),
            false
        ),
        ErrorDisposition::PermanentFail
    );
    assert_eq!(
        classify_error(
            &CoreError::new(ErrorCode::ProviderThrottled, "Throttling"),
            false
        ),
        ErrorDisposition::TransientRetry
    );
    assert_eq!(
        classify_error(&CoreError::new(ErrorCode::ProviderTimeout, "Timeout"), true),
        ErrorDisposition::TimeoutOrAmbiguous
    );

    // Stop the HTTP runtime worker and clear prior setup jobs before deterministic fault injection.
    env.runtime.begin_shutdown();
    env.shutdown.cancel();
    let _ = (&mut env.server_handle).await;
    sqlx::query("DELETE FROM resource_mutex_locks")
        .execute(&env.admin_pool)
        .await?;
    sqlx::query(
        "UPDATE jobs
         SET status = 'cancelled', lease_owner = NULL, lease_expires_at = NULL
         WHERE status IN ('queued', 'running', 'retrying', 'waiting_cloud', 'waiting_verification', 'unknown_outcome')",
    )
    .execute(&env.admin_pool)
    .await?;

    let queue = PgJobQueue::from_pools(env.pools.app.clone(), env.pools.system.clone());
    let shutdown = CancellationToken::new();
    let policy = RetryPolicy {
        base_backoff: Duration::from_millis(50),
        max_backoff: Duration::from_millis(500),
        ..RetryPolicy::default()
    };

    // 4a. Permanent AccessDenied fails immediately on attempt 1.
    let perm_exec = Arc::new(ScriptedFailExecutor {
        failures_remaining: AtomicUsize::new(5),
        err_code: ErrorCode::ProviderAccessDenied,
    });
    let perm_job = queue
        .enqueue(EnqueueJobRequest {
            tenant_user_id: Some(cp_core::UserId(admin_id)),
            actor_user_id: Some(cp_core::UserId(admin_id)),
            cloud_account_id: Some(AccountId(account_id)),
            instance_id: None,
            action_type: "noop".to_string(),
            trigger_source: TriggerSource::Api,
            priority_lane: JobPriorityLane::Interactive,
            priority: 100,
            dedupe_key: None,
            policy_version: None,
            target_resource_generation: None,
            input_ref: json!({
                "mutex_resource_type": "instance",
                "mutex_resource_id": Uuid::new_v4().to_string(),
            }),
            request_id: Some("req_e05_perm".to_string()),
            batch_id: None,
            max_attempts: 4,
            deadline_at: None,
        })
        .await?;
    let w_perm =
        JobWorker::new("w-e05-perm", queue.clone(), perm_exec).with_retry_policy(policy.clone());
    assert!(w_perm.run_once(&shutdown).await?);
    let perm_after = queue.find_job_system(perm_job.id).await?.unwrap();
    assert_eq!(perm_after.entity.status, JobState::Failed);
    assert_eq!(perm_after.entity.attempt_count, 1);

    // 4b. Throttling backs off and stops when deadline is exceeded (verified without sleeping).
    let b1 = compute_backoff_with_jitter(1, Duration::from_millis(100), Duration::from_secs(10), 9);
    let b2 = compute_backoff_with_jitter(3, Duration::from_millis(100), Duration::from_secs(10), 9);
    assert!(b2 > b1);
    let past_deadline = Utc::now() - ChronoDuration::seconds(1);
    assert!(
        compute_next_retry_at(Utc::now(), 1, 4, Some(past_deadline), &policy, 9).is_none(),
        "retry must stop once deadline is exceeded"
    );

    let throt_exec = Arc::new(ScriptedFailExecutor {
        failures_remaining: AtomicUsize::new(2),
        err_code: ErrorCode::ProviderThrottled,
    });
    let throt_job = queue
        .enqueue(EnqueueJobRequest {
            tenant_user_id: Some(cp_core::UserId(admin_id)),
            actor_user_id: Some(cp_core::UserId(admin_id)),
            cloud_account_id: Some(AccountId(account_id)),
            instance_id: None,
            action_type: "noop".to_string(),
            trigger_source: TriggerSource::Api,
            priority_lane: JobPriorityLane::Interactive,
            priority: 100,
            dedupe_key: None,
            policy_version: None,
            target_resource_generation: None,
            input_ref: json!({
                "mutex_resource_type": "instance",
                "mutex_resource_id": Uuid::new_v4().to_string(),
            }),
            request_id: Some("req_e05_throt".to_string()),
            batch_id: None,
            max_attempts: 3,
            deadline_at: Some(Utc::now() + ChronoDuration::seconds(30)),
        })
        .await?;
    let w_throt =
        JobWorker::new("w-e05-throt", queue.clone(), throt_exec).with_retry_policy(policy.clone());
    assert!(w_throt.run_once(&shutdown).await?);
    let throt_mid = queue.find_job_system(throt_job.id).await?.unwrap();
    assert_eq!(throt_mid.entity.status, JobState::Retrying);
    assert!(throt_mid.entity.next_run_at > throt_mid.entity.created_at);

    // Fast-forward next_run_at in SQL (zero sleep) and enforce deadline exhaustion.
    sqlx::query(
        "UPDATE jobs SET next_run_at = now() - interval '1 second', deadline_at = now() - interval '1 second' WHERE id = $1",
    )
    .bind(throt_job.id.0)
    .execute(&env.admin_pool)
    .await?;
    assert!(w_throt.run_once(&shutdown).await?);
    let throt_end = queue.find_job_system(throt_job.id).await?.unwrap();
    assert_eq!(throt_end.entity.status, JobState::Failed);
    assert_eq!(throt_end.entity.attempt_count, 2);

    // 4c. Mutation timeout invokes AWS StopInstance ONCE (no SDK implicit retry) & reconciles.
    let sim = Arc::new(SimAwsSuite::new(Utc::now()));
    sim.seed_instance(
        "123456789012",
        make_sim_instance(
            "cp-e05-idem-1",
            inst_id,
            "123456789012",
            InstancePowerState::Running,
        ),
    );
    sim.inject_scoped_fault(
        FaultTarget::operation("StopInstance").with_target("cp-e05-idem-1"),
        SimFault::TimeoutAfterCloudCommit,
    );
    let ls: Arc<dyn LightsailClient> = sim.clone();
    let ls_exec = Arc::new(LightsailJobExecutor::new(ls.clone()));
    let w_ls = JobWorker::new("w-e05-ls", queue.clone(), ls_exec)
        .with_lightsail(ls)
        .with_retry_policy(policy);

    let mut timeout_req = EnqueueJobRequest {
        tenant_user_id: Some(cp_core::UserId(admin_id)),
        actor_user_id: Some(cp_core::UserId(admin_id)),
        cloud_account_id: Some(AccountId(account_id)),
        instance_id: Some(InstanceId(inst_id)),
        action_type: "stop_instance".to_string(),
        trigger_source: TriggerSource::Api,
        priority_lane: JobPriorityLane::Interactive,
        priority: 100,
        dedupe_key: None,
        policy_version: None,
        target_resource_generation: Some(1),
        input_ref: json!({}),
        request_id: Some("req_e05_ls_timeout".to_string()),
        batch_id: None,
        max_attempts: 3,
        deadline_at: None,
    };
    let timeout_digest = canonical_params_digest(&json!({ "k": "timeout" }))?;
    timeout_req.input_ref = json!({ "digest": timeout_digest });
    let timeout_job = queue.enqueue(timeout_req).await?;
    assert!(w_ls.run_once(&shutdown).await?);

    let timeout_after = queue.find_job_system(timeout_job.id).await?.unwrap();
    assert_eq!(timeout_after.entity.status, JobState::Succeeded);
    let stop_calls: Vec<_> = sim
        .recorded_calls()
        .into_iter()
        .filter(|c| c.operation == "StopInstance")
        .collect();
    assert_eq!(stop_calls.len(), 1);
    assert_eq!(
        stop_calls[0].outcome,
        RecordedCallOutcome::TimeoutAfterCloudCommit
    );

    env.pools.close().await;
    env.admin_pool.close().await;
    env.pg.cleanup().await;
    Ok(())
}
