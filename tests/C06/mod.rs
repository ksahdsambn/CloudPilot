//! Stage C task C06 integration test suite (`JOB-01`).
//!
//! Covers real PostgreSQL 17 (`postgres:17-alpine`) + `SimAwsSuite` integration tests for:
//! - Dual-worker `FOR UPDATE SKIP LOCKED` race
//! - Lease expiry, 10s reaper, and stale `execution_version` CAS rejection
//! - Per-resource mutex serialization vs multi-instance parallelism in same account
//! - Priority lane ordering (`ProtectionCritical` > `Interactive` > `Scheduled` > `BackgroundCollect`)
//! - Unified retry policy: permanent auth fail, transient throttle backoff, and `TimeoutAfterCloudCommit`
//!   reconciliation with ZERO duplicate cloud calls
//! - `unknown_outcome` quarantine & admin `resolve-unknown`
//! - Batch job grouping (`/api/v1/batches*`, `cancel-pending`, `retry-failed`, `export`),
//!   single-job cancel/retry, and tenant RLS isolation
//! - Graceful shutdown checkpoint recovery
//! - `reconcile_only` mode (`system_reconciliation_state.mutations_paused = true`)

mod harness;

use chrono::{Duration as ChronoDuration, Utc};
use cp_core::{
    AccountId, CloudCallContext, CoreError, CredentialId, EnqueueJobRequest, ErrorCode, InstanceId,
    InstancePowerState, JobCheckpointUpdate, JobPriorityLane, JobQueue, JobState, LightsailClient,
    RequestId, Role, TriggerSource, UserId,
};
use cp_db::db::DbPools;
use cp_db::repos::c06::{C06Repo, JobTargetContext};
use cp_http::common::axum::body::Body;
use cp_http::common::http::{Method, Request, StatusCode};
use cp_http::common::{async_trait, AppState};
use cp_http::routes::c06::{
    compute_batch_confirmation_digests, read_response_bytes, router_with_service, send_oneshot,
    C06HttpService,
};
use cp_jobs::jobs::{
    classify_error, clear_reconcile_only_mode, compute_backoff_with_jitter, compute_next_retry_at,
    hash_confirmation_token, reconcile_job_read_only_with_started, reconcile_system_read_only,
    CancellationToken, ErrorDisposition, ExecutorOutcome, JobExecutionContext, JobExecutor,
    JobWorker, LeaseReaper, LightsailJobExecutor, PgJobQueue, ReconcileOutcome, RetryPolicy,
};
use cp_sim::aws::SimAwsSuite;
use cp_sim::clock::SimClock;
use cp_sim::faults::{FaultTarget, RecordedCallOutcome, SimFault};
use harness::{
    make_principal, make_sim_instance, seed_c06_fixture, EphemeralPg, TestTokenAuthenticator,
};
use serde_json::{json, Value};
use std::collections::HashSet;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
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
        max_attempts: 4,
        deadline_at: None,
        input_ref: json!({ "region": "us-east-1" }),
        request_id: Some(cp_core::RequestId::new().0),
    }
}

struct TrackingExecutor {
    executed: Arc<Mutex<Vec<(Uuid, String)>>>,
    delay: Duration,
}

#[async_trait]
impl JobExecutor for TrackingExecutor {
    async fn execute(&self, ctx: &JobExecutionContext) -> ExecutorOutcome {
        let wid = ctx
            .job
            .lease_owner
            .clone()
            .unwrap_or_else(|| "unknown".to_string());
        let _ = ctx.checkpoint("preflight", json!({ "worker": wid })).await;
        tokio::time::sleep(self.delay).await;
        self.executed
            .lock()
            .expect("exec lock")
            .push((ctx.job.id.0, wid));
        ExecutorOutcome::Succeeded {
            result: Some(json!({ "ok": true })),
        }
    }
}

struct FailFirstNTimesExecutor {
    failures_remaining: AtomicUsize,
    err_code: ErrorCode,
    pre_intent: bool,
}

#[async_trait]
impl JobExecutor for FailFirstNTimesExecutor {
    async fn execute(&self, ctx: &JobExecutionContext) -> ExecutorOutcome {
        if !self.pre_intent {
            let _ = ctx
                .record_action_intent("aws_submit", "intent_fail_test", json!({}))
                .await;
        }
        let prev = self
            .failures_remaining
            .try_update(Ordering::SeqCst, Ordering::SeqCst, |v| {
                if v > 0 {
                    Some(v - 1)
                } else {
                    None
                }
            });
        if prev.is_ok() {
            ExecutorOutcome::Failed {
                error: CoreError::new(self.err_code, "simulated executor error"),
            }
        } else {
            ExecutorOutcome::Succeeded {
                result: Some(json!({ "recovered": true })),
            }
        }
    }
}

struct TwoStepShutdownExecutor {
    step1_runs: Arc<AtomicUsize>,
    step2_runs: Arc<AtomicUsize>,
    entered_step1_notify: Arc<tokio::sync::Notify>,
}

#[async_trait]
impl JobExecutor for TwoStepShutdownExecutor {
    async fn execute(&self, ctx: &JobExecutionContext) -> ExecutorOutcome {
        let resumed_step = ctx.job.step_name.as_deref();
        if resumed_step != Some("step_two_ready") {
            self.step1_runs.fetch_add(1, Ordering::SeqCst);
            let cp = json!({ "step_one_done": true, "token": "abc-123" });
            if let Err(err) = ctx.checkpoint("step_two_ready", cp.clone()).await {
                return ExecutorOutcome::Failed { error: err };
            }
            self.entered_step1_notify.notify_waiters();
            // Wait briefly for shutdown cancellation signal to demonstrate graceful yield.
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

        // Only step 2 runs on resume!
        self.step2_runs.fetch_add(1, Ordering::SeqCst);
        ExecutorOutcome::Succeeded {
            result: Some(json!({
                "resumed_checkpoint": ctx.job.checkpoint,
                "step2_completed": true,
            })),
        }
    }
}

#[tokio::test]
async fn c06_dual_worker_skip_locked_race() -> anyhow::Result<()> {
    let pg = EphemeralPg::start().await?;
    let admin_pool = pg.connect_admin_and_migrate().await?;
    let seed = seed_c06_fixture(&admin_pool).await?;
    let pools = DbPools::connect_and_verify(&pg.pools_config()?).await?;

    let repo = C06Repo::with_pools(pools.app.clone(), pools.system.clone());
    let queue = PgJobQueue::new(repo);

    // Enqueue 10 jobs across distinct mutex targets so both workers can execute concurrently.
    let mut expected_ids = HashSet::new();
    for i in 0..10 {
        let mut req = make_enqueue_req(
            seed.user_a_id,
            AccountId(seed.account_id),
            InstanceId(seed.instance_a1_id),
            "noop",
            JobPriorityLane::Interactive,
        );
        req.instance_id = None;
        req.input_ref = json!({
            "mutex_resource_type": "instance",
            "mutex_resource_id": Uuid::new_v4().to_string(),
            "seq": i,
        });
        let job = queue.enqueue(req).await?;
        expected_ids.insert(job.id.0);
    }

    let executed = Arc::new(Mutex::new(Vec::new()));
    let exec = Arc::new(TrackingExecutor {
        executed: executed.clone(),
        delay: Duration::from_millis(25),
    });

    let w1 = JobWorker::new("worker-1", queue.clone(), exec.clone());
    let w2 = JobWorker::new("worker-2", queue.clone(), exec);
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
    assert_eq!(log.len(), 10, "each job must be executed exactly once");
    let unique_jobs: HashSet<Uuid> = log.iter().map(|(id, _)| *id).collect();
    assert_eq!(unique_jobs, expected_ids);

    for id in expected_ids {
        let rec = queue.find_job_system(cp_core::JobId(id)).await?.unwrap();
        assert_eq!(rec.entity.status, JobState::Succeeded);
    }

    pools.close().await;
    admin_pool.close().await;
    pg.cleanup().await;
    Ok(())
}

#[tokio::test]
async fn c06_lease_expiry_reaper_and_stale_execution_version_cas() -> anyhow::Result<()> {
    let pg = EphemeralPg::start().await?;
    let admin_pool = pg.connect_admin_and_migrate().await?;
    let seed = seed_c06_fixture(&admin_pool).await?;
    let pools = DbPools::connect_and_verify(&pg.pools_config()?).await?;

    let repo = C06Repo::with_pools(pools.app.clone(), pools.system.clone());
    let queue = PgJobQueue::new(repo);

    let req = make_enqueue_req(
        seed.user_a_id,
        AccountId(seed.account_id),
        InstanceId(seed.instance_a1_id),
        "stop_instance",
        JobPriorityLane::Interactive,
    );
    let enqueued = queue.enqueue(req).await?;

    // Worker 1 claims with 1s TTL.
    let claimed_w1 = queue
        .claim_next("worker-stale", 1)
        .await?
        .expect("worker 1 should claim");
    assert_eq!(claimed_w1.execution_version, 1);
    assert_eq!(claimed_w1.status, JobState::Running);

    // Wait past lease expiry (1s) and run reaper.
    tokio::time::sleep(Duration::from_millis(1250)).await;
    let reaper = LeaseReaper::new(queue.clone());
    let reclaimed = reaper.reap_once().await?;
    assert_eq!(reclaimed, 1);

    let after_reap = queue.find_job_system(enqueued.id).await?.unwrap();
    assert_eq!(after_reap.entity.status, JobState::Queued);
    assert_eq!(after_reap.entity.execution_version, 2);
    assert!(after_reap.entity.lease_owner.is_none());

    // Worker 2 claims the re-queued job -> execution_version becomes 3.
    let claimed_w2 = queue
        .claim_next("worker-fresh", 60)
        .await?
        .expect("worker 2 should claim");
    assert_eq!(claimed_w2.execution_version, 3);

    // Stale Worker 1 (holding execution_version = 1) MUST be rejected on every CAS write.
    assert!(
        !queue
            .heartbeat(enqueued.id, claimed_w1.execution_version, 60)
            .await?
    );
    assert!(queue
        .checkpoint(
            enqueued.id,
            claimed_w1.execution_version,
            &JobCheckpointUpdate {
                step_name: "stale".into(),
                action_intent_written: true,
                action_intent_id: Some("stale_intent".into()),
                cloud_operation_id: None,
                aws_request_id: None,
                checkpoint: json!({}),
            },
        )
        .await
        .is_err());
    assert!(queue
        .fail_or_retry(
            enqueued.id,
            claimed_w1.execution_version,
            "STALE",
            "stale",
            None
        )
        .await
        .is_err());
    assert!(queue
        .mark_unknown_outcome(enqueued.id, claimed_w1.execution_version, "stale")
        .await
        .is_err());
    assert!(queue
        .complete_succeeded(enqueued.id, claimed_w1.execution_version, None)
        .await
        .is_err());

    // Fresh Worker 2 (execution_version = 3) succeeds cleanly.
    queue
        .complete_succeeded(
            enqueued.id,
            claimed_w2.execution_version,
            Some(json!({ "winner": "worker-fresh" })),
        )
        .await?;
    let final_rec = queue.find_job_system(enqueued.id).await?.unwrap();
    assert_eq!(final_rec.entity.status, JobState::Succeeded);
    assert_eq!(
        final_rec.cloud_result,
        Some(json!({ "winner": "worker-fresh" }))
    );

    pools.close().await;
    admin_pool.close().await;
    pg.cleanup().await;
    Ok(())
}

#[tokio::test]
async fn c06_per_resource_mutex_serialization_vs_multi_instance_parallelism() -> anyhow::Result<()>
{
    let pg = EphemeralPg::start().await?;
    let admin_pool = pg.connect_admin_and_migrate().await?;
    let seed = seed_c06_fixture(&admin_pool).await?;
    let pools = DbPools::connect_and_verify(&pg.pools_config()?).await?;

    let repo = C06Repo::with_pools(pools.app.clone(), pools.system.clone());
    let queue = PgJobQueue::new(repo);

    // Two jobs on instance_a1 and one job on instance_a2 — ALL in the same cloud_account_id!
    let j1_a1 = queue
        .enqueue(make_enqueue_req(
            seed.user_a_id,
            AccountId(seed.account_id),
            InstanceId(seed.instance_a1_id),
            "stop_instance",
            JobPriorityLane::Interactive,
        ))
        .await?;
    let j2_a1 = queue
        .enqueue(make_enqueue_req(
            seed.user_a_id,
            AccountId(seed.account_id),
            InstanceId(seed.instance_a1_id),
            "start_instance",
            JobPriorityLane::Interactive,
        ))
        .await?;
    let j1_a2 = queue
        .enqueue(make_enqueue_req(
            seed.user_a_id,
            AccountId(seed.account_id),
            InstanceId(seed.instance_a2_id),
            "stop_instance",
            JobPriorityLane::Interactive,
        ))
        .await?;

    // Worker 1 claims j1_a1 and holds mutex on instance_a1.
    let c1 = queue.claim_next("w1", 60).await?.expect("j1_a1 claimed");
    assert_eq!(c1.id, j1_a1.id);

    // Worker 2 MUST skip j2_a1 (same instance_a1 mutex) and immediately claim j1_a2 (same account, different instance)!
    let c2 = queue.claim_next("w2", 60).await?.expect("j1_a2 claimed");
    assert_eq!(c2.id, j1_a2.id);

    // Worker 3 sees only j2_a1 left, which is locked by j1_a1 -> returns None.
    assert!(queue.claim_next("w3", 60).await?.is_none());

    // Once j1_a1 finishes, mutex on instance_a1 is released and Worker 3 claims j2_a1.
    queue
        .complete_succeeded(c1.id, c1.execution_version, None)
        .await?;
    let c3 = queue
        .claim_next("w3", 60)
        .await?
        .expect("j2_a1 claimed after release");
    assert_eq!(c3.id, j2_a1.id);

    queue
        .complete_succeeded(c2.id, c2.execution_version, None)
        .await?;
    queue
        .complete_succeeded(c3.id, c3.execution_version, None)
        .await?;

    pools.close().await;
    admin_pool.close().await;
    pg.cleanup().await;
    Ok(())
}

#[tokio::test]
async fn c06_priority_lane_ordering_protection_over_background() -> anyhow::Result<()> {
    let pg = EphemeralPg::start().await?;
    let admin_pool = pg.connect_admin_and_migrate().await?;
    let seed = seed_c06_fixture(&admin_pool).await?;
    let pools = DbPools::connect_and_verify(&pg.pools_config()?).await?;

    let repo = C06Repo::with_pools(pools.app.clone(), pools.system.clone());
    let queue = PgJobQueue::new(repo);

    // Enqueue lowest priority first, protection lane last.
    let bg = queue
        .enqueue(make_enqueue_req(
            seed.user_a_id,
            AccountId(seed.account_id),
            InstanceId(seed.instance_a1_id),
            "noop",
            JobPriorityLane::BackgroundCollect,
        ))
        .await?;
    let sched = queue
        .enqueue(make_enqueue_req(
            seed.user_a_id,
            AccountId(seed.account_id),
            InstanceId(seed.instance_a2_id),
            "noop",
            JobPriorityLane::Scheduled,
        ))
        .await?;
    let inter = queue
        .enqueue(make_enqueue_req(
            seed.user_a_id,
            AccountId(seed.account_id),
            InstanceId(seed.instance_a3_id),
            "noop",
            JobPriorityLane::Interactive,
        ))
        .await?;
    let prot = queue
        .enqueue(make_enqueue_req(
            seed.user_b_id,
            AccountId(seed.account_id),
            InstanceId(seed.instance_b1_id),
            "noop",
            JobPriorityLane::ProtectionCritical,
        ))
        .await?;

    let c1 = queue.claim_next("w", 60).await?.unwrap();
    let c2 = queue.claim_next("w", 60).await?.unwrap();
    let c3 = queue.claim_next("w", 60).await?.unwrap();
    let c4 = queue.claim_next("w", 60).await?.unwrap();

    assert_eq!(c1.id, prot.id);
    assert_eq!(c2.id, inter.id);
    assert_eq!(c3.id, sched.id);
    assert_eq!(c4.id, bg.id);

    pools.close().await;
    admin_pool.close().await;
    pg.cleanup().await;
    Ok(())
}

#[tokio::test]
async fn c06_retry_policy_and_timeout_after_commit_reconciliation() -> anyhow::Result<()> {
    // 1. Unit assertions on RetryPolicy classification and jittered backoff.
    let policy = RetryPolicy {
        base_backoff: Duration::from_millis(20),
        max_backoff: Duration::from_millis(200),
        ..RetryPolicy::default()
    };
    assert_eq!(
        classify_error(
            &CoreError::new(ErrorCode::ProviderAccessDenied, "denied"),
            false
        ),
        ErrorDisposition::PermanentFail
    );
    assert_eq!(
        classify_error(&CoreError::new(ErrorCode::ProviderThrottled, "429"), false),
        ErrorDisposition::TransientRetry
    );
    assert_eq!(
        classify_error(
            &CoreError::new(ErrorCode::ProviderTimeout, "timed out"),
            false
        ),
        ErrorDisposition::TimeoutOrAmbiguous
    );
    assert_eq!(
        classify_error(
            &CoreError::new(ErrorCode::ProviderTimeout, "timed out"),
            true
        ),
        ErrorDisposition::TimeoutOrAmbiguous
    );

    let b1 =
        compute_backoff_with_jitter(1, Duration::from_millis(100), Duration::from_secs(10), 42);
    let b2 =
        compute_backoff_with_jitter(3, Duration::from_millis(100), Duration::from_secs(10), 42);
    assert!(b2 > b1);
    assert!(compute_next_retry_at(
        Utc::now(),
        1,
        3,
        Some(Utc::now() - ChronoDuration::seconds(1)),
        &policy,
        7
    )
    .is_none());

    // 2. Real PG17 + SimAwsSuite integration test.
    let pg = EphemeralPg::start().await?;
    let admin_pool = pg.connect_admin_and_migrate().await?;
    let seed = seed_c06_fixture(&admin_pool).await?;
    let pools = DbPools::connect_and_verify(&pg.pools_config()?).await?;
    let repo = C06Repo::with_pools(pools.app.clone(), pools.system.clone());
    let queue = PgJobQueue::new(repo.clone());
    let shutdown = CancellationToken::new();

    // 2a. Permanent auth error fails immediately on attempt 1 (does not consume retries).
    let perm_exec = Arc::new(FailFirstNTimesExecutor {
        failures_remaining: AtomicUsize::new(5),
        err_code: ErrorCode::ProviderAccessDenied,
        pre_intent: true,
    });
    let perm_job = queue
        .enqueue(make_enqueue_req(
            seed.user_a_id,
            AccountId(seed.account_id),
            InstanceId(seed.instance_a1_id),
            "noop",
            JobPriorityLane::Interactive,
        ))
        .await?;
    let w_perm =
        JobWorker::new("w-perm", queue.clone(), perm_exec).with_retry_policy(policy.clone());
    assert!(w_perm.run_once(&shutdown).await?);
    let perm_after = queue.find_job_system(perm_job.id).await?.unwrap();
    assert_eq!(perm_after.entity.status, JobState::Failed);
    assert_eq!(perm_after.entity.attempt_count, 1);

    // 2b. Transient pre-intent throttle retries with backoff and then succeeds.
    let retry_exec = Arc::new(FailFirstNTimesExecutor {
        failures_remaining: AtomicUsize::new(1),
        err_code: ErrorCode::ProviderThrottled,
        pre_intent: true,
    });
    let retry_job = queue
        .enqueue(make_enqueue_req(
            seed.user_a_id,
            AccountId(seed.account_id),
            InstanceId(seed.instance_a1_id),
            "noop",
            JobPriorityLane::Interactive,
        ))
        .await?;
    let w_retry =
        JobWorker::new("w-retry", queue.clone(), retry_exec).with_retry_policy(policy.clone());
    assert!(w_retry.run_once(&shutdown).await?);
    let mid = queue.find_job_system(retry_job.id).await?.unwrap();
    assert_eq!(mid.entity.status, JobState::Retrying);
    tokio::time::sleep(Duration::from_millis(40)).await;
    assert!(w_retry.run_once(&shutdown).await?);
    let done = queue.find_job_system(retry_job.id).await?.unwrap();
    assert_eq!(done.entity.status, JobState::Succeeded);
    assert_eq!(done.entity.attempt_count, 2);

    // 2c. TimeoutAfterCloudCommit: StopInstance commits in cloud then times out.
    // Worker MUST NOT issue a duplicate StopInstance; read-only reconciliation confirms Stopped and marks Succeeded!
    let sim = Arc::new(SimAwsSuite::new(Utc::now()));
    sim.seed_instance(
        &seed.aws_account_id.0,
        make_sim_instance(
            "cp-c06-a2",
            seed.instance_a2_id,
            &seed.aws_account_id.0,
            InstancePowerState::Running,
        ),
    );
    sim.inject_scoped_fault(
        FaultTarget::operation("StopInstance").with_target("cp-c06-a2"),
        SimFault::TimeoutAfterCloudCommit,
    );

    let ls: Arc<dyn LightsailClient> = sim.clone();
    let ls_exec = Arc::new(LightsailJobExecutor::new(ls.clone()));
    let w_ls = JobWorker::new("w-ls", queue.clone(), ls_exec)
        .with_lightsail(ls.clone())
        .with_retry_policy(policy.clone());

    let stop_job = queue
        .enqueue(make_enqueue_req(
            seed.user_a_id,
            AccountId(seed.account_id),
            InstanceId(seed.instance_a2_id),
            "stop_instance",
            JobPriorityLane::Interactive,
        ))
        .await?;
    assert!(w_ls.run_once(&shutdown).await?);

    let stop_rec = queue.find_job_system(stop_job.id).await?.unwrap();
    assert_eq!(stop_rec.entity.status, JobState::Succeeded);
    assert!(stop_rec.entity.action_intent_written);

    let calls = sim.recorded_calls();
    let stop_calls: Vec<_> = calls
        .iter()
        .filter(|c| c.operation == "StopInstance")
        .collect();
    assert_eq!(
        stop_calls.len(),
        1,
        "StopInstance must be invoked ONCE with zero duplicate mutations after timeout"
    );
    assert_eq!(
        stop_calls[0].outcome,
        RecordedCallOutcome::TimeoutAfterCloudCommit
    );
    assert!(
        calls
            .iter()
            .any(|c| c.operation == "GetOperationsForResource" || c.operation == "GetInstance"),
        "reconciliation must inspect cloud state read-only"
    );

    // 2d. Inconclusive reconciliation escalates to unknown_outcome and blocks new mutations on that instance.
    sim.clear_recorded_calls();
    sim.seed_instance(
        &seed.aws_account_id.0,
        make_sim_instance(
            "cp-c06-a3",
            seed.instance_a3_id,
            &seed.aws_account_id.0,
            InstancePowerState::Running,
        ),
    );
    sim.inject_scoped_fault(
        FaultTarget::operation("StopInstance").with_target("cp-c06-a3"),
        SimFault::TimeoutAfterCloudCommit,
    );
    // Cause read-only reconciliation calls to time out as well -> inconclusive -> unknown_outcome.
    for _ in 0..8 {
        sim.inject_scoped_fault(
            FaultTarget::operation("GetOperationsForResource").with_target("cp-c06-a3"),
            SimFault::TimeoutUnknownOutcome,
        );
    }

    let unk_job = queue
        .enqueue(make_enqueue_req(
            seed.user_a_id,
            AccountId(seed.account_id),
            InstanceId(seed.instance_a3_id),
            "stop_instance",
            JobPriorityLane::Interactive,
        ))
        .await?;
    assert!(w_ls.run_once(&shutdown).await?);

    let unk_rec = queue.find_job_system(unk_job.id).await?.unwrap();
    assert_eq!(unk_rec.entity.status, JobState::UnknownOutcome);

    // New mutating job on instance_a3 MUST be blocked while unknown_outcome exists.
    let blocked_job = queue
        .enqueue(make_enqueue_req(
            seed.user_a_id,
            AccountId(seed.account_id),
            InstanceId(seed.instance_a3_id),
            "start_instance",
            JobPriorityLane::ProtectionCritical,
        ))
        .await?;
    assert!(queue.claim_next("w-blocked", 60).await?.is_none());

    // Admin resolves unknown_outcome -> blocked job can now be claimed!
    let admin = make_principal(seed.admin_id, "admin_c06", Role::SuperAdmin, true);
    repo.resolve_unknown_job_for_admin(
        &admin,
        unk_job.id,
        "mark_succeeded",
        "verified in AWS console",
        None,
    )
    .await?;
    let unblocked = queue
        .claim_next("w-unblocked", 60)
        .await?
        .expect("blocked job claimable after unknown_outcome resolved");
    assert_eq!(unblocked.id, blocked_job.id);

    pools.close().await;
    admin_pool.close().await;
    pg.cleanup().await;
    Ok(())
}

#[tokio::test]
async fn c06_http_batches_cancel_retry_resolve_unknown_and_rls() -> anyhow::Result<()> {
    let pg = EphemeralPg::start().await?;
    let admin_pool = pg.connect_admin_and_migrate().await?;
    let seed = seed_c06_fixture(&admin_pool).await?;
    let pools = DbPools::connect_and_verify(&pg.pools_config()?).await?;

    let repo = C06Repo::with_pools(pools.app.clone(), pools.system.clone());
    let queue = PgJobQueue::new(repo.clone());

    let auth = Arc::new(TestTokenAuthenticator::default());
    auth.insert(
        "tok_user_a",
        make_principal(seed.user_a_id, "user_a_c06", Role::Member, false),
    );
    auth.insert(
        "tok_user_b",
        make_principal(seed.user_b_id, "user_b_c06", Role::Member, false),
    );
    auth.insert(
        "tok_ro",
        make_principal(seed.readonly_id, "user_r_c06", Role::Readonly, false),
    );
    auth.insert(
        "tok_admin_no_reauth",
        make_principal(seed.admin_id, "admin_c06", Role::SuperAdmin, false),
    );
    auth.insert(
        "tok_admin_reauth",
        make_principal(seed.admin_id, "admin_c06", Role::SuperAdmin, true),
    );

    let svc = Arc::new(C06HttpService::new(repo.clone()));
    let app_state = AppState::default().with_authenticator(auth);
    let router = cp_http::routes::c06::axum_nest_api_v1(router_with_service(svc), app_state);

    // 1. Cross-tenant batch preview rejected with 403 Forbidden.
    let cross_preview_req = Request::builder()
        .method(Method::POST)
        .uri("/api/v1/batches/preview")
        .header("Authorization", "Bearer tok_user_a")
        .header("Content-Type", "application/json")
        .body(Body::from(
            json!({
                "action": "stop",
                "instance_ids": [seed.instance_a1_id, seed.instance_b1_id],
            })
            .to_string(),
        ))?;
    let resp = send_oneshot(router.clone(), cross_preview_req).await?;
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);

    // 2. Valid batch create with Idempotency-Key + replay + conflict.
    let batch_body = json!({
        "action": "stop",
        "instance_ids": [seed.instance_a1_id, seed.instance_a2_id, seed.instance_a3_id],
    })
    .to_string();
    let create_req1 = Request::builder()
        .method(Method::POST)
        .uri("/api/v1/batches")
        .header("Authorization", "Bearer tok_user_a")
        .header("Idempotency-Key", "c06-batch-create-key-1")
        .header("Content-Type", "application/json")
        .body(Body::from(batch_body.clone()))?;
    let resp1 = send_oneshot(router.clone(), create_req1).await?;
    assert_eq!(resp1.status(), StatusCode::ACCEPTED);
    let body1: Value = serde_json::from_slice(&read_response_bytes(resp1).await?)?;
    let batch_id = Uuid::parse_str(body1["batch_id"].as_str().unwrap())?;

    // Replay same key & body -> 202 with X-Idempotency-Replayed: true
    let create_req_replay = Request::builder()
        .method(Method::POST)
        .uri("/api/v1/batches")
        .header("Authorization", "Bearer tok_user_a")
        .header("Idempotency-Key", "c06-batch-create-key-1")
        .header("Content-Type", "application/json")
        .body(Body::from(batch_body))?;
    let resp_replay = send_oneshot(router.clone(), create_req_replay).await?;
    assert_eq!(resp_replay.status(), StatusCode::ACCEPTED);
    assert_eq!(
        resp_replay
            .headers()
            .get("x-idempotency-replayed")
            .and_then(|v| v.to_str().ok()),
        Some("true")
    );

    // Same key with DIFFERENT params -> 409 IDEMPOTENCY_KEY_CONFLICT
    let create_req_conflict = Request::builder()
        .method(Method::POST)
        .uri("/api/v1/batches")
        .header("Authorization", "Bearer tok_user_a")
        .header("Idempotency-Key", "c06-batch-create-key-1")
        .header("Content-Type", "application/json")
        .body(Body::from(
            json!({
                "action": "start",
                "instance_ids": [seed.instance_a1_id],
            })
            .to_string(),
        ))?;
    let resp_conflict = send_oneshot(router.clone(), create_req_conflict).await?;
    assert_eq!(resp_conflict.status(), StatusCode::CONFLICT);

    // User B cannot view User A's batch (RLS 404).
    let cross_get_batch = Request::builder()
        .method(Method::GET)
        .uri(format!("/api/v1/batches/{batch_id}"))
        .header("Authorization", "Bearer tok_user_b")
        .body(Body::empty())?;
    let resp_cross_get = send_oneshot(router.clone(), cross_get_batch).await?;
    assert_eq!(resp_cross_get.status(), StatusCode::NOT_FOUND);

    // 3. Drive batch items to mixed outcomes: item 1 succeeded, item 2 failed, item 3 stays queued.
    let c1 = queue.claim_next("w", 60).await?.unwrap();
    queue
        .complete_succeeded(c1.id, c1.execution_version, Some(json!({"ok": 1})))
        .await?;
    let c2 = queue.claim_next("w", 60).await?.unwrap();
    queue
        .fail_or_retry(c2.id, c2.execution_version, "ERR", "boom", None)
        .await?;

    // Cancel pending items -> cancels item 3 ONLY; item 1 stays succeeded, item 2 stays failed.
    let cancel_pending_req = Request::builder()
        .method(Method::POST)
        .uri(format!("/api/v1/batches/{batch_id}/cancel-pending"))
        .header("Authorization", "Bearer tok_user_a")
        .body(Body::empty())?;
    let resp_cp = send_oneshot(router.clone(), cancel_pending_req).await?;
    assert_eq!(resp_cp.status(), StatusCode::OK);
    let cp_json: Value = serde_json::from_slice(&read_response_bytes(resp_cp).await?)?;
    assert_eq!(cp_json["succeeded_count"], 1);
    assert_eq!(cp_json["failed_count"], 1);
    assert_eq!(cp_json["cancelled_count"], 1);
    assert_eq!(cp_json["pending_count"], 0);
    assert_eq!(cp_json["status"], "partial_success");

    // Retry failed items only -> item 2 re-queued, item 1 remains succeeded, item 3 remains cancelled!
    let retry_failed_req = Request::builder()
        .method(Method::POST)
        .uri(format!("/api/v1/batches/{batch_id}/retry-failed"))
        .header("Authorization", "Bearer tok_user_a")
        .body(Body::empty())?;
    let resp_rf = send_oneshot(router.clone(), retry_failed_req).await?;
    assert_eq!(resp_rf.status(), StatusCode::ACCEPTED);

    let get_batch_req = Request::builder()
        .method(Method::GET)
        .uri(format!("/api/v1/batches/{batch_id}"))
        .header("Authorization", "Bearer tok_user_a")
        .body(Body::empty())?;
    let resp_gb = send_oneshot(router.clone(), get_batch_req).await?;
    assert_eq!(resp_gb.status(), StatusCode::OK);
    let gb_json: Value = serde_json::from_slice(&read_response_bytes(resp_gb).await?)?;
    assert_eq!(gb_json["succeeded_count"], 1);
    assert_eq!(gb_json["failed_count"], 0);
    assert_eq!(gb_json["cancelled_count"], 1);
    assert_eq!(gb_json["pending_count"], 1);

    // Export batch CSV & JSON.
    let export_csv = Request::builder()
        .method(Method::GET)
        .uri(format!("/api/v1/batches/{batch_id}/export?format=csv"))
        .header("Authorization", "Bearer tok_user_a")
        .body(Body::empty())?;
    let resp_csv = send_oneshot(router.clone(), export_csv).await?;
    assert_eq!(resp_csv.status(), StatusCode::OK);
    let csv_text = String::from_utf8(read_response_bytes(resp_csv).await?)?;
    assert!(csv_text.starts_with("instance_id,job_id,status,error_message\n"));

    // 4. Single-job cancel: succeeds pre-intent, rejects 409 past action_intent_written.
    let pre_cancel_req = Request::builder()
        .method(Method::POST)
        .uri(format!("/api/v1/jobs/{}/cancel", c2.id.0))
        .header("Authorization", "Bearer tok_user_a")
        .body(Body::empty())?;
    let resp_pc = send_oneshot(router.clone(), pre_cancel_req).await?;
    assert_eq!(resp_pc.status(), StatusCode::OK);

    // Readonly cannot cancel/retry.
    let ro_req = Request::builder()
        .method(Method::POST)
        .uri(format!("/api/v1/jobs/{}/cancel", c1.id.0))
        .header("Authorization", "Bearer tok_ro")
        .body(Body::empty())?;
    assert_eq!(
        send_oneshot(router.clone(), ro_req).await?.status(),
        StatusCode::FORBIDDEN
    );

    // Past action_intent_written -> 409 Conflict on cancel, and resolve-unknown requires super_admin + reauth.
    let j_intent = queue
        .enqueue(make_enqueue_req(
            seed.user_a_id,
            AccountId(seed.account_id),
            InstanceId(seed.instance_a1_id),
            "stop_instance",
            JobPriorityLane::Interactive,
        ))
        .await?;
    let claimed_intent = queue.claim_next("w", 60).await?.unwrap();
    queue
        .checkpoint(
            claimed_intent.id,
            claimed_intent.execution_version,
            &JobCheckpointUpdate {
                step_name: "aws_submit".into(),
                action_intent_written: true,
                action_intent_id: Some("int_1".into()),
                cloud_operation_id: None,
                aws_request_id: None,
                checkpoint: json!({}),
            },
        )
        .await?;
    let cancel_past_intent = Request::builder()
        .method(Method::POST)
        .uri(format!("/api/v1/jobs/{}/cancel", j_intent.id.0))
        .header("Authorization", "Bearer tok_user_a")
        .body(Body::empty())?;
    assert_eq!(
        send_oneshot(router.clone(), cancel_past_intent)
            .await?
            .status(),
        StatusCode::CONFLICT
    );

    queue
        .mark_unknown_outcome(
            claimed_intent.id,
            claimed_intent.execution_version,
            "ambiguous timeout",
        )
        .await?;

    // Member cannot resolve-unknown -> 403.
    let member_resolve = Request::builder()
        .method(Method::POST)
        .uri(format!("/api/v1/jobs/{}/resolve-unknown", j_intent.id.0))
        .header("Authorization", "Bearer tok_user_a")
        .header("Content-Type", "application/json")
        .body(Body::from(
            json!({ "resolution": "mark_succeeded", "note": "checked" }).to_string(),
        ))?;
    assert_eq!(
        send_oneshot(router.clone(), member_resolve).await?.status(),
        StatusCode::FORBIDDEN
    );

    // Super admin without recent reauth -> 403 REAUTH_REQUIRED.
    let admin_no_reauth = Request::builder()
        .method(Method::POST)
        .uri(format!("/api/v1/jobs/{}/resolve-unknown", j_intent.id.0))
        .header("Authorization", "Bearer tok_admin_no_reauth")
        .header("Content-Type", "application/json")
        .body(Body::from(
            json!({ "resolution": "mark_succeeded", "note": "checked" }).to_string(),
        ))?;
    assert_eq!(
        send_oneshot(router.clone(), admin_no_reauth)
            .await?
            .status(),
        StatusCode::FORBIDDEN
    );

    // Super admin WITH recent reauth -> 200 OK.
    let admin_ok = Request::builder()
        .method(Method::POST)
        .uri(format!("/api/v1/jobs/{}/resolve-unknown", j_intent.id.0))
        .header("Authorization", "Bearer tok_admin_reauth")
        .header("Content-Type", "application/json")
        .body(Body::from(
            json!({ "resolution": "mark_succeeded", "note": "verified manually" }).to_string(),
        ))?;
    let resp_ok = send_oneshot(router.clone(), admin_ok).await?;
    assert_eq!(resp_ok.status(), StatusCode::OK);
    let resolved_json: Value = serde_json::from_slice(&read_response_bytes(resp_ok).await?)?;
    assert_eq!(resolved_json["status"], "succeeded");

    pools.close().await;
    admin_pool.close().await;
    pg.cleanup().await;
    Ok(())
}

#[tokio::test]
async fn c06_graceful_shutdown_checkpoint_recovery() -> anyhow::Result<()> {
    let pg = EphemeralPg::start().await?;
    let admin_pool = pg.connect_admin_and_migrate().await?;
    let seed = seed_c06_fixture(&admin_pool).await?;
    let pools = DbPools::connect_and_verify(&pg.pools_config()?).await?;

    let repo = C06Repo::with_pools(pools.app.clone(), pools.system.clone());
    let queue = PgJobQueue::new(repo);

    let step1_runs = Arc::new(AtomicUsize::new(0));
    let step2_runs = Arc::new(AtomicUsize::new(0));
    let entered_step1 = Arc::new(tokio::sync::Notify::new());

    let exec = Arc::new(TwoStepShutdownExecutor {
        step1_runs: step1_runs.clone(),
        step2_runs: step2_runs.clone(),
        entered_step1_notify: entered_step1.clone(),
    });

    let job = queue
        .enqueue(make_enqueue_req(
            seed.user_a_id,
            AccountId(seed.account_id),
            InstanceId(seed.instance_a1_id),
            "multi_step",
            JobPriorityLane::Interactive,
        ))
        .await?;

    // Also enqueue a second job; shutdown worker must NOT claim it after shutdown signal.
    let second_job = queue
        .enqueue(make_enqueue_req(
            seed.user_a_id,
            AccountId(seed.account_id),
            InstanceId(seed.instance_a2_id),
            "multi_step",
            JobPriorityLane::Interactive,
        ))
        .await?;

    let shutdown1 = CancellationToken::new();
    let w1 = JobWorker::new("worker-shutdown", queue.clone(), exec.clone());
    let s1 = shutdown1.clone();
    let handle = tokio::spawn(async move { w1.run_until_shutdown(s1).await });

    // Wait until worker 1 completes step 1 and checkpoints `step_two_ready`, then signal shutdown.
    tokio::time::timeout(Duration::from_secs(10), entered_step1.notified())
        .await
        .expect("timed out waiting for worker 1 to enter step 1");
    shutdown1.cancel();
    handle.await??;

    assert_eq!(step1_runs.load(Ordering::SeqCst), 1);
    assert_eq!(step2_runs.load(Ordering::SeqCst), 0);

    // Job 1 yielded cleanly back to `queued` with `step_name` and `checkpoint` persisted; job 2 untouched.
    let mid1 = queue.find_job_system(job.id).await?.unwrap();
    assert_eq!(mid1.entity.status, JobState::Queued);
    assert_eq!(mid1.entity.step_name.as_deref(), Some("step_two_ready"));
    assert_eq!(mid1.entity.checkpoint["token"], "abc-123");
    assert!(mid1.entity.lease_owner.is_none());

    let mid2 = queue.find_job_system(second_job.id).await?.unwrap();
    assert_eq!(mid2.entity.status, JobState::Queued);
    assert_eq!(mid2.entity.attempt_count, 0);

    // Restart worker 2: resumes job 1 from checkpoint WITHOUT re-running step 1!
    let shutdown2 = CancellationToken::new();
    let w2 = JobWorker::new("worker-restarted", queue.clone(), exec);
    assert!(w2.run_once(&shutdown2).await?);

    let done1 = queue.find_job_system(job.id).await?.unwrap();
    assert_eq!(done1.entity.status, JobState::Succeeded);
    assert_eq!(
        step1_runs.load(Ordering::SeqCst),
        1,
        "step 1 must not re-run"
    );
    assert_eq!(step2_runs.load(Ordering::SeqCst), 1, "step 2 must run once");

    pools.close().await;
    admin_pool.close().await;
    pg.cleanup().await;
    Ok(())
}

#[tokio::test]
async fn c06_reconcile_only_mode_blocks_mutations_and_allows_readonly_reconcile(
) -> anyhow::Result<()> {
    let pg = EphemeralPg::start().await?;
    let admin_pool = pg.connect_admin_and_migrate().await?;
    let seed = seed_c06_fixture(&admin_pool).await?;
    let pools = DbPools::connect_and_verify(&pg.pools_config()?).await?;

    let repo = C06Repo::with_pools(pools.app.clone(), pools.system.clone());
    let queue = PgJobQueue::new(repo.clone());

    let sim = Arc::new(SimAwsSuite::new(Utc::now()));
    sim.seed_instance(
        &seed.aws_account_id.0,
        make_sim_instance(
            "cp-c06-a1",
            seed.instance_a1_id,
            &seed.aws_account_id.0,
            InstancePowerState::Stopped,
        ),
    );
    let ls: Arc<dyn LightsailClient> = sim.clone();

    // Seed a waiting_verification job (representing an in-flight stop before DB restore).
    let pre_restore_job = queue
        .enqueue(make_enqueue_req(
            seed.user_a_id,
            AccountId(seed.account_id),
            InstanceId(seed.instance_a1_id),
            "stop_instance",
            JobPriorityLane::Interactive,
        ))
        .await?;
    let claimed = queue.claim_next("w-before-restore", 60).await?.unwrap();
    queue
        .checkpoint(
            claimed.id,
            claimed.execution_version,
            &JobCheckpointUpdate {
                step_name: "aws_submit".into(),
                action_intent_written: true,
                action_intent_id: Some("int_restore".into()),
                cloud_operation_id: None,
                aws_request_id: None,
                checkpoint: json!({}),
            },
        )
        .await?;
    queue
        .enter_waiting_verification(
            claimed.id,
            claimed.execution_version,
            "aws_submit",
            "RESTORE_VERIFY",
            "post-restore verification",
            &json!({}),
        )
        .await?;

    // Enter reconcile_only mode (`mutations_paused = true`).
    let recon_state = queue
        .set_mutations_paused(true, Some("backup restore safe mode"))
        .await?;
    assert!(recon_state.mutations_paused);

    // Enqueue a new mutating job on instance_a2 -> worker MUST NOT claim while mutations_paused = true!
    let blocked_mut_job = queue
        .enqueue(make_enqueue_req(
            seed.user_a_id,
            AccountId(seed.account_id),
            InstanceId(seed.instance_a2_id),
            "start_instance",
            JobPriorityLane::ProtectionCritical,
        ))
        .await?;
    assert!(queue.claim_next("w-paused", 60).await?.is_none());

    // HTTP mutating routes MUST reject with 503 MAINTENANCE_MODE while mutations_paused = true.
    let auth = Arc::new(TestTokenAuthenticator::default());
    auth.insert(
        "tok_user_a",
        make_principal(seed.user_a_id, "user_a_c06", Role::Member, false),
    );
    let svc = Arc::new(C06HttpService::new(repo.clone()).with_lightsail(ls.clone()));
    let router = cp_http::routes::c06::axum_nest_api_v1(
        router_with_service(svc),
        AppState::default().with_authenticator(auth),
    );
    let batch_req = Request::builder()
        .method(Method::POST)
        .uri("/api/v1/batches")
        .header("Authorization", "Bearer tok_user_a")
        .header("Content-Type", "application/json")
        .body(Body::from(
            json!({
                "action": "start",
                "instance_ids": [seed.instance_a2_id],
            })
            .to_string(),
        ))?;
    let batch_resp = send_oneshot(router, batch_req).await?;
    assert_eq!(batch_resp.status(), StatusCode::SERVICE_UNAVAILABLE);

    // Read-only reconciliation sweep resolves pre_restore_job WITHOUT any cloud mutations!
    sim.clear_recorded_calls();
    let report = reconcile_system_read_only(&queue, ls.as_ref(), &RetryPolicy::default()).await?;
    assert_eq!(report.inspected, 1);
    assert_eq!(report.resolved_succeeded, 1);
    assert!(sim
        .recorded_calls()
        .iter()
        .all(|c| c.operation.starts_with("Get")));

    let verified_rec = queue.find_job_system(pre_restore_job.id).await?.unwrap();
    assert_eq!(verified_rec.entity.status, JobState::Succeeded);

    // Clear reconcile_only mode -> mutating job on instance_a2 is now claimable!
    let cleared = clear_reconcile_only_mode(&queue, Some("reconciled")).await?;
    assert!(!cleared.mutations_paused);

    let claimed_after = queue
        .claim_next("w-resumed", 60)
        .await?
        .expect("mutating job should be claimable after clearing reconcile_only");
    assert_eq!(claimed_after.id, blocked_mut_job.id);

    pools.close().await;
    admin_pool.close().await;
    pg.cleanup().await;
    Ok(())
}

#[tokio::test]
async fn c06_regression_idempotency_key_not_poisoned_on_error() -> anyhow::Result<()> {
    let pg = EphemeralPg::start().await?;
    let admin_pool = pg.connect_admin_and_migrate().await?;
    let seed = seed_c06_fixture(&admin_pool).await?;
    let pools = DbPools::connect_and_verify(&pg.pools_config()?).await?;

    let repo = C06Repo::with_pools(pools.app.clone(), pools.system.clone());
    let auth = Arc::new(TestTokenAuthenticator::default());
    auth.insert(
        "tok_user_a",
        make_principal(seed.user_a_id, "user_a_c06", Role::Member, false),
    );
    let svc = Arc::new(C06HttpService::new(repo));
    let router = cp_http::routes::c06::axum_nest_api_v1(
        router_with_service(svc),
        AppState::default().with_authenticator(auth),
    );

    // 1. Failing request (403 Forbidden cross-tenant) MUST NOT wedge Idempotency-Key in `in_progress`.
    let bad_req = Request::builder()
        .method(Method::POST)
        .uri("/api/v1/batches")
        .header("Authorization", "Bearer tok_user_a")
        .header("Idempotency-Key", "c06-idem-err-recovery-1")
        .header("Content-Type", "application/json")
        .body(Body::from(
            json!({
                "action": "stop",
                "instance_ids": [seed.instance_b1_id],
            })
            .to_string(),
        ))?;
    let bad_resp = send_oneshot(router.clone(), bad_req).await?;
    assert_eq!(bad_resp.status(), StatusCode::FORBIDDEN);

    // 2. Retrying with the EXACT same Idempotency-Key and valid target MUST succeed (202 Accepted).
    let good_body = json!({
        "action": "stop",
        "instance_ids": [seed.instance_a1_id],
    })
    .to_string();
    let good_req = Request::builder()
        .method(Method::POST)
        .uri("/api/v1/batches")
        .header("Authorization", "Bearer tok_user_a")
        .header("Idempotency-Key", "c06-idem-err-recovery-1")
        .header("Content-Type", "application/json")
        .body(Body::from(good_body.clone()))?;
    let good_resp = send_oneshot(router.clone(), good_req).await?;
    assert_eq!(good_resp.status(), StatusCode::ACCEPTED);

    // 3. Replaying the valid request replays 202 with X-Idempotency-Replayed: true.
    let replay_req = Request::builder()
        .method(Method::POST)
        .uri("/api/v1/batches")
        .header("Authorization", "Bearer tok_user_a")
        .header("Idempotency-Key", "c06-idem-err-recovery-1")
        .header("Content-Type", "application/json")
        .body(Body::from(good_body))?;
    let replay_resp = send_oneshot(router, replay_req).await?;
    assert_eq!(replay_resp.status(), StatusCode::ACCEPTED);
    assert_eq!(
        replay_resp
            .headers()
            .get("x-idempotency-replayed")
            .and_then(|v| v.to_str().ok()),
        Some("true")
    );

    pools.close().await;
    admin_pool.close().await;
    pg.cleanup().await;
    Ok(())
}

#[tokio::test]
async fn c06_regression_locks_in_batch_and_executor_plus_confirmation_token() -> anyhow::Result<()>
{
    let pg = EphemeralPg::start().await?;
    let admin_pool = pg.connect_admin_and_migrate().await?;
    let seed = seed_c06_fixture(&admin_pool).await?;
    let pools = DbPools::connect_and_verify(&pg.pools_config()?).await?;

    sqlx::query("UPDATE instances SET manual_lock = true WHERE id = $1")
        .bind(seed.instance_a1_id)
        .execute(&admin_pool)
        .await?;
    sqlx::query("UPDATE instances SET destroy_protected = true WHERE id = $1")
        .bind(seed.instance_a2_id)
        .execute(&admin_pool)
        .await?;
    sqlx::query("UPDATE instances SET circuit_breaker_locked = true WHERE id = $1")
        .bind(seed.instance_a3_id)
        .execute(&admin_pool)
        .await?;

    let repo = C06Repo::with_pools(pools.app.clone(), pools.system.clone());
    let queue = PgJobQueue::new(repo.clone());
    let sim = Arc::new(SimAwsSuite::new(Utc::now()));
    sim.seed_instance(
        &seed.aws_account_id.0,
        make_sim_instance(
            "cp-c06-a2",
            seed.instance_a2_id,
            &seed.aws_account_id.0,
            InstancePowerState::Running,
        ),
    );
    let ls: Arc<dyn LightsailClient> = sim.clone();

    let auth = Arc::new(TestTokenAuthenticator::default());
    auth.insert(
        "tok_user_a_reauth",
        make_principal(seed.user_a_id, "user_a_c06", Role::Member, true),
    );
    let svc = Arc::new(C06HttpService::new(repo.clone()).with_lightsail(ls.clone()));
    let router = cp_http::routes::c06::axum_nest_api_v1(
        router_with_service(svc),
        AppState::default().with_authenticator(auth),
    );

    // 1. Batch start with manual_lock on a1 rejects ENTIRE batch with 409 Conflict.
    let lock_req = Request::builder()
        .method(Method::POST)
        .uri("/api/v1/batches")
        .header("Authorization", "Bearer tok_user_a_reauth")
        .header("Content-Type", "application/json")
        .body(Body::from(
            json!({
                "action": "start",
                "instance_ids": [seed.instance_a1_id, seed.instance_a2_id],
            })
            .to_string(),
        ))?;
    assert_eq!(
        send_oneshot(router.clone(), lock_req).await?.status(),
        StatusCode::CONFLICT
    );

    // 2. Batch start with circuit_breaker_locked on a3 rejects with 403 BreakerLocked.
    let breaker_req = Request::builder()
        .method(Method::POST)
        .uri("/api/v1/batches")
        .header("Authorization", "Bearer tok_user_a_reauth")
        .header("Content-Type", "application/json")
        .body(Body::from(
            json!({
                "action": "start",
                "instance_ids": [seed.instance_a3_id],
            })
            .to_string(),
        ))?;
    assert_eq!(
        send_oneshot(router.clone(), breaker_req).await?.status(),
        StatusCode::FORBIDDEN
    );

    // 3. Direct enqueued delete job on destroy_protected a2 MUST fail preflight inside LightsailJobExecutor
    // with ZERO AWS DeleteInstance calls!
    let mut del_req = make_enqueue_req(
        seed.user_a_id,
        AccountId(seed.account_id),
        InstanceId(seed.instance_a2_id),
        "delete_instance",
        JobPriorityLane::Interactive,
    );
    del_req.input_ref = json!({ "region": "us-east-1", "cloud_name": "cp-c06-a2" });
    let del_job = queue.enqueue(del_req).await?;
    let w = JobWorker::new(
        "w-lock-check",
        queue.clone(),
        Arc::new(LightsailJobExecutor::new(ls.clone())),
    )
    .with_lightsail(ls.clone());
    assert!(w.run_once(&CancellationToken::new()).await?);
    let del_after = queue.find_job_system(del_job.id).await?.unwrap();
    assert_eq!(del_after.entity.status, JobState::Failed);
    assert_eq!(
        del_after.entity.last_error_code.as_deref(),
        Some("PROTECTION_LOCKED")
    );
    assert!(sim
        .recorded_calls()
        .iter()
        .all(|c| c.operation != "DeleteInstance"));

    // 4. Real single-use `reauth_confirmations` verification on destructive batch delete.
    sqlx::query("UPDATE instances SET destroy_protected = false WHERE id = $1")
        .bind(seed.instance_a2_id)
        .execute(&admin_pool)
        .await?;

    let del_body = json!({
        "action": "delete",
        "instance_ids": [seed.instance_a2_id],
        "params": {},
        "sequential": false,
    })
    .to_string();

    let bogus_req = Request::builder()
        .method(Method::POST)
        .uri("/api/v1/batches")
        .header("Authorization", "Bearer tok_user_a_reauth")
        .header("X-Confirmation-Token", "bogus_token_1234567890")
        .header("Content-Type", "application/json")
        .body(Body::from(del_body.clone()))?;
    assert_eq!(
        send_oneshot(router.clone(), bogus_req).await?.status(),
        StatusCode::FORBIDDEN
    );

    let raw_token = "valid_confirm_tok_abcdef_123456";
    let token_hash = hash_confirmation_token(raw_token);
    let (scope_bytes, params_bytes) = compute_batch_confirmation_digests(
        "delete",
        &[(InstanceId(seed.instance_a2_id), 1)],
        &json!({}),
        false,
    )?;
    sqlx::query(
        "INSERT INTO reauth_confirmations (
            user_id, token_hash, action_type, target_scope_digest, params_digest, expires_at
         ) VALUES ($1, $2, 'delete', $3, $4, now() + interval '5 minutes')",
    )
    .bind(seed.user_a_id.0)
    .bind(&token_hash)
    .bind(&scope_bytes)
    .bind(&params_bytes)
    .execute(&admin_pool)
    .await?;

    let ok_req = Request::builder()
        .method(Method::POST)
        .uri("/api/v1/batches")
        .header("Authorization", "Bearer tok_user_a_reauth")
        .header("X-Confirmation-Token", raw_token)
        .header("Idempotency-Key", "c06-conf-idem-1")
        .header("Content-Type", "application/json")
        .body(Body::from(del_body.clone()))?;
    assert_eq!(
        send_oneshot(router.clone(), ok_req).await?.status(),
        StatusCode::ACCEPTED
    );

    let reuse_req = Request::builder()
        .method(Method::POST)
        .uri("/api/v1/batches")
        .header("Authorization", "Bearer tok_user_a_reauth")
        .header("X-Confirmation-Token", raw_token)
        .header("Idempotency-Key", "c06-conf-idem-2")
        .header("Content-Type", "application/json")
        .body(Body::from(del_body.clone()))?;
    assert_eq!(
        send_oneshot(router.clone(), reuse_req).await?.status(),
        StatusCode::FORBIDDEN
    );

    let replay_req = Request::builder()
        .method(Method::POST)
        .uri("/api/v1/batches")
        .header("Authorization", "Bearer tok_user_a_reauth")
        .header("X-Confirmation-Token", raw_token)
        .header("Idempotency-Key", "c06-conf-idem-1")
        .header("Content-Type", "application/json")
        .body(Body::from(del_body))?;
    let replay_resp = send_oneshot(router, replay_req).await?;
    assert_eq!(replay_resp.status(), StatusCode::ACCEPTED);
    assert_eq!(
        replay_resp
            .headers()
            .get("x-idempotency-replayed")
            .and_then(|v| v.to_str().ok()),
        Some("true")
    );

    pools.close().await;
    admin_pool.close().await;
    pg.cleanup().await;
    Ok(())
}

#[tokio::test]
async fn c06_regression_reconcile_ignores_stale_historical_operations() -> anyhow::Result<()> {
    let pg = EphemeralPg::start().await?;
    let admin_pool = pg.connect_admin_and_migrate().await?;
    let seed = seed_c06_fixture(&admin_pool).await?;
    let pools = DbPools::connect_and_verify(&pg.pools_config()?).await?;

    let repo = C06Repo::with_pools(pools.app.clone(), pools.system.clone());
    let queue = PgJobQueue::new(repo);

    let start_clock = Utc::now() - ChronoDuration::hours(1);
    let clock = SimClock::new(start_clock);
    let sim = Arc::new(SimAwsSuite::with_clock(clock.clone()));
    sim.seed_instance(
        &seed.aws_account_id.0,
        make_sim_instance(
            "cp-c06-a1",
            seed.instance_a1_id,
            &seed.aws_account_id.0,
            InstancePowerState::Running,
        ),
    );
    let call_ctx = CloudCallContext {
        account_id: AccountId(seed.account_id),
        aws_account_id: seed.aws_account_id.clone(),
        region: "us-east-1".to_string(),
        credential_id: CredentialId(Uuid::nil()),
        credential_version: 1,
        request_id: RequestId::new(),
    };
    sim.stop_instance(&call_ctx, "cp-c06-a1").await?;
    sim.start_instance(&call_ctx, "cp-c06-a1").await?;

    clock.advance(ChronoDuration::hours(1));
    let job = queue
        .enqueue(make_enqueue_req(
            seed.user_a_id,
            AccountId(seed.account_id),
            InstanceId(seed.instance_a1_id),
            "stop_instance",
            JobPriorityLane::Interactive,
        ))
        .await?;

    let target = JobTargetContext {
        cloud_account_id: AccountId(seed.account_id),
        aws_account_id: seed.aws_account_id.0.clone(),
        region: "us-east-1".to_string(),
        cloud_name: Some("cp-c06-a1".to_string()),
        instance_arn: Some(format!(
            "arn:aws:lightsail:us-east-1:{}:Instance/{}",
            seed.aws_account_id.0, seed.instance_a1_id
        )),
        resource_generation: Some(1),
    };

    let outcome = reconcile_job_read_only_with_started(
        &job,
        Some(Utc::now()),
        &target,
        sim.as_ref(),
        &RetryPolicy::default(),
    )
    .await;
    assert!(
        !matches!(outcome, ReconcileOutcome::ConfirmedSucceeded { .. }),
        "stale historical operation must never resolve new job as ConfirmedSucceeded: {outcome:?}"
    );

    pools.close().await;
    admin_pool.close().await;
    pg.cleanup().await;
    Ok(())
}

#[tokio::test]
async fn c06_regression_jobs_query_target_id_sort_status_and_retry_rechecks() -> anyhow::Result<()>
{
    let pg = EphemeralPg::start().await?;
    let admin_pool = pg.connect_admin_and_migrate().await?;
    let seed = seed_c06_fixture(&admin_pool).await?;
    let pools = DbPools::connect_and_verify(&pg.pools_config()?).await?;

    let repo = C06Repo::with_pools(pools.app.clone(), pools.system.clone());
    let queue = PgJobQueue::new(repo.clone());

    let auth = Arc::new(TestTokenAuthenticator::default());
    auth.insert(
        "tok_user_a",
        make_principal(seed.user_a_id, "user_a_c06", Role::Member, false),
    );
    let svc = Arc::new(C06HttpService::new(repo));
    let router = cp_http::routes::c06::axum_nest_api_v1(
        router_with_service(svc),
        AppState::default().with_authenticator(auth),
    );

    let create_req = Request::builder()
        .method(Method::POST)
        .uri("/api/v1/batches")
        .header("Authorization", "Bearer tok_user_a")
        .header("Content-Type", "application/json")
        .body(Body::from(
            json!({
                "action": "stop",
                "instance_ids": [seed.instance_a1_id],
            })
            .to_string(),
        ))?;
    let create_resp = send_oneshot(router.clone(), create_req).await?;
    assert_eq!(create_resp.status(), StatusCode::ACCEPTED);
    let create_json: Value = serde_json::from_slice(&read_response_bytes(create_resp).await?)?;
    let batch_id = create_json["batch_id"].as_str().unwrap().to_string();

    let claimed = queue.claim_next("w", 60).await?.unwrap();
    queue
        .fail_or_retry(claimed.id, claimed.execution_version, "ERR", "failed", None)
        .await?;

    // 1. GET /api/v1/jobs?target_id=...&sort_by=status&sort_dir=asc
    let list_req = Request::builder()
        .method(Method::GET)
        .uri(format!(
            "/api/v1/jobs?target_id={}&sort_by=status&sort_dir=asc",
            seed.instance_a1_id
        ))
        .header("Authorization", "Bearer tok_user_a")
        .body(Body::empty())?;
    let list_resp = send_oneshot(router.clone(), list_req).await?;
    assert_eq!(list_resp.status(), StatusCode::OK);
    let list_json: Value = serde_json::from_slice(&read_response_bytes(list_resp).await?)?;
    assert_eq!(list_json["pagination"]["sort_by"], "status");
    assert_eq!(list_json["items"].as_array().unwrap().len(), 1);
    assert_eq!(list_json["items"][0]["id"], claimed.id.0.to_string());

    // 2. Bump resource_generation -> BOTH single-job retry AND batch retry-failed MUST reject 409!
    sqlx::query("UPDATE instances SET resource_generation = 2 WHERE id = $1")
        .bind(seed.instance_a1_id)
        .execute(&admin_pool)
        .await?;

    let retry_job_gen = Request::builder()
        .method(Method::POST)
        .uri(format!("/api/v1/jobs/{}/retry", claimed.id.0))
        .header("Authorization", "Bearer tok_user_a")
        .body(Body::empty())?;
    assert_eq!(
        send_oneshot(router.clone(), retry_job_gen).await?.status(),
        StatusCode::CONFLICT
    );

    let retry_batch_gen = Request::builder()
        .method(Method::POST)
        .uri(format!("/api/v1/batches/{batch_id}/retry-failed"))
        .header("Authorization", "Bearer tok_user_a")
        .body(Body::empty())?;
    assert_eq!(
        send_oneshot(router.clone(), retry_batch_gen)
            .await?
            .status(),
        StatusCode::CONFLICT
    );

    // 3. Restore generation = 1, freeze user_account_grants -> BOTH retry routes MUST reject 403!
    sqlx::query("UPDATE instances SET resource_generation = 1 WHERE id = $1")
        .bind(seed.instance_a1_id)
        .execute(&admin_pool)
        .await?;
    sqlx::query(
        "UPDATE user_account_grants SET status = 'frozen' WHERE tenant_user_id = $1 AND cloud_account_id = $2",
    )
    .bind(seed.user_a_id.0)
    .bind(seed.account_id)
    .execute(&admin_pool)
    .await?;

    let retry_job_grant = Request::builder()
        .method(Method::POST)
        .uri(format!("/api/v1/jobs/{}/retry", claimed.id.0))
        .header("Authorization", "Bearer tok_user_a")
        .body(Body::empty())?;
    assert_eq!(
        send_oneshot(router.clone(), retry_job_grant)
            .await?
            .status(),
        StatusCode::FORBIDDEN
    );

    let retry_batch_grant = Request::builder()
        .method(Method::POST)
        .uri(format!("/api/v1/batches/{batch_id}/retry-failed"))
        .header("Authorization", "Bearer tok_user_a")
        .body(Body::empty())?;
    assert_eq!(
        send_oneshot(router, retry_batch_grant).await?.status(),
        StatusCode::FORBIDDEN
    );

    pools.close().await;
    admin_pool.close().await;
    pg.cleanup().await;
    Ok(())
}
