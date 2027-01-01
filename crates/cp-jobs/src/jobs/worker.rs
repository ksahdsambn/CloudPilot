use crate::jobs::queue::PgJobQueue;
use crate::jobs::reconcile::{
    persist_reconciled_single_instance_if_applicable, reconcile_job_read_only_with_started,
    ReconcileOutcome,
};
use crate::jobs::retry::{classify_error, compute_next_retry_at, ErrorDisposition, RetryPolicy};
use async_trait::async_trait;
use chrono::Utc;
use cp_core::{
    AwsAccountId, CloudCallContext, CoreError, CoreResult, CreateLightsailInstanceSpec,
    CredentialId, ErrorCode, IpAddressType, JobCheckpointUpdate, JobEntity, JobQueue,
    LightsailClient, RequestId,
};
use cp_db::repos::c06::JobTargetContext;
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

/// Outcome returned by a [`JobExecutor`] execution pass.
#[derive(Clone, Debug)]
pub enum ExecutorOutcome {
    Succeeded {
        result: Option<Value>,
    },
    NeedsVerification {
        step_name: String,
        error: CoreError,
        checkpoint: Value,
    },
    Failed {
        error: CoreError,
    },
    Yielded {
        step_name: String,
        checkpoint: Value,
    },
}

/// Execution context passed to a [`JobExecutor`].
#[derive(Clone)]
pub struct JobExecutionContext {
    pub job: JobEntity,
    pub queue: PgJobQueue,
    pub policy: RetryPolicy,
    pub cancel_token: CancellationToken,
}

impl JobExecutionContext {
    #[must_use]
    pub fn is_cancelled(&self) -> bool {
        self.cancel_token.is_cancelled()
    }

    pub async fn checkpoint(&self, step_name: &str, checkpoint: Value) -> CoreResult<()> {
        self.queue
            .checkpoint(
                self.job.id,
                self.job.execution_version,
                &JobCheckpointUpdate {
                    step_name: step_name.to_string(),
                    action_intent_written: false,
                    action_intent_id: None,
                    cloud_operation_id: None,
                    aws_request_id: None,
                    checkpoint,
                },
            )
            .await
    }

    pub async fn record_action_intent(
        &self,
        step_name: &str,
        intent_id: &str,
        checkpoint: Value,
    ) -> CoreResult<()> {
        self.queue
            .checkpoint(
                self.job.id,
                self.job.execution_version,
                &JobCheckpointUpdate {
                    step_name: step_name.to_string(),
                    action_intent_written: true,
                    action_intent_id: Some(intent_id.to_string()),
                    cloud_operation_id: None,
                    aws_request_id: None,
                    checkpoint,
                },
            )
            .await
    }

    pub async fn mark_waiting_cloud(
        &self,
        step_name: &str,
        cloud_operation_id: Option<String>,
        aws_request_id: Option<String>,
        checkpoint: Value,
    ) -> CoreResult<()> {
        self.queue
            .mark_waiting_cloud(
                self.job.id,
                self.job.execution_version,
                &JobCheckpointUpdate {
                    step_name: step_name.to_string(),
                    action_intent_written: true,
                    action_intent_id: None,
                    cloud_operation_id,
                    aws_request_id,
                    checkpoint,
                },
            )
            .await
    }
}

#[async_trait]
pub trait JobExecutor: Send + Sync {
    async fn execute(&self, ctx: &JobExecutionContext) -> ExecutorOutcome;
}

/// Standard Lightsail executor supporting preflight checks, checkpoint resumption,
/// non-idempotent intent fencing, and timeout-to-verification transition (`JOB-01`).
pub struct LightsailJobExecutor {
    pub lightsail: Arc<dyn LightsailClient>,
}

impl LightsailJobExecutor {
    #[must_use]
    pub fn new(lightsail: Arc<dyn LightsailClient>) -> Self {
        Self { lightsail }
    }

    fn build_cloud_ctx(job: &JobEntity, target: &JobTargetContext) -> CloudCallContext {
        let cred_id = job
            .input_ref
            .get("credential_id")
            .and_then(Value::as_str)
            .and_then(|s| Uuid::parse_str(s).ok())
            .map(CredentialId)
            .unwrap_or_else(|| CredentialId(Uuid::nil()));
        let cred_ver = job
            .input_ref
            .get("credential_version")
            .and_then(Value::as_i64)
            .unwrap_or(1);
        let aws_acc = AwsAccountId::parse(&target.aws_account_id)
            .unwrap_or_else(|_| AwsAccountId("000000000000".to_string()));
        let req_id = job.request_id.clone().map(RequestId).unwrap_or_default();

        CloudCallContext {
            account_id: target.cloud_account_id,
            aws_account_id: aws_acc,
            region: target.region.clone(),
            credential_id: cred_id,
            credential_version: cred_ver,
            request_id: req_id,
        }
    }
}

#[async_trait]
impl JobExecutor for LightsailJobExecutor {
    async fn execute(&self, ctx: &JobExecutionContext) -> ExecutorOutcome {
        let job = &ctx.job;

        // 1. Check cancellation / deadline before doing any work.
        if ctx.is_cancelled() {
            return ExecutorOutcome::Yielded {
                step_name: job
                    .step_name
                    .clone()
                    .unwrap_or_else(|| "preflight".to_string()),
                checkpoint: job.checkpoint.clone(),
            };
        }

        if let Some(deadline) = job.deadline_at {
            if Utc::now() >= deadline && !job.action_intent_written {
                return ExecutorOutcome::Failed {
                    error: CoreError::new(
                        ErrorCode::ProviderTimeout,
                        "job deadline expired before execution",
                    ),
                };
            }
        }

        // 2. If resuming post-intent (e.g. from crash or graceful shutdown after aws_submit),
        // NEVER re-submit the mutating AWS call; reconcile / complete post-verify instead!
        if job.action_intent_written || job.step_name.as_deref() == Some("post_verify") {
            let mut cp = job.checkpoint.clone();
            if let Some(obj) = cp.as_object_mut() {
                obj.insert("resumed_from_checkpoint".to_string(), json!(true));
            }
            if job.step_name.as_deref() == Some("post_verify") {
                return ExecutorOutcome::Succeeded {
                    result: Some(json!({
                        "resumed_from_step": "post_verify",
                        "checkpoint": cp,
                    })),
                };
            }
            return ExecutorOutcome::NeedsVerification {
                step_name: "waiting_verification".to_string(),
                error: CoreError::new(
                    ErrorCode::ProviderTimeout,
                    "resumed job past action_intent_written requires read-only verification",
                ),
                checkpoint: cp,
            };
        }

        // 3. Support lightweight local/noop jobs (e.g. tests or local tasks).
        if job.action_type == "noop" {
            let cp = json!({ "preflight_done": true });
            if let Err(err) = ctx.checkpoint("preflight", cp.clone()).await {
                return ExecutorOutcome::Failed { error: err };
            }
            if ctx.is_cancelled() {
                return ExecutorOutcome::Yielded {
                    step_name: "preflight".to_string(),
                    checkpoint: cp,
                };
            }
            return ExecutorOutcome::Succeeded {
                result: Some(json!({ "noop": true })),
            };
        }

        // 4. Preflight checkpoint & target resolution.
        let preflight_cp = json!({
            "preflight_done": true,
            "action_type": job.action_type,
        });
        if let Err(err) = ctx.checkpoint("preflight", preflight_cp.clone()).await {
            return ExecutorOutcome::Failed { error: err };
        }

        if ctx.is_cancelled() {
            return ExecutorOutcome::Yielded {
                step_name: "preflight".to_string(),
                checkpoint: preflight_cp,
            };
        }

        let preflight = match ctx.queue.get_job_preflight_state(job).await {
            Ok(Some(t)) => t,
            Ok(None) => {
                return ExecutorOutcome::Failed {
                    error: CoreError::new(
                        ErrorCode::NotFound,
                        "target cloud account or instance metadata not found",
                    ),
                };
            }
            Err(err) => return ExecutorOutcome::Failed { error: err },
        };

        if preflight.deleted_at.is_some()
            || preflight.lifecycle_state == "deleting"
            || preflight.lifecycle_state == "deleted"
        {
            return ExecutorOutcome::Failed {
                error: CoreError::new(
                    ErrorCode::ResourceConflict,
                    "target instance is deleted or deleting",
                ),
            };
        }

        let action = job.action_type.as_str();
        if matches!(action, "delete" | "destroy" | "delete_instance") && preflight.destroy_protected
        {
            return ExecutorOutcome::Failed {
                error: CoreError::new(
                    ErrorCode::ProtectionLocked,
                    "target instance has destroy_protected enabled",
                ),
            };
        }
        if matches!(action, "start" | "start_instance") && preflight.circuit_breaker_locked {
            return ExecutorOutcome::Failed {
                error: CoreError::new(
                    ErrorCode::BreakerLocked,
                    "target instance is locked by traffic circuit breaker",
                ),
            };
        }
        if matches!(
            action,
            "start"
                | "start_instance"
                | "reboot"
                | "reboot_instance"
                | "delete"
                | "destroy"
                | "delete_instance"
        ) && (preflight.manual_lock || preflight.has_active_maintenance_lock)
        {
            return ExecutorOutcome::Failed {
                error: CoreError::new(
                    ErrorCode::ResourceConflict,
                    "target instance has manual_lock or active maintenance lock",
                ),
            };
        }

        let target = preflight.target;
        if let (Some(expected_gen), Some(actual_gen)) =
            (job.target_resource_generation, target.resource_generation)
        {
            if expected_gen != actual_gen {
                return ExecutorOutcome::Failed {
                    error: CoreError::new(
                        ErrorCode::ResourceConflict,
                        format!(
                            "resource_generation mismatch: expected {expected_gen}, found {actual_gen}"
                        ),
                    ),
                };
            }
        }

        let cloud_ctx = Self::build_cloud_ctx(job, &target);
        let cloud_name = target
            .cloud_name
            .clone()
            .or_else(|| {
                job.input_ref
                    .get("cloud_name")
                    .and_then(Value::as_str)
                    .map(ToString::to_string)
            })
            .unwrap_or_default();

        // 5. Persist irreversible action_intent_written BEFORE dispatching mutating AWS API call.
        let intent_id = format!("intent_{}_{}", job.id.0, job.execution_version);
        let submit_cp = json!({
            "preflight_done": true,
            "cloud_name": cloud_name,
            "region": target.region,
            "action_intent_id": intent_id,
        });
        if let Err(err) = ctx
            .record_action_intent("aws_submit", &intent_id, submit_cp.clone())
            .await
        {
            return ExecutorOutcome::Failed { error: err };
        }

        // 6. Execute single mutating AWS API call with strict timeout (SDK implicit retry = 0).
        let call_res = tokio::time::timeout(ctx.policy.mutation_timeout, async {
            match job.action_type.as_str() {
                "stop" | "stop_instance" => {
                    self.lightsail.stop_instance(&cloud_ctx, &cloud_name).await
                }
                "start" | "start_instance" => {
                    self.lightsail.start_instance(&cloud_ctx, &cloud_name).await
                }
                "reboot" | "reboot_instance" => {
                    self.lightsail
                        .reboot_instance(&cloud_ctx, &cloud_name)
                        .await
                }
                "delete" | "destroy" | "delete_instance" => {
                    let force = job
                        .input_ref
                        .get("force_delete_add_ons")
                        .and_then(Value::as_bool)
                        .unwrap_or(false);
                    self.lightsail
                        .delete_instance(&cloud_ctx, &cloud_name, force)
                        .await
                }
                "create" | "create_instance" => {
                    let mut tags = BTreeMap::new();
                    tags.insert("ManagedBy".to_string(), "CloudPilot".to_string());
                    tags.insert("JobID".to_string(), job.id.0.to_string());
                    if let Some(inst_id) = job.instance_id {
                        tags.insert("ResourceID".to_string(), inst_id.0.to_string());
                    }
                    let spec = CreateLightsailInstanceSpec {
                        instance_name: cloud_name.clone(),
                        availability_zone: job
                            .input_ref
                            .get("availability_zone")
                            .and_then(Value::as_str)
                            .unwrap_or("us-east-1a")
                            .to_string(),
                        blueprint_id: job
                            .input_ref
                            .get("blueprint_id")
                            .and_then(Value::as_str)
                            .unwrap_or("ubuntu_24_04")
                            .to_string(),
                        bundle_id: job
                            .input_ref
                            .get("bundle_id")
                            .and_then(Value::as_str)
                            .unwrap_or("nano_3_0")
                            .to_string(),
                        key_pair_name: job
                            .input_ref
                            .get("key_pair_name")
                            .and_then(Value::as_str)
                            .map(ToString::to_string),
                        user_data: None,
                        ip_address_type: IpAddressType::Dualstack,
                        tags,
                    };
                    self.lightsail.create_instances(&cloud_ctx, &spec).await
                }
                other => Err(CoreError::new(
                    ErrorCode::ValidationError,
                    format!("unsupported Lightsail action_type: {other}"),
                )),
            }
        })
        .await;

        let ops = match call_res {
            Ok(Ok(ops)) => ops,
            Ok(Err(err)) => {
                return match classify_error(&err, true) {
                    ErrorDisposition::TimeoutOrAmbiguous => ExecutorOutcome::NeedsVerification {
                        step_name: "aws_submit".to_string(),
                        error: err,
                        checkpoint: submit_cp,
                    },
                    ErrorDisposition::PermanentFail | ErrorDisposition::TransientRetry => {
                        ExecutorOutcome::Failed { error: err }
                    }
                };
            }
            Err(_) => {
                return ExecutorOutcome::NeedsVerification {
                    step_name: "aws_submit".to_string(),
                    error: CoreError::new(
                        ErrorCode::ProviderTimeout,
                        "mutating AWS API call exceeded mutation_timeout",
                    ),
                    checkpoint: submit_cp,
                };
            }
        };

        let first_op_id = ops.first().map(|o| o.id.clone());
        let post_cp = json!({
            "preflight_done": true,
            "cloud_name": cloud_name,
            "cloud_operation_id": first_op_id,
            "operations": ops,
        });

        let _ = ctx
            .mark_waiting_cloud("post_verify", first_op_id.clone(), None, post_cp.clone())
            .await;

        if ctx.is_cancelled() {
            return ExecutorOutcome::Yielded {
                step_name: "post_verify".to_string(),
                checkpoint: post_cp,
            };
        }

        ExecutorOutcome::Succeeded {
            result: Some(json!({
                "cloud_operation_id": first_op_id,
                "operations": ops,
            })),
        }
    }
}

/// Persistent worker loop implementing `JOB-01` lease claiming, 15s heartbeat renewal,
/// `execution_version` CAS fencing, timeout reconciliation, and graceful shutdown.
pub struct JobWorker {
    pub worker_id: String,
    pub queue: PgJobQueue,
    pub executor: Arc<dyn JobExecutor>,
    pub lightsail: Option<Arc<dyn LightsailClient>>,
    pub lease_ttl_secs: i64,
    pub heartbeat_interval: Duration,
    pub poll_interval: Duration,
    pub retry_policy: RetryPolicy,
}

impl JobWorker {
    #[must_use]
    pub fn new(
        worker_id: impl Into<String>,
        queue: PgJobQueue,
        executor: Arc<dyn JobExecutor>,
    ) -> Self {
        Self {
            worker_id: worker_id.into(),
            queue,
            executor,
            lightsail: None,
            lease_ttl_secs: 60,
            heartbeat_interval: Duration::from_secs(15),
            poll_interval: Duration::from_millis(100),
            retry_policy: RetryPolicy::default(),
        }
    }

    #[must_use]
    pub fn with_lightsail(mut self, lightsail: Arc<dyn LightsailClient>) -> Self {
        self.lightsail = Some(lightsail);
        self
    }

    #[must_use]
    pub fn with_lease_ttl_secs(mut self, secs: i64) -> Self {
        self.lease_ttl_secs = secs;
        self
    }

    #[must_use]
    pub fn with_heartbeat_interval(mut self, interval: Duration) -> Self {
        self.heartbeat_interval = interval;
        self
    }

    #[must_use]
    pub fn with_retry_policy(mut self, policy: RetryPolicy) -> Self {
        self.retry_policy = policy;
        self
    }

    /// Claim and process at most one job, respecting `shutdown` token for graceful yield.
    pub async fn run_once(&self, shutdown: &CancellationToken) -> CoreResult<bool> {
        if shutdown.is_cancelled() {
            return Ok(false);
        }

        let Some(job) = self
            .queue
            .claim_next(&self.worker_id, self.lease_ttl_secs)
            .await?
        else {
            return Ok(false);
        };

        let job_cancel = shutdown.child_token();
        let hb_queue = self.queue.clone();
        let hb_job_id = job.id;
        let hb_exec_ver = job.execution_version;
        let hb_ttl = self.lease_ttl_secs;
        let hb_interval = self.heartbeat_interval;
        let hb_cancel = job_cancel.clone();

        let hb_handle = tokio::spawn(async move {
            let mut ticker = tokio::time::interval(hb_interval);
            ticker.tick().await;
            loop {
                tokio::select! {
                    _ = hb_cancel.cancelled() => break,
                    _ = ticker.tick() => {
                        match hb_queue.heartbeat(hb_job_id, hb_exec_ver, hb_ttl).await {
                            Ok(true) => {}
                            Ok(false) | Err(_) => {
                                // Lease stolen/reaped or job cancelled -> abort executor immediately!
                                hb_cancel.cancel();
                                break;
                            }
                        }
                    }
                }
            }
        });

        let exec_ctx = JobExecutionContext {
            job: job.clone(),
            queue: self.queue.clone(),
            policy: self.retry_policy.clone(),
            cancel_token: job_cancel.clone(),
        };

        let outcome = self.executor.execute(&exec_ctx).await;
        job_cancel.cancel();
        let _ = hb_handle.await;

        self.finalize_outcome(&job, outcome).await?;
        Ok(true)
    }

    async fn finalize_outcome(&self, job: &JobEntity, outcome: ExecutorOutcome) -> CoreResult<()> {
        // Refresh current DB state in case `record_action_intent` or `mark_waiting_cloud` updated it.
        let latest = self
            .queue
            .find_job_system(job.id)
            .await?
            .map(|r| r.entity)
            .unwrap_or_else(|| job.clone());

        if latest.execution_version != job.execution_version {
            // Lease was already reaped or superseded; do not overwrite newer executor!
            return Ok(());
        }

        match outcome {
            ExecutorOutcome::Succeeded { result } => {
                let _ = self
                    .queue
                    .complete_succeeded(job.id, job.execution_version, result)
                    .await;
            }
            ExecutorOutcome::Yielded {
                step_name,
                checkpoint,
            } => {
                let _ = self
                    .queue
                    .yield_job_on_shutdown(job.id, job.execution_version, &step_name, &checkpoint)
                    .await;
            }
            ExecutorOutcome::NeedsVerification {
                step_name,
                error,
                checkpoint,
            } => {
                self.handle_verification(&latest, &step_name, &error, &checkpoint)
                    .await?;
            }
            ExecutorOutcome::Failed { error } => {
                match classify_error(&error, latest.action_intent_written) {
                    ErrorDisposition::PermanentFail => {
                        let _ = self
                            .queue
                            .fail_or_retry(
                                job.id,
                                job.execution_version,
                                error.code.as_str(),
                                &error.message,
                                None,
                            )
                            .await;
                    }
                    ErrorDisposition::TransientRetry => {
                        let seed = (job.id.0.as_u128() as u64) ^ (latest.attempt_count as u64);
                        let retry_at = compute_next_retry_at(
                            Utc::now(),
                            latest.attempt_count,
                            latest.max_attempts,
                            latest.deadline_at,
                            &self.retry_policy,
                            seed,
                        );
                        let _ = self
                            .queue
                            .fail_or_retry(
                                job.id,
                                job.execution_version,
                                error.code.as_str(),
                                &error.message,
                                retry_at,
                            )
                            .await;
                    }
                    ErrorDisposition::TimeoutOrAmbiguous => {
                        self.handle_verification(
                            &latest,
                            latest.step_name.as_deref().unwrap_or("aws_submit"),
                            &error,
                            &latest.checkpoint,
                        )
                        .await?;
                    }
                }
            }
        }
        Ok(())
    }

    async fn handle_verification(
        &self,
        latest: &JobEntity,
        step_name: &str,
        error: &CoreError,
        checkpoint: &Value,
    ) -> CoreResult<()> {
        let Ok(new_ver) = self
            .queue
            .enter_waiting_verification(
                latest.id,
                latest.execution_version,
                step_name,
                error.code.as_str(),
                &error.message,
                checkpoint,
            )
            .await
        else {
            return Ok(());
        };

        let Some(ref lightsail) = self.lightsail else {
            let _ = self
                .queue
                .mark_unknown_outcome(
                    latest.id,
                    new_ver,
                    "no cloud client available for read-only verification",
                )
                .await;
            return Ok(());
        };

        let Some(target) = self.queue.get_job_target_context(latest).await? else {
            let _ = self
                .queue
                .mark_unknown_outcome(
                    latest.id,
                    new_ver,
                    "missing target context during read-only verification",
                )
                .await;
            return Ok(());
        };

        let started_at = self
            .queue
            .find_job_system(latest.id)
            .await?
            .and_then(|r| r.started_at);

        match reconcile_job_read_only_with_started(
            latest,
            started_at,
            &target,
            lightsail.as_ref(),
            &self.retry_policy,
        )
        .await
        {
            ReconcileOutcome::ConfirmedSucceeded {
                mut cloud_result, ..
            } => {
                persist_reconciled_single_instance_if_applicable(
                    &self.queue,
                    lightsail.as_ref(),
                    latest,
                    &target,
                    &mut cloud_result,
                )
                .await?;
                let _ = self
                    .queue
                    .complete_succeeded(latest.id, new_ver, Some(cloud_result))
                    .await;
            }
            ReconcileOutcome::ConfirmedNotApplied { reason } => {
                let _ = self
                    .queue
                    .fail_or_retry(latest.id, new_ver, "RECONCILED_NOT_APPLIED", &reason, None)
                    .await;
            }
            ReconcileOutcome::Inconclusive { reason } => {
                let _ = self
                    .queue
                    .mark_unknown_outcome(latest.id, new_ver, &reason)
                    .await;
            }
        }
        Ok(())
    }

    /// Run continuous worker loop until `shutdown` is cancelled.
    pub async fn run_until_shutdown(&self, shutdown: CancellationToken) -> CoreResult<()> {
        loop {
            if shutdown.is_cancelled() {
                break;
            }
            match self.run_once(&shutdown).await {
                Ok(true) => continue,
                Ok(false) => {
                    tokio::select! {
                        _ = shutdown.cancelled() => break,
                        _ = tokio::time::sleep(self.poll_interval) => {}
                    }
                }
                Err(err) => {
                    tracing::warn!(worker_id = %self.worker_id, error = %err, "worker iteration error");
                    tokio::select! {
                        _ = shutdown.cancelled() => break,
                        _ = tokio::time::sleep(self.poll_interval) => {}
                    }
                }
            }
        }
        Ok(())
    }
}

/// Periodic expired-lease reaper (`10s` default scan interval, `JOB-01`).
pub struct LeaseReaper {
    pub queue: PgJobQueue,
    pub scan_interval: Duration,
}

impl LeaseReaper {
    #[must_use]
    pub fn new(queue: PgJobQueue) -> Self {
        Self {
            queue,
            scan_interval: Duration::from_secs(10),
        }
    }

    #[must_use]
    pub fn with_scan_interval(mut self, interval: Duration) -> Self {
        self.scan_interval = interval;
        self
    }

    pub async fn reap_once(&self) -> CoreResult<u64> {
        self.queue.reclaim_expired_leases().await
    }

    pub async fn run_until_shutdown(&self, shutdown: CancellationToken) -> CoreResult<()> {
        let mut ticker = tokio::time::interval(self.scan_interval);
        loop {
            tokio::select! {
                _ = shutdown.cancelled() => break,
                _ = ticker.tick() => {
                    if let Err(err) = self.reap_once().await {
                        tracing::warn!(error = %err, "lease reaper scan failed");
                    }
                }
            }
        }
        Ok(())
    }
}
