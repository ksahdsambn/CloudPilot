use chrono::{DateTime, Utc};
use cp_core::{
    AuthPrincipal, CoreResult, EnqueueJobRequest, JobCheckpointUpdate, JobEntity, JobId, JobQueue,
    JobRepo, ReconciliationState,
};
use cp_db::repos::c06::{C06Repo, JobPreflightState, JobRecord, JobTargetContext};
use serde_json::Value;

/// PostgreSQL-backed implementation of [`JobQueue`] and [`JobRepo`] (`JOB-01`).
#[derive(Clone, Debug)]
pub struct PgJobQueue {
    repo: C06Repo,
}

impl PgJobQueue {
    #[must_use]
    pub fn new(repo: C06Repo) -> Self {
        Self { repo }
    }

    #[must_use]
    pub fn from_pools(app_pool: sqlx::PgPool, system_pool: sqlx::PgPool) -> Self {
        Self {
            repo: C06Repo::with_pools(app_pool, system_pool),
        }
    }

    #[must_use]
    pub fn repo(&self) -> &C06Repo {
        &self.repo
    }

    pub async fn find_job_system(&self, id: JobId) -> CoreResult<Option<JobRecord>> {
        self.repo.find_job_system(id).await
    }

    pub async fn mark_waiting_cloud(
        &self,
        job_id: JobId,
        execution_version: i64,
        update: &JobCheckpointUpdate,
    ) -> CoreResult<()> {
        self.repo
            .mark_waiting_cloud(job_id, execution_version, update)
            .await
    }

    pub async fn enter_waiting_verification(
        &self,
        job_id: JobId,
        execution_version: i64,
        step_name: &str,
        error_code: &str,
        reason: &str,
        checkpoint: &Value,
    ) -> CoreResult<i64> {
        self.repo
            .enter_waiting_verification(
                job_id,
                execution_version,
                step_name,
                error_code,
                reason,
                checkpoint,
            )
            .await
    }

    pub async fn yield_job_on_shutdown(
        &self,
        job_id: JobId,
        execution_version: i64,
        step_name: &str,
        checkpoint: &Value,
    ) -> CoreResult<JobRecord> {
        self.repo
            .yield_job_on_shutdown(job_id, execution_version, step_name, checkpoint)
            .await
    }

    pub async fn get_job_target_context(
        &self,
        job: &JobEntity,
    ) -> CoreResult<Option<JobTargetContext>> {
        self.repo.get_job_target_context(job).await
    }

    pub async fn get_job_preflight_state(
        &self,
        job: &JobEntity,
    ) -> CoreResult<Option<JobPreflightState>> {
        self.repo.get_job_preflight_state(job).await
    }

    pub async fn is_mutations_paused(&self) -> CoreResult<bool> {
        self.repo.is_mutations_paused().await
    }

    pub async fn set_mutations_paused(
        &self,
        paused: bool,
        reason: Option<&str>,
    ) -> CoreResult<ReconciliationState> {
        self.repo.set_mutations_paused(paused, reason).await
    }

    pub async fn get_reconciliation_state(&self) -> CoreResult<ReconciliationState> {
        self.repo.get_reconciliation_state().await
    }

    pub async fn list_jobs_needing_reconciliation(&self) -> CoreResult<Vec<JobRecord>> {
        self.repo.list_jobs_needing_reconciliation().await
    }

    pub async fn mark_reconciled_timestamp(&self) -> CoreResult<()> {
        self.repo.mark_reconciled_timestamp().await
    }
}

#[async_trait::async_trait]
impl JobQueue for PgJobQueue {
    async fn enqueue(&self, req: EnqueueJobRequest) -> CoreResult<JobEntity> {
        self.repo.enqueue(req).await
    }

    async fn claim_next(
        &self,
        worker_id: &str,
        lease_ttl_secs: i64,
    ) -> CoreResult<Option<JobEntity>> {
        self.repo.claim_next(worker_id, lease_ttl_secs).await
    }

    async fn heartbeat(
        &self,
        job_id: JobId,
        execution_version: i64,
        lease_ttl_secs: i64,
    ) -> CoreResult<bool> {
        self.repo
            .heartbeat(job_id, execution_version, lease_ttl_secs)
            .await
    }

    async fn checkpoint(
        &self,
        job_id: JobId,
        execution_version: i64,
        update: &JobCheckpointUpdate,
    ) -> CoreResult<()> {
        self.repo
            .checkpoint(job_id, execution_version, update)
            .await
    }

    async fn complete_succeeded(
        &self,
        job_id: JobId,
        execution_version: i64,
        result: Option<Value>,
    ) -> CoreResult<()> {
        self.repo
            .complete_succeeded(job_id, execution_version, result)
            .await
    }

    async fn fail_or_retry(
        &self,
        job_id: JobId,
        execution_version: i64,
        error_code: &str,
        error_message: &str,
        retry_at: Option<DateTime<Utc>>,
    ) -> CoreResult<()> {
        self.repo
            .fail_or_retry(
                job_id,
                execution_version,
                error_code,
                error_message,
                retry_at,
            )
            .await
    }

    async fn mark_unknown_outcome(
        &self,
        job_id: JobId,
        execution_version: i64,
        reason: &str,
    ) -> CoreResult<()> {
        self.repo
            .mark_unknown_outcome(job_id, execution_version, reason)
            .await
    }

    async fn cancel_pre_intent(&self, job_id: JobId, reason: &str) -> CoreResult<()> {
        self.repo.cancel_pre_intent(job_id, reason).await
    }

    async fn reclaim_expired_leases(&self) -> CoreResult<u64> {
        self.repo.reclaim_expired_leases().await
    }
}

#[async_trait::async_trait]
impl JobRepo for PgJobQueue {
    async fn find_job_by_id(
        &self,
        principal: &AuthPrincipal,
        id: JobId,
    ) -> CoreResult<Option<JobEntity>> {
        Ok(self
            .repo
            .find_job_for_principal(principal, id)
            .await?
            .map(Into::into))
    }
}
