//! Task C09 (`OPS-02`, `JOB-01`, `BR-01`..`BR-03`): Post-restore read-only
//! reconciliation service, worker mutation gate, and safe mutation resumption.

use async_trait::async_trait;
use cp_core::{
    AccountId, AuthPrincipal, CoreError, CoreResult, ErrorCode, GrantId, GrantStatus, JobId,
    JobState, MaintenanceAndReconciliationRepo, ReconciliationService, ReconciliationState,
};
use cp_db::repos::c09::{C09Repo, ReconcileJobRow};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::sync::Arc;
use std::time::Duration;

/// Read-only verification outcome for an in-flight/uncertain job during `BR-02`.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum ReconcileProbeOutcome {
    ConfirmedSucceeded { cloud_result: Option<Value> },
    ConfirmedFailed { error_code: String, message: String },
    AmbiguousOrUnavailable { reason: String },
}

/// Read-only cloud/DNS reconciliation probe (`BR-02`: 15s timeout, read-only inspection only).
#[async_trait]
pub trait CloudReconcileProbe: Send + Sync + std::fmt::Debug {
    async fn inspect_job(&self, job: &ReconcileJobRow) -> CoreResult<ReconcileProbeOutcome>;
}

/// Default conservative probe used when no external AWS client is mounted:
/// parks any uncertain/in-flight job safely in `unknown_outcome` instead of guessing.
#[derive(Clone, Copy, Debug, Default)]
pub struct ConservativeUnknownOutcomeProbe;

#[async_trait]
impl CloudReconcileProbe for ConservativeUnknownOutcomeProbe {
    async fn inspect_job(&self, _job: &ReconcileJobRow) -> CoreResult<ReconcileProbeOutcome> {
        Ok(ReconcileProbeOutcome::AmbiguousOrUnavailable {
            reason: "post_restore_read_only_probe_requires_admin_or_aws_verification".to_string(),
        })
    }
}

/// Guard check for background job workers (`BR-01`..`BR-03`): refuses to claim/run
/// mutating jobs while `maintenance_mode = true` or `mutations_paused = true`.
pub async fn ensure_mutations_allowed(repo: &C09Repo) -> CoreResult<()> {
    if repo.get_maintenance_status().await?.enabled {
        return Err(CoreError::new(
            ErrorCode::MaintenanceMode,
            "System is in maintenance mode; mutating operations are blocked",
        ));
    }
    if repo.is_mutations_paused().await? {
        return Err(CoreError::new(
            ErrorCode::ResourceConflict,
            "System is in reconcile_only mode (mutations_paused = true); complete post-restore reconciliation before resuming mutations",
        ));
    }
    Ok(())
}

/// Claim the next queued/retrying job ONLY if `maintenance_mode = false` and
/// `system_reconciliation_state.mutations_paused = false`.
pub async fn claim_next_queued_job_if_allowed(
    repo: &C09Repo,
    worker_id: &str,
    lease_seconds: i64,
) -> CoreResult<Option<JobId>> {
    repo.claim_next_queued_job_gated(worker_id, lease_seconds)
        .await
}

#[derive(Clone, Debug)]
pub struct OperationsReconciliationService {
    repo: C09Repo,
    probe: Arc<dyn CloudReconcileProbe>,
    probe_timeout: Duration,
}

impl OperationsReconciliationService {
    #[must_use]
    pub fn new(repo: C09Repo) -> Self {
        Self {
            repo,
            probe: Arc::new(ConservativeUnknownOutcomeProbe),
            probe_timeout: Duration::from_secs(15),
        }
    }

    #[must_use]
    pub fn with_probe(mut self, probe: Arc<dyn CloudReconcileProbe>) -> Self {
        self.probe = probe;
        self
    }

    #[must_use]
    pub fn repo(&self) -> &C09Repo {
        &self.repo
    }

    pub async fn resolve_frozen_grant(
        &self,
        principal: &AuthPrincipal,
        grant_id: GrantId,
        new_status: GrantStatus,
    ) -> CoreResult<()> {
        self.repo
            .resolve_frozen_grant(principal, grant_id, new_status)
            .await
    }
}

#[async_trait]
impl ReconciliationService for OperationsReconciliationService {
    async fn get_state(&self, principal: &AuthPrincipal) -> CoreResult<ReconciliationState> {
        if !principal.role.is_super_admin() {
            return Err(CoreError::new(
                ErrorCode::Forbidden,
                "super_admin role is required to inspect reconciliation state",
            ));
        }
        self.repo.get_reconciliation_state().await
    }

    async fn run_reconciliation(
        &self,
        principal: &AuthPrincipal,
        account_ids: Option<&[AccountId]>,
        include_dns: bool,
        include_jobs: bool,
        reason: Option<&str>,
    ) -> CoreResult<ReconciliationState> {
        if !principal.role.is_super_admin() {
            return Err(CoreError::new(
                ErrorCode::Forbidden,
                "super_admin role is required to run reconciliation",
            ));
        }

        self.repo.set_reconciliation_running(true).await?;
        let sweep_res = self
            .run_reconciliation_inner(principal, account_ids, include_dns, include_jobs, reason)
            .await;
        let _ = self.repo.set_reconciliation_running(false).await;
        sweep_res
    }

    async fn resume_mutations(
        &self,
        principal: &AuthPrincipal,
        reason: Option<&str>,
    ) -> CoreResult<ReconciliationState> {
        self.repo.resume_mutations(principal, reason).await
    }
}

impl OperationsReconciliationService {
    async fn run_reconciliation_inner(
        &self,
        principal: &AuthPrincipal,
        account_ids: Option<&[AccountId]>,
        include_dns: bool,
        include_jobs: bool,
        reason: Option<&str>,
    ) -> CoreResult<ReconciliationState> {
        let mut inspected_jobs = 0u64;
        let mut resolved_succeeded = 0u64;
        let mut resolved_failed = 0u64;
        let mut parked_unknown = 0u64;

        if include_jobs {
            let candidates = self
                .repo
                .list_reconcile_candidate_jobs(Some(principal), account_ids)
                .await?;

            for job in candidates {
                inspected_jobs += 1;
                let probe_res =
                    tokio::time::timeout(self.probe_timeout, self.probe.inspect_job(&job)).await;

                match probe_res {
                    Ok(Ok(ReconcileProbeOutcome::ConfirmedSucceeded { cloud_result })) => {
                        resolved_succeeded += 1;
                        self.repo
                            .update_job_after_reconcile(
                                Some(principal),
                                job.id,
                                JobState::Succeeded,
                                Some("reconciled_succeeded"),
                                cloud_result.as_ref(),
                                None,
                                None,
                            )
                            .await?;
                    }
                    Ok(Ok(ReconcileProbeOutcome::ConfirmedFailed {
                        error_code,
                        message,
                    })) => {
                        resolved_failed += 1;
                        self.repo
                            .update_job_after_reconcile(
                                Some(principal),
                                job.id,
                                JobState::Failed,
                                Some("reconciled_failed"),
                                None,
                                Some(&error_code),
                                Some(&message),
                            )
                            .await?;
                    }
                    Ok(Ok(ReconcileProbeOutcome::AmbiguousOrUnavailable { reason: r })) => {
                        parked_unknown += 1;
                        self.repo
                            .update_job_after_reconcile(
                                Some(principal),
                                job.id,
                                JobState::UnknownOutcome,
                                Some("reconciled_unknown_outcome"),
                                None,
                                Some("RECONCILE_UNKNOWN"),
                                Some(&r),
                            )
                            .await?;
                    }
                    Ok(Err(err)) => {
                        parked_unknown += 1;
                        self.repo
                            .update_job_after_reconcile(
                                Some(principal),
                                job.id,
                                JobState::UnknownOutcome,
                                Some("reconciled_probe_error"),
                                None,
                                Some("RECONCILE_PROBE_ERROR"),
                                Some(&err.message),
                            )
                            .await?;
                    }
                    Err(_) => {
                        parked_unknown += 1;
                        self.repo
                            .update_job_after_reconcile(
                                Some(principal),
                                job.id,
                                JobState::UnknownOutcome,
                                Some("reconciled_probe_timeout"),
                                None,
                                Some("RECONCILE_TIMEOUT"),
                                Some("Read-only reconciliation probe exceeded 15s timeout"),
                            )
                            .await?;
                    }
                }
            }
        }

        let summary = json!({
            "include_dns": include_dns,
            "include_jobs": include_jobs,
            "reason": reason,
            "inspected_jobs": inspected_jobs,
            "resolved_succeeded": resolved_succeeded,
            "resolved_failed": resolved_failed,
            "parked_unknown": parked_unknown,
        });

        self.repo
            .mark_reconciled_now(Some(principal), &summary)
            .await
    }
}
