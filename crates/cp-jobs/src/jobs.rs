//! Task C06: Persistent PostgreSQL job queue, `execution_version` fencing,
//! resource mutexes, lease reaper, retry policy, reconciliation, and crash recovery.

pub mod queue;
pub mod reconcile;
pub mod retry;
pub mod worker;

pub use queue::PgJobQueue;
pub use reconcile::{
    clear_reconcile_only_mode, is_single_instance_provision_action,
    persist_provisioned_instance_for_job, persist_reconciled_single_instance_if_applicable,
    reconcile_job_read_only, reconcile_job_read_only_with_started, reconcile_system_read_only,
    ReconcileOutcome, SystemReconcileReport,
};
pub use retry::{
    classify_error, compute_backoff_with_jitter, compute_next_retry_at, ErrorDisposition,
    RetryPolicy,
};
pub use worker::{
    ExecutorOutcome, JobExecutionContext, JobExecutor, JobWorker, LeaseReaper, LightsailJobExecutor,
};

pub use tokio_util::sync::CancellationToken;

use cp_core::JobState;
use sha2::{Digest, Sha256};

/// Compute raw 32-byte SHA-256 hash of a raw `X-Confirmation-Token` string for `reauth_confirmations.token_hash`.
#[must_use]
pub fn hash_confirmation_token(raw_token: &str) -> Vec<u8> {
    Sha256::digest(raw_token.trim().as_bytes()).to_vec()
}

pub fn _check_jobs_contract(_state: JobState) {}
