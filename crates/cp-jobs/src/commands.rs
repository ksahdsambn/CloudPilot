//! Task C12: Unified command bus entry (`RT-01`, `JOB-01`) — atomic authz, idempotency,
//! confirmation, quota reservation, audit intent, job enqueue, and outbox in a single TX,
//! with strict DB/cloud separation and execution-time preflight re-check + SDK retry suppression.

pub mod bus;
pub mod preflight;
pub mod types;

pub use bus::PgCommandBus;
pub use preflight::{
    execute_claimed_job_with_preflight, execute_with_preflight, mutation_sdk_max_attempts,
    reconcile_waiting_job_with_quota, run_execution_preflight, PreflightJobExecutor,
    VerifiedPreflightContext,
};
pub use types::{
    AdminGovernanceCommand, BatchActionCommand, CommandKind, CreateInstanceCommand,
    InstanceActionCommand, OutboxNotificationSpec, PreflightExecutionOutcome,
    ReconcileWithQuotaOutcome, ScheduledPolicyCommand, SdkMutationPolicy, SyncCommandOutcome,
    SyncCommandSpec, TypedCommandOutcome,
};

/// Backwards-compatible alias matching pre-mounted `cp_http::common::_http_deps_marker`.
pub type UnifiedCommandBus = PgCommandBus;
