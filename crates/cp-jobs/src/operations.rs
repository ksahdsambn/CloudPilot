//! Task C09 (`OPS-02`): Structured logging, bounded operational metrics,
//! encrypted PostgreSQL consistent backups (>=7 retained), verification,
//! isolated restore with post-restore security lockdown, and read-only reconciliation.

pub mod backup;
pub mod metrics;
pub mod reconcile;
pub mod restore;

pub use backup::{
    create_encrypted_backup, enforce_backup_retention, ensure_backup_key_distinct_from_master,
    load_backup_key_from_secrets_dir, load_backup_key_ring, seal_backup_bundle,
    validate_backup_schedule, validate_backup_type, verify_backup_and_record,
    verify_backup_archive, BackupArtifactSummary, BackupFailureNotifier, BackupManifest,
    BackupStorageSink, LocalFilesystemBackupSink, NoopBackupStorageSink, RetentionPurgeReport,
    TracingBackupFailureNotifier, VerifiedBackupReport, BACKUP_FORMAT_VERSION, BACKUP_MAGIC,
    CURRENT_EXPECTED_SCHEMA_VERSION, DEFAULT_BACKUP_RETENTION_DAYS, MIN_BACKUP_RETENTION_COUNT,
};
pub use metrics::{sha256_bytes, OperationalMetrics, OpsMetricsContext};
pub use reconcile::{
    claim_next_queued_job_if_allowed, ensure_mutations_allowed, CloudReconcileProbe,
    ConservativeUnknownOutcomeProbe, OperationsReconciliationService, ReconcileProbeOutcome,
};
pub use restore::{execute_isolated_restore, RestoreBackupOutcome, RestoreBackupRequest};

use cp_core::SystemOperatingMode;

pub fn _check_ops_contract(_mode: SystemOperatingMode) {}

pub fn _jobs_ops_marker(
    _handle: Option<&metrics_exporter_prometheus::PrometheusHandle>,
) -> cp_core::CoreResult<()> {
    cp_domain::identity::identity_module_ready()
}
