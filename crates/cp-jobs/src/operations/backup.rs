//! Task C09 (`OPS-02`): Encrypted PostgreSQL consistent-snapshot backups,
//! manifest verification, external storage sync hook, and integrity-checked retention purge.

use async_trait::async_trait;
use chrono::{DateTime, Duration, Utc};
use cp_core::{
    AuditEntryPoint, AuditLogEntry, AuditOutcome, AuthIdentityType, AuthPrincipal, BackupId,
    BackupRepo, BackupStatus, CoreError, CoreResult, EncryptedPayload, ErrorCode,
};
use cp_db::repos::c09::{BackupScheduleConfigDto, C09Repo, NewBackupRecord};
use cp_domain::schedule::cron::CronSchedule;
use cp_providers::secrets::{
    AesGcmSecretCipher, KeyFilePolicy, MasterKey, MasterKeyRing, AES_GCM_NONCE_LEN,
    AES_GCM_TAG_LEN, DEFAULT_BACKUP_KEY_FILE,
};
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::{Digest, Sha256};
use sqlx::postgres::PgPoolOptions;
use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use tokio::process::Command;
use uuid::Uuid;

pub const BACKUP_MAGIC: &[u8; 8] = b"CPBKUP01";
pub const BACKUP_FORMAT_VERSION: u16 = 1;
pub const MIN_BACKUP_RETENTION_COUNT: u32 = 7;
pub const DEFAULT_BACKUP_RETENTION_DAYS: i64 = 30;
pub const CURRENT_EXPECTED_SCHEMA_VERSION: &str = "12";

const CORE_TABLES_COUNT_SQL: &[(&str, &str)] = &[
    ("users", "SELECT count(*)::bigint FROM users"),
    (
        "user_sessions",
        "SELECT count(*)::bigint FROM user_sessions",
    ),
    ("api_tokens", "SELECT count(*)::bigint FROM api_tokens"),
    (
        "reauth_confirmations",
        "SELECT count(*)::bigint FROM reauth_confirmations",
    ),
    (
        "cloud_accounts",
        "SELECT count(*)::bigint FROM cloud_accounts",
    ),
    (
        "user_account_grants",
        "SELECT count(*)::bigint FROM user_account_grants",
    ),
    ("instances", "SELECT count(*)::bigint FROM instances"),
    ("jobs", "SELECT count(*)::bigint FROM jobs"),
    (
        "traffic_metric_buckets_300s",
        "SELECT count(*)::bigint FROM traffic_metric_buckets_300s",
    ),
    (
        "traffic_shared_pool_ledger",
        "SELECT count(*)::bigint FROM traffic_shared_pool_ledger",
    ),
    ("audit_logs", "SELECT count(*)::bigint FROM audit_logs"),
    (
        "backup_records",
        "SELECT count(*)::bigint FROM backup_records",
    ),
    (
        "system_reconciliation_state",
        "SELECT count(*)::bigint FROM system_reconciliation_state",
    ),
];

/// Self-describing manifest embedded inside every encrypted CloudPilot backup archive.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackupManifest {
    pub format_version: u16,
    pub schema_version: String,
    pub backup_id: BackupId,
    pub created_at_utc: DateTime<Utc>,
    pub pg_snapshot_id: Option<String>,
    pub backup_type: String,
    pub dump_sha256: String,
    pub manifest_sha256: String,
    pub tables_summary: BTreeMap<String, i64>,
    pub key_version: i32,
    pub external_storage_ref: Option<String>,
}

impl BackupManifest {
    /// Compute canonical deterministic SHA-256 over all manifest fields excluding `manifest_sha256`.
    pub fn compute_manifest_sha256(&self) -> CoreResult<Vec<u8>> {
        let canonical = json!({
            "format_version": self.format_version,
            "schema_version": self.schema_version,
            "backup_id": self.backup_id.to_string(),
            "created_at_utc": self.created_at_utc.to_rfc3339(),
            "pg_snapshot_id": self.pg_snapshot_id,
            "backup_type": self.backup_type,
            "dump_sha256": self.dump_sha256,
            "tables_summary": self.tables_summary,
            "key_version": self.key_version,
            "external_storage_ref": self.external_storage_ref,
        });
        let encoded = serde_json::to_vec(&canonical).map_err(|e| {
            CoreError::new(
                ErrorCode::InternalError,
                format!("failed to serialize backup manifest: {e}"),
            )
        })?;
        Ok(Sha256::digest(&encoded).to_vec())
    }
}

/// Summary returned after creating an encrypted backup.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct BackupArtifactSummary {
    pub backup_id: BackupId,
    pub archive_path: PathBuf,
    pub manifest: BackupManifest,
    pub encrypted_size_bytes: u64,
    pub external_storage_ref: Option<String>,
}

/// Result of verifying an encrypted backup archive without mutating any live database.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct VerifiedBackupReport {
    pub backup_id: BackupId,
    pub format_version: u16,
    pub key_version: i32,
    pub schema_version: String,
    pub dump_size_bytes: usize,
    pub manifest: BackupManifest,
    pub verified_at: DateTime<Utc>,
}

/// Decrypted backup bundle returned only to isolated restore flows.
pub(crate) struct DecryptedBackupBundle {
    pub manifest: BackupManifest,
    pub dump_bytes: Vec<u8>,
}

impl Drop for DecryptedBackupBundle {
    fn drop(&mut self) {
        self.dump_bytes.fill(0);
    }
}

/// Summary of retention purge execution.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RetentionPurgeReport {
    pub retained_verified_count: usize,
    pub purged_count: usize,
    pub purged_backup_ids: Vec<BackupId>,
}

/// External backup storage synchronization hook (`OPS-02`).
#[async_trait]
pub trait BackupStorageSink: Send + Sync + std::fmt::Debug {
    async fn sync_archive(
        &self,
        backup_id: BackupId,
        local_archive_path: &Path,
        destination_uri: &str,
    ) -> CoreResult<String>;

    async fn delete_archive(&self, external_ref: &str) -> CoreResult<()>;
}

/// No-op external storage sink when no off-host target is configured.
#[derive(Clone, Copy, Debug, Default)]
pub struct NoopBackupStorageSink;

#[async_trait]
impl BackupStorageSink for NoopBackupStorageSink {
    async fn sync_archive(
        &self,
        _backup_id: BackupId,
        local_archive_path: &Path,
        _destination_uri: &str,
    ) -> CoreResult<String> {
        Ok(local_archive_path.display().to_string())
    }

    async fn delete_archive(&self, _external_ref: &str) -> CoreResult<()> {
        Ok(())
    }
}

/// Local or mounted filesystem external backup sink (`file:///...` or directory path).
#[derive(Clone, Copy, Debug, Default)]
pub struct LocalFilesystemBackupSink;

#[async_trait]
impl BackupStorageSink for LocalFilesystemBackupSink {
    async fn sync_archive(
        &self,
        backup_id: BackupId,
        local_archive_path: &Path,
        destination_uri: &str,
    ) -> CoreResult<String> {
        let target_dir = resolve_local_storage_dir(destination_uri)?;
        fs::create_dir_all(&target_dir).map_err(|e| {
            CoreError::new(
                ErrorCode::InternalError,
                format!(
                    "failed to create external backup directory {}: {e}",
                    target_dir.display()
                ),
            )
        })?;

        let filename = format!("{backup_id}.cpbak");
        let dest_path = target_dir.join(&filename);
        let tmp_path = target_dir.join(format!(".{backup_id}.cpbak.tmp"));

        let bytes = fs::read(local_archive_path).map_err(|e| {
            CoreError::new(
                ErrorCode::InternalError,
                format!("failed to read local backup archive: {e}"),
            )
        })?;
        let src_digest = Sha256::digest(&bytes);

        write_atomic_private_file(&tmp_path, &dest_path, &bytes)?;

        let copied = fs::read(&dest_path).map_err(|e| {
            CoreError::new(
                ErrorCode::InternalError,
                format!("failed to read back external backup archive: {e}"),
            )
        })?;
        let dst_digest = Sha256::digest(&copied);
        if !constant_time_eq(&src_digest, &dst_digest) {
            let _ = fs::remove_file(&dest_path);
            return Err(CoreError::new(
                ErrorCode::InternalError,
                "external backup sync checksum verification failed",
            ));
        }

        Ok(format!("file://{}", dest_path.display()))
    }

    async fn delete_archive(&self, external_ref: &str) -> CoreResult<()> {
        let path_str = external_ref.strip_prefix("file://").unwrap_or(external_ref);
        let path = Path::new(path_str);
        if path.exists() {
            fs::remove_file(path).map_err(|e| {
                CoreError::new(
                    ErrorCode::InternalError,
                    format!(
                        "failed to remove expired external backup {}: {e}",
                        path.display()
                    ),
                )
            })?;
        }
        Ok(())
    }
}

/// Optional notification hook invoked when backup creation, verification, or retention fails (`OPS-02`).
#[async_trait]
pub trait BackupFailureNotifier: Send + Sync + std::fmt::Debug {
    async fn notify_backup_failure(&self, backup_id: Option<BackupId>, stage: &str, detail: &str);
}

#[derive(Clone, Copy, Debug, Default)]
pub struct TracingBackupFailureNotifier;

#[async_trait]
impl BackupFailureNotifier for TracingBackupFailureNotifier {
    async fn notify_backup_failure(&self, backup_id: Option<BackupId>, stage: &str, detail: &str) {
        tracing::error!(
            target: "cloudpilot::backup_alert",
            backup_id = ?backup_id,
            stage = %stage,
            "BACKUP_FAILURE_ALERT: {}",
            detail
        );
    }
}

/// Validate a [`BackupScheduleConfigDto`] (default daily `0 2 * * *`, retain >= 7).
pub fn validate_backup_schedule(cfg: &BackupScheduleConfigDto) -> CoreResult<()> {
    if cfg.retain_count < MIN_BACKUP_RETENTION_COUNT {
        return Err(CoreError::new(
            ErrorCode::ValidationError,
            format!("backup retain_count must be >= {MIN_BACKUP_RETENTION_COUNT}"),
        )
        .with_detail(
            "retain_count",
            format!("minimum is {MIN_BACKUP_RETENTION_COUNT}"),
        ));
    }
    CronSchedule::parse(cfg.cron_expr.trim()).map_err(|err| {
        CoreError::new(
            ErrorCode::ValidationError,
            format!("invalid backup schedule cron_expr: {}", err.message),
        )
        .with_detail("cron_expr", "must be a valid 5-field cron expression")
    })?;
    if let Some(ref uri) = cfg.external_storage_uri {
        let trimmed = uri.trim();
        if trimmed.is_empty() {
            return Err(CoreError::new(
                ErrorCode::ValidationError,
                "external_storage_uri cannot be empty whitespace when set",
            ));
        }
    }
    Ok(())
}

/// Load the dedicated `backup_key` file from `secrets_dir` or explicit file path.
/// Never falls back to `master_key`.
pub fn load_backup_key_ring(
    backup_key_path: impl AsRef<Path>,
    version: i32,
    policy: KeyFilePolicy,
) -> CoreResult<MasterKeyRing> {
    let path = backup_key_path.as_ref();
    if path.file_name().and_then(|n| n.to_str()) == Some("master_key") {
        return Err(CoreError::new(
            ErrorCode::EncryptionError,
            "backup_key path must not reference master_key",
        ));
    }
    MasterKeyRing::from_file(version, path, policy)
}

/// Load `backup_key` from `<secrets_dir>/backup_key`.
pub fn load_backup_key_from_secrets_dir(
    secrets_dir: impl AsRef<Path>,
    policy: KeyFilePolicy,
) -> CoreResult<MasterKeyRing> {
    load_backup_key_ring(
        secrets_dir.as_ref().join(DEFAULT_BACKUP_KEY_FILE),
        1,
        policy,
    )
}

/// Enforce key separation invariant (`OPS-02`): `backup_key` MUST be distinct from `master_key`.
pub fn ensure_backup_key_distinct_from_master(
    backup_ring: &MasterKeyRing,
    master_key: Option<&MasterKey>,
) -> CoreResult<()> {
    let Some(master) = master_key else {
        return Ok(());
    };
    for ver in backup_ring.versions() {
        if let Some(bkey) = backup_ring.get_key(ver) {
            if constant_time_eq(bkey.as_bytes(), master.as_bytes()) {
                return Err(CoreError::new(
                    ErrorCode::EncryptionError,
                    "backup_key must be cryptographically distinct from master_key",
                ));
            }
        }
    }
    Ok(())
}

/// Validate `backup_type` against `backup_records` CHECK constraint.
pub fn validate_backup_type(backup_type: &str) -> CoreResult<&'static str> {
    match backup_type {
        "manual" => Ok("manual"),
        "scheduled" => Ok("scheduled"),
        "pre_upgrade" => Ok("pre_upgrade"),
        other => Err(CoreError::new(
            ErrorCode::ValidationError,
            format!("invalid backup_type '{other}'; expected manual, scheduled, or pre_upgrade"),
        )),
    }
}

/// Create a consistent PostgreSQL snapshot backup, compute manifest + SHA-256,
/// encrypt with AES-256-GCM (`backup_key`), optionally sync to external storage,
/// and persist metadata in `backup_records`.
#[allow(clippy::too_many_arguments)]
pub async fn create_encrypted_backup(
    repo: &C09Repo,
    database_url: &str,
    backup_dir: impl AsRef<Path>,
    backup_key_ring: &MasterKeyRing,
    master_key_for_check: Option<&MasterKey>,
    backup_type: &str,
    principal: Option<&AuthPrincipal>,
    external_storage_uri: Option<&str>,
    storage_sink: &dyn BackupStorageSink,
    failure_notifier: Option<&dyn BackupFailureNotifier>,
) -> CoreResult<BackupArtifactSummary> {
    let backup_type = validate_backup_type(backup_type)?;
    ensure_backup_key_distinct_from_master(backup_key_ring, master_key_for_check)?;

    let backup_dir = backup_dir.as_ref();
    fs::create_dir_all(backup_dir).map_err(|e| {
        CoreError::new(
            ErrorCode::InternalError,
            format!(
                "failed to create backup directory {}: {e}",
                backup_dir.display()
            ),
        )
    })?;

    let backup_id = BackupId::new_v4();
    let started_at = Utc::now();
    let expires_at = started_at + Duration::days(DEFAULT_BACKUP_RETENTION_DAYS);
    let key_version = backup_key_ring.active_version();
    let archive_path = backup_dir.join(format!("{backup_id}.cpbak"));
    let initial_target = format!("file://{}", archive_path.display());

    let _ = repo
        .insert_backup_record(
            principal,
            &NewBackupRecord {
                id: backup_id,
                backup_type: backup_type.to_string(),
                storage_target: initial_target.clone(),
                manifest_sha256: vec![0u8; 32],
                encryption_key_version: key_version,
                size_bytes: 0,
                pg_snapshot_id: None,
                status: BackupStatus::Creating,
                started_at,
                completed_at: None,
                verified_at: None,
                expires_at,
                triggered_by_user_id: principal.map(|p| p.user_id),
                error_message: None,
            },
        )
        .await?;

    let result = execute_consistent_backup_inner(
        database_url,
        backup_dir,
        &archive_path,
        backup_id,
        started_at,
        backup_type,
        backup_key_ring,
        external_storage_uri,
        storage_sink,
    )
    .await;

    match result {
        Ok(summary) => {
            let manifest_sha_bytes = decode_hex(&summary.manifest.manifest_sha256)?;
            let storage_target = summary
                .external_storage_ref
                .clone()
                .unwrap_or_else(|| initial_target.clone());
            repo.update_backup_status(
                principal,
                backup_id,
                BackupStatus::Ready,
                Some(&storage_target),
                Some(&manifest_sha_bytes),
                Some(summary.encrypted_size_bytes as i64),
                summary.manifest.pg_snapshot_id.as_deref(),
                None,
                None,
            )
            .await?;

            let _ = repo
                .record_audit_event(
                    principal,
                    &AuditLogEntry {
                        occurred_at: Utc::now(),
                        actor_user_id: principal.map(|p| p.user_id),
                        beneficiary_user_id: None,
                        auth_identity_type: principal
                            .map_or(AuthIdentityType::Scheduler, |p| p.identity_type),
                        source_ip: None,
                        entry_point: principal.map_or(AuditEntryPoint::Scheduler, |p| {
                            if p.identity_type == AuthIdentityType::ApiToken {
                                AuditEntryPoint::ApiToken
                            } else {
                                AuditEntryPoint::Ui
                            }
                        }),
                        cloud_account_id: None,
                        region: None,
                        instance_id: None,
                        resource_generation: None,
                        action: "system.backup_created".to_string(),
                        policy_id: None,
                        threshold_evidence: None,
                        before_state: None,
                        after_state: Some(json!({
                            "backup_id": backup_id.to_string(),
                            "backup_type": backup_type,
                            "schema_version": summary.manifest.schema_version,
                            "key_version": key_version,
                            "size_bytes": summary.encrypted_size_bytes,
                            "manifest_sha256": summary.manifest.manifest_sha256,
                            "storage_target": storage_target,
                        })),
                        request_id: None,
                        aws_request_id: None,
                        job_id: None,
                        attempt_count: 1,
                        duration_ms: Some(
                            (Utc::now() - started_at).num_milliseconds().max(0) as i32
                        ),
                        outcome: AuditOutcome::Succeeded,
                        error_code: None,
                    },
                )
                .await;

            Ok(summary)
        }
        Err(err) => {
            let _ = repo
                .update_backup_status(
                    principal,
                    backup_id,
                    BackupStatus::Failed,
                    None,
                    None,
                    None,
                    None,
                    None,
                    Some(&err.message),
                )
                .await;
            if let Some(notifier) = failure_notifier {
                notifier
                    .notify_backup_failure(Some(backup_id), "create_backup", &err.message)
                    .await;
            }
            Err(err)
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn execute_consistent_backup_inner(
    database_url: &str,
    backup_dir: &Path,
    archive_path: &Path,
    backup_id: BackupId,
    created_at_utc: DateTime<Utc>,
    backup_type: &str,
    backup_key_ring: &MasterKeyRing,
    external_storage_uri: Option<&str>,
    storage_sink: &dyn BackupStorageSink,
) -> CoreResult<BackupArtifactSummary> {
    let dump_pool = PgPoolOptions::new()
        .max_connections(2)
        .connect(database_url)
        .await
        .map_err(|e| {
            CoreError::new(
                ErrorCode::DatabaseError,
                format!("failed to connect for backup snapshot: {e}"),
            )
        })?;

    let mut snap_tx = dump_pool.begin().await.map_err(|e| {
        CoreError::new(
            ErrorCode::DatabaseError,
            format!("failed to begin backup snapshot tx: {e}"),
        )
    })?;

    sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY")
        .execute(&mut *snap_tx)
        .await
        .map_err(|e| {
            CoreError::new(
                ErrorCode::DatabaseError,
                format!("failed to set REPEATABLE READ READ ONLY: {e}"),
            )
        })?;

    let exported_snapshot: Option<String> = sqlx::query_scalar("SELECT pg_export_snapshot()::text")
        .fetch_optional(&mut *snap_tx)
        .await
        .ok()
        .flatten();

    let pg_snapshot_id: Option<String> = sqlx::query_scalar("SELECT pg_current_snapshot()::text")
        .fetch_optional(&mut *snap_tx)
        .await
        .ok()
        .flatten();

    let schema_ver_num: i64 = sqlx::query_scalar(
        "SELECT COALESCE(MAX(version), 0)::bigint FROM _sqlx_migrations WHERE success = true",
    )
    .fetch_one(&mut *snap_tx)
    .await
    .map_err(|e| {
        CoreError::new(
            ErrorCode::DatabaseError,
            format!("failed to query _sqlx_migrations schema_version: {e}"),
        )
    })?;

    let mut tables_summary = BTreeMap::new();
    for &(tbl, sql) in CORE_TABLES_COUNT_SQL {
        let count: i64 = sqlx::query_scalar(sql)
            .fetch_one(&mut *snap_tx)
            .await
            .unwrap_or(0);
        tables_summary.insert(tbl.to_string(), count);
    }

    let tmp_dump_path = backup_dir.join(format!(".{backup_id}.pgdump.tmp"));
    let _tmp_dump_guard = TempFileGuard(tmp_dump_path.clone());

    let dump_bytes =
        run_pg_dump_custom(database_url, &tmp_dump_path, exported_snapshot.as_deref()).await?;

    // Snapshot transaction has served its purpose once pg_dump completes.
    snap_tx.commit().await.ok();
    dump_pool.close().await;

    let dump_sha256 = encode_hex(&Sha256::digest(&dump_bytes));
    let key_version = backup_key_ring.active_version();
    let expected_external_ref = external_storage_uri
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|uri| format!("{}/{backup_id}.cpbak", uri.trim_end_matches('/')));

    let mut manifest = BackupManifest {
        format_version: BACKUP_FORMAT_VERSION,
        schema_version: schema_ver_num.to_string(),
        backup_id,
        created_at_utc,
        pg_snapshot_id,
        backup_type: backup_type.to_string(),
        dump_sha256,
        manifest_sha256: String::new(),
        tables_summary,
        key_version,
        external_storage_ref: expected_external_ref.clone(),
    };
    let manifest_sha_bytes = manifest.compute_manifest_sha256()?;
    manifest.manifest_sha256 = encode_hex(&manifest_sha_bytes);

    let encrypted_envelope = seal_backup_bundle(&manifest, &dump_bytes, backup_key_ring)?;
    let encrypted_size_bytes = encrypted_envelope.len() as u64;
    let tmp_archive_path = backup_dir.join(format!(".{backup_id}.cpbak.tmp"));
    write_atomic_private_file(&tmp_archive_path, archive_path, &encrypted_envelope)?;

    let external_storage_ref = if let Some(uri) = external_storage_uri
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(
            storage_sink
                .sync_archive(backup_id, archive_path, uri)
                .await?,
        )
    } else {
        None
    };

    Ok(BackupArtifactSummary {
        backup_id,
        archive_path: archive_path.to_path_buf(),
        manifest,
        encrypted_size_bytes,
        external_storage_ref,
    })
}

async fn run_pg_dump_custom(
    database_url: &str,
    output_file: &Path,
    exported_snapshot: Option<&str>,
) -> CoreResult<Vec<u8>> {
    let mut cmd = Command::new("pg_dump");
    cmd.arg("--format=custom")
        .arg("--compress=6")
        .arg("--file")
        .arg(output_file);

    if let Some(snap) = exported_snapshot {
        cmd.arg("--snapshot").arg(snap);
    }

    let _ = configure_pg_command_conn(&mut cmd, database_url)?;

    let output = cmd.output().await.map_err(|e| {
        CoreError::new(
            ErrorCode::InternalError,
            format!("failed to execute pg_dump: {e}"),
        )
    })?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(CoreError::new(
            ErrorCode::DatabaseError,
            format!(
                "pg_dump failed with status {}: {}",
                output.status,
                stderr.trim()
            ),
        ));
    }

    let bytes = fs::read(output_file).map_err(|e| {
        CoreError::new(
            ErrorCode::InternalError,
            format!(
                "failed to read pg_dump output {}: {e}",
                output_file.display()
            ),
        )
    })?;
    if bytes.is_empty() {
        return Err(CoreError::new(
            ErrorCode::DatabaseError,
            "pg_dump produced an empty archive",
        ));
    }
    Ok(bytes)
}

/// Parse a `postgres://user:pass@host:port/db` URL into `PGHOST`/`PGPORT`/`PGUSER`/`PGPASSWORD`/`PGDATABASE`
/// env vars so database credentials are never exposed in process command-line arguments.
/// Returns the database name (for `pg_restore --dbname <db>`).
pub(crate) fn configure_pg_command_conn(
    cmd: &mut Command,
    database_url: &str,
) -> CoreResult<Option<String>> {
    let Some(rest) = database_url
        .strip_prefix("postgres://")
        .or_else(|| database_url.strip_prefix("postgresql://"))
    else {
        cmd.arg("--dbname").arg(database_url);
        return Ok(None);
    };

    let (auth_host_port, db_and_query) = rest.split_once('/').unwrap_or((rest, ""));
    let (db_name, query) = db_and_query.split_once('?').unwrap_or((db_and_query, ""));
    let (user_pass, host_port) = auth_host_port
        .rsplit_once('@')
        .map(|(u, h)| (Some(u), h))
        .unwrap_or((None, auth_host_port));

    if let Some(up) = user_pass {
        if let Some((user, pass)) = up.split_once(':') {
            cmd.env("PGUSER", user);
            cmd.env("PGPASSWORD", pass);
        } else {
            cmd.env("PGUSER", up);
        }
    }

    if let Some((host, port)) = host_port.rsplit_once(':') {
        if !host.is_empty() {
            cmd.env("PGHOST", host);
        }
        if !port.is_empty() {
            cmd.env("PGPORT", port);
        }
    } else if !host_port.is_empty() {
        cmd.env("PGHOST", host_port);
    }

    let resolved_db = if !db_name.is_empty() {
        cmd.env("PGDATABASE", db_name);
        Some(db_name.to_string())
    } else {
        None
    };
    if !query.is_empty() {
        for pair in query.split('&') {
            if let Some((k, v)) = pair.split_once('=') {
                if k == "sslmode" {
                    cmd.env("PGSSLMODE", v);
                }
            }
        }
    }

    Ok(resolved_db)
}

/// Seal `(manifest, pg_dump_bytes)` with AES-256-GCM using `backup_key_ring`.
pub fn seal_backup_bundle(
    manifest: &BackupManifest,
    dump_bytes: &[u8],
    backup_key_ring: &MasterKeyRing,
) -> CoreResult<Vec<u8>> {
    let manifest_json = serde_json::to_vec(manifest).map_err(|e| {
        CoreError::new(
            ErrorCode::InternalError,
            format!("failed to encode backup manifest JSON: {e}"),
        )
    })?;
    let manifest_len: u32 = manifest_json.len().try_into().map_err(|_| {
        CoreError::new(
            ErrorCode::ValidationError,
            "backup manifest exceeds u32 max",
        )
    })?;

    let mut plaintext = Vec::with_capacity(4 + manifest_json.len() + dump_bytes.len());
    plaintext.extend_from_slice(&manifest_len.to_be_bytes());
    plaintext.extend_from_slice(&manifest_json);
    plaintext.extend_from_slice(dump_bytes);

    let cipher = AesGcmSecretCipher::new(backup_key_ring.clone())?;
    let payload = cipher.encrypt_for_object(
        "backup_archive",
        &manifest.backup_id.to_string(),
        &plaintext,
    );
    plaintext.fill(0);
    let payload = payload?;

    if payload.nonce.len() != AES_GCM_NONCE_LEN {
        return Err(CoreError::new(
            ErrorCode::EncryptionError,
            "unexpected AES-GCM nonce length",
        ));
    }

    // Header: [magic:8][format_version:2][backup_id:16][key_version:4][nonce_len:2][nonce:12][ct_len:8][ct...]
    let mut out = Vec::with_capacity(8 + 2 + 16 + 4 + 2 + 12 + 8 + payload.ciphertext.len());
    out.extend_from_slice(BACKUP_MAGIC);
    out.extend_from_slice(&BACKUP_FORMAT_VERSION.to_be_bytes());
    out.extend_from_slice(manifest.backup_id.0.as_bytes());
    out.extend_from_slice(&payload.key_version.to_be_bytes());
    out.extend_from_slice(&(payload.nonce.len() as u16).to_be_bytes());
    out.extend_from_slice(&payload.nonce);
    out.extend_from_slice(&(payload.ciphertext.len() as u64).to_be_bytes());
    out.extend_from_slice(&payload.ciphertext);
    Ok(out)
}

/// Verify backup archive header, format version, AES-256-GCM tag, manifest SHA-256,
/// dump SHA-256, and schema compatibility WITHOUT touching or mutating any database.
pub fn verify_backup_archive(
    archive_path: impl AsRef<Path>,
    backup_key_ring: &MasterKeyRing,
    expected_schema_version: &str,
) -> CoreResult<VerifiedBackupReport> {
    let bundle = decrypt_and_verify_bundle(
        archive_path.as_ref(),
        backup_key_ring,
        expected_schema_version,
    )?;
    Ok(VerifiedBackupReport {
        backup_id: bundle.manifest.backup_id,
        format_version: bundle.manifest.format_version,
        key_version: bundle.manifest.key_version,
        schema_version: bundle.manifest.schema_version.clone(),
        dump_size_bytes: bundle.dump_bytes.len(),
        manifest: bundle.manifest.clone(),
        verified_at: Utc::now(),
    })
}

/// Verify a backup archive on disk and update `backup_records.status = 'verified'` in PostgreSQL.
pub async fn verify_backup_and_record(
    repo: &C09Repo,
    principal: Option<&AuthPrincipal>,
    backup_id: BackupId,
    archive_path: impl AsRef<Path>,
    backup_key_ring: &MasterKeyRing,
    expected_schema_version: &str,
    failure_notifier: Option<&dyn BackupFailureNotifier>,
) -> CoreResult<VerifiedBackupReport> {
    let report = match verify_backup_archive(archive_path, backup_key_ring, expected_schema_version)
    {
        Ok(r) => r,
        Err(err) => {
            if let Some(notifier) = failure_notifier {
                notifier
                    .notify_backup_failure(Some(backup_id), "verify_backup", &err.message)
                    .await;
            }
            return Err(err);
        }
    };

    if report.backup_id != backup_id {
        return Err(CoreError::new(
            ErrorCode::ValidationError,
            format!(
                "backup archive id {} does not match requested backup_id {}",
                report.backup_id, backup_id
            ),
        ));
    }

    repo.update_backup_status(
        principal,
        backup_id,
        BackupStatus::Verified,
        None,
        None,
        None,
        None,
        Some(report.verified_at),
        None,
    )
    .await?;

    let _ = repo
        .record_audit_event(
            principal,
            &AuditLogEntry {
                occurred_at: Utc::now(),
                actor_user_id: principal.map(|p| p.user_id),
                beneficiary_user_id: None,
                auth_identity_type: principal.map_or(AuthIdentityType::System, |p| p.identity_type),
                source_ip: None,
                entry_point: principal.map_or(AuditEntryPoint::Worker, |p| {
                    if p.identity_type == AuthIdentityType::ApiToken {
                        AuditEntryPoint::ApiToken
                    } else {
                        AuditEntryPoint::Ui
                    }
                }),
                cloud_account_id: None,
                region: None,
                instance_id: None,
                resource_generation: None,
                action: "system.backup_verified".to_string(),
                policy_id: None,
                threshold_evidence: None,
                before_state: None,
                after_state: Some(json!({
                    "backup_id": backup_id.to_string(),
                    "schema_version": report.schema_version,
                    "key_version": report.key_version,
                    "dump_size_bytes": report.dump_size_bytes,
                })),
                request_id: None,
                aws_request_id: None,
                job_id: None,
                attempt_count: 1,
                duration_ms: None,
                outcome: AuditOutcome::Succeeded,
                error_code: None,
            },
        )
        .await;

    Ok(report)
}

pub(crate) fn decrypt_and_verify_bundle(
    archive_path: &Path,
    backup_key_ring: &MasterKeyRing,
    expected_schema_version: &str,
) -> CoreResult<DecryptedBackupBundle> {
    let raw = fs::read(archive_path).map_err(|e| {
        CoreError::new(
            ErrorCode::NotFound,
            format!(
                "unable to read backup archive {}: {e}",
                archive_path.display()
            ),
        )
    })?;

    const MIN_HEADER_LEN: usize = 8 + 2 + 16 + 4 + 2 + AES_GCM_NONCE_LEN + 8 + AES_GCM_TAG_LEN;
    if raw.len() < MIN_HEADER_LEN {
        return Err(CoreError::new(
            ErrorCode::EncryptionError,
            "corrupted backup archive: file shorter than minimum header + AES-GCM tag",
        ));
    }

    if &raw[0..8] != BACKUP_MAGIC {
        return Err(CoreError::new(
            ErrorCode::ValidationError,
            "invalid backup archive header magic",
        ));
    }

    let format_version = u16::from_be_bytes([raw[8], raw[9]]);
    if format_version != BACKUP_FORMAT_VERSION {
        return Err(CoreError::new(
            ErrorCode::ValidationError,
            format!("unsupported backup archive format version {format_version}"),
        ));
    }

    let mut id_bytes = [0u8; 16];
    id_bytes.copy_from_slice(&raw[10..26]);
    let header_backup_id = BackupId(Uuid::from_bytes(id_bytes));

    let key_version = i32::from_be_bytes([raw[26], raw[27], raw[28], raw[29]]);
    if key_version < 1 {
        return Err(CoreError::new(
            ErrorCode::EncryptionError,
            "invalid backup key_version in archive header",
        ));
    }

    let nonce_len = u16::from_be_bytes([raw[30], raw[31]]) as usize;
    if nonce_len != AES_GCM_NONCE_LEN {
        return Err(CoreError::new(
            ErrorCode::EncryptionError,
            format!("invalid AES-GCM nonce length {nonce_len} in backup header"),
        ));
    }

    let nonce_start = 32;
    let nonce_end = nonce_start + nonce_len;
    let ct_len_start = nonce_end;
    let ct_len_end = ct_len_start + 8;
    if raw.len() < ct_len_end {
        return Err(CoreError::new(
            ErrorCode::EncryptionError,
            "truncated backup archive header",
        ));
    }
    let ct_len = u64::from_be_bytes(raw[ct_len_start..ct_len_end].try_into().map_err(|_| {
        CoreError::new(
            ErrorCode::EncryptionError,
            "invalid ciphertext length field",
        )
    })?) as usize;

    let ct_start = ct_len_end;
    let ct_end = ct_start
        .checked_add(ct_len)
        .ok_or_else(|| CoreError::new(ErrorCode::EncryptionError, "ciphertext length overflow"))?;
    if raw.len() != ct_end || ct_len < AES_GCM_TAG_LEN {
        return Err(CoreError::new(
            ErrorCode::EncryptionError,
            "corrupted backup archive length or truncated ciphertext",
        ));
    }

    let payload = EncryptedPayload {
        key_version,
        nonce: raw[nonce_start..nonce_end].to_vec(),
        ciphertext: raw[ct_start..ct_end].to_vec(),
    };

    let cipher = AesGcmSecretCipher::new(backup_key_ring.clone())?;
    let plaintext =
        cipher.decrypt_for_object("backup_archive", &header_backup_id.to_string(), &payload)?;

    if plaintext.len() < 4 {
        return Err(CoreError::new(
            ErrorCode::EncryptionError,
            "corrupted decrypted backup payload: missing manifest length",
        ));
    }
    let manifest_len =
        u32::from_be_bytes([plaintext[0], plaintext[1], plaintext[2], plaintext[3]]) as usize;
    let manifest_end = 4usize
        .checked_add(manifest_len)
        .ok_or_else(|| CoreError::new(ErrorCode::EncryptionError, "manifest length overflow"))?;
    if plaintext.len() < manifest_end {
        return Err(CoreError::new(
            ErrorCode::EncryptionError,
            "corrupted decrypted backup payload: truncated manifest",
        ));
    }

    let manifest: BackupManifest =
        serde_json::from_slice(&plaintext[4..manifest_end]).map_err(|e| {
            CoreError::new(
                ErrorCode::EncryptionError,
                format!("corrupted backup manifest JSON: {e}"),
            )
        })?;

    if manifest.backup_id != header_backup_id
        || manifest.key_version != key_version
        || manifest.format_version != format_version
    {
        return Err(CoreError::new(
            ErrorCode::EncryptionError,
            "backup manifest metadata does not match authenticated header",
        ));
    }

    let expected_manifest_sha = encode_hex(&manifest.compute_manifest_sha256()?);
    if !constant_time_eq(
        manifest.manifest_sha256.as_bytes(),
        expected_manifest_sha.as_bytes(),
    ) {
        return Err(CoreError::new(
            ErrorCode::EncryptionError,
            "backup manifest SHA-256 verification failed",
        ));
    }

    let dump_bytes = plaintext[manifest_end..].to_vec();
    let actual_dump_sha = encode_hex(&Sha256::digest(&dump_bytes));
    if !constant_time_eq(manifest.dump_sha256.as_bytes(), actual_dump_sha.as_bytes()) {
        return Err(CoreError::new(
            ErrorCode::EncryptionError,
            "backup pg_dump SHA-256 checksum mismatch",
        ));
    }

    if !is_schema_version_compatible(&manifest.schema_version, expected_schema_version) {
        return Err(CoreError::new(
            ErrorCode::ResourceConflict,
            format!(
                "incompatible backup schema_version '{}'; expected '{}'",
                manifest.schema_version, expected_schema_version
            ),
        ));
    }

    Ok(DecryptedBackupBundle {
        manifest,
        dump_bytes,
    })
}

fn is_schema_version_compatible(actual: &str, expected: &str) -> bool {
    let a = actual
        .trim()
        .trim_start_matches('v')
        .trim_start_matches('0');
    let e = expected
        .trim()
        .trim_start_matches('v')
        .trim_start_matches('0');
    !a.is_empty() && a == e
}

/// Enforce retention count (`>= 7`) by verifying integrity of the newest `retain_count`
/// backups BEFORE deleting any older backups (`OPS-02`).
#[allow(clippy::too_many_arguments)]
pub async fn enforce_backup_retention(
    repo: &C09Repo,
    principal: Option<&AuthPrincipal>,
    backup_dir: impl AsRef<Path>,
    backup_key_ring: &MasterKeyRing,
    expected_schema_version: &str,
    retain_count: u32,
    storage_sink: &dyn BackupStorageSink,
    failure_notifier: Option<&dyn BackupFailureNotifier>,
) -> CoreResult<RetentionPurgeReport> {
    if retain_count < MIN_BACKUP_RETENTION_COUNT {
        return Err(CoreError::new(
            ErrorCode::ValidationError,
            format!("retain_count must be >= {MIN_BACKUP_RETENTION_COUNT}"),
        ));
    }

    let backup_dir = backup_dir.as_ref();
    let mut tx_principal_list = if let Some(p) = principal {
        repo.list_backups(p).await?
    } else {
        // Fallback: list via system backup scope through repo helper
        let mut out = Vec::new();
        let dir_entries = fs::read_dir(backup_dir).map_err(|e| {
            CoreError::new(
                ErrorCode::InternalError,
                format!("failed to read backup directory: {e}"),
            )
        })?;
        for entry in dir_entries.flatten() {
            let p = entry.path();
            if p.extension().and_then(|e| e.to_str()) == Some("cpbak") {
                if let Some(stem) = p.file_stem().and_then(|s| s.to_str()) {
                    if let Ok(uuid) = Uuid::parse_str(stem) {
                        if let Some(row) = repo.get_backup_by_id(None, BackupId(uuid)).await? {
                            out.push(row.entity);
                        }
                    }
                }
            }
        }
        out
    };

    tx_principal_list.sort_by(|a, b| {
        b.started_at
            .cmp(&a.started_at)
            .then_with(|| b.id.0.cmp(&a.id.0))
    });

    let active_backups: Vec<_> = tx_principal_list
        .into_iter()
        .filter(|b| matches!(b.status, BackupStatus::Ready | BackupStatus::Verified))
        .collect();

    if active_backups.len() <= retain_count as usize {
        return Ok(RetentionPurgeReport {
            retained_verified_count: 0,
            purged_count: 0,
            purged_backup_ids: Vec::new(),
        });
    }

    let (to_retain, to_purge) = active_backups.split_at(retain_count as usize);

    // Mandatory integrity verification on ALL surviving retained backups BEFORE any deletion.
    let mut verified_count = 0usize;
    for b in to_retain {
        let local_path = backup_dir.join(format!("{}.cpbak", b.id));
        if let Err(err) =
            verify_backup_archive(&local_path, backup_key_ring, expected_schema_version)
        {
            let msg = format!(
                "retention purge aborted: retained backup {} failed integrity check: {}",
                b.id, err.message
            );
            if let Some(notifier) = failure_notifier {
                notifier
                    .notify_backup_failure(Some(b.id), "retention_verify", &msg)
                    .await;
            }
            return Err(CoreError::new(ErrorCode::ResourceConflict, msg));
        }
        verified_count += 1;
    }

    let mut purged_ids = Vec::with_capacity(to_purge.len());
    for old in to_purge {
        let local_path = backup_dir.join(format!("{}.cpbak", old.id));
        if local_path.exists() {
            fs::remove_file(&local_path).map_err(|e| {
                CoreError::new(
                    ErrorCode::InternalError,
                    format!(
                        "failed to delete expired backup {}: {e}",
                        local_path.display()
                    ),
                )
            })?;
        }
        if old.storage_target.starts_with("file://")
            && !old
                .storage_target
                .ends_with(&local_path.display().to_string())
        {
            storage_sink.delete_archive(&old.storage_target).await?;
        }
        purged_ids.push(old.id);
    }

    repo.mark_backups_expired(principal, &purged_ids).await?;

    Ok(RetentionPurgeReport {
        retained_verified_count: verified_count,
        purged_count: purged_ids.len(),
        purged_backup_ids: purged_ids,
    })
}

pub(crate) fn write_atomic_private_file(
    tmp_path: &Path,
    dest_path: &Path,
    bytes: &[u8],
) -> CoreResult<()> {
    let mut opts = OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut file = opts.open(tmp_path).map_err(|e| {
        CoreError::new(
            ErrorCode::InternalError,
            format!("failed to open temp file {}: {e}", tmp_path.display()),
        )
    })?;
    file.write_all(bytes).map_err(|e| {
        CoreError::new(
            ErrorCode::InternalError,
            format!("failed to write temp file {}: {e}", tmp_path.display()),
        )
    })?;
    file.sync_all().map_err(|e| {
        CoreError::new(
            ErrorCode::InternalError,
            format!("failed to sync temp file {}: {e}", tmp_path.display()),
        )
    })?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(tmp_path, fs::Permissions::from_mode(0o600)).map_err(|e| {
            CoreError::new(
                ErrorCode::InternalError,
                format!(
                    "failed to set 0600 permissions on {}: {e}",
                    tmp_path.display()
                ),
            )
        })?;
    }
    fs::rename(tmp_path, dest_path).map_err(|e| {
        CoreError::new(
            ErrorCode::InternalError,
            format!(
                "failed to atomically rename {} -> {}: {e}",
                tmp_path.display(),
                dest_path.display()
            ),
        )
    })?;
    Ok(())
}

fn resolve_local_storage_dir(uri: &str) -> CoreResult<PathBuf> {
    let trimmed = uri.trim();
    if let Some(rest) = trimmed.strip_prefix("file://") {
        if rest.is_empty() {
            return Err(CoreError::new(
                ErrorCode::ValidationError,
                "file:// backup storage URI must specify a directory path",
            ));
        }
        return Ok(PathBuf::from(rest));
    }
    if trimmed.contains("://") {
        return Err(CoreError::new(
            ErrorCode::ValidationError,
            format!("unsupported external backup storage scheme in '{trimmed}'"),
        ));
    }
    Ok(PathBuf::from(trimmed))
}

pub(crate) struct TempFileGuard(pub PathBuf);

impl Drop for TempFileGuard {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

pub(crate) fn encode_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        s.push(HEX[(b >> 4) as usize] as char);
        s.push(HEX[(b & 0x0f) as usize] as char);
    }
    s
}

pub(crate) fn decode_hex(hex_str: &str) -> CoreResult<Vec<u8>> {
    let bytes = hex_str.as_bytes();
    if !bytes.len().is_multiple_of(2) {
        return Err(CoreError::new(
            ErrorCode::ValidationError,
            "hex string length must be even",
        ));
    }
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for i in (0..bytes.len()).step_by(2) {
        let hi = decode_nibble(bytes[i])?;
        let lo = decode_nibble(bytes[i + 1])?;
        out.push((hi << 4) | lo);
    }
    Ok(out)
}

fn decode_nibble(b: u8) -> CoreResult<u8> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => Err(CoreError::new(
            ErrorCode::ValidationError,
            "invalid hex character",
        )),
    }
}

pub(crate) fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff: u8 = 0;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    std::hint::black_box(diff) == 0
}
