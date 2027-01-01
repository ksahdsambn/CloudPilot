//! Task C09 (`OPS-02`, `BR-01`): Isolated encrypted backup restore drill and
//! mandatory post-restore security lockdown (session/token/confirmation invalidation,
//! uncertain grant freeze, `mutations_paused = true` blocking stale queued jobs).

use super::backup::{
    configure_pg_command_conn, decrypt_and_verify_bundle, ensure_backup_key_distinct_from_master,
    write_atomic_private_file, BackupFailureNotifier, BackupManifest, TempFileGuard,
};
use chrono::{DateTime, Utc};
use cp_core::{
    AuditEntryPoint, AuthIdentityType, AuthPrincipal, BackupId, CoreError, CoreResult, ErrorCode,
    MaintenanceAndReconciliationRepo,
};
use cp_db::repos::c09::{C09Repo, PostRestoreLockdownReport};
use cp_providers::secrets::{MasterKey, MasterKeyRing};
use serde::{Deserialize, Serialize};
use sqlx::postgres::PgPoolOptions;
use std::collections::HashSet;
use std::path::PathBuf;
use tokio::process::Command;
use uuid::Uuid;

/// Parameters for executing an isolated encrypted backup restore (`OPS-02`).
#[derive(Clone)]
pub struct RestoreBackupRequest {
    pub archive_path: PathBuf,
    pub target_database_url: String,
    pub backup_key_ring: MasterKeyRing,
    pub master_key_for_check: Option<MasterKey>,
    pub expected_schema_version: String,
    pub require_maintenance_mode: bool,
    pub freeze_uncertain_grants: bool,
    pub confirmed_unrevoked_grants: Option<HashSet<Uuid>>,
    pub known_revoked_grants: Option<HashSet<Uuid>>,
}

/// Outcome returned after a completed isolated restore + post-restore security protocol.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RestoreBackupOutcome {
    pub backup_id: BackupId,
    pub manifest: BackupManifest,
    pub lockdown: PostRestoreLockdownReport,
    pub restored_at: DateTime<Utc>,
}

/// Execute an isolated backup restore against `req.target_database_url` and enforce
/// the immediate post-restore security protocol (`OPS-02`, `BR-01`):
/// 1. Requires `super_admin` (when invoked with a principal) and `maintenance_mode = true`.
/// 2. Verifies key separation, header, format version, AES-256-GCM tag, SHA-256 checksums,
///    and schema compatibility BEFORE modifying the target database.
/// 3. Restores the PostgreSQL custom archive into `req.target_database_url`.
/// 4. Immediately invalidates all `user_sessions`, `api_tokens` (+ `users.token_version`),
///    and unconsumed `reauth_confirmations`; applies `revocation_freeze` to unconfirmed grants;
///    parks in-flight jobs; clears mutex locks; sets `mutations_paused = true` (`reconcile_only`).
pub async fn execute_isolated_restore(
    control_repo: &C09Repo,
    principal: Option<&AuthPrincipal>,
    req: &RestoreBackupRequest,
    failure_notifier: Option<&dyn BackupFailureNotifier>,
) -> CoreResult<RestoreBackupOutcome> {
    if let Some(p) = principal {
        if !p.role.is_super_admin() {
            return Err(CoreError::new(
                ErrorCode::Forbidden,
                "super_admin role is required to execute backup restore",
            ));
        }
    }

    if req.require_maintenance_mode {
        let maint = control_repo.get_maintenance_status().await?;
        if !maint.enabled {
            return Err(CoreError::new(
                ErrorCode::ResourceConflict,
                "maintenance_mode must be enabled before restoring a backup",
            ));
        }
    }

    ensure_backup_key_distinct_from_master(
        &req.backup_key_ring,
        req.master_key_for_check.as_ref(),
    )?;

    // Step 1: Decrypt and verify archive integrity & schema compatibility BEFORE touching DB.
    let bundle = match decrypt_and_verify_bundle(
        &req.archive_path,
        &req.backup_key_ring,
        &req.expected_schema_version,
    ) {
        Ok(b) => b,
        Err(err) => {
            if let Some(notifier) = failure_notifier {
                notifier
                    .notify_backup_failure(None, "restore_verify", &err.message)
                    .await;
            }
            return Err(err);
        }
    };

    let manifest = bundle.manifest.clone();

    // Step 2: Connect to target DB, ensure CloudPilot roles exist if fresh empty DB, and run pg_restore.
    let target_pool = PgPoolOptions::new()
        .max_connections(4)
        .connect(&req.target_database_url)
        .await
        .map_err(|e| {
            CoreError::new(
                ErrorCode::DatabaseError,
                format!("failed to connect to restore target database: {e}"),
            )
        })?;

    let has_schema: bool = sqlx::query_scalar("SELECT to_regclass('public.users') IS NOT NULL")
        .fetch_one(&target_pool)
        .await
        .map_err(|e| {
            CoreError::new(
                ErrorCode::DatabaseError,
                format!("failed to inspect target database schema state: {e}"),
            )
        })?;

    if !has_schema {
        ensure_cluster_roles_for_fresh_restore(&target_pool).await?;
    }

    let tmp_dir = std::env::temp_dir();
    let tmp_dump_path = tmp_dir.join(format!("cloudpilot-restore-{}.pgdump", Uuid::new_v4()));
    let tmp_write_path = tmp_dir.join(format!(".cloudpilot-restore-{}.tmp", Uuid::new_v4()));
    let _guard = TempFileGuard(tmp_dump_path.clone());
    write_atomic_private_file(&tmp_write_path, &tmp_dump_path, &bundle.dump_bytes)?;
    drop(bundle);

    if let Err(err) =
        run_pg_restore_custom(&req.target_database_url, &tmp_dump_path, has_schema).await
    {
        target_pool.close().await;
        if let Some(notifier) = failure_notifier {
            notifier
                .notify_backup_failure(Some(manifest.backup_id), "pg_restore", &err.message)
                .await;
        }
        return Err(err);
    }

    // Step 3: Immediately execute post-restore security lockdown on the restored DB.
    let restored_repo = C09Repo::new(target_pool.clone());
    let (entry_point, auth_identity_type) = match principal {
        Some(p) if p.identity_type == AuthIdentityType::ApiToken => {
            (AuditEntryPoint::ApiToken, AuthIdentityType::ApiToken)
        }
        Some(p) => (AuditEntryPoint::Ui, p.identity_type),
        None => (AuditEntryPoint::Cli, AuthIdentityType::Cli),
    };

    let lockdown = restored_repo
        .post_restore_security_lockdown(
            principal,
            entry_point,
            auth_identity_type,
            manifest.backup_id,
            manifest.created_at_utc,
            req.freeze_uncertain_grants,
            req.confirmed_unrevoked_grants.as_ref(),
            req.known_revoked_grants.as_ref(),
        )
        .await;

    target_pool.close().await;

    let lockdown = match lockdown {
        Ok(report) => report,
        Err(err) => {
            if let Some(notifier) = failure_notifier {
                notifier
                    .notify_backup_failure(
                        Some(manifest.backup_id),
                        "post_restore_lockdown",
                        &err.message,
                    )
                    .await;
            }
            return Err(err);
        }
    };

    Ok(RestoreBackupOutcome {
        backup_id: manifest.backup_id,
        manifest,
        lockdown,
        restored_at: Utc::now(),
    })
}

async fn ensure_cluster_roles_for_fresh_restore(pool: &sqlx::PgPool) -> CoreResult<()> {
    // Idempotent role creation matching migration 0001 for fresh empty PostgreSQL instances.
    let sql = r#"
        DO $$
        BEGIN
            IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'cp_migrator') THEN
                CREATE ROLE cp_migrator LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOBYPASSRLS;
            END IF;
            IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'cp_app') THEN
                CREATE ROLE cp_app LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOBYPASSRLS;
            END IF;
            IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'cp_scanner') THEN
                CREATE ROLE cp_scanner LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOBYPASSRLS;
            END IF;
            IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'cp_system') THEN
                CREATE ROLE cp_system LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOBYPASSRLS;
            END IF;
        END
        $$;
    "#;
    sqlx::query(sql).execute(pool).await.map_err(|e| {
        CoreError::new(
            ErrorCode::DatabaseError,
            format!("failed to ensure CloudPilot PostgreSQL roles on fresh target: {e}"),
        )
    })?;
    Ok(())
}

async fn run_pg_restore_custom(
    target_database_url: &str,
    dump_file: &PathBuf,
    clean_existing: bool,
) -> CoreResult<()> {
    let mut cmd = Command::new("pg_restore");
    cmd.arg("--single-transaction").arg("--exit-on-error");

    if clean_existing {
        cmd.arg("--clean").arg("--if-exists");
    }

    if let Some(db_name) = configure_pg_command_conn(&mut cmd, target_database_url)? {
        cmd.arg("--dbname").arg(db_name);
    }
    cmd.arg(dump_file);

    let output = cmd.output().await.map_err(|e| {
        CoreError::new(
            ErrorCode::InternalError,
            format!("failed to execute pg_restore: {e}"),
        )
    })?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(CoreError::new(
            ErrorCode::DatabaseError,
            format!(
                "pg_restore failed with status {}: {}",
                output.status,
                stderr.trim()
            ),
        ));
    }

    Ok(())
}
