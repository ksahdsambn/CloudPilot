//! Stage C task C09 (`OPS-02`, `BR-01`..`BR-03`) real PostgreSQL 17 integration test suite.

mod harness;

use chrono::{Duration as ChronoDuration, Utc};
use cp_core::{
    AuthPrincipal, BackupRepo, BackupStatus, CoreError, ErrorCode, GrantId, GrantStatus,
    MaintenanceAndReconciliationRepo, ReconciliationService, ResourceGenerationRef, ResourceKind,
    Role, SystemOperatingMode,
};
use cp_db::db::{begin_rls_tx, DbContext, DbPools};
use cp_db::repos::c09::{BackupScheduleConfigDto, C09Repo};
use cp_http::common::async_trait;
use cp_http::common::{
    canonical_params_digest_str, compute_target_scope_digest, digest_str_to_bytes,
    with_request_id_layer, AppState, AuthAuthenticator, AuthRequestMetadata, AuthenticatedSession,
    PresentedCredential,
};
use cp_http::routes::build_router;
use cp_http::routes::c09::C09HttpServices;
use cp_jobs::operations::{
    claim_next_queued_job_if_allowed, create_encrypted_backup, enforce_backup_retention,
    ensure_backup_key_distinct_from_master, ensure_mutations_allowed, execute_isolated_restore,
    load_backup_key_ring, validate_backup_schedule, verify_backup_and_record,
    verify_backup_archive, LocalFilesystemBackupSink, OperationsReconciliationService,
    RestoreBackupRequest, TracingBackupFailureNotifier, CURRENT_EXPECTED_SCHEMA_VERSION,
};
use cp_providers::secrets::{KeyFilePolicy, MasterKey, MasterKeyRing};
use harness::{
    init_test_key_rings, insert_confirmation_token, make_principal, seed_rich_backup_fixture,
    send_raw_http, spawn_router, EphemeralPg,
};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::fs;
use std::sync::Arc;
use tempfile::TempDir;

#[test]
fn c09_contract_stub_compiles() {
    let req_id = cp_core::RequestId::new();
    assert!(req_id.0.starts_with("req_"));
}

#[tokio::test]
async fn c09_backup_verify_wrong_key_corrupt_and_schema_version_rejection() -> anyhow::Result<()> {
    let pg = EphemeralPg::start().await?;
    let admin_pool = pg.connect_admin_and_migrate().await?;
    let seed = seed_rich_backup_fixture(&admin_pool).await?;

    let tmp_secrets = TempDir::new()?;
    let tmp_backups = TempDir::new()?;
    let tmp_external = TempDir::new()?;
    let (master_ring, backup_ring) = init_test_key_rings(tmp_secrets.path())?;
    let master_key = master_ring.get_key(1).unwrap().clone();

    // Key separation enforcement: backup_key must never equal master_key or point to master_key file.
    let err_same_key = ensure_backup_key_distinct_from_master(&master_ring, Some(&master_key))
        .expect_err("identical master_key and backup_key must be rejected");
    assert_eq!(err_same_key.code, ErrorCode::EncryptionError);
    let err_master_file = load_backup_key_ring(
        tmp_secrets.path().join("master_key"),
        1,
        KeyFilePolicy::strict(),
    )
    .expect_err("loading master_key as backup_key must fail");
    assert_eq!(err_master_file.code, ErrorCode::EncryptionError);

    let pools = DbPools::connect_and_verify(&pg.pools_config()?).await?;
    let repo = C09Repo::with_system_pool(pools.app.clone(), pools.system.clone());
    let admin_principal = make_principal(seed.admin_id, "admin_c09", Role::SuperAdmin, true);

    let sink = LocalFilesystemBackupSink;
    let ext_uri = format!("file://{}", tmp_external.path().display());

    let summary = create_encrypted_backup(
        &repo,
        &pg.admin_url,
        tmp_backups.path(),
        &backup_ring,
        Some(&master_key),
        "manual",
        Some(&admin_principal),
        Some(&ext_uri),
        &sink,
        Some(&TracingBackupFailureNotifier),
    )
    .await?;

    assert!(summary.archive_path.exists());
    assert_eq!(
        summary.manifest.schema_version,
        CURRENT_EXPECTED_SCHEMA_VERSION
    );
    assert_eq!(summary.manifest.key_version, 1);
    assert_eq!(summary.manifest.backup_type, "manual");
    assert!(summary.manifest.external_storage_ref.is_some());
    assert_eq!(summary.manifest.tables_summary.get("users"), Some(&3));
    assert_eq!(summary.manifest.tables_summary.get("instances"), Some(&1));
    assert_eq!(summary.manifest.tables_summary.get("jobs"), Some(&2));

    let ext_file = tmp_external
        .path()
        .join(format!("{}.cpbak", summary.backup_id));
    assert!(ext_file.exists(), "external storage sync file must exist");

    // Verify succeeds without mutating live DB
    let verified = verify_backup_and_record(
        &repo,
        Some(&admin_principal),
        summary.backup_id,
        &summary.archive_path,
        &backup_ring,
        CURRENT_EXPECTED_SCHEMA_VERSION,
        Some(&TracingBackupFailureNotifier),
    )
    .await?;
    assert_eq!(verified.backup_id, summary.backup_id);

    let rec = repo
        .get_backup_by_id(Some(&admin_principal), summary.backup_id)
        .await?
        .expect("backup record exists");
    assert_eq!(rec.entity.status, BackupStatus::Verified);
    assert!(rec.entity.verified_at.is_some());

    // Wrong key (master_ring and random key) must be rejected
    let wrong_master_err = verify_backup_archive(
        &summary.archive_path,
        &master_ring,
        CURRENT_EXPECTED_SCHEMA_VERSION,
    )
    .expect_err("master_key must not decrypt backup_key archive");
    assert_eq!(wrong_master_err.code, ErrorCode::EncryptionError);

    let random_ring = MasterKeyRing::from_keys(1, [(1, MasterKey::generate()?)])?;
    let wrong_rand_err = verify_backup_archive(
        &summary.archive_path,
        &random_ring,
        CURRENT_EXPECTED_SCHEMA_VERSION,
    )
    .expect_err("wrong backup_key must fail verification");
    assert_eq!(wrong_rand_err.code, ErrorCode::EncryptionError);

    // Corrupted ciphertext must be rejected
    let corrupt_path = tmp_backups.path().join("corrupt.cpbak");
    let mut bytes = fs::read(&summary.archive_path)?;
    let last_idx = bytes.len() - 1;
    bytes[last_idx] ^= 0xAA;
    fs::write(&corrupt_path, &bytes)?;
    let corrupt_err =
        verify_backup_archive(&corrupt_path, &backup_ring, CURRENT_EXPECTED_SCHEMA_VERSION)
            .expect_err("corrupted ciphertext must fail AES-GCM tag verification");
    assert_eq!(corrupt_err.code, ErrorCode::EncryptionError);

    // Tampered header backup_id (AAD mismatch) must be rejected
    let tampered_header_path = tmp_backups.path().join("tamper_hdr.cpbak");
    let mut hdr_bytes = fs::read(&summary.archive_path)?;
    hdr_bytes[12] ^= 0x01;
    fs::write(&tampered_header_path, &hdr_bytes)?;
    let aad_err = verify_backup_archive(
        &tampered_header_path,
        &backup_ring,
        CURRENT_EXPECTED_SCHEMA_VERSION,
    )
    .expect_err("tampered archive header must fail AAD verification");
    assert_eq!(aad_err.code, ErrorCode::EncryptionError);

    // Incompatible schema version must be rejected
    let ver_err = verify_backup_archive(&summary.archive_path, &backup_ring, "99")
        .expect_err("incompatible schema_version must be rejected");
    assert_eq!(ver_err.code, ErrorCode::ResourceConflict);

    pools.close().await;
    admin_pool.close().await;
    pg.cleanup().await;
    Ok(())
}

#[tokio::test]
async fn c09_isolated_restore_fresh_pg17_and_post_restore_security_protocol() -> anyhow::Result<()>
{
    let pg_src = EphemeralPg::start().await?;
    let src_admin = pg_src.connect_admin_and_migrate().await?;
    let seed = seed_rich_backup_fixture(&src_admin).await?;

    let tmp_secrets = TempDir::new()?;
    let tmp_backups = TempDir::new()?;
    let (master_ring, backup_ring) = init_test_key_rings(tmp_secrets.path())?;
    let master_key = master_ring.get_key(1).unwrap().clone();

    let src_pools = DbPools::connect_and_verify(&pg_src.pools_config()?).await?;
    let src_repo = C09Repo::with_system_pool(src_pools.app.clone(), src_pools.system.clone());
    let admin_principal = make_principal(seed.admin_id, "admin_c09", Role::SuperAdmin, true);

    let summary = create_encrypted_backup(
        &src_repo,
        &pg_src.admin_url,
        tmp_backups.path(),
        &backup_ring,
        Some(&master_key),
        "manual",
        Some(&admin_principal),
        None,
        &LocalFilesystemBackupSink,
        None,
    )
    .await?;

    // Fresh EMPTY PostgreSQL 17 target database
    let pg_dst = EphemeralPg::start().await?;
    let dst_raw_pool = pg_dst.connect_admin_raw().await?;

    // Confirm target DB is genuinely empty before restore
    let users_exists: bool = sqlx::query_scalar("SELECT to_regclass('public.users') IS NOT NULL")
        .fetch_one(&dst_raw_pool)
        .await?;
    assert!(!users_exists, "target PG17 DB must start completely empty");

    // 1. Restore without maintenance_mode = true must be rejected BEFORE touching target DB
    let maint_err = execute_isolated_restore(
        &src_repo,
        Some(&admin_principal),
        &RestoreBackupRequest {
            archive_path: summary.archive_path.clone(),
            target_database_url: pg_dst.admin_url.clone(),
            backup_key_ring: backup_ring.clone(),
            master_key_for_check: Some(master_key.clone()),
            expected_schema_version: CURRENT_EXPECTED_SCHEMA_VERSION.to_string(),
            require_maintenance_mode: true,
            freeze_uncertain_grants: true,
            confirmed_unrevoked_grants: None,
            known_revoked_grants: None,
        },
        None,
    )
    .await
    .expect_err("restore without maintenance mode must fail");
    assert_eq!(maint_err.code, ErrorCode::ResourceConflict);

    // Enable maintenance mode
    src_repo
        .set_maintenance_mode(&admin_principal, true, Some("DR restore drill"))
        .await?;

    // 2. Wrong key / incompatible version must be rejected BEFORE touching target DB
    let wrong_key_ring = MasterKeyRing::from_keys(1, [(1, MasterKey::generate()?)])?;
    let wrong_key_err = execute_isolated_restore(
        &src_repo,
        Some(&admin_principal),
        &RestoreBackupRequest {
            archive_path: summary.archive_path.clone(),
            target_database_url: pg_dst.admin_url.clone(),
            backup_key_ring: wrong_key_ring,
            master_key_for_check: None,
            expected_schema_version: CURRENT_EXPECTED_SCHEMA_VERSION.to_string(),
            require_maintenance_mode: true,
            freeze_uncertain_grants: true,
            confirmed_unrevoked_grants: None,
            known_revoked_grants: None,
        },
        None,
    )
    .await
    .expect_err("wrong key must reject restore before modifying target DB");
    assert_eq!(wrong_key_err.code, ErrorCode::EncryptionError);

    let still_empty: bool = sqlx::query_scalar("SELECT to_regclass('public.users') IS NOT NULL")
        .fetch_one(&dst_raw_pool)
        .await?;
    assert!(
        !still_empty,
        "failed restore verification must leave target DB untouched"
    );

    // 3. Execute real isolated restore into fresh empty PG17 DB
    let restore_outcome = execute_isolated_restore(
        &src_repo,
        Some(&admin_principal),
        &RestoreBackupRequest {
            archive_path: summary.archive_path.clone(),
            target_database_url: pg_dst.admin_url.clone(),
            backup_key_ring: backup_ring.clone(),
            master_key_for_check: Some(master_key.clone()),
            expected_schema_version: CURRENT_EXPECTED_SCHEMA_VERSION.to_string(),
            require_maintenance_mode: true,
            freeze_uncertain_grants: true,
            confirmed_unrevoked_grants: None,
            known_revoked_grants: None,
        },
        None,
    )
    .await?;

    assert_eq!(restore_outcome.backup_id, summary.backup_id);
    assert!(restore_outcome.lockdown.mutations_paused);
    assert_eq!(restore_outcome.lockdown.sessions_revoked, 2);
    assert_eq!(restore_outcome.lockdown.api_tokens_revoked, 1);
    assert_eq!(restore_outcome.lockdown.users_token_version_bumped, 3);
    assert_eq!(restore_outcome.lockdown.confirmations_invalidated, 1);
    assert_eq!(restore_outcome.lockdown.grants_frozen, 2);
    assert_eq!(restore_outcome.lockdown.jobs_moved_to_verification, 1);
    assert_eq!(restore_outcome.lockdown.mutexes_cleared, 1);

    // Provision role passwords on restored fresh PG17 and verify data, ledger, jobs, & security lockdown
    pg_dst.provision_role_passwords(&dst_raw_pool).await?;
    let dst_pools = DbPools::connect_and_verify(&pg_dst.pools_config()?).await?;
    let dst_repo = C09Repo::with_system_pool(dst_pools.app.clone(), dst_pools.system.clone());

    // Verify operating mode is ReconcileOnly
    assert_eq!(
        dst_repo.get_reconciliation_mode().await?,
        SystemOperatingMode::ReconcileOnly
    );

    // Verify all data, ledger, and jobs are intact in restored PG17 DB
    let mut verify_tx =
        begin_rls_tx(&dst_pools.app, DbContext::for_principal(&admin_principal)).await?;

    let inst_name: String = sqlx::query_scalar("SELECT cloud_name FROM instances WHERE id = $1")
        .bind(seed.instance_id)
        .fetch_one(&mut *verify_tx)
        .await?;
    assert_eq!(inst_name, "cp-c09-box");

    let ledger_used: i64 = sqlx::query_scalar(
        "SELECT consumed_total_bytes FROM traffic_shared_pool_ledger WHERE cloud_account_id = $1",
    )
    .bind(seed.account_id)
    .fetch_one(&mut *verify_tx)
    .await?;
    assert_eq!(ledger_used, 3500);

    // Verify ALL pre-backup sessions (including exact seeded IDs) invalidated
    let active_sessions: i64 =
        sqlx::query_scalar("SELECT count(*) FROM user_sessions WHERE revoked_at IS NULL")
            .fetch_one(&mut *verify_tx)
            .await?;
    assert_eq!(
        active_sessions, 0,
        "ALL pre-backup sessions must be revoked"
    );
    let admin_sess_revoked: bool =
        sqlx::query_scalar("SELECT revoked_at IS NOT NULL FROM user_sessions WHERE id = $1")
            .bind(seed.session_admin_id)
            .fetch_one(&mut *verify_tx)
            .await?;
    let member_sess_revoked: bool =
        sqlx::query_scalar("SELECT revoked_at IS NOT NULL FROM user_sessions WHERE id = $1")
            .bind(seed.session_member_id)
            .fetch_one(&mut *verify_tx)
            .await?;
    assert!(admin_sess_revoked && member_sess_revoked);

    // Verify ALL pre-backup API tokens invalidated & token_version bumped
    let active_tokens: i64 =
        sqlx::query_scalar("SELECT count(*) FROM api_tokens WHERE revoked_at IS NULL")
            .fetch_one(&mut *verify_tx)
            .await?;
    assert_eq!(
        active_tokens, 0,
        "ALL pre-backup API tokens must be revoked"
    );
    let seeded_tok_revoked: bool =
        sqlx::query_scalar("SELECT revoked_at IS NOT NULL FROM api_tokens WHERE id = $1")
            .bind(seed.api_token_id)
            .fetch_one(&mut *verify_tx)
            .await?;
    assert!(seeded_tok_revoked);

    let min_tok_ver: i64 = sqlx::query_scalar("SELECT MIN(token_version) FROM users")
        .fetch_one(&mut *verify_tx)
        .await?;
    assert!(
        min_tok_ver >= 2,
        "users.token_version must be bumped on restore"
    );

    // Verify ALL unconsumed confirmations invalidated
    let unconsumed_confs: i64 =
        sqlx::query_scalar("SELECT count(*) FROM reauth_confirmations WHERE consumed_at IS NULL")
            .fetch_one(&mut *verify_tx)
            .await?;
    assert_eq!(
        unconsumed_confs, 0,
        "ALL pre-backup unconsumed confirmations must be invalidated"
    );
    let seeded_conf_consumed: bool = sqlx::query_scalar(
        "SELECT consumed_at IS NOT NULL FROM reauth_confirmations WHERE id = $1",
    )
    .bind(seed.confirmation_id)
    .fetch_one(&mut *verify_tx)
    .await?;
    assert!(seeded_conf_consumed);

    let countdown_status: String =
        sqlx::query_scalar("SELECT status FROM destruction_countdowns WHERE id = $1")
            .bind(seed.countdown_id)
            .fetch_one(&mut *verify_tx)
            .await?;
    assert_eq!(countdown_status, "waiting_manual_verification");

    // Verify unconfirmed grants frozen (`revocation_freeze`)
    let frozen_grants: i64 =
        sqlx::query_scalar("SELECT count(*) FROM user_account_grants WHERE status = 'frozen'")
            .fetch_one(&mut *verify_tx)
            .await?;
    assert_eq!(frozen_grants, 2);

    // Verify running job was parked in waiting_verification and queued job remains queued
    let running_status: String = sqlx::query_scalar("SELECT status FROM jobs WHERE id = $1")
        .bind(seed.running_job_id)
        .fetch_one(&mut *verify_tx)
        .await?;
    assert_eq!(running_status, "waiting_verification");

    let queued_status: String = sqlx::query_scalar("SELECT status FROM jobs WHERE id = $1")
        .bind(seed.queued_job_id)
        .fetch_one(&mut *verify_tx)
        .await?;
    assert_eq!(queued_status, "queued");

    verify_tx.commit().await?;

    // Verify mutations_paused = true BLOCKS stale queued job execution!
    let gate_err = ensure_mutations_allowed(&dst_repo)
        .await
        .expect_err("mutations_paused must block mutations");
    assert_eq!(gate_err.code, ErrorCode::ResourceConflict);

    let claim_blocked = claim_next_queued_job_if_allowed(&dst_repo, "worker-1", 60)
        .await
        .expect_err("stale queued job must NOT be claimed while mutations_paused = true");
    assert_eq!(claim_blocked.code, ErrorCode::ResourceConflict);

    // Cannot resume mutations before running read-only reconciliation (`BR-03` guard)
    let recon_svc = OperationsReconciliationService::new(dst_repo.clone());
    let early_resume = recon_svc
        .resume_mutations(&admin_principal, Some("too early"))
        .await
        .expect_err("cannot resume mutations before reconciliation completes");
    assert_eq!(early_resume.code, ErrorCode::ResourceConflict);

    // Run read-only reconciliation (`BR-02`)
    let rec_state = recon_svc
        .run_reconciliation(&admin_principal, None, true, true, Some("post-DR verify"))
        .await?;
    assert!(rec_state.mutations_paused);
    assert!(rec_state.last_reconciled_at.is_some());
    assert_eq!(rec_state.frozen_grants_count, 2);
    assert_eq!(rec_state.unknown_jobs_count, 1);
    assert_eq!(rec_state.reconciling_countdowns_count, 1);

    // Admin resolves frozen grants during reconciliation review
    recon_svc
        .resolve_frozen_grant(
            &admin_principal,
            GrantId(seed.grant_member_id),
            GrantStatus::Active,
        )
        .await?;
    recon_svc
        .resolve_frozen_grant(
            &admin_principal,
            GrantId(seed.grant_readonly_id),
            GrantStatus::Revoked,
        )
        .await?;

    // Resume mutations (`BR-03`)
    let resumed_state = recon_svc
        .resume_mutations(
            &admin_principal,
            Some("all grants and unknown jobs reviewed"),
        )
        .await?;
    assert!(!resumed_state.mutations_paused);
    assert_eq!(resumed_state.frozen_grants_count, 0);
    assert_eq!(
        dst_repo.get_reconciliation_mode().await?,
        SystemOperatingMode::Normal
    );

    // Now queued job can finally be claimed
    let claimed = claim_next_queued_job_if_allowed(&dst_repo, "worker-1", 60)
        .await?
        .expect("queued job should now be claimable after resume_mutations");
    assert_eq!(claimed.0, seed.queued_job_id);

    dst_pools.close().await;
    dst_raw_pool.close().await;
    src_pools.close().await;
    src_admin.close().await;
    pg_dst.cleanup().await;
    pg_src.cleanup().await;
    Ok(())
}

#[tokio::test]
async fn c09_retention_policy_min_7_integrity_and_billing_archive_guard() -> anyhow::Result<()> {
    // Schedule validation: minimum retention 7, valid cron
    assert!(validate_backup_schedule(&BackupScheduleConfigDto {
        enabled: true,
        cron_expr: "0 2 * * *".to_string(),
        retain_count: 6,
        external_storage_uri: None,
    })
    .is_err());
    assert!(validate_backup_schedule(&BackupScheduleConfigDto {
        enabled: true,
        cron_expr: "not-a-cron".to_string(),
        retain_count: 7,
        external_storage_uri: None,
    })
    .is_err());
    validate_backup_schedule(&BackupScheduleConfigDto::default())?;

    let pg = EphemeralPg::start().await?;
    let admin_pool = pg.connect_admin_and_migrate().await?;
    let seed = seed_rich_backup_fixture(&admin_pool).await?;
    let pools = DbPools::connect_and_verify(&pg.pools_config()?).await?;
    let repo = C09Repo::with_system_pool(pools.app.clone(), pools.system.clone());
    let admin_principal = make_principal(seed.admin_id, "admin_c09", Role::SuperAdmin, true);

    let tmp_secrets = TempDir::new()?;
    let tmp_backups = TempDir::new()?;
    let (master_ring, backup_ring) = init_test_key_rings(tmp_secrets.path())?;
    let master_key = master_ring.get_key(1).unwrap().clone();
    let sink = LocalFilesystemBackupSink;

    // Create 8 backups
    let mut created_ids = Vec::new();
    for _ in 0..8 {
        let s = create_encrypted_backup(
            &repo,
            &pg.admin_url,
            tmp_backups.path(),
            &backup_ring,
            Some(&master_key),
            "scheduled",
            Some(&admin_principal),
            None,
            &sink,
            None,
        )
        .await?;
        created_ids.push(s.backup_id);
    }

    // Corrupt newest retained backup and confirm retention purge ABORTS before deleting oldest
    let newest_path = tmp_backups
        .path()
        .join(format!("{}.cpbak", created_ids.last().unwrap()));
    let original_bytes = fs::read(&newest_path)?;
    let mut corrupted = original_bytes.clone();
    let tail = corrupted.len() - 1;
    corrupted[tail] ^= 0xFF;
    fs::write(&newest_path, &corrupted)?;

    let purge_aborted = enforce_backup_retention(
        &repo,
        Some(&admin_principal),
        tmp_backups.path(),
        &backup_ring,
        CURRENT_EXPECTED_SCHEMA_VERSION,
        7,
        &sink,
        None,
    )
    .await
    .expect_err("purge must abort if a retained backup fails integrity verification");
    assert_eq!(purge_aborted.code, ErrorCode::ResourceConflict);
    let oldest_path = tmp_backups.path().join(format!("{}.cpbak", created_ids[0]));
    assert!(
        oldest_path.exists(),
        "oldest backup must not be deleted when purge aborts"
    );

    // Restore valid bytes -> retention purge verifies 7 copies and purges oldest 1
    fs::write(&newest_path, &original_bytes)?;
    let report = enforce_backup_retention(
        &repo,
        Some(&admin_principal),
        tmp_backups.path(),
        &backup_ring,
        CURRENT_EXPECTED_SCHEMA_VERSION,
        7,
        &sink,
        None,
    )
    .await?;
    assert_eq!(report.retained_verified_count, 7);
    assert_eq!(report.purged_count, 1);
    assert!(!oldest_path.exists());

    // Billing archive verification guard before pruning traffic_metric_buckets_300s
    let mut tx = begin_rls_tx(&pools.app, DbContext::for_principal(&admin_principal)).await?;
    sqlx::query(
        "INSERT INTO billing_period_archives (billing_period_month, archive_status)
         VALUES ('2025-01-01'::date, 'open')",
    )
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;

    let prune_blocked = repo
        .verify_archive_before_retention_prune(
            "traffic_metric_buckets_300s",
            Utc::now() - ChronoDuration::days(45),
        )
        .await
        .expect_err("must block pruning when billing archive is not archived_verified");
    assert_eq!(prune_blocked.code, ErrorCode::ResourceConflict);

    let mut tx2 = begin_rls_tx(&pools.app, DbContext::for_principal(&admin_principal)).await?;
    sqlx::query(
        "UPDATE billing_period_archives
         SET archive_status = 'archived_verified', archived_at = now()
         WHERE billing_period_month = '2025-01-01'::date",
    )
    .execute(&mut *tx2)
    .await?;
    tx2.commit().await?;

    repo.verify_archive_before_retention_prune(
        "traffic_metric_buckets_300s",
        Utc::now() - ChronoDuration::days(45),
    )
    .await?;

    pools.close().await;
    admin_pool.close().await;
    pg.cleanup().await;
    Ok(())
}

#[derive(Clone)]
struct TestAuth {
    principals: BTreeMap<String, AuthPrincipal>,
}

#[async_trait]
impl AuthAuthenticator for TestAuth {
    async fn authenticate(
        &self,
        credential: &PresentedCredential,
        _meta: &AuthRequestMetadata,
    ) -> cp_core::CoreResult<AuthenticatedSession> {
        match credential {
            PresentedCredential::BearerToken(tok) => {
                if let Some(p) = self.principals.get(tok) {
                    Ok(AuthenticatedSession {
                        principal: p.clone(),
                        csrf_token: None,
                    })
                } else {
                    Err(CoreError::new(ErrorCode::Unauthorized, "invalid token"))
                }
            }
            PresentedCredential::SessionCookie { .. } => {
                Err(CoreError::new(ErrorCode::Unauthorized, "unused in test"))
            }
        }
    }
}

#[tokio::test]
async fn c09_http_routes_rbac_reauth_confirmation_maintenance_metrics_and_reconcile(
) -> anyhow::Result<()> {
    let pg_src = EphemeralPg::start().await?;
    let src_admin = pg_src.connect_admin_and_migrate().await?;
    let seed = seed_rich_backup_fixture(&src_admin).await?;
    let src_pools = DbPools::connect_and_verify(&pg_src.pools_config()?).await?;

    let pg_dst = EphemeralPg::start().await?;
    let dst_raw_pool = pg_dst.connect_admin_raw().await?;

    let tmp_secrets = TempDir::new()?;
    let tmp_backups = TempDir::new()?;
    let (master_ring, backup_ring) = init_test_key_rings(tmp_secrets.path())?;
    let master_key = master_ring.get_key(1).unwrap().clone();

    let repo = C09Repo::with_system_pool(src_pools.app.clone(), src_pools.system.clone());
    let services = Arc::new(
        C09HttpServices::new(repo.clone(), tmp_backups.path())
            .with_database_url(pg_src.admin_url.clone())
            .with_target_restore_database_url(pg_dst.admin_url.clone())
            .with_backup_key_ring(backup_ring)
            .with_master_key_for_check(master_key),
    );

    let mut principals = BTreeMap::new();
    let admin_reauth = make_principal(seed.admin_id, "admin_c09", Role::SuperAdmin, true);
    let admin_stale = make_principal(seed.admin_id, "admin_c09", Role::SuperAdmin, false);
    let member = make_principal(seed.member_id, "member_c09", Role::Member, true);
    let readonly = make_principal(seed.readonly_id, "ro_c09", Role::Readonly, true);

    principals.insert("tok_admin_reauth".to_string(), admin_reauth.clone());
    principals.insert("tok_admin_stale".to_string(), admin_stale);
    principals.insert("tok_member".to_string(), member);
    principals.insert("tok_ro".to_string(), readonly);

    let app_state = AppState::default().with_authenticator(Arc::new(TestAuth { principals }));
    let router = with_request_id_layer(
        build_router(app_state).layer(cp_http::common::axum::Extension(services)),
    );
    let addr = spawn_router(router).await;

    // 1. /system/info accessible by member/readonly/super_admin, 401 unauth
    let info_unauth = send_raw_http(addr, "GET", "/api/v1/system/info", &[], "").await;
    assert_eq!(info_unauth.status, 401);
    let info_ro = send_raw_http(
        addr,
        "GET",
        "/api/v1/system/info",
        &[("Authorization", "Bearer tok_ro")],
        "",
    )
    .await;
    assert_eq!(info_ro.status, 200);
    let info_json: Value = serde_json::from_str(&info_ro.body)?;
    assert_eq!(info_json["bootstrapped"], true);
    assert_eq!(info_json["maintenance_mode"], false);

    // 2. /system/metrics restricted to super_admin; exports Prometheus + JSON operational metrics
    let metrics_member = send_raw_http(
        addr,
        "GET",
        "/api/v1/system/metrics",
        &[("Authorization", "Bearer tok_member")],
        "",
    )
    .await;
    assert_eq!(metrics_member.status, 403);

    // 3. Create encrypted backup over HTTP with Idempotency-Key + replay
    let create_res = send_raw_http(
        addr,
        "POST",
        "/api/v1/system/backups",
        &[
            ("Authorization", "Bearer tok_admin_reauth"),
            ("Content-Type", "application/json"),
            ("Idempotency-Key", "idem-create-backup-001"),
        ],
        r#"{"backup_type":"manual"}"#,
    )
    .await;
    assert_eq!(create_res.status, 202, "body: {}", create_res.body);
    let create_json: Value = serde_json::from_str(&create_res.body)?;
    let backup_id_str = create_json["backup_id"].as_str().unwrap().to_string();

    let replay_res = send_raw_http(
        addr,
        "POST",
        "/api/v1/system/backups",
        &[
            ("Authorization", "Bearer tok_admin_reauth"),
            ("Content-Type", "application/json"),
            ("Idempotency-Key", "idem-create-backup-001"),
        ],
        r#"{"backup_type":"manual"}"#,
    )
    .await;
    assert_eq!(replay_res.status, 202);
    assert_eq!(
        replay_res
            .headers
            .get("x-idempotency-replayed")
            .map(String::as_str),
        Some("idem-create-backup-001")
    );

    // List and verify backup
    let list_res = send_raw_http(
        addr,
        "GET",
        "/api/v1/system/backups?limit=10",
        &[("Authorization", "Bearer tok_admin_reauth")],
        "",
    )
    .await;
    assert_eq!(list_res.status, 200);
    let list_json: Value = serde_json::from_str(&list_res.body)?;
    assert_eq!(list_json["items"].as_array().unwrap().len(), 1);

    let verify_res = send_raw_http(
        addr,
        "POST",
        &format!("/api/v1/system/backups/{backup_id_str}/verify"),
        &[("Authorization", "Bearer tok_admin_reauth")],
        "",
    )
    .await;
    assert_eq!(verify_res.status, 202);

    // Schedule validation: < 7 fails with 422; >= 7 succeeds
    let bad_sched = send_raw_http(
        addr,
        "PUT",
        "/api/v1/system/backups/schedule",
        &[
            ("Authorization", "Bearer tok_admin_reauth"),
            ("Content-Type", "application/json"),
        ],
        r#"{"enabled":true,"cron_expr":"0 2 * * *","retain_count":3,"external_storage_uri":null}"#,
    )
    .await;
    assert_eq!(bad_sched.status, 422);

    let good_sched = send_raw_http(
        addr,
        "PUT",
        "/api/v1/system/backups/schedule",
        &[
            ("Authorization", "Bearer tok_admin_reauth"),
            ("Content-Type", "application/json"),
        ],
        r#"{"enabled":true,"cron_expr":"0 3 * * *","retain_count":7,"external_storage_uri":null}"#,
    )
    .await;
    assert_eq!(good_sched.status, 200);

    // Metrics Prometheus + JSON reflect DB operational gauges (queue, throttles, breaker, backup)
    let prom_res = send_raw_http(
        addr,
        "GET",
        "/api/v1/system/metrics",
        &[("Authorization", "Bearer tok_admin_reauth")],
        "",
    )
    .await;
    assert_eq!(prom_res.status, 200);
    for expected_metric in [
        "cloudpilot_http_requests_total",
        "cloudpilot_http_request_duration_ms_bucket",
        "cloudpilot_process_resident_memory_bytes",
        "cloudpilot_process_cpu_seconds_total",
        "cloudpilot_db_pool_acquire_wait_ms_total",
        "cloudpilot_job_queue_depth 1",
        "cloudpilot_job_oldest_age_seconds",
        "cloudpilot_collector_coverage_ratio",
        "cloudpilot_cloud_throttled_total 1",
        "cloudpilot_breaker_trips_total 1",
        "cloudpilot_notification_failures_total 0",
        "cloudpilot_last_backup_timestamp_seconds",
    ] {
        assert!(
            prom_res.body.contains(expected_metric),
            "missing metric '{expected_metric}' in:\n{}",
            prom_res.body
        );
    }

    let json_metrics = send_raw_http(
        addr,
        "GET",
        "/api/v1/system/metrics?format=json",
        &[("Authorization", "Bearer tok_admin_reauth")],
        "",
    )
    .await;
    assert_eq!(json_metrics.status, 200);
    let m_val: Value = serde_json::from_str(&json_metrics.body)?;
    assert_eq!(m_val["tasks"]["queue_depth"], 1);
    assert_eq!(m_val["operations"]["cloud_throttled_total"], 1);
    assert_eq!(m_val["operations"]["breaker_trips_total"], 1);

    // 4. Restore guards: missing confirmation, stale reauth, missing maintenance mode
    let restore_body = r#"{"enable_maintenance_mode":true,"confirm_session_revocation":true,"freeze_uncertain_grants":true}"#;

    let no_conf = send_raw_http(
        addr,
        "POST",
        &format!("/api/v1/system/backups/{backup_id_str}/restore"),
        &[
            ("Authorization", "Bearer tok_admin_reauth"),
            ("Content-Type", "application/json"),
        ],
        restore_body,
    )
    .await;
    assert_eq!(no_conf.status, 403);

    let stale_reauth = send_raw_http(
        addr,
        "POST",
        &format!("/api/v1/system/backups/{backup_id_str}/restore"),
        &[
            ("Authorization", "Bearer tok_admin_stale"),
            ("Content-Type", "application/json"),
            ("X-Confirmation-Token", "confirm_token_placeholder_123456"),
        ],
        restore_body,
    )
    .await;
    assert_eq!(stale_reauth.status, 403);

    // Issue confirmation token for restore, try without maintenance mode -> 409
    let target_digest =
        digest_str_to_bytes(&compute_target_scope_digest(&[ResourceGenerationRef {
            resource_type: ResourceKind::Backup,
            resource_id: backup_id_str.clone(),
            generation: 1,
        }])?)?;
    let restore_params_digest = digest_str_to_bytes(&canonical_params_digest_str(&json!({
        "enable_maintenance_mode": true,
        "confirm_session_revocation": true,
        "freeze_uncertain_grants": true,
    }))?)?;
    let restore_tok = "confirm_restore_token_c09_0123456789";
    insert_confirmation_token(
        &src_admin,
        seed.admin_id,
        restore_tok,
        "system.backup.restore",
        &target_digest,
        &restore_params_digest,
    )
    .await?;

    let no_maint = send_raw_http(
        addr,
        "POST",
        &format!("/api/v1/system/backups/{backup_id_str}/restore"),
        &[
            ("Authorization", "Bearer tok_admin_reauth"),
            ("Content-Type", "application/json"),
            ("X-Confirmation-Token", restore_tok),
        ],
        restore_body,
    )
    .await;
    assert_eq!(no_maint.status, 409);

    // Enable maintenance mode via HTTP
    let empty_target = digest_str_to_bytes(&compute_target_scope_digest(&[])?)?;
    let maint_params = digest_str_to_bytes(&canonical_params_digest_str(&json!({
        "enabled": true,
        "reason": "C09 HTTP restore drill",
    }))?)?;
    let maint_tok = "confirm_maint_token_c09_0123456789";
    insert_confirmation_token(
        &src_admin,
        seed.admin_id,
        maint_tok,
        "system.maintenance.set",
        &empty_target,
        &maint_params,
    )
    .await?;

    let maint_res = send_raw_http(
        addr,
        "POST",
        "/api/v1/system/maintenance",
        &[
            ("Authorization", "Bearer tok_admin_reauth"),
            ("Content-Type", "application/json"),
            ("X-Confirmation-Token", maint_tok),
        ],
        r#"{"enabled":true,"reason":"C09 HTTP restore drill"}"#,
    )
    .await;
    assert_eq!(maint_res.status, 200, "body: {}", maint_res.body);

    // Execute restore via HTTP -> 202
    let restore_res = send_raw_http(
        addr,
        "POST",
        &format!("/api/v1/system/backups/{backup_id_str}/restore"),
        &[
            ("Authorization", "Bearer tok_admin_reauth"),
            ("Content-Type", "application/json"),
            ("X-Confirmation-Token", restore_tok),
        ],
        restore_body,
    )
    .await;
    assert_eq!(restore_res.status, 202, "body: {}", restore_res.body);
    let restore_json: Value = serde_json::from_str(&restore_res.body)?;
    assert_eq!(restore_json["lockdown"]["mutations_paused"], true);
    assert_eq!(restore_json["lockdown"]["sessions_revoked"], 2);
    assert_eq!(restore_json["lockdown"]["api_tokens_revoked"], 1);

    // Replay of consumed confirmation token must be rejected with 403
    let replay_conf = send_raw_http(
        addr,
        "POST",
        &format!("/api/v1/system/backups/{backup_id_str}/restore"),
        &[
            ("Authorization", "Bearer tok_admin_reauth"),
            ("Content-Type", "application/json"),
            ("X-Confirmation-Token", restore_tok),
        ],
        restore_body,
    )
    .await;
    assert_eq!(replay_conf.status, 403);

    // 5. Reconciliation HTTP endpoints on source control repo
    let recon_get = send_raw_http(
        addr,
        "GET",
        "/api/v1/system/reconciliation",
        &[("Authorization", "Bearer tok_admin_reauth")],
        "",
    )
    .await;
    assert_eq!(recon_get.status, 200);

    let run_tok = "confirm_recon_run_c09_0123456789";
    let run_params = digest_str_to_bytes(&canonical_params_digest_str(&json!({
        "account_ids": Value::Null,
        "include_dns": true,
        "include_jobs": true,
        "reason": "HTTP recon",
    }))?)?;
    insert_confirmation_token(
        &src_admin,
        seed.admin_id,
        run_tok,
        "system.reconciliation.run",
        &empty_target,
        &run_params,
    )
    .await?;

    let run_res = send_raw_http(
        addr,
        "POST",
        "/api/v1/system/reconciliation/run",
        &[
            ("Authorization", "Bearer tok_admin_reauth"),
            ("Content-Type", "application/json"),
            ("X-Confirmation-Token", run_tok),
        ],
        r#"{"include_dns":true,"include_jobs":true,"reason":"HTTP recon"}"#,
    )
    .await;
    assert_eq!(run_res.status, 202, "body: {}", run_res.body);

    let resume_tok = "confirm_recon_resume_c09_0123456789";
    let resume_params = digest_str_to_bytes(&canonical_params_digest_str(&json!({
        "confirm_reconciliation_reviewed": true,
        "note": "verified",
    }))?)?;
    insert_confirmation_token(
        &src_admin,
        seed.admin_id,
        resume_tok,
        "system.reconciliation.resume",
        &empty_target,
        &resume_params,
    )
    .await?;

    let resume_res = send_raw_http(
        addr,
        "POST",
        "/api/v1/system/reconciliation/resume-mutations",
        &[
            ("Authorization", "Bearer tok_admin_reauth"),
            ("Content-Type", "application/json"),
            ("X-Confirmation-Token", resume_tok),
        ],
        r#"{"confirm_reconciliation_reviewed":true,"note":"verified"}"#,
    )
    .await;
    assert_eq!(resume_res.status, 200, "body: {}", resume_res.body);
    let resume_json: Value = serde_json::from_str(&resume_res.body)?;
    assert_eq!(resume_json["mutations_paused"], false);

    // Confirm pg_dst actually has restored data
    let dst_users: i64 = sqlx::query_scalar("SELECT count(*) FROM users")
        .fetch_one(&dst_raw_pool)
        .await?;
    assert_eq!(dst_users, 3);

    dst_raw_pool.close().await;
    src_pools.close().await;
    src_admin.close().await;
    pg_dst.cleanup().await;
    pg_src.cleanup().await;
    Ok(())
}
