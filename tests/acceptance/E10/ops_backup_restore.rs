use super::harness::{
    init_test_key_rings, insert_confirmation_token, make_principal, read_repo_utf8,
    seed_ops_fixture, send_raw_http, EphemeralPg,
};
use chrono::{Duration as ChronoDuration, NaiveDate, Utc};
use cp_core::{
    AccountId, AuthPrincipal, BackupId, BackupRepo, CloudCallContext, CoreError, ErrorCode,
    InstancePowerState, IpAddressType, JobQueue, LightsailClient, MaintenanceAndReconciliationRepo,
    ReconciliationService, RequestId, ResourceGenerationRef, ResourceKind, Role,
    SystemOperatingMode,
};
use cp_db::db::{DbContext, DbPools};
use cp_db::repos::c01::C01Repo;
use cp_db::repos::c02::C02Repo;
use cp_db::repos::c06::C06Repo;
use cp_db::repos::c07::C07Repo;
use cp_db::repos::c09::{BackupScheduleConfigDto, C09Repo, ReconcileJobRow};
use cp_domain::authz::{AuthzAction, C02AuthzService, PrincipalAuthzState, RevocationBroadcaster};
use cp_domain::identity::crypto::sha256_bytes as id_sha256;
use cp_http::common::async_trait;
use cp_http::common::{
    canonical_params_digest_str, compute_target_scope_digest, digest_str_to_bytes,
    with_request_id_layer, AppState, AuthAuthenticator, AuthRequestMetadata, AuthenticatedSession,
    PresentedCredential,
};
use cp_http::routes::build_router;
use cp_http::routes::c09::C09HttpServices;
use cp_jobs::jobs::PgJobQueue;
use cp_jobs::operations::{
    claim_next_queued_job_if_allowed, create_encrypted_backup, enforce_backup_retention,
    ensure_backup_key_distinct_from_master, ensure_mutations_allowed, execute_isolated_restore,
    load_backup_key_ring, sha256_bytes, validate_backup_schedule, BackupFailureNotifier,
    BackupStorageSink, CloudReconcileProbe, LocalFilesystemBackupSink,
    OperationsReconciliationService, ReconcileProbeOutcome, RestoreBackupRequest,
    TracingBackupFailureNotifier, CURRENT_EXPECTED_SCHEMA_VERSION,
};
use cp_providers::secrets::KeyFilePolicy;
use cp_sim::SimAwsSuite;
use serde_json::json;
use std::collections::BTreeMap;
use std::fs;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Instant;
use tempfile::TempDir;
use tokio::net::TcpListener;
use uuid::Uuid;

#[derive(Clone)]
struct MapAuthenticator {
    principals: BTreeMap<String, AuthPrincipal>,
}

#[async_trait]
impl AuthAuthenticator for MapAuthenticator {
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

async fn spawn_router_addr(router: cloudpilot::runtime::Router) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = cp_http::common::axum::serve(listener, router).await;
    });
    addr
}

#[tokio::test]
async fn ops_backup_encryption_retention_rto() -> anyhow::Result<()> {
    let readme = read_repo_utf8("deploy/README.md");
    assert!(readme.contains("永久无法解密恢复"));
    assert!(validate_backup_schedule(&BackupScheduleConfigDto {
        enabled: true,
        cron_expr: "0 2 * * *".to_string(),
        retain_count: 6,
        external_storage_uri: None,
    })
    .is_err());
    validate_backup_schedule(&BackupScheduleConfigDto::default())?;

    let tmp_secrets = TempDir::new()?;
    let tmp_backups = TempDir::new()?;
    let tmp_external = TempDir::new()?;
    let (master_ring, backup_ring) = init_test_key_rings(tmp_secrets.path())?;
    let master_key = master_ring.get_key(1).unwrap().clone();

    assert_eq!(
        ensure_backup_key_distinct_from_master(&master_ring, Some(&master_key))
            .unwrap_err()
            .code,
        ErrorCode::EncryptionError
    );
    assert_eq!(
        load_backup_key_ring(
            tmp_secrets.path().join("master_key"),
            1,
            KeyFilePolicy::strict()
        )
        .unwrap_err()
        .code,
        ErrorCode::EncryptionError
    );

    let pg = EphemeralPg::start().await?;
    let admin_pool = pg.connect_admin_and_migrate().await?;
    let seed = seed_ops_fixture(&admin_pool).await?;
    let pools = DbPools::connect_and_verify(&pg.pools_config()?).await?;
    let repo = C09Repo::with_system_pool(pools.app.clone(), pools.system.clone());
    let admin_principal = make_principal(seed.admin_id, "e10_admin", Role::SuperAdmin, true);
    let sink = LocalFilesystemBackupSink;
    let ext_uri = format!("file://{}", tmp_external.path().display());

    let mut created = Vec::new();
    for i in 0..10 {
        let btype = if i == 0 { "manual" } else { "scheduled" };
        let s = create_encrypted_backup(
            &repo,
            &pg.admin_url,
            tmp_backups.path(),
            &backup_ring,
            Some(&master_key),
            btype,
            Some(&admin_principal),
            Some(&ext_uri),
            &sink,
            Some(&TracingBackupFailureNotifier),
        )
        .await?;
        assert!(s.archive_path.exists());
        assert!(tmp_external
            .path()
            .join(format!("{}.cpbak", s.backup_id))
            .exists());
        created.push(s);
    }

    let retention_report = enforce_backup_retention(
        &repo,
        Some(&admin_principal),
        tmp_backups.path(),
        &backup_ring,
        CURRENT_EXPECTED_SCHEMA_VERSION,
        7,
        &sink,
        Some(&TracingBackupFailureNotifier),
    )
    .await?;
    assert_eq!(retention_report.retained_verified_count, 7);
    assert_eq!(retention_report.purged_count, 3);
    for old in &created[..3] {
        assert!(!old.archive_path.exists());
    }
    for kept in &created[3..] {
        assert!(kept.archive_path.exists());
    }

    {
        let mut tx = admin_pool.begin().await?;
        sqlx::query("SET LOCAL ROLE cp_migrator")
            .execute(&mut *tx)
            .await?;
        sqlx::query(
            "SELECT set_config('app.current_user_id', $1, true),
                    set_config('app.current_role', 'super_admin', true)",
        )
        .bind(seed.admin_id.0.to_string())
        .execute(&mut *tx)
        .await?;

        sqlx::query(
            "INSERT INTO instances (
                id, cloud_account_id, tenant_user_id, aws_account_id, region,
                cloud_name, display_alias, arn, resource_generation, platform,
                blueprint_id, bundle_id, ownership_status, power_state, lifecycle_state
             )
             SELECT gen_random_uuid(), $1, $2, $3, 'us-east-1',
                    'scale-inst-' || g, 'scale-' || g,
                    'arn:aws:lightsail:us-east-1:112233445566:Instance/scale-inst-' || g,
                    1, 'linux', 'ubuntu_24_04', 'nano_3_0', 'assigned', 'running', 'active'
             FROM generate_series(1, 1000) AS g",
        )
        .bind(seed.account_id.0)
        .bind(seed.member_a_id.0)
        .bind(&seed.aws_account_id.0)
        .execute(&mut *tx)
        .await?;

        sqlx::query(
            "INSERT INTO audit_logs (
                actor_user_id, auth_identity_type, entry_point, action, outcome
             )
             SELECT $1, 'session', 'cli', 'scale.probe', 'succeeded'
             FROM generate_series(1, 50000)",
        )
        .bind(seed.admin_id.0)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
    }

    let backup_started = Instant::now();
    let scale_backup = create_encrypted_backup(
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
    let backup_elapsed = backup_started.elapsed();

    let pg_rto = EphemeralPg::start().await?;
    let rto_started = Instant::now();
    let restore_out = execute_isolated_restore(
        &repo,
        Some(&admin_principal),
        &RestoreBackupRequest {
            archive_path: scale_backup.archive_path.clone(),
            target_database_url: pg_rto.admin_url.clone(),
            backup_key_ring: backup_ring,
            master_key_for_check: Some(master_key),
            expected_schema_version: CURRENT_EXPECTED_SCHEMA_VERSION.to_string(),
            require_maintenance_mode: false,
            freeze_uncertain_grants: true,
            confirmed_unrevoked_grants: None,
            known_revoked_grants: None,
        },
        Some(&TracingBackupFailureNotifier),
    )
    .await?;
    let rto_elapsed = rto_started.elapsed();

    assert_eq!(restore_out.backup_id, scale_backup.backup_id);
    assert!(backup_elapsed.as_secs() < 60);
    assert!(rto_elapsed.as_secs() < 3600);

    let rto_pool = pg_rto.connect_admin_raw().await?;
    let restored_instances: i64 = sqlx::query_scalar("SELECT count(*) FROM instances")
        .fetch_one(&rto_pool)
        .await?;
    assert_eq!(restored_instances, 1003);
    let restored_audits: i64 = sqlx::query_scalar("SELECT count(*) FROM audit_logs")
        .fetch_one(&rto_pool)
        .await?;
    assert!(restored_audits >= 50_000);

    rto_pool.close().await;
    pools.close().await;
    admin_pool.close().await;
    pg_rto.cleanup().await;
    pg.cleanup().await;
    Ok(())
}

#[tokio::test]
async fn ops_restore_prechecks_authz() -> anyhow::Result<()> {
    let pg_src = EphemeralPg::start().await?;
    let src_admin = pg_src.connect_admin_and_migrate().await?;
    let seed = seed_ops_fixture(&src_admin).await?;
    let src_pools = DbPools::connect_and_verify(&pg_src.pools_config()?).await?;

    let pg_dst = EphemeralPg::start().await?;
    let dst_raw = pg_dst.connect_admin_raw().await?;

    let tmp_secrets = TempDir::new()?;
    let tmp_wrong = TempDir::new()?;
    let tmp_backups = TempDir::new()?;
    let (master_ring, backup_ring) = init_test_key_rings(tmp_secrets.path())?;
    let (_, wrong_backup_ring) = init_test_key_rings(tmp_wrong.path())?;
    let master_key = master_ring.get_key(1).unwrap().clone();

    let repo = C09Repo::with_system_pool(src_pools.app.clone(), src_pools.system.clone());
    let admin_reauth = make_principal(seed.admin_id, "e10_admin", Role::SuperAdmin, true);
    let admin_stale = make_principal(seed.admin_id, "e10_admin", Role::SuperAdmin, false);
    let member = make_principal(seed.member_a_id, "e10_member_a", Role::Member, true);
    let readonly = make_principal(seed.readonly_id, "e10_readonly", Role::Readonly, true);

    let summary = create_encrypted_backup(
        &repo,
        &pg_src.admin_url,
        tmp_backups.path(),
        &backup_ring,
        Some(&master_key),
        "manual",
        Some(&admin_reauth),
        None,
        &LocalFilesystemBackupSink,
        None,
    )
    .await?;

    let services = Arc::new(
        C09HttpServices::new(repo.clone(), tmp_backups.path())
            .with_database_url(pg_src.admin_url.clone())
            .with_target_restore_database_url(pg_dst.admin_url.clone())
            .with_backup_key_ring(backup_ring.clone())
            .with_master_key_for_check(master_key.clone()),
    );

    let mut principals = BTreeMap::new();
    principals.insert("tok_admin_reauth".to_string(), admin_reauth.clone());
    principals.insert("tok_admin_stale".to_string(), admin_stale);
    principals.insert("tok_member".to_string(), member);
    principals.insert("tok_ro".to_string(), readonly);

    let app_state =
        AppState::default().with_authenticator(Arc::new(MapAuthenticator { principals }));
    let router = with_request_id_layer(
        build_router(app_state).layer(cp_http::common::axum::Extension(services)),
    );
    let addr = spawn_router_addr(router).await;

    let backup_id_str = summary.backup_id.to_string();
    let restore_body = json!({
        "enable_maintenance_mode": true,
        "confirm_session_revocation": true,
        "freeze_uncertain_grants": true,
    })
    .to_string();

    for tok in ["tok_member", "tok_ro"] {
        let list_res = send_raw_http(
            addr,
            "GET",
            "/api/v1/system/backups",
            &[("Authorization", &format!("Bearer {tok}"))],
            "",
        )
        .await?;
        assert_eq!(list_res.status, 403);

        let rest_res = send_raw_http(
            addr,
            "POST",
            &format!("/api/v1/system/backups/{backup_id_str}/restore"),
            &[
                ("Authorization", &format!("Bearer {tok}")),
                ("Content-Type", "application/json"),
                ("X-Confirmation-Token", "confirm_non_admin_0123456789"),
            ],
            &restore_body,
        )
        .await?;
        assert_eq!(rest_res.status, 403);
    }

    let stale_res = send_raw_http(
        addr,
        "POST",
        &format!("/api/v1/system/backups/{backup_id_str}/restore"),
        &[
            ("Authorization", "Bearer tok_admin_stale"),
            ("Content-Type", "application/json"),
            ("X-Confirmation-Token", "confirm_stale_admin_0123456"),
        ],
        &restore_body,
    )
    .await?;
    assert_eq!(stale_res.status, 403);
    assert!(stale_res.body.contains("REAUTH_REQUIRED"));

    let no_conf_res = send_raw_http(
        addr,
        "POST",
        &format!("/api/v1/system/backups/{backup_id_str}/restore"),
        &[
            ("Authorization", "Bearer tok_admin_reauth"),
            ("Content-Type", "application/json"),
        ],
        &restore_body,
    )
    .await?;
    assert_eq!(no_conf_res.status, 403);
    assert!(no_conf_res.body.contains("CONFIRMATION_REQUIRED"));

    let empty_target =
        digest_str_to_bytes(&compute_target_scope_digest(&[ResourceGenerationRef {
            resource_type: ResourceKind::Backup,
            resource_id: backup_id_str.clone(),
            generation: 1,
        }])?)?;
    let restore_params = digest_str_to_bytes(&canonical_params_digest_str(&json!({
        "enable_maintenance_mode": true,
        "confirm_session_revocation": true,
        "freeze_uncertain_grants": true,
    }))?)?;
    let restore_tok = "confirm_e10_restore_precheck_12345";
    insert_confirmation_token(
        &src_admin,
        seed.admin_id,
        restore_tok,
        "system.backup.restore",
        &empty_target,
        &restore_params,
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
        &restore_body,
    )
    .await?;
    assert_eq!(no_maint.status, 409);

    repo.set_maintenance_mode(&admin_reauth, true, Some("E10 precheck"))
        .await?;

    let err_wrong = execute_isolated_restore(
        &repo,
        Some(&admin_reauth),
        &RestoreBackupRequest {
            archive_path: summary.archive_path.clone(),
            target_database_url: pg_dst.admin_url.clone(),
            backup_key_ring: wrong_backup_ring,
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
    .unwrap_err();
    assert_eq!(err_wrong.code, ErrorCode::EncryptionError);

    let err_ver = execute_isolated_restore(
        &repo,
        Some(&admin_reauth),
        &RestoreBackupRequest {
            archive_path: summary.archive_path.clone(),
            target_database_url: pg_dst.admin_url.clone(),
            backup_key_ring: backup_ring.clone(),
            master_key_for_check: Some(master_key.clone()),
            expected_schema_version: "9999".to_string(),
            require_maintenance_mode: true,
            freeze_uncertain_grants: true,
            confirmed_unrevoked_grants: None,
            known_revoked_grants: None,
        },
        None,
    )
    .await
    .unwrap_err();
    assert_eq!(err_ver.code, ErrorCode::ResourceConflict);

    let tampered_path = tmp_backups.path().join("tampered.cpbak");
    let mut raw_bytes = fs::read(&summary.archive_path)?;
    let last = raw_bytes.len() - 1;
    raw_bytes[last] ^= 0xAA;
    fs::write(&tampered_path, &raw_bytes)?;

    let err_tampered = execute_isolated_restore(
        &repo,
        Some(&admin_reauth),
        &RestoreBackupRequest {
            archive_path: tampered_path,
            target_database_url: pg_dst.admin_url.clone(),
            backup_key_ring: backup_ring,
            master_key_for_check: Some(master_key),
            expected_schema_version: CURRENT_EXPECTED_SCHEMA_VERSION.to_string(),
            require_maintenance_mode: true,
            freeze_uncertain_grants: true,
            confirmed_unrevoked_grants: None,
            known_revoked_grants: None,
        },
        None,
    )
    .await
    .unwrap_err();
    assert_eq!(err_tampered.code, ErrorCode::EncryptionError);

    let dst_empty: bool = sqlx::query_scalar("SELECT to_regclass('public.users') IS NOT NULL")
        .fetch_one(&dst_raw)
        .await?;
    assert!(!dst_empty);

    dst_raw.close().await;
    src_pools.close().await;
    src_admin.close().await;
    pg_dst.cleanup().await;
    pg_src.cleanup().await;
    Ok(())
}

#[tokio::test]
async fn ops_restore_security_invalidation() -> anyhow::Result<()> {
    let pg_src = EphemeralPg::start().await?;
    let src_admin = pg_src.connect_admin_and_migrate().await?;
    let seed = seed_ops_fixture(&src_admin).await?;

    let sess_a_id = Uuid::new_v4();
    let raw_sess_tok = "sess_e10_restore_inval_a";
    let tok_a_id = Uuid::new_v4();
    let raw_api_tok = "cp_live_e10_restore_inval_a";
    let conf_id = Uuid::new_v4();
    {
        let mut tx = src_admin.begin().await?;
        sqlx::query("SET LOCAL ROLE cp_migrator")
            .execute(&mut *tx)
            .await?;
        sqlx::query(
            "SELECT set_config('app.current_user_id', $1, true),
                    set_config('app.current_role', 'super_admin', true)",
        )
        .bind(seed.admin_id.0.to_string())
        .execute(&mut *tx)
        .await?;

        sqlx::query(
            "INSERT INTO user_sessions (id, user_id, session_token_hash, csrf_secret_hash, token_version, expires_at)
             VALUES ($1, $2, $3, $4, 1, now() + interval '1 day')",
        )
        .bind(sess_a_id)
        .bind(seed.member_a_id.0)
        .bind(id_sha256(raw_sess_tok.as_bytes()))
        .bind(id_sha256(b"csrf_a_e10"))
        .execute(&mut *tx)
        .await?;

        sqlx::query(
            "INSERT INTO api_tokens (id, user_id, name, token_prefix, token_hash, scopes, user_token_version, expires_at)
             VALUES ($1, $2, 'e10-tok', 'cp_live_', $3, ARRAY['*'], 1, now() + interval '7 days')",
        )
        .bind(tok_a_id)
        .bind(seed.member_a_id.0)
        .bind(id_sha256(raw_api_tok.as_bytes()))
        .execute(&mut *tx)
        .await?;

        sqlx::query(
            "INSERT INTO reauth_confirmations (id, user_id, token_hash, action_type, target_scope_digest, params_digest, expires_at)
             VALUES ($1, $2, $3, 'instance.destroy', $4, $5, now() + interval '5 minutes')",
        )
        .bind(conf_id)
        .bind(seed.admin_id.0)
        .bind(id_sha256(b"confirm_pending_e10"))
        .bind(id_sha256(b"scope"))
        .bind(id_sha256(b"params"))
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
    }

    let tmp_secrets = TempDir::new()?;
    let tmp_backups = TempDir::new()?;
    let (master_ring, backup_ring) = init_test_key_rings(tmp_secrets.path())?;
    let master_key = master_ring.get_key(1).unwrap().clone();

    let src_pools = DbPools::connect_and_verify(&pg_src.pools_config()?).await?;
    let src_repo = C09Repo::with_system_pool(src_pools.app.clone(), src_pools.system.clone());
    let admin_principal = make_principal(seed.admin_id, "e10_admin", Role::SuperAdmin, true);

    let t1_backup = create_encrypted_backup(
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

    sqlx::query(
        "UPDATE user_account_grants SET status = 'revoked', revoked_at = now() WHERE id = $1",
    )
    .bind(seed.grant_a_id)
    .execute(&src_admin)
    .await?;

    let pg_dst = EphemeralPg::start().await?;
    let dst_raw = pg_dst.connect_admin_raw().await?;
    src_repo
        .set_maintenance_mode(&admin_principal, true, Some("t1 restore drill"))
        .await?;

    let outcome = execute_isolated_restore(
        &src_repo,
        Some(&admin_principal),
        &RestoreBackupRequest {
            archive_path: t1_backup.archive_path,
            target_database_url: pg_dst.admin_url.clone(),
            backup_key_ring: backup_ring,
            master_key_for_check: Some(master_key),
            expected_schema_version: CURRENT_EXPECTED_SCHEMA_VERSION.to_string(),
            require_maintenance_mode: true,
            freeze_uncertain_grants: true,
            confirmed_unrevoked_grants: None,
            known_revoked_grants: None,
        },
        None,
    )
    .await?;

    assert!(outcome.lockdown.sessions_revoked >= 1);
    assert!(outcome.lockdown.api_tokens_revoked >= 1);
    assert!(outcome.lockdown.confirmations_invalidated >= 1);
    assert!(outcome.lockdown.grants_frozen >= 1);

    pg_dst.provision_role_passwords(&dst_raw).await?;
    let dst_pools = DbPools::connect_and_verify(&pg_dst.pools_config()?).await?;

    let sess_revoked: bool =
        sqlx::query_scalar("SELECT revoked_at IS NOT NULL FROM user_sessions WHERE id = $1")
            .bind(sess_a_id)
            .fetch_one(&dst_raw)
            .await?;
    assert!(sess_revoked);

    let tok_revoked: bool =
        sqlx::query_scalar("SELECT revoked_at IS NOT NULL FROM api_tokens WHERE id = $1")
            .bind(tok_a_id)
            .fetch_one(&dst_raw)
            .await?;
    assert!(tok_revoked);

    let conf_invalidated: bool = sqlx::query_scalar(
        "SELECT consumed_at IS NOT NULL FROM reauth_confirmations WHERE id = $1",
    )
    .bind(conf_id)
    .fetch_one(&dst_raw)
    .await?;
    assert!(conf_invalidated);

    let c01_repo = C01Repo::new(dst_pools.app.clone()).with_system_pool(dst_pools.system.clone());
    let sess_lookup = c01_repo
        .authenticate_session(&id_sha256(raw_sess_tok.as_bytes()), Utc::now())
        .await?;
    assert!(
        !matches!(sess_lookup, cp_db::repos::c01::SessionAuthLookup::Valid(_)),
        "pre-restore session must be revoked or rejected"
    );

    let grant_status: String =
        sqlx::query_scalar("SELECT status FROM user_account_grants WHERE id = $1")
            .bind(seed.grant_a_id)
            .fetch_one(&dst_raw)
            .await?;
    assert_eq!(grant_status, "frozen");

    let c02_repo = C02Repo::new(dst_pools.app.clone()).with_system_pool(dst_pools.system.clone());
    let authz = C02AuthzService::new(c02_repo, RevocationBroadcaster::new(16));
    let p_a = make_principal(seed.member_a_id, "e10_member_a", Role::Member, true);
    let err = authz
        .authorize_instance_action(
            &PrincipalAuthzState::from(&p_a),
            seed.instance_a1_id,
            AuthzAction::StartInstance,
            Utc::now(),
        )
        .await
        .expect_err("frozen grant must deny access after restore");
    assert_eq!(err.code, ErrorCode::Forbidden);

    dst_pools.close().await;
    dst_raw.close().await;
    src_pools.close().await;
    src_admin.close().await;
    pg_dst.cleanup().await;
    pg_src.cleanup().await;
    Ok(())
}

#[derive(Debug, Default)]
struct SpyFailureNotifier {
    events: Mutex<Vec<(Option<BackupId>, String, String)>>,
}

#[async_trait]
impl BackupFailureNotifier for SpyFailureNotifier {
    async fn notify_backup_failure(&self, backup_id: Option<BackupId>, stage: &str, detail: &str) {
        self.events.lock().expect("spy mutex").push((
            backup_id,
            stage.to_string(),
            detail.to_string(),
        ));
    }
}

#[derive(Debug, Default)]
struct FailingBackupSink;

#[async_trait]
impl BackupStorageSink for FailingBackupSink {
    async fn sync_archive(
        &self,
        _backup_id: BackupId,
        _local_archive_path: &std::path::Path,
        external_uri: &str,
    ) -> cp_core::CoreResult<String> {
        Err(CoreError::new(
            ErrorCode::InternalError,
            format!("simulated unwritable backup storage failure for {external_uri}"),
        ))
    }

    async fn delete_archive(&self, _external_ref: &str) -> cp_core::CoreResult<()> {
        Ok(())
    }
}

#[tokio::test]
async fn ops_backup_failure_alert_and_drill() -> anyhow::Result<()> {
    let pg_primary = EphemeralPg::start().await?;
    let primary_admin = pg_primary.connect_admin_and_migrate().await?;
    let seed = seed_ops_fixture(&primary_admin).await?;
    let primary_pools = DbPools::connect_and_verify(&pg_primary.pools_config()?).await?;
    let repo = C09Repo::with_system_pool(primary_pools.app.clone(), primary_pools.system.clone());
    let admin_principal = make_principal(seed.admin_id, "e10_admin", Role::SuperAdmin, true);

    let tmp_secrets = TempDir::new()?;
    let tmp_backups = TempDir::new()?;
    let (master_ring, backup_ring) = init_test_key_rings(tmp_secrets.path())?;
    let master_key = master_ring.get_key(1).unwrap().clone();

    let spy = SpyFailureNotifier::default();

    let fail_res = create_encrypted_backup(
        &repo,
        &pg_primary.admin_url,
        tmp_backups.path(),
        &backup_ring,
        Some(&master_key),
        "manual",
        Some(&admin_principal),
        Some("file:///readonly/unwritable/backup"),
        &FailingBackupSink,
        Some(&spy),
    )
    .await;
    assert!(fail_res.is_err());
    assert!(!spy.events.lock().unwrap().is_empty());

    let spy_ext = SpyFailureNotifier::default();
    let ext_fail = create_encrypted_backup(
        &repo,
        &pg_primary.admin_url,
        tmp_backups.path(),
        &backup_ring,
        Some(&master_key),
        "manual",
        Some(&admin_principal),
        Some("invalid-scheme://unwritable-target"),
        &LocalFilesystemBackupSink,
        Some(&spy_ext),
    )
    .await;
    assert!(ext_fail.is_err());
    assert!(!spy_ext.events.lock().unwrap().is_empty());

    let valid_backup = create_encrypted_backup(
        &repo,
        &pg_primary.admin_url,
        tmp_backups.path(),
        &backup_ring,
        Some(&master_key),
        "manual",
        Some(&admin_principal),
        None,
        &LocalFilesystemBackupSink,
        Some(&spy),
    )
    .await?;

    let pg_drill = EphemeralPg::start().await?;
    let drill_outcome = execute_isolated_restore(
        &repo,
        Some(&admin_principal),
        &RestoreBackupRequest {
            archive_path: valid_backup.archive_path,
            target_database_url: pg_drill.admin_url.clone(),
            backup_key_ring: backup_ring,
            master_key_for_check: Some(master_key),
            expected_schema_version: CURRENT_EXPECTED_SCHEMA_VERSION.to_string(),
            require_maintenance_mode: false,
            freeze_uncertain_grants: true,
            confirmed_unrevoked_grants: None,
            known_revoked_grants: None,
        },
        Some(&spy),
    )
    .await?;
    assert_eq!(drill_outcome.backup_id, valid_backup.backup_id);

    let drill_pool = pg_drill.connect_admin_raw().await?;
    let drill_users: i64 = sqlx::query_scalar("SELECT count(*) FROM users")
        .fetch_one(&drill_pool)
        .await?;
    assert_eq!(drill_users, 4);
    assert_eq!(
        repo.get_reconciliation_mode().await?,
        SystemOperatingMode::Normal
    );

    drill_pool.close().await;
    primary_pools.close().await;
    primary_admin.close().await;
    pg_drill.cleanup().await;
    pg_primary.cleanup().await;
    Ok(())
}

struct SimReadOnlyProbe {
    sim: Arc<SimAwsSuite>,
    aws_account_id: String,
    expired_job_id: Uuid,
}

impl std::fmt::Debug for SimReadOnlyProbe {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SimReadOnlyProbe")
            .field("aws_account_id", &self.aws_account_id)
            .field("expired_job_id", &self.expired_job_id)
            .finish()
    }
}

#[async_trait]
impl CloudReconcileProbe for SimReadOnlyProbe {
    async fn inspect_job(
        &self,
        job: &ReconcileJobRow,
    ) -> cp_core::CoreResult<ReconcileProbeOutcome> {
        let ctx = CloudCallContext {
            account_id: job.cloud_account_id.unwrap_or_else(AccountId::new_v4),
            aws_account_id: cp_core::AwsAccountId(self.aws_account_id.clone()),
            region: "us-east-1".to_string(),
            credential_id: cp_core::CredentialId::new_v4(),
            credential_version: 1,
            request_id: RequestId::new(),
        };
        let instances = self.sim.get_instances(&ctx).await?;
        if job.id.0 == self.expired_job_id {
            return Ok(ReconcileProbeOutcome::ConfirmedFailed {
                error_code: "STALE_SCHEDULED_JOB_SKIPPED".to_string(),
                message: "expired scheduled job from backup marked skipped without replay"
                    .to_string(),
            });
        }
        if let Some(inst) = instances.first() {
            if inst.state == InstancePowerState::Stopped {
                return Ok(ReconcileProbeOutcome::ConfirmedSucceeded {
                    cloud_result: Some(json!({ "observed_state": "stopped" })),
                });
            }
        }
        Ok(ReconcileProbeOutcome::AmbiguousOrUnavailable {
            reason: "cloud state ambiguous".to_string(),
        })
    }
}

#[tokio::test]
async fn ops_restore_reconciliation_no_replay() -> anyhow::Result<()> {
    let pg_src = EphemeralPg::start().await?;
    let src_admin = pg_src.connect_admin_and_migrate().await?;
    let seed = seed_ops_fixture(&src_admin).await?;

    let expired_sched_job_id = Uuid::new_v4();
    let inflight_stop_job_id = Uuid::new_v4();
    {
        let mut tx = src_admin.begin().await?;
        sqlx::query("SET LOCAL ROLE cp_migrator")
            .execute(&mut *tx)
            .await?;
        sqlx::query(
            "SELECT set_config('app.current_user_id', $1, true),
                    set_config('app.current_role', 'super_admin', true)",
        )
        .bind(seed.admin_id.0.to_string())
        .execute(&mut *tx)
        .await?;

        sqlx::query(
            "INSERT INTO jobs (
                id, tenant_user_id, actor_user_id, cloud_account_id, instance_id,
                target_resource_generation, action_type, trigger_source, status,
                priority_lane, next_run_at, created_at
             ) VALUES (
                $1, $2, $3, $4, $5, 1, 'stop_instance', 'schedule', 'queued',
                2, now() - interval '2 days', now() - interval '2 days'
             ), (
                $6, $2, $3, $4, $5, 1, 'stop_instance', 'api', 'running',
                1, now() - interval '1 hour', now() - interval '1 hour'
             )",
        )
        .bind(expired_sched_job_id)
        .bind(seed.member_a_id.0)
        .bind(seed.admin_id.0)
        .bind(seed.account_id.0)
        .bind(seed.instance_a1_id.0)
        .bind(inflight_stop_job_id)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
    }

    let tmp_secrets = TempDir::new()?;
    let tmp_backups = TempDir::new()?;
    let (master_ring, backup_ring) = init_test_key_rings(tmp_secrets.path())?;
    let master_key = master_ring.get_key(1).unwrap().clone();

    let src_pools = DbPools::connect_and_verify(&pg_src.pools_config()?).await?;
    let src_repo = C09Repo::with_system_pool(src_pools.app.clone(), src_pools.system.clone());
    let admin_principal = make_principal(seed.admin_id, "e10_admin", Role::SuperAdmin, true);

    let backup = create_encrypted_backup(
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

    let pg_dst = EphemeralPg::start().await?;
    let dst_raw = pg_dst.connect_admin_raw().await?;
    src_repo
        .set_maintenance_mode(&admin_principal, true, Some("reconcile no-replay drill"))
        .await?;

    let _outcome = execute_isolated_restore(
        &src_repo,
        Some(&admin_principal),
        &RestoreBackupRequest {
            archive_path: backup.archive_path,
            target_database_url: pg_dst.admin_url.clone(),
            backup_key_ring: backup_ring,
            master_key_for_check: Some(master_key),
            expected_schema_version: CURRENT_EXPECTED_SCHEMA_VERSION.to_string(),
            require_maintenance_mode: true,
            freeze_uncertain_grants: true,
            confirmed_unrevoked_grants: None,
            known_revoked_grants: None,
        },
        None,
    )
    .await?;

    pg_dst.provision_role_passwords(&dst_raw).await?;
    let dst_pools = DbPools::connect_and_verify(&pg_dst.pools_config()?).await?;
    let dst_repo = C09Repo::with_system_pool(dst_pools.app.clone(), dst_pools.system.clone());
    let c06_repo = C06Repo::with_pools(dst_pools.app.clone(), dst_pools.system.clone());
    let job_queue = PgJobQueue::new(c06_repo);

    let sim = Arc::new(SimAwsSuite::new(Utc::now()));
    sim.seed_instance(
        &seed.aws_account_id.0,
        cp_core::LightsailInstanceInfo {
            name: "ls-e10-a1".to_string(),
            arn: format!(
                "arn:aws:lightsail:us-east-1:{}:Instance/ls-e10-a1",
                seed.aws_account_id.0
            ),
            created_at: Utc::now() - ChronoDuration::days(5),
            region: "us-east-1".to_string(),
            availability_zone: "us-east-1a".to_string(),
            blueprint_id: "ubuntu_24_04".to_string(),
            bundle_id: "nano_3_0".to_string(),
            state: InstancePowerState::Stopped,
            ip_address_type: IpAddressType::Dualstack,
            public_ipv4: None,
            private_ipv4: Some("10.0.0.10".parse().unwrap()),
            ipv6_addresses: Vec::new(),
            is_static_ip: false,
            monthly_transfer_gb: None,
            tags: BTreeMap::new(),
        },
    );
    sim.clear_recorded_calls();

    assert!(ensure_mutations_allowed(&dst_repo).await.is_err());
    assert!(claim_next_queued_job_if_allowed(&dst_repo, "w-restore", 60)
        .await
        .is_err());
    assert!(job_queue.claim_next("w-restore", 60).await?.is_none());
    assert_eq!(sim.recorded_calls().len(), 0);

    sqlx::query("UPDATE jobs SET status = 'waiting_verification' WHERE id = $1")
        .bind(expired_sched_job_id)
        .execute(&dst_raw)
        .await?;

    let probe = Arc::new(SimReadOnlyProbe {
        sim: sim.clone(),
        aws_account_id: seed.aws_account_id.0.clone(),
        expired_job_id: expired_sched_job_id,
    });
    let recon_svc = OperationsReconciliationService::new(dst_repo.clone()).with_probe(probe);
    let rec_state = recon_svc
        .run_reconciliation(&admin_principal, None, true, true, Some("DR reconcile"))
        .await?;
    assert!(rec_state.last_reconciled_at.is_some());

    let calls = sim.recorded_calls();
    assert!(!calls.is_empty());
    assert!(calls.iter().all(|c| c.operation.starts_with("Get")));

    let expired_status: String = sqlx::query_scalar("SELECT status FROM jobs WHERE id = $1")
        .bind(expired_sched_job_id)
        .fetch_one(&dst_raw)
        .await?;
    assert_eq!(expired_status, "failed");

    let inflight_status: String = sqlx::query_scalar("SELECT status FROM jobs WHERE id = $1")
        .bind(inflight_stop_job_id)
        .fetch_one(&dst_raw)
        .await?;
    assert_eq!(inflight_status, "succeeded");

    sim.clear_recorded_calls();
    let resumed = recon_svc
        .resume_mutations(&admin_principal, Some("reconciled"))
        .await?;
    assert!(!resumed.mutations_paused);
    assert!(claim_next_queued_job_if_allowed(&dst_repo, "w-after", 60)
        .await?
        .is_none());
    assert_eq!(sim.recorded_calls().len(), 0);

    dst_pools.close().await;
    dst_raw.close().await;
    src_pools.close().await;
    src_admin.close().await;
    pg_dst.cleanup().await;
    pg_src.cleanup().await;
    Ok(())
}

#[tokio::test]
async fn ops_retention_archive_completeness_gate() -> anyhow::Result<()> {
    let pg = EphemeralPg::start().await?;
    let admin_pool = pg.connect_admin_and_migrate().await?;
    let seed = seed_ops_fixture(&admin_pool).await?;
    let pools = DbPools::connect_and_verify(&pg.pools_config()?).await?;
    let c09_repo = C09Repo::with_system_pool(pools.app.clone(), pools.system.clone());

    let jan_month = NaiveDate::from_ymd_opt(2025, 1, 1).unwrap();
    let jan_start = jan_month.and_hms_opt(0, 0, 0).unwrap().and_utc();
    let jan_end = jan_start + ChronoDuration::minutes(5);
    let now = Utc::now();
    let recent_month = NaiveDate::from_ymd_opt(
        now.format("%Y").to_string().parse()?,
        now.format("%m").to_string().parse()?,
        1,
    )
    .unwrap();
    let recent_start = recent_month.and_hms_opt(0, 0, 0).unwrap().and_utc();
    let recent_end = recent_start + ChronoDuration::minutes(5);

    {
        let mut tx = admin_pool.begin().await?;
        sqlx::query("SET LOCAL ROLE cp_migrator")
            .execute(&mut *tx)
            .await?;
        sqlx::query(
            "SELECT set_config('app.current_user_id', $1, true),
                    set_config('app.current_role', 'super_admin', true)",
        )
        .bind(seed.admin_id.0.to_string())
        .execute(&mut *tx)
        .await?;

        sqlx::query(
            "UPDATE data_retention_policies SET retain_days = 7, require_billing_archive = true
             WHERE dataset_name IN ('traffic_metric_buckets_300s', 'audit_logs')",
        )
        .execute(&mut *tx)
        .await?;

        sqlx::query(
            "INSERT INTO traffic_metric_buckets_300s (
                instance_id, tenant_user_id, cloud_account_id, resource_generation,
                billing_period_month, bucket_start, bucket_end, bytes_in, bytes_out
             ) VALUES
                ($1, $2, $3, 1, $4, $5, $6, 1024, 2048),
                ($1, $2, $3, 1, $7, $8, $9, 512, 1024)",
        )
        .bind(seed.instance_a1_id.0)
        .bind(seed.member_a_id.0)
        .bind(seed.account_id.0)
        .bind(jan_month)
        .bind(jan_start)
        .bind(jan_end)
        .bind(recent_month)
        .bind(recent_start)
        .bind(recent_end)
        .execute(&mut *tx)
        .await?;

        sqlx::query(
            "INSERT INTO audit_logs (
                actor_user_id, auth_identity_type, entry_point, action, outcome, occurred_at
             ) VALUES
                ($1, 'session', 'cli', 'old.audit', 'succeeded', $2),
                ($1, 'session', 'cli', 'recent.audit', 'succeeded', $3)",
        )
        .bind(seed.admin_id.0)
        .bind(jan_start)
        .bind(now)
        .execute(&mut *tx)
        .await?;

        tx.commit().await?;
    }

    assert_eq!(
        C07Repo::prune_dataset_with_retention(
            &pools.system,
            "traffic_metric_buckets_300s",
            now,
            true
        )
        .await
        .unwrap_err()
        .code,
        ErrorCode::ResourceConflict
    );

    C07Repo::upsert_billing_period_archive(
        &pools.system,
        DbContext::archiver_scope(),
        jan_month,
        "open",
        None,
        None,
    )
    .await?;
    assert_eq!(
        c09_repo
            .verify_archive_before_retention_prune(
                "traffic_metric_buckets_300s",
                now - ChronoDuration::days(7)
            )
            .await
            .unwrap_err()
            .code,
        ErrorCode::ResourceConflict
    );

    C07Repo::upsert_billing_period_archive(
        &pools.system,
        DbContext::archiver_scope(),
        jan_month,
        "closing",
        None,
        None,
    )
    .await?;
    assert_eq!(
        C07Repo::prune_dataset_with_retention(
            &pools.system,
            "traffic_metric_buckets_300s",
            now,
            true
        )
        .await
        .unwrap_err()
        .code,
        ErrorCode::ResourceConflict
    );

    let buckets_before: i64 =
        sqlx::query_scalar("SELECT count(*) FROM traffic_metric_buckets_300s")
            .fetch_one(&admin_pool)
            .await?;
    assert_eq!(buckets_before, 2);

    let checksum = sha256_bytes(b"jan-2025-archive-rollup");
    C07Repo::upsert_billing_period_archive(
        &pools.system,
        DbContext::archiver_scope(),
        jan_month,
        "archived_verified",
        Some(&checksum),
        Some(now - ChronoDuration::hours(1)),
    )
    .await?;

    c09_repo
        .verify_archive_before_retention_prune(
            "traffic_metric_buckets_300s",
            now - ChronoDuration::days(7),
        )
        .await?;

    let buckets_report = C07Repo::prune_dataset_with_retention(
        &pools.system,
        "traffic_metric_buckets_300s",
        now,
        true,
    )
    .await?;
    assert_eq!(buckets_report.deleted_rows, 1);
    assert_eq!(buckets_report.verified_months, vec![jan_month]);

    let audit_report =
        C07Repo::prune_dataset_with_retention(&pools.system, "audit_logs", now, true).await?;
    assert_eq!(audit_report.deleted_rows, 1);

    let buckets_after: i64 = sqlx::query_scalar("SELECT count(*) FROM traffic_metric_buckets_300s")
        .fetch_one(&admin_pool)
        .await?;
    assert_eq!(buckets_after, 1);

    pools.close().await;
    admin_pool.close().await;
    pg.cleanup().await;
    Ok(())
}
