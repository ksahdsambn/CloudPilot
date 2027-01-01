//! Stage B task B02 real PostgreSQL 17 integration test suite.

mod harness;

use cp_core::Role;
use cp_db::db::{
    begin_archiver_tx, begin_auth_context_tx, begin_default_deny_tx, begin_rls_tx,
    begin_scanner_tx, begin_worker_tx, connect_pool_with_hygiene, run_migrations,
    verify_forced_rls_coverage, verify_migrations_applied, verify_role_least_privilege, DbContext,
    DbPoolConfig, DbPools, DbRole, MIGRATOR,
};
use harness::{make_principal, seed_multi_tenant_fixture, EphemeralPg, TEST_MIGRATOR_PW};
use sqlx::Row;
use tokio::task::JoinSet;
use uuid::Uuid;

#[test]
fn b02_contract_stub_compiles() {
    let req_id = cp_core::RequestId::new();
    assert!(req_id.0.starts_with("req_"));
}

#[tokio::test]
async fn b02_migrations_idempotent_and_concurrent_advisory_lock() -> anyhow::Result<()> {
    let pg = EphemeralPg::start().await?;
    let admin_pool = connect_pool_with_hygiene(
        &DbPoolConfig::new(&pg.admin_url)
            .with_min_connections(1)
            .with_max_connections(4),
    )
    .await?;

    // First migration run on clean PostgreSQL 17 database.
    run_migrations(&admin_pool).await?;
    let applied_count = verify_migrations_applied(&admin_pool).await?;
    assert_eq!(applied_count, MIGRATOR.migrations.len());
    assert_eq!(applied_count, 12);

    // Forced RLS must cover every non-catalog operational table.
    let rls_tables = verify_forced_rls_coverage(&admin_pool).await?;
    assert!(
        rls_tables.len() >= 50,
        "expected >=50 forced-RLS tables, got {}",
        rls_tables.len()
    );

    // Provision passwords and verify second idempotent run via both admin and cp_migrator.
    pg.provision_role_passwords(&admin_pool).await?;
    run_migrations(&admin_pool).await?;

    let migrator_url = pg.role_url(DbRole::Migrator, TEST_MIGRATOR_PW)?;
    let migrator_pool = connect_pool_with_hygiene(
        &DbPoolConfig::new(&migrator_url)
            .with_min_connections(1)
            .with_max_connections(8)
            .with_expected_role(DbRole::Migrator),
    )
    .await?;
    run_migrations(&migrator_pool).await?;

    // Concurrent migration invocations across 6 tasks must serialize cleanly via advisory lock.
    let mut join_set = JoinSet::new();
    for i in 0..6 {
        let pool = if i % 2 == 0 {
            migrator_pool.clone()
        } else {
            admin_pool.clone()
        };
        join_set.spawn(async move { run_migrations(&pool).await });
    }
    while let Some(res) = join_set.join_next().await {
        res??;
    }

    assert_eq!(verify_migrations_applied(&migrator_pool).await?, 12);

    migrator_pool.close().await;
    admin_pool.close().await;
    pg.cleanup().await;
    Ok(())
}

#[tokio::test]
async fn b02_least_privilege_default_deny_and_spoof_rejection() -> anyhow::Result<()> {
    let pg = EphemeralPg::start().await?;
    let admin_pool = pg.connect_admin_and_migrate().await?;
    let seed = seed_multi_tenant_fixture(&admin_pool).await?;

    let pools_cfg = pg.pools_config()?;
    let pools = DbPools::connect_and_verify(&pools_cfg).await?;

    // Verify role privileges explicitly.
    let app_report = verify_role_least_privilege(&pools.app, DbRole::App).await?;
    assert!(!app_report.is_superuser);
    assert!(!app_report.bypass_rls);
    assert!(!app_report.can_create_db);
    assert!(!app_report.can_create_role);
    assert_eq!(app_report.owned_tables_in_public, 0);
    assert!(!app_report.is_migrator_member);

    // Mismatched role verification must fail.
    assert!(verify_role_least_privilege(&pools.app, DbRole::System)
        .await
        .is_err());

    // Passing a superuser URL as `cp_app` must be rejected by expected_role verification.
    let bad_cfg = DbPoolConfig::new(&pg.admin_url).with_expected_role(DbRole::App);
    assert!(connect_pool_with_hygiene(&bad_cfg).await.is_err());

    // 1. Default-deny when GUCs are unset (raw query on cp_app without begin_rls_tx).
    let unset_instances: i64 = sqlx::query_scalar("SELECT count(*) FROM instances")
        .fetch_one(&pools.app)
        .await?;
    let unset_users: i64 = sqlx::query_scalar("SELECT count(*) FROM users")
        .fetch_one(&pools.app)
        .await?;
    let unset_accounts: i64 = sqlx::query_scalar("SELECT count(*) FROM cloud_accounts")
        .fetch_one(&pools.app)
        .await?;
    assert_eq!(unset_instances, 0);
    assert_eq!(unset_users, 0);
    assert_eq!(unset_accounts, 0);

    // 2. Default-deny when GUCs are explicitly empty ('').
    let mut deny_tx = begin_default_deny_tx(&pools.app).await?;
    let empty_instances: i64 = sqlx::query_scalar("SELECT count(*) FROM instances")
        .fetch_one(&mut *deny_tx)
        .await?;
    assert_eq!(empty_instances, 0);
    let update_res = sqlx::query("UPDATE instances SET display_alias = 'pwned'")
        .execute(&mut *deny_tx)
        .await?;
    assert_eq!(update_res.rows_affected(), 0);
    let delete_res = sqlx::query("DELETE FROM instances")
        .execute(&mut *deny_tx)
        .await?;
    assert_eq!(delete_res.rows_affected(), 0);
    let insert_res = sqlx::query(
        "INSERT INTO instances (
            id, cloud_account_id, tenant_user_id, aws_account_id, region,
            cloud_name, display_alias, resource_generation, platform,
            blueprint_id, bundle_id, ownership_status
         ) VALUES ($1, $2, $3, '123456789012', 'us-east-1', 'spoof-1', 'spoof', 1, 'linux', 'ubuntu_24_04', 'nano_3_0', 'assigned')",
    )
    .bind(Uuid::new_v4())
    .bind(seed.account_id)
    .bind(seed.user_a_id.0)
    .execute(&mut *deny_tx)
    .await;
    assert!(
        insert_res.is_err(),
        "cp_app must not insert without valid RLS context"
    );
    deny_tx.rollback().await?;

    // 3. cp_app spoofing `app.system_scope = 'worker'` / `'scanner'` / `'archiver'` must fail!
    for spoofed in ["worker", "scanner", "archiver", "scheduler", "backup"] {
        let mut spoof_tx = begin_rls_tx(&pools.app, DbContext::system_scope(spoofed)).await?;
        let flags: (bool, bool, bool) =
            sqlx::query_as("SELECT app_is_system_worker(), app_is_scanner(), app_is_archiver()")
                .fetch_one(&mut *spoof_tx)
                .await?;
        assert_eq!(
            flags,
            (false, false, false),
            "cp_app spoofed system_scope={spoofed}"
        );
        let visible_instances: i64 = sqlx::query_scalar("SELECT count(*) FROM instances")
            .fetch_one(&mut *spoof_tx)
            .await?;
        let visible_accounts: i64 = sqlx::query_scalar("SELECT count(*) FROM cloud_accounts")
            .fetch_one(&mut *spoof_tx)
            .await?;
        assert_eq!(visible_instances, 0);
        assert_eq!(visible_accounts, 0);
        spoof_tx.rollback().await?;
    }

    pools.close().await;
    admin_pool.close().await;
    pg.cleanup().await;
    Ok(())
}

#[tokio::test]
async fn b02_pool_reuse_rollback_timeout_readonly_and_system_scopes() -> anyhow::Result<()> {
    let pg = EphemeralPg::start().await?;
    let admin_pool = pg.connect_admin_and_migrate().await?;
    let seed = seed_multi_tenant_fixture(&admin_pool).await?;

    // Force single physical connection in app pool to prove RESET ALL / SET LOCAL hygiene across reuse.
    let mut pools_cfg = pg.pools_config()?;
    pools_cfg.app = pools_cfg
        .app
        .with_min_connections(1)
        .with_max_connections(1);
    let pools = DbPools::connect_and_verify(&pools_cfg).await?;

    let principal_a = make_principal(seed.user_a_id, "user_a_b02", Role::Member);
    let principal_b = make_principal(seed.user_b_id, "user_b_b02", Role::Member);
    let principal_ro = make_principal(seed.readonly_id, "user_r_b02", Role::Readonly);

    // 1. User A transaction -> commit -> verify same backend PID has clean default-deny state.
    let pid_a: i32 = {
        let mut tx_a = pools.begin_rls_tx(&principal_a).await?;
        let pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
            .fetch_one(&mut *tx_a)
            .await?;
        let rows: Vec<Uuid> = sqlx::query_scalar("SELECT id FROM instances")
            .fetch_all(&mut *tx_a)
            .await?;
        assert_eq!(rows, vec![seed.instance_a_id]);
        tx_a.commit().await?;
        pid
    };

    {
        let mut raw = pools.app.acquire().await?;
        let pid_after: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
            .fetch_one(&mut *raw)
            .await?;
        assert_eq!(pid_after, pid_a, "single-connection pool must reuse PID");
        let leaked_uid: Option<String> =
            sqlx::query_scalar("SELECT NULLIF(current_setting('app.current_user_id', true), '')")
                .fetch_one(&mut *raw)
                .await?;
        assert_eq!(leaked_uid, None);
        let count_after: i64 = sqlx::query_scalar("SELECT count(*) FROM instances")
            .fetch_one(&mut *raw)
            .await?;
        assert_eq!(count_after, 0);
    }

    // 2. User B on the exact same physical connection sees ONLY User B's row and cannot touch User A.
    {
        let mut tx_b = pools.begin_rls_tx(&principal_b).await?;
        let pid_b: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
            .fetch_one(&mut *tx_b)
            .await?;
        assert_eq!(pid_b, pid_a);
        let rows: Vec<Uuid> = sqlx::query_scalar("SELECT id FROM instances")
            .fetch_all(&mut *tx_b)
            .await?;
        assert_eq!(rows, vec![seed.instance_b_id]);

        let hijack_update =
            sqlx::query("UPDATE instances SET display_alias = 'hijack' WHERE id = $1")
                .bind(seed.instance_a_id)
                .execute(&mut *tx_b)
                .await?;
        assert_eq!(hijack_update.rows_affected(), 0);

        let spoof_insert = sqlx::query(
            "INSERT INTO instances (
                id, cloud_account_id, tenant_user_id, aws_account_id, region,
                cloud_name, display_alias, resource_generation, platform,
                blueprint_id, bundle_id, ownership_status
             ) VALUES ($1, $2, $3, '123456789012', 'us-east-1', 'spoof-a', 'spoof-a', 1, 'linux', 'ubuntu_24_04', 'nano_3_0', 'assigned')",
        )
        .bind(Uuid::new_v4())
        .bind(seed.account_id)
        .bind(seed.user_a_id.0)
        .execute(&mut *tx_b)
        .await;
        assert!(
            spoof_insert.is_err(),
            "User B must not insert instance owned by User A"
        );
        tx_b.rollback().await?;
    }

    // 3. Explicit rollback & implicit drop-rollback clear context.
    {
        let mut tx_a = pools.begin_rls_tx(&principal_a).await?;
        let count: i64 = sqlx::query_scalar("SELECT count(*) FROM instances")
            .fetch_one(&mut *tx_a)
            .await?;
        assert_eq!(count, 1);
        tx_a.rollback().await?;
    }
    assert_eq!(
        sqlx::query_scalar::<_, i64>("SELECT count(*) FROM instances")
            .fetch_one(&pools.app)
            .await?,
        0
    );

    {
        let mut tx_a = pools.begin_rls_tx(&principal_a).await?;
        let count: i64 = sqlx::query_scalar("SELECT count(*) FROM instances")
            .fetch_one(&mut *tx_a)
            .await?;
        assert_eq!(count, 1);
        drop(tx_a);
    }
    assert_eq!(
        sqlx::query_scalar::<_, i64>("SELECT count(*) FROM instances")
            .fetch_one(&pools.app)
            .await?,
        0
    );

    // 4. Statement timeout inside User A transaction must leave pool connection clean for User B.
    {
        let mut tx_timeout = pools.begin_rls_tx(&principal_a).await?;
        sqlx::query("SET LOCAL statement_timeout = '50ms'")
            .execute(&mut *tx_timeout)
            .await?;
        let sleep_res = sqlx::query("SELECT pg_sleep(0.5)")
            .execute(&mut *tx_timeout)
            .await;
        assert!(sleep_res.is_err(), "statement_timeout should trigger");
        drop(tx_timeout);
    }
    {
        let mut tx_b = pools.begin_rls_tx(&principal_b).await?;
        let rows: Vec<Uuid> = sqlx::query_scalar("SELECT id FROM instances")
            .fetch_all(&mut *tx_b)
            .await?;
        assert_eq!(rows, vec![seed.instance_b_id]);
        tx_b.commit().await?;
    }

    // 5. Session-level `SET` pollution must be wiped by `after_release` `RESET ALL`.
    {
        let mut dirty_conn = pools.app.acquire().await?;
        sqlx::query(
            "SELECT set_config('app.current_user_id', $1, false), set_config('app.current_role', 'super_admin', false)",
        )
        .bind(seed.admin_id.0.to_string())
        .execute(&mut *dirty_conn)
        .await?;
        let dirty_count: i64 = sqlx::query_scalar("SELECT count(*) FROM instances")
            .fetch_one(&mut *dirty_conn)
            .await?;
        assert_eq!(dirty_count, 3);
        drop(dirty_conn);
    }
    {
        let mut clean_conn = pools.app.acquire().await?;
        let clean_pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
            .fetch_one(&mut *clean_conn)
            .await?;
        assert_eq!(clean_pid, pid_a);
        let clean_count: i64 = sqlx::query_scalar("SELECT count(*) FROM instances")
            .fetch_one(&mut *clean_conn)
            .await?;
        assert_eq!(
            clean_count, 0,
            "after_release RESET ALL must wipe session-level GUC pollution"
        );
    }

    // 6. Readonly role can read own instance but cannot mutate or insert.
    {
        let mut tx_ro = pools.begin_rls_tx(&principal_ro).await?;
        let ro_rows: Vec<Uuid> = sqlx::query_scalar("SELECT id FROM instances")
            .fetch_all(&mut *tx_ro)
            .await?;
        assert_eq!(ro_rows, vec![seed.instance_r_id]);

        let upd = sqlx::query("UPDATE instances SET display_alias = 'ro-hack' WHERE id = $1")
            .bind(seed.instance_r_id)
            .execute(&mut *tx_ro)
            .await?;
        assert_eq!(upd.rows_affected(), 0);

        let del = sqlx::query("DELETE FROM instances WHERE id = $1")
            .bind(seed.instance_r_id)
            .execute(&mut *tx_ro)
            .await?;
        assert_eq!(del.rows_affected(), 0);

        let ins = sqlx::query(
            "INSERT INTO instances (
                id, cloud_account_id, tenant_user_id, aws_account_id, region,
                cloud_name, display_alias, resource_generation, platform,
                blueprint_id, bundle_id, ownership_status
             ) VALUES ($1, $2, $3, '123456789012', 'us-east-1', 'ro-create', 'ro-create', 1, 'linux', 'ubuntu_24_04', 'nano_3_0', 'assigned')",
        )
        .bind(Uuid::new_v4())
        .bind(seed.account_id)
        .bind(seed.readonly_id.0)
        .execute(&mut *tx_ro)
        .await;
        assert!(ins.is_err(), "readonly role must not insert instances");
        tx_ro.rollback().await?;
    }

    // 7. System scopes (`auth`, `scanner`, `worker`, `archiver`) & append-only audit logs (`LOG-01`).
    {
        let mut auth_tx = begin_auth_context_tx(&pools.app).await?;
        let user_count: i64 = sqlx::query_scalar("SELECT count(*) FROM users")
            .fetch_one(&mut *auth_tx)
            .await?;
        assert_eq!(user_count, 4);
        let inst_count: i64 = sqlx::query_scalar("SELECT count(*) FROM instances")
            .fetch_one(&mut *auth_tx)
            .await?;
        assert_eq!(inst_count, 0, "auth scope must not see instances");
        auth_tx.rollback().await?;
    }

    {
        let mut scanner_tx = begin_scanner_tx(&pools.scanner).await?;
        let inst_count: i64 = sqlx::query_scalar("SELECT count(*) FROM instances")
            .fetch_one(&mut *scanner_tx)
            .await?;
        assert_eq!(inst_count, 3);
        // cp_scanner can append to audit_logs (no RETURNING since scanner cannot SELECT audit_logs).
        sqlx::query(
            "INSERT INTO audit_logs (auth_identity_type, entry_point, action, outcome)
             VALUES ('system', 'worker', 'scanner_sync', 'succeeded')",
        )
        .execute(&mut *scanner_tx)
        .await?;
        scanner_tx.commit().await?;

        let mut scanner_upd = begin_scanner_tx(&pools.scanner).await?;
        assert!(sqlx::query("UPDATE audit_logs SET outcome = 'failed'")
            .execute(&mut *scanner_upd)
            .await
            .is_err());
        scanner_upd.rollback().await?;

        let mut scanner_del = begin_scanner_tx(&pools.scanner).await?;
        assert!(sqlx::query("DELETE FROM audit_logs")
            .execute(&mut *scanner_del)
            .await
            .is_err());
        scanner_del.rollback().await?;
    }

    let audit_id: i64 = {
        let mut worker_tx = begin_worker_tx(&pools.system).await?;
        let inst_count: i64 = sqlx::query_scalar("SELECT count(*) FROM instances")
            .fetch_one(&mut *worker_tx)
            .await?;
        assert_eq!(inst_count, 3);
        let id: i64 = sqlx::query_scalar(
            "INSERT INTO audit_logs (auth_identity_type, entry_point, action, outcome)
             VALUES ('system', 'worker', 'worker_sync', 'succeeded')
             RETURNING id",
        )
        .fetch_one(&mut *worker_tx)
        .await?;
        worker_tx.commit().await?;

        let mut worker_upd = begin_worker_tx(&pools.system).await?;
        assert!(
            sqlx::query("UPDATE audit_logs SET outcome = 'failed' WHERE id = $1")
                .bind(id)
                .execute(&mut *worker_upd)
                .await
                .is_err()
        );
        worker_upd.rollback().await?;

        let mut worker_del = begin_worker_tx(&pools.system).await?;
        let del_res = sqlx::query("DELETE FROM audit_logs WHERE id = $1")
            .bind(id)
            .execute(&mut *worker_del)
            .await;
        if let Ok(done) = del_res {
            assert_eq!(
                done.rows_affected(),
                0,
                "worker scope must delete 0 audit_logs rows under RLS"
            );
        }
        worker_del.rollback().await?;
        id
    };

    {
        let mut archiver_tx = begin_archiver_tx(&pools.system).await?;
        let deleted = sqlx::query("DELETE FROM audit_logs WHERE id = $1")
            .bind(audit_id)
            .execute(&mut *archiver_tx)
            .await?;
        assert_eq!(deleted.rows_affected(), 1);
        archiver_tx.commit().await?;
    }

    pools.close().await;
    admin_pool.close().await;
    pg.cleanup().await;
    Ok(())
}

#[tokio::test]
async fn b02_core_data_constraints_account_dedup_tombstone_and_generation() -> anyhow::Result<()> {
    let pg = EphemeralPg::start().await?;
    let admin_pool = pg.connect_admin_and_migrate().await?;
    let seed = seed_multi_tenant_fixture(&admin_pool).await?;
    let pools = DbPools::connect_and_verify(&pg.pools_config()?).await?;

    let admin_principal = make_principal(seed.admin_id, "admin_b02", Role::SuperAdmin);

    // 1. Multiple credentials for the same AWS Account ID deduplicate on `cloud_accounts.aws_account_id`.
    let mut admin_tx = pools.begin_rls_tx(&admin_principal).await?;
    let dup_account = sqlx::query(
        "INSERT INTO cloud_accounts (id, aws_account_id, alias, created_by_user_id)
         VALUES ($1, '123456789012', 'duplicate-aws', $2)",
    )
    .bind(Uuid::new_v4())
    .bind(seed.admin_id.0)
    .execute(&mut *admin_tx)
    .await;
    assert!(dup_account.is_err(), "aws_account_id must be unique");
    admin_tx.rollback().await?;

    let mut admin_tx = pools.begin_rls_tx(&admin_principal).await?;
    for idx in 1..=2 {
        sqlx::query(
            "INSERT INTO cloud_credential_bindings (
                cloud_account_id, auth_mode, label, access_key_id_masked, key_version, created_by_user_id
             ) VALUES ($1, 'access_key', $2, 'AKIA****1234', 1, $3)",
        )
        .bind(seed.account_id)
        .bind(format!("cred-{idx}"))
        .bind(seed.admin_id.0)
        .execute(&mut *admin_tx)
        .await?;
    }
    let cred_count: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM cloud_credential_bindings WHERE cloud_account_id = $1",
    )
    .bind(seed.account_id)
    .fetch_one(&mut *admin_tx)
    .await?;
    assert_eq!(cred_count, 2);

    // 2. Composite FK `fk_instances_owner_grant` blocks assigning an instance without a user_account_grants row.
    let ungranted_user = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO users (id, username, email, role, status, password_hash, mfa_required)
         VALUES ($1, 'no_grant_user', 'nogrant@example.test', 'member', 'active', 'hash', false)",
    )
    .bind(ungranted_user)
    .execute(&mut *admin_tx)
    .await?;
    admin_tx.commit().await?;

    let mut sys_tx = pools.begin_worker_tx().await?;
    let missing_grant_insert = sqlx::query(
        "INSERT INTO instances (
            id, cloud_account_id, tenant_user_id, aws_account_id, region,
            cloud_name, display_alias, resource_generation, platform,
            blueprint_id, bundle_id, ownership_status
         ) VALUES ($1, $2, $3, '123456789012', 'us-east-1', 'no-grant-box', 'no-grant', 1, 'linux', 'ubuntu_24_04', 'nano_3_0', 'assigned')",
    )
    .bind(Uuid::new_v4())
    .bind(seed.account_id)
    .bind(ungranted_user)
    .execute(&mut *sys_tx)
    .await;
    assert!(
        missing_grant_insert.is_err(),
        "composite FK fk_instances_owner_grant must reject ungranted tenant"
    );
    sys_tx.rollback().await?;

    // 3. Soft-delete tombstone + ownership history + rebuild with same cloud_name and generation = 2.
    let mut sys_tx = pools.begin_worker_tx().await?;
    sqlx::query(
        "UPDATE instances
         SET deleted_at = now(), power_state = 'deleted', lifecycle_state = 'deleted', tombstone_reason = 'user_destroy'
         WHERE id = $1",
    )
    .bind(seed.instance_a_id)
    .execute(&mut *sys_tx)
    .await?;

    sqlx::query(
        "INSERT INTO instance_ownership_history (
            instance_id, cloud_account_id, resource_generation, from_user_id, to_user_id, transition_type, actor_user_id, reason
         ) VALUES ($1, $2, 1, $3, NULL, 'deleted_tombstone', $3, 'user_destroy')",
    )
    .bind(seed.instance_a_id)
    .bind(seed.account_id)
    .bind(seed.user_a_id.0)
    .execute(&mut *sys_tx)
    .await?;

    let rebuilt_id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO instances (
            id, cloud_account_id, tenant_user_id, aws_account_id, region,
            cloud_name, display_alias, arn, resource_generation, platform,
            blueprint_id, bundle_id, ownership_status
         ) VALUES (
            $1, $2, $3, '123456789012', 'us-east-1',
            'cp-inst-a-1', 'alpha-box-rebuilt', $4, 2, 'linux',
            'ubuntu_24_04', 'nano_3_0', 'assigned'
         )",
    )
    .bind(rebuilt_id)
    .bind(seed.account_id)
    .bind(seed.user_a_id.0)
    .bind(format!(
        "arn:aws:lightsail:us-east-1:123456789012:Instance/{rebuilt_id}"
    ))
    .execute(&mut *sys_tx)
    .await?;

    let gen_rows = sqlx::query(
        "SELECT id, resource_generation, deleted_at IS NOT NULL AS is_tombstone
         FROM instances
         WHERE cloud_account_id = $1 AND region = 'us-east-1' AND cloud_name = 'cp-inst-a-1'
         ORDER BY resource_generation ASC",
    )
    .bind(seed.account_id)
    .fetch_all(&mut *sys_tx)
    .await?;
    assert_eq!(gen_rows.len(), 2);
    assert_eq!(gen_rows[0].get::<i64, _>("resource_generation"), 1);
    assert!(gen_rows[0].get::<bool, _>("is_tombstone"));
    assert_eq!(gen_rows[1].get::<i64, _>("resource_generation"), 2);
    assert!(!gen_rows[1].get::<bool, _>("is_tombstone"));

    sys_tx.commit().await?;

    pools.close().await;
    admin_pool.close().await;
    pg.cleanup().await;
    Ok(())
}
