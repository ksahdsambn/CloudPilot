use crate::harness::{make_principal, seed_e05_db_fixture, EphemeralPg};
use chrono::Utc;
use cloudpilot::runtime::TowerServiceExt;
use cp_core::{
    AccountId, AuditEntryPoint, AuditLogEntry, AuditOutcome, AuthIdentityType, InstanceId, Role,
};
use cp_db::db::{
    begin_archiver_tx, begin_rls_tx, begin_scanner_tx, begin_worker_tx, DbContext, DbPools,
};
use cp_db::repos::c07::{C07Repo, LoginAuthMethod, LoginOutcome, NewCloudApiLog, NewLoginAuditLog};
use cp_domain::audit::CloudApiOutcome;
use cp_http::common::axum::{
    body::Body,
    http::{header::AUTHORIZATION, Method, Request, StatusCode},
    Extension, Router,
};
use cp_http::common::{
    async_trait, with_request_id_layer, AppState, AuthAuthenticator, AuthRequestMetadata,
    AuthenticatedSession, PresentedCredential,
};
use cp_http::routes::build_router;
use cp_http::routes::c07::C07HttpContext;
use serde_json::json;
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Arc;

#[derive(Clone)]
struct AdminTokenAuth {
    tokens: HashMap<String, cp_core::AuthPrincipal>,
}

#[async_trait]
impl AuthAuthenticator for AdminTokenAuth {
    async fn authenticate(
        &self,
        credential: &PresentedCredential,
        _meta: &AuthRequestMetadata,
    ) -> cp_core::CoreResult<AuthenticatedSession> {
        let token = match credential {
            PresentedCredential::BearerToken(t) => t,
            PresentedCredential::SessionCookie { .. } => {
                return Err(cp_core::CoreError::new(
                    cp_core::ErrorCode::Unauthorized,
                    "session cookie unsupported",
                ));
            }
        };
        let principal = self.tokens.get(token).cloned().ok_or_else(|| {
            cp_core::CoreError::new(cp_core::ErrorCode::Unauthorized, "invalid bearer token")
        })?;
        Ok(AuthenticatedSession {
            principal,
            csrf_token: None,
        })
    }
}

#[tokio::test]
async fn log_append_only_immutability() -> anyhow::Result<()> {
    let pg = EphemeralPg::start().await?;
    let admin_pool = pg.connect_admin_and_migrate().await?;
    let fx = seed_e05_db_fixture(&admin_pool, 1).await?;
    let pools = DbPools::connect_and_verify(&pg.pools_config()?).await?;

    let repo = C07Repo::new(pools.app.clone()).with_system_pool(pools.system.clone());
    let admin_ctx = DbContext::for_user(fx.admin_id, Role::SuperAdmin);
    let user_a_ctx = DbContext::for_user(fx.user_a_id, Role::Member);
    let inst_id = fx.instance_ids[0];

    // 1. Verify INSERT (append) succeeds for all 3 audit tables.
    let audit_row = repo
        .append_audit_with_ctx(
            user_a_ctx,
            &AuditLogEntry {
                occurred_at: Utc::now(),
                actor_user_id: Some(fx.user_a_id),
                beneficiary_user_id: Some(fx.user_a_id),
                auth_identity_type: AuthIdentityType::Session,
                source_ip: Some("203.0.113.10".parse::<IpAddr>()?),
                entry_point: AuditEntryPoint::Ui,
                cloud_account_id: Some(AccountId::from(fx.account_id)),
                region: Some("us-east-1".to_string()),
                instance_id: Some(InstanceId::from(inst_id)),
                resource_generation: Some(1),
                action: "instance.stop".to_string(),
                policy_id: None,
                threshold_evidence: None,
                before_state: Some(json!({ "power_state": "running" })),
                after_state: Some(json!({ "power_state": "stopped" })),
                request_id: Some("req_e05_append_1".to_string()),
                job_id: None,
                aws_request_id: Some("aws-e05-1".to_string()),
                attempt_count: 1,
                duration_ms: Some(12),
                outcome: AuditOutcome::Succeeded,
                error_code: None,
            },
        )
        .await?;

    let cloud_row = repo
        .append_cloud_api_log(
            admin_ctx.clone(),
            &NewCloudApiLog {
                occurred_at: Utc::now(),
                request_id: Some("req_e05_append_1".to_string()),
                job_id: None,
                cloud_account_id: Some(AccountId::from(fx.account_id)),
                region: Some("us-east-1".to_string()),
                service_name: "lightsail".to_string(),
                operation: "StopInstance".to_string(),
                aws_request_id: Some("aws-e05-1".to_string()),
                http_status: Some(200),
                duration_ms: 19,
                throttled: false,
                outcome: CloudApiOutcome::Succeeded,
                error_code: None,
            },
        )
        .await?;

    let login_row = repo
        .append_login_audit_log(
            DbContext::auth_scope(),
            &NewLoginAuditLog {
                occurred_at: Utc::now(),
                user_id: Some(fx.user_a_id),
                username_attempted: "user_a_e05".to_string(),
                source_ip: Some("203.0.113.10".parse::<IpAddr>()?),
                user_agent: "CloudPilotE05Test/1.0".to_string(),
                auth_method: LoginAuthMethod::Password,
                outcome: LoginOutcome::Succeeded,
                failure_reason: None,
            },
        )
        .await?;

    // 2. cp_app (even with app.current_role = 'super_admin') MUST NOT UPDATE, DELETE, or TRUNCATE.
    for (table, id) in [
        ("audit_logs", audit_row.id),
        ("cloud_api_logs", cloud_row.id),
        ("login_audit_logs", login_row.id),
    ] {
        let mut tx = begin_rls_tx(&pools.app, admin_ctx.clone()).await?;
        let upd_err = sqlx::query(sqlx::AssertSqlSafe(format!(
            "UPDATE {table} SET occurred_at = now() WHERE id = $1"
        )))
        .bind(id)
        .execute(&mut *tx)
        .await
        .expect_err("cp_app UPDATE on audit table must be rejected");
        let upd_msg = upd_err.to_string();
        assert!(
            upd_msg.contains("permission denied") || upd_msg.contains("append-only"),
            "unexpected UPDATE error for {table}: {upd_msg}"
        );
        tx.rollback().await?;

        let mut tx = begin_rls_tx(&pools.app, admin_ctx.clone()).await?;
        let del_err = sqlx::query(sqlx::AssertSqlSafe(format!(
            "DELETE FROM {table} WHERE id = $1"
        )))
        .bind(id)
        .execute(&mut *tx)
        .await
        .expect_err("cp_app DELETE on audit table must be rejected");
        let del_msg = del_err.to_string();
        assert!(
            del_msg.contains("permission denied") || del_msg.contains("append-only"),
            "unexpected DELETE error for {table}: {del_msg}"
        );
        tx.rollback().await?;

        let mut tx = begin_rls_tx(&pools.app, admin_ctx.clone()).await?;
        let trunc_err = sqlx::query(sqlx::AssertSqlSafe(format!("TRUNCATE TABLE {table}")))
            .execute(&mut *tx)
            .await
            .expect_err("cp_app TRUNCATE on audit table must be rejected");
        let trunc_msg = trunc_err.to_string();
        assert!(
            trunc_msg.contains("permission denied") || trunc_msg.contains("must be owner"),
            "unexpected TRUNCATE error for {table}: {trunc_msg}"
        );
        tx.rollback().await?;
    }

    // 3. cp_scanner MUST NOT UPDATE, DELETE, or TRUNCATE audit_logs or cloud_api_logs.
    for (table, id) in [
        ("audit_logs", audit_row.id),
        ("cloud_api_logs", cloud_row.id),
    ] {
        let mut tx = begin_scanner_tx(&pools.scanner).await?;
        let upd_err = sqlx::query(sqlx::AssertSqlSafe(format!(
            "UPDATE {table} SET occurred_at = now() WHERE id = $1"
        )))
        .bind(id)
        .execute(&mut *tx)
        .await
        .expect_err("cp_scanner UPDATE must be rejected");
        assert!(
            upd_err.to_string().contains("permission denied")
                || upd_err.to_string().contains("append-only")
        );
        tx.rollback().await?;

        let mut tx = begin_scanner_tx(&pools.scanner).await?;
        let del_err = sqlx::query(sqlx::AssertSqlSafe(format!(
            "DELETE FROM {table} WHERE id = $1"
        )))
        .bind(id)
        .execute(&mut *tx)
        .await
        .expect_err("cp_scanner DELETE must be rejected");
        assert!(
            del_err.to_string().contains("permission denied")
                || del_err.to_string().contains("append-only")
        );
        tx.rollback().await?;

        let mut tx = begin_scanner_tx(&pools.scanner).await?;
        let trunc_err = sqlx::query(sqlx::AssertSqlSafe(format!("TRUNCATE TABLE {table}")))
            .execute(&mut *tx)
            .await
            .expect_err("cp_scanner TRUNCATE must be rejected");
        assert!(
            trunc_err.to_string().contains("permission denied")
                || trunc_err.to_string().contains("must be owner")
        );
        tx.rollback().await?;
    }

    // 4. cp_system in worker (non-archiver) scope cannot UPDATE/DELETE/TRUNCATE,
    //    and even in archiver scope cannot UPDATE or TRUNCATE.
    for (table, id) in [
        ("audit_logs", audit_row.id),
        ("cloud_api_logs", cloud_row.id),
        ("login_audit_logs", login_row.id),
    ] {
        let mut tx = begin_worker_tx(&pools.system).await?;
        let upd_err = sqlx::query(sqlx::AssertSqlSafe(format!(
            "UPDATE {table} SET occurred_at = now() WHERE id = $1"
        )))
        .bind(id)
        .execute(&mut *tx)
        .await
        .expect_err("cp_system UPDATE must be rejected");
        assert!(upd_err.to_string().contains("permission denied"));
        tx.rollback().await?;

        let mut tx = begin_worker_tx(&pools.system).await?;
        match sqlx::query(sqlx::AssertSqlSafe(format!(
            "DELETE FROM {table} WHERE id = $1"
        )))
        .bind(id)
        .execute(&mut *tx)
        .await
        {
            Ok(res) => assert_eq!(
                res.rows_affected(),
                0,
                "non-archiver cp_system DELETE must affect 0 rows on {table}"
            ),
            Err(e) => assert!(
                e.to_string().contains("append-only")
                    || e.to_string().contains("permission denied"),
                "unexpected non-archiver DELETE error for {table}: {e}"
            ),
        }
        tx.rollback().await?;

        let mut tx = begin_archiver_tx(&pools.system).await?;
        let arch_upd_err = sqlx::query(sqlx::AssertSqlSafe(format!(
            "UPDATE {table} SET occurred_at = now() WHERE id = $1"
        )))
        .bind(id)
        .execute(&mut *tx)
        .await
        .expect_err("archiver cp_system UPDATE must be rejected");
        assert!(arch_upd_err.to_string().contains("permission denied"));
        tx.rollback().await?;

        let mut tx = begin_archiver_tx(&pools.system).await?;
        let arch_trunc_err = sqlx::query(sqlx::AssertSqlSafe(format!("TRUNCATE TABLE {table}")))
            .execute(&mut *tx)
            .await
            .expect_err("archiver cp_system TRUNCATE must be rejected");
        assert!(
            arch_trunc_err.to_string().contains("permission denied")
                || arch_trunc_err.to_string().contains("must be owner")
        );
        tx.rollback().await?;
    }

    // 5. Even BYPASSRLS superuser hits the database append-only triggers on UPDATE and DELETE.
    for (table, id) in [
        ("audit_logs", audit_row.id),
        ("cloud_api_logs", cloud_row.id),
        ("login_audit_logs", login_row.id),
    ] {
        let mut tx = admin_pool.begin().await?;
        let trig_upd = sqlx::query(sqlx::AssertSqlSafe(format!(
            "UPDATE {table} SET occurred_at = now() WHERE id = $1"
        )))
        .bind(id)
        .execute(&mut *tx)
        .await
        .expect_err("append-only trigger must reject superuser UPDATE");
        assert!(
            trig_upd.to_string().contains("append-only"),
            "expected append-only trigger message on {table} UPDATE, got: {trig_upd}"
        );
        tx.rollback().await?;

        let mut tx = admin_pool.begin().await?;
        let trig_del = sqlx::query(sqlx::AssertSqlSafe(format!(
            "DELETE FROM {table} WHERE id = $1"
        )))
        .bind(id)
        .execute(&mut *tx)
        .await
        .expect_err("append-only trigger must reject superuser DELETE");
        assert!(
            trig_del.to_string().contains("append-only"),
            "expected append-only trigger message on {table} DELETE, got: {trig_del}"
        );
        tx.rollback().await?;
    }

    // 6. Verify HTTP log API exposes read-only endpoints and rejects PUT/PATCH/DELETE mutations.
    let mut tokens = HashMap::new();
    tokens.insert(
        "tok_e05_admin".to_string(),
        make_principal(fx.admin_id, "admin_e05", Role::SuperAdmin, true),
    );
    let auth: Arc<dyn AuthAuthenticator> = Arc::new(AdminTokenAuth { tokens });
    let c07_ctx = Arc::new(C07HttpContext::from_repo(repo));
    let app_state = AppState::default().with_authenticator(auth);
    let app: Router = with_request_id_layer(build_router(app_state).layer(Extension(c07_ctx)));

    for path in [
        "/api/v1/logs/audit",
        "/api/v1/logs/cloud-api",
        "/api/v1/logs/logins",
    ] {
        let get_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri(path)
                    .header(AUTHORIZATION, "Bearer tok_e05_admin")
                    .body(Body::empty())?,
            )
            .await?;
        assert_eq!(get_resp.status(), StatusCode::OK, "GET {path} failed");

        for method in [Method::PUT, Method::PATCH, Method::DELETE] {
            let mut_resp = app
                .clone()
                .oneshot(
                    Request::builder()
                        .method(method.clone())
                        .uri(path)
                        .header(AUTHORIZATION, "Bearer tok_e05_admin")
                        .body(Body::empty())?,
                )
                .await?;
            assert!(
                matches!(
                    mut_resp.status(),
                    StatusCode::METHOD_NOT_ALLOWED | StatusCode::NOT_FOUND
                ),
                "{method} {path} must be rejected, got {}",
                mut_resp.status()
            );
        }
    }

    pools.close().await;
    admin_pool.close().await;
    pg.cleanup().await;
    Ok(())
}
