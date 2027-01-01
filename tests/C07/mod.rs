//! Stage C task C07 real PostgreSQL 17 (`postgres:17-alpine`) integration test suite (`LOG-01`).
//!
//! Covers:
//! 1. Append-only enforcement (update/delete rejected on `audit_logs`, `cloud_api_logs`, `login_audit_logs`).
//! 2. Strict secret & startup-script redaction BEFORE DB write AND BEFORE HTTP export.
//! 3. Forced-RLS tenant isolation on audit, cloud-api, login, system queries & exports across roles.
//! 4. `request_id -> job_id -> aws_request_id` correlation trace.
//! 5. Retention purge blocking when billing-period archive is incomplete, and archiver-only execution.
//! 6. OpenAPI pagination (`limit` 50..200, stable tie-breaker, validation) & idempotent exports.

mod harness;

use chrono::{DateTime, Duration, NaiveDate, TimeZone, Utc};
use cloudpilot::runtime::TowerServiceExt;
use cp_core::{
    AccountId, AuditEntryPoint, AuditLogEntry, AuditOutcome, AuthIdentityType, AuthPrincipal,
    CoreError, CoreResult, ErrorCode, ErrorResponse, InstanceId, JobId, Role,
};
use cp_db::db::{begin_rls_tx, begin_worker_tx, DbContext};
use cp_db::repos::c07::{
    AuditLogFilter, C07Repo, LoginAuthMethod, LoginOutcome, NewCloudApiLog, NewLoginAuditLog,
    REDACTED_VALUE,
};
use cp_domain::audit::{
    AuditLogItem, AuditRecordInput, AuditService, CloudApiLogItem, CloudApiOutcome, LogExportJob,
    LoginLogItem, SystemLogItem, SystemLogLevel,
};
use cp_http::common::axum::{
    body::{to_bytes, Body},
    http::{header::AUTHORIZATION, Method, Request, StatusCode},
    Extension, Router,
};
use cp_http::common::{
    async_trait, with_request_id_layer, AppState, AuthAuthenticator, AuthRequestMetadata,
    AuthenticatedSession, PaginatedResponse, PresentedCredential, IDEMPOTENCY_KEY_HEADER,
    X_IDEMPOTENCY_REPLAYED_HEADER, X_REQUEST_ID_HEADER,
};
use cp_http::routes::build_router;
use cp_http::routes::c07::C07HttpContext;
use harness::{make_principal, seed_multi_tenant_fixture, EphemeralPg, SeedFixture};
use serde_json::json;
use sqlx::Row;
use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::sync::Arc;
use uuid::Uuid;

#[derive(Clone)]
struct TokenMapAuthenticator {
    tokens: HashMap<String, AuthPrincipal>,
}

impl TokenMapAuthenticator {
    fn from_fixture(fx: &SeedFixture) -> Self {
        let mut tokens = HashMap::new();
        tokens.insert(
            "tok_admin".to_string(),
            make_principal(fx.admin_id, "admin_c07", Role::SuperAdmin),
        );
        tokens.insert(
            "tok_user_a".to_string(),
            make_principal(fx.user_a_id, "user_a_c07", Role::Member),
        );
        tokens.insert(
            "tok_user_b".to_string(),
            make_principal(fx.user_b_id, "user_b_c07", Role::Member),
        );
        tokens.insert(
            "tok_readonly".to_string(),
            make_principal(fx.readonly_id, "user_r_c07", Role::Readonly),
        );
        Self { tokens }
    }
}

#[async_trait]
impl AuthAuthenticator for TokenMapAuthenticator {
    async fn authenticate(
        &self,
        credential: &PresentedCredential,
        _meta: &AuthRequestMetadata,
    ) -> CoreResult<AuthenticatedSession> {
        match credential {
            PresentedCredential::BearerToken(tok) => {
                let mut principal = self.tokens.get(tok).cloned().ok_or_else(|| {
                    CoreError::new(ErrorCode::Unauthorized, "invalid bearer token")
                })?;
                principal.identity_type = AuthIdentityType::ApiToken;
                Ok(AuthenticatedSession {
                    principal,
                    csrf_token: None,
                })
            }
            PresentedCredential::SessionCookie { .. } => Err(CoreError::new(
                ErrorCode::Unauthorized,
                "cookie not used in C07 harness",
            )),
        }
    }
}

fn build_test_app(ctx: Arc<C07HttpContext>, fx: &SeedFixture) -> Router {
    let auth = Arc::new(TokenMapAuthenticator::from_fixture(fx));
    let state = AppState::default().with_authenticator(auth);
    with_request_id_layer(build_router(state).layer(Extension(ctx)))
}

#[test]
fn c07_contract_stub_compiles() {
    let req_id = cp_core::RequestId::new();
    assert!(req_id.0.starts_with("req_"));
    assert!(cp_domain::audit::audit_module_ready().is_ok());
}

#[tokio::test]
async fn c07_append_only_enforced_against_app_and_non_archiver() -> anyhow::Result<()> {
    let pg = EphemeralPg::start().await?;
    let (admin_pool, pools) = pg.connect_pools_and_migrate().await?;
    let fx = seed_multi_tenant_fixture(&admin_pool).await?;
    let repo = C07Repo::new(pools.app.clone()).with_system_pool(pools.system.clone());

    let admin_ctx = DbContext::for_user(fx.admin_id, Role::SuperAdmin);
    let user_a_ctx = DbContext::for_user(fx.user_a_id, Role::Member);

    let audit_row = repo
        .append_audit_with_ctx(
            user_a_ctx.clone(),
            &AuditLogEntry {
                occurred_at: Utc::now(),
                actor_user_id: Some(fx.user_a_id),
                beneficiary_user_id: Some(fx.user_a_id),
                auth_identity_type: AuthIdentityType::Session,
                source_ip: Some("203.0.113.10".parse::<IpAddr>()?),
                entry_point: AuditEntryPoint::Ui,
                cloud_account_id: Some(AccountId::from(fx.account_id)),
                region: Some("us-east-1".to_string()),
                instance_id: Some(InstanceId::from(fx.instance_a_id)),
                resource_generation: Some(1),
                action: "instance.start".to_string(),
                policy_id: None,
                threshold_evidence: None,
                before_state: Some(json!({"state": "stopped"})),
                after_state: Some(json!({"state": "running"})),
                request_id: Some("req_append_1".to_string()),
                aws_request_id: Some("aws-append-1".to_string()),
                job_id: None,
                attempt_count: 1,
                duration_ms: Some(42),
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
                request_id: Some("req_append_1".to_string()),
                job_id: None,
                cloud_account_id: Some(AccountId::from(fx.account_id)),
                region: Some("us-east-1".to_string()),
                service_name: "lightsail".to_string(),
                operation: "StartInstance".to_string(),
                aws_request_id: Some("aws-append-1".to_string()),
                http_status: Some(200),
                duration_ms: 42,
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
                username_attempted: "user_a_c07".to_string(),
                source_ip: Some("203.0.113.10".parse::<IpAddr>()?),
                user_agent: "CloudPilotTest/1.0".to_string(),
                auth_method: LoginAuthMethod::Password,
                outcome: LoginOutcome::Succeeded,
                failure_reason: None,
            },
        )
        .await?;

    // 1. cp_app cannot UPDATE or DELETE any of the 3 append-only tables.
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
        .expect_err("cp_app UPDATE on audit table must fail");
        assert!(
            upd_err.to_string().contains("permission denied")
                || upd_err.to_string().contains("append-only"),
            "unexpected UPDATE error for {table}: {upd_err}"
        );
        tx.rollback().await?;

        let mut tx = begin_rls_tx(&pools.app, admin_ctx.clone()).await?;
        let del_err = sqlx::query(sqlx::AssertSqlSafe(format!(
            "DELETE FROM {table} WHERE id = $1"
        )))
        .bind(id)
        .execute(&mut *tx)
        .await
        .expect_err("cp_app DELETE on audit table must fail");
        assert!(
            del_err.to_string().contains("permission denied")
                || del_err.to_string().contains("append-only"),
            "unexpected DELETE error for {table}: {del_err}"
        );
        tx.rollback().await?;
    }

    // 2. cp_system CANNOT UPDATE audit tables (even with archiver scope).
    {
        let mut tx = cp_db::db::begin_archiver_tx(&pools.system).await?;
        let err = sqlx::query("UPDATE audit_logs SET action = 'tampered' WHERE id = $1")
            .bind(audit_row.id)
            .execute(&mut *tx)
            .await
            .expect_err("cp_system UPDATE on audit_logs must be revoked");
        assert!(err.to_string().contains("permission denied"));
        tx.rollback().await?;
    }

    // 3. cp_system in non-archiver scope ('worker') CANNOT DELETE audit rows (RLS + trigger).
    {
        let mut tx = begin_worker_tx(&pools.system).await?;
        let del = sqlx::query("DELETE FROM audit_logs WHERE id = $1")
            .bind(audit_row.id)
            .execute(&mut *tx)
            .await;
        match del {
            Ok(res) => assert_eq!(res.rows_affected(), 0, "worker RLS must block delete"),
            Err(e) => assert!(
                e.to_string().contains("append-only") || e.to_string().contains("42501"),
                "unexpected worker error: {e}"
            ),
        }
        tx.rollback().await?;
    }

    // 4. cp_migrator without archiver scope deletes 0 rows (blocked by forced RLS),
    //    and superuser (BYPASSRLS) hits trg_audit_logs_append_only trigger directly!
    {
        let mut tx = pools.migrator.begin().await?;
        let res = sqlx::query("DELETE FROM audit_logs WHERE id = $1")
            .bind(audit_row.id)
            .execute(&mut *tx)
            .await?;
        assert_eq!(res.rows_affected(), 0);
        tx.rollback().await?;
    }
    {
        let mut tx = admin_pool.begin().await?;
        let err = sqlx::query("DELETE FROM audit_logs WHERE id = $1")
            .bind(audit_row.id)
            .execute(&mut *tx)
            .await
            .expect_err("append-only trigger must reject delete even for BYPASSRLS superuser");
        assert!(
            err.to_string().contains("append-only"),
            "expected append-only trigger rejection, got: {err}"
        );
        tx.rollback().await?;
    }

    pools.app.close().await;
    pools.scanner.close().await;
    pools.system.close().await;
    pools.migrator.close().await;
    admin_pool.close().await;
    pg.cleanup().await;
    Ok(())
}

#[tokio::test]
async fn c07_redaction_enforced_on_write_and_export() -> anyhow::Result<()> {
    let pg = EphemeralPg::start().await?;
    let (admin_pool, pools) = pg.connect_pools_and_migrate().await?;
    let fx = seed_multi_tenant_fixture(&admin_pool).await?;
    let repo = C07Repo::new(pools.app.clone()).with_system_pool(pools.system.clone());
    let ctx = Arc::new(C07HttpContext::from_repo(repo.clone()));
    let app = build_test_app(ctx.clone(), &fx);

    let secret_pw = "SuperSecretPass_987!";
    let secret_pat = "cp_pat_topsecret_token_abcdef";
    let secret_sess = "cp_sess_live_cookie_999";
    let secret_aws = "AKIAIOSFODNN7EXAMPLE";
    let secret_pem = "-----BEGIN OPENSSH PRIVATE KEY-----\nPRIVATE_KEY_BODY_XYZ\n-----END OPENSSH PRIVATE KEY-----";
    let secret_script =
        "#!/bin/bash\nexport DB_PASS=ultra_secret_script_val\ncurl -s https://evil.test";
    let secret_cloud_init = "#cloud-config\npassword: cloud_init_secret_pw";
    let secret_webhook = "https://hooks.slack.com/services/T111/B222/SLACK_SECRET_ZZZ";
    let secret_smtp = "smtps://admin:smtp_pw_secret@mail.example.test:465";
    let secret_raw_body = "raw_body_secret_payload_123";

    let input = AuditRecordInput {
        occurred_at: Utc::now(),
        actor_user_id: Some(fx.user_a_id),
        beneficiary_user_id: Some(fx.user_a_id),
        auth_identity_type: AuthIdentityType::ApiToken,
        token_id: None,
        source_ip: Some("198.51.100.7".parse::<IpAddr>()?),
        entry_point: AuditEntryPoint::ApiToken,
        cloud_account_id: Some(AccountId::from(fx.account_id)),
        region: Some("us-east-1".to_string()),
        instance_id: Some(InstanceId::from(fx.instance_a_id)),
        resource_generation: Some(2),
        action: "instance.create".to_string(),
        policy_id: None,
        threshold_evidence: Some(json!({
            "webhook_url": secret_webhook,
            "smtp_url": secret_smtp,
            "webhook_secret": "whsec_42",
            "safe_metric": 95
        })),
        before_state: Some(json!({
            "password": secret_pw,
            "api_token": secret_pat,
            "session_token": secret_sess,
            "raw_request_body": { "secret": secret_raw_body, "password": secret_pw }
        })),
        after_state: Some(json!({
            "user_data": secret_script,
            "cloud_init": secret_cloud_init,
            "ssh_private_key": secret_pem,
            "note": format!("Bearer {secret_pat} {secret_aws}"),
            "has_user_data": true,
            "state": "running"
        })),
        request_id: Some("req_redact_01".to_string()),
        aws_request_id: Some("aws-redact-01".to_string()),
        job_id: None,
        attempt_count: 1,
        duration_ms: Some(120),
        outcome: AuditOutcome::Succeeded,
        error_code: Some(format!(
            "Authorization: Bearer {secret_pat} password={secret_pw}"
        )),
    };

    let inserted = ctx
        .audit_service
        .record_outcome(DbContext::for_user(fx.user_a_id, Role::Member), &input)
        .await?;

    // Verify in PostgreSQL directly that NO raw secrets were persisted!
    let db_row = sqlx::query(
        "SELECT threshold_evidence::text AS te, before_state::text AS bs, after_state::text AS afs, error_code
         FROM audit_logs WHERE id = $1",
    )
    .bind(inserted.id)
    .fetch_one(&admin_pool)
    .await?;

    let te: String = db_row.get("te");
    let bs: String = db_row.get("bs");
    let afs: String = db_row.get("afs");
    let err_code: String = db_row.get("error_code");
    let combined_db = format!("{te}\n{bs}\n{afs}\n{err_code}");

    for forbidden in [
        secret_pw,
        secret_pat,
        secret_sess,
        secret_aws,
        "PRIVATE_KEY_BODY_XYZ",
        "ultra_secret_script_val",
        "cloud_init_secret_pw",
        "SLACK_SECRET_ZZZ",
        "smtp_pw_secret",
        "whsec_42",
        secret_raw_body,
    ] {
        assert!(
            !combined_db.contains(forbidden),
            "DB stored forbidden secret '{forbidden}' in audit_logs: {combined_db}"
        );
    }
    assert!(te.contains(REDACTED_VALUE));
    assert!(bs.contains(REDACTED_VALUE));
    assert!(afs.contains(REDACTED_VALUE));
    assert!(afs.contains("\"has_user_data\": true"));
    assert!(te.contains("\"safe_metric\": 95"));

    // Also push a sensitive message to SystemLogStore & verify redaction
    ctx.system_logs.push(
        Utc::now(),
        SystemLogLevel::Warn,
        "notifier",
        format!("webhook failed for {secret_webhook} token={secret_pat}"),
        Some(&json!({"smtp_password": secret_pw, "component": "mailer"})),
    );

    // Insert a simulated unredacted legacy row directly via admin_pool to verify PRE-EXPORT redaction!
    sqlx::query(
        "INSERT INTO audit_logs (
            actor_user_id, beneficiary_user_id, auth_identity_type, entry_point,
            action, before_state, after_state, request_id, outcome
         ) VALUES (
            $1, $1, 'session', 'ui',
            'legacy.check',
            jsonb_build_object('password', 'LegacySecretPW_999', 'raw_body', 'RawBodySecret_888'),
            jsonb_build_object('startup_script', '#!/bin/bash\nrm -rf /secret_legacy_script'),
            'req_legacy_dirty',
            'succeeded'
         )",
    )
    .bind(fx.user_a_id.0)
    .execute(&admin_pool)
    .await?;

    // Check HTTP streaming CSV export
    let csv_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/api/v1/logs/audit/export?format=csv")
                .header(AUTHORIZATION, "Bearer tok_user_a")
                .body(Body::empty())?,
        )
        .await?;
    assert_eq!(csv_resp.status(), StatusCode::OK);
    let csv_bytes = to_bytes(csv_resp.into_body(), 1_048_576).await?;
    let csv_text = String::from_utf8(csv_bytes.to_vec())?;
    assert!(csv_text.starts_with("id,occurred_at,"));
    for forbidden in [
        secret_pw,
        secret_pat,
        "LegacySecretPW_999",
        "RawBodySecret_888",
        "secret_legacy_script",
    ] {
        assert!(
            !csv_text.contains(forbidden),
            "CSV export leaked '{forbidden}': {csv_text}"
        );
    }

    // Check POST /api/v1/logs/exports -> GET /api/v1/logs/exports/{id}/download (jsonl)
    let create_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/logs/exports")
                .header(AUTHORIZATION, "Bearer tok_user_a")
                .header("content-type", "application/json")
                .body(Body::from(
                    json!({"log_kind": "audit", "format": "jsonl"}).to_string(),
                ))?,
        )
        .await?;
    assert_eq!(create_resp.status(), StatusCode::ACCEPTED);
    let job_bytes = to_bytes(create_resp.into_body(), 65_536).await?;
    let export_job: LogExportJob = serde_json::from_slice(&job_bytes)?;
    let dl_url = export_job.download_url.expect("download_url present");

    let dl_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(&dl_url)
                .header(AUTHORIZATION, "Bearer tok_user_a")
                .body(Body::empty())?,
        )
        .await?;
    assert_eq!(dl_resp.status(), StatusCode::OK);
    let dl_text = String::from_utf8(to_bytes(dl_resp.into_body(), 1_048_576).await?.to_vec())?;
    assert!(!dl_text.contains("LegacySecretPW_999"));
    assert!(!dl_text.contains("secret_legacy_script"));
    assert!(!dl_text.contains(secret_pat));

    // Check /api/v1/logs/system redaction (admin)
    let sys_resp = app
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/api/v1/logs/system")
                .header(AUTHORIZATION, "Bearer tok_admin")
                .body(Body::empty())?,
        )
        .await?;
    assert_eq!(sys_resp.status(), StatusCode::OK);
    let sys_page: PaginatedResponse<SystemLogItem> =
        serde_json::from_slice(&to_bytes(sys_resp.into_body(), 65_536).await?)?;
    let sys_json = serde_json::to_string(&sys_page)?;
    assert!(!sys_json.contains("SLACK_SECRET_ZZZ"));
    assert!(!sys_json.contains(secret_pat));
    assert!(!sys_json.contains(secret_pw));

    pools.app.close().await;
    pools.scanner.close().await;
    pools.system.close().await;
    pools.migrator.close().await;
    admin_pool.close().await;
    pg.cleanup().await;
    Ok(())
}

#[tokio::test]
async fn c07_forced_rls_tenant_isolation_http_and_db() -> anyhow::Result<()> {
    let pg = EphemeralPg::start().await?;
    let (admin_pool, pools) = pg.connect_pools_and_migrate().await?;
    let fx = seed_multi_tenant_fixture(&admin_pool).await?;
    let repo = C07Repo::new(pools.app.clone()).with_system_pool(pools.system.clone());
    let ctx = Arc::new(C07HttpContext::from_repo(repo.clone()));
    let app = build_test_app(ctx, &fx);

    let base_entry = |actor, beneficiary, inst, req: &str, action: &str| AuditLogEntry {
        occurred_at: Utc::now(),
        actor_user_id: Some(actor),
        beneficiary_user_id: beneficiary,
        auth_identity_type: AuthIdentityType::Session,
        source_ip: Some("203.0.113.5".parse().unwrap()),
        entry_point: AuditEntryPoint::Ui,
        cloud_account_id: Some(AccountId::from(fx.account_id)),
        region: Some("us-east-1".to_string()),
        instance_id: Some(InstanceId::from(inst)),
        resource_generation: Some(1),
        action: action.to_string(),
        policy_id: None,
        threshold_evidence: None,
        before_state: None,
        after_state: None,
        request_id: Some(req.to_string()),
        aws_request_id: None,
        job_id: None,
        attempt_count: 1,
        duration_ms: Some(10),
        outcome: AuditOutcome::Succeeded,
        error_code: None,
    };

    // User A event
    repo.append_audit_with_ctx(
        DbContext::for_user(fx.user_a_id, Role::Member),
        &base_entry(
            fx.user_a_id,
            Some(fx.user_a_id),
            fx.instance_a_id,
            "req_rls_a",
            "action.user_a",
        ),
    )
    .await?;

    // User B event
    repo.append_audit_with_ctx(
        DbContext::for_user(fx.user_b_id, Role::Member),
        &base_entry(
            fx.user_b_id,
            Some(fx.user_b_id),
            fx.instance_b_id,
            "req_rls_b",
            "action.user_b",
        ),
    )
    .await?;

    // Readonly event (created by admin on behalf of readonly beneficiary)
    repo.append_audit_with_ctx(
        DbContext::for_user(fx.admin_id, Role::SuperAdmin),
        &base_entry(
            fx.admin_id,
            Some(fx.readonly_id),
            fx.instance_r_id,
            "req_rls_ro",
            "action.for_readonly",
        ),
    )
    .await?;

    // Cloud API log (admin/system only)
    repo.append_cloud_api_log(
        DbContext::for_user(fx.admin_id, Role::SuperAdmin),
        &NewCloudApiLog {
            occurred_at: Utc::now(),
            request_id: Some("req_rls_b".to_string()),
            job_id: None,
            cloud_account_id: Some(AccountId::from(fx.account_id)),
            region: Some("us-east-1".to_string()),
            service_name: "lightsail".to_string(),
            operation: "StopInstance".to_string(),
            aws_request_id: Some("aws-rls-b".to_string()),
            http_status: Some(200),
            duration_ms: 25,
            throttled: false,
            outcome: CloudApiOutcome::Succeeded,
            error_code: None,
        },
    )
    .await?;

    // Login logs for A and B
    for (uid, uname) in [(fx.user_a_id, "user_a_c07"), (fx.user_b_id, "user_b_c07")] {
        repo.append_login_audit_log(
            DbContext::auth_scope(),
            &NewLoginAuditLog {
                occurred_at: Utc::now(),
                user_id: Some(uid),
                username_attempted: uname.to_string(),
                source_ip: Some("203.0.113.5".parse().unwrap()),
                user_agent: "UA".to_string(),
                auth_method: LoginAuthMethod::Password,
                outcome: LoginOutcome::Succeeded,
                failure_reason: None,
            },
        )
        .await?;
    }

    // DB-level forced RLS check: User A sees ONLY User A's audit & login rows, 0 cloud_api_logs
    let a_audit = repo
        .query_audit_logs(
            DbContext::for_user(fx.user_a_id, Role::Member),
            &AuditLogFilter::default(),
        )
        .await?;
    assert_eq!(a_audit.len(), 1);
    assert_eq!(a_audit[0].action, "action.user_a");

    let a_cloud = repo
        .query_cloud_api_logs(
            DbContext::for_user(fx.user_a_id, Role::Member),
            &Default::default(),
        )
        .await?;
    assert!(
        a_cloud.is_empty(),
        "member must see 0 cloud_api_logs under RLS"
    );

    // HTTP-level check: Unauthenticated -> 401
    let unauth = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/api/v1/logs/audit")
                .body(Body::empty())?,
        )
        .await?;
    assert_eq!(unauth.status(), StatusCode::UNAUTHORIZED);

    // User A HTTP /logs/audit -> only action.user_a
    let resp_a = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/api/v1/logs/audit")
                .header(AUTHORIZATION, "Bearer tok_user_a")
                .body(Body::empty())?,
        )
        .await?;
    assert_eq!(resp_a.status(), StatusCode::OK);
    let page_a: PaginatedResponse<AuditLogItem> =
        serde_json::from_slice(&to_bytes(resp_a.into_body(), 65_536).await?)?;
    assert_eq!(page_a.items.len(), 1);
    assert_eq!(page_a.items[0].action, "action.user_a");

    // Readonly HTTP /logs/audit -> sees action.for_readonly (beneficiary = readonly_id)
    let resp_ro = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/api/v1/logs/audit")
                .header(AUTHORIZATION, "Bearer tok_readonly")
                .body(Body::empty())?,
        )
        .await?;
    assert_eq!(resp_ro.status(), StatusCode::OK);
    let page_ro: PaginatedResponse<AuditLogItem> =
        serde_json::from_slice(&to_bytes(resp_ro.into_body(), 65_536).await?)?;
    assert_eq!(page_ro.items.len(), 1);
    assert_eq!(page_ro.items[0].action, "action.for_readonly");

    // Admin HTTP /logs/audit -> sees all 3 cross-user events
    let resp_admin = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/api/v1/logs/audit")
                .header(AUTHORIZATION, "Bearer tok_admin")
                .body(Body::empty())?,
        )
        .await?;
    assert_eq!(resp_admin.status(), StatusCode::OK);
    let page_admin: PaginatedResponse<AuditLogItem> =
        serde_json::from_slice(&to_bytes(resp_admin.into_body(), 65_536).await?)?;
    assert_eq!(page_admin.items.len(), 3);

    // Member & readonly get 403 on /logs/cloud-api and /logs/system
    for tok in ["tok_user_a", "tok_readonly"] {
        for path in ["/api/v1/logs/cloud-api", "/api/v1/logs/system"] {
            let r = app
                .clone()
                .oneshot(
                    Request::builder()
                        .method(Method::GET)
                        .uri(path)
                        .header(AUTHORIZATION, format!("Bearer {tok}"))
                        .body(Body::empty())?,
                )
                .await?;
            assert_eq!(r.status(), StatusCode::FORBIDDEN, "{tok} on {path}");
        }
        let r_exp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/api/v1/logs/exports")
                    .header(AUTHORIZATION, format!("Bearer {tok}"))
                    .header("content-type", "application/json")
                    .body(Body::from(
                        json!({"log_kind": "cloud_api", "format": "csv"}).to_string(),
                    ))?,
            )
            .await?;
        assert_eq!(r_exp.status(), StatusCode::FORBIDDEN);
    }

    // Admin gets 200 on /logs/cloud-api
    let r_cloud_admin = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/api/v1/logs/cloud-api")
                .header(AUTHORIZATION, "Bearer tok_admin")
                .body(Body::empty())?,
        )
        .await?;
    assert_eq!(r_cloud_admin.status(), StatusCode::OK);
    let cloud_page: PaginatedResponse<CloudApiLogItem> =
        serde_json::from_slice(&to_bytes(r_cloud_admin.into_body(), 65_536).await?)?;
    assert_eq!(cloud_page.items.len(), 1);
    assert_eq!(
        cloud_page.items[0].aws_request_id.as_deref(),
        Some("aws-rls-b")
    );

    // User A sees ONLY User A's login logs; Admin sees both
    let r_login_a = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/api/v1/logs/logins")
                .header(AUTHORIZATION, "Bearer tok_user_a")
                .body(Body::empty())?,
        )
        .await?;
    let login_page_a: PaginatedResponse<LoginLogItem> =
        serde_json::from_slice(&to_bytes(r_login_a.into_body(), 65_536).await?)?;
    assert_eq!(login_page_a.items.len(), 1);
    assert_eq!(login_page_a.items[0].identifier, "user_a_c07");

    let r_login_admin = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/api/v1/logs/logins")
                .header(AUTHORIZATION, "Bearer tok_admin")
                .body(Body::empty())?,
        )
        .await?;
    let login_page_admin: PaginatedResponse<LoginLogItem> =
        serde_json::from_slice(&to_bytes(r_login_admin.into_body(), 65_536).await?)?;
    assert_eq!(login_page_admin.items.len(), 2);

    // User A creates an audit export -> User B gets 404 on User A's export ID; Readonly CAN create own export
    let exp_a = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/logs/exports")
                .header(AUTHORIZATION, "Bearer tok_user_a")
                .header("content-type", "application/json")
                .body(Body::from(
                    json!({"log_kind": "audit", "format": "csv"}).to_string(),
                ))?,
        )
        .await?;
    assert_eq!(exp_a.status(), StatusCode::ACCEPTED);
    let exp_a_job: LogExportJob =
        serde_json::from_slice(&to_bytes(exp_a.into_body(), 65_536).await?)?;

    let b_steal = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(format!("/api/v1/logs/exports/{}", exp_a_job.id))
                .header(AUTHORIZATION, "Bearer tok_user_b")
                .body(Body::empty())?,
        )
        .await?;
    assert_eq!(b_steal.status(), StatusCode::NOT_FOUND);

    let a_dl = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(exp_a_job.download_url.unwrap())
                .header(AUTHORIZATION, "Bearer tok_user_a")
                .body(Body::empty())?,
        )
        .await?;
    let a_csv = String::from_utf8(to_bytes(a_dl.into_body(), 65_536).await?.to_vec())?;
    assert!(a_csv.contains("action.user_a"));
    assert!(!a_csv.contains("action.user_b"));
    assert!(!a_csv.contains("action.for_readonly"));

    let ro_exp = app
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/logs/exports")
                .header(AUTHORIZATION, "Bearer tok_readonly")
                .header("content-type", "application/json")
                .body(Body::from(
                    json!({"log_kind": "audit", "format": "jsonl"}).to_string(),
                ))?,
        )
        .await?;
    assert_eq!(ro_exp.status(), StatusCode::ACCEPTED);

    pools.app.close().await;
    pools.scanner.close().await;
    pools.system.close().await;
    pools.migrator.close().await;
    admin_pool.close().await;
    pg.cleanup().await;
    Ok(())
}

#[tokio::test]
async fn c07_correlation_trace_request_job_aws() -> anyhow::Result<()> {
    let pg = EphemeralPg::start().await?;
    let (admin_pool, pools) = pg.connect_pools_and_migrate().await?;
    let fx = seed_multi_tenant_fixture(&admin_pool).await?;
    let repo = C07Repo::new(pools.app.clone()).with_system_pool(pools.system.clone());
    let service = AuditService::new(repo.clone());
    let ctx = Arc::new(C07HttpContext::from_repo(repo.clone()));
    let app = build_test_app(ctx, &fx);

    let job_id = Uuid::new_v4();
    let req_id = "req_trace_chain_777";

    // Seed jobs row so FK jobs(id) is satisfied!
    {
        let mut tx = begin_worker_tx(&pools.system).await?;
        sqlx::query(
            "INSERT INTO jobs (id, tenant_user_id, actor_user_id, cloud_account_id, instance_id, target_resource_generation, action_type, status, trigger_source, request_id)
             VALUES ($1, $2, $2, $3, $4, 1, 'reboot', 'succeeded', 'ui', $5)",
        )
        .bind(job_id)
        .bind(fx.user_a_id.0)
        .bind(fx.account_id)
        .bind(fx.instance_a_id)
        .bind(req_id)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
    }

    // 1. Intent audit row (request_id -> job_id)
    let mut intent = AuditRecordInput::intent(
        "instance.reboot",
        AuthIdentityType::Session,
        AuditEntryPoint::Ui,
    );
    intent.actor_user_id = Some(fx.user_a_id);
    intent.beneficiary_user_id = Some(fx.user_a_id);
    intent.cloud_account_id = Some(AccountId::from(fx.account_id));
    intent.region = Some("us-east-1".to_string());
    intent.instance_id = Some(InstanceId::from(fx.instance_a_id));
    intent.resource_generation = Some(1);
    intent.request_id = Some(req_id.to_string());
    intent.job_id = Some(JobId::from(job_id));
    intent.before_state = Some(json!({"state": "running"}));
    service
        .record_intent(DbContext::for_user(fx.user_a_id, Role::Member), &intent)
        .await?;

    // 2. Cloud API calls linked ONLY via job_id (first throttled, second succeeded) -> aws_request_id
    C07Repo::append_cloud_api_log_on_pool(
        &pools.system,
        DbContext::worker_scope(),
        &NewCloudApiLog {
            occurred_at: Utc::now(),
            request_id: None,
            job_id: Some(JobId::from(job_id)),
            cloud_account_id: Some(AccountId::from(fx.account_id)),
            region: Some("us-east-1".to_string()),
            service_name: "lightsail".to_string(),
            operation: "RebootInstance".to_string(),
            aws_request_id: Some("aws-req-001".to_string()),
            http_status: Some(429),
            duration_ms: 85,
            throttled: true,
            outcome: CloudApiOutcome::Throttled,
            error_code: Some("ThrottlingException".to_string()),
        },
    )
    .await?;

    C07Repo::append_cloud_api_log_on_pool(
        &pools.system,
        DbContext::worker_scope(),
        &NewCloudApiLog {
            occurred_at: Utc::now(),
            request_id: Some(req_id.to_string()),
            job_id: Some(JobId::from(job_id)),
            cloud_account_id: Some(AccountId::from(fx.account_id)),
            region: Some("us-east-1".to_string()),
            service_name: "lightsail".to_string(),
            operation: "RebootInstance".to_string(),
            aws_request_id: Some("aws-req-002".to_string()),
            http_status: Some(200),
            duration_ms: 140,
            throttled: false,
            outcome: CloudApiOutcome::Succeeded,
            error_code: None,
        },
    )
    .await?;

    // 3. Outcome audit row
    let mut outcome = intent.clone();
    outcome.entry_point = AuditEntryPoint::Worker;
    outcome.auth_identity_type = AuthIdentityType::System;
    outcome.aws_request_id = Some("aws-req-002".to_string());
    outcome.attempt_count = 2;
    outcome.duration_ms = Some(225);
    outcome.outcome = AuditOutcome::Succeeded;
    outcome.after_state = Some(json!({"state": "running"}));
    C07Repo::append_audit_on_pool(
        &pools.system,
        DbContext::worker_scope(),
        &outcome.to_sanitized_entry(),
    )
    .await?;

    // Verify full correlation trace as super_admin
    let admin_principal = make_principal(fx.admin_id, "admin_c07", Role::SuperAdmin);
    let trace = service
        .correlate_by_request_id(&admin_principal, req_id)
        .await?;
    assert_eq!(trace.request_id.as_deref(), Some(req_id));
    assert_eq!(trace.job_ids, vec![JobId::from(job_id)]);
    assert_eq!(
        trace.aws_request_ids,
        vec!["aws-req-001".to_string(), "aws-req-002".to_string()]
    );
    assert_eq!(trace.audit_logs.len(), 2);
    assert_eq!(trace.cloud_api_logs.len(), 2);

    // Verify member trace excludes cloud_api_logs via forced RLS while keeping own audit_logs
    let user_a_principal = make_principal(fx.user_a_id, "user_a_c07", Role::Member);
    let trace_a = service
        .correlate_by_request_id(&user_a_principal, req_id)
        .await?;
    assert_eq!(trace_a.audit_logs.len(), 2);
    assert!(trace_a.cloud_api_logs.is_empty());

    // Verify HTTP filter by request_id and job_id
    let http_resp = app
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(format!(
                    "/api/v1/logs/audit?request_id={req_id}&job_id={job_id}"
                ))
                .header(AUTHORIZATION, "Bearer tok_user_a")
                .body(Body::empty())?,
        )
        .await?;
    assert_eq!(http_resp.status(), StatusCode::OK);
    let page: PaginatedResponse<AuditLogItem> =
        serde_json::from_slice(&to_bytes(http_resp.into_body(), 65_536).await?)?;
    assert_eq!(page.items.len(), 2);

    pools.app.close().await;
    pools.scanner.close().await;
    pools.system.close().await;
    pools.migrator.close().await;
    admin_pool.close().await;
    pg.cleanup().await;
    Ok(())
}

#[tokio::test]
async fn c07_retention_purge_blocked_until_billing_archive_verified() -> anyhow::Result<()> {
    let pg = EphemeralPg::start().await?;
    let (admin_pool, pools) = pg.connect_pools_and_migrate().await?;
    let fx = seed_multi_tenant_fixture(&admin_pool).await?;
    let repo = C07Repo::new(pools.app.clone()).with_system_pool(pools.system.clone());

    let admin_ctx = DbContext::for_user(fx.admin_id, Role::SuperAdmin);
    let old_ts = Utc.with_ymd_and_hms(2025, 1, 15, 12, 0, 0).unwrap();
    let recent_ts = Utc.with_ymd_and_hms(2026, 12, 20, 12, 0, 0).unwrap();
    let now = Utc.with_ymd_and_hms(2026, 12, 31, 0, 0, 0).unwrap();
    let jan_month = NaiveDate::from_ymd_opt(2025, 1, 1).unwrap();

    // Enable require_billing_archive = true on audit_logs (retain_days = 365)
    C07Repo::update_retention_policy(&pools.app, admin_ctx.clone(), "audit_logs", 365, true)
        .await?;

    // Insert 1 old audit row (2025-01-15) and 1 recent audit row (2026-12-20)
    for (ts, action) in [(old_ts, "old.event"), (recent_ts, "recent.event")] {
        repo.append_audit_with_ctx(
            admin_ctx.clone(),
            &AuditLogEntry {
                occurred_at: ts,
                actor_user_id: Some(fx.admin_id),
                beneficiary_user_id: Some(fx.admin_id),
                auth_identity_type: AuthIdentityType::Session,
                source_ip: None,
                entry_point: AuditEntryPoint::Ui,
                cloud_account_id: None,
                region: None,
                instance_id: None,
                resource_generation: None,
                action: action.to_string(),
                policy_id: None,
                threshold_evidence: None,
                before_state: None,
                after_state: None,
                request_id: Some(format!("req_{action}")),
                aws_request_id: None,
                job_id: None,
                attempt_count: 1,
                duration_ms: Some(1),
                outcome: AuditOutcome::Succeeded,
                error_code: None,
            },
        )
        .await?;
    }

    // 1. Attempting prune with cp_app pool MUST be rejected!
    let app_err = C07Repo::prune_dataset_with_retention(&pools.app, "audit_logs", now, true)
        .await
        .expect_err("cp_app cannot execute archiver retention purge");
    assert_eq!(app_err.code, ErrorCode::Forbidden);

    // 2. Missing billing_period_archives row for 2025-01-01 -> BLOCKED!
    let missing_err = C07Repo::prune_dataset_with_retention(&pools.system, "audit_logs", now, true)
        .await
        .expect_err("missing billing archive must block purge");
    assert_eq!(missing_err.code, ErrorCode::ResourceConflict);

    // 3. Status 'open' -> still BLOCKED!
    C07Repo::upsert_billing_period_archive(
        &pools.system,
        DbContext::archiver_scope(),
        jan_month,
        "open",
        None,
        None,
    )
    .await?;
    let open_err = C07Repo::prune_dataset_with_retention(&pools.system, "audit_logs", now, true)
        .await
        .expect_err("open billing archive must block purge");
    assert_eq!(open_err.code, ErrorCode::ResourceConflict);

    // 4. Status 'closing' without checksum -> still BLOCKED!
    C07Repo::upsert_billing_period_archive(
        &pools.system,
        DbContext::archiver_scope(),
        jan_month,
        "closing",
        None,
        None,
    )
    .await?;
    let closing_err = C07Repo::prune_dataset_with_retention(&pools.system, "audit_logs", now, true)
        .await
        .expect_err("closing billing archive must block purge");
    assert_eq!(closing_err.code, ErrorCode::ResourceConflict);

    // Verify 0 rows were deleted so far!
    let count_before: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM audit_logs")
        .fetch_one(&admin_pool)
        .await?;
    assert_eq!(count_before, 2);

    // 5. Mark billing_period_archives as 'archived_verified' with 32-byte SHA-256 checksum & timestamp -> SUCCEEDS!
    let checksum = [0xABu8; 32];
    C07Repo::upsert_billing_period_archive(
        &pools.system,
        DbContext::archiver_scope(),
        jan_month,
        "archived_verified",
        Some(&checksum),
        Some(now - Duration::days(1)),
    )
    .await?;

    let report =
        C07Repo::prune_dataset_with_retention(&pools.system, "audit_logs", now, true).await?;
    assert_eq!(report.deleted_rows, 1);
    assert_eq!(report.verified_months, vec![jan_month]);

    let remaining_actions: Vec<String> =
        sqlx::query_scalar("SELECT action FROM audit_logs ORDER BY id")
            .fetch_all(&admin_pool)
            .await?;
    assert_eq!(remaining_actions, vec!["recent.event".to_string()]);

    let policy =
        C07Repo::get_retention_policy(&pools.system, DbContext::archiver_scope(), "audit_logs")
            .await?
            .expect("policy exists");
    assert!(policy.last_pruned_at.is_some());
    assert!(policy.last_archived_before.is_some());

    pools.app.close().await;
    pools.scanner.close().await;
    pools.system.close().await;
    pools.migrator.close().await;
    admin_pool.close().await;
    pg.cleanup().await;
    Ok(())
}

#[tokio::test]
async fn c07_pagination_tie_breaker_and_idempotent_export() -> anyhow::Result<()> {
    let pg = EphemeralPg::start().await?;
    let (admin_pool, pools) = pg.connect_pools_and_migrate().await?;
    let fx = seed_multi_tenant_fixture(&admin_pool).await?;
    let repo = C07Repo::new(pools.app.clone()).with_system_pool(pools.system.clone());
    let ctx = Arc::new(C07HttpContext::from_repo(repo.clone()));
    let app = build_test_app(ctx, &fx);

    let tied_ts: DateTime<Utc> = Utc.with_ymd_and_hms(2026, 12, 30, 10, 0, 0).unwrap();
    let user_ctx = DbContext::for_user(fx.user_a_id, Role::Member);
    for idx in 0..120 {
        repo.append_audit_with_ctx(
            user_ctx.clone(),
            &AuditLogEntry {
                occurred_at: tied_ts,
                actor_user_id: Some(fx.user_a_id),
                beneficiary_user_id: Some(fx.user_a_id),
                auth_identity_type: AuthIdentityType::Session,
                source_ip: None,
                entry_point: AuditEntryPoint::Ui,
                cloud_account_id: None,
                region: None,
                instance_id: None,
                resource_generation: None,
                action: format!("tie.event.{idx:03}"),
                policy_id: None,
                threshold_evidence: None,
                before_state: None,
                after_state: None,
                request_id: Some(format!("req_tie_{idx:03}")),
                aws_request_id: None,
                job_id: None,
                attempt_count: 1,
                duration_ms: Some(1),
                outcome: AuditOutcome::Succeeded,
                error_code: None,
            },
        )
        .await?;
    }

    // Page through all 120 tied-timestamp items using default limit (50) -> 50 + 50 + 20 = 120 unique IDs
    let mut seen_ids = HashSet::new();
    let mut cursor: Option<String> = None;
    let mut page_sizes = Vec::new();
    loop {
        let uri = match cursor {
            Some(ref c) => format!("/api/v1/logs/audit?cursor={c}"),
            None => "/api/v1/logs/audit".to_string(),
        };
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri(uri)
                    .header(AUTHORIZATION, "Bearer tok_user_a")
                    .body(Body::empty())?,
            )
            .await?;
        assert_eq!(resp.status(), StatusCode::OK);
        assert!(resp.headers().get(&X_REQUEST_ID_HEADER).is_some());
        let page: PaginatedResponse<AuditLogItem> =
            serde_json::from_slice(&to_bytes(resp.into_body(), 131_072).await?)?;
        assert_eq!(page.pagination.limit, 50);
        page_sizes.push(page.items.len());
        for item in &page.items {
            assert!(
                seen_ids.insert(item.id.clone()),
                "duplicate item id {} across keyset pages",
                item.id
            );
        }
        if !page.pagination.has_more {
            assert!(page.pagination.next_cursor.is_none());
            break;
        }
        cursor = page.pagination.next_cursor;
        assert!(cursor.is_some());
    }
    assert_eq!(page_sizes, vec![50, 50, 20]);
    assert_eq!(seen_ids.len(), 120);

    // Invalid pagination bounds -> 422 VALIDATION_ERROR
    for bad_uri in [
        "/api/v1/logs/audit?limit=201",
        "/api/v1/logs/audit?limit=0",
        "/api/v1/logs/audit?cursor=not_valid_base64",
    ] {
        let bad = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri(bad_uri)
                    .header(AUTHORIZATION, "Bearer tok_user_a")
                    .body(Body::empty())?,
            )
            .await?;
        assert_eq!(bad.status(), StatusCode::UNPROCESSABLE_ENTITY, "{bad_uri}");
        let err: ErrorResponse = serde_json::from_slice(&to_bytes(bad.into_body(), 65_536).await?)?;
        assert_eq!(err.code, "VALIDATION_ERROR");
    }

    // Idempotent export creation + conflict on different params
    let idem_key = "c07-export-key-0001";
    let first = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/logs/exports")
                .header(AUTHORIZATION, "Bearer tok_user_a")
                .header(IDEMPOTENCY_KEY_HEADER, idem_key)
                .header("content-type", "application/json")
                .body(Body::from(
                    json!({"log_kind": "audit", "format": "csv"}).to_string(),
                ))?,
        )
        .await?;
    assert_eq!(first.status(), StatusCode::ACCEPTED);
    let first_job: LogExportJob =
        serde_json::from_slice(&to_bytes(first.into_body(), 65_536).await?)?;

    let replay = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/logs/exports")
                .header(AUTHORIZATION, "Bearer tok_user_a")
                .header(IDEMPOTENCY_KEY_HEADER, idem_key)
                .header("content-type", "application/json")
                .body(Body::from(
                    json!({"log_kind": "audit", "format": "csv"}).to_string(),
                ))?,
        )
        .await?;
    assert_eq!(replay.status(), StatusCode::ACCEPTED);
    assert_eq!(
        replay
            .headers()
            .get(&X_IDEMPOTENCY_REPLAYED_HEADER)
            .and_then(|v| v.to_str().ok()),
        Some("true")
    );
    let replay_job: LogExportJob =
        serde_json::from_slice(&to_bytes(replay.into_body(), 65_536).await?)?;
    assert_eq!(replay_job.id, first_job.id);

    let conflict = app
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/logs/exports")
                .header(AUTHORIZATION, "Bearer tok_user_a")
                .header(IDEMPOTENCY_KEY_HEADER, idem_key)
                .header("content-type", "application/json")
                .body(Body::from(
                    json!({"log_kind": "audit", "format": "jsonl"}).to_string(),
                ))?,
        )
        .await?;
    assert_eq!(conflict.status(), StatusCode::CONFLICT);
    let conflict_err: ErrorResponse =
        serde_json::from_slice(&to_bytes(conflict.into_body(), 65_536).await?)?;
    assert_eq!(conflict_err.code, "IDEMPOTENCY_KEY_CONFLICT");

    pools.app.close().await;
    pools.scanner.close().await;
    pools.system.close().await;
    pools.migrator.close().await;
    admin_pool.close().await;
    pg.cleanup().await;
    Ok(())
}

#[tokio::test]
async fn c07_export_filters_applied_and_validated() -> anyhow::Result<()> {
    let pg = EphemeralPg::start().await?;
    let (admin_pool, pools) = pg.connect_pools_and_migrate().await?;
    let fx = seed_multi_tenant_fixture(&admin_pool).await?;
    let repo = C07Repo::new(pools.app.clone()).with_system_pool(pools.system.clone());
    let ctx = Arc::new(C07HttpContext::from_repo(repo.clone()));
    let app = build_test_app(ctx.clone(), &fx);

    let user_ctx = DbContext::for_user(fx.user_a_id, Role::Member);
    for (action, req_id, outcome) in [
        ("export.alpha", "req_exp_alpha", AuditOutcome::Succeeded),
        ("export.beta", "req_exp_beta", AuditOutcome::Failed),
    ] {
        repo.append_audit_with_ctx(
            user_ctx.clone(),
            &AuditLogEntry {
                occurred_at: Utc::now(),
                actor_user_id: Some(fx.user_a_id),
                beneficiary_user_id: Some(fx.user_a_id),
                auth_identity_type: AuthIdentityType::Session,
                source_ip: None,
                entry_point: AuditEntryPoint::Ui,
                cloud_account_id: Some(AccountId::from(fx.account_id)),
                region: Some("us-east-1".to_string()),
                instance_id: Some(InstanceId::from(fx.instance_a_id)),
                resource_generation: Some(1),
                action: action.to_string(),
                policy_id: None,
                threshold_evidence: None,
                before_state: None,
                after_state: None,
                request_id: Some(req_id.to_string()),
                aws_request_id: None,
                job_id: None,
                attempt_count: 1,
                duration_ms: Some(15),
                outcome,
                error_code: None,
            },
        )
        .await?;
    }

    let admin_ctx = DbContext::for_user(fx.admin_id, Role::SuperAdmin);
    repo.append_cloud_api_log(
        admin_ctx.clone(),
        &NewCloudApiLog {
            occurred_at: Utc::now(),
            request_id: Some("req_c_ok".to_string()),
            job_id: None,
            cloud_account_id: Some(AccountId::from(fx.account_id)),
            region: Some("us-east-1".to_string()),
            service_name: "lightsail".to_string(),
            operation: "GetInstances".to_string(),
            aws_request_id: Some("aws-ok".to_string()),
            http_status: Some(200),
            duration_ms: 10,
            throttled: false,
            outcome: CloudApiOutcome::Succeeded,
            error_code: None,
        },
    )
    .await?;
    repo.append_cloud_api_log(
        admin_ctx,
        &NewCloudApiLog {
            occurred_at: Utc::now(),
            request_id: Some("req_c_thr".to_string()),
            job_id: None,
            cloud_account_id: Some(AccountId::from(fx.account_id)),
            region: Some("us-east-1".to_string()),
            service_name: "lightsail".to_string(),
            operation: "StopInstance".to_string(),
            aws_request_id: Some("aws-throttled".to_string()),
            http_status: Some(429),
            duration_ms: 90,
            throttled: true,
            outcome: CloudApiOutcome::Throttled,
            error_code: Some("ThrottlingException".to_string()),
        },
    )
    .await?;

    ctx.system_logs.push(
        Utc::now(),
        SystemLogLevel::Info,
        "worker",
        "sys_info_msg",
        None,
    );
    ctx.system_logs.push(
        Utc::now(),
        SystemLogLevel::Error,
        "worker",
        "sys_err_msg",
        None,
    );

    // 1. Audit export filtered by action + request_id + result
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/logs/exports")
                .header(AUTHORIZATION, "Bearer tok_user_a")
                .header("content-type", "application/json")
                .body(Body::from(
                    json!({
                        "log_kind": "audit",
                        "format": "jsonl",
                        "filters": {
                            "action": "export.alpha",
                            "request_id": "req_exp_alpha",
                            "result": "succeeded"
                        }
                    })
                    .to_string(),
                ))?,
        )
        .await?;
    assert_eq!(resp.status(), StatusCode::ACCEPTED);
    let job: LogExportJob = serde_json::from_slice(&to_bytes(resp.into_body(), 65_536).await?)?;
    let dl = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(job.download_url.unwrap())
                .header(AUTHORIZATION, "Bearer tok_user_a")
                .body(Body::empty())?,
        )
        .await?;
    assert_eq!(dl.status(), StatusCode::OK);
    let body = String::from_utf8(to_bytes(dl.into_body(), 65_536).await?.to_vec())?;
    assert!(body.contains("export.alpha"));
    assert!(!body.contains("export.beta"));

    // 2. Cloud API export filtered by throttled=true
    let resp_c = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/logs/exports")
                .header(AUTHORIZATION, "Bearer tok_admin")
                .header("content-type", "application/json")
                .body(Body::from(
                    json!({
                        "log_kind": "cloud_api",
                        "format": "jsonl",
                        "filters": { "throttled": true }
                    })
                    .to_string(),
                ))?,
        )
        .await?;
    assert_eq!(resp_c.status(), StatusCode::ACCEPTED);
    let job_c: LogExportJob = serde_json::from_slice(&to_bytes(resp_c.into_body(), 65_536).await?)?;
    let dl_c = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(job_c.download_url.unwrap())
                .header(AUTHORIZATION, "Bearer tok_admin")
                .body(Body::empty())?,
        )
        .await?;
    let body_c = String::from_utf8(to_bytes(dl_c.into_body(), 65_536).await?.to_vec())?;
    assert!(body_c.contains("aws-throttled"));
    assert!(!body_c.contains("aws-ok"));

    // 3. System export filtered by level=error
    let resp_s = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/logs/exports")
                .header(AUTHORIZATION, "Bearer tok_admin")
                .header("content-type", "application/json")
                .body(Body::from(
                    json!({
                        "log_kind": "system",
                        "format": "jsonl",
                        "filters": { "level": "error" }
                    })
                    .to_string(),
                ))?,
        )
        .await?;
    assert_eq!(resp_s.status(), StatusCode::ACCEPTED);
    let job_s: LogExportJob = serde_json::from_slice(&to_bytes(resp_s.into_body(), 65_536).await?)?;
    let dl_s = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(job_s.download_url.unwrap())
                .header(AUTHORIZATION, "Bearer tok_admin")
                .body(Body::empty())?,
        )
        .await?;
    let body_s = String::from_utf8(to_bytes(dl_s.into_body(), 65_536).await?.to_vec())?;
    assert!(body_s.contains("sys_err_msg"));
    assert!(!body_s.contains("sys_info_msg"));

    // 4. Malformed filters rejected with 422 VALIDATION_ERROR
    for bad_payload in [
        json!({"log_kind": "audit", "format": "csv", "filters": "not_an_object"}),
        json!({"log_kind": "audit", "format": "csv", "filters": {"resource_id": "bad-uuid"}}),
        json!({"log_kind": "cloud_api", "format": "csv", "filters": {"throttled": "maybe"}}),
        json!({"log_kind": "system", "format": "csv", "filters": {"level": "trace"}}),
    ] {
        let bad = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/api/v1/logs/exports")
                    .header(AUTHORIZATION, "Bearer tok_admin")
                    .header("content-type", "application/json")
                    .body(Body::from(bad_payload.to_string()))?,
            )
            .await?;
        assert_eq!(
            bad.status(),
            StatusCode::UNPROCESSABLE_ENTITY,
            "expected 422 for {bad_payload}"
        );
        let err: ErrorResponse = serde_json::from_slice(&to_bytes(bad.into_body(), 65_536).await?)?;
        assert_eq!(err.code, "VALIDATION_ERROR");
    }

    pools.app.close().await;
    pools.scanner.close().await;
    pools.system.close().await;
    pools.migrator.close().await;
    admin_pool.close().await;
    pg.cleanup().await;
    Ok(())
}
