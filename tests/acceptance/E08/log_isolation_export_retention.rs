use crate::common::{build_log_test_app, seed_log_fixture, EphemeralPg};
use chrono::{Duration, NaiveDate, TimeZone, Utc};
use cloudpilot::runtime::TowerServiceExt;
use cp_core::{
    AccountId, AuditEntryPoint, AuditLogEntry, AuditOutcome, AuthIdentityType, ErrorCode,
    InstanceId, Role,
};
use cp_db::db::DbContext;
use cp_db::repos::c07::C07Repo;
use cp_domain::audit::{AuditLogItem, LogExportJob};
use cp_http::common::axum::{
    body::{to_bytes, Body},
    http::{header::AUTHORIZATION, Method, Request, StatusCode},
};
use cp_http::common::PaginatedResponse;
use cp_http::routes::c07::C07HttpContext;
use serde_json::json;
use std::sync::Arc;

#[tokio::test]
async fn log_isolation_export_retention() -> anyhow::Result<()> {
    let pg = EphemeralPg::start().await?;
    let (admin_pool, pools) = pg.connect_pools_and_migrate().await?;
    let fx = seed_log_fixture(&admin_pool).await?;
    let repo = C07Repo::new(pools.app.clone()).with_system_pool(pools.system.clone());
    let ctx = Arc::new(C07HttpContext::from_repo(repo.clone()));
    let app = build_log_test_app(ctx, &fx);

    let old_ts = Utc.with_ymd_and_hms(2025, 1, 15, 10, 0, 0).unwrap();
    let now = Utc.with_ymd_and_hms(2026, 12, 31, 0, 0, 0).unwrap();
    let recent_ts = now - Duration::days(5);
    let jan_month = NaiveDate::from_ymd_opt(2025, 1, 1).unwrap();

    let mk_entry = |ts, actor, beneficiary, inst, action: &str, req: &str| AuditLogEntry {
        occurred_at: ts,
        actor_user_id: Some(actor),
        beneficiary_user_id: beneficiary,
        auth_identity_type: AuthIdentityType::Session,
        source_ip: Some("203.0.113.9".parse().unwrap()),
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
        duration_ms: Some(12),
        outcome: AuditOutcome::Succeeded,
        error_code: None,
    };

    // Seed User A (old + recent), User B, and Admin-on-User-B ownership transfer.
    repo.append_audit_with_ctx(
        DbContext::for_user(fx.user_a_id, Role::Member),
        &mk_entry(
            old_ts,
            fx.user_a_id,
            Some(fx.user_a_id),
            fx.instance_a_id,
            "instance.start.user_a_old",
            "req_iso_a_old",
        ),
    )
    .await?;
    repo.append_audit_with_ctx(
        DbContext::for_user(fx.user_a_id, Role::Member),
        &mk_entry(
            recent_ts,
            fx.user_a_id,
            Some(fx.user_a_id),
            fx.instance_a_id,
            "instance.stop.user_a_recent",
            "req_iso_a_new",
        ),
    )
    .await?;
    repo.append_audit_with_ctx(
        DbContext::for_user(fx.user_b_id, Role::Member),
        &mk_entry(
            recent_ts,
            fx.user_b_id,
            Some(fx.user_b_id),
            fx.instance_b_id,
            "instance.start.user_b",
            "req_iso_b",
        ),
    )
    .await?;
    repo.append_audit_with_ctx(
        DbContext::for_user(fx.admin_id, Role::SuperAdmin),
        &mk_entry(
            recent_ts,
            fx.admin_id,
            Some(fx.user_b_id),
            fx.instance_b_id,
            "ownership.transfer.admin_b",
            "req_iso_adm_b",
        ),
    )
    .await?;

    // 1. User A sees ONLY User A events (0 cross-tenant leaks), and cannot view /logs/system.
    let r_a = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/api/v1/logs/audit")
                .header(AUTHORIZATION, "Bearer tok_user_a")
                .body(Body::empty())?,
        )
        .await?;
    assert_eq!(r_a.status(), StatusCode::OK);
    let page_a: PaginatedResponse<AuditLogItem> =
        serde_json::from_slice(&to_bytes(r_a.into_body(), 65_536).await?)?;
    assert_eq!(page_a.items.len(), 2);
    assert!(page_a.items.iter().all(|i| i.action.contains("user_a")));

    let r_sys_a = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/api/v1/logs/system")
                .header(AUTHORIZATION, "Bearer tok_user_a")
                .body(Body::empty())?,
        )
        .await?;
    assert_eq!(r_sys_a.status(), StatusCode::FORBIDDEN);

    // User A export contains only User A events.
    let exp_a_resp = app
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
    assert_eq!(exp_a_resp.status(), StatusCode::ACCEPTED);
    let exp_a_job: LogExportJob =
        serde_json::from_slice(&to_bytes(exp_a_resp.into_body(), 65_536).await?)?;
    let dl_a = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(exp_a_job.download_url.unwrap())
                .header(AUTHORIZATION, "Bearer tok_user_a")
                .body(Body::empty())?,
        )
        .await?;
    let csv_a = String::from_utf8(to_bytes(dl_a.into_body(), 65_536).await?.to_vec())?;
    assert!(csv_a.contains("instance.stop.user_a_recent"));
    assert!(!csv_a.contains("instance.start.user_b"));
    assert!(!csv_a.contains("ownership.transfer.admin_b"));

    // 2. SuperAdmin filters cross-user ownership transfer events.
    let r_adm = app
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/api/v1/logs/audit?action=ownership.transfer.admin_b")
                .header(AUTHORIZATION, "Bearer tok_admin")
                .body(Body::empty())?,
        )
        .await?;
    assert_eq!(r_adm.status(), StatusCode::OK);
    let page_adm: PaginatedResponse<AuditLogItem> =
        serde_json::from_slice(&to_bytes(r_adm.into_body(), 65_536).await?)?;
    assert_eq!(page_adm.items.len(), 1);
    assert_eq!(page_adm.items[0].action, "ownership.transfer.admin_b");

    // 3. Retention policy & billing archive gate: blocked until archived_verified, then purges expired rows.
    let admin_ctx = DbContext::for_user(fx.admin_id, Role::SuperAdmin);
    C07Repo::update_retention_policy(&pools.app, admin_ctx, "audit_logs", 365, true).await?;

    let err_unarchived =
        C07Repo::prune_dataset_with_retention(&pools.system, "audit_logs", now, true)
            .await
            .expect_err("purge must block without verified billing archive");
    assert_eq!(err_unarchived.code, ErrorCode::ResourceConflict);

    let checksum = [0xCDu8; 32];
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

    let remaining_old: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM audit_logs WHERE action = 'instance.start.user_a_old'",
    )
    .fetch_one(&admin_pool)
    .await?;
    assert_eq!(remaining_old, 0);

    let remaining_recent: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM audit_logs")
        .fetch_one(&admin_pool)
        .await?;
    assert_eq!(remaining_recent, 3);

    pools.close().await;
    admin_pool.close().await;
    pg.cleanup().await;
    Ok(())
}
