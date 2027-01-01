use crate::common::{build_log_test_app, make_principal, seed_log_fixture, EphemeralPg};
use chrono::Utc;
use cloudpilot::runtime::TowerServiceExt;
use cp_core::{
    AccountId, AuditEntryPoint, AuditOutcome, AuthIdentityType, EnqueueJobRequest, InstanceId,
    JobId, JobPriorityLane, JobQueue, RequestId, Role, TriggerSource,
};
use cp_db::db::DbContext;
use cp_db::repos::c06::C06Repo;
use cp_db::repos::c07::{C07Repo, LoginAuthMethod, LoginOutcome, NewCloudApiLog, NewLoginAuditLog};
use cp_domain::audit::{AuditLogItem, AuditRecordInput, CloudApiOutcome};
use cp_http::common::axum::{
    body::{to_bytes, Body},
    http::{header::AUTHORIZATION, Method, Request, StatusCode},
};
use cp_http::common::PaginatedResponse;
use cp_http::routes::c07::C07HttpContext;
use cp_jobs::jobs::PgJobQueue;
use serde_json::json;
use std::net::IpAddr;
use std::sync::Arc;
use uuid::Uuid;

#[tokio::test]
async fn log_audit_fields_and_correlation() -> anyhow::Result<()> {
    let pg = EphemeralPg::start().await?;
    let (admin_pool, pools) = pg.connect_pools_and_migrate().await?;
    let fx = seed_log_fixture(&admin_pool).await?;
    let repo = C07Repo::new(pools.app.clone()).with_system_pool(pools.system.clone());
    let ctx = Arc::new(C07HttpContext::from_repo(repo.clone()));
    let app = build_log_test_app(ctx.clone(), &fx);

    let req_id = "req_e08_corr_001";
    let job_queue = PgJobQueue::new(C06Repo::with_pools(pools.app.clone(), pools.system.clone()));
    let job_rec = job_queue
        .enqueue(EnqueueJobRequest {
            batch_id: None,
            tenant_user_id: Some(fx.user_a_id),
            actor_user_id: Some(fx.user_a_id),
            cloud_account_id: Some(AccountId::from(fx.account_id)),
            instance_id: Some(InstanceId::from(fx.instance_a_id)),
            target_resource_generation: Some(1),
            policy_version: None,
            action_type: "instance.destroy".to_string(),
            priority_lane: JobPriorityLane::Interactive,
            priority: 100,
            trigger_source: TriggerSource::Api,
            dedupe_key: None,
            request_id: Some(RequestId(req_id.to_string()).0),
            max_attempts: 3,
            deadline_at: None,
            input_ref: json!({ "region": "us-east-1" }),
        })
        .await?;
    let job_id = job_rec.id.0;
    let policy_id = Uuid::new_v4();

    // Record login event tied to req_id.
    repo.append_login_audit_log(
        DbContext::auth_scope(),
        &NewLoginAuditLog {
            occurred_at: Utc::now(),
            user_id: Some(fx.user_a_id),
            username_attempted: "e08_log_a".to_string(),
            auth_method: LoginAuthMethod::Password,
            source_ip: Some("198.51.100.42".parse::<IpAddr>()?),
            user_agent: "e08-audit-client".to_string(),
            outcome: LoginOutcome::Succeeded,
            failure_reason: None,
        },
    )
    .await?;

    // Record full 18-field lifecycle chain across grant/create/traffic/schedule/dns/cost/destroy/aws-failure.
    let events = [
        (
            "grant.update",
            AuditOutcome::Succeeded,
            Some("aws-e08-grant"),
            None,
            1,
            18,
        ),
        (
            "instance.create",
            AuditOutcome::Succeeded,
            Some("aws-e08-create"),
            None,
            1,
            120,
        ),
        (
            "traffic.threshold_trip",
            AuditOutcome::Succeeded,
            Some("aws-e08-stop"),
            None,
            1,
            45,
        ),
        (
            "schedule.cron_fire",
            AuditOutcome::Succeeded,
            Some("aws-e08-sched"),
            None,
            1,
            32,
        ),
        (
            "dns.record_sync",
            AuditOutcome::Succeeded,
            None,
            None,
            1,
            28,
        ),
        (
            "cost.explorer_query",
            AuditOutcome::Succeeded,
            Some("aws-e08-cost"),
            None,
            1,
            51,
        ),
        (
            "instance.destroy",
            AuditOutcome::Failed,
            Some("aws-e08-fail-1"),
            Some("ThrottlingException"),
            2,
            210,
        ),
    ];

    for (action, outcome, aws_id, err_code, attempts, dur) in events {
        let input = AuditRecordInput {
            occurred_at: Utc::now(),
            actor_user_id: Some(fx.user_a_id),
            beneficiary_user_id: Some(fx.user_a_id),
            auth_identity_type: AuthIdentityType::Session,
            token_id: None,
            source_ip: Some("198.51.100.42".parse::<IpAddr>()?),
            entry_point: AuditEntryPoint::Ui,
            cloud_account_id: Some(AccountId::from(fx.account_id)),
            region: Some("us-east-1".to_string()),
            instance_id: Some(InstanceId::from(fx.instance_a_id)),
            resource_generation: Some(1),
            action: action.to_string(),
            policy_id: Some(policy_id),
            threshold_evidence: Some(json!({ "used_bytes": 950_000_000_000_i64, "tier_bp": 9500 })),
            before_state: Some(json!({ "state": "running" })),
            after_state: Some(json!({ "state": "stopped" })),
            request_id: Some(req_id.to_string()),
            aws_request_id: aws_id.map(ToString::to_string),
            job_id: Some(JobId::from(job_id)),
            attempt_count: attempts,
            duration_ms: Some(dur),
            outcome,
            error_code: err_code.map(ToString::to_string),
        };
        ctx.audit_service
            .record_outcome(DbContext::for_user(fx.user_a_id, Role::Member), &input)
            .await?;
    }

    // AWS API failure + retry success linked by job_id and request_id.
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
            operation: "DeleteInstance".to_string(),
            aws_request_id: Some("aws-e08-fail-1".to_string()),
            http_status: Some(429),
            duration_ms: 95,
            throttled: true,
            outcome: CloudApiOutcome::Throttled,
            error_code: Some("ThrottlingException".to_string()),
        },
    )
    .await?;

    // Verify HTTP audit query returns all 18 required fields populated without omission.
    let resp = app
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
    assert_eq!(resp.status(), StatusCode::OK);
    let page: PaginatedResponse<AuditLogItem> =
        serde_json::from_slice(&to_bytes(resp.into_body(), 131_072).await?)?;
    assert_eq!(page.items.len(), 7);

    let destroy_item = page
        .items
        .iter()
        .find(|i| i.action == "instance.destroy")
        .expect("destroy audit row");
    assert!(destroy_item.actor_user_id.is_some());
    assert!(destroy_item.beneficiary_user_id.is_some());
    assert_eq!(destroy_item.auth_identity, "session");
    assert_eq!(destroy_item.source_ip, "198.51.100.42");
    assert_eq!(destroy_item.entrypoint, "ui");
    assert!(destroy_item.account_id.is_some());
    assert_eq!(destroy_item.region.as_deref(), Some("us-east-1"));
    assert_eq!(destroy_item.resource_generation, Some(1));
    assert_eq!(destroy_item.policy_id, Some(policy_id.to_string()));
    assert!(destroy_item.threshold_evidence.is_some());
    assert!(destroy_item.before_state.is_some());
    assert!(destroy_item.after_state.is_some());
    assert_eq!(destroy_item.request_id, req_id);
    assert_eq!(
        destroy_item.aws_request_id.as_deref(),
        Some("aws-e08-fail-1")
    );
    assert_eq!(destroy_item.attempts, 2);
    assert_eq!(destroy_item.duration_ms, 210);
    assert_eq!(destroy_item.result, "failed");
    assert_eq!(
        destroy_item.error_code.as_deref(),
        Some("ThrottlingException")
    );

    // Correlate end-to-end as SuperAdmin across audit_logs & cloud_api_logs.
    let admin_principal = make_principal(fx.admin_id, "e08_log_admin", Role::SuperAdmin);
    let trace_req = ctx
        .audit_service
        .correlate_by_request_id(&admin_principal, req_id)
        .await?;
    assert_eq!(trace_req.audit_logs.len(), 7);
    assert_eq!(trace_req.cloud_api_logs.len(), 1);
    assert!(trace_req
        .aws_request_ids
        .contains(&"aws-e08-fail-1".to_string()));

    let trace_job = ctx
        .audit_service
        .correlate_by_job_id(&admin_principal, JobId::from(job_id))
        .await?;
    assert_eq!(trace_job.audit_logs.len(), 7);
    assert_eq!(trace_job.cloud_api_logs.len(), 1);

    pools.close().await;
    admin_pool.close().await;
    pg.cleanup().await;
    Ok(())
}
