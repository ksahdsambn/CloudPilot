//! Stage D task D03 integration test suite (`CF-03`, `TRF-03`, `VM-03`).
//! Real PG17 (Forced RLS) + `SimAwsSuite` + `SimClock` (zero-wait deterministic).

mod harness;

use chrono::Duration as ChronoDuration;
use cp_core::vectors::canonical_params_digest;
use cp_core::{
    Clock, DestructionState, InstancePowerState, InstanceRepo, MaintenanceLockRepo, PageRequest,
    ResourceGenerationRef, ResourceKind, Role,
};
use cp_db::db::begin_worker_tx;
use cp_domain::compute::destroy::{
    canonical_batch_destroy_confirmation_params, canonical_destroy_confirmation_params,
    canonical_protection_confirmation_params,
};
use cp_http::common::axum::body::Body;
use cp_http::common::axum::http::{header, Method, Request};
use cp_http::common::{
    IDEMPOTENCY_KEY_HEADER, X_CONFIRMATION_TOKEN_HEADER, X_CSRF_TOKEN_HEADER,
    X_IDEMPOTENCY_REPLAYED_HEADER,
};
use cp_sim::{FaultTarget, SimFault};
use harness::{make_session_principal, make_sim_instance, D03TestStack};
use serde_json::{json, Value};
use sqlx::Row;

fn bearer_req(
    method: Method,
    uri: &str,
    token: &str,
    idem_key: Option<&str>,
    confirm_token: Option<&str>,
    body: Option<Value>,
) -> Request<Body> {
    let mut b = Request::builder()
        .method(method)
        .uri(uri)
        .header(header::AUTHORIZATION, format!("Bearer {token}"))
        .header(X_CSRF_TOKEN_HEADER, "test-csrf-token")
        .header(header::HOST, "localhost")
        .header(header::ORIGIN, "http://localhost");
    if let Some(k) = idem_key {
        b = b.header(IDEMPOTENCY_KEY_HEADER, k);
    }
    if let Some(c) = confirm_token {
        b = b.header(X_CONFIRMATION_TOKEN_HEADER, c);
    }
    if let Some(json_val) = body {
        b = b.header(header::CONTENT_TYPE, "application/json");
        b.body(Body::from(serde_json::to_vec(&json_val).unwrap()))
            .unwrap()
    } else {
        b.body(Body::empty()).unwrap()
    }
}

#[tokio::test]
async fn d03_rls_repo_isolation_and_precheck() -> anyhow::Result<()> {
    let stack = D03TestStack::boot().await?;
    let user_a = make_session_principal(
        stack.fix.user_a_id,
        "user_a_d03",
        Role::Member,
        Some(stack.clock.now_utc()),
    );
    let user_b = make_session_principal(
        stack.fix.user_b_id,
        "user_b_d03",
        Role::Member,
        Some(stack.clock.now_utc()),
    );

    // Forced RLS: User A sees only A's 3 instances; User B sees only B's 1 instance.
    let (a_list, _) = stack
        .repo
        .list_instances(&user_a, &PageRequest::default())
        .await?;
    assert_eq!(a_list.len(), 3);
    assert!(a_list
        .iter()
        .all(|i| i.tenant_user_id == Some(stack.fix.user_a_id)));

    let (b_list, _) = stack
        .repo
        .list_instances(&user_b, &PageRequest::default())
        .await?;
    assert_eq!(b_list.len(), 1);
    assert_eq!(b_list[0].id, stack.fix.inst_b1_id);

    // User B cannot see A's instance via InstanceRepo::find_by_id or precheck.
    assert!(stack
        .repo
        .find_by_id(&user_b, stack.fix.inst_a1_id)
        .await?
        .is_none());
    assert!(stack
        .repo
        .load_destruction_precheck(&user_b, stack.fix.inst_a1_id, stack.clock.now_utc())
        .await?
        .is_none());

    // Precheck for A1 reports static IP, attached disk, DNS binding, and active credential.
    let pre = stack
        .repo
        .load_destruction_precheck(&user_a, stack.fix.inst_a1_id, stack.clock.now_utc())
        .await?
        .expect("precheck for A1");
    assert_eq!(pre.static_ips.len(), 1);
    assert_eq!(pre.static_ips[0].id, stack.fix.static_ip_a1_id);
    assert_eq!(pre.attached_disks.len(), 1);
    assert_eq!(pre.attached_disks[0].id, stack.fix.disk_a1_id);
    assert_eq!(pre.dns_bindings.len(), 1);
    assert_eq!(pre.dns_bindings[0].id, stack.fix.dns_binding_a1_id);
    assert!(pre.cloud_credential_id.is_some());
    assert!(pre.can_destroy_quota);

    // HTTP precheck endpoint works for owner and returns 404 for cross-tenant.
    let (st_ok, _, body_ok) = stack
        .send_req(bearer_req(
            Method::GET,
            &format!(
                "/api/v1/instances/{}/destroy-precheck",
                stack.fix.inst_a1_id.0
            ),
            "tok_user_a",
            None,
            None,
            None,
        ))
        .await?;
    assert_eq!(st_ok, 200);
    assert_eq!(body_ok["can_destroy"], true);
    assert_eq!(body_ok["dependent_static_ips"].as_array().unwrap().len(), 1);

    let (st_404, _, _) = stack
        .send_req(bearer_req(
            Method::GET,
            &format!(
                "/api/v1/instances/{}/destroy-precheck",
                stack.fix.inst_a1_id.0
            ),
            "tok_user_b",
            None,
            None,
            None,
        ))
        .await?;
    assert_eq!(st_404, 404);

    stack.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn d03_safe_destroy_snapshot_cleanup_tombstone_and_protection_unlock() -> anyhow::Result<()> {
    let stack = D03TestStack::boot().await?;
    let user_a = make_session_principal(
        stack.fix.user_a_id,
        "user_a_d03",
        Role::Member,
        Some(stack.clock.now_utc()),
    );
    let admin = make_session_principal(
        stack.fix.admin_id,
        "admin_d03",
        Role::SuperAdmin,
        Some(stack.clock.now_utc()),
    );

    // 1. Member cannot unlock protection lock (403 Forbidden).
    let (st_mem_unlock, _, _) = stack
        .send_req(bearer_req(
            Method::PATCH,
            &format!(
                "/api/v1/instances/{}/protection",
                stack.fix.inst_a2_prot_id.0
            ),
            "tok_user_a",
            None,
            None,
            Some(json!({ "protection_locked": false })),
        ))
        .await?;
    assert_eq!(st_mem_unlock, 403);

    // 2. Admin unlocks inst_a2_prot_id with 5-min reauth + X-Confirmation-Token.
    let unlock_params = canonical_protection_confirmation_params(
        stack.fix.inst_a2_prot_id,
        Some(false),
        Some(true),
    );
    let unlock_tok = stack
        .issue_confirmation(
            &admin,
            "unlock_protection",
            vec![ResourceGenerationRef {
                resource_type: ResourceKind::Instance,
                resource_id: stack.fix.inst_a2_prot_id.0.to_string(),
                generation: 1,
            }],
            canonical_params_digest(&unlock_params)?,
        )
        .await?;
    let (st_adm_unlock, _, body_unlock) = stack
        .send_req(bearer_req(
            Method::PATCH,
            &format!(
                "/api/v1/instances/{}/protection",
                stack.fix.inst_a2_prot_id.0
            ),
            "tok_admin",
            Some("k_unlock_a2"),
            Some(&unlock_tok),
            Some(json!({
                "protection_locked": false,
                "auto_destroy_authorized": true
            })),
        ))
        .await?;
    assert_eq!(st_adm_unlock, 200);
    assert_eq!(body_unlock["destroy_protected"], false);
    assert_eq!(body_unlock["auto_destroy_authorized"], true);

    // 3. User A destroys inst_a1_id with pre-destroy snapshot, DNS, static IP release, and disk cleanup.
    let destroy_params = canonical_destroy_confirmation_params(
        stack.fix.inst_a1_id,
        true,
        true,
        true,
        true,
        &[stack.fix.disk_a1_id],
        false,
    );
    let destroy_tok = stack
        .issue_confirmation(
            &user_a,
            "destroy",
            vec![ResourceGenerationRef {
                resource_type: ResourceKind::Instance,
                resource_id: stack.fix.inst_a1_id.0.to_string(),
                generation: 1,
            }],
            canonical_params_digest(&destroy_params)?,
        )
        .await?;

    let (st_del, _, body_del) = stack
        .send_req(bearer_req(
            Method::DELETE,
            &format!(
                "/api/v1/instances/{}/destroy?mode=destroy",
                stack.fix.inst_a1_id.0
            ),
            "tok_user_a",
            Some("k_destroy_a1"),
            Some(&destroy_tok),
            Some(json!({
                "expected_generation": 1,
                "snapshot_before_destroy": true,
                "snapshot_name": "snap-a1-pre",
                "snapshot_retention_days": 7,
                "cleanup_dns": true,
                "cleanup_static_ip": true,
                "release_static_ip": true,
                "cleanup_disk_ids": [stack.fix.disk_a1_id.0.to_string()],
                "delete_detached_disks": true,
                "reason": "e2e_safe_destroy"
            })),
        ))
        .await?;
    assert_eq!(st_del, 200, "destroy response: {body_del}");
    assert_eq!(body_del["mode"], "destroy");
    let dr = &body_del["destroy_result"];
    assert_eq!(dr["final_state"], "completed");
    assert_eq!(dr["partial_cleanup_pending"], false);
    assert_eq!(dr["pre_destroy_snapshot_name"], "snap-a1-pre");
    assert_eq!(dr["cleanup"]["dns_withdrawn_count"], 1);
    assert_eq!(
        dr["cleanup"]["static_ips_released"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    assert_eq!(dr["cleanup"]["disks_cleaned"].as_array().unwrap().len(), 1);

    // Verify SimAwsSuite: snapshot exists, instance deleted, static IP released.
    assert!(stack
        .sim
        .inspect_snapshots_direct(&stack.fix.aws_account_id.0, "us-east-1")
        .iter()
        .any(|s| s.name == "snap-a1-pre"));
    assert!(stack
        .sim
        .inspect_instance_direct(&stack.fix.aws_account_id.0, "us-east-1", "cp-d03-a1")
        .is_none());
    assert!(stack
        .sim
        .inspect_static_ips_direct(&stack.fix.aws_account_id.0, "us-east-1")
        .iter()
        .all(|s| s.name != "sip-d03-a1"));

    // Verify PG17 state: tombstone preserved, quota active_instances_count decremented, daily_creates_used intact!
    let mut wtx = begin_worker_tx(&stack.pools.system).await?;
    let inst_row = sqlx::query(
        "SELECT lifecycle_state, power_state, deleted_at, tenant_user_id, arn, resource_generation
         FROM instances WHERE id = $1",
    )
    .bind(stack.fix.inst_a1_id.0)
    .fetch_one(&mut *wtx)
    .await?;
    assert_eq!(inst_row.get::<String, _>("lifecycle_state"), "deleted");
    assert_eq!(inst_row.get::<String, _>("power_state"), "deleted");
    assert!(inst_row
        .get::<Option<chrono::DateTime<chrono::Utc>>, _>("deleted_at")
        .is_some());
    assert_eq!(
        inst_row.get::<Option<uuid::Uuid>, _>("tenant_user_id"),
        Some(stack.fix.user_a_id.0)
    );

    let dc_status: String = sqlx::query_scalar(
        "SELECT status FROM destruction_countdowns WHERE instance_id = $1 ORDER BY created_at DESC LIMIT 1",
    )
    .bind(stack.fix.inst_a1_id.0)
    .fetch_one(&mut *wtx)
    .await?;
    assert_eq!(dc_status, "completed");

    let quota_row = sqlx::query(
        "SELECT active_instances_count, daily_creates_used
         FROM user_quota_counters WHERE tenant_user_id = $1",
    )
    .bind(stack.fix.user_a_id.0)
    .fetch_one(&mut *wtx)
    .await?;
    assert_eq!(quota_row.get::<i32, _>("active_instances_count"), 2);
    assert_eq!(quota_row.get::<i32, _>("daily_creates_used"), 2);

    let snap_pre: bool =
        sqlx::query_scalar("SELECT is_pre_destroy FROM snapshots WHERE cloud_name = 'snap-a1-pre'")
            .fetch_one(&mut *wtx)
            .await?;
    assert!(snap_pre);

    let audit_cnt: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM audit_logs WHERE instance_id = $1 AND action IN ('instance.destroy_intent', 'instance.destroyed_tombstoned')",
    )
    .bind(stack.fix.inst_a1_id.0)
    .fetch_one(&mut *wtx)
    .await?;
    assert_eq!(audit_cnt, 2);
    wtx.commit().await?;

    stack.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn d03_unmonitor_vs_destroy_and_remonitor() -> anyhow::Result<()> {
    let stack = D03TestStack::boot().await?;

    // 1. Non-admin member cannot unmonitor (403 Forbidden).
    let (st_mem, _, _) = stack
        .send_req(bearer_req(
            Method::DELETE,
            &format!(
                "/api/v1/instances/{}/destroy?mode=unmonitor",
                stack.fix.inst_a3_unmon_id.0
            ),
            "tok_user_a",
            None,
            None,
            None,
        ))
        .await?;
    assert_eq!(st_mem, 403);

    // 2. SuperAdmin unmonitors inst_a3_unmon_id via DELETE ?mode=unmonitor.
    let (st_adm, _, body_unmon) = stack
        .send_req(bearer_req(
            Method::DELETE,
            &format!(
                "/api/v1/instances/{}?mode=unmonitor",
                stack.fix.inst_a3_unmon_id.0
            ),
            "tok_admin",
            Some("k_unmon_a3"),
            None,
            Some(json!({ "reason": "transfer_to_manual_ops", "cleanup_dns": false })),
        ))
        .await?;
    assert_eq!(st_adm, 200, "unmonitor resp: {body_unmon}");
    assert_eq!(body_unmon["mode"], "unmonitor");
    assert_eq!(
        body_unmon["unmonitor_result"]["cloud_instance_retained"],
        true
    );
    assert_eq!(
        body_unmon["unmonitor_result"]["instance"]["monitoring_excluded"],
        true
    );
    assert_eq!(
        body_unmon["unmonitor_result"]["instance"]["lifecycle_state"],
        "unmonitored"
    );

    // AWS instance STILL exists and DeleteInstance was NEVER called!
    assert!(stack
        .sim
        .inspect_instance_direct(&stack.fix.aws_account_id.0, "us-east-1", "cp-d03-a3")
        .is_some());
    assert_eq!(
        stack
            .sim
            .recorded_calls()
            .iter()
            .filter(|c| c.operation == "DeleteInstance")
            .count(),
        0
    );

    // Schedules paused & snapshot policies disabled; ownership preserved!
    let mut wtx = begin_worker_tx(&stack.pools.system).await?;
    let sched_paused: bool =
        sqlx::query_scalar("SELECT is_paused FROM automation_schedules WHERE instance_id = $1")
            .bind(stack.fix.inst_a3_unmon_id.0)
            .fetch_one(&mut *wtx)
            .await?;
    assert!(sched_paused);
    let snap_pol_enabled: bool =
        sqlx::query_scalar("SELECT enabled FROM snapshot_policies WHERE instance_id = $1")
            .bind(stack.fix.inst_a3_unmon_id.0)
            .fetch_one(&mut *wtx)
            .await?;
    assert!(!snap_pol_enabled);
    wtx.commit().await?;

    // 3. SuperAdmin re-monitors inst_a3_unmon_id -> restores active + destroy_protected = true (PL-01).
    let (st_remon, _, body_remon) = stack
        .send_req(bearer_req(
            Method::POST,
            &format!(
                "/api/v1/instances/{}/re-monitor",
                stack.fix.inst_a3_unmon_id.0
            ),
            "tok_admin",
            Some("k_remon_a3"),
            None,
            None,
        ))
        .await?;
    assert_eq!(st_remon, 200);
    assert_eq!(body_remon["monitoring_excluded"], false);
    assert_eq!(body_remon["lifecycle_state"], "active");
    assert_eq!(body_remon["destroy_protected"], true);

    stack.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn d03_protection_lock_and_maintenance_lock_blocking() -> anyhow::Result<()> {
    let stack = D03TestStack::boot().await?;
    let user_a = make_session_principal(
        stack.fix.user_a_id,
        "user_a_d03",
        Role::Member,
        Some(stack.clock.now_utc()),
    );

    // 1. Protected instance blocks destroy even with valid confirmation AND force_auto_destroy = true!
    {
        let mut wtx = begin_worker_tx(&stack.pools.system).await?;
        sqlx::query("UPDATE instances SET auto_destroy_authorized = true WHERE id = $1")
            .bind(stack.fix.inst_a2_prot_id.0)
            .execute(&mut *wtx)
            .await?;
        wtx.commit().await?;
    }
    let prot_params = canonical_destroy_confirmation_params(
        stack.fix.inst_a2_prot_id,
        false,
        true,
        false,
        false,
        &[],
        true,
    );
    let prot_tok = stack
        .issue_confirmation(
            &user_a,
            "destroy",
            vec![ResourceGenerationRef {
                resource_type: ResourceKind::Instance,
                resource_id: stack.fix.inst_a2_prot_id.0.to_string(),
                generation: 1,
            }],
            canonical_params_digest(&prot_params)?,
        )
        .await?;
    let (st_prot, _, body_prot) = stack
        .send_req(bearer_req(
            Method::DELETE,
            &format!("/api/v1/instances/{}/destroy", stack.fix.inst_a2_prot_id.0),
            "tok_user_a",
            None,
            Some(&prot_tok),
            Some(json!({ "force_auto_destroy": true })),
        ))
        .await?;
    assert_eq!(st_prot, 403);
    assert_eq!(body_prot["code"], "PROTECTION_LOCKED");

    // 2. force_auto_destroy on instance where auto_destroy_authorized = false -> 403 Forbidden.
    let no_auto_params = canonical_destroy_confirmation_params(
        stack.fix.inst_a1_id,
        false,
        true,
        false,
        false,
        &[],
        true,
    );
    let no_auto_tok = stack
        .issue_confirmation(
            &user_a,
            "destroy",
            vec![ResourceGenerationRef {
                resource_type: ResourceKind::Instance,
                resource_id: stack.fix.inst_a1_id.0.to_string(),
                generation: 1,
            }],
            canonical_params_digest(&no_auto_params)?,
        )
        .await?;
    let (st_no_auto, _, body_no_auto) = stack
        .send_req(bearer_req(
            Method::DELETE,
            &format!("/api/v1/instances/{}/destroy", stack.fix.inst_a1_id.0),
            "tok_user_a",
            None,
            Some(&no_auto_tok),
            Some(json!({ "force_auto_destroy": true })),
        ))
        .await?;
    assert_eq!(st_no_auto, 403);
    assert_eq!(body_no_auto["code"], "FORBIDDEN");

    // 3. Maintenance lock blocks destroy (409 RESOURCE_CONFLICT); releasing it allows destroy.
    let (st_lock, _, body_lock) = stack
        .send_req(bearer_req(
            Method::POST,
            "/api/v1/maintenance-locks",
            "tok_admin",
            None,
            None,
            Some(json!({
                "instance_id": stack.fix.inst_a1_id.0.to_string(),
                "lock_type": "maintenance",
                "reason": "db_upgrade"
            })),
        ))
        .await?;
    assert_eq!(st_lock, 201);
    let lock_id = body_lock["id"].as_str().unwrap().to_string();

    let locks = stack
        .repo
        .list_active_locks(&user_a, Some(stack.fix.inst_a1_id))
        .await?;
    assert_eq!(locks.len(), 1);

    let a1_params = canonical_destroy_confirmation_params(
        stack.fix.inst_a1_id,
        false,
        true,
        false,
        false,
        &[],
        false,
    );
    let a1_tok = stack
        .issue_confirmation(
            &user_a,
            "destroy",
            vec![ResourceGenerationRef {
                resource_type: ResourceKind::Instance,
                resource_id: stack.fix.inst_a1_id.0.to_string(),
                generation: 1,
            }],
            canonical_params_digest(&a1_params)?,
        )
        .await?;
    let (st_blocked, _, body_blocked) = stack
        .send_req(bearer_req(
            Method::DELETE,
            &format!("/api/v1/instances/{}/destroy", stack.fix.inst_a1_id.0),
            "tok_user_a",
            None,
            Some(&a1_tok),
            Some(json!({})),
        ))
        .await?;
    assert_eq!(st_blocked, 409);
    assert_eq!(body_blocked["code"], "RESOURCE_CONFLICT");

    // Release maintenance lock and destroy succeeds.
    let (st_rel, _, _) = stack
        .send_req(bearer_req(
            Method::POST,
            &format!("/api/v1/maintenance-locks/{lock_id}/release"),
            "tok_admin",
            None,
            None,
            None,
        ))
        .await?;
    assert_eq!(st_rel, 200);

    let (st_ok, _, _) = stack
        .send_req(bearer_req(
            Method::DELETE,
            &format!("/api/v1/instances/{}/destroy", stack.fix.inst_a1_id.0),
            "tok_user_a",
            None,
            Some(&a1_tok),
            Some(json!({})),
        ))
        .await?;
    assert_eq!(st_ok, 200);

    stack.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn d03_authz_confirmation_reauth_and_expiry_guards() -> anyhow::Result<()> {
    let stack = D03TestStack::boot().await?;
    let user_a = make_session_principal(
        stack.fix.user_a_id,
        "user_a_d03",
        Role::Member,
        Some(stack.clock.now_utc()),
    );

    // 1. Cross-tenant user B gets 404 (no existence oracle), even without confirmation token.
    let (st_404, _, _) = stack
        .send_req(bearer_req(
            Method::DELETE,
            &format!("/api/v1/instances/{}/destroy", stack.fix.inst_a1_id.0),
            "tok_user_b",
            None,
            None,
            None,
        ))
        .await?;
    assert_eq!(st_404, 404);

    // 2. Readonly user gets 403.
    let (st_ro, _, _) = stack
        .send_req(bearer_req(
            Method::DELETE,
            &format!("/api/v1/instances/{}/destroy", stack.fix.inst_a1_id.0),
            "tok_readonly",
            None,
            None,
            None,
        ))
        .await?;
    assert_eq!(st_ro, 403);

    // 3. Missing confirmation token -> 403 CONFIRMATION_REQUIRED.
    let (st_no_conf, _, body_no_conf) = stack
        .send_req(bearer_req(
            Method::DELETE,
            &format!("/api/v1/instances/{}/destroy", stack.fix.inst_a1_id.0),
            "tok_user_a",
            None,
            None,
            None,
        ))
        .await?;
    assert_eq!(st_no_conf, 403);
    assert_eq!(body_no_conf["code"], "CONFIRMATION_REQUIRED");

    // 4. Stale reauth (> 5 minutes) -> 403 REAUTH_REQUIRED.
    stack.auth.update_reauth(
        "tok_user_a",
        Some(stack.clock.now_utc() - ChronoDuration::seconds(301)),
    );
    let (st_reauth, _, body_reauth) = stack
        .send_req(bearer_req(
            Method::DELETE,
            &format!("/api/v1/instances/{}/destroy", stack.fix.inst_a1_id.0),
            "tok_user_a",
            None,
            Some("conf_placeholder_123456"),
            None,
        ))
        .await?;
    assert_eq!(st_reauth, 403);
    assert_eq!(body_reauth["code"], "REAUTH_REQUIRED");

    // Refresh reauth and issue valid token bound to cleanup_static_ip=false.
    stack
        .auth
        .update_reauth("tok_user_a", Some(stack.clock.now_utc()));
    let params = canonical_destroy_confirmation_params(
        stack.fix.inst_a1_id,
        false,
        true,
        false,
        false,
        &[],
        false,
    );
    let tok = stack
        .issue_confirmation(
            &user_a,
            "destroy",
            vec![ResourceGenerationRef {
                resource_type: ResourceKind::Instance,
                resource_id: stack.fix.inst_a1_id.0.to_string(),
                generation: 1,
            }],
            canonical_params_digest(&params)?,
        )
        .await?;

    // 5. Parameter mismatch (cleanup_static_ip=true) -> 403 CONFIRMATION_MISMATCH.
    let (st_mismatch, _, body_mismatch) = stack
        .send_req(bearer_req(
            Method::DELETE,
            &format!("/api/v1/instances/{}/destroy", stack.fix.inst_a1_id.0),
            "tok_user_a",
            None,
            Some(&tok),
            Some(json!({ "cleanup_static_ip": true })),
        ))
        .await?;
    assert_eq!(st_mismatch, 403);
    assert_eq!(body_mismatch["code"], "CONFIRMATION_MISMATCH");

    // 6. Advance SimClock 301s -> token expired -> 403 CONFIRMATION_EXPIRED (after refreshing reauth).
    stack.clock.advance(ChronoDuration::seconds(301));
    stack
        .auth
        .update_reauth("tok_user_a", Some(stack.clock.now_utc()));
    let (st_exp, _, body_exp) = stack
        .send_req(bearer_req(
            Method::DELETE,
            &format!("/api/v1/instances/{}/destroy", stack.fix.inst_a1_id.0),
            "tok_user_a",
            None,
            Some(&tok),
            Some(json!({})),
        ))
        .await?;
    assert_eq!(st_exp, 403);
    assert_eq!(body_exp["code"], "CONFIRMATION_EXPIRED");

    // 7. Re-issue token and consume once; second attempt with same token must fail (single-use).
    let fresh_user_a = make_session_principal(
        stack.fix.user_a_id,
        "user_a_d03",
        Role::Member,
        Some(stack.clock.now_utc()),
    );
    let tok2 = stack
        .issue_confirmation(
            &fresh_user_a,
            "destroy",
            vec![ResourceGenerationRef {
                resource_type: ResourceKind::Instance,
                resource_id: stack.fix.inst_a1_id.0.to_string(),
                generation: 1,
            }],
            canonical_params_digest(&params)?,
        )
        .await?;
    let (st_first, _, _) = stack
        .send_req(bearer_req(
            Method::DELETE,
            &format!("/api/v1/instances/{}/destroy", stack.fix.inst_a1_id.0),
            "tok_user_a",
            None,
            Some(&tok2),
            Some(json!({})),
        ))
        .await?;
    assert_eq!(st_first, 200);

    let (st_reuse, _, _) = stack
        .send_req(bearer_req(
            Method::DELETE,
            &format!("/api/v1/instances/{}/destroy", stack.fix.inst_a1_id.0),
            "tok_user_a",
            None,
            Some(&tok2),
            Some(json!({})),
        ))
        .await?;
    assert_ne!(st_reuse, 200);

    stack.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn d03_idempotency_replay_conflict_and_batch_atomic_reject() -> anyhow::Result<()> {
    let stack = D03TestStack::boot().await?;
    let user_a = make_session_principal(
        stack.fix.user_a_id,
        "user_a_d03",
        Role::Member,
        Some(stack.clock.now_utc()),
    );

    // 1. Batch destroy containing cross-tenant target [inst_a1, inst_b1] -> atomic 404 reject, 0 deletions!
    let (st_batch_404, _, _) = stack
        .send_req(bearer_req(
            Method::POST,
            "/api/v1/batches/destroy",
            "tok_user_a",
            Some("k_batch_cross"),
            Some("conf_placeholder_123456"),
            Some(json!({
                "instance_ids": [stack.fix.inst_a1_id.0.to_string(), stack.fix.inst_b1_id.0.to_string()]
            })),
        ))
        .await?;
    assert_eq!(st_batch_404, 404);
    assert!(stack
        .sim
        .inspect_instance_direct(&stack.fix.aws_account_id.0, "us-east-1", "cp-d03-a1")
        .is_some());

    // 2. Batch destroy containing protected target [inst_a1, inst_a2_prot] -> atomic 403 PROTECTION_LOCKED!
    let (st_batch_prot, _, body_bp) = stack
        .send_req(bearer_req(
            Method::POST,
            "/api/v1/batches/destroy",
            "tok_user_a",
            Some("k_batch_prot"),
            Some("conf_placeholder_123456"),
            Some(json!({
                "instance_ids": [stack.fix.inst_a1_id.0.to_string(), stack.fix.inst_a2_prot_id.0.to_string()]
            })),
        ))
        .await?;
    assert_eq!(st_batch_prot, 403);
    assert_eq!(body_bp["code"], "PROTECTION_LOCKED");
    assert!(stack
        .sim
        .inspect_instance_direct(&stack.fix.aws_account_id.0, "us-east-1", "cp-d03-a1")
        .is_some());

    // 3. Valid batch destroy [inst_a1, inst_a3_unmon] succeeds and replays idempotently.
    let batch_params =
        canonical_batch_destroy_confirmation_params(false, true, false, false, false);
    let batch_tok = stack
        .issue_confirmation(
            &user_a,
            "destroy",
            vec![
                ResourceGenerationRef {
                    resource_type: ResourceKind::Instance,
                    resource_id: stack.fix.inst_a1_id.0.to_string(),
                    generation: 1,
                },
                ResourceGenerationRef {
                    resource_type: ResourceKind::Instance,
                    resource_id: stack.fix.inst_a3_unmon_id.0.to_string(),
                    generation: 1,
                },
            ],
            canonical_params_digest(&batch_params)?,
        )
        .await?;
    let batch_body = json!({
        "instance_ids": [
            stack.fix.inst_a1_id.0.to_string(),
            stack.fix.inst_a3_unmon_id.0.to_string()
        ],
        "cleanup_dns": true
    });
    let (st_b_ok, hdrs1, b1) = stack
        .send_req(bearer_req(
            Method::POST,
            "/api/v1/batches/destroy",
            "tok_user_a",
            Some("k_batch_valid"),
            Some(&batch_tok),
            Some(batch_body.clone()),
        ))
        .await?;
    assert_eq!(st_b_ok, 200, "batch destroy resp: {b1}");
    assert_eq!(b1["succeeded"], 2);
    assert!(hdrs1.get(&X_IDEMPOTENCY_REPLAYED_HEADER).is_none());

    // Exact replay returns cached 200 with X-Idempotency-Replayed: true and zero extra DeleteInstance calls!
    let del_count_before = stack
        .sim
        .recorded_calls()
        .iter()
        .filter(|c| c.operation == "DeleteInstance")
        .count();
    assert_eq!(del_count_before, 2);

    let (st_replay, hdrs2, b2) = stack
        .send_req(bearer_req(
            Method::POST,
            "/api/v1/batches/destroy",
            "tok_user_a",
            Some("k_batch_valid"),
            Some(&batch_tok),
            Some(batch_body),
        ))
        .await?;
    assert_eq!(st_replay, 200);
    assert_eq!(b2, b1);
    assert_eq!(
        hdrs2
            .get(&X_IDEMPOTENCY_REPLAYED_HEADER)
            .and_then(|v| v.to_str().ok()),
        Some("true")
    );
    let del_count_after = stack
        .sim
        .recorded_calls()
        .iter()
        .filter(|c| c.operation == "DeleteInstance")
        .count();
    assert_eq!(del_count_after, 2);

    // Same Idempotency-Key with modified parameters -> 409 IDEMPOTENCY_KEY_CONFLICT!
    let (st_409, _, body_409) = stack
        .send_req(bearer_req(
            Method::POST,
            "/api/v1/batches/destroy",
            "tok_user_a",
            Some("k_batch_valid"),
            Some(&batch_tok),
            Some(json!({
                "instance_ids": [stack.fix.inst_a1_id.0.to_string()],
                "cleanup_dns": false
            })),
        ))
        .await?;
    assert_eq!(st_409, 409);
    assert_eq!(body_409["code"], "IDEMPOTENCY_KEY_CONFLICT");

    stack.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn d03_cloud_errors_snapshot_abort_arn_mismatch_timeout_reconcile_and_cleanup_retry(
) -> anyhow::Result<()> {
    let stack = D03TestStack::boot().await?;
    let user_a = make_session_principal(
        stack.fix.user_a_id,
        "user_a_d03",
        Role::Member,
        Some(stack.clock.now_utc()),
    );
    let user_b = make_session_principal(
        stack.fix.user_b_id,
        "user_b_d03",
        Role::Member,
        Some(stack.clock.now_utc()),
    );

    // 1. Pre-destroy snapshot failure aborts destruction without calling DeleteInstance.
    stack.sim.inject_scoped_fault(
        FaultTarget::operation("CreateInstanceSnapshot").with_target("snap-fail-a1"),
        SimFault::AccessDenied,
    );
    let snap_fail_params = canonical_destroy_confirmation_params(
        stack.fix.inst_a1_id,
        true,
        true,
        false,
        false,
        &[],
        false,
    );
    let snap_tok = stack
        .issue_confirmation(
            &user_a,
            "destroy",
            vec![ResourceGenerationRef {
                resource_type: ResourceKind::Instance,
                resource_id: stack.fix.inst_a1_id.0.to_string(),
                generation: 1,
            }],
            canonical_params_digest(&snap_fail_params)?,
        )
        .await?;
    let (st_snap_err, _, body_snap_err) = stack
        .send_req(bearer_req(
            Method::DELETE,
            &format!("/api/v1/instances/{}/destroy", stack.fix.inst_a1_id.0),
            "tok_user_a",
            None,
            Some(&snap_tok),
            Some(json!({ "snapshot_before_destroy": true, "snapshot_name": "snap-fail-a1" })),
        ))
        .await?;
    assert_eq!(st_snap_err, 403);
    assert_eq!(body_snap_err["code"], "PROVIDER_ACCESS_DENIED");
    assert!(stack
        .sim
        .inspect_instance_direct(&stack.fix.aws_account_id.0, "us-east-1", "cp-d03-a1")
        .is_some());
    assert_eq!(
        stack
            .sim
            .recorded_calls()
            .iter()
            .filter(|c| c.operation == "DeleteInstance")
            .count(),
        0
    );
    let dc_snap = stack
        .repo
        .find_latest_destruction_for_instance(&user_a, stack.fix.inst_a1_id)
        .await?
        .expect("dc row");
    assert_eq!(dc_snap.status, DestructionState::SnapshotFailedAborted);

    // Clear the aborted row so we can continue testing on inst_a1_id, or use inst_a3_unmon_id for ARN mismatch!
    // 2. ARN mismatch (external concurrent replacement) on inst_a3_unmon_id -> WaitingManualVerification, 0 DeleteInstance!
    let mut replaced = make_sim_instance(
        "cp-d03-a3",
        stack.fix.inst_a3_unmon_id,
        &stack.fix.aws_account_id.0,
        stack.clock.now_utc(),
        InstancePowerState::Running,
    );
    replaced.arn = format!(
        "arn:aws:lightsail:us-east-1:{}:Instance/external-replacement-999",
        stack.fix.aws_account_id.0
    );
    stack
        .sim
        .seed_instance(&stack.fix.aws_account_id.0, replaced);

    let a3_params = canonical_destroy_confirmation_params(
        stack.fix.inst_a3_unmon_id,
        false,
        true,
        false,
        false,
        &[],
        false,
    );
    let a3_tok = stack
        .issue_confirmation(
            &user_a,
            "destroy",
            vec![ResourceGenerationRef {
                resource_type: ResourceKind::Instance,
                resource_id: stack.fix.inst_a3_unmon_id.0.to_string(),
                generation: 1,
            }],
            canonical_params_digest(&a3_params)?,
        )
        .await?;
    let (st_arn, _, body_arn) = stack
        .send_req(bearer_req(
            Method::DELETE,
            &format!("/api/v1/instances/{}/destroy", stack.fix.inst_a3_unmon_id.0),
            "tok_user_a",
            None,
            Some(&a3_tok),
            Some(json!({})),
        ))
        .await?;
    assert_eq!(st_arn, 409);
    assert_eq!(body_arn["code"], "RESOURCE_CONFLICT");
    assert_eq!(
        stack
            .sim
            .recorded_calls()
            .iter()
            .filter(|c| c.operation == "DeleteInstance")
            .count(),
        0
    );
    let dc_a3 = stack
        .repo
        .find_latest_destruction_for_instance(&user_a, stack.fix.inst_a3_unmon_id)
        .await?
        .expect("dc a3");
    assert_eq!(dc_a3.status, DestructionState::WaitingManualVerification);

    // 3. Pre-commit DeleteInstance timeout on inst_b1_id -> read-only reconciliation finds still alive -> WaitingManualVerification!
    stack.sim.inject_scoped_fault(
        FaultTarget::operation("DeleteInstance").with_target("cp-d03-b1"),
        SimFault::TimeoutUnknownOutcome,
    );
    let b1_params = canonical_destroy_confirmation_params(
        stack.fix.inst_b1_id,
        false,
        true,
        false,
        false,
        &[],
        false,
    );
    let b1_tok = stack
        .issue_confirmation(
            &user_b,
            "destroy",
            vec![ResourceGenerationRef {
                resource_type: ResourceKind::Instance,
                resource_id: stack.fix.inst_b1_id.0.to_string(),
                generation: 1,
            }],
            canonical_params_digest(&b1_params)?,
        )
        .await?;
    let (st_pre_to, _, _) = stack
        .send_req(bearer_req(
            Method::DELETE,
            &format!("/api/v1/instances/{}/destroy", stack.fix.inst_b1_id.0),
            "tok_user_b",
            None,
            Some(&b1_tok),
            Some(json!({})),
        ))
        .await?;
    assert_eq!(st_pre_to, 409);
    assert!(stack
        .sim
        .inspect_instance_direct(&stack.fix.aws_account_id.0, "us-east-1", "cp-d03-b1")
        .is_some());
    assert_eq!(
        stack
            .sim
            .recorded_calls()
            .iter()
            .filter(|c| c.operation == "DeleteInstance" && c.target == "cp-d03-b1")
            .count(),
        1
    );
    let dc_b1 = stack
        .repo
        .find_latest_destruction_for_instance(&user_b, stack.fix.inst_b1_id)
        .await?
        .expect("dc b1");
    assert_eq!(dc_b1.status, DestructionState::WaitingManualVerification);

    // 4. Post-commit DeleteInstance timeout + ReleaseStaticIp failure on inst_a1_id:
    //    - Post-commit timeout -> single-attempt reconciliation confirms cloud instance deleted -> tombstones WITHOUT re-calling DeleteInstance!
    //    - ReleaseStaticIp fails -> partial_cleanup_pending = true; retry_cleanup retries ONLY static IP release!
    stack.sim.inject_scoped_fault(
        FaultTarget::operation("DeleteInstance").with_target("cp-d03-a1"),
        SimFault::TimeoutAfterCloudCommit,
    );
    stack.sim.inject_scoped_fault(
        FaultTarget::operation("ReleaseStaticIp").with_target("sip-d03-a1"),
        SimFault::AccessDenied,
    );
    let a1_params = canonical_destroy_confirmation_params(
        stack.fix.inst_a1_id,
        false,
        true,
        true,
        true,
        &[],
        false,
    );
    let a1_tok = stack
        .issue_confirmation(
            &user_a,
            "destroy",
            vec![ResourceGenerationRef {
                resource_type: ResourceKind::Instance,
                resource_id: stack.fix.inst_a1_id.0.to_string(),
                generation: 1,
            }],
            canonical_params_digest(&a1_params)?,
        )
        .await?;
    let (st_post_to, _, body_post_to) = stack
        .send_req(bearer_req(
            Method::DELETE,
            &format!("/api/v1/instances/{}/destroy", stack.fix.inst_a1_id.0),
            "tok_user_a",
            Some("k_a1_post_timeout"),
            Some(&a1_tok),
            Some(json!({
                "cleanup_dns": true,
                "cleanup_static_ip": true,
                "release_static_ip": true
            })),
        ))
        .await?;
    assert_eq!(st_post_to, 200, "post-timeout resp: {body_post_to}");
    let dr = &body_post_to["destroy_result"];
    assert_eq!(dr["reconciled_after_timeout"], true);
    assert_eq!(dr["partial_cleanup_pending"], true);
    assert_eq!(dr["final_state"], "cleaning_up_dependents");
    assert_eq!(dr["instance"]["lifecycle_state"], "deleted");
    assert_eq!(dr["cleanup"]["failed_steps"][0]["step"], "static_ip");

    let del_a1_count = stack
        .sim
        .recorded_calls()
        .iter()
        .filter(|c| c.operation == "DeleteInstance" && c.target == "cp-d03-a1")
        .count();
    assert_eq!(del_a1_count, 1);

    // Retry failed cleanup step: releases static IP, completes state, NEVER calls DeleteInstance again!
    let (st_retry, _, body_retry) = stack
        .send_req(bearer_req(
            Method::POST,
            &format!("/api/v1/instances/{}/cleanup-retry", stack.fix.inst_a1_id.0),
            "tok_user_a",
            Some("k_a1_retry_cleanup"),
            None,
            None,
        ))
        .await?;
    assert_eq!(st_retry, 200, "retry cleanup resp: {body_retry}");
    assert_eq!(body_retry["partial_cleanup_pending"], false);
    assert_eq!(body_retry["final_state"], "completed");
    assert_eq!(
        body_retry["cleanup"]["static_ips_released"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    assert!(stack
        .sim
        .inspect_static_ips_direct(&stack.fix.aws_account_id.0, "us-east-1")
        .iter()
        .all(|s| s.name != "sip-d03-a1"));
    let del_a1_count_after = stack
        .sim
        .recorded_calls()
        .iter()
        .filter(|c| c.operation == "DeleteInstance" && c.target == "cp-d03-a1")
        .count();
    assert_eq!(del_a1_count_after, 1);

    stack.shutdown().await;
    Ok(())
}

#[test]
fn d03_build_router_is_panic_free() {
    let _router = cp_http::routes::build_router(cp_http::common::AppState::default());
}

#[tokio::test]
async fn d03_batch_destroy_timeout_reconciliation_and_snapshot_abort() -> anyhow::Result<()> {
    let stack = D03TestStack::boot().await?;
    let user_a = make_session_principal(
        stack.fix.user_a_id,
        "user_a_d03",
        Role::Member,
        Some(stack.clock.now_utc()),
    );

    // 1. cp-d03-a1: DeleteInstance returns post-commit timeout -> batch path reconciles via UnknownOutcomeReconciling.
    stack.sim.inject_scoped_fault(
        FaultTarget::operation("DeleteInstance").with_target("cp-d03-a1"),
        SimFault::TimeoutAfterCloudCommit,
    );
    // 2. cp-d03-a3: Pre-destroy snapshot fails -> batch path aborts in SnapshotFailedAborted without DeleteInstance.
    let expected_a3_snap = format!(
        "cp-d03-a3-pre-destroy-g1-{}",
        stack.clock.now_utc().timestamp()
    );
    stack.sim.inject_scoped_fault(
        FaultTarget::operation("CreateInstanceSnapshot").with_target(&expected_a3_snap),
        SimFault::AccessDenied,
    );

    let batch_params = canonical_batch_destroy_confirmation_params(true, true, false, false, false);
    let batch_tok = stack
        .issue_confirmation(
            &user_a,
            "destroy",
            vec![
                ResourceGenerationRef {
                    resource_type: ResourceKind::Instance,
                    resource_id: stack.fix.inst_a1_id.0.to_string(),
                    generation: 1,
                },
                ResourceGenerationRef {
                    resource_type: ResourceKind::Instance,
                    resource_id: stack.fix.inst_a3_unmon_id.0.to_string(),
                    generation: 1,
                },
            ],
            canonical_params_digest(&batch_params)?,
        )
        .await?;

    let (status, _, body) = stack
        .send_req(bearer_req(
            Method::POST,
            "/api/v1/batches/destroy",
            "tok_user_a",
            Some("k_batch_reconcile_and_snap_abort"),
            Some(&batch_tok),
            Some(json!({
                "instance_ids": [
                    stack.fix.inst_a1_id.0.to_string(),
                    stack.fix.inst_a3_unmon_id.0.to_string()
                ],
                "snapshot_before_destroy": true,
                "cleanup_dns": true
            })),
        ))
        .await?;
    assert_eq!(status, 200, "batch response: {body}");
    assert_eq!(body["total"], 2);
    assert_eq!(body["succeeded"], 1);
    assert_eq!(body["failed"], 1);

    let items = body["items"].as_array().unwrap();
    let a1_item = items
        .iter()
        .find(|i| i["instance_id"] == stack.fix.inst_a1_id.0.to_string())
        .unwrap();
    assert_eq!(a1_item["outcome"]["final_state"], "completed");
    assert_eq!(a1_item["outcome"]["reconciled_after_timeout"], true);

    let a3_item = items
        .iter()
        .find(|i| i["instance_id"] == stack.fix.inst_a3_unmon_id.0.to_string())
        .unwrap();
    assert_eq!(a3_item["error_code"], "PROVIDER_ACCESS_DENIED");
    assert!(a3_item["outcome"].is_null());

    // Verify cp-d03-a1 deleted once & tombstoned; cp-d03-a3 preserved in SnapshotFailedAborted with 0 DeleteInstance calls.
    assert!(stack
        .sim
        .inspect_instance_direct(&stack.fix.aws_account_id.0, "us-east-1", "cp-d03-a1")
        .is_none());
    assert!(stack
        .sim
        .inspect_instance_direct(&stack.fix.aws_account_id.0, "us-east-1", "cp-d03-a3")
        .is_some());
    assert_eq!(
        stack
            .sim
            .recorded_calls()
            .iter()
            .filter(|c| c.operation == "DeleteInstance" && c.target == "cp-d03-a1")
            .count(),
        1
    );
    assert_eq!(
        stack
            .sim
            .recorded_calls()
            .iter()
            .filter(|c| c.operation == "DeleteInstance" && c.target == "cp-d03-a3")
            .count(),
        0
    );

    let dc_a3 = stack
        .repo
        .find_latest_destruction_for_instance(&user_a, stack.fix.inst_a3_unmon_id)
        .await?
        .expect("dc row for a3");
    assert_eq!(dc_a3.status, DestructionState::SnapshotFailedAborted);

    let mut wtx = begin_worker_tx(&stack.pools.system).await?;
    let intent_cnt_a1: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM audit_logs WHERE instance_id = $1 AND action = 'instance.destroy_intent'",
    )
    .bind(stack.fix.inst_a1_id.0)
    .fetch_one(&mut *wtx)
    .await?;
    assert_eq!(intent_cnt_a1, 1);
    let snap_fail_cnt_a3: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM audit_logs WHERE instance_id = $1 AND action = 'instance.destroy_snapshot_failed'",
    )
    .bind(stack.fix.inst_a3_unmon_id.0)
    .fetch_one(&mut *wtx)
    .await?;
    assert_eq!(snap_fail_cnt_a3, 1);
    wtx.commit().await?;

    stack.shutdown().await;
    Ok(())
}
