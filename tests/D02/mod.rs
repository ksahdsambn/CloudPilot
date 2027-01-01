//! Stage D task D02 integration test suite (`CF-03` / `VM-02`).
//!
//! Real PG17 (`Forced RLS`) + `SimAwsSuite` integration tests covering:
//! - Instance list, filter, sort, cursor pagination, and `member` vs `readonly` vs `super_admin` isolation
//! - Start / stop / reboot power actions (`202` + `JobWorker` + `ComputeActionsService` -> `SimAwsSuite`)
//! - Batch start/stop/reboot and reject-all on unauthorized target (`404` zero existence oracle)
//! - DB-authoritative tags & notes surviving cloud `sync` + `protection_locked` confirmation token
//! - Unmonitor removes instance from CloudPilot monitoring WITHOUT calling AWS `DeleteInstance` (vs `destroy` requiring confirmation)
//! - `MaintenanceLock` blocking normal start/stop/reboot while allowing `BreakerEmergencyForceStop` ONLY via safety policy
//! - Timeout-after-cloud-commit single-attempt read-only reconciliation (`SimFault::TimeoutAfterCloudCommit`)
//! - `Idempotency-Key` replay (`X-Idempotency-Replayed: true`) and `409 Conflict` on mismatched payload

mod harness;

use chrono::Utc;
use cp_core::vectors::canonical_params_digest;
use cp_core::{
    AuthIdentityType, AuthPrincipal, ErrorCode, InstanceId, InstancePowerState, JobId, JobQueue,
    RequestId, ResourceGenerationRef, ResourceKind, Role, UserId, UserStatus,
};
use cp_db::db::{begin_worker_tx, DbPools};
use cp_db::repos::c02::C02Repo;
use cp_db::repos::c06::C06Repo;
use cp_db::repos::c11::C11Repo;
use cp_db::repos::d02::D02Repo;
use cp_domain::access::{AccessRequestMeta, AccessService, IssueConfirmationInput};
use cp_domain::compute::actions::{
    ActionSafetyPolicy, ComputeActionsService, PowerActionResolution,
};
use cp_http::common::X_IDEMPOTENCY_REPLAYED_HEADER;
use cp_jobs::commands::{
    execute_claimed_job_with_preflight, PgCommandBus, PreflightExecutionOutcome, SdkMutationPolicy,
};
use cp_jobs::jobs::PgJobQueue;
use cp_providers::aws::credentials::SystemClock;
use cp_sim::aws::SimAwsSuite;
use cp_sim::faults::{FaultTarget, RecordedCallOutcome, SimFault};
use harness::{
    build_d02_app, make_session_principal, seed_d02_fixture, seed_sim_instances, send_json_req,
    D02Fixture, EphemeralPg, TestAuthenticator,
};
use serde_json::json;
use sqlx::{PgPool, Row};
use std::sync::Arc;
use std::time::Duration;
use uuid::Uuid;

async fn setup_d02_env() -> anyhow::Result<(
    EphemeralPg,
    PgPool,
    DbPools,
    D02Fixture,
    Arc<SimAwsSuite>,
    Arc<TestAuthenticator>,
)> {
    let pg = EphemeralPg::start().await?;
    let admin_pool = pg.connect_admin_and_migrate().await?;
    let pools = DbPools::connect_and_verify(&pg.pools_config()?).await?;
    let fix = seed_d02_fixture(&admin_pool).await?;

    let sim = Arc::new(SimAwsSuite::new(Utc::now()));
    seed_sim_instances(&sim, &fix);

    let auth = Arc::new(TestAuthenticator::default());
    auth.register(
        "tok-admin",
        make_session_principal(fix.admin_id, "admin_d02", Role::SuperAdmin, true),
    );
    auth.register(
        "tok-member-a",
        make_session_principal(fix.member_a_id, "member_a_d02", Role::Member, true),
    );
    auth.register(
        "tok-member-b",
        make_session_principal(fix.member_b_id, "member_b_d02", Role::Member, true),
    );
    auth.register(
        "tok-readonly",
        make_session_principal(fix.readonly_id, "readonly_d02", Role::Readonly, true),
    );

    Ok((pg, admin_pool, pools, fix, sim, auth))
}

#[tokio::test]
async fn list_filter_sort_cursor_pagination_and_role_isolation() -> anyhow::Result<()> {
    let (_pg, _admin, pools, fix, sim, auth) = setup_d02_env().await?;
    let app = build_d02_app(&pools, sim, auth);

    // 1. member_a sees ONLY their 2 instances (never member_b or readonly)
    let (status, _, body) = send_json_req(
        &app,
        "GET",
        "/api/v1/instances?sort_by=alias&sort_dir=asc&limit=1",
        "tok-member-a",
        None,
        None,
        None,
    )
    .await?;
    assert_eq!(status, 200);
    let items1 = body["items"].as_array().expect("items array");
    assert_eq!(items1.len(), 1);
    assert_eq!(items1[0]["alias"], "alpha-one");
    assert_eq!(body["pagination"]["has_more"], true);
    assert_eq!(body["pagination"]["total_count"], 2);
    let cursor = body["pagination"]["next_cursor"]
        .as_str()
        .expect("next_cursor");

    let (status2, _, body2) = send_json_req(
        &app,
        "GET",
        &format!("/api/v1/instances?sort_by=alias&sort_dir=asc&limit=1&cursor={cursor}"),
        "tok-member-a",
        None,
        None,
        None,
    )
    .await?;
    assert_eq!(status2, 200);
    let items2 = body2["items"].as_array().expect("items2 array");
    assert_eq!(items2.len(), 1);
    assert_eq!(items2[0]["alias"], "beta-two");
    assert_eq!(body2["pagination"]["has_more"], false);

    // 2. Filter by tag=env:prod & ip
    let (st_tag, _, b_tag) = send_json_req(
        &app,
        "GET",
        "/api/v1/instances?tag=env:prod&ip=203.0.113.11",
        "tok-member-a",
        None,
        None,
        None,
    )
    .await?;
    assert_eq!(st_tag, 200);
    let tag_items = b_tag["items"].as_array().expect("tag items");
    assert_eq!(tag_items.len(), 1);
    assert_eq!(tag_items[0]["id"], fix.inst_a1_id.to_string());

    // 3. member_a cannot see member_b's instance -> 404 zero existence oracle
    let (st_oracle, _, _) = send_json_req(
        &app,
        "GET",
        &format!("/api/v1/instances/{}", fix.inst_b1_id),
        "tok-member-a",
        None,
        None,
        None,
    )
    .await?;
    assert_eq!(st_oracle, 404);

    // 4. readonly sees ONLY own instance, and mutations on own instance return 403
    let (st_ro_list, _, b_ro) = send_json_req(
        &app,
        "GET",
        "/api/v1/instances",
        "tok-readonly",
        None,
        None,
        None,
    )
    .await?;
    assert_eq!(st_ro_list, 200);
    let ro_items = b_ro["items"].as_array().expect("ro items");
    assert_eq!(ro_items.len(), 1);
    assert_eq!(ro_items[0]["id"], fix.inst_ro_id.to_string());

    let (st_ro_other, _, _) = send_json_req(
        &app,
        "GET",
        &format!("/api/v1/instances/{}", fix.inst_a1_id),
        "tok-readonly",
        None,
        None,
        None,
    )
    .await?;
    assert_eq!(st_ro_other, 404);

    let (st_ro_mut, _, _) = send_json_req(
        &app,
        "POST",
        &format!("/api/v1/instances/{}/start", fix.inst_ro_id),
        "tok-readonly",
        None,
        None,
        None,
    )
    .await?;
    assert_eq!(st_ro_mut, 403);

    let (st_ro_patch, _, _) = send_json_req(
        &app,
        "PATCH",
        &format!("/api/v1/instances/{}", fix.inst_ro_id),
        "tok-readonly",
        None,
        None,
        Some(json!({ "alias": "nope" })),
    )
    .await?;
    assert_eq!(st_ro_patch, 403);

    // 5. super_admin sees all 4 instances
    let (st_adm, _, b_adm) = send_json_req(
        &app,
        "GET",
        "/api/v1/instances",
        "tok-admin",
        None,
        None,
        None,
    )
    .await?;
    assert_eq!(st_adm, 200);
    assert_eq!(b_adm["pagination"]["total_count"], 4);

    Ok(())
}

#[tokio::test]
async fn start_stop_reboot_and_sync_with_sim_aws() -> anyhow::Result<()> {
    let (_pg, _admin, pools, fix, sim, auth) = setup_d02_env().await?;
    let app = build_d02_app(&pools, sim.clone(), auth);

    // 1. Enqueue STOP via HTTP -> 202 Accepted
    let (st_stop, _, b_stop) = send_json_req(
        &app,
        "POST",
        &format!("/api/v1/instances/{}/stop", fix.inst_a1_id),
        "tok-member-a",
        Some("idem-stop-1"),
        None,
        Some(json!({ "expected_generation": 1 })),
    )
    .await?;
    assert_eq!(st_stop, 202);
    let stop_job_id = JobId(Uuid::parse_str(b_stop["job_id"].as_str().expect("job_id"))?);

    // Run job through PreflightJobExecutor / single-shot worker synchronously
    let bus = PgCommandBus::from_pools(&pools);
    let queue = PgJobQueue::new(C06Repo::with_pools(pools.app.clone(), pools.system.clone()));
    let job_rec = queue
        .find_job_system(stop_job_id)
        .await?
        .expect("job exists");
    let claimed = queue
        .claim_next("d02-test-worker", 60)
        .await?
        .expect("claimed stop job");
    assert_eq!(claimed.id, job_rec.entity.id);

    let out = execute_claimed_job_with_preflight(
        &bus,
        &queue,
        &claimed,
        sim.as_ref(),
        SdkMutationPolicy::default(),
    )
    .await?;
    assert!(matches!(out, PreflightExecutionOutcome::Succeeded { .. }));
    assert_eq!(
        sim.inspect_instance_direct(&fix.aws_account_id, "us-east-1", "d02-a1")
            .expect("sim inst")
            .state,
        InstancePowerState::Stopped
    );

    // 2. Sync instance state from AWS Lightsail into DB via POST /instances/{id}/sync
    let (st_sync, _, b_sync) = send_json_req(
        &app,
        "POST",
        &format!("/api/v1/instances/{}/sync", fix.inst_a1_id),
        "tok-member-a",
        None,
        None,
        None,
    )
    .await?;
    assert_eq!(st_sync, 200);
    assert_eq!(b_sync["state"], "stopped");

    // 3. Execute START and REBOOT via ComputeActionsService (domain -> SimAwsSuite -> DB)
    let member_a = make_session_principal(fix.member_a_id, "member_a_d02", Role::Member, true);
    let svc = ComputeActionsService::new(
        D02Repo::from_pools(&pools),
        C02Repo::new(pools.app.clone()).with_system_pool(pools.system.clone()),
        sim.clone(),
        Arc::new(SystemClock),
    );
    let start_out = svc
        .start_instance(
            &member_a,
            InstanceId(fix.inst_a1_id),
            Some(1),
            RequestId::new(),
        )
        .await?;
    assert_eq!(start_out.power_state, InstancePowerState::Running);
    assert_eq!(
        sim.inspect_instance_direct(&fix.aws_account_id, "us-east-1", "d02-a1")
            .expect("sim inst")
            .state,
        InstancePowerState::Running
    );

    let reboot_out = svc
        .reboot_instance(
            &member_a,
            InstanceId(fix.inst_a1_id),
            Some(1),
            RequestId::new(),
        )
        .await?;
    assert_eq!(reboot_out.power_state, InstancePowerState::Running);

    // Also test POST /instances/{id}/actions with reboot
    let (st_act, _, b_act) = send_json_req(
        &app,
        "POST",
        &format!("/api/v1/instances/{}/actions", fix.inst_a1_id),
        "tok-member-a",
        Some("idem-act-reboot"),
        None,
        Some(json!({ "action": "reboot", "expected_generation": 1 })),
    )
    .await?;
    assert_eq!(st_act, 202);
    assert!(b_act["job_id"].as_str().is_some());

    Ok(())
}

#[tokio::test]
async fn batch_start_stop_reboot_and_reject_all_on_unauthorized() -> anyhow::Result<()> {
    let (_pg, _admin, pools, fix, sim, auth) = setup_d02_env().await?;
    let app = build_d02_app(&pools, sim.clone(), auth);

    // 1. Mix owned (inst_a1) + unowned (inst_b1) -> ENTIRE batch rejected (404, 0 jobs created!)
    let (st_rej, _, _) = send_json_req(
        &app,
        "POST",
        "/api/v1/instances/batch/stop",
        "tok-member-a",
        Some("idem-batch-rej"),
        None,
        Some(json!({
            "instance_ids": [fix.inst_a1_id.to_string(), fix.inst_b1_id.to_string()],
            "sequential": false
        })),
    )
    .await?;
    assert_eq!(st_rej, 404);

    let mut sys_tx = begin_worker_tx(&pools.system).await?;
    let batch_cnt: i64 = sqlx::query_scalar("SELECT count(*) FROM job_batches")
        .fetch_one(&mut *sys_tx)
        .await?;
    sys_tx.commit().await?;
    assert_eq!(
        batch_cnt, 0,
        "unauthorized batch must not create any batch rows"
    );

    // 2. Preview + Batch STOP/START/REBOOT on owned instances [inst_a1, inst_a2]
    let (st_prev, _, b_prev) = send_json_req(
        &app,
        "POST",
        "/api/v1/instances/batch/preview",
        "tok-member-a",
        None,
        None,
        Some(json!({
            "action": "stop",
            "instance_ids": [fix.inst_a1_id.to_string(), fix.inst_a2_id.to_string()]
        })),
    )
    .await?;
    assert_eq!(st_prev, 200);
    assert_eq!(b_prev["total_count"], 2);
    assert_eq!(b_prev["eligible_count"], 2);

    let (st_batch, _, b_batch) = send_json_req(
        &app,
        "POST",
        "/api/v1/instances/batch/stop",
        "tok-member-a",
        Some("idem-batch-stop-ok"),
        None,
        Some(json!({
            "instance_ids": [fix.inst_a1_id.to_string(), fix.inst_a2_id.to_string()],
            "sequential": true
        })),
    )
    .await?;
    assert_eq!(st_batch, 202);
    let batch_id = b_batch["batch_id"].as_str().expect("batch_id");

    // Query C06 GET /batches/{id} & cancel-pending & export
    let (st_detail, _, b_detail) = send_json_req(
        &app,
        "GET",
        &format!("/api/v1/batches/{batch_id}"),
        "tok-member-a",
        None,
        None,
        None,
    )
    .await?;
    assert_eq!(st_detail, 200);
    assert_eq!(b_detail["total_count"], 2);

    let (st_cancel, _, b_cancel) = send_json_req(
        &app,
        "POST",
        &format!("/api/v1/batches/{batch_id}/cancel-pending"),
        "tok-member-a",
        None,
        None,
        None,
    )
    .await?;
    assert_eq!(st_cancel, 200);
    assert_eq!(b_cancel["cancelled_count"], 2);

    // Batch start & batch reboot enqueue cleanly too
    let (st_bstart, _, _) = send_json_req(
        &app,
        "POST",
        "/api/v1/instances/batch/start",
        "tok-member-a",
        None,
        None,
        Some(json!({
            "instance_ids": [fix.inst_a1_id.to_string(), fix.inst_a2_id.to_string()]
        })),
    )
    .await?;
    assert_eq!(st_bstart, 202);

    let (st_breboot, _, _) = send_json_req(
        &app,
        "POST",
        "/api/v1/instances/batch/reboot",
        "tok-member-a",
        None,
        None,
        Some(json!({
            "instance_ids": [fix.inst_a1_id.to_string(), fix.inst_a2_id.to_string()]
        })),
    )
    .await?;
    assert_eq!(st_breboot, 202);

    Ok(())
}

#[tokio::test]
async fn db_authoritative_tags_and_notes_survive_cloud_sync_and_protection_confirm(
) -> anyhow::Result<()> {
    let (_pg, _admin, pools, fix, sim, auth) = setup_d02_env().await?;
    let app = build_d02_app(&pools, sim.clone(), auth);

    // 1. Update alias, tags, and notes in DB via PATCH
    let (st_patch, _, b_patch) = send_json_req(
        &app,
        "PATCH",
        &format!("/api/v1/instances/{}", fix.inst_a1_id),
        "tok-member-a",
        Some("idem-patch-1"),
        None,
        Some(json!({
            "alias": "edge-primary-db-auth",
            "tags": { "env": "production", "owner": "team-a" },
            "notes": "DB-authoritative maintenance note"
        })),
    )
    .await?;
    assert_eq!(st_patch, 200);
    assert_eq!(b_patch["alias"], "edge-primary-db-auth");
    assert_eq!(b_patch["tags"]["env"], "production");
    assert_eq!(b_patch["tags"]["owner"], "team-a");
    assert_eq!(b_patch["notes"], "DB-authoritative maintenance note");

    // 2. Simulate external cloud tag drift + power state change in SimAwsSuite, then sync
    {
        let mut ctx_sim = cp_core::CloudCallContext {
            account_id: cp_core::AccountId(fix.account_id),
            aws_account_id: cp_core::AwsAccountId::parse(&fix.aws_account_id)
                .map_err(|e| anyhow::anyhow!(e))?,
            region: "us-east-1".to_string(),
            credential_id: cp_core::CredentialId(fix.cred_id),
            credential_version: 1,
            request_id: RequestId::new(),
        };
        ctx_sim.request_id = RequestId::new();
        use cp_core::LightsailClient;
        sim.tag_resource(
            &ctx_sim,
            "d02-a1",
            &std::collections::BTreeMap::from([("env".to_string(), "aws-drifted".to_string())]),
        )
        .await?;
        sim.stop_instance(&ctx_sim, "d02-a1").await?;
    }

    let (st_sync, _, b_sync) = send_json_req(
        &app,
        "POST",
        &format!("/api/v1/instances/{}/sync", fix.inst_a1_id),
        "tok-member-a",
        None,
        None,
        None,
    )
    .await?;
    assert_eq!(st_sync, 200);
    assert_eq!(b_sync["state"], "stopped");
    // DB-authoritative alias, tags, and notes MUST NOT be overwritten by cloud tags!
    assert_eq!(b_sync["alias"], "edge-primary-db-auth");
    assert_eq!(b_sync["tags"]["env"], "production");
    assert_eq!(b_sync["notes"], "DB-authoritative maintenance note");

    // 3. Unlocking protection_locked requires X-Confirmation-Token (403 without, 200 with valid token)
    let (st_no_conf, _, _) = send_json_req(
        &app,
        "PATCH",
        &format!("/api/v1/instances/{}", fix.inst_a1_id),
        "tok-admin",
        None,
        None,
        Some(json!({ "protection_locked": false })),
    )
    .await?;
    assert_eq!(st_no_conf, 403);

    let c11_repo = C11Repo::new(pools.app.clone()).with_system_pool(pools.system.clone());
    let access = AccessService::new(c11_repo, Arc::new(SystemClock));
    let admin_principal = make_session_principal(fix.admin_id, "admin_d02", Role::SuperAdmin, true);
    let patch_params = json!({
        "instance_id": fix.inst_a1_id.to_string(),
        "alias": null,
        "tags": null,
        "notes": null,
        "protection_locked": false,
        "auto_destroy_authorized": null,
        "expected_generation": null,
    });
    let params_digest = canonical_params_digest(&patch_params)?;
    let target_ref = ResourceGenerationRef {
        resource_type: ResourceKind::Instance,
        resource_id: fix.inst_a1_id.to_string(),
        generation: 1,
    };
    let issued = access
        .issue_confirmation(
            &admin_principal,
            IssueConfirmationInput {
                action: "instance.patch".to_string(),
                resources: vec![target_ref],
                params_digest,
            },
            &AccessRequestMeta::default(),
        )
        .await?;

    let (st_ok_conf, _, b_ok_conf) = send_json_req(
        &app,
        "PATCH",
        &format!("/api/v1/instances/{}", fix.inst_a1_id),
        "tok-admin",
        None,
        Some(&issued.confirmation_token),
        Some(json!({ "protection_locked": false })),
    )
    .await?;
    assert_eq!(st_ok_conf, 200);
    assert_eq!(b_ok_conf["protection_locked"], false);

    Ok(())
}

#[tokio::test]
async fn unmonitor_leaves_aws_instance_intact_vs_destroy_requires_confirmation(
) -> anyhow::Result<()> {
    let (_pg, admin_pool, pools, fix, sim, auth) = setup_d02_env().await?;
    let app = build_d02_app(&pools, sim.clone(), auth);

    // Seed schedule, snapshot_policy, and active destruction_countdown on inst_a1
    sqlx::query(
        "INSERT INTO automation_schedules (
            tenant_user_id, cloud_account_id, instance_id, resource_generation,
            name, schedule_type, action_type, cron_expr
         ) VALUES ($1, $2, $3, 1, 'nightly-stop', 'daily', 'stop', '0 0 * * *')",
    )
    .bind(fix.member_a_id)
    .bind(fix.account_id)
    .bind(fix.inst_a1_id)
    .execute(&admin_pool)
    .await?;

    sqlx::query(
        "INSERT INTO snapshot_policies (
            tenant_user_id, cloud_account_id, instance_id, cron_expr, retain_count, retain_days, enabled
         ) VALUES ($1, $2, $3, '0 2 * * *', 3, 7, true)",
    )
    .bind(fix.member_a_id)
    .bind(fix.account_id)
    .bind(fix.inst_a1_id)
    .execute(&admin_pool)
    .await?;

    sqlx::query(
        "INSERT INTO destruction_countdowns (
            instance_id, tenant_user_id, cloud_account_id, resource_generation,
            trigger_path, status
         ) VALUES ($1, $2, $3, 1, 'pure_expiry', 'countdown_waiting')",
    )
    .bind(fix.inst_a1_id)
    .bind(fix.member_a_id)
    .bind(fix.account_id)
    .execute(&admin_pool)
    .await?;

    // 1. member_a cannot unmonitor (403)
    let (st_mem, _, _) = send_json_req(
        &app,
        "DELETE",
        &format!("/api/v1/instances/{}?mode=unmonitor", fix.inst_a1_id),
        "tok-member-a",
        None,
        None,
        None,
    )
    .await?;
    assert_eq!(st_mem, 403);

    // 2. super_admin unmonitors inst_a1 -> 200, AWS instance STILL EXISTS in SimAwsSuite, 0 DeleteInstance calls!
    let (st_unmon, _, b_unmon) = send_json_req(
        &app,
        "DELETE",
        &format!(
            "/api/v1/instances/{}?mode=unmonitor&reason=handover",
            fix.inst_a1_id
        ),
        "tok-admin",
        Some("idem-unmon-1"),
        None,
        None,
    )
    .await?;
    assert_eq!(st_unmon, 200);
    assert_eq!(b_unmon["unmonitored"], true);
    assert_eq!(b_unmon["aws_instance_retained"], true);
    assert_eq!(b_unmon["instance"]["monitored"], false);
    assert_eq!(b_unmon["instance"]["state"], "unmonitored");
    assert_eq!(b_unmon["paused_schedules"], 1);
    assert_eq!(b_unmon["disabled_snapshot_policies"], 1);
    assert_eq!(b_unmon["cancelled_countdowns"], 1);

    // Verify AWS instance is STILL intact in SimAwsSuite and zero DeleteInstance calls occurred
    let aws_inst = sim.inspect_instance_direct(&fix.aws_account_id, "us-east-1", "d02-a1");
    assert!(aws_inst.is_some(), "unmonitor must NOT delete AWS instance");
    assert_eq!(
        sim.recorded_calls()
            .iter()
            .filter(|c| c.operation == "DeleteInstance")
            .count(),
        0
    );

    // Verify ownership preserved & monitoring_excluded = true in PG
    let mut sys_tx = begin_worker_tx(&pools.system).await?;
    let row = sqlx::query(
        "SELECT tenant_user_id, monitoring_excluded, lifecycle_state, deleted_at
         FROM instances WHERE id = $1",
    )
    .bind(fix.inst_a1_id)
    .fetch_one(&mut *sys_tx)
    .await?;
    sys_tx.commit().await?;
    assert_eq!(
        row.try_get::<Option<Uuid>, _>("tenant_user_id")?,
        Some(fix.member_a_id)
    );
    assert!(row.try_get::<bool, _>("monitoring_excluded")?);
    assert_eq!(row.try_get::<String, _>("lifecycle_state")?, "unmonitored");
    assert!(row
        .try_get::<Option<chrono::DateTime<Utc>>, _>("deleted_at")?
        .is_none());

    // 3. DELETE ?mode=destroy enforces protection lock (403 PROTECTION_LOCKED) and confirmation token (403 CONFIRMATION_REQUIRED) — strictly distinct from unmonitor!
    let (st_prot, _, b_prot) = send_json_req(
        &app,
        "DELETE",
        &format!("/api/v1/instances/{}?mode=destroy", fix.inst_a2_id),
        "tok-admin",
        None,
        None,
        None,
    )
    .await?;
    assert_eq!(st_prot, 403);
    assert_eq!(b_prot["code"], "PROTECTION_LOCKED");

    sqlx::query("UPDATE instances SET destroy_protected = false WHERE id = $1")
        .bind(fix.inst_a2_id)
        .execute(&admin_pool)
        .await?;

    let (st_destroy, _, b_destroy) = send_json_req(
        &app,
        "DELETE",
        &format!("/api/v1/instances/{}?mode=destroy", fix.inst_a2_id),
        "tok-admin",
        None,
        None,
        None,
    )
    .await?;
    assert_eq!(st_destroy, 403);
    assert_eq!(b_destroy["code"], "CONFIRMATION_REQUIRED");

    Ok(())
}

#[tokio::test]
async fn maintenance_lock_blocks_normal_ops_but_breaker_emergency_force_stop_succeeds(
) -> anyhow::Result<()> {
    let (_pg, admin_pool, pools, fix, sim, auth) = setup_d02_env().await?;
    let app = build_d02_app(&pools, sim.clone(), auth);

    // Insert active MaintenanceLock on inst_a1
    sqlx::query(
        "INSERT INTO maintenance_locks (
            tenant_user_id, cloud_account_id, instance_id, lock_type, reason, created_by
         ) VALUES ($1, $2, $3, 'maintenance', 'kernel upgrade window', $4)",
    )
    .bind(fix.member_a_id)
    .bind(fix.account_id)
    .bind(fix.inst_a1_id)
    .bind(fix.admin_id)
    .execute(&admin_pool)
    .await?;

    // 1. HTTP start / stop / reboot ALL blocked with 409 ResourceConflict
    for action in ["start", "stop", "reboot"] {
        let (st, _, b) = send_json_req(
            &app,
            "POST",
            &format!("/api/v1/instances/{}/{action}", fix.inst_a1_id),
            "tok-member-a",
            Some(&format!("idem-maint-{action}")),
            None,
            None,
        )
        .await?;
        assert_eq!(
            st, 409,
            "action {action} must be blocked by maintenance lock"
        );
        assert_eq!(b["code"], "RESOURCE_CONFLICT");
    }
    assert!(
        sim.recorded_calls().is_empty(),
        "maintenance lock must block before any AWS call"
    );

    // 1b. Batch STOP WITH explicit expected_generations MUST STILL be blocked by MaintenanceLock!
    let (st_batch_lock, _, b_batch_lock) = send_json_req(
        &app,
        "POST",
        "/api/v1/instances/batch/stop",
        "tok-member-a",
        Some("idem-maint-batch-stop"),
        None,
        Some(json!({
            "instance_ids": [fix.inst_a1_id.to_string(), fix.inst_a2_id.to_string()],
            "expected_generations": {
                fix.inst_a1_id.to_string(): 1,
                fix.inst_a2_id.to_string(): 1
            }
        })),
    )
    .await?;
    assert_eq!(
        st_batch_lock, 409,
        "batch stop with expected_generations must still be blocked by maintenance lock"
    );
    assert_eq!(b_batch_lock["code"], "RESOURCE_CONFLICT");

    // 2. Domain service standard stop is also blocked by MaintenanceLock
    let svc = ComputeActionsService::new(
        D02Repo::from_pools(&pools),
        C02Repo::new(pools.app.clone()).with_system_pool(pools.system.clone()),
        sim.clone(),
        Arc::new(SystemClock),
    );
    let member_a = make_session_principal(fix.member_a_id, "member_a_d02", Role::Member, true);
    let std_err = svc
        .stop_instance(
            &member_a,
            InstanceId(fix.inst_a1_id),
            Some(1),
            ActionSafetyPolicy::Standard,
            RequestId::new(),
        )
        .await
        .unwrap_err();
    assert_eq!(std_err.code, ErrorCode::ResourceConflict);

    // 3. Regular member CANNOT use BreakerEmergencyForceStop safety policy!
    let member_force_err = svc
        .stop_instance(
            &member_a,
            InstanceId(fix.inst_a1_id),
            Some(1),
            ActionSafetyPolicy::BreakerEmergencyForceStop,
            RequestId::new(),
        )
        .await
        .unwrap_err();
    assert_eq!(member_force_err.code, ErrorCode::Forbidden);

    // 4. System safety policy BreakerEmergencyForceStop SUCCEEDS despite active MaintenanceLock!
    let sys_principal = AuthPrincipal {
        user_id: UserId(fix.admin_id),
        external_id: fix.admin_id,
        username: "system_breaker".to_string(),
        role: Role::SuperAdmin,
        status: UserStatus::Active,
        token_version: 1,
        identity_type: AuthIdentityType::System,
        session_id: None,
        api_token_id: None,
        scopes: vec!["*".to_string()],
        iana_timezone: "UTC".to_string(),
        mfa_verified: true,
        last_reauth_at: None,
    };
    let force_out = svc
        .stop_instance(
            &sys_principal,
            InstanceId(fix.inst_a1_id),
            Some(1),
            ActionSafetyPolicy::BreakerEmergencyForceStop,
            RequestId::new(),
        )
        .await?;
    assert_eq!(force_out.power_state, InstancePowerState::Stopped);
    assert!(force_out.circuit_breaker_locked);
    assert_eq!(
        sim.inspect_instance_direct(&fix.aws_account_id, "us-east-1", "d02-a1")
            .expect("sim inst")
            .state,
        InstancePowerState::Stopped
    );

    // 5. Release MaintenanceLock -> start_instance is STILL blocked by BreakerLocked!
    sqlx::query("UPDATE maintenance_locks SET released_at = now() WHERE instance_id = $1")
        .bind(fix.inst_a1_id)
        .execute(&admin_pool)
        .await?;

    let (st_breaker, _, b_breaker) = send_json_req(
        &app,
        "POST",
        &format!("/api/v1/instances/{}/start", fix.inst_a1_id),
        "tok-member-a",
        None,
        None,
        None,
    )
    .await?;
    assert_eq!(st_breaker, 403);
    assert_eq!(b_breaker["code"], "BREAKER_LOCKED");

    Ok(())
}

#[tokio::test]
async fn timeout_after_cloud_commit_reconciles_single_attempt_without_retry() -> anyhow::Result<()>
{
    let (_pg, _admin, pools, fix, sim, _auth) = setup_d02_env().await?;

    // Inject TimeoutAfterCloudCommit on StopInstance for d02-a2
    sim.inject_scoped_fault(
        FaultTarget::operation("StopInstance").with_target("d02-a2"),
        SimFault::TimeoutAfterCloudCommit,
    );

    let svc = ComputeActionsService::new(
        D02Repo::from_pools(&pools),
        C02Repo::new(pools.app.clone()).with_system_pool(pools.system.clone()),
        sim.clone(),
        Arc::new(SystemClock),
    )
    .with_mutation_timeout(Duration::from_secs(5));

    let member_a = make_session_principal(fix.member_a_id, "member_a_d02", Role::Member, true);
    let outcome = svc
        .stop_instance(
            &member_a,
            InstanceId(fix.inst_a2_id),
            Some(1),
            ActionSafetyPolicy::Standard,
            RequestId::new(),
        )
        .await?;

    assert_eq!(
        outcome.resolution,
        PowerActionResolution::ReconciledSucceeded
    );
    assert!(outcome.reconciled_after_timeout);
    assert_eq!(outcome.power_state, InstancePowerState::Stopped);

    // Verify ZERO duplicate StopInstance retries — exactly 1 StopInstance (TimeoutAfterCloudCommit),
    // followed by read-only GetOperationsForResource + GetInstance!
    let calls = sim.recorded_calls();
    assert_eq!(
        calls
            .iter()
            .filter(|c| c.operation == "StopInstance")
            .count(),
        1,
        "StopInstance must never be retried after TimeoutAfterCloudCommit"
    );
    assert_eq!(calls[0].operation, "StopInstance");
    assert_eq!(
        calls[0].outcome,
        RecordedCallOutcome::TimeoutAfterCloudCommit
    );
    assert!(calls
        .iter()
        .any(|c| c.operation == "GetOperationsForResource"
            && c.outcome == RecordedCallOutcome::Succeeded));
    assert!(calls
        .iter()
        .any(|c| c.operation == "GetInstance" && c.outcome == RecordedCallOutcome::Succeeded));

    // Verify DB reconciled to stopped while preserving DB tags
    let detail = D02Repo::from_pools(&pools)
        .get_instance_detail(&member_a, InstanceId(fix.inst_a2_id))
        .await?
        .expect("detail");
    assert_eq!(
        detail.summary.entity.power_state,
        InstancePowerState::Stopped
    );
    assert_eq!(
        detail.summary.entity.tags.get("env").map(String::as_str),
        Some("staging")
    );

    Ok(())
}

#[tokio::test]
async fn idempotency_replay_and_409_conflict_across_endpoints() -> anyhow::Result<()> {
    let (_pg, _admin, pools, fix, sim, auth) = setup_d02_env().await?;
    let app = build_d02_app(&pools, sim, auth);

    // 1. Power action replay + 409 conflict
    let (st1, r1, b1) = send_json_req(
        &app,
        "POST",
        &format!("/api/v1/instances/{}/stop", fix.inst_a1_id),
        "tok-member-a",
        Some("idem-power-key"),
        None,
        Some(json!({ "expected_generation": 1, "reason": "first" })),
    )
    .await?;
    assert_eq!(st1, 202);
    assert!(r1.headers().get(&X_IDEMPOTENCY_REPLAYED_HEADER).is_none());

    let (st2, r2, b2) = send_json_req(
        &app,
        "POST",
        &format!("/api/v1/instances/{}/stop", fix.inst_a1_id),
        "tok-member-a",
        Some("idem-power-key"),
        None,
        Some(json!({ "expected_generation": 1, "reason": "first" })),
    )
    .await?;
    assert_eq!(st2, 202);
    assert_eq!(
        r2.headers()
            .get(&X_IDEMPOTENCY_REPLAYED_HEADER)
            .and_then(|v| v.to_str().ok()),
        Some("true")
    );
    assert_eq!(b1["job_id"], b2["job_id"]);

    // Same key, different payload -> 409 IDEMPOTENCY_KEY_CONFLICT
    let (st_conf, _, b_conf) = send_json_req(
        &app,
        "POST",
        &format!("/api/v1/instances/{}/stop", fix.inst_a1_id),
        "tok-member-a",
        Some("idem-power-key"),
        None,
        Some(json!({ "expected_generation": 1, "reason": "mutated" })),
    )
    .await?;
    assert_eq!(st_conf, 409);
    assert_eq!(b_conf["code"], "IDEMPOTENCY_KEY_CONFLICT");

    // 2. PATCH tags replay + 409 conflict
    let (sp1, _, bp1) = send_json_req(
        &app,
        "PATCH",
        &format!("/api/v1/instances/{}", fix.inst_a2_id),
        "tok-member-a",
        Some("idem-patch-key"),
        None,
        Some(json!({ "tags": { "k": "v1" } })),
    )
    .await?;
    assert_eq!(sp1, 200);

    let (sp2, rp2, bp2) = send_json_req(
        &app,
        "PATCH",
        &format!("/api/v1/instances/{}", fix.inst_a2_id),
        "tok-member-a",
        Some("idem-patch-key"),
        None,
        Some(json!({ "tags": { "k": "v1" } })),
    )
    .await?;
    assert_eq!(sp2, 200);
    assert_eq!(
        rp2.headers()
            .get(&X_IDEMPOTENCY_REPLAYED_HEADER)
            .and_then(|v| v.to_str().ok()),
        Some("true")
    );
    assert_eq!(bp1["tags"], bp2["tags"]);

    let (sp_conf, _, bp_conf) = send_json_req(
        &app,
        "PATCH",
        &format!("/api/v1/instances/{}", fix.inst_a2_id),
        "tok-member-a",
        Some("idem-patch-key"),
        None,
        Some(json!({ "tags": { "k": "v2" } })),
    )
    .await?;
    assert_eq!(sp_conf, 409);
    assert_eq!(bp_conf["code"], "IDEMPOTENCY_KEY_CONFLICT");

    // 3. Batch action replay + 409 conflict
    let (sb1, _, bb1) = send_json_req(
        &app,
        "POST",
        "/api/v1/instances/batch/start",
        "tok-member-a",
        Some("idem-batch-key"),
        None,
        Some(json!({ "instance_ids": [fix.inst_a1_id.to_string()] })),
    )
    .await?;
    assert_eq!(sb1, 202);

    let (sb2, rb2, bb2) = send_json_req(
        &app,
        "POST",
        "/api/v1/instances/batch/start",
        "tok-member-a",
        Some("idem-batch-key"),
        None,
        Some(json!({ "instance_ids": [fix.inst_a1_id.to_string()] })),
    )
    .await?;
    assert_eq!(sb2, 202);
    assert_eq!(
        rb2.headers()
            .get(&X_IDEMPOTENCY_REPLAYED_HEADER)
            .and_then(|v| v.to_str().ok()),
        Some("true")
    );
    assert_eq!(bb1["batch_id"], bb2["batch_id"]);

    let (sb_conf, _, bb_conf) = send_json_req(
        &app,
        "POST",
        "/api/v1/instances/batch/reboot",
        "tok-member-a",
        Some("idem-batch-key"),
        None,
        Some(json!({ "instance_ids": [fix.inst_a1_id.to_string()] })),
    )
    .await?;
    assert_eq!(sb_conf, 409);
    assert_eq!(bb_conf["code"], "IDEMPOTENCY_KEY_CONFLICT");

    Ok(())
}
