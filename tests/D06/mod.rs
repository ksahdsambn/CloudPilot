//! Stage D task D06 real PostgreSQL 17 + `SimAwsSuite` integration test suite (`CF-05`, `BAK-01`).

mod harness;

use chrono::{Duration as ChronoDuration, TimeZone, Utc};
use cp_core::{
    AccountId, AwsAccountId, Clock, CloudCallContext, CredentialId, DiskId, ErrorCode, InstanceId,
    IpAddressType, LightsailClient, RequestId, ResourceGenerationRef, ResourceKind, Role,
    SnapshotId, SnapshotPolicyId, SnapshotPolicyRepo,
};
use cp_db::db::{begin_rls_tx, begin_worker_tx, DbContext, DbPools};
use cp_db::repos::c02::C02Repo;
use cp_db::repos::d06::{
    CreateSnapshotRecordInput, D06Repo, RetentionPruneReason, UpsertDiskRecordInput,
};
use cp_domain::authz::RevocationBroadcaster;
use cp_domain::compute::snapshots::{
    plan_retention_pruning, CreateDiskSnapshotInput, CreateInstanceSnapshotInput,
    RestoreFromSnapshotInput, SnapshotService,
};
use cp_http::common::axum::body::Body;
use cp_http::common::axum::{Extension, Router};
use cp_http::common::http::{Method, Request, StatusCode};
use cp_http::common::{
    canonical_request_digest, compute_target_scope_digest, digest_str_to_bytes, AppState,
    X_CONFIRMATION_TOKEN_HEADER, X_IDEMPOTENCY_REPLAYED_HEADER,
};
use cp_http::routes::build_router;
use cp_http::routes::c02::C02HttpDeps;
use cp_http::routes::c06::{read_response_bytes, send_oneshot};
use cp_http::routes::c12::C12CommandDeps;
use cp_http::routes::d02::D02HttpService;
use cp_jobs::commands::{
    execute_with_preflight, reconcile_waiting_job_with_quota, PgCommandBus,
    PreflightExecutionOutcome, ReconcileWithQuotaOutcome, SdkMutationPolicy,
};
use cp_sim::aws::SimAwsSuite;
use cp_sim::clock::SimClock;
use cp_sim::faults::SimFault;
use harness::{
    insert_confirmation_token, make_session_principal, make_sim_instance, seed_d06_fixture,
    D06SeedFixture, EphemeralPg, TestTokenAuthenticator,
};
use serde_json::{json, Value};
use sqlx::PgPool;
use std::collections::BTreeMap;
use std::sync::Arc;
use uuid::Uuid;

fn build_test_app(
    pools: &DbPools,
    clock: Arc<dyn Clock>,
    auth_map: &TestTokenAuthenticator,
) -> Router {
    let bus = Arc::new(PgCommandBus::from_pools(pools).with_clock(clock));
    let c02_repo = C02Repo::new(pools.app.clone()).with_system_pool(pools.system.clone());
    let c02_deps = C02HttpDeps::new(c02_repo, RevocationBroadcaster::new(32));
    let app_state = AppState::default().with_authenticator(Arc::new(auth_map.clone()));

    build_router(app_state)
        .layer(Extension(C12CommandDeps::new(bus)))
        .layer(Extension(c02_deps))
}

async fn send_json(
    router: &Router,
    method: Method,
    path: &str,
    token: &str,
    headers: &[(&str, &str)],
    body: Option<Value>,
) -> anyhow::Result<(StatusCode, Value, cp_http::common::http::HeaderMap)> {
    let mut builder = Request::builder()
        .method(method)
        .uri(path)
        .header("Authorization", format!("Bearer {token}"));
    for (k, v) in headers {
        builder = builder.header(*k, *v);
    }
    let req = if let Some(b) = body {
        builder
            .header("Content-Type", "application/json")
            .body(Body::from(serde_json::to_vec(&b)?))?
    } else {
        builder.body(Body::empty())?
    };

    let resp = send_oneshot(router.clone(), req).await?;
    let status = resp.status();
    let resp_headers = resp.headers().clone();
    let bytes = read_response_bytes(resp).await?;
    let val: Value = if bytes.is_empty() {
        Value::Null
    } else {
        serde_json::from_slice(&bytes)?
    };
    Ok((status, val, resp_headers))
}

async fn setup_sim_and_pg() -> anyhow::Result<(
    EphemeralPg,
    PgPool,
    DbPools,
    D06SeedFixture,
    Arc<SimClock>,
    Arc<SimAwsSuite>,
    TestTokenAuthenticator,
    Router,
)> {
    let pg = EphemeralPg::start().await?;
    let admin_pool = pg.connect_admin_and_migrate().await?;
    let fix = seed_d06_fixture(&admin_pool).await?;
    let pools = DbPools::connect_and_verify(&pg.pools_config()?).await?;

    let t0 = Utc.with_ymd_and_hms(2026, 6, 15, 10, 0, 0).unwrap();
    let clock = SimClock::new(t0);
    let sim = Arc::new(SimAwsSuite::with_clock(clock.clone()));
    let clock = Arc::new(clock);
    sim.seed_instance(
        &fix.aws_account_id.0,
        make_sim_instance("cp-d06-a1", fix.instance_a1_id, &fix.aws_account_id.0),
    );
    sim.seed_instance(
        &fix.aws_account_id.0,
        make_sim_instance("cp-d06-b1", fix.instance_b1_id, &fix.aws_account_id.0),
    );

    let auth = TestTokenAuthenticator::default();
    auth.insert(
        "tok_admin",
        make_session_principal(fix.admin_id, "admin_d06", Role::SuperAdmin, Some(t0)),
    );
    auth.insert(
        "tok_a",
        make_session_principal(fix.user_a_id, "user_a_d06", Role::Member, Some(t0)),
    );
    auth.insert(
        "tok_b",
        make_session_principal(fix.user_b_id, "user_b_d06", Role::Member, Some(t0)),
    );
    auth.insert(
        "tok_ro",
        make_session_principal(fix.readonly_id, "user_ro_d06", Role::Readonly, Some(t0)),
    );

    let router = build_test_app(&pools, Arc::clone(&clock) as Arc<dyn Clock>, &auth);
    Ok((pg, admin_pool, pools, fix, clock, sim, auth, router))
}

#[test]
fn d06_contract_stub_compiles() {
    let req_id = cp_core::RequestId::new();
    assert!(req_id.0.starts_with("req_"));
}

#[tokio::test]
async fn d06_manual_snapshot_create_restore_and_delete_with_sim_aws() -> anyhow::Result<()> {
    let (pg, _admin_pool, pools, fix, clock, sim, _auth, router) = setup_sim_and_pg().await?;

    // 1. POST /api/v1/snapshots -> 202 Accepted
    let (st, created_body, _) = send_json(
        &router,
        Method::POST,
        "/api/v1/snapshots",
        "tok_a",
        &[("Idempotency-Key", "d06-create-snap-1")],
        Some(json!({
            "instance_id": fix.instance_a1_id.to_string(),
            "name": "manual-snap-01"
        })),
    )
    .await?;
    assert_eq!(st, StatusCode::ACCEPTED);
    assert!(created_body["job_id"].as_str().is_some());
    assert!(created_body["status_url"]
        .as_str()
        .unwrap()
        .starts_with("/api/v1/jobs/"));
    let snap_id = SnapshotId(Uuid::parse_str(
        created_body["snapshot_id"].as_str().unwrap(),
    )?);

    // Execute queued create_snapshot job via PreflightJobExecutor -> SimAwsSuite
    let bus = PgCommandBus::from_pools(&pools).with_clock(Arc::clone(&clock) as Arc<dyn Clock>);
    let exec_out = execute_with_preflight(
        &bus,
        "d06-worker-1",
        sim.as_ref(),
        SdkMutationPolicy::default(),
    )
    .await?
    .expect("create_snapshot job should be claimed");
    assert!(matches!(
        exec_out,
        PreflightExecutionOutcome::Succeeded { .. }
    ));
    assert_eq!(
        sim.inspect_snapshots_direct(&fix.aws_account_id.0, "us-east-1")
            .len(),
        1
    );

    // Mark snapshot available with 20 GB size and verify GET /api/v1/snapshots/{id} cost estimate
    let repo = D06Repo::new(pools.app.clone()).with_system_pool(pools.system.clone());
    repo.mark_snapshot_available(
        snap_id,
        Some("arn:aws:lightsail:us-east-1:123456789012:InstanceSnapshot/manual-snap-01"),
        Some(20),
        clock.now_utc(),
    )
    .await?;

    let (st, snap_dto, _) = send_json(
        &router,
        Method::GET,
        &format!("/api/v1/snapshots/{}", snap_id.0),
        "tok_a",
        &[],
        None,
    )
    .await?;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(snap_dto["name"], "manual-snap-01");
    assert_eq!(snap_dto["state"], "available");
    // 20 GB * $0.05/GB-month = $1.00 = 1_000_000 minor units at scale 6
    assert_eq!(
        snap_dto["estimated_monthly_cost"]["amount_minor"],
        1_000_000
    );
    assert_eq!(snap_dto["estimated_monthly_cost"]["currency"], "USD");

    // 2. POST /api/v1/snapshots/{id}/restore -> 202 Accepted + quota reservation + SimAwsSuite create_instances
    let restore_req_body = json!({
        "name_prefix": "restored-a",
        "bundle_id": "nano_3_0",
        "availability_zone": "us-east-1a",
        "ssh_key_id": fix.ssh_key_a_id.0.to_string(),
        "ip_address_type": "dualstack"
    });
    let (st, restore_body, _) = send_json(
        &router,
        Method::POST,
        &format!("/api/v1/snapshots/{}/restore", snap_id.0),
        "tok_a",
        &[("Idempotency-Key", "d06-restore-snap-1")],
        Some(restore_req_body.clone()),
    )
    .await?;
    assert_eq!(st, StatusCode::ACCEPTED);
    assert!(restore_body["job_id"].as_str().is_some());

    // Idempotent retry with identical body + same Idempotency-Key must replay 202 (not 409!)
    let (st_r2, restore_replay, hdr_r2) = send_json(
        &router,
        Method::POST,
        &format!("/api/v1/snapshots/{}/restore", snap_id.0),
        "tok_a",
        &[("Idempotency-Key", "d06-restore-snap-1")],
        Some(restore_req_body),
    )
    .await?;
    assert_eq!(st_r2, StatusCode::ACCEPTED);
    assert_eq!(restore_replay["job_id"], restore_body["job_id"]);
    assert_eq!(
        hdr_r2
            .get(&X_IDEMPOTENCY_REPLAYED_HEADER)
            .and_then(|v| v.to_str().ok()),
        Some("true")
    );

    // Same Idempotency-Key with mismatched body -> 409 IDEMPOTENCY_KEY_CONFLICT
    let (st_r_conf, err_r_conf, _) = send_json(
        &router,
        Method::POST,
        &format!("/api/v1/snapshots/{}/restore", snap_id.0),
        "tok_a",
        &[("Idempotency-Key", "d06-restore-snap-1")],
        Some(json!({
            "name_prefix": "restored-different",
            "bundle_id": "nano_3_0",
            "availability_zone": "us-east-1a"
        })),
    )
    .await?;
    assert_eq!(st_r_conf, StatusCode::CONFLICT);
    assert_eq!(err_r_conf["code"], "IDEMPOTENCY_KEY_CONFLICT");

    let restore_exec = execute_with_preflight(
        &bus,
        "d06-worker-1",
        sim.as_ref(),
        SdkMutationPolicy::default(),
    )
    .await?
    .expect("restore_snapshot job should be claimed");
    assert!(matches!(
        restore_exec,
        PreflightExecutionOutcome::Succeeded { .. }
    ));
    let sim_instances = sim
        .get_instances(&CloudCallContext {
            account_id: AccountId(fix.account_id),
            aws_account_id: AwsAccountId(fix.aws_account_id.0.clone()),
            region: "us-east-1".to_string(),
            credential_id: CredentialId(fix.credential_id),
            credential_version: 1,
            request_id: RequestId::new(),
        })
        .await?;
    assert!(
        sim_instances
            .iter()
            .any(|i| i.name.starts_with("restored-a-")),
        "expected restored instance in SimAwsSuite, got {:?}",
        sim_instances.iter().map(|i| &i.name).collect::<Vec<_>>()
    );

    // 3. Domain SnapshotService::create_instance_snapshot + create_instances_from_snapshot + delete_instance_snapshot
    let svc = SnapshotService::new(
        repo.clone(),
        Arc::clone(&sim) as Arc<dyn LightsailClient>,
        Arc::clone(&clock) as Arc<dyn Clock>,
    );
    let p_a = make_session_principal(
        fix.user_a_id,
        "user_a_d06",
        Role::Member,
        Some(clock.now_utc()),
    );
    let svc_snap = svc
        .create_instance_snapshot(
            &p_a,
            CreateInstanceSnapshotInput {
                instance_id: InstanceId(fix.instance_a1_id),
                snapshot_name: "svc-snap-02".to_string(),
                is_pre_destroy: false,
                retention_days: Some(7),
                tags: BTreeMap::new(),
            },
        )
        .await?;
    assert_eq!(svc_snap.snapshot.state, "available");

    let restored = svc
        .create_instances_from_snapshot(
            &p_a,
            RestoreFromSnapshotInput {
                snapshot_id: svc_snap.snapshot.id,
                name_prefix: "svc-restored".to_string(),
                bundle_id: "nano_3_0".to_string(),
                availability_zone: None,
                ssh_key_id: Some(fix.ssh_key_a_id),
                ip_address_type: IpAddressType::Dualstack,
                beneficiary_user_id: None,
            },
        )
        .await?;
    assert!(restored.instance_name.starts_with("svc-restored-"));
    assert_eq!(restored.operations.len(), 1);

    // 4. Delete snapshot whose source instance is already tombstoned via DELETE /api/v1/snapshots/{id}
    let orphan_snap = repo
        .create_snapshot_record(
            DbContext::for_principal(&p_a),
            false,
            CreateSnapshotRecordInput {
                tenant_user_id: Some(fix.user_a_id),
                cloud_account_id: AccountId(fix.account_id),
                region: "us-east-1".to_string(),
                source_instance_id: Some(InstanceId(fix.instance_a_tombstoned_id)),
                source_resource_generation: Some(1),
                cloud_name: "orphan-snap-03".to_string(),
                arn: Some(
                    "arn:aws:lightsail:us-east-1:123456789012:InstanceSnapshot/orphan-snap-03"
                        .to_string(),
                ),
                size_gb: Some(10),
                state: "available".to_string(),
                is_pre_destroy: true,
                retention_days: Some(30),
                expires_at: None,
                created_at: clock.now_utc(),
            },
        )
        .await?;

    let (st, del_body, _) = send_json(
        &router,
        Method::DELETE,
        &format!("/api/v1/snapshots/{}", orphan_snap.id.0),
        "tok_a",
        &[("Idempotency-Key", "d06-del-orphan-1")],
        None,
    )
    .await?;
    assert_eq!(st, StatusCode::ACCEPTED);
    assert!(del_body["job_id"].as_str().is_some());

    // Mark orphan_snap deleted (deleted_at IS NOT NULL) and verify DELETE retry with same Idempotency-Key replays 202
    repo.mark_snapshot_state(orphan_snap.id, "deleted", Some(clock.now_utc()))
        .await?;
    let (st_del_rep, del_rep_body, del_rep_hdr) = send_json(
        &router,
        Method::DELETE,
        &format!("/api/v1/snapshots/{}", orphan_snap.id.0),
        "tok_a",
        &[("Idempotency-Key", "d06-del-orphan-1")],
        None,
    )
    .await?;
    assert_eq!(st_del_rep, StatusCode::ACCEPTED);
    assert_eq!(del_rep_body["job_id"], del_body["job_id"]);
    assert_eq!(
        del_rep_hdr
            .get(&X_IDEMPOTENCY_REPLAYED_HEADER)
            .and_then(|v| v.to_str().ok()),
        Some("true")
    );
    // New Idempotency-Key after deleted_at IS NOT NULL -> 404 NotFound
    let (st_del_404, _, _) = send_json(
        &router,
        Method::DELETE,
        &format!("/api/v1/snapshots/{}", orphan_snap.id.0),
        "tok_a",
        &[("Idempotency-Key", "d06-del-orphan-2")],
        None,
    )
    .await?;
    assert_eq!(st_del_404, StatusCode::NOT_FOUND);

    // Also delete svc_snap via SnapshotService
    let deleted_svc = svc
        .delete_instance_snapshot(&p_a, svc_snap.snapshot.id)
        .await?;
    assert_eq!(deleted_svc.snapshot.state, "deleted");
    assert!(!sim
        .inspect_snapshots_direct(&fix.aws_account_id.0, "us-east-1")
        .iter()
        .any(|s| s.name == "svc-snap-02"));

    pg.cleanup().await;
    Ok(())
}

#[tokio::test]
async fn d06_policy_crud_due_claim_and_retention_pruning_zero_wait() -> anyhow::Result<()> {
    let (pg, _admin_pool, pools, fix, clock, sim, _auth, router) = setup_sim_and_pg().await?;
    let repo = D06Repo::new(pools.app.clone()).with_system_pool(pools.system.clone());
    let svc = SnapshotService::new(
        repo.clone(),
        Arc::clone(&sim) as Arc<dyn LightsailClient>,
        Arc::clone(&clock) as Arc<dyn Clock>,
    );
    let p_a = make_session_principal(
        fix.user_a_id,
        "user_a_d06",
        Role::Member,
        Some(clock.now_utc()),
    );

    // 1. Create snapshot policy via HTTP POST /api/v1/snapshot-policies
    let (st, pol_body, _) = send_json(
        &router,
        Method::POST,
        "/api/v1/snapshot-policies",
        "tok_a",
        &[("Idempotency-Key", "d06-create-pol-1")],
        Some(json!({
            "instance_id": fix.instance_a1_id.to_string(),
            "cron_expr": "0 * * * *",
            "timezone": "America/New_York",
            "retain_count": 2,
            "retain_days": 30,
            "enabled": true
        })),
    )
    .await?;
    assert_eq!(st, StatusCode::CREATED);
    let policy_id = SnapshotPolicyId(Uuid::parse_str(pol_body["id"].as_str().unwrap())?);
    assert_eq!(pol_body["retain_count"], 2);
    assert_eq!(pol_body["timezone"], "America/New_York");

    // Verify SnapshotPolicyRepo trait lookup
    let found_via_trait = repo
        .find_by_instance(&p_a, InstanceId(fix.instance_a1_id))
        .await?
        .expect("policy should exist");
    assert_eq!(found_via_trait.id, policy_id);

    // 2. Seed 3 older regular snapshots + 1 pre-destroy snapshot
    let mut older_ids = Vec::new();
    for idx in 0..3 {
        let s = svc
            .create_instance_snapshot(
                &p_a,
                CreateInstanceSnapshotInput {
                    instance_id: InstanceId(fix.instance_a1_id),
                    snapshot_name: format!("old-regular-{idx}"),
                    is_pre_destroy: false,
                    retention_days: Some(30),
                    tags: BTreeMap::new(),
                },
            )
            .await?;
        older_ids.push(s.snapshot.id);
        clock.advance(ChronoDuration::minutes(5));
    }

    let pre_destroy_snap = svc
        .create_instance_snapshot(
            &p_a,
            CreateInstanceSnapshotInput {
                instance_id: InstanceId(fix.instance_a1_id),
                snapshot_name: "keep-pre-destroy".to_string(),
                is_pre_destroy: true,
                retention_days: None,
                tags: BTreeMap::new(),
            },
        )
        .await?;

    // 3. Advance SimClock past next_run_at (no sleep!) and run due policies
    let next_run = found_via_trait.next_run_at.unwrap();
    let delta = next_run - clock.now_utc() + ChronoDuration::seconds(5);
    if delta > ChronoDuration::zero() {
        clock.advance(delta);
    }

    let outcomes = svc.run_due_policies(10).await?;
    assert_eq!(outcomes.len(), 1);
    let run = &outcomes[0];
    assert!(run.error.is_none(), "policy run failed: {:?}", run.error);
    let created_pol_snap = run.created_snapshot.as_ref().expect("snapshot created");

    // We had 3 old regular + 1 newly created = 4 regular, retain_count = 2 => oldest 2 pruned!
    assert_eq!(run.prune_report.pruned.len(), 2);
    assert_eq!(run.prune_report.pruned[0].snapshot_id, older_ids[0]);
    assert_eq!(run.prune_report.pruned[1].snapshot_id, older_ids[1]);
    assert_eq!(
        run.prune_report.pruned[0].reason,
        RetentionPruneReason::CountExceeded
    );

    // Pre-destroy snapshot and newest 2 regular snapshots must remain available
    assert!(repo
        .find_snapshot_by_id(&p_a, pre_destroy_snap.snapshot.id)
        .await?
        .is_some());
    assert!(repo
        .find_snapshot_by_id(&p_a, older_ids[2])
        .await?
        .is_some());
    assert!(repo
        .find_snapshot_by_id(&p_a, created_pol_snap.id)
        .await?
        .is_some());
    assert!(repo
        .find_snapshot_by_id(&p_a, older_ids[0])
        .await?
        .is_none());
    assert!(repo
        .find_snapshot_by_id(&p_a, older_ids[1])
        .await?
        .is_none());

    // SimAwsSuite should no longer have pruned snapshots
    let sim_snaps = sim.inspect_snapshots_direct(&fix.aws_account_id.0, "us-east-1");
    assert!(!sim_snaps.iter().any(|s| s.name == "old-regular-0"));
    assert!(!sim_snaps.iter().any(|s| s.name == "old-regular-1"));
    assert!(sim_snaps.iter().any(|s| s.name == "keep-pre-destroy"));

    // Audit logs recorded retention pruning
    let mut sys_tx = begin_worker_tx(&pools.system).await?;
    let prune_audit_cnt: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM audit_logs WHERE action = 'snapshot.retention_prune' AND policy_id = $1",
    )
    .bind(policy_id.0)
    .fetch_one(&mut *sys_tx)
    .await?;
    sys_tx.commit().await?;
    assert_eq!(prune_audit_cnt, 2);

    // 4. Test age-based retention while keeping minimum required recovery snapshot safe
    let remaining = repo
        .list_instance_snapshots_for_retention(InstanceId(fix.instance_a1_id))
        .await?;
    let far_future = clock.now_utc() + ChronoDuration::days(400);
    let age_plan = plan_retention_pruning(
        &remaining,
        10,
        30,
        1, // minimum 1 recovery snapshot must stay safe
        Some(policy_id),
        far_future,
    );
    // 2 regular snapshots exist, both expired by age, so oldest 1 is pruned and newest 1 kept safe!
    assert_eq!(age_plan.len(), 1);
    assert_eq!(age_plan[0].snapshot_id, older_ids[2]);
    assert_eq!(age_plan[0].reason, RetentionPruneReason::AgeExpired);

    // 5. PATCH + DELETE policy
    let (st, patched, _) = send_json(
        &router,
        Method::PATCH,
        &format!("/api/v1/snapshot-policies/{}", policy_id.0),
        "tok_a",
        &[],
        Some(json!({ "retain_count": 5, "enabled": false })),
    )
    .await?;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(patched["retain_count"], 5);
    assert_eq!(patched["enabled"], false);

    let (st, deleted, _) = send_json(
        &router,
        Method::DELETE,
        &format!("/api/v1/snapshot-policies/{}", policy_id.0),
        "tok_a",
        &[("Idempotency-Key", "d06-del-pol-1")],
        None,
    )
    .await?;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(deleted["deleted"], true);

    let (st_pol_rep, del_pol_rep, hdr_pol_rep) = send_json(
        &router,
        Method::DELETE,
        &format!("/api/v1/snapshot-policies/{}", policy_id.0),
        "tok_a",
        &[("Idempotency-Key", "d06-del-pol-1")],
        None,
    )
    .await?;
    assert_eq!(st_pol_rep, StatusCode::OK);
    assert_eq!(del_pol_rep["deleted"], true);
    assert_eq!(
        hdr_pol_rep
            .get(&X_IDEMPOTENCY_REPLAYED_HEADER)
            .and_then(|v| v.to_str().ok()),
        Some("true")
    );

    let (st_pol_404, _, _) = send_json(
        &router,
        Method::DELETE,
        &format!("/api/v1/snapshot-policies/{}", policy_id.0),
        "tok_a",
        &[("Idempotency-Key", "d06-del-pol-2")],
        None,
    )
    .await?;
    assert_eq!(st_pol_404, StatusCode::NOT_FOUND);

    pg.cleanup().await;
    Ok(())
}

#[tokio::test]
async fn d06_cross_tenant_rls_isolation_same_owner_restore_and_readonly_blocking(
) -> anyhow::Result<()> {
    let (pg, _admin_pool, pools, fix, clock, sim, _auth, router) = setup_sim_and_pg().await?;
    let repo = D06Repo::new(pools.app.clone()).with_system_pool(pools.system.clone());
    let svc = SnapshotService::new(
        repo.clone(),
        Arc::clone(&sim) as Arc<dyn LightsailClient>,
        Arc::clone(&clock) as Arc<dyn Clock>,
    );

    let p_a = make_session_principal(
        fix.user_a_id,
        "user_a_d06",
        Role::Member,
        Some(clock.now_utc()),
    );
    let p_b = make_session_principal(
        fix.user_b_id,
        "user_b_d06",
        Role::Member,
        Some(clock.now_utc()),
    );
    let p_ro = make_session_principal(
        fix.readonly_id,
        "user_ro_d06",
        Role::Readonly,
        Some(clock.now_utc()),
    );

    let snap_a = svc
        .create_instance_snapshot(
            &p_a,
            CreateInstanceSnapshotInput {
                instance_id: InstanceId(fix.instance_a1_id),
                snapshot_name: "tenant-a-snap".to_string(),
                is_pre_destroy: false,
                retention_days: None,
                tags: BTreeMap::new(),
            },
        )
        .await?
        .snapshot;

    let snap_b = svc
        .create_instance_snapshot(
            &p_b,
            CreateInstanceSnapshotInput {
                instance_id: InstanceId(fix.instance_b1_id),
                snapshot_name: "tenant-b-snap".to_string(),
                is_pre_destroy: false,
                retention_days: None,
                tags: BTreeMap::new(),
            },
        )
        .await?
        .snapshot;

    // Seed a snapshot owned by readonly_id for read visibility testing
    let snap_ro = repo
        .create_snapshot_record(
            DbContext::worker_scope(),
            true,
            CreateSnapshotRecordInput {
                tenant_user_id: Some(fix.readonly_id),
                cloud_account_id: AccountId(fix.account_id),
                region: "us-east-1".to_string(),
                source_instance_id: Some(InstanceId(fix.instance_ro1_id)),
                source_resource_generation: Some(1),
                cloud_name: "ro-owned-snap".to_string(),
                arn: None,
                size_gb: Some(10),
                state: "available".to_string(),
                is_pre_destroy: false,
                retention_days: None,
                expires_at: None,
                created_at: clock.now_utc(),
            },
        )
        .await?;

    // 1. Forced RLS on cp_app: Member A sees only snap_a, never snap_b or snap_ro
    {
        let mut tx = begin_rls_tx(&pools.app, &p_a).await?;
        let ids: Vec<Uuid> =
            sqlx::query_scalar("SELECT id FROM snapshots WHERE deleted_at IS NULL")
                .fetch_all(&mut *tx)
                .await?;
        tx.commit().await?;
        assert_eq!(ids, vec![snap_a.id.0]);
    }

    // 2. Member A ID-swap against Member B's snapshot -> 404 NotFound (zero oracle)
    let (st, _, _) = send_json(
        &router,
        Method::GET,
        &format!("/api/v1/snapshots/{}", snap_b.id.0),
        "tok_a",
        &[],
        None,
    )
    .await?;
    assert_eq!(st, StatusCode::NOT_FOUND);

    let (st, _, _) = send_json(
        &router,
        Method::DELETE,
        &format!("/api/v1/snapshots/{}", snap_b.id.0),
        "tok_a",
        &[],
        None,
    )
    .await?;
    assert_eq!(st, StatusCode::NOT_FOUND);

    let (st, _, _) = send_json(
        &router,
        Method::POST,
        &format!("/api/v1/snapshots/{}/restore", snap_b.id.0),
        "tok_a",
        &[],
        Some(json!({ "name_prefix": "steal", "bundle_id": "nano_3_0" })),
    )
    .await?;
    assert_eq!(st, StatusCode::NOT_FOUND);

    // 3. Cross-user snapshot restore blocked even for super_admin -> 403 Forbidden
    let (st, _, _) = send_json(
        &router,
        Method::POST,
        &format!("/api/v1/snapshots/{}/restore", snap_a.id.0),
        "tok_admin",
        &[],
        Some(json!({ "name_prefix": "admin-cross", "bundle_id": "nano_3_0" })),
    )
    .await?;
    assert_eq!(st, StatusCode::FORBIDDEN);

    // 4. Readonly user can list & read own snapshot, but blocked (403) on all mutating routes + direct DB write
    let (st, list_ro, _) = send_json(
        &router,
        Method::GET,
        "/api/v1/snapshots",
        "tok_ro",
        &[],
        None,
    )
    .await?;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(list_ro["items"].as_array().unwrap().len(), 1);
    assert_eq!(list_ro["items"][0]["id"], snap_ro.id.0.to_string());

    for (method, path, body) in [
        (
            Method::POST,
            "/api/v1/snapshots".to_string(),
            Some(json!({ "instance_id": fix.instance_ro1_id.to_string(), "name": "ro-nope" })),
        ),
        (
            Method::DELETE,
            format!("/api/v1/snapshots/{}", snap_ro.id.0),
            None,
        ),
        (
            Method::POST,
            format!("/api/v1/snapshots/{}/restore", snap_ro.id.0),
            Some(json!({ "name_prefix": "ro-nope", "bundle_id": "nano_3_0" })),
        ),
        (
            Method::POST,
            "/api/v1/snapshot-policies".to_string(),
            Some(json!({
                "instance_id": fix.instance_ro1_id.to_string(),
                "cron_expr": "0 * * * *",
                "timezone": "UTC",
                "retain_count": 3,
                "retain_days": 7
            })),
        ),
    ] {
        let (st, _, _) = send_json(&router, method, &path, "tok_ro", &[], body).await?;
        assert_eq!(st, StatusCode::FORBIDDEN);
    }

    // Also verify Forced RLS blocks direct cp_app write for readonly role
    let ro_db_err = svc
        .create_instance_snapshot(
            &p_ro,
            CreateInstanceSnapshotInput {
                instance_id: InstanceId(fix.instance_ro1_id),
                snapshot_name: "ro-blocked".to_string(),
                is_pre_destroy: false,
                retention_days: None,
                tags: BTreeMap::new(),
            },
        )
        .await
        .unwrap_err();
    assert_eq!(ro_db_err.code, ErrorCode::Forbidden);

    pg.cleanup().await;
    Ok(())
}

#[tokio::test]
async fn d06_idempotency_replay_conflict_and_disk_lifecycle() -> anyhow::Result<()> {
    let (pg, admin_pool, pools, fix, clock, sim, auth, router) = setup_sim_and_pg().await?;
    let repo = D06Repo::new(pools.app.clone()).with_system_pool(pools.system.clone());
    let p_a = make_session_principal(
        fix.user_a_id,
        "user_a_d06",
        Role::Member,
        Some(clock.now_utc()),
    );

    // 1. Idempotency replay & conflict on POST /api/v1/snapshots
    let snap_req = json!({
        "instance_id": fix.instance_a1_id.to_string(),
        "name": "idem-snap-1"
    });
    let (st1, b1, h1) = send_json(
        &router,
        Method::POST,
        "/api/v1/snapshots",
        "tok_a",
        &[("Idempotency-Key", "d06-idem-snap")],
        Some(snap_req.clone()),
    )
    .await?;
    assert_eq!(st1, StatusCode::ACCEPTED);
    assert!(h1.get(&X_IDEMPOTENCY_REPLAYED_HEADER).is_none());

    let (st2, b2, h2) = send_json(
        &router,
        Method::POST,
        "/api/v1/snapshots",
        "tok_a",
        &[("Idempotency-Key", "d06-idem-snap")],
        Some(snap_req),
    )
    .await?;
    assert_eq!(st2, StatusCode::ACCEPTED);
    assert_eq!(b1["job_id"], b2["job_id"]);
    assert_eq!(
        h2.get(&X_IDEMPOTENCY_REPLAYED_HEADER)
            .and_then(|v| v.to_str().ok()),
        Some("true")
    );

    // Mismatched body with same Idempotency-Key -> 409 IDEMPOTENCY_KEY_CONFLICT
    let (st_conflict, err_conflict, _) = send_json(
        &router,
        Method::POST,
        "/api/v1/snapshots",
        "tok_a",
        &[("Idempotency-Key", "d06-idem-snap")],
        Some(json!({
            "instance_id": fix.instance_a1_id.to_string(),
            "name": "idem-snap-different"
        })),
    )
    .await?;
    assert_eq!(st_conflict, StatusCode::CONFLICT);
    assert_eq!(err_conflict["code"], "IDEMPOTENCY_KEY_CONFLICT");

    // 2. Idempotency replay on POST /api/v1/snapshot-policies
    let pol_req = json!({
        "instance_id": fix.instance_a1_id.to_string(),
        "cron_expr": "30 2 * * *",
        "timezone": "UTC",
        "retain_count": 3,
        "retain_days": 14,
        "enabled": true
    });
    let (st_p1, p1, _) = send_json(
        &router,
        Method::POST,
        "/api/v1/snapshot-policies",
        "tok_a",
        &[("Idempotency-Key", "d06-idem-pol")],
        Some(pol_req.clone()),
    )
    .await?;
    assert_eq!(st_p1, StatusCode::CREATED);

    let (st_p2, p2, hp2) = send_json(
        &router,
        Method::POST,
        "/api/v1/snapshot-policies",
        "tok_a",
        &[("Idempotency-Key", "d06-idem-pol")],
        Some(pol_req),
    )
    .await?;
    assert_eq!(st_p2, StatusCode::CREATED);
    assert_eq!(p1["id"], p2["id"]);
    assert_eq!(
        hp2.get(&X_IDEMPOTENCY_REPLAYED_HEADER)
            .and_then(|v| v.to_str().ok()),
        Some("true")
    );

    // 3. Attached disks lifecycle + disk snapshot + confirmation token on DELETE /api/v1/disks/{id}
    let disk = repo
        .upsert_disk_record(
            DbContext::for_principal(&p_a),
            false,
            UpsertDiskRecordInput {
                tenant_user_id: Some(fix.user_a_id),
                cloud_account_id: AccountId(fix.account_id),
                region: "us-east-1".to_string(),
                attached_instance_id: None,
                cloud_name: "data-disk-a1".to_string(),
                arn: Some("arn:aws:lightsail:us-east-1:123456789012:Disk/data-disk-a1".to_string()),
                size_gb: 32,
                iops: Some(300),
                state: "available".to_string(),
                is_auto_snapshot: false,
                last_synced_at: Some(clock.now_utc()),
            },
        )
        .await?;

    let bus =
        Arc::new(PgCommandBus::from_pools(&pools).with_clock(Arc::clone(&clock) as Arc<dyn Clock>));
    let c02_repo = C02Repo::new(pools.app.clone()).with_system_pool(pools.system.clone());
    let c02_deps = C02HttpDeps::new(c02_repo, RevocationBroadcaster::new(32));
    let disk_router = Router::new()
        .nest("/api/v1", cp_http::routes::d06::standalone_disk_router())
        .with_state(AppState::default().with_authenticator(Arc::new(auth)))
        .layer(Extension(C12CommandDeps::new(bus)))
        .layer(Extension(c02_deps));

    let (st, disks_list, _) = send_json(
        &disk_router,
        Method::GET,
        "/api/v1/disks",
        "tok_a",
        &[],
        None,
    )
    .await?;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(disks_list["items"].as_array().unwrap().len(), 1);
    assert_eq!(disks_list["items"][0]["id"], disk.id.0.to_string());

    // Attach disk
    let (st, _, _) = send_json(
        &disk_router,
        Method::POST,
        &format!("/api/v1/disks/{}/attach", disk.id.0),
        "tok_a",
        &[],
        Some(json!({ "target_instance_id": fix.instance_a1_id.to_string() })),
    )
    .await?;
    assert_eq!(st, StatusCode::ACCEPTED);

    // Disk snapshot via SnapshotService
    let svc = SnapshotService::new(
        repo.clone(),
        Arc::clone(&sim) as Arc<dyn LightsailClient>,
        Arc::clone(&clock) as Arc<dyn Clock>,
    );
    let disk_snap = svc
        .create_disk_snapshot(
            &p_a,
            CreateDiskSnapshotInput {
                disk_id: DiskId(disk.id.0),
                snapshot_name: "disk-snap-a1".to_string(),
                retention_days: Some(14),
                tags: BTreeMap::new(),
            },
        )
        .await?;
    assert_eq!(disk_snap.snapshot.size_gb, Some(32));
    let del_disk_snap = svc
        .delete_disk_snapshot(&p_a, disk_snap.snapshot.id)
        .await?;
    assert_eq!(del_disk_snap.snapshot.state, "deleted");

    // Detach disk
    let (st, _, _) = send_json(
        &disk_router,
        Method::POST,
        &format!("/api/v1/disks/{}/detach", disk.id.0),
        "tok_a",
        &[],
        None,
    )
    .await?;
    assert_eq!(st, StatusCode::ACCEPTED);

    // Delete disk without X-Confirmation-Token -> 403 CONFIRMATION_REQUIRED
    let (st, err_conf, _) = send_json(
        &disk_router,
        Method::DELETE,
        &format!("/api/v1/disks/{}", disk.id.0),
        "tok_a",
        &[],
        None,
    )
    .await?;
    assert_eq!(st, StatusCode::FORBIDDEN);
    assert_eq!(err_conf["code"], "CONFIRMATION_REQUIRED");

    // Insert valid confirmation token + delete disk -> 202 Accepted
    let raw_tok = "d06-confirm-delete-disk-tok-123456";
    let target_scope_str = compute_target_scope_digest(&[ResourceGenerationRef {
        resource_type: ResourceKind::Backup,
        resource_id: disk.id.0.to_string(),
        generation: 1,
    }])?;
    let target_digest = digest_str_to_bytes(&target_scope_str)?;
    let params_str = canonical_request_digest(
        "delete_disk",
        Some(&disk.id.0.to_string()),
        &json!({ "disk_id": disk.id.0 }),
    )?;
    let params_digest = digest_str_to_bytes(&params_str)?;
    insert_confirmation_token(
        &admin_pool,
        fix.user_a_id,
        raw_tok,
        "delete_disk",
        &target_digest,
        &params_digest,
        Utc::now() + ChronoDuration::minutes(10),
    )
    .await?;

    let (st, _, _) = send_json(
        &disk_router,
        Method::DELETE,
        &format!("/api/v1/disks/{}", disk.id.0),
        "tok_a",
        &[
            (X_CONFIRMATION_TOKEN_HEADER.as_str(), raw_tok),
            ("Idempotency-Key", "d06-del-disk-1"),
        ],
        None,
    )
    .await?;
    assert_eq!(st, StatusCode::ACCEPTED);
    assert!(repo.find_disk_by_id(&p_a, disk.id).await?.is_none());

    // Idempotent retry after disk soft-delete must replay 202 without re-consuming confirmation token
    let (st_disk_rep, _, hdr_disk_rep) = send_json(
        &disk_router,
        Method::DELETE,
        &format!("/api/v1/disks/{}", disk.id.0),
        "tok_a",
        &[
            (X_CONFIRMATION_TOKEN_HEADER.as_str(), raw_tok),
            ("Idempotency-Key", "d06-del-disk-1"),
        ],
        None,
    )
    .await?;
    assert_eq!(st_disk_rep, StatusCode::ACCEPTED);
    assert_eq!(
        hdr_disk_rep
            .get(&X_IDEMPOTENCY_REPLAYED_HEADER)
            .and_then(|v| v.to_str().ok()),
        Some("true")
    );

    let (st_disk_404, _, _) = send_json(
        &disk_router,
        Method::DELETE,
        &format!("/api/v1/disks/{}", disk.id.0),
        "tok_a",
        &[
            (X_CONFIRMATION_TOKEN_HEADER.as_str(), raw_tok),
            ("Idempotency-Key", "d06-del-disk-2"),
        ],
        None,
    )
    .await?;
    assert_eq!(st_disk_404, StatusCode::NOT_FOUND);

    pg.cleanup().await;
    Ok(())
}

#[tokio::test]
async fn d06_restore_snapshot_persists_instance_with_owner_tags_and_reconciles_timeout(
) -> anyhow::Result<()> {
    let (pg, _admin_pool, pools, fix, clock, sim, _auth, base_router) = setup_sim_and_pg().await?;
    let d02_svc = Arc::new(D02HttpService::from_pools(
        &pools,
        Arc::clone(&sim) as Arc<dyn LightsailClient>,
        Arc::clone(&clock) as Arc<dyn Clock>,
    ));
    let router = base_router.layer(Extension(d02_svc));
    let bus =
        Arc::new(PgCommandBus::from_pools(&pools).with_clock(Arc::clone(&clock) as Arc<dyn Clock>));
    let repo = D06Repo::new(pools.app.clone()).with_system_pool(pools.system.clone());
    let p_a = make_session_principal(
        fix.user_a_id,
        "user_a_d06",
        Role::Member,
        Some(clock.now_utc()),
    );

    // Seed an available snapshot owned by user A
    let snap = repo
        .create_snapshot_record(
            DbContext::for_principal(&p_a),
            false,
            CreateSnapshotRecordInput {
                tenant_user_id: Some(fix.user_a_id),
                cloud_account_id: AccountId(fix.account_id),
                region: "us-east-1".to_string(),
                source_instance_id: Some(InstanceId(fix.instance_a1_id)),
                source_resource_generation: Some(1),
                cloud_name: "d06-persist-snap-1".to_string(),
                arn: Some(format!(
                    "arn:aws:lightsail:us-east-1:{}:InstanceSnapshot/d06-persist-snap-1",
                    fix.aws_account_id.0
                )),
                size_gb: Some(20),
                state: "available".to_string(),
                is_pre_destroy: false,
                retention_days: None,
                expires_at: None,
                created_at: clock.now_utc(),
            },
        )
        .await?;

    // 1. POST /api/v1/snapshots/{id}/restore + worker execution
    let (st, restore_body, _) = send_json(
        &router,
        Method::POST,
        &format!("/api/v1/snapshots/{}/restore", snap.id.0),
        "tok_a",
        &[("Idempotency-Key", "d06-persist-restore-1")],
        Some(json!({
            "name_prefix": "restored-persist",
            "bundle_id": "nano_3_0",
            "availability_zone": "us-east-1a",
            "ssh_key_id": fix.ssh_key_a_id.0.to_string(),
            "ip_address_type": "dualstack"
        })),
    )
    .await?;
    assert_eq!(st, StatusCode::ACCEPTED);
    let restore_job_id = cp_core::JobId(Uuid::parse_str(
        restore_body["job_id"].as_str().expect("restore job_id"),
    )?);

    let exec_out = execute_with_preflight(
        &bus,
        "d06-persist-worker-1",
        sim.as_ref(),
        SdkMutationPolicy::default(),
    )
    .await?
    .expect("restore job claimed");
    let restored_inst_id = match exec_out {
        PreflightExecutionOutcome::Succeeded { cloud_result, .. } => {
            let res = cloud_result.expect("cloud_result");
            Uuid::parse_str(
                res["instance_id"]
                    .as_str()
                    .expect("instance_id in cloud_result"),
            )?
        }
        other => anyhow::bail!("expected Succeeded, got {other:?}"),
    };

    // Verify PostgreSQL `instances` row directly
    {
        use sqlx::Row;
        let mut wtx = begin_worker_tx(&pools.system).await?;
        let row = sqlx::query(
            "SELECT tenant_user_id, ownership_status, lifecycle_state, cloud_account_id,
                    region, availability_zone, cloud_name, display_alias, arn, platform,
                    blueprint_id, bundle_id, ip_address_type, resource_generation, tags
             FROM instances
             WHERE id = $1",
        )
        .bind(restored_inst_id)
        .fetch_one(&mut *wtx)
        .await?;
        let qres_status: String = sqlx::query_scalar(
            "SELECT status FROM quota_reservations
             WHERE id = (SELECT (input_ref->>'quota_reservation_id')::uuid FROM jobs WHERE id = $1)",
        )
        .bind(restore_job_id.0)
        .fetch_one(&mut *wtx)
        .await?;
        wtx.commit().await?;

        assert_eq!(
            row.get::<Option<Uuid>, _>("tenant_user_id"),
            Some(fix.user_a_id.0)
        );
        assert_eq!(row.get::<String, _>("ownership_status"), "assigned");
        assert_eq!(row.get::<String, _>("lifecycle_state"), "active");
        assert_eq!(row.get::<Uuid, _>("cloud_account_id"), fix.account_id);
        assert_eq!(row.get::<String, _>("region"), "us-east-1");
        assert_eq!(row.get::<String, _>("availability_zone"), "us-east-1a");
        let cname: String = row.get("cloud_name");
        assert!(cname.starts_with("restored-persist-"));
        assert_eq!(row.get::<String, _>("display_alias"), "restored-persist");
        assert!(row.get::<Option<String>, _>("arn").is_some());
        assert_eq!(row.get::<String, _>("platform"), "linux");
        assert_eq!(row.get::<String, _>("blueprint_id"), "ubuntu_24_04");
        assert_eq!(row.get::<String, _>("bundle_id"), "nano_3_0");
        assert_eq!(row.get::<String, _>("ip_address_type"), "dualstack");
        assert_eq!(row.get::<i64, _>("resource_generation"), 1);

        let tags: Value = row.get("tags");
        assert_eq!(tags["ManagedBy"], "CloudPilot");
        assert_eq!(tags["OwnerID"], fix.user_a_id.0.to_string());
        assert_eq!(tags["ResourceID"], restored_inst_id.to_string());
        assert_eq!(qres_status, "committed");

        // Verify Lightsail SimAwsSuite instance has OwnerID + ManagedBy + ResourceID tags
        let sim_inst = sim
            .get_instance(
                &CloudCallContext {
                    account_id: AccountId(fix.account_id),
                    aws_account_id: AwsAccountId(fix.aws_account_id.0.clone()),
                    region: "us-east-1".to_string(),
                    credential_id: CredentialId(fix.credential_id),
                    credential_version: 1,
                    request_id: RequestId::new(),
                },
                &cname,
            )
            .await?
            .expect("restored instance in SimAwsSuite");
        assert_eq!(
            sim_inst.tags.get("ManagedBy").map(String::as_str),
            Some("CloudPilot")
        );
        assert_eq!(
            sim_inst.tags.get("OwnerID").map(String::as_str),
            Some(fix.user_a_id.0.to_string().as_str())
        );
        assert_eq!(
            sim_inst.tags.get("ResourceID").map(String::as_str),
            Some(restored_inst_id.to_string().as_str())
        );
    }

    // Verify GET /api/v1/instances returns the restored instance for user A (and not user B)
    let (st_list_a, list_a, _) = send_json(
        &router,
        Method::GET,
        "/api/v1/instances",
        "tok_a",
        &[],
        None,
    )
    .await?;
    assert_eq!(st_list_a, StatusCode::OK);
    let items_a = list_a["items"].as_array().expect("items array");
    assert!(
        items_a
            .iter()
            .any(|item| item["id"].as_str() == Some(&restored_inst_id.to_string())),
        "GET /api/v1/instances must return restored instance {restored_inst_id}, got {list_a}"
    );

    let (st_list_b, list_b, _) = send_json(
        &router,
        Method::GET,
        "/api/v1/instances",
        "tok_b",
        &[],
        None,
    )
    .await?;
    assert_eq!(st_list_b, StatusCode::OK);
    let items_b = list_b["items"].as_array().expect("items array");
    assert!(
        !items_b
            .iter()
            .any(|item| item["id"].as_str() == Some(&restored_inst_id.to_string())),
        "user B must not see user A restored instance"
    );

    // 2. TimeoutAfterCloudCommit on restore_snapshot -> reconcile_waiting_job_with_quota persists instance & commits quota
    sim.inject_fault("CreateInstances", SimFault::TimeoutAfterCloudCommit);
    let (st_t, restore_t_body, _) = send_json(
        &router,
        Method::POST,
        &format!("/api/v1/snapshots/{}/restore", snap.id.0),
        "tok_a",
        &[("Idempotency-Key", "d06-persist-restore-timeout")],
        Some(json!({
            "name_prefix": "restored-timeout",
            "bundle_id": "nano_3_0",
            "availability_zone": "us-east-1a",
            "ssh_key_id": fix.ssh_key_a_id.0.to_string(),
            "ip_address_type": "dualstack"
        })),
    )
    .await?;
    assert_eq!(st_t, StatusCode::ACCEPTED);
    let timeout_job_id = cp_core::JobId(Uuid::parse_str(
        restore_t_body["job_id"]
            .as_str()
            .expect("timeout restore job_id"),
    )?);

    let parked = execute_with_preflight(
        &bus,
        "d06-persist-worker-2",
        sim.as_ref(),
        SdkMutationPolicy::default(),
    )
    .await?
    .expect("timeout restore job claimed");
    assert!(matches!(
        parked,
        PreflightExecutionOutcome::ParkedWaitingVerification { .. }
    ));

    let rec_out = reconcile_waiting_job_with_quota(&bus, timeout_job_id, sim.as_ref()).await?;
    let reconciled_inst_id = match rec_out {
        ReconcileWithQuotaOutcome::ConfirmedSucceeded { cloud_result, .. } => Uuid::parse_str(
            cloud_result["instance_id"]
                .as_str()
                .expect("reconciled instance_id"),
        )?,
        other => anyhow::bail!("expected ConfirmedSucceeded, got {other:?}"),
    };

    let (st_list_a2, list_a2, _) = send_json(
        &router,
        Method::GET,
        "/api/v1/instances",
        "tok_a",
        &[],
        None,
    )
    .await?;
    assert_eq!(st_list_a2, StatusCode::OK);
    assert!(
        list_a2["items"]
            .as_array()
            .expect("items array")
            .iter()
            .any(|item| item["id"].as_str() == Some(&reconciled_inst_id.to_string())),
        "reconciled restored instance must be visible in GET /api/v1/instances"
    );

    pg.cleanup().await;
    Ok(())
}

#[tokio::test]
async fn d06_restore_snapshot_reclaims_c05_unassigned_row_atomically_and_rejects_cross_tenant(
) -> anyhow::Result<()> {
    use cp_core::{InstancePlatform, InstancePowerState};
    use cp_db::repos::d01::{D01Repo, PersistProvisionedInstanceInput};
    use sqlx::Row;

    let (pg, _admin_pool, pools, fix, clock, sim, _auth, base_router) = setup_sim_and_pg().await?;
    let d02_svc = Arc::new(D02HttpService::from_pools(
        &pools,
        Arc::clone(&sim) as Arc<dyn LightsailClient>,
        Arc::clone(&clock) as Arc<dyn Clock>,
    ));
    let router = base_router.layer(Extension(d02_svc));
    let bus =
        Arc::new(PgCommandBus::from_pools(&pools).with_clock(Arc::clone(&clock) as Arc<dyn Clock>));
    let repo = D06Repo::new(pools.app.clone()).with_system_pool(pools.system.clone());
    let p_a = make_session_principal(
        fix.user_a_id,
        "user_a_d06",
        Role::Member,
        Some(clock.now_utc()),
    );

    let snap = repo
        .create_snapshot_record(
            DbContext::for_principal(&p_a),
            false,
            CreateSnapshotRecordInput {
                tenant_user_id: Some(fix.user_a_id),
                cloud_account_id: AccountId(fix.account_id),
                region: "us-east-1".to_string(),
                source_instance_id: Some(InstanceId(fix.instance_a1_id)),
                source_resource_generation: Some(1),
                cloud_name: "d06-c05-race-snap".to_string(),
                arn: Some(format!(
                    "arn:aws:lightsail:us-east-1:{}:InstanceSnapshot/d06-c05-race-snap",
                    fix.aws_account_id.0
                )),
                size_gb: Some(20),
                state: "available".to_string(),
                is_pre_destroy: false,
                retention_days: None,
                expires_at: None,
                created_at: clock.now_utc(),
            },
        )
        .await?;

    // Enqueue restore_snapshot so we know the exact deterministic cloud_name before worker persists it.
    let (st, restore_body, _) = send_json(
        &router,
        Method::POST,
        &format!("/api/v1/snapshots/{}/restore", snap.id.0),
        "tok_a",
        &[("Idempotency-Key", "d06-c05-race-1")],
        Some(json!({
            "name_prefix": "race-restored",
            "bundle_id": "nano_3_0",
            "availability_zone": "us-east-1a",
            "ssh_key_id": fix.ssh_key_a_id.0.to_string(),
            "ip_address_type": "dualstack"
        })),
    )
    .await?;
    assert_eq!(st, StatusCode::ACCEPTED);
    let restore_job_id = cp_core::JobId(Uuid::parse_str(
        restore_body["job_id"].as_str().expect("restore job_id"),
    )?);

    let cname: String = {
        let mut wtx = begin_worker_tx(&pools.system).await?;
        let job_cname: String =
            sqlx::query_scalar("SELECT input_ref->>'cloud_name' FROM jobs WHERE id = $1")
                .bind(restore_job_id.0)
                .fetch_one(&mut *wtx)
                .await?;
        wtx.commit().await?;
        job_cname
    };

    // Simulate C05 scanner discovering the cloud instance BEFORE worker DB persistence runs:
    // inserts an unassigned row (`tenant_user_id = NULL`, `ownership_status = 'unassigned'`) with NO ownership history.
    let scanner_inst_id: Uuid = {
        let mut stx = cp_db::db::begin_scanner_tx(&pools.scanner).await?;
        let inserted_id: Uuid = sqlx::query_scalar(
            "INSERT INTO instances (
                cloud_account_id, tenant_user_id, aws_account_id, region,
                availability_zone, cloud_name, display_alias, arn,
                resource_generation, platform, blueprint_id, bundle_id,
                power_state, lifecycle_state, ownership_status, ip_address_type,
                destroy_protected, monitoring_excluded, tags, last_synced_at
             ) VALUES (
                $1, NULL, $2, 'us-east-1',
                'us-east-1a', $3, $3, NULL,
                1, 'linux', 'ubuntu_24_04', 'nano_3_0',
                'pending', 'active', 'unassigned', 'dualstack',
                true, false, '{}'::jsonb, $4
             )
             RETURNING id",
        )
        .bind(fix.account_id)
        .bind(&fix.aws_account_id.0)
        .bind(&cname)
        .bind(clock.now_utc())
        .fetch_one(&mut *stx)
        .await?;
        stx.commit().await?;
        inserted_id
    };

    // Run worker execution: must NOT hit 23505 uq_instances_active_cloud_name; must reclaim the row atomically!
    let exec_out = execute_with_preflight(
        &bus,
        "d06-race-worker",
        sim.as_ref(),
        SdkMutationPolicy::default(),
    )
    .await?
    .expect("restore job claimed");
    let persisted_inst_id = match exec_out {
        PreflightExecutionOutcome::Succeeded { cloud_result, .. } => Uuid::parse_str(
            cloud_result.expect("cloud_result")["instance_id"]
                .as_str()
                .expect("instance_id"),
        )?,
        other => anyhow::bail!("expected Succeeded, got {other:?}"),
    };
    assert_eq!(
        persisted_inst_id, scanner_inst_id,
        "worker must reclaim the existing C05-discovered instance row atomically"
    );

    {
        let mut wtx = begin_worker_tx(&pools.system).await?;
        let row = sqlx::query(
            "SELECT tenant_user_id, ownership_status, lifecycle_state, display_alias, tags
             FROM instances
             WHERE id = $1",
        )
        .bind(scanner_inst_id)
        .fetch_one(&mut *wtx)
        .await?;
        let hist_count: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM instance_ownership_history
             WHERE instance_id = $1 AND to_user_id = $2 AND transition_type = 'created'",
        )
        .bind(scanner_inst_id)
        .bind(fix.user_a_id.0)
        .fetch_one(&mut *wtx)
        .await?;
        wtx.commit().await?;

        assert_eq!(
            row.get::<Option<Uuid>, _>("tenant_user_id"),
            Some(fix.user_a_id.0)
        );
        assert_eq!(row.get::<String, _>("ownership_status"), "assigned");
        assert_eq!(row.get::<String, _>("lifecycle_state"), "active");
        assert_eq!(row.get::<String, _>("display_alias"), "race-restored");
        let tags: Value = row.get("tags");
        assert_eq!(tags["ManagedBy"], "CloudPilot");
        assert_eq!(tags["OwnerID"], fix.user_a_id.0.to_string());
        assert_eq!(tags["ResourceID"], scanner_inst_id.to_string());
        assert_eq!(
            hist_count, 1,
            "reclaiming C05 unassigned row must record 1 instance_ownership_history row"
        );
    }

    // Verify GET /api/v1/instances returns the reclaimed instance for user A
    let (st_list, list_body, _) = send_json(
        &router,
        Method::GET,
        "/api/v1/instances",
        "tok_a",
        &[],
        None,
    )
    .await?;
    assert_eq!(st_list, StatusCode::OK);
    assert!(list_body["items"]
        .as_array()
        .expect("items")
        .iter()
        .any(|item| item["id"].as_str() == Some(&scanner_inst_id.to_string())));

    // Verify idempotent replay for same owner succeeds without duplicating ownership history,
    // and cross-tenant upsert for user_b fails with ResourceConflict without overwriting user_a.
    let d01_repo = D01Repo::new(pools.app.clone()).with_system_pool(pools.system.clone());
    let replay_id = d01_repo
        .persist_provisioned_instance(
            DbContext::worker_scope(),
            PersistProvisionedInstanceInput {
                actor_user_id: fix.user_a_id,
                tenant_user_id: fix.user_a_id,
                cloud_account_id: AccountId(fix.account_id),
                aws_account_id: fix.aws_account_id.clone(),
                region: "us-east-1".to_string(),
                availability_zone: "us-east-1a".to_string(),
                cloud_name: cname.clone(),
                display_alias: "race-restored".to_string(),
                arn: None,
                cloud_created_at: None,
                platform: InstancePlatform::Linux,
                blueprint_id: "ubuntu_24_04".to_string(),
                bundle_id: "nano_3_0".to_string(),
                equivalence_group_key: None,
                power_state: InstancePowerState::Running,
                ip_address_type: IpAddressType::Dualstack,
                public_ipv4: None,
                private_ipv4: None,
                ipv6_addresses: Vec::new(),
                is_static_ip: false,
                static_ip_name: None,
                destroy_protected: true,
                tags: BTreeMap::new(),
                job_id: Some(restore_job_id),
                restored_from_snapshot_id: Some(snap.id),
                ownership_reason: "restored from snapshot".to_string(),
            },
            clock.now_utc(),
        )
        .await?;
    assert_eq!(replay_id.0, scanner_inst_id);

    let cross_err = d01_repo
        .persist_provisioned_instance(
            DbContext::worker_scope(),
            PersistProvisionedInstanceInput {
                actor_user_id: fix.user_b_id,
                tenant_user_id: fix.user_b_id,
                cloud_account_id: AccountId(fix.account_id),
                aws_account_id: fix.aws_account_id.clone(),
                region: "us-east-1".to_string(),
                availability_zone: "us-east-1a".to_string(),
                cloud_name: cname.clone(),
                display_alias: "hijack".to_string(),
                arn: None,
                cloud_created_at: None,
                platform: InstancePlatform::Linux,
                blueprint_id: "ubuntu_24_04".to_string(),
                bundle_id: "nano_3_0".to_string(),
                equivalence_group_key: None,
                power_state: InstancePowerState::Running,
                ip_address_type: IpAddressType::Dualstack,
                public_ipv4: None,
                private_ipv4: None,
                ipv6_addresses: Vec::new(),
                is_static_ip: false,
                static_ip_name: None,
                destroy_protected: true,
                tags: BTreeMap::new(),
                job_id: None,
                restored_from_snapshot_id: None,
                ownership_reason: "hijack".to_string(),
            },
            clock.now_utc(),
        )
        .await
        .expect_err("cross-tenant overwrite must be rejected");
    assert_eq!(cross_err.code, ErrorCode::ResourceConflict);

    {
        let mut wtx = begin_worker_tx(&pools.system).await?;
        let hist_count: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM instance_ownership_history WHERE instance_id = $1",
        )
        .bind(scanner_inst_id)
        .fetch_one(&mut *wtx)
        .await?;
        let current_owner: Option<Uuid> =
            sqlx::query_scalar("SELECT tenant_user_id FROM instances WHERE id = $1")
                .bind(scanner_inst_id)
                .fetch_one(&mut *wtx)
                .await?;
        wtx.commit().await?;
        assert_eq!(
            hist_count, 1,
            "idempotent replay must not duplicate history"
        );
        assert_eq!(current_owner, Some(fix.user_a_id.0));
    }

    pg.cleanup().await;
    Ok(())
}
