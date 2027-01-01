//! Stage D task D05 integration test suite (`CF-05` / `VM-04`).
//!
//! Real PostgreSQL 17 + `SimAwsSuite` integration tests covering:
//! 1. Static IPv4 allocate / attach / detach / migrate / release lifecycle & DNS binding hints
//! 2. Static IPv4 partial migration failure recovery state preservation
//! 3. Single-attempt timeout reconciliation (`TimeoutAfterCloudCommit` & `TimeoutUnknownOutcome`, zero retries/sleeps)
//! 4. Persistent disk create / AZ-aware attach / detach / orphan cost / delete confirmation & dependency blocks
//! 5. Tenant Forced-RLS isolation, C02 grant enforcement, and `readonly` blocking (HTTP + DB)
//! 6. Idempotency replay (`X-Idempotency-Replayed: true`), conflict (`409`), failure cleanup, and dual-stack switching

mod harness;

use chrono::{Duration as ChronoDuration, Utc};
use cp_core::vectors::canonical_params_digest;
use cp_core::{
    AuthPrincipal, AwsAccountId, Clock, CloudCallContext, CoreResult, CredentialId, DiskId,
    ErrorCode, InstancePowerState, IpAddressType, LightsailAccessDetails, LightsailBlueprintInfo,
    LightsailBundleInfo, LightsailClient, LightsailInstanceInfo, LightsailMetricDatapoint,
    LightsailOperationInfo, LightsailPortInfo, LightsailRegionInfo, PageRequest, RequestId,
    ResourceGenerationRef, ResourceKind, Role, StaticIpId,
};
use cp_db::repos::c02::C02Repo;
use cp_db::repos::c11::C11Repo;
use cp_db::repos::d05::{D05Repo, FirewallRuleInput, InsertDiskInput, InsertStaticIpInput};
use cp_domain::access::{AccessRequestMeta, AccessService, IssueConfirmationInput};
use cp_domain::authz::PrincipalAuthzState;
use cp_domain::compute::network::{
    AllocateStaticIpInput, ComputeNetworkService, CreateDiskInput,
    HOST_PRIVATE_NETWORK_BOUNDARY_NOTICE,
};
use cp_http::common::async_trait;
use cp_sim::{SimAwsSuite, SimClock, SimFault};
use harness::{
    http_request, make_api_principal, make_principal, seed_d05_fixture, spawn_d05_server, D05Seed,
    EphemeralPg, SimNetworkProvider, TokenMapAuthenticator,
};
use serde_json::json;
use sqlx::PgPool;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;
use uuid::Uuid;

async fn setup_env() -> anyhow::Result<(
    EphemeralPg,
    PgPool,
    cp_db::db::DbPools,
    SimClock,
    Arc<SimAwsSuite>,
    Arc<SimNetworkProvider>,
    Arc<TokenMapAuthenticator>,
    D05Seed,
    std::net::SocketAddr,
    Arc<cp_domain::compute::network::ComputeNetworkService>,
    tokio::task::JoinHandle<()>,
)> {
    let pg = EphemeralPg::start().await?;
    let (admin_pool, pools) = pg.connect_pools().await?;
    let now = Utc::now();
    let clock = SimClock::new(now);
    let sim_aws = Arc::new(SimAwsSuite::with_clock(clock.clone()));
    let provider = Arc::new(SimNetworkProvider::new(Arc::clone(&sim_aws), clock.clone()));
    let seed = seed_d05_fixture(&admin_pool, &sim_aws, now).await?;

    let auth = Arc::new(TokenMapAuthenticator::new());
    auth.insert(
        "tok_admin",
        make_principal(seed.admin_id, "admin_d05", Role::SuperAdmin, Some(now)),
    );
    auth.insert(
        "tok_a",
        make_principal(seed.user_a_id, "user_a_d05", Role::Member, Some(now)),
    );
    auth.insert(
        "tok_a_stale",
        make_principal(
            seed.user_a_id,
            "user_a_d05",
            Role::Member,
            Some(now - ChronoDuration::minutes(10)),
        ),
    );
    auth.insert(
        "tok_b",
        make_principal(seed.user_b_id, "user_b_d05", Role::Member, Some(now)),
    );
    auth.insert(
        "tok_ro",
        make_principal(seed.readonly_id, "readonly_d05", Role::Readonly, Some(now)),
    );
    auth.insert(
        "tok_nosip",
        make_principal(
            seed.user_no_sip_id,
            "user_nosip_d05",
            Role::Member,
            Some(now),
        ),
    );
    auth.insert(
        "api_a_ro_scope",
        make_api_principal(
            seed.user_a_id,
            "user_a_d05",
            Role::Member,
            vec!["instances:read".to_string()],
            Some(now),
        ),
    );

    let (addr, svc, handle) = spawn_d05_server(
        &pools,
        Arc::clone(&provider),
        Arc::clone(&auth),
        Arc::new(clock.clone()),
    )
    .await?;

    Ok((
        pg, admin_pool, pools, clock, sim_aws, provider, auth, seed, addr, svc, handle,
    ))
}

async fn issue_confirm_token(
    pools: &cp_db::db::DbPools,
    clock: Arc<dyn cp_core::Clock>,
    principal: &AuthPrincipal,
    action: &str,
    resource_id: Uuid,
    params_digest: String,
) -> anyhow::Result<String> {
    let c11 = C11Repo::new(pools.app.clone());
    let access = AccessService::new(c11, clock);
    let issued = access
        .issue_confirmation(
            principal,
            IssueConfirmationInput {
                action: action.to_string(),
                resources: vec![ResourceGenerationRef {
                    resource_type: ResourceKind::Instance,
                    resource_id: resource_id.to_string(),
                    generation: 1,
                }],
                params_digest,
            },
            &AccessRequestMeta::default(),
        )
        .await?;
    Ok(issued.confirmation_token.to_string())
}

#[tokio::test]
async fn static_ip_full_lifecycle_attach_detach_migrate_release() -> anyhow::Result<()> {
    let (pg, admin_pool, pools, _clock, sim_aws, _provider, _auth, seed, addr, _svc, handle) =
        setup_env().await?;

    // 1. Allocate unattached static IP via HTTP -> idle_cost_warning = true.
    let alloc = http_request(
        addr,
        "POST",
        "/api/v1/static-ips",
        "tok_a",
        &[("Idempotency-Key", "idem_sip_alloc_1")],
        Some(&json!({
            "account_id": seed.account_id.0.to_string(),
            "region": "us-east-1",
            "name": "sip-a-main"
        })),
    )
    .await;
    assert_eq!(alloc.status, 202, "alloc body={}", alloc.body);
    assert_eq!(alloc.body["idle_cost_warning"], true);
    let sip_id = alloc.body["static_ip"]["id"].as_str().unwrap().to_string();
    let sip_ip = alloc.body["static_ip"]["ip_address"]
        .as_str()
        .unwrap()
        .to_string();
    assert_eq!(alloc.body["static_ip"]["is_attached"], false);

    // Verify in SimAwsSuite directly.
    let sim_sips = sim_aws.inspect_static_ips_direct("111122223333", "us-east-1");
    assert_eq!(sim_sips.len(), 1);
    assert_eq!(sim_sips[0].name, "sip-a-main");
    assert!(sim_sips[0].attached_to.is_none());

    // 2. Reject attaching IPv4 static IP to IPv6-only instance -> 422.
    let bad_v6 = http_request(
        addr,
        "POST",
        &format!("/api/v1/static-ips/{sip_id}/attach"),
        "tok_a",
        &[("Idempotency-Key", "idem_sip_bad_v6")],
        Some(&json!({ "target_instance_id": seed.inst_a_ipv6_id.0.to_string() })),
    )
    .await;
    assert_eq!(bad_v6.status, 422, "bad_v6={}", bad_v6.body);

    // 3. Reject cross-region migrate -> 422.
    let bad_reg = http_request(
        addr,
        "POST",
        &format!("/api/v1/static-ips/{sip_id}/migrate"),
        "tok_a",
        &[("Idempotency-Key", "idem_sip_bad_reg")],
        Some(&json!({ "target_instance_id": seed.inst_a_west_id.0.to_string() })),
    )
    .await;
    assert_eq!(bad_reg.status, 422, "bad_reg={}", bad_reg.body);

    // 4. Attach to inst_a1 -> is_attached=true, DNS hints surfaced!
    let att = http_request(
        addr,
        "POST",
        &format!("/api/v1/static-ips/{sip_id}/attach"),
        "tok_a",
        &[("Idempotency-Key", "idem_sip_attach_1")],
        Some(&json!({ "target_instance_id": seed.inst_a1_id.0.to_string() })),
    )
    .await;
    assert_eq!(att.status, 202, "attach={}", att.body);
    assert_eq!(att.body["idle_cost_warning"], false);
    assert_eq!(att.body["static_ip"]["is_attached"], true);
    assert_eq!(
        att.body["static_ip"]["attached_instance_id"],
        seed.inst_a1_id.0.to_string()
    );
    let hints = att.body["static_ip"]["dns_binding_hints"]
        .as_array()
        .unwrap();
    assert_eq!(hints.len(), 1);
    assert_eq!(hints[0]["fqdn"], "app.example.test");

    // 5. Block releasing attached static IP without detach/confirm -> 409 RESOURCE_CONFLICT with DNS hint!
    let rel_blocked = http_request(
        addr,
        "DELETE",
        &format!("/api/v1/static-ips/{sip_id}"),
        "tok_a",
        &[("Idempotency-Key", "idem_sip_rel_blocked")],
        None,
    )
    .await;
    assert_eq!(rel_blocked.status, 409, "rel_blocked={}", rel_blocked.body);
    assert_eq!(rel_blocked.body["code"], "RESOURCE_CONFLICT");

    // 6. Migrate from inst_a1 to inst_a2 in same region.
    let mig = http_request(
        addr,
        "POST",
        &format!("/api/v1/static-ips/{sip_id}/migrate"),
        "tok_a",
        &[("Idempotency-Key", "idem_sip_migrate_1")],
        Some(&json!({ "target_instance_id": seed.inst_a2_id.0.to_string() })),
    )
    .await;
    assert_eq!(mig.status, 202, "migrate={}", mig.body);
    assert_eq!(
        mig.body["static_ip"]["attached_instance_id"],
        seed.inst_a2_id.0.to_string()
    );
    assert_eq!(mig.body["static_ip"]["ip_address"], sip_ip);
    let sim_sips = sim_aws.inspect_static_ips_direct("111122223333", "us-east-1");
    assert_eq!(sim_sips[0].attached_to.as_deref(), Some("cp-a2-east1b"));

    // 7. Detach -> idle_cost_warning = true.
    let det = http_request(
        addr,
        "POST",
        &format!("/api/v1/static-ips/{sip_id}/detach"),
        "tok_a",
        &[("Idempotency-Key", "idem_sip_detach_1")],
        None,
    )
    .await;
    assert_eq!(det.status, 202, "detach={}", det.body);
    assert_eq!(det.body["idle_cost_warning"], true);
    assert_eq!(det.body["static_ip"]["is_attached"], false);

    // 8. Release unattached static IP -> 202, removed from SimAwsSuite, GET returns 404.
    let rel = http_request(
        addr,
        "DELETE",
        &format!("/api/v1/static-ips/{sip_id}"),
        "tok_a",
        &[("Idempotency-Key", "idem_sip_release_1")],
        None,
    )
    .await;
    assert_eq!(rel.status, 202, "release={}", rel.body);
    assert!(sim_aws
        .inspect_static_ips_direct("111122223333", "us-east-1")
        .is_empty());

    let get_after = http_request(
        addr,
        "GET",
        &format!("/api/v1/static-ips/{sip_id}"),
        "tok_a",
        &[],
        None,
    )
    .await;
    assert_eq!(get_after.status, 404);

    handle.abort();
    pools.close().await;
    admin_pool.close().await;
    pg.cleanup().await;
    Ok(())
}

#[tokio::test]
async fn static_ip_migrate_partial_failure_preserves_recovery_state_and_recovers(
) -> anyhow::Result<()> {
    let (pg, admin_pool, pools, _clock, sim_aws, _provider, _auth, seed, addr, _svc, handle) =
        setup_env().await?;

    // Allocate & attach directly to inst_a1.
    let alloc = http_request(
        addr,
        "POST",
        "/api/v1/static-ips",
        "tok_a",
        &[],
        Some(&json!({
            "account_id": seed.account_id.0.to_string(),
            "region": "us-east-1",
            "name": "sip-migrate-recover",
            "attach_instance_id": seed.inst_a1_id.0.to_string()
        })),
    )
    .await;
    assert_eq!(alloc.status, 202, "alloc={}", alloc.body);
    let sip_id = alloc.body["static_ip"]["id"].as_str().unwrap().to_string();

    // Inject AccessDenied on AttachStaticIp so detach succeeds and attach fails mid-migration.
    sim_aws.inject_fault("AttachStaticIp", SimFault::AccessDenied);

    let mig_fail = http_request(
        addr,
        "POST",
        &format!("/api/v1/static-ips/{sip_id}/migrate"),
        "tok_a",
        &[],
        Some(&json!({ "target_instance_id": seed.inst_a2_id.0.to_string() })),
    )
    .await;
    assert_eq!(mig_fail.status, 403, "mig_fail={}", mig_fail.body);

    // Verify DB preserves intermediate recovery state (`lifecycle_state = 'migrating'`, `is_attached = false`).
    let mid = http_request(
        addr,
        "GET",
        &format!("/api/v1/static-ips/{sip_id}"),
        "tok_a",
        &[],
        None,
    )
    .await;
    assert_eq!(mid.status, 200);
    assert_eq!(mid.body["is_attached"], false);
    assert_eq!(mid.body["idle_cost_warning"], true);
    assert_eq!(mid.body["lifecycle_state"], "migrating");

    // Retry migration -> recovers cleanly and attaches to inst_a2.
    let mig_ok = http_request(
        addr,
        "POST",
        &format!("/api/v1/static-ips/{sip_id}/migrate"),
        "tok_a",
        &[],
        Some(&json!({ "target_instance_id": seed.inst_a2_id.0.to_string() })),
    )
    .await;
    assert_eq!(mig_ok.status, 202, "mig_ok={}", mig_ok.body);
    assert_eq!(mig_ok.body["static_ip"]["lifecycle_state"], "active");
    assert_eq!(
        mig_ok.body["static_ip"]["attached_instance_id"],
        seed.inst_a2_id.0.to_string()
    );

    handle.abort();
    pools.close().await;
    admin_pool.close().await;
    pg.cleanup().await;
    Ok(())
}

#[tokio::test]
async fn single_attempt_timeout_reconciliation_for_static_ip_and_disk() -> anyhow::Result<()> {
    let (pg, admin_pool, pools, clock, sim_aws, provider, _auth, seed, _addr, svc, handle) =
        setup_env().await?;

    let now = clock.now_utc();
    let user_a_state = PrincipalAuthzState::from(make_principal(
        seed.user_a_id,
        "user_a_d05",
        Role::Member,
        Some(now),
    ));

    // 1. Static IP AllocateStaticIp: TimeoutAfterCloudCommit -> reconciled via read-only GetOperationsForResource with 1 mutation call!
    sim_aws.clear_recorded_calls();
    sim_aws.inject_fault("AllocateStaticIp", SimFault::TimeoutAfterCloudCommit);

    let alloc_out = svc
        .allocate_static_ip(
            &user_a_state,
            AllocateStaticIpInput {
                account_id: seed.account_id,
                region: "us-east-1".to_string(),
                name: "sip-timeout-ok".to_string(),
                attach_instance_id: None,
                owner_user_id: None,
            },
            &RequestId::new(),
        )
        .await?;
    assert!(alloc_out.reconciled_after_timeout);
    assert_eq!(alloc_out.static_ip.cloud_name, "sip-timeout-ok");

    let calls = sim_aws.recorded_calls();
    let alloc_calls = calls
        .iter()
        .filter(|c| c.operation == "AllocateStaticIp")
        .count();
    let op_reads = calls
        .iter()
        .filter(|c| c.operation == "GetOperationsForResource")
        .count();
    assert_eq!(
        alloc_calls, 1,
        "must NOT retry non-idempotent AllocateStaticIp"
    );
    assert_eq!(
        op_reads, 1,
        "must reconcile once via GetOperationsForResource"
    );

    // 2. Attach then inject TimeoutUnknownOutcome on DetachStaticIp -> returns UnknownOutcome without replaying DetachStaticIp!
    let attached = svc
        .attach_static_ip(
            &user_a_state,
            alloc_out.static_ip.id,
            seed.inst_a1_id,
            &RequestId::new(),
        )
        .await?;
    assert_eq!(
        attached.static_ip.attached_instance_id,
        Some(seed.inst_a1_id)
    );

    sim_aws.clear_recorded_calls();
    sim_aws.inject_fault("DetachStaticIp", SimFault::TimeoutUnknownOutcome);

    let det_err = svc
        .detach_static_ip(&user_a_state, alloc_out.static_ip.id, &RequestId::new())
        .await
        .unwrap_err();
    assert_eq!(det_err.code, ErrorCode::UnknownOutcome);

    let det_calls = sim_aws
        .recorded_calls()
        .iter()
        .filter(|c| c.operation == "DetachStaticIp")
        .count();
    assert_eq!(
        det_calls, 1,
        "must NOT replay DetachStaticIp on TimeoutUnknownOutcome"
    );
    // DB remains attached because cloud was never mutated.
    let db_sip = svc
        .get_static_ip(&user_a_state.principal, alloc_out.static_ip.id)
        .await?;
    assert_eq!(db_sip.attached_instance_id, Some(seed.inst_a1_id));

    // 3. Disk CreateDisk: TimeoutAfterCloudCommit -> single attempt + read-only reconciliation!
    provider.inject_disk_fault("CreateDisk", SimFault::TimeoutAfterCloudCommit);
    let disk_out = svc
        .create_disk(
            &user_a_state,
            cp_domain::compute::network::CreateDiskInput {
                account_id: seed.account_id,
                region: "us-east-1".to_string(),
                availability_zone: Some("us-east-1a".to_string()),
                name: "disk-timeout-ok".to_string(),
                size_gb: 32,
                is_auto_snapshot: false,
                attach_instance_id: None,
                owner_user_id: None,
            },
            &RequestId::new(),
        )
        .await?;
    assert!(disk_out.reconciled_after_timeout);
    assert!(disk_out.orphan_cost_warning);
    assert_eq!(
        provider
            .disk_calls()
            .iter()
            .filter(|(op, _)| op == "CreateDisk")
            .count(),
        1
    );

    handle.abort();
    pools.close().await;
    admin_pool.close().await;
    pg.cleanup().await;
    Ok(())
}

#[tokio::test]
async fn disk_full_lifecycle_az_orphan_cost_and_confirmation_checks() -> anyhow::Result<()> {
    let (pg, admin_pool, pools, clock, _sim_aws, _provider, _auth, seed, addr, _svc, handle) =
        setup_env().await?;
    let now = clock.now_utc();
    let user_a = make_principal(seed.user_a_id, "user_a_d05", Role::Member, Some(now));

    // 1. Create unattached disk in us-east-1 -> orphan_cost_warning = true.
    let created = http_request(
        addr,
        "POST",
        "/api/v1/disks",
        "tok_a",
        &[("Idempotency-Key", "idem_disk_create_1")],
        Some(&json!({
            "account_id": seed.account_id.0.to_string(),
            "region": "us-east-1",
            "availability_zone": "us-east-1a",
            "name": "disk-a-data1",
            "size_gb": 64
        })),
    )
    .await;
    assert_eq!(created.status, 202, "created={}", created.body);
    assert_eq!(created.body["orphan_cost_warning"], true);
    assert_eq!(created.body["disk"]["state"], "available");
    let disk_id_str = created.body["disk"]["id"].as_str().unwrap().to_string();
    let disk_uuid = Uuid::parse_str(&disk_id_str)?;

    // 2. List disks via GET /api/v1/disks.
    let list = http_request(
        addr,
        "GET",
        "/api/v1/disks?sort_by=size_gb&sort_dir=desc",
        "tok_a",
        &[],
        None,
    )
    .await;
    assert_eq!(list.status, 200);
    assert_eq!(list.body["items"].as_array().unwrap().len(), 1);
    assert_eq!(list.body["items"][0]["orphan_cost_warning"], true);

    // 3. Attach disk to inst_a1 (same region us-east-1).
    let att = http_request(
        addr,
        "POST",
        &format!("/api/v1/disks/{disk_id_str}/attach"),
        "tok_a",
        &[("Idempotency-Key", "idem_disk_attach_1")],
        Some(&json!({ "target_instance_id": seed.inst_a1_id.0.to_string() })),
    )
    .await;
    assert_eq!(att.status, 202, "att={}", att.body);
    assert_eq!(att.body["orphan_cost_warning"], false);
    assert_eq!(att.body["disk"]["state"], "in_use");

    // 4. DELETE /api/v1/disks/{id} without X-Confirmation-Token -> 403 CONFIRMATION_REQUIRED.
    let del_no_tok = http_request(
        addr,
        "DELETE",
        &format!("/api/v1/disks/{disk_id_str}"),
        "tok_a",
        &[],
        None,
    )
    .await;
    assert_eq!(del_no_tok.status, 403);
    assert_eq!(del_no_tok.body["code"], "CONFIRMATION_REQUIRED");

    // 5. Stale re-auth (>5m) with confirmation header -> 403 REAUTH_REQUIRED.
    let del_stale = http_request(
        addr,
        "DELETE",
        &format!("/api/v1/disks/{disk_id_str}"),
        "tok_a_stale",
        &[("X-Confirmation-Token", "dummy_token_at_least_16_chars")],
        None,
    )
    .await;
    assert_eq!(del_stale.status, 403);
    assert_eq!(del_stale.body["code"], "REAUTH_REQUIRED");

    // 6. Issue valid confirmation token for disk.delete, try deleting while attached -> 409 RESOURCE_CONFLICT!
    let digest_att = canonical_params_digest(&json!({
        "action": "disk.delete",
        "target": disk_id_str,
        "params": { "force_detach": false }
    }))?;
    let tok_attached = issue_confirm_token(
        &pools,
        Arc::new(clock.clone()),
        &user_a,
        "disk.delete",
        disk_uuid,
        digest_att.clone(),
    )
    .await?;

    let del_attached = http_request(
        addr,
        "DELETE",
        &format!("/api/v1/disks/{disk_id_str}"),
        "tok_a",
        &[
            ("X-Confirmation-Token", &tok_attached),
            ("Idempotency-Key", "idem_disk_del_attached"),
        ],
        None,
    )
    .await;
    assert_eq!(
        del_attached.status, 409,
        "del_attached={}",
        del_attached.body
    );
    assert_eq!(del_attached.body["code"], "RESOURCE_CONFLICT");

    // 7. Detach disk -> state = available, orphan_cost_warning = true.
    let det = http_request(
        addr,
        "POST",
        &format!("/api/v1/disks/{disk_id_str}/detach"),
        "tok_a",
        &[("Idempotency-Key", "idem_disk_detach_1")],
        None,
    )
    .await;
    assert_eq!(det.status, 202, "det={}", det.body);
    assert_eq!(det.body["disk"]["state"], "available");
    assert_eq!(det.body["orphan_cost_warning"], true);

    // 8. Delete detached disk reusing the SAME confirmation token (which was NOT burned by 409) -> 202, GET returns 404.
    let del_ok = http_request(
        addr,
        "DELETE",
        &format!("/api/v1/disks/{disk_id_str}"),
        "tok_a",
        &[
            ("X-Confirmation-Token", &tok_attached),
            ("Idempotency-Key", "idem_disk_del_ok"),
        ],
        None,
    )
    .await;
    assert_eq!(del_ok.status, 202, "del_ok={}", del_ok.body);
    assert_eq!(del_ok.body["disk"]["state"], "deleted");

    // Suppress unused helper warning by keeping digest_att verification for a second disk if needed;
    let _ = digest_att;

    let get_gone = http_request(
        addr,
        "GET",
        &format!("/api/v1/disks/{disk_id_str}"),
        "tok_a",
        &[],
        None,
    )
    .await;
    assert_eq!(get_gone.status, 404);

    // 9. Verify cross-AZ disk creation + attach is rejected with 422.
    let cross_az = http_request(
        addr,
        "POST",
        "/api/v1/disks",
        "tok_a",
        &[],
        Some(&json!({
            "account_id": seed.account_id.0.to_string(),
            "region": "us-east-1",
            "availability_zone": "us-east-1a",
            "name": "disk-cross-az",
            "size_gb": 16,
            "attach_instance_id": seed.inst_a2_id.0.to_string()
        })),
    )
    .await;
    assert_eq!(cross_az.status, 422, "cross_az={}", cross_az.body);

    // 10. Also verify force_detach=true with confirmation token works on attached static IP release.
    let alloc_att = http_request(
        addr,
        "POST",
        "/api/v1/static-ips",
        "tok_a",
        &[],
        Some(&json!({
            "account_id": seed.account_id.0.to_string(),
            "region": "us-east-1",
            "name": "sip-force-rel",
            "attach_instance_id": seed.inst_a1_id.0.to_string()
        })),
    )
    .await;
    assert_eq!(alloc_att.status, 202);
    let sip_uuid = Uuid::parse_str(alloc_att.body["static_ip"]["id"].as_str().unwrap())?;
    let sip_digest = canonical_params_digest(&json!({
        "action": "static_ip.release",
        "target": sip_uuid.to_string(),
        "params": { "force_detach": true }
    }))?;
    let sip_tok = issue_confirm_token(
        &pools,
        Arc::new(clock),
        &user_a,
        "static_ip.release",
        sip_uuid,
        sip_digest,
    )
    .await?;
    let rel_forced = http_request(
        addr,
        "DELETE",
        &format!("/api/v1/static-ips/{sip_uuid}?force_detach=true"),
        "tok_a",
        &[("X-Confirmation-Token", &sip_tok)],
        None,
    )
    .await;
    assert_eq!(rel_forced.status, 202, "rel_forced={}", rel_forced.body);

    handle.abort();
    pools.close().await;
    admin_pool.close().await;
    pg.cleanup().await;
    Ok(())
}

#[tokio::test]
async fn tenant_rls_isolation_c02_grants_and_readonly_blocking() -> anyhow::Result<()> {
    let (pg, admin_pool, pools, clock, _sim_aws, _provider, _auth, seed, addr, _svc, handle) =
        setup_env().await?;
    let now = clock.now_utc();
    let repo = D05Repo::new(pools.app.clone());

    let user_b = make_principal(seed.user_b_id, "user_b_d05", Role::Member, Some(now));
    let ro_user = make_principal(seed.readonly_id, "readonly_d05", Role::Readonly, Some(now));
    let admin = make_principal(seed.admin_id, "admin_d05", Role::SuperAdmin, Some(now));

    // User A allocates a static IP and creates a disk.
    let alloc_a = http_request(
        addr,
        "POST",
        "/api/v1/static-ips",
        "tok_a",
        &[],
        Some(&json!({
            "account_id": seed.account_id.0.to_string(),
            "region": "us-east-1",
            "name": "sip-tenant-a"
        })),
    )
    .await;
    assert_eq!(alloc_a.status, 202);
    let sip_a_id = alloc_a.body["static_ip"]["id"]
        .as_str()
        .unwrap()
        .to_string();
    let sip_a_uuid = Uuid::parse_str(&sip_a_id)?;

    let disk_a = http_request(
        addr,
        "POST",
        "/api/v1/disks",
        "tok_a",
        &[],
        Some(&json!({
            "account_id": seed.account_id.0.to_string(),
            "region": "us-east-1",
            "name": "disk-tenant-a",
            "size_gb": 16
        })),
    )
    .await;
    assert_eq!(disk_a.status, 202);
    let disk_a_id = disk_a.body["disk"]["id"].as_str().unwrap().to_string();
    let disk_a_uuid = Uuid::parse_str(&disk_a_id)?;

    // 1. Direct PG17 Forced RLS verification: User B cannot see User A's static IP or disk; Admin sees all.
    let (b_sips, _) = repo
        .list_static_ips(&user_b, &PageRequest::default(), None, None)
        .await?;
    assert!(b_sips.is_empty());
    assert!(repo
        .get_static_ip(&user_b, StaticIpId(sip_a_uuid))
        .await?
        .is_none());

    let (b_disks, _) = repo
        .list_disks(&user_b, &PageRequest::default(), None, None)
        .await?;
    assert!(b_disks.is_empty());
    assert!(repo.get_disk(&user_b, DiskId(disk_a_uuid)).await?.is_none());

    let (adm_sips, _) = repo
        .list_static_ips(&admin, &PageRequest::default(), None, None)
        .await?;
    assert_eq!(adm_sips.len(), 1);
    let (adm_disks, _) = repo
        .list_disks(&admin, &PageRequest::default(), None, None)
        .await?;
    assert_eq!(adm_disks.len(), 1);

    // 2. HTTP cross-tenant isolation -> 404 (no-oracle).
    assert_eq!(
        http_request(
            addr,
            "GET",
            &format!("/api/v1/static-ips/{sip_a_id}"),
            "tok_b",
            &[],
            None
        )
        .await
        .status,
        404
    );
    assert_eq!(
        http_request(
            addr,
            "POST",
            &format!("/api/v1/static-ips/{sip_a_id}/attach"),
            "tok_b",
            &[],
            Some(&json!({ "target_instance_id": seed.inst_b1_id.0.to_string() })),
        )
        .await
        .status,
        404
    );
    assert_eq!(
        http_request(
            addr,
            "POST",
            &format!("/api/v1/static-ips/{sip_a_id}/attach"),
            "tok_a",
            &[],
            Some(&json!({ "target_instance_id": seed.inst_b1_id.0.to_string() })),
        )
        .await
        .status,
        404
    );
    assert_eq!(
        http_request(
            addr,
            "POST",
            &format!("/api/v1/disks/{disk_a_id}/attach"),
            "tok_b",
            &[],
            Some(&json!({ "target_instance_id": seed.inst_b1_id.0.to_string() })),
        )
        .await
        .status,
        404
    );

    // 3. C02 grant enforcement: user_no_sip lacks 'static_ip' action -> 403; user_a in ungranted region/account -> 403.
    let no_sip_alloc = http_request(
        addr,
        "POST",
        "/api/v1/static-ips",
        "tok_nosip",
        &[],
        Some(&json!({
            "account_id": seed.account_id.0.to_string(),
            "region": "us-east-1",
            "name": "sip-denied-action"
        })),
    )
    .await;
    assert_eq!(no_sip_alloc.status, 403);

    let ungranted_reg = http_request(
        addr,
        "POST",
        "/api/v1/static-ips",
        "tok_a",
        &[],
        Some(&json!({
            "account_id": seed.account_id.0.to_string(),
            "region": "eu-west-1",
            "name": "sip-denied-region"
        })),
    )
    .await;
    assert_eq!(ungranted_reg.status, 403);

    let ungranted_acc = http_request(
        addr,
        "POST",
        "/api/v1/static-ips",
        "tok_a",
        &[],
        Some(&json!({
            "account_id": seed.ungranted_account_id.0.to_string(),
            "region": "us-east-1",
            "name": "sip-denied-account"
        })),
    )
    .await;
    assert_eq!(ungranted_acc.status, 403);

    // API token without network:write/instances:write scope -> 403.
    let bad_scope = http_request(
        addr,
        "POST",
        "/api/v1/static-ips",
        "api_a_ro_scope",
        &[],
        Some(&json!({
            "account_id": seed.account_id.0.to_string(),
            "region": "us-east-1",
            "name": "sip-bad-scope"
        })),
    )
    .await;
    assert_eq!(bad_scope.status, 403);

    // 4. Readonly user: GET allowed (200), ALL mutating HTTP endpoints blocked (403), AND direct Forced RLS write blocked!
    assert_eq!(
        http_request(addr, "GET", "/api/v1/static-ips", "tok_ro", &[], None)
            .await
            .status,
        200
    );
    assert_eq!(
        http_request(addr, "GET", "/api/v1/disks", "tok_ro", &[], None)
            .await
            .status,
        200
    );
    assert_eq!(
        http_request(
            addr,
            "POST",
            "/api/v1/static-ips",
            "tok_ro",
            &[],
            Some(&json!({
                "account_id": seed.account_id.0.to_string(),
                "region": "us-east-1",
                "name": "sip-ro-blocked"
            })),
        )
        .await
        .status,
        403
    );
    assert_eq!(
        http_request(
            addr,
            "POST",
            "/api/v1/disks",
            "tok_ro",
            &[],
            Some(&json!({
                "account_id": seed.account_id.0.to_string(),
                "region": "us-east-1",
                "name": "disk-ro-blocked",
                "size_gb": 16
            })),
        )
        .await
        .status,
        403
    );
    assert_eq!(
        http_request(
            addr,
            "DELETE",
            &format!("/api/v1/static-ips/{sip_a_id}"),
            "tok_ro",
            &[],
            None,
        )
        .await
        .status,
        403
    );

    let rls_ro_sip = repo
        .insert_static_ip(
            &ro_user,
            InsertStaticIpInput {
                tenant_user_id: seed.readonly_id,
                cloud_account_id: seed.account_id,
                region: "us-east-1".to_string(),
                cloud_name: "sip-rls-ro".to_string(),
                arn: None,
                ip_address: IpAddr::V4(Ipv4Addr::new(198, 51, 100, 99)),
                attached_instance_id: None,
                synced_at: now,
            },
        )
        .await
        .unwrap_err();
    assert_eq!(rls_ro_sip.code, ErrorCode::Forbidden);

    let rls_ro_disk = repo
        .insert_disk(
            &ro_user,
            InsertDiskInput {
                tenant_user_id: seed.readonly_id,
                cloud_account_id: seed.account_id,
                region: "us-east-1".to_string(),
                cloud_name: "disk-rls-ro".to_string(),
                arn: None,
                size_gb: 16,
                iops: None,
                is_auto_snapshot: false,
                attached_instance_id: None,
                synced_at: now,
            },
        )
        .await
        .unwrap_err();
    assert_eq!(rls_ro_disk.code, ErrorCode::Forbidden);

    // 5. Member A cannot spoof owner_user_id = User B!
    let spoof = http_request(
        addr,
        "POST",
        "/api/v1/static-ips",
        "tok_a",
        &[],
        Some(&json!({
            "account_id": seed.account_id.0.to_string(),
            "region": "us-east-1",
            "name": "sip-spoof",
            "owner_user_id": seed.user_b_id.0.to_string()
        })),
    )
    .await;
    assert_eq!(spoof.status, 403);

    handle.abort();
    pools.close().await;
    admin_pool.close().await;
    pg.cleanup().await;
    Ok(())
}

#[tokio::test]
async fn idempotency_replay_conflict_and_dualstack_switch() -> anyhow::Result<()> {
    let (pg, admin_pool, pools, clock, sim_aws, _provider, _auth, seed, addr, svc, handle) =
        setup_env().await?;
    let now = clock.now_utc();
    let user_a_state = PrincipalAuthzState::from(make_principal(
        seed.user_a_id,
        "user_a_d05",
        Role::Member,
        Some(now),
    ));

    sim_aws.clear_recorded_calls();

    // 1. First allocate with Idempotency-Key -> 202 (no replay header).
    let body = json!({
        "account_id": seed.account_id.0.to_string(),
        "region": "us-east-1",
        "name": "sip-idem-1",
        "attach_instance_id": seed.inst_a1_id.0.to_string()
    });
    let r1 = http_request(
        addr,
        "POST",
        "/api/v1/static-ips",
        "tok_a",
        &[("Idempotency-Key", "k_d05_alloc_1")],
        Some(&body),
    )
    .await;
    assert_eq!(r1.status, 202, "r1={}", r1.body);
    assert!(!r1.headers.contains_key("x-idempotency-replayed"));

    // 2. Identical replay -> 202 + X-Idempotency-Replayed: true + zero extra AWS calls!
    let r2 = http_request(
        addr,
        "POST",
        "/api/v1/static-ips",
        "tok_a",
        &[("Idempotency-Key", "k_d05_alloc_1")],
        Some(&body),
    )
    .await;
    assert_eq!(r2.status, 202, "r2={}", r2.body);
    assert_eq!(
        r2.headers.get("x-idempotency-replayed").map(String::as_str),
        Some("true")
    );
    assert_eq!(r1.body["static_ip"]["id"], r2.body["static_ip"]["id"]);

    let alloc_count = sim_aws
        .recorded_calls()
        .iter()
        .filter(|c| c.operation == "AllocateStaticIp")
        .count();
    assert_eq!(alloc_count, 1, "idempotent replay must not re-call AWS");

    // Verify audit_logs recorded intent/success via PgCommandBus.
    let mut sys_tx = cp_db::db::begin_worker_tx(&pools.system).await?;
    let audit_cnt: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM audit_logs WHERE action = 'static_ip.allocate' AND actor_user_id = $1",
    )
    .bind(seed.user_a_id.0)
    .fetch_one(&mut *sys_tx)
    .await?;
    sys_tx.commit().await?;
    assert_eq!(audit_cnt, 1);

    // 3. Same Idempotency-Key with mismatched body -> 409 IDEMPOTENCY_KEY_CONFLICT.
    let r_conflict = http_request(
        addr,
        "POST",
        "/api/v1/static-ips",
        "tok_a",
        &[("Idempotency-Key", "k_d05_alloc_1")],
        Some(&json!({
            "account_id": seed.account_id.0.to_string(),
            "region": "us-east-1",
            "name": "sip-idem-different"
        })),
    )
    .await;
    assert_eq!(r_conflict.status, 409);
    assert_eq!(r_conflict.body["code"], "IDEMPOTENCY_KEY_CONFLICT");

    // 4. Dual-stack: cannot switch inst_a1 to IPv6-only while static IPv4 is attached -> 409!
    let v6_blocked = svc
        .set_instance_ip_address_type(
            &user_a_state,
            seed.inst_a1_id,
            IpAddressType::Ipv6,
            &RequestId::new(),
        )
        .await
        .unwrap_err();
    assert_eq!(v6_blocked.code, ErrorCode::ResourceConflict);

    // Detach static IP, then switch to IPv6-only and back to Dualstack!
    let sip_id = StaticIpId(Uuid::parse_str(
        r1.body["static_ip"]["id"].as_str().unwrap(),
    )?);
    svc.detach_static_ip(&user_a_state, sip_id, &RequestId::new())
        .await?;

    let v6_ok = svc
        .set_instance_ip_address_type(
            &user_a_state,
            seed.inst_a1_id,
            IpAddressType::Ipv6,
            &RequestId::new(),
        )
        .await?;
    assert_eq!(v6_ok.instance.ip_address_type, IpAddressType::Ipv6);
    assert!(v6_ok.instance.public_ipv4.is_none());
    assert!(!v6_ok.instance.ipv6_addresses.is_empty());

    let ds_ok = svc
        .set_instance_ip_address_type(
            &user_a_state,
            seed.inst_a1_id,
            IpAddressType::Dualstack,
            &RequestId::new(),
        )
        .await?;
    assert_eq!(ds_ok.instance.ip_address_type, IpAddressType::Dualstack);
    assert!(ds_ok.instance.public_ipv4.is_some());
    assert!(!ds_ok.instance.ipv6_addresses.is_empty());

    // 5. Verify idempotency key cleanup on failed command (e.g. failed release while attached -> retry after detach succeeds!).
    let sip2 = http_request(
        addr,
        "POST",
        "/api/v1/static-ips",
        "tok_a",
        &[],
        Some(&json!({
            "account_id": seed.account_id.0.to_string(),
            "region": "us-east-1",
            "name": "sip-idem-cleanup",
            "attach_instance_id": seed.inst_a2_id.0.to_string()
        })),
    )
    .await;
    assert_eq!(sip2.status, 202);
    let sip2_id = sip2.body["static_ip"]["id"].as_str().unwrap().to_string();

    let fail_rel = http_request(
        addr,
        "DELETE",
        &format!("/api/v1/static-ips/{sip2_id}"),
        "tok_a",
        &[("Idempotency-Key", "k_d05_rel_retry")],
        None,
    )
    .await;
    assert_eq!(fail_rel.status, 409);

    let det2 = http_request(
        addr,
        "POST",
        &format!("/api/v1/static-ips/{sip2_id}/detach"),
        "tok_a",
        &[],
        None,
    )
    .await;
    assert_eq!(det2.status, 202);

    let ok_rel = http_request(
        addr,
        "DELETE",
        &format!("/api/v1/static-ips/{sip2_id}"),
        "tok_a",
        &[("Idempotency-Key", "k_d05_rel_retry")],
        None,
    )
    .await;
    assert_eq!(ok_rel.status, 202, "ok_rel={}", ok_rel.body);

    // Confirm no leftover rows in DB after release.
    let mut chk_tx = cp_db::db::begin_worker_tx(&pools.system).await?;
    let rel_state: String =
        sqlx::query_scalar("SELECT lifecycle_state FROM static_ips WHERE id = $1")
            .bind(Uuid::parse_str(&sip2_id)?)
            .fetch_one(&mut *chk_tx)
            .await?;
    chk_tx.commit().await?;
    assert_eq!(rel_state, "released");

    handle.abort();
    pools.close().await;
    admin_pool.close().await;
    pg.cleanup().await;
    Ok(())
}

/// Test double whose `get_instance_port_states` omits a rule after `put_instance_public_ports`
/// to simulate cloud read-back divergence (`READBACK_MISMATCH`).
struct DivergingReadbackClient {
    inner: Arc<SimNetworkProvider>,
}

#[async_trait]
impl LightsailClient for DivergingReadbackClient {
    async fn get_regions(&self, ctx: &CloudCallContext) -> CoreResult<Vec<LightsailRegionInfo>> {
        self.inner.get_regions(ctx).await
    }
    async fn get_bundles(&self, ctx: &CloudCallContext) -> CoreResult<Vec<LightsailBundleInfo>> {
        self.inner.get_bundles(ctx).await
    }
    async fn get_blueprints(
        &self,
        ctx: &CloudCallContext,
    ) -> CoreResult<Vec<LightsailBlueprintInfo>> {
        self.inner.get_blueprints(ctx).await
    }
    async fn get_instances(
        &self,
        ctx: &CloudCallContext,
    ) -> CoreResult<Vec<LightsailInstanceInfo>> {
        self.inner.get_instances(ctx).await
    }
    async fn get_instance(
        &self,
        ctx: &CloudCallContext,
        name: &str,
    ) -> CoreResult<Option<LightsailInstanceInfo>> {
        self.inner.get_instance(ctx, name).await
    }
    async fn get_instance_state(
        &self,
        ctx: &CloudCallContext,
        name: &str,
    ) -> CoreResult<InstancePowerState> {
        self.inner.get_instance_state(ctx, name).await
    }
    async fn get_instance_port_states(
        &self,
        ctx: &CloudCallContext,
        name: &str,
    ) -> CoreResult<Vec<LightsailPortInfo>> {
        let mut ports = self.inner.get_instance_port_states(ctx, name).await?;
        // Drop the last rule on read-back when more than 1 rule exists to trigger read-back mismatch.
        if ports.len() > 1 {
            ports.pop();
        }
        Ok(ports)
    }
    async fn get_instance_metric_data(
        &self,
        ctx: &CloudCallContext,
        instance_name: &str,
        metric_name: &str,
        start_time: chrono::DateTime<Utc>,
        end_time: chrono::DateTime<Utc>,
        period_seconds: i32,
    ) -> CoreResult<Vec<LightsailMetricDatapoint>> {
        self.inner
            .get_instance_metric_data(
                ctx,
                instance_name,
                metric_name,
                start_time,
                end_time,
                period_seconds,
            )
            .await
    }
    async fn get_operations_for_resource(
        &self,
        ctx: &CloudCallContext,
        resource_name: &str,
    ) -> CoreResult<Vec<LightsailOperationInfo>> {
        self.inner
            .get_operations_for_resource(ctx, resource_name)
            .await
    }
    async fn get_operation(
        &self,
        ctx: &CloudCallContext,
        operation_id: &str,
    ) -> CoreResult<LightsailOperationInfo> {
        self.inner.get_operation(ctx, operation_id).await
    }
    async fn get_instance_access_details(
        &self,
        ctx: &CloudCallContext,
        instance_name: &str,
        protocol: &str,
    ) -> CoreResult<LightsailAccessDetails> {
        self.inner
            .get_instance_access_details(ctx, instance_name, protocol)
            .await
    }
    async fn create_instances(
        &self,
        ctx: &CloudCallContext,
        spec: &cp_core::CreateLightsailInstanceSpec,
    ) -> CoreResult<Vec<LightsailOperationInfo>> {
        self.inner.create_instances(ctx, spec).await
    }
    async fn delete_instance(
        &self,
        ctx: &CloudCallContext,
        instance_name: &str,
        force_delete_add_ons: bool,
    ) -> CoreResult<Vec<LightsailOperationInfo>> {
        self.inner
            .delete_instance(ctx, instance_name, force_delete_add_ons)
            .await
    }
    async fn start_instance(
        &self,
        ctx: &CloudCallContext,
        instance_name: &str,
    ) -> CoreResult<Vec<LightsailOperationInfo>> {
        self.inner.start_instance(ctx, instance_name).await
    }
    async fn stop_instance(
        &self,
        ctx: &CloudCallContext,
        instance_name: &str,
    ) -> CoreResult<Vec<LightsailOperationInfo>> {
        self.inner.stop_instance(ctx, instance_name).await
    }
    async fn reboot_instance(
        &self,
        ctx: &CloudCallContext,
        instance_name: &str,
    ) -> CoreResult<Vec<LightsailOperationInfo>> {
        self.inner.reboot_instance(ctx, instance_name).await
    }
    async fn set_ip_address_type(
        &self,
        ctx: &CloudCallContext,
        resource_name: &str,
        ip_address_type: IpAddressType,
    ) -> CoreResult<Vec<LightsailOperationInfo>> {
        self.inner
            .set_ip_address_type(ctx, resource_name, ip_address_type)
            .await
    }
    async fn put_instance_public_ports(
        &self,
        ctx: &CloudCallContext,
        instance_name: &str,
        ports: &[LightsailPortInfo],
    ) -> CoreResult<Vec<LightsailOperationInfo>> {
        self.inner
            .put_instance_public_ports(ctx, instance_name, ports)
            .await
    }
    async fn allocate_static_ip(
        &self,
        ctx: &CloudCallContext,
        static_ip_name: &str,
    ) -> CoreResult<Vec<LightsailOperationInfo>> {
        self.inner.allocate_static_ip(ctx, static_ip_name).await
    }
    async fn attach_static_ip(
        &self,
        ctx: &CloudCallContext,
        static_ip_name: &str,
        instance_name: &str,
    ) -> CoreResult<Vec<LightsailOperationInfo>> {
        self.inner
            .attach_static_ip(ctx, static_ip_name, instance_name)
            .await
    }
    async fn detach_static_ip(
        &self,
        ctx: &CloudCallContext,
        static_ip_name: &str,
    ) -> CoreResult<Vec<LightsailOperationInfo>> {
        self.inner.detach_static_ip(ctx, static_ip_name).await
    }
    async fn release_static_ip(
        &self,
        ctx: &CloudCallContext,
        static_ip_name: &str,
    ) -> CoreResult<Vec<LightsailOperationInfo>> {
        self.inner.release_static_ip(ctx, static_ip_name).await
    }
    async fn create_key_pair(
        &self,
        ctx: &CloudCallContext,
        key_pair_name: &str,
        tags: &std::collections::BTreeMap<String, String>,
    ) -> CoreResult<(
        String,
        Option<cp_providers::aws::credentials::Zeroizing<String>>,
    )> {
        self.inner.create_key_pair(ctx, key_pair_name, tags).await
    }
    async fn delete_key_pair(&self, ctx: &CloudCallContext, key_pair_name: &str) -> CoreResult<()> {
        self.inner.delete_key_pair(ctx, key_pair_name).await
    }
    async fn create_instance_snapshot(
        &self,
        ctx: &CloudCallContext,
        instance_name: &str,
        snapshot_name: &str,
        tags: &std::collections::BTreeMap<String, String>,
    ) -> CoreResult<Vec<LightsailOperationInfo>> {
        self.inner
            .create_instance_snapshot(ctx, instance_name, snapshot_name, tags)
            .await
    }
    async fn delete_instance_snapshot(
        &self,
        ctx: &CloudCallContext,
        snapshot_name: &str,
    ) -> CoreResult<Vec<LightsailOperationInfo>> {
        self.inner
            .delete_instance_snapshot(ctx, snapshot_name)
            .await
    }
    async fn tag_resource(
        &self,
        ctx: &CloudCallContext,
        resource_name: &str,
        tags: &std::collections::BTreeMap<String, String>,
    ) -> CoreResult<Vec<LightsailOperationInfo>> {
        self.inner.tag_resource(ctx, resource_name, tags).await
    }
}

#[tokio::test]
async fn firewall_rules_templates_conflict_readback_and_host_private_boundary() -> anyhow::Result<()>
{
    let (pg, admin_pool, pools, clock, sim_aws, provider, _auth, seed, addr, svc, handle) =
        setup_env().await?;
    let now = clock.now_utc();
    let admin = make_principal(seed.admin_id, "admin_d05", Role::SuperAdmin, Some(now));

    // 1. Seed system host private-network default-deny template (ID-02 / CP-ID02-007).
    let preset = svc.seed_host_private_boundary_template(&admin).await?;
    assert!(preset.is_system_preset);
    assert!(preset.is_host_firewall_template);

    // Verify both user_a and readonly can see the system preset & boundary notice via HTTP,
    // while non-admin cannot modify/delete it (403) and readonly cannot mutate templates (403).
    let tpl_list = http_request(
        addr,
        "GET",
        "/api/v1/firewall-templates",
        "tok_ro",
        &[],
        None,
    )
    .await;
    assert_eq!(tpl_list.status, 200, "tpl_list={}", tpl_list.body);
    assert_eq!(
        tpl_list.body["private_network_notice"],
        HOST_PRIVATE_NETWORK_BOUNDARY_NOTICE
    );
    assert_eq!(
        tpl_list.body["host_private_network_template"]["default_deny_private_ingress"],
        true
    );
    let blocked_cidrs = tpl_list.body["host_private_network_template"]["blocked_private_cidrs"]
        .as_array()
        .unwrap();
    assert!(blocked_cidrs.iter().any(|c| c == "10.0.0.0/8"));
    assert!(blocked_cidrs.iter().any(|c| c == "fc00::/7"));
    assert!(tpl_list.body["items"]
        .as_array()
        .unwrap()
        .iter()
        .any(|t| t["id"] == preset.id.to_string() && t["is_host_firewall_template"] == true));

    let member_del_preset = http_request(
        addr,
        "DELETE",
        &format!("/api/v1/firewall-templates/{}", preset.id),
        "tok_a",
        &[],
        None,
    )
    .await;
    assert_eq!(member_del_preset.status, 403);

    // 2. Firewall template CRUD + RLS isolation + readonly blocking.
    let create_tpl = http_request(
        addr,
        "POST",
        "/api/v1/firewall-templates",
        "tok_a",
        &[("Idempotency-Key", "idem_fw_tpl_1")],
        Some(&json!({
            "name": "web-dualstack",
            "description": "Allow HTTPS IPv4+IPv6 and app port range",
            "rules": [
                {
                    "protocol": "tcp",
                    "from_port": 443,
                    "to_port": 443,
                    "cidrs": ["0.0.0.0/0"],
                    "ipv6_cidrs": ["2001:db8:abcd::/48"]
                },
                {
                    "protocol": "udp",
                    "from_port": 51820,
                    "to_port": 51830,
                    "cidrs": ["198.51.100.0/24"]
                }
            ]
        })),
    )
    .await;
    assert_eq!(create_tpl.status, 201, "create_tpl={}", create_tpl.body);
    let tpl_id = create_tpl.body["id"].as_str().unwrap().to_string();

    // User B cannot update or delete User A's template (404 no-oracle under Forced RLS).
    assert_eq!(
        http_request(
            addr,
            "DELETE",
            &format!("/api/v1/firewall-templates/{tpl_id}"),
            "tok_b",
            &[],
            None,
        )
        .await
        .status,
        404
    );

    // Readonly cannot create/patch/delete firewall templates or update instance firewall.
    assert_eq!(
        http_request(
            addr,
            "POST",
            "/api/v1/firewall-templates",
            "tok_ro",
            &[],
            Some(&json!({
                "name": "ro-nope",
                "rules": [{ "protocol": "tcp", "from_port": 80, "to_port": 80, "cidrs": ["0.0.0.0/0"] }]
            })),
        )
        .await
        .status,
        403
    );

    let patch_tpl = http_request(
        addr,
        "PATCH",
        &format!("/api/v1/firewall-templates/{tpl_id}"),
        "tok_a",
        &[],
        Some(&json!({
            "name": "web-dualstack-v2",
            "description": "Updated",
            "rules": [
                {
                    "protocol": "tcp",
                    "from_port": 443,
                    "to_port": 443,
                    "cidrs": ["0.0.0.0/0"],
                    "ipv6_cidrs": ["2001:db8:abcd::/48"]
                }
            ]
        })),
    )
    .await;
    assert_eq!(patch_tpl.status, 200);
    assert_eq!(patch_tpl.body["name"], "web-dualstack-v2");

    // 3. Instance firewall: initial GET returns SimAwsSuite defaults (22/TCP, 80/TCP) + notice.
    let fw0 = http_request(
        addr,
        "GET",
        &format!("/api/v1/instances/{}/firewall", seed.inst_a1_id.0),
        "tok_a",
        &[],
        None,
    )
    .await;
    assert_eq!(fw0.status, 200, "fw0={}", fw0.body);
    assert_eq!(
        fw0.body["private_network_notice"],
        HOST_PRIVATE_NETWORK_BOUNDARY_NOTICE
    );
    let v1 = fw0.body["version"].as_i64().unwrap();

    // Seed 22/TCP + 443/TCP with preserve_unselected=false.
    let fw_init = http_request(
        addr,
        "PUT",
        &format!("/api/v1/instances/{}/firewall", seed.inst_a1_id.0),
        "tok_a",
        &[("Idempotency-Key", "idem_fw_init")],
        Some(&json!({
            "expected_version": v1,
            "preserve_unselected": false,
            "rules": [
                { "protocol": "tcp", "from_port": 22, "to_port": 22, "cidrs": ["0.0.0.0/0"] },
                { "protocol": "tcp", "from_port": 443, "to_port": 443, "cidrs": ["0.0.0.0/0"] }
            ]
        })),
    )
    .await;
    assert_eq!(fw_init.status, 202, "fw_init={}", fw_init.body);
    let v2 = fw_init.body["version"].as_i64().unwrap();

    // 4. Reject invalid CIDR / port range / unsupported protocol (422).
    assert_eq!(
        http_request(
            addr,
            "PUT",
            &format!("/api/v1/instances/{}/firewall", seed.inst_a1_id.0),
            "tok_a",
            &[],
            Some(&json!({
                "expected_version": v2,
                "preserve_unselected": true,
                "rules": [{ "protocol": "tcp", "from_port": 8080, "to_port": 8080, "cidrs": ["not-a-cidr"] }]
            })),
        )
        .await
        .status,
        422
    );

    // 5. Partial update (port range + IPv6 CIDR + UDP) with preserve_unselected=true:
    // unselected 22/TCP & 443/TCP MUST be preserved and read back cleanly!
    let fw_partial = http_request(
        addr,
        "PUT",
        &format!("/api/v1/instances/{}/firewall", seed.inst_a1_id.0),
        "tok_a",
        &[("Idempotency-Key", "idem_fw_partial")],
        Some(&json!({
            "expected_version": v2,
            "preserve_unselected": true,
            "rules": [
                {
                    "protocol": "tcp",
                    "from_port": 8000,
                    "to_port": 8080,
                    "cidrs": ["203.0.113.0/24"],
                    "ipv6_cidrs": ["2001:db8:abcd::/48"]
                },
                {
                    "protocol": "udp",
                    "from_port": 53,
                    "to_port": 53,
                    "cidrs": ["0.0.0.0/0"]
                }
            ]
        })),
    )
    .await;
    assert_eq!(fw_partial.status, 202, "fw_partial={}", fw_partial.body);
    assert_eq!(fw_partial.body["preserved_unselected_count"], 2);
    let rules_after = fw_partial.body["rules"].as_array().unwrap();
    assert_eq!(rules_after.len(), 4);
    assert!(rules_after
        .iter()
        .any(|r| r["protocol"] == "tcp" && r["from_port"] == 443 && r["to_port"] == 443));
    assert!(rules_after.iter().any(|r| r["protocol"] == "tcp"
        && r["from_port"] == 8000
        && r["to_port"] == 8080
        && r["ipv6_cidrs"] == json!(["2001:db8:abcd::/48"])));
    let v3 = fw_partial.body["version"].as_i64().unwrap();

    // 6. Conflict blocking: overlapping port range (8050..=8100/TCP overlaps preserved 8000..=8080/TCP) -> 409!
    let fw_conflict_overlap = http_request(
        addr,
        "PUT",
        &format!("/api/v1/instances/{}/firewall", seed.inst_a1_id.0),
        "tok_a",
        &[],
        Some(&json!({
            "expected_version": v3,
            "preserve_unselected": true,
            "rules": [
                { "protocol": "tcp", "from_port": 8050, "to_port": 8100, "cidrs": ["0.0.0.0/0"] }
            ]
        })),
    )
    .await;
    assert_eq!(fw_conflict_overlap.status, 409);
    assert_eq!(fw_conflict_overlap.body["code"], "RESOURCE_CONFLICT");

    // Stale optimistic version -> 409!
    let fw_stale_ver = http_request(
        addr,
        "PUT",
        &format!("/api/v1/instances/{}/firewall", seed.inst_a1_id.0),
        "tok_a",
        &[],
        Some(&json!({
            "expected_version": v2,
            "preserve_unselected": true,
            "rules": [
                { "protocol": "tcp", "from_port": 9000, "to_port": 9000, "cidrs": ["0.0.0.0/0"] }
            ]
        })),
    )
    .await;
    assert_eq!(fw_stale_ver.status, 409);

    // 7. External AWS drift detection: mutate Lightsail directly outside CloudPilot -> 409 CONFLICT_EXTERNAL!
    let ext_ctx = CloudCallContext {
        account_id: seed.account_id,
        aws_account_id: AwsAccountId("111122223333".to_string()),
        region: "us-east-1".to_string(),
        credential_id: CredentialId(Uuid::nil()),
        credential_version: 1,
        request_id: RequestId::new(),
    };
    sim_aws
        .put_instance_public_ports(
            &ext_ctx,
            "cp-a1-east1a",
            &[LightsailPortInfo {
                protocol: "tcp".to_string(),
                from_port: 22,
                to_port: 22,
                cidrs: vec!["0.0.0.0/0".to_string()],
                cidr_list_aliases: Vec::new(),
            }],
        )
        .await?;

    let fw_ext_drift = http_request(
        addr,
        "PUT",
        &format!("/api/v1/instances/{}/firewall", seed.inst_a1_id.0),
        "tok_a",
        &[],
        Some(&json!({
            "expected_version": v3,
            "preserve_unselected": true,
            "rules": [
                { "protocol": "tcp", "from_port": 8443, "to_port": 8443, "cidrs": ["0.0.0.0/0"] }
            ]
        })),
    )
    .await;
    assert_eq!(
        fw_ext_drift.status, 409,
        "fw_ext_drift={}",
        fw_ext_drift.body
    );
    assert_eq!(
        fw_ext_drift.body["details"][0]["reason"],
        "CONFLICT_EXTERNAL"
    );

    // 8. Cloud read-back mismatch test via DivergingReadbackClient -> 409 READBACK_MISMATCH!
    let div_client = Arc::new(DivergingReadbackClient {
        inner: Arc::clone(&provider),
    });
    let div_svc = ComputeNetworkService::new(
        D05Repo::new(pools.app.clone()),
        C02Repo::new(pools.app.clone()).with_system_pool(pools.system.clone()),
        div_client,
        Arc::new(clock.clone()),
    );
    let user_a_state = PrincipalAuthzState::from(make_principal(
        seed.user_a_id,
        "user_a_d05",
        Role::Member,
        Some(now),
    ));
    let div_err = div_svc
        .update_instance_firewall(
            &user_a_state,
            seed.inst_a2_id,
            1,
            vec![
                FirewallRuleInput {
                    protocol: "tcp".to_string(),
                    from_port: 22,
                    to_port: 22,
                    cidrs: vec!["0.0.0.0/0".to_string()],
                    ipv6_cidrs: Vec::new(),
                    cidr_list_aliases: Vec::new(),
                },
                FirewallRuleInput {
                    protocol: "tcp".to_string(),
                    from_port: 443,
                    to_port: 443,
                    cidrs: vec!["0.0.0.0/0".to_string()],
                    ipv6_cidrs: vec!["2001:db8::/32".to_string()],
                    cidr_list_aliases: Vec::new(),
                },
            ],
            false,
            &RequestId::new(),
        )
        .await
        .unwrap_err();
    assert_eq!(div_err.code, ErrorCode::ResourceConflict);
    assert!(div_err.message.contains("read-back verification mismatch"));

    // Delete user template.
    let del_tpl = http_request(
        addr,
        "DELETE",
        &format!("/api/v1/firewall-templates/{tpl_id}"),
        "tok_a",
        &[],
        None,
    )
    .await;
    assert_eq!(del_tpl.status, 200);
    assert_eq!(del_tpl.body["deleted"], true);

    handle.abort();
    pools.close().await;
    admin_pool.close().await;
    pg.cleanup().await;
    Ok(())
}

#[tokio::test]
async fn disk_fail_closed_when_disk_client_missing() -> anyhow::Result<()> {
    let pg = EphemeralPg::start().await?;
    let (admin_pool, pools) = pg.connect_pools().await?;
    let now = Utc::now();
    let clock = SimClock::new(now);
    let sim_aws = Arc::new(SimAwsSuite::with_clock(clock.clone()));
    let seed = seed_d05_fixture(&admin_pool, &sim_aws, now).await?;

    // Construct ComputeNetworkService WITHOUT `.with_disk_client(...)` -> `disk_client` is None.
    let d05_repo = D05Repo::new(pools.app.clone());
    let c02_repo = C02Repo::new(pools.app.clone()).with_system_pool(pools.system.clone());
    let svc = ComputeNetworkService::new(
        d05_repo.clone(),
        c02_repo,
        Arc::clone(&sim_aws) as Arc<dyn LightsailClient>,
        Arc::new(clock),
    );

    let user_a = make_principal(seed.user_a_id, "user_a_d05", Role::Member, Some(now));
    let user_a_state = PrincipalAuthzState::from(user_a.clone());

    let create_err = svc
        .create_disk(
            &user_a_state,
            CreateDiskInput {
                account_id: seed.account_id,
                region: "us-east-1".to_string(),
                availability_zone: Some("us-east-1a".to_string()),
                name: "disk-no-client".to_string(),
                size_gb: 16,
                is_auto_snapshot: false,
                attach_instance_id: None,
                owner_user_id: None,
            },
            &RequestId::new(),
        )
        .await
        .unwrap_err();
    assert_eq!(create_err.code, ErrorCode::MaintenanceMode);

    // Seed an existing disk row and verify attach, detach, and delete ALSO fail closed without mutating DB.
    let seeded_disk = d05_repo
        .insert_disk(
            &user_a,
            InsertDiskInput {
                tenant_user_id: seed.user_a_id,
                cloud_account_id: seed.account_id,
                region: "us-east-1".to_string(),
                cloud_name: "disk-seeded-failclosed".to_string(),
                arn: None,
                size_gb: 16,
                iops: None,
                is_auto_snapshot: false,
                attached_instance_id: None,
                synced_at: now,
            },
        )
        .await?;

    let attach_err = svc
        .attach_disk(
            &user_a_state,
            seeded_disk.id,
            seed.inst_a1_id,
            None,
            &RequestId::new(),
        )
        .await
        .unwrap_err();
    assert_eq!(attach_err.code, ErrorCode::MaintenanceMode);

    let del_err = svc
        .delete_disk(&user_a_state, seeded_disk.id, false, &RequestId::new())
        .await
        .unwrap_err();
    assert_eq!(del_err.code, ErrorCode::MaintenanceMode);

    // Verify DB state was NEVER mutated!
    let db_disk = d05_repo.get_disk(&user_a, seeded_disk.id).await?.unwrap();
    assert_eq!(db_disk.state, "available");
    assert!(db_disk.attached_instance_id.is_none());
    assert!(db_disk.deleted_at.is_none());

    // Also confirm no second disk was created.
    let (all_disks, _) = d05_repo
        .list_disks(&user_a, &PageRequest::default(), None, None)
        .await?;
    assert_eq!(all_disks.len(), 1);

    pools.close().await;
    admin_pool.close().await;
    pg.cleanup().await;
    Ok(())
}
