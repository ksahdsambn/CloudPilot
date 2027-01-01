//! Stage C task C05 integration test suite (`AWS-02`).
//!
//! Tests multi-region discovery, multi-page pagination, bounded concurrency, 30m incremental
//! reconciliation & periodic full verification, region failure preserving existing instances,
//! two-phase `suspected_missing` -> single-instance `GetInstance` verify -> archive,
//! external AWS tag mutations unable to hijack DB ownership, `unmonitored` preservation,
//! Service Quotas (`L-4259AF9B`, `L-BBF0F260`) fallback to `unknown`, and Forced-RLS search isolation.

mod harness;

use chrono::{Duration as ChronoDuration, Utc};
use cp_core::{
    AccountId, AwsAccountId, CloudCallContext, CredentialId, InstancePowerState, IpAddressType,
    LightsailInstanceInfo, RequestId, Role, ServiceQuotaItem,
};
use cp_db::{db::DbContext, repos::c05::C05Repo};
use cp_http::common::async_trait;
use cp_http::routes::c05::{sync_and_reconcile_account, C05RouteState};
use cp_providers::aws::inventory::{
    is_full_verification_due, is_incremental_sync_due, CompanionInventorySource,
    CoreTraitInventoryProvider, DiscoveredDisk, DiscoveredKeyPair, DiscoveredSnapshot,
    DiscoveredStaticIp, InventorySyncConfig, SyncTriggerKind, DEFAULT_FULL_VERIFY_INTERVAL_SECONDS,
    DEFAULT_SYNC_INTERVAL_SECONDS, QUOTA_CODE_RUNNING_VCPUS, QUOTA_CODE_STATIC_IPS,
};
use cp_sim::aws::SimAwsSuite;
use cp_sim::faults::{FaultTarget, SimFault};
use harness::{
    make_principal, seed_c05_users_and_accounts, spawn_c05_server, EphemeralPg,
    TokenMapAuthenticator,
};
use serde_json::json;
use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::{Arc, Mutex};
use uuid::Uuid;

struct MockCompanions {
    static_ips: Mutex<Vec<DiscoveredStaticIp>>,
    disks: Mutex<Vec<DiscoveredDisk>>,
    snapshots: Mutex<Vec<DiscoveredSnapshot>>,
    key_pairs: Mutex<Vec<DiscoveredKeyPair>>,
}

impl MockCompanions {
    fn new() -> Self {
        Self {
            static_ips: Mutex::new(Vec::new()),
            disks: Mutex::new(Vec::new()),
            snapshots: Mutex::new(Vec::new()),
            key_pairs: Mutex::new(Vec::new()),
        }
    }
}

#[async_trait]
impl CompanionInventorySource for MockCompanions {
    async fn get_static_ips(
        &self,
        ctx: &CloudCallContext,
    ) -> cp_core::CoreResult<Vec<DiscoveredStaticIp>> {
        Ok(self
            .static_ips
            .lock()
            .unwrap()
            .iter()
            .filter(|s| s.region == ctx.region)
            .cloned()
            .collect())
    }

    async fn get_disks(&self, ctx: &CloudCallContext) -> cp_core::CoreResult<Vec<DiscoveredDisk>> {
        Ok(self
            .disks
            .lock()
            .unwrap()
            .iter()
            .filter(|d| d.region == ctx.region)
            .cloned()
            .collect())
    }

    async fn get_instance_snapshots(
        &self,
        ctx: &CloudCallContext,
    ) -> cp_core::CoreResult<Vec<DiscoveredSnapshot>> {
        Ok(self
            .snapshots
            .lock()
            .unwrap()
            .iter()
            .filter(|s| s.region == ctx.region)
            .cloned()
            .collect())
    }

    async fn get_key_pairs(
        &self,
        ctx: &CloudCallContext,
    ) -> cp_core::CoreResult<Vec<DiscoveredKeyPair>> {
        Ok(self
            .key_pairs
            .lock()
            .unwrap()
            .iter()
            .filter(|k| k.region == ctx.region)
            .cloned()
            .collect())
    }
}

fn make_sim_instance(
    region: &str,
    name: &str,
    bundle_id: &str,
    octet: u8,
) -> LightsailInstanceInfo {
    let mut tags = BTreeMap::new();
    tags.insert("env".to_string(), "test".to_string());
    LightsailInstanceInfo {
        name: name.to_string(),
        arn: format!("arn:aws:lightsail:{region}:111122223333:Instance/{name}"),
        created_at: Utc::now() - ChronoDuration::hours(2),
        region: region.to_string(),
        availability_zone: format!("{region}a"),
        blueprint_id: "ubuntu_24_04".to_string(),
        bundle_id: bundle_id.to_string(),
        state: InstancePowerState::Running,
        ip_address_type: IpAddressType::Dualstack,
        public_ipv4: Some(IpAddr::V4(Ipv4Addr::new(198, 51, 100, octet))),
        private_ipv4: Some(IpAddr::V4(Ipv4Addr::new(172, 26, 0, octet))),
        ipv6_addresses: vec![],
        is_static_ip: false,
        monthly_transfer_gb: Some(1024),
        tags,
    }
}

fn base_cloud_ctx(account_id: Uuid) -> CloudCallContext {
    CloudCallContext {
        account_id: AccountId::from_uuid(account_id),
        aws_account_id: AwsAccountId("111122223333".to_string()),
        region: "us-east-1".to_string(),
        credential_id: CredentialId::new_v4(),
        credential_version: 1,
        request_id: RequestId::new(),
    }
}

#[tokio::test]
async fn c05_aws02_multiregion_paginated_sync_and_30m_reconcile() -> anyhow::Result<()> {
    let pg = EphemeralPg::start().await?;
    let (admin_pool, pools) = pg.connect_pools().await?;
    let seed = seed_c05_users_and_accounts(&admin_pool).await?;

    let now = Utc::now();
    let sim = Arc::new(SimAwsSuite::new(now));
    // Force multi-page pagination (page_size = 2 -> 5 instances = 3 pages!).
    sim.set_page_size(2);

    for i in 1..=5u8 {
        let mut inst = make_sim_instance("us-east-1", &format!("e1-node-{i}"), "nano_3_0", i);
        if i == 1 {
            inst.is_static_ip = true;
        }
        sim.seed_instance("111122223333", inst);
    }
    for i in 1..=3u8 {
        sim.seed_instance(
            "111122223333",
            make_sim_instance(
                "us-west-2",
                &format!("w2-node-{i}"),
                "nano_ipv6_3_0",
                20 + i,
            ),
        );
    }

    sim.seed_service_quota(
        "111122223333",
        "us-east-1",
        "lightsail",
        ServiceQuotaItem {
            quota_code: QUOTA_CODE_RUNNING_VCPUS.to_string(),
            quota_name: "Running instance vCPUs per Region".to_string(),
            value: Some(20.0),
            adjustable: true,
        },
    );
    sim.seed_service_quota(
        "111122223333",
        "us-east-1",
        "lightsail",
        ServiceQuotaItem {
            quota_code: QUOTA_CODE_STATIC_IPS.to_string(),
            quota_name: "Static IPs per Region".to_string(),
            value: Some(5.0),
            adjustable: true,
        },
    );

    let companions = Arc::new(MockCompanions::new());
    companions
        .static_ips
        .lock()
        .unwrap()
        .push(DiscoveredStaticIp {
            name: "sip-e1-1".to_string(),
            arn: "arn:aws:lightsail:us-east-1:111122223333:StaticIp/sip-e1-1".to_string(),
            region: "us-east-1".to_string(),
            ip_address: IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1)),
            attached_to: Some("e1-node-1".to_string()),
            is_attached: true,
            tags: BTreeMap::new(),
        });
    companions.disks.lock().unwrap().push(DiscoveredDisk {
        name: "disk-e1-1".to_string(),
        arn: "arn:aws:lightsail:us-east-1:111122223333:Disk/disk-e1-1".to_string(),
        region: "us-east-1".to_string(),
        size_gb: 32,
        iops: Some(300),
        state: "in_use".to_string(),
        attached_to: Some("e1-node-1".to_string()),
        is_attached: true,
        is_system_disk: false,
        is_auto_snapshot: false,
        tags: BTreeMap::new(),
    });
    companions
        .snapshots
        .lock()
        .unwrap()
        .push(DiscoveredSnapshot {
            name: "snap-e1-1".to_string(),
            arn: "arn:aws:lightsail:us-east-1:111122223333:InstanceSnapshot/snap-e1-1".to_string(),
            region: "us-east-1".to_string(),
            from_instance_name: Some("e1-node-1".to_string()),
            from_instance_arn: None,
            size_gb: Some(20),
            state: "available".to_string(),
            is_from_auto_snapshot: false,
            created_at: now,
            tags: BTreeMap::new(),
        });

    let provider = Arc::new(CoreTraitInventoryProvider::with_companions(
        Arc::clone(&sim),
        Arc::clone(&sim),
        companions,
    ));
    let repo = C05Repo::with_scanner_pool(pools.app.clone(), pools.scanner.clone());
    let cfg = InventorySyncConfig {
        max_concurrent_regions: 2,
        sync_catalog: true,
        full_reconcile: true,
        target_regions: None,
        trigger: SyncTriggerKind::ScanOnAdd,
    };

    let report =
        sync_and_reconcile_account(&repo, provider, &base_cloud_ctx(seed.account_id), &cfg, now)
            .await?;

    assert_eq!(report.upserted_instances, 8);
    assert_eq!(report.regions_failed, 0);
    assert!(report.regions_swept >= 2);

    // Confirm multi-page GetInstances calls were issued (pages 1, 2, 3 in us-east-1).
    let calls = sim.recorded_calls();
    let e1_pages: Vec<Option<u32>> = calls
        .iter()
        .filter(|c| c.operation == "GetInstances" && c.region == "us-east-1")
        .map(|c| c.page)
        .collect();
    assert_eq!(e1_pages, vec![Some(1), Some(2), Some(3)]);

    // Confirm equivalence group mapping & anti-double-halving multiplier persisted.
    let mult: i32 = sqlx::query_scalar(
        "SELECT regional_multiplier_bps FROM lightsail_catalog_bundles WHERE region = 'ap-southeast-2' AND bundle_id = 'nano_3_0'",
    )
    .fetch_one(&admin_pool)
    .await?;
    assert_eq!(mult, 10000);

    // Confirm 30-minute default incremental reconciliation & periodic full verification logic.
    assert_eq!(DEFAULT_SYNC_INTERVAL_SECONDS, 1800);
    assert!(!is_incremental_sync_due(
        Some(now - ChronoDuration::minutes(20)),
        DEFAULT_SYNC_INTERVAL_SECONDS,
        now
    ));
    assert!(is_incremental_sync_due(
        Some(now - ChronoDuration::minutes(30)),
        DEFAULT_SYNC_INTERVAL_SECONDS,
        now
    ));
    assert!(is_full_verification_due(
        Some(now - ChronoDuration::seconds(DEFAULT_FULL_VERIFY_INTERVAL_SECONDS)),
        DEFAULT_FULL_VERIFY_INTERVAL_SECONDS,
        now
    ));

    // HTTP API verification: sync-status + coalesced POST /sync.
    let mut auth = TokenMapAuthenticator::default();
    auth.tokens.insert(
        "tok_admin".to_string(),
        make_principal(seed.admin_id, "admin_c05", Role::SuperAdmin, true),
    );
    let client = spawn_c05_server(auth, C05RouteState::new(repo.clone())).await;

    let status_res = client
        .request(
            "GET",
            &format!("/api/v1/accounts/{}/sync-status", seed.account_id),
            "tok_admin",
            None,
        )
        .await;
    assert_eq!(status_res.status, 200);
    assert_eq!(status_res.body["overall_status"], "idle");

    let sync1 = client
        .request(
            "POST",
            &format!("/api/v1/accounts/{}/sync", seed.account_id),
            "tok_admin",
            Some(json!({"full_reconcile": false})),
        )
        .await;
    assert_eq!(sync1.status, 202);
    assert_eq!(sync1.body["coalesced"], false);

    let sync2 = client
        .request(
            "POST",
            &format!("/api/v1/accounts/{}/sync", seed.account_id),
            "tok_admin",
            Some(json!({"full_reconcile": false})),
        )
        .await;
    assert_eq!(sync2.status, 202);
    assert_eq!(sync2.body["coalesced"], true);
    assert_eq!(sync1.body["job_id"], sync2.body["job_id"]);

    pools.close().await;
    admin_pool.close().await;
    pg.cleanup().await;
    Ok(())
}

#[tokio::test]
async fn c05_aws02_unassigned_list_and_db_authoritative_tags() -> anyhow::Result<()> {
    let pg = EphemeralPg::start().await?;
    let (admin_pool, pools) = pg.connect_pools().await?;
    let seed = seed_c05_users_and_accounts(&admin_pool).await?;

    let now = Utc::now();
    let sim = Arc::new(SimAwsSuite::new(now));

    // Seed a pre-existing unmanaged instance and an instance owned by user_a.
    let pre_inst = make_sim_instance("us-east-1", "pre-existing-ec", "nano_3_0", 41);
    sim.seed_instance("111122223333", pre_inst);

    let mut owned_inst = make_sim_instance("us-east-1", "cp-user-a-1", "nano_3_0", 42);
    owned_inst
        .tags
        .insert("ManagedBy".to_string(), "CloudPilot".to_string());
    owned_inst
        .tags
        .insert("OwnerID".to_string(), seed.user_a_id.to_string());
    owned_inst
        .tags
        .insert("ResourceID".to_string(), "res-a-1".to_string());
    sim.seed_instance("111122223333", owned_inst.clone());

    let provider = Arc::new(CoreTraitInventoryProvider::new(
        Arc::clone(&sim),
        Arc::clone(&sim),
    ));
    let repo = C05Repo::with_scanner_pool(pools.app.clone(), pools.scanner.clone());
    let cfg = InventorySyncConfig::default();

    sync_and_reconcile_account(
        &repo,
        Arc::clone(&provider),
        &base_cloud_ctx(seed.account_id),
        &cfg,
        now,
    )
    .await?;

    // Assign `cp-user-a-1` to user_a first.
    let inst_a_id: Uuid = sqlx::query_scalar(
        "SELECT id FROM instances WHERE cloud_account_id = $1 AND cloud_name = 'cp-user-a-1'",
    )
    .bind(seed.account_id)
    .fetch_one(&admin_pool)
    .await?;

    let pre_inst_id: Uuid = sqlx::query_scalar(
        "SELECT id FROM instances WHERE cloud_account_id = $1 AND cloud_name = 'pre-existing-ec'",
    )
    .bind(seed.account_id)
    .fetch_one(&admin_pool)
    .await?;

    let admin_ctx = DbContext::for_user(seed.admin_id, Role::SuperAdmin);
    repo.claim_unassigned_resource(
        &admin_ctx,
        inst_a_id,
        seed.user_a_id,
        Some("user-a-box"),
        true,
        seed.admin_id,
        "req_claim_a",
    )
    .await?;

    // Mutate AWS tags externally to attempt ownership hijack (`OwnerID = user_b`, `ManagedBy = Attacker`).
    let mut tampered = owned_inst;
    tampered
        .tags
        .insert("OwnerID".to_string(), seed.user_b_id.to_string());
    tampered
        .tags
        .insert("ManagedBy".to_string(), "ExternalTamper".to_string());
    tampered
        .tags
        .insert("ResourceID".to_string(), "hijacked-id".to_string());
    sim.seed_instance("111122223333", tampered);

    sync_and_reconcile_account(
        &repo,
        Arc::clone(&provider),
        &base_cloud_ctx(seed.account_id),
        &cfg,
        now + ChronoDuration::minutes(5),
    )
    .await?;

    // PostgreSQL ownership MUST remain user_a!
    let db_owner: Option<Uuid> =
        sqlx::query_scalar("SELECT tenant_user_id FROM instances WHERE id = $1")
            .bind(inst_a_id)
            .fetch_one(&admin_pool)
            .await?;
    assert_eq!(db_owner, Some(seed.user_a_id.0));

    // HTTP RLS isolation checks across super_admin, member A, member B, and readonly.
    let mut auth = TokenMapAuthenticator::default();
    auth.tokens.insert(
        "tok_admin".to_string(),
        make_principal(seed.admin_id, "admin_c05", Role::SuperAdmin, true),
    );
    auth.tokens.insert(
        "tok_a".to_string(),
        make_principal(seed.user_a_id, "user_a_c05", Role::Member, true),
    );
    auth.tokens.insert(
        "tok_b".to_string(),
        make_principal(seed.user_b_id, "user_b_c05", Role::Member, true),
    );
    auth.tokens.insert(
        "tok_ro".to_string(),
        make_principal(seed.readonly_id, "readonly_c05", Role::Readonly, false),
    );

    let client = spawn_c05_server(auth, C05RouteState::new(repo.clone())).await;

    // Member & readonly cannot access unassigned endpoints (403) and see 0 unassigned in DB/search.
    for tok in ["tok_a", "tok_b", "tok_ro"] {
        let u1 = client
            .request("GET", "/api/v1/unassigned-resources", tok, None)
            .await;
        assert_eq!(u1.status, 403);
        let u2 = client
            .request(
                "GET",
                &format!("/api/v1/accounts/{}/unassigned", seed.account_id),
                tok,
                None,
            )
            .await;
        assert_eq!(u2.status, 403);

        let sr = client
            .request("GET", "/api/v1/search?q=pre-existing-ec", tok, None)
            .await;
        assert_eq!(sr.status, 200);
        assert_eq!(sr.body["results"].as_array().unwrap().len(), 0);
        assert_eq!(sr.body["unassigned_resources"].as_array().unwrap().len(), 0);
    }

    // Even direct repository query under member RLS returns 0 unassigned rows!
    let member_b_ctx = DbContext::for_user(seed.user_b_id, Role::Member);
    assert!(repo
        .list_unassigned_resources(&member_b_ctx, None, None, 50, 0)
        .await?
        .is_empty());

    // User B still cannot see user A's instance even after tag tampering.
    let sr_b_hijack = client
        .request("GET", "/api/v1/search?q=user-a-box", "tok_b", None)
        .await;
    assert_eq!(sr_b_hijack.status, 200);
    assert_eq!(sr_b_hijack.body["results"].as_array().unwrap().len(), 0);

    // User B also cannot see ungranted account in /api/v1/search!
    let sr_b_priv = client
        .request("GET", "/api/v1/search?q=private-c05-ops", "tok_b", None)
        .await;
    assert_eq!(sr_b_priv.status, 200);
    assert_eq!(sr_b_priv.body["results"].as_array().unwrap().len(), 0);

    // Super-admin sees `pre-existing-ec` in unassigned list and global search.
    let admin_unassigned = client
        .request(
            "GET",
            &format!("/api/v1/accounts/{}/unassigned", seed.account_id),
            "tok_admin",
            None,
        )
        .await;
    assert_eq!(admin_unassigned.status, 200);
    assert_eq!(admin_unassigned.body["items"].as_array().unwrap().len(), 1);
    assert_eq!(
        admin_unassigned.body["items"][0]["cloud_name"],
        "pre-existing-ec"
    );

    let sr_admin = client
        .request("GET", "/api/v1/search?q=pre-existing-ec", "tok_admin", None)
        .await;
    assert_eq!(sr_admin.status, 200);
    assert_eq!(
        sr_admin.body["unassigned_resources"]
            .as_array()
            .unwrap()
            .len(),
        1
    );

    // Super-admin claims `pre-existing-ec` for user_b -> default destroy_protected = true.
    let claim_res = client
        .request(
            "POST",
            &format!("/api/v1/unassigned-resources/{pre_inst_id}/claim"),
            "tok_admin",
            Some(json!({
                "owner_user_id": seed.user_b_id.to_string(),
                "alias": "claimed-for-b"
            })),
        )
        .await;
    assert_eq!(claim_res.status, 200);
    assert_eq!(claim_res.body["protection_locked"], true);
    assert_eq!(claim_res.body["owner_user_id"], seed.user_b_id.to_string());

    // Now user B sees `claimed-for-b` in search, while user A does NOT.
    let sr_b_after = client
        .request("GET", "/api/v1/search?q=claimed-for-b", "tok_b", None)
        .await;
    assert_eq!(sr_b_after.body["results"].as_array().unwrap().len(), 1);

    let sr_a_after = client
        .request("GET", "/api/v1/search?q=claimed-for-b", "tok_a", None)
        .await;
    assert_eq!(sr_a_after.body["results"].as_array().unwrap().len(), 0);

    pools.close().await;
    admin_pool.close().await;
    pg.cleanup().await;
    Ok(())
}

#[tokio::test]
async fn c05_aws02_suspected_missing_and_region_fault_safety() -> anyhow::Result<()> {
    let pg = EphemeralPg::start().await?;
    let (admin_pool, pools) = pg.connect_pools().await?;
    let seed = seed_c05_users_and_accounts(&admin_pool).await?;

    let now = Utc::now();
    let sim = Arc::new(SimAwsSuite::new(now));
    sim.seed_instance(
        "111122223333",
        make_sim_instance("us-east-1", "e1-keep", "nano_3_0", 51),
    );
    sim.seed_instance(
        "111122223333",
        make_sim_instance("us-east-1", "e1-transient-miss", "nano_3_0", 52),
    );
    sim.seed_instance(
        "111122223333",
        make_sim_instance("us-east-1", "e1-really-deleted", "nano_3_0", 53),
    );
    sim.seed_instance(
        "111122223333",
        make_sim_instance("us-west-2", "w2-keep-1", "nano_3_0", 54),
    );

    let provider = Arc::new(CoreTraitInventoryProvider::new(
        Arc::clone(&sim),
        Arc::clone(&sim),
    ));
    let repo = C05Repo::with_scanner_pool(pools.app.clone(), pools.scanner.clone());
    let cfg = InventorySyncConfig::default();

    // Initial full sync succeeds across regions.
    sync_and_reconcile_account(
        &repo,
        Arc::clone(&provider),
        &base_cloud_ctx(seed.account_id),
        &cfg,
        now,
    )
    .await?;

    // Inject AccessDenied on us-west-2 GetInstances: existing w2-keep-1 MUST stay intact!
    sim.inject_scoped_fault(
        FaultTarget::operation("GetInstances").with_region("us-west-2"),
        SimFault::AccessDenied,
    );

    let res_fault = sync_and_reconcile_account(
        &repo,
        Arc::clone(&provider),
        &base_cloud_ctx(seed.account_id),
        &cfg,
        now + ChronoDuration::minutes(5),
    )
    .await?;
    assert!(res_fault.regions_failed >= 1);

    let w2_deleted: Option<chrono::DateTime<Utc>> = sqlx::query_scalar(
        "SELECT deleted_at FROM instances WHERE cloud_account_id = $1 AND cloud_name = 'w2-keep-1'",
    )
    .bind(seed.account_id)
    .fetch_one(&admin_pool)
    .await?;
    assert!(
        w2_deleted.is_none(),
        "failed region must preserve existing instances"
    );

    let admin_ctx = DbContext::for_user(seed.admin_id, Role::SuperAdmin);
    let sync_status = repo
        .get_account_sync_status(&admin_ctx, AccountId::from_uuid(seed.account_id))
        .await?;
    let w2_prog = sync_status
        .regions
        .iter()
        .find(|r| r.region == "us-west-2")
        .unwrap();
    assert_eq!(w2_prog.status, "failed");
    assert!(!w2_prog.retryable, "AccessDenied should be non-retryable");
    assert!(
        w2_prog.last_success_at.is_some(),
        "previous last_success_at must be preserved"
    );

    // Inject mid-pagination Throttling on us-west-2 page 2 (with 2 instances and page_size=1)
    // -> page 1 succeeds, page 2 throttles -> incomplete scan MUST preserve all existing instances and be retryable!
    sim.set_page_size(1);
    sim.seed_instance(
        "111122223333",
        make_sim_instance("us-west-2", "w2-keep-2", "nano_3_0", 55),
    );
    sim.inject_scoped_fault(
        FaultTarget::operation("GetInstances")
            .with_region("us-west-2")
            .with_page(2),
        SimFault::Throttle,
    );
    sync_and_reconcile_account(
        &repo,
        Arc::clone(&provider),
        &base_cloud_ctx(seed.account_id),
        &cfg,
        now + ChronoDuration::minutes(10),
    )
    .await?;
    let w2_count: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM instances WHERE cloud_account_id = $1 AND region = 'us-west-2' AND deleted_at IS NULL",
    )
    .bind(seed.account_id)
    .fetch_one(&admin_pool)
    .await?;
    assert_eq!(
        w2_count, 1,
        "mid-page failure must preserve existing w2-keep-1 without creating/deleting"
    );
    let sync_status_2 = repo
        .get_account_sync_status(&admin_ctx, AccountId::from_uuid(seed.account_id))
        .await?;
    let w2_prog_2 = sync_status_2
        .regions
        .iter()
        .find(|r| r.region == "us-west-2")
        .unwrap();
    assert!(w2_prog_2.retryable, "Throttled failure must be retryable");
    sim.set_page_size(50);

    // Now test two-phase missing-item verification in us-east-1!
    // Delete `e1-really-deleted` from SimAwsSuite; simulate transient list omission on `e1-transient-miss`
    // by deleting via direct sim or testing Phase 1 + Phase 2 separately:
    let ctx_e1 = base_cloud_ctx(seed.account_id);
    // Delete `e1-really-deleted` on cloud:
    use cp_core::LightsailClient as _;
    sim.delete_instance(&ctx_e1, "e1-really-deleted", false)
        .await?;

    // Inject transient GetInstance failure on `e1-really-deleted` first -> MUST stay `suspected_missing`, NOT archived!
    sim.inject_scoped_fault(
        FaultTarget::operation("GetInstance").with_target("e1-really-deleted"),
        SimFault::Throttle,
    );
    sync_and_reconcile_account(
        &repo,
        Arc::clone(&provider),
        &base_cloud_ctx(seed.account_id),
        &cfg,
        now + ChronoDuration::minutes(15),
    )
    .await?;

    let state_before_confirm: (String, Option<chrono::DateTime<Utc>>) = sqlx::query_as(
        "SELECT lifecycle_state, deleted_at FROM instances WHERE cloud_account_id = $1 AND cloud_name = 'e1-really-deleted'",
    )
    .bind(seed.account_id)
    .fetch_one(&admin_pool)
    .await?;
    assert_eq!(state_before_confirm.0, "suspected_missing");
    assert!(state_before_confirm.1.is_none());

    // Next sync without GetInstance fault: GetInstance returns NotFound -> NOW archived!
    sync_and_reconcile_account(
        &repo,
        Arc::clone(&provider),
        &base_cloud_ctx(seed.account_id),
        &cfg,
        now + ChronoDuration::minutes(20),
    )
    .await?;

    let state_after_confirm: (String, Option<chrono::DateTime<Utc>>, Option<String>) = sqlx::query_as(
        "SELECT lifecycle_state, deleted_at, tombstone_reason FROM instances WHERE cloud_account_id = $1 AND cloud_name = 'e1-really-deleted'",
    )
    .bind(seed.account_id)
    .fetch_one(&admin_pool)
    .await?;
    assert_eq!(state_after_confirm.0, "deleted");
    assert!(state_after_confirm.1.is_some());
    assert_eq!(
        state_after_confirm.2.as_deref(),
        Some("missing_verified_by_get_instance")
    );

    // Also verify `e1-transient-miss`: if Phase 1 marks it `suspected_missing` (simulated via RegionSyncInput omitting it)
    // and Phase 2 `GetInstance` finds it still exists, it is restored to `active`!
    let e1_tm_id: Uuid = sqlx::query_scalar(
        "SELECT id FROM instances WHERE cloud_account_id = $1 AND cloud_name = 'e1-transient-miss'",
    )
    .bind(seed.account_id)
    .fetch_one(&admin_pool)
    .await?;
    sqlx::query("UPDATE instances SET lifecycle_state = 'suspected_missing', suspected_missing_since = now() WHERE id = $1")
        .bind(e1_tm_id)
        .execute(&admin_pool)
        .await?;

    // Sync sees `e1-transient-miss` again -> restored to `active` with `suspected_missing_since = NULL`.
    sync_and_reconcile_account(
        &repo,
        Arc::clone(&provider),
        &base_cloud_ctx(seed.account_id),
        &cfg,
        now + ChronoDuration::minutes(25),
    )
    .await?;
    let restored: (String, Option<chrono::DateTime<Utc>>) = sqlx::query_as(
        "SELECT lifecycle_state, suspected_missing_since FROM instances WHERE id = $1",
    )
    .bind(e1_tm_id)
    .fetch_one(&admin_pool)
    .await?;
    assert_eq!(restored.0, "active");
    assert!(restored.1.is_none());

    // Verify per-region retry HTTP endpoint works for super_admin.
    let mut auth = TokenMapAuthenticator::default();
    auth.tokens.insert(
        "tok_admin".to_string(),
        make_principal(seed.admin_id, "admin_c05", Role::SuperAdmin, true),
    );
    let client = spawn_c05_server(auth, C05RouteState::new(repo.clone())).await;
    let retry_res = client
        .request(
            "POST",
            &format!(
                "/api/v1/accounts/{}/regions/us-west-2/retry",
                seed.account_id
            ),
            "tok_admin",
            None,
        )
        .await;
    assert_eq!(retry_res.status, 202);

    pools.close().await;
    admin_pool.close().await;
    pg.cleanup().await;
    Ok(())
}

#[tokio::test]
async fn c05_aws02_unmonitored_state_preserved_across_syncs() -> anyhow::Result<()> {
    let pg = EphemeralPg::start().await?;
    let (admin_pool, pools) = pg.connect_pools().await?;
    let seed = seed_c05_users_and_accounts(&admin_pool).await?;

    let now = Utc::now();
    let sim = Arc::new(SimAwsSuite::new(now));
    sim.seed_instance(
        "111122223333",
        make_sim_instance("us-east-1", "e1-unmonitored", "nano_3_0", 71),
    );

    let provider = Arc::new(CoreTraitInventoryProvider::new(
        Arc::clone(&sim),
        Arc::clone(&sim),
    ));
    let repo = C05Repo::with_scanner_pool(pools.app.clone(), pools.scanner.clone());
    let cfg = InventorySyncConfig::default();

    sync_and_reconcile_account(
        &repo,
        Arc::clone(&provider),
        &base_cloud_ctx(seed.account_id),
        &cfg,
        now,
    )
    .await?;

    // Mark instance `unmonitored` (`monitoring_excluded = true`).
    sqlx::query(
        "UPDATE instances SET monitoring_excluded = true, lifecycle_state = 'unmonitored', power_state = 'unmonitored'
         WHERE cloud_account_id = $1 AND cloud_name = 'e1-unmonitored'",
    )
    .bind(seed.account_id)
    .execute(&admin_pool)
    .await?;

    // Re-sync while AWS still reports Running.
    sync_and_reconcile_account(
        &repo,
        Arc::clone(&provider),
        &base_cloud_ctx(seed.account_id),
        &cfg,
        now + ChronoDuration::minutes(30),
    )
    .await?;

    let row: (bool, String, String) = sqlx::query_as(
        "SELECT monitoring_excluded, lifecycle_state, power_state
         FROM instances WHERE cloud_account_id = $1 AND cloud_name = 'e1-unmonitored'",
    )
    .bind(seed.account_id)
    .fetch_one(&admin_pool)
    .await?;
    assert!(row.0, "monitoring_excluded must remain true across syncs");
    assert_eq!(row.1, "unmonitored");
    assert_eq!(row.2, "unmonitored");

    pools.close().await;
    admin_pool.close().await;
    pg.cleanup().await;
    Ok(())
}

#[tokio::test]
async fn c05_aws02_service_quotas_fallback_to_unknown_and_rls() -> anyhow::Result<()> {
    let pg = EphemeralPg::start().await?;
    let (admin_pool, pools) = pg.connect_pools().await?;
    let seed = seed_c05_users_and_accounts(&admin_pool).await?;

    let now = Utc::now();
    let sim = Arc::new(SimAwsSuite::new(now));
    sim.seed_instance(
        "111122223333",
        make_sim_instance("us-east-1", "e1-q-inst", "nano_3_0", 81),
    );
    sim.seed_instance(
        "111122223333",
        make_sim_instance("us-west-2", "w2-q-inst", "nano_3_0", 82),
    );

    // us-east-1 returns L-4259AF9B = 20 and L-BBF0F260 = 5; us-west-2 denies ServiceQuotas!
    sim.seed_service_quota(
        "111122223333",
        "us-east-1",
        "lightsail",
        ServiceQuotaItem {
            quota_code: QUOTA_CODE_RUNNING_VCPUS.to_string(),
            quota_name: "Running instance vCPUs per Region".to_string(),
            value: Some(20.0),
            adjustable: true,
        },
    );
    sim.seed_service_quota(
        "111122223333",
        "us-east-1",
        "lightsail",
        ServiceQuotaItem {
            quota_code: QUOTA_CODE_STATIC_IPS.to_string(),
            quota_name: "Static IPs per Region".to_string(),
            value: Some(5.0),
            adjustable: true,
        },
    );
    sim.inject_scoped_fault(
        FaultTarget::operation("ListServiceQuotas").with_region("us-west-2"),
        SimFault::AccessDenied,
    );

    let provider = Arc::new(CoreTraitInventoryProvider::new(
        Arc::clone(&sim),
        Arc::clone(&sim),
    ));
    let repo = C05Repo::with_scanner_pool(pools.app.clone(), pools.scanner.clone());
    sync_and_reconcile_account(
        &repo,
        provider,
        &base_cloud_ctx(seed.account_id),
        &InventorySyncConfig::default(),
        now,
    )
    .await?;

    // Claim e1-q-inst for user_b (user_b has allowed_regions = ['us-east-1']).
    let e1_q_id: Uuid = sqlx::query_scalar(
        "SELECT id FROM instances WHERE cloud_account_id = $1 AND cloud_name = 'e1-q-inst'",
    )
    .bind(seed.account_id)
    .fetch_one(&admin_pool)
    .await?;
    let admin_ctx = DbContext::for_user(seed.admin_id, Role::SuperAdmin);
    repo.claim_unassigned_resource(
        &admin_ctx,
        e1_q_id,
        seed.user_b_id,
        None,
        true,
        seed.admin_id,
        "req_claim_q",
    )
    .await?;

    let mut auth = TokenMapAuthenticator::default();
    auth.tokens.insert(
        "tok_admin".to_string(),
        make_principal(seed.admin_id, "admin_c05", Role::SuperAdmin, true),
    );
    auth.tokens.insert(
        "tok_b".to_string(),
        make_principal(seed.user_b_id, "user_b_c05", Role::Member, true),
    );
    let client = spawn_c05_server(auth, C05RouteState::new(repo.clone())).await;

    // Quotas endpoint: us-east-1 is known, us-west-2 cleanly falls back to `unknown` (`limit_value = null`).
    let q_res = client
        .request(
            "GET",
            &format!("/api/v1/accounts/{}/quotas", seed.account_id),
            "tok_admin",
            None,
        )
        .await;
    assert_eq!(q_res.status, 200);
    let quotas = q_res.body["quotas"].as_array().unwrap();
    let e1_vcpu = quotas
        .iter()
        .find(|q| q["region"] == "us-east-1" && q["quota_code"] == QUOTA_CODE_RUNNING_VCPUS)
        .unwrap();
    assert_eq!(e1_vcpu["is_unknown"], false);
    assert_eq!(e1_vcpu["status"], "known");
    assert_eq!(e1_vcpu["limit_value"], 20.0);

    let w2_vcpu = quotas
        .iter()
        .find(|q| q["region"] == "us-west-2" && q["quota_code"] == QUOTA_CODE_RUNNING_VCPUS)
        .unwrap();
    assert_eq!(w2_vcpu["is_unknown"], true);
    assert_eq!(w2_vcpu["status"], "unknown");
    assert!(
        w2_vcpu["limit_value"].is_null(),
        "unavailable quota must be null, never 0"
    );

    // User B only has allowed_regions = ['us-east-1'] -> sees only us-east-1 in /regions!
    let reg_b = client
        .request(
            "GET",
            &format!("/api/v1/accounts/{}/regions", seed.account_id),
            "tok_b",
            None,
        )
        .await;
    assert_eq!(reg_b.status, 200);
    let reg_list = reg_b.body.as_array().unwrap();
    assert_eq!(reg_list.len(), 1);
    assert_eq!(reg_list[0]["region"], "us-east-1");
    assert_eq!(reg_list[0]["instance_count"], 1);

    // User B querying an ungranted account gets 404 under Forced RLS!
    let ungranted_res = client
        .request(
            "GET",
            &format!("/api/v1/accounts/{}/regions", seed.ungranted_account_id),
            "tok_b",
            None,
        )
        .await;
    assert_eq!(ungranted_res.status, 404);

    pools.close().await;
    admin_pool.close().await;
    pg.cleanup().await;
    Ok(())
}
