use super::harness::{
    loopback_validator, make_principal, make_test_cipher, seed_e06_fixture, EphemeralPg,
};
use chrono::{Duration as ChronoDuration, Utc};
use cp_core::{
    AuthIdentityType, Clock, CoreError, CoreResult, DnsBindingStatus, DnsPropagationStatus,
    DnsProvider, DnsProviderKind, DnsRecordMode, DnsRecordType, DnsRemoteRecord, DnsSyncResult,
    DnsUpsertRequest, DnsWithdrawRequest, DnsZoneInfo, ErrorCode, Role,
};
use cp_db::db::DbPools;
use cp_db::repos::d10::{
    CreateDnsBindingDbInput, CreateDnsProviderDbInput, CreateDnsZoneDbInput, D10Repo,
    DnsBindingSyncStateUpdate, PutDnsZoneGrantDbInput,
};
use cp_providers::dns::cloudflare::{CloudflareDnsConfig, CloudflareDnsProvider};
use cp_providers::dns::core::{
    ConflictResolutionMode, DnsOrchestrator, DnsRetryPolicy, DualstackMissingIpPolicy,
    ReconcileBindingRequest,
};
use cp_providers::egress::DnsResolver;
use cp_sim::{MockCloudflareServer, SimClock};
use serde_json::json;
use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicUsize, Ordering};
use tokio::task::yield_now;

/// Simulated recursive DNS resolver returning stale cached IP for the first 2 probes,
/// and the updated IP on the 3rd probe (after TTL expires on SimClock).
#[derive(Debug)]
struct StaleCacheDnsResolver {
    probes: AtomicUsize,
    old_ip: IpAddr,
    new_ip: IpAddr,
}

#[cp_http::common::async_trait]
impl DnsResolver for StaleCacheDnsResolver {
    async fn resolve(&self, _host: &str, port: u16) -> CoreResult<Vec<SocketAddr>> {
        let n = self.probes.fetch_add(1, Ordering::SeqCst);
        let ip = if n < 2 { self.old_ip } else { self.new_ip };
        Ok(vec![SocketAddr::new(ip, port)])
    }
}

/// Failing DNS adapter to verify `WriteFailed` classification vs `WaitingCache`.
struct FailingDnsProvider;

#[cp_http::common::async_trait]
impl DnsProvider for FailingDnsProvider {
    fn kind(&self) -> DnsProviderKind {
        DnsProviderKind::Cloudflare
    }
    async fn health_check(&self) -> CoreResult<()> {
        Ok(())
    }
    async fn list_zones(&self) -> CoreResult<Vec<DnsZoneInfo>> {
        Ok(vec![DnsZoneInfo {
            zone_id: "z1".into(),
            zone_name: "example.test".into(),
        }])
    }
    async fn query_records(
        &self,
        _zone: &str,
        _fqdn: &str,
        _types: &[DnsRecordType],
    ) -> CoreResult<Vec<DnsRemoteRecord>> {
        Ok(vec![])
    }
    async fn upsert_record_members(&self, _req: &DnsUpsertRequest) -> CoreResult<DnsSyncResult> {
        Err(CoreError::new(
            ErrorCode::InternalError,
            "upstream provider write failed (503)",
        ))
    }
    async fn withdraw_record_members(
        &self,
        _req: &DnsWithdrawRequest,
    ) -> CoreResult<DnsSyncResult> {
        Err(CoreError::new(ErrorCode::InternalError, "write failed"))
    }
}

#[tokio::test]
async fn dns_readback_propagation() -> anyhow::Result<()> {
    let pg = EphemeralPg::start().await?;
    let admin_pool = pg.connect_admin_and_migrate().await?;
    let seed = seed_e06_fixture(&admin_pool).await?;
    let pools = DbPools::connect_and_verify(&pg.pools_config()?).await?;

    let t0 = Utc::now();
    let clock = SimClock::new(t0);
    let cf_mock = MockCloudflareServer::start().await;
    let cf_provider = CloudflareDnsProvider::new(
        CloudflareDnsConfig::new("cf-prop-token")
            .with_base_url(cf_mock.base_url())
            .with_egress_validator(loopback_validator()),
    )?;

    let target_ip: IpAddr = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10));
    let stale_ip: IpAddr = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1));
    let resolver = StaleCacheDnsResolver {
        probes: AtomicUsize::new(0),
        old_ip: stale_ip,
        new_ip: target_ip,
    };

    let orch = DnsOrchestrator::new();
    let req = ReconcileBindingRequest {
        zone: "example.test".to_string(),
        fqdn: "prop.example.test".to_string(),
        record_mode: DnsRecordMode::AOnly,
        ttl: 60,
        proxied: false,
        ipv4: Some(target_ip),
        ipv6_addresses: vec![],
        managed_records: vec![],
        expected_version: None,
        dualstack_policy: DualstackMissingIpPolicy::Reject422,
        rollback_on_partial_failure: false,
        conflict_resolution: ConflictResolutionMode::StrictReject,
        preserve_shared_recordset: true,
        retry_policy: DnsRetryPolicy {
            max_attempts: 1,
            ..Default::default()
        },
    };

    // 1. Write succeeds & API readback matches, while recursive DNS still caches stale IP -> WaitingCache
    let outcome_ok = orch.reconcile_binding(&cf_provider, &req).await?;
    assert_eq!(outcome_ok.binding_status, DnsBindingStatus::Synced);
    assert_eq!(
        outcome_ok.propagation_status,
        DnsPropagationStatus::WaitingCache
    );
    assert!(outcome_ok.a_outcome.as_ref().unwrap().api_readback_ok);

    // Persist binding & record API readback without propagation timestamp in PG17
    let repo = D10Repo::new(pools.app.clone()).with_system_pool(pools.system.clone());
    let cipher = make_test_cipher();
    let admin_p = make_principal(
        seed.admin_id,
        "admin_e06",
        Role::SuperAdmin,
        AuthIdentityType::ApiToken,
        vec!["*".into()],
        Some(seed.admin_tok_id),
    );
    let alice_p = make_principal(
        seed.alice_id,
        "alice_e06",
        Role::Member,
        AuthIdentityType::ApiToken,
        vec!["*".into()],
        Some(seed.alice_tok_id),
    );

    let encrypted = cipher.encrypt(
        b"dns_provider:credentials:v1",
        &serde_json::to_vec(&BTreeMap::from([("api_token", "cf-prop-token")]))?,
    )?;
    let prov = repo
        .create_provider(
            &admin_p,
            CreateDnsProviderDbInput {
                owner_user_id: None,
                is_admin_managed: true,
                name: "Prop CF".to_string(),
                provider_type: DnsProviderKind::Cloudflare,
                endpoint_url: Some(cf_mock.base_url().to_string()),
                masked_config: BTreeMap::from([("api_token".to_string(), "cf****en".to_string())]),
                extra_config: json!({}),
                encrypted_secrets: encrypted,
                enabled: true,
            },
        )
        .await?;
    let zone = repo
        .create_dns_zone(
            &admin_p,
            CreateDnsZoneDbInput {
                provider_id: prov.id,
                zone_name: "example.test".to_string(),
                allowed_suffixes: vec![
                    "prop.example.test".to_string(),
                    "fail.example.test".to_string(),
                ],
                max_records: Some(10),
                enabled: true,
            },
        )
        .await?;
    let _grant = repo
        .put_zone_grant(
            &admin_p,
            zone.id,
            seed.alice_id,
            PutDnsZoneGrantDbInput {
                allowed_subdomain_suffixes: vec!["prop".to_string(), "fail".to_string()],
                max_records: 10,
                allowed_operations: vec![
                    "create".to_string(),
                    "update".to_string(),
                    "delete".to_string(),
                ],
                status: cp_core::GrantStatus::Active,
            },
        )
        .await?;
    let binding = repo
        .create_binding(
            &alice_p,
            CreateDnsBindingDbInput {
                zone_id: zone.id,
                instance_id: seed.alice_instance_id,
                fqdn: "prop.example.test".to_string(),
                record_mode: DnsRecordMode::AOnly,
                ttl: 60,
                dns_group: "default".to_string(),
                proxied: false,
                naming_template: None,
                sync_on_events: true,
                withdraw_on_stop_or_delete: true,
            },
            |_, _, _, _| Ok(()),
        )
        .await?;

    let waiting_rec = repo
        .update_binding_sync_state(
            &alice_p,
            binding.id,
            DnsBindingSyncStateUpdate {
                status: outcome_ok.binding_status,
                last_a_status: Some("synced".to_string()),
                last_aaaa_status: None,
                last_api_readback_at: Some(clock.now_utc()),
                last_dns_propagated_at: None,
                conflict_diff: None,
                last_error: None,
            },
        )
        .await?
        .unwrap();
    assert_eq!(waiting_rec.status, DnsBindingStatus::Synced);
    assert_eq!(
        waiting_rec.propagation_status,
        DnsPropagationStatus::WaitingCache
    );

    // 2. First 2 DNS probes still return stale cached IP; 3rd probe (after SimClock TTL) matches new IP -> Verified
    for _ in 0..2 {
        let resolved = resolver.resolve("prop.example.test", 443).await?;
        assert_ne!(resolved[0].ip(), target_ip);
        clock.advance(ChronoDuration::seconds(30));
        yield_now().await;
    }
    let resolved_final = resolver.resolve("prop.example.test", 443).await?;
    assert_eq!(resolved_final[0].ip(), target_ip);

    let verified_rec = repo
        .update_binding_sync_state(
            &alice_p,
            binding.id,
            DnsBindingSyncStateUpdate {
                status: DnsBindingStatus::Synced,
                last_a_status: Some("synced".to_string()),
                last_aaaa_status: None,
                last_api_readback_at: Some(t0),
                last_dns_propagated_at: Some(clock.now_utc()),
                conflict_diff: None,
                last_error: None,
            },
        )
        .await?
        .unwrap();
    assert_eq!(
        verified_rec.propagation_status,
        DnsPropagationStatus::Verified
    );
    assert!(verified_rec.last_dns_propagated_at.is_some());

    // 3. Contrast with real API write failure -> WriteFailed
    let fail_outcome = orch.reconcile_binding(&FailingDnsProvider, &req).await?;
    assert_eq!(fail_outcome.binding_status, DnsBindingStatus::Error);
    assert_eq!(
        fail_outcome.propagation_status,
        DnsPropagationStatus::WriteFailed
    );

    let failed_binding = repo
        .create_binding(
            &alice_p,
            CreateDnsBindingDbInput {
                zone_id: zone.id,
                instance_id: seed.alice_instance_id,
                fqdn: "fail.example.test".to_string(),
                record_mode: DnsRecordMode::AOnly,
                ttl: 60,
                dns_group: "default".to_string(),
                proxied: false,
                naming_template: None,
                sync_on_events: true,
                withdraw_on_stop_or_delete: true,
            },
            |_, _, _, _| Ok(()),
        )
        .await?;
    let write_failed_rec = repo
        .update_binding_sync_state(
            &alice_p,
            failed_binding.id,
            DnsBindingSyncStateUpdate {
                status: DnsBindingStatus::Error,
                last_a_status: Some("failed".to_string()),
                last_aaaa_status: None,
                last_api_readback_at: None,
                last_dns_propagated_at: None,
                conflict_diff: None,
                last_error: fail_outcome.last_error,
            },
        )
        .await?
        .unwrap();
    assert_eq!(
        write_failed_rec.propagation_status,
        DnsPropagationStatus::WriteFailed
    );

    pools.close().await;
    admin_pool.close().await;
    pg.cleanup().await;
    Ok(())
}
