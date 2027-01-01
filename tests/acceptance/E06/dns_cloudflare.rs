use super::harness::loopback_validator;
use cp_core::{
    DnsProvider, DnsProviderKind, DnsRecordType, DnsSyncState, DnsUpsertRequest,
    DnsWithdrawRequest, ErrorCode,
};
use cp_providers::dns::cloudflare::{CloudflareDnsConfig, CloudflareDnsProvider};
use cp_providers::dns::core::{classify_dns_error, DnsErrorClass};
use cp_sim::http_mock::HttpFault;
use cp_sim::{CloudflareDnsRecord, MockCloudflareServer};

fn make_cf_provider(base_url: &str, token: &str) -> CloudflareDnsProvider {
    let cfg = CloudflareDnsConfig::new(token)
        .with_base_url(base_url)
        .with_egress_validator(loopback_validator());
    CloudflareDnsProvider::new(cfg).expect("valid cloudflare config")
}

#[tokio::test]
async fn dns_cloudflare() -> anyhow::Result<()> {
    let mock = MockCloudflareServer::start().await;
    let valid_token = "cf-e06-valid-token-abc";
    mock.set_expected_token(Some(valid_token.to_string()));

    // Seed unmanaged TXT & MX records on the target FQDN that must remain untouched
    mock.seed_record(CloudflareDnsRecord {
        id: "cf-unmanaged-txt".to_string(),
        zone_id: "cf-zone-1".to_string(),
        zone_name: "example.test".to_string(),
        name: "cf-a.example.test".to_string(),
        record_type: "TXT".to_string(),
        content: "v=spf1 -all".to_string(),
        ttl: 300,
        proxied: false,
    });
    mock.seed_record(CloudflareDnsRecord {
        id: "cf-unmanaged-mx".to_string(),
        zone_id: "cf-zone-1".to_string(),
        zone_name: "example.test".to_string(),
        name: "cf-a.example.test".to_string(),
        record_type: "MX".to_string(),
        content: "mail.example.test".to_string(),
        ttl: 300,
        proxied: false,
    });

    // 1. Invalid token -> classified as PermanentAuth; token never leaks in error text
    let bad_secret = "cf-e06-invalid-secret-tok";
    let bad_provider = make_cf_provider(mock.base_url(), bad_secret);
    let auth_err = bad_provider
        .list_zones()
        .await
        .expect_err("invalid token must fail");
    assert!(matches!(
        auth_err.code,
        ErrorCode::Unauthorized | ErrorCode::ProviderAccessDenied
    ));
    assert_eq!(
        classify_dns_error(&auth_err),
        DnsErrorClass::NonRetryableAuth
    );
    assert!(!auth_err.message.contains(bad_secret));

    // 2. Valid token configuration & zone listing
    let provider = make_cf_provider(mock.base_url(), valid_token);
    assert_eq!(provider.kind(), DnsProviderKind::Cloudflare);
    provider.health_check().await?;
    let zones = provider.list_zones().await?;
    assert!(zones.iter().any(|z| z.zone_name == "example.test"));

    // 3. Create A record with proxied=true and verify API readback
    let created = provider
        .upsert_record_members(&DnsUpsertRequest {
            zone: "example.test".to_string(),
            fqdn: "cf-a.example.test".to_string(),
            record_type: DnsRecordType::A,
            desired_values: vec!["198.51.100.10".to_string()],
            ttl: 60,
            proxied: true,
            expected_version: None,
        })
        .await?;
    assert_eq!(created.status, DnsSyncState::Synced);
    let ver1 = created.new_version.clone().expect("version");

    let read1 = provider
        .query_records("example.test", "cf-a.example.test", &[DnsRecordType::A])
        .await?;
    assert_eq!(read1.len(), 1);
    assert_eq!(read1[0].value, "198.51.100.10");
    assert_eq!(read1[0].proxied, Some(true));

    // 4. Update to proxied=false with TTL=120 and verify API readback
    let updated = provider
        .upsert_record_members(&DnsUpsertRequest {
            zone: "example.test".to_string(),
            fqdn: "cf-a.example.test".to_string(),
            record_type: DnsRecordType::A,
            desired_values: vec!["198.51.100.10".to_string()],
            ttl: 120,
            proxied: false,
            expected_version: Some(ver1),
        })
        .await?;
    assert_eq!(updated.status, DnsSyncState::Synced);

    let read2 = provider
        .query_records("example.test", "cf-a.example.test", &[DnsRecordType::A])
        .await?;
    assert_eq!(read2.len(), 1);
    assert_eq!(read2[0].proxied, Some(false));
    assert_eq!(read2[0].ttl, 120);

    // 5. Simulate rate-limit / transient network error + dry-run (zero mutations)
    mock.inject_fault(HttpFault::RateLimit429 {
        retry_after_secs: Some(7),
        body: None,
    });
    let rl_err = provider
        .query_records("example.test", "cf-a.example.test", &[DnsRecordType::A])
        .await
        .expect_err("429 fault expected");
    assert_eq!(rl_err.code, ErrorCode::ProviderThrottled);
    assert!(matches!(
        classify_dns_error(&rl_err),
        DnsErrorClass::RetryableRateLimited { .. }
    ));

    mock.inject_fault(HttpFault::ServerError5xx {
        status: 503,
        body: None,
    });
    let tr_err = provider
        .query_records("example.test", "cf-a.example.test", &[DnsRecordType::A])
        .await
        .expect_err("503 fault expected");
    assert_eq!(
        classify_dns_error(&tr_err),
        DnsErrorClass::RetryableTransient
    );

    let snap_before_dry = mock.records_snapshot().len();
    let dry_plan = provider
        .dry_run_upsert(&DnsUpsertRequest {
            zone: "example.test".to_string(),
            fqdn: "dry-check.example.test".to_string(),
            record_type: DnsRecordType::A,
            desired_values: vec!["198.51.100.77".to_string()],
            ttl: 120,
            proxied: true,
            expected_version: None,
        })
        .await?;
    assert_eq!(dry_plan.action, "create");
    assert_eq!(mock.records_snapshot().len(), snap_before_dry);

    // 6. Withdraw managed record and confirm unmanaged TXT/MX remain untouched
    let withdrawn = provider
        .withdraw_record_members(&DnsWithdrawRequest {
            zone: "example.test".to_string(),
            fqdn: "cf-a.example.test".to_string(),
            record_type: DnsRecordType::A,
            remove_values: vec!["198.51.100.10".to_string()],
            expected_version: updated.new_version,
        })
        .await?;
    assert_eq!(withdrawn.status, DnsSyncState::Withdrawn);

    let after_a = provider
        .query_records("example.test", "cf-a.example.test", &[DnsRecordType::A])
        .await?;
    assert!(after_a.is_empty());

    let snapshot = mock.records_snapshot();
    assert!(snapshot
        .iter()
        .any(|r| r.id == "cf-unmanaged-txt" && r.record_type == "TXT"));
    assert!(snapshot
        .iter()
        .any(|r| r.id == "cf-unmanaged-mx" && r.record_type == "MX"));

    Ok(())
}
