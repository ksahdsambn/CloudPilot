use super::harness::loopback_validator;
use cp_core::{
    DnsProvider, DnsProviderKind, DnsRecordType, DnsSyncState, DnsUpsertRequest,
    DnsWithdrawRequest, ErrorCode,
};
use cp_providers::dns::alidns::{AlidnsConfig, AlidnsDnsProvider};
use cp_providers::dns::core::{classify_dns_error, DnsErrorClass};
use cp_sim::http_mock::HttpFault;
use cp_sim::MockAlidnsServer;
use std::sync::Arc;

fn make_alidns_provider(base_url: &str, key_id: &str, secret: &str) -> AlidnsDnsProvider {
    let cfg = AlidnsConfig::new(key_id, secret)
        .with_endpoint_url(base_url)
        .with_egress_validator(Arc::new(loopback_validator()));
    AlidnsDnsProvider::new(cfg).expect("valid alidns config")
}

#[tokio::test]
async fn dns_alidns() -> anyhow::Result<()> {
    let ali = MockAlidnsServer::start().await;
    let valid_id = "LTAI5tE06ValidKeyId";
    let valid_secret = "AliE06ValidSecretKey987654";

    // 1. Wrong signing credentials -> PermanentAuth classification & zero secret leak
    let wrong_secret = "AliE06WrongSecretKey000";
    ali.inject_fault(HttpFault::CustomResponse {
        status: 400,
        body: serde_json::json!({
            "RequestId": "ali-e06-auth",
            "Code": "SignatureDoesNotMatch",
            "Message": "Specified signature is not matched."
        })
        .to_string(),
    });
    let bad_provider = make_alidns_provider(ali.base_url(), valid_id, wrong_secret);
    let auth_err = bad_provider
        .list_zones()
        .await
        .expect_err("wrong signature must fail");
    assert_eq!(auth_err.code, ErrorCode::ProviderAccessDenied);
    assert_eq!(
        classify_dns_error(&auth_err),
        DnsErrorClass::NonRetryableAuth
    );
    assert!(!auth_err.message.contains(wrong_secret));

    // 2. Valid credentials: config validation, zone listing, query, dry-run / health check
    let provider = make_alidns_provider(ali.base_url(), valid_id, valid_secret);
    assert_eq!(provider.kind(), DnsProviderKind::Alidns);
    provider.health_check().await?;
    let zones = provider.list_zones().await?;
    assert!(zones.iter().any(|z| z.zone_name == "example.test"));

    let empty_recs = provider
        .query_records(
            "example.test",
            "ali-node.example.test",
            &[DnsRecordType::A, DnsRecordType::AAAA],
        )
        .await?;
    assert!(empty_recs.is_empty());

    // 3. Create A + AAAA records
    let a_res = provider
        .upsert_record_members(&DnsUpsertRequest {
            zone: "example.test".to_string(),
            fqdn: "ali-node.example.test".to_string(),
            record_type: DnsRecordType::A,
            desired_values: vec!["198.51.100.31".to_string()],
            ttl: 600,
            proxied: false,
            expected_version: None,
        })
        .await?;
    assert_eq!(a_res.status, DnsSyncState::Synced);
    let rec_id = a_res.provider_record_id.clone().expect("RecordId");
    let ver1 = a_res.new_version.clone().expect("version");

    let aaaa_res = provider
        .upsert_record_members(&DnsUpsertRequest {
            zone: "example.test".to_string(),
            fqdn: "ali-node.example.test".to_string(),
            record_type: DnsRecordType::AAAA,
            desired_values: vec!["2001:db8::31".to_string()],
            ttl: 600,
            proxied: false,
            expected_version: None,
        })
        .await?;
    assert_eq!(aaaa_res.status, DnsSyncState::Synced);

    // 4. Update A record value & TTL, readback, and withdraw
    let upd = provider
        .upsert_record_members(&DnsUpsertRequest {
            zone: "example.test".to_string(),
            fqdn: "ali-node.example.test".to_string(),
            record_type: DnsRecordType::A,
            desired_values: vec!["198.51.100.32".to_string()],
            ttl: 120,
            proxied: false,
            expected_version: Some(ver1),
        })
        .await?;
    assert_eq!(upd.status, DnsSyncState::Synced);
    assert_eq!(upd.provider_record_id.as_deref(), Some(rec_id.as_str()));

    let readback = provider
        .query_records(
            "example.test",
            "ali-node.example.test",
            &[DnsRecordType::A, DnsRecordType::AAAA],
        )
        .await?;
    assert_eq!(readback.len(), 2);
    let a_read = readback
        .iter()
        .find(|r| r.record_type == DnsRecordType::A)
        .expect("A readback");
    assert_eq!(a_read.value, "198.51.100.32");
    assert_eq!(a_read.ttl, 120);

    let wd_a = provider
        .withdraw_record_members(&DnsWithdrawRequest {
            zone: "example.test".to_string(),
            fqdn: "ali-node.example.test".to_string(),
            record_type: DnsRecordType::A,
            remove_values: vec!["198.51.100.32".to_string()],
            expected_version: None,
        })
        .await?;
    assert_eq!(wd_a.status, DnsSyncState::Withdrawn);

    let after = provider
        .query_records("example.test", "ali-node.example.test", &[DnsRecordType::A])
        .await?;
    assert!(after.is_empty());

    Ok(())
}
