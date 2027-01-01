use chrono::Utc;
use cp_core::{
    AccountId, AwsAccountId, CloudCallContext, CredentialId, DnsBindingStatus, DnsProvider,
    DnsProviderKind, DnsRecordMode, DnsRecordType, DnsSyncState, ErrorCode, RequestId,
    Route53Client, Route53HostedZone, Route53RecordSet,
};
use cp_providers::dns::core::{
    classify_dns_error, DnsErrorClass, DnsOrchestrator, DnsRetryPolicy, ManagedRecordExpectation,
    WithdrawBindingRequest,
};
use cp_providers::dns::route53::Route53DnsProvider;
use cp_sim::{SimAwsSuite, SimFault};
use std::sync::Arc;
use uuid::Uuid;

#[tokio::test]
async fn dns_route53() -> anyhow::Result<()> {
    let sim = Arc::new(SimAwsSuite::new(Utc::now()));
    let ctx = CloudCallContext {
        account_id: AccountId(Uuid::new_v4()),
        aws_account_id: AwsAccountId("111122223333".to_string()),
        region: "us-east-1".to_string(),
        credential_id: CredentialId(Uuid::new_v4()),
        credential_version: 1,
        request_id: RequestId::new(),
    };

    sim.seed_hosted_zone(
        &ctx.aws_account_id.0,
        Route53HostedZone {
            id: "ZTEST123".to_string(),
            name: "example.test.".to_string(),
            is_private: false,
        },
    );
    // Pre-existing unmanaged member 198.51.100.99 in the same A recordset
    sim.upsert_record_set(
        &ctx,
        "ZTEST123",
        &Route53RecordSet {
            name: "shared.example.test.".to_string(),
            record_type: DnsRecordType::A,
            ttl: 60,
            values: vec!["198.51.100.99".to_string()],
        },
    )
    .await?;

    let provider = Route53DnsProvider::new(Arc::clone(&sim) as Arc<dyn Route53Client>, ctx.clone());
    assert_eq!(provider.kind(), DnsProviderKind::Route53);

    // 1. Verify configuration & query existing unmanaged member
    provider.health_check().await?;
    let zones = provider.list_zones().await?;
    assert!(zones.iter().any(|z| z.zone_id == "ZTEST123"));
    let initial = provider
        .query_records("ZTEST123", "shared.example.test", &[DnsRecordType::A])
        .await?;
    assert_eq!(initial.len(), 1);
    assert_eq!(initial[0].value, "198.51.100.99");

    // 2. Append managed member 198.51.100.20 while preserving unmanaged 198.51.100.99
    let shared_ver = initial[0].version.clone();
    let upsert_res = provider
        .upsert_shared_member_preserving_others(
            "ZTEST123",
            "shared.example.test",
            DnsRecordType::A.into(),
            &[],
            &["198.51.100.20".to_string()],
            60,
            shared_ver.as_deref(),
        )
        .await?;
    assert_eq!(upsert_res.status, DnsSyncState::Synced);
    let orch = DnsOrchestrator::new();

    // 3. Readback confirms unmanaged 198.51.100.99 and managed 198.51.100.20 coexist
    let both = provider
        .query_records("ZTEST123", "shared.example.test", &[DnsRecordType::A])
        .await?;
    let vals: Vec<&str> = both.iter().map(|r| r.value.as_str()).collect();
    assert!(vals.contains(&"198.51.100.99"));
    assert!(vals.contains(&"198.51.100.20"));

    // 4. Withdraw ONLY managed member 198.51.100.20, preserving 198.51.100.99
    let wd = orch
        .withdraw_binding(
            &provider,
            &WithdrawBindingRequest {
                zone: "example.test".to_string(),
                fqdn: "shared.example.test".to_string(),
                record_mode: DnsRecordMode::AOnly,
                managed_records: vec![ManagedRecordExpectation {
                    record_type: DnsRecordType::A,
                    provider_record_id: None,
                    expected_value: Some("198.51.100.20".parse()?),
                    last_known_value: Some("198.51.100.20".parse()?),
                    is_managed: true,
                }],
                preserve_shared_recordset: false,
                expected_version: None,
                retry_policy: DnsRetryPolicy {
                    max_attempts: 1,
                    ..Default::default()
                },
            },
        )
        .await?;
    assert_eq!(wd.binding_status, DnsBindingStatus::Withdrawn);

    let after_wd = provider
        .query_records("ZTEST123", "shared.example.test", &[DnsRecordType::A])
        .await?;
    assert_eq!(after_wd.len(), 1);
    assert_eq!(after_wd[0].value, "198.51.100.99");

    // 5. Verify error classification for Route53 faults
    sim.inject_fault("ListHostedZones", SimFault::AccessDenied);
    let denied = provider.list_zones().await.expect_err("AccessDenied");
    assert_eq!(denied.code, ErrorCode::ProviderAccessDenied);
    assert_eq!(classify_dns_error(&denied), DnsErrorClass::NonRetryableAuth);

    sim.inject_fault("ListHostedZones", SimFault::Throttle);
    let throttled = provider.list_zones().await.expect_err("Throttled");
    assert_eq!(throttled.code, ErrorCode::ProviderThrottled);
    assert!(matches!(
        classify_dns_error(&throttled),
        DnsErrorClass::RetryableRateLimited { .. }
    ));

    Ok(())
}
