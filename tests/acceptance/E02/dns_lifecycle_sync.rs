use crate::harness::E02Env;
use cp_core::{
    DnsRecordMode, DnsRecordType, InstancePlatform, InstancePowerState, IpAddressType,
    ResourceGenerationRef, ResourceKind,
};
use cp_providers::dns::cloudflare::{CloudflareDnsConfig, CloudflareDnsProvider};
use cp_providers::dns::core::{
    ConflictResolutionMode, DnsOrchestrator, DnsRetryPolicy, DualstackMissingIpPolicy,
    ManagedRecordExpectation, ReconcileBindingRequest,
};
use cp_providers::egress::PolicyEgressValidator;
use cp_sim::dns_mocks::MockCloudflareServer;
use cp_sim::http_mock::HttpFault;
use cp_sim::reqwest::Method;
use cp_sim::SimFault;
use serde_json::json;
use std::net::IpAddr;

#[tokio::test]
async fn dns_lifecycle_sync() -> anyhow::Result<()> {
    let env = E02Env::start().await?;
    let cf = MockCloudflareServer::start().await;

    let (_prov_id, zone_id) = env
        .setup_cf_dns_zone(
            &cf,
            "example.com",
            "zone-life",
            "cf-life-tok",
            &[".u-a.example.com"],
            20,
            &["create", "update", "delete"],
        )
        .await?;

    let inst_id = env
        .seed_instance(
            env.user_a_id,
            "us-east-1",
            "e02-dns-life",
            "dns-life",
            InstancePlatform::Linux,
            InstancePowerState::Running,
            IpAddressType::Dualstack,
            Some("198.51.100.160"),
            vec!["2001:db8::160"],
            false,
            None,
        )
        .await?;

    // 1. Create dual-stack binding with auto_withdraw_on_stop = true and manually sync.
    let bind_resp = env
        .send_bearer(
            Method::POST,
            "/api/v1/dns/bindings",
            &env.user_a_token,
            &[("Idempotency-Key", "e02-life-bind-1")],
            Some(&json!({
                "zone_id": zone_id,
                "instance_id": inst_id.0.to_string(),
                "fqdn": "life.u-a.example.com",
                "record_mode": "dualstack",
                "ttl": 300,
                "auto_withdraw_on_stop": true
            })),
        )
        .await?;
    assert_eq!(bind_resp.status, 201, "{}", bind_resp.body);
    let binding_id = bind_resp.json()?["id"].as_str().unwrap().to_string();

    let manual_sync = env
        .send_bearer(
            Method::POST,
            &format!("/api/v1/dns/bindings/{binding_id}/sync"),
            &env.user_a_token,
            &[("Idempotency-Key", "e02-life-sync-1")],
            None,
        )
        .await?;
    assert_eq!(manual_sync.status, 202, "{}", manual_sync.body);

    // 2. Rotate IP -> A record updated to new IPv4 while AAAA stays 2001:db8::160.
    let rot_resp = env
        .send_bearer(
            Method::POST,
            &format!("/api/v1/instances/{}/rotate-ip", inst_id.0),
            &env.user_a_token,
            &[("Idempotency-Key", "e02-life-rot-1")],
            Some(&json!({ "reason": "dns lifecycle test" })),
        )
        .await?;
    assert_eq!(rot_resp.status, 202, "{}", rot_resp.body);
    env.drain_jobs().await?;

    let recs_after_rot = cf.records_snapshot();
    let a_rec = recs_after_rot
        .iter()
        .find(|r| r.name == "life.u-a.example.com" && r.record_type == "A")
        .expect("A record present after rotate");
    assert_ne!(a_rec.content, "198.51.100.160");
    let rotated_ip = a_rec.content.clone();
    assert!(recs_after_rot
        .iter()
        .any(|r| r.name == "life.u-a.example.com"
            && r.record_type == "AAAA"
            && r.content == "2001:db8::160"));

    // 3. Transient DescribeInstances/GetInstances timeout -> existing DNS records MUST be preserved!
    env.aws
        .inject_fault("GetInstances", SimFault::TimeoutUnknownOutcome);
    let sync_fail = env
        .send_bearer(
            Method::POST,
            &format!("/api/v1/accounts/{}/sync", env.account_id.0),
            &env.admin_token,
            &[("Idempotency-Key", "e02-life-accsync-fail")],
            Some(&json!({ "regions": ["us-east-1"] })),
        )
        .await;
    if let Ok(r) = sync_fail {
        if r.status == 202 {
            let _ = env.drain_jobs().await;
        }
    }
    // Verify Cloudflare records untouched during transient cloud read failure!
    let recs_during_fault = cf.records_snapshot();
    assert!(recs_during_fault
        .iter()
        .any(|r| r.name == "life.u-a.example.com"
            && r.record_type == "A"
            && r.content == rotated_ip));
    assert!(recs_during_fault
        .iter()
        .any(|r| r.name == "life.u-a.example.com"
            && r.record_type == "AAAA"
            && r.content == "2001:db8::160"));

    // Also verify transient Cloudflare 500 during DNS sync preserves existing records.
    cf.inject_fault(HttpFault::ServerError5xx {
        status: 500,
        body: Some(json!({"success": false, "errors": [{"code": 500, "message": "transient"}]})),
    });
    let _ = env
        .send_bearer(
            Method::POST,
            &format!("/api/v1/dns/bindings/{binding_id}/sync"),
            &env.user_a_token,
            &[("Idempotency-Key", "e02-life-dns-500")],
            None,
        )
        .await?;
    let recs_after_cf500 = cf.records_snapshot();
    assert!(recs_after_cf500
        .iter()
        .any(|r| r.name == "life.u-a.example.com"
            && r.record_type == "A"
            && r.content == rotated_ip));

    // 4. Stop instance releasing dynamic IPv4 -> WarnAndRollback withdraws stale A record when dynamic IPv4 is gone.
    let stop_resp = env
        .send_bearer(
            Method::POST,
            &format!("/api/v1/instances/{}/stop", inst_id.0),
            &env.user_a_token,
            &[("Idempotency-Key", "e02-life-stop-1")],
            Some(&json!({})),
        )
        .await?;
    assert_eq!(stop_resp.status, 202, "{}", stop_resp.body);
    env.drain_jobs().await?;

    let validator = PolicyEgressValidator::default()
        .with_test_loopback_allowed(true)
        .with_test_http_allowed(true);
    let adapter = CloudflareDnsProvider::new(
        CloudflareDnsConfig::new("cf-life-tok")
            .with_zone_id("zone-life")
            .with_base_url(cf.base_url())
            .with_egress_validator(validator),
    )?;
    let current_a_id = cf
        .records_snapshot()
        .into_iter()
        .find(|r| r.name == "life.u-a.example.com" && r.record_type == "A")
        .map(|r| r.id);
    let orch = DnsOrchestrator::default();
    let parsed_rot_ip: IpAddr = rotated_ip.parse()?;
    let stop_outcome = orch
        .reconcile_binding(
            &adapter,
            &ReconcileBindingRequest {
                zone: "example.com".to_string(),
                fqdn: "life.u-a.example.com".to_string(),
                record_mode: DnsRecordMode::Dualstack,
                ttl: 300,
                proxied: false,
                ipv4: None,
                ipv6_addresses: vec!["2001:db8::160".parse()?],
                managed_records: vec![ManagedRecordExpectation {
                    record_type: DnsRecordType::A,
                    provider_record_id: current_a_id,
                    expected_value: Some(parsed_rot_ip),
                    last_known_value: Some(parsed_rot_ip),
                    is_managed: true,
                }],
                expected_version: None,
                dualstack_policy: DualstackMissingIpPolicy::WarnAndRollback,
                rollback_on_partial_failure: true,
                conflict_resolution: ConflictResolutionMode::OverwriteRemote,
                preserve_shared_recordset: true,
                retry_policy: DnsRetryPolicy::default(),
            },
        )
        .await?;
    assert!(!stop_outcome.warnings.is_empty());
    assert!(!cf
        .records_snapshot()
        .iter()
        .any(|r| r.name == "life.u-a.example.com" && r.record_type == "A"));

    // 5. Unbind deletes managed records; and destroying another instance with binding also withdraws managed records.
    let unbind = env
        .send_bearer(
            Method::DELETE,
            &format!("/api/v1/dns/bindings/{binding_id}"),
            &env.user_a_token,
            &[("Idempotency-Key", "e02-life-unbind")],
            None,
        )
        .await?;
    assert!(matches!(unbind.status, 200 | 202), "{}", unbind.body);
    assert!(!cf
        .records_snapshot()
        .iter()
        .any(|r| r.name == "life.u-a.example.com"));

    // Seed 2nd instance with binding & auto_withdraw_on_stop=true, then destroy -> DNS withdrawn!
    let inst2 = env
        .seed_instance(
            env.user_a_id,
            "us-east-1",
            "e02-dns-life-2",
            "dns-life-2",
            InstancePlatform::Linux,
            InstancePowerState::Running,
            IpAddressType::Dualstack,
            Some("198.51.100.162"),
            vec!["2001:db8::162"],
            false,
            None,
        )
        .await?;
    let bind2 = env
        .send_bearer(
            Method::POST,
            "/api/v1/dns/bindings",
            &env.user_a_token,
            &[("Idempotency-Key", "e02-life-bind-2")],
            Some(&json!({
                "zone_id": zone_id,
                "instance_id": inst2.0.to_string(),
                "fqdn": "life2.u-a.example.com",
                "record_mode": "a_only",
                "ttl": 300,
                "auto_withdraw_on_stop": true
            })),
        )
        .await?;
    assert_eq!(bind2.status, 201, "{}", bind2.body);
    assert!(cf
        .records_snapshot()
        .iter()
        .any(|r| r.name == "life2.u-a.example.com" && r.record_type == "A"));

    let (cookie, _) = env
        .login_session("user_a_e02", &env.user_a_password)
        .await?;
    env.reauth_session(&cookie, &env.user_a_password).await?;
    let destroy_params = cp_domain::compute::destroy::canonical_destroy_confirmation_params(
        inst2,
        false,
        true,
        false,
        false,
        &[],
        false,
    );
    let params_digest = cp_core::vectors::canonical_params_digest(&destroy_params)?;
    let conf_destroy = env
        .issue_confirm(
            &env.user_a_token,
            "destroy",
            vec![ResourceGenerationRef {
                resource_type: ResourceKind::Instance,
                resource_id: inst2.0.to_string(),
                generation: 1,
            }],
            &params_digest,
        )
        .await?;
    let destroy_resp = env
        .send_cookie(
            Method::POST,
            &format!(
                "/api/v1/instances/{}/destroy?mode=destroy&expected_generation=1&cleanup_dns=true",
                inst2.0
            ),
            &cookie,
            &[
                ("Idempotency-Key", "e02-life-destroy-2"),
                ("X-Confirmation-Token", &conf_destroy),
            ],
            Some(&json!({})),
        )
        .await?;
    assert!(
        matches!(destroy_resp.status, 200 | 202),
        "destroy failed: {} {}",
        destroy_resp.status,
        destroy_resp.body
    );
    env.drain_jobs().await?;
    assert!(
        !cf.records_snapshot()
            .iter()
            .any(|r| r.name == "life2.u-a.example.com"),
        "expected all managed DNS records for life2.u-a.example.com to be withdrawn: {:?}",
        cf.records_snapshot()
    );

    env.cleanup().await;
    Ok(())
}
