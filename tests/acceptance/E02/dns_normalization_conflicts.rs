use crate::harness::E02Env;
use cp_core::{InstancePlatform, InstancePowerState, IpAddressType};
use cp_sim::dns_mocks::{CloudflareDnsRecord, MockCloudflareServer};
use cp_sim::reqwest::Method;
use serde_json::json;

#[tokio::test]
async fn dns_normalization_conflicts() -> anyhow::Result<()> {
    let env = E02Env::start().await?;
    let cf = MockCloudflareServer::start().await;

    let (_prov_id, zone_id) = env
        .setup_cf_dns_zone(
            &cf,
            "example.com",
            "zone-norm",
            "cf-norm-tok",
            &["*"],
            20,
            &["create", "update", "delete"],
        )
        .await?;

    // Seed an existing CNAME record for cname-host.example.com in Cloudflare.
    cf.seed_record(CloudflareDnsRecord {
        id: "rec-cname-1".to_string(),
        zone_id: "zone-norm".to_string(),
        zone_name: "example.com".to_string(),
        name: "cname-host.example.com".to_string(),
        record_type: "CNAME".to_string(),
        content: "target.external.test".to_string(),
        ttl: 300,
        proxied: false,
    });

    let inst = env
        .seed_instance(
            env.user_a_id,
            "us-east-1",
            "e02-dns-norm",
            "dns-norm",
            InstancePlatform::Linux,
            InstancePowerState::Running,
            IpAddressType::Dualstack,
            Some("198.51.100.15"),
            vec!["2001:db8::15"],
            false,
            None,
        )
        .await?;

    // 1. Uppercase + trailing dot FQDN normalized cleanly to lowercase without trailing dot.
    let norm_resp = env
        .send_bearer(
            Method::POST,
            "/api/v1/dns/bindings",
            &env.user_a_token,
            &[("Idempotency-Key", "e02-dns-norm-ok")],
            Some(&json!({
                "zone_id": zone_id,
                "instance_id": inst.0.to_string(),
                "fqdn": "Web01.Sub.Example.COM.",
                "record_mode": "a_only",
                "ttl": 300
            })),
        )
        .await?;
    assert_eq!(norm_resp.status, 201, "{}", norm_resp.body);
    assert_eq!(norm_resp.json()?["fqdn"], "web01.sub.example.com");

    // 2. Invalid FQDNs: 64-char label, empty label '..', illegal '_', total > 253 chars -> all 422!
    let label_64 = format!("{}.example.com", "a".repeat(64));
    let long_fqdn = format!(
        "{}.{}.{}.{}.example.com",
        "a".repeat(60),
        "b".repeat(60),
        "c".repeat(60),
        "d".repeat(60)
    );
    assert!(long_fqdn.len() > 253);

    for (idx, bad_fqdn) in [
        label_64.as_str(),
        "bad..example.com",
        "bad_host.example.com",
        long_fqdn.as_str(),
    ]
    .iter()
    .enumerate()
    {
        let resp = env
            .send_bearer(
                Method::POST,
                "/api/v1/dns/bindings",
                &env.user_a_token,
                &[("Idempotency-Key", &format!("e02-dns-bad-{idx}"))],
                Some(&json!({
                    "zone_id": zone_id,
                    "instance_id": inst.0.to_string(),
                    "fqdn": bad_fqdn,
                    "record_mode": "a_only",
                    "ttl": 300
                })),
            )
            .await?;
        assert_eq!(
            resp.status, 422,
            "invalid fqdn '{bad_fqdn}' must return 422, got {} {}",
            resp.status, resp.body
        );
    }

    // 3. Same-name CNAME conflict on cname-host.example.com -> blocked before overwriting CNAME!
    let cname_conflict = env
        .send_bearer(
            Method::POST,
            "/api/v1/dns/bindings",
            &env.user_a_token,
            &[("Idempotency-Key", "e02-dns-cname-conflict")],
            Some(&json!({
                "zone_id": zone_id,
                "instance_id": inst.0.to_string(),
                "fqdn": "cname-host.example.com",
                "record_mode": "a_only",
                "ttl": 300
            })),
        )
        .await?;
    assert!(
        matches!(cname_conflict.status, 409 | 422),
        "CNAME conflict must block A record creation, got {} {}",
        cname_conflict.status,
        cname_conflict.body
    );

    // CNAME record in Cloudflare must remain untouched.
    let snap = cf.records_snapshot();
    assert!(snap
        .iter()
        .any(|r| r.name == "cname-host.example.com" && r.record_type == "CNAME"));
    assert!(!snap
        .iter()
        .any(|r| r.name == "cname-host.example.com" && r.record_type == "A"));

    env.cleanup().await;
    Ok(())
}
