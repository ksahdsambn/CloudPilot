use crate::harness::E02Env;
use cp_core::{
    InstancePlatform, InstancePowerState, IpAddressType, ResourceGenerationRef, ResourceKind,
};
use cp_sim::dns_mocks::{MockCloudflareServer, MockDnsWebhookServer};
use cp_sim::reqwest::Method;
use serde_json::json;

#[tokio::test]
async fn dns_templates_stack() -> anyhow::Result<()> {
    let env = E02Env::start().await?;
    let cf = MockCloudflareServer::start().await;
    let wh = MockDnsWebhookServer::start(Some("wh-e02-tpl-secret".to_string())).await;

    let (_prov_cf, zone_cf) = env
        .setup_cf_dns_zone(
            &cf,
            "example.com",
            "zone-tpl",
            "cf-tpl-tok",
            &[".u-a.example.com"],
            20,
            &["create", "update", "delete"],
        )
        .await?;

    // Also configure a CustomWebhook DNS provider + zone to verify ttl and dns_group passthrough.
    let prov_wh = env
        .send_cookie(
            Method::POST,
            "/api/v1/dns/providers",
            &env.admin_cookie,
            &[("Idempotency-Key", "e02-wh-tpl-prov")],
            Some(&json!({
                "name": "wh-tpl",
                "kind": "custom_webhook",
                "endpoint_url": wh.base_url(),
                "credentials": { "hmac_secret": "wh-e02-tpl-secret" },
                "enabled": true
            })),
        )
        .await?;
    assert_eq!(prov_wh.status, 201, "{}", prov_wh.body);
    let prov_wh_id = prov_wh.json()?["id"].as_str().unwrap().to_string();

    let zone_wh_resp = env
        .send_cookie(
            Method::POST,
            "/api/v1/dns/zones",
            &env.admin_cookie,
            &[("Idempotency-Key", "e02-wh-tpl-zone")],
            Some(&json!({
                "provider_id": prov_wh_id,
                "zone_name": "wh.example.test",
                "allowed_suffixes": [],
                "max_records": 20,
                "enabled": true
            })),
        )
        .await?;
    assert_eq!(zone_wh_resp.status, 201, "{}", zone_wh_resp.body);
    let zone_wh = zone_wh_resp.json()?["id"].as_str().unwrap().to_string();

    let grant_wh_body = json!({
        "allowed_suffixes": ["*"],
        "max_records": 20,
        "allowed_operations": ["create", "update", "delete"],
        "status": "active"
    });
    let grant_wh_conf = env
        .issue_confirm(
            &env.admin_token,
            "put_dns_zone_grant",
            vec![ResourceGenerationRef {
                resource_type: ResourceKind::User,
                resource_id: env.user_a_id.0.to_string(),
                generation: 1,
            }],
            &cp_core::vectors::canonical_params_digest(&grant_wh_body)?,
        )
        .await?;
    let grant_wh = env
        .send_cookie(
            Method::PUT,
            &format!("/api/v1/dns/zones/{zone_wh}/grants/{}", env.user_a_id.0),
            &env.admin_cookie,
            &[
                ("Idempotency-Key", "e02-wh-tpl-grant"),
                ("X-Confirmation-Token", &grant_wh_conf),
            ],
            Some(&grant_wh_body),
        )
        .await?;
    assert_eq!(grant_wh.status, 200);

    // 1. Batch create 2 dual-stack instances with prefix 'node' and DDNS binding template -> sequential unique names.
    let batch_create = env
        .send_bearer(
            Method::POST,
            "/api/v1/instances",
            &env.user_a_token,
            &[("Idempotency-Key", "e02-dns-tpl-batch-2")],
            Some(&json!({
                "account_id": env.account_id.0.to_string(),
                "region": "us-east-1",
                "availability_zone": "us-east-1a",
                "blueprint_id": "ubuntu_24_04",
                "bundle_id": "nano_3_0",
                "ip_address_type": "dualstack",
                "ssh_key_id": env.ssh_key_a_id.to_string(),
                "name_prefix": "node",
                "alias_prefix": "node",
                "count": 2,
                "ddns_binding_template": {
                    "prefix": "node",
                    "seq_template": "{prefix}-{seq:02d}",
                    "dual_stack": true,
                    "ttl": 300,
                    "dns_group": "default"
                }
            })),
        )
        .await?;
    assert_eq!(batch_create.status, 202, "{}", batch_create.body);
    let batch_id = batch_create.json()?["batch_id"]
        .as_str()
        .expect("batch_id")
        .to_string();
    env.drain_jobs().await?;

    let batch_detail = env
        .send_bearer(
            Method::GET,
            &format!("/api/v1/instances/batches/{batch_id}"),
            &env.user_a_token,
            &[],
            None,
        )
        .await?;
    assert_eq!(batch_detail.status, 200, "{}", batch_detail.body);
    let plans = batch_detail.json()?["plans"]
        .as_array()
        .cloned()
        .unwrap_or_default();
    assert_eq!(plans.len(), 2);
    let aliases: Vec<String> = plans
        .iter()
        .filter_map(|p| p["display_alias"].as_str().map(ToString::to_string))
        .collect();
    assert_eq!(aliases, vec!["node-01".to_string(), "node-02".to_string()]);
    let inst_1_id = plans[0]["instance_id"]
        .as_str()
        .expect("inst 1")
        .to_string();
    let inst_2_id = plans[1]["instance_id"]
        .as_str()
        .expect("inst 2")
        .to_string();

    // Bind node-01 as dual_stack (Cloudflare) and node-02 as a_only (Webhook) with ttl=300, dns_group="default".
    let b1 = env
        .send_bearer(
            Method::POST,
            "/api/v1/dns/bindings",
            &env.user_a_token,
            &[("Idempotency-Key", "e02-dns-tpl-node01")],
            Some(&json!({
                "zone_id": zone_cf,
                "instance_id": inst_1_id,
                "fqdn": "node-01.u-a.example.com",
                "record_mode": "dualstack",
                "ttl": 300,
                "dns_group": "default"
            })),
        )
        .await?;
    assert_eq!(b1.status, 201, "{}", b1.body);
    let b1j = b1.json()?;
    assert_eq!(b1j["ttl"], 300);
    assert_eq!(b1j["dns_group"], "default");
    assert_eq!(b1j["a_status"], "synced");
    assert_eq!(b1j["aaaa_status"], "synced");

    let b2 = env
        .send_bearer(
            Method::POST,
            "/api/v1/dns/bindings",
            &env.user_a_token,
            &[("Idempotency-Key", "e02-dns-tpl-node02")],
            Some(&json!({
                "zone_id": zone_wh,
                "instance_id": inst_2_id,
                "fqdn": "node-02.wh.example.test",
                "record_mode": "a_only",
                "ttl": 300,
                "dns_group": "default"
            })),
        )
        .await?;
    assert_eq!(b2.status, 201, "{}", b2.body);
    let wh_recs = wh.records_snapshot();
    assert!(wh_recs
        .iter()
        .any(|r| r.fqdn == "node-02.wh.example.test" && r.record_type == "A" && r.ttl == 300));

    // 2. IPv6-only instance: aaaa_only creates ONLY AAAA (no empty A), dual_stack is rejected (422).
    let inst_v6 = env
        .seed_instance(
            env.user_a_id,
            "us-east-1",
            "e02-dns-v6only",
            "v6only",
            InstancePlatform::Linux,
            InstancePowerState::Running,
            IpAddressType::Ipv6,
            None,
            vec!["2001:db8::99"],
            false,
            None,
        )
        .await?;

    let v6_dual_reject = env
        .send_bearer(
            Method::POST,
            "/api/v1/dns/bindings",
            &env.user_a_token,
            &[("Idempotency-Key", "e02-dns-v6-dual-rej")],
            Some(&json!({
                "zone_id": zone_cf,
                "instance_id": inst_v6.0.to_string(),
                "fqdn": "v6bad.u-a.example.com",
                "record_mode": "dualstack",
                "ttl": 300,
                "dns_group": "default"
            })),
        )
        .await?;
    assert_eq!(v6_dual_reject.status, 422, "{}", v6_dual_reject.body);

    let v6_ok = env
        .send_bearer(
            Method::POST,
            "/api/v1/dns/bindings",
            &env.user_a_token,
            &[("Idempotency-Key", "e02-dns-v6-ok")],
            Some(&json!({
                "zone_id": zone_cf,
                "instance_id": inst_v6.0.to_string(),
                "fqdn": "v6only.u-a.example.com",
                "record_mode": "aaaa_only",
                "ttl": 300,
                "dns_group": "default"
            })),
        )
        .await?;
    assert_eq!(v6_ok.status, 201, "{}", v6_ok.body);
    let cf_recs = cf.records_snapshot();
    assert!(cf_recs
        .iter()
        .any(|r| r.name == "v6only.u-a.example.com" && r.record_type == "AAAA" && r.ttl == 300));
    assert!(!cf_recs
        .iter()
        .any(|r| r.name == "v6only.u-a.example.com" && r.record_type == "A"));

    env.cleanup().await;
    Ok(())
}
