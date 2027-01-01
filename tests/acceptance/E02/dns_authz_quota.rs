use crate::harness::E02Env;
use cp_core::{
    InstancePlatform, InstancePowerState, IpAddressType, ResourceGenerationRef, ResourceKind,
};
use cp_sim::dns_mocks::MockCloudflareServer;
use cp_sim::reqwest::Method;
use serde_json::json;

#[tokio::test]
async fn dns_authz_quota() -> anyhow::Result<()> {
    let env = E02Env::start().await?;
    let cf = MockCloudflareServer::start().await;

    // User A granted zone=example.com, suffix=.u-a.example.com, max_records=2, allowed_ops=["create","update","A","AAAA"] (NO delete).
    let (_prov_id, zone_id) = env
        .setup_cf_dns_zone(
            &cf,
            "example.com",
            "zone-authz",
            "cf-authz-tok",
            &[".u-a.example.com"],
            2,
            &["create", "update"],
        )
        .await?;

    // Grant User B suffix=.u-b.example.com on the same zone.
    let grant_b_body = json!({
        "allowed_suffixes": [".u-b.example.com"],
        "max_records": 5,
        "allowed_operations": ["create", "update", "delete"],
        "status": "active"
    });
    let grant_b_conf = env
        .issue_confirm(
            &env.admin_token,
            "put_dns_zone_grant",
            vec![ResourceGenerationRef {
                resource_type: ResourceKind::User,
                resource_id: env.user_b_id.0.to_string(),
                generation: 1,
            }],
            &cp_core::vectors::canonical_params_digest(&grant_b_body)?,
        )
        .await?;
    let grant_b = env
        .send_cookie(
            Method::PUT,
            &format!("/api/v1/dns/zones/{zone_id}/grants/{}", env.user_b_id.0),
            &env.admin_cookie,
            &[
                ("Idempotency-Key", "e02-grant-b-authz"),
                ("X-Confirmation-Token", &grant_b_conf),
            ],
            Some(&grant_b_body),
        )
        .await?;
    assert_eq!(grant_b.status, 200, "{}", grant_b.body);

    let inst_a = env
        .seed_instance(
            env.user_a_id,
            "us-east-1",
            "e02-dns-a",
            "dns-a",
            InstancePlatform::Linux,
            InstancePowerState::Running,
            IpAddressType::Dualstack,
            Some("198.51.100.11"),
            vec!["2001:db8::11"],
            false,
            None,
        )
        .await?;
    let inst_b = env
        .seed_instance(
            env.user_b_id,
            "us-east-1",
            "e02-dns-b",
            "dns-b",
            InstancePlatform::Linux,
            InstancePowerState::Running,
            IpAddressType::Dualstack,
            Some("198.51.100.12"),
            vec!["2001:db8::12"],
            false,
            None,
        )
        .await?;

    // User B owns sub1.u-b.example.com.
    let b_bind = env
        .send_bearer(
            Method::POST,
            "/api/v1/dns/bindings",
            &env.user_b_token,
            &[("Idempotency-Key", "e02-dns-b-sub1")],
            Some(&json!({
                "zone_id": zone_id,
                "instance_id": inst_b.0.to_string(),
                "fqdn": "sub1.u-b.example.com",
                "record_mode": "a_only",
                "ttl": 300
            })),
        )
        .await?;
    assert_eq!(b_bind.status, 201, "{}", b_bind.body);
    let b_bind_id = b_bind.json()?["id"]
        .as_str()
        .expect("b bind id")
        .to_string();

    // Create 2 valid bindings for User A (reaching max_records=2).
    let a_bind1 = env
        .send_bearer(
            Method::POST,
            "/api/v1/dns/bindings",
            &env.user_a_token,
            &[("Idempotency-Key", "e02-dns-a-1")],
            Some(&json!({
                "zone_id": zone_id,
                "instance_id": inst_a.0.to_string(),
                "fqdn": "a1.u-a.example.com",
                "record_mode": "a_only",
                "ttl": 300
            })),
        )
        .await?;
    assert_eq!(a_bind1.status, 201, "{}", a_bind1.body);
    let a_bind1_id = a_bind1.json()?["id"]
        .as_str()
        .expect("a bind1 id")
        .to_string();

    let a_bind2 = env
        .send_bearer(
            Method::POST,
            "/api/v1/dns/bindings",
            &env.user_a_token,
            &[("Idempotency-Key", "e02-dns-a-2")],
            Some(&json!({
                "zone_id": zone_id,
                "instance_id": inst_a.0.to_string(),
                "fqdn": "a2.u-a.example.com",
                "record_mode": "aaaa_only",
                "ttl": 300
            })),
        )
        .await?;
    assert_eq!(a_bind2.status, 201, "{}", a_bind2.body);

    let reqs_before_rejects = cf.recorded_requests().len();

    // 1. Unauthorized domain `other.org`.
    let unauth_domain = env
        .send_bearer(
            Method::POST,
            "/api/v1/dns/bindings",
            &env.user_a_token,
            &[("Idempotency-Key", "e02-dns-a-unauth-dom")],
            Some(&json!({
                "zone_id": zone_id,
                "instance_id": inst_a.0.to_string(),
                "fqdn": "host.other.org",
                "record_mode": "a_only",
                "ttl": 300
            })),
        )
        .await?;
    assert!(
        matches!(unauth_domain.status, 403 | 422),
        "{} {}",
        unauth_domain.status,
        unauth_domain.body
    );

    // 2. Out-of-scope suffix `x.u-b.example.com`.
    let bad_suffix = env
        .send_bearer(
            Method::POST,
            "/api/v1/dns/bindings",
            &env.user_a_token,
            &[("Idempotency-Key", "e02-dns-a-bad-suffix")],
            Some(&json!({
                "zone_id": zone_id,
                "instance_id": inst_a.0.to_string(),
                "fqdn": "x.u-b.example.com",
                "record_mode": "a_only",
                "ttl": 300
            })),
        )
        .await?;
    assert!(
        matches!(bad_suffix.status, 403 | 422),
        "{} {}",
        bad_suffix.status,
        bad_suffix.body
    );

    // 3. Exceed max_records=2 on 3rd binding.
    let over_quota = env
        .send_bearer(
            Method::POST,
            "/api/v1/dns/bindings",
            &env.user_a_token,
            &[("Idempotency-Key", "e02-dns-a-over-quota")],
            Some(&json!({
                "zone_id": zone_id,
                "instance_id": inst_a.0.to_string(),
                "fqdn": "a3.u-a.example.com",
                "record_mode": "a_only",
                "ttl": 300
            })),
        )
        .await?;
    assert!(
        matches!(over_quota.status, 403 | 422 | 429),
        "{} {}",
        over_quota.status,
        over_quota.body
    );

    // 4. Unauthorized delete operation on own binding & cross-tenant hijack/delete of User B's binding.
    let unauth_delete_own = env
        .send_bearer(
            Method::DELETE,
            &format!("/api/v1/dns/bindings/{a_bind1_id}"),
            &env.user_a_token,
            &[("Idempotency-Key", "e02-dns-a-del-own")],
            None,
        )
        .await?;
    assert!(
        matches!(unauth_delete_own.status, 403 | 422),
        "{} {}",
        unauth_delete_own.status,
        unauth_delete_own.body
    );

    let hijack_b_patch = env
        .send_bearer(
            Method::PATCH,
            &format!("/api/v1/dns/bindings/{b_bind_id}"),
            &env.user_a_token,
            &[("Idempotency-Key", "e02-dns-a-hijack-b")],
            Some(&json!({ "ttl": 120 })),
        )
        .await?;
    assert!(
        matches!(hijack_b_patch.status, 403 | 404),
        "{} {}",
        hijack_b_patch.status,
        hijack_b_patch.body
    );

    let hijack_b_del = env
        .send_bearer(
            Method::DELETE,
            &format!("/api/v1/dns/bindings/{b_bind_id}"),
            &env.user_a_token,
            &[("Idempotency-Key", "e02-dns-a-del-b")],
            None,
        )
        .await?;
    assert!(
        matches!(hijack_b_del.status, 403 | 404),
        "{} {}",
        hijack_b_del.status,
        hijack_b_del.body
    );

    assert_eq!(
        cf.recorded_requests().len(),
        reqs_before_rejects,
        "rejected DNS requests must make ZERO external DNS API calls"
    );

    env.cleanup().await;
    Ok(())
}
