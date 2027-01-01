use crate::harness::E02Env;
use cp_core::{InstancePlatform, InstancePowerState, IpAddressType};
use cp_sim::dns_mocks::{CloudflareDnsRecord, MockCloudflareServer};
use cp_sim::reqwest::Method;
use serde_json::json;

#[tokio::test]
async fn dns_external_conflict_diff() -> anyhow::Result<()> {
    let env = E02Env::start().await?;
    let cf = MockCloudflareServer::start().await;

    let (_prov_id, zone_id) = env
        .setup_cf_dns_zone(
            &cf,
            "example.com",
            "zone-conf",
            "cf-conf-tok",
            &[".u-a.example.com"],
            20,
            &["create", "update", "delete"],
        )
        .await?;

    let inst_id = env
        .seed_instance(
            env.user_a_id,
            "us-east-1",
            "e02-dns-conf",
            "dns-conf",
            InstancePlatform::Linux,
            InstancePowerState::Running,
            IpAddressType::Dualstack,
            Some("198.51.100.10"),
            vec![],
            false,
            None,
        )
        .await?;

    // 1. Create and sync binding at 198.51.100.10.
    let bind = env
        .send_bearer(
            Method::POST,
            "/api/v1/dns/bindings",
            &env.user_a_token,
            &[("Idempotency-Key", "e02-conf-bind")],
            Some(&json!({
                "zone_id": zone_id,
                "instance_id": inst_id.0.to_string(),
                "fqdn": "conflict.u-a.example.com",
                "record_mode": "a_only",
                "ttl": 300
            })),
        )
        .await?;
    assert_eq!(bind.status, 201, "{}", bind.body);
    let binding_id = bind.json()?["id"].as_str().unwrap().to_string();

    let synced_rec = cf
        .records_snapshot()
        .into_iter()
        .find(|r| r.name == "conflict.u-a.example.com" && r.record_type == "A")
        .expect("synced record");
    assert_eq!(synced_rec.content, "198.51.100.10");

    // 2. External tampering in Cloudflare: overwrite record to 203.0.113.77 and add duplicate A record 203.0.113.88.
    cf.seed_record(CloudflareDnsRecord {
        id: synced_rec.id.clone(),
        zone_id: "zone-conf".to_string(),
        zone_name: "example.com".to_string(),
        name: "conflict.u-a.example.com".to_string(),
        record_type: "A".to_string(),
        content: "203.0.113.77".to_string(),
        ttl: 300,
        proxied: false,
    });
    cf.seed_record(CloudflareDnsRecord {
        id: "dup-external-a".to_string(),
        zone_id: "zone-conf".to_string(),
        zone_name: "example.com".to_string(),
        name: "conflict.u-a.example.com".to_string(),
        record_type: "A".to_string(),
        content: "203.0.113.88".to_string(),
        ttl: 300,
        proxied: false,
    });

    // Update instance local IP to 198.51.100.20 (as if DDNS wants to push 198.51.100.20).
    {
        let mut tx = env.admin_pool.begin().await?;
        env.set_rls_super_admin_tx(&mut tx).await?;
        sqlx::query("UPDATE instances SET public_ipv4 = '198.51.100.20'::inet WHERE id = $1")
            .bind(inst_id.0)
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
    }

    // 3. Inspect diff & trigger sync -> MUST pause and report conflict without overwriting remote 203.0.113.77!
    let diff = env
        .send_bearer(
            Method::GET,
            &format!("/api/v1/dns/bindings/{binding_id}/diff"),
            &env.user_a_token,
            &[],
            None,
        )
        .await?;
    assert_eq!(diff.status, 200, "{}", diff.body);
    let dj = diff.json()?;
    assert_eq!(dj["has_conflict"], true);
    let a_diff = dj["records"]
        .as_array()
        .expect("records")
        .iter()
        .find(|r| r["record_type"] == "A")
        .expect("A diff");
    assert_eq!(a_diff["in_sync"], false);
    let remote_vals = a_diff["remote_values"].as_array().expect("remote_values");
    assert!(remote_vals.iter().any(|v| v == "203.0.113.77"));

    let sync_paused = env
        .send_bearer(
            Method::POST,
            &format!("/api/v1/dns/bindings/{binding_id}/sync"),
            &env.user_a_token,
            &[("Idempotency-Key", "e02-conf-sync-pause")],
            None,
        )
        .await?;
    assert_eq!(
        sync_paused.status, 409,
        "external tamper/duplicate must pause sync with 409: {} {}",
        sync_paused.status, sync_paused.body
    );

    // Confirm remote records were NOT overwritten during paused sync.
    let recs_paused = cf.records_snapshot();
    assert!(recs_paused
        .iter()
        .any(|r| r.id == synced_rec.id && r.content == "203.0.113.77"));
    assert!(recs_paused
        .iter()
        .any(|r| r.id == "dup-external-a" && r.content == "203.0.113.88"));

    // Check binding status in GET /dns/bindings/{id} is 'conflict'.
    let b_get = env
        .send_bearer(
            Method::GET,
            &format!("/api/v1/dns/bindings/{binding_id}"),
            &env.user_a_token,
            &[],
            None,
        )
        .await?;
    assert_eq!(b_get.status, 200);
    assert_eq!(b_get.json()?["status"], "conflict");

    // 4. Remove duplicate record in Cloudflare, then confirm conflict resolution (mark_succeeded = OverwriteRemote) -> updates to 198.51.100.20!
    let del_dup = env
        .http
        .delete(format!(
            "{}/client/v4/zones/zone-conf/dns_records/dup-external-a",
            cf.base_url()
        ))
        .bearer_auth("cf-conf-tok")
        .send()
        .await?;
    assert_eq!(del_dup.status().as_u16(), 200);

    let resolve = env
        .send_cookie(
            Method::POST,
            &format!("/api/v1/dns/bindings/{binding_id}/resolve-conflict"),
            &env.admin_cookie,
            &[("Idempotency-Key", "e02-conf-resolve")],
            Some(&json!({
                "resolution": "mark_succeeded",
                "note": "confirmed authoritative overwrite"
            })),
        )
        .await?;
    assert_eq!(resolve.status, 202, "{}", resolve.body);

    let recs_resolved = cf.records_snapshot();
    assert!(recs_resolved
        .iter()
        .any(|r| r.name == "conflict.u-a.example.com"
            && r.record_type == "A"
            && r.content == "198.51.100.20"));

    env.cleanup().await;
    Ok(())
}
