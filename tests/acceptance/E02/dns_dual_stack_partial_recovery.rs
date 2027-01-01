use crate::harness::E02Env;
use chrono::Utc;
use cp_core::{
    CoreError, CoreResult, DnsProvider, DnsProviderKind, DnsRecordType, DnsRemoteRecord,
    DnsSyncResult, DnsUpsertRequest, DnsWithdrawRequest, DnsZoneInfo, ErrorCode, InstancePlatform,
    InstancePowerState, IpAddressType,
};
use cp_http::common::async_trait;
use cp_providers::dns::cloudflare::{CloudflareDnsConfig, CloudflareDnsProvider};
use cp_providers::dns::core::DnsProviderFactory;
use cp_providers::egress::PolicyEgressValidator;
use cp_sim::dns_mocks::MockCloudflareServer;
use cp_sim::reqwest::Method;
use serde_json::{json, Value};
use std::collections::{BTreeMap, HashMap};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

struct FailAaaaCloudflareProvider {
    inner: Arc<dyn DnsProvider>,
    fail_aaaa: Arc<AtomicBool>,
}

#[async_trait]
impl DnsProvider for FailAaaaCloudflareProvider {
    fn kind(&self) -> DnsProviderKind {
        self.inner.kind()
    }

    async fn list_zones(&self) -> CoreResult<Vec<DnsZoneInfo>> {
        self.inner.list_zones().await
    }

    async fn query_records(
        &self,
        zone: &str,
        fqdn: &str,
        record_types: &[DnsRecordType],
    ) -> CoreResult<Vec<DnsRemoteRecord>> {
        self.inner.query_records(zone, fqdn, record_types).await
    }

    async fn upsert_record_members(&self, req: &DnsUpsertRequest) -> CoreResult<DnsSyncResult> {
        if req.record_type == DnsRecordType::AAAA && self.fail_aaaa.load(Ordering::SeqCst) {
            return Err(CoreError::new(
                ErrorCode::ProviderTimeout,
                "simulated HTTP 500 on AAAA record upsert",
            ));
        }
        self.inner.upsert_record_members(req).await
    }

    async fn withdraw_record_members(&self, req: &DnsWithdrawRequest) -> CoreResult<DnsSyncResult> {
        self.inner.withdraw_record_members(req).await
    }

    async fn health_check(&self) -> CoreResult<()> {
        self.inner.health_check().await
    }
}

struct FailAaaaFactory {
    fail_aaaa: Arc<AtomicBool>,
}

#[async_trait]
impl DnsProviderFactory for FailAaaaFactory {
    fn kind(&self) -> DnsProviderKind {
        DnsProviderKind::Cloudflare
    }

    async fn build_provider(
        &self,
        endpoint_url: Option<&str>,
        _config_json: &Value,
        credentials: &BTreeMap<String, String>,
    ) -> CoreResult<Arc<dyn DnsProvider>> {
        let api_token = credentials
            .get("api_token")
            .map(String::as_str)
            .unwrap_or("");
        let zone_id = credentials.get("zone_id").map(String::as_str);
        let validator = PolicyEgressValidator::default()
            .with_test_loopback_allowed(true)
            .with_test_http_allowed(true);
        let mut cfg = CloudflareDnsConfig::new(api_token).with_egress_validator(validator);
        if let Some(zid) = zone_id {
            cfg = cfg.with_zone_id(zid);
        }
        if let Some(ep) = endpoint_url {
            cfg = cfg.with_base_url(ep);
        }
        let inner = CloudflareDnsProvider::new(cfg)?;
        Ok(Arc::new(FailAaaaCloudflareProvider {
            inner: Arc::new(inner),
            fail_aaaa: Arc::clone(&self.fail_aaaa),
        }))
    }
}

#[tokio::test]
async fn dns_dual_stack_partial_recovery() -> anyhow::Result<()> {
    let fail_aaaa = Arc::new(AtomicBool::new(true));
    let mut factories: HashMap<DnsProviderKind, Arc<dyn DnsProviderFactory>> = HashMap::new();
    factories.insert(
        DnsProviderKind::Cloudflare,
        Arc::new(FailAaaaFactory {
            fail_aaaa: Arc::clone(&fail_aaaa),
        }),
    );

    let env = E02Env::start_custom(Utc::now(), factories).await?;
    let cf = MockCloudflareServer::start().await;

    let (_prov_id, zone_id) = env
        .setup_cf_dns_zone(
            &cf,
            "example.com",
            "zone-dual",
            "cf-dual-tok",
            &[".u-a.example.com"],
            20,
            &["create", "update", "delete"],
        )
        .await?;

    let inst = env
        .seed_instance(
            env.user_a_id,
            "us-east-1",
            "e02-dns-dual",
            "dns-dual",
            InstancePlatform::Linux,
            InstancePowerState::Running,
            IpAddressType::Dualstack,
            Some("198.51.100.150"),
            vec!["2001:db8::150"],
            false,
            None,
        )
        .await?;

    // 1. Create dual-stack binding while AAAA returns 500 and A succeeds.
    let bind = env
        .send_bearer(
            Method::POST,
            "/api/v1/dns/bindings",
            &env.user_a_token,
            &[("Idempotency-Key", "e02-dual-partial-1")],
            Some(&json!({
                "zone_id": zone_id,
                "instance_id": inst.0.to_string(),
                "fqdn": "dual.u-a.example.com",
                "record_mode": "dualstack",
                "ttl": 300
            })),
        )
        .await?;
    assert_eq!(bind.status, 201, "{}", bind.body);
    let bj = bind.json()?;
    let binding_id = bj["id"].as_str().expect("binding id").to_string();

    // Independent per-stack reporting: A synced, AAAA failed!
    assert_eq!(bj["a_status"], "synced");
    assert_eq!(bj["aaaa_status"], "failed");
    assert_eq!(bj["status"], "partial_failure");

    let recs_partial = cf.records_snapshot();
    assert!(recs_partial.iter().any(|r| r.name == "dual.u-a.example.com"
        && r.record_type == "A"
        && r.content == "198.51.100.150"));
    assert!(!recs_partial
        .iter()
        .any(|r| r.name == "dual.u-a.example.com" && r.record_type == "AAAA"));

    // 2. Lift AAAA failure and trigger retry recovery -> ONLY AAAA is written; A is NOT rewritten!
    fail_aaaa.store(false, Ordering::SeqCst);
    let write_count_before = cf
        .recorded_requests()
        .into_iter()
        .filter(|r| r.method == "POST" || r.method == "PUT" || r.method == "PATCH")
        .count();

    let retry_sync = env
        .send_bearer(
            Method::POST,
            &format!("/api/v1/dns/bindings/{binding_id}/sync"),
            &env.user_a_token,
            &[("Idempotency-Key", "e02-dual-retry-ok")],
            None,
        )
        .await?;
    assert_eq!(retry_sync.status, 202, "{}", retry_sync.body);

    let after_get = env
        .send_bearer(
            Method::GET,
            &format!("/api/v1/dns/bindings/{binding_id}"),
            &env.user_a_token,
            &[],
            None,
        )
        .await?;
    assert_eq!(after_get.status, 200);
    let aj = after_get.json()?;
    assert_eq!(aj["a_status"], "synced");
    assert_eq!(aj["aaaa_status"], "synced");
    assert_eq!(aj["status"], "synced");

    let write_reqs_on_retry: Vec<_> = cf
        .recorded_requests()
        .into_iter()
        .filter(|r| r.method == "POST" || r.method == "PUT" || r.method == "PATCH")
        .skip(write_count_before)
        .collect();
    assert_eq!(
        write_reqs_on_retry.len(),
        1,
        "retry must ONLY write the failed AAAA record without rewriting already-synced A: {write_reqs_on_retry:?}"
    );
    let retry_body = String::from_utf8_lossy(&write_reqs_on_retry[0].body_bytes);
    assert!(retry_body.contains("AAAA"), "{retry_body}");

    env.cleanup().await;
    Ok(())
}
