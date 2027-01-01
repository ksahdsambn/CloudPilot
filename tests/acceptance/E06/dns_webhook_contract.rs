use super::harness::loopback_validator;
use chrono::{DateTime, Utc};
use cp_core::{
    Clock, DnsProvider, DnsProviderKind, DnsRecordType, DnsSyncState, DnsUpsertRequest,
    DnsWithdrawRequest, DnsZoneInfo, ErrorCode,
};
use cp_http::common::axum::{http::StatusCode, routing::post, Router};
use cp_providers::dns::webhook::{WebhookDnsConfig, WebhookDnsProvider};
use cp_sim::http_mock::HttpFault;
use cp_sim::MockDnsWebhookServer;
use std::sync::Arc;
use tokio::net::TcpListener;

#[derive(Clone)]
struct FixedClock(DateTime<Utc>);
impl Clock for FixedClock {
    fn now_utc(&self) -> DateTime<Utc> {
        self.0
    }
}

#[tokio::test]
async fn dns_webhook_contract() -> anyhow::Result<()> {
    let secret = "e06-dns-webhook-secret-v1";
    let server = MockDnsWebhookServer::start(Some(secret.to_string())).await;
    let fixed_now = DateTime::parse_from_rfc3339("2026-07-01T09:00:00Z")?.with_timezone(&Utc);

    let cfg = WebhookDnsConfig::new(server.base_url(), secret)?.with_zones(vec![DnsZoneInfo {
        zone_id: "zone-e06".to_string(),
        zone_name: "example.test".to_string(),
    }]);
    let provider = WebhookDnsProvider::new(cfg, loopback_validator())?
        .with_clock(Arc::new(FixedClock(fixed_now)));
    assert_eq!(provider.kind(), DnsProviderKind::CustomWebhook);

    // 1. Unsigned or wrong-secret request rejected (401/403)
    let bad_cfg =
        WebhookDnsConfig::new(server.base_url(), "wrong-secret")?.with_zones(vec![DnsZoneInfo {
            zone_id: "zone-e06".to_string(),
            zone_name: "example.test".to_string(),
        }]);
    let bad_provider = WebhookDnsProvider::new(bad_cfg, loopback_validator())?
        .with_clock(Arc::new(FixedClock(fixed_now)));
    let bad_err = bad_provider
        .query_records("example.test", "app.example.test", &[DnsRecordType::A])
        .await
        .expect_err("wrong HMAC secret must be rejected");
    assert!(matches!(
        bad_err.code,
        ErrorCode::Unauthorized | ErrorCode::ProviderAccessDenied
    ));

    // 2. Valid schema v1.0 query & write with expected_version
    let initial = provider
        .query_records("example.test", "app.example.test", &[DnsRecordType::A])
        .await?;
    assert!(initial.is_empty());

    let create_req = DnsUpsertRequest {
        zone: "example.test".to_string(),
        fqdn: "app.example.test".to_string(),
        record_type: DnsRecordType::A,
        desired_values: vec!["198.51.100.11".to_string()],
        ttl: 60,
        proxied: false,
        expected_version: None,
    };
    let created = provider
        .upsert_record(&create_req, Some("e06-idem-create-1"), None)
        .await?;
    assert_eq!(created.status, DnsSyncState::Synced);
    assert_eq!(created.new_version.as_deref(), Some("v1"));

    // 3. Repeat same Idempotency-Key -> idempotent noop, no duplicate write
    let replay = provider
        .upsert_record(&create_req, Some("e06-idem-create-1"), None)
        .await?;
    assert_eq!(replay.status, DnsSyncState::Synced);
    assert_eq!(replay.message.as_deref(), Some("idempotent_noop"));

    // Update to v2 with expected_version=v1
    let v2_req = DnsUpsertRequest {
        desired_values: vec!["198.51.100.12".to_string()],
        expected_version: Some("v1".to_string()),
        ..create_req.clone()
    };
    let v2_res = provider
        .upsert_record(&v2_req, Some("e06-idem-update-2"), None)
        .await?;
    assert_eq!(v2_res.status, DnsSyncState::Synced);
    assert_eq!(v2_res.new_version.as_deref(), Some("v2"));

    // 4. Stale expected_version=v1 -> 409 ConflictExternal (pauses sync)
    let stale_req = DnsUpsertRequest {
        desired_values: vec!["198.51.100.13".to_string()],
        expected_version: Some("v1".to_string()),
        ..create_req.clone()
    };
    let conflict = provider.upsert_record_members(&stale_req).await?;
    assert_eq!(conflict.status, DnsSyncState::ConflictExternal);
    assert_eq!(conflict.new_version.as_deref(), Some("v2"));

    // Withdraw succeeds with current version v2
    let wd = provider
        .withdraw_record_members(&DnsWithdrawRequest {
            zone: "example.test".to_string(),
            fqdn: "app.example.test".to_string(),
            record_type: DnsRecordType::A,
            remove_values: vec!["198.51.100.12".to_string()],
            expected_version: Some("v2".to_string()),
        })
        .await?;
    assert_eq!(wd.status, DnsSyncState::Withdrawn);

    // 5. Inject 503/timeout & malformed JSON -> rejected and classified safely
    server.inject_fault(HttpFault::ServerError5xx {
        status: 503,
        body: None,
    });
    let err_503 = provider
        .query_records("example.test", "app.example.test", &[DnsRecordType::A])
        .await
        .expect_err("503 expected");
    assert!(err_503.retryable);

    // Malformed JSON endpoint
    let bad_router = Router::new().route(
        "/query",
        post(|| async { (StatusCode::OK, "{malformed-json") }),
    );
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let bad_addr = listener.local_addr()?;
    let bad_srv = tokio::spawn(async move {
        let _ = cp_http::common::serve_listener(listener, bad_router).await;
    });
    let bad_json_cfg = WebhookDnsConfig::new(format!("http://{bad_addr}"), secret)?;
    let bad_json_prov = WebhookDnsProvider::new(bad_json_cfg, loopback_validator())?;
    let parse_err = bad_json_prov
        .query_records("example.test", "app.example.test", &[DnsRecordType::A])
        .await
        .expect_err("malformed JSON must be rejected");
    assert!(!parse_err.message.is_empty());

    bad_srv.abort();
    Ok(())
}
