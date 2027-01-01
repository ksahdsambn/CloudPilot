//! Stage D task D11 integration test suite (`DNS-01`: Cloudflare DNS API v4 adapter).

use cp_core::{
    DnsProvider, DnsProviderKind, DnsRecordType, DnsSyncState, DnsUpsertRequest,
    DnsWithdrawRequest, ErrorCode,
};
use cp_http::common::axum::{
    extract::Query,
    http::{header::LOCATION, HeaderMap, StatusCode},
    response::IntoResponse,
    routing::get,
    Json, Router,
};
use cp_http::common::AppState;
use cp_http::routes::d11::{
    build_cloudflare_provider_from_config, mask_cloudflare_config, probe_cloudflare_provider,
    router as d11_router,
};
use cp_providers::dns::cloudflare::{
    CloudflareDnsConfig, CloudflareDnsProvider, CloudflareRecordType, CloudflareUpsertRecordRequest,
};
use cp_providers::egress::PolicyEgressValidator;
use cp_sim::http_mock::{HttpFault, MockHttpRecorder, RunningHttpMock};
use cp_sim::{CloudflareDnsRecord, CloudflareZone, MockCloudflareServer};
use serde_json::json;
use std::collections::BTreeMap;

fn test_egress_validator() -> PolicyEgressValidator {
    PolicyEgressValidator::new()
        .with_test_loopback_allowed(true)
        .with_test_http_allowed(true)
}

fn provider_for_mock(base_url: &str, token: &str) -> CloudflareDnsProvider {
    let cfg = CloudflareDnsConfig::new(token)
        .with_base_url(base_url)
        .with_egress_validator(test_egress_validator());
    CloudflareDnsProvider::new(cfg).expect("valid cloudflare config")
}

#[tokio::test]
async fn d11_zone_listing_and_zone_scoping() {
    let mock = MockCloudflareServer::start().await;
    mock.set_expected_token(Some("cf-token-zone-scope".to_string()));
    mock.seed_zone(CloudflareZone {
        id: "cf-zone-2".to_string(),
        name: "second.test".to_string(),
        status: "active".to_string(),
    });

    let all_provider = provider_for_mock(mock.base_url(), "cf-token-zone-scope");
    assert_eq!(all_provider.kind(), DnsProviderKind::Cloudflare);
    let zones = all_provider.list_zones().await.expect("list zones");
    assert_eq!(zones.len(), 2);
    assert!(zones
        .iter()
        .any(|z| z.zone_id == "cf-zone-1" && z.zone_name == "example.test"));
    assert!(zones
        .iter()
        .any(|z| z.zone_id == "cf-zone-2" && z.zone_name == "second.test"));

    let scoped_cfg = CloudflareDnsConfig::new("cf-token-zone-scope")
        .with_zone_id("cf-zone-2")
        .with_base_url(mock.base_url())
        .with_egress_validator(test_egress_validator());
    let scoped = CloudflareDnsProvider::new(scoped_cfg).expect("scoped provider");
    let scoped_zones = scoped.list_zones().await.expect("scoped list zones");
    assert_eq!(scoped_zones.len(), 1);
    assert_eq!(scoped_zones[0].zone_id, "cf-zone-2");
    assert_eq!(scoped_zones[0].zone_name, "second.test");

    let out_of_scope_err = scoped
        .query_records("example.test", "app.example.test", &[DnsRecordType::A])
        .await
        .expect_err("out of scope zone must fail");
    assert_eq!(out_of_scope_err.code, ErrorCode::NotFound);
}

#[tokio::test]
async fn d11_dual_stack_a_and_aaaa_upsert_update_proxied_and_withdraw_preserve_unmanaged() {
    let mock = MockCloudflareServer::start().await;
    mock.set_expected_token(Some("cf-token-dualstack".to_string()));

    // Seed unmanaged TXT and MX records on the same FQDN to verify they are untouched.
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

    let provider = provider_for_mock(mock.base_url(), "cf-token-dualstack");

    // 1. Create A record with proxied=true (using mixed-case/trailing-dot FQDN normalization).
    let a_create = provider
        .upsert_record_members(&DnsUpsertRequest {
            zone: "example.test".to_string(),
            fqdn: "CF-A.Example.Test.".to_string(),
            record_type: DnsRecordType::A,
            desired_values: vec!["198.51.100.10".to_string()],
            ttl: 60,
            proxied: true,
            expected_version: None,
        })
        .await
        .expect("create A");
    assert_eq!(a_create.status, DnsSyncState::Synced);
    let a_ver_1 = a_create.new_version.clone().expect("version");

    // 2. Create AAAA record independently (proxied=false).
    let aaaa_create = provider
        .upsert_record_members(&DnsUpsertRequest {
            zone: "example.test".to_string(),
            fqdn: "cf-a.example.test".to_string(),
            record_type: DnsRecordType::AAAA,
            desired_values: vec!["2001:0db8:0000:0000:0000:0000:0000:0010".to_string()],
            ttl: 120,
            proxied: false,
            expected_version: None,
        })
        .await
        .expect("create AAAA");
    assert_eq!(aaaa_create.status, DnsSyncState::Synced);

    // Readback both A and AAAA.
    let readback = provider
        .query_records(
            "example.test",
            "cf-a.example.test",
            &[DnsRecordType::A, DnsRecordType::AAAA],
        )
        .await
        .expect("readback");
    assert_eq!(readback.len(), 2);
    let a_rec = readback
        .iter()
        .find(|r| r.record_type == DnsRecordType::A)
        .expect("A record");
    assert_eq!(a_rec.value, "198.51.100.10");
    assert_eq!(a_rec.proxied, Some(true));
    assert_eq!(a_rec.ttl, 60);

    let aaaa_rec = readback
        .iter()
        .find(|r| r.record_type == DnsRecordType::AAAA)
        .expect("AAAA record");
    assert_eq!(aaaa_rec.value, "2001:db8::10");
    assert_eq!(aaaa_rec.proxied, Some(false));

    // 3. Update A record to proxied=false, ttl=120, new IP using expected_version.
    let a_update = provider
        .upsert_record_members(&DnsUpsertRequest {
            zone: "example.test".to_string(),
            fqdn: "cf-a.example.test".to_string(),
            record_type: DnsRecordType::A,
            desired_values: vec!["198.51.100.20".to_string()],
            ttl: 120,
            proxied: false,
            expected_version: Some(a_ver_1),
        })
        .await
        .expect("update A");
    assert_eq!(a_update.status, DnsSyncState::Synced);
    let a_ver_2 = a_update.new_version.clone().expect("updated version");

    let a_only = provider
        .query_records("example.test", "cf-a.example.test", &[DnsRecordType::A])
        .await
        .expect("readback A");
    assert_eq!(a_only.len(), 1);
    assert_eq!(a_only[0].value, "198.51.100.20");
    assert_eq!(a_only[0].proxied, Some(false));
    assert_eq!(a_only[0].ttl, 120);

    // 4. Dry-run reports noop when in sync and does not mutate.
    let noop_plan = provider
        .dry_run_upsert(&DnsUpsertRequest {
            zone: "example.test".to_string(),
            fqdn: "cf-a.example.test".to_string(),
            record_type: DnsRecordType::A,
            desired_values: vec!["198.51.100.20".to_string()],
            ttl: 120,
            proxied: false,
            expected_version: Some(a_ver_2.clone()),
        })
        .await
        .expect("dry run");
    assert_eq!(noop_plan.action, "noop");
    assert!(!noop_plan.has_conflict);

    // 5. Withdraw managed A record; verify AAAA and unmanaged TXT/MX remain intact.
    let withdraw = provider
        .withdraw_record_members(&DnsWithdrawRequest {
            zone: "example.test".to_string(),
            fqdn: "cf-a.example.test".to_string(),
            record_type: DnsRecordType::A,
            remove_values: vec!["198.51.100.20".to_string()],
            expected_version: Some(a_ver_2),
        })
        .await
        .expect("withdraw A");
    assert_eq!(withdraw.status, DnsSyncState::Withdrawn);

    let snapshot = mock.records_snapshot();
    assert!(!snapshot.iter().any(|r| r.record_type == "A"));
    assert!(snapshot
        .iter()
        .any(|r| r.record_type == "AAAA" && r.content == "2001:db8::10"));
    assert!(snapshot
        .iter()
        .any(|r| r.id == "cf-unmanaged-txt" && r.content == "v=spf1 -all"));
    assert!(snapshot
        .iter()
        .any(|r| r.id == "cf-unmanaged-mx" && r.content == "mail.example.test"));
}

#[tokio::test]
async fn d11_native_txt_cname_proxied_safety_default_and_delete_record() {
    let mock = MockCloudflareServer::start().await;
    mock.set_expected_token(Some("cf-native-token".to_string()));
    let provider = provider_for_mock(mock.base_url(), "cf-native-token");

    // Native upsert defaults proxied to false when None.
    let a_rec = provider
        .upsert_record(&CloudflareUpsertRecordRequest {
            zone: "example.test".to_string(),
            fqdn: "api.example.test".to_string(),
            record_type: CloudflareRecordType::A,
            content: "203.0.113.5".to_string(),
            ttl: 120,
            proxied: None,
            expected_record_id: None,
            expected_content: None,
        })
        .await
        .expect("native A upsert");
    assert!(!a_rec.proxied);

    // TXT upsert succeeds with proxied=None (defaults to false).
    let txt_rec = provider
        .upsert_record(&CloudflareUpsertRecordRequest {
            zone: "example.test".to_string(),
            fqdn: "_acme-challenge.example.test".to_string(),
            record_type: CloudflareRecordType::TXT,
            content: "challenge-token-abc".to_string(),
            ttl: 120,
            proxied: None,
            expected_record_id: None,
            expected_content: None,
        })
        .await
        .expect("native TXT upsert");
    assert_eq!(txt_rec.record_type, "TXT");
    assert!(!txt_rec.proxied);

    // TXT with proxied=Some(true) is rejected as validation error.
    let txt_proxied_err = provider
        .upsert_record(&CloudflareUpsertRecordRequest {
            zone: "example.test".to_string(),
            fqdn: "_acme-challenge.example.test".to_string(),
            record_type: CloudflareRecordType::TXT,
            content: "challenge-token-abc".to_string(),
            ttl: 120,
            proxied: Some(true),
            expected_record_id: None,
            expected_content: None,
        })
        .await
        .expect_err("proxied TXT rejected");
    assert_eq!(txt_proxied_err.code, ErrorCode::ValidationError);

    // CNAME upsert on fresh host succeeds with proxied=false default.
    let cname_rec = provider
        .upsert_record(&CloudflareUpsertRecordRequest {
            zone: "example.test".to_string(),
            fqdn: "alias.example.test".to_string(),
            record_type: CloudflareRecordType::CNAME,
            content: "api.example.test.".to_string(),
            ttl: 120,
            proxied: None,
            expected_record_id: None,
            expected_content: None,
        })
        .await
        .expect("native CNAME upsert");
    assert_eq!(cname_rec.record_type, "CNAME");
    assert_eq!(cname_rec.content, "api.example.test");
    assert!(!cname_rec.proxied);

    let listed = provider
        .list_records("cf-zone-1", None, None)
        .await
        .expect("list records");
    assert_eq!(listed.len(), 3);

    provider
        .delete_record("cf-zone-1", &txt_rec.id)
        .await
        .expect("delete TXT record");
    let after_delete = provider
        .list_records("cf-zone-1", None, Some(&CloudflareRecordType::TXT))
        .await
        .expect("list TXT");
    assert!(after_delete.is_empty());
}

#[tokio::test]
async fn d11_conflict_detection_cname_and_external_modification_and_duplicates() {
    let mock = MockCloudflareServer::start().await;
    mock.set_expected_token(Some("cf-conflict-token".to_string()));
    let provider = provider_for_mock(mock.base_url(), "cf-conflict-token");

    // 1. Existing CNAME causes ConflictExternal for DnsProvider::upsert_record_members
    //    and ResourceConflict for native upsert_record.
    mock.seed_record(CloudflareDnsRecord {
        id: "cf-cname-1".to_string(),
        zone_id: "cf-zone-1".to_string(),
        zone_name: "example.test".to_string(),
        name: "cname-host.example.test".to_string(),
        record_type: "CNAME".to_string(),
        content: "target.example.test".to_string(),
        ttl: 120,
        proxied: false,
    });

    let cname_sync = provider
        .upsert_record_members(&DnsUpsertRequest {
            zone: "example.test".to_string(),
            fqdn: "cname-host.example.test".to_string(),
            record_type: DnsRecordType::A,
            desired_values: vec!["198.51.100.30".to_string()],
            ttl: 120,
            proxied: false,
            expected_version: None,
        })
        .await
        .expect("CNAME conflict returns ConflictExternal status");
    assert_eq!(cname_sync.status, DnsSyncState::ConflictExternal);

    let native_cname_err = provider
        .upsert_record(&CloudflareUpsertRecordRequest {
            zone: "example.test".to_string(),
            fqdn: "cname-host.example.test".to_string(),
            record_type: CloudflareRecordType::A,
            content: "198.51.100.30".to_string(),
            ttl: 120,
            proxied: None,
            expected_record_id: None,
            expected_content: None,
        })
        .await
        .expect_err("native upsert rejects CNAME conflict");
    assert_eq!(native_cname_err.code, ErrorCode::ResourceConflict);

    // 2. External modification causes expected_version mismatch -> ConflictExternal (no overwrite).
    let created = provider
        .upsert_record_members(&DnsUpsertRequest {
            zone: "example.test".to_string(),
            fqdn: "node1.example.test".to_string(),
            record_type: DnsRecordType::A,
            desired_values: vec!["198.51.100.10".to_string()],
            ttl: 120,
            proxied: false,
            expected_version: None,
        })
        .await
        .expect("create node1");
    let rec_id = created.provider_record_id.clone().expect("record id");
    let stale_version = created.new_version.clone().expect("version");

    // Simulate out-of-band console change to 203.0.113.77.
    mock.seed_record(CloudflareDnsRecord {
        id: rec_id,
        zone_id: "cf-zone-1".to_string(),
        zone_name: "example.test".to_string(),
        name: "node1.example.test".to_string(),
        record_type: "A".to_string(),
        content: "203.0.113.77".to_string(),
        ttl: 120,
        proxied: false,
    });

    let conflict_res = provider
        .upsert_record_members(&DnsUpsertRequest {
            zone: "example.test".to_string(),
            fqdn: "node1.example.test".to_string(),
            record_type: DnsRecordType::A,
            desired_values: vec!["198.51.100.20".to_string()],
            ttl: 120,
            proxied: false,
            expected_version: Some(stale_version),
        })
        .await
        .expect("conflict detection");
    assert_eq!(conflict_res.status, DnsSyncState::ConflictExternal);

    // Remote value must NOT have been overwritten.
    let readback = provider
        .query_records("example.test", "node1.example.test", &[DnsRecordType::A])
        .await
        .expect("query");
    assert_eq!(readback[0].value, "203.0.113.77");

    // 3. Duplicate A records conflict detection when expecting single managed member.
    mock.seed_record(CloudflareDnsRecord {
        id: "cf-dup-2".to_string(),
        zone_id: "cf-zone-1".to_string(),
        zone_name: "example.test".to_string(),
        name: "node1.example.test".to_string(),
        record_type: "A".to_string(),
        content: "203.0.113.88".to_string(),
        ttl: 120,
        proxied: false,
    });
    let dup_res = provider
        .upsert_record_members(&DnsUpsertRequest {
            zone: "example.test".to_string(),
            fqdn: "node1.example.test".to_string(),
            record_type: DnsRecordType::A,
            desired_values: vec!["198.51.100.20".to_string()],
            ttl: 120,
            proxied: false,
            expected_version: None,
        })
        .await
        .expect("duplicate detection");
    assert_eq!(dup_res.status, DnsSyncState::ConflictExternal);
}

#[tokio::test]
async fn d11_rate_limit_429_retry_after_and_5xx_retryable_classification() {
    let mock = MockCloudflareServer::start().await;
    mock.set_expected_token(Some("cf-rate-token".to_string()));
    let provider = provider_for_mock(mock.base_url(), "cf-rate-token");

    mock.inject_fault(HttpFault::RateLimit429 {
        retry_after_secs: Some(7),
        body: Some(json!({
            "success": false,
            "errors": [{"code": 10112, "message": "Rate limit exceeded"}]
        })),
    });

    let err_429 = provider
        .list_zones()
        .await
        .expect_err("429 should be classified as ProviderThrottled");
    assert_eq!(err_429.code, ErrorCode::ProviderThrottled);
    assert!(err_429.retryable);
    assert_eq!(err_429.http_status(), 429);
    assert!(err_429
        .details
        .iter()
        .any(|d| d.field == "retry_after_seconds" && d.reason == "7"));

    mock.inject_fault(HttpFault::ServerError5xx {
        status: 503,
        body: None,
    });
    let err_503 = provider
        .list_zones()
        .await
        .expect_err("503 should be retryable ProviderTimeout");
    assert_eq!(err_503.code, ErrorCode::ProviderTimeout);
    assert!(err_503.retryable);
}

#[tokio::test]
async fn d11_auth_401_403_errors_never_leak_api_token() {
    let secret = "cf_live_super_secret_token_do_not_leak_42";
    let mock = MockCloudflareServer::start().await;
    mock.set_expected_token(Some("different-valid-token".to_string()));

    let provider = provider_for_mock(mock.base_url(), secret);
    let err_401 = provider.health_check().await.expect_err("401 expected");
    assert_eq!(err_401.code, ErrorCode::Unauthorized);
    assert!(!err_401.retryable);
    assert!(!err_401.message.contains(secret));
    assert!(!format!("{err_401:?}").contains(secret));
    assert!(!format!("{provider:?}").contains(secret));

    // Also test 403 Forbidden (even if upstream echoes the token in an error body!).
    let recorder = MockHttpRecorder::new();
    let echoed_secret = secret.to_string();
    let router = Router::new().route(
        "/client/v4/user/tokens/verify",
        get(move || {
            let leaked = echoed_secret.clone();
            async move {
                (
                    StatusCode::FORBIDDEN,
                    Json(json!({
                        "success": false,
                        "errors": [{
                            "code": 9106,
                            "message": format!("Forbidden for Bearer {leaked}")
                        }]
                    })),
                )
            }
        }),
    );
    let server = RunningHttpMock::spawn(router, recorder).await;
    let p403 = provider_for_mock(&server.base_url, secret);
    let err_403 = p403.health_check().await.expect_err("403 expected");
    assert_eq!(err_403.code, ErrorCode::ProviderAccessDenied);
    assert!(!err_403.retryable);
    assert!(!err_403.message.contains(secret));
    assert!(!format!("{err_403:?}").contains(secret));
}

#[tokio::test]
async fn d11_pagination_and_token_verify_endpoint() {
    let recorder = MockHttpRecorder::new();
    let router = Router::new()
        .route(
            "/client/v4/user/tokens/verify",
            get(|| async {
                (
                    StatusCode::OK,
                    Json(json!({
                        "success": true,
                        "errors": [],
                        "result": {"id": "tok-1", "status": "active"}
                    })),
                )
            }),
        )
        .route(
            "/client/v4/zones",
            get(|Query(q): Query<BTreeMap<String, String>>| async move {
                let page = q.get("page").map(String::as_str).unwrap_or("1");
                if page == "1" {
                    Json(json!({
                        "success": true,
                        "errors": [],
                        "result": [{"id": "z-1", "name": "one.test", "status": "active"}],
                        "result_info": {"page": 1, "total_pages": 2}
                    }))
                } else {
                    Json(json!({
                        "success": true,
                        "errors": [],
                        "result": [{"id": "z-2", "name": "two.test", "status": "active"}],
                        "result_info": {"page": 2, "total_pages": 2}
                    }))
                }
            }),
        );
    let server = RunningHttpMock::spawn(router, recorder).await;
    let provider = provider_for_mock(&server.base_url, "valid-tok");

    provider.health_check().await.expect("token verify ok");
    let zones = provider.list_zones().await.expect("paginated zones");
    assert_eq!(zones.len(), 2);
    assert_eq!(zones[0].zone_name, "one.test");
    assert_eq!(zones[1].zone_name, "two.test");
}

#[tokio::test]
async fn d11_ssrf_protection_blocks_private_loopback_metadata_http_and_redirects() {
    // Production default validator (no test escape hatches) must block all unsafe custom URLs.
    let unsafe_urls = [
        "http://api.cloudflare.com",
        "http://127.0.0.1:8080",
        "https://127.0.0.1:8443",
        "https://localhost:8443",
        "http://169.254.169.254/latest/meta-data/",
        "https://10.0.0.1",
        "https://192.168.1.10",
        "https://[::1]:8443",
    ];

    for url in unsafe_urls {
        let cfg = CloudflareDnsConfig::new("cf-ssrf-token").with_base_url(url);
        let provider = CloudflareDnsProvider::new(cfg).expect("config parses");
        let err = provider
            .list_zones()
            .await
            .expect_err("SSRF validator must block unsafe custom base URL");
        assert_eq!(
            err.code,
            ErrorCode::EgressBlocked,
            "expected EgressBlocked for {url}, got {:?}",
            err
        );
    }

    // Even when loopback+http is allowed for local testing, 3xx redirects must still be blocked.
    let recorder = MockHttpRecorder::new();
    let redirect_router = Router::new().route(
        "/client/v4/zones",
        get(|| async {
            let mut headers = HeaderMap::new();
            headers.insert(
                LOCATION,
                "http://169.254.169.254/latest/meta-data/".parse().unwrap(),
            );
            (StatusCode::FOUND, headers, "").into_response()
        }),
    );
    let redirect_server = RunningHttpMock::spawn(redirect_router, recorder).await;
    let provider = provider_for_mock(&redirect_server.base_url, "cf-redirect-token");
    let redirect_err = provider
        .list_zones()
        .await
        .expect_err("HTTP redirect must be blocked");
    assert_eq!(redirect_err.code, ErrorCode::EgressBlocked);
}

#[tokio::test]
async fn d11_http_route_helpers_and_probe() {
    let mock = MockCloudflareServer::start().await;
    mock.set_expected_token(Some("cf-probe-secret".to_string()));

    // Ensure router() builds cleanly with AppState.
    let _router: Router<()> = d11_router().with_state(AppState::default());

    let masked =
        mask_cloudflare_config("cf-probe-secret", Some(mock.base_url()), Some("cf-zone-1"));
    assert_eq!(
        masked.get("api_token").map(String::as_str),
        Some("[REDACTED]")
    );
    assert!(!masked.values().any(|v| v.contains("cf-probe-secret")));

    let provider = build_cloudflare_provider_from_config(
        Some(mock.base_url()),
        "cf-probe-secret",
        Some("cf-zone-1"),
        Some(test_egress_validator()),
    )
    .expect("build provider");
    let ok_probe = probe_cloudflare_provider(&provider).await;
    assert!(ok_probe.ok);
    assert_eq!(ok_probe.zones_count, Some(1));
    assert!(ok_probe.error.is_none());

    // Default egress validator blocks loopback mock URL during probe.
    let blocked_provider =
        build_cloudflare_provider_from_config(Some(mock.base_url()), "cf-probe-secret", None, None)
            .expect("build blocked provider");
    let blocked_probe = probe_cloudflare_provider(&blocked_provider).await;
    assert!(!blocked_probe.ok);
    assert!(blocked_probe.error.is_some());
}
