//! Stage D task D13 integration test suite (`DNS-01`: Alibaba Cloud DNS / AliDNS adapter).

use cp_core::{
    DnsProvider, DnsProviderKind, DnsRecordType, DnsSyncState, DnsUpsertRequest,
    DnsWithdrawRequest, ErrorCode,
};
use cp_http::routes::d13::{mask_alidns_config, router, validate_alidns_credentials};
use cp_providers::dns::alidns::{
    alidns_percent_encode, build_canonical_query_string, build_string_to_sign,
    compute_alidns_signature, fqdn_to_rr, rr_to_fqdn, AlidnsConfig, AlidnsDnsProvider,
};
use cp_providers::egress::ipnet::IpNet;
use cp_providers::egress::{EgressAllowlistEntry, EgressAllowlistPurpose, PolicyEgressValidator};
use cp_sim::reqwest;
use cp_sim::{HttpFault, MockAlidnsServer};
use std::collections::{BTreeMap, HashSet};
use std::sync::Arc;

const TEST_KEY_ID: &str = "LTAI5tD13MockKeyId01";
const TEST_KEY_SECRET: &str = "D13SuperSecretAccessKeyValue987";

fn test_validator() -> Arc<PolicyEgressValidator> {
    Arc::new(
        PolicyEgressValidator::new()
            .with_test_loopback_allowed(true)
            .with_test_http_allowed(true),
    )
}

fn make_provider(base_url: &str) -> AlidnsDnsProvider {
    let cfg = AlidnsConfig::new(TEST_KEY_ID, TEST_KEY_SECRET)
        .with_endpoint_url(base_url)
        .with_egress_validator(test_validator());
    AlidnsDnsProvider::new(cfg).expect("valid AlidnsConfig")
}

fn percent_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(hi), Some(lo)) = (
                (bytes[i + 1] as char).to_digit(16),
                (bytes[i + 2] as char).to_digit(16),
            ) {
                out.push(((hi << 4) | lo) as u8);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8(out).expect("utf-8 decoded query component")
}

#[tokio::test]
async fn alidns_canonical_signature_and_nonce_format() {
    assert_eq!(
        alidns_percent_encode("abcABC123-_.~ *:@/"),
        "abcABC123-_.~%20%2A%3A%40%2F"
    );

    let ali = MockAlidnsServer::start().await;
    let provider = make_provider(ali.base_url());

    provider.health_check().await.expect("health_check");
    provider
        .upsert_record_members(&DnsUpsertRequest {
            zone: "example.test".to_string(),
            fqdn: "example.test".to_string(),
            record_type: DnsRecordType::A,
            desired_values: vec!["198.51.100.10".to_string()],
            ttl: 600,
            proxied: false,
            expected_version: None,
        })
        .await
        .expect("upsert apex A");

    let recorded = ali.recorded_requests();
    assert!(recorded.len() >= 2);

    let mut seen_nonces = HashSet::new();
    for req in &recorded {
        let query = req.query.as_deref().expect("query string present");
        assert!(
            !query.contains(TEST_KEY_SECRET),
            "access key secret must never appear on wire"
        );
        for v in req.headers.values() {
            assert!(!v.contains(TEST_KEY_SECRET));
        }

        let mut params = BTreeMap::new();
        let mut wire_signature: Option<String> = None;
        for pair in query.split('&') {
            let (raw_k, raw_v) = pair.split_once('=').expect("k=v query param");
            let k = percent_decode(raw_k);
            let v = percent_decode(raw_v);
            if k == "Signature" {
                wire_signature = Some(v);
            } else {
                params.insert(k, v);
            }
        }

        assert_eq!(params.get("Format").map(String::as_str), Some("JSON"));
        assert_eq!(
            params.get("Version").map(String::as_str),
            Some("2015-01-09")
        );
        assert_eq!(
            params.get("AccessKeyId").map(String::as_str),
            Some(TEST_KEY_ID)
        );
        assert_eq!(
            params.get("SignatureMethod").map(String::as_str),
            Some("HMAC-SHA1")
        );
        assert_eq!(
            params.get("SignatureVersion").map(String::as_str),
            Some("1.0")
        );

        let nonce = params
            .get("SignatureNonce")
            .expect("SignatureNonce present")
            .clone();
        assert!(!nonce.is_empty());
        assert!(
            seen_nonces.insert(nonce),
            "SignatureNonce must be unique per request"
        );

        let canonical_query = build_canonical_query_string(&params);
        let sts = build_string_to_sign(&req.method, &canonical_query);
        let expected_sig = compute_alidns_signature(TEST_KEY_SECRET, &sts);
        assert_eq!(
            wire_signature.as_deref(),
            Some(expected_sig.as_str()),
            "wire Signature must match Alibaba Cloud RPC v2015-01-09 HMAC-SHA1 signature"
        );
    }
}

#[tokio::test]
async fn alidns_apex_and_subdomain_rr_splitting() {
    let ali = MockAlidnsServer::start().await;
    let provider = make_provider(ali.base_url());

    // Apex "@" record with trailing dot and mixed case
    let apex = provider
        .upsert_record_members(&DnsUpsertRequest {
            zone: "Example.Test.".to_string(),
            fqdn: "EXAMPLE.TEST.".to_string(),
            record_type: DnsRecordType::A,
            desired_values: vec!["198.51.100.1".to_string()],
            ttl: 600,
            proxied: false,
            expected_version: None,
        })
        .await
        .expect("apex upsert");
    assert_eq!(apex.status, DnsSyncState::Synced);

    // Multi-label subdomain RR
    let sub = provider
        .upsert_record_members(&DnsUpsertRequest {
            zone: "example.test".to_string(),
            fqdn: "node1.ap-east.example.test".to_string(),
            record_type: DnsRecordType::A,
            desired_values: vec!["198.51.100.2".to_string()],
            ttl: 300,
            proxied: false,
            expected_version: None,
        })
        .await
        .expect("subdomain upsert");
    assert_eq!(sub.status, DnsSyncState::Synced);

    let snap = ali.records_snapshot();
    assert_eq!(snap.len(), 2);
    assert!(snap
        .iter()
        .any(|r| r.domain_name == "example.test" && r.rr == "@" && r.value == "198.51.100.1"));
    assert!(snap.iter().any(|r| {
        r.domain_name == "example.test" && r.rr == "node1.ap-east" && r.value == "198.51.100.2"
    }));

    let apex_readback = provider
        .query_records("example.test", "example.test", &[DnsRecordType::A])
        .await
        .expect("query apex");
    assert_eq!(apex_readback.len(), 1);
    assert_eq!(apex_readback[0].fqdn, "example.test");

    let sub_readback = provider
        .query_records(
            "example.test",
            "node1.ap-east.example.test",
            &[DnsRecordType::A],
        )
        .await
        .expect("query sub");
    assert_eq!(sub_readback.len(), 1);
    assert_eq!(sub_readback[0].fqdn, "node1.ap-east.example.test");

    // Label-boundary escape checks must fail validation before hitting network
    let reqs_before = ali.recorded_requests().len();
    let err_prefix = provider
        .query_records("example.test", "evil-example.test", &[DnsRecordType::A])
        .await
        .expect_err("evil-example.test must be rejected");
    assert_eq!(err_prefix.code, ErrorCode::ValidationError);

    let err_other = fqdn_to_rr("example.test", "example.test.attacker.org")
        .expect_err("out-of-zone suffix must be rejected");
    assert_eq!(err_other.code, ErrorCode::ValidationError);
    assert_eq!(rr_to_fqdn("example.test", "@").unwrap(), "example.test");
    assert_eq!(
        ali.recorded_requests().len(),
        reqs_before,
        "invalid FQDN must not trigger HTTP calls"
    );
}

#[tokio::test]
async fn alidns_a_and_aaaa_crud_and_shared_members() {
    let ali = MockAlidnsServer::start().await;
    ali.seed_domain("corp.test");
    let provider = make_provider(ali.base_url());
    assert_eq!(provider.kind(), DnsProviderKind::Alidns);

    let zones = provider.list_zones().await.expect("list_zones");
    let zone_names: Vec<&str> = zones.iter().map(|z| z.zone_name.as_str()).collect();
    assert!(zone_names.contains(&"example.test"));
    assert!(zone_names.contains(&"corp.test"));

    // Create A
    let a_created = provider
        .upsert_record_members(&DnsUpsertRequest {
            zone: "example.test".to_string(),
            fqdn: "host1.example.test".to_string(),
            record_type: DnsRecordType::A,
            desired_values: vec!["198.51.100.10".to_string()],
            ttl: 600,
            proxied: false,
            expected_version: None,
        })
        .await
        .expect("create A");
    assert_eq!(a_created.status, DnsSyncState::Synced);
    let a_id = a_created.provider_record_id.clone().expect("A RecordId");
    let a_ver = a_created.new_version.clone().expect("A version");

    // Create AAAA on same FQDN
    let aaaa_created = provider
        .upsert_record_members(&DnsUpsertRequest {
            zone: "example.test".to_string(),
            fqdn: "host1.example.test".to_string(),
            record_type: DnsRecordType::AAAA,
            desired_values: vec!["2001:db8::10".to_string()],
            ttl: 300,
            proxied: false,
            expected_version: None,
        })
        .await
        .expect("create AAAA");
    assert_eq!(aaaa_created.status, DnsSyncState::Synced);

    // Query both A and AAAA
    let both = provider
        .query_records(
            "example.test",
            "host1.example.test",
            &[DnsRecordType::A, DnsRecordType::AAAA],
        )
        .await
        .expect("query dualstack");
    assert_eq!(both.len(), 2);
    assert!(both.iter().all(|r| r.proxied.is_none()));

    // Update A with expected_version (preserves RecordId)
    let a_updated = provider
        .upsert_record_members(&DnsUpsertRequest {
            zone: "example.test".to_string(),
            fqdn: "host1.example.test".to_string(),
            record_type: DnsRecordType::A,
            desired_values: vec!["198.51.100.20".to_string()],
            ttl: 120,
            proxied: false,
            expected_version: Some(a_ver),
        })
        .await
        .expect("update A");
    assert_eq!(a_updated.status, DnsSyncState::Synced);
    assert_eq!(a_updated.provider_record_id.as_deref(), Some(a_id.as_str()));

    let a_after = provider
        .query_records("example.test", "host1.example.test", &[DnsRecordType::A])
        .await
        .expect("query A after update");
    assert_eq!(a_after.len(), 1);
    assert_eq!(a_after[0].value, "198.51.100.20");
    assert_eq!(a_after[0].ttl, 120);

    // Add second shared A member, then withdraw ONLY the first member
    let shared = provider
        .upsert_record_members(&DnsUpsertRequest {
            zone: "example.test".to_string(),
            fqdn: "host1.example.test".to_string(),
            record_type: DnsRecordType::A,
            desired_values: vec!["198.51.100.20".to_string(), "198.51.100.30".to_string()],
            ttl: 120,
            proxied: false,
            expected_version: None,
        })
        .await
        .expect("add shared member");
    assert_eq!(shared.status, DnsSyncState::Synced);

    let withdrawn_one = provider
        .withdraw_record_members(&DnsWithdrawRequest {
            zone: "example.test".to_string(),
            fqdn: "host1.example.test".to_string(),
            record_type: DnsRecordType::A,
            remove_values: vec!["198.51.100.20".to_string()],
            expected_version: None,
        })
        .await
        .expect("withdraw one A member");
    assert_eq!(withdrawn_one.status, DnsSyncState::Withdrawn);

    let remaining_a = provider
        .query_records("example.test", "host1.example.test", &[DnsRecordType::A])
        .await
        .expect("query remaining A");
    assert_eq!(remaining_a.len(), 1);
    assert_eq!(remaining_a[0].value, "198.51.100.30");

    // Withdraw remaining A and AAAA
    provider
        .withdraw_record_members(&DnsWithdrawRequest {
            zone: "example.test".to_string(),
            fqdn: "host1.example.test".to_string(),
            record_type: DnsRecordType::A,
            remove_values: vec!["198.51.100.30".to_string()],
            expected_version: None,
        })
        .await
        .expect("withdraw remaining A");

    provider
        .withdraw_record_members(&DnsWithdrawRequest {
            zone: "example.test".to_string(),
            fqdn: "host1.example.test".to_string(),
            record_type: DnsRecordType::AAAA,
            remove_values: vec!["2001:db8::10".to_string()],
            expected_version: None,
        })
        .await
        .expect("withdraw AAAA");

    let empty = provider
        .query_records(
            "example.test",
            "host1.example.test",
            &[DnsRecordType::A, DnsRecordType::AAAA],
        )
        .await
        .expect("query after withdraw");
    assert!(empty.is_empty());
}

#[tokio::test]
async fn alidns_conflict_checks_cname_expected_version_and_duplicates() {
    let ali = MockAlidnsServer::start().await;
    let provider = make_provider(ali.base_url());
    let raw_http = reqwest::Client::new();

    // 1. Seed a CNAME record and verify A upsert returns ConflictExternal without overwriting
    let cname_add = raw_http
        .post(format!(
            "{}/?Action=AddDomainRecord&DomainName=example.test&RR=web&Type=CNAME&Value=cdn.example.net",
            ali.base_url()
        ))
        .send()
        .await
        .expect("seed CNAME");
    assert_eq!(cname_add.status(), 200);

    let cname_conflict = provider
        .upsert_record_members(&DnsUpsertRequest {
            zone: "example.test".to_string(),
            fqdn: "web.example.test".to_string(),
            record_type: DnsRecordType::A,
            desired_values: vec!["198.51.100.40".to_string()],
            ttl: 600,
            proxied: false,
            expected_version: None,
        })
        .await
        .expect("CNAME conflict check returns ConflictExternal");
    assert_eq!(cname_conflict.status, DnsSyncState::ConflictExternal);
    assert!(ali
        .records_snapshot()
        .iter()
        .any(|r| r.rr == "web" && r.record_type == "CNAME"));

    // 2. External modification invalidates expected_version on both upsert and withdraw
    let created = provider
        .upsert_record_members(&DnsUpsertRequest {
            zone: "example.test".to_string(),
            fqdn: "app.example.test".to_string(),
            record_type: DnsRecordType::A,
            desired_values: vec!["198.51.100.50".to_string()],
            ttl: 600,
            proxied: false,
            expected_version: None,
        })
        .await
        .expect("create app A");
    let rec_id = created.provider_record_id.expect("rec_id");
    let stale_version = created.new_version.expect("stale version");

    let ext_update = raw_http
        .post(format!(
            "{}/?Action=UpdateDomainRecord&RecordId={rec_id}&RR=app&Type=A&Value=203.0.113.99",
            ali.base_url()
        ))
        .send()
        .await
        .expect("external modification");
    assert_eq!(ext_update.status(), 200);

    let conflict_upsert = provider
        .upsert_record_members(&DnsUpsertRequest {
            zone: "example.test".to_string(),
            fqdn: "app.example.test".to_string(),
            record_type: DnsRecordType::A,
            desired_values: vec!["198.51.100.51".to_string()],
            ttl: 600,
            proxied: false,
            expected_version: Some(stale_version.clone()),
        })
        .await
        .expect("upsert conflict check");
    assert_eq!(conflict_upsert.status, DnsSyncState::ConflictExternal);

    let conflict_withdraw = provider
        .withdraw_record_members(&DnsWithdrawRequest {
            zone: "example.test".to_string(),
            fqdn: "app.example.test".to_string(),
            record_type: DnsRecordType::A,
            remove_values: vec!["203.0.113.99".to_string()],
            expected_version: Some(stale_version),
        })
        .await
        .expect("withdraw conflict check");
    assert_eq!(conflict_withdraw.status, DnsSyncState::ConflictExternal);
    assert!(ali
        .records_snapshot()
        .iter()
        .any(|r| r.rr == "app" && r.value == "203.0.113.99"));

    // 3. Multiple unmatched existing records refuse blind overwrite
    let _ = raw_http
        .post(format!(
            "{}/?Action=AddDomainRecord&DomainName=example.test&RR=multi&Type=A&Value=198.51.100.61",
            ali.base_url()
        ))
        .send()
        .await
        .unwrap();
    let _ = raw_http
        .post(format!(
            "{}/?Action=AddDomainRecord&DomainName=example.test&RR=multi&Type=A&Value=198.51.100.62",
            ali.base_url()
        ))
        .send()
        .await
        .unwrap();

    let multi_conflict = provider
        .upsert_record_members(&DnsUpsertRequest {
            zone: "example.test".to_string(),
            fqdn: "multi.example.test".to_string(),
            record_type: DnsRecordType::A,
            desired_values: vec!["198.51.100.99".to_string()],
            ttl: 600,
            proxied: false,
            expected_version: None,
        })
        .await
        .expect("multi-record conflict check");
    assert_eq!(multi_conflict.status, DnsSyncState::ConflictExternal);

    // 4. Upstream DomainRecordDuplicate fault maps to ResourceConflict
    ali.inject_fault(HttpFault::CustomResponse {
        status: 400,
        body: serde_json::json!({
            "RequestId": "ali-dup-1",
            "Code": "DomainRecordDuplicate",
            "Message": "The DNS record already exists."
        })
        .to_string(),
    });
    let dup_err = provider
        .upsert_record_members(&DnsUpsertRequest {
            zone: "example.test".to_string(),
            fqdn: "dup.example.test".to_string(),
            record_type: DnsRecordType::A,
            desired_values: vec!["198.51.100.77".to_string()],
            ttl: 600,
            proxied: false,
            expected_version: None,
        })
        .await
        .expect_err("duplicate fault");
    assert_eq!(dup_err.code, ErrorCode::ResourceConflict);
    assert!(!dup_err.retryable);
}

#[tokio::test]
async fn alidns_throttling_and_auth_error_classification() {
    let ali = MockAlidnsServer::start().await;
    let provider = make_provider(ali.base_url());

    // Throttling.User (retryable)
    ali.inject_fault(HttpFault::CustomResponse {
        status: 400,
        body: serde_json::json!({
            "RequestId": "ali-thr-1",
            "Code": "Throttling.User",
            "Message": "Request was denied due to user flow control."
        })
        .to_string(),
    });
    let thr_err = provider
        .list_zones()
        .await
        .expect_err("Throttling.User must fail");
    assert_eq!(thr_err.code, ErrorCode::ProviderThrottled);
    assert!(thr_err.retryable);
    assert_eq!(thr_err.http_status(), 429);

    // HTTP 429 RateLimit
    ali.inject_fault(HttpFault::RateLimit429 {
        retry_after_secs: Some(3),
        body: Some(serde_json::json!({
            "RequestId": "ali-thr-2",
            "Code": "Throttling",
            "Message": "Too many requests"
        })),
    });
    let rate_err = provider
        .health_check()
        .await
        .expect_err("HTTP 429 must fail");
    assert_eq!(rate_err.code, ErrorCode::ProviderThrottled);
    assert!(rate_err.retryable);

    // InvalidAccessKeyId.NotFound (non-retryable auth failure)
    ali.inject_fault(HttpFault::CustomResponse {
        status: 404,
        body: serde_json::json!({
            "RequestId": "ali-auth-1",
            "Code": "InvalidAccessKeyId.NotFound",
            "Message": "Specified access key is not found."
        })
        .to_string(),
    });
    let auth_err = provider
        .health_check()
        .await
        .expect_err("InvalidAccessKeyId must fail");
    assert_eq!(auth_err.code, ErrorCode::ProviderAccessDenied);
    assert!(!auth_err.retryable);
    assert_eq!(auth_err.http_status(), 403);

    // SignatureDoesNotMatch (non-retryable auth failure)
    ali.inject_fault(HttpFault::CustomResponse {
        status: 400,
        body: serde_json::json!({
            "RequestId": "ali-auth-2",
            "Code": "SignatureDoesNotMatch",
            "Message": "Specified signature is not matched with our calculation."
        })
        .to_string(),
    });
    let sig_err = provider
        .list_zones()
        .await
        .expect_err("SignatureDoesNotMatch must fail");
    assert_eq!(sig_err.code, ErrorCode::ProviderAccessDenied);
    assert!(!sig_err.retryable);

    // Upstream 503 (retryable ProviderTimeout)
    ali.inject_fault(HttpFault::ServerError5xx {
        status: 503,
        body: None,
    });
    let err_503 = provider.list_zones().await.expect_err("503 must fail");
    assert_eq!(err_503.code, ErrorCode::ProviderTimeout);
    assert!(err_503.retryable);
}

#[tokio::test]
async fn alidns_ssrf_blocking_with_c08_egress_validator() {
    let blocked_endpoints = [
        "http://127.0.0.1:8080",
        "https://127.0.0.1:8443",
        "http://169.254.169.254/latest/meta-data",
        "https://10.0.0.5",
        "https://192.168.1.20",
        "http://alidns.aliyuncs.com",
    ];

    for ep in blocked_endpoints {
        let cfg = AlidnsConfig::new(TEST_KEY_ID, TEST_KEY_SECRET).with_endpoint_url(ep);
        let provider = AlidnsDnsProvider::new(cfg).expect("valid URL syntax");
        let err = provider
            .health_check()
            .await
            .expect_err("SSRF endpoint must be blocked by C08 egress validator");
        assert_eq!(
            err.code,
            ErrorCode::EgressBlocked,
            "endpoint {ep} must return EgressBlocked"
        );
    }

    // Even if an admin allowlists 10.0.0.0/8 for private integrations, PublicProviderApi
    // must still reject private CIDRs.
    let allowlist_validator =
        Arc::new(
            PolicyEgressValidator::new().with_allowlist(vec![EgressAllowlistEntry {
                cidr: "10.0.0.0/8".parse::<IpNet>().unwrap(),
                purpose: EgressAllowlistPurpose::All,
                description: "private lan".to_string(),
            }]),
        );
    let cfg = AlidnsConfig::new(TEST_KEY_ID, TEST_KEY_SECRET)
        .with_endpoint_url("https://10.1.2.3")
        .with_egress_validator(allowlist_validator);
    let provider = AlidnsDnsProvider::new(cfg).unwrap();
    let err = provider
        .list_zones()
        .await
        .expect_err("PublicProviderApi must ignore private allowlist");
    assert_eq!(err.code, ErrorCode::EgressBlocked);

    // Redirects (302) must be blocked by RedirectPolicy::BlockAll
    let ali = MockAlidnsServer::start().await;
    let provider = make_provider(ali.base_url());
    ali.inject_fault(HttpFault::CustomResponse {
        status: 302,
        body: String::new(),
    });
    let redir_err = provider
        .health_check()
        .await
        .expect_err("3xx redirect must be blocked");
    assert_eq!(redir_err.code, ErrorCode::EgressBlocked);
}

#[tokio::test]
async fn alidns_zero_secret_leakage_across_debug_errors_and_http_helpers() {
    let ali = MockAlidnsServer::start().await;
    let cfg = AlidnsConfig::new(TEST_KEY_ID, TEST_KEY_SECRET)
        .with_endpoint_url(ali.base_url())
        .with_egress_validator(test_validator());
    let provider = AlidnsDnsProvider::new(cfg.clone()).unwrap();

    let dbg_cfg = format!("{cfg:?}");
    let dbg_prov = format!("{provider:?}");
    assert!(!dbg_cfg.contains(TEST_KEY_SECRET));
    assert!(!dbg_cfg.contains(TEST_KEY_ID));
    assert!(dbg_cfg.contains("[REDACTED]"));
    assert!(!dbg_prov.contains(TEST_KEY_SECRET));
    assert!(!dbg_prov.contains(TEST_KEY_ID));

    // Even if an upstream response echoes the secret, CoreError must sanitize it
    ali.inject_fault(HttpFault::CustomResponse {
        status: 403,
        body: serde_json::json!({
            "RequestId": "ali-leak-test",
            "Code": "SignatureDoesNotMatch",
            "Message": format!("bad key {TEST_KEY_ID} with secret {TEST_KEY_SECRET}")
        })
        .to_string(),
    });
    let err = provider.health_check().await.expect_err("403 error");
    assert_eq!(err.code, ErrorCode::ProviderAccessDenied);
    assert!(!err.message.contains(TEST_KEY_SECRET));
    assert!(!err.message.contains(TEST_KEY_ID));
    assert!(!format!("{err:?}").contains(TEST_KEY_SECRET));
    assert!(!format!("{err:?}").contains(TEST_KEY_ID));

    // HTTP route module D13 helpers
    let _router = router();
    let mut creds = BTreeMap::new();
    creds.insert("access_key_id".to_string(), TEST_KEY_ID.to_string());
    creds.insert("access_key_secret".to_string(), TEST_KEY_SECRET.to_string());
    let validated = validate_alidns_credentials(&creds, Some(ali.base_url())).unwrap();
    assert!(!format!("{validated:?}").contains(TEST_KEY_SECRET));

    let masked = mask_alidns_config(&creds, Some(ali.base_url()));
    let masked_str = serde_json::to_string(&masked).unwrap();
    assert!(!masked_str.contains(TEST_KEY_SECRET));
    assert!(!masked_str.contains(TEST_KEY_ID));
    assert_eq!(masked.get("access_key_secret").unwrap(), "[REDACTED]");
}
