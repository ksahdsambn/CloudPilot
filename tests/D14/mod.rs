//! Stage D task D14 integration test suite (`DNS-01`: Tencent Cloud DNSPod adapter).

use chrono::{TimeZone, Utc};
use cp_core::{
    CoreError, DnsProvider, DnsProviderKind, DnsRecordType, DnsSyncState, DnsUpsertRequest,
    DnsWithdrawRequest, ErrorCode, RequestId,
};
use cp_http::common::axum::{
    http::{header::LOCATION, StatusCode},
    response::IntoResponse,
    routing::post,
    Json, Router,
};
use cp_http::common::AppState;
use cp_http::routes::{build_router, d14};
use cp_providers::dns::dnspod::{
    sign_tc3_request, DnspodConfig, DnspodDnsProvider, DNSPOD_TC3_VERSION,
};
use cp_providers::egress::{PolicyEgressValidator, RedirectPolicy};
use cp_sim::http_mock::HttpFault;
use cp_sim::{MockDnspodServer, SimClock};
use serde_json::json;
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use tokio::net::TcpListener;

fn test_egress_validator() -> Arc<PolicyEgressValidator> {
    Arc::new(
        PolicyEgressValidator::new()
            .with_test_loopback_allowed(true)
            .with_test_http_allowed(true),
    )
}

async fn spawn_ephemeral_axum(router: Router) -> (String, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind ephemeral localhost port");
    let addr = listener.local_addr().expect("local_addr");
    let handle = tokio::spawn(async move {
        let _ = cp_http::common::serve_listener(listener, router).await;
    });
    (format!("http://{addr}"), handle)
}

#[tokio::test]
async fn tc3_headers_and_signature_verified_against_mock_server() {
    let server = MockDnspodServer::start().await;
    let fixed_now = Utc.with_ymd_and_hms(2026, 6, 1, 12, 34, 56).unwrap();
    let clock = Arc::new(SimClock::new(fixed_now));

    let secret_id = "AKIDTESTPUBLIC123456";
    let secret_key = "Tc3SuperSecretKeyForTest001";

    let cfg = DnspodConfig::tc3(secret_id, secret_key)
        .with_endpoint_url(server.base_url())
        .with_region(Some("ap-guangzhou".to_string()))
        .with_egress_validator(test_egress_validator())
        .with_clock(clock);
    let provider = DnspodDnsProvider::new(cfg).expect("provider");
    assert_eq!(provider.kind(), DnsProviderKind::Dnspod);

    let zones = provider.list_zones().await.expect("list_zones");
    assert_eq!(zones.len(), 1);
    assert_eq!(zones[0].zone_name, "example.test");

    let created = provider
        .upsert_record_members(&DnsUpsertRequest {
            zone: "example.test".to_string(),
            fqdn: "node1.example.test".to_string(),
            record_type: DnsRecordType::A,
            desired_values: vec!["198.51.100.10".to_string()],
            ttl: 600,
            proxied: false,
            expected_version: None,
        })
        .await
        .expect("upsert create");
    assert_eq!(created.status, DnsSyncState::Synced);
    assert!(created.new_version.is_some());

    let updated = provider
        .upsert_record_members(&DnsUpsertRequest {
            zone: "example.test".to_string(),
            fqdn: "node1.example.test".to_string(),
            record_type: DnsRecordType::A,
            desired_values: vec!["198.51.100.20".to_string()],
            ttl: 300,
            proxied: false,
            expected_version: created.new_version.clone(),
        })
        .await
        .expect("upsert modify");
    assert_eq!(updated.status, DnsSyncState::Synced);
    assert_eq!(updated.provider_record_id, created.provider_record_id);

    let queried = provider
        .query_records("example.test", "node1.example.test", &[DnsRecordType::A])
        .await
        .expect("query_records");
    assert_eq!(queried.len(), 1);
    assert_eq!(queried[0].value, "198.51.100.20");
    assert_eq!(queried[0].ttl, 300);

    let withdrawn = provider
        .withdraw_record_members(&DnsWithdrawRequest {
            zone: "example.test".to_string(),
            fqdn: "node1.example.test".to_string(),
            record_type: DnsRecordType::A,
            remove_values: vec!["198.51.100.20".to_string()],
            expected_version: updated.new_version.clone(),
        })
        .await
        .expect("withdraw");
    assert_eq!(withdrawn.status, DnsSyncState::Withdrawn);

    let recorded = server.recorded_requests();
    assert!(!recorded.is_empty());

    let mut seen_actions = Vec::new();
    for req in &recorded {
        let action = req
            .headers
            .get("x-tc-action")
            .expect("X-TC-Action header must exist")
            .clone();
        seen_actions.push(action.clone());

        assert_eq!(
            req.headers.get("x-tc-timestamp").map(String::as_str),
            Some("1780317296")
        );
        assert_eq!(
            req.headers.get("x-tc-version").map(String::as_str),
            Some(DNSPOD_TC3_VERSION)
        );
        assert_eq!(
            req.headers.get("x-tc-region").map(String::as_str),
            Some("ap-guangzhou")
        );

        let expected_signed = sign_tc3_request(
            secret_id,
            secret_key,
            &format!("{}/", server.base_url().trim_end_matches('/')),
            &action,
            fixed_now,
            Some("ap-guangzhou"),
            &req.body_bytes,
        )
        .expect("recompute tc3 signature");
        assert_eq!(
            req.headers.get("authorization").map(String::as_str),
            Some(expected_signed.authorization.as_str()),
            "TC3 Authorization header mismatch for action {action}"
        );

        if action == "CreateRecord" || action == "ModifyRecord" {
            let body_json = req.body_json.as_ref().expect("JSON body");
            assert_eq!(
                body_json.get("RecordLine").and_then(|v| v.as_str()),
                Some("默认")
            );
        }
    }

    assert!(seen_actions.contains(&"DescribeDomainList".to_string()));
    assert!(seen_actions.contains(&"DescribeRecordList".to_string()));
    assert!(seen_actions.contains(&"CreateRecord".to_string()));
    assert!(seen_actions.contains(&"ModifyRecord".to_string()));
    assert!(seen_actions.contains(&"DeleteRecord".to_string()));
}

#[tokio::test]
async fn login_token_mode_full_crud_against_mock_server() {
    let server = MockDnspodServer::start().await;
    let token = "556677,LoginTokenSecretValueABC";
    let cfg = DnspodConfig::login_token(token)
        .with_endpoint_url(server.base_url())
        .with_egress_validator(test_egress_validator());
    let provider = DnspodDnsProvider::new(cfg).expect("provider");

    let zones = provider.list_zones().await.expect("list_zones");
    assert_eq!(zones.len(), 1);

    let res = provider
        .upsert_record_members(&DnsUpsertRequest {
            zone: "example.test".to_string(),
            fqdn: "tok.example.test".to_string(),
            record_type: DnsRecordType::A,
            desired_values: vec!["198.51.100.42".to_string()],
            ttl: 600,
            proxied: false,
            expected_version: None,
        })
        .await
        .expect("create via login_token");
    assert_eq!(res.status, DnsSyncState::Synced);

    let recs = provider
        .query_records("example.test", "tok.example.test", &[DnsRecordType::A])
        .await
        .expect("query via login_token");
    assert_eq!(recs.len(), 1);
    assert_eq!(recs[0].value, "198.51.100.42");

    let updated = provider
        .upsert_record_members(&DnsUpsertRequest {
            zone: "example.test".to_string(),
            fqdn: "tok.example.test".to_string(),
            record_type: DnsRecordType::A,
            desired_values: vec!["198.51.100.43".to_string()],
            ttl: 600,
            proxied: false,
            expected_version: res.new_version.clone(),
        })
        .await
        .expect("modify via login_token");
    assert_eq!(updated.status, DnsSyncState::Synced);

    let withdrawn = provider
        .withdraw_record_members(&DnsWithdrawRequest {
            zone: "example.test".to_string(),
            fqdn: "tok.example.test".to_string(),
            record_type: DnsRecordType::A,
            remove_values: vec!["198.51.100.43".to_string()],
            expected_version: updated.new_version.clone(),
        })
        .await
        .expect("withdraw via login_token");
    assert_eq!(withdrawn.status, DnsSyncState::Withdrawn);
    assert!(server.records_snapshot().is_empty());

    let paths: Vec<String> = server
        .recorded_requests()
        .into_iter()
        .map(|r| r.path)
        .collect();
    assert!(paths.contains(&"/Domain.List".to_string()));
    assert!(paths.contains(&"/Record.Create".to_string()));
    assert!(paths.contains(&"/Record.List".to_string()));
    assert!(paths.contains(&"/Record.Modify".to_string()));
    assert!(paths.contains(&"/Record.Remove".to_string()));
}

#[tokio::test]
async fn apex_and_subdomain_crud_and_shared_recordset_preservation() {
    let server = MockDnspodServer::start().await;
    let cfg = DnspodConfig::tc3("AKIDAPEX123", "SecretApexKey123")
        .with_endpoint_url(server.base_url())
        .with_egress_validator(test_egress_validator());
    let provider = DnspodDnsProvider::new(cfg).expect("provider");

    // 1. Apex `@` record CRUD (with trailing dot normalization).
    let apex_a = provider
        .upsert_record_members(&DnsUpsertRequest {
            zone: "example.test.".to_string(),
            fqdn: "EXAMPLE.TEST.".to_string(),
            record_type: DnsRecordType::A,
            desired_values: vec!["198.51.100.1".to_string()],
            ttl: 600,
            proxied: false,
            expected_version: None,
        })
        .await
        .expect("apex upsert");
    assert_eq!(apex_a.status, DnsSyncState::Synced);

    let snapshot = server.records_snapshot();
    assert_eq!(snapshot.len(), 1);
    assert_eq!(snapshot[0].name, "@");
    assert_eq!(snapshot[0].line, "默认");

    let apex_queried = provider
        .query_records("example.test", "example.test", &[DnsRecordType::A])
        .await
        .expect("query apex");
    assert_eq!(apex_queried.len(), 1);
    assert_eq!(apex_queried[0].fqdn, "example.test");

    // 2. Multi-label subdomain shared recordset CRUD.
    let sub_create = provider
        .upsert_record_members(&DnsUpsertRequest {
            zone: "example.test".to_string(),
            fqdn: "edge.eu.example.test".to_string(),
            record_type: DnsRecordType::AAAA,
            desired_values: vec!["2001:db8::10".to_string(), "2001:db8::11".to_string()],
            ttl: 120,
            proxied: false,
            expected_version: None,
        })
        .await
        .expect("subdomain dual member upsert");
    assert_eq!(sub_create.status, DnsSyncState::Synced);

    // Withdraw only one member (`2001:db8::10`), preserving `2001:db8::11`.
    let partial_withdraw = provider
        .withdraw_record_members(&DnsWithdrawRequest {
            zone: "example.test".to_string(),
            fqdn: "edge.eu.example.test".to_string(),
            record_type: DnsRecordType::AAAA,
            remove_values: vec!["2001:0db8:0000:0000:0000:0000:0000:0010".to_string()],
            expected_version: sub_create.new_version.clone(),
        })
        .await
        .expect("partial withdraw");
    assert_eq!(partial_withdraw.status, DnsSyncState::Withdrawn);
    assert!(partial_withdraw.new_version.is_some());

    let remaining = provider
        .query_records(
            "example.test",
            "edge.eu.example.test",
            &[DnsRecordType::AAAA],
        )
        .await
        .expect("query remaining");
    assert_eq!(remaining.len(), 1);
    assert_eq!(remaining[0].value, "2001:db8::11");

    // 3. Reject out-of-zone FQDN.
    let err = provider
        .query_records("example.test", "hack.other.test", &[DnsRecordType::A])
        .await
        .unwrap_err();
    assert_eq!(err.code, ErrorCode::ValidationError);
}

#[tokio::test]
async fn dualstack_and_a_aaaa_cname_conflict_detection() {
    let server = MockDnspodServer::start().await;
    let cfg = DnspodConfig::tc3("AKIDCONFLICT123", "SecretConflictKey123")
        .with_endpoint_url(server.base_url())
        .with_egress_validator(test_egress_validator());
    let provider = DnspodDnsProvider::new(cfg).expect("provider");

    // Dual-stack: A and AAAA coexist at same FQDN without conflicting with each other.
    let a_res = provider
        .upsert_record_members(&DnsUpsertRequest {
            zone: "example.test".to_string(),
            fqdn: "dual.example.test".to_string(),
            record_type: DnsRecordType::A,
            desired_values: vec!["198.51.100.50".to_string()],
            ttl: 600,
            proxied: false,
            expected_version: None,
        })
        .await
        .expect("upsert A");
    assert_eq!(a_res.status, DnsSyncState::Synced);

    let aaaa_res = provider
        .upsert_record_members(&DnsUpsertRequest {
            zone: "example.test".to_string(),
            fqdn: "dual.example.test".to_string(),
            record_type: DnsRecordType::AAAA,
            desired_values: vec!["2001:db8::50".to_string()],
            ttl: 600,
            proxied: false,
            expected_version: None,
        })
        .await
        .expect("upsert AAAA");
    assert_eq!(aaaa_res.status, DnsSyncState::Synced);

    // 1. Stale expected_version detects external modification.
    let stale_err = provider
        .upsert_record_members(&DnsUpsertRequest {
            zone: "example.test".to_string(),
            fqdn: "dual.example.test".to_string(),
            record_type: DnsRecordType::A,
            desired_values: vec!["198.51.100.51".to_string()],
            ttl: 600,
            proxied: false,
            expected_version: Some("dnspod-v1-staleversion0000".to_string()),
        })
        .await
        .expect("stale version returns ConflictExternal");
    assert_eq!(stale_err.status, DnsSyncState::ConflictExternal);

    // 2. Duplicate / unmanaged remote A records trigger ConflictExternal.
    let raw_client = cp_providers::egress::reqwest::Client::new();
    for ip in ["198.51.100.80", "198.51.100.81"] {
        let resp = raw_client
            .post(server.base_url())
            .header("X-TC-Action", "CreateRecord")
            .json(&json!({
                "Domain": "example.test",
                "SubDomain": "dup",
                "RecordType": "A",
                "Value": ip,
                "TTL": 600
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), 200);
    }
    let dup_conflict = provider
        .upsert_record_members(&DnsUpsertRequest {
            zone: "example.test".to_string(),
            fqdn: "dup.example.test".to_string(),
            record_type: DnsRecordType::A,
            desired_values: vec!["198.51.100.82".to_string()],
            ttl: 600,
            proxied: false,
            expected_version: None,
        })
        .await
        .expect("duplicate records detected");
    assert_eq!(dup_conflict.status, DnsSyncState::ConflictExternal);

    // 3. Same-name CNAME conflict blocks both A and AAAA upserts.
    let cname_resp = raw_client
        .post(server.base_url())
        .header("X-TC-Action", "CreateRecord")
        .json(&json!({
            "Domain": "example.test",
            "SubDomain": "alias",
            "RecordType": "CNAME",
            "Value": "target.example.net",
            "TTL": 600
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(cname_resp.status(), 200);

    let a_cname_conflict = provider
        .upsert_record_members(&DnsUpsertRequest {
            zone: "example.test".to_string(),
            fqdn: "alias.example.test".to_string(),
            record_type: DnsRecordType::A,
            desired_values: vec!["198.51.100.99".to_string()],
            ttl: 600,
            proxied: false,
            expected_version: None,
        })
        .await
        .expect("CNAME vs A conflict");
    assert_eq!(a_cname_conflict.status, DnsSyncState::ConflictExternal);

    let aaaa_cname_conflict = provider
        .upsert_record_members(&DnsUpsertRequest {
            zone: "example.test".to_string(),
            fqdn: "alias.example.test".to_string(),
            record_type: DnsRecordType::AAAA,
            desired_values: vec!["2001:db8::99".to_string()],
            ttl: 600,
            proxied: false,
            expected_version: None,
        })
        .await
        .expect("CNAME vs AAAA conflict");
    assert_eq!(aaaa_cname_conflict.status, DnsSyncState::ConflictExternal);
}

#[tokio::test]
async fn tencent_error_classification_and_http_fault_handling() {
    let next_error: Arc<Mutex<(&'static str, &'static str)>> =
        Arc::new(Mutex::new(("RequestLimitExceeded", "Rate limit exceeded")));
    let state_clone = Arc::clone(&next_error);

    let router = Router::new().route(
        "/",
        post(move || {
            let st = Arc::clone(&state_clone);
            async move {
                let (code, msg) = *st.lock().expect("lock");
                (
                    StatusCode::OK,
                    Json(json!({
                        "Response": {
                            "RequestId": "tc-err-req-1",
                            "Error": {
                                "Code": code,
                                "Message": msg
                            }
                        }
                    })),
                )
            }
        }),
    );
    let (base_url, handle) = spawn_ephemeral_axum(router).await;

    let provider = DnspodDnsProvider::new(
        DnspodConfig::tc3("AKIDERR123", "SecretErrKey123")
            .with_endpoint_url(&base_url)
            .with_egress_validator(test_egress_validator()),
    )
    .expect("provider");

    // 1. RequestLimitExceeded -> ProviderThrottled (retryable)
    let e1 = provider.list_zones().await.unwrap_err();
    assert_eq!(e1.code, ErrorCode::ProviderThrottled);
    assert!(e1.retryable);
    assert_eq!(e1.http_status(), 429);

    // 2. AuthFailure.* -> ProviderAccessDenied (non-retryable)
    *next_error.lock().unwrap() = ("AuthFailure.SignatureFailure", "Signature invalid");
    let e2 = provider.list_zones().await.unwrap_err();
    assert_eq!(e2.code, ErrorCode::ProviderAccessDenied);
    assert!(!e2.retryable);
    assert_eq!(e2.http_status(), 403);

    // 3. InvalidParameter.* -> ValidationError (non-retryable)
    *next_error.lock().unwrap() = ("InvalidParameter.DomainInvalid", "Invalid domain");
    let e3 = provider.list_zones().await.unwrap_err();
    assert_eq!(e3.code, ErrorCode::ValidationError);
    assert!(!e3.retryable);
    assert_eq!(e3.http_status(), 422);

    handle.abort();

    // 4. MockDnspodServer HTTP 429 & 503 fault injection.
    let mock = MockDnspodServer::start().await;
    let mock_provider = DnspodDnsProvider::new(
        DnspodConfig::tc3("AKIDFAULT123", "SecretFaultKey123")
            .with_endpoint_url(mock.base_url())
            .with_egress_validator(test_egress_validator()),
    )
    .expect("provider");

    mock.inject_fault(HttpFault::RateLimit429 {
        retry_after_secs: Some(30),
        body: None,
    });
    let err_429 = mock_provider.list_zones().await.unwrap_err();
    assert_eq!(err_429.code, ErrorCode::ProviderThrottled);
    assert!(err_429.retryable);

    mock.inject_fault(HttpFault::ServerError5xx {
        status: 503,
        body: None,
    });
    let err_503 = mock_provider.list_zones().await.unwrap_err();
    assert_eq!(err_503.code, ErrorCode::InternalError);
    assert!(err_503.retryable);
}

#[tokio::test]
async fn ssrf_egress_validator_blocks_unsafe_endpoints_and_redirects() {
    for blocked_url in [
        "http://dnspod.tencentcloudapi.com",
        "https://127.0.0.1",
        "https://169.254.169.254/latest/meta-data",
        "https://10.0.0.5",
        "https://192.168.1.10",
    ] {
        let provider = DnspodDnsProvider::new(
            DnspodConfig::tc3("AKIDSSRF123", "SecretSsrfKey123").with_endpoint_url(blocked_url),
        )
        .expect("config builds; egress checked on call");
        let err = provider.list_zones().await.unwrap_err();
        assert_eq!(
            err.code,
            ErrorCode::EgressBlocked,
            "expected EgressBlocked for {blocked_url}, got {err:?}"
        );
    }

    // Redirect blocking test.
    let redirect_router = Router::new().route(
        "/",
        post(|| async {
            (
                StatusCode::FOUND,
                [(LOCATION, "https://169.254.169.254/latest/meta-data/")],
                "",
            )
                .into_response()
        }),
    );
    let (redirect_url, handle) = spawn_ephemeral_axum(redirect_router).await;
    let mut cfg = DnspodConfig::tc3("AKIDREDIR123", "SecretRedirKey123")
        .with_endpoint_url(&redirect_url)
        .with_egress_validator(test_egress_validator());
    cfg.request_options.redirect_policy = RedirectPolicy::BlockAll;

    let provider = DnspodDnsProvider::new(cfg).expect("provider");
    let err = provider.list_zones().await.unwrap_err();
    assert_eq!(err.code, ErrorCode::EgressBlocked);
    handle.abort();
}

#[tokio::test]
async fn zero_secret_leakage_across_debug_errors_and_d14_http_helpers() {
    let tc3_id = "AKID_SENTINEL_998877665544";
    let tc3_key = "SECRET_KEY_SENTINEL_DO_NOT_LEAK";
    let login_tok = "99887766,LOGIN_TOKEN_SENTINEL_SECRET";

    let echo_router = Router::new().route(
        "/",
        post({
            let tc3_key = tc3_key.to_string();
            let tc3_id = tc3_id.to_string();
            move || {
                let tc3_key = tc3_key.clone();
                let tc3_id = tc3_id.clone();
                async move {
                    (
                        StatusCode::OK,
                        Json(json!({
                            "Response": {
                                "RequestId": "tc-leak-test",
                                "Error": {
                                    "Code": "AuthFailure.SignatureFailure",
                                    "Message": format!("bad key {tc3_key} for id {tc3_id}")
                                }
                            }
                        })),
                    )
                }
            }
        }),
    );
    let (echo_url, handle) = spawn_ephemeral_axum(echo_router).await;

    let cfg = DnspodConfig::tc3(tc3_id, tc3_key)
        .with_endpoint_url(&echo_url)
        .with_egress_validator(test_egress_validator());
    let cfg_dbg = format!("{cfg:?}");
    assert!(!cfg_dbg.contains(tc3_key));
    assert!(!cfg_dbg.contains(tc3_id));

    let provider = DnspodDnsProvider::new(cfg).expect("provider");
    let prov_dbg = format!("{provider:?}");
    assert!(!prov_dbg.contains(tc3_key));
    assert!(!prov_dbg.contains(tc3_id));

    let err = provider.list_zones().await.unwrap_err();
    assert_eq!(err.code, ErrorCode::ProviderAccessDenied);
    assert!(!err.message.contains(tc3_key));
    assert!(!err.message.contains(tc3_id));

    let test_resp = d14::test_dnspod_provider_connection(&provider).await;
    assert!(!test_resp.ok);
    let err_str = test_resp.error.unwrap_or_default();
    assert!(!err_str.contains(tc3_key));
    assert!(!err_str.contains(tc3_id));

    let tok_cfg = DnspodConfig::login_token(login_tok);
    let tok_dbg = format!("{tok_cfg:?}");
    assert!(!tok_dbg.contains("LOGIN_TOKEN_SENTINEL_SECRET"));
    assert!(!tok_dbg.contains("99887766"));

    // Verify D14 OpenAPI helpers & router composition.
    let mut creds = BTreeMap::new();
    creds.insert("secret_id".to_string(), tc3_id.to_string());
    creds.insert("secret_key".to_string(), tc3_key.to_string());
    let masked = d14::mask_dnspod_credentials(&creds).expect("masked");
    assert_eq!(masked.get("auth_mode").map(String::as_str), Some("tc3"));
    assert_eq!(
        masked.get("secret_key").map(String::as_str),
        Some("[REDACTED]")
    );
    assert!(!format!("{masked:?}").contains(tc3_key));
    assert!(!format!("{masked:?}").contains(tc3_id));

    let built = d14::build_dnspod_provider(Some(&echo_url), &creds, test_egress_validator())
        .expect("build_dnspod_provider");
    let built_test = d14::test_dnspod_provider_connection(&built).await;
    assert!(!built_test.ok);

    let api_err = d14::dnspod_error_to_api_error(
        CoreError::new(ErrorCode::ProviderThrottled, "throttled"),
        RequestId::new(),
    );
    assert_eq!(api_err.inner.code, ErrorCode::ProviderThrottled);

    // Ensure D14::router() merges cleanly into full /api/v1 router without route panic.
    let _full_router = build_router(AppState::default());

    handle.abort();
}
