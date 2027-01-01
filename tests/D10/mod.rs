//! Stage D task D10 integration test suite (`DNS-01`, `DNS-02`).

mod harness;

use chrono::{Duration as ChronoDuration, Utc};
use cp_core::{
    CoreError, DnsBindingStatus, DnsProviderId, DnsRecordMode, DnsRecordType, DnsRemoteRecord,
    DnsRepo, DnsSyncState, ErrorCode, GrantStatus, PageRequest, Role,
};
use cp_core::{DnsProviderKind, SecretCipher};
use cp_db::db::DbPools;
use cp_db::repos::d10::{
    CreateDnsBindingDbInput, CreateDnsProviderDbInput, CreateDnsZoneDbInput, D10Repo,
    PutDnsZoneGrantDbInput,
};
use cp_http::common::axum::extract::Extension;
use cp_http::common::{serve_listener, with_request_id_layer, AppState};
use cp_http::routes::build_router;
use cp_http::routes::c12::C12CommandDeps;
use cp_http::routes::d10::{D10HttpDeps, ACTION_DELETE_DNS_ZONE_GRANT, ACTION_PUT_DNS_ZONE_GRANT};
use cp_jobs::commands::PgCommandBus;
use cp_providers::dns::core::{
    backoff_delay_for_attempt, classify_dns_error, detect_record_conflicts,
    normalize_and_validate_fqdn, validate_ttl, verify_zone_grant, ConflictResolutionMode,
    DnsErrorClass, DnsOperation, DnsOrchestrator, DnsRetryPolicy, DualstackMissingIpPolicy,
    InMemoryDnsProviderRegistry, ManagedRecordExpectation, ReconcileBindingRequest,
    WithdrawBindingRequest, ZoneGrantPolicy,
};
use cp_providers::egress::PolicyEgressValidator;
use cp_sim::{CloudflareDnsRecord, DnsWebhookRecord, MockCloudflareServer, MockDnsWebhookServer};
use harness::{
    expired_reauth_principal, insert_dns_confirmation_token, make_principal,
    make_retryable_throttle_error, make_test_cipher, seed_dns_fixture, EphemeralPg,
    MockCloudflareHttpAdapter, MockWebhookHttpAdapter, ScriptedDnsProvider, TokenMapAuthenticator,
};
use serde_json::{json, Value};
use std::collections::{BTreeMap, HashMap};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Arc;
use std::time::Duration;
use tokio::net::TcpListener;
use tokio::sync::Barrier;
use tokio::task::JoinSet;

async fn spawn_test_server(
    app_state: AppState,
    d10_deps: D10HttpDeps,
    c12_deps: Option<C12CommandDeps>,
) -> anyhow::Result<String> {
    let mut router = build_router(app_state).layer(Extension(d10_deps));
    if let Some(c12) = c12_deps {
        router = router.layer(Extension(c12));
    }
    let app = with_request_id_layer(router);
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    tokio::spawn(async move {
        let _ = serve_listener(listener, app).await;
    });
    Ok(format!("http://{addr}/api/v1"))
}

#[tokio::test]
async fn d10_orchestrator_unit_fqdn_wildcard_ttl_grant_and_retry_classification(
) -> anyhow::Result<()> {
    assert_eq!(
        normalize_and_validate_fqdn(" App.DDNS.Example.Test. ")?,
        "app.ddns.example.test"
    );
    assert_eq!(
        normalize_and_validate_fqdn("*.sub.example.test")?,
        "*.sub.example.test"
    );
    assert!(normalize_and_validate_fqdn("").is_err());
    assert!(normalize_and_validate_fqdn("singlelabel").is_err());
    assert!(normalize_and_validate_fqdn("*.test").is_err());
    assert!(normalize_and_validate_fqdn("*foo.example.test").is_err());
    assert!(normalize_and_validate_fqdn("a.*.example.test").is_err());
    assert!(normalize_and_validate_fqdn("-bad.example.test").is_err());
    assert!(normalize_and_validate_fqdn("bad-.example.test").is_err());

    assert_eq!(validate_ttl(60)?, 60);
    assert_eq!(validate_ttl(86_400)?, 86_400);
    assert!(validate_ttl(59).is_err());
    assert!(validate_ttl(86_401).is_err());

    let policy = ZoneGrantPolicy {
        zone_name: "example.test".to_string(),
        zone_enabled: true,
        zone_allowed_suffixes: vec!["ddns".to_string()],
        zone_max_records: Some(5),
        grant_status: GrantStatus::Active,
        grant_allowed_suffixes: vec!["ddns".to_string()],
        grant_max_records: 2,
        allowed_operations: vec!["create".to_string(), "update".to_string()],
    };
    assert!(verify_zone_grant(
        &policy,
        "node1.ddns.example.test",
        DnsOperation::Create,
        0,
        0
    )
    .is_ok());
    assert!(verify_zone_grant(&policy, "*.ddns.example.test", DnsOperation::Create, 0, 0).is_ok());
    // Label boundary: "myddns" must NOT match "ddns"
    assert!(verify_zone_grant(
        &policy,
        "node1.myddns.example.test",
        DnsOperation::Create,
        0,
        0
    )
    .is_err());
    assert!(verify_zone_grant(
        &policy,
        "node1.other.example.test",
        DnsOperation::Create,
        0,
        0
    )
    .is_err());
    // Disallowed operation
    assert!(verify_zone_grant(
        &policy,
        "node1.ddns.example.test",
        DnsOperation::Delete,
        0,
        0
    )
    .is_err());
    // Record limit reached
    assert!(verify_zone_grant(
        &policy,
        "node1.ddns.example.test",
        DnsOperation::Create,
        2,
        2
    )
    .is_err());

    // Error classification & backoff
    let throttle = make_retryable_throttle_error(1);
    assert_eq!(
        classify_dns_error(&throttle),
        DnsErrorClass::RetryableRateLimited {
            retry_after_secs: Some(1)
        }
    );
    assert_eq!(
        classify_dns_error(&CoreError::new(ErrorCode::ProviderTimeout, "timed out")),
        DnsErrorClass::RetryableTransient
    );
    assert_eq!(
        classify_dns_error(&CoreError::new(ErrorCode::ProviderAccessDenied, "denied")),
        DnsErrorClass::NonRetryableAuth
    );
    assert_eq!(
        classify_dns_error(&CoreError::new(ErrorCode::EgressBlocked, "blocked")),
        DnsErrorClass::NonRetryableEgress
    );

    let retry_policy = DnsRetryPolicy {
        max_attempts: 3,
        base_delay: Duration::from_millis(5),
        max_delay: Duration::from_millis(50),
    };
    assert!(backoff_delay_for_attempt(1, None, &retry_policy) >= Duration::from_millis(10));

    // Scripted retry recovery after transient throttle
    let scripted = ScriptedDnsProvider::new();
    scripted.inject_upsert_fault(DnsRecordType::A, make_retryable_throttle_error(0));
    let orch = DnsOrchestrator::new();
    let zero_retry = DnsRetryPolicy {
        max_attempts: 3,
        base_delay: Duration::ZERO,
        max_delay: Duration::ZERO,
    };
    let outcome = orch
        .reconcile_binding(
            &scripted,
            &ReconcileBindingRequest {
                zone: "example.test".to_string(),
                fqdn: "retry.ddns.example.test".to_string(),
                record_mode: DnsRecordMode::AOnly,
                ttl: 120,
                proxied: false,
                ipv4: Some(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 44))),
                ipv6_addresses: Vec::new(),
                managed_records: Vec::new(),
                expected_version: None,
                dualstack_policy: DualstackMissingIpPolicy::Reject422,
                rollback_on_partial_failure: false,
                conflict_resolution: ConflictResolutionMode::StrictReject,
                preserve_shared_recordset: false,
                retry_policy: zero_retry,
            },
        )
        .await?;
    assert_eq!(outcome.binding_status, DnsBindingStatus::Synced);
    assert_eq!(scripted.snapshot().len(), 1);
    Ok(())
}

#[tokio::test]
async fn d10_dualstack_missing_ipv6_422_and_partial_failure_warning_rollback() -> anyhow::Result<()>
{
    let orch = DnsOrchestrator::new();
    let scripted = ScriptedDnsProvider::new();
    let retry_policy = DnsRetryPolicy {
        max_attempts: 1,
        base_delay: Duration::ZERO,
        max_delay: Duration::ZERO,
    };

    // 1. Missing IPv6 in Reject422 mode -> 422 ValidationError
    let err = orch
        .reconcile_binding(
            &scripted,
            &ReconcileBindingRequest {
                zone: "example.test".to_string(),
                fqdn: "v4only.ddns.example.test".to_string(),
                record_mode: DnsRecordMode::Dualstack,
                ttl: 120,
                proxied: false,
                ipv4: Some(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10))),
                ipv6_addresses: Vec::new(),
                managed_records: Vec::new(),
                expected_version: None,
                dualstack_policy: DualstackMissingIpPolicy::Reject422,
                rollback_on_partial_failure: true,
                conflict_resolution: ConflictResolutionMode::StrictReject,
                preserve_shared_recordset: false,
                retry_policy,
            },
        )
        .await
        .expect_err("missing IPv6 must fail with 422 in Reject422 mode");
    assert_eq!(err.code, ErrorCode::ValidationError);
    assert!(scripted.snapshot().is_empty());

    // 2. Missing IPv6 in WarnAndRollback mode -> PartialFailure + rolled_back + warning
    let warn_res = orch
        .reconcile_binding(
            &scripted,
            &ReconcileBindingRequest {
                zone: "example.test".to_string(),
                fqdn: "v4warn.ddns.example.test".to_string(),
                record_mode: DnsRecordMode::Dualstack,
                ttl: 120,
                proxied: false,
                ipv4: Some(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10))),
                ipv6_addresses: Vec::new(),
                managed_records: Vec::new(),
                expected_version: None,
                dualstack_policy: DualstackMissingIpPolicy::WarnAndRollback,
                rollback_on_partial_failure: true,
                conflict_resolution: ConflictResolutionMode::StrictReject,
                preserve_shared_recordset: false,
                retry_policy,
            },
        )
        .await?;
    assert_eq!(warn_res.binding_status, DnsBindingStatus::PartialFailure);
    assert!(warn_res.rolled_back);
    assert!(!warn_res.warnings.is_empty());
    assert_eq!(
        warn_res.aaaa_outcome.as_ref().unwrap().status,
        DnsSyncState::Failed
    );
    assert!(warn_res.a_outcome.is_none());
    assert!(scripted.snapshot().is_empty());

    // 2b. Missing IPv4 (with IPv6 present) in WarnAndRollback mode -> blames A (not AAAA)
    let warn_v4_missing = orch
        .reconcile_binding(
            &scripted,
            &ReconcileBindingRequest {
                zone: "example.test".to_string(),
                fqdn: "v6warn.ddns.example.test".to_string(),
                record_mode: DnsRecordMode::Dualstack,
                ttl: 120,
                proxied: false,
                ipv4: None,
                ipv6_addresses: vec![IpAddr::V6("2001:db8::10".parse::<Ipv6Addr>()?)],
                managed_records: Vec::new(),
                expected_version: None,
                dualstack_policy: DualstackMissingIpPolicy::WarnAndRollback,
                rollback_on_partial_failure: true,
                conflict_resolution: ConflictResolutionMode::StrictReject,
                preserve_shared_recordset: false,
                retry_policy,
            },
        )
        .await?;
    assert_eq!(
        warn_v4_missing.binding_status,
        DnsBindingStatus::PartialFailure
    );
    assert!(warn_v4_missing.rolled_back);
    assert_eq!(
        warn_v4_missing.a_outcome.as_ref().unwrap().status,
        DnsSyncState::Failed
    );
    assert!(
        warn_v4_missing.aaaa_outcome.is_none(),
        "AAAA must not be blamed when IPv4 is missing"
    );

    // 2c. WarnAndRollback with pre-existing stale managed records actually withdraws them from provider
    scripted.seed_record(DnsRemoteRecord {
        provider_record_id: Some("stale-a-1".to_string()),
        fqdn: "stale.ddns.example.test".to_string(),
        record_type: DnsRecordType::A,
        value: "203.0.113.10".to_string(),
        ttl: 120,
        proxied: Some(false),
        version: Some("v1".to_string()),
    });
    scripted.seed_record(DnsRemoteRecord {
        provider_record_id: Some("stale-aaaa-1".to_string()),
        fqdn: "stale.ddns.example.test".to_string(),
        record_type: DnsRecordType::AAAA,
        value: "2001:db8::10".to_string(),
        ttl: 120,
        proxied: Some(false),
        version: Some("v1".to_string()),
    });
    let stale_rb = orch
        .reconcile_binding(
            &scripted,
            &ReconcileBindingRequest {
                zone: "example.test".to_string(),
                fqdn: "stale.ddns.example.test".to_string(),
                record_mode: DnsRecordMode::Dualstack,
                ttl: 120,
                proxied: false,
                ipv4: Some(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10))),
                ipv6_addresses: Vec::new(),
                managed_records: vec![
                    ManagedRecordExpectation {
                        record_type: DnsRecordType::A,
                        provider_record_id: Some("stale-a-1".to_string()),
                        expected_value: Some(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10))),
                        last_known_value: Some(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10))),
                        is_managed: true,
                    },
                    ManagedRecordExpectation {
                        record_type: DnsRecordType::AAAA,
                        provider_record_id: Some("stale-aaaa-1".to_string()),
                        expected_value: Some(IpAddr::V6("2001:db8::10".parse::<Ipv6Addr>()?)),
                        last_known_value: Some(IpAddr::V6("2001:db8::10".parse::<Ipv6Addr>()?)),
                        is_managed: true,
                    },
                ],
                expected_version: None,
                dualstack_policy: DualstackMissingIpPolicy::WarnAndRollback,
                rollback_on_partial_failure: true,
                conflict_resolution: ConflictResolutionMode::StrictReject,
                preserve_shared_recordset: false,
                retry_policy,
            },
        )
        .await?;
    assert_eq!(stale_rb.binding_status, DnsBindingStatus::PartialFailure);
    assert!(stale_rb.rolled_back);
    assert_eq!(
        stale_rb.a_outcome.as_ref().unwrap().status,
        DnsSyncState::Withdrawn
    );
    assert_eq!(
        stale_rb.aaaa_outcome.as_ref().unwrap().status,
        DnsSyncState::Failed
    );
    assert!(
        scripted.snapshot().is_empty(),
        "stale remote A/AAAA records must be withdrawn on WarnAndRollback"
    );

    // 3. A succeeds and AAAA fails -> rollback A record when rollback_on_partial_failure=true
    scripted.inject_upsert_fault(
        DnsRecordType::AAAA,
        CoreError::new(ErrorCode::ProviderAccessDenied, "AAAA write denied"),
    );
    let partial_rb = orch
        .reconcile_binding(
            &scripted,
            &ReconcileBindingRequest {
                zone: "example.test".to_string(),
                fqdn: "partial.ddns.example.test".to_string(),
                record_mode: DnsRecordMode::Dualstack,
                ttl: 120,
                proxied: false,
                ipv4: Some(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10))),
                ipv6_addresses: vec![IpAddr::V6("2001:db8::10".parse::<Ipv6Addr>()?)],
                managed_records: Vec::new(),
                expected_version: None,
                dualstack_policy: DualstackMissingIpPolicy::Reject422,
                rollback_on_partial_failure: true,
                conflict_resolution: ConflictResolutionMode::StrictReject,
                preserve_shared_recordset: false,
                retry_policy,
            },
        )
        .await?;
    assert_eq!(partial_rb.binding_status, DnsBindingStatus::PartialFailure);
    assert!(partial_rb.rolled_back);
    assert_eq!(
        partial_rb.a_outcome.as_ref().unwrap().status,
        DnsSyncState::Withdrawn
    );
    assert_eq!(
        partial_rb.aaaa_outcome.as_ref().unwrap().status,
        DnsSyncState::Failed
    );
    assert!(
        scripted.snapshot().is_empty(),
        "A record must be rolled back on partial failure"
    );

    // 4. Independent A/AAAA failure reporting without rollback
    scripted.inject_upsert_fault(
        DnsRecordType::AAAA,
        CoreError::new(ErrorCode::ProviderAccessDenied, "AAAA write denied"),
    );
    let partial_keep = orch
        .reconcile_binding(
            &scripted,
            &ReconcileBindingRequest {
                zone: "example.test".to_string(),
                fqdn: "partial-keep.ddns.example.test".to_string(),
                record_mode: DnsRecordMode::Dualstack,
                ttl: 120,
                proxied: false,
                ipv4: Some(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10))),
                ipv6_addresses: vec![IpAddr::V6("2001:db8::10".parse::<Ipv6Addr>()?)],
                managed_records: Vec::new(),
                expected_version: None,
                dualstack_policy: DualstackMissingIpPolicy::Reject422,
                rollback_on_partial_failure: false,
                conflict_resolution: ConflictResolutionMode::StrictReject,
                preserve_shared_recordset: false,
                retry_policy,
            },
        )
        .await?;
    assert_eq!(
        partial_keep.binding_status,
        DnsBindingStatus::PartialFailure
    );
    assert!(!partial_keep.rolled_back);
    assert_eq!(
        partial_keep.a_outcome.as_ref().unwrap().status,
        DnsSyncState::Synced
    );
    assert_eq!(
        partial_keep.aaaa_outcome.as_ref().unwrap().status,
        DnsSyncState::Failed
    );
    assert_eq!(scripted.snapshot().len(), 1);
    Ok(())
}

#[tokio::test]
async fn d10_strict_conflict_detection_and_shared_recordset_withdrawal() -> anyhow::Result<()> {
    let orch = DnsOrchestrator::new();
    let scripted = ScriptedDnsProvider::new();
    scripted.seed_record(DnsRemoteRecord {
        provider_record_id: Some("ext-1".to_string()),
        fqdn: "shared.ddns.example.test".to_string(),
        record_type: DnsRecordType::A,
        value: "198.51.100.99".to_string(),
        ttl: 120,
        proxied: Some(false),
        version: Some("v1".to_string()),
    });

    // Strict conflict rejects overwrite of unmanaged record
    let det = detect_record_conflicts(
        "shared.ddns.example.test",
        DnsRecordType::A,
        &["203.0.113.10".to_string()],
        &scripted.snapshot(),
        &[],
        false,
        false,
    );
    assert!(det.has_conflict);

    // Shared recordset mode preserves unmanaged member on upsert & withdraw
    let res = orch
        .reconcile_binding(
            &scripted,
            &ReconcileBindingRequest {
                zone: "example.test".to_string(),
                fqdn: "shared.ddns.example.test".to_string(),
                record_mode: DnsRecordMode::AOnly,
                ttl: 120,
                proxied: false,
                ipv4: Some(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10))),
                ipv6_addresses: Vec::new(),
                managed_records: Vec::new(),
                expected_version: None,
                dualstack_policy: DualstackMissingIpPolicy::Reject422,
                rollback_on_partial_failure: false,
                conflict_resolution: ConflictResolutionMode::StrictReject,
                preserve_shared_recordset: true,
                retry_policy: DnsRetryPolicy::default(),
            },
        )
        .await?;
    assert_eq!(res.binding_status, DnsBindingStatus::Synced);
    let snap = scripted.snapshot();
    assert_eq!(snap.len(), 2);

    // Withdraw only managed IP, preserving 198.51.100.99
    let wd = orch
        .withdraw_binding(
            &scripted,
            &WithdrawBindingRequest {
                zone: "example.test".to_string(),
                fqdn: "shared.ddns.example.test".to_string(),
                record_mode: DnsRecordMode::AOnly,
                managed_records: vec![ManagedRecordExpectation {
                    record_type: DnsRecordType::A,
                    provider_record_id: None,
                    expected_value: Some(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10))),
                    last_known_value: Some(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10))),
                    is_managed: true,
                }],
                preserve_shared_recordset: true,
                expected_version: None,
                retry_policy: DnsRetryPolicy::default(),
            },
        )
        .await?;
    assert_eq!(wd.binding_status, DnsBindingStatus::Withdrawn);
    let snap_after = scripted.snapshot();
    assert_eq!(snap_after.len(), 1);
    assert_eq!(snap_after[0].value, "198.51.100.99");
    Ok(())
}

#[tokio::test]
async fn d10_pg17_http_end_to_end_with_sim_cloudflare_and_webhook() -> anyhow::Result<()> {
    let pg = EphemeralPg::start().await?;
    let res = run_pg17_http_e2e(&pg).await;
    pg.cleanup().await;
    res
}

async fn run_pg17_http_e2e(pg: &EphemeralPg) -> anyhow::Result<()> {
    let admin_pool = pg.connect_admin_and_migrate().await?;
    let seed = seed_dns_fixture(&admin_pool).await?;
    let pools = DbPools::connect_and_verify(&pg.pools_config()?).await?;

    let cf_mock = MockCloudflareServer::start().await;
    cf_mock.set_expected_token(Some("cf-secret-token-123456".to_string()));
    let wh_mock = MockDnsWebhookServer::start(Some("wh-hmac-secret-999".to_string())).await;

    let admin = make_principal(seed.admin_id, "admin_d10", Role::SuperAdmin);
    let admin_expired = expired_reauth_principal(seed.admin_id, "admin_d10", Role::SuperAdmin);
    let member_a = make_principal(seed.user_a_id, "user_a_d10", Role::Member);
    let member_b = make_principal(seed.user_b_id, "user_b_d10", Role::Member);
    let readonly = make_principal(seed.readonly_id, "user_ro_d10", Role::Readonly);

    let mut token_map = HashMap::new();
    token_map.insert("tok_admin".to_string(), admin.clone());
    token_map.insert("tok_admin_expired".to_string(), admin_expired);
    token_map.insert("tok_a".to_string(), member_a.clone());
    token_map.insert("tok_b".to_string(), member_b.clone());
    token_map.insert("tok_ro".to_string(), readonly);

    let authenticator = Arc::new(TokenMapAuthenticator {
        tokens: Arc::new(token_map),
    });
    let app_state = AppState::default().with_authenticator(authenticator);

    let repo = D10Repo::new(pools.app.clone()).with_system_pool(pools.system.clone());
    let registry = Arc::new(InMemoryDnsProviderRegistry::new());
    let cipher = make_test_cipher();
    let deps = D10HttpDeps::new(repo.clone(), cipher)
        .with_registry(registry.clone())
        .with_egress_validator(Arc::new(
            PolicyEgressValidator::new()
                .with_test_loopback_allowed(true)
                .with_test_http_allowed(true),
        ));
    let c12_deps = C12CommandDeps::new(Arc::new(PgCommandBus::from_pools(&pools)));

    let base_url = spawn_test_server(app_state, deps, Some(c12_deps)).await?;
    let client = cp_sim::reqwest::Client::new();

    // 1. Expired reauth -> 403 REAUTH_REQUIRED
    let reauth_resp = client
        .post(format!("{base_url}/dns/providers"))
        .bearer_auth("tok_admin_expired")
        .json(&json!({
            "name": "CF Prod",
            "kind": "cloudflare",
            "credentials": { "api_token": "cf-secret-token-123456" },
            "enabled": true
        }))
        .send()
        .await?;
    assert_eq!(reauth_resp.status().as_u16(), 403);
    let reauth_err: Value = reauth_resp.json().await?;
    assert_eq!(reauth_err["code"], "REAUTH_REQUIRED");

    // 2. Member cannot create provider -> 403
    let member_create = client
        .post(format!("{base_url}/dns/providers"))
        .bearer_auth("tok_a")
        .json(&json!({
            "name": "Bad",
            "kind": "cloudflare",
            "credentials": { "api_token": "x" }
        }))
        .send()
        .await?;
    assert_eq!(member_create.status().as_u16(), 403);

    // 3. Admin creates Cloudflare provider with Idempotency-Key + replays + 409 mismatch
    let cf_body = json!({
        "name": "Cloudflare Sim",
        "kind": "cloudflare",
        "credentials": { "api_token": "cf-secret-token-123456" },
        "enabled": true
    });
    let cf_resp = client
        .post(format!("{base_url}/dns/providers"))
        .bearer_auth("tok_admin")
        .header("idempotency-key", "idem-create-cf-1")
        .json(&cf_body)
        .send()
        .await?;
    assert_eq!(cf_resp.status().as_u16(), 201);
    let cf_json: Value = cf_resp.json().await?;
    let cf_provider_id = cf_json["id"].as_str().unwrap().to_string();
    assert_ne!(
        cf_json["masked_config"]["api_token"], "cf-secret-token-123456",
        "plaintext secret must never be returned"
    );

    // Replay same Idempotency-Key -> X-Idempotency-Replayed: true
    let cf_replay = client
        .post(format!("{base_url}/dns/providers"))
        .bearer_auth("tok_admin")
        .header("idempotency-key", "idem-create-cf-1")
        .json(&cf_body)
        .send()
        .await?;
    assert_eq!(cf_replay.status().as_u16(), 201);
    assert_eq!(
        cf_replay
            .headers()
            .get("x-idempotency-replayed")
            .and_then(|v| v.to_str().ok()),
        Some("true")
    );

    // Mismatch Idempotency-Key -> 409 IDEMPOTENCY_KEY_CONFLICT
    let cf_mismatch = client
        .post(format!("{base_url}/dns/providers"))
        .bearer_auth("tok_admin")
        .header("idempotency-key", "idem-create-cf-1")
        .json(&json!({
            "name": "Different Name",
            "kind": "cloudflare",
            "credentials": { "api_token": "cf-secret-token-123456" },
            "enabled": true
        }))
        .send()
        .await?;
    assert_eq!(cf_mismatch.status().as_u16(), 409);

    // Register real MockCloudflareHttpAdapter in runtime registry and test connection
    let cf_pid = DnsProviderId(cf_provider_id.parse()?);
    registry.register(
        cf_pid,
        Arc::new(MockCloudflareHttpAdapter::new(
            cf_mock.base_url(),
            "cf-secret-token-123456",
        )),
    );
    let test_resp = client
        .post(format!("{base_url}/dns/providers/{cf_provider_id}/test"))
        .bearer_auth("tok_admin")
        .send()
        .await?;
    assert_eq!(test_resp.status().as_u16(), 200);
    let test_val: Value = test_resp.json().await?;
    assert_eq!(test_val["ok"], true);

    // Create Webhook provider too
    let wh_resp = client
        .post(format!("{base_url}/dns/providers"))
        .bearer_auth("tok_admin")
        .json(&json!({
            "name": "Webhook Sim",
            "kind": "custom_webhook",
            "endpoint_url": format!("{}/dns", wh_mock.base_url()),
            "credentials": { "hmac_secret": "wh-hmac-secret-999" },
            "enabled": true
        }))
        .send()
        .await?;
    assert_eq!(wh_resp.status().as_u16(), 201);
    let wh_json: Value = wh_resp.json().await?;
    let wh_provider_id = wh_json["id"].as_str().unwrap().to_string();
    let wh_pid = DnsProviderId(wh_provider_id.parse()?);
    registry.register(
        wh_pid,
        Arc::new(MockWebhookHttpAdapter::new(
            wh_mock.base_url(),
            Some("wh-hmac-secret-999".to_string()),
        )),
    );

    // 4. Authorize zone on CF and Webhook
    let z_cf_resp = client
        .post(format!("{base_url}/dns/zones"))
        .bearer_auth("tok_admin")
        .json(&json!({
            "provider_id": cf_provider_id,
            "zone_name": "example.test",
            "allowed_suffixes": ["ddns"],
            "max_records": 5,
            "enabled": true
        }))
        .send()
        .await?;
    assert_eq!(z_cf_resp.status().as_u16(), 201);
    let z_cf: Value = z_cf_resp.json().await?;
    let zone_cf_id = z_cf["id"].as_str().unwrap().to_string();

    let z_wh_resp = client
        .post(format!("{base_url}/dns/zones"))
        .bearer_auth("tok_admin")
        .json(&json!({
            "provider_id": wh_provider_id,
            "zone_name": "example.test",
            "allowed_suffixes": ["ddns"],
            "max_records": 5,
            "enabled": true
        }))
        .send()
        .await?;
    assert_eq!(z_wh_resp.status().as_u16(), 201);
    let z_wh: Value = z_wh_resp.json().await?;
    let zone_wh_id = z_wh["id"].as_str().unwrap().to_string();

    // 5. Grant User A on CF zone (requires ConfirmationToken; missing token -> 403)
    let grant_body = json!({
        "allowed_suffixes": ["ddns"],
        "max_records": 2,
        "allowed_operations": ["create", "update", "delete"]
    });
    let no_conf = client
        .put(format!(
            "{base_url}/dns/zones/{zone_cf_id}/grants/{}",
            seed.user_a_id.0
        ))
        .bearer_auth("tok_admin")
        .json(&grant_body)
        .send()
        .await?;
    assert_eq!(no_conf.status().as_u16(), 403);

    let conf_tok = "cp_cnf_d10_grant_cf_user_a_001";
    insert_dns_confirmation_token(
        &admin_pool,
        seed.admin_id,
        seed.user_a_id,
        ACTION_PUT_DNS_ZONE_GRANT,
        conf_tok,
        &grant_body,
        Utc::now() + ChronoDuration::minutes(5),
    )
    .await?;

    let grant_ok = client
        .put(format!(
            "{base_url}/dns/zones/{zone_cf_id}/grants/{}",
            seed.user_a_id.0
        ))
        .bearer_auth("tok_admin")
        .header("x-confirmation-token", conf_tok)
        .json(&grant_body)
        .send()
        .await?;
    assert_eq!(grant_ok.status().as_u16(), 200);

    // Reusing single-use confirmation token must fail -> 403
    let conf_replay = client
        .put(format!(
            "{base_url}/dns/zones/{zone_cf_id}/grants/{}",
            seed.user_a_id.0
        ))
        .bearer_auth("tok_admin")
        .header("x-confirmation-token", conf_tok)
        .json(&grant_body)
        .send()
        .await?;
    assert_eq!(conf_replay.status().as_u16(), 403);

    // Also grant User A on Webhook zone and User B on CF zone
    for (zid, uid, tok_name) in [
        (&zone_wh_id, seed.user_a_id, "cp_cnf_d10_grant_wh_a_002"),
        (&zone_cf_id, seed.user_b_id, "cp_cnf_d10_grant_cf_b_003"),
    ] {
        insert_dns_confirmation_token(
            &admin_pool,
            seed.admin_id,
            uid,
            ACTION_PUT_DNS_ZONE_GRANT,
            tok_name,
            &grant_body,
            Utc::now() + ChronoDuration::minutes(5),
        )
        .await?;
        let resp = client
            .put(format!("{base_url}/dns/zones/{zid}/grants/{}", uid.0))
            .bearer_auth("tok_admin")
            .header("x-confirmation-token", tok_name)
            .json(&grant_body)
            .send()
            .await?;
        assert_eq!(resp.status().as_u16(), 200);
    }

    // Member listing providers hides masked_config & endpoint_url
    let mem_providers: Value = client
        .get(format!("{base_url}/dns/providers"))
        .bearer_auth("tok_a")
        .send()
        .await?
        .json()
        .await?;
    assert_eq!(mem_providers["items"].as_array().unwrap().len(), 2);
    assert!(mem_providers["items"][0]["masked_config"]
        .as_object()
        .unwrap()
        .is_empty());
    assert!(mem_providers["items"][0]["endpoint_url"].is_null());

    // Member sees authorized zones
    let mem_zones: Value = client
        .get(format!("{base_url}/dns/zones"))
        .bearer_auth("tok_a")
        .send()
        .await?
        .json()
        .await?;
    assert_eq!(mem_zones["items"].as_array().unwrap().len(), 2);

    // Readonly cannot create binding -> 403
    let ro_resp = client
        .post(format!("{base_url}/dns/bindings"))
        .bearer_auth("tok_ro")
        .json(&json!({
            "zone_id": zone_cf_id,
            "instance_id": seed.inst_a_dual_id.0,
            "fqdn": "ro.ddns.example.test",
            "record_mode": "a_only"
        }))
        .send()
        .await?;
    assert_eq!(ro_resp.status().as_u16(), 403);

    // 6. User A tries dualstack binding on IPv4-only instance -> 422
    let v4_dual_resp = client
        .post(format!("{base_url}/dns/bindings"))
        .bearer_auth("tok_a")
        .json(&json!({
            "zone_id": zone_cf_id,
            "instance_id": seed.inst_a_v4only_id.0,
            "fqdn": "v4only.ddns.example.test",
            "record_mode": "dualstack"
        }))
        .send()
        .await?;
    assert_eq!(v4_dual_resp.status().as_u16(), 422);

    // 7. Suffix & label-boundary violation -> 403 DNS_ZONE_UNAUTHORIZED
    let bad_suffix = client
        .post(format!("{base_url}/dns/bindings"))
        .bearer_auth("tok_a")
        .json(&json!({
            "zone_id": zone_cf_id,
            "instance_id": seed.inst_a_dual_id.0,
            "fqdn": "node1.myddns.example.test",
            "record_mode": "dualstack"
        }))
        .send()
        .await?;
    assert_eq!(bad_suffix.status().as_u16(), 403);
    let bad_suffix_err: Value = bad_suffix.json().await?;
    assert_eq!(bad_suffix_err["code"], "DNS_ZONE_UNAUTHORIZED");

    // 8. User A creates dualstack binding on Cloudflare -> 201 + A & AAAA synced!
    let bind_resp = client
        .post(format!("{base_url}/dns/bindings"))
        .bearer_auth("tok_a")
        .header("idempotency-key", "idem-bind-a-1")
        .json(&json!({
            "zone_id": zone_cf_id,
            "instance_id": seed.inst_a_dual_id.0,
            "fqdn": "node1.ddns.example.test",
            "record_mode": "dualstack",
            "ttl": 120,
            "cloudflare_proxied": true
        }))
        .send()
        .await?;
    let bind_status = bind_resp.status().as_u16();
    let binding_a: Value = bind_resp.json().await?;
    assert_eq!(
        bind_status, 201,
        "unexpected create binding response: {binding_a}"
    );
    let binding_a_id = binding_a["id"].as_str().unwrap().to_string();
    assert_eq!(binding_a["status"], "synced");
    assert_eq!(binding_a["a_status"], "synced");
    assert_eq!(binding_a["aaaa_status"], "synced");

    let cf_recs = cf_mock.records_snapshot();
    assert_eq!(cf_recs.len(), 2);
    assert!(cf_recs
        .iter()
        .any(|r| r.record_type == "A" && r.content == "203.0.113.10" && r.proxied));
    assert!(cf_recs
        .iter()
        .any(|r| r.record_type == "AAAA" && r.content == "2001:db8::10" && r.proxied));

    // 9. Cross-tenant isolation: User B gets 404 on User A's binding and empty list
    let b_get = client
        .get(format!("{base_url}/dns/bindings/{binding_a_id}"))
        .bearer_auth("tok_b")
        .send()
        .await?;
    assert_eq!(b_get.status().as_u16(), 404);

    let b_list: Value = client
        .get(format!("{base_url}/dns/bindings"))
        .bearer_auth("tok_b")
        .send()
        .await?
        .json()
        .await?;
    assert_eq!(b_list["items"].as_array().unwrap().len(), 0);

    // User B cannot hijack User A's active FQDN -> 409 DNS_CONFLICT_DETECTED
    let hijack = client
        .post(format!("{base_url}/dns/bindings"))
        .bearer_auth("tok_b")
        .json(&json!({
            "zone_id": zone_cf_id,
            "instance_id": seed.inst_b_dual_id.0,
            "fqdn": "NODE1.DDNS.EXAMPLE.TEST",
            "record_mode": "dualstack"
        }))
        .send()
        .await?;
    assert_eq!(hijack.status().as_u16(), 409);
    let hijack_err: Value = hijack.json().await?;
    assert_eq!(hijack_err["code"], "DNS_CONFLICT_DETECTED");

    // 10. Remote unmanaged conflict blocking on MockDnsWebhookServer
    wh_mock.seed_record(DnsWebhookRecord {
        record_id: "wh-unmanaged-1".to_string(),
        fqdn: "preexisting.ddns.example.test".to_string(),
        record_type: "A".to_string(),
        value: "198.51.100.77".to_string(),
        ttl: 60,
        version: "v1".to_string(),
        managed_tag: None,
    });
    let conflict_create = client
        .post(format!("{base_url}/dns/bindings"))
        .bearer_auth("tok_a")
        .json(&json!({
            "zone_id": zone_wh_id,
            "instance_id": seed.inst_a_dual_id.0,
            "fqdn": "preexisting.ddns.example.test",
            "record_mode": "dualstack"
        }))
        .send()
        .await?;
    assert_eq!(conflict_create.status().as_u16(), 409);
    let wh_snap = wh_mock.records_snapshot();
    assert_eq!(wh_snap.len(), 1);
    assert_eq!(
        wh_snap[0].value, "198.51.100.77",
        "unmanaged record must not be overwritten"
    );

    // 11. External modification conflict on synced binding -> /diff & /resolve-conflict
    // Mutate remote CF record directly to simulate external modification
    cf_mock.seed_record(CloudflareDnsRecord {
        id: cf_recs[0].id.clone(),
        zone_id: "cf-zone-1".to_string(),
        zone_name: "example.test".to_string(),
        name: "node1.ddns.example.test".to_string(),
        record_type: "A".to_string(),
        content: "198.51.100.200".to_string(),
        ttl: 120,
        proxied: true,
    });
    let sync_conflict = client
        .post(format!("{base_url}/dns/bindings/{binding_a_id}/sync"))
        .bearer_auth("tok_a")
        .send()
        .await?;
    assert_eq!(sync_conflict.status().as_u16(), 409);

    let diff_val: Value = client
        .get(format!("{base_url}/dns/bindings/{binding_a_id}/diff"))
        .bearer_auth("tok_a")
        .send()
        .await?
        .json()
        .await?;
    assert_eq!(diff_val["has_conflict"], true);

    let resolve_resp = client
        .post(format!(
            "{base_url}/dns/bindings/{binding_a_id}/resolve-conflict"
        ))
        .bearer_auth("tok_a")
        .json(&json!({
            "resolution": "mark_succeeded",
            "note": "force overwrite external edit with instance IP"
        }))
        .send()
        .await?;
    assert_eq!(resolve_resp.status().as_u16(), 202);
    let cf_after_resolve = cf_mock.records_snapshot();
    assert!(cf_after_resolve
        .iter()
        .any(|r| r.record_type == "A" && r.content == "203.0.113.10"));

    // 12. Deleting provider while active binding exists -> 409
    let del_prov_conflict = client
        .delete(format!("{base_url}/dns/providers/{cf_provider_id}"))
        .bearer_auth("tok_admin")
        .send()
        .await?;
    assert_eq!(del_prov_conflict.status().as_u16(), 409);

    // 13. Delete binding -> withdraws remote records (202 Accepted)
    let del_bind = client
        .delete(format!("{base_url}/dns/bindings/{binding_a_id}"))
        .bearer_auth("tok_a")
        .send()
        .await?;
    assert_eq!(del_bind.status().as_u16(), 202);
    assert!(
        cf_mock.records_snapshot().is_empty(),
        "withdrawing binding must delete managed records on Cloudflare"
    );

    // 14. Revoke User A grant (with confirmation token)
    let rev_tok = "cp_cnf_d10_revoke_cf_a_004";
    insert_dns_confirmation_token(
        &admin_pool,
        seed.admin_id,
        seed.user_a_id,
        ACTION_DELETE_DNS_ZONE_GRANT,
        rev_tok,
        &json!({}),
        Utc::now() + ChronoDuration::minutes(5),
    )
    .await?;
    let rev_resp = client
        .delete(format!(
            "{base_url}/dns/zones/{zone_cf_id}/grants/{}",
            seed.user_a_id.0
        ))
        .bearer_auth("tok_admin")
        .header("x-confirmation-token", rev_tok)
        .send()
        .await?;
    assert_eq!(rev_resp.status().as_u16(), 200);

    // Now User A cannot see or bind on that revoked zone (forced RLS hides provider/zone -> 404)
    let post_revoke_bind = client
        .post(format!("{base_url}/dns/bindings"))
        .bearer_auth("tok_a")
        .json(&json!({
            "zone_id": zone_cf_id,
            "instance_id": seed.inst_a_dual_id.0,
            "fqdn": "after-revoke.ddns.example.test",
            "record_mode": "dualstack"
        }))
        .send()
        .await?;
    assert_eq!(post_revoke_bind.status().as_u16(), 404);

    Ok(())
}

#[tokio::test]
async fn d10_isolated_route_fallback_and_repo_rls_checks() -> anyhow::Result<()> {
    let pg = EphemeralPg::start().await?;
    let res = run_isolated_checks(&pg).await;
    pg.cleanup().await;
    res
}

async fn run_isolated_checks(pg: &EphemeralPg) -> anyhow::Result<()> {
    let admin_pool = pg.connect_admin_and_migrate().await?;
    let seed = seed_dns_fixture(&admin_pool).await?;
    let pools = DbPools::connect_and_verify(&pg.pools_config()?).await?;

    let admin = make_principal(seed.admin_id, "admin_d10", Role::SuperAdmin);
    let member_a = make_principal(seed.user_a_id, "user_a_d10", Role::Member);
    let member_b = make_principal(seed.user_b_id, "user_b_d10", Role::Member);

    let mut token_map = HashMap::new();
    token_map.insert("tok_admin".to_string(), admin.clone());
    token_map.insert("tok_a".to_string(), member_a.clone());
    token_map.insert("tok_b".to_string(), member_b.clone());

    let app_state = AppState::default().with_authenticator(Arc::new(TokenMapAuthenticator {
        tokens: Arc::new(token_map),
    }));
    let repo = D10Repo::new(pools.app.clone());
    let cipher = make_test_cipher();
    let deps = D10HttpDeps::new(repo.clone(), cipher);

    // Mount WITHOUT C12CommandDeps to test isolated fallback path
    let base_url = spawn_test_server(app_state, deps, None).await?;
    let client = cp_sim::reqwest::Client::new();

    let p_body = json!({
        "name": "Isolated CF",
        "kind": "cloudflare",
        "credentials": { "api_token": "iso-tok-123456" },
        "enabled": true
    });
    let r1 = client
        .post(format!("{base_url}/dns/providers"))
        .bearer_auth("tok_admin")
        .header("idempotency-key", "iso-idem-1")
        .json(&p_body)
        .send()
        .await?;
    assert_eq!(r1.status().as_u16(), 201);

    let r2 = client
        .post(format!("{base_url}/dns/providers"))
        .bearer_auth("tok_admin")
        .header("idempotency-key", "iso-idem-1")
        .json(&p_body)
        .send()
        .await?;
    assert_eq!(r2.status().as_u16(), 201);
    assert_eq!(
        r2.headers()
            .get("x-idempotency-replayed")
            .and_then(|v| v.to_str().ok()),
        Some("true")
    );

    let r3 = client
        .post(format!("{base_url}/dns/providers"))
        .bearer_auth("tok_admin")
        .header("idempotency-key", "iso-idem-1")
        .json(&json!({
            "name": "Changed",
            "kind": "cloudflare",
            "credentials": { "api_token": "iso-tok-123456" }
        }))
        .send()
        .await?;
    assert_eq!(r3.status().as_u16(), 409);

    // Fail-closed default EgressValidator blocks cloud metadata & loopback webhooks -> 422 EGRESS_TARGET_BLOCKED
    for blocked_url in [
        "https://169.254.169.254/latest/meta-data",
        "http://127.0.0.1:8080/dns",
        "https://127.0.0.1:8080/dns",
    ] {
        let ssrf_resp = client
            .post(format!("{base_url}/dns/providers"))
            .bearer_auth("tok_admin")
            .json(&json!({
                "name": "Blocked SSRF Webhook",
                "kind": "custom_webhook",
                "endpoint_url": blocked_url,
                "credentials": { "hmac_secret": "sec-123456" }
            }))
            .send()
            .await?;
        assert_eq!(
            ssrf_resp.status().as_u16(),
            422,
            "expected 422 for SSRF URL {blocked_url}"
        );
        let ssrf_body: Value = ssrf_resp.json().await?;
        assert_eq!(ssrf_body["code"], "EGRESS_TARGET_BLOCKED");
    }

    // Verify DnsRepo trait & list_dns_zones / list_dns_bindings directly
    let (zones_admin, _) = repo.list_dns_zones(&admin, &PageRequest::default()).await?;
    assert!(zones_admin.is_empty());
    let (bindings_b, _) = repo
        .list_dns_bindings(&member_b, &PageRequest::default())
        .await?;
    assert!(bindings_b.is_empty());
    assert!(repo
        .find_binding_by_id(&member_a, cp_core::DnsBindingId::new_v4())
        .await?
        .is_none());

    Ok(())
}

#[tokio::test]
async fn d10_pg17_quota_max_ddns_bindings_concurrent_race_and_grant_max_records(
) -> anyhow::Result<()> {
    let pg = EphemeralPg::start().await?;
    let res = run_quota_and_grant_limits(&pg).await;
    pg.cleanup().await;
    res
}

async fn run_quota_and_grant_limits(pg: &EphemeralPg) -> anyhow::Result<()> {
    let admin_pool = pg.connect_admin_and_migrate().await?;
    let seed = seed_dns_fixture(&admin_pool).await?;
    let pools = DbPools::connect_and_verify(&pg.pools_config()?).await?;

    let admin = make_principal(seed.admin_id, "admin_d10", Role::SuperAdmin);
    let member_a = make_principal(seed.user_a_id, "user_a_d10", Role::Member);
    let member_b = make_principal(seed.user_b_id, "user_b_d10", Role::Member);
    let repo = D10Repo::new(pools.app.clone()).with_system_pool(pools.system.clone());
    let cipher = make_test_cipher();

    // Seed user_quotas for user_a (max_ddns_bindings = 2) and user_b (max_ddns_bindings = 10)
    {
        let mut tx = admin_pool.begin().await?;
        sqlx::query("SET LOCAL ROLE cp_migrator")
            .execute(&mut *tx)
            .await?;
        sqlx::query(
            "SELECT set_config('app.current_user_id', $1, true),
                    set_config('app.current_role', 'super_admin', true)",
        )
        .bind(seed.admin_id.0.to_string())
        .execute(&mut *tx)
        .await?;
        sqlx::query("INSERT INTO user_quotas (tenant_user_id, max_ddns_bindings) VALUES ($1, 2)")
            .bind(seed.user_a_id.0)
            .execute(&mut *tx)
            .await?;
        sqlx::query("INSERT INTO user_quotas (tenant_user_id, max_ddns_bindings) VALUES ($1, 10)")
            .bind(seed.user_b_id.0)
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
    }

    let enc = cipher.encrypt(b"dns_provider:credentials:v1", b"{}")?;
    let provider = repo
        .create_provider(
            &admin,
            CreateDnsProviderDbInput {
                owner_user_id: Some(seed.admin_id),
                is_admin_managed: true,
                provider_type: DnsProviderKind::Cloudflare,
                name: "Quota Test CF".to_string(),
                endpoint_url: None,
                masked_config: BTreeMap::new(),
                extra_config: json!({}),
                encrypted_secrets: enc,
                enabled: true,
            },
        )
        .await?;

    let zone = repo
        .create_dns_zone(
            &admin,
            CreateDnsZoneDbInput {
                provider_id: provider.id,
                zone_name: "quota.test".to_string(),
                allowed_suffixes: vec!["ddns".to_string()],
                max_records: Some(20),
                enabled: true,
            },
        )
        .await?;

    repo.put_zone_grant(
        &admin,
        zone.id,
        seed.user_a_id,
        PutDnsZoneGrantDbInput {
            allowed_subdomain_suffixes: vec!["ddns".to_string()],
            max_records: 5,
            allowed_operations: vec![
                "create".to_string(),
                "update".to_string(),
                "delete".to_string(),
            ],
            status: GrantStatus::Active,
        },
    )
    .await?;

    repo.put_zone_grant(
        &admin,
        zone.id,
        seed.user_b_id,
        PutDnsZoneGrantDbInput {
            allowed_subdomain_suffixes: vec!["ddns".to_string()],
            max_records: 2,
            allowed_operations: vec![
                "create".to_string(),
                "update".to_string(),
                "delete".to_string(),
            ],
            status: GrantStatus::Active,
        },
    )
    .await?;

    // 1. User A creates first binding -> ddns_bindings_used == 1
    let first = repo
        .create_binding(
            &member_a,
            CreateDnsBindingDbInput {
                zone_id: zone.id,
                instance_id: seed.inst_a_dual_id,
                fqdn: "q0.ddns.quota.test".to_string(),
                record_mode: DnsRecordMode::Dualstack,
                ttl: 120,
                dns_group: String::new(),
                proxied: false,
                naming_template: None,
                sync_on_events: true,
                withdraw_on_stop_or_delete: true,
            },
            |z, g, gc, zc| {
                verify_zone_grant(
                    &ZoneGrantPolicy {
                        zone_name: z.zone_name.clone(),
                        zone_enabled: z.enabled,
                        zone_allowed_suffixes: z.allowed_suffixes.clone(),
                        zone_max_records: z.max_records,
                        grant_status: g.status,
                        grant_allowed_suffixes: g.allowed_subdomain_suffixes.clone(),
                        grant_max_records: g.max_records,
                        allowed_operations: g.allowed_operations.clone(),
                    },
                    "q0.ddns.quota.test",
                    DnsOperation::Create,
                    gc,
                    zc,
                )
            },
        )
        .await?;

    let used_after_1: i32 = sqlx::query_scalar(
        "SELECT ddns_bindings_used FROM user_quota_counters WHERE tenant_user_id = $1",
    )
    .bind(seed.user_a_id.0)
    .fetch_one(&admin_pool)
    .await?;
    assert_eq!(used_after_1, 1);

    // 2. Concurrent race: 6 simultaneous create_binding calls with only 1 quota slot remaining
    let barrier = Arc::new(Barrier::new(6));
    let mut join_set = JoinSet::new();
    for i in 1..=6 {
        let repo_c = repo.clone();
        let member_c = member_a.clone();
        let barrier_c = barrier.clone();
        let inst_id = seed.inst_a_dual_id;
        let z_id = zone.id;
        join_set.spawn(async move {
            let fqdn = format!("race-{i}.ddns.quota.test");
            barrier_c.wait().await;
            repo_c
                .create_binding(
                    &member_c,
                    CreateDnsBindingDbInput {
                        zone_id: z_id,
                        instance_id: inst_id,
                        fqdn: fqdn.clone(),
                        record_mode: DnsRecordMode::Dualstack,
                        ttl: 120,
                        dns_group: String::new(),
                        proxied: false,
                        naming_template: None,
                        sync_on_events: true,
                        withdraw_on_stop_or_delete: true,
                    },
                    |z, g, gc, zc| {
                        verify_zone_grant(
                            &ZoneGrantPolicy {
                                zone_name: z.zone_name.clone(),
                                zone_enabled: z.enabled,
                                zone_allowed_suffixes: z.allowed_suffixes.clone(),
                                zone_max_records: z.max_records,
                                grant_status: g.status,
                                grant_allowed_suffixes: g.allowed_subdomain_suffixes.clone(),
                                grant_max_records: g.max_records,
                                allowed_operations: g.allowed_operations.clone(),
                            },
                            &fqdn,
                            DnsOperation::Create,
                            gc,
                            zc,
                        )
                    },
                )
                .await
        });
    }

    let mut successes = 0usize;
    let mut quota_rejections = 0usize;
    while let Some(res) = join_set.join_next().await {
        match res? {
            Ok(_) => successes += 1,
            Err(err) => {
                assert_eq!(err.code, ErrorCode::QuotaExceeded);
                assert!(err
                    .details
                    .iter()
                    .any(|d| d.reason == "QUOTA_EXCEEDED_DDNS"));
                quota_rejections += 1;
            }
        }
    }
    assert_eq!(successes, 1, "strictly 1 concurrent binding must succeed");
    assert_eq!(quota_rejections, 5, "5 concurrent bindings must fail quota");

    let used_after_race: i32 = sqlx::query_scalar(
        "SELECT ddns_bindings_used FROM user_quota_counters WHERE tenant_user_id = $1",
    )
    .bind(seed.user_a_id.0)
    .fetch_one(&admin_pool)
    .await?;
    assert_eq!(used_after_race, 2);

    // 3. Soft-delete decrements ddns_bindings_used, and C03 ddns_bindings_reserved is respected
    assert!(repo.soft_delete_binding(&member_a, first.id).await?);
    let used_after_del: i32 = sqlx::query_scalar(
        "SELECT ddns_bindings_used FROM user_quota_counters WHERE tenant_user_id = $1",
    )
    .bind(seed.user_a_id.0)
    .fetch_one(&admin_pool)
    .await?;
    assert_eq!(used_after_del, 1);

    // Simulate an in-flight C03 reservation taking the remaining 1 slot
    sqlx::query(
        "UPDATE user_quota_counters SET ddns_bindings_reserved = 1 WHERE tenant_user_id = $1",
    )
    .bind(seed.user_a_id.0)
    .execute(&admin_pool)
    .await?;

    let blocked_by_reserved = repo
        .create_binding(
            &member_a,
            CreateDnsBindingDbInput {
                zone_id: zone.id,
                instance_id: seed.inst_a_dual_id,
                fqdn: "reserved-blocked.ddns.quota.test".to_string(),
                record_mode: DnsRecordMode::Dualstack,
                ttl: 120,
                dns_group: String::new(),
                proxied: false,
                naming_template: None,
                sync_on_events: true,
                withdraw_on_stop_or_delete: true,
            },
            |_, _, _, _| Ok(()),
        )
        .await
        .expect_err("used(1) + reserved(1) == max_ddns_bindings(2) must block new binding");
    assert_eq!(blocked_by_reserved.code, ErrorCode::QuotaExceeded);

    // 4. grant.max_records = 2 enforcement for User B (who has user_quotas.max_ddns_bindings = 10)
    for idx in 1..=2 {
        let fqdn = format!("b{idx}.ddns.quota.test");
        repo.create_binding(
            &member_b,
            CreateDnsBindingDbInput {
                zone_id: zone.id,
                instance_id: seed.inst_b_dual_id,
                fqdn: fqdn.clone(),
                record_mode: DnsRecordMode::Dualstack,
                ttl: 120,
                dns_group: String::new(),
                proxied: false,
                naming_template: None,
                sync_on_events: true,
                withdraw_on_stop_or_delete: true,
            },
            |z, g, gc, zc| {
                verify_zone_grant(
                    &ZoneGrantPolicy {
                        zone_name: z.zone_name.clone(),
                        zone_enabled: z.enabled,
                        zone_allowed_suffixes: z.allowed_suffixes.clone(),
                        zone_max_records: z.max_records,
                        grant_status: g.status,
                        grant_allowed_suffixes: g.allowed_subdomain_suffixes.clone(),
                        grant_max_records: g.max_records,
                        allowed_operations: g.allowed_operations.clone(),
                    },
                    &fqdn,
                    DnsOperation::Create,
                    gc,
                    zc,
                )
            },
        )
        .await?;
    }

    let grant_limit_err = repo
        .create_binding(
            &member_b,
            CreateDnsBindingDbInput {
                zone_id: zone.id,
                instance_id: seed.inst_b_dual_id,
                fqdn: "b3.ddns.quota.test".to_string(),
                record_mode: DnsRecordMode::Dualstack,
                ttl: 120,
                dns_group: String::new(),
                proxied: false,
                naming_template: None,
                sync_on_events: true,
                withdraw_on_stop_or_delete: true,
            },
            |z, g, gc, zc| {
                verify_zone_grant(
                    &ZoneGrantPolicy {
                        zone_name: z.zone_name.clone(),
                        zone_enabled: z.enabled,
                        zone_allowed_suffixes: z.allowed_suffixes.clone(),
                        zone_max_records: z.max_records,
                        grant_status: g.status,
                        grant_allowed_suffixes: g.allowed_subdomain_suffixes.clone(),
                        grant_max_records: g.max_records,
                        allowed_operations: g.allowed_operations.clone(),
                    },
                    "b3.ddns.quota.test",
                    DnsOperation::Create,
                    gc,
                    zc,
                )
            },
        )
        .await
        .expect_err("3rd binding must fail grant_max_records=2");
    assert_eq!(grant_limit_err.code, ErrorCode::Forbidden);
    assert!(grant_limit_err
        .details
        .iter()
        .any(|d| d.reason == "DNS_ZONE_UNAUTHORIZED"));

    Ok(())
}
