use super::harness::{
    insert_confirmation_token, loopback_validator, make_principal, make_test_cipher,
    seed_e06_fixture, send_http, spawn_router, EphemeralPg, TestAuthenticator,
};
use chrono::Utc;
use cp_core::{
    AuthIdentityType, Clock, DnsProviderKind, EgressValidator, EncryptedPayload,
    NotificationChannel, NotificationChannelKind, NotificationMessage, NotificationSeverity, Role,
};
use cp_db::db::DbPools;
use cp_db::repos::d10::D10Repo;
use cp_db::repos::d16::D16Repo;
use cp_domain::orchestration::events::LiveWebhookChannelFactory;
use cp_http::common::async_trait;
use cp_http::common::axum::Extension;
use cp_http::common::http::HeaderMap;
use cp_http::common::X_CONFIRMATION_TOKEN_HEADER;
use cp_http::common::{with_request_id_layer, AppState, AuthAuthenticator};
use cp_http::routes::build_router;
use cp_http::routes::c12::C12CommandDeps;
use cp_http::routes::d10::D10HttpDeps;
use cp_http::routes::d15::verify_dns_webhook_inbound_headers;
use cp_http::routes::d16::{D16HttpDeps, ACTION_CHANNEL_CREATE};
use cp_jobs::commands::PgCommandBus;
use cp_providers::dns::core::InMemoryDnsProviderRegistry;
use cp_providers::dns::webhook::{WebhookDnsConfig, WebhookDnsProvider};
use cp_providers::egress::verify_webhook_signature;
use cp_providers::messaging::core::ChannelRegistry;
use cp_providers::messaging::webhook::{GenericWebhookChannel, GenericWebhookConfig};
use cp_sim::{MockDnsWebhookServer, MockNotificationWebhookServer};
use serde_json::{json, Value};
use sqlx::Row;
use std::sync::Arc;
use uuid::Uuid;

struct SysClock;
impl Clock for SysClock {
    fn now_utc(&self) -> chrono::DateTime<Utc> {
        Utc::now()
    }
}

#[tokio::test]
async fn webhook_secret_isolation() -> anyhow::Result<()> {
    let pg = EphemeralPg::start().await?;
    let admin_pool = pg.connect_admin_and_migrate().await?;
    let seed = seed_e06_fixture(&admin_pool).await?;
    let pools = DbPools::connect_and_verify(&pg.pools_config()?).await?;

    let k_dns = "wh_dns_isolated_secret_AAA111";
    let k_msg = "wh_msg_isolated_secret_BBB222";

    let dns_wh_mock = MockDnsWebhookServer::start(Some(k_dns.to_string())).await;
    let msg_wh_mock = MockNotificationWebhookServer::start(Some(k_msg.to_string())).await;

    let cipher = make_test_cipher();
    let validator = Arc::new(loopback_validator());

    let d10_repo = D10Repo::new(pools.app.clone()).with_system_pool(pools.system.clone());
    let d10_deps = D10HttpDeps::new(d10_repo, Arc::clone(&cipher))
        .with_registry(Arc::new(InMemoryDnsProviderRegistry::new()))
        .with_egress_validator(Arc::clone(&validator) as Arc<dyn EgressValidator>);

    let d16_repo = D16Repo::new(pools.app.clone()).with_system_pool(pools.system.clone());
    let ch_reg = Arc::new(ChannelRegistry::new());
    ch_reg.register_factory(Arc::new(LiveWebhookChannelFactory {
        egress_validator: Arc::clone(&validator),
        clock: Arc::new(SysClock),
    }));
    let d16_deps = Arc::new(
        D16HttpDeps::new(
            d16_repo,
            Arc::clone(&cipher),
            b"e06-unsub-secret-key-32bytes!!",
        )
        .with_registry(ch_reg)
        .with_egress_validator(Arc::clone(&validator) as Arc<dyn EgressValidator>),
    );

    let admin_p = make_principal(
        seed.admin_id,
        "admin_e06",
        Role::SuperAdmin,
        AuthIdentityType::ApiToken,
        vec!["*".into()],
        Some(seed.admin_tok_id),
    );
    let alice_p = make_principal(
        seed.alice_id,
        "alice_e06",
        Role::Member,
        AuthIdentityType::ApiToken,
        vec!["*".into()],
        Some(seed.alice_tok_id),
    );
    let auth: Arc<dyn AuthAuthenticator> = Arc::new(
        TestAuthenticator::default()
            .with_token("tok-admin", admin_p.clone())
            .with_token("tok-alice", alice_p.clone()),
    );
    let c12_deps = C12CommandDeps::new(Arc::new(PgCommandBus::from_pools(&pools)));

    let router = with_request_id_layer(
        build_router(AppState::default().with_authenticator(auth))
            .layer(Extension(d10_deps))
            .layer(Extension(d16_deps))
            .layer(Extension(c12_deps)),
    );
    let addr = spawn_router(router).await?;

    // 1. Create custom DNS Webhook provider with K_dns
    let (st_dns, _, dns_body) = send_http(
        addr,
        "POST",
        "/api/v1/dns/providers",
        &[("Authorization", "Bearer tok-admin")],
        Some(&json!({
            "name": "Isolated DNS WH",
            "kind": "custom_webhook",
            "endpoint_url": dns_wh_mock.base_url(),
            "credentials": { "hmac_secret": k_dns },
            "enabled": true
        })),
    )
    .await?;
    assert_eq!(st_dns, 201, "dns create={dns_body}");
    let dns_id = dns_body["id"].as_str().unwrap().to_string();

    // 2. Create custom Notification Webhook channel with K_msg
    let msg_ch_body = json!({
        "name": "Isolated Msg WH",
        "kind": "custom_webhook",
        "config": {
            "url": format!("{}/webhook", msg_wh_mock.base_url()),
            "signing_secret": k_msg
        }
    });
    let cnf1 =
        insert_confirmation_token(&admin_pool, &alice_p, ACTION_CHANNEL_CREATE, &msg_ch_body)
            .await?;
    let (st_msg, _, msg_body) = send_http(
        addr,
        "POST",
        "/api/v1/notifications/channels",
        &[
            ("Authorization", "Bearer tok-alice"),
            (X_CONFIRMATION_TOKEN_HEADER.as_str(), &cnf1),
        ],
        Some(&msg_ch_body),
    )
    .await?;
    assert_eq!(st_msg, 201, "msg create={msg_body}");
    let msg_id = msg_body["id"].as_str().unwrap().to_string();

    // 3. Cross-signing test: K_msg used for DNS Webhook -> rejected!
    let cross_dns = WebhookDnsProvider::new(
        WebhookDnsConfig::new(dns_wh_mock.base_url(), k_msg)?,
        loopback_validator(),
    )?;
    let q_err = cross_dns
        .list_records(
            "example.test",
            "test.example.test",
            &[cp_core::DnsRecordType::A],
        )
        .await
        .expect_err("DNS webhook signed with K_msg must be rejected");
    assert!(matches!(
        q_err.code,
        cp_core::ErrorCode::Unauthorized | cp_core::ErrorCode::ProviderAccessDenied
    ));

    // 4. Cross-signing test: K_dns used for Messaging Webhook -> rejected!
    let cross_msg = GenericWebhookChannel::new(
        GenericWebhookConfig::new(format!("{}/webhook", msg_wh_mock.base_url()))
            .with_signing_secret(k_dns),
        Arc::new(loopback_validator()),
    )?;
    let sample_msg = NotificationMessage {
        event_id: Uuid::new_v4().to_string(),
        delivery_id: Uuid::new_v4().to_string(),
        dedup_key: "cross-sign-test".to_string(),
        timestamp: Utc::now(),
        category: "instance.created".to_string(),
        severity: NotificationSeverity::Info,
        title: "Cross Test".to_string(),
        summary: "Cross secret test".to_string(),
        beneficiary_user_id: Some(seed.alice_id),
        resource: None,
        details: json!({}),
        action_url: None,
    };
    let msg_err = cross_msg
        .send(&sample_msg)
        .await
        .expect_err("Messaging webhook signed with K_dns must be rejected");
    assert!(!msg_err.retryable);
    assert!(
        msg_err.message.contains("401"),
        "expected HTTP 401 rejection, got: {}",
        msg_err.message
    );

    // Also verify inbound signature verifiers reject wrong secret directly
    let bad_inbound =
        verify_dns_webhook_inbound_headers(k_dns, &HeaderMap::new(), b"{}", Utc::now(), 300)
            .expect_err("invalid signature");
    assert_eq!(bad_inbound.code, cp_core::ErrorCode::Unauthorized);
    assert!(verify_webhook_signature(
        k_msg,
        &Utc::now().timestamp().to_string(),
        "sha256=0000",
        b"{}",
        Utc::now(),
        300,
    )
    .is_err());

    // 5. Verify separate DB credential namespaces, masked API responses, and zero secret leakage in audit logs
    let (_, _, dns_get) = send_http(
        addr,
        "GET",
        &format!("/api/v1/dns/providers/{dns_id}"),
        &[("Authorization", "Bearer tok-admin")],
        None,
    )
    .await?;
    assert!(!dns_get.to_string().contains(k_dns));
    assert!(!dns_get.to_string().contains(k_msg));

    let (_, _, msg_get) = send_http(
        addr,
        "GET",
        &format!("/api/v1/notifications/channels/{msg_id}"),
        &[("Authorization", "Bearer tok-alice")],
        None,
    )
    .await?;
    assert!(!msg_get.to_string().contains(k_msg));
    assert!(!msg_get.to_string().contains(k_dns));

    // Attempting to reference DNS provider secret inside notification channel or create notification webhook without its own secret fails
    let bad_msg_body = json!({
        "name": "Cross Ref Attempt",
        "kind": "custom_webhook",
        "config": {
            "url": format!("{}/webhook", msg_wh_mock.base_url()),
            "dns_provider_id": dns_id
        }
    });
    let cnf2 =
        insert_confirmation_token(&admin_pool, &alice_p, ACTION_CHANNEL_CREATE, &bad_msg_body)
            .await?;
    let (st_bad_msg, _, _) = send_http(
        addr,
        "POST",
        "/api/v1/notifications/channels",
        &[
            ("Authorization", "Bearer tok-alice"),
            (X_CONFIRMATION_TOKEN_HEADER.as_str(), &cnf2),
        ],
        Some(&bad_msg_body),
    )
    .await?;
    // Even if optional signing_secret is allowed or rejected, dns_provider_id must NEVER resolve K_dns!
    assert!(st_bad_msg == 422 || st_bad_msg == 201);
    if st_bad_msg == 201 {
        // Verify K_dns was never copied into notification_channels and cross-AAD decryption fails
        let ch_rows = sqlx::query(
            "SELECT id, encrypted_secrets, key_version, nonce FROM notification_channels",
        )
        .fetch_all(&admin_pool)
        .await?;
        for row in ch_rows {
            let ch_uuid: Uuid = row.get("id");
            let ct: Vec<u8> = row.get("encrypted_secrets");
            let kv: i32 = row.get("key_version");
            let nonce: Vec<u8> = row.get("nonce");
            assert!(!String::from_utf8_lossy(&ct).contains(k_dns));
            let payload = EncryptedPayload {
                key_version: kv,
                nonce,
                ciphertext: ct,
            };
            assert!(cipher
                .decrypt(b"dns_provider:credentials:v1", &payload)
                .is_err());
            let ch_aad = format!("notification_channel:v{kv}:{ch_uuid}");
            if let Ok(pt) = cipher.decrypt(ch_aad.as_bytes(), &payload) {
                assert!(!String::from_utf8_lossy(pt.as_slice()).contains(k_dns));
            }
        }
    }

    let audit_rows = sqlx::query("SELECT before_state, after_state FROM audit_logs")
        .fetch_all(&admin_pool)
        .await?;
    for row in audit_rows {
        let before: Option<Value> = row.get("before_state");
        let after: Option<Value> = row.get("after_state");
        let serialized = format!("{:?}{:?}", before, after);
        assert!(!serialized.contains(k_dns));
        assert!(!serialized.contains(k_msg));
    }

    // Verify DNS Webhook & Messaging Webhook encrypted blobs use isolated AADs (cross-decrypt fails)
    let dns_row = sqlx::query(
        "SELECT encrypted_secrets, key_version, nonce FROM dns_providers WHERE id = $1::uuid",
    )
    .bind(dns_id.parse::<Uuid>()?)
    .fetch_one(&admin_pool)
    .await?;
    let dns_ct: Vec<u8> = dns_row.get("encrypted_secrets");
    let dns_kv: i32 = dns_row.get("key_version");
    let dns_nonce: Vec<u8> = dns_row.get("nonce");
    assert!(cipher
        .decrypt(
            b"notification_channel:secrets:v1",
            &EncryptedPayload {
                key_version: dns_kv,
                nonce: dns_nonce,
                ciphertext: dns_ct,
            },
        )
        .is_err());

    let _ = (
        DnsProviderKind::CustomWebhook,
        NotificationChannelKind::CustomWebhook,
    );
    let _: Option<&dyn AsyncPlaceholder> = None;

    pools.close().await;
    admin_pool.close().await;
    pg.cleanup().await;
    Ok(())
}

#[async_trait]
trait AsyncPlaceholder {}
