use super::harness::{
    insert_confirmation_token, loopback_validator, make_principal, make_test_cipher,
    seed_e06_fixture, send_http, spawn_router, EphemeralPg, TestAuthenticator,
};
use chrono::Utc;
use cp_core::{
    AuthIdentityType, ErrorCode, NotificationChannel, NotificationChannelKind, NotificationMessage,
    NotificationSeverity, Role,
};
use cp_db::db::DbPools;
use cp_db::repos::d16::D16Repo;
use cp_domain::orchestration::events::LiveSmtpChannelFactory;
use cp_http::common::axum::Extension;
use cp_http::common::X_CONFIRMATION_TOKEN_HEADER;
use cp_http::common::{with_request_id_layer, AppState, AuthAuthenticator};
use cp_http::routes::build_router;
use cp_http::routes::c12::C12CommandDeps;
use cp_http::routes::d16::{D16HttpDeps, ACTION_CHANNEL_CREATE};
use cp_jobs::commands::PgCommandBus;
use cp_providers::messaging::core::ChannelRegistry;
use cp_providers::messaging::mail::{
    SmtpAuthMethod, SmtpMailChannel, SmtpMailConfig, SmtpTlsMode, Zeroizing,
};
use cp_sim::messaging_mocks::SmtpFault;
use cp_sim::MockSmtpServer;
use serde_json::json;
use sqlx::Row;
use std::sync::Arc;
use std::time::Duration;
use uuid::Uuid;

#[tokio::test]
async fn msg_email_smtp() -> anyhow::Result<()> {
    let smtp = MockSmtpServer::start().await;
    let smtp_pw = "e06-smtp-secret-password-999";

    let cfg = SmtpMailConfig {
        host: "127.0.0.1".to_string(),
        port: smtp.port(),
        tls_mode: SmtpTlsMode::Plain,
        auth_method: SmtpAuthMethod::Plain,
        username: Some("cp-mailer".to_string()),
        password: Some(Zeroizing::new(smtp_pw.to_string())),
        from: "CloudPilot <noreply@example.test>".to_string(),
        to: vec!["ops@example.test".to_string()],
        reply_to: None,
        subject_prefix: Some("CloudPilot".to_string()),
        ehlo_domain: Some("cloudpilot.test".to_string()),
        extra_ca_pem: None,
        connect_timeout: Duration::from_secs(2),
        request_timeout: Duration::from_secs(5),
    };
    let channel = SmtpMailChannel::new(cfg.clone(), Arc::new(loopback_validator()))?;
    assert_eq!(channel.kind(), NotificationChannelKind::Email);

    // 1. Connection test & 250 OK delivery receipt
    let test_rcpt = channel.test_connection().await?;
    assert!(test_rcpt.accepted);
    let msg = NotificationMessage {
        event_id: Uuid::new_v4().to_string(),
        delivery_id: Uuid::new_v4().to_string(),
        dedup_key: "smtp-e06-1".to_string(),
        timestamp: Utc::now(),
        category: "instance.created".to_string(),
        severity: NotificationSeverity::Info,
        title: "E06 SMTP Acceptance".to_string(),
        summary: "SMTP 250 OK verification".to_string(),
        beneficiary_user_id: None,
        resource: None,
        details: json!({}),
        action_url: None,
    };
    let rcpt = channel.send(&msg).await?;
    assert!(rcpt.accepted);
    assert_eq!(smtp.captured_emails().len(), 1);

    // 2. Auth failure (535) & unreachable port error classification + zero password leak
    smtp.inject_fault(SmtpFault::AuthFailed535);
    let auth_err = channel
        .send(&msg)
        .await
        .expect_err("535 auth error expected");
    assert!(!auth_err.retryable);
    assert!(!auth_err.message.contains(smtp_pw));

    let bad_port_cfg = SmtpMailConfig {
        port: 1,
        tls_mode: SmtpTlsMode::StartTls,
        ..cfg
    };
    let bad_port_ch = SmtpMailChannel::new(bad_port_cfg, Arc::new(loopback_validator()))?;
    let conn_err = bad_port_ch
        .test_connection()
        .await
        .expect_err("unreachable TLS/port must fail");
    assert!(matches!(
        conn_err.code,
        ErrorCode::InternalError | ErrorCode::ProviderTimeout
    ));
    assert!(!conn_err.message.contains(smtp_pw));

    // 3. DB encryption & API redaction check: SMTP password is encrypted at rest and never echoed
    let pg = EphemeralPg::start().await?;
    let admin_pool = pg.connect_admin_and_migrate().await?;
    let seed = seed_e06_fixture(&admin_pool).await?;
    let pools = DbPools::connect_and_verify(&pg.pools_config()?).await?;

    let validator = Arc::new(loopback_validator());
    let cipher = make_test_cipher();
    let d16_repo = D16Repo::new(pools.app.clone()).with_system_pool(pools.system.clone());
    let reg = Arc::new(ChannelRegistry::new());
    reg.register_factory(Arc::new(LiveSmtpChannelFactory {
        egress_validator: Arc::clone(&validator),
    }));
    let deps = Arc::new(
        D16HttpDeps::new(d16_repo, cipher, b"e06-smtp-unsub-key-32-bytes!!")
            .with_registry(reg)
            .with_egress_validator(validator),
    );
    let alice_p = make_principal(
        seed.alice_id,
        "alice_e06",
        Role::Member,
        AuthIdentityType::ApiToken,
        vec!["*".into()],
        Some(seed.alice_tok_id),
    );
    let auth: Arc<dyn AuthAuthenticator> =
        Arc::new(TestAuthenticator::default().with_token("tok-alice", alice_p.clone()));
    let router = with_request_id_layer(
        build_router(AppState::default().with_authenticator(auth))
            .layer(Extension(deps))
            .layer(Extension(C12CommandDeps::new(Arc::new(
                PgCommandBus::from_pools(&pools),
            )))),
    );
    let addr = spawn_router(router).await?;

    let ch_payload = json!({
        "name": "Alice SMTP",
        "kind": "email",
        "config": {
            "smtp_host": "127.0.0.1",
            "smtp_port": smtp.port(),
            "tls_mode": "none",
            "from": "noreply@example.test",
            "to": "ops@example.test",
            "username": "cp-mailer",
            "password": smtp_pw
        }
    });
    let cnf_tok =
        insert_confirmation_token(&admin_pool, &alice_p, ACTION_CHANNEL_CREATE, &ch_payload)
            .await?;
    let (st_c, _, created) = send_http(
        addr,
        "POST",
        "/api/v1/notifications/channels",
        &[
            ("Authorization", "Bearer tok-alice"),
            (X_CONFIRMATION_TOKEN_HEADER.as_str(), &cnf_tok),
        ],
        Some(&ch_payload),
    )
    .await?;
    assert_eq!(st_c, 201, "created={created}");
    assert!(!created.to_string().contains(smtp_pw));
    let ch_id = created["id"].as_str().unwrap();

    let (st_g, _, got) = send_http(
        addr,
        "GET",
        &format!("/api/v1/notifications/channels/{ch_id}"),
        &[("Authorization", "Bearer tok-alice")],
        None,
    )
    .await?;
    assert_eq!(st_g, 200);
    assert!(!got.to_string().contains(smtp_pw));

    let row =
        sqlx::query("SELECT encrypted_secrets FROM notification_channels WHERE id = $1::uuid")
            .bind(ch_id)
            .fetch_one(&admin_pool)
            .await?;
    let ct: Vec<u8> = row.get("encrypted_secrets");
    assert!(!String::from_utf8_lossy(&ct).contains(smtp_pw));

    pools.close().await;
    admin_pool.close().await;
    pg.cleanup().await;
    Ok(())
}
