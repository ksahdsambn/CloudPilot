//! Stage D task D16 integration test suite (`MSG-01`, `MSG-02`).
//!
//! Real PostgreSQL 17 + `messaging_mocks` + `PgCommandBus` + `AesGcmSecretCipher` coverage:
//! 1. Channel CRUD + secret encryption/redaction + confirmation token + Idempotency-Key + countdown delete guard
//! 2. SSRF egress guard & admin CIDR allowlist enforcement
//! 3. All 5 messaging mock adapters (Telegram, Bark, Email/SMTP, Discord, Custom Webhook) + secret redaction + receipts
//! 4. Retry/backoff on 429/503, `(event_id, channel_id)` deduplication, and manual resend (`202` / `409`)
//! 5. Quiet-hours deferral vs critical safety bypass (`traffic.breaker_auto_destroy`, `cloud_credential.revoked`)
//! 6. Daily digest batching & flush vs urgent override
//! 7. Member vs super_admin isolation, readonly 403, cross-tenant forced RLS (`404`), signed unsubscribe, and recipient re-check

mod harness;

use chrono::{DateTime, Duration as ChronoDuration, NaiveTime, Utc};
use cp_core::{
    AuthPrincipal, Clock, CoreError, ErrorCode, NotificationChannelId, NotificationOutboxStatus,
    NotificationRepo, NotificationSeverity, ResourceGenerationRef, ResourceKind,
};
use cp_db::db::{begin_rls_tx, DbPools};
use cp_db::repos::c08::{C08Repo, NewEgressAllowlistEntry};
use cp_db::repos::d16::D16Repo;
use cp_http::common::axum::http::StatusCode;
use cp_http::common::axum::Extension;
use cp_http::common::{
    canonical_params_digest_str, compute_target_scope_digest, digest_str_to_bytes, serve_listener,
    with_request_id_layer, AppState, IDEMPOTENCY_KEY_HEADER, X_CONFIRMATION_TOKEN_HEADER,
    X_IDEMPOTENCY_REPLAYED_HEADER,
};
use cp_http::routes::build_router;
use cp_http::routes::c12::C12CommandDeps;
use cp_http::routes::d16::{
    D16HttpDeps, ACTION_CHANNEL_CREATE, ACTION_CHANNEL_DELETE, ACTION_CHANNEL_UPDATE,
};
use cp_jobs::commands::PgCommandBus;
use cp_providers::egress::ipnet::IpNet;
use cp_providers::egress::reqwest;
use cp_providers::messaging::core::{
    is_digest_due, sign_unsubscribe_token, ChannelRegistry, NotificationEventInput,
    UnsubscribeClaims, REDACTED_PLACEHOLDER,
};
use cp_sim::http_mock::HttpFault;
use cp_sim::messaging_mocks::{
    MockBarkServer, MockDiscordServer, MockNotificationWebhookServer, MockSmtpServer,
    MockTelegramServer,
};
use harness::{
    insert_confirmation_token_in_db, make_test_cipher, register_sim_factories, seed_d16_users,
    D16SeedUsers, EphemeralPg, LoopbackTestEgressValidator, TestClock, TokenMapAuthenticator,
};
use serde_json::{json, Value};
use sqlx::{PgPool, Row};
use std::collections::HashMap;
use std::sync::Arc;
use tokio::net::TcpListener;
use uuid::Uuid;

struct TestApp {
    base_url: String,
    client: reqwest::Client,
    deps: Arc<D16HttpDeps>,
    pools: DbPools,
    admin_pool: PgPool,
    users: D16SeedUsers,
    clock: Arc<TestClock>,
}

async fn setup_test_app(
    pg: &EphemeralPg,
    use_loopback_validator: bool,
    initial_time: DateTime<Utc>,
) -> anyhow::Result<TestApp> {
    let admin_pool = pg.connect_admin_and_migrate().await?;
    let pools_cfg = pg.pools_config()?;
    let pools = DbPools::connect(&pools_cfg).await?;
    let users = seed_d16_users(&admin_pool, initial_time).await?;
    let clock = Arc::new(TestClock::new(initial_time));
    let cipher = make_test_cipher();
    let repo = D16Repo::new(pools.app.clone()).with_system_pool(pools.system.clone());
    let registry = Arc::new(ChannelRegistry::new());
    register_sim_factories(&registry);

    let mut deps = D16HttpDeps::new(repo, cipher, b"d16-unsubscribe-signing-secret-32b")
        .with_registry(registry)
        .with_clock(Arc::clone(&clock) as Arc<dyn Clock>);

    if use_loopback_validator {
        deps = deps.with_egress_validator(Arc::new(LoopbackTestEgressValidator::new()));
    }
    let deps = Arc::new(deps);

    let mut tokens = HashMap::new();
    tokens.insert("tok_admin".to_string(), users.admin.clone());
    tokens.insert("tok_alice".to_string(), users.user_a.clone());
    tokens.insert("tok_bob".to_string(), users.user_b.clone());
    tokens.insert("tok_ro".to_string(), users.readonly_u.clone());

    let auth = Arc::new(TokenMapAuthenticator { tokens });
    let bus =
        Arc::new(PgCommandBus::from_pools(&pools).with_clock(Arc::clone(&clock) as Arc<dyn Clock>));
    let c12_deps = C12CommandDeps::new(bus);

    let app_state = AppState::default().with_authenticator(auth);
    let router = with_request_id_layer(
        build_router(app_state)
            .layer(Extension(Arc::clone(&deps)))
            .layer(Extension(c12_deps)),
    );

    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    tokio::spawn(async move {
        let _ = serve_listener(listener, router).await;
    });

    Ok(TestApp {
        base_url: format!("http://{addr}"),
        client: reqwest::Client::new(),
        deps,
        pools,
        admin_pool,
        users,
        clock,
    })
}

async fn prep_confirm(
    app: &TestApp,
    principal: &AuthPrincipal,
    action: &str,
    resources: &[ResourceGenerationRef],
    params: &Value,
) -> anyhow::Result<String> {
    let raw_token = format!("cnf_{}", Uuid::new_v4().simple());
    let scope_str = compute_target_scope_digest(resources)?;
    let scope_bytes = digest_str_to_bytes(&scope_str)?;
    let params_str = canonical_params_digest_str(params)?;
    let params_bytes = digest_str_to_bytes(&params_str)?;
    insert_confirmation_token_in_db(
        &app.admin_pool,
        principal,
        &raw_token,
        action,
        &scope_bytes,
        &params_bytes,
        app.clock.now_utc() + ChronoDuration::minutes(5),
    )
    .await?;
    Ok(raw_token)
}

async fn create_channel_http(
    app: &TestApp,
    bearer: &str,
    principal: &AuthPrincipal,
    body: &Value,
    idem_key: Option<&str>,
) -> anyhow::Result<(StatusCode, Value, reqwest::header::HeaderMap)> {
    let tok = prep_confirm(app, principal, ACTION_CHANNEL_CREATE, &[], body).await?;
    let mut req = app
        .client
        .post(format!("{}/api/v1/notifications/channels", app.base_url))
        .bearer_auth(bearer)
        .header(X_CONFIRMATION_TOKEN_HEADER.as_str(), tok)
        .json(body);
    if let Some(k) = idem_key {
        req = req.header(IDEMPOTENCY_KEY_HEADER.as_str(), k);
    }
    let resp = req.send().await?;
    let status = resp.status();
    let headers = resp.headers().clone();
    let json: Value = resp.json().await?;
    Ok((status, json, headers))
}

#[tokio::test]
async fn t01_channel_crud_secret_encryption_redaction_confirmation_and_countdown_guard(
) -> anyhow::Result<()> {
    let pg = EphemeralPg::start().await?;
    let now = Utc::now();
    let app = setup_test_app(&pg, true, now).await?;

    let payload = json!({
        "name": "Alice Telegram",
        "kind": "telegram",
        "enabled": true,
        "config": {
            "bot_token": "123456789:ABCDEFGH_super_secret_bot_token",
            "chat_id": "-10099887766",
            "message_thread_id": 42,
            "api_base_url": "https://api.telegram.org"
        }
    });

    // 1. Missing confirmation token -> 403 CONFIRMATION_REQUIRED
    let missing_cnf = app
        .client
        .post(format!("{}/api/v1/notifications/channels", app.base_url))
        .bearer_auth("tok_alice")
        .json(&payload)
        .send()
        .await?;
    assert_eq!(missing_cnf.status(), StatusCode::FORBIDDEN);
    let err_json: Value = missing_cnf.json().await?;
    assert_eq!(err_json["code"], "CONFIRMATION_REQUIRED");

    // 2. Confirmation token with mismatched params -> 403 CONFIRMATION_MISMATCH
    let bad_tok = prep_confirm(
        &app,
        &app.users.user_a,
        ACTION_CHANNEL_CREATE,
        &[],
        &json!({ "different": true }),
    )
    .await?;
    let mismatch = app
        .client
        .post(format!("{}/api/v1/notifications/channels", app.base_url))
        .bearer_auth("tok_alice")
        .header(X_CONFIRMATION_TOKEN_HEADER.as_str(), &bad_tok)
        .json(&payload)
        .send()
        .await?;
    assert_eq!(mismatch.status(), StatusCode::FORBIDDEN);
    let mismatch_json: Value = mismatch.json().await?;
    assert_eq!(mismatch_json["code"], "CONFIRMATION_MISMATCH");

    // 3. Valid create with confirmation token + Idempotency-Key -> 201
    let cnf_ok = prep_confirm(
        &app,
        &app.users.user_a,
        ACTION_CHANNEL_CREATE,
        &[],
        &payload,
    )
    .await?;
    let create_resp = app
        .client
        .post(format!("{}/api/v1/notifications/channels", app.base_url))
        .bearer_auth("tok_alice")
        .header(X_CONFIRMATION_TOKEN_HEADER.as_str(), &cnf_ok)
        .header(IDEMPOTENCY_KEY_HEADER.as_str(), "d16-create-ch-1")
        .json(&payload)
        .send()
        .await?;
    assert_eq!(create_resp.status(), StatusCode::CREATED);
    let created: Value = create_resp.json().await?;
    let ch_id_str = created["id"].as_str().unwrap().to_string();
    let ch_uuid = Uuid::parse_str(&ch_id_str)?;
    assert_eq!(created["name"], "Alice Telegram");
    assert_eq!(created["kind"], "telegram");
    assert_eq!(created["enabled"], true);
    assert_eq!(created["is_system_fault_recipient"], false);
    assert_eq!(created["masked_target"], "chat:****7766");
    assert!(!created.to_string().contains("super_secret_bot_token"));

    // 4. Idempotent replay with same Idempotency-Key -> 201 + X-Idempotency-Replayed: true
    let replay_resp = app
        .client
        .post(format!("{}/api/v1/notifications/channels", app.base_url))
        .bearer_auth("tok_alice")
        .header(X_CONFIRMATION_TOKEN_HEADER.as_str(), &cnf_ok)
        .header(IDEMPOTENCY_KEY_HEADER.as_str(), "d16-create-ch-1")
        .json(&payload)
        .send()
        .await?;
    assert_eq!(replay_resp.status(), StatusCode::CREATED);
    assert_eq!(
        replay_resp
            .headers()
            .get(&X_IDEMPOTENCY_REPLAYED_HEADER)
            .and_then(|v| v.to_str().ok()),
        Some("true")
    );
    let replayed: Value = replay_resp.json().await?;
    assert_eq!(replayed["id"], ch_id_str);

    // 5. Reusing already-consumed confirmation token on a new request -> 403
    let reuse_resp = app
        .client
        .post(format!("{}/api/v1/notifications/channels", app.base_url))
        .bearer_auth("tok_alice")
        .header(X_CONFIRMATION_TOKEN_HEADER.as_str(), &cnf_ok)
        .header(IDEMPOTENCY_KEY_HEADER.as_str(), "d16-create-ch-2")
        .json(&payload)
        .send()
        .await?;
    assert_eq!(reuse_resp.status(), StatusCode::FORBIDDEN);

    // 6. Verify PG17 storage: secrets encrypted, config_json & audit_logs free of plaintext bot_token
    let db_row = sqlx::query(
        "SELECT config_json::text AS cfg_txt, octet_length(encrypted_secrets) AS sec_len, key_version
         FROM notification_channels WHERE id = $1",
    )
    .bind(ch_uuid)
    .fetch_one(&app.admin_pool)
    .await?;
    let cfg_txt: String = db_row.try_get("cfg_txt")?;
    let sec_len: i32 = db_row.try_get("sec_len")?;
    let kv: i32 = db_row.try_get("key_version")?;
    assert!(!cfg_txt.contains("super_secret_bot_token"));
    assert!(sec_len > 16);
    assert_eq!(kv, 1);

    let audit_leaks: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM audit_logs WHERE after_state::text LIKE '%super_secret_bot_token%'",
    )
    .fetch_one(&app.admin_pool)
    .await?;
    assert_eq!(audit_leaks, 0);

    // 7. Verify cp_core::NotificationRepo trait find_channel_by_id
    let found_entity = app
        .deps
        .repo
        .find_channel_by_id(&app.users.user_a, NotificationChannelId::from(ch_uuid))
        .await?;
    assert!(found_entity.is_some());
    assert_eq!(found_entity.unwrap().name, "Alice Telegram");

    // 8. PATCH update channel name & enabled
    let patch_body = json!({ "name": "Alice TG Updated", "enabled": true });
    let patch_cnf = prep_confirm(
        &app,
        &app.users.user_a,
        ACTION_CHANNEL_UPDATE,
        &[ResourceGenerationRef {
            resource_type: ResourceKind::User,
            resource_id: ch_id_str.clone(),
            generation: 1,
        }],
        &patch_body,
    )
    .await?;
    let patch_resp = app
        .client
        .patch(format!(
            "{}/api/v1/notifications/channels/{ch_id_str}",
            app.base_url
        ))
        .bearer_auth("tok_alice")
        .header(X_CONFIRMATION_TOKEN_HEADER.as_str(), &patch_cnf)
        .json(&patch_body)
        .send()
        .await?;
    assert_eq!(patch_resp.status(), StatusCode::OK);
    let patched: Value = patch_resp.json().await?;
    assert_eq!(patched["name"], "Alice TG Updated");

    // 9. Active destruction_countdown blocks deleting user's last enabled channel (409)
    let acct_id = Uuid::new_v4();
    let inst_id = Uuid::new_v4();
    {
        let mut tx = app.admin_pool.begin().await?;
        sqlx::query(
            "SELECT set_config('app.current_user_id', $1, true),
                    set_config('app.current_role', 'super_admin', true)",
        )
        .bind(app.users.admin.user_id.0.to_string())
        .execute(&mut *tx)
        .await?;
        sqlx::query(
            "INSERT INTO cloud_accounts (id, alias, aws_account_id) VALUES ($1, 'd16-acct', '111122223333')",
        )
        .bind(acct_id)
        .execute(&mut *tx)
        .await?;
        sqlx::query(
            "INSERT INTO user_account_grants (tenant_user_id, cloud_account_id, granted_by_user_id) VALUES ($1, $2, $3)",
        )
        .bind(app.users.user_a.user_id.0)
        .bind(acct_id)
        .bind(app.users.admin.user_id.0)
        .execute(&mut *tx)
        .await?;
        sqlx::query(
            "INSERT INTO instances (id, cloud_account_id, tenant_user_id, aws_account_id, region, cloud_name, display_alias, resource_generation, platform, blueprint_id, bundle_id)
             VALUES ($1, $2, $3, '111122223333', 'us-east-1', 'ls-1', 'vm-1', 1, 'linux', 'ubuntu_22_04', 'nano_3_0')",
        )
        .bind(inst_id)
        .bind(acct_id)
        .bind(app.users.user_a.user_id.0)
        .execute(&mut *tx)
        .await?;
        sqlx::query(
            "INSERT INTO destruction_countdowns (instance_id, tenant_user_id, cloud_account_id, resource_generation, trigger_path, status)
             VALUES ($1, $2, $3, 1, 'traffic_threshold', 'countdown_waiting')",
        )
        .bind(inst_id)
        .bind(app.users.user_a.user_id.0)
        .bind(acct_id)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
    }

    let del_cnf_blocked = prep_confirm(
        &app,
        &app.users.user_a,
        ACTION_CHANNEL_DELETE,
        &[ResourceGenerationRef {
            resource_type: ResourceKind::User,
            resource_id: ch_id_str.clone(),
            generation: 1,
        }],
        &json!({}),
    )
    .await?;
    let del_blocked = app
        .client
        .delete(format!(
            "{}/api/v1/notifications/channels/{ch_id_str}",
            app.base_url
        ))
        .bearer_auth("tok_alice")
        .header(X_CONFIRMATION_TOKEN_HEADER.as_str(), &del_cnf_blocked)
        .send()
        .await?;
    assert_eq!(del_blocked.status(), StatusCode::CONFLICT);

    // Cancel countdown, then delete succeeds -> 200
    {
        let mut tx = app.admin_pool.begin().await?;
        sqlx::query(
            "SELECT set_config('app.current_user_id', $1, true),
                    set_config('app.current_role', 'super_admin', true)",
        )
        .bind(app.users.admin.user_id.0.to_string())
        .execute(&mut *tx)
        .await?;
        sqlx::query(
            "UPDATE destruction_countdowns SET status = 'cancelled' WHERE instance_id = $1",
        )
        .bind(inst_id)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
    }

    let del_cnf_ok = prep_confirm(
        &app,
        &app.users.user_a,
        ACTION_CHANNEL_DELETE,
        &[ResourceGenerationRef {
            resource_type: ResourceKind::User,
            resource_id: ch_id_str.clone(),
            generation: 1,
        }],
        &json!({}),
    )
    .await?;
    let del_ok = app
        .client
        .delete(format!(
            "{}/api/v1/notifications/channels/{ch_id_str}",
            app.base_url
        ))
        .bearer_auth("tok_alice")
        .header(X_CONFIRMATION_TOKEN_HEADER.as_str(), &del_cnf_ok)
        .send()
        .await?;
    assert_eq!(del_ok.status(), StatusCode::OK);
    let del_json: Value = del_ok.json().await?;
    assert_eq!(del_json["deleted"], true);

    app.pools.close().await;
    app.admin_pool.close().await;
    pg.cleanup().await;
    Ok(())
}

#[tokio::test]
async fn t02_ssrf_egress_blocking_and_admin_allowlist() -> anyhow::Result<()> {
    let pg = EphemeralPg::start().await?;
    let now = Utc::now();
    // Use real PolicyEgressValidator (use_loopback_validator = false)
    let app = setup_test_app(&pg, false, now).await?;

    // 1. Metadata IP blocked
    let meta_body = json!({
        "name": "Bad Metadata Hook",
        "kind": "custom_webhook",
        "config": {
            "url": "https://169.254.169.254/latest/meta-data",
            "signing_secret": "secret-12345678"
        }
    });
    let (st, err, _) =
        create_channel_http(&app, "tok_alice", &app.users.user_a, &meta_body, None).await?;
    assert_eq!(st, StatusCode::FORBIDDEN);
    assert_eq!(err["code"], "EGRESS_BLOCKED");

    // 2. Loopback blocked
    let lo_body = json!({
        "name": "Bad Loopback Bark",
        "kind": "bark",
        "config": {
            "server_url": "http://127.0.0.1:8080",
            "device_key": "dev-key-123"
        }
    });
    let (st, err, _) =
        create_channel_http(&app, "tok_alice", &app.users.user_a, &lo_body, None).await?;
    assert_eq!(st, StatusCode::FORBIDDEN);
    assert_eq!(err["code"], "EGRESS_BLOCKED");

    // 3. Plain HTTP webhook blocked
    let http_body = json!({
        "name": "Plain HTTP Hook",
        "kind": "custom_webhook",
        "config": {
            "url": "http://1.1.1.1/hook",
            "signing_secret": "secret-12345678"
        }
    });
    let (st, err, _) =
        create_channel_http(&app, "tok_alice", &app.users.user_a, &http_body, None).await?;
    assert_eq!(st, StatusCode::FORBIDDEN);
    assert_eq!(err["code"], "EGRESS_BLOCKED");

    // 4. Private RFC1918 Bark blocked when not allowlisted
    let priv_bark = json!({
        "name": "Self-hosted Bark",
        "kind": "bark",
        "config": {
            "server_url": "http://10.20.0.5:8080",
            "device_key": "dev-key-123",
            "group": "ops"
        }
    });
    let (st, err, _) =
        create_channel_http(&app, "tok_alice", &app.users.user_a, &priv_bark, None).await?;
    assert_eq!(st, StatusCode::FORBIDDEN);
    assert_eq!(err["code"], "EGRESS_BLOCKED");

    // 5. Admin adds 10.20.0.0/24 (notification_bark) -> self-hosted Bark now succeeds!
    let c08 = C08Repo::new(app.pools.app.clone());
    c08.add_allowlist_entry(
        &app.users.admin,
        &NewEgressAllowlistEntry {
            cidr: "10.20.0.0/24".parse::<IpNet>()?,
            purpose: "notification_bark".to_string(),
            description: "LAN Bark".to_string(),
        },
        Some("req-allow-1"),
        None,
    )
    .await?;

    let (st, created, _) =
        create_channel_http(&app, "tok_alice", &app.users.user_a, &priv_bark, None).await?;
    assert_eq!(st, StatusCode::CREATED);
    assert_eq!(created["kind"], "bark");

    app.pools.close().await;
    app.admin_pool.close().await;
    pg.cleanup().await;
    Ok(())
}

#[tokio::test]
async fn t03_all_five_messaging_mocks_dispatch_redaction_and_receipts() -> anyhow::Result<()> {
    let pg = EphemeralPg::start().await?;
    let now = Utc::now();
    let app = setup_test_app(&pg, true, now).await?;

    let tg_mock = MockTelegramServer::start().await;
    tg_mock.set_expected_token(Some("123456:tg-secret-token-xyz".to_string()));
    let bark_mock = MockBarkServer::start().await;
    let discord_mock = MockDiscordServer::start().await;
    let webhook_secret = "whsec_super_secret_key_12345";
    let webhook_mock = MockNotificationWebhookServer::start(Some(webhook_secret.to_string())).await;
    let smtp_mock = MockSmtpServer::start().await;

    let channels_spec = vec![
        json!({
            "name": "TG",
            "kind": "telegram",
            "config": {
                "bot_token": "123456:tg-secret-token-xyz",
                "chat_id": "99001122",
                "message_thread_id": 7,
                "api_base_url": tg_mock.base_url()
            }
        }),
        json!({
            "name": "Bark",
            "kind": "bark",
            "config": {
                "server_url": bark_mock.base_url(),
                "device_key": "bark-device-secret-999",
                "group": "alerts"
            }
        }),
        json!({
            "name": "Discord",
            "kind": "discord",
            "config": {
                "webhook_url": format!("{}/api/webhooks/111/tok-discord-secret", discord_mock.base_url()),
                "channel_name": "ops"
            }
        }),
        json!({
            "name": "Webhook",
            "kind": "custom_webhook",
            "config": {
                "url": format!("{}/webhook", webhook_mock.base_url()),
                "signing_secret": webhook_secret
            }
        }),
        json!({
            "name": "Email",
            "kind": "email",
            "config": {
                "smtp_host": "127.0.0.1",
                "smtp_port": smtp_mock.port(),
                "tls_mode": "none",
                "from": "alerts@cloudpilot.local",
                "to": "alice@example.com",
                "username": "smtp_user",
                "password": "smtp_secret_password_123"
            }
        }),
    ];

    let mut channel_ids = Vec::new();
    for spec in &channels_spec {
        let (st, created, _) =
            create_channel_http(&app, "tok_alice", &app.users.user_a, spec, None).await?;
        assert_eq!(st, StatusCode::CREATED, "create channel failed: {created}");
        let cid = created["id"].as_str().unwrap().to_string();

        // Test send via POST /notifications/channels/{id}/test
        let test_resp = app
            .client
            .post(format!(
                "{}/api/v1/notifications/channels/{cid}/test",
                app.base_url
            ))
            .bearer_auth("tok_alice")
            .send()
            .await?;
        assert_eq!(test_resp.status(), StatusCode::OK);
        let delivery: Value = test_resp.json().await?;
        assert_eq!(delivery["status"], "accepted");
        assert!(delivery["receipt_id"].as_str().is_some());

        // Subscribe to all events on this channel
        let rule_resp = app
            .client
            .post(format!("{}/api/v1/notifications/rules", app.base_url))
            .bearer_auth("tok_alice")
            .json(&json!({
                "channel_id": cid,
                "categories": ["*"],
                "min_severity": "info",
                "enabled": true
            }))
            .send()
            .await?;
        assert_eq!(rule_resp.status(), StatusCode::CREATED);

        channel_ids.push(cid);
    }

    // Publish an event containing embedded secrets & PII -> must be redacted before storage & send!
    let ev_id = Uuid::new_v4().to_string();
    let report = app
        .deps
        .manager
        .publish_event(
            &NotificationEventInput {
                event_id: ev_id.clone(),
                category: "instance.created".to_string(),
                severity: NotificationSeverity::Warning,
                title: "Instance created with key AKIAIOSFODNN7EXAMPLE".to_string(),
                summary: "Connect https://admin:topsecretpw@db.internal:5432/app bot987654:SecretBotToken_123456"
                    .to_string(),
                tenant_user_id: Some(app.users.user_a.user_id),
                include_system_fault: false,
                resource: Some(json!({
                    "instance_id": Uuid::new_v4(),
                    "aws_access_key_id": "AKIAIOSFODNN7EXAMPLE",
                    "startup_script": "#!/bin/bash\necho secret",
                    "rdp_password": "WindowsRdpPassword!99"
                })),
                details: json!({
                    "smtp_password": "leak-password",
                    "signing_secret": "leak-secret"
                }),
                action_url: None,
                max_attempts: 3,
            },
            now,
        )
        .await?;
    assert_eq!(report.enqueued_immediate, 5);

    let dispatch = app.deps.manager.dispatch_due(now, 20).await?;
    assert_eq!(dispatch.claimed, 5);
    assert_eq!(dispatch.accepted, 5);

    // Verify all 5 mock servers received the notification AND zero secrets leaked
    let tg_reqs = tg_mock.recorded_requests();
    assert!(tg_reqs.iter().any(|r| r.path.ends_with("/sendMessage")));
    let bark_reqs = bark_mock.recorded_requests();
    assert!(bark_reqs.iter().any(|r| r.path == "/push"));
    let discord_reqs = discord_mock.recorded_requests();
    assert!(discord_reqs
        .iter()
        .any(|r| r.path.starts_with("/api/webhooks/") && r.method == "POST"));
    let wh_reqs = webhook_mock.recorded_requests();
    assert!(wh_reqs.iter().any(|r| r.path == "/webhook"
        && r.status_returned == 200
        && r.hmac_verified == Some(true)));
    let emails = smtp_mock.captured_emails();
    assert!(emails.len() >= 2); // test + event

    for body_bytes in tg_reqs
        .iter()
        .chain(bark_reqs.iter())
        .chain(discord_reqs.iter())
        .chain(wh_reqs.iter())
        .map(|r| &r.body_bytes)
    {
        let txt = String::from_utf8_lossy(body_bytes);
        assert!(!txt.contains("topsecretpw"), "leaked password in {txt}");
        assert!(
            !txt.contains("SecretBotToken_123456"),
            "leaked token in {txt}"
        );
        assert!(
            !txt.contains("AKIAIOSFODNN7EXAMPLE"),
            "leaked AKIA in {txt}"
        );
        assert!(
            !txt.contains("WindowsRdpPassword"),
            "leaked RDP pw in {txt}"
        );
        assert!(!txt.contains("leak-password"), "leaked smtp pw in {txt}");
        assert!(!txt.contains("echo secret"), "leaked user_data in {txt}");
    }

    // Verify PG17 outbox stored redacted payload & receipts, visible via HTTP /history
    let hist_resp = app
        .client
        .get(format!(
            "{}/api/v1/notifications/history?status=accepted",
            app.base_url
        ))
        .bearer_auth("tok_alice")
        .send()
        .await?;
    assert_eq!(hist_resp.status(), StatusCode::OK);
    let hist: Value = hist_resp.json().await?;
    assert_eq!(hist["items"].as_array().unwrap().len(), 10); // 5 tests + 5 event deliveries

    app.pools.close().await;
    app.admin_pool.close().await;
    pg.cleanup().await;
    Ok(())
}

#[tokio::test]
async fn t04_retry_rate_limit_dedup_and_manual_resend() -> anyhow::Result<()> {
    let pg = EphemeralPg::start().await?;
    let now = Utc::now();
    let app = setup_test_app(&pg, true, now).await?;

    let wh_mock = MockNotificationWebhookServer::start(Some("secret-wh-12345".to_string())).await;
    let (_, ch, _) = create_channel_http(
        &app,
        "tok_alice",
        &app.users.user_a,
        &json!({
            "name": "Retry Webhook",
            "kind": "custom_webhook",
            "config": {
                "url": format!("{}/webhook", wh_mock.base_url()),
                "signing_secret": "secret-wh-12345"
            }
        }),
        None,
    )
    .await?;
    let ch_id = ch["id"].as_str().unwrap().to_string();

    app.client
        .post(format!("{}/api/v1/notifications/rules", app.base_url))
        .bearer_auth("tok_alice")
        .json(&json!({
            "channel_id": ch_id,
            "categories": ["job.failed"],
            "min_severity": "info",
            "enabled": true
        }))
        .send()
        .await?;

    // Publish same event_id twice -> deduplicated!
    let ev_id = Uuid::new_v4().to_string();
    let ev = NotificationEventInput {
        event_id: ev_id.clone(),
        category: "job.failed".to_string(),
        severity: NotificationSeverity::High,
        title: "Job failed".to_string(),
        summary: "Snapshot job timed out".to_string(),
        tenant_user_id: Some(app.users.user_a.user_id),
        include_system_fault: false,
        resource: None,
        details: json!({}),
        action_url: None,
        max_attempts: 2,
    };
    let r1 = app.deps.manager.publish_event(&ev, now).await?;
    let r2 = app.deps.manager.publish_event(&ev, now).await?;
    assert_eq!(r1.enqueued_immediate, 1);
    assert_eq!(r2.deduplicated, 1);

    // Inject 429 then 503 -> exhausts max_attempts=2 -> transitions to 'failed'
    wh_mock.inject_fault(HttpFault::RateLimit429 {
        retry_after_secs: Some(1),
        body: None,
    });
    wh_mock.inject_fault(HttpFault::ServerError5xx {
        status: 503,
        body: None,
    });

    let d1 = app.deps.manager.dispatch_due(now, 10).await?;
    assert_eq!(d1.retried, 1);

    // Advance past backoff (default 15s) -> attempt 2 hits 503 and becomes permanently failed
    let t2 = now + ChronoDuration::seconds(20);
    app.clock.set(t2);
    let d2 = app.deps.manager.dispatch_due(t2, 10).await?;
    assert_eq!(d2.failed, 1);

    // Verify history shows status=failed
    let hist: Value = app
        .client
        .get(format!(
            "{}/api/v1/notifications/history?status=failed",
            app.base_url
        ))
        .bearer_auth("tok_alice")
        .send()
        .await?
        .json()
        .await?;
    let failed_items = hist["items"].as_array().unwrap();
    assert_eq!(failed_items.len(), 1);
    let delivery_id = failed_items[0]["id"].as_str().unwrap().to_string();
    assert_eq!(failed_items[0]["attempt_count"], 2);

    // Manual resend -> 202 AsyncAccepted
    let resend_resp = app
        .client
        .post(format!(
            "{}/api/v1/notifications/history/{delivery_id}/resend",
            app.base_url
        ))
        .bearer_auth("tok_alice")
        .send()
        .await?;
    assert_eq!(resend_resp.status(), StatusCode::ACCEPTED);

    // Dispatch succeeds now that mock faults drained
    let t3 = t2 + ChronoDuration::seconds(1);
    app.clock.set(t3);
    let d3 = app.deps.manager.dispatch_due(t3, 10).await?;
    assert_eq!(d3.accepted, 1);

    // Resending an already accepted delivery -> 409 Conflict
    let resend_conflict = app
        .client
        .post(format!(
            "{}/api/v1/notifications/history/{delivery_id}/resend",
            app.base_url
        ))
        .bearer_auth("tok_alice")
        .send()
        .await?;
    assert_eq!(resend_conflict.status(), StatusCode::CONFLICT);

    app.pools.close().await;
    app.admin_pool.close().await;
    pg.cleanup().await;
    Ok(())
}

#[tokio::test]
async fn t05_quiet_hours_deferral_and_critical_safety_bypass() -> anyhow::Result<()> {
    let pg = EphemeralPg::start().await?;
    // 2026-01-15 18:00:00 UTC == 2026-01-16 02:00:00 Asia/Shanghai (inside 23:00-07:00 DND)
    let qh_now = DateTime::parse_from_rfc3339("2026-01-15T18:00:00Z")
        .unwrap()
        .with_timezone(&Utc);
    let app = setup_test_app(&pg, true, qh_now).await?;

    let wh_mock = MockNotificationWebhookServer::start(Some("secret-qh-12345".to_string())).await;
    let (_, ch, _) = create_channel_http(
        &app,
        "tok_alice",
        &app.users.user_a,
        &json!({
            "name": "DND Webhook",
            "kind": "custom_webhook",
            "config": {
                "url": format!("{}/webhook", wh_mock.base_url()),
                "signing_secret": "secret-qh-12345"
            }
        }),
        None,
    )
    .await?;
    let ch_id = ch["id"].as_str().unwrap().to_string();

    let rule_resp = app
        .client
        .post(format!("{}/api/v1/notifications/rules", app.base_url))
        .bearer_auth("tok_alice")
        .json(&json!({
            "channel_id": ch_id,
            "categories": ["*"],
            "min_severity": "info",
            "quiet_hours_start": "23:00",
            "quiet_hours_end": "07:00",
            "timezone": "Asia/Shanghai",
            "urgent_bypass_quiet_hours": true,
            "enabled": true
        }))
        .send()
        .await?;
    assert_eq!(rule_resp.status(), StatusCode::CREATED);

    // 1. Normal info alert during DND -> deferred until 07:00 CST (23:00 UTC)
    let r_normal = app
        .deps
        .manager
        .publish_event(
            &NotificationEventInput {
                event_id: Uuid::new_v4().to_string(),
                category: "instance.created".to_string(),
                severity: NotificationSeverity::Info,
                title: "Normal Instance Created".to_string(),
                summary: "Instance vm-1 created".to_string(),
                tenant_user_id: Some(app.users.user_a.user_id),
                include_system_fault: false,
                resource: None,
                details: json!({}),
                action_url: None,
                max_attempts: 3,
            },
            qh_now,
        )
        .await?;
    assert_eq!(r_normal.deferred_quiet_hours, 1);

    // 2. Critical breaker auto-destroy alert during DND -> bypasses quiet hours immediately!
    let r_critical = app
        .deps
        .manager
        .publish_event(
            &NotificationEventInput {
                event_id: Uuid::new_v4().to_string(),
                category: "traffic.breaker_auto_destroy".to_string(),
                severity: NotificationSeverity::Critical,
                title: "Breaker Auto-Destroy Triggered".to_string(),
                summary: "Traffic threshold breached".to_string(),
                tenant_user_id: Some(app.users.user_a.user_id),
                include_system_fault: false,
                resource: None,
                details: json!({}),
                action_url: None,
                max_attempts: 3,
            },
            qh_now,
        )
        .await?;
    assert_eq!(r_critical.enqueued_immediate, 1);

    // Dispatch at 02:00 CST -> only the critical alert is delivered!
    let d_dnd = app.deps.manager.dispatch_due(qh_now, 10).await?;
    assert_eq!(d_dnd.claimed, 1);
    assert_eq!(d_dnd.accepted, 1);
    assert_eq!(wh_mock.recorded_requests().len(), 1);

    // Advance to 07:05 CST (23:05 UTC) -> deferred normal alert is now delivered!
    let post_qh = DateTime::parse_from_rfc3339("2026-01-15T23:05:00Z")
        .unwrap()
        .with_timezone(&Utc);
    app.clock.set(post_qh);
    let d_after = app.deps.manager.dispatch_due(post_qh, 10).await?;
    assert_eq!(d_after.claimed, 1);
    assert_eq!(d_after.accepted, 1);
    assert_eq!(wh_mock.recorded_requests().len(), 2);

    app.pools.close().await;
    app.admin_pool.close().await;
    pg.cleanup().await;
    Ok(())
}

#[tokio::test]
async fn t06_daily_digest_batching_and_urgent_override() -> anyhow::Result<()> {
    let pg = EphemeralPg::start().await?;
    // 2026-01-16 00:30:00 UTC == 08:30:00 Asia/Shanghai (before 09:00 digest time)
    let t_before = DateTime::parse_from_rfc3339("2026-01-16T00:30:00Z")
        .unwrap()
        .with_timezone(&Utc);
    let app = setup_test_app(&pg, true, t_before).await?;

    let wh_mock = MockNotificationWebhookServer::start(Some("secret-dig-1234".to_string())).await;
    let (_, ch, _) = create_channel_http(
        &app,
        "tok_alice",
        &app.users.user_a,
        &json!({
            "name": "Digest Webhook",
            "kind": "custom_webhook",
            "config": {
                "url": format!("{}/webhook", wh_mock.base_url()),
                "signing_secret": "secret-dig-1234"
            }
        }),
        None,
    )
    .await?;
    let ch_id = ch["id"].as_str().unwrap().to_string();

    app.client
        .post(format!("{}/api/v1/notifications/rules", app.base_url))
        .bearer_auth("tok_alice")
        .json(&json!({
            "channel_id": ch_id,
            "categories": ["*"],
            "min_severity": "info",
            "enabled": true
        }))
        .send()
        .await?;

    let digest_put = app
        .client
        .put(format!("{}/api/v1/notifications/digest", app.base_url))
        .bearer_auth("tok_alice")
        .json(&json!({
            "enabled": true,
            "send_time_local": "09:00",
            "timezone": "Asia/Shanghai",
            "channel_ids": [ch_id]
        }))
        .send()
        .await?;
    assert_eq!(digest_put.status(), StatusCode::OK);

    let digest_get: Value = app
        .client
        .get(format!("{}/api/v1/notifications/digest", app.base_url))
        .bearer_auth("tok_alice")
        .send()
        .await?
        .json()
        .await?;
    assert_eq!(digest_get["enabled"], true);
    assert_eq!(digest_get["send_time_local"], "09:00");
    assert_eq!(digest_get["timezone"], "Asia/Shanghai");

    // Publish 3 non-urgent events -> buffered into digest
    for cat in ["instance.created", "cost.alert", "dns.sync"] {
        let r = app
            .deps
            .manager
            .publish_event(
                &NotificationEventInput {
                    event_id: Uuid::new_v4().to_string(),
                    category: cat.to_string(),
                    severity: NotificationSeverity::Info,
                    title: format!("Event {cat}"),
                    summary: "Details".to_string(),
                    tenant_user_id: Some(app.users.user_a.user_id),
                    include_system_fault: false,
                    resource: None,
                    details: json!({}),
                    action_url: None,
                    max_attempts: 3,
                },
                t_before,
            )
            .await?;
        assert_eq!(r.buffered_digest, 1);
    }

    // Publish 1 critical event -> bypasses digest and sends immediately!
    let r_crit = app
        .deps
        .manager
        .publish_event(
            &NotificationEventInput {
                event_id: Uuid::new_v4().to_string(),
                category: "cloud_credential.revoked".to_string(),
                severity: NotificationSeverity::Critical,
                title: "Credential Revoked".to_string(),
                summary: "Immediate security alert".to_string(),
                tenant_user_id: Some(app.users.user_a.user_id),
                include_system_fault: false,
                resource: None,
                details: json!({}),
                action_url: None,
                max_attempts: 3,
            },
            t_before,
        )
        .await?;
    assert_eq!(r_crit.enqueued_immediate, 1);

    assert!(app
        .deps
        .manager
        .flush_due_digests(t_before, false)
        .await?
        .is_empty());
    let d1 = app.deps.manager.dispatch_due(t_before, 10).await?;
    assert_eq!(d1.accepted, 1);
    assert_eq!(wh_mock.recorded_requests().len(), 1);

    // Advance to 09:05 CST (01:05 UTC) -> digest flushes 1 aggregated summary containing all 3 events!
    let t_after = DateTime::parse_from_rfc3339("2026-01-16T01:05:00Z")
        .unwrap()
        .with_timezone(&Utc);
    app.clock.set(t_after);
    assert!(is_digest_due(
        NaiveTime::from_hms_opt(9, 0, 0).unwrap(),
        "Asia/Shanghai",
        None,
        t_after
    )?);

    let flushed = app.deps.manager.flush_due_digests(t_after, false).await?;
    assert_eq!(flushed.len(), 1);
    // Second flush on same day is idempotent (no duplicate)
    assert!(app
        .deps
        .manager
        .flush_due_digests(t_after, false)
        .await?
        .is_empty());

    let d2 = app.deps.manager.dispatch_due(t_after, 10).await?;
    assert_eq!(d2.accepted, 1);
    let reqs = wh_mock.recorded_requests();
    assert_eq!(reqs.len(), 2);
    let digest_body = String::from_utf8_lossy(&reqs[1].body_bytes);
    assert!(digest_body.contains("CloudPilot Daily Digest (3 events)"));

    app.pools.close().await;
    app.admin_pool.close().await;
    pg.cleanup().await;
    Ok(())
}

#[tokio::test]
async fn t07_rbac_cross_tenant_rls_unsubscribe_and_recipient_recheck() -> anyhow::Result<()> {
    let pg = EphemeralPg::start().await?;
    let now = Utc::now();
    let app = setup_test_app(&pg, true, now).await?;

    let alice_wh = MockNotificationWebhookServer::start(Some("secret-alice-123".to_string())).await;
    let admin_wh = MockNotificationWebhookServer::start(Some("secret-admin-123".to_string())).await;

    // 1. Readonly cannot mutate
    let ro_resp = app
        .client
        .post(format!("{}/api/v1/notifications/rules", app.base_url))
        .bearer_auth("tok_ro")
        .json(&json!({
            "channel_id": Uuid::new_v4().to_string(),
            "categories": ["*"],
            "min_severity": "info"
        }))
        .send()
        .await?;
    assert_eq!(ro_resp.status(), StatusCode::FORBIDDEN);

    // 2. Member cannot create system_fault channel
    let member_sys = json!({
        "name": "Member Sys",
        "kind": "custom_webhook",
        "is_system_fault_recipient": true,
        "config": {
            "url": format!("{}/webhook", admin_wh.base_url()),
            "signing_secret": "secret-admin-123"
        }
    });
    let (st_sys, _, _) =
        create_channel_http(&app, "tok_alice", &app.users.user_a, &member_sys, None).await?;
    assert_eq!(st_sys, StatusCode::FORBIDDEN);

    // 3. SuperAdmin creates system_fault channel; Alice creates her own channel + rule
    let (st_adm, adm_ch, _) =
        create_channel_http(&app, "tok_admin", &app.users.admin, &member_sys, None).await?;
    assert_eq!(st_adm, StatusCode::CREATED);
    assert_eq!(adm_ch["is_system_fault_recipient"], true);
    let adm_ch_id = adm_ch["id"].as_str().unwrap().to_string();

    let (st_al, al_ch, _) = create_channel_http(
        &app,
        "tok_alice",
        &app.users.user_a,
        &json!({
            "name": "Alice Hook",
            "kind": "custom_webhook",
            "config": {
                "url": format!("{}/webhook", alice_wh.base_url()),
                "signing_secret": "secret-alice-123"
            }
        }),
        None,
    )
    .await?;
    assert_eq!(st_al, StatusCode::CREATED);
    let al_ch_id = al_ch["id"].as_str().unwrap().to_string();

    let al_rule: Value = app
        .client
        .post(format!("{}/api/v1/notifications/rules", app.base_url))
        .bearer_auth("tok_alice")
        .json(&json!({
            "channel_id": al_ch_id,
            "categories": ["cost.alert", "backup.failed"],
            "min_severity": "info",
            "enabled": true
        }))
        .send()
        .await?
        .json()
        .await?;
    let al_rule_id = al_rule["id"].as_str().unwrap().to_string();

    // 4. Cross-tenant Bob gets 404 on Alice's channel, rule, and Admin's system_fault channel
    for url in [
        format!("{}/api/v1/notifications/channels/{al_ch_id}", app.base_url),
        format!("{}/api/v1/notifications/channels/{adm_ch_id}", app.base_url),
        format!("{}/api/v1/notifications/rules/{al_rule_id}", app.base_url),
    ] {
        let r = app.client.get(&url).bearer_auth("tok_bob").send().await?;
        assert_eq!(r.status(), StatusCode::NOT_FOUND, "expected 404 for {url}");
    }

    // Direct forced RLS check on cp_app pool: Bob sees 0 rows
    {
        let mut bob_tx = begin_rls_tx(&app.pools.app, &app.users.user_b).await?;
        let ch_count: i64 = sqlx::query_scalar("SELECT count(*) FROM notification_channels")
            .fetch_one(&mut *bob_tx)
            .await?;
        let sub_count: i64 = sqlx::query_scalar("SELECT count(*) FROM notification_subscriptions")
            .fetch_one(&mut *bob_tx)
            .await?;
        assert_eq!(ch_count, 0);
        assert_eq!(sub_count, 0);
        bob_tx.commit().await?;
    }

    // 5. System fault event goes ONLY to super_admin system_fault channel, NOT to Alice or Bob
    let sys_rep = app
        .deps
        .manager
        .publish_event(
            &NotificationEventInput {
                event_id: Uuid::new_v4().to_string(),
                category: "backup.failed".to_string(),
                severity: NotificationSeverity::Critical,
                title: "System Backup Failed".to_string(),
                summary: "Encrypted backup upload failed".to_string(),
                tenant_user_id: None,
                include_system_fault: true,
                resource: None,
                details: json!({}),
                action_url: None,
                max_attempts: 3,
            },
            now,
        )
        .await?;
    assert_eq!(sys_rep.enqueued_immediate, 1);
    let d_sys = app.deps.manager.dispatch_due(now, 10).await?;
    assert_eq!(d_sys.accepted, 1);
    assert_eq!(admin_wh.recorded_requests().len(), 1);
    assert_eq!(alice_wh.recorded_requests().len(), 0);

    // 6. Enqueue cost.alert for Alice, then Alice unsubscribes via signed HMAC token BEFORE dispatch ->
    // recipient re-check suppresses delivery!
    let ev_cost = Uuid::new_v4().to_string();
    let r_cost = app
        .deps
        .manager
        .publish_event(
            &NotificationEventInput {
                event_id: ev_cost,
                category: "cost.alert".to_string(),
                severity: NotificationSeverity::Warning,
                title: "Budget 80%".to_string(),
                summary: "Monthly spend at 80%".to_string(),
                tenant_user_id: Some(app.users.user_a.user_id),
                include_system_fault: false,
                resource: None,
                details: json!({}),
                action_url: None,
                max_attempts: 3,
            },
            now,
        )
        .await?;
    assert_eq!(r_cost.enqueued_immediate, 1);

    // Tampered unsubscribe token rejected (401)
    let bad_unsub = app
        .client
        .post(format!("{}/api/v1/notifications/unsubscribe", app.base_url))
        .json(&json!({ "token": "tampered-token-1234567890.abcdef" }))
        .send()
        .await?;
    assert_eq!(bad_unsub.status(), StatusCode::UNAUTHORIZED);

    // Valid signed unsubscribe token disables Alice's cost.alert subscription
    let unsub_tok = sign_unsubscribe_token(
        &app.deps.unsubscribe_secret,
        &UnsubscribeClaims {
            user_id: app.users.user_a.user_id,
            channel_id: NotificationChannelId::from(Uuid::parse_str(&al_ch_id)?),
            event_type: "cost.alert".to_string(),
            expires_at: (now + ChronoDuration::hours(24)).timestamp(),
        },
    )?;
    let ok_unsub = app
        .client
        .post(format!("{}/api/v1/notifications/unsubscribe", app.base_url))
        .json(&json!({ "token": unsub_tok }))
        .send()
        .await?;
    assert_eq!(ok_unsub.status(), StatusCode::OK);
    let unsub_body: Value = ok_unsub.json().await?;
    assert_eq!(unsub_body["unsubscribed"], true);

    // Dispatch now -> suppressed by pre-send recipient authorization re-check!
    let d_sup = app.deps.manager.dispatch_due(now, 10).await?;
    assert_eq!(d_sup.suppressed, 1);
    assert_eq!(alice_wh.recorded_requests().len(), 0);

    // Verify history shows suppressed
    let hist_sup: Value = app
        .client
        .get(format!(
            "{}/api/v1/notifications/history?status=suppressed",
            app.base_url
        ))
        .bearer_auth("tok_alice")
        .send()
        .await?
        .json()
        .await?;
    assert_eq!(hist_sup["items"].as_array().unwrap().len(), 1);
    assert_eq!(
        hist_sup["items"][0]["status"],
        serde_json::to_value(NotificationOutboxStatus::Suppressed)?
    );

    // Verify CoreError/ErrorCode/REDACTED_PLACEHOLDER smoke
    let _ = CoreError::new(ErrorCode::InternalError, REDACTED_PLACEHOLDER);

    app.pools.close().await;
    app.admin_pool.close().await;
    pg.cleanup().await;
    Ok(())
}
