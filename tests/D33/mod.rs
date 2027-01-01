//! Stage D task D33 integration test suite (`MSG-01`, `MSG-02`, `UI-01`).
//!
//! Real PostgreSQL 17 + `messaging_mocks` + `SimClock` coverage:
//! 1. `cp_http::routes::build_router(AppState::default())` safety & non-overlapping `/api/v1` D33 routes
//! 2. `SKIP LOCKED` outbox fan-out across ALL 5 concrete adapters (`TelegramAdapter`, `BarkChannel`,
//!    `SmtpMailChannel`, `DiscordWebhookChannel`, `GenericWebhookChannel`) using `C08`
//!    `PolicyEgressValidator` + DB allowlist, redaction, deduplication, and concurrency safety
//! 3. Retryable `429` (`Retry-After`) & `5xx` bounded backoff schedule via `SimClock` (zero real sleeps!)
//! 4. Quiet-hours deferral vs critical safety bypass (`traffic.breaker_auto_destroy`) + daily digest flush
//! 5. Pre-send recipient authorization & ownership-transfer/revocation suppression
//! 6. Tenant-filtered SSE visibility (`envelope_visible_to_principal` + PG17 Forced RLS `/events/replay`
//!    + live `/events/stream/filtered` + API-token revocation teardown + `Last-Event-ID` / `resync_required`)

mod harness;

use chrono::{DateTime, Duration as ChronoDuration, NaiveTime, Utc};
use cp_core::{
    ApiTokenId, AuthPrincipal, Clock, EgressPurpose, EgressValidator, ErrorCode, EventId,
    NotificationChannelKind, NotificationOutboxStatus, NotificationSeverity, Role, SecretCipher,
    SseEventType, UserId,
};
use cp_db::db::{begin_rls_tx, DbPools};
use cp_db::repos::c08::{C08Repo, NewEgressAllowlistEntry};
use cp_db::repos::d16::{D16Repo, NotificationDigestConfigRecord};
use cp_db::repos::d33::D33Repo;
use cp_domain::orchestration::events::{
    build_live_channel_registry, envelope_visible_to_principal, load_policy_egress_validator_with,
    EventOrchestrationService, PrincipalVisibilityContext, SseEventPublisher,
};
use cp_http::common::axum::{http::StatusCode, Extension};
use cp_http::common::{serve_listener, with_request_id_layer, AppState, AuthAuthenticator};
use cp_http::routes::build_router;
use cp_http::routes::d33::D33HttpDeps;
use cp_providers::aws::credentials::sdk::sha256_token_bytes;
use cp_providers::egress::ipnet::IpNet;
use cp_providers::egress::reqwest;
use cp_providers::messaging::core::{NotificationEventInput, REDACTED_PLACEHOLDER};
use cp_sim::http_mock::HttpFault;
use cp_sim::messaging_mocks::{
    MockBarkServer, MockDiscordServer, MockNotificationWebhookServer, MockSmtpServer,
    MockTelegramServer,
};
use cp_sim::SimClock;
use harness::{
    create_channel_with_sub, make_test_cipher, seed_d33_users, seed_shared_account_and_instances,
    D33SeedUsers, EphemeralPg, TokenMapAuthenticator,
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
    service: Arc<EventOrchestrationService>,
    d16: D16Repo,
    d33: D33Repo,
    cipher: Arc<dyn SecretCipher>,
    pools: DbPools,
    admin_pool: PgPool,
    users: D33SeedUsers,
    clock: Arc<SimClock>,
    alice_api_token_id: ApiTokenId,
}

async fn setup_test_app(pg: &EphemeralPg, initial_time: DateTime<Utc>) -> anyhow::Result<TestApp> {
    let admin_pool = pg.connect_admin_and_migrate().await?;
    let pools_cfg = pg.pools_config()?;
    let pools = DbPools::connect(&pools_cfg).await?;
    let mut users = seed_d33_users(&admin_pool, initial_time).await?;
    let clock = Arc::new(SimClock::new(initial_time));
    let cipher = make_test_cipher();

    // Seed an active API token row for user_a so Forced-RLS API token checks pass & can be revoked
    let alice_api_token_id = ApiTokenId::new_v4();
    let token_hash = sha256_token_bytes(b"tok_alice_secret");
    {
        let mut tx = admin_pool.begin().await?;
        sqlx::query("SET LOCAL ROLE cp_migrator")
            .execute(&mut *tx)
            .await?;
        sqlx::query("SELECT set_config('app.system_scope', 'auth', true)")
            .execute(&mut *tx)
            .await?;
        sqlx::query(
            "INSERT INTO api_tokens (id, user_id, name, token_prefix, token_hash, scopes, rate_limit_rpm, user_token_version, expires_at)
             VALUES ($1, $2, 'alice-sse-tok', 'cp_live_al', $3, ARRAY['*'], 120, 1, $4)",
        )
        .bind(alice_api_token_id.0)
        .bind(users.user_a.user_id.0)
        .bind(&token_hash)
        .bind(initial_time + ChronoDuration::days(30))
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
    }
    users.user_a.api_token_id = Some(alice_api_token_id);

    let d16 = D16Repo::new(pools.app.clone()).with_system_pool(pools.system.clone());
    let d33 = D33Repo::with_pools(pools.app.clone(), pools.system.clone());

    let validator = Arc::new(
        load_policy_egress_validator_with(&d33, |v| {
            v.with_test_loopback_allowed(true)
                .with_test_http_allowed(true)
        })
        .await?,
    );
    let registry = build_live_channel_registry(validator, Arc::clone(&clock) as Arc<dyn Clock>);
    let sse_publisher = Arc::new(SseEventPublisher::new(Arc::clone(&clock) as Arc<dyn Clock>));
    let service = Arc::new(EventOrchestrationService::new(
        d33.clone(),
        Arc::clone(&cipher),
        registry,
        sse_publisher,
        Arc::clone(&clock) as Arc<dyn Clock>,
    ));

    let mut token_map = HashMap::new();
    token_map.insert("tok_admin".to_string(), users.admin.clone());
    token_map.insert("tok_alice".to_string(), users.user_a.clone());
    token_map.insert("tok_bob".to_string(), users.user_b.clone());
    token_map.insert("tok_ro".to_string(), users.readonly_u.clone());

    let authenticator: Arc<dyn AuthAuthenticator> =
        Arc::new(TokenMapAuthenticator { tokens: token_map });
    let state = AppState::default().with_authenticator(authenticator);
    let deps = Arc::new(D33HttpDeps::new(
        Arc::clone(&service),
        Arc::clone(&clock) as Arc<dyn Clock>,
    ));
    let router = with_request_id_layer(build_router(state).layer(Extension(deps)));

    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    tokio::spawn(async move {
        let _ = serve_listener(listener, router).await;
    });

    Ok(TestApp {
        base_url: format!("http://{addr}"),
        client: reqwest::Client::new(),
        service,
        d16,
        d33,
        cipher,
        pools,
        admin_pool,
        users,
        clock,
        alice_api_token_id,
    })
}

async fn teardown_test_app(app: TestApp, pg: EphemeralPg) {
    app.pools.close().await;
    app.admin_pool.close().await;
    pg.cleanup().await;
}

#[tokio::test]
async fn t01_build_router_safety_and_non_overlapping_admin_rbac() -> anyhow::Result<()> {
    // 1. Bare build_router(AppState::default()) must merge cleanly without panic/overlap
    let _bare_router = build_router(AppState::default());

    let pg = EphemeralPg::start().await?;
    let initial = DateTime::parse_from_rfc3339("2026-12-31T10:00:00Z")?.with_timezone(&Utc);
    let app = setup_test_app(&pg, initial).await?;

    // Unauthenticated -> 401
    let unauth = app
        .client
        .get(format!("{}/api/v1/events/replay", app.base_url))
        .send()
        .await?;
    assert_eq!(unauth.status(), StatusCode::UNAUTHORIZED);

    // Member & Readonly -> 403 on super_admin outbox worker endpoints
    for tok in ["tok_alice", "tok_ro"] {
        let st_status = app
            .client
            .get(format!(
                "{}/api/v1/notifications/outbox/status",
                app.base_url
            ))
            .bearer_auth(tok)
            .send()
            .await?;
        assert_eq!(st_status.status(), StatusCode::FORBIDDEN);

        let st_disp = app
            .client
            .post(format!(
                "{}/api/v1/notifications/outbox/dispatch",
                app.base_url
            ))
            .bearer_auth(tok)
            .send()
            .await?;
        assert_eq!(st_disp.status(), StatusCode::FORBIDDEN);
    }

    // SuperAdmin -> 200 on status and dispatch
    let adm_status = app
        .client
        .get(format!(
            "{}/api/v1/notifications/outbox/status",
            app.base_url
        ))
        .bearer_auth("tok_admin")
        .send()
        .await?;
    assert_eq!(adm_status.status(), StatusCode::OK);
    let status_json: Value = adm_status.json().await?;
    assert_eq!(status_json["stats"]["pending"], 0);

    let adm_disp = app
        .client
        .post(format!(
            "{}/api/v1/notifications/outbox/dispatch",
            app.base_url
        ))
        .bearer_auth("tok_admin")
        .json(&json!({"limit": 10}))
        .send()
        .await?;
    assert_eq!(adm_disp.status(), StatusCode::OK);

    teardown_test_app(app, pg).await;
    Ok(())
}

#[tokio::test]
async fn t02_outbox_skip_locked_fanout_all_5_live_adapters_and_db_allowlist() -> anyhow::Result<()>
{
    let pg = EphemeralPg::start().await?;
    let initial = DateTime::parse_from_rfc3339("2026-12-31T10:00:00Z")?.with_timezone(&Utc);
    let app = setup_test_app(&pg, initial).await?;

    // Verify DB egress_allowlist_cidrs integration with C08 PolicyEgressValidator
    let c08 = C08Repo::new(app.pools.app.clone());
    let allow_cidr: IpNet = "10.20.30.0/24".parse()?;
    c08.add_allowlist_entry(
        &app.users.admin,
        &NewEgressAllowlistEntry {
            cidr: allow_cidr,
            purpose: "notification_webhook".to_string(),
            description: "self-hosted webhook relay".to_string(),
        },
        None,
        None,
    )
    .await?;

    let db_validator = load_policy_egress_validator_with(&app.d33, |v| v).await?;
    assert!(db_validator
        .validate_url(
            "https://10.20.30.5/hook",
            EgressPurpose::NotificationWebhook
        )
        .await
        .is_ok());
    assert_eq!(
        db_validator
            .validate_url("https://10.99.0.1/hook", EgressPurpose::NotificationWebhook)
            .await
            .unwrap_err()
            .code,
        ErrorCode::EgressBlocked
    );

    // Start all 5 messaging_mocks
    let tg_mock = MockTelegramServer::start().await;
    let tg_secret = "123456:tg_live_secret_token_abc123";
    tg_mock.set_expected_token(Some(tg_secret.to_string()));
    let bark_mock = MockBarkServer::start().await;
    let discord_mock = MockDiscordServer::start().await;
    let webhook_secret = "whsec_d33_live_secret_987654";
    let webhook_mock = MockNotificationWebhookServer::start(Some(webhook_secret.to_string())).await;
    let smtp_mock = MockSmtpServer::start().await;

    // Create all 5 notification channels for User A
    create_channel_with_sub(
        &app.d16,
        app.cipher.as_ref(),
        &app.users.user_a,
        NotificationChannelKind::Telegram,
        "Live Telegram",
        &json!({
            "bot_token": tg_secret,
            "chat_id": "99001122",
            "message_thread_id": 7,
            "api_base_url": tg_mock.base_url()
        }),
        &["instance.*"],
        NotificationSeverity::Info,
        None,
        false,
    )
    .await?;

    create_channel_with_sub(
        &app.d16,
        app.cipher.as_ref(),
        &app.users.user_a,
        NotificationChannelKind::Bark,
        "Live Bark",
        &json!({
            "server_url": bark_mock.base_url(),
            "device_key": "bark_secret_device_key_xyz",
            "group": "cloudpilot"
        }),
        &["instance.*"],
        NotificationSeverity::Info,
        None,
        false,
    )
    .await?;

    create_channel_with_sub(
        &app.d16,
        app.cipher.as_ref(),
        &app.users.user_a,
        NotificationChannelKind::Email,
        "Live Email",
        &json!({
            "smtp_host": "127.0.0.1",
            "smtp_port": smtp_mock.port(),
            "tls_mode": "none",
            "from": "alerts@cloudpilot.local",
            "to": ["alice@example.com"],
            "username": "smtp_user",
            "password": "smtp_secret_password_999"
        }),
        &["instance.*"],
        NotificationSeverity::Info,
        None,
        false,
    )
    .await?;

    create_channel_with_sub(
        &app.d16,
        app.cipher.as_ref(),
        &app.users.user_a,
        NotificationChannelKind::Discord,
        "Live Discord",
        &json!({
            "webhook_url": format!("{}/api/webhooks/111222/discord_secret_tok_99", discord_mock.base_url()),
            "channel_name": "ops-alerts"
        }),
        &["instance.*"],
        NotificationSeverity::Info,
        None,
        false,
    )
    .await?;

    create_channel_with_sub(
        &app.d16,
        app.cipher.as_ref(),
        &app.users.user_a,
        NotificationChannelKind::CustomWebhook,
        "Live Webhook",
        &json!({
            "url": format!("{}/webhook", webhook_mock.base_url()),
            "signing_secret": webhook_secret
        }),
        &["instance.*"],
        NotificationSeverity::Info,
        None,
        false,
    )
    .await?;

    // Emit event containing secrets -> must redact & fan out to all 5 channels
    let event_uuid = Uuid::new_v4().to_string();
    let event = NotificationEventInput {
        event_id: event_uuid.clone(),
        category: "instance.created".to_string(),
        severity: NotificationSeverity::High,
        title: "Instance Created".to_string(),
        summary: "Provisioned prod-web with https://user:pw_secret@hook.local/p".to_string(),
        tenant_user_id: Some(app.users.user_a.user_id),
        include_system_fault: false,
        resource: None,
        details: json!({
            "aws_access_key_id": "AKIAIOSFODNN7EXAMPLE",
            "aws_secret_access_key": "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
            "password": "instance-root-password"
        }),
        action_url: None,
        max_attempts: 5,
    };

    let route_rep = app.service.emit_notification_event(&event).await?;
    assert_eq!(route_rep.enqueued_immediate, 5);
    assert_eq!(route_rep.deduplicated, 0);

    // Duplicate event_id must deduplicate across all 5 channels
    let dup_rep = app.service.emit_notification_event(&event).await?;
    assert_eq!(dup_rep.deduplicated, 5);
    assert_eq!(dup_rep.enqueued_immediate, 0);

    // Dispatch across all 5 concrete production adapters
    let disp_rep = app.service.dispatch_due_outbox(20).await?;
    assert_eq!(disp_rep.claimed, 5);
    assert_eq!(disp_rep.accepted, 5);
    assert_eq!(disp_rep.failed, 0);
    assert_eq!(disp_rep.suppressed, 0);

    // Verify all 5 mock servers received redacted payload & valid signatures
    assert_eq!(tg_mock.recorded_requests().len(), 1);
    assert_eq!(bark_mock.recorded_requests().len(), 1);
    assert_eq!(discord_mock.recorded_requests().len(), 1);
    let wh_reqs = webhook_mock.recorded_requests();
    assert_eq!(wh_reqs.len(), 1);
    assert_eq!(wh_reqs[0].hmac_verified, Some(true));
    let wh_text = String::from_utf8_lossy(&wh_reqs[0].body_bytes);
    assert!(!wh_text.contains("wJalrXUtnFEMI"));
    assert!(!wh_text.contains("instance-root-password"));
    assert!(!wh_text.contains("pw_secret"));
    assert!(wh_text.contains(REDACTED_PLACEHOLDER));

    let emails = smtp_mock.captured_emails();
    assert_eq!(emails.len(), 1);
    assert!(!emails[0].raw_data.contains("wJalrXUtnFEMI"));
    assert!(!emails[0].raw_data.contains("instance-root-password"));

    // Verify receipts persisted in PG17
    let mut rls_tx = begin_rls_tx(&app.pools.app, &app.users.admin).await?;
    let rows = sqlx::query(
        "SELECT status, provider_receipt_id FROM notification_outbox WHERE tenant_user_id = $1",
    )
    .bind(app.users.user_a.user_id.0)
    .fetch_all(&mut *rls_tx)
    .await?;
    assert_eq!(rows.len(), 5);
    for row in rows {
        let st: String = row.get("status");
        let rid: Option<String> = row.get("provider_receipt_id");
        assert!(st == "accepted" || st == "delivered");
        assert!(rid.is_some());
    }

    // Concurrent SKIP LOCKED safety: enqueue 4 new items and claim with two concurrent workers
    let tg_ch_id = sqlx::query_scalar::<_, Uuid>(
        "SELECT id FROM notification_channels WHERE tenant_user_id = $1 AND channel_type = 'telegram'",
    )
    .bind(app.users.user_a.user_id.0)
    .fetch_one(&mut *rls_tx)
    .await?;
    rls_tx.commit().await?;

    for i in 0..4 {
        app.d33
            .enqueue_outbox_worker(&cp_db::repos::c08::EnqueueOutboxInput {
                tenant_user_id: Some(app.users.user_a.user_id),
                channel_id: cp_core::NotificationChannelId::from(tg_ch_id),
                event_id: Uuid::new_v4(),
                event_type: "instance.created".to_string(),
                severity: NotificationSeverity::Info,
                dedupe_key: Some(format!("skip-locked-test-{i}-{}", Uuid::new_v4())),
                payload_redacted: json!({"title": format!("Concurrent {i}"), "summary": "ok"}),
                max_attempts: 3,
                next_attempt_at: Some(initial),
            })
            .await?;
    }

    let (c1, c2) = tokio::join!(
        app.d33
            .claim_pending_outbox_with_decrypted_channels(2, initial, 60, app.cipher.as_ref()),
        app.d33
            .claim_pending_outbox_with_decrypted_channels(2, initial, 60, app.cipher.as_ref()),
    );
    let c1 = c1?;
    let c2 = c2?;
    assert_eq!(c1.len(), 2);
    assert_eq!(c2.len(), 2);
    let ids1: std::collections::HashSet<Uuid> = c1.iter().map(|x| x.outbox.id.0).collect();
    let ids2: std::collections::HashSet<Uuid> = c2.iter().map(|x| x.outbox.id.0).collect();
    assert!(
        ids1.is_disjoint(&ids2),
        "SKIP LOCKED claimed duplicate rows!"
    );

    teardown_test_app(app, pg).await;
    Ok(())
}

#[tokio::test]
async fn t03_retry_backoff_429_5xx_via_sim_clock_zero_sleeps() -> anyhow::Result<()> {
    let pg = EphemeralPg::start().await?;
    let t0 = DateTime::parse_from_rfc3339("2026-12-31T10:00:00Z")?.with_timezone(&Utc);
    let app = setup_test_app(&pg, t0).await?;

    let tg_mock = MockTelegramServer::start().await;
    let tg_secret = "123456:tg_retry_secret_token_999";
    tg_mock.set_expected_token(Some(tg_secret.to_string()));
    let wh_secret = "whsec_retry_secret_key_999";
    let webhook_mock = MockNotificationWebhookServer::start(Some(wh_secret.to_string())).await;

    let tg_ch = create_channel_with_sub(
        &app.d16,
        app.cipher.as_ref(),
        &app.users.user_a,
        NotificationChannelKind::Telegram,
        "TG Retry",
        &json!({
            "bot_token": tg_secret,
            "chat_id": "555111",
            "api_base_url": tg_mock.base_url()
        }),
        &["job.*"],
        NotificationSeverity::Info,
        None,
        false,
    )
    .await?;

    let wh_ch = create_channel_with_sub(
        &app.d16,
        app.cipher.as_ref(),
        &app.users.user_a,
        NotificationChannelKind::CustomWebhook,
        "WH Retry",
        &json!({
            "url": format!("{}/webhook", webhook_mock.base_url()),
            "signing_secret": wh_secret
        }),
        &["job.*"],
        NotificationSeverity::Info,
        None,
        false,
    )
    .await?;

    // Inject 429 (Retry-After: 45s) on Telegram and 503 on Webhook
    tg_mock.inject_fault(HttpFault::RateLimit429 {
        retry_after_secs: Some(45),
        body: Some(json!({"ok": false, "description": "Too Many Requests", "parameters": {"retry_after": 45}})),
    });
    webhook_mock.inject_fault(HttpFault::ServerError5xx {
        status: 503,
        body: Some(json!({"error": "upstream unavailable"})),
    });

    app.service
        .emit_notification_event(&NotificationEventInput {
            event_id: Uuid::new_v4().to_string(),
            category: "job.failed".to_string(),
            severity: NotificationSeverity::High,
            title: "Job Failed".to_string(),
            summary: "Retry test".to_string(),
            tenant_user_id: Some(app.users.user_a.user_id),
            include_system_fault: false,
            resource: None,
            details: json!({"job_id": "job-1"}),
            action_url: None,
            max_attempts: 3,
        })
        .await?;

    // Attempt 1 at t0 -> both fail transiently and schedule bounded backoff via SimClock
    let r1 = app.service.dispatch_due_outbox(10).await?;
    assert_eq!(r1.claimed, 2);
    assert_eq!(r1.retried, 2);
    assert_eq!(r1.accepted, 0);

    let mut rls_tx = begin_rls_tx(&app.pools.app, &app.users.admin).await?;
    let tg_row_id: Uuid =
        sqlx::query_scalar("SELECT id FROM notification_outbox WHERE channel_id = $1")
            .bind(tg_ch.id.0)
            .fetch_one(&mut *rls_tx)
            .await?;
    let wh_row_id: Uuid =
        sqlx::query_scalar("SELECT id FROM notification_outbox WHERE channel_id = $1")
            .bind(wh_ch.id.0)
            .fetch_one(&mut *rls_tx)
            .await?;
    rls_tx.commit().await?;

    let tg_row = app
        .d33
        .get_outbox_row_worker(tg_row_id.into())
        .await?
        .unwrap();
    let wh_row = app
        .d33
        .get_outbox_row_worker(wh_row_id.into())
        .await?
        .unwrap();
    assert_eq!(tg_row.status, NotificationOutboxStatus::Pending);
    assert_eq!(tg_row.next_attempt_at, t0 + ChronoDuration::seconds(45));
    assert_eq!(wh_row.status, NotificationOutboxStatus::Pending);
    assert_eq!(wh_row.next_attempt_at, t0 + ChronoDuration::seconds(15));

    // Advance SimClock +20s -> only Webhook is due, Telegram waits until +45s
    app.clock.set(t0 + ChronoDuration::seconds(20));
    let r2 = app.service.dispatch_due_outbox(10).await?;
    assert_eq!(r2.claimed, 1);
    assert_eq!(r2.accepted, 1);

    // Advance SimClock +50s -> Telegram retries and succeeds!
    app.clock.set(t0 + ChronoDuration::seconds(50));
    let r3 = app.service.dispatch_due_outbox(10).await?;
    assert_eq!(r3.claimed, 1);
    assert_eq!(r3.accepted, 1);

    let tg_final = app
        .d33
        .get_outbox_row_worker(tg_row_id.into())
        .await?
        .unwrap();
    assert_eq!(tg_final.attempt_count, 2);
    assert!(tg_final.provider_receipt_id.is_some());

    // Non-retryable 400 -> immediately terminal failed
    webhook_mock.inject_fault(HttpFault::CustomResponse {
        status: 400,
        body: "bad payload".to_string(),
    });
    app.service
        .emit_notification_event(&NotificationEventInput {
            event_id: Uuid::new_v4().to_string(),
            category: "job.failed".to_string(),
            severity: NotificationSeverity::Info,
            title: "Non-retryable".to_string(),
            summary: "400 test".to_string(),
            tenant_user_id: Some(app.users.user_a.user_id),
            include_system_fault: false,
            resource: None,
            details: json!({}),
            action_url: None,
            max_attempts: 4,
        })
        .await?;
    // Disable TG channel quickly so only WH receives this event
    let mut rls_tx = begin_rls_tx(&app.pools.app, &app.users.admin).await?;
    sqlx::query("UPDATE notification_channels SET is_enabled = false WHERE id = $1")
        .bind(tg_ch.id.0)
        .execute(&mut *rls_tx)
        .await?;
    rls_tx.commit().await?;
    let r4 = app.service.dispatch_due_outbox(10).await?;
    assert_eq!(r4.failed, 1);

    teardown_test_app(app, pg).await;
    Ok(())
}

#[tokio::test]
async fn t04_quiet_hours_deferral_critical_bypass_and_digest_flush() -> anyhow::Result<()> {
    let pg = EphemeralPg::start().await?;
    // 2026-01-15T18:00:00Z = 2026-01-16T02:00:00+08:00 (inside 23:00..07:00 Asia/Shanghai)
    let t0 = DateTime::parse_from_rfc3339("2026-01-15T18:00:00Z")?.with_timezone(&Utc);
    let app = setup_test_app(&pg, t0).await?;

    let wh_secret = "whsec_qh_secret_123456";
    let wh_qh = MockNotificationWebhookServer::start(Some(wh_secret.to_string())).await;
    let wh_digest = MockNotificationWebhookServer::start(Some(wh_secret.to_string())).await;

    let _qh_ch = create_channel_with_sub(
        &app.d16,
        app.cipher.as_ref(),
        &app.users.user_a,
        NotificationChannelKind::CustomWebhook,
        "QH Webhook",
        &json!({
            "url": format!("{}/webhook", wh_qh.base_url()),
            "signing_secret": wh_secret
        }),
        &["*"],
        NotificationSeverity::Info,
        Some((
            NaiveTime::from_hms_opt(23, 0, 0).unwrap(),
            NaiveTime::from_hms_opt(7, 0, 0).unwrap(),
            "Asia/Shanghai",
            true,
        )),
        false,
    )
    .await?;

    let digest_ch = create_channel_with_sub(
        &app.d16,
        app.cipher.as_ref(),
        &app.users.user_a,
        NotificationChannelKind::CustomWebhook,
        "Digest Webhook",
        &json!({
            "url": format!("{}/webhook", wh_digest.base_url()),
            "signing_secret": wh_secret
        }),
        &["*"],
        NotificationSeverity::Info,
        None,
        true,
    )
    .await?;

    app.d16
        .update_digest_config(
            &app.users.user_a,
            &NotificationDigestConfigRecord {
                enabled: true,
                send_time_local: "09:00".to_string(),
                timezone: "Asia/Shanghai".to_string(),
                channel_ids: vec![digest_ch.id],
            },
            None,
            None,
        )
        .await?;

    // Normal event during quiet hours -> deferred on qh_ch, buffered on digest_ch
    let rep_norm = app
        .service
        .emit_notification_event(&NotificationEventInput {
            event_id: Uuid::new_v4().to_string(),
            category: "instance.created".to_string(),
            severity: NotificationSeverity::Info,
            title: "Normal Event".to_string(),
            summary: "During quiet hours".to_string(),
            tenant_user_id: Some(app.users.user_a.user_id),
            include_system_fault: false,
            resource: None,
            details: json!({}),
            action_url: None,
            max_attempts: 3,
        })
        .await?;
    assert_eq!(rep_norm.deferred_quiet_hours, 1);
    assert_eq!(rep_norm.buffered_digest, 1);
    assert_eq!(rep_norm.enqueued_immediate, 0);

    let d0 = app.service.dispatch_due_outbox(10).await?;
    assert_eq!(d0.claimed, 0);

    // Critical safety event -> bypasses quiet hours and daily digest immediately!
    let rep_crit = app
        .service
        .emit_notification_event(&NotificationEventInput {
            event_id: Uuid::new_v4().to_string(),
            category: "traffic.breaker_auto_destroy".to_string(),
            severity: NotificationSeverity::Critical,
            title: "Critical Breaker".to_string(),
            summary: "Urgent safety bypass".to_string(),
            tenant_user_id: Some(app.users.user_a.user_id),
            include_system_fault: false,
            resource: None,
            details: json!({}),
            action_url: None,
            max_attempts: 3,
        })
        .await?;
    assert_eq!(rep_crit.enqueued_immediate, 2);
    let d1 = app.service.dispatch_due_outbox(10).await?;
    assert_eq!(d1.accepted, 2);
    assert_eq!(wh_qh.recorded_requests().len(), 1);
    assert_eq!(wh_digest.recorded_requests().len(), 1);

    // Advance SimClock past quiet-hours end (2026-01-15T23:01:00Z = 07:01 Asia/Shanghai)
    app.clock
        .set(DateTime::parse_from_rfc3339("2026-01-15T23:01:00Z")?.with_timezone(&Utc));
    let d2 = app.service.dispatch_due_outbox(10).await?;
    assert_eq!(d2.accepted, 1);
    assert_eq!(wh_qh.recorded_requests().len(), 2);

    // Advance SimClock past default 09:00 Asia/Shanghai digest time (2026-01-16T01:05:00Z = 09:05+08:00)
    app.clock
        .set(DateTime::parse_from_rfc3339("2026-01-16T01:05:00Z")?.with_timezone(&Utc));
    let (flushed, d3) = app.service.run_cycle(false, 10).await?;
    assert_eq!(flushed.len(), 1);
    assert_eq!(d3.accepted, 1);
    assert_eq!(wh_digest.recorded_requests().len(), 2);

    teardown_test_app(app, pg).await;
    Ok(())
}

#[tokio::test]
async fn t05_pre_send_revocation_and_ownership_transfer_suppression() -> anyhow::Result<()> {
    let pg = EphemeralPg::start().await?;
    let t0 = DateTime::parse_from_rfc3339("2026-12-31T10:00:00Z")?.with_timezone(&Utc);
    let app = setup_test_app(&pg, t0).await?;

    let wh_secret = "whsec_authz_secret_123456";
    let wh_mock = MockNotificationWebhookServer::start(Some(wh_secret.to_string())).await;

    let (_acc_id, inst_a, _inst_b) = seed_shared_account_and_instances(
        &app.admin_pool,
        app.users.admin.user_id,
        app.users.user_a.user_id,
        app.users.user_b.user_id,
        t0,
    )
    .await?;

    let ch = create_channel_with_sub(
        &app.d16,
        app.cipher.as_ref(),
        &app.users.user_a,
        NotificationChannelKind::CustomWebhook,
        "Authz Check WH",
        &json!({
            "url": format!("{}/webhook", wh_mock.base_url()),
            "signing_secret": wh_secret
        }),
        &["instance.*"],
        NotificationSeverity::Info,
        None,
        false,
    )
    .await?;

    app.service
        .emit_notification_event(&NotificationEventInput {
            event_id: Uuid::new_v4().to_string(),
            category: "instance.state_changed".to_string(),
            severity: NotificationSeverity::Warning,
            title: "Instance Stopped".to_string(),
            summary: "Owned by Alice at enqueue".to_string(),
            tenant_user_id: Some(app.users.user_a.user_id),
            include_system_fault: false,
            resource: Some(json!({ "instance_id": inst_a.0.to_string() })),
            details: json!({}),
            action_url: None,
            max_attempts: 3,
        })
        .await?;

    // Transfer inst_a ownership to User B BEFORE outbox worker dispatches!
    {
        let mut rls_tx = begin_rls_tx(&app.pools.app, &app.users.admin).await?;
        sqlx::query("UPDATE instances SET tenant_user_id = $1 WHERE id = $2")
            .bind(app.users.user_b.user_id.0)
            .bind(inst_a.0)
            .execute(&mut *rls_tx)
            .await?;
        rls_tx.commit().await?;
    }

    let rep = app.service.dispatch_due_outbox(10).await?;
    assert_eq!(rep.claimed, 1);
    assert_eq!(rep.suppressed, 1);
    assert_eq!(rep.accepted, 0);
    assert_eq!(wh_mock.recorded_requests().len(), 0);

    let mut rls_tx = begin_rls_tx(&app.pools.app, &app.users.admin).await?;
    let status: String =
        sqlx::query_scalar("SELECT status FROM notification_outbox WHERE channel_id = $1 LIMIT 1")
            .bind(ch.id.0)
            .fetch_one(&mut *rls_tx)
            .await?;
    rls_tx.commit().await?;
    assert_eq!(status, "suppressed");

    teardown_test_app(app, pg).await;
    Ok(())
}

#[tokio::test]
async fn t06_tenant_filtered_sse_visibility_forced_rls_and_revocation_teardown(
) -> anyhow::Result<()> {
    let pg = EphemeralPg::start().await?;
    let t0 = DateTime::parse_from_rfc3339("2026-12-31T10:00:00Z")?.with_timezone(&Utc);
    let app = setup_test_app(&pg, t0).await?;

    let (shared_acc, inst_a, inst_b) = seed_shared_account_and_instances(
        &app.admin_pool,
        app.users.admin.user_id,
        app.users.user_a.user_id,
        app.users.user_b.user_id,
        t0,
    )
    .await?;

    // Seed jobs for Alice and Bob on the shared cloud account, plus shared account region sync
    let job_a = Uuid::new_v4();
    let job_b = Uuid::new_v4();
    {
        let mut tx = app.admin_pool.begin().await?;
        sqlx::query("SET LOCAL ROLE cp_migrator")
            .execute(&mut *tx)
            .await?;
        sqlx::query(
            "SELECT set_config('app.current_user_id', $1, true),
                    set_config('app.current_role', 'super_admin', true)",
        )
        .bind(app.users.admin.user_id.0.to_string())
        .execute(&mut *tx)
        .await?;
        sqlx::query(
            "INSERT INTO jobs (id, tenant_user_id, actor_user_id, cloud_account_id, instance_id, action_type, trigger_source, status, updated_at)
             VALUES ($1, $2, $2, $3, $4, 'start_instance', 'api', 'succeeded', $5),
                    ($6, $7, $7, $3, $8, 'stop_instance', 'api', 'succeeded', $5)",
        )
        .bind(job_a)
        .bind(app.users.user_a.user_id.0)
        .bind(shared_acc.0)
        .bind(inst_a.0)
        .bind(t0 + ChronoDuration::seconds(1))
        .bind(job_b)
        .bind(app.users.user_b.user_id.0)
        .bind(inst_b.0)
        .execute(&mut *tx)
        .await?;

        sqlx::query(
            "INSERT INTO cloud_region_sync_states (cloud_account_id, region, sync_status, updated_at)
             VALUES ($1, 'us-east-1', 'succeeded', $2)",
        )
        .bind(shared_acc.0)
        .bind(t0 + ChronoDuration::seconds(2))
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
    }

    // Check Forced-RLS HTTP /api/v1/events/replay isolation
    let resp_a = app
        .client
        .get(format!("{}/api/v1/events/replay", app.base_url))
        .bearer_auth("tok_alice")
        .send()
        .await?;
    assert_eq!(resp_a.status(), StatusCode::OK);
    let replay_a: Value = resp_a.json().await?;
    let a_text = replay_a.to_string();
    assert!(a_text.contains(&inst_a.0.to_string()));
    assert!(a_text.contains(&job_a.to_string()));
    assert!(a_text.contains(&shared_acc.0.to_string()));
    assert!(
        !a_text.contains(&inst_b.0.to_string()),
        "User A leaked User B instance!"
    );
    assert!(
        !a_text.contains(&job_b.to_string()),
        "User A leaked User B job!"
    );

    let resp_b = app
        .client
        .get(format!("{}/api/v1/events/replay", app.base_url))
        .bearer_auth("tok_bob")
        .send()
        .await?;
    assert_eq!(resp_b.status(), StatusCode::OK);
    let replay_b: Value = resp_b.json().await?;
    let b_text = replay_b.to_string();
    assert!(b_text.contains(&inst_b.0.to_string()));
    assert!(b_text.contains(&job_b.to_string()));
    assert!(
        !b_text.contains(&inst_a.0.to_string()),
        "User B leaked User A instance!"
    );
    assert!(
        !b_text.contains(&job_a.to_string()),
        "User B leaked User A job!"
    );

    let resp_ro = app
        .client
        .get(format!("{}/api/v1/events/replay", app.base_url))
        .bearer_auth("tok_ro")
        .send()
        .await?;
    assert_eq!(resp_ro.status(), StatusCode::OK);
    let replay_ro: Value = resp_ro.json().await?;
    assert_eq!(replay_ro["events"].as_array().unwrap().len(), 0);

    let resp_admin = app
        .client
        .get(format!("{}/api/v1/events/replay", app.base_url))
        .bearer_auth("tok_admin")
        .send()
        .await?;
    assert_eq!(resp_admin.status(), StatusCode::OK);
    let replay_admin: Value = resp_admin.json().await?;
    let adm_text = replay_admin.to_string();
    assert!(adm_text.contains(&inst_a.0.to_string()));
    assert!(adm_text.contains(&inst_b.0.to_string()));
    assert!(adm_text.contains(&job_a.to_string()));
    assert!(adm_text.contains(&job_b.to_string()));

    // Verify invalid Last-Event-ID & expired replay window trigger resync_required
    let bad_cursor: Value = app
        .client
        .get(format!("{}/api/v1/events/replay", app.base_url))
        .header("Last-Event-ID", "not-a-valid-ulid")
        .bearer_auth("tok_alice")
        .send()
        .await?
        .json()
        .await?;
    assert_eq!(bad_cursor["resync_required"], true);
    assert_eq!(bad_cursor["resync_reason"], "invalid_last_event_id");

    // Live SSE stream via /api/v1/events/stream/filtered + API token revocation teardown
    let mut sse_resp = app
        .client
        .get(format!("{}/api/v1/events/stream/filtered", app.base_url))
        .bearer_auth("tok_alice")
        .send()
        .await?;
    assert_eq!(sse_resp.status(), StatusCode::OK);

    // Read initial ping frame so the SSE stream task is actively pumping
    let mut stream_buf = String::new();
    tokio::time::timeout(std::time::Duration::from_secs(5), async {
        while let Some(bytes) = sse_resp.chunk().await? {
            stream_buf.push_str(&String::from_utf8_lossy(&bytes));
            if stream_buf.contains("event: ping") {
                break;
            }
        }
        Ok::<(), anyhow::Error>(())
    })
    .await??;

    // Publish all typed events for Bob (must NOT appear on Alice's stream) and Alice (MUST appear)
    let pub_hub = app.service.sse_publisher();
    let bob_job = Uuid::new_v4();
    let alice_job = Uuid::new_v4();
    let _ = pub_hub.publish_job_updated(
        Some(app.users.user_b.user_id),
        Some(shared_acc),
        bob_job,
        None,
        "reboot",
        Some(inst_b.0),
        "running",
        1,
        None,
    );
    let _ = pub_hub.publish_countdown_updated(
        app.users.user_b.user_id,
        Some(shared_acc),
        Uuid::new_v4(),
        inst_b.0,
        "countdown_waiting",
        1,
        None,
    );
    let ev_alice_job = pub_hub.publish_job_updated(
        Some(app.users.user_a.user_id),
        Some(shared_acc),
        alice_job,
        None,
        "reboot",
        Some(inst_a.0),
        "succeeded",
        1,
        None,
    );
    let ev_alice_breaker = pub_hub.publish_breaker_updated(
        Some(app.users.user_a.user_id),
        Some(shared_acc),
        Uuid::new_v4(),
        Some(inst_a.0),
        "active",
        "2026-12-01",
    );

    tokio::time::timeout(std::time::Duration::from_secs(5), async {
        while !stream_buf.contains("event: traffic.breaker_updated") {
            let Some(bytes) = sse_resp.chunk().await? else {
                break;
            };
            stream_buf.push_str(&String::from_utf8_lossy(&bytes));
        }
        Ok::<(), anyhow::Error>(())
    })
    .await??;

    assert!(stream_buf.contains("event: ping"));
    assert!(stream_buf.contains(&alice_job.to_string()));
    assert!(stream_buf.contains("event: traffic.breaker_updated"));
    assert!(
        !stream_buf.contains(&bob_job.to_string()),
        "Alice SSE stream leaked Bob's live job event!"
    );

    // Trigger API token revocation teardown for Alice's token -> stream emits session.revoked & closes
    pub_hub.notify_api_token_revoked(
        app.users.user_a.user_id,
        app.alice_api_token_id,
        "api_token_revoked_by_user",
    );

    tokio::time::timeout(std::time::Duration::from_secs(5), async {
        while let Some(bytes) = sse_resp.chunk().await? {
            stream_buf.push_str(&String::from_utf8_lossy(&bytes));
            if stream_buf.contains("event: session.revoked") {
                break;
            }
        }
        Ok::<(), anyhow::Error>(())
    })
    .await??;
    assert!(stream_buf.contains("event: session.revoked"));

    // Catch-up via Last-Event-ID returns strictly newer visible events
    let catchup: Value = app
        .client
        .get(format!("{}/api/v1/events/replay", app.base_url))
        .header("Last-Event-ID", &ev_alice_job.envelope.event_id)
        .bearer_auth("tok_alice")
        .send()
        .await?
        .json()
        .await?;
    let catch_text = catchup.to_string();
    assert!(catch_text.contains(&ev_alice_breaker.envelope.event_id));
    assert!(!catch_text.contains(&ev_alice_job.envelope.event_id));

    // Also verify envelope_visible_to_principal rejects cross-tenant directly
    let ctx_b = PrincipalVisibilityContext::from_principal(app.users.user_b.clone())
        .with_granted_accounts([shared_acc]);
    assert!(!envelope_visible_to_principal(&ev_alice_job, &ctx_b));
    assert!(!envelope_visible_to_principal(&ev_alice_breaker, &ctx_b));
    assert_eq!(
        ev_alice_breaker.envelope.event_type,
        SseEventType::TrafficBreakerUpdated
    );

    // Advance SimClock past 15-min replay window -> resync_required
    app.clock.set(t0 + ChronoDuration::minutes(20));
    let expired_cursor: Value = app
        .client
        .get(format!("{}/api/v1/events/replay", app.base_url))
        .header("Last-Event-ID", &ev_alice_job.envelope.event_id)
        .bearer_auth("tok_alice")
        .send()
        .await?
        .json()
        .await?;
    assert_eq!(expired_cursor["resync_required"], true);
    assert_eq!(
        expired_cursor["resync_reason"],
        "cursor_outside_replay_window"
    );

    // Silence unused helper warning check
    let _eid = EventId::new();
    let _r = Role::SuperAdmin;
    let _u = UserId::new_v4();
    let _p: &AuthPrincipal = &app.users.admin;

    teardown_test_app(app, pg).await;
    Ok(())
}
