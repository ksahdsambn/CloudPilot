use super::harness::{
    loopback_validator, make_principal, make_test_cipher, seed_e06_fixture, EphemeralPg,
};
use chrono::Utc;
use cp_core::{AuthIdentityType, Clock, NotificationChannelKind, NotificationSeverity, Role};
use cp_db::db::{begin_rls_tx, DbPools};
use cp_db::repos::d16::{
    CreateChannelDbInput, CreateOrUpdateRuleDbInput, D16Repo, NotificationScope,
};
use cp_db::repos::d33::D33Repo;
use cp_domain::orchestration::events::{
    build_live_channel_registry, EventOrchestrationService, SseEventPublisher,
};
use cp_providers::messaging::core::{validate_and_split_channel_config, NotificationEventInput};
use cp_sim::{MockNotificationWebhookServer, SimClock};
use serde_json::json;
use sqlx::Row;
use std::sync::Arc;
use uuid::Uuid;

#[tokio::test]
async fn msg_outbox_dedup_rbac() -> anyhow::Result<()> {
    let pg = EphemeralPg::start().await?;
    let admin_pool = pg.connect_admin_and_migrate().await?;
    let seed = seed_e06_fixture(&admin_pool).await?;
    let pools = DbPools::connect_and_verify(&pg.pools_config()?).await?;

    let now = Utc::now();
    let clock = Arc::new(SimClock::new(now));
    let cipher = make_test_cipher();
    let d16 = D16Repo::new(pools.app.clone()).with_system_pool(pools.system.clone());
    let d33 = D33Repo::with_pools(pools.app.clone(), pools.system.clone());

    let wh_secret = "whsec_e06_dedup_rbac_123";
    let wh_mock = MockNotificationWebhookServer::start(Some(wh_secret.to_string())).await;

    let validator = Arc::new(loopback_validator());
    let registry = build_live_channel_registry(validator, Arc::clone(&clock) as Arc<dyn Clock>);
    let sse_pub = Arc::new(SseEventPublisher::new(Arc::clone(&clock) as Arc<dyn Clock>));
    let service = EventOrchestrationService::new(
        d33,
        Arc::clone(&cipher),
        registry,
        sse_pub,
        Arc::clone(&clock) as Arc<dyn Clock>,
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

    let (safe_cfg, secrets_val) = validate_and_split_channel_config(
        NotificationChannelKind::CustomWebhook,
        &json!({
            "url": format!("{}/webhook", wh_mock.base_url()),
            "signing_secret": wh_secret
        }),
    )?;
    let ch = d16
        .create_channel(
            &alice_p,
            &CreateChannelDbInput {
                scope: NotificationScope::User,
                channel_type: NotificationChannelKind::CustomWebhook,
                name: "Dedup RBAC WH".to_string(),
                safe_config_json: safe_cfg,
                secrets_plaintext: serde_json::to_vec(&secrets_val)?,
                is_enabled: true,
                quiet_hours_start: None,
                quiet_hours_end: None,
                quiet_iana_timezone: "UTC".to_string(),
                allow_urgent_override: true,
                daily_digest_enabled: false,
            },
            cipher.as_ref(),
            None,
            None,
        )
        .await?;
    d16.create_rule(
        &alice_p,
        &CreateOrUpdateRuleDbInput {
            channel_id: ch.id,
            categories: vec!["instance.*".to_string()],
            min_severity: NotificationSeverity::Info,
            quiet_hours_start: None,
            quiet_hours_end: None,
            timezone: Some("UTC".to_string()),
            urgent_bypass_quiet_hours: true,
            enabled: true,
        },
        None,
        None,
    )
    .await?;

    // 1. Concurrent/duplicate delivery of the exact same (event_id, channel) -> deduplicated to 1 row & 1 send
    let dup_ev_id = Uuid::new_v4().to_string();
    let input_dup = NotificationEventInput {
        event_id: dup_ev_id.clone(),
        category: "instance.created".to_string(),
        severity: NotificationSeverity::Info,
        title: "Instance Created".to_string(),
        summary: "Dedup test".to_string(),
        tenant_user_id: Some(seed.alice_id),
        include_system_fault: false,
        resource: Some(json!({ "instance_id": seed.alice_instance_id.0.to_string() })),
        details: json!({}),
        action_url: None,
        max_attempts: 3,
    };
    let (res1, res2) = tokio::join!(
        service.emit_notification_event(&input_dup),
        service.emit_notification_event(&input_dup),
    );
    let r1 = res1?;
    let r2 = res2?;
    assert_eq!(r1.enqueued_immediate + r2.enqueued_immediate, 1);
    assert_eq!(r1.deduplicated + r2.deduplicated, 1);

    let dispatch1 = service.dispatch_due_outbox(10).await?;
    assert_eq!(dispatch1.claimed, 1);
    assert_eq!(dispatch1.accepted, 1);
    assert_eq!(wh_mock.recorded_requests().len(), 1);

    let row1 = sqlx::query(
        "SELECT status, sent_at, provider_receipt_id
         FROM notification_outbox
         WHERE channel_id = $1 AND event_id = $2::uuid",
    )
    .bind(ch.id.0)
    .bind(&dup_ev_id)
    .fetch_one(&admin_pool)
    .await?;
    assert_eq!(row1.get::<String, _>("status"), "accepted");
    assert!(row1
        .get::<Option<chrono::DateTime<Utc>>, _>("sent_at")
        .is_some());
    assert!(row1
        .get::<Option<String>, _>("provider_receipt_id")
        .is_some());

    // 2. Pre-send RBAC recheck: emit event for Alice's instance, then transfer ownership to Bob BEFORE dispatch
    let rbac_ev_id = Uuid::new_v4().to_string();
    service
        .emit_notification_event(&NotificationEventInput {
            event_id: rbac_ev_id.clone(),
            category: "instance.state_changed".to_string(),
            severity: NotificationSeverity::Warning,
            title: "Sensitive Instance Detail".to_string(),
            summary: "Should be suppressed after ownership transfer".to_string(),
            tenant_user_id: Some(seed.alice_id),
            include_system_fault: false,
            resource: Some(json!({ "instance_id": seed.alice_instance_id.0.to_string() })),
            details: json!({}),
            action_url: None,
            max_attempts: 3,
        })
        .await?;

    sqlx::query(
        "INSERT INTO user_account_grants (tenant_user_id, cloud_account_id, allowed_actions, status, granted_by_user_id)
         VALUES ($1, $2, ARRAY['create','start','stop','reboot','delete'], 'active', $3)
         ON CONFLICT (tenant_user_id, cloud_account_id) DO UPDATE SET status = 'active'",
    )
    .bind(seed.bob_id.0)
    .bind(seed.acc_1_id.0)
    .bind(seed.admin_id.0)
    .execute(&admin_pool)
    .await?;
    {
        let mut tx = begin_rls_tx(&pools.app, &admin_p).await?;
        sqlx::query("UPDATE instances SET tenant_user_id = $1 WHERE id = $2")
            .bind(seed.bob_id.0)
            .bind(seed.alice_instance_id.0)
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
    }

    let dispatch2 = service.dispatch_due_outbox(10).await?;
    assert_eq!(dispatch2.claimed, 1);
    assert_eq!(dispatch2.suppressed, 1);
    assert_eq!(dispatch2.accepted, 0);
    // Still only 1 webhook request total (suppressed event never left the outbox)
    assert_eq!(wh_mock.recorded_requests().len(), 1);

    let suppressed_status: String = sqlx::query_scalar(
        "SELECT status FROM notification_outbox WHERE channel_id = $1 AND event_id = $2::uuid",
    )
    .bind(ch.id.0)
    .bind(&rbac_ev_id)
    .fetch_one(&admin_pool)
    .await?;
    assert_eq!(suppressed_status, "suppressed");

    pools.close().await;
    admin_pool.close().await;
    pg.cleanup().await;
    Ok(())
}
