use super::harness::{
    loopback_validator, make_principal, make_test_cipher, seed_e06_fixture, EphemeralPg,
};
use chrono::Utc;
use cp_core::{AuthIdentityType, Clock, NotificationChannelKind, NotificationSeverity, Role};
use cp_db::db::DbPools;
use cp_db::repos::d16::{
    CreateChannelDbInput, CreateOrUpdateRuleDbInput, D16Repo, NotificationScope,
};
use cp_db::repos::d33::D33Repo;
use cp_domain::orchestration::events::{
    build_live_channel_registry, EventOrchestrationService, SseEventPublisher,
};
use cp_providers::messaging::core::{validate_and_split_channel_config, NotificationEventInput};
use cp_sim::{MockNotificationWebhookServer, SimClock};
use serde_json::{json, Value};
use sqlx::Row;
use std::collections::BTreeSet;
use std::sync::Arc;
use uuid::Uuid;

#[tokio::test]
async fn msg_all_event_types() -> anyhow::Result<()> {
    let pg = EphemeralPg::start().await?;
    let admin_pool = pg.connect_admin_and_migrate().await?;
    let seed = seed_e06_fixture(&admin_pool).await?;
    let pools = DbPools::connect_and_verify(&pg.pools_config()?).await?;

    let now = Utc::now();
    let clock = Arc::new(SimClock::new(now));
    let cipher = make_test_cipher();
    let d16 = D16Repo::new(pools.app.clone()).with_system_pool(pools.system.clone());
    let d33 = D33Repo::with_pools(pools.app.clone(), pools.system.clone());

    let wh_secret = "whsec_e06_all_12_events";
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
                name: "All 12 Events WH".to_string(),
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
            categories: vec!["*".to_string()],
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

    // Full 12 event categories required by MSG-01-007
    let twelve_events = [
        (
            "instance.created",
            NotificationSeverity::Info,
            "Instance Created",
        ),
        (
            "instance.destroyed",
            NotificationSeverity::Warning,
            "Instance Destroyed",
        ),
        (
            "traffic.threshold",
            NotificationSeverity::High,
            "Traffic Threshold",
        ),
        (
            "instance.state_changed",
            NotificationSeverity::Info,
            "Start/Stop State Changed",
        ),
        (
            "instance.ip_rotated",
            NotificationSeverity::Info,
            "IP Rotated",
        ),
        ("dns.sync", NotificationSeverity::Warning, "DNS Sync"),
        (
            "instance.expiring",
            NotificationSeverity::Warning,
            "Instance Expiring",
        ),
        ("cost.alert", NotificationSeverity::High, "Cost Alert"),
        (
            "permission.invalid",
            NotificationSeverity::Critical,
            "Permission Invalid",
        ),
        (
            "account.sync_error",
            NotificationSeverity::High,
            "Account Sync Error",
        ),
        ("job.failed", NotificationSeverity::High, "Job Failed"),
        (
            "backup.failed",
            NotificationSeverity::Critical,
            "Backup Failed",
        ),
    ];
    assert_eq!(twelve_events.len(), 12);

    let mut expected_resource_ids = Vec::new();
    for (category, severity, title) in twelve_events {
        let rid = Uuid::new_v4();
        expected_resource_ids.push(rid.to_string());
        let outcome = service
            .emit_notification_event(&NotificationEventInput {
                event_id: Uuid::new_v4().to_string(),
                category: category.to_string(),
                severity,
                title: title.to_string(),
                summary: format!("Event {category} with user=https://u:pw_hidden@example.test"),
                tenant_user_id: Some(seed.alice_id),
                include_system_fault: false,
                resource: Some(json!({ "instance_id": rid.to_string() })),
                details: json!({ "api_token": "secret-val-redacted" }),
                action_url: None,
                max_attempts: 3,
            })
            .await?;
        assert_eq!(
            outcome.enqueued_immediate, 1,
            "category {category} must enqueue immediately"
        );
    }

    let rows = sqlx::query(
        "SELECT event_type, severity, payload_redacted
         FROM notification_outbox
         WHERE channel_id = $1",
    )
    .bind(ch.id.0)
    .fetch_all(&admin_pool)
    .await?;
    assert_eq!(rows.len(), 12);

    let mut seen_types = BTreeSet::new();
    for row in &rows {
        let et: String = row.get("event_type");
        let sev: String = row.get("severity");
        let payload: Value = row.get("payload_redacted");
        let p_str = payload.to_string();
        assert!(!p_str.contains("pw_hidden"), "secret leaked in {p_str}");
        assert!(
            !p_str.contains("secret-val-redacted"),
            "secret leaked in {p_str}"
        );
        assert!(payload["resource"]["instance_id"].as_str().is_some());
        assert!(!sev.is_empty());
        seen_types.insert(et);
    }
    for (cat, _, _) in twelve_events {
        assert!(seen_types.contains(cat), "missing outbox event_type {cat}");
    }

    let rep = service.dispatch_due_outbox(20).await?;
    assert_eq!(rep.claimed, 12);
    assert_eq!(rep.accepted, 12);
    assert_eq!(wh_mock.recorded_requests().len(), 12);

    pools.close().await;
    admin_pool.close().await;
    pg.cleanup().await;
    Ok(())
}
