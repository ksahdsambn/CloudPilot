use super::harness::loopback_validator;
use chrono::Utc;
use cp_core::{
    ErrorCode, NotificationChannel, NotificationChannelKind, NotificationMessage,
    NotificationSeverity,
};
use cp_providers::messaging::discord::{DiscordChannelConfig, DiscordWebhookChannel};
use cp_sim::http_mock::HttpFault;
use cp_sim::MockDiscordServer;
use serde_json::json;
use std::sync::Arc;
use uuid::Uuid;

fn make_msg(summary: String) -> NotificationMessage {
    NotificationMessage {
        event_id: Uuid::new_v4().to_string(),
        delivery_id: Uuid::new_v4().to_string(),
        dedup_key: format!("disc-{}", Uuid::new_v4()),
        timestamp: Utc::now(),
        category: "instance.created".to_string(),
        severity: NotificationSeverity::Warning,
        title: "Discord E06 Alert".to_string(),
        summary,
        beneficiary_user_id: None,
        resource: None,
        details: json!({}),
        action_url: None,
    }
}

#[tokio::test]
async fn msg_discord() -> anyhow::Result<()> {
    let mock = MockDiscordServer::start().await;
    let webhook_token = "discord_e06_secret_webhook_token";
    let webhook_url = format!("{}/api/webhooks/1001/{webhook_token}", mock.base_url());
    let cfg = DiscordChannelConfig::new(&webhook_url);
    let channel = DiscordWebhookChannel::with_validator(cfg, Arc::new(loopback_validator()))?;
    assert_eq!(channel.kind(), NotificationChannelKind::Discord);

    // 1. Normal message succeeds
    let r1 = channel
        .send(&make_msg("Normal status update".to_string()))
        .await?;
    assert!(r1.accepted);

    // 2. Oversized (>2000 chars) message is safely truncated/chunked and accepted without failing
    let huge = "X".repeat(3500);
    let r2 = channel.send(&make_msg(huge)).await?;
    assert!(r2.accepted);

    // 3. 429 with Retry-After is classified as retryable rate limit with retry_after_secs, then succeeds on retry
    mock.inject_fault(HttpFault::RateLimit429 {
        retry_after_secs: Some(3),
        body: None,
    });
    let rl_err = channel
        .send(&make_msg("Rate limited once".to_string()))
        .await
        .expect_err("429 expected");
    assert_eq!(rl_err.code, ErrorCode::ProviderThrottled);
    assert!(rl_err.retryable);
    assert!(!rl_err.message.contains(webhook_token));

    let r3 = channel
        .send(&make_msg("Retry succeeded".to_string()))
        .await?;
    assert!(r3.accepted);

    Ok(())
}
