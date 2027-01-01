use super::harness::loopback_validator;
use chrono::Utc;
use cp_core::{
    ErrorCode, NotificationChannel, NotificationChannelKind, NotificationMessage,
    NotificationSeverity,
};
use cp_providers::messaging::telegram::{TelegramAdapter, TelegramConfig, TelegramParseMode};
use cp_sim::http_mock::HttpFault;
use cp_sim::MockTelegramServer;
use serde_json::json;
use uuid::Uuid;

fn sample_msg(event_id: &str) -> NotificationMessage {
    NotificationMessage {
        event_id: event_id.to_string(),
        delivery_id: Uuid::new_v4().to_string(),
        dedup_key: format!("tg-{event_id}"),
        timestamp: Utc::now(),
        category: "instance.created".to_string(),
        severity: NotificationSeverity::Warning,
        title: "Telegram E06 Alert".to_string(),
        summary: "Node online".to_string(),
        beneficiary_user_id: None,
        resource: Some(json!({ "instance_id": Uuid::new_v4() })),
        details: json!({ "region": "us-east-1" }),
        action_url: None,
    }
}

#[tokio::test]
async fn msg_telegram() -> anyhow::Result<()> {
    let tg = MockTelegramServer::start().await;
    let bot_token = "99112233:E06SecretTelegramBotToken";
    tg.set_expected_token(Some(bot_token.to_string()));

    // 1. Without topic (`message_thread_id = None`)
    let cfg_no_topic = TelegramConfig::new(bot_token, "-1001122334455")
        .with_base_url(Some(tg.base_url().to_string()))
        .with_parse_mode(TelegramParseMode::MarkdownV2);
    let adapter_no_topic =
        TelegramAdapter::with_egress_validator(cfg_no_topic, loopback_validator())?;
    assert_eq!(adapter_no_topic.kind(), NotificationChannelKind::Telegram);
    let r1 = adapter_no_topic.send(&sample_msg("ev-tg-1")).await?;
    assert!(r1.accepted);

    // 2. With topic (`message_thread_id = Some(42)`) + test_connection
    let cfg_topic = TelegramConfig::new(bot_token, "-1001122334455")
        .with_message_thread_id(Some(42))
        .with_base_url(Some(tg.base_url().to_string()))
        .with_parse_mode(TelegramParseMode::MarkdownV2);
    let adapter_topic = TelegramAdapter::with_egress_validator(cfg_topic, loopback_validator())?;
    let conn = adapter_topic.test_connection().await?;
    assert!(conn.accepted);
    let r2 = adapter_topic.send(&sample_msg("ev-tg-2")).await?;
    assert!(r2.accepted);

    let reqs = tg.recorded_requests();
    let send_bodies: Vec<_> = reqs
        .iter()
        .filter(|r| r.path.ends_with("/sendMessage"))
        .filter_map(|r| r.body_json.as_ref())
        .collect();
    assert_eq!(send_bodies.len(), 2);
    assert!(send_bodies[0].get("message_thread_id").is_none());
    assert_eq!(send_bodies[1]["message_thread_id"], json!(42));

    // 3. Invalid token / ok=false 401 -> permanent error classification & zero token leak
    let bad_token = "888888:WrongSecretBotTokenLeakCheck";
    let bad_cfg = TelegramConfig::new(bad_token, "-1001122334455")
        .with_base_url(Some(tg.base_url().to_string()));
    let bad_adapter = TelegramAdapter::with_egress_validator(bad_cfg, loopback_validator())?;
    let err_401 = bad_adapter
        .send(&sample_msg("ev-tg-401"))
        .await
        .expect_err("invalid bot token must fail");
    assert!(!err_401.retryable);
    assert!(matches!(
        err_401.code,
        ErrorCode::Unauthorized | ErrorCode::ProviderAccessDenied
    ));
    assert!(!err_401.message.contains(bad_token));
    assert!(!format!("{:?}", bad_adapter).contains(bad_token));

    // 4. Telegram 200 with ok=false fault classification
    tg.inject_fault(HttpFault::CustomResponse {
        status: 400,
        body: json!({"ok": false, "error_code": 400, "description": "Bad Request: chat not found"})
            .to_string(),
    });
    let err_chat = adapter_topic
        .send(&sample_msg("ev-tg-bad-chat"))
        .await
        .expect_err("ok=false must fail");
    assert!(!err_chat.retryable);
    assert!(!err_chat.message.contains(bot_token));

    Ok(())
}
