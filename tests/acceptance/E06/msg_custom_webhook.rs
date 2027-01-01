use super::harness::loopback_validator;
use chrono::{DateTime, Duration as ChronoDuration, Utc};
use cp_core::{
    Clock, ErrorCode, NotificationChannel, NotificationChannelKind, NotificationMessage,
    NotificationSeverity,
};
use cp_providers::egress::{
    verify_webhook_signature, DEFAULT_REPLAY_WINDOW_SECS, HEADER_CLOUDPILOT_EVENT_ID,
    HEADER_CLOUDPILOT_SCHEMA_VERSION, HEADER_CLOUDPILOT_SIGNATURE, HEADER_CLOUDPILOT_TIMESTAMP,
    WEBHOOK_SCHEMA_VERSION,
};
use cp_providers::messaging::webhook::{GenericWebhookChannel, GenericWebhookConfig};
use cp_sim::http_mock::HttpFault;
use cp_sim::messaging_mocks::NotificationWebhookPayload;
use cp_sim::MockNotificationWebhookServer;
use serde_json::json;
use std::sync::Arc;
use uuid::Uuid;

#[derive(Clone)]
struct FixedClock(DateTime<Utc>);
impl Clock for FixedClock {
    fn now_utc(&self) -> DateTime<Utc> {
        self.0
    }
}

#[tokio::test]
async fn msg_custom_webhook() -> anyhow::Result<()> {
    let secret = "whsec_e06_custom_msg_secret";
    let mock = MockNotificationWebhookServer::start(Some(secret.to_string())).await;
    let url = format!("{}/webhook", mock.base_url());
    let now = Utc::now();
    let clock = Arc::new(FixedClock(now));

    let channel = GenericWebhookChannel::with_clock(
        GenericWebhookConfig::new(&url).with_signing_secret(secret),
        Arc::new(loopback_validator()),
        clock,
    )?;
    assert_eq!(channel.kind(), NotificationChannelKind::CustomWebhook);

    let event_id = Uuid::new_v4().to_string();
    let msg = NotificationMessage {
        event_id: event_id.clone(),
        delivery_id: Uuid::new_v4().to_string(),
        dedup_key: format!("evt:{event_id}"),
        timestamp: now,
        category: "instance.created".to_string(),
        severity: NotificationSeverity::Info,
        title: "Custom Webhook E06".to_string(),
        summary: "Versioned JSON payload test".to_string(),
        beneficiary_user_id: None,
        resource: Some(json!({ "instance_id": Uuid::new_v4() })),
        details: json!({}),
        action_url: None,
    };

    // 1. Trigger event -> verify versioned JSON, timestamp, event_id, HMAC signature
    let rcpt = channel.send(&msg).await?;
    assert!(rcpt.accepted);

    let reqs1 = mock.recorded_requests();
    assert_eq!(reqs1.len(), 1);
    let r = &reqs1[0];
    assert_eq!(r.hmac_verified, Some(true));
    let ts_hdr = r.headers.get(HEADER_CLOUDPILOT_TIMESTAMP).unwrap();
    let sig_hdr = r.headers.get(HEADER_CLOUDPILOT_SIGNATURE).unwrap();
    assert_eq!(
        r.headers
            .get(HEADER_CLOUDPILOT_EVENT_ID)
            .map(String::as_str),
        Some(event_id.as_str())
    );
    assert_eq!(
        r.headers
            .get(HEADER_CLOUDPILOT_SCHEMA_VERSION)
            .map(String::as_str),
        Some(WEBHOOK_SCHEMA_VERSION)
    );
    verify_webhook_signature(
        secret,
        ts_hdr,
        sig_hdr,
        &r.body_bytes,
        now + ChronoDuration::seconds(5),
        DEFAULT_REPLAY_WINDOW_SECS,
    )?;
    let parsed: NotificationWebhookPayload = serde_json::from_slice(&r.body_bytes)?;
    assert_eq!(parsed.schema_version, "1.0");
    assert_eq!(parsed.event_id, event_id);

    // 2. Inject 503 -> retryable error, then resend preserves identical event_id for receiver dedup
    mock.inject_fault(HttpFault::ServerError5xx {
        status: 503,
        body: None,
    });
    let err_503 = channel.send(&msg).await.expect_err("503 expected");
    assert!(err_503.retryable);

    let rcpt_retry = channel.send(&msg).await?;
    assert!(rcpt_retry.accepted);
    let reqs2 = mock.recorded_requests();
    let last_payload: NotificationWebhookPayload =
        serde_json::from_slice(&reqs2.last().unwrap().body_bytes)?;
    assert_eq!(last_payload.event_id, event_id);

    // 3. Plaintext public http:// webhook URL is rejected by egress validator
    let public_http_ch = GenericWebhookChannel::new(
        GenericWebhookConfig::new("http://webhook.example.com/hook").with_signing_secret(secret),
        Arc::new(cp_providers::egress::PolicyEgressValidator::new()),
    )?;
    let http_err = public_http_ch
        .send(&msg)
        .await
        .expect_err("plaintext public http:// webhook must be blocked");
    assert_eq!(http_err.code, ErrorCode::EgressBlocked);

    Ok(())
}
