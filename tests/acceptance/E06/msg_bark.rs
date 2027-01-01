use super::harness::loopback_validator;
use chrono::Utc;
use cp_core::{
    EgressPurpose, EgressValidator, ErrorCode, NotificationChannel, NotificationChannelKind,
    NotificationMessage, NotificationSeverity,
};
use cp_providers::egress::ipnet::IpNet;
use cp_providers::egress::{EgressAllowlistEntry, EgressAllowlistPurpose, PolicyEgressValidator};
use cp_providers::messaging::bark::{BarkChannel, BarkChannelConfig};
use cp_sim::http_mock::HttpFault;
use cp_sim::MockBarkServer;
use serde_json::json;
use std::sync::Arc;
use uuid::Uuid;

fn sample_bark_msg() -> NotificationMessage {
    NotificationMessage {
        event_id: Uuid::new_v4().to_string(),
        delivery_id: Uuid::new_v4().to_string(),
        dedup_key: "bark-e06-1".to_string(),
        timestamp: Utc::now(),
        category: "cost.alert".to_string(),
        severity: NotificationSeverity::High,
        title: "Bark E06 Alert".to_string(),
        summary: "Budget threshold 80% reached".to_string(),
        beneficiary_user_id: None,
        resource: None,
        details: json!({}),
        action_url: None,
    }
}

#[tokio::test]
async fn msg_bark() -> anyhow::Result<()> {
    // 1. Official https://api.day.app URL configuration accepted & validates device key/group
    let official_cfg = BarkChannelConfig::new("official_device_key_e06");
    assert_eq!(official_cfg.server_url, "https://api.day.app");

    // 2. Self-hosted Bark mock server: device_key + group accurately passed
    let mock = MockBarkServer::start().await;
    let secret_key = "bark_e06_device_secret_key";
    let mut cfg = BarkChannelConfig::with_server_url(mock.base_url(), secret_key);
    cfg.group = Some("CloudPilotOps".to_string());

    let channel = BarkChannel::new(cfg, Arc::new(loopback_validator()))?;
    assert_eq!(channel.kind(), NotificationChannelKind::Bark);

    let ping = channel.test_connection().await?;
    assert!(ping.accepted);
    let receipt = channel.send(&sample_bark_msg()).await?;
    assert!(receipt.accepted);

    let reqs = mock.recorded_requests();
    let push_req = reqs
        .iter()
        .find(|r| r.path == "/push")
        .expect("/push request");
    let body = push_req.body_json.as_ref().expect("JSON body");
    assert_eq!(body["device_key"], json!(secret_key));
    assert_eq!(body["group"], json!("CloudPilotOps"));

    // 3. Invalid device key / 400 error classified accurately without leaking device_key
    mock.inject_fault(HttpFault::CustomResponse {
        status: 400,
        body: json!({"code": 400, "message": "failed to get device token"}).to_string(),
    });
    let bad_err = channel
        .send(&sample_bark_msg())
        .await
        .expect_err("400 invalid device key must fail");
    assert!(!bad_err.retryable);
    assert!(!bad_err.message.contains(secret_key));

    // 4. Private/self-hosted Bark IP blocked when allowlist is OFF, allowed when admin allowlists it
    let private_bark_url = "https://10.20.0.5:8443";
    let blocked_validator = PolicyEgressValidator::new();
    let blocked_cfg = BarkChannelConfig::with_server_url(private_bark_url, secret_key);
    let blocked_ch = BarkChannel::new(blocked_cfg.clone(), Arc::new(blocked_validator))?;
    let ssrf_err = blocked_ch
        .send(&sample_bark_msg())
        .await
        .expect_err("unallowlisted RFC1918 Bark URL must be blocked");
    assert_eq!(ssrf_err.code, ErrorCode::EgressBlocked);

    let allowlisted_validator =
        PolicyEgressValidator::new().with_allowlist(vec![EgressAllowlistEntry {
            cidr: "10.20.0.5/32".parse::<IpNet>()?,
            purpose: EgressAllowlistPurpose::NotificationBark,
            description: "self-hosted Bark".to_string(),
        }]);
    assert!(allowlisted_validator
        .validate_url(private_bark_url, EgressPurpose::NotificationBark)
        .await
        .is_ok());

    Ok(())
}
