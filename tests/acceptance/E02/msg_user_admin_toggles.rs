use crate::harness::E02Env;
use cp_core::{NotificationSeverity, ResourceGenerationRef, ResourceKind};
use cp_providers::messaging::core::NotificationEventInput;
use cp_sim::messaging_mocks::MockNotificationWebhookServer;
use cp_sim::reqwest::Method;
use serde_json::json;
use uuid::Uuid;

#[tokio::test]
async fn msg_user_admin_toggles() -> anyhow::Result<()> {
    let env = E02Env::start().await?;
    let wh_a = MockNotificationWebhookServer::start(Some("sec-a-123".to_string())).await;
    let wh_b = MockNotificationWebhookServer::start(Some("sec-b-123".to_string())).await;
    let wh_admin = MockNotificationWebhookServer::start(Some("sec-admin-123".to_string())).await;

    // 1. User A, User B configure personal channels; non-admin creating system_fault recipient is rejected.
    let unauth_body = json!({
        "name": "a-forged-sys",
        "kind": "custom_webhook",
        "enabled": true,
        "is_system_fault_recipient": true,
        "config": { "url": format!("{}/webhook", wh_a.base_url()), "signing_secret": "sec-a-123" }
    });
    let unauth_conf = env
        .issue_confirm(
            &env.user_a_token,
            "notification_channel.create",
            vec![],
            &cp_core::vectors::canonical_params_digest(&unauth_body)?,
        )
        .await?;
    let unauth_sys = env
        .send_cookie(
            Method::POST,
            "/api/v1/notifications/channels",
            &env.user_a_cookie,
            &[
                ("Idempotency-Key", "e02-msg-unauth-sys"),
                ("X-Confirmation-Token", &unauth_conf),
            ],
            Some(&unauth_body),
        )
        .await?;
    assert_eq!(unauth_sys.status, 403, "{}", unauth_sys.body);
    assert!(
        unauth_sys.body.contains("super_admin") || !unauth_sys.body.contains("CONFIRMATION"),
        "expected role rejection rather than confirmation failure: {}",
        unauth_sys.body
    );

    let ch_a_body = json!({
        "name": "user-a-wh",
        "kind": "custom_webhook",
        "enabled": true,
        "is_system_fault_recipient": false,
        "config": { "url": format!("{}/webhook", wh_a.base_url()), "signing_secret": "sec-a-123" }
    });
    let ch_a_conf = env
        .issue_confirm(
            &env.user_a_token,
            "notification_channel.create",
            vec![],
            &cp_core::vectors::canonical_params_digest(&ch_a_body)?,
        )
        .await?;
    let ch_a = env
        .send_cookie(
            Method::POST,
            "/api/v1/notifications/channels",
            &env.user_a_cookie,
            &[
                ("Idempotency-Key", "e02-msg-ch-a"),
                ("X-Confirmation-Token", &ch_a_conf),
            ],
            Some(&ch_a_body),
        )
        .await?;
    assert_eq!(ch_a.status, 201, "{}", ch_a.body);
    let ch_a_id = ch_a.json()?["id"].as_str().unwrap().to_string();

    let rule_a = env
        .send_bearer(
            Method::POST,
            "/api/v1/notifications/rules",
            &env.user_a_token,
            &[("Idempotency-Key", "e02-msg-rule-a")],
            Some(&json!({
                "channel_id": ch_a_id,
                "categories": ["ip.rotation_succeeded", "instance.*"],
                "min_severity": "info",
                "enabled": true
            })),
        )
        .await?;
    assert_eq!(rule_a.status, 201, "{}", rule_a.body);

    let ch_b_body = json!({
        "name": "user-b-wh",
        "kind": "custom_webhook",
        "enabled": true,
        "is_system_fault_recipient": false,
        "config": { "url": format!("{}/webhook", wh_b.base_url()), "signing_secret": "sec-b-123" }
    });
    let ch_b_conf = env
        .issue_confirm(
            &env.user_b_token,
            "notification_channel.create",
            vec![],
            &cp_core::vectors::canonical_params_digest(&ch_b_body)?,
        )
        .await?;
    let ch_b = env
        .send_cookie(
            Method::POST,
            "/api/v1/notifications/channels",
            &env.user_b_cookie,
            &[
                ("Idempotency-Key", "e02-msg-ch-b"),
                ("X-Confirmation-Token", &ch_b_conf),
            ],
            Some(&ch_b_body),
        )
        .await?;
    assert_eq!(ch_b.status, 201, "{}", ch_b.body);
    let ch_b_id = ch_b.json()?["id"].as_str().unwrap().to_string();

    let rule_b = env
        .send_bearer(
            Method::POST,
            "/api/v1/notifications/rules",
            &env.user_b_token,
            &[("Idempotency-Key", "e02-msg-rule-b")],
            Some(&json!({
                "channel_id": ch_b_id,
                "categories": ["*"],
                "min_severity": "info",
                "enabled": true
            })),
        )
        .await?;
    assert_eq!(rule_b.status, 201, "{}", rule_b.body);

    // Admin configures system_fault recipient channel.
    let ch_admin_body = json!({
        "name": "admin-sys-fault-wh",
        "kind": "custom_webhook",
        "enabled": true,
        "is_system_fault_recipient": true,
        "config": { "url": format!("{}/webhook", wh_admin.base_url()), "signing_secret": "sec-admin-123" }
    });
    let ch_admin_conf = env
        .issue_confirm(
            &env.admin_token,
            "notification_channel.create",
            vec![],
            &cp_core::vectors::canonical_params_digest(&ch_admin_body)?,
        )
        .await?;
    let ch_admin = env
        .send_cookie(
            Method::POST,
            "/api/v1/notifications/channels",
            &env.admin_cookie,
            &[
                ("Idempotency-Key", "e02-msg-ch-admin"),
                ("X-Confirmation-Token", &ch_admin_conf),
            ],
            Some(&ch_admin_body),
        )
        .await?;
    assert_eq!(ch_admin.status, 201, "{}", ch_admin.body);

    let event_svc = env.services().d33_deps.service.clone();

    // 2. Disable User A's channel (enabled=false) -> emit User A event -> zero deliveries to wh_a.
    let disable_body = json!({ "enabled": false });
    let disable_conf = env
        .issue_confirm(
            &env.user_a_token,
            "notification_channel.update",
            vec![ResourceGenerationRef {
                resource_type: ResourceKind::User,
                resource_id: ch_a_id.clone(),
                generation: 1,
            }],
            &cp_core::vectors::canonical_params_digest(&disable_body)?,
        )
        .await?;
    let disable_a = env
        .send_cookie(
            Method::PATCH,
            &format!("/api/v1/notifications/channels/{ch_a_id}"),
            &env.user_a_cookie,
            &[
                ("Idempotency-Key", "e02-msg-disable-a"),
                ("X-Confirmation-Token", &disable_conf),
            ],
            Some(&disable_body),
        )
        .await?;
    assert_eq!(disable_a.status, 200, "{}", disable_a.body);
    assert_eq!(disable_a.json()?["enabled"], false);

    let ev1 = NotificationEventInput {
        event_id: Uuid::new_v4().to_string(),
        category: "ip.rotation_succeeded".to_string(),
        severity: NotificationSeverity::Info,
        title: "IP rotated while disabled".to_string(),
        summary: "Should not deliver when disabled".to_string(),
        tenant_user_id: Some(env.user_a_id),
        include_system_fault: false,
        resource: None,
        details: json!({ "instance": "e02-1" }),
        action_url: None,
        max_attempts: 3,
    };
    event_svc.emit_notification_event(&ev1).await?;
    event_svc.dispatch_due_outbox(20).await?;
    assert_eq!(
        wh_a.recorded_requests().len(),
        0,
        "disabled channel must not deliver"
    );

    // 3. Re-enable User A's channel (enabled=true) -> emit User A event -> delivered to wh_a!
    let enable_body = json!({ "enabled": true });
    let enable_conf = env
        .issue_confirm(
            &env.user_a_token,
            "notification_channel.update",
            vec![ResourceGenerationRef {
                resource_type: ResourceKind::User,
                resource_id: ch_a_id.clone(),
                generation: 1,
            }],
            &cp_core::vectors::canonical_params_digest(&enable_body)?,
        )
        .await?;
    let enable_a = env
        .send_cookie(
            Method::PATCH,
            &format!("/api/v1/notifications/channels/{ch_a_id}"),
            &env.user_a_cookie,
            &[
                ("Idempotency-Key", "e02-msg-enable-a"),
                ("X-Confirmation-Token", &enable_conf),
            ],
            Some(&enable_body),
        )
        .await?;
    assert_eq!(enable_a.status, 200, "{}", enable_a.body);
    assert_eq!(enable_a.json()?["enabled"], true);

    let ev2 = NotificationEventInput {
        event_id: Uuid::new_v4().to_string(),
        category: "ip.rotation_succeeded".to_string(),
        severity: NotificationSeverity::Info,
        title: "IP rotated after re-enable".to_string(),
        summary: "Delivered when enabled".to_string(),
        tenant_user_id: Some(env.user_a_id),
        include_system_fault: false,
        resource: None,
        details: json!({ "instance": "e02-1" }),
        action_url: None,
        max_attempts: 3,
    };
    event_svc.emit_notification_event(&ev2).await?;
    event_svc.dispatch_due_outbox(20).await?;
    assert_eq!(
        wh_a.recorded_requests().len(),
        1,
        "re-enabled channel must resume delivery"
    );

    // 4. Trigger system-level fault (e.g. AWS credentials invalid / backup failure) -> delivered ONLY to admin system recipient, NEVER leaked to User B!
    let b_before = wh_b.recorded_requests().len();
    let sys_ev = NotificationEventInput {
        event_id: Uuid::new_v4().to_string(),
        category: "system.aws_credentials_invalid".to_string(),
        severity: NotificationSeverity::Critical,
        title: "AWS credentials validation failed".to_string(),
        summary: "System fault for admin only".to_string(),
        tenant_user_id: None,
        include_system_fault: true,
        resource: None,
        details: json!({ "account_alias": "e02-primary-aws" }),
        action_url: None,
        max_attempts: 3,
    };
    event_svc.emit_notification_event(&sys_ev).await?;
    event_svc.dispatch_due_outbox(20).await?;

    assert_eq!(
        wh_admin.recorded_requests().len(),
        1,
        "admin system fault recipient must receive system fault"
    );
    assert_eq!(
        wh_b.recorded_requests().len(),
        b_before,
        "ordinary user B must NOT receive system-level fault"
    );

    env.cleanup().await;
    Ok(())
}
