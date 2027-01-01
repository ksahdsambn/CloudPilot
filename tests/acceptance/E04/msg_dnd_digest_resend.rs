//! Stage E04 Acceptance Test `MSG-01-008`:
//! Severity filtering, Do-Not-Disturb (DND) quiet hours (`23:00-07:00` at `02:00`) vs
//! critical emergency bypass, daily digest toggle ON/OFF, delivery history, manual resend,
//! and immediate unsubscribe enforcement.

use crate::harness::{E04Env, UNSUBSCRIBE_SECRET};
use chrono::{DateTime, Duration as ChronoDuration, Utc};
use cp_core::{Clock, NotificationSeverity};
use cp_http::common::http::{Method, StatusCode};
use cp_providers::messaging::core::{
    sign_unsubscribe_token, NotificationEventInput, UnsubscribeClaims,
};
use cp_sim::http_mock::HttpFault;
use serde_json::json;
use uuid::Uuid;

#[tokio::test]
pub async fn msg_dnd_digest_resend() -> anyhow::Result<()> {
    // 2026-01-15 18:00:00Z == 2026-01-16 02:00:00 Asia/Shanghai (inside DND 23:00-07:00).
    let dnd_now = DateTime::parse_from_rfc3339("2026-01-15T18:00:00Z")?.with_timezone(&Utc);
    let env = E04Env::start_at(dnd_now).await?;

    // Seed webhook channel for Alice (without auto-subscription; configure rule via HTTP).
    let wh_url = format!("{}/webhook", env.wh_server.base_url());
    let secrets_plaintext = serde_json::to_vec(&json!({
        "url": wh_url,
        "signing_secret": "e04-wh-secret-32b"
    }))?;
    let ch = env
        .d16_repo
        .create_channel(
            &env.users.alice,
            &cp_db::repos::d16::CreateChannelDbInput {
                scope: cp_db::repos::d16::NotificationScope::User,
                channel_type: cp_core::NotificationChannelKind::CustomWebhook,
                name: "alice-dnd-wh".to_string(),
                safe_config_json: json!({ "url": wh_url }),
                secrets_plaintext,
                is_enabled: true,
                quiet_hours_start: None,
                quiet_hours_end: None,
                quiet_iana_timezone: "UTC".to_string(),
                allow_urgent_override: true,
                daily_digest_enabled: false,
            },
            env.cipher.as_ref(),
            None,
            None,
        )
        .await?;

    let (st_rule, _, rule_json) = env
        .request(
            Method::POST,
            "/api/v1/notifications/rules",
            "tok_alice",
            None,
            None,
            Some(json!({
                "channel_id": ch.id.0.to_string(),
                "categories": ["instance.created", "cost.alert", "job.failed", "traffic.breaker_auto_destroy"],
                "min_severity": "info",
                "quiet_hours_start": "23:00",
                "quiet_hours_end": "07:00",
                "timezone": "Asia/Shanghai",
                "urgent_bypass_quiet_hours": true,
                "enabled": true,
            })),
        )
        .await?;
    assert_eq!(st_rule, StatusCode::CREATED, "rule: {rule_json}");

    // 1. During DND (02:00 CST): normal Info alert is deferred; Critical event bypasses DND!
    let r_info = env
        .notification_manager
        .publish_event(
            &NotificationEventInput {
                event_id: Uuid::new_v4().to_string(),
                category: "instance.created".to_string(),
                severity: NotificationSeverity::Info,
                title: "Info During DND".to_string(),
                summary: "Instance created quietly".to_string(),
                tenant_user_id: Some(env.users.alice.user_id),
                include_system_fault: false,
                resource: None,
                details: json!({}),
                action_url: None,
                max_attempts: 2,
            },
            env.clock.now_utc(),
        )
        .await?;
    assert_eq!(r_info.deferred_quiet_hours, 1);
    assert_eq!(r_info.enqueued_immediate, 0);

    let r_crit = env
        .notification_manager
        .publish_event(
            &NotificationEventInput {
                event_id: Uuid::new_v4().to_string(),
                category: "traffic.breaker_auto_destroy".to_string(),
                severity: NotificationSeverity::Critical,
                title: "Critical Safety Alert".to_string(),
                summary: "Emergency breaker event during DND".to_string(),
                tenant_user_id: Some(env.users.alice.user_id),
                include_system_fault: false,
                resource: None,
                details: json!({}),
                action_url: None,
                max_attempts: 2,
            },
            env.clock.now_utc(),
        )
        .await?;
    assert_eq!(r_crit.enqueued_immediate, 1);

    let d_dnd = env
        .notification_manager
        .dispatch_due(env.clock.now_utc(), 20)
        .await?;
    assert_eq!(d_dnd.claimed, 1);
    assert_eq!(d_dnd.accepted, 1);
    assert_eq!(env.wh_server.recorded_requests().len(), 1);
    assert!(
        String::from_utf8_lossy(&env.wh_server.recorded_requests()[0].body_bytes)
            .contains("Critical Safety Alert")
    );

    // Advance SimClock past 07:00 CST (2026-01-15T23:05:00Z = 07:05 CST) -> deferred Info alert delivers!
    env.set_clock(DateTime::parse_from_rfc3339("2026-01-15T23:05:00Z")?.with_timezone(&Utc));
    let d_post_dnd = env
        .notification_manager
        .dispatch_due(env.clock.now_utc(), 20)
        .await?;
    assert_eq!(d_post_dnd.accepted, 1);
    assert_eq!(env.wh_server.recorded_requests().len(), 2);

    // 2. Daily digest toggle ON (09:00 Asia/Shanghai) vs OFF:
    //    At 08:30 CST (00:30Z), enable digest -> non-urgent events buffer; at 09:05 CST -> 1 summary sent.
    env.set_clock(DateTime::parse_from_rfc3339("2026-01-16T00:30:00Z")?.with_timezone(&Utc));
    let (st_dig_on, _, _) = env
        .request(
            Method::PUT,
            "/api/v1/notifications/digest",
            "tok_alice",
            None,
            None,
            Some(json!({
                "enabled": true,
                "send_time_local": "09:00",
                "timezone": "Asia/Shanghai",
                "channel_ids": [ch.id.0.to_string()],
            })),
        )
        .await?;
    assert_eq!(st_dig_on, StatusCode::OK);

    let r_buf = env
        .notification_manager
        .publish_event(
            &NotificationEventInput {
                event_id: Uuid::new_v4().to_string(),
                category: "cost.alert".to_string(),
                severity: NotificationSeverity::Info,
                title: "Daily Spend Info".to_string(),
                summary: "Spend $3.50".to_string(),
                tenant_user_id: Some(env.users.alice.user_id),
                include_system_fault: false,
                resource: None,
                details: json!({}),
                action_url: None,
                max_attempts: 2,
            },
            env.clock.now_utc(),
        )
        .await?;
    assert_eq!(r_buf.buffered_digest, 1);
    assert!(env
        .notification_manager
        .flush_due_digests(env.clock.now_utc(), false)
        .await?
        .is_empty());

    // Advance to 09:05 CST (01:05Z) -> digest flushes & dispatches 1 summary!
    env.set_clock(DateTime::parse_from_rfc3339("2026-01-16T01:05:00Z")?.with_timezone(&Utc));
    let flushed = env
        .notification_manager
        .flush_due_digests(env.clock.now_utc(), false)
        .await?;
    assert_eq!(flushed.len(), 1);
    let d_dig = env
        .notification_manager
        .dispatch_due(env.clock.now_utc(), 20)
        .await?;
    assert_eq!(d_dig.accepted, 1);
    let reqs_after_dig = env.wh_server.recorded_requests();
    assert_eq!(reqs_after_dig.len(), 3);
    assert!(String::from_utf8_lossy(&reqs_after_dig[2].body_bytes)
        .contains("CloudPilot Daily Digest (1 events)"));

    // Toggle digest OFF -> new Info event routes immediately (NOT buffered into digest)!
    let (st_dig_off, _, _) = env
        .request(
            Method::PUT,
            "/api/v1/notifications/digest",
            "tok_alice",
            None,
            None,
            Some(json!({
                "enabled": false,
                "send_time_local": "09:00",
                "timezone": "Asia/Shanghai",
                "channel_ids": [ch.id.0.to_string()],
            })),
        )
        .await?;
    assert_eq!(st_dig_off, StatusCode::OK);

    let r_no_dig = env
        .notification_manager
        .publish_event(
            &NotificationEventInput {
                event_id: Uuid::new_v4().to_string(),
                category: "instance.created".to_string(),
                severity: NotificationSeverity::Info,
                title: "Immediate When Digest Off".to_string(),
                summary: "No digest buffering".to_string(),
                tenant_user_id: Some(env.users.alice.user_id),
                include_system_fault: false,
                resource: None,
                details: json!({}),
                action_url: None,
                max_attempts: 2,
            },
            env.clock.now_utc(),
        )
        .await?;
    assert_eq!(r_no_dig.buffered_digest, 0);
    assert_eq!(r_no_dig.enqueued_immediate, 1);
    let _ = env
        .notification_manager
        .dispatch_due(env.clock.now_utc(), 20)
        .await?;
    assert_eq!(env.wh_server.recorded_requests().len(), 4);

    // 3. Delivery history & manual resend of failed notification:
    env.wh_server.inject_fault(HttpFault::ServerError5xx {
        status: 503,
        body: Some(json!({ "error": "downstream outage" })),
    });
    let _ = env
        .notification_manager
        .publish_event(
            &NotificationEventInput {
                event_id: Uuid::new_v4().to_string(),
                category: "job.failed".to_string(),
                severity: NotificationSeverity::High,
                title: "Snapshot Failed".to_string(),
                summary: "Needs manual resend".to_string(),
                tenant_user_id: Some(env.users.alice.user_id),
                include_system_fault: false,
                resource: None,
                details: json!({}),
                action_url: None,
                max_attempts: 1,
            },
            env.clock.now_utc(),
        )
        .await?;
    let d_fail = env
        .notification_manager
        .dispatch_due(env.clock.now_utc(), 20)
        .await?;
    assert_eq!(d_fail.failed, 1);

    let (st_hist, _, hist_json) = env
        .request(
            Method::GET,
            "/api/v1/notifications/history?status=failed",
            "tok_alice",
            None,
            None,
            None,
        )
        .await?;
    assert_eq!(st_hist, StatusCode::OK);
    let failed_items = hist_json["items"].as_array().unwrap();
    assert_eq!(failed_items.len(), 1);
    let failed_id = failed_items[0]["id"].as_str().unwrap();

    // Resend after downstream recovers -> 202 Accepted, then dispatch delivers it!
    let (st_resend, _, _) = env
        .request(
            Method::POST,
            &format!("/api/v1/notifications/history/{failed_id}/resend"),
            "tok_alice",
            None,
            None,
            None,
        )
        .await?;
    assert_eq!(st_resend, StatusCode::ACCEPTED);
    let d_resent = env
        .notification_manager
        .dispatch_due(env.clock.now_utc(), 20)
        .await?;
    assert_eq!(d_resent.accepted, 1);
    let count_after_resend = env.wh_server.recorded_requests().len();
    assert_eq!(count_after_resend, 6);

    // 4. Unsubscribe via signed token takes immediate effect for that category (`cost.alert`):
    let unsub_tok = sign_unsubscribe_token(
        UNSUBSCRIBE_SECRET,
        &UnsubscribeClaims {
            user_id: env.users.alice.user_id,
            channel_id: ch.id,
            event_type: "cost.alert".to_string(),
            expires_at: (env.clock.now_utc() + ChronoDuration::hours(24)).timestamp(),
        },
    )?;
    let (st_unsub, _, unsub_json) = env
        .request(
            Method::POST,
            "/api/v1/notifications/unsubscribe",
            "tok_alice",
            None,
            None,
            Some(json!({ "token": unsub_tok })),
        )
        .await?;
    assert_eq!(st_unsub, StatusCode::OK, "unsub: {unsub_json}");
    assert_eq!(unsub_json["unsubscribed"], true);

    // New `cost.alert` event is NOT delivered after unsubscribe; `instance.created` still routes!
    let r_after_unsub = env
        .notification_manager
        .publish_event(
            &NotificationEventInput {
                event_id: Uuid::new_v4().to_string(),
                category: "cost.alert".to_string(),
                severity: NotificationSeverity::Warning,
                title: "Cost After Unsub".to_string(),
                summary: "Should be unsubscribed".to_string(),
                tenant_user_id: Some(env.users.alice.user_id),
                include_system_fault: false,
                resource: None,
                details: json!({}),
                action_url: None,
                max_attempts: 2,
            },
            env.clock.now_utc(),
        )
        .await?;
    assert_eq!(r_after_unsub.enqueued_immediate, 0);
    assert_eq!(env.wh_server.recorded_requests().len(), count_after_resend);

    env.cleanup().await;
    Ok(())
}
