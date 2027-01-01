use crate::harness::{BrowserRpc, E07Env};
use chrono::{Duration as ChronoDuration, Utc};
use cp_http::common::{
    canonical_params_digest_str, canonical_request_digest, IDEMPOTENCY_KEY_HEADER,
    X_CONFIRMATION_TOKEN_HEADER,
};
use cp_sim::dns_mocks::CloudflareZone;
use cp_sim::reqwest::{Method, StatusCode};
use serde_json::json;

#[tokio::test]
async fn ui_nav_automation_integrations() -> anyhow::Result<()> {
    let env = E07Env::start(Utc::now() - ChronoDuration::seconds(35), true).await?;
    let (mut admin, totp_secret) = env
        .bootstrap_admin("e07_ui2_admin", "AdminPass!2026#E07", false)
        .await?;

    let acc_id = env.create_mode1_account(&mut admin, "e07-ui2-m1").await?;
    let (user_a_id, mut user_a) = env
        .create_user(&mut admin, "e07_ui2_a", "member", "UserAPass!2026#E07")
        .await?;
    env.set_user_quota_and_grant(
        &mut admin,
        &user_a_id,
        &acc_id,
        &["us-east-1"],
        10,
        true,
        true,
    )
    .await?;

    let inst = env
        .create_instance_api(&mut user_a, &acc_id, "us-east-1", "e07-ui2-vm", false)
        .await?;
    let inst_id = inst["id"].as_str().unwrap().to_string();

    // Seed a scheduled policy & maintenance lock
    let (st_sched, sched_body) = user_a
        .req(
            Method::POST,
            "/api/v1/schedules",
            &[(IDEMPOTENCY_KEY_HEADER.as_str(), "e07-ui2-sched")],
            Some(json!({
                "name": "e07-nightly-stop",
                "kind": "cron",
                "action": "stop",
                "cron_expr": "0 3 * * *",
                "timezone": "UTC",
                "target_instance_ids": [inst_id],
                "enabled": true,
            })),
        )
        .await?;
    assert!(
        st_sched == StatusCode::CREATED || st_sched == StatusCode::OK,
        "schedule create: {st_sched} {sched_body}"
    );
    let sched_id = sched_body["id"].as_str().unwrap().to_string();

    // Seed Cloudflare DNS provider + zone + DDNS binding
    env.cf_mock
        .set_expected_token(Some("cf_e07_mock_token".to_string()));
    env.cf_mock.seed_zone(CloudflareZone {
        id: "cf-zone-e07".to_string(),
        name: "e07.example.com".to_string(),
        status: "active".to_string(),
    });
    let p_body = json!({
        "name": "e07-cf-provider",
        "kind": "cloudflare",
        "endpoint_url": env.cf_mock.base_url(),
        "credentials": { "api_token": "cf_e07_mock_token" },
        "enabled": true,
    });
    let p_conf = admin
        .issue_confirmation(
            "create_dns_provider",
            vec![],
            canonical_request_digest("create_dns_provider", None, &p_body)?,
        )
        .await?;
    let (st_p, p_res) = admin
        .req(
            Method::POST,
            "/api/v1/dns/providers",
            &[
                (X_CONFIRMATION_TOKEN_HEADER.as_str(), p_conf.as_str()),
                (IDEMPOTENCY_KEY_HEADER.as_str(), "e07-ui2-dnsp"),
            ],
            Some(p_body),
        )
        .await?;
    assert_eq!(st_p, StatusCode::CREATED, "{p_res}");
    let pid = p_res["id"].as_str().unwrap().to_string();

    let z_body = json!({
        "provider_id": pid,
        "zone_name": "e07.example.com",
        "allowed_suffixes": [],
        "max_records": 50,
        "enabled": true,
    });
    let z_conf = admin
        .issue_confirmation(
            "create_dns_zone",
            vec![],
            canonical_request_digest("create_dns_zone", None, &z_body)?,
        )
        .await?;
    let (st_z, z_res) = admin
        .req(
            Method::POST,
            "/api/v1/dns/zones",
            &[
                (X_CONFIRMATION_TOKEN_HEADER.as_str(), z_conf.as_str()),
                (IDEMPOTENCY_KEY_HEADER.as_str(), "e07-ui2-dnsz"),
            ],
            Some(z_body),
        )
        .await?;
    assert_eq!(st_z, StatusCode::CREATED, "{z_res}");
    let zid = z_res["id"].as_str().unwrap().to_string();

    let (st_b, b_res) = admin
        .req(
            Method::POST,
            "/api/v1/dns/bindings",
            &[(IDEMPOTENCY_KEY_HEADER.as_str(), "e07-ui2-dnsb")],
            Some(json!({
                "zone_id": zid,
                "instance_id": inst_id,
                "fqdn": "app.e07.example.com",
                "record_mode": "a_only",
                "ttl_seconds": 120,
            })),
        )
        .await?;
    assert!(
        st_b == StatusCode::CREATED || st_b == StatusCode::OK,
        "binding create: {st_b} {b_res}"
    );
    let binding_id = b_res["id"].as_str().unwrap().to_string();

    // Seed Telegram notification channel
    let tg_body = json!({
        "name": "E07 Telegram",
        "kind": "telegram",
        "enabled": true,
        "config": {
            "bot_token": "123456:e07_tg_secret_token",
            "chat_id": "99001122",
            "api_base_url": env.tg_mock.base_url(),
        }
    });
    let tg_conf = admin
        .issue_confirmation(
            "notification_channel.create",
            vec![],
            canonical_params_digest_str(&tg_body)?,
        )
        .await?;
    let (st_ch, ch_res) = admin
        .req(
            Method::POST,
            "/api/v1/notifications/channels",
            &[
                (X_CONFIRMATION_TOKEN_HEADER.as_str(), tg_conf.as_str()),
                (IDEMPOTENCY_KEY_HEADER.as_str(), "e07-ui2-tg"),
            ],
            Some(tg_body),
        )
        .await?;
    assert_eq!(st_ch, StatusCode::CREATED, "{ch_res}");
    let ch_id = ch_res["id"].as_str().unwrap().to_string();

    // Browser E2E across Automation, DNS, Cost, Notifications
    env.sim_clock.advance_seconds(35);
    let mut browser = BrowserRpc::spawn_desktop().await?;
    browser
        .login(
            &env.base_url,
            "e07_ui2_admin",
            "AdminPass!2026#E07",
            Some(&totp_secret),
        )
        .await?;

    // 1. Automation pages + toggle schedule in UI
    browser
        .navigate(&format!("{}/automation/schedules", env.base_url))
        .await?;
    browser
        .wait_for_selector(&format!("[data-testid=\"schedule-row-{sched_id}\"]"))
        .await?;
    browser
        .click(&format!("[data-testid=\"toggle-schedule-{sched_id}\"]"))
        .await?;
    browser
        .wait_for_selector("[data-testid=\"schedules-notice\"]")
        .await?;

    for auto_route in [
        "/automation/ip-rotation",
        "/automation/locks",
        "/automation/jobs",
    ] {
        browser
            .navigate(&format!("{}{}", env.base_url, auto_route))
            .await?;
        browser
            .wait_for(
                "(document.body?.innerText || '').trim().length > 30",
                10000,
                auto_route,
            )
            .await?;
    }

    // 2. DNS Management pages (providers, zones, bindings + manual sync/retry + detail diff)
    browser
        .navigate(&format!("{}/dns/providers", env.base_url))
        .await?;
    browser
        .wait_for_selector(&format!("[data-testid=\"dns-provider-row-{pid}\"]"))
        .await?;
    browser
        .navigate(&format!("{}/dns/zones", env.base_url))
        .await?;
    browser
        .wait_for(
            "document.body.innerText.includes('e07.example.com')",
            10000,
            "dns zone listed",
        )
        .await?;
    browser
        .navigate(&format!("{}/dns/bindings", env.base_url))
        .await?;
    browser
        .wait_for_selector(&format!("[data-testid=\"dns-binding-row-{binding_id}\"]"))
        .await?;
    browser
        .click(&format!("[data-testid=\"sync-dns-binding-{binding_id}\"]"))
        .await?;
    browser
        .click(&format!(
            "[data-testid=\"detail-dns-binding-{binding_id}\"]"
        ))
        .await?;
    browser
        .wait_for_selector("[data-testid=\"dns-binding-detail-view\"]")
        .await?;

    // 3. Cost Center pages + create budget in UI
    browser.navigate(&format!("{}/cost", env.base_url)).await?;
    browser
        .wait_for_selector("[data-testid=\"cost-overview-page\"]")
        .await?;
    browser
        .navigate(&format!("{}/cost/credits", env.base_url))
        .await?;
    browser
        .wait_for_selector("[data-testid=\"cost-credits-page\"]")
        .await?;
    browser
        .navigate(&format!("{}/cost/budgets", env.base_url))
        .await?;
    browser
        .wait_for_selector("[data-testid=\"cost-budgets-page\"]")
        .await?;
    browser.click("[data-testid=\"budget-create-btn\"]").await?;
    browser
        .fill("[data-testid=\"budget-name-input\"]", "E07 UI Budget")
        .await?;
    browser
        .fill("[data-testid=\"budget-amount-input\"]", "50")
        .await?;
    browser.click("[data-testid=\"budget-save-btn\"]").await?;
    browser
        .wait_for(
            "document.body.innerText.includes('E07 UI Budget')",
            10000,
            "budget created in UI",
        )
        .await?;

    // 4. Notification Center pages: channels (masked secret + test), rules, digest save, history
    browser
        .navigate(&format!("{}/notifications/channels", env.base_url))
        .await?;
    browser
        .wait_for_selector(&format!("[data-testid=\"channel-row-{ch_id}\"]"))
        .await?;
    browser
        .click(&format!("[data-testid=\"test-channel-{ch_id}\"]"))
        .await?;
    browser
        .wait_for_selector("[data-testid=\"channel-test-receipt\"]")
        .await?;

    browser
        .navigate(&format!("{}/notifications/rules", env.base_url))
        .await?;
    browser
        .wait_for_selector("[data-testid=\"notifications-rules-view\"]")
        .await?;

    browser
        .navigate(&format!("{}/notifications/digest", env.base_url))
        .await?;
    browser
        .wait_for_selector("[data-testid=\"digest-enabled-checkbox\"]")
        .await?;
    browser
        .click("[data-testid=\"digest-enabled-checkbox\"]")
        .await?;
    browser
        .click(&format!("[data-testid=\"digest-channel-{ch_id}\"]"))
        .await?;
    browser.click("[data-testid=\"digest-save-btn\"]").await?;
    browser
        .wait_for_selector("[data-testid=\"digest-notice\"]")
        .await?;

    browser
        .navigate(&format!("{}/notifications/history", env.base_url))
        .await?;
    browser
        .wait_for_selector("[data-testid=\"notifications-history-view\"]")
        .await?;

    browser.assert_clean_diagnostics(false).await?;
    browser.quit().await;
    env.teardown().await;
    Ok(())
}
