use crate::harness::{BrowserRpc, E07Env};
use chrono::{Duration as ChronoDuration, Utc};

#[tokio::test]
async fn ui_nav_governance_settings() -> anyhow::Result<()> {
    let env = E07Env::start(Utc::now() - ChronoDuration::seconds(35), true).await?;
    let (mut admin, totp_secret) = env
        .bootstrap_admin("e07_ui3_admin", "AdminPass!2026#E07", false)
        .await?;

    let acc_id = env.create_mode1_account(&mut admin, "e07-ui3-m1").await?;
    let (user_a_id, _) = env
        .create_user(&mut admin, "e07_ui3_a", "member", "UserAPass!2026#E07")
        .await?;
    env.set_user_quota_and_grant(
        &mut admin,
        &user_a_id,
        &acc_id,
        &["us-east-1"],
        5,
        true,
        false,
    )
    .await?;

    env.sim_clock.advance_seconds(35);
    let mut browser = BrowserRpc::spawn_desktop().await?;
    browser
        .login(
            &env.base_url,
            "e07_ui3_admin",
            "AdminPass!2026#E07",
            Some(&totp_secret),
        )
        .await?;

    // 1. Users management (admin): list, invitations, user quotas detail, ownership transfers
    browser.navigate(&format!("{}/users", env.base_url)).await?;
    browser
        .wait_for_selector(&format!("[data-testid=\"user-row-{user_a_id}\"]"))
        .await?;
    browser
        .click(&format!("[data-testid=\"user-quota-link-{user_a_id}\"]"))
        .await?;
    browser
        .wait_for(
            &format!("window.location.href.includes('/users/{user_a_id}')"),
            10000,
            "user detail quotas",
        )
        .await?;
    browser
        .navigate(&format!("{}/users/invitations", env.base_url))
        .await?;
    browser
        .wait_for(
            "(document.body?.innerText || '').includes('邀请')",
            10000,
            "invitations page",
        )
        .await?;
    browser
        .navigate(&format!("{}/users/transfers", env.base_url))
        .await?;
    browser
        .wait_for(
            "(document.body?.innerText || '').includes('所有权转移')",
            10000,
            "transfers page",
        )
        .await?;

    // 2. Logs Center (admin): audit, cloud-api, logins, system + sanitized export
    browser
        .navigate(&format!("{}/logs/audit", env.base_url))
        .await?;
    browser
        .wait_for_selector("[data-testid=\"audit-logs-page\"]")
        .await?;
    browser.click("[data-testid=\"audit-export-btn\"]").await?;
    browser
        .wait_for_selector("[data-testid=\"audit-export-result\"]")
        .await?;

    for log_route in [
        ("/logs/cloud-api", "cloud-api-logs-page"),
        ("/logs/logins", "login-logs-page"),
        ("/logs/system", "system-logs-page"),
    ] {
        browser
            .navigate(&format!("{}{}", env.base_url, log_route.0))
            .await?;
        browser
            .wait_for_selector(&format!("[data-testid=\"{}\"]", log_route.1))
            .await?;
    }

    // 3. System & Personal Settings (admin): preferences, quotas, security (TOTP/Passkey/devices), tokens (create+reveal once), backups, system info
    browser
        .navigate(&format!("{}/settings", env.base_url))
        .await?;
    browser
        .wait_for_selector("[data-testid=\"settings-preferences-page\"]")
        .await?;
    browser
        .wait_for(
            "Boolean(document.querySelector('[data-testid=\"pref-save-btn\"]') && !document.querySelector('[data-testid=\"pref-save-btn\"]').disabled)",
            10000,
            "pref-save-btn enabled after load",
        )
        .await?;
    browser
        .fill(
            "[data-testid=\"pref-display-name-input\"]",
            "E07 Admin Updated",
        )
        .await?;
    browser.click("[data-testid=\"pref-save-btn\"]").await?;
    browser
        .wait_for_selector("[data-testid=\"prefs-notice\"]")
        .await?;

    browser
        .navigate(&format!("{}/settings/security", env.base_url))
        .await?;
    browser
        .wait_for_selector("[data-testid=\"totp-card\"]")
        .await?;
    browser
        .wait_for_selector("[data-testid=\"passkeys-card\"]")
        .await?;
    browser
        .wait_for_selector("[data-testid=\"sessions-card\"]")
        .await?;

    browser
        .navigate(&format!("{}/settings/tokens", env.base_url))
        .await?;
    browser
        .wait_for_selector("[data-testid=\"api-tokens-page\"]")
        .await?;
    browser
        .fill("[data-testid=\"token-name-input\"]", "e07-ui-token")
        .await?;
    browser
        .click("[data-testid=\"scope-checkbox-instances:read\"]")
        .await?;
    browser
        .click("[data-testid=\"create-token-submit\"]")
        .await?;
    browser
        .wait_for_selector("[data-testid=\"token-reveal-modal\"]")
        .await?;
    let secret_txt = browser
        .eval("document.querySelector('[data-testid=\"token-plaintext-secret\"]')?.innerText || ''")
        .await?;
    assert!(secret_txt.as_str().unwrap_or("").starts_with("cp_tok_"));
    browser
        .click("[data-testid=\"token-reveal-close-btn\"]")
        .await?;

    browser
        .navigate(&format!("{}/settings/backups", env.base_url))
        .await?;
    browser
        .wait_for_selector("[data-testid=\"backups-page\"]")
        .await?;

    browser
        .navigate(&format!("{}/settings/system", env.base_url))
        .await?;
    browser
        .wait_for_selector("[data-testid=\"system-version-card\"]")
        .await?;
    browser
        .wait_for_selector("[data-testid=\"system-health-card\"]")
        .await?;
    browser.assert_clean_diagnostics(false).await?;

    // 4. Ordinary member perspective: personal logs/settings accessible; admin-only views denied
    browser
        .login(&env.base_url, "e07_ui3_a", "UserAPass!2026#E07", None)
        .await?;
    browser
        .navigate(&format!("{}/logs/audit", env.base_url))
        .await?;
    browser
        .wait_for_selector("[data-testid=\"audit-logs-page\"]")
        .await?;
    browser
        .navigate(&format!("{}/settings", env.base_url))
        .await?;
    browser
        .wait_for_selector("[data-testid=\"settings-preferences-page\"]")
        .await?;
    browser
        .navigate(&format!("{}/settings/quotas", env.base_url))
        .await?;
    browser
        .wait_for(
            "(document.body?.innerText || '').includes('配额')",
            10000,
            "member quotas",
        )
        .await?;

    for admin_route in ["/users", "/settings/backups"] {
        browser
            .navigate(&format!("{}{}", env.base_url, admin_route))
            .await?;
        browser
            .wait_for(
                "window.location.href.includes('/403') || Boolean(document.querySelector('[data-testid=\"admin-only-guard\"], [data-testid=\"users-forbidden-notice\"]'))",
                10000,
                &format!("member blocked from {admin_route}"),
            )
            .await?;
    }

    browser.assert_clean_diagnostics(false).await?;
    browser.quit().await;
    env.teardown().await;
    Ok(())
}
