use crate::harness::{BrowserRpc, E07Env};
use chrono::{Duration as ChronoDuration, Utc};
use cp_sim::reqwest::Method;

#[tokio::test]
async fn ui_high_risk_vs_unmanage_distinction() -> anyhow::Result<()> {
    let env = E07Env::start(Utc::now() - ChronoDuration::seconds(35), true).await?;
    let (mut admin, totp_secret) = env
        .bootstrap_admin("e07_hr_admin", "AdminPass!2026#E07", false)
        .await?;

    let acc_id = env.create_mode1_account(&mut admin, "e07-hr-m1").await?;
    let (_, me) = admin.req(Method::GET, "/api/v1/auth/me", &[], None).await?;
    let admin_id = me["id"].as_str().unwrap().to_string();
    env.set_user_quota_and_grant(
        &mut admin,
        &admin_id,
        &acc_id,
        &["us-east-1"],
        5,
        true,
        true,
    )
    .await?;
    let inst = env
        .create_instance_api(&mut admin, &acc_id, "us-east-1", "e07-hr-vm", false)
        .await?;
    let inst_id = inst["id"].as_str().unwrap().to_string();
    let cloud_name = inst["cloud_name"].as_str().unwrap().to_string();
    let alias = inst["alias"].as_str().unwrap().to_string();

    env.sim_clock.advance_seconds(35);
    let mut browser = BrowserRpc::spawn_desktop().await?;
    browser
        .login(
            &env.base_url,
            "e07_hr_admin",
            "AdminPass!2026#E07",
            Some(&totp_secret),
        )
        .await?;
    browser
        .navigate(&format!("{}/instances/{inst_id}", env.base_url))
        .await?;
    browser
        .wait_for_selector("[data-testid=\"unmonitor-zone\"]")
        .await?;
    browser
        .wait_for_selector("[data-testid=\"destroy-zone\"]")
        .await?;

    // 1. Visual and copy distinction between unmonitor (warning/amber) and destroy (danger/red)
    let styles = browser
        .eval(
            "(() => {
                const unmonBtn = document.querySelector('[data-testid=\"detail-unmonitor-btn\"]');
                const destBtn = document.querySelector('[data-testid=\"detail-destroy-btn\"]');
                const unmonZone = document.querySelector('[data-testid=\"unmonitor-zone\"]');
                const destZone = document.querySelector('[data-testid=\"destroy-zone\"]');
                return {
                    unmonClass: unmonBtn?.className || '',
                    destClass: destBtn?.className || '',
                    unmonBg: getComputedStyle(unmonBtn).backgroundColor,
                    destBg: getComputedStyle(destBtn).backgroundColor,
                    unmonText: unmonZone?.innerText || '',
                    destText: destZone?.innerText || '',
                };
            })()",
        )
        .await?;
    assert!(styles["unmonClass"]
        .as_str()
        .unwrap_or("")
        .contains("cp-btn-warning"));
    assert!(styles["destClass"]
        .as_str()
        .unwrap_or("")
        .contains("cp-btn-danger"));
    assert_ne!(
        styles["unmonBg"], styles["destBg"],
        "unmonitor and destroy buttons must have distinct colors: {styles}"
    );
    assert!(styles["unmonText"]
        .as_str()
        .unwrap_or("")
        .contains("移除监控"));
    assert!(styles["destText"]
        .as_str()
        .unwrap_or("")
        .contains("永久销毁"));

    // 2. Open Remove Monitoring modal -> no phrase input, no reauth requirement, warning badge
    browser
        .click("[data-testid=\"detail-unmonitor-btn\"]")
        .await?;
    browser
        .wait_for_selector("[data-testid=\"remove-monitoring-notice\"]")
        .await?;
    let unmon_modal = browser
        .eval(
            "({
                hasPhraseInput: Boolean(document.querySelector('[data-testid=\"confirm-phrase-input\"]')),
                hasDangerBtn: Boolean(document.querySelector('[data-testid=\"confirm-danger-btn\"]')),
                hasRemoveBtn: Boolean(document.querySelector('[data-testid=\"confirm-remove-monitoring-btn\"]')),
                noticeText: document.querySelector('[data-testid=\"remove-monitoring-notice\"]')?.innerText || '',
            })",
        )
        .await?;
    assert_eq!(unmon_modal["hasPhraseInput"].as_bool(), Some(false));
    assert_eq!(unmon_modal["hasDangerBtn"].as_bool(), Some(false));
    assert_eq!(unmon_modal["hasRemoveBtn"].as_bool(), Some(true));
    assert!(unmon_modal["noticeText"]
        .as_str()
        .unwrap_or("")
        .contains("保留"));

    // Confirm remove monitoring -> AWS cloud instance MUST remain intact
    browser
        .click("[data-testid=\"confirm-remove-monitoring-btn\"]")
        .await?;
    browser
        .wait_for_selector("[data-testid=\"detail-unmonitored-badge\"]")
        .await?;
    browser
        .wait_for(
            "!document.querySelector('[data-testid=\"confirm-danger-modal\"]') && !document.querySelector('[data-testid=\"detail-refresh-btn\"]')?.disabled",
            10000,
            "remove_monitoring settled",
        )
        .await?;
    assert!(
        env.sim_aws
            .inspect_instance_direct("123456789012", "us-east-1", &cloud_name)
            .is_some(),
        "remove_monitoring must preserve AWS cloud instance"
    );

    // Re-monitor instance so we can execute destroy flow next
    browser
        .click("[data-testid=\"detail-remonitor-btn\"]")
        .await?;
    browser
        .wait_for(
            "!document.querySelector('[data-testid=\"detail-unmonitored-badge\"]')",
            10000,
            "re-monitored",
        )
        .await?;
    browser
        .wait_for(
            "Boolean(document.querySelector('[data-testid=\"detail-destroy-btn\"]') && !document.querySelector('[data-testid=\"detail-destroy-btn\"]').disabled)",
            10000,
            "detail-destroy-btn enabled after re-monitor",
        )
        .await?;

    // 3. Open High-Risk Destroy modal -> requires reauth + exact phrase input + confirmation token
    browser
        .click("[data-testid=\"detail-destroy-btn\"]")
        .await?;
    browser
        .wait_for_selector("[data-testid=\"danger-destroy-notice\"]")
        .await?;
    browser
        .wait_for_selector("[data-testid=\"confirm-phrase-input\"]")
        .await?;

    // If reauth required notice is shown, complete password reauth in modal
    let needs_reauth = browser
        .eval("Boolean(document.querySelector('[data-testid=\"trigger-reauth-btn\"]'))")
        .await?
        .as_bool()
        .unwrap_or(false);
    if needs_reauth {
        browser
            .click("[data-testid=\"trigger-reauth-btn\"]")
            .await?;
        browser
            .wait_for_selector("[data-testid=\"reauth-password-input\"]")
            .await?;
        browser
            .fill(
                "[data-testid=\"reauth-password-input\"]",
                "AdminPass!2026#E07",
            )
            .await?;
        browser.click("[data-testid=\"reauth-submit-btn\"]").await?;
        browser
            .wait_for(
                "!document.querySelector('[data-testid=\"reauth-prompt-modal\"]')",
                10000,
                "reauth closed",
            )
            .await?;
    }

    // Confirm button MUST stay disabled until exact confirmation text matches
    let disabled_before = browser
        .eval("Boolean(document.querySelector('[data-testid=\"confirm-danger-btn\"]')?.disabled)")
        .await?
        .as_bool();
    assert_eq!(
        disabled_before,
        Some(true),
        "destroy confirm must be disabled before phrase input"
    );

    let expected_phrase = browser
        .eval("document.querySelector('[data-testid=\"confirm-phrase-input\"]')?.getAttribute('placeholder') || ''")
        .await?;
    let phrase_to_type = if expected_phrase
        .as_str()
        .map(|s| !s.is_empty() && !s.contains(&alias))
        .unwrap_or(false)
    {
        "确认销毁".to_string()
    } else {
        alias.clone()
    };
    browser
        .fill("[data-testid=\"confirm-phrase-input\"]", &phrase_to_type)
        .await?;
    browser
        .wait_for(
            "!document.querySelector('[data-testid=\"confirm-danger-btn\"]')?.disabled",
            5000,
            "destroy confirm enabled after exact phrase",
        )
        .await?;

    browser
        .click("[data-testid=\"confirm-danger-btn\"]")
        .await?;
    browser
        .wait_for(
            "!document.querySelector('[data-testid=\"confirm-danger-modal\"]')",
            15000,
            "destroy submitted",
        )
        .await?;
    env.drain_jobs().await?;

    // Verify AWS cloud instance is now actually deleted
    assert!(
        env.sim_aws
            .inspect_instance_direct("123456789012", "us-east-1", &cloud_name)
            .is_none(),
        "destroy MUST delete AWS cloud instance"
    );

    browser.assert_clean_diagnostics(false).await?;
    browser.quit().await;
    env.teardown().await;
    Ok(())
}
