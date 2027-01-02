use crate::harness::{make_sim_instance, BrowserRpc, E07Env};
use chrono::{Duration as ChronoDuration, Utc};
use cp_sim::aws::MetricSeriesMode;
use cp_sim::reqwest::{Method, StatusCode};
use serde_json::json;

#[tokio::test]
async fn ui_nav_core_compute_traffic() -> anyhow::Result<()> {
    let env = E07Env::start(Utc::now() - ChronoDuration::seconds(35), true).await?;
    let (mut admin, totp_secret) = env
        .bootstrap_admin("e07_ui1_admin", "AdminPass!2026#E07", false)
        .await?;

    let acc_id = env.create_mode1_account(&mut admin, "e07-ui1-m1").await?;
    let (user_a_id, mut user_a) = env
        .create_user(&mut admin, "e07_ui1_a", "member", "UserAPass!2026#E07")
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

    // Seed an unassigned instance + create managed instances for User A
    env.sim_aws.seed_instance(
        "123456789012",
        make_sim_instance("123456789012", "us-east-1", "e07-ui1-unassigned", 31),
    );
    let (st_sync, _) = admin
        .req(
            Method::POST,
            &format!("/api/v1/accounts/{acc_id}/sync"),
            &[],
            Some(json!({ "full_reconcile": true })),
        )
        .await?;
    assert!(st_sync == StatusCode::ACCEPTED || st_sync == StatusCode::OK);
    env.drain_jobs().await?;

    let inst_run = env
        .create_instance_api(&mut user_a, &acc_id, "us-east-1", "e07-ui1-run", false)
        .await?;
    let inst_run_id = inst_run["id"].as_str().unwrap().to_string();
    let inst_run_cloud = inst_run["cloud_name"].as_str().unwrap().to_string();

    // Seed deterministic traffic metrics for the instance
    for metric_name in ["NetworkIn", "NetworkOut"] {
        env.sim_aws.set_metric_mode(
            "123456789012",
            "us-east-1",
            &inst_run_cloud,
            metric_name,
            MetricSeriesMode::Normal {
                bytes_per_bucket: 1_000_000.0,
            },
        );
    }

    // Verify traffic pools API is accessible
    let (st_pool, pool_body) = admin
        .req(Method::GET, "/api/v1/traffic/pools", &[], None)
        .await?;
    assert_eq!(st_pool, StatusCode::OK, "pool list: {pool_body}");

    env.sim_clock.advance_seconds(35);
    let mut browser = BrowserRpc::spawn_desktop().await?;
    browser
        .login(
            &env.base_url,
            "e07_ui1_admin",
            "AdminPass!2026#E07",
            Some(&totp_secret),
        )
        .await?;
    let _ = browser
        .eval("document.querySelector('[data-testid=\"global-error-banner\"] [data-testid=\"error-dismiss-btn\"]')?.click()")
        .await?;

    // 1. Overview page + drilldown to filtered /instances?state=running
    browser
        .wait_for_selector("[data-testid=\"overview-page\"]")
        .await?;
    let ov_text = browser
        .eval("document.querySelector('[data-testid=\"overview-page\"]')?.innerText || ''")
        .await?;
    let ov_str = ov_text.as_str().unwrap_or("");
    assert!(ov_str.contains("总览") || ov_str.contains("服务器"));
    assert!(!ov_str.contains("TODO") && !ov_str.contains("placeholder"));

    browser.click("[data-testid=\"stat-running\"]").await?;
    browser
        .wait_for(
            "window.location.href.includes('/instances')",
            10000,
            "drilldown to /instances",
        )
        .await?;
    browser
        .wait_for_selector("[data-testid=\"instances-view\"]")
        .await?;

    // 2. Accounts list, account detail (regions, 9-category perms, grants) & unassigned resources
    browser
        .navigate(&format!("{}/accounts", env.base_url))
        .await?;
    browser
        .wait_for_selector(&format!("[data-testid=\"account-detail-link-{acc_id}\"]"))
        .await?;
    browser
        .click(&format!("[data-testid=\"account-detail-link-{acc_id}\"]"))
        .await?;
    browser
        .wait_for(
            &format!(
                "window.location.href.includes('/accounts/{acc_id}') && !document.querySelector('.cp-skeleton-line') && Boolean(document.querySelector('[data-testid=\"tab-regions\"]')) && Boolean(document.querySelector('[data-testid=\"tab-permissions\"]'))"
            ),
            25000,
            "account detail initial load settled",
        )
        .await?;
    browser.click("[data-testid=\"tab-permissions\"]").await?;
    browser
        .wait_for_selector("[data-testid=\"panel-permissions\"]")
        .await?;
    browser
        .wait_for(
            "document.querySelectorAll('[data-testid=\"panel-permissions\"] tbody tr, [data-testid=\"panel-permissions\"] [data-testid^=\"perm-cat-\"]').length >= 9",
            25000,
            "9 permission categories rendered",
        )
        .await?;
    let perm_count = browser
        .eval("document.querySelectorAll('[data-testid=\"panel-permissions\"] tbody tr, [data-testid=\"panel-permissions\"] [data-testid^=\"perm-cat-\"]').length")
        .await?
        .as_u64()
        .unwrap_or(0);
    assert!(
        perm_count >= 9,
        "expected >=9 permission categories, got {perm_count}"
    );

    browser.click("[data-testid=\"tab-regions\"]").await?;
    browser
        .wait_for_selector("[data-testid=\"panel-regions\"]")
        .await?;
    browser.click("[data-testid=\"tab-grants\"]").await?;
    browser
        .wait_for_selector("[data-testid=\"panel-grants\"]")
        .await?;

    browser
        .navigate(&format!("{}/accounts/unassigned", env.base_url))
        .await?;
    browser
        .wait_for(
            "document.body.innerText.includes('e07-ui1-unassigned')",
            10000,
            "unassigned resource listed",
        )
        .await?;

    // 3. Compute pages: instances, detail (connect drawer + all 6 tabs), create, templates, ssh-keys, firewalls, static-ips, snapshots, disks
    browser
        .navigate(&format!("{}/instances/{inst_run_id}", env.base_url))
        .await?;
    browser
        .wait_for_selector("[data-testid=\"instance-detail-view\"]")
        .await?;
    browser
        .click("[data-testid=\"detail-connect-btn\"]")
        .await?;
    browser
        .wait_for_selector(
            "[data-testid=\"instance-connect-drawer\"] [data-testid=\"panel-console\"]",
        )
        .await?;
    browser
        .click("[data-testid=\"close-connect-drawer-btn\"]")
        .await?;
    browser
        .wait_for(
            "!document.querySelector('[data-testid=\"instance-connect-drawer\"]')",
            5000,
            "connect drawer closed",
        )
        .await?;
    for (tab, panel) in [
        ("tab-monitor", "panel-monitor"),
        ("tab-firewall", "panel-firewall"),
        ("tab-storage", "panel-storage"),
        ("tab-automation", "panel-automation"),
        ("tab-logs", "panel-logs"),
        ("tab-overview", "panel-overview"),
    ] {
        browser.click(&format!("[data-testid=\"{tab}\"]")).await?;
        browser
            .wait_for_selector(&format!("[data-testid=\"{panel}\"]"))
            .await?;
    }
    for sub_route in [
        "/instances/create",
        "/templates",
        "/ssh-keys",
        "/firewalls",
        "/static-ips",
        "/snapshots",
        "/disks",
    ] {
        browser
            .navigate(&format!("{}{}", env.base_url, sub_route))
            .await?;
        browser
            .wait_for(
                "(document.body?.innerText || '').trim().length > 30",
                10000,
                &format!("render {sub_route}"),
            )
            .await?;
    }

    // 4. Traffic pages: overview + ECharts container + pools + rules + breakers + countdowns
    browser
        .navigate(&format!("{}/traffic", env.base_url))
        .await?;
    browser
        .wait_for_selector("[data-testid=\"control-definition-banner\"]")
        .await?;
    browser
        .wait_for_selector("[data-testid=\"admin-pools-summary-card\"]")
        .await?;
    browser
        .wait_for_selector("[data-testid=\"traffic-trend-chart-wrap\"]")
        .await?;
    browser
        .wait_for(
            "Boolean(document.querySelector('[data-testid=\"traffic-trend-chart-wrap\"] .cp-traffic-chart-canvas, [data-testid=\"traffic-chart-empty\"]'))",
            10000,
            "traffic trend chart rendered",
        )
        .await?;
    for tr_route in [
        "/traffic/pools",
        "/traffic/rules",
        "/traffic/breakers",
        "/traffic/countdowns",
    ] {
        browser
            .navigate(&format!("{}{}", env.base_url, tr_route))
            .await?;
        browser
            .wait_for(
                "(document.body?.innerText || '').trim().length > 30",
                10000,
                &format!("render {tr_route}"),
            )
            .await?;
    }
    browser.assert_clean_diagnostics(false).await?;

    // 5. Member User A perspective: login in browser and verify personal scope on overview/instances/traffic
    browser
        .login(&env.base_url, "e07_ui1_a", "UserAPass!2026#E07", None)
        .await?;
    browser
        .wait_for_selector("[data-testid=\"overview-page\"]")
        .await?;
    browser
        .navigate(&format!("{}/instances", env.base_url))
        .await?;
    browser
        .wait_for_selector(&format!(
            "[data-testid=\"instance-card\"][data-instance-id=\"{inst_run_id}\"], [data-testid=\"instance-row-{inst_run_id}\"]"
        ))
        .await?;
    browser
        .navigate(&format!("{}/traffic", env.base_url))
        .await?;
    browser
        .wait_for_selector("[data-testid=\"non-admin-pool-note\"]")
        .await?;

    browser.assert_clean_diagnostics(false).await?;
    browser.quit().await;
    env.teardown().await;
    Ok(())
}
