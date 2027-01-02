use crate::harness::{BrowserRpc, E07Env};
use chrono::Utc;
use cp_http::common::IDEMPOTENCY_KEY_HEADER;
use cp_sim::reqwest::{Method, StatusCode};
use serde_json::json;

async fn assert_layout_clean(
    browser: &mut BrowserRpc,
    key_selector: &str,
    label: &str,
) -> anyhow::Result<()> {
    browser.wait_for_selector(key_selector).await?;
    let check = browser
        .eval(&format!(
            "(() => {{
                const docW = document.documentElement.scrollWidth;
                const winW = window.innerWidth;
                const el = document.querySelector({sel});
                if (!el) return {{ ok: false, reason: 'missing element' }};
                el.scrollIntoView({{ block: 'center', inline: 'center' }});
                const rect = el.getBoundingClientRect();
                if (rect.width <= 0 || rect.height <= 0) {{
                    return {{ ok: false, reason: 'zero size rect' }};
                }}
                const cx = Math.min(Math.max(rect.left + rect.width / 2, 1), winW - 2);
                const cy = Math.min(Math.max(rect.top + rect.height / 2, 1), window.innerHeight - 2);
                const hit = document.elementFromPoint(cx, cy);
                const occluded = !(hit === el || el.contains(hit) || (hit && hit.contains(el)));
                return {{
                    ok: docW <= winW + 2 && !occluded,
                    docW,
                    winW,
                    occluded,
                    hitTag: hit ? hit.tagName + ':' + (hit.getAttribute('data-testid') || hit.className) : null,
                }};
            }})()",
            sel = serde_json::to_string(key_selector)?
        ))
        .await?;
    anyhow::ensure!(
        check["ok"].as_bool() == Some(true),
        "responsive layout check failed for {label} ({key_selector}): {check}"
    );
    Ok(())
}

struct ViewportFlowParams<'a> {
    width: u32,
    height: u32,
    mobile: bool,
    username: &'a str,
    password: &'a str,
    account_id: &'a str,
    inst_id: &'a str,
    job_id: &'a str,
    name_prefix: &'a str,
}

async fn run_core_flow_at_viewport(
    browser: &mut BrowserRpc,
    env: &E07Env,
    p: ViewportFlowParams<'_>,
) -> anyhow::Result<()> {
    browser.set_viewport(p.width, p.height, p.mobile).await?;
    browser
        .login(&env.base_url, p.username, p.password, None)
        .await?;
    assert_layout_clean(
        browser,
        "[data-testid=\"overview-create-instance-btn\"]",
        "overview",
    )
    .await?;

    if p.mobile {
        browser
            .click("[data-testid=\"mobile-menu-trigger\"]")
            .await?;
        browser
            .wait_for_selector("[data-testid=\"mobile-drawer-close\"]")
            .await?;
        browser
            .click("[data-testid=\"mobile-drawer-close\"]")
            .await?;
    }

    // Accounts
    browser
        .navigate(&format!("{}/accounts", env.base_url))
        .await?;
    assert_layout_clean(
        browser,
        "[data-testid=\"cross-object-search-btn\"]",
        "accounts",
    )
    .await?;

    // Instance Create (submit real instance creation!)
    browser
        .navigate(&format!("{}/instances/create", env.base_url))
        .await?;
    browser
        .wait_for_selector("[data-testid=\"create-account-select\"]")
        .await?;
    browser
        .fill("[data-testid=\"create-account-select\"]", p.account_id)
        .await?;
    browser
        .wait_for(
            "Boolean(document.querySelector('[data-testid=\"create-region-select\"] option[value=\"us-east-1\"]'))",
            10000,
            "region option loaded",
        )
        .await?;
    browser
        .fill("[data-testid=\"create-region-select\"]", "us-east-1")
        .await?;
    browser
        .click("[data-testid=\"generate-new-key-checkbox\"]")
        .await?;
    browser
        .wait_for_selector("[data-testid=\"create-name-prefix\"]")
        .await?;
    browser
        .fill("[data-testid=\"create-name-prefix\"]", p.name_prefix)
        .await?;
    browser
        .fill("[data-testid=\"create-alias-prefix\"]", p.name_prefix)
        .await?;
    browser
        .wait_for(
            "Boolean(document.querySelector('[data-testid=\"submit-create-btn\"]') && !document.querySelector('[data-testid=\"submit-create-btn\"]').disabled)",
            15000,
            "submit-create-btn enabled",
        )
        .await?;
    assert_layout_clean(
        browser,
        "[data-testid=\"submit-create-btn\"]",
        "instance create",
    )
    .await?;
    browser.click("[data-testid=\"submit-create-btn\"]").await?;
    browser
        .wait_for_selector("[data-testid=\"create-progress-panel\"]")
        .await?;

    // Instance detail & unmonitor/destroy modal accessibility without overlap
    browser
        .navigate(&format!("{}/instances/{}", env.base_url, p.inst_id))
        .await?;
    assert_layout_clean(
        browser,
        "[data-testid=\"detail-unmonitor-btn\"]",
        "instance detail",
    )
    .await?;
    browser
        .click("[data-testid=\"detail-unmonitor-btn\"]")
        .await?;
    assert_layout_clean(
        browser,
        "[data-testid=\"confirm-remove-monitoring-btn\"]",
        "confirm modal",
    )
    .await?;
    browser
        .click("[data-testid=\"confirm-cancel-btn\"]")
        .await?;

    // Traffic view
    browser
        .navigate(&format!("{}/traffic", env.base_url))
        .await?;
    assert_layout_clean(browser, "[data-testid=\"reload-traffic-btn\"]", "traffic").await?;

    // Automation schedules & jobs + cancel pending job
    browser
        .navigate(&format!("{}/automation/schedules", env.base_url))
        .await?;
    assert_layout_clean(
        browser,
        "[data-testid=\"open-create-schedule-btn\"]",
        "schedules",
    )
    .await?;

    browser
        .navigate(&format!("{}/automation/jobs/{}", env.base_url, p.job_id))
        .await?;
    assert_layout_clean(browser, "[data-testid=\"job-detail-view\"]", "job detail").await?;
    Ok(())
}

#[tokio::test]
async fn ui_responsive_desktop_mobile() -> anyhow::Result<()> {
    let env = E07Env::start(Utc::now(), true).await?;
    let (mut admin, _) = env
        .bootstrap_admin("e07_resp_admin", "AdminPass!2026#E07", false)
        .await?;

    let acc_id = env.create_mode1_account(&mut admin, "e07-resp-m1").await?;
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
    let (user_a_id, mut user_a) = env
        .create_user(&mut admin, "e07_resp_a", "member", "UserAPass!2026#E07")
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
        .create_instance_api(&mut user_a, &acc_id, "us-east-1", "e07-resp-seed", false)
        .await?;
    let inst_id = inst["id"].as_str().unwrap().to_string();

    // Queue a pending job for job detail check
    let (st_b, b_body) = user_a
        .req(
            Method::POST,
            "/api/v1/batches",
            &[(IDEMPOTENCY_KEY_HEADER.as_str(), "e07-resp-batch")],
            Some(json!({ "action": "stop", "instance_ids": [inst_id], "sequential": false })),
        )
        .await?;
    assert_eq!(st_b, StatusCode::ACCEPTED, "{b_body}");
    let batch_id = b_body["batch_id"].as_str().unwrap().to_string();
    let (_, b_get) = user_a
        .req(
            Method::GET,
            &format!("/api/v1/batches/{batch_id}"),
            &[],
            None,
        )
        .await?;
    let job_id = b_get["items"][0]["job_id"].as_str().unwrap().to_string();

    let mut browser = BrowserRpc::spawn_with_viewport(1440, 900, false).await?;

    // Desktop 1440x900
    run_core_flow_at_viewport(
        &mut browser,
        &env,
        ViewportFlowParams {
            width: 1440,
            height: 900,
            mobile: false,
            username: "e07_resp_a",
            password: "UserAPass!2026#E07",
            account_id: &acc_id,
            inst_id: &inst_id,
            job_id: &job_id,
            name_prefix: "e07-resp-dt",
        },
    )
    .await?;
    env.drain_jobs().await?;

    // Mobile 390x844
    run_core_flow_at_viewport(
        &mut browser,
        &env,
        ViewportFlowParams {
            width: 390,
            height: 844,
            mobile: true,
            username: "e07_resp_a",
            password: "UserAPass!2026#E07",
            account_id: &acc_id,
            inst_id: &inst_id,
            job_id: &job_id,
            name_prefix: "e07-resp-mob",
        },
    )
    .await?;
    env.drain_jobs().await?;

    browser.assert_clean_diagnostics(false).await?;
    browser.quit().await;
    env.teardown().await;
    Ok(())
}
