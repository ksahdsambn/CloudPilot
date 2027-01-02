use crate::harness::{BrowserRpc, E07Env};
use chrono::{Duration as ChronoDuration, Utc};
use cp_http::common::IDEMPOTENCY_KEY_HEADER;
use cp_sim::reqwest::{Method, StatusCode};
use serde_json::json;

#[tokio::test]
async fn ui_three_role_rbac_enforcement() -> anyhow::Result<()> {
    let env = E07Env::start(Utc::now() - ChronoDuration::seconds(35), true).await?;
    let (mut admin, totp_secret) = env
        .bootstrap_admin("e07_rbac_admin", "AdminPass!2026#E07", false)
        .await?;

    let acc_id = env.create_mode1_account(&mut admin, "e07-rbac-m1").await?;
    let (user_a_id, mut user_a) = env
        .create_user(&mut admin, "e07_rbac_a", "member", "UserAPass!2026#E07")
        .await?;
    let (user_ro_id, mut user_ro) = env
        .create_user(&mut admin, "e07_rbac_ro", "readonly", "UserRPass!2026#E07")
        .await?;

    env.set_user_quota_and_grant(
        &mut admin,
        &user_a_id,
        &acc_id,
        &["us-east-1"],
        5,
        true,
        true,
    )
    .await?;
    env.set_user_quota_and_grant(
        &mut admin,
        &user_ro_id,
        &acc_id,
        &["us-east-1"],
        1,
        false,
        false,
    )
    .await?;

    let inst_a = env
        .create_instance_api(&mut user_a, &acc_id, "us-east-1", "e07-rbac-vm-a", false)
        .await?;
    let inst_a_id = inst_a["id"].as_str().unwrap().to_string();

    env.sim_clock.advance_seconds(35);
    let mut browser = BrowserRpc::spawn_desktop().await?;

    // 1. SuperAdmin sees full admin nav (用户管理, 备份恢复)
    browser
        .login(
            &env.base_url,
            "e07_rbac_admin",
            "AdminPass!2026#E07",
            Some(&totp_secret),
        )
        .await?;
    let admin_nav = browser
        .eval("document.querySelector('[data-testid=\"primary-sidebar\"]')?.innerText || ''")
        .await?;
    assert!(admin_nav.as_str().unwrap_or("").contains("用户管理"));

    // 2. Readonly user: nav hides admin menus, write buttons disabled with hint, direct URL access blocked
    browser
        .login(&env.base_url, "e07_rbac_ro", "UserRPass!2026#E07", None)
        .await?;
    let ro_nav = browser
        .eval("document.querySelector('[data-testid=\"primary-sidebar\"]')?.innerText || ''")
        .await?;
    assert!(!ro_nav.as_str().unwrap_or("").contains("用户管理"));

    browser
        .navigate(&format!("{}/instances", env.base_url))
        .await?;
    browser
        .wait_for_selector("[data-testid=\"instances-view\"]")
        .await?;
    let ro_create_disabled = browser
        .eval("Boolean(!document.querySelector('[data-testid=\"create-instance-link\"]') && document.querySelector('[data-testid=\"create-instance-disabled-btn\"]')?.disabled)")
        .await?;
    assert_eq!(ro_create_disabled.as_bool(), Some(true));

    browser
        .navigate(&format!("{}/instances/create", env.base_url))
        .await?;
    browser
        .wait_for(
            "window.location.href.includes('/403') || Boolean(document.querySelector('[data-testid=\"readonly-create-banner\"]'))",
            10000,
            "readonly blocked from create page",
        )
        .await?;

    // Direct URL access by readonly to admin-only routes -> /403 or forbidden guard
    for admin_path in ["/users", "/settings/backups", "/accounts/unassigned"] {
        browser
            .navigate(&format!("{}{}", env.base_url, admin_path))
            .await?;
        browser
            .wait_for(
                "window.location.href.includes('/403') || Boolean(document.querySelector('[data-testid=\"admin-only-guard\"], [data-testid=\"users-forbidden-notice\"], [data-testid=\"unassigned-forbidden-notice\"]'))",
                10000,
                &format!("readonly blocked on {admin_path}"),
            )
            .await?;
    }

    // 3. Member user A: direct URL access to admin routes also blocked
    browser
        .login(&env.base_url, "e07_rbac_a", "UserAPass!2026#E07", None)
        .await?;
    for admin_path in ["/users", "/settings/backups"] {
        browser
            .navigate(&format!("{}{}", env.base_url, admin_path))
            .await?;
        browser
            .wait_for(
                "window.location.href.includes('/403') || Boolean(document.querySelector('[data-testid=\"admin-only-guard\"], [data-testid=\"users-forbidden-notice\"]'))",
                10000,
                &format!("member blocked on {admin_path}"),
            )
            .await?;
    }

    browser.assert_clean_diagnostics(false).await?;
    browser.quit().await;

    // 4. Backend RBAC + RLS enforcement on direct HTTP API calls (proving authorization is NOT just UI hiding):
    // Readonly cannot call mutating or admin endpoints
    for (method, path, body) in [
        (Method::GET, "/api/v1/users".to_string(), None),
        (
            Method::POST,
            "/api/v1/users".to_string(),
            Some(json!({
                "username": "bypass_ro",
                "email": "bypass_ro@cloudpilot.test",
                "password": "Pass!2026#Bypass",
                "role": "member"
            })),
        ),
        (
            Method::POST,
            "/api/v1/instances".to_string(),
            Some(json!({
                "account_id": acc_id,
                "region": "us-east-1",
                "bundle_id": "nano_3_0",
                "blueprint_id": "ubuntu_24_04",
                "name_prefix": "ro-bypass",
                "count": 1
            })),
        ),
        (Method::POST, "/api/v1/backups".to_string(), Some(json!({}))),
    ] {
        let (st, resp) = user_ro
            .req(
                method.clone(),
                &path,
                &[(IDEMPOTENCY_KEY_HEADER.as_str(), "e07-rbac-ro-check")],
                body,
            )
            .await?;
        assert!(
            st == StatusCode::FORBIDDEN || st == StatusCode::NOT_FOUND,
            "readonly direct API {method} {path} must be 403/404, got {st}: {resp}"
        );
    }

    // Readonly cannot read User A's instance
    let (st_ro_inst, _) = user_ro
        .req(
            Method::GET,
            &format!("/api/v1/instances/{inst_a_id}"),
            &[],
            None,
        )
        .await?;
    assert!(
        st_ro_inst == StatusCode::NOT_FOUND || st_ro_inst == StatusCode::FORBIDDEN,
        "readonly cross-tenant instance read must be 404/403, got {st_ro_inst}"
    );

    // Member User A cannot call admin endpoints
    for (method, path, body) in [
        (Method::GET, "/api/v1/users".to_string(), None),
        (
            Method::GET,
            format!("/api/v1/users/{user_ro_id}/quotas"),
            None,
        ),
        (
            Method::POST,
            "/api/v1/accounts".to_string(),
            Some(json!({ "alias": "bypass" })),
        ),
        (Method::POST, "/api/v1/backups".to_string(), Some(json!({}))),
    ] {
        let (st, resp) = user_a
            .req(
                method.clone(),
                &path,
                &[(IDEMPOTENCY_KEY_HEADER.as_str(), "e07-rbac-a-check")],
                body,
            )
            .await?;
        assert!(
            st == StatusCode::FORBIDDEN || st == StatusCode::NOT_FOUND,
            "member direct API {method} {path} must be 403/404, got {st}: {resp}"
        );
    }

    env.teardown().await;
    Ok(())
}
