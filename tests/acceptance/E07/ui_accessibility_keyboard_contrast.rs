use crate::harness::{BrowserRpc, E07Env};
use chrono::Utc;

const WCAG_AUDIT_JS: &str = r#"(() => {
    function parseRgb(str) {
        if (!str || str === 'transparent') return null;
        const m = str.match(/rgba?\((\d+),\s*(\d+),\s*(\d+)(?:,\s*([\d.]+))?\)/);
        if (!m) return null;
        const a = m[4] === undefined ? 1 : parseFloat(m[4]);
        return { r: +m[1], g: +m[2], b: +m[3], a };
    }
    function effectiveBg(el) {
        let cur = el;
        while (cur && cur.nodeType === 1) {
            const bg = parseRgb(getComputedStyle(cur).backgroundColor);
            if (bg && bg.a > 0.85) return bg;
            cur = cur.parentElement;
        }
        return { r: 248, g: 250, b: 252, a: 1 };
    }
    function lum(c) {
        const toLin = (v) => {
            const s = v / 255;
            return s <= 0.03928 ? s / 12.92 : Math.pow((s + 0.055) / 1.055, 2.4);
        };
        return 0.2126 * toLin(c.r) + 0.7152 * toLin(c.g) + 0.0722 * toLin(c.b);
    }
    function contrast(fg, bg) {
        const l1 = lum(fg), l2 = lum(bg);
        return (Math.max(l1, l2) + 0.05) / (Math.min(l1, l2) + 0.05);
    }

    const issues = [];
    // Check visible buttons have accessible names and sufficient contrast
    for (const btn of document.querySelectorAll('button, a.cp-btn')) {
        const st = getComputedStyle(btn);
        if (st.display === 'none' || st.visibility === 'hidden' || btn.offsetParent === null) continue;
        const name = (btn.getAttribute('aria-label') || btn.innerText || '').trim();
        if (!name) {
            issues.push('button missing accessible name: ' + btn.outerHTML.slice(0, 120));
        }
        if (!btn.disabled) {
            const fg = parseRgb(st.color);
            const bg = effectiveBg(btn);
            if (fg && bg) {
                const ratio = contrast(fg, bg);
                if (ratio < 4.5) {
                    issues.push(`low button contrast ${ratio.toFixed(2)} on "${name}" (fg=${st.color}, bg=rgb(${bg.r},${bg.g},${bg.b}))`);
                }
            }
        }
    }

    // Check visible form inputs have accessible labels
    for (const inp of document.querySelectorAll('input, select, textarea')) {
        if (inp.type === 'hidden') continue;
        const st = getComputedStyle(inp);
        if (st.display === 'none' || st.visibility === 'hidden' || inp.offsetParent === null) continue;
        const id = inp.getAttribute('id');
        const hasForLabel = id ? Boolean(document.querySelector(`label[for="${CSS.escape(id)}"]`)) : false;
        const hasWrappingLabel = Boolean(inp.closest('label'));
        const hasAria = Boolean(inp.getAttribute('aria-label') || inp.getAttribute('aria-labelledby') || inp.getAttribute('placeholder'));
        if (!hasForLabel && !hasWrappingLabel && !hasAria) {
            issues.push('form control missing label: ' + inp.outerHTML.slice(0, 120));
        }
    }

    // Check body text contrast
    const bodySt = getComputedStyle(document.body);
    const bodyRatio = contrast(parseRgb(bodySt.color), effectiveBg(document.body));
    if (bodyRatio < 4.5) {
        issues.push(`low body contrast ${bodyRatio.toFixed(2)}`);
    }

    return { ok: issues.length === 0, issues, bodyRatio: Number(bodyRatio.toFixed(2)) };
})()"#;

#[tokio::test]
async fn ui_accessibility_keyboard_contrast() -> anyhow::Result<()> {
    let env = E07Env::start(Utc::now(), true).await?;
    let (mut admin, _) = env
        .bootstrap_admin("e07_a11y_admin", "AdminPass!2026#E07", false)
        .await?;

    let acc_id = env.create_mode1_account(&mut admin, "e07-a11y-m1").await?;
    let (user_a_id, mut user_a) = env
        .create_user(&mut admin, "e07_a11y_a", "member", "UserAPass!2026#E07")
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
    let inst = env
        .create_instance_api(&mut user_a, &acc_id, "us-east-1", "e07-a11y-vm", false)
        .await?;
    let inst_id = inst["id"].as_str().unwrap().to_string();

    let mut browser = BrowserRpc::spawn_desktop().await?;

    // 1. Keyboard navigation + focus-visible + contrast on /login
    browser.navigate(&format!("{}/login", env.base_url)).await?;
    browser
        .wait_for_selector("[data-testid=\"login-form\"]")
        .await?;
    let login_audit = browser.eval(WCAG_AUDIT_JS).await?;
    assert_eq!(
        login_audit["ok"].as_bool(),
        Some(true),
        "login a11y audit: {login_audit}"
    );

    // Tab until we hit #login-identifier, verify focus-visible outline
    let mut reached_identifier = false;
    for _ in 0..8 {
        browser.dispatch_key("Tab", false).await?;
        let active_id = browser.eval("document.activeElement?.id || ''").await?;
        if active_id.as_str() == Some("login-identifier") {
            reached_identifier = true;
            break;
        }
    }
    assert!(reached_identifier, "Tab must reach #login-identifier");

    let focus_style = browser
        .eval(
            "(() => {
                const el = document.activeElement;
                const st = getComputedStyle(el);
                return {
                    matchesFocusVisible: el.matches(':focus-visible'),
                    outlineStyle: st.outlineStyle,
                    outlineWidth: st.outlineWidth,
                };
            })()",
        )
        .await?;
    assert_eq!(
        focus_style["matchesFocusVisible"].as_bool(),
        Some(true),
        "keyboard focus must match :focus-visible: {focus_style}"
    );
    assert_ne!(
        focus_style["outlineStyle"].as_str(),
        Some("none"),
        ":focus-visible must render a visible outline: {focus_style}"
    );

    // 2. Login and verify semantic landmarks (<nav>, <main>) + ArrowDown/ArrowUp nav keyboard support
    browser
        .login(&env.base_url, "e07_a11y_a", "UserAPass!2026#E07", None)
        .await?;
    browser
        .wait_for_selector("[data-testid=\"overview-page\"]")
        .await?;

    let landmarks = browser
        .eval(
            "({
                hasMain: Boolean(document.querySelector('main')),
                hasNav: Boolean(document.querySelector('nav')),
                hasSkipLink: Boolean(document.querySelector('.cp-skip-link')),
            })",
        )
        .await?;
    assert_eq!(landmarks["hasMain"].as_bool(), Some(true), "{landmarks}");
    assert_eq!(landmarks["hasNav"].as_bool(), Some(true), "{landmarks}");
    assert_eq!(
        landmarks["hasSkipLink"].as_bool(),
        Some(true),
        "{landmarks}"
    );

    let ov_audit = browser.eval(WCAG_AUDIT_JS).await?;
    assert_eq!(
        ov_audit["ok"].as_bool(),
        Some(true),
        "overview a11y audit: {ov_audit}"
    );

    // Focus first nav link and test ArrowDown / ArrowUp across distinct nav items
    browser
        .eval("document.querySelector('nav a[href]')?.focus()")
        .await?;
    let first_text = browser
        .eval("document.activeElement?.innerText?.trim() || ''")
        .await?;
    browser.dispatch_key("ArrowDown", false).await?;
    let second_text = browser
        .eval("document.activeElement?.innerText?.trim() || ''")
        .await?;
    assert_ne!(first_text, second_text, "ArrowDown must move focus in nav");
    browser.dispatch_key("ArrowUp", false).await?;
    let back_text = browser
        .eval("document.activeElement?.innerText?.trim() || ''")
        .await?;
    assert_eq!(back_text, first_text, "ArrowUp must return focus in nav");

    // 3. On /instances & /instances/{id}, verify contrast + keyboard-opened modal focus trap + Escape close
    browser
        .navigate(&format!("{}/instances", env.base_url))
        .await?;
    browser
        .wait_for_selector("[data-testid=\"instances-view\"]")
        .await?;
    let insts_audit = browser.eval(WCAG_AUDIT_JS).await?;
    assert_eq!(
        insts_audit["ok"].as_bool(),
        Some(true),
        "instances a11y audit: {insts_audit}"
    );

    browser
        .navigate(&format!("{}/instances/{inst_id}", env.base_url))
        .await?;
    browser
        .wait_for_selector("[data-testid=\"detail-unmonitor-btn\"]")
        .await?;
    let detail_audit = browser.eval(WCAG_AUDIT_JS).await?;
    assert_eq!(
        detail_audit["ok"].as_bool(),
        Some(true),
        "instance detail a11y audit: {detail_audit}"
    );

    // Focus unmonitor button and activate with Enter
    browser
        .eval("document.querySelector('[data-testid=\"detail-unmonitor-btn\"]')?.focus()")
        .await?;
    browser.dispatch_key("Enter", false).await?;
    browser
        .wait_for_selector("[data-testid=\"confirm-remove-monitoring-btn\"]")
        .await?;

    let modal_aria = browser
        .eval(
            "(() => {
                const dlg = document.querySelector('[role=\"dialog\"]');
                return {
                    exists: Boolean(dlg),
                    ariaModal: dlg?.getAttribute('aria-modal'),
                    insideDialog: dlg?.contains(document.activeElement),
                };
            })()",
        )
        .await?;
    assert_eq!(modal_aria["exists"].as_bool(), Some(true), "{modal_aria}");
    assert_eq!(
        modal_aria["ariaModal"].as_str(),
        Some("true"),
        "{modal_aria}"
    );

    // Tab multiple times and verify focus stays trapped inside [role="dialog"]
    for _ in 0..6 {
        browser.dispatch_key("Tab", false).await?;
        let trapped = browser
            .eval("Boolean(document.querySelector('[role=\"dialog\"]')?.contains(document.activeElement))")
            .await?;
        assert_eq!(
            trapped.as_bool(),
            Some(true),
            "Tab escaped modal focus trap"
        );
    }

    // Escape closes modal and restores focus to trigger button
    browser.dispatch_key("Escape", false).await?;
    browser
        .wait_for(
            "!document.querySelector('[role=\"dialog\"]')",
            5000,
            "Escape closed modal",
        )
        .await?;
    let restored = browser
        .eval("document.activeElement?.getAttribute('data-testid')")
        .await?;
    assert_eq!(restored.as_str(), Some("detail-unmonitor-btn"));

    browser.assert_clean_diagnostics(false).await?;
    browser.quit().await;
    env.teardown().await;
    Ok(())
}
