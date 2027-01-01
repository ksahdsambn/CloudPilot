//! Stage B task B07 integration test suite (UI-01 Chinese Responsive Shell & Accessibility).

#[test]
fn b07_contract_stub_compiles() {
    let req_id = cp_core::RequestId::new();
    assert!(req_id.0.starts_with("req_"));
}

#[test]
fn b07_shell_contains_11_partitions_and_a11y_contracts() {
    let nav_ts = include_str!("../../web/src/shell/nav.ts");
    let expected_partitions = [
        "总览",
        "云账号",
        "服务器",
        "流量管理",
        "自动化",
        "DNS 管理",
        "费用中心",
        "通知中心",
        "用户管理",
        "日志中心",
        "系统与个人设置",
    ];
    for label in expected_partitions {
        assert!(
            nav_ts.contains(&format!("label: '{label}'")),
            "missing partition in nav.ts: {label}"
        );
    }

    let tokens_css = include_str!("../../web/src/styles/tokens.css");
    assert!(tokens_css.contains(":focus-visible"));
    assert!(tokens_css.contains(".cp-skip-link"));
    assert!(tokens_css.contains("min-height: 44px"));

    let confirm_modal = include_str!("../../web/src/shell/ConfirmDangerModal.vue");
    assert!(confirm_modal.contains("remove_monitoring"));
    assert!(confirm_modal.contains("AWS 实例仍将继续运行并产生云端费用"));
    assert!(confirm_modal.contains("确认销毁实例"));

    let reauth_modal = include_str!("../../web/src/shell/ReauthPromptModal.vue");
    assert!(reauth_modal.contains("5 分钟安全重认证"));

    let app_layout = include_str!("../../web/src/shell/AppLayout.vue");
    assert!(app_layout.contains("跳至主要内容"));
    assert!(app_layout.contains("sse-status-badge"));
    assert!(app_layout.contains("DataFreshnessBadge"));
    assert!(app_layout.contains("ErrorBanner"));
}
