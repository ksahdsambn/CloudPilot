//! Stage D task D26 integration test suite.
//!
//! Verifies Integrations UI (DNS Providers/Zones/Bindings/Diff & Notification Channels/Rules/Digest/History):
//! - Zero `<SkeletonPage>` placeholders and zero production `devMocks`
//! - 100% route parity between `web/src/integrations/routes.ts`, `web/src/shell/nav.ts`, and view files
//! - 100% OpenAPI parity between `design/http/openapi.yaml` (`/api/v1/dns/*`, `/api/v1/notifications/*`) and `web/src/integrations/api.ts`
//! - Coverage of all 5 DNS providers and 5 notification channels

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("tests crate parent is repo root")
        .to_path_buf()
}

fn collect_files_recursive(dir: &Path, out: &mut Vec<PathBuf>) {
    let entries =
        fs::read_dir(dir).unwrap_or_else(|e| panic!("failed to read {}: {e}", dir.display()));
    for entry in entries.flatten() {
        let p = entry.path();
        if p.is_dir() {
            if p.file_name().and_then(|n| n.to_str()) == Some("__tests__") {
                continue;
            }
            collect_files_recursive(&p, out);
        } else {
            out.push(p);
        }
    }
}

#[test]
fn d26_integrations_have_zero_skeleton_and_zero_dev_mocks() {
    let root = repo_root();
    let integrations_dir = root.join("web/src/integrations");
    let mut files = Vec::new();
    collect_files_recursive(&integrations_dir, &mut files);
    assert!(
        !files.is_empty(),
        "expected files under web/src/integrations"
    );

    let mut view_count = 0usize;
    for file in &files {
        let content = fs::read_to_string(file)
            .unwrap_or_else(|e| panic!("failed to read {}: {e}", file.display()));
        assert!(
            !content.contains("SkeletonPage"),
            "SkeletonPage placeholder found in {}",
            file.display()
        );
        assert!(
            !content.contains("devMocks") && !content.contains("DEV_MOCK"),
            "Production dev mock reference found in {}",
            file.display()
        );
        if file.extension().and_then(|e| e.to_str()) == Some("vue")
            && file
                .parent()
                .and_then(|p| p.file_name())
                .and_then(|n| n.to_str())
                == Some("views")
        {
            view_count += 1;
            assert!(
                content.len() > 800,
                "Expected full implementation in {}, got {} bytes",
                file.display(),
                content.len()
            );
        }
    }
    assert_eq!(
        view_count, 8,
        "Expected all 8 integrations views to be implemented"
    );
}

#[test]
fn d26_routes_and_nav_parity() {
    let root = repo_root();
    let routes_ts = fs::read_to_string(root.join("web/src/integrations/routes.ts"))
        .expect("read integrations/routes.ts");
    let nav_ts = fs::read_to_string(root.join("web/src/shell/nav.ts")).expect("read shell/nav.ts");

    let expected_views = [
        "DnsProvidersView.vue",
        "DnsZonesView.vue",
        "DnsBindingsView.vue",
        "DnsBindingDetailView.vue",
        "NotificationChannelsView.vue",
        "NotificationRulesView.vue",
        "NotificationDigestView.vue",
        "NotificationHistoryView.vue",
    ];
    for view in expected_views {
        assert!(
            routes_ts.contains(view),
            "routes.ts should reference {view}"
        );
        let view_path = root.join("web/src/integrations/views").join(view);
        assert!(
            view_path.exists(),
            "Missing view file {}",
            view_path.display()
        );
    }

    let expected_nav_paths = [
        "/dns/providers",
        "/dns/zones",
        "/dns/bindings",
        "/notifications/channels",
        "/notifications/rules",
        "/notifications/digest",
        "/notifications/history",
    ];
    for p in expected_nav_paths {
        assert!(nav_ts.contains(p), "nav.ts missing {p}");
        assert!(routes_ts.contains(p), "routes.ts missing {p}");
    }
}

#[test]
fn d26_openapi_dns_and_notifications_parity() {
    let root = repo_root();
    let openapi =
        fs::read_to_string(root.join("design/http/openapi.yaml")).expect("read openapi.yaml");
    let api_ts = fs::read_to_string(root.join("web/src/integrations/api.ts"))
        .expect("read integrations/api.ts");

    let mut openapi_paths = BTreeSet::new();
    for line in openapi.lines() {
        let trimmed = line.trim_end();
        if let Some(rest) = trimmed.strip_prefix("  /api/v1/") {
            if let Some(path_no_colon) = rest.strip_suffix(':') {
                let full = format!("/api/v1/{path_no_colon}");
                if full.starts_with("/api/v1/dns/") || full.starts_with("/api/v1/notifications/") {
                    openapi_paths.insert(full);
                }
            }
        }
    }

    assert!(
        openapi_paths.len() >= 18,
        "Expected >= 18 DNS & Notifications OpenAPI paths, found {}",
        openapi_paths.len()
    );

    for path in &openapi_paths {
        assert!(
            api_ts.contains(path),
            "integrations/api.ts is missing OpenAPI endpoint {path}"
        );
    }

    // Verify Re-auth + X-Confirmation-Token support in api.ts
    assert!(
        api_ts.contains("/api/v1/auth/confirmations") && api_ts.contains("confirmationToken"),
        "integrations/api.ts must wire Re-auth + X-Confirmation-Token"
    );
}

#[test]
fn d26_supports_all_five_dns_providers_and_five_notification_channels() {
    let root = repo_root();
    let helpers_ts = fs::read_to_string(root.join("web/src/integrations/helpers.ts"))
        .expect("read integrations/helpers.ts");

    for provider in [
        "cloudflare",
        "route53",
        "alidns",
        "dnspod",
        "custom_webhook",
    ] {
        assert!(
            helpers_ts.contains(provider),
            "helpers.ts missing DNS provider {provider}"
        );
    }
    for channel in ["telegram", "bark", "email", "discord", "custom_webhook"] {
        assert!(
            helpers_ts.contains(channel),
            "helpers.ts missing Notification channel {channel}"
        );
    }
}

#[test]
fn d26_http_route_stub_compiles() {
    let _router = cp_http::routes::d26::router();
    let req_id = cp_core::RequestId::new();
    assert!(req_id.0.starts_with("req_"));
}
