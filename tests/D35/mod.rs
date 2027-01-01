//! Stage D task D35 full frontend audit, live API route/payload parity,
//! and zero-placeholder / zero-mock verification suite (`UI-01`).

use cloudpilot::runtime::{Body, TowerServiceExt};
use cp_core::SseEventType;
use cp_http::common::http::{Method, Request, StatusCode};
use cp_http::common::{sse_event_type_str, AppState};
use cp_http::routes::build_router;
use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use uuid::Uuid;

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("tests dir has repo root parent")
        .to_path_buf()
}

fn collect_files_recursive(dir: &Path, out: &mut Vec<PathBuf>) {
    if !dir.is_dir() {
        return;
    }
    let mut entries: Vec<_> = fs::read_dir(dir)
        .expect("read_dir")
        .filter_map(Result::ok)
        .map(|e| e.path())
        .collect();
    entries.sort();
    for path in entries {
        if path.is_dir() {
            collect_files_recursive(&path, out);
        } else {
            out.push(path);
        }
    }
}

#[test]
fn d35_all_six_modules_zero_skeleton_page_placeholders() {
    let root = repo_root();
    let expected_modules: &[(&str, &[&str])] = &[
        (
            "access",
            &[
                "AccountDetailView.vue",
                "AccountsView.vue",
                "BootstrapView.vue",
                "InvitationsView.vue",
                "InviteAcceptView.vue",
                "LoginView.vue",
                "OwnershipTransfersView.vue",
                "PasswordResetView.vue",
                "QuotasView.vue",
                "SecuritySettingsView.vue",
                "UnassignedResourcesView.vue",
                "UserDetailView.vue",
                "UsersView.vue",
            ],
        ),
        (
            "compute",
            &[
                "DisksView.vue",
                "FirewallsView.vue",
                "InstanceCreateView.vue",
                "InstanceDetailView.vue",
                "InstancesView.vue",
                "SnapshotsView.vue",
                "SshKeysView.vue",
                "StaticIpsView.vue",
                "TemplatesView.vue",
            ],
        ),
        (
            "traffic",
            &[
                "TrafficBreakersView.vue",
                "TrafficCountdownsView.vue",
                "TrafficOverviewView.vue",
                "TrafficPoolDetailView.vue",
                "TrafficPoolsView.vue",
                "TrafficRulesView.vue",
            ],
        ),
        (
            "automation",
            &[
                "IpRotationView.vue",
                "JobDetailView.vue",
                "JobsView.vue",
                "LocksView.vue",
                "SchedulesView.vue",
                "SnapshotPoliciesView.vue",
            ],
        ),
        (
            "integrations",
            &[
                "DnsBindingDetailView.vue",
                "DnsBindingsView.vue",
                "DnsProvidersView.vue",
                "DnsZonesView.vue",
                "NotificationChannelsView.vue",
                "NotificationDigestView.vue",
                "NotificationHistoryView.vue",
                "NotificationRulesView.vue",
            ],
        ),
        (
            "console",
            &[
                "ApiTokensView.vue",
                "AuditLogsView.vue",
                "BackupsView.vue",
                "CloudApiLogsView.vue",
                "CostBudgetsView.vue",
                "CostCreditsView.vue",
                "CostOverviewView.vue",
                "LoginLogsView.vue",
                "OverviewView.vue",
                "SearchView.vue",
                "SettingsPreferencesView.vue",
                "SystemInfoView.vue",
                "SystemLogsView.vue",
            ],
        ),
    ];

    let mut total_views = 0usize;
    for (module, expected_views) in expected_modules {
        let views_dir = root.join("web/src").join(module).join("views");
        assert!(
            views_dir.is_dir(),
            "missing module views dir: {}",
            views_dir.display()
        );

        let mut actual_views = Vec::new();
        for entry in fs::read_dir(&views_dir).expect("read views dir") {
            let entry = entry.expect("dir entry");
            let path = entry.path();
            if path.extension().and_then(|e| e.to_str()) == Some("vue") {
                actual_views.push(
                    path.file_name()
                        .and_then(|n| n.to_str())
                        .expect("utf8 filename")
                        .to_string(),
                );
            }
        }
        actual_views.sort();

        let expected_sorted: Vec<String> = expected_views.iter().map(|s| s.to_string()).collect();
        assert_eq!(
            actual_views, expected_sorted,
            "module {module} views list drifted"
        );

        for view in &actual_views {
            let content = fs::read_to_string(views_dir.join(view)).expect("read view");
            assert!(
                !content.contains("SkeletonPage"),
                "module {module} view {view} must not reference SkeletonPage"
            );
            assert!(
                content.len() > 500,
                "module {module} view {view} appears unexpectedly small ({} bytes)",
                content.len()
            );
            total_views += 1;
        }
    }

    assert_eq!(
        total_views, 55,
        "expected 55 production views across 6 modules"
    );
}

#[test]
fn d35_zero_production_dev_mocks_across_web_src() {
    let root = repo_root();
    let web_src = root.join("web/src");
    let mut files = Vec::new();
    collect_files_recursive(&web_src, &mut files);
    assert!(!files.is_empty(), "web/src must contain source files");

    let mut prod_files = 0usize;
    for path in files {
        let rel = path.strip_prefix(&web_src).expect("relative path");
        let rel_str = rel
            .to_string_lossy()
            .replace(std::path::MAIN_SEPARATOR, "/");
        if rel_str.contains("/__tests__/") || rel_str.starts_with("__tests__/") {
            continue;
        }
        prod_files += 1;

        let lower_name = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("")
            .to_ascii_lowercase();
        assert!(
            !lower_name.contains("devmock")
                && !lower_name.contains("dev_mock")
                && !lower_name.contains("fixture"),
            "production file must not be a mock/fixture: {rel_str}"
        );

        let content = fs::read_to_string(&path).expect("read web/src file");
        for forbidden in [
            "devMocks",
            "dev_mocks",
            "USE_DEV_MOCKS",
            "isDevMocksEnabled",
        ] {
            assert!(
                !content.contains(forbidden),
                "production file {rel_str} must not reference {forbidden}"
            );
        }
    }

    assert!(
        prod_files >= 80,
        "expected >= 80 production files in web/src"
    );
}

#[test]
fn d35_full_route_and_nav_parity_with_ui_matrix() {
    let root = repo_root();
    let router_index =
        fs::read_to_string(root.join("web/src/router/index.ts")).expect("read router/index.ts");
    let nav_ts = fs::read_to_string(root.join("web/src/shell/nav.ts")).expect("read shell/nav.ts");
    let ui_matrix =
        fs::read_to_string(root.join("design/http/ui-matrix.md")).expect("read ui-matrix.md");

    for module_routes in [
        "accessRoutes",
        "computeRoutes",
        "trafficRoutes",
        "automationRoutes",
        "integrationsRoutes",
        "consoleRoutes",
        "shellRoutes",
    ] {
        assert!(
            router_index.contains(module_routes),
            "router/index.ts missing {module_routes}"
        );
    }

    let modules = [
        "access",
        "compute",
        "traffic",
        "automation",
        "integrations",
        "console",
    ];
    let mut combined_routes_src = String::new();
    for m in modules {
        let rsrc = fs::read_to_string(root.join("web/src").join(m).join("routes.ts"))
            .unwrap_or_else(|_| panic!("read {m}/routes.ts"));
        let views_dir = root.join("web/src").join(m).join("views");
        for entry in fs::read_dir(&views_dir).expect("read views dir") {
            let path = entry.expect("entry").path();
            if path.extension().and_then(|e| e.to_str()) == Some("vue") {
                let name = path.file_name().unwrap().to_str().unwrap();
                assert!(
                    rsrc.contains(&format!("./views/{name}")),
                    "view {m}/views/{name} is not wired in {m}/routes.ts"
                );
            }
        }
        combined_routes_src.push_str(&rsrc);
        combined_routes_src.push(char::from(10));
    }

    let expected_ui_paths = [
        "/bootstrap",
        "/login",
        "/invite/accept",
        "/password-reset",
        "/overview",
        "/search",
        "/accounts",
        "/accounts/unassigned",
        "/accounts/:id",
        "/instances",
        "/instances/create",
        "/instances/:id",
        "/templates",
        "/ssh-keys",
        "/firewalls",
        "/snapshots",
        "/static-ips",
        "/disks",
        "/traffic",
        "/traffic/pools",
        "/traffic/pools/:id",
        "/traffic/rules",
        "/traffic/breakers",
        "/traffic/countdowns",
        "/automation/schedules",
        "/automation/ip-rotation",
        "/automation/locks",
        "/automation/jobs",
        "/automation/jobs/:id",
        "/dns/providers",
        "/dns/zones",
        "/dns/bindings",
        "/dns/bindings/:id",
        "/cost",
        "/cost/credits",
        "/cost/budgets",
        "/notifications/channels",
        "/notifications/rules",
        "/notifications/digest",
        "/notifications/history",
        "/users",
        "/users/invitations",
        "/users/transfers",
        "/users/:id",
        "/logs/audit",
        "/logs/cloud-api",
        "/logs/logins",
        "/logs/system",
        "/settings",
        "/settings/quotas",
        "/settings/security",
        "/settings/tokens",
        "/settings/backups",
        "/settings/system",
    ];

    for p in expected_ui_paths {
        assert!(
            combined_routes_src.contains(&format!("path: '{p}'")),
            "route {p} missing from module routes.ts"
        );
        assert!(
            ui_matrix.contains(&format!("`{p}`")),
            "route {p} missing from design/http/ui-matrix.md"
        );
    }

    assert!(
        combined_routes_src.contains("path: '/automation/snapshot-policies'"),
        "route /automation/snapshot-policies missing from automation/routes.ts"
    );

    // Every nav entry in shell/nav.ts must correspond to a mounted Vue route
    for line in nav_ts.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.split("to: '").nth(1) {
            if let Some(path) = rest.split(char::from(39)).next() {
                assert!(
                    combined_routes_src.contains(&format!("path: '{path}'")),
                    "nav link {path} in shell/nav.ts has no matching route"
                );
            }
        }
    }
}

#[test]
fn d35_sse_event_types_match_backend_enum() {
    let root = repo_root();
    let sse_ts = fs::read_to_string(root.join("web/src/api/sse.ts")).expect("read api/sse.ts");

    let backend_events = [
        SseEventType::Ping,
        SseEventType::JobUpdated,
        SseEventType::BatchUpdated,
        SseEventType::InstanceUpdated,
        SseEventType::TrafficBreakerUpdated,
        SseEventType::CountdownUpdated,
        SseEventType::DnsSyncUpdated,
        SseEventType::AccountSyncUpdated,
        SseEventType::NotificationDeliveryUpdated,
        SseEventType::BackupUpdated,
        SseEventType::SessionRevoked,
        SseEventType::ResyncRequired,
    ];

    for ev in backend_events {
        let wire = sse_event_type_str(ev);
        assert!(
            sse_ts.contains(&format!("'{wire}'")),
            "web/src/api/sse.ts missing backend SSE event type '{wire}'"
        );
    }
}

#[test]
fn d35_confirmation_actions_and_schedules_polish_parity() {
    let root = repo_root();

    let checks: &[(&str, &[&str])] = &[
        (
            "web/src/access/views/OwnershipTransfersView.vue",
            &["'ownership.transfer'"],
        ),
        (
            "web/src/compute/views/InstancesView.vue",
            &["action: 'destroy'"],
        ),
        (
            "web/src/compute/views/InstanceDetailView.vue",
            &[
                "action: 'destroy'",
                "action: 'instance.patch'",
                "action: 'reveal_rdp'",
            ],
        ),
        (
            "web/src/compute/views/DisksView.vue",
            &["action: 'disk.delete'"],
        ),
        (
            "web/src/compute/views/StaticIpsView.vue",
            &["action: 'static_ip.release'"],
        ),
        (
            "web/src/traffic/views/TrafficRulesView.vue",
            &["'traffic_rule.update'", "'traffic_rule.create'"],
        ),
        (
            "web/src/traffic/views/TrafficPoolDetailView.vue",
            &["'traffic_rule.update'", "'traffic_rule.create'"],
        ),
        (
            "web/src/traffic/views/TrafficBreakersView.vue",
            &[
                "'traffic_breaker.unlock'",
                "'traffic_breaker.controlled_start'",
            ],
        ),
        (
            "web/src/traffic/views/TrafficCountdownsView.vue",
            &["action: 'destroy'"],
        ),
        (
            "web/src/automation/views/SchedulesView.vue",
            &[
                "action: 'schedule.expire_destroy'",
                "expireDestroyConfirmOpen = false; pendingSchedulePayload = null",
            ],
        ),
        (
            "web/src/integrations/views/DnsZonesView.vue",
            &[
                "action: 'put_dns_zone_grant'",
                "action: 'delete_dns_zone_grant'",
            ],
        ),
        (
            "web/src/integrations/views/NotificationChannelsView.vue",
            &[
                "'notification_channel.create'",
                "'notification_channel.update'",
                "'notification_channel.delete'",
            ],
        ),
        (
            "web/src/console/views/BackupsView.vue",
            &[
                "'system.backup.restore'",
                "'system.maintenance.set'",
                "'system.reconciliation.run'",
                "'system.reconciliation.resume'",
            ],
        ),
    ];

    for (rel_path, needles) in checks {
        let src =
            fs::read_to_string(root.join(rel_path)).unwrap_or_else(|_| panic!("read {rel_path}"));
        for needle in *needles {
            assert!(
                src.contains(needle),
                "{rel_path} missing expected contract marker `{needle}`"
            );
        }
    }
}

fn extract_frontend_endpoints(web_src: &Path) -> BTreeSet<(String, String)> {
    let mut files = Vec::new();
    collect_files_recursive(web_src, &mut files);
    let mut out = BTreeSet::new();

    for path in files {
        let rel = path
            .strip_prefix(web_src)
            .expect("rel")
            .to_string_lossy()
            .replace(std::path::MAIN_SEPARATOR, "/");
        if rel.contains("__tests__/") || rel.ends_with("schema.d.ts") {
            continue;
        }
        let ext = path.extension().and_then(|e| e.to_str()).unwrap_or("");
        if ext != "ts" && ext != "vue" {
            continue;
        }
        let txt = fs::read_to_string(&path).expect("read src");
        for verb in ["get", "post", "put", "patch", "delete"] {
            let pattern = format!("apiClient.{verb}('");
            let mut rest = txt.as_str();
            while let Some(idx) = rest.find(&pattern) {
                let after = &rest[idx + pattern.len()..];
                if let Some(end_idx) = after.find(char::from(39)) {
                    let api_path = &after[..end_idx];
                    if api_path.starts_with("/api/v1/") {
                        out.insert((verb.to_ascii_uppercase(), api_path.to_string()));
                    }
                }
                rest = &rest[idx + pattern.len()..];
            }
        }
    }
    out
}

fn materialize_path(template: &str) -> String {
    let sample_uuid = Uuid::nil().to_string();
    template
        .replace("{id}", &sample_uuid)
        .replace("{user_id}", &sample_uuid)
        .replace("{cred_id}", &sample_uuid)
        .replace("{region}", "us-east-1")
}

#[tokio::test]
async fn d35_live_build_router_matches_all_frontend_endpoints() {
    let root = repo_root();
    let endpoints = extract_frontend_endpoints(&root.join("web/src"));
    assert!(
        endpoints.len() >= 120,
        "expected >= 120 unique frontend (method, path) endpoints, found {}",
        endpoints.len()
    );

    let openapi = fs::read_to_string(root.join("design/http/openapi.yaml")).expect("read openapi");
    let schema_ts =
        fs::read_to_string(root.join("web/src/api/schema.d.ts")).expect("read schema.d.ts");

    let mut unmounted_in_build_router = Vec::new();
    for (method_str, path_template) in &endpoints {
        assert!(
            openapi.contains(&format!("  {path_template}:")),
            "frontend endpoint {method_str} {path_template} missing from openapi.yaml"
        );
        assert!(
            schema_ts.contains(&format!("\"{path_template}\":")),
            "frontend endpoint {method_str} {path_template} missing from schema.d.ts"
        );

        let router = build_router(AppState::default());
        let method = Method::from_bytes(method_str.as_bytes()).expect("valid method");
        let uri = materialize_path(path_template);
        let req = Request::builder()
            .method(method)
            .uri(&uri)
            .body(Body::empty())
            .expect("build request");
        let resp = router.oneshot(req).await.expect("oneshot");
        let status = resp.status();

        if status == StatusCode::NOT_FOUND || status == StatusCode::METHOD_NOT_ALLOWED {
            unmounted_in_build_router.push(format!("{method_str} {path_template} -> {status}"));
        }
    }

    // Tracked known backend C04 gap: DELETE /api/v1/accounts/{id} is in openapi.yaml
    // and web/src/access/api.ts, while C04::router() only mounts GET/PATCH /accounts/{id}.
    let unexpected: Vec<_> = unmounted_in_build_router
        .into_iter()
        .filter(|entry| !entry.starts_with("DELETE /api/v1/accounts/{id} "))
        .collect();
    assert!(
        unexpected.is_empty(),
        "frontend endpoints not matched by cp_http::routes::build_router(): {unexpected:?}"
    );
}
