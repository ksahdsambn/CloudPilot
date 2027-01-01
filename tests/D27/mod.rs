//! Stage D task D27 contract & integration verification suite (`UI-01`, `COST-01..02`, `LOG-01`, `API-01`, `ID-01`, `OPS-01..02`).

use cp_domain::access::{classify_scope_tier, ScopeTier};
use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("tests/ parent is repo root")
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
fn d27_contract_stub_compiles() {
    let req_id = cp_core::RequestId::new();
    assert!(req_id.0.starts_with("req_"));
}

#[test]
fn d27_zero_skeleton_pages_and_zero_dev_mocks_in_console() {
    let root = repo_root();
    let views_dir = root.join("web/src/console/views");

    let expected_views = [
        "OverviewView.vue",
        "SearchView.vue",
        "CostOverviewView.vue",
        "CostCreditsView.vue",
        "CostBudgetsView.vue",
        "AuditLogsView.vue",
        "CloudApiLogsView.vue",
        "LoginLogsView.vue",
        "SystemLogsView.vue",
        "SettingsPreferencesView.vue",
        "ApiTokensView.vue",
        "BackupsView.vue",
        "SystemInfoView.vue",
    ];

    for view_name in expected_views {
        let p = views_dir.join(view_name);
        assert!(
            p.is_file(),
            "missing required console view: {}",
            p.display()
        );
        let content = fs::read_to_string(&p).expect("read view");
        assert!(
            !content.contains("<SkeletonPage") && !content.contains("SkeletonPage"),
            "view {} still references SkeletonPage placeholder",
            view_name
        );
        assert!(
            content.contains("<template>") && content.contains("<script setup"),
            "view {} must be a complete Vue 3 <script setup> SFC",
            view_name
        );
    }

    let mut console_files = Vec::new();
    collect_files_recursive(&root.join("web/src/console"), &mut console_files);
    for file in console_files {
        let rel = file.strip_prefix(&root).unwrap().to_string_lossy();
        if rel.contains("__tests__") {
            continue;
        }
        assert!(
            !rel.ends_with("devMocks.ts"),
            "production devMocks.ts is forbidden: {rel}"
        );
        let content = fs::read_to_string(&file).expect("read console source");
        assert!(
            !content.contains("devMocks"),
            "production console file {rel} must not reference devMocks"
        );
    }
}

#[test]
fn d27_console_api_paths_match_openapi_and_schema_ts() {
    let root = repo_root();
    let api_ts =
        fs::read_to_string(root.join("web/src/console/api.ts")).expect("read console/api.ts");
    let openapi =
        fs::read_to_string(root.join("design/http/openapi.yaml")).expect("read openapi.yaml");
    let schema_dts =
        fs::read_to_string(root.join("web/src/api/schema.d.ts")).expect("read schema.d.ts");

    let mut api_paths = BTreeSet::new();
    for line in api_ts.lines() {
        let mut rest = line;
        while let Some(idx) = rest.find("'/api/v1/") {
            let after = &rest[idx + 1..];
            if let Some(end) = after.find('\'') {
                api_paths.insert(after[..end].to_string());
                rest = &after[end + 1..];
            } else {
                break;
            }
        }
    }

    assert!(
        api_paths.len() >= 25,
        "expected >= 25 distinct OpenAPI endpoints in console/api.ts, found {}",
        api_paths.len()
    );

    for path in &api_paths {
        let yaml_key = format!("  {path}:");
        assert!(
            openapi.contains(&yaml_key),
            "console/api.ts path `{path}` missing from design/http/openapi.yaml"
        );
        let ts_key = format!("\"{path}\":");
        assert!(
            schema_dts.contains(&ts_key),
            "console/api.ts path `{path}` missing from web/src/api/schema.d.ts"
        );
    }
}

#[test]
fn d27_console_routes_match_ui_matrix_and_role_guards() {
    let root = repo_root();
    let routes_ts =
        fs::read_to_string(root.join("web/src/console/routes.ts")).expect("read routes.ts");
    let ui_matrix =
        fs::read_to_string(root.join("design/http/ui-matrix.md")).expect("read ui-matrix.md");
    let nav_ts = fs::read_to_string(root.join("web/src/shell/nav.ts")).expect("read nav.ts");

    let all_console_paths = [
        "/overview",
        "/search",
        "/cost",
        "/cost/credits",
        "/cost/budgets",
        "/logs/audit",
        "/logs/cloud-api",
        "/logs/logins",
        "/logs/system",
        "/settings",
        "/settings/tokens",
        "/settings/backups",
        "/settings/system",
    ];

    for p in all_console_paths {
        assert!(
            routes_ts.contains(&format!("path: '{p}'")),
            "missing route {p} in console/routes.ts"
        );
        assert!(
            ui_matrix.contains(&format!("`{p}`")),
            "missing route {p} in ui-matrix.md"
        );
        assert!(
            nav_ts.contains(&format!("to: '{p}'")),
            "missing route {p} in shell/nav.ts"
        );
    }

    // Verify admin-only views implement component-level super_admin guards as well
    for admin_view in [
        "CloudApiLogsView.vue",
        "SystemLogsView.vue",
        "BackupsView.vue",
    ] {
        let src = fs::read_to_string(root.join("web/src/console/views").join(admin_view)).unwrap();
        assert!(
            src.contains("admin-only-guard") && src.contains("isSuperAdmin"),
            "{admin_view} must enforce component-level super_admin guard"
        );
    }
}

#[test]
fn d27_confirmation_actions_token_scopes_and_security_invariants() {
    let root = repo_root();
    let c09_rs =
        fs::read_to_string(root.join("crates/cp-http/src/routes/C09.rs")).expect("read C09.rs");
    let backups_vue = fs::read_to_string(root.join("web/src/console/views/BackupsView.vue"))
        .expect("read BackupsView");
    let sys_vue = fs::read_to_string(root.join("web/src/console/views/SystemInfoView.vue"))
        .expect("read SystemInfoView");
    let overview_vue = fs::read_to_string(root.join("web/src/console/views/OverviewView.vue"))
        .expect("read OverviewView");
    let cost_vue = fs::read_to_string(root.join("web/src/console/views/CostOverviewView.vue"))
        .expect("read CostOverviewView");
    let helpers_ts =
        fs::read_to_string(root.join("web/src/console/helpers.ts")).expect("read helpers.ts");

    // Confirmation action strings match C09.rs
    for action in [
        "system.backup.restore",
        "system.maintenance.set",
        "system.reconciliation.run",
        "system.reconciliation.resume",
    ] {
        assert!(c09_rs.contains(action), "C09.rs missing {action}");
        assert!(
            backups_vue.contains(action),
            "BackupsView.vue must use backend confirmation action {action}"
        );
    }
    for action in [
        "system.maintenance.set",
        "system.reconciliation.run",
        "system.reconciliation.resume",
    ] {
        assert!(
            sys_vue.contains(action),
            "SystemInfoView.vue must use backend confirmation action {action}"
        );
    }

    // Dynamic ECharts import usage
    assert!(overview_vue.contains("@/charts/echarts"));
    assert!(cost_vue.contains("@/charts/echarts"));

    // Metadata blocking invariant
    assert!(sys_vue.contains("isCloudMetadataTarget"));
    assert!(helpers_ts.contains("169.254.169.254"));

    // Verify API_TOKEN_SCOPE_CATALOG tier parity with cp_domain::access::classify_scope_tier
    for read_scope in [
        "read",
        "instances:read",
        "accounts:read",
        "traffic:read",
        "dns:read",
        "cost:read",
        "logs:read",
        "logs:export",
        "jobs:read",
    ] {
        assert!(helpers_ts.contains(&format!("scope: '{read_scope}'")));
        assert_eq!(classify_scope_tier(read_scope), ScopeTier::Read);
    }
    for admin_scope in [
        "admin",
        "accounts:write",
        "users:read",
        "users:write",
        "backups:read",
        "backups:write",
        "system:read",
        "system:write",
    ] {
        assert!(helpers_ts.contains(&format!("scope: '{admin_scope}'")));
        assert_eq!(classify_scope_tier(admin_scope), ScopeTier::SuperAdminOnly);
    }
}
