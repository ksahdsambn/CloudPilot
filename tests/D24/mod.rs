//! Stage D task D24 integration test suite (`UI-01`, `TRF-01..03`).
//!
//! Verifies zero `<SkeletonPage>` placeholders, zero production `devMocks`,
//! full view/route completeness, state-enum coverage, and OpenAPI parity.

use std::fs;
use std::path::{Path, PathBuf};

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("tests/ must live under workspace root")
        .to_path_buf()
}

fn collect_files_recursive(dir: &Path, out: &mut Vec<PathBuf>) {
    if let Ok(entries) = fs::read_dir(dir) {
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                collect_files_recursive(&path, out);
            } else {
                out.push(path);
            }
        }
    }
}

#[test]
fn d24_traffic_views_have_zero_skeleton_pages_and_zero_dev_mocks() {
    let root = repo_root();
    let traffic_dir = root.join("web/src/traffic");
    let mut files = Vec::new();
    collect_files_recursive(&traffic_dir, &mut files);
    assert!(!files.is_empty(), "web/src/traffic must contain files");

    for file in &files {
        let rel = file.strip_prefix(&root).unwrap();
        let is_test = rel.components().any(|c| c.as_os_str() == "__tests__");
        let content = fs::read_to_string(file)
            .unwrap_or_else(|e| panic!("failed to read {}: {e}", rel.display()));

        if !is_test {
            assert!(
                !content.contains("SkeletonPage"),
                "production traffic file {} must not reference SkeletonPage",
                rel.display()
            );
            assert!(
                !content.contains("devMocks") && !content.contains("dev_mocks"),
                "production traffic file {} must not contain devMocks",
                rel.display()
            );
        }
    }
}

#[test]
fn d24_traffic_routes_and_all_six_views_are_implemented() {
    let root = repo_root();
    let routes_ts = fs::read_to_string(root.join("web/src/traffic/routes.ts")).unwrap();

    let expected_routes_and_views = [
        ("/traffic", "TrafficOverviewView.vue"),
        ("/traffic/pools", "TrafficPoolsView.vue"),
        ("/traffic/pools/:id", "TrafficPoolDetailView.vue"),
        ("/traffic/rules", "TrafficRulesView.vue"),
        ("/traffic/breakers", "TrafficBreakersView.vue"),
        ("/traffic/countdowns", "TrafficCountdownsView.vue"),
    ];

    for (route_path, view_file) in expected_routes_and_views {
        assert!(
            routes_ts.contains(route_path),
            "routes.ts missing route {route_path}"
        );
        assert!(
            routes_ts.contains(view_file),
            "routes.ts missing view import {view_file}"
        );

        let view_path = root.join("web/src/traffic/views").join(view_file);
        let view_src = fs::read_to_string(&view_path)
            .unwrap_or_else(|e| panic!("missing view {}: {e}", view_path.display()));
        assert!(
            view_src.len() > 1500,
            "view {view_file} looks too small to be a full implementation"
        );
        assert!(
            view_src.contains("apiClient") || view_src.contains("trafficApi"),
            "view {view_file} must wire real trafficApi / apiClient"
        );
    }
}

#[test]
fn d24_openapi_and_state_enums_parity() {
    let root = repo_root();
    let openapi = fs::read_to_string(root.join("design/http/openapi.yaml")).unwrap();
    let schema_dts = fs::read_to_string(root.join("web/src/api/schema.d.ts")).unwrap();
    let traffic_api_ts = fs::read_to_string(root.join("web/src/traffic/api.ts")).unwrap();
    let helpers_ts = fs::read_to_string(root.join("web/src/traffic/helpers.ts")).unwrap();

    let required_endpoints = [
        "/api/v1/traffic/instances/{id}",
        "/api/v1/traffic/instances/{id}/buckets",
        "/api/v1/traffic/instances/{id}/export",
        "/api/v1/traffic/instances/{id}/refresh",
        "/api/v1/traffic/me/summary",
        "/api/v1/traffic/users/{user_id}/summary",
        "/api/v1/traffic/pools",
        "/api/v1/traffic/pools/{id}",
        "/api/v1/traffic/pools/{id}/ledger",
        "/api/v1/traffic/rules",
        "/api/v1/traffic/rules/{id}",
        "/api/v1/traffic/breaker-locks",
        "/api/v1/traffic/breaker-locks/{id}/release",
        "/api/v1/traffic/breaker-locks/{id}/controlled-start",
        "/api/v1/destruction-countdowns",
        "/api/v1/destruction-countdowns/{id}/cancel",
        "/api/v1/destruction-countdowns/{id}/extend",
    ];

    for ep in required_endpoints {
        assert!(openapi.contains(ep), "openapi.yaml missing {ep}");
        assert!(schema_dts.contains(ep), "schema.d.ts missing {ep}");
        assert!(traffic_api_ts.contains(ep), "traffic/api.ts missing {ep}");
    }

    let breaker_states = [
        "clear",
        "active",
        "re_stopping",
        "controlled_start_pending",
        "controlled_start_monitoring",
        "released",
    ];
    for st in breaker_states {
        assert!(
            helpers_ts.contains(st),
            "helpers.ts missing BreakerLockStatus variant {st}"
        );
    }

    let destruction_states = [
        "pending_pre_notice",
        "countdown_waiting",
        "pre_commit_verifying",
        "snapshotting_prereq",
        "committing",
        "deleting_cloud",
        "cleaning_up_dependents",
        "completed",
        "cancelled",
        "snapshot_failed_aborted",
        "waiting_manual_verification",
        "unknown_outcome_reconciling",
    ];
    for st in destruction_states {
        assert!(
            helpers_ts.contains(st),
            "helpers.ts missing DestructionState variant {st}"
        );
    }
}

#[test]
fn d24_http_route_stub_builds() {
    let _router = cp_http::routes::d24::router();
}
