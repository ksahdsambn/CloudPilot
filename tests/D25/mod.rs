//! Stage D task D25 integration test suite (`UI-01`, `SCH-01`, `BAK-01`, `JOB-01`..`JOB-03`).
//!
//! Verifies zero `<SkeletonPage>` placeholders, zero production `devMocks`,
//! automation route-to-view parity, 9 `JobStatus` state coverage, and OpenAPI endpoint parity.

use std::fs;
use std::path::{Path, PathBuf};

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("tests/ parent is repo root")
        .to_path_buf()
}

fn collect_non_test_files(dir: &Path, out: &mut Vec<PathBuf>) {
    let entries = fs::read_dir(dir).expect("read automation dir");
    for entry in entries.flatten() {
        let path = entry.path();
        if path.file_name().and_then(|n| n.to_str()) == Some("__tests__") {
            continue;
        }
        if path.is_dir() {
            collect_non_test_files(&path, out);
        } else {
            out.push(path);
        }
    }
}

#[test]
fn d25_contract_stub_compiles() {
    let req_id = cp_core::RequestId::new();
    assert!(req_id.0.starts_with("req_"));
}

#[test]
fn d25_automation_views_have_zero_skeleton_and_zero_dev_mocks() {
    let root = repo_root();
    let auto_dir = root.join("web/src/automation");
    let views_dir = auto_dir.join("views");

    let expected_views = [
        "SchedulesView.vue",
        "SnapshotPoliciesView.vue",
        "IpRotationView.vue",
        "LocksView.vue",
        "JobsView.vue",
        "JobDetailView.vue",
    ];

    for view in expected_views {
        let path = views_dir.join(view);
        assert!(path.exists(), "missing automation view: {}", path.display());
        let content = fs::read_to_string(&path).expect("read view");
        assert!(
            !content.contains("SkeletonPage"),
            "view {} still contains SkeletonPage placeholder",
            view
        );
        assert!(
            !content.trim().is_empty(),
            "view {} must not be empty",
            view
        );
    }

    let mut prod_files = Vec::new();
    collect_non_test_files(&auto_dir, &mut prod_files);
    assert!(!prod_files.is_empty());

    for file in prod_files {
        let content = fs::read_to_string(&file).expect("read automation file");
        assert!(
            !content.contains("devMocks"),
            "production file {} must not reference devMocks",
            file.display()
        );
        assert!(
            !content.contains("MOCK_"),
            "production file {} must not contain test mock constants",
            file.display()
        );
    }

    assert!(
        !auto_dir.join("devMocks.ts").exists(),
        "production devMocks.ts must not exist in web/src/automation/"
    );
}

#[test]
fn d25_automation_routes_and_openapi_parity() {
    let root = repo_root();
    let routes_src =
        fs::read_to_string(root.join("web/src/automation/routes.ts")).expect("read routes.ts");
    let api_src = fs::read_to_string(root.join("web/src/automation/api.ts")).expect("read api.ts");
    let helpers_src =
        fs::read_to_string(root.join("web/src/automation/helpers.ts")).expect("read helpers.ts");
    let openapi_src =
        fs::read_to_string(root.join("design/http/openapi.yaml")).expect("read openapi.yaml");
    let schema_ts =
        fs::read_to_string(root.join("web/src/api/schema.d.ts")).expect("read schema.d.ts");

    let expected_routes = [
        ("/automation/schedules", "./views/SchedulesView.vue"),
        (
            "/automation/snapshot-policies",
            "./views/SnapshotPoliciesView.vue",
        ),
        ("/automation/ip-rotation", "./views/IpRotationView.vue"),
        ("/automation/locks", "./views/LocksView.vue"),
        ("/automation/jobs", "./views/JobsView.vue"),
        ("/automation/jobs/:id", "./views/JobDetailView.vue"),
    ];
    for (route_path, view_import) in expected_routes {
        assert!(
            routes_src.contains(route_path),
            "routes.ts missing path {}",
            route_path
        );
        assert!(
            routes_src.contains(view_import),
            "routes.ts missing view import {}",
            view_import
        );
    }

    let expected_endpoints = [
        "/api/v1/schedules",
        "/api/v1/schedules/{id}",
        "/api/v1/schedules/preview",
        "/api/v1/schedules/{id}/pause",
        "/api/v1/schedules/{id}/resume",
        "/api/v1/schedules/{id}/run-now",
        "/api/v1/schedules/{id}/extend",
        "/api/v1/snapshot-policies",
        "/api/v1/snapshot-policies/{id}",
        "/api/v1/snapshots",
        "/api/v1/ip-rotation-policies",
        "/api/v1/ip-rotation-policies/{id}",
        "/api/v1/maintenance-locks",
        "/api/v1/maintenance-locks/{id}/release",
        "/api/v1/jobs",
        "/api/v1/jobs/{id}",
        "/api/v1/jobs/{id}/cancel",
        "/api/v1/jobs/{id}/retry",
        "/api/v1/jobs/{id}/resolve-unknown",
        "/api/v1/batches",
        "/api/v1/batches/{id}",
        "/api/v1/batches/{id}/cancel-pending",
        "/api/v1/batches/{id}/retry-failed",
        "/api/v1/instances",
        "/api/v1/instances/{id}/actions",
        "/api/v1/system/maintenance",
        "/api/v1/auth/confirmations",
    ];
    for ep in expected_endpoints {
        assert!(
            api_src.contains(ep),
            "web/src/automation/api.ts missing endpoint {}",
            ep
        );
        assert!(
            openapi_src.contains(&format!("  {}:", ep)),
            "openapi.yaml missing endpoint {}",
            ep
        );
        assert!(
            schema_ts.contains(&format!("\"{}\":", ep)),
            "schema.d.ts missing endpoint {}",
            ep
        );
    }

    let job_statuses = [
        "queued",
        "running",
        "waiting_cloud",
        "waiting_verification",
        "retrying",
        "succeeded",
        "failed",
        "cancelled",
        "unknown_outcome",
    ];
    for st in job_statuses {
        assert!(
            helpers_src.contains(st),
            "helpers.ts missing JobStatus {}",
            st
        );
        assert!(
            openapi_src.contains(&format!("- {}", st)),
            "openapi.yaml missing JobStatus {}",
            st
        );
    }
}
