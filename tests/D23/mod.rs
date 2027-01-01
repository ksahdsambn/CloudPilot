//! Stage D task D23 integration & contract parity test suite
//! (`UI-01`, `CF-02`..`CF-05`: Compute Console UI).

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("tests dir has repo root parent")
        .to_path_buf()
}

fn collect_files_recursive(dir: &Path, out: &mut Vec<PathBuf>) {
    if !dir.exists() {
        return;
    }
    for entry in fs::read_dir(dir).expect("read_dir") {
        let entry = entry.expect("dir entry");
        let path = entry.path();
        if path.is_dir() {
            collect_files_recursive(&path, out);
        } else {
            out.push(path);
        }
    }
}

#[test]
fn d23_contract_router_and_request_id() {
    let req_id = cp_core::RequestId::new();
    assert!(req_id.0.starts_with("req_"));
    let _router = cp_http::routes::d23::router();
}

#[test]
fn d23_compute_views_have_zero_skeleton_page_placeholders() {
    let root = repo_root();
    let views_dir = root.join("web/src/compute/views");
    let expected_views = [
        "InstancesView.vue",
        "InstanceCreateView.vue",
        "InstanceDetailView.vue",
        "TemplatesView.vue",
        "SshKeysView.vue",
        "FirewallsView.vue",
        "SnapshotsView.vue",
        "StaticIpsView.vue",
        "DisksView.vue",
    ];

    for view in expected_views {
        let path = views_dir.join(view);
        assert!(path.exists(), "missing compute view: {}", path.display());
        let content = fs::read_to_string(&path).expect("read view");
        assert!(
            !content.contains("SkeletonPage"),
            "view {} still references SkeletonPage placeholder",
            view
        );
        assert!(
            content.len() > 1_000,
            "view {} appears unexpectedly small ({} bytes)",
            view,
            content.len()
        );
    }
}

#[test]
fn d23_zero_production_dev_mocks_in_compute() {
    let root = repo_root();
    let compute_dir = root.join("web/src/compute");
    let mut files = Vec::new();
    collect_files_recursive(&compute_dir, &mut files);
    assert!(
        !files.is_empty(),
        "web/src/compute must contain source files"
    );

    for path in files {
        let rel = path.strip_prefix(&compute_dir).expect("relative path");
        let rel_str = rel.to_string_lossy();
        if rel_str.starts_with("__tests__") {
            continue;
        }
        let lower_name = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("")
            .to_ascii_lowercase();
        assert!(
            !lower_name.contains("devmock")
                && !lower_name.contains("dev_mock")
                && !lower_name.contains("fixture"),
            "production compute file must not be a mock/fixture: {}",
            rel_str
        );

        let content = fs::read_to_string(&path).expect("read compute file");
        assert!(
            !content.contains("devMocks") && !content.contains("dev_mocks"),
            "production compute file {} must not reference devMocks",
            rel_str
        );
    }
}

#[test]
fn d23_routes_and_ui_matrix_parity() {
    let root = repo_root();
    let routes_src =
        fs::read_to_string(root.join("web/src/compute/routes.ts")).expect("read compute/routes.ts");
    let ui_matrix =
        fs::read_to_string(root.join("design/http/ui-matrix.md")).expect("read ui-matrix.md");

    let expected_routes = [
        ("/instances", "./views/InstancesView.vue"),
        ("/instances/create", "./views/InstanceCreateView.vue"),
        ("/instances/:id", "./views/InstanceDetailView.vue"),
        ("/templates", "./views/TemplatesView.vue"),
        ("/ssh-keys", "./views/SshKeysView.vue"),
        ("/firewalls", "./views/FirewallsView.vue"),
        ("/snapshots", "./views/SnapshotsView.vue"),
        ("/static-ips", "./views/StaticIpsView.vue"),
        ("/disks", "./views/DisksView.vue"),
    ];

    for (route_path, view_import) in expected_routes {
        assert!(
            routes_src.contains(route_path),
            "compute/routes.ts missing route {}",
            route_path
        );
        assert!(
            routes_src.contains(view_import),
            "compute/routes.ts missing view import {}",
            view_import
        );
        assert!(
            ui_matrix.contains(route_path),
            "design/http/ui-matrix.md missing route {}",
            route_path
        );
        let view_disk_path = root
            .join("web/src/compute")
            .join(view_import.trim_start_matches("./"));
        assert!(
            view_disk_path.exists(),
            "route target view missing on disk: {}",
            view_disk_path.display()
        );
    }
}

#[test]
fn d23_api_paths_match_openapi_contract() {
    let root = repo_root();
    let api_src =
        fs::read_to_string(root.join("web/src/compute/api.ts")).expect("read compute/api.ts");
    let openapi_src =
        fs::read_to_string(root.join("design/http/openapi.yaml")).expect("read openapi.yaml");

    let mut openapi_paths = BTreeSet::new();
    for line in openapi_src.lines() {
        let trimmed = line.trim_end();
        if let Some(rest) = trimmed.strip_prefix("  /api/v1/") {
            if let Some(path_only) = rest.strip_suffix(':') {
                openapi_paths.insert(format!("/api/v1/{}", path_only));
            }
        }
    }
    assert!(
        !openapi_paths.is_empty(),
        "failed to extract /api/v1/* paths from openapi.yaml"
    );

    let mut checked_count = 0usize;
    let mut rest = api_src.as_str();
    while let Some(idx) = rest.find("'/api/v1/") {
        let after_quote = &rest[idx + 1..];
        let end = after_quote
            .find('\'')
            .expect("closing single quote for /api/v1/ path");
        let path = &after_quote[..end];
        assert!(
            openapi_paths.contains(path),
            "compute/api.ts calls {} which is not present in design/http/openapi.yaml",
            path
        );
        checked_count += 1;
        rest = &after_quote[end + 1..];
    }

    assert!(
        checked_count >= 40,
        "expected >= 40 OpenAPI endpoint bindings in compute/api.ts, found {}",
        checked_count
    );
}

#[test]
fn d23_unmonitor_vs_destroy_separation_and_confirmation_tokens() {
    let root = repo_root();
    let instances_vue = fs::read_to_string(root.join("web/src/compute/views/InstancesView.vue"))
        .expect("read InstancesView.vue");
    let detail_vue = fs::read_to_string(root.join("web/src/compute/views/InstanceDetailView.vue"))
        .expect("read InstanceDetailView.vue");
    let static_ips_vue = fs::read_to_string(root.join("web/src/compute/views/StaticIpsView.vue"))
        .expect("read StaticIpsView.vue");
    let disks_vue = fs::read_to_string(root.join("web/src/compute/views/DisksView.vue"))
        .expect("read DisksView.vue");

    for (name, src) in [
        ("InstancesView.vue", &instances_vue),
        ("InstanceDetailView.vue", &detail_vue),
    ] {
        assert!(
            src.contains("remove_monitoring"),
            "{} must handle remove_monitoring",
            name
        );
        assert!(src.contains("destroy"), "{} must handle destroy", name);
        assert!(
            src.contains("ConfirmDangerModal"),
            "{} must use ConfirmDangerModal",
            name
        );
        assert!(
            src.contains("acquireComputeConfirmationToken"),
            "{} must acquire confirmation token on destructive operations",
            name
        );
        assert!(
            src.contains("DisabledActionHint"),
            "{} must render DisabledActionHint for role/lock guards",
            name
        );
    }

    for (name, src) in [
        ("StaticIpsView.vue", &static_ips_vue),
        ("DisksView.vue", &disks_vue),
    ] {
        assert!(
            src.contains("ConfirmDangerModal"),
            "{} must use ConfirmDangerModal",
            name
        );
        assert!(
            src.contains("acquireComputeConfirmationToken"),
            "{} must acquire confirmation token on destructive operations",
            name
        );
    }
}
