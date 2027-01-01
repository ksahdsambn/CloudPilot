//! Stage C task C10 integration & contract smoke test suite.
//!
//! Verifies frontend access/users/quotas/accounts views and frozen `cp_core` / OpenAPI contracts.

use std::fs;
use std::path::{Path, PathBuf};

use cp_core::{PermissionCapability, PermissionCheckStatus, RequestId, Role};

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("tests crate must reside under repo root")
        .to_path_buf()
}

#[test]
fn c10_contract_stub_compiles() {
    let req_id = RequestId::new();
    assert!(req_id.0.starts_with("req_"));
}

#[test]
fn c10_access_views_and_routes_exist_without_skeleton_placeholders() {
    let root = repo_root();
    let views_dir = root.join("web/src/access/views");

    let expected_views = [
        "BootstrapView.vue",
        "LoginView.vue",
        "InviteAcceptView.vue",
        "PasswordResetView.vue",
        "SecuritySettingsView.vue",
        "UsersView.vue",
        "UserDetailView.vue",
        "InvitationsView.vue",
        "QuotasView.vue",
        "AccountsView.vue",
        "AccountDetailView.vue",
        "UnassignedResourcesView.vue",
        "OwnershipTransfersView.vue",
    ];

    for view in expected_views {
        let path = views_dir.join(view);
        assert!(path.exists(), "missing access view: {}", path.display());
        let content = fs::read_to_string(&path).expect("read view");
        assert!(
            !content.contains("<SkeletonPage"),
            "view {view} still uses SkeletonPage placeholder"
        );
    }

    let routes_src =
        fs::read_to_string(root.join("web/src/access/routes.ts")).expect("read routes.ts");
    for route_path in [
        "/bootstrap",
        "/login",
        "/invite/accept",
        "/password-reset",
        "/accounts",
        "/accounts/unassigned",
        "/accounts/:id",
        "/users",
        "/users/invitations",
        "/users/transfers",
        "/users/:id",
        "/settings/security",
        "/settings/quotas",
    ] {
        assert!(
            routes_src.contains(route_path),
            "routes.ts missing route {route_path}"
        );
    }

    assert!(
        !root.join("web/src/access/devMocks.ts").exists(),
        "devMocks.ts must be removed once C13 wires the live API"
    );
    let api_src =
        fs::read_to_string(root.join("web/src/access/api.ts")).expect("read access/api.ts");
    assert!(
        !api_src.contains("USE_DEV_MOCKS") && !api_src.contains("isDevMocksEnabled"),
        "web/src/access/api.ts must not contain dev mock fallbacks"
    );
}

#[test]
fn c10_openapi_and_core_enums_match_access_frontend_contract() {
    let root = repo_root();
    let openapi =
        fs::read_to_string(root.join("design/http/openapi.yaml")).expect("read openapi.yaml");
    let schema_ts =
        fs::read_to_string(root.join("web/src/api/schema.d.ts")).expect("read schema.d.ts");

    let required_paths = [
        "/api/v1/auth/bootstrap/status",
        "/api/v1/auth/bootstrap",
        "/api/v1/auth/login",
        "/api/v1/auth/mfa/verify",
        "/api/v1/auth/reauth",
        "/api/v1/auth/confirmations",
        "/api/v1/auth/mfa/totp/setup",
        "/api/v1/auth/mfa/recovery-codes/regenerate",
        "/api/v1/auth/passkeys",
        "/api/v1/auth/sessions",
        "/api/v1/users",
        "/api/v1/users/{id}/quotas",
        "/api/v1/me/quotas",
        "/api/v1/invitations",
        "/api/v1/invitations/accept",
        "/api/v1/accounts",
        "/api/v1/accounts/{id}/credentials",
        "/api/v1/accounts/{id}/permissions",
        "/api/v1/accounts/{id}/regions",
        "/api/v1/accounts/{id}/sync",
        "/api/v1/unassigned-resources",
        "/api/v1/unassigned-resources/{id}/claim",
        "/api/v1/ownership-transfers/preview",
        "/api/v1/ownership-transfers",
        "/api/v1/search",
    ];

    for p in required_paths {
        assert!(openapi.contains(p), "openapi.yaml missing {p}");
        assert!(schema_ts.contains(p), "schema.d.ts missing {p}");
    }

    // Verify cp_core 3-role RBAC & 9-category IAM probe enums serialize to expected wire strings
    assert_eq!(Role::SuperAdmin.as_api_str(), "super_admin");
    assert_eq!(Role::Member.as_api_str(), "member");
    assert_eq!(Role::Readonly.as_api_str(), "readonly");

    assert_eq!(PermissionCheckStatus::Verified.as_db_str(), "verified");
    assert_eq!(PermissionCheckStatus::Missing.as_db_str(), "missing");
    assert_eq!(PermissionCheckStatus::Unverified.as_db_str(), "unverified");

    let caps = [
        PermissionCapability::Discovery,
        PermissionCapability::Monitoring,
        PermissionCapability::Create,
        PermissionCapability::Lifecycle,
        PermissionCapability::Delete,
        PermissionCapability::Network,
        PermissionCapability::Dns,
        PermissionCapability::Billing,
        PermissionCapability::AutoDestroyScoped,
    ];
    let serialized: Vec<String> = caps
        .iter()
        .map(|c| {
            serde_json::to_string(c)
                .unwrap()
                .trim_matches('"')
                .to_string()
        })
        .collect();
    let helpers_src =
        fs::read_to_string(root.join("web/src/access/helpers.ts")).expect("read helpers.ts");
    for cap_str in serialized {
        assert!(
            helpers_src.contains(&cap_str),
            "helpers.ts missing permission category {cap_str}"
        );
    }
}
