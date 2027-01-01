use crate::harness::{repo_root, ApiSession, E07Env};
use chrono::Utc;
use cloudpilot::runtime::{Body, TowerServiceExt};
use cp_http::common::http::{Method as HttpMethod, Request, StatusCode as HttpStatusCode};
use cp_http::common::{AppState, X_REQUEST_ID_HEADER};
use cp_http::routes::build_router;
use cp_sim::reqwest::{Method, StatusCode};
use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use uuid::Uuid;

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
async fn api_openapi_contract_parity() -> anyhow::Result<()> {
    let root = repo_root();
    let openapi_path = root.join("design/http/openapi.yaml");
    let openapi = fs::read_to_string(&openapi_path)?;
    let schema_ts = fs::read_to_string(root.join("web/src/api/schema.d.ts"))?;
    let api_client_src = fs::read_to_string(root.join("web/src/api/client.ts"))?;

    // 1. Validate OpenAPI 3.1.0 contract essentials: auth examples, error codes, security schemes, and all 12 module tags.
    for required_section in [
        "openapi: 3.1.0",
        "SessionCookie:",
        "CsrfHeader:",
        "BearerToken:",
        "IdempotencyKey:",
        "XRequestId:",
        "ErrorResponse:",
        "Paginated",
        "example:",
        "RESOURCE_CONFLICT",
        "Unauthorized:",
        "Forbidden:",
        "NotFound:",
        "Conflict:",
        "UnprocessableEntity:",
        "TooManyRequests:",
    ] {
        assert!(
            openapi.contains(required_section),
            "design/http/openapi.yaml missing required contract element `{required_section}`"
        );
    }

    for tag in [
        "name: Auth",
        "name: Users",
        "name: Accounts",
        "name: Instances",
        "name: Traffic",
        "name: Automation",
        "name: DNS",
        "name: Cost",
        "name: Notifications",
        "name: Console",
        "name: Logs",
        "name: System",
    ] {
        assert!(
            openapi.contains(tag),
            "design/http/openapi.yaml missing module tag `{tag}`"
        );
    }

    // 2. Verify frontend client uses schema.d.ts types and has zero mock route interceptors.
    assert!(
        api_client_src.contains("schema.d.ts") || api_client_src.contains("./schema"),
        "web/src/api/client.ts must import generated schema types"
    );
    assert!(
        !api_client_src.contains("mockHandler") && !api_client_src.contains("msw"),
        "web/src/api/client.ts must not contain mock route handlers"
    );

    // 3. Verify 100% parity across frontend endpoints, openapi.yaml, schema.d.ts, and cp_http::routes::build_router.
    let endpoints = extract_frontend_endpoints(&root.join("web/src"));
    assert!(
        endpoints.len() >= 100,
        "expected >= 100 frontend endpoints, got {}",
        endpoints.len()
    );

    for (method_str, path_template) in &endpoints {
        assert!(
            openapi.contains(&format!("  {path_template}:")),
            "frontend endpoint {method_str} {path_template} missing from openapi.yaml"
        );
        assert!(
            schema_ts.contains(&format!("\"{path_template}\":")),
            "frontend endpoint {method_str} {path_template} missing from web/src/api/schema.d.ts"
        );

        let router = build_router(AppState::default());
        let method = HttpMethod::from_bytes(method_str.as_bytes())?;
        let uri = materialize_path(path_template);
        let req = Request::builder()
            .method(method)
            .uri(&uri)
            .body(Body::empty())?;
        let resp = router.oneshot(req).await?;
        let status = resp.status();
        assert!(
            status != HttpStatusCode::NOT_FOUND && status != HttpStatusCode::METHOD_NOT_ALLOWED,
            "route {method_str} {path_template} not mounted in live router (got {status})"
        );
    }

    // 4. Verify live AppRuntime HTTP responses adhere to OpenAPI response & error envelope schemas.
    let env = E07Env::start(Utc::now(), false).await?;
    let mut anon = ApiSession::new(env.base_url.clone())?;

    let (st_live, hdr_live, live_body) = anon
        .req_raw(Method::GET, "/api/v1/system/health/live", &[], None)
        .await?;
    assert_eq!(st_live, StatusCode::OK);
    assert_eq!(live_body["status"], "ok");
    let _ = hdr_live;

    let (st_ready, ready_body) = anon
        .req(Method::GET, "/api/v1/system/health/ready", &[], None)
        .await?;
    assert_eq!(st_ready, StatusCode::OK);
    assert_eq!(ready_body["status"], "ok");

    let (st_bs, hdr_bs, bs_body) = anon
        .req_raw(Method::GET, "/api/v1/auth/bootstrap/status", &[], None)
        .await?;
    assert_eq!(st_bs, StatusCode::OK);
    assert_eq!(bs_body["bootstrapped"], false);
    assert!(
        hdr_bs.get(X_REQUEST_ID_HEADER.as_str()).is_some(),
        "expected X-Request-Id header on bootstrap status"
    );

    // Bootstrap system so auth middleware returns 401 UNAUTHENTICATED (instead of 503 not initialized)
    let _ = env
        .bootstrap_admin("e07_oapi_admin", "AdminPass!2026#E07", false)
        .await?;

    let (st_unauth, hdr_unauth, err_body) = anon
        .req_raw(Method::GET, "/api/v1/instances", &[], None)
        .await?;
    assert_eq!(st_unauth, StatusCode::UNAUTHORIZED);
    assert!(
        err_body["code"].is_string(),
        "missing error code: {err_body}"
    );
    assert!(
        err_body["message"].is_string(),
        "missing error message: {err_body}"
    );
    assert!(
        err_body["request_id"].is_string(),
        "missing error request_id: {err_body}"
    );
    assert!(
        err_body["retryable"].is_boolean(),
        "missing error retryable: {err_body}"
    );
    assert!(
        hdr_unauth.get(X_REQUEST_ID_HEADER.as_str()).is_some(),
        "expected X-Request-Id on 401 response"
    );

    env.teardown().await;
    Ok(())
}
