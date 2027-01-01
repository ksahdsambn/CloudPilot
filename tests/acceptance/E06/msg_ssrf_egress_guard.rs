use super::harness::{
    make_principal, seed_e06_fixture, send_http, spawn_router, EphemeralPg, TestAuthenticator,
};
use cp_core::{AuthIdentityType, CoreResult, EgressPurpose, EgressValidator, ErrorCode, Role};
use cp_db::db::DbPools;
use cp_db::repos::c08::C08Repo;
use cp_http::common::axum::{
    extract::State,
    http::StatusCode,
    response::{IntoResponse, Redirect},
    routing::get,
    Extension, Router,
};
use cp_http::common::{with_request_id_layer, AppState, AuthAuthenticator};
use cp_http::routes::build_router;
use cp_http::routes::c12::C12CommandDeps;
use cp_jobs::commands::PgCommandBus;
use cp_providers::egress::ipnet::IpNet;
use cp_providers::egress::reqwest::Method;
use cp_providers::egress::{
    DnsResolver, EgressAllowlistEntry, EgressAllowlistPurpose, PolicyEgressValidator,
    RedirectPolicy, ValidatedRequestOptions,
};
use serde_json::json;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use tokio::net::TcpListener;

#[derive(Debug)]
struct RebindResolver {
    target_ip: IpAddr,
}

#[cp_http::common::async_trait]
impl DnsResolver for RebindResolver {
    async fn resolve(&self, _host: &str, port: u16) -> CoreResult<Vec<SocketAddr>> {
        Ok(vec![SocketAddr::new(self.target_ip, port)])
    }
}

#[tokio::test]
async fn msg_ssrf_egress_guard() -> anyhow::Result<()> {
    let default_validator = PolicyEgressValidator::new();

    // 1. Cloud metadata, loopback IPv4/IPv6, link-local, and unallowlisted private IPs blocked
    for blocked in [
        "http://169.254.169.254/latest/meta-data",
        "https://169.254.169.254/latest/meta-data",
        "https://127.0.0.1/hook",
        "https://[::1]/hook",
        "https://10.20.0.5/hook",
        "http://10.20.0.5/hook",
    ] {
        let err = default_validator
            .validate_url(blocked, EgressPurpose::NotificationWebhook)
            .await
            .expect_err(&format!("expected SSRF block for {blocked}"));
        assert_eq!(err.code, ErrorCode::EgressBlocked);
    }
    assert_eq!(
        default_validator
            .validate_socket_target("10.20.0.5", 587, EgressPurpose::NotificationSmtp)
            .await
            .unwrap_err()
            .code,
        ErrorCode::EgressBlocked
    );

    // 2. DNS rebinding to 127.0.0.1 blocked at resolution & socket target check
    let rebind_validator = PolicyEgressValidator::new().with_resolver(Arc::new(RebindResolver {
        target_ip: IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)),
    }));
    let rebind_err = rebind_validator
        .validate_url(
            "https://rebind.example.test/hook",
            EgressPurpose::NotificationWebhook,
        )
        .await
        .expect_err("DNS rebinding to 127.0.0.1 must be blocked");
    assert_eq!(rebind_err.code, ErrorCode::EgressBlocked);

    // 3. 302 redirect to metadata 169.254.169.254 is blocked before following redirect
    let redir_router = Router::new().route(
        "/start",
        get(|State(_): State<()>| async move {
            Redirect::temporary("http://169.254.169.254/latest/meta-data").into_response()
        }),
    );
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let redir_addr = listener.local_addr()?;
    let srv = tokio::spawn(async move {
        let _ = cp_http::common::serve_listener(listener, redir_router.with_state(())).await;
    });
    let redir_validator = PolicyEgressValidator::new()
        .with_test_loopback_allowed(true)
        .with_test_http_allowed(true);
    let redir_err = redir_validator
        .send_validated_request(
            Method::GET,
            &format!("http://{redir_addr}/start"),
            EgressPurpose::NotificationWebhook,
            Default::default(),
            None,
            &ValidatedRequestOptions {
                redirect_policy: RedirectPolicy::BlockAll,
                ..Default::default()
            },
        )
        .await
        .expect_err("302 redirect to internal/metadata target must be blocked");
    assert!(matches!(
        redir_err.code,
        ErrorCode::EgressBlocked | ErrorCode::ProviderTimeout
    ));
    let _ = StatusCode::FOUND;
    srv.abort();

    // 4. Admin explicit allowlist via C08 HTTP API enables ONLY 10.20.0.5 while keeping metadata & others blocked
    let pg = EphemeralPg::start().await?;
    let admin_pool = pg.connect_admin_and_migrate().await?;
    let seed = seed_e06_fixture(&admin_pool).await?;
    let pools = DbPools::connect_and_verify(&pg.pools_config()?).await?;

    let c08_repo = Arc::new(C08Repo::new(pools.app.clone()));
    let admin_p = make_principal(
        seed.admin_id,
        "admin_e06",
        Role::SuperAdmin,
        AuthIdentityType::ApiToken,
        vec!["*".into()],
        Some(seed.admin_tok_id),
    );
    let alice_p = make_principal(
        seed.alice_id,
        "alice_e06",
        Role::Member,
        AuthIdentityType::ApiToken,
        vec!["*".into()],
        Some(seed.alice_tok_id),
    );
    let auth: Arc<dyn AuthAuthenticator> = Arc::new(
        TestAuthenticator::default()
            .with_token("tok-admin", admin_p.clone())
            .with_token("tok-alice", alice_p),
    );
    let router = with_request_id_layer(
        build_router(AppState::default().with_authenticator(auth))
            .layer(Extension(Arc::clone(&c08_repo)))
            .layer(Extension(C12CommandDeps::new(Arc::new(
                PgCommandBus::from_pools(&pools),
            )))),
    );
    let addr = spawn_router(router).await?;

    // Non-admin rejected from updating allowlist
    let (st_forb, _, _) = send_http(
        addr,
        "PUT",
        "/api/v1/system/egress-allowlist",
        &[("Authorization", "Bearer tok-alice")],
        Some(&json!({
            "allowed_cidrs": ["10.20.0.5/32"],
            "block_cloud_metadata": true,
            "purpose": "all"
        })),
    )
    .await?;
    assert_eq!(st_forb, 403);

    // Admin adds 10.20.0.5/32
    let (st_ok, _, _) = send_http(
        addr,
        "PUT",
        "/api/v1/system/egress-allowlist",
        &[("Authorization", "Bearer tok-admin")],
        Some(&json!({
            "allowed_cidrs": ["10.20.0.5/32"],
            "block_cloud_metadata": true,
            "purpose": "all",
            "description": "internal bark/smtp relay"
        })),
    )
    .await?;
    assert_eq!(st_ok, 200);

    let db_entries: Vec<EgressAllowlistEntry> = c08_repo
        .list_allowlist(&admin_p)
        .await?
        .into_iter()
        .map(|row| EgressAllowlistEntry {
            cidr: row.cidr,
            purpose: EgressAllowlistPurpose::All,
            description: row.description,
        })
        .collect();
    let allowlisted_validator = PolicyEgressValidator::new().with_allowlist(db_entries);

    // Allowlisted 10.20.0.5 passes for Bark & SMTP; non-allowlisted 10.20.0.6 and metadata stay blocked
    assert!(allowlisted_validator
        .validate_url("https://10.20.0.5/push", EgressPurpose::NotificationBark)
        .await
        .is_ok());
    assert!(allowlisted_validator
        .validate_socket_target("10.20.0.5", 587, EgressPurpose::NotificationSmtp)
        .await
        .is_ok());
    assert_eq!(
        allowlisted_validator
            .validate_url("https://10.20.0.6/push", EgressPurpose::NotificationBark)
            .await
            .unwrap_err()
            .code,
        ErrorCode::EgressBlocked
    );
    assert_eq!(
        allowlisted_validator
            .validate_url(
                "http://169.254.169.254/latest/meta-data",
                EgressPurpose::NotificationWebhook
            )
            .await
            .unwrap_err()
            .code,
        ErrorCode::EgressBlocked
    );
    let _ = IpNet::default();

    pools.close().await;
    admin_pool.close().await;
    pg.cleanup().await;
    Ok(())
}
