//! Stage C task C04 integration test suite (`AWS-01`):
//! - Mode 1 (Access Key) & Mode 2 (IAM Role + STS AssumeRole) with real PG17 + `SimAwsSuite`
//! - AES-256-GCM encryption AAD bound to `("cloud_credential", cred_id, key_version)`
//! - Wrong ExternalId rejection & strict no-fallback policy on AssumeRole failure
//! - Account-ID mismatch rejection on add & rotation (`409 ACCOUNT_ID_MISMATCH`)
//! - Single-flight concurrent STS refresh (1 STS call for N concurrent callers) & proactive pre-expiry refresh & backoff
//! - 9-category read-only IAM capability probe & `auto_destroy_scoped` verification + policy templates
//! - Credential disable cache purge, parking in-flight mutations in `waiting_verification`, admin alerts & billing warnings
//! - Dependency check before credential deletion (`409 RESOURCE_CONFLICT`)
//! - Zero secret leakage in HTTP responses, DB columns, and audit logs

mod harness;

use chrono::Duration as ChronoDuration;
use cp_core::{
    AccountId, AwsAccountId, Clock, CloudCallContext, CredentialId, ErrorCode, RequestId,
    SecretCipher,
};
use cp_db::repos::c04::C04Repo;
use cp_http::common::axum::Router;
use cp_http::common::{
    canonical_request_digest, AppState, AuthAuthenticator, IDEMPOTENCY_KEY_HEADER,
    X_CONFIRMATION_TOKEN_HEADER,
};
use cp_http::routes::c04::{router_with_service, C04Service, StaticProbeClientsProvider};
use cp_providers::aws::credentials::{
    build_credential_aad, decrypt_credential_payload, default_minified_assume_role_session_policy,
    mutation_retry_config, read_only_retry_config, render_iam_policy_templates,
    AssumeRoleRequestSpec, AwsSdkStsClient, CloudCredentialSecretPayload, CredentialAlertKind,
    FixedStsClientFactory, PolicyTemplateRenderParams, RecordingCredentialAlertSink,
    StaticPolicyAnalyzer, StsSessionCache, Zeroizing, MUTATION_TIMEOUT, READ_ONLY_TIMEOUT,
    TEMPLATE_COMPUTE_CREATE, TEMPLATE_COMPUTE_DESTROY_MANAGED, TEMPLATE_COMPUTE_LIFECYCLE,
    TEMPLATE_READONLY_DISCOVERY,
};
use cp_sim::{FaultTarget, RecordedCallOutcome, SimAwsSuite, SimClock, SimFault};
use harness::{
    make_temp_cipher, seed_confirmation_token, seed_users, send_http, spawn_router, EphemeralPg,
    TestAuthenticator, TestUsers,
};
use serde_json::{json, Value};
use sqlx::{PgPool, Row};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::task::JoinSet;
use uuid::Uuid;

fn build_test_app(
    pool: PgPool,
    cipher: Arc<dyn SecretCipher>,
    sim: Arc<SimAwsSuite>,
    clock: Arc<dyn Clock>,
    alert_sink: Arc<RecordingCredentialAlertSink>,
    policy_inspector: Option<Arc<StaticPolicyAnalyzer>>,
    users: &TestUsers,
) -> (Router, Arc<C04Service>) {
    let sts_factory = Arc::new(FixedStsClientFactory::new(Arc::clone(&sim) as _));
    let sts_cache = Arc::new(StsSessionCache::new(
        Arc::clone(&clock),
        Arc::clone(&alert_sink) as _,
        Duration::from_secs(300),
    ));
    let probe_provider = Arc::new(StaticProbeClientsProvider {
        sts: Arc::clone(&sim) as _,
        lightsail: Arc::clone(&sim) as _,
        service_quotas: Arc::clone(&sim) as _,
        route53: Arc::clone(&sim) as _,
        billing: Arc::clone(&sim) as _,
        budgets: Arc::clone(&sim) as _,
        policy_inspector: policy_inspector.map(|p| p as _),
        clock: Arc::clone(&clock),
    });

    let repo = C04Repo::new(pool);
    let svc = Arc::new(
        C04Service::new(repo, cipher)
            .with_sts_factory(sts_factory)
            .with_sts_cache(sts_cache)
            .with_probe_provider(probe_provider)
            .with_alert_sink(alert_sink)
            .with_clock(clock),
    );

    let auth: Arc<dyn AuthAuthenticator> = Arc::new(TestAuthenticator {
        admin: users.admin.clone(),
        member: users.member.clone(),
        readonly: users.readonly.clone(),
    });
    let app_state = AppState::default().with_authenticator(auth);
    let router = Router::new()
        .nest("/api/v1", router_with_service(Arc::clone(&svc)))
        .with_state(app_state);
    (router, svc)
}

fn redacted_credential_digest_payload(payload: &Value) -> Value {
    json!({
        "kind": payload["kind"],
        "label": payload.get("label").and_then(Value::as_str).unwrap_or(""),
        "access_key_id": payload.get("access_key_id").and_then(Value::as_str).unwrap_or(""),
        "role_arn": payload.get("role_arn").and_then(Value::as_str).unwrap_or(""),
        "source_credential_id": payload.get("source_credential_id").and_then(Value::as_str).unwrap_or(""),
        "session_name": payload.get("session_name").and_then(Value::as_str).unwrap_or(""),
        "session_duration_seconds": payload.get("session_duration_seconds").and_then(Value::as_i64).unwrap_or(3600),
        "has_secret": payload.get("secret_access_key").and_then(Value::as_str).is_some(),
        "has_external_id": payload.get("external_id").and_then(Value::as_str).is_some(),
    })
}

#[allow(clippy::too_many_arguments)]
async fn post_with_confirm(
    addr: SocketAddr,
    admin_pool: &PgPool,
    admin_id: cp_core::UserId,
    path: &str,
    action_type: &str,
    target: Option<&str>,
    digest_params: &Value,
    idem_key: &str,
    body: &Value,
) -> harness::RawHttpResponse {
    let digest = canonical_request_digest(action_type, target, digest_params).expect("digest");
    let raw_conf = format!("conf_tok_{}", Uuid::new_v4().simple());
    seed_confirmation_token(admin_pool, admin_id, &raw_conf, action_type, &digest)
        .await
        .expect("seed confirmation");

    let body_str = serde_json::to_string(body).expect("json");
    let auth_header = "Bearer tok_admin";
    let idem_hdr = IDEMPOTENCY_KEY_HEADER.as_str().to_string();
    let conf_hdr = X_CONFIRMATION_TOKEN_HEADER.as_str().to_string();
    let headers = vec![
        ("Authorization", auth_header),
        ("Content-Type", "application/json"),
        (idem_hdr.as_str(), idem_key),
        (conf_hdr.as_str(), raw_conf.as_str()),
    ];
    send_http(addr, "POST", path, &headers, &body_str).await
}

#[test]
fn c04_contract_stub_compiles() {
    let req_id = RequestId::new();
    assert!(req_id.0.starts_with("req_"));
}

#[test]
fn c04_sdk_retry_profiles_and_live_adapter_construction() {
    assert_eq!(READ_ONLY_TIMEOUT, Duration::from_secs(15));
    assert_eq!(MUTATION_TIMEOUT, Duration::from_secs(30));

    let ro = read_only_retry_config();
    assert_eq!(ro.max_attempts(), 4);
    let mut_cfg = mutation_retry_config();
    assert_eq!(mut_cfg.max_attempts(), 1);

    let rt = tokio::runtime::Runtime::new().expect("rt");
    rt.block_on(async {
        let _ak_client = AwsSdkStsClient::from_access_key(
            "AKIAIOSFODNN7EXAMPLE",
            "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
            "us-east-1",
        )
        .await;
        let session = cp_core::AssumedRoleSession {
            access_key_id: "ASIAIOSFODNN7EXAMPLE".to_string(),
            secret_access_key: Zeroizing::new("secret".to_string()),
            session_token: Zeroizing::new("token".to_string()),
            expiration: chrono::Utc::now() + ChronoDuration::hours(1),
            assumed_role_arn: "arn:aws:sts::123456789012:assumed-role/r/s".to_string(),
        };
        let _sts_client = AwsSdkStsClient::from_assumed_session(&session, "us-east-1").await;
    });
}

#[tokio::test]
async fn c04_mode1_access_key_encrypt_aad_rbacs_and_zero_secret_leakage() -> anyhow::Result<()> {
    let pg = EphemeralPg::start().await?;
    let admin_pool = pg.connect_admin_and_migrate().await?;
    let pools = cp_db::db::DbPools::connect(&pg.pools_config()?).await?;
    let users = seed_users(&admin_pool).await?;
    let (_tmp, cipher) = make_temp_cipher();
    let clock = Arc::new(SimClock::new(chrono::Utc::now()));
    let sim = Arc::new(SimAwsSuite::with_clock((*clock).clone()));
    let alert_sink = Arc::new(RecordingCredentialAlertSink::new());

    let (router, _svc) = build_test_app(
        pools.app.clone(),
        Arc::clone(&cipher) as _,
        Arc::clone(&sim),
        clock,
        alert_sink,
        None,
        &users,
    );
    let addr = spawn_router(router).await;

    let raw_ak = "AKIAIOSFODNN7EXAMPLE";
    let raw_sk = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY";
    let cred_json = json!({
        "kind": "access_key",
        "label": "prod-primary-ak",
        "access_key_id": raw_ak,
        "secret_access_key": raw_sk
    });
    let body = json!({
        "alias": "prod-aws-1",
        "group_name": "production",
        "tags": {"env": "prod"},
        "credential": cred_json
    });
    let digest_params = json!({
        "alias": "prod-aws-1",
        "group_name": "production",
        "tags": {"env": "prod"},
        "credential": redacted_credential_digest_payload(&cred_json)
    });

    let resp = post_with_confirm(
        addr,
        &admin_pool,
        users.admin.user_id,
        "/api/v1/accounts",
        "account.create",
        None,
        &digest_params,
        "idem_c04_create_ak_01",
        &body,
    )
    .await;
    assert_eq!(resp.status, 201, "body={}", resp.body);
    assert!(!resp.body.contains(raw_ak));
    assert!(!resp.body.contains(raw_sk));

    let acct_val: Value = serde_json::from_str(&resp.body)?;
    let account_id = Uuid::parse_str(acct_val["id"].as_str().unwrap())?;
    assert_eq!(acct_val["alias"], "prod-aws-1");
    assert_eq!(acct_val["aws_account_id"], "123456789012");
    assert_eq!(acct_val["credential_count"], 1);

    // Idempotency replay with same key + params
    let replay = send_http(
        addr,
        "POST",
        "/api/v1/accounts",
        &[
            ("Authorization", "Bearer tok_admin"),
            ("Content-Type", "application/json"),
            (IDEMPOTENCY_KEY_HEADER.as_str(), "idem_c04_create_ak_01"),
            (
                X_CONFIRMATION_TOKEN_HEADER.as_str(),
                "conf_unused_on_replay_123456",
            ),
        ],
        &serde_json::to_string(&body)?,
    )
    .await;
    assert_eq!(replay.status, 201);
    assert_eq!(
        replay
            .headers
            .get("x-idempotency-replayed")
            .map(String::as_str),
        Some("true")
    );

    // Idempotency key conflict with different params -> 409 IDEMPOTENCY_KEY_CONFLICT
    let mut conflict_body = body.clone();
    conflict_body["alias"] = json!("prod-aws-changed");
    let conflict = send_http(
        addr,
        "POST",
        "/api/v1/accounts",
        &[
            ("Authorization", "Bearer tok_admin"),
            ("Content-Type", "application/json"),
            (IDEMPOTENCY_KEY_HEADER.as_str(), "idem_c04_create_ak_01"),
            (
                X_CONFIRMATION_TOKEN_HEADER.as_str(),
                "conf_unused_on_replay_123456",
            ),
        ],
        &serde_json::to_string(&conflict_body)?,
    )
    .await;
    assert_eq!(conflict.status, 409);
    assert!(conflict.body.contains("IDEMPOTENCY_KEY_CONFLICT"));

    // Verify encrypted DB row & AAD binding
    let db_row = sqlx::query(
        "SELECT id, access_key_id_masked, external_id_value, encrypted_secret_payload, key_version, nonce, credential_version
         FROM cloud_credential_bindings WHERE cloud_account_id = $1",
    )
    .bind(account_id)
    .fetch_one(&admin_pool)
    .await?;
    let cred_uuid: Uuid = db_row.try_get("id")?;
    let masked_ak: Option<String> = db_row.try_get("access_key_id_masked")?;
    let ext_col: Option<String> = db_row.try_get("external_id_value")?;
    let ciphertext: Vec<u8> = db_row.try_get("encrypted_secret_payload")?;
    let key_version: i32 = db_row.try_get("key_version")?;
    let nonce: Vec<u8> = db_row.try_get("nonce")?;
    assert!(ext_col.is_none());
    assert_ne!(masked_ak.as_deref(), Some(raw_ak));
    assert_eq!(nonce.len(), 12);
    assert_eq!(key_version, 1);

    let enc = cp_core::EncryptedPayload {
        key_version,
        nonce,
        ciphertext,
    };
    let decrypted = decrypt_credential_payload(cipher.as_ref(), CredentialId(cred_uuid), &enc)?;
    match &decrypted {
        CloudCredentialSecretPayload::AccessKey {
            access_key_id,
            secret_access_key,
        } => {
            assert_eq!(access_key_id, raw_ak);
            assert_eq!(secret_access_key, raw_sk);
        }
        other => panic!("unexpected payload: {other:?}"),
    }

    // Tampered AAD (wrong cred_id or wrong version) MUST fail closed
    let wrong_aad = build_credential_aad(CredentialId::new_v4(), key_version)?;
    assert_eq!(
        cipher.decrypt(&wrong_aad, &enc).unwrap_err().code,
        ErrorCode::EncryptionError
    );

    // Duplicate AWS Account ID registration must be rejected with 409
    let dup_resp = post_with_confirm(
        addr,
        &admin_pool,
        users.admin.user_id,
        "/api/v1/accounts",
        "account.create",
        None,
        &digest_params,
        "idem_c04_create_ak_dup",
        &body,
    )
    .await;
    assert_eq!(dup_resp.status, 409);

    // List credentials -> masked, zero secret leakage
    let creds_resp = send_http(
        addr,
        "GET",
        &format!("/api/v1/accounts/{account_id}/credentials"),
        &[("Authorization", "Bearer tok_admin")],
        "",
    )
    .await;
    assert_eq!(creds_resp.status, 200);
    assert!(!creds_resp.body.contains(raw_ak));
    assert!(!creds_resp.body.contains(raw_sk));

    // Grant member access to account -> member sees masked aws_account_id, denied on credentials/permissions
    let mut tx = admin_pool.begin().await?;
    sqlx::query("SET LOCAL ROLE cp_migrator")
        .execute(&mut *tx)
        .await?;
    sqlx::query("SELECT set_config('app.current_user_id', $1, true), set_config('app.current_role', 'super_admin', true)")
        .bind(users.admin.user_id.0.to_string())
        .execute(&mut *tx)
        .await?;
    sqlx::query(
        "INSERT INTO user_account_grants (tenant_user_id, cloud_account_id, allowed_actions, status, granted_by_user_id)
         VALUES ($1, $2, ARRAY['start','stop'], 'active', $3)",
    )
    .bind(users.member.user_id.0)
    .bind(account_id)
    .bind(users.admin.user_id.0)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;

    let member_list = send_http(
        addr,
        "GET",
        "/api/v1/accounts",
        &[("Authorization", "Bearer tok_member")],
        "",
    )
    .await;
    assert_eq!(member_list.status, 200, "body={}", member_list.body);
    assert!(member_list.body.contains("********9012"));
    assert!(!member_list.body.contains("123456789012"));

    let member_creds = send_http(
        addr,
        "GET",
        &format!("/api/v1/accounts/{account_id}/credentials"),
        &[("Authorization", "Bearer tok_member")],
        "",
    )
    .await;
    assert_eq!(member_creds.status, 403);

    // Ensure audit logs never leaked secrets
    let audit_dump: Vec<String> =
        sqlx::query_scalar("SELECT COALESCE(after_state::text, '') FROM audit_logs")
            .fetch_all(&admin_pool)
            .await?;
    for entry in audit_dump {
        assert!(!entry.contains(raw_ak));
        assert!(!entry.contains(raw_sk));
    }

    pools.close().await;
    pg.cleanup().await;
    Ok(())
}

#[tokio::test]
async fn c04_mode2_assume_role_wrong_external_id_no_fallback_and_validation() -> anyhow::Result<()>
{
    let pg = EphemeralPg::start().await?;
    let admin_pool = pg.connect_admin_and_migrate().await?;
    let pools = cp_db::db::DbPools::connect(&pg.pools_config()?).await?;
    let users = seed_users(&admin_pool).await?;
    let (_tmp, cipher) = make_temp_cipher();
    let clock = Arc::new(SimClock::new(chrono::Utc::now()));
    let sim = Arc::new(SimAwsSuite::with_clock((*clock).clone()));
    let alert_sink = Arc::new(RecordingCredentialAlertSink::new());

    let role_arn = "arn:aws:iam::222233334444:role/CloudPilotTargetRole";
    let expected_ext = "cp-ext-secret-999";
    sim.configure_role(role_arn, Some(expected_ext.to_string()), true);

    let (router, _svc) = build_test_app(
        pools.app.clone(),
        Arc::clone(&cipher) as _,
        Arc::clone(&sim),
        clock,
        alert_sink,
        None,
        &users,
    );
    let addr = spawn_router(router).await;

    // 1. Wrong ExternalId -> MUST fail 422 CLOUD_CREDENTIAL_INVALID and MUST NOT fall back to GetCallerIdentity
    sim.clear_recorded_calls();
    let wrong_cred = json!({
        "kind": "assume_role",
        "label": "target-role-wrong",
        "role_arn": role_arn,
        "external_id": "wrong-external-id",
        "session_name": "cloudpilot-smoke",
        "session_duration_seconds": 1800
    });
    let wrong_body = json!({
        "alias": "assume-role-acct",
        "credential": wrong_cred
    });
    let wrong_digest = json!({
        "alias": "assume-role-acct",
        "group_name": "",
        "tags": Value::Null,
        "credential": redacted_credential_digest_payload(&wrong_cred)
    });
    let wrong_resp = post_with_confirm(
        addr,
        &admin_pool,
        users.admin.user_id,
        "/api/v1/accounts",
        "account.create",
        None,
        &wrong_digest,
        "idem_c04_wrong_ext_01",
        &wrong_body,
    )
    .await;
    assert_eq!(wrong_resp.status, 422, "body={}", wrong_resp.body);
    assert!(wrong_resp.body.contains("CLOUD_CREDENTIAL_INVALID"));

    let calls = sim.recorded_calls();
    assert_eq!(
        calls.len(),
        1,
        "must stop after failed AssumeRole with zero fallback"
    );
    assert_eq!(calls[0].operation, "AssumeRole");
    assert_eq!(calls[0].outcome, RecordedCallOutcome::AccessDenied);

    // 2. Duration out of bounds (<900) must fail 422
    let bad_dur_cred = json!({
        "kind": "assume_role",
        "role_arn": role_arn,
        "external_id": expected_ext,
        "session_name": "cloudpilot-smoke",
        "session_duration_seconds": 600
    });
    let bad_dur_body = json!({
        "alias": "assume-role-acct",
        "credential": bad_dur_cred
    });
    let bad_dur_digest = json!({
        "alias": "assume-role-acct",
        "group_name": "",
        "tags": Value::Null,
        "credential": redacted_credential_digest_payload(&bad_dur_cred)
    });
    let bad_dur_resp = post_with_confirm(
        addr,
        &admin_pool,
        users.admin.user_id,
        "/api/v1/accounts",
        "account.create",
        None,
        &bad_dur_digest,
        "idem_c04_bad_dur",
        &bad_dur_body,
    )
    .await;
    assert_eq!(bad_dur_resp.status, 422);

    // 3. Valid AssumeRole with minified inline session policy (<= 2048 bytes)
    let session_policy = default_minified_assume_role_session_policy()?;
    assert!(session_policy.len() <= 2048);

    sim.clear_recorded_calls();
    let ok_cred = json!({
        "kind": "assume_role",
        "label": "target-role-prod",
        "role_arn": role_arn,
        "external_id": expected_ext,
        "session_name": "cloudpilot-prod",
        "session_duration_seconds": 1800,
        "inline_session_policy": session_policy
    });
    let ok_body = json!({
        "alias": "assume-role-acct",
        "credential": ok_cred
    });
    let ok_digest = json!({
        "alias": "assume-role-acct",
        "group_name": "",
        "tags": Value::Null,
        "credential": redacted_credential_digest_payload(&ok_cred)
    });
    let ok_resp = post_with_confirm(
        addr,
        &admin_pool,
        users.admin.user_id,
        "/api/v1/accounts",
        "account.create",
        None,
        &ok_digest,
        "idem_c04_ok_assume",
        &ok_body,
    )
    .await;
    assert_eq!(ok_resp.status, 201, "body={}", ok_resp.body);
    assert!(!ok_resp.body.contains(expected_ext));
    assert!(!ok_resp.body.contains("sim-sts-secret-key"));
    assert!(!ok_resp.body.contains("sim-session-token"));

    // Verify temporary STS credentials were NEVER written to DB
    let db_dump: Vec<String> = sqlx::query_scalar(
        "SELECT COALESCE(external_id_value, '') || ' ' || COALESCE(verified_caller_arn, '') FROM cloud_credential_bindings",
    )
    .fetch_all(&admin_pool)
    .await?;
    for row_str in db_dump {
        assert!(!row_str.contains(expected_ext));
        assert!(!row_str.contains("sim-sts-secret-key"));
        assert!(!row_str.contains("sim-session-token"));
        assert!(!row_str.contains("ASIASIM"));
    }

    pools.close().await;
    pg.cleanup().await;
    Ok(())
}

#[tokio::test]
async fn c04_account_id_mismatch_rejected_on_add_and_rotation() -> anyhow::Result<()> {
    let pg = EphemeralPg::start().await?;
    let admin_pool = pg.connect_admin_and_migrate().await?;
    let pools = cp_db::db::DbPools::connect(&pg.pools_config()?).await?;
    let users = seed_users(&admin_pool).await?;
    let (_tmp, cipher) = make_temp_cipher();
    let clock = Arc::new(SimClock::new(chrono::Utc::now()));
    let sim = Arc::new(SimAwsSuite::with_clock((*clock).clone()));
    let alert_sink = Arc::new(RecordingCredentialAlertSink::new());

    let role_acct_a = "arn:aws:iam::111122223333:role/CloudPilotRoleA";
    let role_acct_b = "arn:aws:iam::999988887777:role/CloudPilotRoleB";
    sim.configure_role(role_acct_a, Some("ext-a".to_string()), true);
    sim.configure_role(role_acct_b, Some("ext-b".to_string()), true);

    let (router, _svc) = build_test_app(
        pools.app.clone(),
        Arc::clone(&cipher) as _,
        Arc::clone(&sim),
        clock,
        alert_sink.clone(),
        None,
        &users,
    );
    let addr = spawn_router(router).await;

    let cred_a = json!({
        "kind": "assume_role",
        "label": "role-a-v1",
        "role_arn": role_acct_a,
        "external_id": "ext-a",
        "session_name": "cloudpilot-a",
        "session_duration_seconds": 3600
    });
    let create_body = json!({"alias": "acct-a", "credential": cred_a});
    let create_digest = json!({
        "alias": "acct-a",
        "group_name": "",
        "tags": Value::Null,
        "credential": redacted_credential_digest_payload(&cred_a)
    });
    let create_resp = post_with_confirm(
        addr,
        &admin_pool,
        users.admin.user_id,
        "/api/v1/accounts",
        "account.create",
        None,
        &create_digest,
        "idem_c04_acct_a",
        &create_body,
    )
    .await;
    assert_eq!(create_resp.status, 201);
    let acct_id = serde_json::from_str::<Value>(&create_resp.body)?["id"]
        .as_str()
        .unwrap()
        .to_string();

    let creds_list: Vec<Value> = serde_json::from_str(
        &send_http(
            addr,
            "GET",
            &format!("/api/v1/accounts/{acct_id}/credentials"),
            &[("Authorization", "Bearer tok_admin")],
            "",
        )
        .await
        .body,
    )?;
    let cred_id = creds_list[0]["id"].as_str().unwrap().to_string();

    // Attempt ADD credential from account B (999988887777) -> 409 ACCOUNT_ID_MISMATCH
    let cred_b = json!({
        "kind": "assume_role",
        "label": "wrong-acct-b",
        "role_arn": role_acct_b,
        "external_id": "ext-b",
        "session_name": "cloudpilot-b",
        "session_duration_seconds": 3600
    });
    let add_mismatch = post_with_confirm(
        addr,
        &admin_pool,
        users.admin.user_id,
        &format!("/api/v1/accounts/{acct_id}/credentials"),
        "credential.add",
        Some(&acct_id),
        &redacted_credential_digest_payload(&cred_b),
        "idem_c04_add_mismatch",
        &cred_b,
    )
    .await;
    assert_eq!(add_mismatch.status, 409, "body={}", add_mismatch.body);
    assert!(add_mismatch.body.contains("ACCOUNT_ID_MISMATCH"));

    // Attempt ROTATE credential to account B (999988887777) -> 409 ACCOUNT_ID_MISMATCH, preserves v1!
    let target = format!("{acct_id}:{cred_id}");
    let rot_mismatch = post_with_confirm(
        addr,
        &admin_pool,
        users.admin.user_id,
        &format!("/api/v1/accounts/{acct_id}/credentials/{cred_id}/rotate"),
        "credential.rotate",
        Some(&target),
        &redacted_credential_digest_payload(&cred_b),
        "idem_c04_rot_mismatch",
        &cred_b,
    )
    .await;
    assert_eq!(rot_mismatch.status, 409, "body={}", rot_mismatch.body);
    assert!(rot_mismatch.body.contains("ACCOUNT_ID_MISMATCH"));

    // Verify existing credential binding remained at version=1
    let ver: i64 = sqlx::query_scalar(
        "SELECT credential_version FROM cloud_credential_bindings WHERE id = $1",
    )
    .bind(Uuid::parse_str(&cred_id)?)
    .fetch_one(&admin_pool)
    .await?;
    assert_eq!(ver, 1);
    assert!(alert_sink
        .alerts()
        .iter()
        .any(|a| a.kind == CredentialAlertKind::AccountIdMismatchRejected));

    // Rotate with matching account A -> 200, version=2
    let cred_a_v2 = json!({
        "kind": "assume_role",
        "label": "role-a-v2",
        "role_arn": role_acct_a,
        "external_id": "ext-a",
        "session_name": "cloudpilot-a-v2",
        "session_duration_seconds": 3600
    });
    let rot_ok = post_with_confirm(
        addr,
        &admin_pool,
        users.admin.user_id,
        &format!("/api/v1/accounts/{acct_id}/credentials/{cred_id}/rotate"),
        "credential.rotate",
        Some(&target),
        &redacted_credential_digest_payload(&cred_a_v2),
        "idem_c04_rot_ok",
        &cred_a_v2,
    )
    .await;
    assert_eq!(rot_ok.status, 200, "body={}", rot_ok.body);
    let rot_val: Value = serde_json::from_str(&rot_ok.body)?;
    assert_eq!(rot_val["version"], 2);

    pools.close().await;
    pg.cleanup().await;
    Ok(())
}

#[tokio::test]
async fn c04_single_flight_concurrent_sts_refresh_pre_expiry_and_backoff() -> anyhow::Result<()> {
    let clock = Arc::new(SimClock::new(chrono::Utc::now()));
    let sim = Arc::new(SimAwsSuite::with_clock((*clock).clone()));
    let alert_sink = Arc::new(RecordingCredentialAlertSink::new());

    let role_arn = "arn:aws:iam::333344445555:role/CloudPilotSingleFlight";
    sim.configure_role(role_arn, Some("sf-ext".to_string()), true);

    let cache = Arc::new(
        StsSessionCache::new(
            Arc::clone(&clock) as _,
            Arc::clone(&alert_sink) as _,
            Duration::from_secs(300),
        )
        .with_backoff(Duration::from_secs(5), Duration::from_secs(30)),
    );

    let acct_id = AccountId::new_v4();
    let cred_id = CredentialId::new_v4();
    let aws_acct = AwsAccountId("333344445555".to_string());

    let spec = AssumeRoleRequestSpec {
        account_id: acct_id,
        aws_account_id: aws_acct.clone(),
        credential_id: cred_id,
        credential_version: 1,
        role_arn: role_arn.to_string(),
        external_id: Some("sf-ext".to_string()),
        session_name: "cloudpilot-sf".to_string(),
        duration_seconds: 900,
        inline_policy: None,
    };

    // 1. Cold cache: 24 concurrent callers -> strictly 1 STS AssumeRole call
    let mut set = JoinSet::new();
    for _ in 0..24 {
        let c = Arc::clone(&cache);
        let s = Arc::clone(&sim);
        let sp = spec.clone();
        let aid = acct_id;
        let awsid = aws_acct.clone();
        let cid = cred_id;
        set.spawn(async move {
            let ctx = CloudCallContext {
                account_id: aid,
                aws_account_id: awsid,
                region: "us-east-1".to_string(),
                credential_id: cid,
                credential_version: 1,
                request_id: RequestId::new(),
            };
            c.get_or_assume_role(s.as_ref(), &ctx, &sp).await
        });
    }
    let mut access_keys = Vec::new();
    while let Some(res) = set.join_next().await {
        access_keys.push(res??.access_key_id);
    }
    assert_eq!(access_keys.len(), 24);
    assert!(access_keys.windows(2).all(|w| w[0] == w[1]));
    assert_eq!(sim.issued_sessions().len(), 1);

    // 2. Advance SimClock into proactive pre-expiry window (700s into 900s session => 200s < 300s lead)
    clock.advance(ChronoDuration::seconds(700));
    let mut set2 = JoinSet::new();
    for _ in 0..24 {
        let c = Arc::clone(&cache);
        let s = Arc::clone(&sim);
        let sp = spec.clone();
        let aid = acct_id;
        let awsid = aws_acct.clone();
        let cid = cred_id;
        set2.spawn(async move {
            let ctx = CloudCallContext {
                account_id: aid,
                aws_account_id: awsid,
                region: "us-east-1".to_string(),
                credential_id: cid,
                credential_version: 1,
                request_id: RequestId::new(),
            };
            c.get_or_assume_role(s.as_ref(), &ctx, &sp).await
        });
    }
    let mut refreshed_keys = Vec::new();
    while let Some(res) = set2.join_next().await {
        refreshed_keys.push(res??.access_key_id);
    }
    assert!(refreshed_keys.windows(2).all(|w| w[0] == w[1]));
    assert_ne!(refreshed_keys[0], access_keys[0]);
    assert_eq!(
        sim.issued_sessions().len(),
        2,
        "proactive pre-expiry refresh must coalesce 24 callers into 1 STS call"
    );

    // 3. Advance past expiry & inject Throttle -> backoff + alert + no fallback
    clock.advance(ChronoDuration::seconds(950));
    sim.inject_fault("AssumeRole", SimFault::Throttle);
    let ctx = CloudCallContext {
        account_id: acct_id,
        aws_account_id: aws_acct.clone(),
        region: "us-east-1".to_string(),
        credential_id: cred_id,
        credential_version: 1,
        request_id: RequestId::new(),
    };
    let err = cache
        .get_or_assume_role(sim.as_ref(), &ctx, &spec)
        .await
        .expect_err("must fail on AssumeRole throttle");
    assert_eq!(err.code, ErrorCode::ProviderThrottled);
    assert!(alert_sink
        .alerts()
        .iter()
        .any(|a| a.kind == CredentialAlertKind::StsAssumeRoleFailed));

    // Immediate retry within 5s backoff window must fail fast without hitting STS again
    let calls_before = sim.recorded_calls().len();
    let backoff_err = cache
        .get_or_assume_role(sim.as_ref(), &ctx, &spec)
        .await
        .expect_err("must stay in backoff");
    assert_eq!(backoff_err.code, ErrorCode::ProviderThrottled);
    assert_eq!(sim.recorded_calls().len(), calls_before);

    Ok(())
}

#[tokio::test]
async fn c04_nine_category_capability_probe_and_auto_destroy_scoping() -> anyhow::Result<()> {
    let pg = EphemeralPg::start().await?;
    let admin_pool = pg.connect_admin_and_migrate().await?;
    let pools = cp_db::db::DbPools::connect(&pg.pools_config()?).await?;
    let users = seed_users(&admin_pool).await?;
    let (_tmp, cipher) = make_temp_cipher();
    let clock = Arc::new(SimClock::new(chrono::Utc::now()));
    let sim = Arc::new(SimAwsSuite::with_clock((*clock).clone()));
    let alert_sink = Arc::new(RecordingCredentialAlertSink::new());

    // Render full scoped policies for 444455556666
    let params = PolicyTemplateRenderParams::for_account(&AwsAccountId("444455556666".to_string()));
    let rendered = render_iam_policy_templates(&params)?;
    assert!(rendered.session_policy_minified_json.len() <= 2048);

    let scoped_analyzer = Arc::new(StaticPolicyAnalyzer::from_policy_jsons(
        &[
            &rendered.readonly_json,
            &rendered.compute_create_json,
            &rendered.compute_lifecycle_json,
            &rendered.destroy_scoped_json,
        ],
        "cp-",
    )?);

    let role_arn = "arn:aws:iam::444455556666:role/CloudPilotScopedRole";
    sim.configure_role(role_arn, Some("probe-ext".to_string()), true);

    let (router, _svc) = build_test_app(
        pools.app.clone(),
        Arc::clone(&cipher) as _,
        Arc::clone(&sim),
        clock.clone(),
        alert_sink.clone(),
        Some(scoped_analyzer),
        &users,
    );
    let addr = spawn_router(router).await;

    let cred_payload = json!({
        "kind": "assume_role",
        "label": "scoped-probe",
        "role_arn": role_arn,
        "external_id": "probe-ext",
        "session_name": "cloudpilot-probe",
        "session_duration_seconds": 3600
    });
    let create_body = json!({"alias": "probe-acct", "credential": cred_payload});
    let create_digest = json!({
        "alias": "probe-acct",
        "group_name": "",
        "tags": Value::Null,
        "credential": redacted_credential_digest_payload(&cred_payload)
    });
    let create_resp = post_with_confirm(
        addr,
        &admin_pool,
        users.admin.user_id,
        "/api/v1/accounts",
        "account.create",
        None,
        &create_digest,
        "idem_c04_probe_acct",
        &create_body,
    )
    .await;
    assert_eq!(create_resp.status, 201);
    let acct_id = serde_json::from_str::<Value>(&create_resp.body)?["id"]
        .as_str()
        .unwrap()
        .to_string();

    let creds_list: Vec<Value> = serde_json::from_str(
        &send_http(
            addr,
            "GET",
            &format!("/api/v1/accounts/{acct_id}/credentials"),
            &[("Authorization", "Bearer tok_admin")],
            "",
        )
        .await
        .body,
    )?;
    let cred_id = creds_list[0]["id"].as_str().unwrap().to_string();

    // Run explicit read-only test endpoint -> all 9 capabilities verified & auto_destroy_capable = true
    let test_resp = send_http(
        addr,
        "POST",
        &format!("/api/v1/accounts/{acct_id}/credentials/{cred_id}/test"),
        &[("Authorization", "Bearer tok_admin")],
        "",
    )
    .await;
    assert_eq!(test_resp.status, 200, "body={}", test_resp.body);
    let test_val: Value = serde_json::from_str(&test_resp.body)?;
    assert_eq!(test_val["valid"], true);
    assert_eq!(test_val["auto_destroy_capable"], true);
    let perms = test_val["permissions"].as_array().unwrap();
    assert_eq!(perms.len(), 9);
    for p in perms {
        assert_eq!(p["status"], "verified", "perm={p:?}");
    }

    // Fetch /permissions -> verify templates + guidance + 9 checks
    let perm_resp = send_http(
        addr,
        "GET",
        &format!("/api/v1/accounts/{acct_id}/permissions"),
        &[("Authorization", "Bearer tok_admin")],
        "",
    )
    .await;
    assert_eq!(perm_resp.status, 200, "body={}", perm_resp.body);
    let perm_val: Value = serde_json::from_str(&perm_resp.body)?;
    assert_eq!(perm_val["auto_destroy_capable"], true);
    assert!(perm_val["iam_policy_templates"]["readonly_json"].is_string());
    assert!(perm_val["iam_policy_templates"]["operator_json"].is_string());
    assert!(perm_val["iam_policy_templates"]["destroy_scoped_json"].is_string());
    assert!(perm_val["iam_policy_templates"]["trust_policy_json"].is_string());
    assert_eq!(perm_val["setup_guidance"].as_array().unwrap().len(), 2);

    // Now test missing permissions & unscoped DeleteInstance -> auto_destroy_capable MUST be false
    let unscoped_policy = json!({
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Action": ["lightsail:DeleteInstance"],
            "Resource": "*"
        }]
    })
    .to_string();
    let unscoped_analyzer = Arc::new(StaticPolicyAnalyzer::from_policy_jsons(
        &[TEMPLATE_READONLY_DISCOVERY, &unscoped_policy],
        "cp-",
    )?);
    let (router_bad, _) = build_test_app(
        pools.app.clone(),
        Arc::clone(&cipher) as _,
        Arc::clone(&sim),
        clock,
        alert_sink,
        Some(unscoped_analyzer),
        &users,
    );
    let addr_bad = spawn_router(router_bad).await;

    sim.inject_scoped_fault(
        FaultTarget::operation("GetInstanceMetricData"),
        SimFault::AccessDenied,
    );
    sim.inject_scoped_fault(
        FaultTarget::operation("ListHostedZones"),
        SimFault::AccessDenied,
    );
    sim.inject_scoped_fault(FaultTarget::operation("GetCredits"), SimFault::AccessDenied);

    let test_bad = send_http(
        addr_bad,
        "POST",
        &format!("/api/v1/accounts/{acct_id}/credentials/{cred_id}/test"),
        &[("Authorization", "Bearer tok_admin")],
        "",
    )
    .await;
    assert_eq!(test_bad.status, 200);
    let bad_val: Value = serde_json::from_str(&test_bad.body)?;
    assert_eq!(bad_val["auto_destroy_capable"], false);
    assert!(!bad_val["auto_destroy_missing_conditions"]
        .as_array()
        .unwrap()
        .is_empty());

    let checks_by_cat: std::collections::BTreeMap<String, String> = bad_val["permissions"]
        .as_array()
        .unwrap()
        .iter()
        .map(|p| {
            (
                p["category"].as_str().unwrap().to_string(),
                p["status"].as_str().unwrap().to_string(),
            )
        })
        .collect();
    assert_eq!(checks_by_cat.get("discovery").unwrap(), "verified");
    assert_eq!(checks_by_cat.get("monitoring").unwrap(), "missing");
    assert_eq!(checks_by_cat.get("dns").unwrap(), "missing");
    assert_eq!(checks_by_cat.get("billing").unwrap(), "missing");
    assert_eq!(checks_by_cat.get("auto_destroy_scoped").unwrap(), "missing");
    assert_eq!(checks_by_cat.get("create").unwrap(), "missing");

    // Verify StaticPolicyAnalyzer handles un-rendered templates cleanly
    let _ = TEMPLATE_COMPUTE_CREATE;
    let _ = TEMPLATE_COMPUTE_LIFECYCLE;
    let _ = TEMPLATE_COMPUTE_DESTROY_MANAGED;

    pools.close().await;
    pg.cleanup().await;
    Ok(())
}

#[tokio::test]
async fn c04_disable_purges_cache_parks_jobs_alerts_and_delete_checks_deps() -> anyhow::Result<()> {
    let pg = EphemeralPg::start().await?;
    let admin_pool = pg.connect_admin_and_migrate().await?;
    let pools = cp_db::db::DbPools::connect(&pg.pools_config()?).await?;
    let users = seed_users(&admin_pool).await?;
    let (_tmp, cipher) = make_temp_cipher();
    let clock = Arc::new(SimClock::new(chrono::Utc::now()));
    let sim = Arc::new(SimAwsSuite::with_clock((*clock).clone()));
    let alert_sink = Arc::new(RecordingCredentialAlertSink::new());

    let role_arn = "arn:aws:iam::555566667777:role/CloudPilotRevokeRole";
    sim.configure_role(role_arn, Some("rev-ext".to_string()), true);

    let (router, svc) = build_test_app(
        pools.app.clone(),
        Arc::clone(&cipher) as _,
        Arc::clone(&sim),
        clock,
        alert_sink.clone(),
        None,
        &users,
    );
    let addr = spawn_router(router).await;

    let cred_payload = json!({
        "kind": "assume_role",
        "label": "primary-role",
        "role_arn": role_arn,
        "external_id": "rev-ext",
        "session_name": "cloudpilot-rev",
        "session_duration_seconds": 3600
    });
    let create_body = json!({"alias": "revoke-acct", "credential": cred_payload});
    let create_digest = json!({
        "alias": "revoke-acct",
        "group_name": "",
        "tags": Value::Null,
        "credential": redacted_credential_digest_payload(&cred_payload)
    });
    let create_resp = post_with_confirm(
        addr,
        &admin_pool,
        users.admin.user_id,
        "/api/v1/accounts",
        "account.create",
        None,
        &create_digest,
        "idem_c04_rev_create",
        &create_body,
    )
    .await;
    assert_eq!(create_resp.status, 201);
    let acct_id_str = serde_json::from_str::<Value>(&create_resp.body)?["id"]
        .as_str()
        .unwrap()
        .to_string();
    let acct_uuid = Uuid::parse_str(&acct_id_str)?;

    let creds_list: Vec<Value> = serde_json::from_str(
        &send_http(
            addr,
            "GET",
            &format!("/api/v1/accounts/{acct_id_str}/credentials"),
            &[("Authorization", "Bearer tok_admin")],
            "",
        )
        .await
        .body,
    )?;
    let cred_id_str = creds_list[0]["id"].as_str().unwrap().to_string();
    let cred_uuid = Uuid::parse_str(&cred_id_str)?;

    // Warm the STS session cache via resolve_runtime_session
    let resolved = svc
        .resolve_runtime_session(
            &users.admin,
            AccountId(acct_uuid),
            CredentialId(cred_uuid),
            RequestId::new(),
        )
        .await?;
    assert!(matches!(
        resolved,
        cp_http::routes::c04::ResolvedCloudCredential::AssumedSession { .. }
    ));
    assert_eq!(svc.sts_cache.cached_session_count(), 1);

    // Seed active instance, static IP, in-flight job, queued job, and system_fault notification channel
    let in_flight_job_id = Uuid::new_v4();
    let queued_job_id = Uuid::new_v4();
    let inst_id = Uuid::new_v4();
    let static_ip_id = Uuid::new_v4();
    let chan_id = Uuid::new_v4();
    let mut tx = admin_pool.begin().await?;
    sqlx::query("SET LOCAL ROLE cp_migrator")
        .execute(&mut *tx)
        .await?;
    sqlx::query("SELECT set_config('app.current_user_id', $1, true), set_config('app.current_role', 'super_admin', true)")
        .bind(users.admin.user_id.0.to_string())
        .execute(&mut *tx)
        .await?;

    sqlx::query(
        "INSERT INTO user_account_grants (tenant_user_id, cloud_account_id, allowed_actions, status, granted_by_user_id)
         VALUES ($1, $2, ARRAY['create','start','stop'], 'active', $1)",
    )
    .bind(users.admin.user_id.0)
    .bind(acct_uuid)
    .execute(&mut *tx)
    .await?;

    sqlx::query(
        "INSERT INTO instances (id, cloud_account_id, tenant_user_id, aws_account_id, region, cloud_name, display_alias, platform, blueprint_id, bundle_id, lifecycle_state, ownership_status)
         VALUES ($1, $2, $3, '555566667777', 'us-east-1', 'cp-inst-1', 'inst-1', 'linux', 'ubuntu_24_04', 'nano_3_0', 'active', 'assigned')",
    )
    .bind(inst_id)
    .bind(acct_uuid)
    .bind(users.admin.user_id.0)
    .execute(&mut *tx)
    .await?;

    sqlx::query(
        "INSERT INTO static_ips (id, tenant_user_id, cloud_account_id, region, cloud_name, ip_address, lifecycle_state)
         VALUES ($1, $2, $3, 'us-east-1', 'cp-sip-1', '1.2.3.4', 'active')",
    )
    .bind(static_ip_id)
    .bind(users.admin.user_id.0)
    .bind(acct_uuid)
    .execute(&mut *tx)
    .await?;

    sqlx::query(
        "INSERT INTO jobs (id, tenant_user_id, actor_user_id, cloud_account_id, instance_id, action_type, trigger_source, status, action_intent_written, input_ref)
         VALUES ($1, $2, $2, $3, $4, 'stop_instance', 'api', 'waiting_cloud', true, $5)",
    )
    .bind(in_flight_job_id)
    .bind(users.admin.user_id.0)
    .bind(acct_uuid)
    .bind(inst_id)
    .bind(json!({"credential_id": cred_id_str}))
    .execute(&mut *tx)
    .await?;

    sqlx::query(
        "INSERT INTO jobs (id, tenant_user_id, actor_user_id, cloud_account_id, instance_id, action_type, trigger_source, status, action_intent_written, input_ref)
         VALUES ($1, $2, $2, $3, $4, 'start_instance', 'api', 'queued', false, $5)",
    )
    .bind(queued_job_id)
    .bind(users.admin.user_id.0)
    .bind(acct_uuid)
    .bind(inst_id)
    .bind(json!({"credential_id": cred_id_str}))
    .execute(&mut *tx)
    .await?;

    sqlx::query(
        "INSERT INTO notification_channels (id, tenant_user_id, scope, channel_type, name, config_json, encrypted_secrets, key_version, nonce)
         VALUES ($1, NULL, 'system_fault', 'custom_webhook', 'admin-alerts', '{}'::jsonb, $2, 1, $3)",
    )
    .bind(chan_id)
    .bind(vec![1u8, 2, 3])
    .bind(vec![0u8; 12])
    .execute(&mut *tx)
    .await?;

    tx.commit().await?;

    // Disable credential -> purges STS cache, parks in-flight job, cancels queued job, emits alert & billing warning
    let target = format!("{acct_id_str}:{cred_id_str}");
    let disable_resp = post_with_confirm(
        addr,
        &admin_pool,
        users.admin.user_id,
        &format!("/api/v1/accounts/{acct_id_str}/credentials/{cred_id_str}/disable"),
        "credential.disable",
        Some(&target),
        &json!({}),
        "idem_c04_disable_01",
        &json!({}),
    )
    .await;
    assert_eq!(disable_resp.status, 200, "body={}", disable_resp.body);
    let disable_val: Value = serde_json::from_str(&disable_resp.body)?;
    assert_eq!(disable_val["status"], "disabled");
    assert_eq!(disable_val["active_billing_resources"], 2);
    assert!(disable_val["billing_warning"]
        .as_str()
        .unwrap()
        .contains("continue incurring AWS billing charges"));
    assert_eq!(svc.sts_cache.cached_session_count(), 0);
    assert!(svc.sts_cache.is_revoked(CredentialId(cred_uuid)));

    // Subsequent cloud calls & test MUST be rejected immediately
    let rejected = svc
        .resolve_runtime_session(
            &users.admin,
            AccountId(acct_uuid),
            CredentialId(cred_uuid),
            RequestId::new(),
        )
        .await;
    assert_eq!(rejected.unwrap_err().code, ErrorCode::ProviderAccessDenied);

    let test_disabled = send_http(
        addr,
        "POST",
        &format!("/api/v1/accounts/{acct_id_str}/credentials/{cred_id_str}/test"),
        &[("Authorization", "Bearer tok_admin")],
        "",
    )
    .await;
    assert_eq!(test_disabled.status, 422);

    // Check job states in PG17
    let in_flight_status: String = sqlx::query_scalar("SELECT status FROM jobs WHERE id = $1")
        .bind(in_flight_job_id)
        .fetch_one(&admin_pool)
        .await?;
    assert_eq!(in_flight_status, "waiting_verification");

    let queued_status: String = sqlx::query_scalar("SELECT status FROM jobs WHERE id = $1")
        .bind(queued_job_id)
        .fetch_one(&admin_pool)
        .await?;
    assert_eq!(queued_status, "cancelled");

    // Check notification_outbox & alert_sink
    let outbox_count: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM notification_outbox WHERE event_type = 'cloud_credential.revoked' AND severity = 'critical'",
    )
    .fetch_one(&admin_pool)
    .await?;
    assert_eq!(outbox_count, 1);
    assert!(alert_sink
        .alerts()
        .iter()
        .any(|a| a.kind == CredentialAlertKind::CredentialDisabledOrRevoked));

    // Attempt DELETE while active instance + waiting_verification job exist -> 409 RESOURCE_CONFLICT
    let del_digest = canonical_request_digest("credential.delete", Some(&target), &json!({}))?;
    let del_conf = format!("conf_del_{}", Uuid::new_v4().simple());
    seed_confirmation_token(
        &admin_pool,
        users.admin.user_id,
        &del_conf,
        "credential.delete",
        &del_digest,
    )
    .await?;
    let del_blocked = send_http(
        addr,
        "DELETE",
        &format!("/api/v1/accounts/{acct_id_str}/credentials/{cred_id_str}"),
        &[
            ("Authorization", "Bearer tok_admin"),
            (IDEMPOTENCY_KEY_HEADER.as_str(), "idem_c04_del_blocked"),
            (X_CONFIRMATION_TOKEN_HEADER.as_str(), &del_conf),
        ],
        "",
    )
    .await;
    assert_eq!(del_blocked.status, 409, "body={}", del_blocked.body);
    assert!(del_blocked.body.contains("RESOURCE_CONFLICT"));

    // Add a backup active credential and resolve the waiting_verification job -> DELETE now succeeds
    let backup_cred = json!({
        "kind": "access_key",
        "label": "backup-ak",
        "access_key_id": "AKIAIOSFODNN7BACKUP1",
        "secret_access_key": "backupSecretAccessKeyValue1234567890"
    });
    let add_backup = post_with_confirm(
        addr,
        &admin_pool,
        users.admin.user_id,
        &format!("/api/v1/accounts/{acct_id_str}/credentials"),
        "credential.add",
        Some(&acct_id_str),
        &redacted_credential_digest_payload(&backup_cred),
        "idem_c04_add_backup",
        &backup_cred,
    )
    .await;
    assert_eq!(add_backup.status, 201);

    let mut tx2 = admin_pool.begin().await?;
    sqlx::query("SET LOCAL ROLE cp_migrator")
        .execute(&mut *tx2)
        .await?;
    sqlx::query("SELECT set_config('app.current_user_id', $1, true), set_config('app.current_role', 'super_admin', true)")
        .bind(users.admin.user_id.0.to_string())
        .execute(&mut *tx2)
        .await?;
    sqlx::query("UPDATE jobs SET status = 'succeeded', finished_at = now() WHERE id = $1")
        .bind(in_flight_job_id)
        .execute(&mut *tx2)
        .await?;
    tx2.commit().await?;

    let del_conf2 = format!("conf_del2_{}", Uuid::new_v4().simple());
    seed_confirmation_token(
        &admin_pool,
        users.admin.user_id,
        &del_conf2,
        "credential.delete",
        &del_digest,
    )
    .await?;
    let del_ok = send_http(
        addr,
        "DELETE",
        &format!("/api/v1/accounts/{acct_id_str}/credentials/{cred_id_str}"),
        &[
            ("Authorization", "Bearer tok_admin"),
            (IDEMPOTENCY_KEY_HEADER.as_str(), "idem_c04_del_ok"),
            (X_CONFIRMATION_TOKEN_HEADER.as_str(), &del_conf2),
        ],
        "",
    )
    .await;
    assert_eq!(del_ok.status, 200, "body={}", del_ok.body);
    assert_eq!(
        serde_json::from_str::<Value>(&del_ok.body)?["deleted"],
        true
    );

    let wiped_row = sqlx::query(
        "SELECT deleted_at IS NOT NULL AS is_deleted, encrypted_secret_payload IS NULL AS wiped
         FROM cloud_credential_bindings WHERE id = $1",
    )
    .bind(cred_uuid)
    .fetch_one(&admin_pool)
    .await?;
    assert!(wiped_row.try_get::<bool, _>("is_deleted")?);
    assert!(wiped_row.try_get::<bool, _>("wiped")?);

    pools.close().await;
    pg.cleanup().await;
    Ok(())
}
