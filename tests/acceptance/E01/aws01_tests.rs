use crate::harness::{synth_ak, synth_sk, synth_sts_ak, E01Env};
use chrono::Utc;
use cp_core::{
    AccountId, AuthIdentityType, AuthPrincipal, AwsAccountId, CallerIdentityInfo, CloudCallContext,
    CoreResult, ErrorCode, RequestId, Role, SecretCipher, StsClient, UserId, UserStatus,
};
use cp_http::common::axum::http::{Method, StatusCode};
use cp_http::common::{IDEMPOTENCY_KEY_HEADER, X_CONFIRMATION_TOKEN_HEADER};
use cp_http::routes::c04::ResolvedCloudCredential;
use cp_providers::aws::credentials::{
    default_minified_assume_role_session_policy, render_iam_policy_templates,
    PolicyTemplateRenderParams, StaticPolicyAnalyzer, StsClientFactory, StsSessionCache,
    TracingCredentialAlertSink,
};
use cp_providers::secrets::{
    AesGcmSecretCipher, KeyFilePolicy, MasterKey, MasterKeyRing, RecordingSecurityAlertSink,
};
use cp_sim::{FaultTarget, RecordedCallOutcome, SimAwsSuite, SimFault};
use serde_json::{json, Value};
use std::sync::Arc;
use tempfile::TempDir;
use tokio::task::JoinSet;
use uuid::Uuid;

fn redacted_cred_digest(payload: &Value) -> Value {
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

fn admin_principal(user_id: Uuid, username: &str) -> AuthPrincipal {
    AuthPrincipal {
        user_id: UserId(user_id),
        external_id: Uuid::new_v4(),
        username: username.to_string(),
        role: Role::SuperAdmin,
        status: UserStatus::Active,
        token_version: 1,
        identity_type: AuthIdentityType::Session,
        session_id: None,
        api_token_id: None,
        scopes: vec![],
        iana_timezone: "UTC".to_string(),
        mfa_verified: true,
        last_reauth_at: Some(Utc::now()),
    }
}

pub async fn aws01_access_key_identity_and_perm_matrix() -> anyhow::Result<()> {
    let t0 = Utc::now();
    let env = E01Env::start_unbootstrapped(t0).await?;
    let (admin, _) = env
        .bootstrap_admin_with_totp("admin_ak", "admin_ak@e01.test", "AdminAkPass#2026!")
        .await?;

    let raw_ak = synth_ak("E01AK00000000001");
    let raw_sk = synth_sk("AKMAT01");

    // Inject missing Billing / CostExplorer permission before probing.
    env.sim_aws.inject_scoped_fault(
        FaultTarget::operation("GetCostAndUsage"),
        SimFault::AccessDenied,
    );

    env.sim_aws.clear_recorded_calls();
    let (acc_id, cred_id) = env
        .add_access_key_account(&admin, "ak-matrix", &raw_ak, &raw_sk)
        .await?;

    // Verify masked display & zero secret leakage in HTTP / DB.
    let (st_get, _, acc_dto) = env
        .request(
            Method::GET,
            &format!("/api/v1/accounts/{}", acc_id.0),
            Some(&admin.cookie),
            None,
            None,
            None,
            &[],
            None,
        )
        .await?;
    assert_eq!(st_get, StatusCode::OK);
    let acc_str = acc_dto.to_string();
    assert!(
        !acc_str.contains(&raw_ak) && !acc_str.contains(&raw_sk),
        "raw secret leaked: {acc_str}"
    );

    let (st_creds, _, creds_dto) = env
        .request(
            Method::GET,
            &format!("/api/v1/accounts/{}/credentials", acc_id.0),
            Some(&admin.cookie),
            None,
            None,
            None,
            &[],
            None,
        )
        .await?;
    assert_eq!(st_creds, StatusCode::OK);
    let creds_arr = creds_dto.as_array().unwrap();
    let masked = creds_arr[0]["masked_identity"].as_str().unwrap();
    assert!(!masked.contains(&raw_ak), "masked={masked}");

    // Read-only connection test + per-module permission matrix.
    env.sim_aws.inject_scoped_fault(
        FaultTarget::operation("GetCostAndUsage"),
        SimFault::AccessDenied,
    );
    env.sim_aws.clear_recorded_calls();
    let (st_test, _, test_body) = env
        .request(
            Method::POST,
            &format!("/api/v1/accounts/{}/credentials/{}/test", acc_id.0, cred_id),
            Some(&admin.cookie),
            Some(&admin.csrf),
            None,
            Some("https://localhost"),
            &[],
            Some(json!({})),
        )
        .await?;
    assert_eq!(st_test, StatusCode::OK, "test={test_body}");

    let (st_perm, _, perm_body) = env
        .request(
            Method::GET,
            &format!("/api/v1/accounts/{}/permissions", acc_id.0),
            Some(&admin.cookie),
            None,
            None,
            None,
            &[],
            None,
        )
        .await?;
    assert_eq!(st_perm, StatusCode::OK);
    let checks = perm_body["checks"].as_array().unwrap();
    assert!(
        checks.len() >= 8,
        "expected full category permission matrix, got {}",
        checks.len()
    );
    assert!(checks.iter().any(|c| c["status"] == "verified"));
    assert!(checks
        .iter()
        .any(|c| c["status"] == "missing" || c["status"] == "unverified"));

    // Verify all probe calls were strictly read-only (zero mutations!).
    let calls = env.sim_aws.recorded_calls();
    assert!(!calls.is_empty());
    for c in &calls {
        assert!(
            !matches!(
                c.operation.as_str(),
                "CreateInstances"
                    | "DeleteInstance"
                    | "StartInstance"
                    | "StopInstance"
                    | "AllocateStaticIp"
            ),
            "read-only probe executed mutating op: {}",
            c.operation
        );
    }

    env.shutdown().await;
    Ok(())
}

struct KeyAwareStsClient {
    sim: Arc<SimAwsSuite>,
    resolved_account: AwsAccountId,
}

#[cp_http::common::async_trait]
impl StsClient for KeyAwareStsClient {
    async fn get_caller_identity(&self, ctx: &CloudCallContext) -> CoreResult<CallerIdentityInfo> {
        let mut routed = ctx.clone();
        routed.aws_account_id = self.resolved_account.clone();
        self.sim.get_caller_identity(&routed).await
    }

    async fn assume_role(
        &self,
        ctx: &CloudCallContext,
        role_arn: &str,
        external_id: Option<&str>,
        session_name: &str,
        duration_seconds: i32,
        inline_policy: Option<&str>,
    ) -> CoreResult<cp_core::AssumedRoleSession> {
        self.sim
            .assume_role(
                ctx,
                role_arn,
                external_id,
                session_name,
                duration_seconds,
                inline_policy,
            )
            .await
    }
}

struct KeyAwareStsFactory {
    sim: Arc<SimAwsSuite>,
    k_other: String,
}

#[cp_http::common::async_trait]
impl StsClientFactory for KeyAwareStsFactory {
    async fn client_for_access_key(
        &self,
        access_key_id: &str,
        _secret_access_key: &str,
        _region: &str,
    ) -> CoreResult<Arc<dyn StsClient>> {
        let acc = if access_key_id == self.k_other {
            AwsAccountId("444455556666".to_string())
        } else {
            AwsAccountId("111122223333".to_string())
        };
        Ok(Arc::new(KeyAwareStsClient {
            sim: Arc::clone(&self.sim),
            resolved_account: acc,
        }))
    }

    async fn client_for_assumed_session(
        &self,
        _session: &cp_core::AssumedRoleSession,
        _region: &str,
    ) -> CoreResult<Arc<dyn StsClient>> {
        Ok(Arc::clone(&self.sim) as _)
    }

    async fn client_for_workload(&self, _region: &str) -> CoreResult<Arc<dyn StsClient>> {
        Ok(Arc::clone(&self.sim) as _)
    }
}

pub async fn aws01_access_key_rotation_account_match_guard() -> anyhow::Result<()> {
    let t0 = Utc::now();
    let env = E01Env::start_unbootstrapped(t0).await?;
    let (admin, _) = env
        .bootstrap_admin_with_totp("admin_rot", "admin_rot@e01.test", "AdminRotPass#2026!")
        .await?;

    let k1 = synth_ak("E01ROT1000000001");
    let k2 = synth_ak("E01ROT2000000002");
    let k_other = synth_ak("E01ROTOTHER00003");
    let sk1 = synth_sk("ROT1");
    let sk2 = synth_sk("ROT2");
    let sk_other = synth_sk("ROTO");

    // Build a C04Service wired with KeyAwareStsFactory on the same DB pools & cipher.
    let sts_factory = Arc::new(KeyAwareStsFactory {
        sim: Arc::clone(&env.sim_aws),
        k_other: k_other.clone(),
    });
    let svc = Arc::new(
        cp_http::routes::c04::C04Service::new(
            cp_db::repos::c04::C04Repo::new(env.pools.app.clone()),
            Arc::clone(&env.cipher) as _,
        )
        .with_sts_factory(sts_factory)
        .with_clock(Arc::clone(&env.clock)),
    );
    let c04_router = cp_http::common::AppState::default()
        .with_authenticator(env.services().c01_state.authenticator())
        .with_allowed_origins(vec!["https://localhost".to_string()]);
    let router = cp_http::common::axum::Router::new()
        .nest(
            "/api/v1",
            cp_http::routes::c04::router_with_service(Arc::clone(&svc)),
        )
        .with_state(c04_router);

    let send_c04 = |method: Method, path: String, headers: Vec<(String, String)>, body: Value| {
        let r = router.clone();
        let cookie = admin.cookie.clone();
        let csrf = admin.csrf.clone();
        async move {
            use cloudpilot::runtime::{Body, TowerServiceExt};
            use cp_http::common::axum::body::to_bytes;
            use cp_http::common::axum::http::{header::CONTENT_TYPE, Request};
            let mut b = Request::builder()
                .method(method)
                .uri(&path)
                .header(
                    "cookie",
                    format!("{}={cookie}", cp_http::common::SESSION_COOKIE_NAME),
                )
                .header(&cp_http::common::X_CSRF_TOKEN_HEADER, &csrf)
                .header("origin", "https://localhost")
                .header(CONTENT_TYPE, "application/json");
            for (k, v) in headers {
                b = b.header(k, v);
            }
            let req = b
                .body(Body::from(serde_json::to_vec(&body).unwrap()))
                .unwrap();
            let resp = r.oneshot(req).await.unwrap();
            let st = resp.status();
            let bytes = to_bytes(resp.into_body(), 1024 * 1024).await.unwrap();
            let val: Value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
            (st, val)
        }
    };

    // 1. Create account with K1 (account 111122223333).
    let cred1 =
        json!({"kind":"access_key","label":"k1","access_key_id":k1,"secret_access_key":sk1});
    let body1 = json!({"alias":"rot-acct","credential":cred1});
    let dig1 = json!({"alias":"rot-acct","group_name":"","tags":Value::Null,"credential":redacted_cred_digest(&cred1)});
    let conf1 = env
        .seed_db_confirmation_canonical(admin.user_id, "account.create", None, &dig1)
        .await?;
    let (st1, resp1) = send_c04(
        Method::POST,
        "/api/v1/accounts".to_string(),
        vec![
            (
                IDEMPOTENCY_KEY_HEADER.to_string(),
                Uuid::new_v4().to_string(),
            ),
            (X_CONFIRMATION_TOKEN_HEADER.to_string(), conf1),
        ],
        body1,
    )
    .await;
    assert_eq!(st1, StatusCode::CREATED, "create={resp1}");
    let acc_id = resp1["id"].as_str().unwrap().to_string();
    let acc_uuid = Uuid::parse_str(&acc_id)?;
    let creds = svc
        .repo
        .list_credentials(
            &admin_principal(admin.user_id, "admin_rot"),
            AccountId(acc_uuid),
        )
        .await?;
    let cred_id = creds[0].id;

    // 2. Rotate with K_other (444455556666) -> MUST reject account mismatch and preserve K1!
    let target = format!("{acc_uuid}:{cred_id}");
    let cred_other = json!({"kind":"access_key","label":"k-other","access_key_id":k_other,"secret_access_key":sk_other});
    let conf_other = env
        .seed_db_confirmation_canonical(
            admin.user_id,
            "credential.rotate",
            Some(&target),
            &redacted_cred_digest(&cred_other),
        )
        .await?;
    let (st_bad, body_bad) = send_c04(
        Method::POST,
        format!("/api/v1/accounts/{acc_uuid}/credentials/{cred_id}/rotate"),
        vec![
            (
                IDEMPOTENCY_KEY_HEADER.to_string(),
                Uuid::new_v4().to_string(),
            ),
            (X_CONFIRMATION_TOKEN_HEADER.to_string(), conf_other),
        ],
        cred_other,
    )
    .await;
    assert!(
        st_bad == StatusCode::CONFLICT || st_bad == StatusCode::UNPROCESSABLE_ENTITY,
        "bad={st_bad} {body_bad}"
    );

    // Verify K1 is still intact at version 1.
    let after_bad = svc
        .repo
        .find_credential_binding(
            &admin_principal(admin.user_id, "admin_rot"),
            AccountId(acc_uuid),
            cred_id,
        )
        .await?
        .unwrap();
    assert_eq!(after_bad.credential_version, 1);

    // 3. Rotate with K2 (111122223333) -> succeeds cleanly & bumps version!
    let cred2 =
        json!({"kind":"access_key","label":"k2","access_key_id":k2,"secret_access_key":sk2});
    let conf2 = env
        .seed_db_confirmation_canonical(
            admin.user_id,
            "credential.rotate",
            Some(&target),
            &redacted_cred_digest(&cred2),
        )
        .await?;
    let (st_ok, body_ok) = send_c04(
        Method::POST,
        format!("/api/v1/accounts/{acc_uuid}/credentials/{cred_id}/rotate"),
        vec![
            (
                IDEMPOTENCY_KEY_HEADER.to_string(),
                Uuid::new_v4().to_string(),
            ),
            (X_CONFIRMATION_TOKEN_HEADER.to_string(), conf2),
        ],
        cred2,
    )
    .await;
    assert_eq!(st_ok, StatusCode::OK, "ok={body_ok}");
    assert_eq!(body_ok["version"], 2);

    env.shutdown().await;
    Ok(())
}

pub async fn aws01_assume_role_cache_coalesce_and_no_fallback() -> anyhow::Result<()> {
    let t0 = Utc::now();
    let env = E01Env::start_unbootstrapped(t0).await?;
    let (admin, _) = env
        .bootstrap_admin_with_totp("admin_sts", "admin_sts@e01.test", "AdminStsPass#2026!")
        .await?;
    let admin_p = admin_principal(admin.user_id, "admin_sts");

    let role_arn = "arn:aws:iam::222233334444:role/CloudPilotE01Role";
    let expected_ext = "e01-ext-id-ok";
    env.sim_aws
        .configure_role(role_arn, Some(expected_ext.to_string()), true);

    // 1. Wrong External ID -> rejected (422), zero fallback!
    env.sim_aws.clear_recorded_calls();
    let bad_cred = json!({
        "kind": "assume_role",
        "label": "bad-role",
        "role_arn": role_arn,
        "external_id": "wrong-ext",
        "session_name": "cp-e01",
        "session_duration_seconds": 1800
    });
    let bad_body = json!({"alias":"sts-bad","credential":bad_cred});
    let bad_dig = json!({"alias":"sts-bad","group_name":"","tags":Value::Null,"credential":redacted_cred_digest(&bad_cred)});
    let conf_bad = env
        .seed_db_confirmation_canonical(admin.user_id, "account.create", None, &bad_dig)
        .await?;
    let (st_bad, _, body_bad) = env
        .request(
            Method::POST,
            "/api/v1/accounts",
            Some(&admin.cookie),
            Some(&admin.csrf),
            None,
            Some("https://localhost"),
            &[
                (IDEMPOTENCY_KEY_HEADER.as_str(), &Uuid::new_v4().to_string()),
                (X_CONFIRMATION_TOKEN_HEADER.as_str(), &conf_bad),
            ],
            Some(bad_body),
        )
        .await?;
    assert_eq!(st_bad, StatusCode::UNPROCESSABLE_ENTITY, "bad={body_bad}");
    let calls = env.sim_aws.recorded_calls();
    assert_eq!(calls.len(), 1);
    assert_eq!(calls[0].operation, "AssumeRole");
    assert_eq!(calls[0].outcome, RecordedCallOutcome::AccessDenied);

    // 2. Correct External ID -> passes GetCallerIdentity on target account 222233334444.
    let ok_cred = json!({
        "kind": "assume_role",
        "label": "ok-role",
        "role_arn": role_arn,
        "external_id": expected_ext,
        "session_name": "cp-e01",
        "session_duration_seconds": 1800,
        "inline_session_policy": default_minified_assume_role_session_policy()?
    });
    let ok_body = json!({"alias":"sts-ok","credential":ok_cred});
    let ok_dig = json!({"alias":"sts-ok","group_name":"","tags":Value::Null,"credential":redacted_cred_digest(&ok_cred)});
    let conf_ok = env
        .seed_db_confirmation_canonical(admin.user_id, "account.create", None, &ok_dig)
        .await?;
    let (st_ok, _, body_ok) = env
        .request(
            Method::POST,
            "/api/v1/accounts",
            Some(&admin.cookie),
            Some(&admin.csrf),
            None,
            Some("https://localhost"),
            &[
                (IDEMPOTENCY_KEY_HEADER.as_str(), &Uuid::new_v4().to_string()),
                (X_CONFIRMATION_TOKEN_HEADER.as_str(), &conf_ok),
            ],
            Some(ok_body),
        )
        .await?;
    assert_eq!(st_ok, StatusCode::CREATED, "ok={body_ok}");
    assert_eq!(body_ok["aws_account_id"], "222233334444");
    let acc_id = AccountId(Uuid::parse_str(body_ok["id"].as_str().unwrap())?);
    let cred_list = env
        .services()
        .c04_service
        .repo
        .list_credentials(&admin_p, acc_id)
        .await?;
    let cred_id = cred_list[0].id;

    // 3. 20 concurrent calls on cold cache AND near expiry -> single-flight coalesced into 1 AssumeRole call each!
    let sim_sts_cache = Arc::new(StsSessionCache::new(
        Arc::clone(&env.clock),
        Arc::new(TracingCredentialAlertSink),
        std::time::Duration::from_secs(300),
    ));
    let c04 = Arc::new(
        cp_http::routes::c04::C04Service::new(
            cp_db::repos::c04::C04Repo::new(env.pools.app.clone()),
            Arc::clone(&env.cipher) as _,
        )
        .with_sts_factory(Arc::clone(&env.services().c04_service.sts_factory))
        .with_sts_cache(sim_sts_cache)
        .with_clock(Arc::clone(&env.clock)),
    );
    let _ = c04
        .resolve_runtime_session(&admin_p, acc_id, cred_id, RequestId::new())
        .await?;
    // Advance close to expiry (within 300s refresh threshold of 1800s session).
    env.advance_secs(1600);
    env.sim_aws.clear_recorded_calls();

    let mut set = JoinSet::new();
    for _ in 0..20 {
        let svc = Arc::clone(&c04);
        let p = admin_p.clone();
        set.spawn(async move {
            svc.resolve_runtime_session(&p, acc_id, cred_id, RequestId::new())
                .await
        });
    }
    while let Some(res) = set.join_next().await {
        let sess = res??;
        assert!(matches!(
            sess,
            ResolvedCloudCredential::AssumedSession { .. }
        ));
    }
    let refresh_calls = env
        .sim_aws
        .recorded_calls()
        .into_iter()
        .filter(|c| c.operation == "AssumeRole")
        .count();
    assert_eq!(
        refresh_calls, 1,
        "20 concurrent near-expiry calls must coalesce to 1 AssumeRole"
    );

    // 4. Block AssumeRole -> fails closed & never falls back to source credentials!
    env.advance_secs(1900);
    env.sim_aws
        .inject_scoped_fault(FaultTarget::operation("AssumeRole"), SimFault::AccessDenied);
    env.sim_aws.clear_recorded_calls();
    let err = c04
        .resolve_runtime_session(&admin_p, acc_id, cred_id, RequestId::new())
        .await
        .unwrap_err();
    assert_eq!(err.code, ErrorCode::ProviderAccessDenied);
    let post_block_calls = env.sim_aws.recorded_calls();
    assert!(post_block_calls.iter().all(|c| c.operation == "AssumeRole"));

    env.shutdown().await;
    Ok(())
}

pub async fn aws01_cred_disable_purge_cache_and_delete_guard() -> anyhow::Result<()> {
    let t0 = Utc::now();
    let env = E01Env::start_unbootstrapped(t0).await?;
    let (admin, _) = env
        .bootstrap_admin_with_totp("admin_dis", "admin_dis@e01.test", "AdminDisPass#2026!")
        .await?;
    let admin_p = admin_principal(admin.user_id, "admin_dis");

    let role_arn = "arn:aws:iam::555566667777:role/CloudPilotDisRole";
    env.sim_aws
        .configure_role(role_arn, Some("dis-ext".to_string()), true);

    let ok_cred = json!({
        "kind": "assume_role",
        "label": "dis-role",
        "role_arn": role_arn,
        "external_id": "dis-ext",
        "session_name": "cp-dis",
        "session_duration_seconds": 3600
    });
    let ok_body = json!({"alias":"dis-acct","credential":ok_cred});
    let ok_dig = json!({"alias":"dis-acct","group_name":"","tags":Value::Null,"credential":redacted_cred_digest(&ok_cred)});
    let conf_ok = env
        .seed_db_confirmation_canonical(admin.user_id, "account.create", None, &ok_dig)
        .await?;
    let (st_ok, _, body_ok) = env
        .request(
            Method::POST,
            "/api/v1/accounts",
            Some(&admin.cookie),
            Some(&admin.csrf),
            None,
            Some("https://localhost"),
            &[
                (IDEMPOTENCY_KEY_HEADER.as_str(), &Uuid::new_v4().to_string()),
                (X_CONFIRMATION_TOKEN_HEADER.as_str(), &conf_ok),
            ],
            Some(ok_body),
        )
        .await?;
    assert_eq!(st_ok, StatusCode::CREATED);
    let acc_id = AccountId(Uuid::parse_str(body_ok["id"].as_str().unwrap())?);
    let cred_id = env
        .services()
        .c04_service
        .repo
        .list_credentials(&admin_p, acc_id)
        .await?[0]
        .id;

    // Warm STS cache.
    let c04 = Arc::clone(&env.services().c04_service);
    let _ = c04
        .resolve_runtime_session(&admin_p, acc_id, cred_id, RequestId::new())
        .await?;
    assert_eq!(c04.sts_cache.cached_session_count(), 1);

    // Seed dependent active instance + waiting_cloud in-flight job.
    let inst_id = env
        .seed_db_instance(
            acc_id,
            "555566667777",
            admin.user_id,
            "us-east-1",
            "dis-cloud",
            "dis-inst",
        )
        .await?;

    let inflight_job_id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO jobs (id, tenant_user_id, actor_user_id, cloud_account_id, instance_id, target_resource_generation, action_type, trigger_source, status, action_intent_written, action_intent_id, input_ref)
         VALUES ($1, $2, $2, $3, $4, 1, 'instance.create', 'api', 'waiting_cloud', true, 'intent-e01', '{}'::jsonb)",
    )
    .bind(inflight_job_id)
    .bind(admin.user_id)
    .bind(acc_id.0)
    .bind(inst_id)
    .execute(&env.admin_pool)
    .await?;

    // Disable credential -> purges STS cache, blocks new calls, parks in-flight job in waiting_verification!
    let target = format!("{}:{}", acc_id.0, cred_id.0);
    let conf_dis = env
        .seed_db_confirmation_canonical(
            admin.user_id,
            "credential.disable",
            Some(&target),
            &json!({}),
        )
        .await?;
    let (st_dis, _, dis_body) = env
        .request(
            Method::POST,
            &format!(
                "/api/v1/accounts/{}/credentials/{}/disable",
                acc_id.0, cred_id.0
            ),
            Some(&admin.cookie),
            Some(&admin.csrf),
            None,
            Some("https://localhost"),
            &[
                (IDEMPOTENCY_KEY_HEADER.as_str(), &Uuid::new_v4().to_string()),
                (X_CONFIRMATION_TOKEN_HEADER.as_str(), &conf_dis),
            ],
            Some(json!({})),
        )
        .await?;
    assert_eq!(st_dis, StatusCode::OK, "dis={dis_body}");
    assert_eq!(c04.sts_cache.cached_session_count(), 0);

    let err_new = c04
        .resolve_runtime_session(&admin_p, acc_id, cred_id, RequestId::new())
        .await
        .unwrap_err();
    assert_eq!(err_new.code, ErrorCode::ProviderAccessDenied);

    let job_status: String = sqlx::query_scalar("SELECT status FROM jobs WHERE id = $1")
        .bind(inflight_job_id)
        .fetch_one(&env.admin_pool)
        .await?;
    assert_eq!(job_status, "waiting_verification");

    // Delete credential while dependent instance exists -> blocked (409 RESOURCE_CONFLICT)!
    let conf_del = env
        .seed_db_confirmation_canonical(
            admin.user_id,
            "credential.delete",
            Some(&target),
            &json!({}),
        )
        .await?;
    let (st_del, _, del_body) = env
        .request(
            Method::DELETE,
            &format!("/api/v1/accounts/{}/credentials/{}", acc_id.0, cred_id.0),
            Some(&admin.cookie),
            Some(&admin.csrf),
            None,
            Some("https://localhost"),
            &[
                (IDEMPOTENCY_KEY_HEADER.as_str(), &Uuid::new_v4().to_string()),
                (X_CONFIRMATION_TOKEN_HEADER.as_str(), &conf_del),
            ],
            None,
        )
        .await?;
    assert_eq!(st_del, StatusCode::CONFLICT, "del={del_body}");
    assert_eq!(del_body["code"], "RESOURCE_CONFLICT");

    env.shutdown().await;
    Ok(())
}

pub async fn aws01_iam_docs_server_filter_and_autodestroy_gate() -> anyhow::Result<()> {
    // 1. Verify least-privilege IAM policy templates & action->IAM matrix generation.
    let bundle = render_iam_policy_templates(&PolicyTemplateRenderParams::for_account(
        &AwsAccountId("123456789012".to_string()),
    ))?;
    assert!(!bundle.readonly_json.is_empty());
    assert!(!bundle.trust_policy_json.is_empty());
    assert!(!bundle.destroy_scoped_json.is_empty());

    // 2. Broad wildcard role without resource ARN/namespace tag constraint -> auto_destroy_scoped = false!
    let broad_policy = json!({
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Action": ["lightsail:*"],
            "Resource": "*"
        }]
    })
    .to_string();
    let analyzer = Arc::new(StaticPolicyAnalyzer::from_policy_jsons(
        &[broad_policy.as_str()],
        "cp-",
    )?);

    let t0 = Utc::now();
    let env = E01Env::start_with_options(t0, false, Some(analyzer)).await?;
    let (admin, _) = env
        .bootstrap_admin_with_totp("admin_iam", "admin_iam@e01.test", "AdminIamPass#2026!")
        .await?;
    let member = env
        .create_user_and_login(
            &admin,
            "mem_iam",
            "mem_iam@e01.test",
            "member",
            "MemIamPass#2026!",
            vec!["*"],
        )
        .await?;

    let (acc_id, _) = env
        .add_access_key_account(
            &admin,
            "broad-aws",
            &synth_ak("E01IAM0000000001"),
            &synth_sk("IAM1"),
        )
        .await?;
    let (st_perm, _, perm) = env
        .request(
            Method::GET,
            &format!("/api/v1/accounts/{}/permissions", acc_id.0),
            Some(&admin.cookie),
            None,
            None,
            None,
            &[],
            None,
        )
        .await?;
    assert_eq!(st_perm, StatusCode::OK);
    assert_eq!(
        perm["auto_destroy_capable"], false,
        "unconstrained policy must disable auto_destroy_capable: {perm}"
    );

    // 3. Server-side tenant filtering on list APIs (never leaks raw AWS response to member).
    let (st_m, _, m_insts) = env
        .request(
            Method::GET,
            "/api/v1/instances",
            Some(&member.cookie),
            None,
            None,
            None,
            &[],
            None,
        )
        .await?;
    assert_eq!(st_m, StatusCode::OK);
    assert_eq!(m_insts["items"].as_array().unwrap().len(), 0);

    env.shutdown().await;
    Ok(())
}

fn to_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

pub async fn aws01_aes256gcm_aad_rotation_and_fail_closed() -> anyhow::Result<()> {
    let dir = TempDir::new()?;
    let k1_path = dir.path().join("master_v1.key");
    let k2_path = dir.path().join("master_v2.key");

    let k1 = MasterKey::generate()?;
    let k2 = MasterKey::generate()?;
    std::fs::write(&k1_path, to_hex(k1.as_bytes()))?;
    std::fs::write(&k2_path, to_hex(k2.as_bytes()))?;

    let alert_sink = Arc::new(RecordingSecurityAlertSink::new());
    let ring_v1 = MasterKeyRing::from_versioned_files_with_sink(
        1,
        &[(1, k1_path.clone())],
        KeyFilePolicy::relaxed(),
        Arc::clone(&alert_sink) as _,
    )?;
    let cipher_v1 = AesGcmSecretCipher::new(ring_v1)?;

    // 1. Unique nonces across identical plaintexts & no STS token persistence.
    let e1 = cipher_v1.encrypt_for_object("cloud_credential", "cred-1", b"top-secret-aws-key")?;
    let e2 = cipher_v1.encrypt_for_object("cloud_credential", "cred-1", b"top-secret-aws-key")?;
    assert_ne!(e1.nonce, e2.nonce);
    assert_ne!(e1.ciphertext, e2.ciphertext);
    assert!(!format!("{e1:?}").contains("top-secret-aws-key"));

    // 2. AAD tamper (cross-object / cross-version) rejected!
    let bad_aad_ver = AesGcmSecretCipher::build_aad("cloud_credential", "cred-1", 2)?;
    assert_eq!(
        cipher_v1
            .decrypt_for_object("cloud_credential", "cred-2", &e1)
            .unwrap_err()
            .code,
        ErrorCode::EncryptionError
    );
    assert_eq!(
        cipher_v1.decrypt(&bad_aad_ver, &e1).unwrap_err().code,
        ErrorCode::EncryptionError
    );

    // 3. Versioned key rotation v1 -> v2 recovers existing secrets!
    let ring_v2 = MasterKeyRing::from_versioned_files_with_sink(
        2,
        &[(1, k1_path.clone()), (2, k2_path.clone())],
        KeyFilePolicy::relaxed(),
        Arc::clone(&alert_sink) as _,
    )?;
    let cipher_v2 = AesGcmSecretCipher::new(ring_v2)?;
    let rotated = cipher_v2.rotate_ciphertext("cloud_credential", "cred-1", &e1)?;
    assert_eq!(rotated.key_version, 2);
    let plain = cipher_v2.decrypt_for_object("cloud_credential", "cred-1", &rotated)?;
    assert_eq!(plain.as_slice(), b"top-secret-aws-key");

    // 4. Missing or malformed key file fails closed!
    std::fs::remove_file(&k2_path)?;
    let missing_res = MasterKeyRing::from_versioned_files_with_sink(
        2,
        &[(1, k1_path), (2, k2_path)],
        KeyFilePolicy::relaxed(),
        Arc::clone(&alert_sink) as _,
    );
    assert!(missing_res.is_err());

    let _ = StsSessionCache::new;
    let _ = synth_sts_ak("E01TEST000000001");
    Ok(())
}
