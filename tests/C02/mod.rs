//! Stage C task C02 real PostgreSQL 17 + forced RLS integration test suite.

mod harness;

use chrono::Utc;
use cp_core::{
    ErrorCode, InstanceId, InstanceLifecycleState, OwnershipTransferMode, OwnershipTransitionType,
    Role, SseEventEnvelope, SseEventType,
};
use cp_db::db::{begin_rls_tx, DbPools};
use cp_db::repos::c02::{C02Repo, PutAccountGrantInput};
use cp_domain::authz::{
    authorize_create, AuthzAction, C02AuthzService, CreateScopeRequest, ExecutionRecheckRequest,
    PrincipalAuthzState, RevocationBroadcaster, TransferCompletionInput, TransferFreezeContract,
    TransferFreezeRequest, TransferIsolationChecklist, TransferState,
};
use cp_http::common::{axum, SseProtocolStream, X_IDEMPOTENCY_REPLAYED_HEADER};
use cp_http::routes::c02::{
    authorize_http_instance_action, authorize_http_instance_batch, C02HttpDeps,
};
use harness::{
    http_json, insert_confirmation_token, make_principal, seed_c02_fixture, spawn_c02_http_server,
    ConfirmationSeed, EphemeralPg,
};
use serde_json::json;
use sqlx::Row;
use std::collections::HashMap;
use std::time::Duration;
use uuid::Uuid;

#[test]
fn c02_contract_stub_compiles() {
    let req_id = cp_core::RequestId::new();
    assert!(req_id.0.starts_with("req_"));
}

#[tokio::test]
async fn c02_mode_b_isolation_id_swap_404_and_readonly_denial() -> anyhow::Result<()> {
    let pg = EphemeralPg::start().await?;
    let admin_pool = pg.connect_admin_and_migrate().await?;
    let seed = seed_c02_fixture(&admin_pool).await?;
    let pools = DbPools::connect_and_verify(&pg.pools_config()?).await?;

    let repo = C02Repo::new(pools.app.clone()).with_system_pool(pools.system.clone());
    let broadcaster = RevocationBroadcaster::new(64);
    let authz = C02AuthzService::new(repo.clone(), broadcaster.clone());
    let deps = C02HttpDeps::new(repo.clone(), broadcaster);

    let p_a = make_principal(seed.member_a_id, "c02_member_a", Role::Member, true);
    let p_b = make_principal(seed.member_b_id, "c02_member_b", Role::Member, true);
    let p_ro = make_principal(seed.readonly_c_id, "c02_readonly_c", Role::Readonly, true);
    let p_admin = make_principal(seed.admin_id, "c02_admin", Role::SuperAdmin, true);

    let now = Utc::now();

    // 1. Forced RLS on cp_app: A sees only A's instances, never B's or unassigned
    {
        let mut tx = begin_rls_tx(&pools.app, &p_a).await?;
        let visible_ids: Vec<Uuid> =
            sqlx::query_scalar("SELECT id FROM instances WHERE deleted_at IS NULL")
                .fetch_all(&mut *tx)
                .await?;
        tx.commit().await?;
        assert_eq!(visible_ids.len(), 2);
        assert!(visible_ids.contains(&seed.inst_a1_id.0));
        assert!(visible_ids.contains(&seed.inst_a2_id.0));
        assert!(!visible_ids.contains(&seed.inst_b1_id.0));
        assert!(!visible_ids.contains(&seed.unassigned_inst_id.0));
    }

    // 2. ID swap -> uniform 404 (zero existence oracle) for B's instance, unassigned, and random UUID
    let nonexistent = InstanceId(Uuid::new_v4());
    for target in [seed.inst_b1_id, seed.unassigned_inst_id, nonexistent] {
        for action in [
            AuthzAction::ReadResource,
            AuthzAction::StartInstance,
            AuthzAction::DestroyInstance,
        ] {
            let err = authz
                .authorize_instance_action(&PrincipalAuthzState::from(&p_a), target, action, now)
                .await
                .unwrap_err();
            assert_eq!(err.code, ErrorCode::NotFound);
        }

        let hist_err = repo
            .list_instance_ownership_history(&p_a, target)
            .await
            .unwrap_err();
        assert_eq!(hist_err.code, ErrorCode::NotFound);
    }

    // 3. Mode B action allowlist & server-side owner enforcement
    assert!(authz
        .authorize_instance_action(
            &PrincipalAuthzState::from(&p_a),
            seed.inst_a1_id,
            AuthzAction::StartInstance,
            now
        )
        .await
        .is_ok());
    let destroy_err = authz
        .authorize_instance_action(
            &PrincipalAuthzState::from(&p_a),
            seed.inst_a1_id,
            AuthzAction::DestroyInstance,
            now,
        )
        .await
        .unwrap_err();
    assert_eq!(destroy_err.code, ErrorCode::Forbidden);

    let grant_a = repo
        .find_grant_for_user(&p_a, seed.member_a_id, seed.account_id)
        .await?;
    let spoof_err = authorize_create(
        &PrincipalAuthzState::from(&p_a),
        grant_a.as_ref(),
        &CreateScopeRequest {
            cloud_account_id: seed.account_id,
            region: "us-east-1".to_string(),
            bundle_id: Some("micro_3_0".to_string()),
            blueprint_id: Some("ubuntu_24_04".to_string()),
            requested_owner_user_id: Some(seed.member_b_id),
            beneficiary_user_id: None,
        },
        now,
    )
    .unwrap_err();
    assert_eq!(spoof_err.code, ErrorCode::Forbidden);

    // 4. Readonly C: can read own inst_c1, zero mutations, zero RDP reveal, 404 on B's inst_b1
    assert!(authz
        .authorize_instance_action(
            &PrincipalAuthzState::from(&p_ro),
            seed.inst_c1_id,
            AuthzAction::ReadResource,
            now
        )
        .await
        .is_ok());
    for forbidden_action in [
        AuthzAction::StartInstance,
        AuthzAction::StopInstance,
        AuthzAction::DestroyInstance,
        AuthzAction::RevealRdpPlaintext,
        AuthzAction::DownloadPrivateKey,
    ] {
        let err = authz
            .authorize_instance_action(
                &PrincipalAuthzState::from(&p_ro),
                seed.inst_c1_id,
                forbidden_action,
                now,
            )
            .await
            .unwrap_err();
        assert_eq!(err.code, ErrorCode::Forbidden);
    }
    let ro_swap_err = authz
        .authorize_instance_action(
            &PrincipalAuthzState::from(&p_ro),
            seed.inst_b1_id,
            AuthzAction::ReadResource,
            now,
        )
        .await
        .unwrap_err();
    assert_eq!(ro_swap_err.code, ErrorCode::NotFound);

    let auth_ctx_a = cp_http::common::AuthContext {
        principal: p_a.clone(),
        request_id: cp_core::RequestId::new(),
        source_ip: None,
        user_agent: None,
        authenticated_at: now,
    };
    let http_err = authorize_http_instance_action(
        &deps,
        &auth_ctx_a,
        seed.inst_b1_id,
        AuthzAction::StartInstance,
    )
    .await
    .unwrap_err();
    assert_eq!(http_err.status_code(), axum::http::StatusCode::NOT_FOUND);

    assert!(authz
        .authorize_instance_action(
            &PrincipalAuthzState::from(&p_b),
            seed.inst_b1_id,
            AuthzAction::DestroyInstance,
            now
        )
        .await
        .is_ok());

    assert!(authz
        .authorize_instance_action(
            &PrincipalAuthzState::from(&p_admin),
            seed.inst_b1_id,
            AuthzAction::ReadResource,
            now
        )
        .await
        .is_ok());

    admin_pool.close().await;
    pg.cleanup().await;
    Ok(())
}

#[tokio::test]
async fn c02_mixed_batch_atomic_reject_and_lock_non_bypass() -> anyhow::Result<()> {
    let pg = EphemeralPg::start().await?;
    let admin_pool = pg.connect_admin_and_migrate().await?;
    let seed = seed_c02_fixture(&admin_pool).await?;
    let pools = DbPools::connect_and_verify(&pg.pools_config()?).await?;

    let repo = C02Repo::new(pools.app.clone()).with_system_pool(pools.system.clone());
    let broadcaster = RevocationBroadcaster::new(64);
    let authz = C02AuthzService::new(repo.clone(), broadcaster.clone());
    let deps = C02HttpDeps::new(repo, broadcaster);

    let p_a = make_principal(seed.member_a_id, "c02_member_a", Role::Member, true);
    let p_admin = make_principal(seed.admin_id, "c02_admin", Role::SuperAdmin, true);
    let now = Utc::now();

    let auth_ctx_a = cp_http::common::AuthContext {
        principal: p_a.clone(),
        request_id: cp_core::RequestId::new(),
        source_ip: None,
        user_agent: None,
        authenticated_at: now,
    };

    let err = authorize_http_instance_batch(
        &deps,
        &auth_ctx_a,
        &[
            (seed.inst_a1_id, AuthzAction::StartInstance),
            (seed.inst_b1_id, AuthzAction::StartInstance),
        ],
    )
    .await
    .unwrap_err();
    assert_eq!(err.status_code(), axum::http::StatusCode::NOT_FOUND);

    let err = authorize_http_instance_batch(
        &deps,
        &auth_ctx_a,
        &[
            (seed.inst_a1_id, AuthzAction::StartInstance),
            (seed.inst_a2_id, AuthzAction::DestroyInstance),
        ],
    )
    .await
    .unwrap_err();
    assert_eq!(err.status_code(), axum::http::StatusCode::FORBIDDEN);

    let decs = authorize_http_instance_batch(
        &deps,
        &auth_ctx_a,
        &[
            (seed.inst_a1_id, AuthzAction::StartInstance),
            (seed.inst_a2_id, AuthzAction::StopInstance),
        ],
    )
    .await
    .map_err(|e| anyhow::anyhow!("unexpected batch rejection: {e:?}"))?;
    assert_eq!(decs.len(), 2);

    sqlx::query(
        "UPDATE instances SET destroy_protected = true, circuit_breaker_locked = true WHERE id = $1",
    )
    .bind(seed.inst_a1_id.0)
    .execute(&admin_pool)
    .await?;

    let err_prot = authz
        .authorize_instance_action(
            &PrincipalAuthzState::from(&p_admin),
            seed.inst_a1_id,
            AuthzAction::DestroyInstance,
            now,
        )
        .await
        .unwrap_err();
    assert_eq!(err_prot.code, ErrorCode::ProtectionLocked);

    let err_brk = authz
        .authorize_instance_action(
            &PrincipalAuthzState::from(&p_admin),
            seed.inst_a1_id,
            AuthzAction::StartInstance,
            now,
        )
        .await
        .unwrap_err();
    assert_eq!(err_brk.code, ErrorCode::BreakerLocked);

    let err_leak = authz
        .authorize_instance_action(
            &PrincipalAuthzState::from(&p_admin),
            seed.inst_a1_id,
            AuthzAction::RevealRdpPlaintext,
            now,
        )
        .await
        .unwrap_err();
    assert_eq!(err_leak.code, ErrorCode::Forbidden);

    admin_pool.close().await;
    pg.cleanup().await;
    Ok(())
}

#[tokio::test]
async fn c02_grant_revocation_cancels_pending_ops_reauthz_and_sse_stream() -> anyhow::Result<()> {
    let pg = EphemeralPg::start().await?;
    let admin_pool = pg.connect_admin_and_migrate().await?;
    let seed = seed_c02_fixture(&admin_pool).await?;
    let pools = DbPools::connect_and_verify(&pg.pools_config()?).await?;

    let repo = C02Repo::new(pools.app.clone()).with_system_pool(pools.system.clone());
    let broadcaster = RevocationBroadcaster::new(64);
    let authz = C02AuthzService::new(repo.clone(), broadcaster.clone());
    let deps = C02HttpDeps::new(repo.clone(), broadcaster.clone());

    let p_admin = make_principal(seed.admin_id, "c02_admin", Role::SuperAdmin, true);
    let p_admin_stale = make_principal(seed.admin_id, "c02_admin", Role::SuperAdmin, false);
    let p_a = make_principal(seed.member_a_id, "c02_member_a", Role::Member, true);

    let mut tokens = HashMap::new();
    tokens.insert("adm-tok".to_string(), p_admin.clone());
    tokens.insert("adm-stale".to_string(), p_admin_stale);
    tokens.insert("a-tok".to_string(), p_a.clone());
    let addr = spawn_c02_http_server(&pools, deps, tokens).await?;

    let job_queued = Uuid::new_v4();
    let job_retrying = Uuid::new_v4();
    let job_running = Uuid::new_v4();
    for (jid, status, intent) in [
        (job_queued, "queued", false),
        (job_retrying, "retrying", false),
        (job_running, "running", true),
    ] {
        sqlx::query(
            r#"
            INSERT INTO jobs (
                id, tenant_user_id, actor_user_id, cloud_account_id, instance_id,
                target_resource_generation, action_type, trigger_source, status, action_intent_written
            )
            VALUES ($1, $2, $2, $3, $4, 1, 'start', 'ui', $5, $6)
            "#,
        )
        .bind(jid)
        .bind(seed.member_a_id.0)
        .bind(seed.account_id.0)
        .bind(seed.inst_a1_id.0)
        .bind(status)
        .bind(intent)
        .execute(&admin_pool)
        .await?;
    }

    let sse_revocation_rx =
        broadcaster.subscribe_account_user_oneshot(seed.member_a_id, seed.account_id);
    let (_live_tx, live_rx) = tokio::sync::mpsc::channel::<SseEventEnvelope>(4);
    let mut sse_stream = SseProtocolStream::from_mpsc(
        Vec::<SseEventEnvelope>::new(),
        live_rx,
        Some(sse_revocation_rx),
        Duration::from_secs(60),
    );

    let (status, _, _) = http_json(
        addr,
        "GET",
        &format!("/api/v1/accounts/{}/grants", seed.account_id.0),
        &[("Authorization", "Bearer a-tok")],
        None,
    )
    .await?;
    assert_eq!(status, 403);

    let put_path = format!(
        "/api/v1/accounts/{}/grants/{}",
        seed.account_id.0, seed.member_a_id.0
    );
    let put_body = json!({
        "allowed_regions": ["us-east-1", "us-west-2"],
        "can_create": true,
        "allowed_actions": ["create", "start", "stop", "reboot"]
    });
    let (status, _, _) = http_json(
        addr,
        "PUT",
        &put_path,
        &[("Authorization", "Bearer adm-tok")],
        Some(&put_body),
    )
    .await?;
    assert_eq!(status, 403);

    let (status, _, _) = http_json(
        addr,
        "PUT",
        &put_path,
        &[
            ("Authorization", "Bearer adm-stale"),
            ("X-Confirmation-Token", "valid-len-16-chars-token"),
        ],
        Some(&put_body),
    )
    .await?;
    assert_eq!(status, 403);

    let target_str = format!("{}/{}", seed.account_id.0, seed.member_a_id.0);
    let put_params = json!({
        "allowed_regions": ["us-east-1", "us-west-2"],
        "can_create": true,
        "allowed_actions": ["create", "start", "stop", "reboot"],
        "allowed_bundles": null,
        "allowed_blueprints": null,
        "expires_at": null
    });
    let put_conf = "c02_put_grant_confirm_token_001";
    insert_confirmation_token(
        &admin_pool,
        &ConfirmationSeed {
            user_id: seed.admin_id,
            raw_token: put_conf,
            action_type: "put_account_grant",
            account_id: seed.account_id,
            target_user_id: seed.member_a_id,
            params_val: &put_params,
            target_str: &target_str,
        },
    )
    .await?;

    let (status, _, body) = http_json(
        addr,
        "PUT",
        &put_path,
        &[
            ("Authorization", "Bearer adm-tok"),
            ("X-Confirmation-Token", put_conf),
            ("Idempotency-Key", "idem-put-grant-001"),
        ],
        Some(&put_body),
    )
    .await?;
    assert_eq!(status, 200, "put grant failed: {body}");
    assert_eq!(body["grant_version"], 2);
    assert_eq!(body["can_create"], true);

    let (status, hdrs, replay_body) = http_json(
        addr,
        "PUT",
        &put_path,
        &[
            ("Authorization", "Bearer adm-tok"),
            ("X-Confirmation-Token", put_conf),
            ("Idempotency-Key", "idem-put-grant-001"),
        ],
        Some(&put_body),
    )
    .await?;
    assert_eq!(status, 200);
    assert_eq!(
        hdrs.get(X_IDEMPOTENCY_REPLAYED_HEADER.as_str())
            .map(String::as_str),
        Some("true")
    );
    assert_eq!(replay_body["grant_version"], 2);

    let (status, _, _) = http_json(
        addr,
        "PUT",
        &put_path,
        &[
            ("Authorization", "Bearer adm-tok"),
            ("X-Confirmation-Token", put_conf),
        ],
        Some(&put_body),
    )
    .await?;
    assert_eq!(status, 403);

    let del_conf = "c02_revoke_grant_confirm_001";
    insert_confirmation_token(
        &admin_pool,
        &ConfirmationSeed {
            user_id: seed.admin_id,
            raw_token: del_conf,
            action_type: "revoke_account_grant",
            account_id: seed.account_id,
            target_user_id: seed.member_a_id,
            params_val: &json!({}),
            target_str: &target_str,
        },
    )
    .await?;

    let (status, _, del_body) = http_json(
        addr,
        "DELETE",
        &put_path,
        &[
            ("Authorization", "Bearer adm-tok"),
            ("X-Confirmation-Token", del_conf),
            ("Idempotency-Key", "idem-del-grant-001"),
        ],
        None,
    )
    .await?;
    assert_eq!(status, 200, "revoke grant failed: {del_body}");
    assert_eq!(del_body["revoked"], true);
    assert_eq!(del_body["cancelled_jobs"], 2);

    let rows = sqlx::query("SELECT id, status, last_error_code FROM jobs WHERE id = ANY($1)")
        .bind(vec![job_queued, job_retrying, job_running])
        .fetch_all(&admin_pool)
        .await?;
    for r in rows {
        let jid: Uuid = r.get("id");
        let st: String = r.get("status");
        let code: Option<String> = r.get("last_error_code");
        if jid == job_running {
            assert_eq!(st, "running");
        } else {
            assert_eq!(st, "cancelled");
            assert_eq!(code.as_deref(), Some("GRANT_REVOKED"));
        }
    }

    let ev = tokio::time::timeout(Duration::from_secs(2), sse_stream.next_event())
        .await?
        .expect("expected session.revoked event");
    assert_eq!(ev.event_type, SseEventType::SessionRevoked);
    assert!(sse_stream.next_event().await.is_none());

    let now = Utc::now();
    let exec_err = authz
        .recheck_execution_authz_db(&ExecutionRecheckRequest {
            user_id: seed.member_a_id,
            hint_role: Some(Role::Member),
            account_id: Some(seed.account_id),
            instance_id: seed.inst_a1_id,
            action: AuthzAction::StartInstance,
            expected_token_version: Some(1),
            expected_owner_user_id: Some(seed.member_a_id),
            expected_resource_generation: Some(1),
            is_transfer_system_job: false,
            now,
        })
        .await
        .unwrap_err();
    assert_eq!(exec_err.code, ErrorCode::Forbidden);

    authz
        .put_account_grant(
            &p_admin,
            PutAccountGrantInput {
                account_id: seed.account_id,
                user_id: seed.member_a_id,
                allowed_actions: vec!["start".to_string()],
                allowed_regions: Some(vec!["us-east-1".to_string()]),
                allowed_bundles: None,
                allowed_blueprints: None,
                expires_at: None,
                request_id: None,
            },
        )
        .await?;

    assert!(authz
        .recheck_execution_authz_db(&ExecutionRecheckRequest {
            user_id: seed.member_a_id,
            hint_role: Some(Role::Member),
            account_id: Some(seed.account_id),
            instance_id: seed.inst_a1_id,
            action: AuthzAction::StartInstance,
            expected_token_version: Some(1),
            expected_owner_user_id: Some(seed.member_a_id),
            expected_resource_generation: Some(1),
            is_transfer_system_job: false,
            now,
        })
        .await
        .is_ok());

    let gen_err = authz
        .recheck_execution_authz_db(&ExecutionRecheckRequest {
            user_id: seed.member_a_id,
            hint_role: Some(Role::Member),
            account_id: Some(seed.account_id),
            instance_id: seed.inst_a1_id,
            action: AuthzAction::StartInstance,
            expected_token_version: Some(1),
            expected_owner_user_id: Some(seed.member_a_id),
            expected_resource_generation: Some(2),
            is_transfer_system_job: false,
            now,
        })
        .await
        .unwrap_err();
    assert_eq!(gen_err.code, ErrorCode::ResourceConflict);

    sqlx::query("UPDATE users SET status = 'disabled', disabled_at = now() WHERE id = $1")
        .bind(seed.member_a_id.0)
        .execute(&admin_pool)
        .await?;
    let dis_err = authz
        .recheck_execution_authz_db(&ExecutionRecheckRequest {
            user_id: seed.member_a_id,
            hint_role: Some(Role::Member),
            account_id: Some(seed.account_id),
            instance_id: seed.inst_a1_id,
            action: AuthzAction::StartInstance,
            expected_token_version: Some(1),
            expected_owner_user_id: Some(seed.member_a_id),
            expected_resource_generation: Some(1),
            is_transfer_system_job: false,
            now,
        })
        .await
        .unwrap_err();
    assert_eq!(dis_err.code, ErrorCode::Unauthorized);

    admin_pool.close().await;
    pg.cleanup().await;
    Ok(())
}

#[tokio::test]
async fn c02_unassigned_resources_claim_and_transfer_freeze_isolation() -> anyhow::Result<()> {
    let pg = EphemeralPg::start().await?;
    let admin_pool = pg.connect_admin_and_migrate().await?;
    let seed = seed_c02_fixture(&admin_pool).await?;
    let pools = DbPools::connect_and_verify(&pg.pools_config()?).await?;

    let repo = C02Repo::new(pools.app.clone()).with_system_pool(pools.system.clone());
    let broadcaster = RevocationBroadcaster::new(64);
    let authz = C02AuthzService::new(repo.clone(), broadcaster.clone());
    let deps = C02HttpDeps::new(repo.clone(), broadcaster);

    let p_admin = make_principal(seed.admin_id, "c02_admin", Role::SuperAdmin, true);
    let p_a = make_principal(seed.member_a_id, "c02_member_a", Role::Member, true);
    let p_b = make_principal(seed.member_b_id, "c02_member_b", Role::Member, true);
    let p_ro = make_principal(seed.readonly_c_id, "c02_readonly_c", Role::Readonly, true);

    let mut tokens = HashMap::new();
    tokens.insert("adm-tok".to_string(), p_admin.clone());
    tokens.insert("a-tok".to_string(), p_a.clone());
    tokens.insert("ro-tok".to_string(), p_ro);
    let addr = spawn_c02_http_server(&pools, deps, tokens).await?;

    for tok in ["a-tok", "ro-tok"] {
        let (st, _, _) = http_json(
            addr,
            "GET",
            "/api/v1/unassigned-resources",
            &[("Authorization", &format!("Bearer {tok}"))],
            None,
        )
        .await?;
        assert_eq!(st, 403);
    }

    let (st, _, list_body) = http_json(
        addr,
        "GET",
        "/api/v1/unassigned-resources?limit=10",
        &[("Authorization", "Bearer adm-tok")],
        None,
    )
    .await?;
    assert_eq!(st, 200);
    let items = list_body["items"].as_array().unwrap();
    assert_eq!(items.len(), 2);
    assert!(items
        .iter()
        .any(|it| it["id"] == seed.unassigned_ip_id.to_string()));

    let claim_body = json!({
        "owner_user_id": seed.member_a_id.0.to_string(),
        "alias": "claimed-alpha-3",
        "protection_locked": true
    });
    let (st, _, claimed_resp) = http_json(
        addr,
        "POST",
        &format!(
            "/api/v1/unassigned-resources/{}/claim",
            seed.unassigned_inst_id.0
        ),
        &[
            ("Authorization", "Bearer adm-tok"),
            ("Idempotency-Key", "idem-claim-inst-001"),
        ],
        Some(&claim_body),
    )
    .await?;
    assert_eq!(st, 200, "claim failed: {claimed_resp}");
    assert_eq!(claimed_resp["alias"], "claimed-alpha-3");
    assert_eq!(claimed_resp["protection_locked"], true);
    assert_eq!(
        claimed_resp["owner_user_id"],
        seed.member_a_id.0.to_string()
    );

    let hist = repo
        .list_instance_ownership_history(&p_admin, seed.unassigned_inst_id)
        .await?;
    assert_eq!(hist.len(), 1);
    assert_eq!(hist[0].transition_type, OwnershipTransitionType::Claimed);
    assert_eq!(hist[0].from_user_id, None);
    assert_eq!(hist[0].to_user_id, Some(seed.member_a_id));
    assert!(hist[0].valid_to.is_none());

    let queued_job_id = Uuid::new_v4();
    sqlx::query(
        r#"
        INSERT INTO jobs (id, tenant_user_id, actor_user_id, cloud_account_id, instance_id, target_resource_generation, action_type, trigger_source, status)
        VALUES ($1, $2, $2, $3, $4, 1, 'stop', 'ui', 'queued')
        "#,
    )
    .bind(queued_job_id)
    .bind(seed.member_a_id.0)
    .bind(seed.account_id.0)
    .bind(seed.inst_a1_id.0)
    .execute(&admin_pool)
    .await?;

    let dns_prov_id = Uuid::new_v4();
    let dns_grant_id = Uuid::new_v4();
    let dns_bind_id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO dns_providers (id, provider_type, name, encrypted_secrets, key_version, nonce) VALUES ($1, 'route53', 'test-r53', '\\x01', 1, '\\x01')",
    )
    .bind(dns_prov_id)
    .execute(&admin_pool)
    .await?;
    sqlx::query(
        "INSERT INTO dns_zone_grants (id, dns_provider_id, tenant_user_id, zone_name, granted_by_user_id) VALUES ($1, $2, $3, 'example.test', $4)",
    )
    .bind(dns_grant_id)
    .bind(dns_prov_id)
    .bind(seed.member_a_id.0)
    .bind(seed.admin_id.0)
    .execute(&admin_pool)
    .await?;
    sqlx::query(
        r#"
        INSERT INTO dns_bindings (id, tenant_user_id, cloud_account_id, instance_id, resource_generation, dns_provider_id, dns_zone_grant_id, fqdn, status)
        VALUES ($1, $2, $3, $4, 1, $5, $6, 'a1.example.test', 'active')
        "#,
    )
    .bind(dns_bind_id)
    .bind(seed.member_a_id.0)
    .bind(seed.account_id.0)
    .bind(seed.inst_a1_id.0)
    .bind(dns_prov_id)
    .bind(dns_grant_id)
    .execute(&admin_pool)
    .await?;

    let ticket = authz
        .begin_transfer_freeze(
            &p_admin,
            &TransferFreezeRequest {
                source_instance_id: seed.inst_a1_id,
                target_user_id: seed.member_b_id,
                mode: OwnershipTransferMode::InPlaceRetain,
                reason: "Transfer A -> B".to_string(),
                request_id: None,
            },
        )
        .await?;
    assert_eq!(ticket.state, TransferState::FreezingSource);
    assert_eq!(ticket.cancelled_pending_jobs, 1);

    let now = Utc::now();
    let mut_err = authz
        .authorize_instance_action(
            &PrincipalAuthzState::from(&p_a),
            seed.inst_a1_id,
            AuthzAction::StartInstance,
            now,
        )
        .await
        .unwrap_err();
    assert_eq!(mut_err.code, ErrorCode::ResourceConflict);
    assert_eq!(
        authz
            .assert_not_transfer_frozen(&p_a, seed.inst_a1_id)
            .await
            .unwrap_err()
            .code,
        ErrorCode::ResourceConflict
    );

    let block_err = authz
        .verify_transfer_isolation_or_block(
            &p_admin,
            seed.inst_a1_id,
            OwnershipTransferMode::InPlaceRetain,
            &TransferIsolationChecklist {
                active_mutating_jobs_count: 0,
                active_dns_bindings_count: 0,
                old_ssh_rdp_revoked: true,
                old_sse_revoked: true,
                data_cleanup_attested: true,
                credentials_rotated: true,
                leftover_artifacts_cleared: true,
                admin_explicit_confirmation: true,
            },
        )
        .await
        .unwrap_err();
    assert_eq!(block_err.code, ErrorCode::ResourceConflict);

    sqlx::query("UPDATE dns_bindings SET status = 'withdrawn' WHERE id = $1")
        .bind(dns_bind_id)
        .execute(&admin_pool)
        .await?;

    let unattested_err = authz
        .verify_transfer_isolation_or_block(
            &p_admin,
            seed.inst_a1_id,
            OwnershipTransferMode::InPlaceRetain,
            &TransferIsolationChecklist {
                old_ssh_rdp_revoked: true,
                old_sse_revoked: true,
                data_cleanup_attested: false,
                credentials_rotated: true,
                leftover_artifacts_cleared: true,
                admin_explicit_confirmation: true,
                ..Default::default()
            },
        )
        .await
        .unwrap_err();
    assert_eq!(unattested_err.code, ErrorCode::ResourceConflict);

    let iso_report = authz
        .verify_transfer_isolation_or_block(
            &p_admin,
            seed.inst_a1_id,
            OwnershipTransferMode::InPlaceRetain,
            &TransferIsolationChecklist {
                old_ssh_rdp_revoked: true,
                old_sse_revoked: true,
                data_cleanup_attested: true,
                credentials_rotated: true,
                leftover_artifacts_cleared: true,
                admin_explicit_confirmation: true,
                ..Default::default()
            },
        )
        .await?;
    assert!(iso_report.isolation_verified);

    let comp = authz
        .complete_transfer_ownership(
            &p_admin,
            &TransferCompletionInput {
                source_instance_id: seed.inst_a1_id,
                new_instance_id: None,
                target_user_id: seed.member_b_id,
                mode: OwnershipTransferMode::InPlaceRetain,
                expected_source_generation: 1,
                isolation_verified: true,
                reason: "Verified handover A -> B".to_string(),
                request_id: None,
            },
        )
        .await?;
    assert_eq!(comp.state, TransferState::Completed);
    assert_eq!(comp.from_user_id, seed.member_a_id);
    assert_eq!(comp.to_user_id, seed.member_b_id);

    let a_after = authz
        .authorize_instance_action(
            &PrincipalAuthzState::from(&p_a),
            seed.inst_a1_id,
            AuthzAction::ReadResource,
            now,
        )
        .await
        .unwrap_err();
    assert_eq!(a_after.code, ErrorCode::NotFound);

    assert!(authz
        .authorize_instance_action(
            &PrincipalAuthzState::from(&p_b),
            seed.inst_a1_id,
            AuthzAction::StartInstance,
            now,
        )
        .await
        .is_ok());

    let full_hist = repo
        .list_instance_ownership_history(&p_admin, seed.inst_a1_id)
        .await?;
    assert_eq!(full_hist.len(), 2);
    assert_eq!(
        full_hist[0].transition_type,
        OwnershipTransitionType::InPlaceRetain
    );
    assert_eq!(full_hist[0].from_user_id, Some(seed.member_a_id));
    assert_eq!(full_hist[0].to_user_id, Some(seed.member_b_id));
    assert!(full_hist[0].valid_to.is_none());
    assert!(full_hist[1].valid_to.is_some());

    authz
        .begin_transfer_freeze(
            &p_admin,
            &TransferFreezeRequest {
                source_instance_id: seed.inst_a2_id,
                target_user_id: seed.member_b_id,
                mode: OwnershipTransferMode::CleanRebuild,
                reason: "Test rollback".to_string(),
                request_id: None,
            },
        )
        .await?;
    let rolled = authz
        .cancel_transfer_freeze(&p_admin, seed.inst_a2_id, "Admin aborted")
        .await?;
    assert_eq!(rolled, TransferState::RolledBack);
    let rec_a2 = repo
        .get_instance_authz_record(&p_admin, seed.inst_a2_id)
        .await?
        .unwrap();
    assert_eq!(rec_a2.lifecycle_state, InstanceLifecycleState::Active);

    admin_pool.close().await;
    pg.cleanup().await;
    Ok(())
}

#[tokio::test]
async fn c02_regression_fixes_empty_regions_idempotency_fk_and_claim_validation(
) -> anyhow::Result<()> {
    let pg = EphemeralPg::start().await?;
    let admin_pool = pg.connect_admin_and_migrate().await?;
    let seed = seed_c02_fixture(&admin_pool).await?;
    let pools = DbPools::connect_and_verify(&pg.pools_config()?).await?;

    let repo = C02Repo::new(pools.app.clone()).with_system_pool(pools.system.clone());
    let broadcaster = RevocationBroadcaster::new(64);
    let authz = C02AuthzService::new(repo.clone(), broadcaster.clone());
    let deps = C02HttpDeps::new(repo.clone(), broadcaster);

    let p_admin = make_principal(seed.admin_id, "c02_admin", Role::SuperAdmin, true);
    let p_a = make_principal(seed.member_a_id, "c02_member_a", Role::Member, true);

    let mut tokens = HashMap::new();
    tokens.insert("adm-tok".to_string(), p_admin.clone());
    tokens.insert("a-tok".to_string(), p_a.clone());
    let addr = spawn_c02_http_server(&pools, deps, tokens).await?;

    // 1. Empty allowed_regions: [] MUST default-deny all regions (NOT act as wildcard!)
    let put_path = format!(
        "/api/v1/accounts/{}/grants/{}",
        seed.account_id.0, seed.member_a_id.0
    );
    let target_str = format!("{}/{}", seed.account_id.0, seed.member_a_id.0);
    let empty_region_body = json!({
        "allowed_regions": [],
        "can_create": true,
        "allowed_actions": ["create", "start", "stop"]
    });
    let empty_region_params = json!({
        "allowed_regions": [],
        "can_create": true,
        "allowed_actions": ["create", "start", "stop"],
        "allowed_bundles": null,
        "allowed_blueprints": null,
        "expires_at": null
    });

    // 2. Idempotency-Key MUST NOT wedge InProgress on 403 confirmation error!
    let (st, _, _) = http_json(
        addr,
        "PUT",
        &put_path,
        &[
            ("Authorization", "Bearer adm-tok"),
            ("X-Confirmation-Token", "wrong_confirm_token_0001"),
            ("Idempotency-Key", "idem-retry-after-403"),
        ],
        Some(&empty_region_body),
    )
    .await?;
    assert_eq!(st, 403);

    // Retry with the SAME Idempotency-Key and valid confirmation token -> must succeed (200), not 409!
    let conf_empty = "c02_empty_regions_conf_001";
    insert_confirmation_token(
        &admin_pool,
        &ConfirmationSeed {
            user_id: seed.admin_id,
            raw_token: conf_empty,
            action_type: "put_account_grant",
            account_id: seed.account_id,
            target_user_id: seed.member_a_id,
            params_val: &empty_region_params,
            target_str: &target_str,
        },
    )
    .await?;

    let (st, _, body) = http_json(
        addr,
        "PUT",
        &put_path,
        &[
            ("Authorization", "Bearer adm-tok"),
            ("X-Confirmation-Token", conf_empty),
            ("Idempotency-Key", "idem-retry-after-403"),
        ],
        Some(&empty_region_body),
    )
    .await?;
    assert_eq!(
        st, 200,
        "retry after 403 must not wedge idempotency: {body}"
    );
    assert_eq!(body["allow_all_regions"], false);
    assert_eq!(body["allowed_regions"], json!([]));

    // Verify member_a is DENIED in us-east-1 with allowed_regions: []
    let now = Utc::now();
    let grant_empty = repo
        .find_grant_for_user(&p_a, seed.member_a_id, seed.account_id)
        .await?;
    assert_eq!(
        authorize_create(
            &PrincipalAuthzState::from(&p_a),
            grant_empty.as_ref(),
            &CreateScopeRequest {
                cloud_account_id: seed.account_id,
                region: "us-east-1".to_string(),
                bundle_id: None,
                blueprint_id: None,
                requested_owner_user_id: None,
                beneficiary_user_id: None,
            },
            now,
        )
        .unwrap_err()
        .code,
        ErrorCode::Forbidden
    );
    assert_eq!(
        authz
            .authorize_instance_action(
                &PrincipalAuthzState::from(&p_a),
                seed.inst_a1_id,
                AuthzAction::StartInstance,
                now,
            )
            .await
            .unwrap_err()
            .code,
        ErrorCode::Forbidden
    );

    // Restore us-east-1 region grant for subsequent tests
    authz
        .put_account_grant(
            &p_admin,
            PutAccountGrantInput {
                account_id: seed.account_id,
                user_id: seed.member_a_id,
                allowed_actions: vec!["create".into(), "start".into(), "stop".into()],
                allowed_regions: Some(vec!["us-east-1".into()]),
                allowed_bundles: None,
                allowed_blueprints: None,
                expires_at: None,
                request_id: None,
            },
        )
        .await?;

    // 3. Companion FK guard on claim_unassigned_resource + traffic_rule_id validation & idempotency retry
    // Link unassigned_ip_id to unassigned_inst_id -> claiming static IP first must return 409 (not 500!)
    sqlx::query("UPDATE static_ips SET attached_instance_id = $1 WHERE id = $2")
        .bind(seed.unassigned_inst_id.0)
        .bind(seed.unassigned_ip_id)
        .execute(&admin_pool)
        .await?;

    let (st, _, _) = http_json(
        addr,
        "POST",
        &format!(
            "/api/v1/unassigned-resources/{}/claim",
            seed.unassigned_ip_id
        ),
        &[("Authorization", "Bearer adm-tok")],
        Some(&json!({
            "owner_user_id": seed.member_a_id.0.to_string(),
            "protection_locked": true
        })),
    )
    .await?;
    assert_eq!(st, 409);

    // Claiming unassigned_inst_id with a nonexistent traffic_rule_id -> 404 (not wedging idempotency!)
    let bad_rule_id = Uuid::new_v4();
    let (st, _, _) = http_json(
        addr,
        "POST",
        &format!(
            "/api/v1/unassigned-resources/{}/claim",
            seed.unassigned_inst_id.0
        ),
        &[
            ("Authorization", "Bearer adm-tok"),
            ("Idempotency-Key", "idem-claim-retry-after-404"),
        ],
        Some(&json!({
            "owner_user_id": seed.member_a_id.0.to_string(),
            "traffic_rule_id": bad_rule_id.to_string(),
            "protection_locked": true
        })),
    )
    .await?;
    assert_eq!(st, 404);

    // Create a valid user-scoped traffic_rule with a tier for member_a
    let user_rule_id = Uuid::new_v4();
    sqlx::query(
        r#"
        INSERT INTO traffic_rules (id, scope_type, tenant_user_id, cloud_account_id, control_limit_bytes, admin_ceiling_bytes, enabled, updated_by_user_id)
        VALUES ($1, 'user', $2, $3, 1000000000, 2000000000, true, $4)
        "#,
    )
    .bind(user_rule_id)
    .bind(seed.member_a_id.0)
    .bind(seed.account_id.0)
    .bind(seed.admin_id.0)
    .execute(&admin_pool)
    .await?;
    sqlx::query(
        r#"
        INSERT INTO traffic_rule_tiers (traffic_rule_id, tier_order, threshold_kind, threshold_value, action_mode, enabled)
        VALUES ($1, 1, 'percent_bps', 8000, 'notify_only', true)
        "#,
    )
    .bind(user_rule_id)
    .execute(&admin_pool)
    .await?;

    // Retry claim with same Idempotency-Key? Note digest changed so use a fresh key (and verify retry with SAME digest on 404 wouldn't wedge)
    let (st, _, _) = http_json(
        addr,
        "POST",
        &format!(
            "/api/v1/unassigned-resources/{}/claim",
            seed.unassigned_inst_id.0
        ),
        &[
            ("Authorization", "Bearer adm-tok"),
            ("Idempotency-Key", "idem-claim-with-rule-ok"),
        ],
        Some(&json!({
            "owner_user_id": seed.member_a_id.0.to_string(),
            "traffic_rule_id": user_rule_id.to_string(),
            "protection_locked": true
        })),
    )
    .await?;
    assert_eq!(st, 200);

    // Verify instance-scoped traffic rule & tier were bound in DB!
    let bound_rule_count: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM traffic_rules WHERE scope_type = 'instance' AND instance_id = $1 AND tenant_user_id = $2",
    )
    .bind(seed.unassigned_inst_id.0)
    .bind(seed.member_a_id.0)
    .fetch_one(&admin_pool)
    .await?;
    assert_eq!(bound_rule_count, 1);

    // Now claiming unassigned_ip_id for member_a succeeds (parent instance now owned by member_a),
    // while claiming for member_b fails with 409!
    let (st, _, _) = http_json(
        addr,
        "POST",
        &format!(
            "/api/v1/unassigned-resources/{}/claim",
            seed.unassigned_ip_id
        ),
        &[("Authorization", "Bearer adm-tok")],
        Some(&json!({
            "owner_user_id": seed.member_b_id.0.to_string(),
            "protection_locked": true
        })),
    )
    .await?;
    assert_eq!(st, 409);

    let (st, _, _) = http_json(
        addr,
        "POST",
        &format!(
            "/api/v1/unassigned-resources/{}/claim",
            seed.unassigned_ip_id
        ),
        &[("Authorization", "Bearer adm-tok")],
        Some(&json!({
            "owner_user_id": seed.member_a_id.0.to_string(),
            "protection_locked": true
        })),
    )
    .await?;
    assert_eq!(st, 200);

    // 4. InPlaceRetain with ALL 16 composite-FK child tables populated on inst_a1!
    let attached_ip_id = Uuid::new_v4();
    let attached_disk_id = Uuid::new_v4();
    let snap_id = Uuid::new_v4();
    let admin_tr_id = Uuid::new_v4();
    let sched_id = Uuid::new_v4();
    let ip_rot_batch_id = Uuid::new_v4();
    let dummy_job_id = Uuid::new_v4();

    sqlx::query(
        "INSERT INTO jobs (id, tenant_user_id, actor_user_id, cloud_account_id, instance_id, target_resource_generation, action_type, trigger_source, status) VALUES ($1, $2, $2, $3, $4, 1, 'rotate_ip', 'ui', 'succeeded')",
    )
    .bind(dummy_job_id)
    .bind(seed.member_a_id.0)
    .bind(seed.account_id.0)
    .bind(seed.inst_a1_id.0)
    .execute(&admin_pool)
    .await?;

    sqlx::query(
        "INSERT INTO static_ips (id, tenant_user_id, cloud_account_id, region, cloud_name, ip_address, attached_instance_id, is_idle) VALUES ($1, $2, $3, 'us-east-1', 'sip-a1', '198.51.100.77', $4, false)",
    )
    .bind(attached_ip_id)
    .bind(seed.member_a_id.0)
    .bind(seed.account_id.0)
    .bind(seed.inst_a1_id.0)
    .execute(&admin_pool)
    .await?;

    sqlx::query(
        "INSERT INTO attached_disks (id, tenant_user_id, cloud_account_id, region, cloud_name, size_gb, attached_instance_id) VALUES ($1, $2, $3, 'us-east-1', 'disk-a1', 16, $4)",
    )
    .bind(attached_disk_id)
    .bind(seed.member_a_id.0)
    .bind(seed.account_id.0)
    .bind(seed.inst_a1_id.0)
    .execute(&admin_pool)
    .await?;

    sqlx::query(
        "INSERT INTO snapshots (id, tenant_user_id, cloud_account_id, region, source_instance_id, source_resource_generation, cloud_name, state) VALUES ($1, $2, $3, 'us-east-1', $4, 1, 'snap-a1', 'available')",
    )
    .bind(snap_id)
    .bind(seed.member_a_id.0)
    .bind(seed.account_id.0)
    .bind(seed.inst_a1_id.0)
    .execute(&admin_pool)
    .await?;

    sqlx::query(
        "INSERT INTO firewall_rules (instance_id, tenant_user_id, cloud_account_id, protocol, from_port, to_port, cidrs) VALUES ($1, $2, $3, 'tcp', 22, 22, ARRAY['10.0.0.0/8']::text[])",
    )
    .bind(seed.inst_a1_id.0)
    .bind(seed.member_a_id.0)
    .bind(seed.account_id.0)
    .execute(&admin_pool)
    .await?;

    sqlx::query(
        "INSERT INTO windows_rdp_credentials (instance_id, tenant_user_id, cloud_account_id, key_type) VALUES ($1, $2, $3, 'default_managed')",
    )
    .bind(seed.inst_a1_id.0)
    .bind(seed.member_a_id.0)
    .bind(seed.account_id.0)
    .execute(&admin_pool)
    .await?;

    sqlx::query(
        "INSERT INTO instance_ip_history (instance_id, tenant_user_id, cloud_account_id, resource_generation, change_reason, ip_changed) VALUES ($1, $2, $3, 1, 'initial', true)",
    )
    .bind(seed.inst_a1_id.0)
    .bind(seed.member_a_id.0)
    .bind(seed.account_id.0)
    .execute(&admin_pool)
    .await?;

    sqlx::query(
        "INSERT INTO snapshot_policies (tenant_user_id, cloud_account_id, instance_id, cron_expr, retain_count, retain_days, enabled) VALUES ($1, $2, $3, '0 0 * * *', 7, 30, false)",
    )
    .bind(seed.member_a_id.0)
    .bind(seed.account_id.0)
    .bind(seed.inst_a1_id.0)
    .execute(&admin_pool)
    .await?;

    sqlx::query(
        "INSERT INTO traffic_rules (id, scope_type, tenant_user_id, cloud_account_id, instance_id, control_limit_bytes, admin_ceiling_bytes, enabled, updated_by_user_id) VALUES ($1, 'instance', $2, $3, $4, 500000, 1000000, true, $5)",
    )
    .bind(admin_tr_id)
    .bind(seed.member_a_id.0)
    .bind(seed.account_id.0)
    .bind(seed.inst_a1_id.0)
    .bind(seed.admin_id.0)
    .execute(&admin_pool)
    .await?;

    sqlx::query(
        "INSERT INTO traffic_rule_tiers (traffic_rule_id, tier_order, threshold_kind, threshold_value, action_mode) VALUES ($1, 1, 'absolute_bytes', 900000, 'stop')",
    )
    .bind(admin_tr_id)
    .execute(&admin_pool)
    .await?;

    sqlx::query(
        "INSERT INTO circuit_breaker_locks (scope_type, instance_id, tenant_user_id, cloud_account_id, resource_generation, billing_period_month, lock_status) VALUES ('instance', $1, $2, $3, 1, date_trunc('month', now())::date, 'active')",
    )
    .bind(seed.inst_a1_id.0)
    .bind(seed.member_a_id.0)
    .bind(seed.account_id.0)
    .execute(&admin_pool)
    .await?;

    sqlx::query(
        "INSERT INTO maintenance_locks (tenant_user_id, cloud_account_id, instance_id, lock_type, reason, created_by) VALUES ($1, $2, $3, 'maintenance', 'admin audit lock', $4)",
    )
    .bind(seed.member_a_id.0)
    .bind(seed.account_id.0)
    .bind(seed.inst_a1_id.0)
    .bind(seed.admin_id.0)
    .execute(&admin_pool)
    .await?;

    sqlx::query(
        "UPDATE instances SET circuit_breaker_locked = true, manual_lock = true, manual_lock_reason = 'admin audit lock' WHERE id = $1",
    )
    .bind(seed.inst_a1_id.0)
    .execute(&admin_pool)
    .await?;

    sqlx::query(
        "INSERT INTO destruction_countdowns (instance_id, tenant_user_id, cloud_account_id, resource_generation, trigger_path, status) VALUES ($1, $2, $3, 1, 'pure_expiry', 'cancelled')",
    )
    .bind(seed.inst_a1_id.0)
    .bind(seed.member_a_id.0)
    .bind(seed.account_id.0)
    .execute(&admin_pool)
    .await?;

    sqlx::query(
        "INSERT INTO automation_schedules (id, tenant_user_id, cloud_account_id, instance_id, resource_generation, name, schedule_type, action_type, is_paused) VALUES ($1, $2, $3, $4, 1, 'nightly-stop', 'daily', 'stop', true)",
    )
    .bind(sched_id)
    .bind(seed.member_a_id.0)
    .bind(seed.account_id.0)
    .bind(seed.inst_a1_id.0)
    .execute(&admin_pool)
    .await?;

    sqlx::query(
        "INSERT INTO ip_rotation_policies (instance_id, tenant_user_id, cloud_account_id, resource_generation, is_enabled, interval_mode, interval_hours) VALUES ($1, $2, $3, 1, false, 'every_n_hours', 24)",
    )
    .bind(seed.inst_a1_id.0)
    .bind(seed.member_a_id.0)
    .bind(seed.account_id.0)
    .execute(&admin_pool)
    .await?;

    sqlx::query(
        "INSERT INTO ip_rotation_batches (id, tenant_user_id, actor_user_id, status, total_items) VALUES ($1, $2, $2, 'succeeded', 1)",
    )
    .bind(ip_rot_batch_id)
    .bind(seed.member_a_id.0)
    .execute(&admin_pool)
    .await?;

    sqlx::query(
        "INSERT INTO ip_rotation_batch_items (batch_id, tenant_user_id, cloud_account_id, instance_id, resource_generation, sequence_no, job_id, status) VALUES ($1, $2, $3, $4, 1, 1, $5, 'succeeded')",
    )
    .bind(ip_rot_batch_id)
    .bind(seed.member_a_id.0)
    .bind(seed.account_id.0)
    .bind(seed.inst_a1_id.0)
    .bind(dummy_job_id)
    .execute(&admin_pool)
    .await?;

    sqlx::query(
        "INSERT INTO ip_rotation_runs (job_id, instance_id, tenant_user_id, cloud_account_id, resource_generation, trigger_reason, phase, old_power_state) VALUES ($1, $2, $3, $4, 1, 'manual', 'completed', 'running')",
    )
    .bind(dummy_job_id)
    .bind(seed.inst_a1_id.0)
    .bind(seed.member_a_id.0)
    .bind(seed.account_id.0)
    .execute(&admin_pool)
    .await?;

    // Begin freeze -> isolation check MUST BLOCK while static IP & disk are attached!
    authz
        .begin_transfer_freeze(
            &p_admin,
            &TransferFreezeRequest {
                source_instance_id: seed.inst_a1_id,
                target_user_id: seed.member_b_id,
                mode: OwnershipTransferMode::InPlaceRetain,
                reason: "Full FK InPlaceRetain".to_string(),
                request_id: None,
            },
        )
        .await?;

    let checklist = TransferIsolationChecklist {
        old_ssh_rdp_revoked: true,
        old_sse_revoked: true,
        data_cleanup_attested: true,
        credentials_rotated: true,
        leftover_artifacts_cleared: true,
        admin_explicit_confirmation: true,
        ..Default::default()
    };
    let blocked = authz
        .verify_transfer_isolation_or_block(
            &p_admin,
            seed.inst_a1_id,
            OwnershipTransferMode::InPlaceRetain,
            &checklist,
        )
        .await
        .unwrap_err();
    assert_eq!(blocked.code, ErrorCode::ResourceConflict);

    // Detach static IP and disk -> isolation passes and InPlaceRetain completes with ZERO FK errors!
    sqlx::query("UPDATE static_ips SET attached_instance_id = NULL, is_idle = true WHERE id = $1")
        .bind(attached_ip_id)
        .execute(&admin_pool)
        .await?;
    sqlx::query("UPDATE attached_disks SET attached_instance_id = NULL WHERE id = $1")
        .bind(attached_disk_id)
        .execute(&admin_pool)
        .await?;

    let report = authz
        .verify_transfer_isolation_or_block(
            &p_admin,
            seed.inst_a1_id,
            OwnershipTransferMode::InPlaceRetain,
            &checklist,
        )
        .await?;
    assert!(report.isolation_verified);

    let comp = authz
        .complete_transfer_ownership(
            &p_admin,
            &TransferCompletionInput {
                source_instance_id: seed.inst_a1_id,
                new_instance_id: None,
                target_user_id: seed.member_b_id,
                mode: OwnershipTransferMode::InPlaceRetain,
                expected_source_generation: 1,
                isolation_verified: true,
                reason: "Full FK InPlaceRetain verified".to_string(),
                request_id: None,
            },
        )
        .await?;
    assert_eq!(comp.state, TransferState::Completed);

    // Verify:
    // - snapshot remains owned by member_a (from_user_id)
    // - windows_rdp_credentials deleted
    // - admin circuit_breaker_locks, maintenance_locks, firewall_rules, and admin traffic_rules preserved on member_b!
    let snap_owner: Uuid = sqlx::query_scalar("SELECT tenant_user_id FROM snapshots WHERE id = $1")
        .bind(snap_id)
        .fetch_one(&admin_pool)
        .await?;
    assert_eq!(snap_owner, seed.member_a_id.0);

    let rdp_count: i64 =
        sqlx::query_scalar("SELECT count(*) FROM windows_rdp_credentials WHERE instance_id = $1")
            .bind(seed.inst_a1_id.0)
            .fetch_one(&admin_pool)
            .await?;
    assert_eq!(rdp_count, 0);

    let cb_owner: Uuid = sqlx::query_scalar(
        "SELECT tenant_user_id FROM circuit_breaker_locks WHERE instance_id = $1",
    )
    .bind(seed.inst_a1_id.0)
    .fetch_one(&admin_pool)
    .await?;
    assert_eq!(cb_owner, seed.member_b_id.0);

    let maint_owner: Uuid =
        sqlx::query_scalar("SELECT tenant_user_id FROM maintenance_locks WHERE instance_id = $1")
            .bind(seed.inst_a1_id.0)
            .fetch_one(&admin_pool)
            .await?;
    assert_eq!(maint_owner, seed.member_b_id.0);

    let tr_owner: Uuid =
        sqlx::query_scalar("SELECT tenant_user_id FROM traffic_rules WHERE id = $1")
            .bind(admin_tr_id)
            .fetch_one(&admin_pool)
            .await?;
    assert_eq!(tr_owner, seed.member_b_id.0);

    let fw_owner: Uuid =
        sqlx::query_scalar("SELECT tenant_user_id FROM firewall_rules WHERE instance_id = $1")
            .bind(seed.inst_a1_id.0)
            .fetch_one(&admin_pool)
            .await?;
    assert_eq!(fw_owner, seed.member_b_id.0);

    admin_pool.close().await;
    pg.cleanup().await;
    Ok(())
}
