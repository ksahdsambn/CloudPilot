//! Stage D task D29 integration test suite (`CF-03`, `DNS-02`, `JOB-03`).
//!
//! Real PostgreSQL 17 + `SimAwsSuite` + `SimClock` + `D10` DNS mock coverage:
//! 1. `cp_http::routes::build_router()` panic-free check + policy spec validation & schedule computation
//! 2. Policy CRUD, `policy_version` CAS, `Forced RLS` cross-tenant isolation, 3-role RBAC, Mode B grant check, `Idempotency-Key` replay / `409`
//! 3. Preflight blockers (`422` `STATIC_IP_ATTACHED`, `422` `IPV6_ONLY_UNSUPPORTED`, `409` `INSTANCE_NOT_RUNNING`, `409` `BREAKER_LOCKED`, `409` `MANUAL_STOP_LOCKED`, `409` `MAINTENANCE_LOCKED`, `409` `COOLDOWN_ACTIVE`, `409` `DAILY_LIMIT_EXCEEDED`, `409` `CONCURRENCY_LIMIT_REACHED`)
//! 4. Dynamic IPv4 `stop` -> `start` rotation -> `instances.public_ipv4` + `instance_ip_history` + `D10` DNS auto-update + same-IP/repeat-IP detection
//! 5. Partial DNS failure safety (`degraded_pending_retry` WITHOUT reverting healthy instance IP/state) + DNS-only retry (`IP-08`)
//! 6. Mid-flight lock pause (`IP-09` never calls `StartInstance`), crash/timeout reconciliation (`IP-10`), and due scheduled rotation execution

mod harness;

use chrono::{DateTime, Duration as ChronoDuration, NaiveTime, TimeZone, Utc};
use cp_core::{
    Clock, CloudCallContext, CoreResult, CreateLightsailInstanceSpec, DnsRecordMode, DnsRecordType,
    InstancePowerState, IpAddressType, IpRotationBatchItemStatus, IpRotationBatchStatus,
    IpRotationMode, IpRotationPhase, LightsailAccessDetails, LightsailBlueprintInfo,
    LightsailBundleInfo, LightsailClient, LightsailInstanceInfo, LightsailMetricDatapoint,
    LightsailOperationInfo, LightsailPortInfo, LightsailRegionInfo, RequestId,
};
use cp_db::db::{begin_default_deny_tx, begin_rls_tx, begin_worker_tx, DbContext};
use cp_db::repos::d29::{CreateIpRotationRunInput, UpdateIpRotationRunInput};
use cp_domain::compute::rotate::{
    compute_policy_next_run, is_within_maintenance_window, parse_maintenance_window,
    validate_policy_spec, IpRotationConfig, IpRotationRequest, IpRotationService,
    PolicyScheduleSpec, RotationTriggerKind,
};
use cp_http::common::async_trait;
use cp_http::common::http::{Method, StatusCode};
use cp_http::common::{AppState, X_IDEMPOTENCY_REPLAYED_HEADER};
use cp_http::routes::build_router;
use cp_sim::chrono_tz::Tz;
use harness::{D29TestEnv, SimDnsProvider};
use serde_json::json;
use sqlx::Row;
use std::collections::BTreeMap;
use std::net::IpAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

fn dt(y: i32, m: u32, d: u32, h: u32, min: u32, s: u32) -> DateTime<Utc> {
    Utc.with_ymd_and_hms(y, m, d, h, min, s).unwrap()
}

/// Wrapper around `SimAwsSuite` that trips a lock immediately on `StopInstance`
/// to deterministically test `IP-09` mid-flight lock re-verification.
struct MidflightLockInjectingLightsail {
    inner: Arc<dyn LightsailClient>,
    system_pool: sqlx::PgPool,
    target_instance_id: uuid::Uuid,
    start_calls: AtomicUsize,
}

#[async_trait]
impl LightsailClient for MidflightLockInjectingLightsail {
    async fn get_regions(&self, ctx: &CloudCallContext) -> CoreResult<Vec<LightsailRegionInfo>> {
        self.inner.get_regions(ctx).await
    }
    async fn get_bundles(&self, ctx: &CloudCallContext) -> CoreResult<Vec<LightsailBundleInfo>> {
        self.inner.get_bundles(ctx).await
    }
    async fn get_blueprints(
        &self,
        ctx: &CloudCallContext,
    ) -> CoreResult<Vec<LightsailBlueprintInfo>> {
        self.inner.get_blueprints(ctx).await
    }
    async fn get_instances(
        &self,
        ctx: &CloudCallContext,
    ) -> CoreResult<Vec<LightsailInstanceInfo>> {
        self.inner.get_instances(ctx).await
    }
    async fn get_instance(
        &self,
        ctx: &CloudCallContext,
        instance_name: &str,
    ) -> CoreResult<Option<LightsailInstanceInfo>> {
        self.inner.get_instance(ctx, instance_name).await
    }
    async fn get_instance_state(
        &self,
        ctx: &CloudCallContext,
        instance_name: &str,
    ) -> CoreResult<InstancePowerState> {
        self.inner.get_instance_state(ctx, instance_name).await
    }
    async fn get_instance_port_states(
        &self,
        ctx: &CloudCallContext,
        instance_name: &str,
    ) -> CoreResult<Vec<LightsailPortInfo>> {
        self.inner
            .get_instance_port_states(ctx, instance_name)
            .await
    }
    async fn get_instance_metric_data(
        &self,
        ctx: &CloudCallContext,
        instance_name: &str,
        metric_name: &str,
        start_time: DateTime<Utc>,
        end_time: DateTime<Utc>,
        period_seconds: i32,
    ) -> CoreResult<Vec<LightsailMetricDatapoint>> {
        self.inner
            .get_instance_metric_data(
                ctx,
                instance_name,
                metric_name,
                start_time,
                end_time,
                period_seconds,
            )
            .await
    }
    async fn get_instance_access_details(
        &self,
        ctx: &CloudCallContext,
        instance_name: &str,
        protocol: &str,
    ) -> CoreResult<LightsailAccessDetails> {
        self.inner
            .get_instance_access_details(ctx, instance_name, protocol)
            .await
    }
    async fn create_instances(
        &self,
        ctx: &CloudCallContext,
        spec: &CreateLightsailInstanceSpec,
    ) -> CoreResult<Vec<LightsailOperationInfo>> {
        self.inner.create_instances(ctx, spec).await
    }
    async fn start_instance(
        &self,
        ctx: &CloudCallContext,
        instance_name: &str,
    ) -> CoreResult<Vec<LightsailOperationInfo>> {
        self.start_calls.fetch_add(1, Ordering::SeqCst);
        self.inner.start_instance(ctx, instance_name).await
    }
    async fn stop_instance(
        &self,
        ctx: &CloudCallContext,
        instance_name: &str,
    ) -> CoreResult<Vec<LightsailOperationInfo>> {
        let res = self.inner.stop_instance(ctx, instance_name).await?;
        let mut tx = begin_worker_tx(&self.system_pool).await?;
        sqlx::query("UPDATE instances SET circuit_breaker_locked = true WHERE id = $1")
            .bind(self.target_instance_id)
            .execute(&mut *tx)
            .await
            .map_err(|e| {
                cp_core::CoreError::new(cp_core::ErrorCode::DatabaseError, e.to_string())
            })?;
        tx.commit().await.map_err(|e| {
            cp_core::CoreError::new(cp_core::ErrorCode::DatabaseError, e.to_string())
        })?;
        Ok(res)
    }
    async fn reboot_instance(
        &self,
        ctx: &CloudCallContext,
        instance_name: &str,
    ) -> CoreResult<Vec<LightsailOperationInfo>> {
        self.inner.reboot_instance(ctx, instance_name).await
    }
    async fn delete_instance(
        &self,
        ctx: &CloudCallContext,
        instance_name: &str,
        force_delete_add_ons: bool,
    ) -> CoreResult<Vec<LightsailOperationInfo>> {
        self.inner
            .delete_instance(ctx, instance_name, force_delete_add_ons)
            .await
    }
    async fn create_instance_snapshot(
        &self,
        ctx: &CloudCallContext,
        instance_name: &str,
        snapshot_name: &str,
        tags: &BTreeMap<String, String>,
    ) -> CoreResult<Vec<LightsailOperationInfo>> {
        self.inner
            .create_instance_snapshot(ctx, instance_name, snapshot_name, tags)
            .await
    }
    async fn delete_instance_snapshot(
        &self,
        ctx: &CloudCallContext,
        snapshot_name: &str,
    ) -> CoreResult<Vec<LightsailOperationInfo>> {
        self.inner
            .delete_instance_snapshot(ctx, snapshot_name)
            .await
    }
    async fn get_operations_for_resource(
        &self,
        ctx: &CloudCallContext,
        resource_name: &str,
    ) -> CoreResult<Vec<LightsailOperationInfo>> {
        self.inner
            .get_operations_for_resource(ctx, resource_name)
            .await
    }
    async fn get_operation(
        &self,
        ctx: &CloudCallContext,
        operation_id: &str,
    ) -> CoreResult<LightsailOperationInfo> {
        self.inner.get_operation(ctx, operation_id).await
    }
    async fn set_ip_address_type(
        &self,
        ctx: &CloudCallContext,
        resource_name: &str,
        ip_address_type: IpAddressType,
    ) -> CoreResult<Vec<LightsailOperationInfo>> {
        self.inner
            .set_ip_address_type(ctx, resource_name, ip_address_type)
            .await
    }
    async fn put_instance_public_ports(
        &self,
        ctx: &CloudCallContext,
        instance_name: &str,
        ports: &[LightsailPortInfo],
    ) -> CoreResult<Vec<LightsailOperationInfo>> {
        self.inner
            .put_instance_public_ports(ctx, instance_name, ports)
            .await
    }
    async fn allocate_static_ip(
        &self,
        ctx: &CloudCallContext,
        static_ip_name: &str,
    ) -> CoreResult<Vec<LightsailOperationInfo>> {
        self.inner.allocate_static_ip(ctx, static_ip_name).await
    }
    async fn attach_static_ip(
        &self,
        ctx: &CloudCallContext,
        static_ip_name: &str,
        instance_name: &str,
    ) -> CoreResult<Vec<LightsailOperationInfo>> {
        self.inner
            .attach_static_ip(ctx, static_ip_name, instance_name)
            .await
    }
    async fn detach_static_ip(
        &self,
        ctx: &CloudCallContext,
        static_ip_name: &str,
    ) -> CoreResult<Vec<LightsailOperationInfo>> {
        self.inner.detach_static_ip(ctx, static_ip_name).await
    }
    async fn release_static_ip(
        &self,
        ctx: &CloudCallContext,
        static_ip_name: &str,
    ) -> CoreResult<Vec<LightsailOperationInfo>> {
        self.inner.release_static_ip(ctx, static_ip_name).await
    }
    async fn create_key_pair(
        &self,
        ctx: &CloudCallContext,
        key_pair_name: &str,
        tags: &BTreeMap<String, String>,
    ) -> CoreResult<(
        String,
        Option<cp_providers::aws::credentials::Zeroizing<String>>,
    )> {
        self.inner.create_key_pair(ctx, key_pair_name, tags).await
    }
    async fn delete_key_pair(&self, ctx: &CloudCallContext, key_pair_name: &str) -> CoreResult<()> {
        self.inner.delete_key_pair(ctx, key_pair_name).await
    }
    async fn tag_resource(
        &self,
        ctx: &CloudCallContext,
        resource_name: &str,
        tags: &BTreeMap<String, String>,
    ) -> CoreResult<Vec<LightsailOperationInfo>> {
        self.inner.tag_resource(ctx, resource_name, tags).await
    }
}

#[test]
fn t01_build_router_panic_free_and_policy_validation() {
    // Full router assembly must not panic from route overlap against D01..D28.
    let _router = build_router(AppState::default());

    let (s, e) = parse_maintenance_window("23:00-02:00").expect("midnight wrap window");
    let tz: Tz = "UTC".parse().unwrap();
    assert!(is_within_maintenance_window(
        s,
        e,
        tz,
        dt(2026, 12, 10, 23, 30, 0)
    ));
    assert!(is_within_maintenance_window(
        s,
        e,
        tz,
        dt(2026, 12, 11, 1, 15, 0)
    ));
    assert!(!is_within_maintenance_window(
        s,
        e,
        tz,
        dt(2026, 12, 11, 12, 0, 0)
    ));

    assert!(validate_policy_spec(&PolicyScheduleSpec {
        is_enabled: true,
        interval_mode: IpRotationMode::EveryNHours,
        interval_hours: Some(0),
        time_of_day: None,
        day_of_week: None,
        cron_expr: None,
        iana_timezone: "UTC".to_string(),
        maintenance_window_start: None,
        maintenance_window_end: None,
        cooldown_seconds: 600,
        daily_limit: 5,
    })
    .is_err());

    assert!(validate_policy_spec(&PolicyScheduleSpec {
        is_enabled: true,
        interval_mode: IpRotationMode::Cron,
        interval_hours: None,
        time_of_day: None,
        day_of_week: None,
        cron_expr: Some("0 */6 * * *".to_string()),
        iana_timezone: "America/New_York".to_string(),
        maintenance_window_start: Some(NaiveTime::from_hms_opt(2, 0, 0).unwrap()),
        maintenance_window_end: Some(NaiveTime::from_hms_opt(4, 0, 0).unwrap()),
        cooldown_seconds: 600,
        daily_limit: 5,
    })
    .is_ok());

    let ent = cp_core::IpRotationPolicyEntity {
        id: cp_core::IpRotationPolicyId::new_v4(),
        instance_id: cp_core::InstanceId::new_v4(),
        tenant_user_id: cp_core::UserId::new_v4(),
        cloud_account_id: cp_core::AccountId::new_v4(),
        resource_generation: 1,
        is_enabled: true,
        interval_mode: IpRotationMode::EveryNHours,
        interval_hours: Some(4),
        time_of_day: None,
        day_of_week: None,
        cron_expr: None,
        iana_timezone: "UTC".to_string(),
        maintenance_window_start: None,
        maintenance_window_end: None,
        cooldown_seconds: 600,
        daily_limit: 5,
        policy_version: 1,
        next_run_at: None,
        last_rotated_at: None,
    };
    let next = compute_policy_next_run(&ent, dt(2026, 12, 10, 10, 0, 0))
        .unwrap()
        .unwrap();
    assert_eq!(next, dt(2026, 12, 10, 14, 0, 0));
}

#[tokio::test]
async fn t02_policy_crud_cas_forced_rls_3role_rbac_and_idempotency() -> anyhow::Result<()> {
    let env = D29TestEnv::start_at(dt(2026, 12, 10, 12, 0, 0)).await?;
    let acct = env.seed_cloud_account("111122223333", "prod-a").await?;
    env.seed_user_grant_and_quota(
        env.users.alice.user_id,
        acct,
        &["create", "start", "stop", "rotate_ip"],
        5,
    )
    .await?;
    env.seed_user_grant_and_quota(
        env.users.bob.user_id,
        acct,
        &["create", "start", "stop"], // NOTE: bob does NOT have rotate_ip grant!
        5,
    )
    .await?;

    let inst_alice = env
        .seed_instance(
            acct,
            "111122223333",
            Some(env.users.alice.user_id),
            "us-east-1",
            "alice-dyn-1",
            InstancePowerState::Running,
            IpAddressType::Dualstack,
            Some("198.51.100.10".parse()?),
            vec!["2001:db8::10".parse()?],
            false,
        )
        .await?;
    let inst_bob = env
        .seed_instance(
            acct,
            "111122223333",
            Some(env.users.bob.user_id),
            "us-east-1",
            "bob-dyn-1",
            InstancePowerState::Running,
            IpAddressType::Dualstack,
            Some("198.51.100.20".parse()?),
            vec!["2001:db8::20".parse()?],
            false,
        )
        .await?;

    // 1. Readonly cannot create policy -> 403
    let (st, _, _) = env
        .request(
            Method::POST,
            "/api/v1/ip-rotation-policies",
            "tok_ro",
            Some("idem-ro-1"),
            Some(json!({
                "instance_ids": [inst_alice.0.to_string()],
                "interval_mode": "every_n_hours",
                "every_n_hours": 6,
                "cooldown_seconds": 600,
                "daily_limit": 5,
                "enabled": true
            })),
        )
        .await?;
    assert_eq!(st, StatusCode::FORBIDDEN);

    // 2. Bob missing rotate_ip grant -> 403
    let (st, _, _) = env
        .request(
            Method::POST,
            "/api/v1/ip-rotation-policies",
            "tok_bob",
            Some("idem-bob-nogrant"),
            Some(json!({
                "instance_ids": [inst_bob.0.to_string()],
                "interval_mode": "daily",
                "cooldown_seconds": 600,
                "daily_limit": 3,
                "enabled": true
            })),
        )
        .await?;
    assert_eq!(st, StatusCode::FORBIDDEN);

    // 3. Alice creates policy with Idempotency-Key -> 201 Created
    let create_payload = json!({
        "name": "alice-nightly",
        "instance_ids": [inst_alice.0.to_string()],
        "interval_mode": "every_n_hours",
        "every_n_hours": 6,
        "timezone": "UTC",
        "maintenance_window": "01:00-05:00",
        "cooldown_seconds": 600,
        "daily_limit": 4,
        "enabled": true
    });
    let (st, hdr, body) = env
        .request(
            Method::POST,
            "/api/v1/ip-rotation-policies",
            "tok_alice",
            Some("idem-pol-create-1"),
            Some(create_payload.clone()),
        )
        .await?;
    assert_eq!(st, StatusCode::CREATED, "create body: {body}");
    assert!(hdr.get(X_IDEMPOTENCY_REPLAYED_HEADER.as_str()).is_none());
    let policy_id = body["id"].as_str().unwrap().to_string();
    assert_eq!(body["policy_version"], 1);
    assert_eq!(body["maintenance_window"], "01:00-05:00");

    // 4. Idempotency replay -> 201 + X-Idempotency-Replayed: true
    let (st, hdr, replay_body) = env
        .request(
            Method::POST,
            "/api/v1/ip-rotation-policies",
            "tok_alice",
            Some("idem-pol-create-1"),
            Some(create_payload),
        )
        .await?;
    assert_eq!(st, StatusCode::CREATED);
    assert_eq!(
        hdr.get(X_IDEMPOTENCY_REPLAYED_HEADER.as_str()).unwrap(),
        "true"
    );
    assert_eq!(replay_body["id"], policy_id);

    // 5. Idempotency key conflict with different payload -> 409 IDEMPOTENCY_KEY_CONFLICT
    let (st, _, conflict_body) = env
        .request(
            Method::POST,
            "/api/v1/ip-rotation-policies",
            "tok_alice",
            Some("idem-pol-create-1"),
            Some(json!({
                "instance_ids": [inst_alice.0.to_string()],
                "interval_mode": "daily",
                "cooldown_seconds": 300,
                "daily_limit": 2,
                "enabled": true
            })),
        )
        .await?;
    assert_eq!(st, StatusCode::CONFLICT, "conflict body: {conflict_body}");
    assert_eq!(conflict_body["code"], "IDEMPOTENCY_KEY_CONFLICT");

    // 6. Forced RLS isolation: Bob gets 404 on Alice's policy and sees 0 in list; Admin sees 1
    let (st, _, _) = env
        .request(
            Method::GET,
            &format!("/api/v1/ip-rotation-policies/{policy_id}"),
            "tok_bob",
            None,
            None,
        )
        .await?;
    assert_eq!(st, StatusCode::NOT_FOUND);

    let (st, _, bob_list) = env
        .request(
            Method::GET,
            "/api/v1/ip-rotation-policies",
            "tok_bob",
            None,
            None,
        )
        .await?;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(bob_list["items"].as_array().unwrap().len(), 0);

    let (st, _, admin_list) = env
        .request(
            Method::GET,
            "/api/v1/ip-rotation-policies",
            "tok_admin",
            None,
            None,
        )
        .await?;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(admin_list["items"].as_array().unwrap().len(), 1);

    // Default-deny empty DB context sees 0 rows under Forced RLS
    let mut dd_tx = begin_default_deny_tx(&env.pools.app).await?;
    let dd_count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM ip_rotation_policies")
        .fetch_one(&mut *dd_tx)
        .await?;
    dd_tx.commit().await?;
    assert_eq!(dd_count, 0);

    // 7. PATCH with optimistic CAS (stale version -> 409 VERSION_CONFLICT, matching -> 200)
    let (st, _, stale_body) = env
        .request(
            Method::PATCH,
            &format!("/api/v1/ip-rotation-policies/{policy_id}"),
            "tok_alice",
            Some("idem-pol-patch-stale"),
            Some(json!({ "daily_limit": 8, "expected_version": 99 })),
        )
        .await?;
    assert_eq!(st, StatusCode::CONFLICT);
    assert_eq!(stale_body["code"], "VERSION_CONFLICT");

    let (st, _, patched) = env
        .request(
            Method::PATCH,
            &format!("/api/v1/ip-rotation-policies/{policy_id}"),
            "tok_alice",
            Some("idem-pol-patch-ok"),
            Some(json!({ "daily_limit": 8, "expected_version": 1 })),
        )
        .await?;
    assert_eq!(st, StatusCode::OK, "patch body: {patched}");
    assert_eq!(patched["daily_limit"], 8);
    assert_eq!(patched["policy_version"], 2);

    // 7b. Revoke rotate_ip from Alice's grant -> update_policy, delete_policy, and create_rotation_batch MUST return 403!
    let mut tx = begin_rls_tx(
        &env.pools.app,
        DbContext::for_user(env.users.admin.user_id, cp_core::Role::SuperAdmin),
    )
    .await?;
    let res = sqlx::query(
        "UPDATE user_account_grants SET allowed_actions = ARRAY['create', 'start', 'stop'] WHERE tenant_user_id = $1 AND cloud_account_id = $2",
    )
    .bind(env.users.alice.user_id.0)
    .bind(acct.0)
    .execute(&mut *tx)
    .await?;
    assert_eq!(res.rows_affected(), 1);
    tx.commit().await?;

    let (st, _, err_patch) = env
        .request(
            Method::PATCH,
            &format!("/api/v1/ip-rotation-policies/{policy_id}"),
            "tok_alice",
            Some("idem-pol-patch-nogrant"),
            Some(json!({ "daily_limit": 7, "expected_version": 2 })),
        )
        .await?;
    assert_eq!(
        st,
        StatusCode::FORBIDDEN,
        "patch without rotate_ip grant: {err_patch}"
    );

    let (st, _, err_del) = env
        .request(
            Method::DELETE,
            &format!("/api/v1/ip-rotation-policies/{policy_id}"),
            "tok_alice",
            Some("idem-pol-del-nogrant"),
            None,
        )
        .await?;
    assert_eq!(
        st,
        StatusCode::FORBIDDEN,
        "delete without rotate_ip grant: {err_del}"
    );

    let (st, _, err_batch) = env
        .request(
            Method::POST,
            "/api/v1/ip-rotation-batches",
            "tok_alice",
            Some("idem-batch-nogrant"),
            Some(json!({
                "instance_ids": [inst_alice.0.to_string()],
                "cooldown_between_items_sec": 0
            })),
        )
        .await?;
    assert_eq!(
        st,
        StatusCode::FORBIDDEN,
        "batch without rotate_ip grant: {err_batch}"
    );

    // Restore rotate_ip grant so DELETE succeeds
    let mut tx = begin_rls_tx(
        &env.pools.app,
        DbContext::for_user(env.users.admin.user_id, cp_core::Role::SuperAdmin),
    )
    .await?;
    let res = sqlx::query(
        "UPDATE user_account_grants SET allowed_actions = ARRAY['create', 'start', 'stop', 'rotate_ip'] WHERE tenant_user_id = $1 AND cloud_account_id = $2",
    )
    .bind(env.users.alice.user_id.0)
    .bind(acct.0)
    .execute(&mut *tx)
    .await?;
    assert_eq!(res.rows_affected(), 1);
    tx.commit().await?;

    // 8. DELETE policy -> 200 { deleted: true }
    let (st, _, del_body) = env
        .request(
            Method::DELETE,
            &format!("/api/v1/ip-rotation-policies/{policy_id}"),
            "tok_alice",
            Some("idem-pol-del"),
            None,
        )
        .await?;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(del_body["deleted"], true);

    env.cleanup().await;
    Ok(())
}

#[tokio::test]
async fn t03_preflight_blockers_and_http_rotate_ip_idempotency() -> anyhow::Result<()> {
    let cfg = IpRotationConfig {
        max_concurrent_per_account_region: 1,
        ..IpRotationConfig::default()
    };
    let env = D29TestEnv::start_with_config(dt(2026, 12, 10, 12, 0, 0), cfg).await?;
    let acct = env.seed_cloud_account("111122223333", "prod-a").await?;
    env.seed_user_grant_and_quota(
        env.users.alice.user_id,
        acct,
        &["create", "start", "stop", "rotate_ip"],
        5,
    )
    .await?;

    let inst_static = env
        .seed_instance(
            acct,
            "111122223333",
            Some(env.users.alice.user_id),
            "us-east-1",
            "vm-static",
            InstancePowerState::Running,
            IpAddressType::Dualstack,
            Some("198.51.100.50".parse()?),
            vec![],
            true,
        )
        .await?;

    let inst_ipv6 = env
        .seed_instance(
            acct,
            "111122223333",
            Some(env.users.alice.user_id),
            "us-east-1",
            "vm-ipv6",
            InstancePowerState::Running,
            IpAddressType::Ipv6,
            None,
            vec!["2001:db8::99".parse()?],
            false,
        )
        .await?;

    let inst_stopped = env
        .seed_instance(
            acct,
            "111122223333",
            Some(env.users.alice.user_id),
            "us-east-1",
            "vm-stopped",
            InstancePowerState::Stopped,
            IpAddressType::Dualstack,
            None,
            vec![],
            false,
        )
        .await?;

    let inst_breaker = env
        .seed_instance(
            acct,
            "111122223333",
            Some(env.users.alice.user_id),
            "us-east-1",
            "vm-breaker",
            InstancePowerState::Running,
            IpAddressType::Dualstack,
            Some("198.51.100.51".parse()?),
            vec![],
            false,
        )
        .await?;
    env.seed_breaker_lock(env.users.alice.user_id, acct, inst_breaker)
        .await?;

    let inst_manual = env
        .seed_instance(
            acct,
            "111122223333",
            Some(env.users.alice.user_id),
            "us-east-1",
            "vm-manual",
            InstancePowerState::Running,
            IpAddressType::Dualstack,
            Some("198.51.100.52".parse()?),
            vec![],
            false,
        )
        .await?;
    env.seed_maintenance_lock(
        env.users.alice.user_id,
        acct,
        inst_manual,
        "manual_stop",
        "operator hold",
    )
    .await?;

    let inst_maint = env
        .seed_instance(
            acct,
            "111122223333",
            Some(env.users.alice.user_id),
            "us-east-1",
            "vm-maint",
            InstancePowerState::Running,
            IpAddressType::Dualstack,
            Some("198.51.100.53".parse()?),
            vec![],
            false,
        )
        .await?;
    env.seed_maintenance_lock(
        env.users.alice.user_id,
        acct,
        inst_maint,
        "maintenance",
        "window",
    )
    .await?;

    let inst_ok = env
        .seed_instance(
            acct,
            "111122223333",
            Some(env.users.alice.user_id),
            "us-east-1",
            "vm-ok",
            InstancePowerState::Running,
            IpAddressType::Dualstack,
            Some("198.51.100.60".parse()?),
            vec!["2001:db8::60".parse()?],
            false,
        )
        .await?;

    let inst_other_same_region = env
        .seed_instance(
            acct,
            "111122223333",
            Some(env.users.alice.user_id),
            "us-east-1",
            "vm-other-reg",
            InstancePowerState::Running,
            IpAddressType::Dualstack,
            Some("198.51.100.61".parse()?),
            vec![],
            false,
        )
        .await?;

    // Static IP -> 422 STATIC_IP_ATTACHED
    let (st, _, b) = env
        .request(
            Method::POST,
            &format!("/api/v1/instances/{}/rotate-ip", inst_static.0),
            "tok_alice",
            None,
            None,
        )
        .await?;
    assert_eq!(st, StatusCode::UNPROCESSABLE_ENTITY, "static body: {b}");
    assert_eq!(b["code"], "STATIC_IP_ATTACHED");

    // IPv6-only -> 422 IPV6_ONLY_UNSUPPORTED
    let (st, _, b) = env
        .request(
            Method::POST,
            &format!("/api/v1/instances/{}/rotate-ip", inst_ipv6.0),
            "tok_alice",
            None,
            None,
        )
        .await?;
    assert_eq!(st, StatusCode::UNPROCESSABLE_ENTITY, "ipv6 body: {b}");
    assert_eq!(b["code"], "IPV6_ONLY_UNSUPPORTED");

    // Stopped -> 409 INSTANCE_NOT_RUNNING
    let (st, _, b) = env
        .request(
            Method::POST,
            &format!("/api/v1/instances/{}/rotate-ip", inst_stopped.0),
            "tok_alice",
            None,
            None,
        )
        .await?;
    assert_eq!(st, StatusCode::CONFLICT, "stopped body: {b}");
    assert_eq!(b["code"], "INSTANCE_NOT_RUNNING");

    // Breaker lock -> 409 BREAKER_LOCKED
    let (st, _, b) = env
        .request(
            Method::POST,
            &format!("/api/v1/instances/{}/rotate-ip", inst_breaker.0),
            "tok_alice",
            None,
            None,
        )
        .await?;
    assert_eq!(st, StatusCode::CONFLICT, "breaker body: {b}");
    assert_eq!(b["code"], "BREAKER_LOCKED");

    // Manual stop lock -> 409 MANUAL_STOP_LOCKED
    let (st, _, b) = env
        .request(
            Method::POST,
            &format!("/api/v1/instances/{}/rotate-ip", inst_manual.0),
            "tok_alice",
            None,
            None,
        )
        .await?;
    assert_eq!(st, StatusCode::CONFLICT, "manual body: {b}");
    assert_eq!(b["code"], "MANUAL_STOP_LOCKED");

    // Maintenance lock -> 409 MAINTENANCE_LOCKED
    let (st, _, b) = env
        .request(
            Method::POST,
            &format!("/api/v1/instances/{}/rotate-ip", inst_maint.0),
            "tok_alice",
            None,
            None,
        )
        .await?;
    assert_eq!(st, StatusCode::CONFLICT, "maint body: {b}");
    assert_eq!(b["code"], "MAINTENANCE_LOCKED");

    // Concurrency cap: insert an active in-flight run on inst_other_same_region, then try inst_ok -> 409 CONCURRENCY_LIMIT_REACHED
    let job_id = env
        .d29_repo
        .acquire_rotation_job_and_mutex_worker(
            None,
            inst_other_same_region,
            env.users.alice.user_id,
            Some(env.users.alice.user_id),
            acct,
            1,
            "api",
            env.clock.now_utc(),
        )
        .await?;
    let active_run = env
        .d29_repo
        .create_rotation_run_worker(&CreateIpRotationRunInput {
            job_id,
            instance_id: inst_other_same_region,
            tenant_user_id: env.users.alice.user_id,
            cloud_account_id: acct,
            resource_generation: 1,
            actor_user_id: Some(env.users.alice.user_id),
            trigger_reason: "in-flight".to_string(),
            phase: IpRotationPhase::Stopping,
            old_power_state: InstancePowerState::Running,
            old_public_ipv4: Some("198.51.100.61".parse()?),
            started_at: env.clock.now_utc(),
        })
        .await?;

    let (st, _, b) = env
        .request(
            Method::POST,
            &format!("/api/v1/instances/{}/rotate-ip", inst_ok.0),
            "tok_alice",
            None,
            None,
        )
        .await?;
    assert_eq!(st, StatusCode::CONFLICT, "concurrency body: {b}");
    assert_eq!(b["code"], "CONCURRENCY_LIMIT_REACHED");

    // Finish active run & release mutex -> now inst_ok succeeds via HTTP 202 + Idempotency-Key!
    env.d29_repo
        .update_rotation_run_phase_worker(
            active_run.id,
            &UpdateIpRotationRunInput {
                phase: IpRotationPhase::Completed,
                finished_at: Some(Some(env.clock.now_utc())),
                ..UpdateIpRotationRunInput::default()
            },
        )
        .await?;
    env.d29_repo
        .release_rotation_mutex_worker(inst_other_same_region, job_id)
        .await?;

    let rot_body = json!({ "reason": "manual rotate via http" });
    let (st, hdr, b) = env
        .request(
            Method::POST,
            &format!("/api/v1/instances/{}/rotate-ip", inst_ok.0),
            "tok_alice",
            Some("idem-rot-ok-1"),
            Some(rot_body.clone()),
        )
        .await?;
    assert_eq!(st, StatusCode::ACCEPTED, "rotate 202 body: {b}");
    assert!(hdr.get(X_IDEMPOTENCY_REPLAYED_HEADER.as_str()).is_none());
    let queued_job_id = b["job_id"].as_str().unwrap().to_string();

    // Replay same Idempotency-Key -> 202 + X-Idempotency-Replayed: true
    let (st, hdr, b_replay) = env
        .request(
            Method::POST,
            &format!("/api/v1/instances/{}/rotate-ip", inst_ok.0),
            "tok_alice",
            Some("idem-rot-ok-1"),
            Some(rot_body),
        )
        .await?;
    assert_eq!(st, StatusCode::ACCEPTED);
    assert_eq!(
        hdr.get(X_IDEMPOTENCY_REPLAYED_HEADER.as_str()).unwrap(),
        "true"
    );
    assert_eq!(b_replay["job_id"], queued_job_id);

    // Mismatched payload with same Idempotency-Key -> 409 IDEMPOTENCY_KEY_CONFLICT
    let (st, _, b_conf) = env
        .request(
            Method::POST,
            &format!("/api/v1/instances/{}/rotate-ip", inst_ok.0),
            "tok_alice",
            Some("idem-rot-ok-1"),
            Some(json!({ "reason": "different reason" })),
        )
        .await?;
    assert_eq!(st, StatusCode::CONFLICT);
    assert_eq!(b_conf["code"], "IDEMPOTENCY_KEY_CONFLICT");

    // Zero AWS StopInstance/StartInstance calls were made during preflight / HTTP queue
    let calls = env.aws.recorded_calls();
    assert!(
        !calls
            .iter()
            .any(|c| c.operation == "StopInstance" || c.operation == "StartInstance"),
        "preflight must never call StopInstance/StartInstance"
    );

    env.cleanup().await;
    Ok(())
}

#[tokio::test]
async fn t04_dynamic_ipv4_rotation_dns_sync_cooldown_and_repeat_ip_detection() -> anyhow::Result<()>
{
    let env = D29TestEnv::start_at(dt(2026, 12, 10, 12, 0, 0)).await?;
    let acct = env.seed_cloud_account("111122223333", "prod-a").await?;
    env.seed_user_grant_and_quota(
        env.users.alice.user_id,
        acct,
        &["create", "start", "stop", "rotate_ip", "dns"],
        5,
    )
    .await?;

    let old_ip: IpAddr = "203.0.113.10".parse()?;
    let ipv6: IpAddr = "2001:db8::10".parse()?;
    let inst = env
        .seed_instance(
            acct,
            "111122223333",
            Some(env.users.alice.user_id),
            "us-east-1",
            "alice-rot-1",
            InstancePowerState::Running,
            IpAddressType::Dualstack,
            Some(old_ip),
            vec![ipv6],
            false,
        )
        .await?;

    // Policy with cooldown = 600s, daily_limit = 2
    let (st, _, pol_body) = env
        .request(
            Method::POST,
            "/api/v1/ip-rotation-policies",
            "tok_alice",
            Some("idem-pol-t04"),
            Some(json!({
                "instance_ids": [inst.0.to_string()],
                "interval_mode": "every_n_hours",
                "every_n_hours": 12,
                "cooldown_seconds": 600,
                "daily_limit": 2,
                "enabled": true
            })),
        )
        .await?;
    assert_eq!(st, StatusCode::CREATED, "pol body: {pol_body}");

    let sim_dns = Arc::new(SimDnsProvider::new("example.test"));
    let (_, binding_id) = env
        .seed_dns_binding(
            env.users.alice.user_id,
            acct,
            inst,
            "example.test",
            "node1.example.test",
            DnsRecordMode::Dualstack,
            Arc::clone(&sim_dns),
        )
        .await?;

    // Execute dynamic IP rotation
    let outcome = env
        .rotation
        .rotate_instance(
            &env.users.alice,
            IpRotationRequest {
                instance_id: inst,
                expected_generation: Some(1),
                trigger: RotationTriggerKind::Manual,
                reason: "manual_rotation".to_string(),
                job_id: None,
                policy_id: None,
                override_cooldown_seconds: None,
            },
            RequestId::new(),
        )
        .await?;

    assert_eq!(outcome.phase, IpRotationPhase::Completed);
    assert!(outcome.ip_changed);
    assert!(!outcome.ip_unchanged);
    assert_eq!(outcome.old_public_ipv4, Some(old_ip));
    let new_ip = outcome.new_public_ipv4.expect("new IPv4 assigned");
    assert_ne!(new_ip, old_ip);
    assert_eq!(outcome.dns_sync_status, "synced");
    assert_eq!(outcome.dns_results.len(), 1);
    assert!(outcome.dns_results[0].synced);

    // Verify AWS call sequence: 1 StopInstance + 1 StartInstance
    let calls = env.aws.recorded_calls();
    let stop_count = calls
        .iter()
        .filter(|c| c.operation == "StopInstance")
        .count();
    let start_count = calls
        .iter()
        .filter(|c| c.operation == "StartInstance")
        .count();
    assert_eq!(stop_count, 1);
    assert_eq!(start_count, 1);

    // Verify DNS provider records updated to new IPv4 + IPv6
    assert_eq!(
        sim_dns.records_for("node1.example.test", DnsRecordType::A),
        vec![new_ip.to_string()]
    );
    assert_eq!(
        sim_dns.records_for("node1.example.test", DnsRecordType::AAAA),
        vec![ipv6.to_string()]
    );

    // Verify DB dns_bindings status == 'synced'
    let mut rls_tx =
        begin_rls_tx(&env.pools.app, DbContext::for_principal(&env.users.alice)).await?;
    let b_status: String = sqlx::query_scalar("SELECT status FROM dns_bindings WHERE id = $1")
        .bind(binding_id.0)
        .fetch_one(&mut *rls_tx)
        .await?;
    assert_eq!(b_status, "synced");
    rls_tx.commit().await?;

    // Verify HTTP IP history & runs under Forced RLS (Alice sees 1, Bob gets 404)
    let (st, _, hist_json) = env
        .request(
            Method::GET,
            &format!("/api/v1/instances/{}/ip-history", inst.0),
            "tok_alice",
            None,
            None,
        )
        .await?;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(hist_json["items"].as_array().unwrap().len(), 1);
    assert_eq!(hist_json["items"][0]["old_ipv4"], old_ip.to_string());
    assert_eq!(hist_json["items"][0]["new_ipv4"], new_ip.to_string());
    assert_eq!(hist_json["items"][0]["changed"], true);
    assert_eq!(hist_json["items"][0]["reason"], "manual_rotation");
    assert_eq!(hist_json["items"][0]["result"], "succeeded");
    assert_eq!(hist_json["items"][0]["dns_sync_status"], "synced");
    assert!(hist_json["items"][0]["started_at"].as_str().is_some());
    assert!(hist_json["pagination"]["limit"].as_u64().is_some());
    assert_eq!(hist_json["pagination"]["total_count"], 1);
    assert_eq!(hist_json["pagination"]["has_more"], false);
    assert_eq!(hist_json["pagination"]["sort_by"], "started_at");

    // Verify user_quota_counters.daily_ip_rotations_used incremented to 1
    let mut tx = begin_worker_tx(&env.pools.system).await?;
    let (used_after_1, rot_date_1): (i32, chrono::NaiveDate) = sqlx::query_as(
        "SELECT daily_ip_rotations_used, daily_ip_rot_utc_date FROM user_quota_counters WHERE tenant_user_id = $1",
    )
    .bind(env.users.alice.user_id.0)
    .fetch_one(&mut *tx)
    .await?;
    tx.commit().await?;
    assert_eq!(used_after_1, 1);
    assert_eq!(rot_date_1, env.clock.now_utc().date_naive());

    let (st, _, _) = env
        .request(
            Method::GET,
            &format!("/api/v1/instances/{}/ip-history", inst.0),
            "tok_bob",
            None,
            None,
        )
        .await?;
    assert_eq!(st, StatusCode::NOT_FOUND);

    // Cooldown check: immediate second rotation blocked with COOLDOWN_ACTIVE
    let err = env
        .rotation
        .rotate_instance(
            &env.users.alice,
            IpRotationRequest {
                instance_id: inst,
                expected_generation: Some(1),
                trigger: RotationTriggerKind::Manual,
                reason: "too_soon".to_string(),
                job_id: None,
                policy_id: None,
                override_cooldown_seconds: None,
            },
            RequestId::new(),
        )
        .await
        .expect_err("cooldown must reject");
    assert_eq!(err.details[0].code.as_deref(), Some("COOLDOWN_ACTIVE"));

    // Advance SimClock by 601s & enable sticky_dynamic_ip to verify same-IP / repeat-IP detection!
    env.clock.advance(ChronoDuration::seconds(601));
    env.aws
        .set_sticky_dynamic_ip("111122223333", "us-east-1", "alice-rot-1", true);

    let outcome2 = env
        .rotation
        .rotate_instance(
            &env.users.alice,
            IpRotationRequest {
                instance_id: inst,
                expected_generation: Some(1),
                trigger: RotationTriggerKind::Manual,
                reason: "sticky_test".to_string(),
                job_id: None,
                policy_id: None,
                override_cooldown_seconds: None,
            },
            RequestId::new(),
        )
        .await?;
    assert_eq!(outcome2.phase, IpRotationPhase::Completed);
    assert!(!outcome2.ip_changed);
    assert!(outcome2.ip_unchanged);
    assert!(outcome2.repeated_recent_ip);
    assert_eq!(outcome2.new_public_ipv4, Some(new_ip));

    // Confirm single-attempt invariant: total StopInstance=2, StartInstance=2 (no retry loop!)
    let calls2 = env.aws.recorded_calls();
    assert_eq!(
        calls2
            .iter()
            .filter(|c| c.operation == "StopInstance")
            .count(),
        2
    );
    assert_eq!(
        calls2
            .iter()
            .filter(|c| c.operation == "StartInstance")
            .count(),
        2
    );

    // Daily limit = 2 now exhausted -> 3rd attempt after cooldown fails with DAILY_LIMIT_EXCEEDED
    env.clock.advance(ChronoDuration::seconds(601));
    let err_daily = env
        .rotation
        .rotate_instance(
            &env.users.alice,
            IpRotationRequest {
                instance_id: inst,
                expected_generation: Some(1),
                trigger: RotationTriggerKind::Manual,
                reason: "over_daily_limit".to_string(),
                job_id: None,
                policy_id: None,
                override_cooldown_seconds: None,
            },
            RequestId::new(),
        )
        .await
        .expect_err("daily limit must reject");
    assert_eq!(
        err_daily.details[0].code.as_deref(),
        Some("DAILY_LIMIT_EXCEEDED")
    );

    // Same-day second rotation incremented daily_ip_rotations_used -> 2; next UTC day rolls over to 1
    let mut tx = begin_worker_tx(&env.pools.system).await?;
    let used_after_2: i32 = sqlx::query_scalar(
        "SELECT daily_ip_rotations_used FROM user_quota_counters WHERE tenant_user_id = $1",
    )
    .bind(env.users.alice.user_id.0)
    .fetch_one(&mut *tx)
    .await?;
    tx.commit().await?;
    assert_eq!(used_after_2, 2);

    env.clock.advance(ChronoDuration::hours(24));
    let _outcome3 = env
        .rotation
        .rotate_instance(
            &env.users.alice,
            IpRotationRequest {
                instance_id: inst,
                expected_generation: Some(1),
                trigger: RotationTriggerKind::Manual,
                reason: "next_day_rollover".to_string(),
                job_id: None,
                policy_id: None,
                override_cooldown_seconds: None,
            },
            RequestId::new(),
        )
        .await?;
    let mut tx = begin_worker_tx(&env.pools.system).await?;
    let (used_day2, rot_date_2): (i32, chrono::NaiveDate) = sqlx::query_as(
        "SELECT daily_ip_rotations_used, daily_ip_rot_utc_date FROM user_quota_counters WHERE tenant_user_id = $1",
    )
    .bind(env.users.alice.user_id.0)
    .fetch_one(&mut *tx)
    .await?;
    tx.commit().await?;
    assert_eq!(used_day2, 1);
    assert_eq!(rot_date_2, env.clock.now_utc().date_naive());

    env.cleanup().await;
    Ok(())
}

#[tokio::test]
async fn t05_partial_dns_failure_preserves_instance_ip_and_retries_dns_only() -> anyhow::Result<()>
{
    let env = D29TestEnv::start_at(dt(2026, 12, 10, 14, 0, 0)).await?;
    let acct = env.seed_cloud_account("111122223333", "prod-a").await?;
    env.seed_user_grant_and_quota(
        env.users.alice.user_id,
        acct,
        &["create", "start", "stop", "rotate_ip", "dns"],
        5,
    )
    .await?;

    let old_ip: IpAddr = "203.0.113.20".parse()?;
    let inst = env
        .seed_instance(
            acct,
            "111122223333",
            Some(env.users.alice.user_id),
            "us-east-1",
            "alice-dns-fail",
            InstancePowerState::Running,
            IpAddressType::Ipv4,
            Some(old_ip),
            vec![],
            false,
        )
        .await?;

    let sim_dns = Arc::new(SimDnsProvider::new("example.test"));
    sim_dns.set_fail_all_upserts(true);
    let (_, binding_id) = env
        .seed_dns_binding(
            env.users.alice.user_id,
            acct,
            inst,
            "example.test",
            "api.example.test",
            DnsRecordMode::AOnly,
            Arc::clone(&sim_dns),
        )
        .await?;

    let outcome = env
        .rotation
        .rotate_instance(
            &env.users.alice,
            IpRotationRequest {
                instance_id: inst,
                expected_generation: Some(1),
                trigger: RotationTriggerKind::Manual,
                reason: "dns_outage_test".to_string(),
                job_id: None,
                policy_id: None,
                override_cooldown_seconds: None,
            },
            RequestId::new(),
        )
        .await?;

    // IP rotation succeeded on cloud, DNS marked degraded_pending_retry
    assert_eq!(outcome.phase, IpRotationPhase::DnsSync);
    assert_eq!(outcome.dns_sync_status, "degraded_pending_retry");
    assert!(outcome.ip_changed);
    let new_ip = outcome.new_public_ipv4.expect("new IPv4");
    assert_ne!(new_ip, old_ip);
    assert!(!outcome.dns_results[0].synced);
    assert!(outcome.dns_results[0].pending_retry);

    // CRITICAL: DB instance MUST still be Running with new_ip (NOT reverted!)
    let mut tx = begin_worker_tx(&env.pools.system).await?;
    let inst_row =
        sqlx::query("SELECT power_state, host(public_ipv4) AS pub_ip FROM instances WHERE id = $1")
            .bind(inst.0)
            .fetch_one(&mut *tx)
            .await?;
    let pstate: String = inst_row.try_get("power_state")?;
    let db_ip: String = inst_row.try_get("pub_ip")?;
    assert_eq!(pstate, "running");
    assert_eq!(db_ip, new_ip.to_string());

    let dns_row = sqlx::query("SELECT status, last_error FROM dns_bindings WHERE id = $1")
        .bind(binding_id.0)
        .fetch_one(&mut *tx)
        .await?;
    let dns_status: String = dns_row.try_get("status")?;
    let dns_err: Option<String> = dns_row.try_get("last_error")?;
    assert_ne!(dns_status, "synced");
    assert!(dns_err.is_some());
    tx.commit().await?;

    // Now heal DNS provider and retry DNS ONLY via HTTP without touching instance power!
    sim_dns.set_fail_all_upserts(false);
    let pre_retry_stops = env
        .aws
        .recorded_calls()
        .iter()
        .filter(|c| c.operation == "StopInstance" || c.operation == "StartInstance")
        .count();

    let (st, _, retry_body) = env
        .request(
            Method::POST,
            &format!("/api/v1/instances/{}/rotate-ip/retry-dns", inst.0),
            "tok_alice",
            Some("idem-retry-dns-1"),
            None,
        )
        .await?;
    assert_eq!(st, StatusCode::OK, "retry-dns body: {retry_body}");
    assert_eq!(retry_body["results"][0]["synced"], true);
    assert_eq!(retry_body["results"][0]["status"], "synced");

    let post_retry_stops = env
        .aws
        .recorded_calls()
        .iter()
        .filter(|c| c.operation == "StopInstance" || c.operation == "StartInstance")
        .count();
    assert_eq!(
        pre_retry_stops, post_retry_stops,
        "DNS retry MUST NEVER call StopInstance or StartInstance"
    );
    assert_eq!(
        sim_dns.records_for("api.example.test", DnsRecordType::A),
        vec![new_ip.to_string()]
    );

    // Run record transitioned to completed/synced
    let runs = env
        .d29_repo
        .list_instance_rotation_runs(&env.users.alice, inst, 10)
        .await?;
    assert_eq!(runs[0].phase, IpRotationPhase::Completed);
    assert_eq!(runs[0].dns_sync_status.as_deref(), Some("synced"));

    env.cleanup().await;
    Ok(())
}

#[tokio::test]
async fn t06_midflight_lock_pause_crash_reconcile_and_due_scheduler() -> anyhow::Result<()> {
    let env = D29TestEnv::start_at(dt(2026, 12, 10, 16, 0, 0)).await?;
    let acct = env.seed_cloud_account("111122223333", "prod-a").await?;
    env.seed_user_grant_and_quota(
        env.users.alice.user_id,
        acct,
        &["create", "start", "stop", "rotate_ip", "dns"],
        10,
    )
    .await?;

    // 1. Mid-flight breaker lock tripped right after StopInstance -> StartInstance MUST NOT be called!
    let inst_mid = env
        .seed_instance(
            acct,
            "111122223333",
            Some(env.users.alice.user_id),
            "us-east-1",
            "vm-midflight",
            InstancePowerState::Running,
            IpAddressType::Ipv4,
            Some("203.0.113.30".parse()?),
            vec![],
            false,
        )
        .await?;

    let mid_lightsail = Arc::new(MidflightLockInjectingLightsail {
        inner: Arc::clone(&env.aws) as Arc<dyn LightsailClient>,
        system_pool: env.pools.system.clone(),
        target_instance_id: inst_mid.0,
        start_calls: AtomicUsize::new(0),
    });

    let mid_svc = IpRotationService::new(
        env.d29_repo.clone(),
        env.c02_repo.clone(),
        Arc::clone(&mid_lightsail) as Arc<dyn LightsailClient>,
        Arc::clone(&env.dns_orchestrator),
        Arc::clone(&env.clock) as Arc<dyn cp_core::Clock>,
    );

    let mid_outcome = mid_svc
        .rotate_instance(
            &env.users.alice,
            IpRotationRequest {
                instance_id: inst_mid,
                expected_generation: Some(1),
                trigger: RotationTriggerKind::Manual,
                reason: "midflight_test".to_string(),
                job_id: None,
                policy_id: None,
                override_cooldown_seconds: None,
            },
            RequestId::new(),
        )
        .await?;

    assert_eq!(mid_outcome.phase, IpRotationPhase::PausedForLock);
    assert_eq!(mid_lightsail.start_calls.load(Ordering::SeqCst), 0);
    assert!(mid_outcome.paused_reason.is_some());

    // 2. Crash recovery (IP-10): instance stopped in cloud during `stopping` phase -> reconciles & starts once
    let inst_crash = env
        .seed_instance(
            acct,
            "111122223333",
            Some(env.users.alice.user_id),
            "us-east-1",
            "vm-crash",
            InstancePowerState::Running,
            IpAddressType::Ipv4,
            Some("203.0.113.40".parse()?),
            vec![],
            false,
        )
        .await?;
    // Simulate cloud instance having stopped right before worker crashed
    env.aws
        .stop_instance(
            &CloudCallContext {
                account_id: acct,
                aws_account_id: cp_core::AwsAccountId("111122223333".to_string()),
                region: "us-east-1".to_string(),
                credential_id: cp_core::CredentialId::new_v4(),
                credential_version: 1,
                request_id: RequestId::new(),
            },
            "vm-crash",
        )
        .await?;
    let crash_job = env
        .d29_repo
        .acquire_rotation_job_and_mutex_worker(
            None,
            inst_crash,
            env.users.alice.user_id,
            Some(env.users.alice.user_id),
            acct,
            1,
            "api",
            env.clock.now_utc(),
        )
        .await?;
    env.d29_repo
        .create_rotation_run_worker(&CreateIpRotationRunInput {
            job_id: crash_job,
            instance_id: inst_crash,
            tenant_user_id: env.users.alice.user_id,
            cloud_account_id: acct,
            resource_generation: 1,
            actor_user_id: Some(env.users.alice.user_id),
            trigger_reason: "crash_recovery".to_string(),
            phase: IpRotationPhase::Stopping,
            old_power_state: InstancePowerState::Running,
            old_public_ipv4: Some("203.0.113.40".parse()?),
            started_at: env.clock.now_utc(),
        })
        .await?;

    env.d29_repo
        .checkpoint_rotation_job_worker(
            crash_job,
            "waiting_cloud",
            "stopping",
            true,
            &json!({ "phase": "stopping", "stopped_by_rotation_job": true }),
            None,
            None,
            None,
            None,
        )
        .await?;

    let rec_outcome = env
        .rotation
        .reconcile_in_flight_rotation(&env.users.alice, crash_job, RequestId::new())
        .await?;
    assert_eq!(rec_outcome.phase, IpRotationPhase::Completed);
    assert!(rec_outcome.reconciled_after_timeout);
    assert!(rec_outcome.new_public_ipv4.is_some());
    assert_ne!(rec_outcome.new_public_ipv4, Some("203.0.113.40".parse()?));

    // Verify mutex released and jobs.status = 'succeeded'
    let mut tx = begin_worker_tx(&env.pools.system).await?;
    let crash_mutex_cnt: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM resource_mutex_locks WHERE resource_type = 'instance' AND resource_id = $1",
    )
    .bind(inst_crash.0)
    .fetch_one(&mut *tx)
    .await?;
    let crash_job_status: String = sqlx::query_scalar("SELECT status FROM jobs WHERE id = $1")
        .bind(crash_job.0)
        .fetch_one(&mut *tx)
        .await?;
    tx.commit().await?;
    assert_eq!(crash_mutex_cnt, 0);
    assert_eq!(crash_job_status, "succeeded");

    // 3. Due scheduled policy trigger
    let inst_sched = env
        .seed_instance(
            acct,
            "111122223333",
            Some(env.users.alice.user_id),
            "us-east-1",
            "vm-sched",
            InstancePowerState::Running,
            IpAddressType::Ipv4,
            Some("203.0.113.70".parse()?),
            vec![],
            false,
        )
        .await?;
    let (st, _, _) = env
        .request(
            Method::POST,
            "/api/v1/ip-rotation-policies",
            "tok_alice",
            Some("idem-sched-pol"),
            Some(json!({
                "instance_ids": [inst_sched.0.to_string()],
                "interval_mode": "every_n_hours",
                "every_n_hours": 1,
                "cooldown_seconds": 60,
                "daily_limit": 5,
                "enabled": true
            })),
        )
        .await?;
    assert_eq!(st, StatusCode::CREATED);

    // Advance clock 2 hours so policy is due
    env.clock.advance(ChronoDuration::hours(2));
    let sched_outcomes = env
        .rotation
        .run_due_scheduled_rotations(10, RequestId::new())
        .await?;
    assert_eq!(sched_outcomes.len(), 1);
    assert_eq!(sched_outcomes[0].instance_id, inst_sched);
    assert_eq!(sched_outcomes[0].phase, IpRotationPhase::Completed);

    env.cleanup().await;
    Ok(())
}

#[tokio::test]
async fn t07_ip10_edge_cases_owner_preflight_and_sequential_batch() -> anyhow::Result<()> {
    let env = D29TestEnv::start_at(dt(2026, 12, 11, 10, 0, 0)).await?;
    let acct = env.seed_cloud_account("111122223333", "prod-a").await?;
    env.seed_user_grant_and_quota(
        env.users.alice.user_id,
        acct,
        &["create", "start", "stop", "rotate_ip", "dns"],
        20,
    )
    .await?;

    let cloud_ctx = CloudCallContext {
        account_id: acct,
        aws_account_id: cp_core::AwsAccountId("111122223333".to_string()),
        region: "us-east-1".to_string(),
        credential_id: cp_core::CredentialId::new_v4(),
        credential_version: 1,
        request_id: RequestId::new(),
    };

    // 1. IP-10 reconciled `Running` completion -> releases mutex & updates jobs.status = 'succeeded'
    let inst_run = env
        .seed_instance(
            acct,
            "111122223333",
            Some(env.users.alice.user_id),
            "us-east-1",
            "vm-reconcile-running",
            InstancePowerState::Running,
            IpAddressType::Ipv4,
            Some("203.0.113.80".parse()?),
            vec![],
            false,
        )
        .await?;
    let job_run = env
        .d29_repo
        .acquire_rotation_job_and_mutex_worker(
            None,
            inst_run,
            env.users.alice.user_id,
            Some(env.users.alice.user_id),
            acct,
            1,
            "api",
            env.clock.now_utc(),
        )
        .await?;
    env.d29_repo
        .create_rotation_run_worker(&CreateIpRotationRunInput {
            job_id: job_run,
            instance_id: inst_run,
            tenant_user_id: env.users.alice.user_id,
            cloud_account_id: acct,
            resource_generation: 1,
            actor_user_id: Some(env.users.alice.user_id),
            trigger_reason: "crash_running".to_string(),
            phase: IpRotationPhase::Starting,
            old_power_state: InstancePowerState::Running,
            old_public_ipv4: Some("203.0.113.80".parse()?),
            started_at: env.clock.now_utc(),
        })
        .await?;
    let calls_before = env.aws.recorded_calls().len();
    let rec_run = env
        .rotation
        .reconcile_in_flight_rotation(&env.users.alice, job_run, RequestId::new())
        .await?;
    assert_eq!(rec_run.phase, IpRotationPhase::Completed);
    assert!(rec_run.reconciled_after_timeout);
    // Must not issue StopInstance or StartInstance when already Running
    let calls_between: Vec<_> = env.aws.recorded_calls()[calls_before..].to_vec();
    assert!(!calls_between
        .iter()
        .any(|c| c.operation == "StopInstance" || c.operation == "StartInstance"));
    let mut tx = begin_worker_tx(&env.pools.system).await?;
    let mutex_cnt: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM resource_mutex_locks WHERE resource_type = 'instance' AND resource_id = $1",
    )
    .bind(inst_run.0)
    .fetch_one(&mut *tx)
    .await?;
    let job_st: String = sqlx::query_scalar("SELECT status FROM jobs WHERE id = $1")
        .bind(job_run.0)
        .fetch_one(&mut *tx)
        .await?;
    tx.commit().await?;
    assert_eq!(mutex_cnt, 0);
    assert_eq!(job_st, "succeeded");

    // 2. IP-10 PausedForLock -> checkpoints jobs.status = 'failed' (out of 'running'), releases mutex, never starts
    let inst_lock = env
        .seed_instance(
            acct,
            "111122223333",
            Some(env.users.alice.user_id),
            "us-east-1",
            "vm-reconcile-lock",
            InstancePowerState::Running,
            IpAddressType::Ipv4,
            Some("203.0.113.81".parse()?),
            vec![],
            false,
        )
        .await?;
    env.aws
        .stop_instance(&cloud_ctx, "vm-reconcile-lock")
        .await?;
    let job_lock = env
        .d29_repo
        .acquire_rotation_job_and_mutex_worker(
            None,
            inst_lock,
            env.users.alice.user_id,
            Some(env.users.alice.user_id),
            acct,
            1,
            "api",
            env.clock.now_utc(),
        )
        .await?;
    env.d29_repo
        .create_rotation_run_worker(&CreateIpRotationRunInput {
            job_id: job_lock,
            instance_id: inst_lock,
            tenant_user_id: env.users.alice.user_id,
            cloud_account_id: acct,
            resource_generation: 1,
            actor_user_id: Some(env.users.alice.user_id),
            trigger_reason: "crash_lock".to_string(),
            phase: IpRotationPhase::Stopped,
            old_power_state: InstancePowerState::Running,
            old_public_ipv4: Some("203.0.113.81".parse()?),
            started_at: env.clock.now_utc(),
        })
        .await?;
    env.d29_repo
        .checkpoint_rotation_job_worker(
            job_lock,
            "running",
            "stopped_verifying",
            true,
            &json!({ "phase": "stopped", "stopped_by_rotation_job": true }),
            None,
            None,
            None,
            None,
        )
        .await?;
    let mut tx = begin_worker_tx(&env.pools.system).await?;
    sqlx::query("UPDATE instances SET circuit_breaker_locked = true WHERE id = $1")
        .bind(inst_lock.0)
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;

    let calls_before = env.aws.recorded_calls().len();
    let rec_lock = env
        .rotation
        .reconcile_in_flight_rotation(&env.users.alice, job_lock, RequestId::new())
        .await?;
    assert_eq!(rec_lock.phase, IpRotationPhase::PausedForLock);
    assert!(!env.aws.recorded_calls()[calls_before..]
        .iter()
        .any(|c| c.operation == "StartInstance"));
    let mut tx = begin_worker_tx(&env.pools.system).await?;
    let job_st: String = sqlx::query_scalar("SELECT status FROM jobs WHERE id = $1")
        .bind(job_lock.0)
        .fetch_one(&mut *tx)
        .await?;
    let mutex_cnt: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM resource_mutex_locks WHERE resource_type = 'instance' AND resource_id = $1",
    )
    .bind(inst_lock.0)
    .fetch_one(&mut *tx)
    .await?;
    tx.commit().await?;
    assert_eq!(job_st, "failed");
    assert_eq!(mutex_cnt, 0);

    // 3. IP-10 external manual stop detection -> stopped earlier/externally with stopped_by_rotation_job=false -> PausedForLock, NO StartInstance
    let inst_ext = env
        .seed_instance(
            acct,
            "111122223333",
            Some(env.users.alice.user_id),
            "us-east-1",
            "vm-reconcile-ext-stop",
            InstancePowerState::Running,
            IpAddressType::Ipv4,
            Some("203.0.113.82".parse()?),
            vec![],
            false,
        )
        .await?;
    env.aws
        .stop_instance(&cloud_ctx, "vm-reconcile-ext-stop")
        .await?;
    env.clock.advance(ChronoDuration::seconds(30));
    let job_ext = env
        .d29_repo
        .acquire_rotation_job_and_mutex_worker(
            None,
            inst_ext,
            env.users.alice.user_id,
            Some(env.users.alice.user_id),
            acct,
            1,
            "api",
            env.clock.now_utc(),
        )
        .await?;
    env.d29_repo
        .create_rotation_run_worker(&CreateIpRotationRunInput {
            job_id: job_ext,
            instance_id: inst_ext,
            tenant_user_id: env.users.alice.user_id,
            cloud_account_id: acct,
            resource_generation: 1,
            actor_user_id: Some(env.users.alice.user_id),
            trigger_reason: "crash_ext".to_string(),
            phase: IpRotationPhase::Stopping,
            old_power_state: InstancePowerState::Running,
            old_public_ipv4: Some("203.0.113.82".parse()?),
            started_at: env.clock.now_utc(),
        })
        .await?;
    let calls_before = env.aws.recorded_calls().len();
    let rec_ext = env
        .rotation
        .reconcile_in_flight_rotation(&env.users.alice, job_ext, RequestId::new())
        .await?;
    assert_eq!(rec_ext.phase, IpRotationPhase::PausedForLock);
    assert!(rec_ext
        .paused_reason
        .as_deref()
        .unwrap_or("")
        .contains("externally"));
    assert!(!env.aws.recorded_calls()[calls_before..]
        .iter()
        .any(|c| c.operation == "StartInstance"));
    let mut tx = begin_worker_tx(&env.pools.system).await?;
    let job_ext_st: String = sqlx::query_scalar("SELECT status FROM jobs WHERE id = $1")
        .bind(job_ext.0)
        .fetch_one(&mut *tx)
        .await?;
    tx.commit().await?;
    assert_eq!(job_ext_st, "failed");

    // 4. IP-10 run.phase == Starting while cloud is still Stopped -> sets jobs.status = 'waiting_verification', NO second StartInstance
    let inst_starting = env
        .seed_instance(
            acct,
            "111122223333",
            Some(env.users.alice.user_id),
            "us-east-1",
            "vm-reconcile-starting",
            InstancePowerState::Running,
            IpAddressType::Ipv4,
            Some("203.0.113.83".parse()?),
            vec![],
            false,
        )
        .await?;
    env.aws
        .stop_instance(&cloud_ctx, "vm-reconcile-starting")
        .await?;
    let job_starting = env
        .d29_repo
        .acquire_rotation_job_and_mutex_worker(
            None,
            inst_starting,
            env.users.alice.user_id,
            Some(env.users.alice.user_id),
            acct,
            1,
            "api",
            env.clock.now_utc(),
        )
        .await?;
    env.d29_repo
        .create_rotation_run_worker(&CreateIpRotationRunInput {
            job_id: job_starting,
            instance_id: inst_starting,
            tenant_user_id: env.users.alice.user_id,
            cloud_account_id: acct,
            resource_generation: 1,
            actor_user_id: Some(env.users.alice.user_id),
            trigger_reason: "crash_starting".to_string(),
            phase: IpRotationPhase::Starting,
            old_power_state: InstancePowerState::Running,
            old_public_ipv4: Some("203.0.113.83".parse()?),
            started_at: env.clock.now_utc(),
        })
        .await?;
    env.d29_repo
        .checkpoint_rotation_job_worker(
            job_starting,
            "waiting_cloud",
            "starting",
            true,
            &json!({ "phase": "starting", "stopped_by_rotation_job": true }),
            None,
            None,
            None,
            None,
        )
        .await?;
    let calls_before = env.aws.recorded_calls().len();
    let rec_start_err = env
        .rotation
        .reconcile_in_flight_rotation(&env.users.alice, job_starting, RequestId::new())
        .await
        .expect_err("Starting with Stopped cloud must return UnknownOutcome");
    assert_eq!(rec_start_err.code, cp_core::ErrorCode::UnknownOutcome);
    assert!(!env.aws.recorded_calls()[calls_before..]
        .iter()
        .any(|c| c.operation == "StartInstance"));
    let mut tx = begin_worker_tx(&env.pools.system).await?;
    let job_start_st: String = sqlx::query_scalar("SELECT status FROM jobs WHERE id = $1")
        .bind(job_starting.0)
        .fetch_one(&mut *tx)
        .await?;
    tx.commit().await?;
    assert_eq!(job_start_st, "waiting_verification");

    // 5. Scheduled preflight owner check: disabled owner fails preflight BEFORE StopInstance
    let inst_sched_disabled = env
        .seed_instance(
            acct,
            "111122223333",
            Some(env.users.alice.user_id),
            "us-east-1",
            "vm-sched-disabled-owner",
            InstancePowerState::Running,
            IpAddressType::Ipv4,
            Some("203.0.113.84".parse()?),
            vec![],
            false,
        )
        .await?;
    let (st, _, _) = env
        .request(
            Method::POST,
            "/api/v1/ip-rotation-policies",
            "tok_alice",
            Some("idem-sched-disabled-owner"),
            Some(json!({
                "instance_ids": [inst_sched_disabled.0.to_string()],
                "interval_mode": "every_n_hours",
                "every_n_hours": 1,
                "cooldown_seconds": 60,
                "daily_limit": 5,
                "enabled": true
            })),
        )
        .await?;
    assert_eq!(st, StatusCode::CREATED);

    let mut tx = begin_rls_tx(
        &env.pools.app,
        DbContext::for_user(env.users.admin.user_id, cp_core::Role::SuperAdmin),
    )
    .await?;
    let res = sqlx::query("UPDATE users SET status = 'disabled' WHERE id = $1")
        .bind(env.users.alice.user_id.0)
        .execute(&mut *tx)
        .await?;
    assert_eq!(res.rows_affected(), 1);
    tx.commit().await?;

    env.clock.advance(ChronoDuration::hours(2));
    let calls_before = env.aws.recorded_calls().len();
    let sched_disabled = env
        .rotation
        .run_due_scheduled_rotations(10, RequestId::new())
        .await?;
    assert_eq!(sched_disabled.len(), 0);
    assert!(!env.aws.recorded_calls()[calls_before..]
        .iter()
        .any(|c| c.operation == "StopInstance"));

    // Restore Alice active so sequential batch test can execute
    let mut tx = begin_rls_tx(
        &env.pools.app,
        DbContext::for_user(env.users.admin.user_id, cp_core::Role::SuperAdmin),
    )
    .await?;
    let res = sqlx::query("UPDATE users SET status = 'active' WHERE id = $1")
        .bind(env.users.alice.user_id.0)
        .execute(&mut *tx)
        .await?;
    assert_eq!(res.rows_affected(), 1);
    tx.commit().await?;

    // 6. Sequential batch execution (JOB-03): item 1 succeeds, item 2 (static IP) fails, item 3 succeeds -> PartialSuccess
    let b1 = env
        .seed_instance(
            acct,
            "111122223333",
            Some(env.users.alice.user_id),
            "us-east-1",
            "vm-batch-1",
            InstancePowerState::Running,
            IpAddressType::Ipv4,
            Some("203.0.113.91".parse()?),
            vec![],
            false,
        )
        .await?;
    let b2_static = env
        .seed_instance(
            acct,
            "111122223333",
            Some(env.users.alice.user_id),
            "us-east-1",
            "vm-batch-2-static",
            InstancePowerState::Running,
            IpAddressType::Ipv4,
            Some("203.0.113.92".parse()?),
            vec![],
            true,
        )
        .await?;
    let b3 = env
        .seed_instance(
            acct,
            "111122223333",
            Some(env.users.alice.user_id),
            "us-east-1",
            "vm-batch-3",
            InstancePowerState::Running,
            IpAddressType::Ipv4,
            Some("203.0.113.93".parse()?),
            vec![],
            false,
        )
        .await?;

    let (st, _, batch_json) = env
        .request(
            Method::POST,
            "/api/v1/ip-rotation-batches",
            "tok_alice",
            Some("idem-batch-exec-1"),
            Some(json!({
                "instance_ids": [b1.0.to_string(), b2_static.0.to_string(), b3.0.to_string()],
                "cooldown_between_items_sec": 0
            })),
        )
        .await?;
    assert_eq!(st, StatusCode::CREATED, "batch create: {batch_json}");
    let batch_id = cp_core::IpRotationBatchId(batch_json["id"].as_str().unwrap().parse()?);

    let (fin_batch, fin_items) = env
        .rotation
        .execute_rotation_batch(&env.users.alice, batch_id, RequestId::new())
        .await?;
    assert_eq!(fin_batch.status, IpRotationBatchStatus::PartialSuccess);
    assert_eq!(fin_batch.current_sequence_no, 3);
    assert_eq!(fin_items.len(), 3);
    assert_eq!(fin_items[0].status, IpRotationBatchItemStatus::Succeeded);
    assert_eq!(fin_items[1].status, IpRotationBatchItemStatus::Failed);
    assert!(fin_items[1].error_message.is_some());
    assert_eq!(fin_items[2].status, IpRotationBatchItemStatus::Succeeded);

    env.cleanup().await;
    Ok(())
}
