//! Stage D task D12 integration test suite (`DNS-01`: AWS Route 53 DNS adapter).
//!
//! Covers:
//! - Hosted zone discovery & `/hostedzone/...` ID / domain name normalization via `SimAwsSuite`
//! - Dual-stack `A` + `AAAA` record lifecycle (`CREATE` -> readback -> IP rotation `UPSERT` -> `GetChange` -> `DELETE`)
//! - Strict conflict protection against unmanaged RRsets (`expected_version: None`), external modification CAS,
//!   same-name `CNAME` conflicts, and shared RRSet member preservation
//! - `SimAwsSuite` fault injection (`Throttle`, `AccessDenied`, `TimeoutAfterCloudCommit`, 60s outage)
//! - `Throttling` & `PriorRequestNotComplete` retryable error classification
//! - Live `AwsSdkRoute53Client` construction from C04 Mode 1 (`AccessKey`) & Mode 2 (`AssumeRole` / `StsSessionCache`)
//!   with zero secret leakage in `Debug`

use chrono::{Duration as ChronoDuration, TimeZone, Utc};
use cp_core::{
    AccountId, AssumedRoleSession, AwsAccountId, Clock, CloudCallContext, CredentialId,
    DnsPropagationStatus, DnsProvider, DnsProviderKind, DnsRecordType, DnsSyncState,
    DnsUpsertRequest, DnsWithdrawRequest, ErrorCode, RequestId, Route53Client, Route53HostedZone,
    Route53RecordSet,
};
use cp_http::common::{async_trait, axum::Router, AppState};
use cp_providers::aws::credentials::{
    AssumeRoleRequestSpec, CloudCredentialSecretPayload, FixedStsClientFactory,
    RecordingCredentialAlertSink, StsSessionCache, Zeroizing,
};
use cp_providers::dns::route53::{
    classify_route53_error, compute_rrset_version, format_hosted_zone_path, format_txt_rdata,
    normalize_dns_name, normalize_hosted_zone_id, AwsSdkRoute53Client, Route53ChangeAction,
    Route53CredentialsConfig, Route53DnsModuleMarker, Route53DnsProvider, Route53RecordType,
    Route53TypedClient, Route53TypedRecordSet,
};
use cp_sim::{FaultTarget, RecordedCallOutcome, SimAwsSuite, SimClock, SimFault};
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

fn make_ctx(aws_account_id: &str) -> CloudCallContext {
    CloudCallContext {
        account_id: AccountId::new_v4(),
        aws_account_id: AwsAccountId::parse(aws_account_id).expect("valid aws account id"),
        region: "us-east-1".to_string(),
        credential_id: CredentialId::new_v4(),
        credential_version: 1,
        request_id: RequestId::new(),
    }
}

fn make_sim() -> (Arc<SimAwsSuite>, CloudCallContext) {
    let initial = Utc.with_ymd_and_hms(2026, 7, 1, 12, 0, 0).unwrap();
    let sim = Arc::new(SimAwsSuite::new(initial));
    let ctx = make_ctx("123456789012");
    (sim, ctx)
}

#[test]
fn d12_contract_stub_and_router_compile() {
    let req_id = RequestId::new();
    assert!(req_id.0.starts_with("req_"));
    assert_eq!(Route53DnsModuleMarker::task_id(), "D12");
    let _router: Router<()> = cp_http::routes::d12::router().with_state(AppState::default());
}

#[tokio::test]
async fn d12_hosted_zone_discovery_and_normalization() {
    let (sim, ctx) = make_sim();
    sim.seed_hosted_zone(
        &ctx.aws_account_id.0,
        Route53HostedZone {
            id: "/hostedzone/Z0123456789PUB".to_string(),
            name: "dyn.example.test.".to_string(),
            is_private: false,
        },
    );
    sim.seed_hosted_zone(
        &ctx.aws_account_id.0,
        Route53HostedZone {
            id: "Z0987654321PRV".to_string(),
            name: "internal.example.test.".to_string(),
            is_private: true,
        },
    );

    let provider = Route53DnsProvider::new(Arc::clone(&sim) as Arc<dyn Route53Client>, ctx.clone());
    assert_eq!(provider.kind(), DnsProviderKind::Route53);

    provider.health_check().await.expect("health_check");
    let zones = provider.list_zones().await.expect("list_zones");
    assert_eq!(zones.len(), 2);
    assert_eq!(zones[0].zone_id, "Z0123456789PUB");
    assert_eq!(zones[0].zone_name, "dyn.example.test");
    assert_eq!(zones[1].zone_id, "Z0987654321PRV");
    assert_eq!(zones[1].zone_name, "internal.example.test");

    assert_eq!(
        normalize_hosted_zone_id("/hostedzone/Z0123456789PUB").unwrap(),
        "Z0123456789PUB"
    );
    assert_eq!(
        format_hosted_zone_path("Z0123456789PUB").unwrap(),
        "/hostedzone/Z0123456789PUB"
    );

    // Upsert by domain name (`dyn.example.test`) resolves to `/hostedzone/Z0123456789PUB`.
    let res = provider
        .upsert_record_members(&DnsUpsertRequest {
            zone: "dyn.example.test".to_string(),
            fqdn: "node1.dyn.example.test".to_string(),
            record_type: DnsRecordType::A,
            desired_values: vec!["198.51.100.11".to_string()],
            ttl: 60,
            proxied: false,
            expected_version: None,
        })
        .await
        .expect("upsert by domain name");
    assert_eq!(res.status, DnsSyncState::Synced);

    // Query using `/hostedzone/...` prefix, bare ID, and domain name — all resolve identically.
    for zone_ref in [
        "/hostedzone/Z0123456789PUB",
        "Z0123456789PUB",
        "dyn.example.test.",
    ] {
        let recs = provider
            .query_records(zone_ref, "NODE1.Dyn.Example.Test.", &[DnsRecordType::A])
            .await
            .expect("query_records");
        assert_eq!(recs.len(), 1);
        assert_eq!(recs[0].fqdn, "node1.dyn.example.test");
        assert_eq!(recs[0].value, "198.51.100.11");
        assert_eq!(recs[0].proxied, None);
    }
}

#[tokio::test]
async fn d12_dual_stack_a_aaaa_record_lifecycle_and_propagation() {
    let (sim, ctx) = make_sim();
    sim.seed_hosted_zone(
        &ctx.aws_account_id.0,
        Route53HostedZone {
            id: "ZDUALSTACK01".to_string(),
            name: "cloud.example.test.".to_string(),
            is_private: false,
        },
    );
    let provider = Route53DnsProvider::new(Arc::clone(&sim) as Arc<dyn Route53Client>, ctx.clone());

    // 1. Initial A & AAAA creation
    let create_a = provider
        .upsert_record_members(&DnsUpsertRequest {
            zone: "ZDUALSTACK01".to_string(),
            fqdn: "vm-01.cloud.example.test".to_string(),
            record_type: DnsRecordType::A,
            desired_values: vec!["198.51.100.10".to_string()],
            ttl: 60,
            proxied: false,
            expected_version: None,
        })
        .await
        .unwrap();
    assert_eq!(create_a.status, DnsSyncState::Synced);
    let ver_a1 = create_a.new_version.clone().expect("version A v1");

    let create_aaaa = provider
        .upsert_record_members(&DnsUpsertRequest {
            zone: "/hostedzone/ZDUALSTACK01".to_string(),
            fqdn: "vm-01.cloud.example.test".to_string(),
            record_type: DnsRecordType::AAAA,
            desired_values: vec!["2001:0db8:0000:0000::10".to_string()],
            ttl: 60,
            proxied: false,
            expected_version: None,
        })
        .await
        .unwrap();
    assert_eq!(create_aaaa.status, DnsSyncState::Synced);
    let ver_aaaa1 = create_aaaa.new_version.clone().expect("version AAAA v1");

    // 2. Readback verifies canonical IPv6 and versions
    let records = provider
        .query_records("ZDUALSTACK01", "vm-01.cloud.example.test", &[])
        .await
        .unwrap();
    assert_eq!(records.len(), 2);
    let rec_a = records
        .iter()
        .find(|r| r.record_type == DnsRecordType::A)
        .unwrap();
    let rec_aaaa = records
        .iter()
        .find(|r| r.record_type == DnsRecordType::AAAA)
        .unwrap();
    assert_eq!(rec_a.value, "198.51.100.10");
    assert_eq!(rec_a.version.as_deref(), Some(ver_a1.as_str()));
    assert_eq!(rec_aaaa.value, "2001:db8::10");
    assert_eq!(rec_aaaa.version.as_deref(), Some(ver_aaaa1.as_str()));

    // 3. IP rotation using CAS expected_version
    let rotate_a = provider
        .upsert_record_members(&DnsUpsertRequest {
            zone: "ZDUALSTACK01".to_string(),
            fqdn: "vm-01.cloud.example.test".to_string(),
            record_type: DnsRecordType::A,
            desired_values: vec!["198.51.100.25".to_string()],
            ttl: 120,
            proxied: false,
            expected_version: Some(ver_a1.clone()),
        })
        .await
        .unwrap();
    assert_eq!(rotate_a.status, DnsSyncState::Synced);
    let ver_a2 = rotate_a.new_version.clone().unwrap();
    assert_ne!(ver_a2, ver_a1);

    // Extract change_id and verify propagation polling (1st poll PENDING -> 2nd poll INSYNC)
    let change_id = rotate_a
        .message
        .as_deref()
        .and_then(|m| m.split("change_id=").nth(1))
        .and_then(|s| s.strip_suffix(')'))
        .expect("change_id in message");
    assert_eq!(
        provider
            .wait_for_change_insync(change_id, 1, Duration::ZERO)
            .await
            .unwrap(),
        DnsPropagationStatus::WaitingCache
    );
    assert_eq!(
        provider
            .wait_for_change_insync(change_id, 1, Duration::ZERO)
            .await
            .unwrap(),
        DnsPropagationStatus::Verified
    );

    // 4. Withdraw both A and AAAA on instance destruction
    let w_a = provider
        .withdraw_record_members(&DnsWithdrawRequest {
            zone: "ZDUALSTACK01".to_string(),
            fqdn: "vm-01.cloud.example.test".to_string(),
            record_type: DnsRecordType::A,
            remove_values: vec!["198.51.100.25".to_string()],
            expected_version: Some(ver_a2),
        })
        .await
        .unwrap();
    assert_eq!(w_a.status, DnsSyncState::Withdrawn);
    assert_eq!(w_a.new_version, None);

    let w_aaaa = provider
        .withdraw_record_members(&DnsWithdrawRequest {
            zone: "ZDUALSTACK01".to_string(),
            fqdn: "vm-01.cloud.example.test".to_string(),
            record_type: DnsRecordType::AAAA,
            remove_values: vec!["2001:db8::10".to_string()],
            expected_version: Some(ver_aaaa1),
        })
        .await
        .unwrap();
    assert_eq!(w_aaaa.status, DnsSyncState::Withdrawn);

    let after = provider
        .query_records("ZDUALSTACK01", "vm-01.cloud.example.test", &[])
        .await
        .unwrap();
    assert!(after.is_empty());
}

#[tokio::test]
async fn d12_unmanaged_conflict_detection_and_shared_rrset_preservation() {
    let (sim, ctx) = make_sim();
    sim.seed_hosted_zone(
        &ctx.aws_account_id.0,
        Route53HostedZone {
            id: "ZCONFLICT01".to_string(),
            name: "dyn.example.test.".to_string(),
            is_private: false,
        },
    );

    // Seed an existing unmanaged A record
    sim.seed_r53_record(
        &ctx.aws_account_id.0,
        "ZCONFLICT01",
        Route53RecordSet {
            name: "unmanaged.dyn.example.test.".to_string(),
            record_type: DnsRecordType::A,
            ttl: 300,
            values: vec!["203.0.113.99".to_string()],
        },
    );

    let provider = Route53DnsProvider::new(Arc::clone(&sim) as Arc<dyn Route53Client>, ctx.clone());

    // 1. Strict conflict protection when expected_version is None and unmanaged RRSet exists
    let conflict = provider
        .upsert_record_members(&DnsUpsertRequest {
            zone: "ZCONFLICT01".to_string(),
            fqdn: "unmanaged.dyn.example.test".to_string(),
            record_type: DnsRecordType::A,
            desired_values: vec!["198.51.100.50".to_string()],
            ttl: 60,
            proxied: false,
            expected_version: None,
        })
        .await
        .unwrap();
    assert_eq!(conflict.status, DnsSyncState::ConflictExternal);
    assert!(conflict
        .message
        .as_deref()
        .unwrap_or("")
        .contains("unmanaged"));

    // Unmanaged record must remain completely untouched
    let untouched = provider
        .query_records(
            "ZCONFLICT01",
            "unmanaged.dyn.example.test",
            &[DnsRecordType::A],
        )
        .await
        .unwrap();
    assert_eq!(untouched.len(), 1);
    assert_eq!(untouched[0].value, "203.0.113.99");

    // 2. CAS external modification detection
    let created = provider
        .upsert_record_members(&DnsUpsertRequest {
            zone: "ZCONFLICT01".to_string(),
            fqdn: "cas.dyn.example.test".to_string(),
            record_type: DnsRecordType::A,
            desired_values: vec!["198.51.100.10".to_string()],
            ttl: 60,
            proxied: false,
            expected_version: None,
        })
        .await
        .unwrap();
    assert_eq!(created.status, DnsSyncState::Synced);
    let stale_ver = created.new_version.unwrap();

    // External console modification changes value
    sim.seed_r53_record(
        &ctx.aws_account_id.0,
        "ZCONFLICT01",
        Route53RecordSet {
            name: "cas.dyn.example.test.".to_string(),
            record_type: DnsRecordType::A,
            ttl: 60,
            values: vec!["203.0.113.77".to_string()],
        },
    );

    let cas_upsert_conflict = provider
        .upsert_record_members(&DnsUpsertRequest {
            zone: "ZCONFLICT01".to_string(),
            fqdn: "cas.dyn.example.test".to_string(),
            record_type: DnsRecordType::A,
            desired_values: vec!["198.51.100.20".to_string()],
            ttl: 60,
            proxied: false,
            expected_version: Some(stale_ver.clone()),
        })
        .await
        .unwrap();
    assert_eq!(cas_upsert_conflict.status, DnsSyncState::ConflictExternal);

    let cas_withdraw_conflict = provider
        .withdraw_record_members(&DnsWithdrawRequest {
            zone: "ZCONFLICT01".to_string(),
            fqdn: "cas.dyn.example.test".to_string(),
            record_type: DnsRecordType::A,
            remove_values: vec!["198.51.100.10".to_string()],
            expected_version: Some(stale_ver),
        })
        .await
        .unwrap();
    assert_eq!(cas_withdraw_conflict.status, DnsSyncState::ConflictExternal);

    // 3. Shared RRSet member preservation: managed IP + unmanaged peer IP
    sim.seed_r53_record(
        &ctx.aws_account_id.0,
        "ZCONFLICT01",
        Route53RecordSet {
            name: "shared.dyn.example.test.".to_string(),
            record_type: DnsRecordType::A,
            ttl: 60,
            values: vec!["198.51.100.10".to_string(), "203.0.113.50".to_string()],
        },
    );
    let shared_recs = provider
        .query_records(
            "ZCONFLICT01",
            "shared.dyn.example.test",
            &[DnsRecordType::A],
        )
        .await
        .unwrap();
    assert_eq!(shared_recs.len(), 2);
    let shared_ver = shared_recs[0].version.clone().unwrap();

    // Replace only our managed IP (198.51.100.10 -> 198.51.100.20), preserving 203.0.113.50
    let shared_swap = provider
        .upsert_shared_member_preserving_others(
            "ZCONFLICT01",
            "shared.dyn.example.test",
            Route53RecordType::A,
            &["198.51.100.10".to_string()],
            &["198.51.100.20".to_string()],
            60,
            Some(&shared_ver),
        )
        .await
        .unwrap();
    assert_eq!(shared_swap.status, DnsSyncState::Synced);
    let shared_ver2 = shared_swap.new_version.unwrap();

    let after_swap = provider
        .query_records(
            "ZCONFLICT01",
            "shared.dyn.example.test",
            &[DnsRecordType::A],
        )
        .await
        .unwrap();
    let vals_after_swap: Vec<&str> = after_swap.iter().map(|r| r.value.as_str()).collect();
    assert_eq!(vals_after_swap, vec!["198.51.100.20", "203.0.113.50"]);

    // Withdraw ONLY our managed IP -> uses UPSERT and keeps 203.0.113.50 intact
    let withdraw_managed = provider
        .withdraw_record_members(&DnsWithdrawRequest {
            zone: "ZCONFLICT01".to_string(),
            fqdn: "shared.dyn.example.test".to_string(),
            record_type: DnsRecordType::A,
            remove_values: vec!["198.51.100.20".to_string()],
            expected_version: Some(shared_ver2),
        })
        .await
        .unwrap();
    assert_eq!(withdraw_managed.status, DnsSyncState::Withdrawn);
    assert!(withdraw_managed.new_version.is_some());

    let after_withdraw = provider
        .query_records(
            "ZCONFLICT01",
            "shared.dyn.example.test",
            &[DnsRecordType::A],
        )
        .await
        .unwrap();
    assert_eq!(after_withdraw.len(), 1);
    assert_eq!(after_withdraw[0].value, "203.0.113.50");

    // Attempting to withdraw a value not in the unmanaged RRSet leaves 203.0.113.50 untouched
    let noop_withdraw = provider
        .withdraw_record_members(&DnsWithdrawRequest {
            zone: "ZCONFLICT01".to_string(),
            fqdn: "shared.dyn.example.test".to_string(),
            record_type: DnsRecordType::A,
            remove_values: vec!["198.51.100.99".to_string()],
            expected_version: None,
        })
        .await
        .unwrap();
    assert_eq!(noop_withdraw.status, DnsSyncState::Withdrawn);
    let still_there = provider
        .query_records(
            "ZCONFLICT01",
            "shared.dyn.example.test",
            &[DnsRecordType::A],
        )
        .await
        .unwrap();
    assert_eq!(still_there.len(), 1);
    assert_eq!(still_there[0].value, "203.0.113.50");
}

#[tokio::test]
async fn d12_typed_cname_txt_and_same_name_cname_conflict() {
    struct InMemoryTypedR53 {
        zones: Vec<Route53HostedZone>,
        records: Mutex<HashMap<(String, String, Route53RecordType), Route53TypedRecordSet>>,
        actions: Mutex<Vec<Route53ChangeAction>>,
    }

    #[async_trait]
    impl Route53Client for InMemoryTypedR53 {
        async fn list_hosted_zones(
            &self,
            _ctx: &CloudCallContext,
        ) -> cp_core::CoreResult<Vec<Route53HostedZone>> {
            Ok(self.zones.clone())
        }
        async fn list_resource_record_sets(
            &self,
            ctx: &CloudCallContext,
            hosted_zone_id: &str,
        ) -> cp_core::CoreResult<Vec<Route53RecordSet>> {
            let typed = self
                .list_typed_resource_record_sets(ctx, hosted_zone_id)
                .await?;
            Ok(typed
                .into_iter()
                .filter_map(|r| {
                    Some(Route53RecordSet {
                        name: r.name,
                        record_type: DnsRecordType::try_from(r.record_type).ok()?,
                        ttl: r.ttl,
                        values: r.values,
                    })
                })
                .collect())
        }
        async fn upsert_record_set(
            &self,
            ctx: &CloudCallContext,
            hosted_zone_id: &str,
            record: &Route53RecordSet,
        ) -> cp_core::CoreResult<String> {
            self.change_typed_record_set(
                ctx,
                hosted_zone_id,
                Route53ChangeAction::Upsert,
                &Route53TypedRecordSet::from(record.clone()),
            )
            .await
        }
        async fn delete_record_set(
            &self,
            ctx: &CloudCallContext,
            hosted_zone_id: &str,
            record: &Route53RecordSet,
        ) -> cp_core::CoreResult<String> {
            self.change_typed_record_set(
                ctx,
                hosted_zone_id,
                Route53ChangeAction::Delete,
                &Route53TypedRecordSet::from(record.clone()),
            )
            .await
        }
        async fn get_change_status(
            &self,
            _ctx: &CloudCallContext,
            _change_id: &str,
        ) -> cp_core::CoreResult<String> {
            Ok("INSYNC".to_string())
        }
    }

    #[async_trait]
    impl Route53TypedClient for InMemoryTypedR53 {
        async fn list_typed_resource_record_sets(
            &self,
            _ctx: &CloudCallContext,
            hosted_zone_id: &str,
        ) -> cp_core::CoreResult<Vec<Route53TypedRecordSet>> {
            let z = normalize_hosted_zone_id(hosted_zone_id)?;
            let guard = self.records.lock().unwrap();
            Ok(guard
                .iter()
                .filter(|((zid, _, _), _)| zid == &z)
                .map(|(_, v)| v.clone())
                .collect())
        }

        async fn change_typed_record_set(
            &self,
            _ctx: &CloudCallContext,
            hosted_zone_id: &str,
            action: Route53ChangeAction,
            record: &Route53TypedRecordSet,
        ) -> cp_core::CoreResult<String> {
            let z = normalize_hosted_zone_id(hosted_zone_id)?;
            let fqdn = format!("{}.", normalize_dns_name(&record.name)?);
            self.actions.lock().unwrap().push(action);
            let mut guard = self.records.lock().unwrap();
            let key = (z, fqdn.clone(), record.record_type);
            match action {
                Route53ChangeAction::Create => {
                    if guard.contains_key(&key) {
                        return Err(cp_core::CoreError::new(
                            ErrorCode::ResourceConflict,
                            "RRSet already exists",
                        ));
                    }
                    guard.insert(
                        key,
                        Route53TypedRecordSet {
                            name: fqdn,
                            ..record.clone()
                        },
                    );
                }
                Route53ChangeAction::Upsert => {
                    guard.insert(
                        key,
                        Route53TypedRecordSet {
                            name: fqdn,
                            ..record.clone()
                        },
                    );
                }
                Route53ChangeAction::Delete => {
                    guard.remove(&key);
                }
            }
            Ok("/change/C-TYPED-1".to_string())
        }
    }

    let backend = Arc::new(InMemoryTypedR53 {
        zones: vec![Route53HostedZone {
            id: "/hostedzone/ZTYPED01".to_string(),
            name: "typed.example.test.".to_string(),
            is_private: false,
        }],
        records: Mutex::new(HashMap::new()),
        actions: Mutex::new(Vec::new()),
    });
    let ctx = make_ctx("123456789012");
    let provider = Route53DnsProvider::with_typed_client(backend.clone(), ctx);

    // Create CNAME and TXT records
    let (cname_state, cname_ver, _) = provider
        .upsert_typed_record(
            "ZTYPED01",
            "alias.typed.example.test",
            Route53RecordType::Cname,
            &["origin.typed.example.test".to_string()],
            300,
            None,
        )
        .await
        .unwrap();
    assert_eq!(cname_state, DnsSyncState::Synced);

    let (txt_state, txt_ver, _) = provider
        .upsert_typed_record(
            "ZTYPED01",
            "_acme-challenge.typed.example.test",
            Route53RecordType::Txt,
            &["cp-challenge-token-123".to_string()],
            60,
            None,
        )
        .await
        .unwrap();
    assert_eq!(txt_state, DnsSyncState::Synced);
    let txt_recs = provider
        .query_typed_records(
            "ZTYPED01",
            "_acme-challenge.typed.example.test",
            &[Route53RecordType::Txt],
        )
        .await
        .unwrap();
    assert_eq!(txt_recs[0].values, vec!["\"cp-challenge-token-123\""]);
    assert_eq!(
        format_txt_rdata("hello \"world\"").unwrap(),
        "\"hello \\\"world\\\"\""
    );

    // Attempting to upsert an A record on the same FQDN as a CNAME is blocked!
    let a_vs_cname = provider
        .upsert_record_members(&DnsUpsertRequest {
            zone: "ZTYPED01".to_string(),
            fqdn: "alias.typed.example.test".to_string(),
            record_type: DnsRecordType::A,
            desired_values: vec!["198.51.100.44".to_string()],
            ttl: 60,
            proxied: false,
            expected_version: None,
        })
        .await
        .unwrap();
    assert_eq!(a_vs_cname.status, DnsSyncState::ConflictExternal);

    // Cleanly delete CNAME & TXT
    let (del_cname, _, _) = provider
        .delete_typed_record(
            "ZTYPED01",
            "alias.typed.example.test",
            Route53RecordType::Cname,
            cname_ver.as_deref(),
        )
        .await
        .unwrap();
    assert_eq!(del_cname, DnsSyncState::Withdrawn);

    let (del_txt, _, _) = provider
        .delete_typed_record(
            "ZTYPED01",
            "_acme-challenge.typed.example.test",
            Route53RecordType::Txt,
            txt_ver.as_deref(),
        )
        .await
        .unwrap();
    assert_eq!(del_txt, DnsSyncState::Withdrawn);

    // Verify CREATE was used on initial creates and DELETE on deletes
    let actions = backend.actions.lock().unwrap().clone();
    assert_eq!(
        actions,
        vec![
            Route53ChangeAction::Create,
            Route53ChangeAction::Create,
            Route53ChangeAction::Delete,
            Route53ChangeAction::Delete,
        ]
    );
}

#[tokio::test]
async fn d12_fault_injection_throttling_timeout_after_commit_and_outage() {
    let (sim, ctx) = make_sim();
    sim.seed_hosted_zone(
        &ctx.aws_account_id.0,
        Route53HostedZone {
            id: "ZFAULT01".to_string(),
            name: "fault.example.test.".to_string(),
            is_private: false,
        },
    );

    let provider = Route53DnsProvider::new(Arc::clone(&sim) as Arc<dyn Route53Client>, ctx.clone());

    // 1. Throttling on ListHostedZones -> retryable ProviderThrottled
    sim.inject_fault("ListHostedZones", SimFault::Throttle);
    let err = provider.list_zones().await.unwrap_err();
    assert_eq!(err.code, ErrorCode::ProviderThrottled);
    assert!(err.retryable);

    // 2. Throttling on ChangeResourceRecordSets -> retryable ProviderThrottled, RRSet not created
    sim.inject_scoped_fault(
        FaultTarget::operation("ChangeResourceRecordSets")
            .with_target("ZFAULT01:t1.fault.example.test."),
        SimFault::Throttle,
    );
    let err2 = provider
        .upsert_record_members(&DnsUpsertRequest {
            zone: "ZFAULT01".to_string(),
            fqdn: "t1.fault.example.test".to_string(),
            record_type: DnsRecordType::A,
            desired_values: vec!["198.51.100.70".to_string()],
            ttl: 60,
            proxied: false,
            expected_version: None,
        })
        .await
        .unwrap_err();
    assert_eq!(err2.code, ErrorCode::ProviderThrottled);
    assert!(err2.retryable);
    assert!(provider
        .query_records("ZFAULT01", "t1.fault.example.test", &[])
        .await
        .unwrap()
        .is_empty());

    // 3. AccessDenied on ListResourceRecordSets -> non-retryable ProviderAccessDenied
    sim.inject_fault("ListResourceRecordSets", SimFault::AccessDenied);
    let err3 = provider
        .query_records("ZFAULT01", "t1.fault.example.test", &[])
        .await
        .unwrap_err();
    assert_eq!(err3.code, ErrorCode::ProviderAccessDenied);
    assert!(!err3.retryable);

    // 4. TimeoutAfterCloudCommit on ChangeResourceRecordSets -> ProviderTimeout, yet cloud record exists!
    sim.inject_fault(
        "ChangeResourceRecordSets",
        SimFault::TimeoutAfterCloudCommit,
    );
    let err4 = provider
        .upsert_record_members(&DnsUpsertRequest {
            zone: "ZFAULT01".to_string(),
            fqdn: "ghost.fault.example.test".to_string(),
            record_type: DnsRecordType::A,
            desired_values: vec!["198.51.100.88".to_string()],
            ttl: 60,
            proxied: false,
            expected_version: None,
        })
        .await
        .unwrap_err();
    assert_eq!(err4.code, ErrorCode::ProviderTimeout);
    assert!(err4.retryable);

    // Readback reconciles true cloud state
    let readback = provider
        .query_records("ZFAULT01", "ghost.fault.example.test", &[DnsRecordType::A])
        .await
        .unwrap();
    assert_eq!(readback.len(), 1);
    assert_eq!(readback[0].value, "198.51.100.88");

    // 5. Outage window blocks calls, then recovers once clock advances past window
    sim.trigger_outage_60s();
    let outage_err = provider.health_check().await.unwrap_err();
    assert_eq!(outage_err.code, ErrorCode::ProviderTimeout);
    sim.clock.advance(ChronoDuration::seconds(61));
    provider
        .health_check()
        .await
        .expect("recovered after outage");

    // Verify Route53 error classifier handles AWS Throttling and PriorRequestNotComplete as retryable
    let (c1, r1) = classify_route53_error(Some("Throttling"), Some(400), "Rate exceeded");
    assert_eq!(c1, ErrorCode::ProviderThrottled);
    assert!(r1);
    let (c2, r2) = classify_route53_error(
        Some("PriorRequestNotComplete"),
        Some(400),
        "Prior request not complete",
    );
    assert_eq!(c2, ErrorCode::ProviderThrottled);
    assert!(r2);

    let calls = sim.recorded_calls();
    assert!(calls
        .iter()
        .any(|c| c.outcome == RecordedCallOutcome::TimeoutAfterCloudCommit));
    assert!(calls
        .iter()
        .any(|c| c.outcome == RecordedCallOutcome::Outage));
}

#[tokio::test]
async fn d12_live_sdk_client_construction_from_c04_credentials_and_validation() {
    let sim = Arc::new(SimAwsSuite::new(Utc::now()));
    let ctx = make_ctx("123456789012");
    let role_arn = "arn:aws:iam::123456789012:role/cloudpilot-dns";
    let secret_key = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY";
    let ext_id = "cp-ext-secret-99887766";
    sim.configure_role(role_arn, Some(ext_id.to_string()), true);

    // Mode 1: C04 AccessKey payload -> AwsSdkRoute53Client + Route53DnsProvider
    let mode1_payload = CloudCredentialSecretPayload::AccessKey {
        access_key_id: "AKIAIOSFODNN7EXAMPLE".to_string(),
        secret_access_key: secret_key.to_string(),
    };
    let sdk_mode1 = AwsSdkRoute53Client::from_c04_credential_payload(
        &mode1_payload,
        &ctx,
        None,
        None,
        None,
        None,
    )
    .await
    .expect("construct Mode 1 AwsSdkRoute53Client");
    let dbg1 = format!("{sdk_mode1:?}");
    assert!(!dbg1.contains(secret_key));
    assert!(!dbg1.contains("AKIAIOSFODNN7EXAMPLE"));
    assert!(dbg1.contains("AKIA************MPLE"));

    let provider1 = Route53DnsProvider::from_sdk_client(Arc::new(sdk_mode1), ctx.clone());
    let p_dbg = format!("{provider1:?}");
    assert!(!p_dbg.contains(secret_key));
    assert_eq!(provider1.kind(), DnsProviderKind::Route53);

    // Mode 2: C04 AssumeRole payload -> StsSessionCache + FixedStsClientFactory(SimAwsSuite)
    let mode2_payload = CloudCredentialSecretPayload::AssumeRole {
        role_arn: role_arn.to_string(),
        source_credential_ref: None,
        external_id: Some(ext_id.to_string()),
        session_name: "cp-r53-session".to_string(),
        duration_seconds: 900,
        inline_session_policy: None,
    };
    let clock = Arc::new(SimClock::new(sim.clock.now_utc()));
    let alerts = Arc::new(RecordingCredentialAlertSink::new());
    let sts_cache = Arc::new(StsSessionCache::new(
        clock,
        alerts,
        Duration::from_secs(300),
    ));
    let sts_factory = Arc::new(FixedStsClientFactory::new(sim.clone()));

    let sdk_mode2 = AwsSdkRoute53Client::from_c04_credential_payload(
        &mode2_payload,
        &ctx,
        Some(("AKIAIOSFODNN7EXAMPLE", secret_key)),
        Some(Arc::clone(&sts_cache)),
        Some(sts_factory),
        Some("us-east-1"),
    )
    .await
    .expect("construct Mode 2 AwsSdkRoute53Client");
    let dbg2 = format!("{sdk_mode2:?}");
    assert!(!dbg2.contains(secret_key));
    assert!(!dbg2.contains(ext_id));
    assert!(dbg2.contains("uses_dynamic_sts: true"));

    // Also test direct construction from a live STS session issued via StsSessionCache + SimAwsSuite
    let assume_spec = AssumeRoleRequestSpec {
        account_id: ctx.account_id,
        aws_account_id: ctx.aws_account_id.clone(),
        credential_id: ctx.credential_id,
        credential_version: ctx.credential_version,
        role_arn: role_arn.to_string(),
        external_id: Some(ext_id.to_string()),
        session_name: "cp-r53-session".to_string(),
        duration_seconds: 900,
        inline_policy: None,
    };
    let issued_session = sts_cache
        .get_or_assume_role(sim.as_ref(), &ctx, &assume_spec)
        .await
        .expect("STS AssumeRole via SimAwsSuite");
    let _sdk_from_issued = AwsSdkRoute53Client::from_assumed_session(&issued_session, None).await;
    assert_eq!(sts_cache.cached_session_count(), 1);

    let session = AssumedRoleSession {
        access_key_id: "ASIAIOSFODNN7EXAMPLE".to_string(),
        secret_access_key: Zeroizing::new(secret_key.to_string()),
        session_token: Zeroizing::new("FwoGZXIvYXdzESESSIONSECRET".to_string()),
        expiration: Utc::now() + ChronoDuration::hours(1),
        assumed_role_arn: "arn:aws:sts::123456789012:assumed-role/cloudpilot-dns/s1".to_string(),
    };
    let sdk_sess = AwsSdkRoute53Client::from_assumed_session(&session, None).await;
    let dbg_sess = format!("{sdk_sess:?}");
    assert!(!dbg_sess.contains(secret_key));
    assert!(!dbg_sess.contains("FwoGZXIvYXdzESESSIONSECRET"));
    assert!(!dbg_sess.contains("ASIAIOSFODNN7EXAMPLE"));

    let cfg_dbg = format!(
        "{:?}",
        Route53CredentialsConfig::from_c04_payload(&mode2_payload, &ctx, None, None).unwrap()
    );
    assert!(!cfg_dbg.contains(ext_id));
    assert!(cfg_dbg.contains("[REDACTED]"));

    // Validation checks
    let provider_sim = Route53DnsProvider::new(sim, ctx);
    let bad_ip = provider_sim
        .upsert_record_members(&DnsUpsertRequest {
            zone: "ZTEST01".to_string(),
            fqdn: "a.example.test".to_string(),
            record_type: DnsRecordType::A,
            desired_values: vec!["2001:db8::1".to_string()],
            ttl: 60,
            proxied: false,
            expected_version: None,
        })
        .await
        .unwrap_err();
    assert_eq!(bad_ip.code, ErrorCode::ValidationError);

    let bad_ttl = provider_sim
        .upsert_record_members(&DnsUpsertRequest {
            zone: "ZTEST01".to_string(),
            fqdn: "a.example.test".to_string(),
            record_type: DnsRecordType::A,
            desired_values: vec!["198.51.100.1".to_string()],
            ttl: 0,
            proxied: false,
            expected_version: None,
        })
        .await
        .unwrap_err();
    assert_eq!(bad_ttl.code, ErrorCode::ValidationError);

    let _ver = compute_rrset_version(
        Route53RecordType::A,
        60,
        &["198.51.100.2".to_string(), "198.51.100.1".to_string()],
    );
    assert_eq!(
        _ver,
        compute_rrset_version(
            Route53RecordType::A,
            60,
            &["198.51.100.1".to_string(), "198.51.100.2".to_string()],
        )
    );
}
