use super::harness::loopback_validator;
use chrono::{TimeZone, Utc};
use cp_core::{
    DnsProvider, DnsProviderKind, DnsRecordType, DnsSyncState, DnsUpsertRequest,
    DnsWithdrawRequest, ErrorCode,
};
use cp_http::common::axum::{
    body::Bytes, extract::State, http::HeaderMap, routing::post, Json, Router,
};
use cp_providers::dns::core::{classify_dns_error, DnsErrorClass};
use cp_providers::dns::dnspod::{DnspodConfig, DnspodDnsProvider};
use cp_sim::SimClock;
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use tokio::net::TcpListener;

#[derive(Clone)]
struct PaginatedRecord {
    record_id: u64,
    name: String,
    record_type: String,
    value: String,
    ttl: i32,
    line: String,
}

#[derive(Default)]
struct CustomDnspodState {
    records: BTreeMap<u64, PaginatedRecord>,
    next_id: u64,
}

#[tokio::test]
async fn dns_dnspod() -> anyhow::Result<()> {
    let state = Arc::new(Mutex::new(CustomDnspodState {
        records: BTreeMap::new(),
        next_id: 200,
    }));
    // Seed 105 records on subdomain `paged` across multiple pages (>100 limit) plus a telecom line record
    {
        let mut st = state.lock().unwrap();
        for i in 0..105_u64 {
            st.next_id += 1;
            let id = st.next_id;
            st.records.insert(
                id,
                PaginatedRecord {
                    record_id: id,
                    name: "paged".to_string(),
                    record_type: "A".to_string(),
                    value: format!("198.51.100.{}", (i % 200) + 1),
                    ttl: 600,
                    line: if i % 2 == 0 {
                        "默认".to_string()
                    } else {
                        "电信".to_string()
                    },
                },
            );
        }
        // Pre-existing conflicting telecom-line A records on `linehost` to test non-overwrite conflict
        for ip in ["198.51.100.88", "198.51.100.87"] {
            st.next_id += 1;
            let cid = st.next_id;
            st.records.insert(
                cid,
                PaginatedRecord {
                    record_id: cid,
                    name: "linehost".to_string(),
                    record_type: "A".to_string(),
                    value: ip.to_string(),
                    ttl: 600,
                    line: "电信".to_string(),
                },
            );
        }
    }

    let st_clone = Arc::clone(&state);
    let router = Router::new().route(
        "/",
        post(move |State(st): State<Arc<Mutex<CustomDnspodState>>>, headers: HeaderMap, body: Bytes| async move {
            let action = headers
                .get("x-tc-action")
                .and_then(|v| v.to_str().ok())
                .unwrap_or("");
            let payload: Value = serde_json::from_slice(&body).unwrap_or_else(|_| json!({}));
            let mut guard = st.lock().unwrap();
            match action {
                "DescribeDomainList" => Json(json!({
                    "Response": {
                        "RequestId": "dp-1",
                        "DomainList": [{ "DomainId": 1, "Name": "example.test", "Status": "ENABLE" }]
                    }
                })),
                "DescribeRecordList" => {
                    let sub = payload.get("Subdomain").and_then(Value::as_str).unwrap_or("");
                    let offset = payload.get("Offset").and_then(Value::as_u64).unwrap_or(0) as usize;
                    let limit = payload.get("Limit").and_then(Value::as_u64).unwrap_or(100) as usize;
                    let matching: Vec<&PaginatedRecord> =
                        guard.records.values().filter(|r| r.name == sub).collect();
                    let total = matching.len();
                    let page_items: Vec<Value> = matching
                        .into_iter()
                        .skip(offset)
                        .take(limit)
                        .map(|r| {
                            json!({
                                "RecordId": r.record_id,
                                "Name": r.name,
                                "Type": r.record_type,
                                "Value": r.value,
                                "TTL": r.ttl,
                                "Line": r.line,
                                "Status": "ENABLE"
                            })
                        })
                        .collect();
                    Json(json!({
                        "Response": {
                            "RequestId": "dp-list",
                            "RecordCountInfo": { "TotalCount": total, "ListCount": page_items.len() },
                            "RecordList": page_items
                        }
                    }))
                }
                "CreateRecord" => {
                    let sub = payload["SubDomain"].as_str().unwrap_or("@").to_string();
                    let rtype = payload["RecordType"].as_str().unwrap_or("A").to_string();
                    let value = payload["Value"].as_str().unwrap_or("").to_string();
                    let ttl = payload["TTL"].as_i64().unwrap_or(600) as i32;
                    let line = payload["RecordLine"].as_str().unwrap_or("默认").to_string();
                    // Simulate DNSPod duplicate/line conflict error
                    if guard.records.values().any(|r| {
                        r.name == sub && r.record_type == rtype && r.line == line && r.value == value
                    }) {
                        return Json(json!({
                            "Response": {
                                "RequestId": "dp-dup",
                                "Error": {
                                    "Code": "InvalidParameter.RecordExist",
                                    "Message": "Record already exists on the same line"
                                }
                            }
                        }));
                    }
                    guard.next_id += 1;
                    let id = guard.next_id;
                    guard.records.insert(
                        id,
                        PaginatedRecord {
                            record_id: id,
                            name: sub,
                            record_type: rtype,
                            value,
                            ttl,
                            line,
                        },
                    );
                    Json(json!({ "Response": { "RequestId": "dp-create", "RecordId": id } }))
                }
                "ModifyRecord" => {
                    let id = payload["RecordId"].as_u64().unwrap_or(0);
                    if let Some(rec) = guard.records.get_mut(&id) {
                        rec.value = payload["Value"].as_str().unwrap_or("").to_string();
                        rec.ttl = payload["TTL"].as_i64().unwrap_or(600) as i32;
                        Json(json!({ "Response": { "RequestId": "dp-mod", "RecordId": id } }))
                    } else {
                        Json(json!({
                            "Response": {
                                "RequestId": "dp-mod-err",
                                "Error": { "Code": "InvalidParameter.RecordIdInvalid", "Message": "Not found" }
                            }
                        }))
                    }
                }
                "DeleteRecord" => {
                    let id = payload["RecordId"].as_u64().unwrap_or(0);
                    guard.records.remove(&id);
                    Json(json!({ "Response": { "RequestId": "dp-del" } }))
                }
                _ => Json(json!({ "Response": { "RequestId": "dp-unk" } })),
            }
        }),
    )
    .with_state(st_clone);

    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let srv = tokio::spawn(async move {
        let _ = cp_http::common::serve_listener(listener, router).await;
    });
    let base_url = format!("http://{addr}");

    let clock = Arc::new(SimClock::new(
        Utc.with_ymd_and_hms(2026, 6, 1, 12, 0, 0).unwrap(),
    ));
    let provider = DnspodDnsProvider::new(
        DnspodConfig::tc3("AKIDDP01", "DnspodSecretKeyE06")
            .with_endpoint_url(&base_url)
            .with_record_line("电信")
            .with_egress_validator(Arc::new(loopback_validator()))
            .with_clock(clock),
    )?;
    assert_eq!(provider.kind(), DnsProviderKind::Dnspod);

    // 1. Multi-page pagination merges all 105 records without loss
    let paged = provider
        .query_records("example.test", "paged.example.test", &[])
        .await?;
    assert_eq!(paged.len(), 105);

    // 2. Create A record on telecom line and verify RecordId returned
    let created = provider
        .upsert_record_members(&DnsUpsertRequest {
            zone: "example.test".to_string(),
            fqdn: "dp-node.example.test".to_string(),
            record_type: DnsRecordType::A,
            desired_values: vec!["198.51.100.50".to_string()],
            ttl: 600,
            proxied: false,
            expected_version: None,
        })
        .await?;
    assert_eq!(created.status, DnsSyncState::Synced);
    let rec_id = created.provider_record_id.clone().expect("RecordId");

    // 3. Same-line conflicting/external record is flagged as ConflictExternal and NOT overwritten
    let conflict = provider
        .upsert_record_members(&DnsUpsertRequest {
            zone: "example.test".to_string(),
            fqdn: "linehost.example.test".to_string(),
            record_type: DnsRecordType::A,
            desired_values: vec!["198.51.100.89".to_string()],
            ttl: 600,
            proxied: false,
            expected_version: None,
        })
        .await?;
    assert_eq!(conflict.status, DnsSyncState::ConflictExternal);
    assert_eq!(
        state
            .lock()
            .unwrap()
            .records
            .values()
            .find(|r| r.name == "linehost")
            .unwrap()
            .value,
        "198.51.100.88"
    );

    // 4. Update and withdraw by RecordId with readback consistency
    let updated = provider
        .upsert_record_members(&DnsUpsertRequest {
            zone: "example.test".to_string(),
            fqdn: "dp-node.example.test".to_string(),
            record_type: DnsRecordType::A,
            desired_values: vec!["198.51.100.51".to_string()],
            ttl: 300,
            proxied: false,
            expected_version: created.new_version.clone(),
        })
        .await?;
    assert_eq!(updated.status, DnsSyncState::Synced);
    assert_eq!(updated.provider_record_id.as_deref(), Some(rec_id.as_str()));

    let read_after_upd = provider
        .query_records("example.test", "dp-node.example.test", &[DnsRecordType::A])
        .await?;
    assert_eq!(read_after_upd.len(), 1);
    assert_eq!(read_after_upd[0].value, "198.51.100.51");
    assert_eq!(read_after_upd[0].ttl, 300);

    let wd = provider
        .withdraw_record_members(&DnsWithdrawRequest {
            zone: "example.test".to_string(),
            fqdn: "dp-node.example.test".to_string(),
            record_type: DnsRecordType::A,
            remove_values: vec!["198.51.100.51".to_string()],
            expected_version: updated.new_version,
        })
        .await?;
    assert_eq!(wd.status, DnsSyncState::Withdrawn);

    let read_after_wd = provider
        .query_records("example.test", "dp-node.example.test", &[DnsRecordType::A])
        .await?;
    assert!(read_after_wd.is_empty());

    // Verify error classification helper on conflict-like error
    let conflict_err = cp_core::CoreError::new(ErrorCode::ResourceConflict, "line conflict");
    assert_eq!(
        classify_dns_error(&conflict_err),
        DnsErrorClass::NonRetryableConflict
    );

    srv.abort();
    Ok(())
}
