//! Deterministic HTTP contract mock servers for DNS adapters:
//! - Cloudflare API v4 (`MockCloudflareServer`)
//! - Alibaba Cloud DNS (`MockAlidnsServer`)
//! - Tencent Cloud DNSPod (`MockDnspodServer`)
//! - Custom DNS Webhook (`MockDnsWebhookServer`, matching `openapi.yaml` v1.0 schema)

use crate::http_mock::{
    maybe_apply_http_fault, CapturedHttpRequest, HttpFault, MockHttpRecorder, RunningHttpMock,
};
use axum::body::Bytes;
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, Method, StatusCode, Uri};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

// ============================================================================
// 1. Cloudflare API v4 Mock Server
// ============================================================================

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CloudflareZone {
    pub id: String,
    pub name: String,
    pub status: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CloudflareDnsRecord {
    pub id: String,
    pub zone_id: String,
    pub zone_name: String,
    pub name: String,
    #[serde(rename = "type")]
    pub record_type: String,
    pub content: String,
    pub ttl: i32,
    pub proxied: bool,
}

#[derive(Default, Debug)]
struct CloudflareState {
    expected_bearer_token: Option<String>,
    zones: BTreeMap<String, CloudflareZone>,
    records: BTreeMap<String, CloudflareDnsRecord>,
    next_id: u64,
}

pub struct MockCloudflareServer {
    server: RunningHttpMock,
    state: Arc<Mutex<CloudflareState>>,
}

impl MockCloudflareServer {
    pub async fn start() -> Self {
        let state = Arc::new(Mutex::new(CloudflareState {
            expected_bearer_token: None,
            zones: BTreeMap::from([(
                "cf-zone-1".to_string(),
                CloudflareZone {
                    id: "cf-zone-1".to_string(),
                    name: "example.test".to_string(),
                    status: "active".to_string(),
                },
            )]),
            records: BTreeMap::new(),
            next_id: 0,
        }));
        let recorder = MockHttpRecorder::new();

        #[derive(Clone)]
        struct Ctx {
            state: Arc<Mutex<CloudflareState>>,
            recorder: MockHttpRecorder,
        }

        let ctx = Ctx {
            state: Arc::clone(&state),
            recorder: recorder.clone(),
        };

        async fn handle_zones(
            State(ctx): State<Ctx>,
            method: Method,
            uri: Uri,
            headers: HeaderMap,
            body: Bytes,
        ) -> Response {
            if let Some((status, resp)) = maybe_apply_http_fault(&ctx.recorder, uri.path()).await {
                ctx.recorder
                    .record_request(&method, &uri, &headers, &body, status);
                return resp;
            }
            if !cf_auth_ok(&ctx.state, &headers) {
                let status = StatusCode::UNAUTHORIZED;
                ctx.recorder
                    .record_request(&method, &uri, &headers, &body, status);
                return (
                    status,
                    Json(serde_json::json!({"success": false, "errors": [{"code": 10000, "message": "Authentication error"}]})),
                )
                    .into_response();
            }
            let st = ctx.state.lock().expect("cf state poisoned");
            let zones: Vec<CloudflareZone> = st.zones.values().cloned().collect();
            let count = zones.len();
            let resp = (
                StatusCode::OK,
                Json(serde_json::json!({
                    "success": true,
                    "errors": [],
                    "messages": [],
                    "result": zones,
                    "result_info": {"page": 1, "per_page": 50, "total_pages": 1, "count": count, "total_count": count}
                })),
            )
                .into_response();
            ctx.recorder
                .record_request(&method, &uri, &headers, &body, StatusCode::OK);
            resp
        }

        async fn handle_zone_records(
            State(ctx): State<Ctx>,
            Path(zone_id): Path<String>,
            Query(params): Query<BTreeMap<String, String>>,
            method: Method,
            uri: Uri,
            headers: HeaderMap,
            body: Bytes,
        ) -> Response {
            if let Some((status, resp)) = maybe_apply_http_fault(&ctx.recorder, uri.path()).await {
                ctx.recorder
                    .record_request(&method, &uri, &headers, &body, status);
                return resp;
            }
            if !cf_auth_ok(&ctx.state, &headers) {
                ctx.recorder.record_request(
                    &method,
                    &uri,
                    &headers,
                    &body,
                    StatusCode::UNAUTHORIZED,
                );
                return (
                    StatusCode::UNAUTHORIZED,
                    Json(serde_json::json!({"success": false, "errors": [{"code": 10000, "message": "Authentication error"}]})),
                )
                    .into_response();
            }

            let mut st = ctx.state.lock().expect("cf state poisoned");
            let Some(zone) = st.zones.get(&zone_id).cloned() else {
                ctx.recorder
                    .record_request(&method, &uri, &headers, &body, StatusCode::NOT_FOUND);
                return (
                    StatusCode::NOT_FOUND,
                    Json(serde_json::json!({"success": false, "errors": [{"code": 7003, "message": "Could not route to zone"}]})),
                )
                    .into_response();
            };

            if method == Method::GET {
                let name_filter = params.get("name").cloned();
                let type_filter = params.get("type").cloned();
                let result: Vec<CloudflareDnsRecord> = st
                    .records
                    .values()
                    .filter(|r| r.zone_id == zone_id)
                    .filter(|r| name_filter.as_deref().is_none_or(|n| r.name == n))
                    .filter(|r| type_filter.as_deref().is_none_or(|t| r.record_type == t))
                    .cloned()
                    .collect();
                let count = result.len();
                ctx.recorder
                    .record_request(&method, &uri, &headers, &body, StatusCode::OK);
                return (
                    StatusCode::OK,
                    Json(serde_json::json!({
                        "success": true,
                        "errors": [],
                        "messages": [],
                        "result": result,
                        "result_info": {"page": 1, "per_page": 100, "total_pages": 1, "count": count, "total_count": count}
                    })),
                )
                    .into_response();
            }

            if method == Method::POST {
                let Ok(req_val) = serde_json::from_slice::<serde_json::Value>(&body) else {
                    ctx.recorder.record_request(
                        &method,
                        &uri,
                        &headers,
                        &body,
                        StatusCode::BAD_REQUEST,
                    );
                    return (
                        StatusCode::BAD_REQUEST,
                        Json(serde_json::json!({"success": false})),
                    )
                        .into_response();
                };
                let rtype = req_val["type"].as_str().unwrap_or("A").to_string();
                let name = req_val["name"].as_str().unwrap_or("").to_string();
                let content = req_val["content"].as_str().unwrap_or("").to_string();
                let ttl = req_val["ttl"].as_i64().unwrap_or(1) as i32;
                let proxied = req_val["proxied"].as_bool().unwrap_or(false);

                let has_cname_conflict = st.records.values().any(|r| {
                    r.zone_id == zone_id
                        && r.name == name
                        && ((r.record_type == "CNAME" && rtype != "CNAME")
                            || (rtype == "CNAME" && r.record_type != "CNAME"))
                });
                if has_cname_conflict {
                    ctx.recorder.record_request(
                        &method,
                        &uri,
                        &headers,
                        &body,
                        StatusCode::BAD_REQUEST,
                    );
                    return (
                        StatusCode::BAD_REQUEST,
                        Json(serde_json::json!({
                            "success": false,
                            "errors": [{"code": 81053, "message": "An A, AAAA, or CNAME record with that host already exists."}]
                        })),
                    )
                        .into_response();
                }

                st.next_id += 1;
                let id = format!("cf-rec-{}", st.next_id);
                let rec = CloudflareDnsRecord {
                    id: id.clone(),
                    zone_id: zone.id,
                    zone_name: zone.name,
                    name,
                    record_type: rtype,
                    content,
                    ttl,
                    proxied,
                };
                st.records.insert(id, rec.clone());
                ctx.recorder
                    .record_request(&method, &uri, &headers, &body, StatusCode::OK);
                return (
                    StatusCode::OK,
                    Json(serde_json::json!({"success": true, "errors": [], "messages": [], "result": rec})),
                )
                    .into_response();
            }

            ctx.recorder.record_request(
                &method,
                &uri,
                &headers,
                &body,
                StatusCode::METHOD_NOT_ALLOWED,
            );
            StatusCode::METHOD_NOT_ALLOWED.into_response()
        }

        async fn handle_record_item(
            State(ctx): State<Ctx>,
            Path((zone_id, record_id)): Path<(String, String)>,
            method: Method,
            uri: Uri,
            headers: HeaderMap,
            body: Bytes,
        ) -> Response {
            if let Some((status, resp)) = maybe_apply_http_fault(&ctx.recorder, uri.path()).await {
                ctx.recorder
                    .record_request(&method, &uri, &headers, &body, status);
                return resp;
            }
            if !cf_auth_ok(&ctx.state, &headers) {
                ctx.recorder.record_request(
                    &method,
                    &uri,
                    &headers,
                    &body,
                    StatusCode::UNAUTHORIZED,
                );
                return StatusCode::UNAUTHORIZED.into_response();
            }

            let mut st = ctx.state.lock().expect("cf state poisoned");
            if method == Method::DELETE {
                if let Some(rec) = st.records.get(&record_id) {
                    if rec.zone_id == zone_id {
                        st.records.remove(&record_id);
                        ctx.recorder
                            .record_request(&method, &uri, &headers, &body, StatusCode::OK);
                        return (
                            StatusCode::OK,
                            Json(serde_json::json!({"success": true, "result": {"id": record_id}})),
                        )
                            .into_response();
                    }
                }
                ctx.recorder
                    .record_request(&method, &uri, &headers, &body, StatusCode::NOT_FOUND);
                return (
                    StatusCode::NOT_FOUND,
                    Json(serde_json::json!({"success": false, "errors": [{"code": 81044, "message": "Record does not exist"}]})),
                )
                    .into_response();
            }

            if method == Method::PUT || method == Method::PATCH {
                let Ok(req_val) = serde_json::from_slice::<serde_json::Value>(&body) else {
                    ctx.recorder.record_request(
                        &method,
                        &uri,
                        &headers,
                        &body,
                        StatusCode::BAD_REQUEST,
                    );
                    return StatusCode::BAD_REQUEST.into_response();
                };
                if let Some(rec) = st.records.get_mut(&record_id) {
                    if rec.zone_id == zone_id {
                        if let Some(c) = req_val["content"].as_str() {
                            rec.content = c.to_string();
                        }
                        if let Some(ttl) = req_val["ttl"].as_i64() {
                            rec.ttl = ttl as i32;
                        }
                        if let Some(proxied) = req_val["proxied"].as_bool() {
                            rec.proxied = proxied;
                        }
                        if let Some(name) = req_val["name"].as_str() {
                            rec.name = name.to_string();
                        }
                        if let Some(t) = req_val["type"].as_str() {
                            rec.record_type = t.to_string();
                        }
                        let cloned = rec.clone();
                        ctx.recorder
                            .record_request(&method, &uri, &headers, &body, StatusCode::OK);
                        return (
                            StatusCode::OK,
                            Json(serde_json::json!({"success": true, "errors": [], "result": cloned})),
                        )
                            .into_response();
                    }
                }
                ctx.recorder
                    .record_request(&method, &uri, &headers, &body, StatusCode::NOT_FOUND);
                return StatusCode::NOT_FOUND.into_response();
            }

            ctx.recorder.record_request(
                &method,
                &uri,
                &headers,
                &body,
                StatusCode::METHOD_NOT_ALLOWED,
            );
            StatusCode::METHOD_NOT_ALLOWED.into_response()
        }

        fn cf_auth_ok(state: &Arc<Mutex<CloudflareState>>, headers: &HeaderMap) -> bool {
            let st = state.lock().expect("cf state poisoned");
            match &st.expected_bearer_token {
                None => true,
                Some(tok) => headers
                    .get("authorization")
                    .and_then(|v| v.to_str().ok())
                    .is_some_and(|v| v == format!("Bearer {tok}")),
            }
        }

        let router = Router::new()
            .route("/client/v4/zones", get(handle_zones))
            .route(
                "/client/v4/zones/{zone_id}/dns_records",
                get(handle_zone_records).post(handle_zone_records),
            )
            .route(
                "/client/v4/zones/{zone_id}/dns_records/{record_id}",
                put_patch_delete(handle_record_item),
            )
            .with_state(ctx);

        let server = RunningHttpMock::spawn(router, recorder).await;
        Self { server, state }
    }

    #[must_use]
    pub fn base_url(&self) -> &str {
        &self.server.base_url
    }

    pub fn set_expected_token(&self, token: Option<String>) {
        self.state
            .lock()
            .expect("cf state poisoned")
            .expected_bearer_token = token;
    }

    pub fn seed_zone(&self, zone: CloudflareZone) {
        self.state
            .lock()
            .expect("cf state poisoned")
            .zones
            .insert(zone.id.clone(), zone);
    }

    pub fn seed_record(&self, record: CloudflareDnsRecord) {
        self.state
            .lock()
            .expect("cf state poisoned")
            .records
            .insert(record.id.clone(), record);
    }

    #[must_use]
    pub fn records_snapshot(&self) -> Vec<CloudflareDnsRecord> {
        self.state
            .lock()
            .expect("cf state poisoned")
            .records
            .values()
            .cloned()
            .collect()
    }

    pub fn inject_fault(&self, fault: HttpFault) {
        self.server.recorder.inject_fault(fault);
    }

    #[must_use]
    pub fn recorded_requests(&self) -> Vec<CapturedHttpRequest> {
        self.server.recorder.recorded_requests()
    }
}

fn put_patch_delete<H, T, S>(handler: H) -> axum::routing::MethodRouter<S>
where
    H: axum::handler::Handler<T, S> + Clone + Send + Sync + 'static,
    T: 'static,
    S: Clone + Send + Sync + 'static,
{
    axum::routing::put(handler.clone())
        .patch(handler.clone())
        .delete(handler)
}

// ============================================================================
// 2. Alibaba Cloud DNS (AliDNS) Mock Server
// ============================================================================

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AlidnsRecord {
    #[serde(rename = "RecordId")]
    pub record_id: String,
    #[serde(rename = "DomainName")]
    pub domain_name: String,
    #[serde(rename = "RR")]
    pub rr: String,
    #[serde(rename = "Type")]
    pub record_type: String,
    #[serde(rename = "Value")]
    pub value: String,
    #[serde(rename = "TTL")]
    pub ttl: i32,
    #[serde(rename = "Line")]
    pub line: String,
    #[serde(rename = "Status")]
    pub status: String,
}

#[derive(Default, Debug)]
struct AlidnsState {
    domains: Vec<String>,
    records: BTreeMap<String, AlidnsRecord>,
    next_id: u64,
}

pub struct MockAlidnsServer {
    server: RunningHttpMock,
    state: Arc<Mutex<AlidnsState>>,
}

impl MockAlidnsServer {
    pub async fn start() -> Self {
        let state = Arc::new(Mutex::new(AlidnsState {
            domains: vec!["example.test".to_string()],
            records: BTreeMap::new(),
            next_id: 100,
        }));
        let recorder = MockHttpRecorder::new();

        #[derive(Clone)]
        struct Ctx {
            state: Arc<Mutex<AlidnsState>>,
            recorder: MockHttpRecorder,
        }

        let ctx = Ctx {
            state: Arc::clone(&state),
            recorder: recorder.clone(),
        };

        async fn handle_rpc(
            State(ctx): State<Ctx>,
            Query(query_params): Query<BTreeMap<String, String>>,
            method: Method,
            uri: Uri,
            headers: HeaderMap,
            body: Bytes,
        ) -> Response {
            if let Some((status, resp)) = maybe_apply_http_fault(&ctx.recorder, uri.path()).await {
                ctx.recorder
                    .record_request(&method, &uri, &headers, &body, status);
                return resp;
            }

            let mut params = query_params;
            if let Ok(json_body) = serde_json::from_slice::<serde_json::Value>(&body) {
                if let Some(obj) = json_body.as_object() {
                    for (k, v) in obj {
                        if let Some(s) = v.as_str() {
                            params.entry(k.clone()).or_insert_with(|| s.to_string());
                        } else if v.is_number() || v.is_boolean() {
                            params.entry(k.clone()).or_insert_with(|| v.to_string());
                        }
                    }
                }
            } else if let Ok(text) = std::str::from_utf8(&body) {
                for pair in text.split('&') {
                    if let Some((k, v)) = pair.split_once('=') {
                        params.entry(k.to_string()).or_insert_with(|| v.to_string());
                    }
                }
            }

            let action = params.get("Action").cloned().or_else(|| {
                headers
                    .get("x-acs-action")
                    .and_then(|v| v.to_str().ok())
                    .map(ToString::to_string)
            });

            let req_id = format!("ali-req-{}", uuid::Uuid::new_v4());
            let mut st = ctx.state.lock().expect("alidns state poisoned");

            match action.as_deref() {
                Some("DescribeDomains") => {
                    let domains: Vec<serde_json::Value> = st
                        .domains
                        .iter()
                        .map(|d| serde_json::json!({"DomainName": d, "DomainId": format!("dom-{d}")}))
                        .collect();
                    ctx.recorder
                        .record_request(&method, &uri, &headers, &body, StatusCode::OK);
                    (
                        StatusCode::OK,
                        Json(serde_json::json!({
                            "RequestId": req_id,
                            "TotalCount": domains.len(),
                            "Domains": {"Domain": domains}
                        })),
                    )
                        .into_response()
                }
                Some("DescribeDomainRecords") => {
                    let domain = params.get("DomainName").cloned();
                    let rr_kw = params.get("RRKeyWord").cloned();
                    let type_kw = params.get("TypeKeyWord").cloned();
                    let list: Vec<AlidnsRecord> = st
                        .records
                        .values()
                        .filter(|r| domain.as_deref().is_none_or(|d| r.domain_name == d))
                        .filter(|r| rr_kw.as_deref().is_none_or(|rr| r.rr == rr))
                        .filter(|r| type_kw.as_deref().is_none_or(|t| r.record_type == t))
                        .cloned()
                        .collect();
                    ctx.recorder
                        .record_request(&method, &uri, &headers, &body, StatusCode::OK);
                    (
                        StatusCode::OK,
                        Json(serde_json::json!({
                            "RequestId": req_id,
                            "TotalCount": list.len(),
                            "DomainRecords": {"Record": list}
                        })),
                    )
                        .into_response()
                }
                Some("AddDomainRecord") => {
                    let domain = params
                        .get("DomainName")
                        .cloned()
                        .unwrap_or_else(|| "example.test".to_string());
                    let rr = params.get("RR").cloned().unwrap_or_else(|| "@".to_string());
                    let rtype = params
                        .get("Type")
                        .cloned()
                        .unwrap_or_else(|| "A".to_string());
                    let value = params.get("Value").cloned().unwrap_or_default();
                    let ttl = params
                        .get("TTL")
                        .and_then(|v| v.parse::<i32>().ok())
                        .unwrap_or(600);
                    let line = params
                        .get("Line")
                        .cloned()
                        .unwrap_or_else(|| "default".to_string());

                    let dup = st.records.values().any(|r| {
                        r.domain_name == domain
                            && r.rr == rr
                            && r.record_type == rtype
                            && r.value == value
                    });
                    if dup {
                        ctx.recorder.record_request(
                            &method,
                            &uri,
                            &headers,
                            &body,
                            StatusCode::BAD_REQUEST,
                        );
                        return (
                            StatusCode::BAD_REQUEST,
                            Json(serde_json::json!({
                                "RequestId": req_id,
                                "Code": "DomainRecordDuplicate",
                                "Message": "The DNS record already exists."
                            })),
                        )
                            .into_response();
                    }

                    st.next_id += 1;
                    let rec_id = st.next_id.to_string();
                    let rec = AlidnsRecord {
                        record_id: rec_id.clone(),
                        domain_name: domain,
                        rr,
                        record_type: rtype,
                        value,
                        ttl,
                        line,
                        status: "ENABLE".to_string(),
                    };
                    st.records.insert(rec_id.clone(), rec);
                    ctx.recorder
                        .record_request(&method, &uri, &headers, &body, StatusCode::OK);
                    (
                        StatusCode::OK,
                        Json(serde_json::json!({
                            "RequestId": req_id,
                            "RecordId": rec_id
                        })),
                    )
                        .into_response()
                }
                Some("UpdateDomainRecord") => {
                    let rec_id = params.get("RecordId").cloned().unwrap_or_default();
                    if let Some(rec) = st.records.get_mut(&rec_id) {
                        if let Some(rr) = params.get("RR") {
                            rec.rr = rr.clone();
                        }
                        if let Some(t) = params.get("Type") {
                            rec.record_type = t.clone();
                        }
                        if let Some(v) = params.get("Value") {
                            rec.value = v.clone();
                        }
                        if let Some(ttl) = params.get("TTL").and_then(|v| v.parse::<i32>().ok()) {
                            rec.ttl = ttl;
                        }
                        ctx.recorder
                            .record_request(&method, &uri, &headers, &body, StatusCode::OK);
                        (
                            StatusCode::OK,
                            Json(serde_json::json!({
                                "RequestId": req_id,
                                "RecordId": rec_id
                            })),
                        )
                            .into_response()
                    } else {
                        ctx.recorder.record_request(
                            &method,
                            &uri,
                            &headers,
                            &body,
                            StatusCode::NOT_FOUND,
                        );
                        (
                            StatusCode::NOT_FOUND,
                            Json(serde_json::json!({
                                "RequestId": req_id,
                                "Code": "DomainRecordNotBelongToUser",
                                "Message": "The specified domain record does not exist."
                            })),
                        )
                            .into_response()
                    }
                }
                Some("DeleteDomainRecord") => {
                    let rec_id = params.get("RecordId").cloned().unwrap_or_default();
                    if st.records.remove(&rec_id).is_some() {
                        ctx.recorder
                            .record_request(&method, &uri, &headers, &body, StatusCode::OK);
                        (
                            StatusCode::OK,
                            Json(serde_json::json!({
                                "RequestId": req_id,
                                "RecordId": rec_id
                            })),
                        )
                            .into_response()
                    } else {
                        ctx.recorder.record_request(
                            &method,
                            &uri,
                            &headers,
                            &body,
                            StatusCode::NOT_FOUND,
                        );
                        (
                            StatusCode::NOT_FOUND,
                            Json(serde_json::json!({
                                "RequestId": req_id,
                                "Code": "DomainRecordNotBelongToUser",
                                "Message": "Record not found"
                            })),
                        )
                            .into_response()
                    }
                }
                _ => {
                    ctx.recorder.record_request(
                        &method,
                        &uri,
                        &headers,
                        &body,
                        StatusCode::BAD_REQUEST,
                    );
                    (
                        StatusCode::BAD_REQUEST,
                        Json(serde_json::json!({
                            "RequestId": req_id,
                            "Code": "InvalidAction",
                            "Message": "Unsupported AliDNS Action"
                        })),
                    )
                        .into_response()
                }
            }
        }

        let router = Router::new()
            .route("/", get(handle_rpc).post(handle_rpc))
            .with_state(ctx);
        let server = RunningHttpMock::spawn(router, recorder).await;
        Self { server, state }
    }

    #[must_use]
    pub fn base_url(&self) -> &str {
        &self.server.base_url
    }

    pub fn seed_domain(&self, domain: impl Into<String>) {
        self.state
            .lock()
            .expect("alidns state poisoned")
            .domains
            .push(domain.into());
    }

    #[must_use]
    pub fn records_snapshot(&self) -> Vec<AlidnsRecord> {
        self.state
            .lock()
            .expect("alidns state poisoned")
            .records
            .values()
            .cloned()
            .collect()
    }

    pub fn inject_fault(&self, fault: HttpFault) {
        self.server.recorder.inject_fault(fault);
    }

    #[must_use]
    pub fn recorded_requests(&self) -> Vec<CapturedHttpRequest> {
        self.server.recorder.recorded_requests()
    }
}
// ============================================================================
// 3. Tencent Cloud DNSPod Mock Server
// ============================================================================

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DnspodRecord {
    #[serde(rename = "RecordId")]
    pub record_id: u64,
    #[serde(rename = "Domain")]
    pub domain: String,
    #[serde(rename = "Name")]
    pub name: String,
    #[serde(rename = "Type")]
    pub record_type: String,
    #[serde(rename = "Value")]
    pub value: String,
    #[serde(rename = "TTL")]
    pub ttl: i32,
    #[serde(rename = "Line")]
    pub line: String,
    #[serde(rename = "Status")]
    pub status: String,
}

#[derive(Default, Debug)]
struct DnspodState {
    domains: Vec<String>,
    records: BTreeMap<u64, DnspodRecord>,
    next_id: u64,
}

pub struct MockDnspodServer {
    server: RunningHttpMock,
    state: Arc<Mutex<DnspodState>>,
}

impl MockDnspodServer {
    pub async fn start() -> Self {
        let state = Arc::new(Mutex::new(DnspodState {
            domains: vec!["example.test".to_string()],
            records: BTreeMap::new(),
            next_id: 1000,
        }));
        let recorder = MockHttpRecorder::new();

        #[derive(Clone)]
        struct Ctx {
            state: Arc<Mutex<DnspodState>>,
            recorder: MockHttpRecorder,
        }

        let ctx = Ctx {
            state: Arc::clone(&state),
            recorder: recorder.clone(),
        };

        async fn handle_dnspod(
            State(ctx): State<Ctx>,
            method: Method,
            uri: Uri,
            headers: HeaderMap,
            body: Bytes,
        ) -> Response {
            if let Some((status, resp)) = maybe_apply_http_fault(&ctx.recorder, uri.path()).await {
                ctx.recorder
                    .record_request(&method, &uri, &headers, &body, status);
                return resp;
            }

            let payload: serde_json::Value = serde_json::from_slice(&body).unwrap_or_else(|_| {
                let mut map = serde_json::Map::new();
                if let Ok(text) = std::str::from_utf8(&body) {
                    for pair in text.split('&') {
                        if let Some((k, v)) = pair.split_once('=') {
                            map.insert(k.to_string(), serde_json::Value::String(v.to_string()));
                        }
                    }
                }
                serde_json::Value::Object(map)
            });

            let action = headers
                .get("x-tc-action")
                .and_then(|v| v.to_str().ok())
                .map(ToString::to_string)
                .or_else(|| {
                    payload
                        .get("Action")
                        .and_then(|v| v.as_str())
                        .map(ToString::to_string)
                })
                .unwrap_or_else(|| uri.path().trim_start_matches('/').to_string());

            let req_id = format!("tc-req-{}", uuid::Uuid::new_v4());
            let mut st = ctx.state.lock().expect("dnspod state poisoned");

            match action.as_str() {
                "DescribeDomainList" | "Domain.List" => {
                    let list: Vec<serde_json::Value> = st
                        .domains
                        .iter()
                        .enumerate()
                        .map(|(i, d)| serde_json::json!({"DomainId": i + 1, "Name": d, "Status": "ENABLE"}))
                        .collect();
                    ctx.recorder
                        .record_request(&method, &uri, &headers, &body, StatusCode::OK);
                    (
                        StatusCode::OK,
                        Json(serde_json::json!({
                            "Response": {
                                "RequestId": req_id,
                                "DomainList": list
                            }
                        })),
                    )
                        .into_response()
                }
                "DescribeRecordList" | "Record.List" => {
                    let domain = payload
                        .get("Domain")
                        .or_else(|| payload.get("domain"))
                        .and_then(|v| v.as_str());
                    let sub = payload
                        .get("Subdomain")
                        .or_else(|| payload.get("sub_domain"))
                        .and_then(|v| v.as_str());
                    let rtype = payload
                        .get("RecordType")
                        .or_else(|| payload.get("record_type"))
                        .and_then(|v| v.as_str());
                    let list: Vec<DnspodRecord> = st
                        .records
                        .values()
                        .filter(|r| domain.is_none_or(|d| r.domain == d))
                        .filter(|r| sub.is_none_or(|s| r.name == s))
                        .filter(|r| rtype.is_none_or(|t| r.record_type == t))
                        .cloned()
                        .collect();
                    ctx.recorder
                        .record_request(&method, &uri, &headers, &body, StatusCode::OK);
                    (
                        StatusCode::OK,
                        Json(serde_json::json!({
                            "Response": {
                                "RequestId": req_id,
                                "RecordList": list
                            }
                        })),
                    )
                        .into_response()
                }
                "CreateRecord" | "Record.Create" => {
                    let domain = payload
                        .get("Domain")
                        .or_else(|| payload.get("domain"))
                        .and_then(|v| v.as_str())
                        .unwrap_or("example.test")
                        .to_string();
                    let sub = payload
                        .get("SubDomain")
                        .or_else(|| payload.get("sub_domain"))
                        .and_then(|v| v.as_str())
                        .unwrap_or("@")
                        .to_string();
                    let rtype = payload
                        .get("RecordType")
                        .or_else(|| payload.get("record_type"))
                        .and_then(|v| v.as_str())
                        .unwrap_or("A")
                        .to_string();
                    let value = payload
                        .get("Value")
                        .or_else(|| payload.get("value"))
                        .and_then(|v| v.as_str())
                        .unwrap_or("")
                        .to_string();
                    let ttl = payload
                        .get("TTL")
                        .or_else(|| payload.get("ttl"))
                        .and_then(|v| v.as_i64())
                        .unwrap_or(600) as i32;
                    let line = payload
                        .get("RecordLine")
                        .or_else(|| payload.get("record_line"))
                        .and_then(|v| v.as_str())
                        .unwrap_or("默认")
                        .to_string();

                    st.next_id += 1;
                    let id = st.next_id;
                    let rec = DnspodRecord {
                        record_id: id,
                        domain,
                        name: sub,
                        record_type: rtype,
                        value,
                        ttl,
                        line,
                        status: "ENABLE".to_string(),
                    };
                    st.records.insert(id, rec);
                    ctx.recorder
                        .record_request(&method, &uri, &headers, &body, StatusCode::OK);
                    (
                        StatusCode::OK,
                        Json(serde_json::json!({
                            "Response": {
                                "RequestId": req_id,
                                "RecordId": id
                            }
                        })),
                    )
                        .into_response()
                }
                "ModifyRecord" | "Record.Modify" => {
                    let id = payload
                        .get("RecordId")
                        .or_else(|| payload.get("record_id"))
                        .and_then(|v| {
                            v.as_u64()
                                .or_else(|| v.as_str().and_then(|s| s.parse().ok()))
                        })
                        .unwrap_or(0);
                    if let Some(rec) = st.records.get_mut(&id) {
                        if let Some(v) = payload
                            .get("Value")
                            .or_else(|| payload.get("value"))
                            .and_then(|v| v.as_str())
                        {
                            rec.value = v.to_string();
                        }
                        if let Some(t) = payload
                            .get("RecordType")
                            .or_else(|| payload.get("record_type"))
                            .and_then(|v| v.as_str())
                        {
                            rec.record_type = t.to_string();
                        }
                        if let Some(sub) = payload
                            .get("SubDomain")
                            .or_else(|| payload.get("sub_domain"))
                            .and_then(|v| v.as_str())
                        {
                            rec.name = sub.to_string();
                        }
                        if let Some(ttl) = payload
                            .get("TTL")
                            .or_else(|| payload.get("ttl"))
                            .and_then(|v| v.as_i64())
                        {
                            rec.ttl = ttl as i32;
                        }
                        ctx.recorder
                            .record_request(&method, &uri, &headers, &body, StatusCode::OK);
                        (
                            StatusCode::OK,
                            Json(serde_json::json!({
                                "Response": {
                                    "RequestId": req_id,
                                    "RecordId": id
                                }
                            })),
                        )
                            .into_response()
                    } else {
                        ctx.recorder
                            .record_request(&method, &uri, &headers, &body, StatusCode::OK);
                        (
                            StatusCode::OK,
                            Json(serde_json::json!({
                                "Response": {
                                    "RequestId": req_id,
                                    "Error": {"Code": "InvalidParameter.RecordIdInvalid", "Message": "Record not found"}
                                }
                            })),
                        )
                            .into_response()
                    }
                }
                "DeleteRecord" | "Record.Remove" => {
                    let id = payload
                        .get("RecordId")
                        .or_else(|| payload.get("record_id"))
                        .and_then(|v| {
                            v.as_u64()
                                .or_else(|| v.as_str().and_then(|s| s.parse().ok()))
                        })
                        .unwrap_or(0);
                    if st.records.remove(&id).is_some() {
                        ctx.recorder
                            .record_request(&method, &uri, &headers, &body, StatusCode::OK);
                        (
                            StatusCode::OK,
                            Json(serde_json::json!({"Response": {"RequestId": req_id}})),
                        )
                            .into_response()
                    } else {
                        ctx.recorder
                            .record_request(&method, &uri, &headers, &body, StatusCode::OK);
                        (
                            StatusCode::OK,
                            Json(serde_json::json!({
                                "Response": {
                                    "RequestId": req_id,
                                    "Error": {"Code": "InvalidParameter.RecordIdInvalid", "Message": "Record not found"}
                                }
                            })),
                        )
                            .into_response()
                    }
                }
                _ => {
                    ctx.recorder.record_request(
                        &method,
                        &uri,
                        &headers,
                        &body,
                        StatusCode::BAD_REQUEST,
                    );
                    (
                        StatusCode::BAD_REQUEST,
                        Json(serde_json::json!({
                            "Response": {
                                "RequestId": req_id,
                                "Error": {"Code": "UnsupportedOperation", "Message": format!("Unsupported DNSPod action {action}")}
                            }
                        })),
                    )
                        .into_response()
                }
            }
        }

        let router = Router::new()
            .route("/", post(handle_dnspod))
            .route("/Domain.List", post(handle_dnspod))
            .route("/Record.List", post(handle_dnspod))
            .route("/Record.Create", post(handle_dnspod))
            .route("/Record.Modify", post(handle_dnspod))
            .route("/Record.Remove", post(handle_dnspod))
            .with_state(ctx);
        let server = RunningHttpMock::spawn(router, recorder).await;
        Self { server, state }
    }

    #[must_use]
    pub fn base_url(&self) -> &str {
        &self.server.base_url
    }

    pub fn seed_domain(&self, domain: impl Into<String>) {
        self.state
            .lock()
            .expect("dnspod state poisoned")
            .domains
            .push(domain.into());
    }

    #[must_use]
    pub fn records_snapshot(&self) -> Vec<DnspodRecord> {
        self.state
            .lock()
            .expect("dnspod state poisoned")
            .records
            .values()
            .cloned()
            .collect()
    }

    pub fn inject_fault(&self, fault: HttpFault) {
        self.server.recorder.inject_fault(fault);
    }

    #[must_use]
    pub fn recorded_requests(&self) -> Vec<CapturedHttpRequest> {
        self.server.recorder.recorded_requests()
    }
}

// ============================================================================
// 4. Custom DNS Webhook Mock Server (`openapi.yaml` v1.0 contract)
// ============================================================================

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DnsWebhookRecord {
    pub record_id: String,
    pub fqdn: String,
    pub record_type: String,
    pub value: String,
    pub ttl: i32,
    pub version: String,
    pub managed_tag: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DnsWebhookQueryRequest {
    pub schema_version: String,
    pub request_id: String,
    pub timestamp: String,
    pub zone: String,
    pub fqdn: String,
    pub record_types: Vec<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DnsWebhookQueryResponse {
    pub schema_version: String,
    pub request_id: String,
    pub records: Vec<DnsWebhookRecord>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DnsWebhookMutateRequest {
    pub schema_version: String,
    pub request_id: String,
    pub idempotency_key: String,
    pub timestamp: String,
    pub action: String,
    pub zone: String,
    pub fqdn: String,
    pub record_type: String,
    pub ttl: Option<i32>,
    pub desired_values: Vec<String>,
    pub expected_version: Option<String>,
    pub expected_old_values: Option<Vec<String>>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DnsWebhookMutateResponse {
    pub schema_version: String,
    pub request_id: String,
    pub status: String,
    pub new_version: Option<String>,
    pub records: Vec<DnsWebhookRecord>,
    pub conflict_reason: Option<String>,
}

#[derive(Default, Debug)]
struct DnsWebhookState {
    require_hmac: bool,
    records: Vec<DnsWebhookRecord>,
    versions: BTreeMap<(String, String), u64>,
    idempotency_cache: BTreeMap<String, (String, DnsWebhookMutateResponse)>,
    next_record_num: u64,
}

pub struct MockDnsWebhookServer {
    server: RunningHttpMock,
    state: Arc<Mutex<DnsWebhookState>>,
}

impl MockDnsWebhookServer {
    pub async fn start(hmac_secret: Option<String>) -> Self {
        let require_hmac = hmac_secret.is_some();
        let recorder = match hmac_secret {
            Some(s) => MockHttpRecorder::with_hmac_secret(s),
            None => MockHttpRecorder::new(),
        };
        let state = Arc::new(Mutex::new(DnsWebhookState {
            require_hmac,
            ..DnsWebhookState::default()
        }));

        #[derive(Clone)]
        struct Ctx {
            state: Arc<Mutex<DnsWebhookState>>,
            recorder: MockHttpRecorder,
        }

        let ctx = Ctx {
            state: Arc::clone(&state),
            recorder: recorder.clone(),
        };

        async fn handle_health(
            State(ctx): State<Ctx>,
            method: Method,
            uri: Uri,
            headers: HeaderMap,
            body: Bytes,
        ) -> Response {
            if let Some((status, resp)) = maybe_apply_http_fault(&ctx.recorder, uri.path()).await {
                ctx.recorder
                    .record_request(&method, &uri, &headers, &body, status);
                return resp;
            }
            ctx.recorder
                .record_request(&method, &uri, &headers, &body, StatusCode::OK);
            (
                StatusCode::OK,
                Json(serde_json::json!({"ok": true, "schema_version": "1.0"})),
            )
                .into_response()
        }

        async fn handle_query(
            State(ctx): State<Ctx>,
            method: Method,
            uri: Uri,
            headers: HeaderMap,
            body: Bytes,
        ) -> Response {
            if let Some((status, resp)) = maybe_apply_http_fault(&ctx.recorder, uri.path()).await {
                ctx.recorder
                    .record_request(&method, &uri, &headers, &body, status);
                return resp;
            }
            let Ok(req) = serde_json::from_slice::<DnsWebhookQueryRequest>(&body) else {
                ctx.recorder.record_request(
                    &method,
                    &uri,
                    &headers,
                    &body,
                    StatusCode::UNPROCESSABLE_ENTITY,
                );
                return StatusCode::UNPROCESSABLE_ENTITY.into_response();
            };
            if req.schema_version != "1.0" {
                ctx.recorder.record_request(
                    &method,
                    &uri,
                    &headers,
                    &body,
                    StatusCode::UNPROCESSABLE_ENTITY,
                );
                return StatusCode::UNPROCESSABLE_ENTITY.into_response();
            }
            if ctx.state.lock().expect("dnswh state").require_hmac
                && !ctx.recorder.verify_hmac(&headers, &body)
            {
                ctx.recorder.record_request(
                    &method,
                    &uri,
                    &headers,
                    &body,
                    StatusCode::UNAUTHORIZED,
                );
                return StatusCode::UNAUTHORIZED.into_response();
            }
            ctx.recorder
                .record_request(&method, &uri, &headers, &body, StatusCode::OK);
            let st = ctx.state.lock().expect("dnswh state");
            let matching: Vec<DnsWebhookRecord> = st
                .records
                .iter()
                .filter(|r| r.fqdn == req.fqdn && req.record_types.contains(&r.record_type))
                .cloned()
                .collect();
            (
                StatusCode::OK,
                Json(DnsWebhookQueryResponse {
                    schema_version: "1.0".to_string(),
                    request_id: req.request_id,
                    records: matching,
                }),
            )
                .into_response()
        }

        async fn handle_mutate(
            State(ctx): State<Ctx>,
            method: Method,
            uri: Uri,
            headers: HeaderMap,
            body: Bytes,
        ) -> Response {
            if let Some((status, resp)) = maybe_apply_http_fault(&ctx.recorder, uri.path()).await {
                ctx.recorder
                    .record_request(&method, &uri, &headers, &body, status);
                return resp;
            }
            let Ok(req) = serde_json::from_slice::<DnsWebhookMutateRequest>(&body) else {
                ctx.recorder.record_request(
                    &method,
                    &uri,
                    &headers,
                    &body,
                    StatusCode::UNPROCESSABLE_ENTITY,
                );
                return StatusCode::UNPROCESSABLE_ENTITY.into_response();
            };
            if req.schema_version != "1.0" {
                ctx.recorder.record_request(
                    &method,
                    &uri,
                    &headers,
                    &body,
                    StatusCode::UNPROCESSABLE_ENTITY,
                );
                return StatusCode::UNPROCESSABLE_ENTITY.into_response();
            }

            if ctx.state.lock().expect("dnswh state").require_hmac
                && !ctx.recorder.verify_hmac(&headers, &body)
            {
                ctx.recorder.record_request(
                    &method,
                    &uri,
                    &headers,
                    &body,
                    StatusCode::UNAUTHORIZED,
                );
                return (
                    StatusCode::UNAUTHORIZED,
                    Json(serde_json::json!({"error": "invalid_hmac_signature"})),
                )
                    .into_response();
            }

            let mut st = ctx.state.lock().expect("dnswh state");
            let idem_key = headers
                .get("idempotency-key")
                .and_then(|v| v.to_str().ok())
                .map(ToString::to_string)
                .unwrap_or_else(|| req.idempotency_key.clone());

            let params_fingerprint = format!(
                "{}:{}:{}:{:?}",
                req.action, req.fqdn, req.record_type, req.desired_values
            );
            if let Some((prev_fp, cached_resp)) = st.idempotency_cache.get(&idem_key).cloned() {
                if prev_fp != params_fingerprint {
                    ctx.recorder.record_request(
                        &method,
                        &uri,
                        &headers,
                        &body,
                        StatusCode::CONFLICT,
                    );
                    return (
                        StatusCode::CONFLICT,
                        Json(DnsWebhookMutateResponse {
                            schema_version: "1.0".to_string(),
                            request_id: req.request_id,
                            status: "conflict".to_string(),
                            new_version: None,
                            records: Vec::new(),
                            conflict_reason: Some("idempotency_key_conflict".to_string()),
                        }),
                    )
                        .into_response();
                }
                let mut replayed = cached_resp;
                replayed.status = "noop".to_string();
                ctx.recorder
                    .record_request(&method, &uri, &headers, &body, StatusCode::OK);
                return (StatusCode::OK, Json(replayed)).into_response();
            }

            let ver_key = (req.fqdn.clone(), req.record_type.clone());
            let current_ver_num = st.versions.get(&ver_key).copied().unwrap_or(0);
            let current_ver = if current_ver_num == 0 {
                None
            } else {
                Some(format!("v{current_ver_num}"))
            };

            if let Some(ref exp_ver) = req.expected_version {
                if current_ver.as_deref() != Some(exp_ver.as_str()) {
                    let resp = DnsWebhookMutateResponse {
                        schema_version: "1.0".to_string(),
                        request_id: req.request_id,
                        status: "conflict".to_string(),
                        new_version: current_ver,
                        records: st
                            .records
                            .iter()
                            .filter(|r| r.fqdn == req.fqdn && r.record_type == req.record_type)
                            .cloned()
                            .collect(),
                        conflict_reason: Some("expected_version_mismatch".to_string()),
                    };
                    ctx.recorder.record_request(
                        &method,
                        &uri,
                        &headers,
                        &body,
                        StatusCode::CONFLICT,
                    );
                    return (StatusCode::CONFLICT, Json(resp)).into_response();
                }
            }

            let new_ver_num = current_ver_num + 1;
            let new_ver = format!("v{new_ver_num}");
            st.versions.insert(ver_key, new_ver_num);
            st.records
                .retain(|r| !(r.fqdn == req.fqdn && r.record_type == req.record_type));

            if req.action == "upsert" {
                let ttl = req.ttl.unwrap_or(60);
                for val in &req.desired_values {
                    st.next_record_num += 1;
                    let rec_id = format!("wh-rec-{}", st.next_record_num);
                    st.records.push(DnsWebhookRecord {
                        record_id: rec_id,
                        fqdn: req.fqdn.clone(),
                        record_type: req.record_type.clone(),
                        value: val.clone(),
                        ttl,
                        version: new_ver.clone(),
                        managed_tag: Some("cloudpilot".to_string()),
                    });
                }
            }

            let updated_records: Vec<DnsWebhookRecord> = st
                .records
                .iter()
                .filter(|r| r.fqdn == req.fqdn && r.record_type == req.record_type)
                .cloned()
                .collect();
            let resp = DnsWebhookMutateResponse {
                schema_version: "1.0".to_string(),
                request_id: req.request_id,
                status: "applied".to_string(),
                new_version: Some(new_ver),
                records: updated_records,
                conflict_reason: None,
            };
            st.idempotency_cache
                .insert(idem_key, (params_fingerprint, resp.clone()));
            ctx.recorder
                .record_request(&method, &uri, &headers, &body, StatusCode::OK);
            (StatusCode::OK, Json(resp)).into_response()
        }

        let router = Router::new()
            .route("/health", get(handle_health))
            .route("/query", post(handle_query))
            .route("/dns/query", post(handle_query))
            .route("/mutate", post(handle_mutate))
            .route("/dns/mutate", post(handle_mutate))
            .with_state(ctx);

        let server = RunningHttpMock::spawn(router, recorder).await;
        Self { server, state }
    }

    #[must_use]
    pub fn base_url(&self) -> &str {
        &self.server.base_url
    }

    pub fn seed_record(&self, record: DnsWebhookRecord) {
        let mut st = self.state.lock().expect("dnswh state");
        let ver_num = record
            .version
            .strip_prefix('v')
            .and_then(|s| s.parse::<u64>().ok())
            .unwrap_or(1);
        st.versions
            .insert((record.fqdn.clone(), record.record_type.clone()), ver_num);
        st.records.push(record);
    }

    #[must_use]
    pub fn records_snapshot(&self) -> Vec<DnsWebhookRecord> {
        self.state.lock().expect("dnswh state").records.clone()
    }

    pub fn inject_fault(&self, fault: HttpFault) {
        self.server.recorder.inject_fault(fault);
    }

    #[must_use]
    pub fn recorded_requests(&self) -> Vec<CapturedHttpRequest> {
        self.server.recorder.recorded_requests()
    }
}
