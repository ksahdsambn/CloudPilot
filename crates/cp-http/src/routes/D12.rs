//! Task D12: AWS Route 53 DNS adapter HTTP route module.
//!
//! Per `design/http/openapi.yaml`, all `/api/v1/dns/*` endpoints (providers, zones, grants,
//! bindings, diff, sync, and conflict resolution) are unified under the `D10` DNS core router.
//! No separate Route 53-specific HTTP endpoints are defined in OpenAPI, so `router()` returns
//! a clean empty [`Router<AppState>`] mounted at `/api/v1`.

use crate::common::AppState;
use axum::Router;

pub fn router() -> Router<AppState> {
    Router::new()
}
