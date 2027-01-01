//! `cp-http`: HTTP API `/api/v1` common middleware, SSE stream, and pre-mounted route modules.
//!
//! Strictly depends ONLY on `cp-core`, `cp-db`, `cp-providers`, `cp-domain`, and `cp-jobs`.

pub mod common;
pub mod routes;
