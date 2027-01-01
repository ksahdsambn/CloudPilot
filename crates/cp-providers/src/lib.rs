//! `cp-providers`: Secrets cipher, SSRF egress validator, AWS SDK adapters, DNS adapters, Notification adapters, and Cost/Billing adapters.
//!
//! Strictly depends ONLY on `cp-core` internally.
//! Contains NO Cloudflare Workers/Wasm/D1/Wrangler crates and NO unused compute SDKs.

pub mod aws;
pub mod cost;
pub mod dns;
pub mod egress;
pub mod messaging;
pub mod secrets;
