//! Pluggable DNS providers (`D10`..`D15`).

pub mod alidns;
pub mod cloudflare;
pub mod core;
pub mod dnspod;
pub mod route53;
pub mod webhook;
