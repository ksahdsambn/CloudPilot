//! `cp-jobs`: Persistent PostgreSQL job queue, unified command bus, and operational backup/restore/metrics.
//!
//! Strictly depends ONLY on `cp-core`, `cp-db`, `cp-providers`, and `cp-domain`.

pub mod commands;
pub mod jobs;
pub mod operations;
