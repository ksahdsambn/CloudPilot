//! `cp-domain`: Pure domain logic and service coordinators.
//!
//! Strictly depends ONLY on `cp-core`, `cp-db`, and `cp-providers`.

pub mod access;
pub mod audit;
pub mod authz;
pub mod compute;
pub mod identity;
pub mod metering;
pub mod orchestration;
pub mod overview;
pub mod policies;
pub mod quotas;
pub mod schedule;
