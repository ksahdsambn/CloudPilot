//! `cp-core`: Frozen CloudPilot domain contracts, identifiers, state machines, errors, traits, and vectors.
//!
//! Strictly ZERO internal workspace dependencies.

pub mod auth;
pub mod domain;
pub mod error;
pub mod id;
pub mod money;
pub mod states;
pub mod traits;
pub mod vectors;

pub use auth::{
    AuthIdentityType, AuthPrincipal, PermissionCapability, PermissionCheckStatus,
    ReauthConfirmation, Role, UserStatus,
};
pub use domain::*;
pub use error::{CoreError, CoreResult, ErrorCode, ErrorDetail, ErrorResponse};
pub use id::*;
pub use money::{CostAvailabilityStatus, CostDataStatus, Currency, FixedPointMoney, Money};
pub use states::*;
pub use traits::*;
