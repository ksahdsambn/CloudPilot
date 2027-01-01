//! Task B10 (`QA-01`): Acceptance verification runner and strict release gate validator.

pub mod artifacts;
pub mod commands;
pub mod live_driver;
pub mod live_manifest;
pub mod model;
pub mod redact;
pub mod release;
pub mod requirements;

pub use commands::{execute_cli, Cli, VerifyCommand};
pub use model::*;
pub use release::{validate_release, ReleaseValidationOptions, ReleaseValidationReport};
