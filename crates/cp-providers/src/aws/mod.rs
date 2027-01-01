//! AWS Lightsail, STS, and Service Quotas adapters (\C04\, \C05\, \D01..D05\, \D32\).

pub mod credentials;
pub mod inventory;
pub mod lightsail;

pub use lightsail::{AwsLightsailClient, AwsSdkCredentialSource, ResolvedAwsSdkCredentials};
