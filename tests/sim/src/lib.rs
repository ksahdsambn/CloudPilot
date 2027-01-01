//! Task B08: Deterministic simulation clock, AWS/DNS/Notification test doubles,
//! fault injection, call sequence recorder, and HTTP/SMTP contract mock servers.

pub mod aws;
pub mod clock;
pub mod dns_mocks;
pub mod faults;
pub mod http_mock;
pub mod messaging_mocks;

pub use aws::{
    BudgetsSimulatorMode, CostSimulatorMode, CreditsSimulatorMode, MetricSeriesMode,
    PaginatedResponse, SimAssumedSessionRecord, SimAwsSuite, SimRoleConfig, SimSnapshot,
    SimStaticIp, WindowsAccessMode,
};
pub use clock::{DstAmbiguousPreference, SimClock};
pub use dns_mocks::{
    AlidnsRecord, CloudflareDnsRecord, CloudflareZone, DnsWebhookMutateRequest,
    DnsWebhookMutateResponse, DnsWebhookQueryRequest, DnsWebhookQueryResponse, DnsWebhookRecord,
    DnspodRecord, MockAlidnsServer, MockCloudflareServer, MockDnsWebhookServer, MockDnspodServer,
};
pub use faults::{
    FaultTarget, OutageWindow, RecordedCall, RecordedCallOutcome, RecordedCloudCall, ScriptedFault,
    SimFault,
};
pub use http_mock::{
    sign_hmac_sha256, verify_hmac_sha256, CapturedHttpRequest, HttpFault, MockHttpRecorder,
};
pub use messaging_mocks::{
    CapturedEmail, MockBarkServer, MockDiscordServer, MockNotificationWebhookServer,
    MockSmtpServer, MockTelegramServer, NotificationWebhookAckResponse, NotificationWebhookPayload,
    SmtpFault,
};

// Re-export client/timezone crates used with the simulator in integration test crates.
pub use chrono_tz;
pub use lettre;
pub use reqwest;

use async_trait::async_trait;
use chrono::Duration;
use cp_core::*;
use std::collections::{BTreeMap, VecDeque};
use std::sync::{Arc, Mutex};

/// Lightweight legacy deterministic AWS/DNS/Notification simulator retained for backwards compatibility.
/// Prefer [`SimAwsSuite`] and the dedicated HTTP/SMTP mock servers for full contract simulation.
#[derive(Clone)]
pub struct SimHarness {
    pub clock: SimClock,
    pub calls: Arc<Mutex<Vec<RecordedCall>>>,
    pub faults: Arc<Mutex<BTreeMap<String, VecDeque<SimFault>>>>,
}

impl SimHarness {
    #[must_use]
    pub fn new(initial_time: chrono::DateTime<chrono::Utc>) -> Self {
        Self {
            clock: SimClock::new(initial_time),
            calls: Arc::new(Mutex::new(Vec::new())),
            faults: Arc::new(Mutex::new(BTreeMap::new())),
        }
    }

    pub fn inject_fault(&self, operation: &str, fault: SimFault) {
        let mut map = self.faults.lock().expect("faults mutex poisoned");
        map.entry(operation.to_string())
            .or_default()
            .push_back(fault);
    }

    pub fn record(&self, service: &str, operation: &str, target: &str) -> CoreResult<()> {
        {
            let mut calls = self.calls.lock().expect("calls mutex poisoned");
            calls.push(RecordedCall {
                service: service.to_string(),
                operation: operation.to_string(),
                target: target.to_string(),
                timestamp: self.clock.now_utc(),
            });
        }
        let next_fault = {
            let mut map = self.faults.lock().expect("faults mutex poisoned");
            map.get_mut(operation).and_then(VecDeque::pop_front)
        };
        match next_fault {
            Some(fault) => Err(fault.to_core_error(operation)),
            None => Ok(()),
        }
    }

    #[must_use]
    pub fn recorded_calls(&self) -> Vec<RecordedCall> {
        self.calls.lock().expect("calls mutex poisoned").clone()
    }
}

#[async_trait]
impl StsClient for SimHarness {
    async fn get_caller_identity(&self, ctx: &CloudCallContext) -> CoreResult<CallerIdentityInfo> {
        self.record("sts", "GetCallerIdentity", &ctx.aws_account_id.0)?;
        Ok(CallerIdentityInfo {
            aws_account_id: ctx.aws_account_id.clone(),
            arn: format!("arn:aws:iam::{}:user/sim-caller", ctx.aws_account_id),
            user_id: "AIDASIMCALLER".to_string(),
        })
    }

    async fn assume_role(
        &self,
        _ctx: &CloudCallContext,
        role_arn: &str,
        _external_id: Option<&str>,
        session_name: &str,
        duration_seconds: i32,
        _inline_policy: Option<&str>,
    ) -> CoreResult<AssumedRoleSession> {
        self.record("sts", "AssumeRole", role_arn)?;
        Ok(AssumedRoleSession {
            access_key_id: "ASIASIMULATEDKEY".to_string(),
            secret_access_key: zeroize::Zeroizing::new("sim-secret".to_string()),
            session_token: zeroize::Zeroizing::new("sim-token".to_string()),
            expiration: self.clock.now_utc() + Duration::seconds(i64::from(duration_seconds)),
            assumed_role_arn: format!("{role_arn}/{session_name}"),
        })
    }
}

#[async_trait]
impl DnsProvider for SimHarness {
    fn kind(&self) -> DnsProviderKind {
        DnsProviderKind::CustomWebhook
    }

    async fn list_zones(&self) -> CoreResult<Vec<DnsZoneInfo>> {
        self.record("dns", "ListZones", "*")?;
        Ok(vec![DnsZoneInfo {
            zone_id: "sim-zone-1".to_string(),
            zone_name: "example.test".to_string(),
        }])
    }

    async fn query_records(
        &self,
        _zone: &str,
        fqdn: &str,
        _record_types: &[DnsRecordType],
    ) -> CoreResult<Vec<DnsRemoteRecord>> {
        self.record("dns", "QueryRecords", fqdn)?;
        Ok(Vec::new())
    }

    async fn upsert_record_members(&self, req: &DnsUpsertRequest) -> CoreResult<DnsSyncResult> {
        self.record("dns", "UpsertRecordMembers", &req.fqdn)?;
        Ok(DnsSyncResult {
            record_type: req.record_type,
            status: DnsSyncState::Synced,
            provider_record_id: Some("sim-rec-1".to_string()),
            new_version: Some("v1".to_string()),
            message: None,
        })
    }

    async fn withdraw_record_members(&self, req: &DnsWithdrawRequest) -> CoreResult<DnsSyncResult> {
        self.record("dns", "WithdrawRecordMembers", &req.fqdn)?;
        Ok(DnsSyncResult {
            record_type: req.record_type,
            status: DnsSyncState::Withdrawn,
            provider_record_id: None,
            new_version: Some("v2".to_string()),
            message: None,
        })
    }

    async fn health_check(&self) -> CoreResult<()> {
        self.record("dns", "HealthCheck", "*")
    }
}

#[async_trait]
impl NotificationChannel for SimHarness {
    fn kind(&self) -> NotificationChannelKind {
        NotificationChannelKind::CustomWebhook
    }

    async fn send(&self, message: &NotificationMessage) -> CoreResult<NotificationReceipt> {
        self.record("messaging", "Send", &message.dedup_key)?;
        Ok(NotificationReceipt {
            accepted: true,
            receipt_id: format!("sim-rcpt-{}", message.event_id),
            received_at: self.clock.now_utc(),
            message: Some("accepted".to_string()),
        })
    }

    async fn test_connection(&self) -> CoreResult<NotificationReceipt> {
        self.record("messaging", "TestConnection", "*")?;
        Ok(NotificationReceipt {
            accepted: true,
            receipt_id: "sim-test-ok".to_string(),
            received_at: self.clock.now_utc(),
            message: Some("ok".to_string()),
        })
    }
}

pub fn _sim_tokio_marker() -> tokio::sync::Notify {
    tokio::sync::Notify::new()
}
#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone;

    #[tokio::test]
    async fn sim_harness_legacy_traits_and_hmac_helpers() {
        let h = SimHarness::new(chrono::Utc.with_ymd_and_hms(2026, 6, 1, 0, 0, 0).unwrap());
        let ctx = CloudCallContext {
            account_id: AccountId::new_v4(),
            aws_account_id: AwsAccountId("111122223333".to_string()),
            region: "us-east-1".to_string(),
            credential_id: CredentialId::new_v4(),
            credential_version: 1,
            request_id: RequestId::new(),
        };
        let id = h.get_caller_identity(&ctx).await.unwrap();
        assert_eq!(id.aws_account_id.0, "111122223333");
        assert_eq!(h.list_zones().await.unwrap().len(), 1);
        assert!(h.test_connection().await.unwrap().accepted);
        assert_eq!(h.recorded_calls().len(), 3);

        let body = b"hello-cloudpilot";
        let sig = sign_hmac_sha256("sec", body);
        assert!(verify_hmac_sha256("sec", None, body, &sig));
        assert!(!verify_hmac_sha256("wrong", None, body, &sig));
    }
}
