//! Task C05: Multi-region Lightsail inventory discovery, paginated sync,
//! Service Quotas (`L-4259AF9B`, `L-BBF0F260`), and safe missing-resource reconciliation.

use async_trait::async_trait;
use aws_sdk_lightsail::error::ProvideErrorMetadata as LightsailProvideErrorMetadata;
use aws_sdk_lightsail::operation::RequestId as LightsailRequestId;
use aws_sdk_servicequotas::error::ProvideErrorMetadata as SqProvideErrorMetadata;
use aws_sdk_servicequotas::operation::RequestId as SqRequestId;
use chrono::{DateTime, Duration as ChronoDuration, Utc};
use cp_core::{
    CloudCallContext, CoreError, CoreResult, ErrorCode, InstancePlatform, InstancePowerState,
    IpAddressType, LightsailBlueprintInfo, LightsailBundleInfo, LightsailClient,
    LightsailInstanceInfo, LightsailRegionInfo, ServiceQuotaItem, ServiceQuotasClient,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;
use std::sync::Arc;
use tokio::sync::Semaphore;
use tokio::task::JoinSet;

use super::credentials::{read_only_retry_config, READ_ONLY_TIMEOUT};

/// AWS Service Quotas service code for Amazon Lightsail.
pub const LIGHTSAIL_SERVICE_CODE: &str = "lightsail";

/// Official Lightsail adjustable quota code: Running Instances vCPUs per Region (default 20).
pub const QUOTA_CODE_RUNNING_VCPUS: &str = "L-4259AF9B";

/// Official Lightsail adjustable quota code: Static IPs per Region (default 5).
pub const QUOTA_CODE_STATIC_IPS: &str = "L-BBF0F260";

/// Additional Lightsail quota code used in simulator defaults: Running Instances per Region.
pub const QUOTA_CODE_RUNNING_INSTANCES: &str = "L-D8F9C32A";

/// Default incremental reconciliation interval in seconds (30 minutes per `AWS-02`).
pub const DEFAULT_SYNC_INTERVAL_SECONDS: i32 = 1800;

/// Default periodic full verification interval in seconds (6 hours).
pub const DEFAULT_FULL_VERIFY_INTERVAL_SECONDS: i64 = 21600;

/// Default bounded concurrency for multi-region Lightsail sweep (`AWS-02`).
pub const DEFAULT_REGION_CONCURRENCY: usize = 4;

/// Discovered Lightsail Static IP record (`lightsail:GetStaticIps`).
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct DiscoveredStaticIp {
    pub name: String,
    pub arn: String,
    pub region: String,
    pub ip_address: IpAddr,
    pub attached_to: Option<String>,
    pub is_attached: bool,
    pub tags: BTreeMap<String, String>,
}

/// Discovered Lightsail block storage disk (`lightsail:GetDisks`).
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct DiscoveredDisk {
    pub name: String,
    pub arn: String,
    pub region: String,
    pub size_gb: i32,
    pub iops: Option<i32>,
    pub state: String,
    pub attached_to: Option<String>,
    pub is_attached: bool,
    pub is_system_disk: bool,
    pub is_auto_snapshot: bool,
    pub tags: BTreeMap<String, String>,
}

/// Discovered Lightsail instance snapshot (`lightsail:GetInstanceSnapshots`).
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct DiscoveredSnapshot {
    pub name: String,
    pub arn: String,
    pub region: String,
    pub from_instance_name: Option<String>,
    pub from_instance_arn: Option<String>,
    pub size_gb: Option<i32>,
    pub state: String,
    pub is_from_auto_snapshot: bool,
    pub created_at: DateTime<Utc>,
    pub tags: BTreeMap<String, String>,
}

/// Discovered Lightsail SSH key pair (`lightsail:GetKeyPairs`).
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct DiscoveredKeyPair {
    pub name: String,
    pub arn: String,
    pub region: String,
    pub fingerprint: String,
    pub tags: BTreeMap<String, String>,
}

/// Normalized per-region Service Quota snapshot (`cloud_service_quotas`).
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct RegionQuotaSnapshot {
    pub quota_code: String,
    pub quota_name: String,
    pub limit_value: Option<f64>,
    pub used_value: Option<f64>,
    pub is_unknown: bool,
    pub fetched_at: DateTime<Utc>,
}

/// Region sync status matching `cloud_region_sync_states.sync_status` constraint.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RegionSyncStatusKind {
    Idle,
    Syncing,
    Succeeded,
    Partial,
    Failed,
}

impl RegionSyncStatusKind {
    #[must_use]
    pub const fn as_db_str(self) -> &'static str {
        match self {
            Self::Idle => "idle",
            Self::Syncing => "syncing",
            Self::Succeeded => "succeeded",
            Self::Partial => "partial",
            Self::Failed => "failed",
        }
    }
}

/// Classified error information for a region sweep.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct RegionInventoryError {
    pub region: String,
    pub error_code: String,
    pub message: String,
    pub retryable: bool,
    pub is_access_denied: bool,
    pub is_throttled: bool,
    pub aws_request_id: Option<String>,
}

impl RegionInventoryError {
    #[must_use]
    pub fn from_core_error(region: impl Into<String>, err: &CoreError) -> Self {
        let is_access_denied = matches!(
            err.code,
            ErrorCode::ProviderAccessDenied | ErrorCode::Forbidden
        );
        let is_throttled = matches!(
            err.code,
            ErrorCode::ProviderThrottled | ErrorCode::RateLimited
        );
        let retryable = !is_access_denied && err.retryable;
        let error_code = match err.code {
            ErrorCode::ProviderAccessDenied => "AccessDenied",
            ErrorCode::ProviderThrottled => "ThrottlingException",
            ErrorCode::ProviderTimeout => "Timeout",
            ErrorCode::NotFound => "NotFoundException",
            _ => "InventorySyncError",
        };
        Self {
            region: region.into(),
            error_code: error_code.to_string(),
            message: err.message.clone(),
            retryable,
            is_access_denied,
            is_throttled,
            aws_request_id: err.aws_request_id.clone(),
        }
    }
}

/// Trigger classification for account/region discovery syncs.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SyncTriggerKind {
    ScanOnAdd,
    ManualRefresh,
    ScheduledIncremental,
    ScheduledFullVerify,
    RegionRetry,
}

/// Full outcome of sweeping a single Lightsail region.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RegionInventoryOutcome {
    pub region: String,
    pub availability_zones: Vec<String>,
    pub status: RegionSyncStatusKind,
    pub bundles: Vec<LightsailBundleInfo>,
    pub bundles_complete: bool,
    pub blueprints: Vec<LightsailBlueprintInfo>,
    pub blueprints_complete: bool,
    pub instances: Vec<LightsailInstanceInfo>,
    /// True ONLY when every page of `GetInstances` completed without error or throttle.
    /// When `false`, existing DB instances MUST NEVER be marked missing or archived.
    pub instances_complete: bool,
    pub static_ips: Vec<DiscoveredStaticIp>,
    pub static_ips_complete: bool,
    pub disks: Vec<DiscoveredDisk>,
    pub disks_complete: bool,
    pub snapshots: Vec<DiscoveredSnapshot>,
    pub snapshots_complete: bool,
    pub key_pairs: Vec<DiscoveredKeyPair>,
    pub key_pairs_complete: bool,
    pub service_quotas: Vec<RegionQuotaSnapshot>,
    pub error: Option<RegionInventoryError>,
    pub partial_errors: Vec<RegionInventoryError>,
    pub attempt_at: DateTime<Utc>,
    pub succeeded_at: Option<DateTime<Utc>>,
}

/// Full outcome of sweeping an AWS account across discovered or targeted regions.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AccountDiscoveryOutcome {
    pub regions: Vec<LightsailRegionInfo>,
    pub region_outcomes: Vec<RegionInventoryOutcome>,
    pub trigger: SyncTriggerKind,
    pub full_reconcile: bool,
    pub started_at: DateTime<Utc>,
    pub finished_at: DateTime<Utc>,
}

/// Configuration for [`InventorySyncEngine`].
#[derive(Clone, Debug)]
pub struct InventorySyncConfig {
    pub max_concurrent_regions: usize,
    pub sync_catalog: bool,
    pub full_reconcile: bool,
    pub target_regions: Option<Vec<String>>,
    pub trigger: SyncTriggerKind,
}

impl Default for InventorySyncConfig {
    fn default() -> Self {
        Self {
            max_concurrent_regions: DEFAULT_REGION_CONCURRENCY,
            sync_catalog: true,
            full_reconcile: false,
            target_regions: None,
            trigger: SyncTriggerKind::ManualRefresh,
        }
    }
}

/// Complete read-only inventory provider contract covering Lightsail + Service Quotas.
#[async_trait]
pub trait LightsailInventoryProvider: Send + Sync {
    async fn discover_regions(
        &self,
        ctx: &CloudCallContext,
    ) -> CoreResult<Vec<LightsailRegionInfo>>;
    async fn get_instances_all_pages(
        &self,
        ctx: &CloudCallContext,
    ) -> CoreResult<Vec<LightsailInstanceInfo>>;
    async fn get_instance_single(
        &self,
        ctx: &CloudCallContext,
        name: &str,
    ) -> CoreResult<Option<LightsailInstanceInfo>>;
    async fn get_static_ips_all_pages(
        &self,
        ctx: &CloudCallContext,
    ) -> CoreResult<Vec<DiscoveredStaticIp>>;
    async fn get_disks_all_pages(&self, ctx: &CloudCallContext) -> CoreResult<Vec<DiscoveredDisk>>;
    async fn get_instance_snapshots_all_pages(
        &self,
        ctx: &CloudCallContext,
    ) -> CoreResult<Vec<DiscoveredSnapshot>>;
    async fn get_key_pairs_all_pages(
        &self,
        ctx: &CloudCallContext,
    ) -> CoreResult<Vec<DiscoveredKeyPair>>;
    async fn get_bundles_all_pages(
        &self,
        ctx: &CloudCallContext,
    ) -> CoreResult<Vec<LightsailBundleInfo>>;
    async fn get_blueprints_all_pages(
        &self,
        ctx: &CloudCallContext,
    ) -> CoreResult<Vec<LightsailBlueprintInfo>>;
    async fn get_lightsail_quotas(
        &self,
        ctx: &CloudCallContext,
    ) -> CoreResult<Vec<ServiceQuotaItem>>;
}

/// Optional companion-resource extension trait for simulator/test adapters wrapping `LightsailClient`.
#[async_trait]
pub trait CompanionInventorySource: Send + Sync {
    async fn get_static_ips(&self, ctx: &CloudCallContext) -> CoreResult<Vec<DiscoveredStaticIp>>;
    async fn get_disks(&self, ctx: &CloudCallContext) -> CoreResult<Vec<DiscoveredDisk>>;
    async fn get_instance_snapshots(
        &self,
        ctx: &CloudCallContext,
    ) -> CoreResult<Vec<DiscoveredSnapshot>>;
    async fn get_key_pairs(&self, ctx: &CloudCallContext) -> CoreResult<Vec<DiscoveredKeyPair>>;
}

/// Empty companion source used when only `cp_core::traits::LightsailClient` is supplied.
#[derive(Clone, Default, Debug)]
pub struct EmptyCompanionSource;

#[async_trait]
impl CompanionInventorySource for EmptyCompanionSource {
    async fn get_static_ips(&self, _ctx: &CloudCallContext) -> CoreResult<Vec<DiscoveredStaticIp>> {
        Ok(Vec::new())
    }

    async fn get_disks(&self, _ctx: &CloudCallContext) -> CoreResult<Vec<DiscoveredDisk>> {
        Ok(Vec::new())
    }

    async fn get_instance_snapshots(
        &self,
        _ctx: &CloudCallContext,
    ) -> CoreResult<Vec<DiscoveredSnapshot>> {
        Ok(Vec::new())
    }

    async fn get_key_pairs(&self, _ctx: &CloudCallContext) -> CoreResult<Vec<DiscoveredKeyPair>> {
        Ok(Vec::new())
    }
}

/// Adapter bridging `cp_core::traits::{LightsailClient, ServiceQuotasClient}` (e.g. `SimAwsSuite`)
/// into [`LightsailInventoryProvider`].
pub struct CoreTraitInventoryProvider<L, Q, C = EmptyCompanionSource> {
    lightsail: Arc<L>,
    quotas: Arc<Q>,
    companions: Arc<C>,
}

impl<L, Q> CoreTraitInventoryProvider<L, Q, EmptyCompanionSource>
where
    L: LightsailClient + 'static,
    Q: ServiceQuotasClient + 'static,
{
    #[must_use]
    pub fn new(lightsail: Arc<L>, quotas: Arc<Q>) -> Self {
        Self {
            lightsail,
            quotas,
            companions: Arc::new(EmptyCompanionSource),
        }
    }
}

impl<L, Q, C> CoreTraitInventoryProvider<L, Q, C>
where
    L: LightsailClient + 'static,
    Q: ServiceQuotasClient + 'static,
    C: CompanionInventorySource + 'static,
{
    #[must_use]
    pub fn with_companions(lightsail: Arc<L>, quotas: Arc<Q>, companions: Arc<C>) -> Self {
        Self {
            lightsail,
            quotas,
            companions,
        }
    }
}

#[async_trait]
impl<L, Q, C> LightsailInventoryProvider for CoreTraitInventoryProvider<L, Q, C>
where
    L: LightsailClient + 'static,
    Q: ServiceQuotasClient + 'static,
    C: CompanionInventorySource + 'static,
{
    async fn discover_regions(
        &self,
        ctx: &CloudCallContext,
    ) -> CoreResult<Vec<LightsailRegionInfo>> {
        self.lightsail.get_regions(ctx).await
    }

    async fn get_instances_all_pages(
        &self,
        ctx: &CloudCallContext,
    ) -> CoreResult<Vec<LightsailInstanceInfo>> {
        self.lightsail.get_instances(ctx).await
    }

    async fn get_instance_single(
        &self,
        ctx: &CloudCallContext,
        name: &str,
    ) -> CoreResult<Option<LightsailInstanceInfo>> {
        self.lightsail.get_instance(ctx, name).await
    }

    async fn get_static_ips_all_pages(
        &self,
        ctx: &CloudCallContext,
    ) -> CoreResult<Vec<DiscoveredStaticIp>> {
        self.companions.get_static_ips(ctx).await
    }

    async fn get_disks_all_pages(&self, ctx: &CloudCallContext) -> CoreResult<Vec<DiscoveredDisk>> {
        self.companions.get_disks(ctx).await
    }

    async fn get_instance_snapshots_all_pages(
        &self,
        ctx: &CloudCallContext,
    ) -> CoreResult<Vec<DiscoveredSnapshot>> {
        self.companions.get_instance_snapshots(ctx).await
    }

    async fn get_key_pairs_all_pages(
        &self,
        ctx: &CloudCallContext,
    ) -> CoreResult<Vec<DiscoveredKeyPair>> {
        self.companions.get_key_pairs(ctx).await
    }

    async fn get_bundles_all_pages(
        &self,
        ctx: &CloudCallContext,
    ) -> CoreResult<Vec<LightsailBundleInfo>> {
        self.lightsail.get_bundles(ctx).await
    }

    async fn get_blueprints_all_pages(
        &self,
        ctx: &CloudCallContext,
    ) -> CoreResult<Vec<LightsailBlueprintInfo>> {
        self.lightsail.get_blueprints(ctx).await
    }

    async fn get_lightsail_quotas(
        &self,
        ctx: &CloudCallContext,
    ) -> CoreResult<Vec<ServiceQuotaItem>> {
        let mut items = self
            .quotas
            .list_service_quotas(ctx, LIGHTSAIL_SERVICE_CODE)
            .await?;
        for required_code in [QUOTA_CODE_RUNNING_VCPUS, QUOTA_CODE_STATIC_IPS] {
            if !items.iter().any(|q| q.quota_code == required_code) {
                if let Ok(item) = self
                    .quotas
                    .get_service_quota(ctx, LIGHTSAIL_SERVICE_CODE, required_code)
                    .await
                {
                    items.push(item);
                }
            }
        }
        Ok(items)
    }
}

/// Real AWS SDK client factory for `aws-sdk-lightsail` and `aws-sdk-servicequotas`.
pub struct AwsSdkInventoryProvider {
    base_config: aws_config::SdkConfig,
}

impl AwsSdkInventoryProvider {
    #[must_use]
    pub fn from_sdk_config(base_config: aws_config::SdkConfig) -> Self {
        Self { base_config }
    }

    fn lightsail_client(&self, region: &str) -> aws_sdk_lightsail::Client {
        let cfg = aws_sdk_lightsail::config::Builder::from(&self.base_config)
            .region(aws_config::Region::new(region.to_string()))
            .retry_config(read_only_retry_config())
            .timeout_config(
                aws_smithy_types::timeout::TimeoutConfig::builder()
                    .operation_timeout(READ_ONLY_TIMEOUT)
                    .build(),
            )
            .build();
        aws_sdk_lightsail::Client::from_conf(cfg)
    }

    fn quotas_client(&self, region: &str) -> aws_sdk_servicequotas::Client {
        let cfg = aws_sdk_servicequotas::config::Builder::from(&self.base_config)
            .region(aws_config::Region::new(region.to_string()))
            .retry_config(read_only_retry_config())
            .timeout_config(
                aws_smithy_types::timeout::TimeoutConfig::builder()
                    .operation_timeout(READ_ONLY_TIMEOUT)
                    .build(),
            )
            .build();
        aws_sdk_servicequotas::Client::from_conf(cfg)
    }
}

#[async_trait]
impl LightsailInventoryProvider for AwsSdkInventoryProvider {
    async fn discover_regions(
        &self,
        ctx: &CloudCallContext,
    ) -> CoreResult<Vec<LightsailRegionInfo>> {
        let client = self.lightsail_client(&ctx.region);
        let resp = client
            .get_regions()
            .include_availability_zones(true)
            .send()
            .await
            .map_err(|e| map_lightsail_sdk_error("GetRegions", &e))?;

        let mut regions = Vec::new();
        for r in resp.regions() {
            let name = r.name().map(|n| n.as_str().to_string()).unwrap_or_default();
            if name.is_empty() {
                continue;
            }
            let display_name = r.display_name().unwrap_or(&name).to_string();
            let availability_zones = r
                .availability_zones()
                .iter()
                .filter_map(|az| az.zone_name().map(ToString::to_string))
                .collect();
            regions.push(LightsailRegionInfo {
                name,
                display_name,
                availability_zones,
            });
        }
        Ok(regions)
    }

    async fn get_instances_all_pages(
        &self,
        ctx: &CloudCallContext,
    ) -> CoreResult<Vec<LightsailInstanceInfo>> {
        let client = self.lightsail_client(&ctx.region);
        let mut results = Vec::new();
        let mut page_token: Option<String> = None;
        loop {
            let mut req = client.get_instances();
            if let Some(tok) = page_token.as_deref() {
                req = req.page_token(tok);
            }
            let resp = req
                .send()
                .await
                .map_err(|e| map_lightsail_sdk_error("GetInstances", &e))?;

            for inst in resp.instances() {
                if let Some(mapped) = map_sdk_instance(inst, &ctx.region) {
                    results.push(mapped);
                }
            }
            match resp.next_page_token() {
                Some(next) if !next.is_empty() => page_token = Some(next.to_string()),
                _ => break,
            }
        }
        Ok(results)
    }

    async fn get_instance_single(
        &self,
        ctx: &CloudCallContext,
        name: &str,
    ) -> CoreResult<Option<LightsailInstanceInfo>> {
        let client = self.lightsail_client(&ctx.region);
        match client.get_instance().instance_name(name).send().await {
            Ok(resp) => Ok(resp
                .instance()
                .and_then(|inst| map_sdk_instance(inst, &ctx.region))),
            Err(err) => {
                if is_lightsail_not_found(&err) {
                    Ok(None)
                } else {
                    Err(map_lightsail_sdk_error("GetInstance", &err))
                }
            }
        }
    }

    async fn get_static_ips_all_pages(
        &self,
        ctx: &CloudCallContext,
    ) -> CoreResult<Vec<DiscoveredStaticIp>> {
        let client = self.lightsail_client(&ctx.region);
        let mut results = Vec::new();
        let mut page_token: Option<String> = None;
        loop {
            let mut req = client.get_static_ips();
            if let Some(tok) = page_token.as_deref() {
                req = req.page_token(tok);
            }
            let resp = req
                .send()
                .await
                .map_err(|e| map_lightsail_sdk_error("GetStaticIps", &e))?;
            for sip in resp.static_ips() {
                let Some(name) = sip.name() else { continue };
                let Some(ip_str) = sip.ip_address() else {
                    continue;
                };
                let Ok(ip_address) = ip_str.parse::<IpAddr>() else {
                    continue;
                };
                let region = sip
                    .location()
                    .and_then(|l| l.region_name())
                    .map(|r| r.as_str().to_string())
                    .unwrap_or_else(|| ctx.region.clone());
                results.push(DiscoveredStaticIp {
                    name: name.to_string(),
                    arn: sip.arn().unwrap_or_default().to_string(),
                    region,
                    ip_address,
                    attached_to: sip.attached_to().map(ToString::to_string),
                    is_attached: sip.is_attached().unwrap_or(false),
                    tags: BTreeMap::new(),
                });
            }
            match resp.next_page_token() {
                Some(next) if !next.is_empty() => page_token = Some(next.to_string()),
                _ => break,
            }
        }
        Ok(results)
    }

    async fn get_disks_all_pages(&self, ctx: &CloudCallContext) -> CoreResult<Vec<DiscoveredDisk>> {
        let client = self.lightsail_client(&ctx.region);
        let mut results = Vec::new();
        let mut page_token: Option<String> = None;
        loop {
            let mut req = client.get_disks();
            if let Some(tok) = page_token.as_deref() {
                req = req.page_token(tok);
            }
            let resp = req
                .send()
                .await
                .map_err(|e| map_lightsail_sdk_error("GetDisks", &e))?;
            for disk in resp.disks() {
                if disk.is_system_disk().unwrap_or(false) {
                    continue;
                }
                let Some(name) = disk.name() else { continue };
                let region = disk
                    .location()
                    .and_then(|l| l.region_name())
                    .map(|r| r.as_str().to_string())
                    .unwrap_or_else(|| ctx.region.clone());
                let state = disk
                    .state()
                    .map(|s| s.as_str().to_ascii_lowercase().replace('-', "_"))
                    .unwrap_or_else(|| "available".to_string());
                results.push(DiscoveredDisk {
                    name: name.to_string(),
                    arn: disk.arn().unwrap_or_default().to_string(),
                    region,
                    size_gb: disk.size_in_gb().unwrap_or(1).max(1),
                    iops: disk.iops(),
                    state,
                    attached_to: disk.attached_to().map(ToString::to_string),
                    is_attached: disk.is_attached().unwrap_or(false),
                    is_system_disk: disk.is_system_disk().unwrap_or(false),
                    is_auto_snapshot: disk
                        .add_ons()
                        .iter()
                        .any(|a| a.name() == Some("AutoSnapshot") && a.status() == Some("Enabled")),
                    tags: map_sdk_tags(disk.tags()),
                });
            }
            match resp.next_page_token() {
                Some(next) if !next.is_empty() => page_token = Some(next.to_string()),
                _ => break,
            }
        }
        Ok(results)
    }

    async fn get_instance_snapshots_all_pages(
        &self,
        ctx: &CloudCallContext,
    ) -> CoreResult<Vec<DiscoveredSnapshot>> {
        let client = self.lightsail_client(&ctx.region);
        let mut results = Vec::new();
        let mut page_token: Option<String> = None;
        loop {
            let mut req = client.get_instance_snapshots();
            if let Some(tok) = page_token.as_deref() {
                req = req.page_token(tok);
            }
            let resp = req
                .send()
                .await
                .map_err(|e| map_lightsail_sdk_error("GetInstanceSnapshots", &e))?;
            for snap in resp.instance_snapshots() {
                let Some(name) = snap.name() else { continue };
                let region = snap
                    .location()
                    .and_then(|l| l.region_name())
                    .map(|r| r.as_str().to_string())
                    .unwrap_or_else(|| ctx.region.clone());
                let state = snap
                    .state()
                    .map(|s| s.as_str().to_ascii_lowercase())
                    .unwrap_or_else(|| "available".to_string());
                let created_at = snap
                    .created_at()
                    .and_then(|dt| DateTime::from_timestamp(dt.secs(), dt.subsec_nanos()))
                    .unwrap_or_else(Utc::now);
                results.push(DiscoveredSnapshot {
                    name: name.to_string(),
                    arn: snap.arn().unwrap_or_default().to_string(),
                    region,
                    from_instance_name: snap.from_instance_name().map(ToString::to_string),
                    from_instance_arn: snap.from_instance_arn().map(ToString::to_string),
                    size_gb: snap.size_in_gb(),
                    state,
                    is_from_auto_snapshot: snap.is_from_auto_snapshot().unwrap_or(false),
                    created_at,
                    tags: map_sdk_tags(snap.tags()),
                });
            }
            match resp.next_page_token() {
                Some(next) if !next.is_empty() => page_token = Some(next.to_string()),
                _ => break,
            }
        }
        Ok(results)
    }

    async fn get_key_pairs_all_pages(
        &self,
        ctx: &CloudCallContext,
    ) -> CoreResult<Vec<DiscoveredKeyPair>> {
        let client = self.lightsail_client(&ctx.region);
        let mut results = Vec::new();
        let mut page_token: Option<String> = None;
        loop {
            let mut req = client.get_key_pairs();
            if let Some(tok) = page_token.as_deref() {
                req = req.page_token(tok);
            }
            let resp = req
                .send()
                .await
                .map_err(|e| map_lightsail_sdk_error("GetKeyPairs", &e))?;
            for kp in resp.key_pairs() {
                let Some(name) = kp.name() else { continue };
                let region = kp
                    .location()
                    .and_then(|l| l.region_name())
                    .map(|r| r.as_str().to_string())
                    .unwrap_or_else(|| ctx.region.clone());
                results.push(DiscoveredKeyPair {
                    name: name.to_string(),
                    arn: kp.arn().unwrap_or_default().to_string(),
                    region,
                    fingerprint: kp.fingerprint().unwrap_or_default().to_string(),
                    tags: map_sdk_tags(kp.tags()),
                });
            }
            match resp.next_page_token() {
                Some(next) if !next.is_empty() => page_token = Some(next.to_string()),
                _ => break,
            }
        }
        Ok(results)
    }

    async fn get_bundles_all_pages(
        &self,
        ctx: &CloudCallContext,
    ) -> CoreResult<Vec<LightsailBundleInfo>> {
        let client = self.lightsail_client(&ctx.region);
        let mut results = Vec::new();
        let mut page_token: Option<String> = None;
        loop {
            let mut req = client.get_bundles().include_inactive(false);
            if let Some(tok) = page_token.as_deref() {
                req = req.page_token(tok);
            }
            let resp = req
                .send()
                .await
                .map_err(|e| map_lightsail_sdk_error("GetBundles", &e))?;
            for b in resp.bundles() {
                let Some(bundle_id) = b.bundle_id() else {
                    continue;
                };
                let supported_platforms = b
                    .supported_platforms()
                    .iter()
                    .map(|p| match p {
                        aws_sdk_lightsail::types::InstancePlatform::Windows => {
                            "windows".to_string()
                        }
                        _ => "linux".to_string(),
                    })
                    .collect();
                results.push(LightsailBundleInfo {
                    bundle_id: bundle_id.to_string(),
                    name: b.name().unwrap_or(bundle_id).to_string(),
                    cpu_count: b.cpu_count().unwrap_or(1).max(1),
                    ram_size_gb: f64::from(b.ram_size_in_gb().unwrap_or(0.5)),
                    disk_size_gb: b.disk_size_in_gb().unwrap_or(20).max(1),
                    power: b.power().unwrap_or(0),
                    price_usd: f64::from(b.price().unwrap_or(0.0)),
                    transfer_per_month_gb: b.transfer_per_month_in_gb().unwrap_or(0).max(0),
                    public_ipv4_count: b.public_ipv4_address_count().unwrap_or(1).max(0),
                    supported_platforms,
                    is_active: b.is_active().unwrap_or(true),
                });
            }
            match resp.next_page_token() {
                Some(next) if !next.is_empty() => page_token = Some(next.to_string()),
                _ => break,
            }
        }
        Ok(results)
    }

    async fn get_blueprints_all_pages(
        &self,
        ctx: &CloudCallContext,
    ) -> CoreResult<Vec<LightsailBlueprintInfo>> {
        let client = self.lightsail_client(&ctx.region);
        let mut results = Vec::new();
        let mut page_token: Option<String> = None;
        loop {
            let mut req = client.get_blueprints().include_inactive(false);
            if let Some(tok) = page_token.as_deref() {
                req = req.page_token(tok);
            }
            let resp = req
                .send()
                .await
                .map_err(|e| map_lightsail_sdk_error("GetBlueprints", &e))?;
            for bp in resp.blueprints() {
                let Some(blueprint_id) = bp.blueprint_id() else {
                    continue;
                };
                let platform = match bp.platform() {
                    Some(aws_sdk_lightsail::types::InstancePlatform::Windows) => {
                        InstancePlatform::Windows
                    }
                    _ => InstancePlatform::Linux,
                };
                let blueprint_type = bp
                    .r#type()
                    .map(|t| t.as_str().to_string())
                    .unwrap_or_else(|| "os".to_string());
                results.push(LightsailBlueprintInfo {
                    blueprint_id: blueprint_id.to_string(),
                    name: bp.name().unwrap_or(blueprint_id).to_string(),
                    platform,
                    blueprint_type,
                    min_power: bp.min_power().unwrap_or(0),
                    is_active: bp.is_active().unwrap_or(true),
                });
            }
            match resp.next_page_token() {
                Some(next) if !next.is_empty() => page_token = Some(next.to_string()),
                _ => break,
            }
        }
        Ok(results)
    }

    async fn get_lightsail_quotas(
        &self,
        ctx: &CloudCallContext,
    ) -> CoreResult<Vec<ServiceQuotaItem>> {
        let client = self.quotas_client(&ctx.region);
        let mut results = Vec::new();
        let mut next_token: Option<String> = None;
        loop {
            let mut req = client
                .list_service_quotas()
                .service_code(LIGHTSAIL_SERVICE_CODE);
            if let Some(tok) = next_token.as_deref() {
                req = req.next_token(tok);
            }
            let resp = req
                .send()
                .await
                .map_err(|e| map_sq_sdk_error("ListServiceQuotas", &e))?;
            for q in resp.quotas() {
                if let Some(code) = q.quota_code() {
                    results.push(ServiceQuotaItem {
                        quota_code: code.to_string(),
                        quota_name: q.quota_name().unwrap_or(code).to_string(),
                        value: q.value(),
                        adjustable: q.adjustable(),
                    });
                }
            }
            match resp.next_token() {
                Some(tok) if !tok.is_empty() => next_token = Some(tok.to_string()),
                _ => break,
            }
        }

        for code in [QUOTA_CODE_RUNNING_VCPUS, QUOTA_CODE_STATIC_IPS] {
            if !results.iter().any(|q| q.quota_code == code) {
                if let Ok(resp) = client
                    .get_service_quota()
                    .service_code(LIGHTSAIL_SERVICE_CODE)
                    .quota_code(code)
                    .send()
                    .await
                {
                    if let Some(q) = resp.quota() {
                        results.push(ServiceQuotaItem {
                            quota_code: q.quota_code().unwrap_or(code).to_string(),
                            quota_name: q.quota_name().unwrap_or(code).to_string(),
                            value: q.value(),
                            adjustable: q.adjustable(),
                        });
                    }
                }
            }
        }

        Ok(results)
    }
}

/// Bounded-concurrency multi-region Lightsail discovery & quota sweep orchestrator.
pub struct InventorySyncEngine<P> {
    provider: Arc<P>,
}

impl<P> InventorySyncEngine<P>
where
    P: LightsailInventoryProvider + 'static,
{
    #[must_use]
    pub fn new(provider: Arc<P>) -> Self {
        Self { provider }
    }

    /// Execute multi-region discovery with bounded concurrency.
    pub async fn sweep_account(
        &self,
        base_ctx: &CloudCallContext,
        cfg: &InventorySyncConfig,
        now: DateTime<Utc>,
    ) -> CoreResult<AccountDiscoveryOutcome> {
        let started_at = now;
        let all_regions = self.provider.discover_regions(base_ctx).await?;

        let selected_regions: Vec<LightsailRegionInfo> = match &cfg.target_regions {
            Some(targets) if !targets.is_empty() => {
                let target_set: BTreeSet<&str> = targets.iter().map(String::as_str).collect();
                let mut filtered: Vec<LightsailRegionInfo> = all_regions
                    .iter()
                    .filter(|r| target_set.contains(r.name.as_str()))
                    .cloned()
                    .collect();
                for target in targets {
                    if !filtered.iter().any(|r| &r.name == target) {
                        filtered.push(LightsailRegionInfo {
                            name: target.clone(),
                            display_name: target.clone(),
                            availability_zones: Vec::new(),
                        });
                    }
                }
                filtered
            }
            _ => all_regions.clone(),
        };

        let concurrency = cfg.max_concurrent_regions.max(1);
        let semaphore = Arc::new(Semaphore::new(concurrency));
        let mut join_set = JoinSet::new();

        for region_info in selected_regions {
            let permit =
                semaphore.clone().acquire_owned().await.map_err(|_| {
                    CoreError::new(ErrorCode::InternalError, "sync semaphore closed")
                })?;
            let provider = Arc::clone(&self.provider);
            let mut region_ctx = base_ctx.clone();
            region_ctx.region = region_info.name.clone();
            let sync_catalog = cfg.sync_catalog;
            let attempt_at = now;

            join_set.spawn(async move {
                let _permit = permit;
                sweep_single_region(
                    provider.as_ref(),
                    &region_ctx,
                    region_info,
                    sync_catalog,
                    attempt_at,
                )
                .await
            });
        }

        let mut region_outcomes = Vec::new();
        while let Some(res) = join_set.join_next().await {
            match res {
                Ok(outcome) => region_outcomes.push(outcome),
                Err(join_err) => {
                    return Err(CoreError::new(
                        ErrorCode::InternalError,
                        format!("region sync task failed unexpectedly: {join_err}"),
                    ));
                }
            }
        }
        region_outcomes.sort_by(|a, b| a.region.cmp(&b.region));

        Ok(AccountDiscoveryOutcome {
            regions: all_regions,
            region_outcomes,
            trigger: cfg.trigger,
            full_reconcile: cfg.full_reconcile,
            started_at,
            finished_at: Utc::now(),
        })
    }
}

async fn sweep_single_region<P: LightsailInventoryProvider>(
    provider: &P,
    ctx: &CloudCallContext,
    region_info: LightsailRegionInfo,
    sync_catalog: bool,
    attempt_at: DateTime<Utc>,
) -> RegionInventoryOutcome {
    let region = region_info.name.clone();
    let mut partial_errors = Vec::new();

    let (bundles, bundles_complete) = if sync_catalog {
        match provider.get_bundles_all_pages(ctx).await {
            Ok(b) => (b, true),
            Err(e) => {
                partial_errors.push(RegionInventoryError::from_core_error(&region, &e));
                (Vec::new(), false)
            }
        }
    } else {
        (Vec::new(), false)
    };

    let (blueprints, blueprints_complete) = if sync_catalog {
        match provider.get_blueprints_all_pages(ctx).await {
            Ok(bp) => (bp, true),
            Err(e) => {
                partial_errors.push(RegionInventoryError::from_core_error(&region, &e));
                (Vec::new(), false)
            }
        }
    } else {
        (Vec::new(), false)
    };

    let (instances, instances_complete, instances_err) =
        match provider.get_instances_all_pages(ctx).await {
            Ok(list) => (list, true, None),
            Err(e) => (
                Vec::new(),
                false,
                Some(RegionInventoryError::from_core_error(&region, &e)),
            ),
        };

    let (static_ips, static_ips_complete) = match provider.get_static_ips_all_pages(ctx).await {
        Ok(list) => (list, true),
        Err(e) => {
            partial_errors.push(RegionInventoryError::from_core_error(&region, &e));
            (Vec::new(), false)
        }
    };

    let (disks, disks_complete) = match provider.get_disks_all_pages(ctx).await {
        Ok(list) => (list, true),
        Err(e) => {
            partial_errors.push(RegionInventoryError::from_core_error(&region, &e));
            (Vec::new(), false)
        }
    };

    let (snapshots, snapshots_complete) = match provider.get_instance_snapshots_all_pages(ctx).await
    {
        Ok(list) => (list, true),
        Err(e) => {
            partial_errors.push(RegionInventoryError::from_core_error(&region, &e));
            (Vec::new(), false)
        }
    };

    let (key_pairs, key_pairs_complete) = match provider.get_key_pairs_all_pages(ctx).await {
        Ok(list) => (list, true),
        Err(e) => {
            partial_errors.push(RegionInventoryError::from_core_error(&region, &e));
            (Vec::new(), false)
        }
    };

    let quota_items_res = provider.get_lightsail_quotas(ctx).await;
    let service_quotas = build_region_quota_snapshots(
        quota_items_res.as_deref().ok(),
        &instances,
        &static_ips,
        static_ips_complete,
        &bundles,
        attempt_at,
    );

    let (status, primary_error, succeeded_at) = if let Some(err) = instances_err {
        (RegionSyncStatusKind::Failed, Some(err), None)
    } else if !partial_errors.is_empty() {
        (
            RegionSyncStatusKind::Partial,
            partial_errors.first().cloned(),
            Some(attempt_at),
        )
    } else {
        (RegionSyncStatusKind::Succeeded, None, Some(attempt_at))
    };

    RegionInventoryOutcome {
        region,
        availability_zones: region_info.availability_zones,
        status,
        bundles,
        bundles_complete,
        blueprints,
        blueprints_complete,
        instances,
        instances_complete,
        static_ips,
        static_ips_complete,
        disks,
        disks_complete,
        snapshots,
        snapshots_complete,
        key_pairs,
        key_pairs_complete,
        service_quotas,
        error: primary_error,
        partial_errors,
        attempt_at,
        succeeded_at,
    }
}

/// Build `cloud_service_quotas` rows for a region, cleanly falling back to `is_unknown = true`
/// (`limit_value = None`) whenever Service Quotas data is unavailable or denied.
#[must_use]
pub fn build_region_quota_snapshots(
    raw_quotas: Option<&[ServiceQuotaItem]>,
    instances: &[LightsailInstanceInfo],
    static_ips: &[DiscoveredStaticIp],
    static_ips_complete: bool,
    bundles: &[LightsailBundleInfo],
    fetched_at: DateTime<Utc>,
) -> Vec<RegionQuotaSnapshot> {
    let vcpu_used: Option<f64> = if instances.is_empty() {
        Some(0.0)
    } else if !bundles.is_empty() {
        let mut total_vcpus: i64 = 0;
        let mut all_known = true;
        for inst in instances {
            if let Some(b) = bundles.iter().find(|b| b.bundle_id == inst.bundle_id) {
                total_vcpus += i64::from(b.cpu_count);
            } else {
                all_known = false;
            }
        }
        if all_known {
            Some(total_vcpus as f64)
        } else {
            None
        }
    } else {
        None
    };

    let static_ip_used: Option<f64> = if static_ips_complete && !static_ips.is_empty() {
        Some(static_ips.len() as f64)
    } else {
        let count = instances.iter().filter(|i| i.is_static_ip).count();
        Some(count as f64)
    };

    let instance_count_used = Some(instances.len() as f64);

    let mut out = Vec::new();
    let required_defaults = [
        (
            QUOTA_CODE_RUNNING_VCPUS,
            "Running instance vCPUs per Region",
            vcpu_used,
        ),
        (
            QUOTA_CODE_STATIC_IPS,
            "Static IPs per Region",
            static_ip_used,
        ),
    ];

    match raw_quotas {
        Some(items) => {
            for (code, default_name, used_value) in required_defaults {
                if let Some(found) = items.iter().find(|q| q.quota_code == code) {
                    out.push(RegionQuotaSnapshot {
                        quota_code: found.quota_code.clone(),
                        quota_name: found.quota_name.clone(),
                        limit_value: found.value,
                        used_value,
                        is_unknown: found.value.is_none(),
                        fetched_at,
                    });
                } else {
                    out.push(RegionQuotaSnapshot {
                        quota_code: code.to_string(),
                        quota_name: default_name.to_string(),
                        limit_value: None,
                        used_value,
                        is_unknown: true,
                        fetched_at,
                    });
                }
            }
            for item in items {
                if item.quota_code != QUOTA_CODE_RUNNING_VCPUS
                    && item.quota_code != QUOTA_CODE_STATIC_IPS
                {
                    let used = if item.quota_code == QUOTA_CODE_RUNNING_INSTANCES {
                        instance_count_used
                    } else {
                        None
                    };
                    out.push(RegionQuotaSnapshot {
                        quota_code: item.quota_code.clone(),
                        quota_name: item.quota_name.clone(),
                        limit_value: item.value,
                        used_value: used,
                        is_unknown: item.value.is_none(),
                        fetched_at,
                    });
                }
            }
        }
        None => {
            for (code, default_name, used_value) in required_defaults {
                out.push(RegionQuotaSnapshot {
                    quota_code: code.to_string(),
                    quota_name: default_name.to_string(),
                    limit_value: None,
                    used_value,
                    is_unknown: true,
                    fetched_at,
                });
            }
        }
    }

    out
}

/// Derive canonical equivalence group key from a Lightsail `bundle_id` (`lightsail_rules.md` §2.2).
/// Examples: `nano_ipv6_3_0` -> `nano_3_0`, `micro_3_0` -> `micro_3_0`, `nano_win_3_0` -> `nano_win_3_0`.
#[must_use]
pub fn derive_equivalence_group_key(bundle_id: &str) -> String {
    bundle_id.replace("_ipv6_", "_")
}

/// Check whether a 30-minute (or custom) incremental reconciliation scan is due.
#[must_use]
pub fn is_incremental_sync_due(
    last_sync_succeeded_at: Option<DateTime<Utc>>,
    sync_interval_seconds: i32,
    now: DateTime<Utc>,
) -> bool {
    let interval = i64::from(sync_interval_seconds.max(60));
    match last_sync_succeeded_at {
        None => true,
        Some(ts) => now >= ts + ChronoDuration::seconds(interval),
    }
}

/// Check whether periodic full verification (catalog + full reconciliation) is due.
#[must_use]
pub fn is_full_verification_due(
    last_full_verify_at: Option<DateTime<Utc>>,
    full_verify_interval_seconds: i64,
    now: DateTime<Utc>,
) -> bool {
    let interval = full_verify_interval_seconds.max(300);
    match last_full_verify_at {
        None => true,
        Some(ts) => now >= ts + ChronoDuration::seconds(interval),
    }
}

/// Check whether an AWS error code indicates a retryable condition vs permanent auth denial.
#[must_use]
pub fn is_error_code_retryable(error_code: Option<&str>) -> bool {
    let Some(code) = error_code else {
        return true;
    };
    let upper = code.to_ascii_uppercase();
    !(upper.contains("ACCESSDENIED")
        || upper.contains("ACCESS_DENIED")
        || upper.contains("UNAUTHORIZED")
        || upper.contains("UNAUTHENTICATED")
        || upper.contains("INVALIDCLIENTTOKEN")
        || upper.contains("SIGNATUREDOESNOTMATCH"))
}

fn map_sdk_tags(tags: &[aws_sdk_lightsail::types::Tag]) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    for tag in tags {
        if let Some(k) = tag.key() {
            map.insert(k.to_string(), tag.value().unwrap_or_default().to_string());
        }
    }
    map
}

fn map_sdk_instance(
    inst: &aws_sdk_lightsail::types::Instance,
    default_region: &str,
) -> Option<LightsailInstanceInfo> {
    let name = inst.name()?.to_string();
    let arn = inst.arn().unwrap_or_default().to_string();
    let created_at = inst
        .created_at()
        .and_then(|dt| DateTime::from_timestamp(dt.secs(), dt.subsec_nanos()))
        .unwrap_or_else(Utc::now);
    let region = inst
        .location()
        .and_then(|l| l.region_name())
        .map(|r| r.as_str().to_string())
        .unwrap_or_else(|| default_region.to_string());
    let availability_zone = inst
        .location()
        .and_then(|l| l.availability_zone())
        .unwrap_or_default()
        .to_string();
    let state = match inst
        .state()
        .and_then(|s| s.name())
        .map(str::to_ascii_lowercase)
        .as_deref()
    {
        Some("pending") => InstancePowerState::Pending,
        Some("running") => InstancePowerState::Running,
        Some("stopping") => InstancePowerState::Stopping,
        Some("stopped") => InstancePowerState::Stopped,
        Some("rebooting") => InstancePowerState::Rebooting,
        Some("deleting") => InstancePowerState::Deleting,
        _ => InstancePowerState::Unknown,
    };
    let ip_address_type = match inst.ip_address_type() {
        Some(aws_sdk_lightsail::types::IpAddressType::Ipv4) => IpAddressType::Ipv4,
        Some(aws_sdk_lightsail::types::IpAddressType::Ipv6) => IpAddressType::Ipv6,
        _ => IpAddressType::Dualstack,
    };
    let public_ipv4 = inst
        .public_ip_address()
        .and_then(|s| s.parse::<IpAddr>().ok());
    let private_ipv4 = inst
        .private_ip_address()
        .and_then(|s| s.parse::<IpAddr>().ok());
    let ipv6_addresses = inst
        .ipv6_addresses()
        .iter()
        .filter_map(|s| s.parse::<IpAddr>().ok())
        .collect();
    let monthly_transfer_gb = inst
        .networking()
        .and_then(|n| n.monthly_transfer())
        .and_then(|m| m.gb_per_month_allocated());

    let mut tags = map_sdk_tags(inst.tags());
    if let Some(kp) = inst.ssh_key_name().map(str::trim).filter(|s| !s.is_empty()) {
        tags.entry("KeyPairName".to_string())
            .or_insert_with(|| kp.to_string());
    }

    Some(LightsailInstanceInfo {
        name,
        arn,
        created_at,
        region,
        availability_zone,
        blueprint_id: inst.blueprint_id().unwrap_or_default().to_string(),
        bundle_id: inst.bundle_id().unwrap_or_default().to_string(),
        state,
        ip_address_type,
        public_ipv4,
        private_ipv4,
        ipv6_addresses,
        is_static_ip: inst.is_static_ip().unwrap_or(false),
        monthly_transfer_gb,
        tags,
    })
}

fn is_lightsail_not_found<E>(err: &aws_sdk_lightsail::error::SdkError<E>) -> bool
where
    E: LightsailProvideErrorMetadata,
{
    err.code()
        .is_some_and(|c| c.eq_ignore_ascii_case("NotFoundException"))
}

fn map_lightsail_sdk_error<E>(op: &str, err: &aws_sdk_lightsail::error::SdkError<E>) -> CoreError
where
    E: std::fmt::Display + LightsailProvideErrorMetadata + LightsailRequestId,
{
    let code_str = err.code().unwrap_or("UnknownAwsError");
    let req_id = err.request_id().unwrap_or("-");
    let detail_msg = err
        .message()
        .map(ToString::to_string)
        .unwrap_or_else(|| err.to_string());
    let upper = code_str.to_ascii_uppercase();
    let core_code = if upper.contains("ACCESSDENIED")
        || upper.contains("UNAUTHORIZED")
        || upper.contains("UNAUTHENTICATED")
    {
        ErrorCode::ProviderAccessDenied
    } else if upper.contains("THROTTL")
        || upper.contains("TOOMANYREQUESTS")
        || upper.contains("RATE")
    {
        ErrorCode::ProviderThrottled
    } else if upper.contains("NOTFOUND") {
        ErrorCode::NotFound
    } else if upper.contains("OPERATIONFAILURE")
        || upper.contains("INVALIDRESOURCESTATE")
        || upper.contains("CONFLICT")
        || upper.contains("ALREADYEXISTS")
        || upper.contains("RESOURCEINUSE")
    {
        ErrorCode::ResourceConflict
    } else if upper.contains("INVALIDINPUT")
        || upper.contains("ACCOUNTSETUPINPROGRESS")
        || upper.contains("REGIONSETUPINPROGRESS")
    {
        ErrorCode::ValidationError
    } else {
        ErrorCode::ProviderTimeout
    };
    let mut core = CoreError::new(
        core_code,
        format!("Lightsail {op} failed ({code_str}, request_id={req_id}): {detail_msg}"),
    );
    if req_id != "-" {
        core.aws_request_id = Some(req_id.to_string());
    }
    core
}

fn map_sq_sdk_error<E>(op: &str, err: &aws_sdk_servicequotas::error::SdkError<E>) -> CoreError
where
    E: std::fmt::Display + SqProvideErrorMetadata + SqRequestId,
{
    let code_str = err.code().unwrap_or("UnknownAwsError");
    let req_id = err.request_id().unwrap_or("-");
    let detail_msg = err
        .message()
        .map(ToString::to_string)
        .unwrap_or_else(|| err.to_string());
    let upper = code_str.to_ascii_uppercase();
    let core_code = if upper.contains("ACCESSDENIED")
        || upper.contains("UNAUTHORIZED")
        || upper.contains("UNAUTHENTICATED")
    {
        ErrorCode::ProviderAccessDenied
    } else if upper.contains("THROTTL") || upper.contains("TOOMANYREQUESTS") {
        ErrorCode::ProviderThrottled
    } else if upper.contains("NOSUCHRESOURCE") || upper.contains("NOTFOUND") {
        ErrorCode::NotFound
    } else if upper.contains("ILLEGALARGUMENT") || upper.contains("INVALID") {
        ErrorCode::ValidationError
    } else {
        ErrorCode::ProviderTimeout
    };
    let mut core = CoreError::new(
        core_code,
        format!("ServiceQuotas {op} failed ({code_str}, request_id={req_id}): {detail_msg}"),
    );
    if req_id != "-" {
        core.aws_request_id = Some(req_id.to_string());
    }
    core
}

pub fn ensure_inventory_ready() -> CoreResult<()> {
    Ok(())
}

pub fn _aws_inventory_clients_marker(
    _lightsail: &aws_sdk_lightsail::Client,
    _quotas: &aws_sdk_servicequotas::Client,
) {
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn equivalence_group_strips_ipv6_infix() {
        assert_eq!(derive_equivalence_group_key("nano_ipv6_3_0"), "nano_3_0");
        assert_eq!(derive_equivalence_group_key("micro_3_0"), "micro_3_0");
        assert_eq!(derive_equivalence_group_key("nano_win_3_0"), "nano_win_3_0");
    }

    #[test]
    fn sync_schedule_intervals_respect_30m_default() {
        let now = Utc::now();
        assert!(is_incremental_sync_due(
            None,
            DEFAULT_SYNC_INTERVAL_SECONDS,
            now
        ));
        assert!(!is_incremental_sync_due(
            Some(now - ChronoDuration::minutes(29)),
            DEFAULT_SYNC_INTERVAL_SECONDS,
            now
        ));
        assert!(is_incremental_sync_due(
            Some(now - ChronoDuration::minutes(30)),
            DEFAULT_SYNC_INTERVAL_SECONDS,
            now
        ));
        assert!(is_full_verification_due(
            Some(now - ChronoDuration::hours(6)),
            DEFAULT_FULL_VERIFY_INTERVAL_SECONDS,
            now
        ));
    }

    #[test]
    fn quota_fallback_marks_unknown_without_fabricating_zero() {
        let now = Utc::now();
        let quotas = build_region_quota_snapshots(None, &[], &[], true, &[], now);
        assert_eq!(quotas.len(), 2);
        assert!(quotas
            .iter()
            .all(|q| q.is_unknown && q.limit_value.is_none()));
    }
}
