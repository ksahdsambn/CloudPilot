//! Live AWS SDK Lightsail client implementing [`cp_core::LightsailClient`] (`CF-02..CF-05`).
//!
//! Enforces:
//! - Mode 1 (Access Key) & Mode 2 (STS AssumeRole) dynamic credential resolution per [`CloudCallContext`],
//!   or fixed/workload [`aws_config::SdkConfig`].
//! - Read-only APIs use [`read_only_retry_config()`] (`max_attempts = 4`) + [`read_only_timeout_config()`] (`15s`).
//! - Non-idempotent mutating APIs strictly use [`mutation_retry_config()`] (`max_attempts = 1`, retries disabled)
//!   + [`mutation_timeout_config()`] (`30s`) per `A07` §7.1.
//! - `create_instances` enforces `IpAddressType::Dualstack` when requested (`spec.ip_address_type`).

use super::credentials::{
    build_sdk_config_from_credentials, build_workload_sdk_config, mutation_retry_config,
    mutation_timeout_config, read_only_retry_config, read_only_timeout_config,
};
use super::inventory::{
    CompanionInventorySource, DiscoveredDisk, DiscoveredKeyPair, DiscoveredSnapshot,
    DiscoveredStaticIp,
};
use async_trait::async_trait;
use aws_sdk_lightsail::error::ProvideErrorMetadata;
use aws_sdk_lightsail::operation::RequestId as LightsailRequestId;
use aws_sdk_lightsail::types::{
    InstanceAccessProtocol as SdkAccessProtocol, InstanceMetricName as SdkMetricName,
    InstancePlatform as SdkPlatform, IpAddressType as SdkIpAddressType,
    MetricStatistic as SdkMetricStatistic, MetricUnit as SdkMetricUnit,
    NetworkProtocol as SdkNetworkProtocol, Operation as SdkOperation, PortInfo as SdkPortInfo,
    Tag as SdkTag,
};
use chrono::{DateTime, Utc};
use cp_core::{
    AssumedRoleSession, CloudCallContext, CoreError, CoreResult, CreateLightsailInstanceSpec,
    ErrorCode, InstancePlatform, InstancePowerState, IpAddressType, LightsailAccessDetails,
    LightsailBlueprintInfo, LightsailBundleInfo, LightsailClient, LightsailInstanceInfo,
    LightsailMetricDatapoint, LightsailOperationInfo, LightsailPortInfo, LightsailRegionInfo,
};
use std::collections::BTreeMap;
use std::net::IpAddr;
use std::sync::Arc;
use zeroize::Zeroizing;

/// Resolved AWS credentials used by [`AwsLightsailClient`] to build scoped regional SDK clients.
#[derive(Clone, Debug)]
pub enum ResolvedAwsSdkCredentials {
    AccessKey {
        access_key_id: String,
        secret_access_key: Zeroizing<String>,
    },
    AssumedSession(AssumedRoleSession),
    Workload,
}

/// Credential resolver callback bridging C04 Mode 1 / Mode 2 credential resolution into [`AwsLightsailClient`].
#[async_trait]
pub trait AwsSdkCredentialSource: Send + Sync {
    async fn resolve_sdk_credentials(
        &self,
        ctx: &CloudCallContext,
    ) -> CoreResult<ResolvedAwsSdkCredentials>;
}

/// Live `aws-sdk-lightsail` client implementing [`LightsailClient`].
#[derive(Clone)]
pub struct AwsLightsailClient {
    base_config: Option<aws_config::SdkConfig>,
    credential_source: Option<Arc<dyn AwsSdkCredentialSource>>,
    default_region: String,
}

impl std::fmt::Debug for AwsLightsailClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AwsLightsailClient")
            .field("has_base_config", &self.base_config.is_some())
            .field("has_credential_source", &self.credential_source.is_some())
            .field("default_region", &self.default_region)
            .finish()
    }
}

impl AwsLightsailClient {
    /// Construct from an ambient/base [`aws_config::SdkConfig`].
    #[must_use]
    pub fn from_sdk_config(base_config: aws_config::SdkConfig) -> Self {
        let default_region = base_config
            .region()
            .map(|r| r.as_ref().to_string())
            .unwrap_or_else(|| "us-east-1".to_string());
        Self {
            base_config: Some(base_config),
            credential_source: None,
            default_region,
        }
    }

    /// Construct with a dynamic Mode 1 / Mode 2 [`AwsSdkCredentialSource`] (e.g. `C04Service`).
    #[must_use]
    pub fn with_credential_source(
        source: Arc<dyn AwsSdkCredentialSource>,
        default_region: impl Into<String>,
    ) -> Self {
        Self {
            base_config: None,
            credential_source: Some(source),
            default_region: default_region.into(),
        }
    }

    /// Construct using workload IAM identity (EC2/ECS/IRSA/Env) as fallback.
    pub async fn from_workload_env(default_region: impl Into<String>) -> Self {
        let region = default_region.into();
        let cfg = build_workload_sdk_config(
            &region,
            read_only_retry_config(),
            read_only_timeout_config(),
        )
        .await;
        Self {
            base_config: Some(cfg),
            credential_source: None,
            default_region: region,
        }
    }

    fn effective_region<'a>(&'a self, ctx: &'a CloudCallContext) -> &'a str {
        let trimmed = ctx.region.trim();
        if trimmed.is_empty() {
            &self.default_region
        } else {
            trimmed
        }
    }

    async fn build_client(
        &self,
        ctx: &CloudCallContext,
        is_mutation: bool,
    ) -> CoreResult<aws_sdk_lightsail::Client> {
        let region = self.effective_region(ctx);
        let retry_cfg = if is_mutation {
            mutation_retry_config()
        } else {
            read_only_retry_config()
        };
        let timeout_cfg = if is_mutation {
            mutation_timeout_config()
        } else {
            read_only_timeout_config()
        };

        let sdk_cfg = if let Some(ref src) = self.credential_source {
            match src.resolve_sdk_credentials(ctx).await? {
                ResolvedAwsSdkCredentials::AccessKey {
                    access_key_id,
                    secret_access_key,
                } => {
                    build_sdk_config_from_credentials(
                        region,
                        &access_key_id,
                        &secret_access_key,
                        None,
                        None,
                        retry_cfg.clone(),
                        timeout_cfg.clone(),
                    )
                    .await
                }
                ResolvedAwsSdkCredentials::AssumedSession(session) => {
                    build_sdk_config_from_credentials(
                        region,
                        &session.access_key_id,
                        &session.secret_access_key,
                        Some(&session.session_token),
                        Some(session.expiration),
                        retry_cfg.clone(),
                        timeout_cfg.clone(),
                    )
                    .await
                }
                ResolvedAwsSdkCredentials::Workload => {
                    build_workload_sdk_config(region, retry_cfg.clone(), timeout_cfg.clone()).await
                }
            }
        } else if let Some(ref base) = self.base_config {
            let ls_cfg = aws_sdk_lightsail::config::Builder::from(base)
                .region(aws_config::Region::new(region.to_string()))
                .retry_config(retry_cfg)
                .timeout_config(timeout_cfg)
                .build();
            return Ok(aws_sdk_lightsail::Client::from_conf(ls_cfg));
        } else {
            build_workload_sdk_config(region, retry_cfg.clone(), timeout_cfg.clone()).await
        };

        let ls_cfg = aws_sdk_lightsail::config::Builder::from(&sdk_cfg)
            .region(aws_config::Region::new(region.to_string()))
            .retry_config(retry_cfg)
            .timeout_config(timeout_cfg)
            .build();
        Ok(aws_sdk_lightsail::Client::from_conf(ls_cfg))
    }

    pub async fn read_client(
        &self,
        ctx: &CloudCallContext,
    ) -> CoreResult<aws_sdk_lightsail::Client> {
        self.build_client(ctx, false).await
    }

    /// Single-attempt client (`max_attempts = 1`, `RetryConfig::disabled()`).
    pub async fn mutation_client(
        &self,
        ctx: &CloudCallContext,
    ) -> CoreResult<aws_sdk_lightsail::Client> {
        self.build_client(ctx, true).await
    }

    // ------------------------------------------------------------------------
    // Disk & Disk Snapshot helpers (single-attempt mutation policy)
    // ------------------------------------------------------------------------

    pub async fn create_disk(
        &self,
        ctx: &CloudCallContext,
        disk_name: &str,
        availability_zone: &str,
        size_gb: i32,
        tags: &BTreeMap<String, String>,
    ) -> CoreResult<Vec<LightsailOperationInfo>> {
        let client = self.mutation_client(ctx).await?;
        let resp = client
            .create_disk()
            .disk_name(disk_name)
            .availability_zone(availability_zone)
            .size_in_gb(size_gb)
            .set_tags(Some(to_sdk_tags(tags)))
            .send()
            .await
            .map_err(|e| map_lightsail_sdk_err("CreateDisk", &e))?;
        Ok(map_operations(resp.operations(), disk_name))
    }

    pub async fn attach_disk(
        &self,
        ctx: &CloudCallContext,
        disk_name: &str,
        instance_name: &str,
        disk_path: &str,
    ) -> CoreResult<Vec<LightsailOperationInfo>> {
        let client = self.mutation_client(ctx).await?;
        let resp = client
            .attach_disk()
            .disk_name(disk_name)
            .instance_name(instance_name)
            .disk_path(disk_path)
            .send()
            .await
            .map_err(|e| map_lightsail_sdk_err("AttachDisk", &e))?;
        Ok(map_operations(resp.operations(), disk_name))
    }

    pub async fn detach_disk(
        &self,
        ctx: &CloudCallContext,
        disk_name: &str,
    ) -> CoreResult<Vec<LightsailOperationInfo>> {
        let client = self.mutation_client(ctx).await?;
        let resp = client
            .detach_disk()
            .disk_name(disk_name)
            .send()
            .await
            .map_err(|e| map_lightsail_sdk_err("DetachDisk", &e))?;
        Ok(map_operations(resp.operations(), disk_name))
    }

    pub async fn delete_disk(
        &self,
        ctx: &CloudCallContext,
        disk_name: &str,
        force_delete_add_ons: bool,
    ) -> CoreResult<Vec<LightsailOperationInfo>> {
        let client = self.mutation_client(ctx).await?;
        let resp = client
            .delete_disk()
            .disk_name(disk_name)
            .force_delete_add_ons(force_delete_add_ons)
            .send()
            .await
            .map_err(|e| map_lightsail_sdk_err("DeleteDisk", &e))?;
        Ok(map_operations(resp.operations(), disk_name))
    }

    pub async fn create_disk_snapshot(
        &self,
        ctx: &CloudCallContext,
        disk_name: &str,
        snapshot_name: &str,
        tags: &BTreeMap<String, String>,
    ) -> CoreResult<Vec<LightsailOperationInfo>> {
        let client = self.mutation_client(ctx).await?;
        let resp = client
            .create_disk_snapshot()
            .disk_name(disk_name)
            .disk_snapshot_name(snapshot_name)
            .set_tags(Some(to_sdk_tags(tags)))
            .send()
            .await
            .map_err(|e| map_lightsail_sdk_err("CreateDiskSnapshot", &e))?;
        Ok(map_operations(resp.operations(), snapshot_name))
    }

    pub async fn delete_disk_snapshot(
        &self,
        ctx: &CloudCallContext,
        snapshot_name: &str,
    ) -> CoreResult<Vec<LightsailOperationInfo>> {
        let client = self.mutation_client(ctx).await?;
        let resp = client
            .delete_disk_snapshot()
            .disk_snapshot_name(snapshot_name)
            .send()
            .await
            .map_err(|e| map_lightsail_sdk_err("DeleteDiskSnapshot", &e))?;
        Ok(map_operations(resp.operations(), snapshot_name))
    }
}

#[async_trait]
impl LightsailClient for AwsLightsailClient {
    async fn get_regions(&self, ctx: &CloudCallContext) -> CoreResult<Vec<LightsailRegionInfo>> {
        let client = self.read_client(ctx).await?;
        let resp = client
            .get_regions()
            .include_availability_zones(true)
            .send()
            .await
            .map_err(|e| map_lightsail_sdk_err("GetRegions", &e))?;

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

    async fn get_bundles(&self, ctx: &CloudCallContext) -> CoreResult<Vec<LightsailBundleInfo>> {
        let client = self.read_client(ctx).await?;
        let mut out = Vec::new();
        let mut page_token: Option<String> = None;
        loop {
            let mut req = client.get_bundles().include_inactive(false);
            if let Some(ref tok) = page_token {
                req = req.page_token(tok);
            }
            let resp = req
                .send()
                .await
                .map_err(|e| map_lightsail_sdk_err("GetBundles", &e))?;
            for b in resp.bundles() {
                let platforms = b
                    .supported_platforms()
                    .iter()
                    .map(|p| match p {
                        SdkPlatform::Windows => "windows".to_string(),
                        _ => "linux".to_string(),
                    })
                    .collect();
                out.push(LightsailBundleInfo {
                    bundle_id: b.bundle_id().unwrap_or_default().to_string(),
                    name: b.name().unwrap_or_default().to_string(),
                    cpu_count: b.cpu_count().unwrap_or(1).max(1),
                    ram_size_gb: f64::from(b.ram_size_in_gb().unwrap_or(0.5)),
                    disk_size_gb: b.disk_size_in_gb().unwrap_or(20).max(1),
                    power: b.power().unwrap_or(0),
                    price_usd: f64::from(b.price().unwrap_or(0.0)),
                    transfer_per_month_gb: b.transfer_per_month_in_gb().unwrap_or(0).max(0),
                    public_ipv4_count: b.public_ipv4_address_count().unwrap_or(1).max(0),
                    supported_platforms: platforms,
                    is_active: b.is_active().unwrap_or(true),
                });
            }
            match resp.next_page_token() {
                Some(next) if !next.is_empty() => page_token = Some(next.to_string()),
                _ => break,
            }
        }
        Ok(out)
    }

    async fn get_blueprints(
        &self,
        ctx: &CloudCallContext,
    ) -> CoreResult<Vec<LightsailBlueprintInfo>> {
        let client = self.read_client(ctx).await?;
        let mut out = Vec::new();
        let mut page_token: Option<String> = None;
        loop {
            let mut req = client.get_blueprints().include_inactive(false);
            if let Some(ref tok) = page_token {
                req = req.page_token(tok);
            }
            let resp = req
                .send()
                .await
                .map_err(|e| map_lightsail_sdk_err("GetBlueprints", &e))?;
            for bp in resp.blueprints() {
                let platform = match bp.platform() {
                    Some(SdkPlatform::Windows) => InstancePlatform::Windows,
                    _ => InstancePlatform::Linux,
                };
                out.push(LightsailBlueprintInfo {
                    blueprint_id: bp.blueprint_id().unwrap_or_default().to_string(),
                    name: bp.name().unwrap_or_default().to_string(),
                    platform,
                    blueprint_type: bp
                        .r#type()
                        .map(|t| t.as_str().to_ascii_lowercase())
                        .unwrap_or_else(|| "os".to_string()),
                    min_power: bp.min_power().unwrap_or(0),
                    is_active: bp.is_active().unwrap_or(true),
                });
            }
            match resp.next_page_token() {
                Some(next) if !next.is_empty() => page_token = Some(next.to_string()),
                _ => break,
            }
        }
        Ok(out)
    }

    async fn get_instances(
        &self,
        ctx: &CloudCallContext,
    ) -> CoreResult<Vec<LightsailInstanceInfo>> {
        let client = self.read_client(ctx).await?;
        let mut out = Vec::new();
        let mut page_token: Option<String> = None;
        loop {
            let mut req = client.get_instances();
            if let Some(ref tok) = page_token {
                req = req.page_token(tok);
            }
            let resp = req
                .send()
                .await
                .map_err(|e| map_lightsail_sdk_err("GetInstances", &e))?;
            for inst in resp.instances() {
                if let Some(mapped) = map_sdk_instance(inst, self.effective_region(ctx)) {
                    out.push(mapped);
                }
            }
            match resp.next_page_token() {
                Some(next) if !next.is_empty() => page_token = Some(next.to_string()),
                _ => break,
            }
        }
        Ok(out)
    }

    async fn get_instance(
        &self,
        ctx: &CloudCallContext,
        name: &str,
    ) -> CoreResult<Option<LightsailInstanceInfo>> {
        let client = self.read_client(ctx).await?;
        match client.get_instance().instance_name(name).send().await {
            Ok(resp) => Ok(resp
                .instance()
                .and_then(|inst| map_sdk_instance(inst, self.effective_region(ctx)))),
            Err(err) => {
                if is_lightsail_not_found(&err) {
                    Ok(None)
                } else {
                    Err(map_lightsail_sdk_err("GetInstance", &err))
                }
            }
        }
    }

    async fn get_instance_state(
        &self,
        ctx: &CloudCallContext,
        name: &str,
    ) -> CoreResult<InstancePowerState> {
        let client = self.read_client(ctx).await?;
        let resp = client
            .get_instance_state()
            .instance_name(name)
            .send()
            .await
            .map_err(|e| map_lightsail_sdk_err("GetInstanceState", &e))?;
        Ok(map_power_state(resp.state().and_then(|s| s.name())))
    }

    async fn get_instance_port_states(
        &self,
        ctx: &CloudCallContext,
        name: &str,
    ) -> CoreResult<Vec<LightsailPortInfo>> {
        let client = self.read_client(ctx).await?;
        let resp = client
            .get_instance_port_states()
            .instance_name(name)
            .send()
            .await
            .map_err(|e| map_lightsail_sdk_err("GetInstancePortStates", &e))?;
        Ok(resp
            .port_states()
            .iter()
            .map(|p| {
                let mut cidrs = p.cidrs().to_vec();
                cidrs.extend(p.ipv6_cidrs().iter().cloned());
                LightsailPortInfo {
                    protocol: p
                        .protocol()
                        .map(|pr| pr.as_str().to_ascii_lowercase())
                        .unwrap_or_else(|| "tcp".to_string()),
                    from_port: p.from_port(),
                    to_port: p.to_port(),
                    cidrs,
                    cidr_list_aliases: p.cidr_list_aliases().to_vec(),
                }
            })
            .collect())
    }

    async fn get_instance_metric_data(
        &self,
        ctx: &CloudCallContext,
        instance_name: &str,
        metric_name: &str,
        start_time: DateTime<Utc>,
        end_time: DateTime<Utc>,
        period_seconds: i32,
    ) -> CoreResult<Vec<LightsailMetricDatapoint>> {
        let client = self.read_client(ctx).await?;
        let sdk_metric = SdkMetricName::from(metric_name);
        let sdk_start = aws_smithy_types::DateTime::from_secs(start_time.timestamp());
        let sdk_end = aws_smithy_types::DateTime::from_secs(end_time.timestamp());
        let resp = client
            .get_instance_metric_data()
            .instance_name(instance_name)
            .metric_name(sdk_metric)
            .period(period_seconds)
            .start_time(sdk_start)
            .end_time(sdk_end)
            .unit(SdkMetricUnit::Bytes)
            .statistics(SdkMetricStatistic::Sum)
            .send()
            .await
            .map_err(|e| map_lightsail_sdk_err("GetInstanceMetricData", &e))?;

        Ok(resp
            .metric_data()
            .iter()
            .filter_map(|dp| {
                let ts = dp
                    .timestamp()
                    .and_then(|t| DateTime::from_timestamp(t.secs(), t.subsec_nanos()))?;
                Some(LightsailMetricDatapoint {
                    timestamp: ts,
                    sum: dp.sum(),
                    unit: dp
                        .unit()
                        .map(|u| u.as_str().to_string())
                        .unwrap_or_else(|| "Bytes".to_string()),
                })
            })
            .collect())
    }

    async fn get_operations_for_resource(
        &self,
        ctx: &CloudCallContext,
        resource_name: &str,
    ) -> CoreResult<Vec<LightsailOperationInfo>> {
        let client = self.read_client(ctx).await?;
        let mut out = Vec::new();
        let mut page_token: Option<String> = None;
        loop {
            let mut req = client
                .get_operations_for_resource()
                .resource_name(resource_name);
            if let Some(ref tok) = page_token {
                req = req.page_token(tok);
            }
            let resp = req
                .send()
                .await
                .map_err(|e| map_lightsail_sdk_err("GetOperationsForResource", &e))?;
            out.extend(map_operations(resp.operations(), resource_name));
            match resp.next_page_token() {
                Some(next) if !next.is_empty() => page_token = Some(next.to_string()),
                _ => break,
            }
        }
        Ok(out)
    }

    async fn get_operation(
        &self,
        ctx: &CloudCallContext,
        operation_id: &str,
    ) -> CoreResult<LightsailOperationInfo> {
        let client = self.read_client(ctx).await?;
        let resp = client
            .get_operation()
            .operation_id(operation_id)
            .send()
            .await
            .map_err(|e| map_lightsail_sdk_err("GetOperation", &e))?;
        let op = resp.operation().ok_or_else(|| {
            CoreError::new(
                ErrorCode::NotFound,
                format!("Lightsail operation {operation_id} not found"),
            )
        })?;
        Ok(map_single_operation(op, ""))
    }

    async fn get_instance_access_details(
        &self,
        ctx: &CloudCallContext,
        instance_name: &str,
        protocol: &str,
    ) -> CoreResult<LightsailAccessDetails> {
        let client = self.read_client(ctx).await?;
        let sdk_proto = if protocol.eq_ignore_ascii_case("rdp") {
            SdkAccessProtocol::Rdp
        } else {
            SdkAccessProtocol::Ssh
        };
        let resp = client
            .get_instance_access_details()
            .instance_name(instance_name)
            .protocol(sdk_proto)
            .send()
            .await
            .map_err(|e| map_lightsail_sdk_err("GetInstanceAccessDetails", &e))?;

        let details = resp.access_details().ok_or_else(|| {
            CoreError::new(
                ErrorCode::InternalError,
                "Lightsail GetInstanceAccessDetails omitted access_details",
            )
        })?;
        Ok(LightsailAccessDetails {
            protocol: details
                .protocol()
                .map(|p| p.as_str().to_ascii_lowercase())
                .unwrap_or_else(|| protocol.to_ascii_lowercase()),
            username: details.username().map(ToString::to_string),
            ip_address: details.ip_address().and_then(|s| s.parse::<IpAddr>().ok()),
            private_key: details.private_key().map(|s| Zeroizing::new(s.to_string())),
            cert_key: details.cert_key().map(ToString::to_string),
            password: details.password().map(|s| Zeroizing::new(s.to_string())),
            password_ciphertext: details
                .password_data()
                .and_then(|pd| pd.ciphertext())
                .map(ToString::to_string),
            key_pair_name: details
                .password_data()
                .and_then(|pd| pd.key_pair_name())
                .map(ToString::to_string),
            expires_at: details
                .expires_at()
                .and_then(|dt| DateTime::from_timestamp(dt.secs(), dt.subsec_nanos())),
        })
    }

    async fn create_instances(
        &self,
        ctx: &CloudCallContext,
        spec: &CreateLightsailInstanceSpec,
    ) -> CoreResult<Vec<LightsailOperationInfo>> {
        let client = self.mutation_client(ctx).await?;
        let mut req = client
            .create_instances()
            .instance_names(&spec.instance_name)
            .availability_zone(&spec.availability_zone)
            .blueprint_id(&spec.blueprint_id)
            .bundle_id(&spec.bundle_id)
            .ip_address_type(to_sdk_ip_type(spec.ip_address_type))
            .set_tags(Some(to_sdk_tags(&spec.tags)));

        if let Some(ref kp) = spec.key_pair_name {
            req = req.key_pair_name(kp);
        }
        if let Some(ref ud) = spec.user_data {
            req = req.user_data(ud);
        }

        let resp = req
            .send()
            .await
            .map_err(|e| map_lightsail_sdk_err("CreateInstances", &e))?;
        Ok(map_operations(resp.operations(), &spec.instance_name))
    }

    async fn delete_instance(
        &self,
        ctx: &CloudCallContext,
        instance_name: &str,
        force_delete_add_ons: bool,
    ) -> CoreResult<Vec<LightsailOperationInfo>> {
        let client = self.mutation_client(ctx).await?;
        let resp = client
            .delete_instance()
            .instance_name(instance_name)
            .force_delete_add_ons(force_delete_add_ons)
            .send()
            .await
            .map_err(|e| map_lightsail_sdk_err("DeleteInstance", &e))?;
        Ok(map_operations(resp.operations(), instance_name))
    }

    async fn start_instance(
        &self,
        ctx: &CloudCallContext,
        instance_name: &str,
    ) -> CoreResult<Vec<LightsailOperationInfo>> {
        let client = self.mutation_client(ctx).await?;
        let resp = client
            .start_instance()
            .instance_name(instance_name)
            .send()
            .await
            .map_err(|e| map_lightsail_sdk_err("StartInstance", &e))?;
        Ok(map_operations(resp.operations(), instance_name))
    }

    async fn stop_instance(
        &self,
        ctx: &CloudCallContext,
        instance_name: &str,
    ) -> CoreResult<Vec<LightsailOperationInfo>> {
        let client = self.mutation_client(ctx).await?;
        let resp = client
            .stop_instance()
            .instance_name(instance_name)
            .send()
            .await
            .map_err(|e| map_lightsail_sdk_err("StopInstance", &e))?;
        Ok(map_operations(resp.operations(), instance_name))
    }

    async fn reboot_instance(
        &self,
        ctx: &CloudCallContext,
        instance_name: &str,
    ) -> CoreResult<Vec<LightsailOperationInfo>> {
        let client = self.mutation_client(ctx).await?;
        let resp = client
            .reboot_instance()
            .instance_name(instance_name)
            .send()
            .await
            .map_err(|e| map_lightsail_sdk_err("RebootInstance", &e))?;
        Ok(map_operations(resp.operations(), instance_name))
    }

    async fn set_ip_address_type(
        &self,
        ctx: &CloudCallContext,
        resource_name: &str,
        ip_address_type: IpAddressType,
    ) -> CoreResult<Vec<LightsailOperationInfo>> {
        let client = self.mutation_client(ctx).await?;
        let resp = client
            .set_ip_address_type()
            .resource_type(aws_sdk_lightsail::types::ResourceType::Instance)
            .resource_name(resource_name)
            .ip_address_type(to_sdk_ip_type(ip_address_type))
            .send()
            .await
            .map_err(|e| map_lightsail_sdk_err("SetIpAddressType", &e))?;
        Ok(map_operations(resp.operations(), resource_name))
    }

    async fn put_instance_public_ports(
        &self,
        ctx: &CloudCallContext,
        instance_name: &str,
        ports: &[LightsailPortInfo],
    ) -> CoreResult<Vec<LightsailOperationInfo>> {
        let client = self.mutation_client(ctx).await?;
        let sdk_ports: Vec<SdkPortInfo> = ports
            .iter()
            .map(|p| {
                let mut b = SdkPortInfo::builder()
                    .from_port(p.from_port)
                    .to_port(p.to_port)
                    .protocol(SdkNetworkProtocol::from(p.protocol.as_str()));
                for cidr in &p.cidrs {
                    if cidr.contains(':') {
                        b = b.ipv6_cidrs(cidr);
                    } else {
                        b = b.cidrs(cidr);
                    }
                }
                for alias in &p.cidr_list_aliases {
                    b = b.cidr_list_aliases(alias);
                }
                b.build()
            })
            .collect();

        let resp = client
            .put_instance_public_ports()
            .instance_name(instance_name)
            .set_port_infos(Some(sdk_ports))
            .send()
            .await
            .map_err(|e| map_lightsail_sdk_err("PutInstancePublicPorts", &e))?;
        Ok(resp
            .operation()
            .map(|op| vec![map_single_operation(op, instance_name)])
            .unwrap_or_default())
    }

    async fn allocate_static_ip(
        &self,
        ctx: &CloudCallContext,
        static_ip_name: &str,
    ) -> CoreResult<Vec<LightsailOperationInfo>> {
        let client = self.mutation_client(ctx).await?;
        let resp = client
            .allocate_static_ip()
            .static_ip_name(static_ip_name)
            .send()
            .await
            .map_err(|e| map_lightsail_sdk_err("AllocateStaticIp", &e))?;
        Ok(map_operations(resp.operations(), static_ip_name))
    }

    async fn attach_static_ip(
        &self,
        ctx: &CloudCallContext,
        static_ip_name: &str,
        instance_name: &str,
    ) -> CoreResult<Vec<LightsailOperationInfo>> {
        let client = self.mutation_client(ctx).await?;
        let resp = client
            .attach_static_ip()
            .static_ip_name(static_ip_name)
            .instance_name(instance_name)
            .send()
            .await
            .map_err(|e| map_lightsail_sdk_err("AttachStaticIp", &e))?;
        Ok(map_operations(resp.operations(), static_ip_name))
    }

    async fn detach_static_ip(
        &self,
        ctx: &CloudCallContext,
        static_ip_name: &str,
    ) -> CoreResult<Vec<LightsailOperationInfo>> {
        let client = self.mutation_client(ctx).await?;
        let resp = client
            .detach_static_ip()
            .static_ip_name(static_ip_name)
            .send()
            .await
            .map_err(|e| map_lightsail_sdk_err("DetachStaticIp", &e))?;
        Ok(map_operations(resp.operations(), static_ip_name))
    }

    async fn release_static_ip(
        &self,
        ctx: &CloudCallContext,
        static_ip_name: &str,
    ) -> CoreResult<Vec<LightsailOperationInfo>> {
        let client = self.mutation_client(ctx).await?;
        let resp = client
            .release_static_ip()
            .static_ip_name(static_ip_name)
            .send()
            .await
            .map_err(|e| map_lightsail_sdk_err("ReleaseStaticIp", &e))?;
        Ok(map_operations(resp.operations(), static_ip_name))
    }

    async fn create_key_pair(
        &self,
        ctx: &CloudCallContext,
        key_pair_name: &str,
        tags: &BTreeMap<String, String>,
    ) -> CoreResult<(String, Option<Zeroizing<String>>)> {
        let client = self.mutation_client(ctx).await?;
        let resp = client
            .create_key_pair()
            .key_pair_name(key_pair_name)
            .set_tags(Some(to_sdk_tags(tags)))
            .send()
            .await
            .map_err(|e| map_lightsail_sdk_err("CreateKeyPair", &e))?;
        let fp = resp
            .key_pair()
            .and_then(|kp| kp.fingerprint())
            .unwrap_or_default()
            .to_string();
        let priv_key = resp
            .private_key_base64()
            .map(|s| Zeroizing::new(s.to_string()));
        Ok((fp, priv_key))
    }

    async fn delete_key_pair(&self, ctx: &CloudCallContext, key_pair_name: &str) -> CoreResult<()> {
        let client = self.mutation_client(ctx).await?;
        client
            .delete_key_pair()
            .key_pair_name(key_pair_name)
            .send()
            .await
            .map_err(|e| map_lightsail_sdk_err("DeleteKeyPair", &e))?;
        Ok(())
    }

    async fn create_instance_snapshot(
        &self,
        ctx: &CloudCallContext,
        instance_name: &str,
        snapshot_name: &str,
        tags: &BTreeMap<String, String>,
    ) -> CoreResult<Vec<LightsailOperationInfo>> {
        let client = self.mutation_client(ctx).await?;
        let resp = client
            .create_instance_snapshot()
            .instance_name(instance_name)
            .instance_snapshot_name(snapshot_name)
            .set_tags(Some(to_sdk_tags(tags)))
            .send()
            .await
            .map_err(|e| map_lightsail_sdk_err("CreateInstanceSnapshot", &e))?;
        Ok(map_operations(resp.operations(), snapshot_name))
    }

    async fn delete_instance_snapshot(
        &self,
        ctx: &CloudCallContext,
        snapshot_name: &str,
    ) -> CoreResult<Vec<LightsailOperationInfo>> {
        let client = self.mutation_client(ctx).await?;
        let resp = client
            .delete_instance_snapshot()
            .instance_snapshot_name(snapshot_name)
            .send()
            .await
            .map_err(|e| map_lightsail_sdk_err("DeleteInstanceSnapshot", &e))?;
        Ok(map_operations(resp.operations(), snapshot_name))
    }

    async fn tag_resource(
        &self,
        ctx: &CloudCallContext,
        resource_name: &str,
        tags: &BTreeMap<String, String>,
    ) -> CoreResult<Vec<LightsailOperationInfo>> {
        let client = self.mutation_client(ctx).await?;
        let resp = client
            .tag_resource()
            .resource_name(resource_name)
            .set_tags(Some(to_sdk_tags(tags)))
            .send()
            .await
            .map_err(|e| map_lightsail_sdk_err("TagResource", &e))?;
        Ok(map_operations(resp.operations(), resource_name))
    }
}

#[async_trait]
impl CompanionInventorySource for AwsLightsailClient {
    async fn get_static_ips(&self, ctx: &CloudCallContext) -> CoreResult<Vec<DiscoveredStaticIp>> {
        let client = self.read_client(ctx).await?;
        let mut results = Vec::new();
        let mut page_token: Option<String> = None;
        loop {
            let mut req = client.get_static_ips();
            if let Some(ref tok) = page_token {
                req = req.page_token(tok);
            }
            let resp = req
                .send()
                .await
                .map_err(|e| map_lightsail_sdk_err("GetStaticIps", &e))?;
            for ip in resp.static_ips() {
                let Some(name) = ip.name() else { continue };
                let Some(ip_address) = ip.ip_address().and_then(|s| s.parse::<IpAddr>().ok())
                else {
                    continue;
                };
                let region = ip
                    .location()
                    .and_then(|l| l.region_name())
                    .map(|r| r.as_str().to_string())
                    .unwrap_or_else(|| self.effective_region(ctx).to_string());
                results.push(DiscoveredStaticIp {
                    name: name.to_string(),
                    arn: ip.arn().unwrap_or_default().to_string(),
                    region,
                    ip_address,
                    attached_to: ip.attached_to().map(ToString::to_string),
                    is_attached: ip.is_attached().unwrap_or(false),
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

    async fn get_disks(&self, ctx: &CloudCallContext) -> CoreResult<Vec<DiscoveredDisk>> {
        let client = self.read_client(ctx).await?;
        let mut results = Vec::new();
        let mut page_token: Option<String> = None;
        loop {
            let mut req = client.get_disks();
            if let Some(ref tok) = page_token {
                req = req.page_token(tok);
            }
            let resp = req
                .send()
                .await
                .map_err(|e| map_lightsail_sdk_err("GetDisks", &e))?;
            for disk in resp.disks() {
                let Some(name) = disk.name() else { continue };
                let region = disk
                    .location()
                    .and_then(|l| l.region_name())
                    .map(|r| r.as_str().to_string())
                    .unwrap_or_else(|| self.effective_region(ctx).to_string());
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

    async fn get_instance_snapshots(
        &self,
        ctx: &CloudCallContext,
    ) -> CoreResult<Vec<DiscoveredSnapshot>> {
        let client = self.read_client(ctx).await?;
        let mut results = Vec::new();
        let mut page_token: Option<String> = None;
        loop {
            let mut req = client.get_instance_snapshots();
            if let Some(ref tok) = page_token {
                req = req.page_token(tok);
            }
            let resp = req
                .send()
                .await
                .map_err(|e| map_lightsail_sdk_err("GetInstanceSnapshots", &e))?;
            for snap in resp.instance_snapshots() {
                let Some(name) = snap.name() else { continue };
                let region = snap
                    .location()
                    .and_then(|l| l.region_name())
                    .map(|r| r.as_str().to_string())
                    .unwrap_or_else(|| self.effective_region(ctx).to_string());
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

    async fn get_key_pairs(&self, ctx: &CloudCallContext) -> CoreResult<Vec<DiscoveredKeyPair>> {
        let client = self.read_client(ctx).await?;
        let mut results = Vec::new();
        let mut page_token: Option<String> = None;
        loop {
            let mut req = client.get_key_pairs();
            if let Some(ref tok) = page_token {
                req = req.page_token(tok);
            }
            let resp = req
                .send()
                .await
                .map_err(|e| map_lightsail_sdk_err("GetKeyPairs", &e))?;
            for kp in resp.key_pairs() {
                let Some(name) = kp.name() else { continue };
                let region = kp
                    .location()
                    .and_then(|l| l.region_name())
                    .map(|r| r.as_str().to_string())
                    .unwrap_or_else(|| self.effective_region(ctx).to_string());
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
}

fn to_sdk_ip_type(ip: IpAddressType) -> SdkIpAddressType {
    match ip {
        IpAddressType::Dualstack => SdkIpAddressType::Dualstack,
        IpAddressType::Ipv4 => SdkIpAddressType::Ipv4,
        IpAddressType::Ipv6 => SdkIpAddressType::Ipv6,
    }
}

fn to_sdk_tags(tags: &BTreeMap<String, String>) -> Vec<SdkTag> {
    tags.iter()
        .map(|(k, v)| SdkTag::builder().key(k).value(v).build())
        .collect()
}

fn map_sdk_tags(tags: &[SdkTag]) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    for tag in tags {
        if let Some(k) = tag.key() {
            map.insert(k.to_string(), tag.value().unwrap_or_default().to_string());
        }
    }
    map
}

fn map_power_state(name: Option<&str>) -> InstancePowerState {
    match name.map(str::to_ascii_lowercase).as_deref() {
        Some("pending") => InstancePowerState::Pending,
        Some("running") => InstancePowerState::Running,
        Some("stopping") => InstancePowerState::Stopping,
        Some("stopped") => InstancePowerState::Stopped,
        Some("rebooting") => InstancePowerState::Rebooting,
        Some("deleting") => InstancePowerState::Deleting,
        _ => InstancePowerState::Unknown,
    }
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
    let state = map_power_state(inst.state().and_then(|s| s.name()));
    let ip_address_type = match inst.ip_address_type() {
        Some(SdkIpAddressType::Ipv4) => IpAddressType::Ipv4,
        Some(SdkIpAddressType::Ipv6) => IpAddressType::Ipv6,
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
        tags: map_sdk_tags(inst.tags()),
    })
}

fn map_single_operation(op: &SdkOperation, fallback_resource: &str) -> LightsailOperationInfo {
    let created_at = op
        .created_at()
        .and_then(|dt| DateTime::from_timestamp(dt.secs(), dt.subsec_nanos()))
        .unwrap_or_else(Utc::now);
    LightsailOperationInfo {
        id: op.id().unwrap_or_default().to_string(),
        operation_type: op
            .operation_type()
            .map(|t| t.as_str().to_string())
            .unwrap_or_default(),
        status: op
            .status()
            .map(|s| s.as_str().to_string())
            .unwrap_or_else(|| "Started".to_string()),
        resource_name: op.resource_name().unwrap_or(fallback_resource).to_string(),
        created_at,
        error_code: op.error_code().map(ToString::to_string),
        error_details: op.error_details().map(ToString::to_string),
    }
}

fn map_operations(ops: &[SdkOperation], fallback_resource: &str) -> Vec<LightsailOperationInfo> {
    ops.iter()
        .map(|op| map_single_operation(op, fallback_resource))
        .collect()
}

fn is_lightsail_not_found<E>(err: &aws_sdk_lightsail::error::SdkError<E>) -> bool
where
    E: ProvideErrorMetadata,
{
    err.code()
        .is_some_and(|c| c.eq_ignore_ascii_case("NotFoundException"))
}

fn map_lightsail_sdk_err<E>(op: &str, err: &aws_sdk_lightsail::error::SdkError<E>) -> CoreError
where
    E: std::fmt::Display + ProvideErrorMetadata + LightsailRequestId,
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
        || upper.contains("INVALIDCLIENTTOKEN")
        || upper.contains("SIGNATUREDOESNOTMATCH")
        || upper.contains("EXPIREDTOKEN")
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
        core = core.with_aws_request_id(req_id);
    }
    core
}

#[cfg(test)]
mod tests {
    use super::*;
    use aws_sdk_lightsail::error::{ErrorMetadata, SdkError};
    use aws_sdk_lightsail::operation::start_instance::StartInstanceError;

    #[test]
    fn mutation_retry_policy_is_strictly_single_attempt() {
        assert_eq!(mutation_retry_config().max_attempts(), 1);
        assert_eq!(read_only_retry_config().max_attempts(), 4);
    }

    #[test]
    fn map_lightsail_sdk_err_extracts_message_and_classifies_state_errors() {
        let state_err = SdkError::service_error(
            StartInstanceError::generic(
                ErrorMetadata::builder()
                    .code("OperationFailureException")
                    .message("You cannot start an instance that is currently stopping.")
                    .build(),
            ),
            aws_smithy_runtime_api::http::Response::new(
                aws_smithy_runtime_api::http::StatusCode::try_from(400).unwrap(),
                aws_smithy_types::body::SdkBody::empty(),
            ),
        );
        let mapped = map_lightsail_sdk_err("StartInstance", &state_err);
        assert_eq!(mapped.code, ErrorCode::ResourceConflict);
        assert!(mapped
            .message
            .contains("You cannot start an instance that is currently stopping."));

        let invalid_err = SdkError::service_error(
            StartInstanceError::generic(
                ErrorMetadata::builder()
                    .code("InvalidInputException")
                    .message("The specified port range is invalid.")
                    .build(),
            ),
            aws_smithy_runtime_api::http::Response::new(
                aws_smithy_runtime_api::http::StatusCode::try_from(400).unwrap(),
                aws_smithy_types::body::SdkBody::empty(),
            ),
        );
        let mapped_invalid = map_lightsail_sdk_err("PutInstancePublicPorts", &invalid_err);
        assert_eq!(mapped_invalid.code, ErrorCode::ValidationError);
        assert!(mapped_invalid
            .message
            .contains("The specified port range is invalid."));

        let denied_err = SdkError::service_error(
            StartInstanceError::generic(
                ErrorMetadata::builder()
                    .code("AccessDeniedException")
                    .message("User is not authorized")
                    .build(),
            ),
            aws_smithy_runtime_api::http::Response::new(
                aws_smithy_runtime_api::http::StatusCode::try_from(403).unwrap(),
                aws_smithy_types::body::SdkBody::empty(),
            ),
        );
        let mapped_denied = map_lightsail_sdk_err("StartInstance", &denied_err);
        assert_eq!(mapped_denied.code, ErrorCode::ProviderAccessDenied);
        assert!(mapped_denied.message.contains("User is not authorized"));

        let timeout_err: SdkError<StartInstanceError> =
            SdkError::timeout_error("request timed out");
        let mapped_timeout = map_lightsail_sdk_err("StartInstance", &timeout_err);
        assert_eq!(mapped_timeout.code, ErrorCode::ProviderTimeout);
    }
}
