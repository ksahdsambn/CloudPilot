//! Task D05: Compute networking orchestration (`CF-05` / `VM-04`).
//!
//! Orchestrates:
//! - Static IPv4 lifecycle (`allocate_static_ip`, `attach_static_ip`, `detach_static_ip`, `migrate_static_ip`, `release_static_ip`)
//! - Persistent additional disks (`create_disk`, `attach_disk`, `detach_disk`, `delete_disk`)
//! - Dual-stack / IP address type transitions (`set_instance_ip_address_type`)
//!
//! Enforces C02 Mode B tenant/grant & resource ownership checks, dependency checks
//! (blocking release/deletion of attached resources without prior detach or explicit confirmation,
//! and surfacing active DNS binding hints), and single-attempt timeout reconciliation with zero sleep/backoff loops.

use async_trait::async_trait;
use chrono::{DateTime, Duration as ChronoDuration, Utc};
use cp_core::{
    AccountId, AuthPrincipal, AwsAccountId, Clock, CloudCallContext, CoreError, CoreResult,
    CredentialId, DiskId, ErrorCode, InstanceId, InstanceLifecycleState, IpAddressType,
    LightsailClient, LightsailInstanceInfo, LightsailOperationInfo, LightsailPortInfo, PageRequest,
    PaginationMeta, RequestId, ResourceKind, StaticIpId, UserAccountGrant, UserId,
};
use cp_db::repos::c02::C02Repo;
use cp_db::repos::d05::{
    CreateFirewallTemplateInput, D05Repo, DiskRecord, DnsBindingHint, FirewallRuleInput,
    FirewallTemplateRecord, InsertDiskInput, InsertStaticIpInput, InstanceNetworkTarget,
    StaticIpRecord,
};
use cp_providers::aws::credentials::MUTATION_TIMEOUT;
use cp_providers::aws::inventory::{CompanionInventorySource, DiscoveredStaticIp};
use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;
use std::time::Duration;
use uuid::Uuid;

use crate::authz::{
    authorize_principal_active, authorize_resource_action, not_found_no_oracle,
    resolve_server_side_owner, AuthzAction, PrincipalAuthzState, ResourceAuthzContext,
};

#[derive(Clone, Debug)]
pub struct AllocateStaticIpInput {
    pub account_id: AccountId,
    pub region: String,
    pub name: String,
    pub attach_instance_id: Option<InstanceId>,
    pub owner_user_id: Option<UserId>,
}

#[derive(Clone, Debug)]
pub struct CreateDiskInput {
    pub account_id: AccountId,
    pub region: String,
    pub availability_zone: Option<String>,
    pub name: String,
    pub size_gb: i32,
    pub is_auto_snapshot: bool,
    pub attach_instance_id: Option<InstanceId>,
    pub owner_user_id: Option<UserId>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct StaticIpActionOutcome {
    pub static_ip: StaticIpRecord,
    pub operation_id: Option<String>,
    pub reconciled_after_timeout: bool,
    pub idle_cost_warning: bool,
    pub dns_binding_hints: Vec<DnsBindingHint>,
    pub message: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct StaticIpMigrateOutcome {
    pub static_ip: StaticIpRecord,
    pub from_instance_id: Option<InstanceId>,
    pub to_instance_id: InstanceId,
    pub operation_id: Option<String>,
    pub reconciled_after_timeout: bool,
    pub dns_binding_hints: Vec<DnsBindingHint>,
    pub message: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DiskActionOutcome {
    pub disk: DiskRecord,
    pub operation_id: Option<String>,
    pub reconciled_after_timeout: bool,
    pub orphan_cost_warning: bool,
    pub message: String,
}

#[derive(Clone, Debug)]
pub struct DualStackUpdateOutcome {
    pub instance: InstanceNetworkTarget,
    pub operation_id: Option<String>,
    pub reconciled_after_timeout: bool,
}

/// Authoritative Lightsail private-network isolation boundary notice (`ID-02`, `CP-ID02-007`).
pub const HOST_PRIVATE_NETWORK_BOUNDARY_NOTICE: &str = "AWS Lightsail public firewalls filter ONLY traffic arriving via an instance's public IP and do NOT filter private-IP traffic between instances/databases in the same AWS account and region or peered VPCs. Use the host private-network default-deny firewall template on managed images to block non-essential RFC1918/private ingress at the OS level; note that when a tenant holds OS root/admin privileges, CloudPilot cannot guarantee host-level rules remain unmodified.";

/// Default host private-network ingress deny CIDRs for managed host firewall templates (`ID-02`).
pub const HOST_PRIVATE_DENY_INGRESS_CIDRS: &[&str] = &[
    "10.0.0.0/8",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "100.64.0.0/10",
    "fc00::/7",
];

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct HostPrivateFirewallTemplate {
    pub name: String,
    pub description: String,
    pub default_deny_private_ingress: bool,
    pub blocked_private_cidrs: Vec<String>,
    pub nftables_snippet: String,
    pub private_network_notice: String,
    pub public_rules: Vec<FirewallRuleInput>,
}

/// Built-in default-deny host private-network firewall template (`ID-02` / `CP-ID02-007`).
#[must_use]
pub fn default_host_private_network_deny_template() -> HostPrivateFirewallTemplate {
    let blocked: Vec<String> = HOST_PRIVATE_DENY_INGRESS_CIDRS
        .iter()
        .map(|s| (*s).to_string())
        .collect();
    let nftables_snippet = [
        "table inet cloudpilot_host_guard {",
        "  chain input {",
        "    type filter hook input priority 0; policy accept;",
        "    iifname \"lo\" accept",
        "    ct state established,related accept",
        "    ip saddr { 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 100.64.0.0/10 } drop",
        "    ip6 saddr fc00::/7 drop",
        "  }",
        "}",
    ]
    .join("\n");

    HostPrivateFirewallTemplate {
        name: "system-host-private-network-default-deny".to_string(),
        description: format!(
            "Managed host OS firewall preset denying non-essential private-subnet ingress. {HOST_PRIVATE_NETWORK_BOUNDARY_NOTICE}"
        ),
        default_deny_private_ingress: true,
        blocked_private_cidrs: blocked,
        nftables_snippet,
        private_network_notice: HOST_PRIVATE_NETWORK_BOUNDARY_NOTICE.to_string(),
        public_rules: vec![FirewallRuleInput {
            protocol: "tcp".to_string(),
            from_port: 22,
            to_port: 22,
            cidrs: vec!["0.0.0.0/0".to_string()],
            ipv6_cidrs: Vec::new(),
            cidr_list_aliases: Vec::new(),
        }],
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct InstanceFirewallState {
    pub instance_id: InstanceId,
    pub rules: Vec<FirewallRuleInput>,
    pub verified_at: DateTime<Utc>,
    pub version: i64,
    pub sync_state: String,
    pub private_network_notice: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct FirewallUpdateOutcome {
    pub instance_id: InstanceId,
    pub rules: Vec<FirewallRuleInput>,
    pub verified_at: DateTime<Utc>,
    pub version: i64,
    pub operation_id: Option<String>,
    pub reconciled_after_timeout: bool,
    pub preserved_unselected_count: usize,
    pub private_network_notice: String,
}

/// Optional cloud disk mutation provider (`lightsail:CreateDisk`, `AttachDisk`, `DetachDisk`, `DeleteDisk`).
#[async_trait]
pub trait DiskMutationClient: Send + Sync {
    async fn create_disk(
        &self,
        ctx: &CloudCallContext,
        disk_name: &str,
        availability_zone: &str,
        size_gb: i32,
        tags: &BTreeMap<String, String>,
    ) -> CoreResult<Vec<LightsailOperationInfo>>;

    async fn attach_disk(
        &self,
        ctx: &CloudCallContext,
        disk_name: &str,
        instance_name: &str,
        disk_path: &str,
    ) -> CoreResult<Vec<LightsailOperationInfo>>;

    async fn detach_disk(
        &self,
        ctx: &CloudCallContext,
        disk_name: &str,
    ) -> CoreResult<Vec<LightsailOperationInfo>>;

    async fn delete_disk(
        &self,
        ctx: &CloudCallContext,
        disk_name: &str,
        force_delete_add_ons: bool,
    ) -> CoreResult<Vec<LightsailOperationInfo>>;
}

pub struct ComputeNetworkService {
    repo: D05Repo,
    c02_repo: C02Repo,
    lightsail: Arc<dyn LightsailClient>,
    companions: Option<Arc<dyn CompanionInventorySource>>,
    disk_client: Option<Arc<dyn DiskMutationClient>>,
    clock: Arc<dyn Clock>,
    mutation_timeout: Duration,
}

impl std::fmt::Debug for ComputeNetworkService {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ComputeNetworkService")
            .field("has_companions", &self.companions.is_some())
            .field("has_disk_client", &self.disk_client.is_some())
            .field("mutation_timeout", &self.mutation_timeout)
            .finish()
    }
}

impl ComputeNetworkService {
    #[must_use]
    pub fn new(
        repo: D05Repo,
        c02_repo: C02Repo,
        lightsail: Arc<dyn LightsailClient>,
        clock: Arc<dyn Clock>,
    ) -> Self {
        Self {
            repo,
            c02_repo,
            lightsail,
            companions: None,
            disk_client: None,
            clock,
            mutation_timeout: MUTATION_TIMEOUT,
        }
    }

    #[must_use]
    pub fn with_companions(mut self, companions: Arc<dyn CompanionInventorySource>) -> Self {
        self.companions = Some(companions);
        self
    }

    #[must_use]
    pub fn with_disk_client(mut self, disk_client: Arc<dyn DiskMutationClient>) -> Self {
        self.disk_client = Some(disk_client);
        self
    }

    #[must_use]
    pub fn with_mutation_timeout(mut self, timeout: Duration) -> Self {
        self.mutation_timeout = timeout;
        self
    }

    #[must_use]
    pub fn repo(&self) -> &D05Repo {
        &self.repo
    }

    #[must_use]
    pub fn c02_repo(&self) -> &C02Repo {
        &self.c02_repo
    }

    #[must_use]
    pub fn clock(&self) -> &Arc<dyn Clock> {
        &self.clock
    }

    pub async fn list_static_ips(
        &self,
        principal: &AuthPrincipal,
        page: &PageRequest,
        account_id: Option<AccountId>,
        region: Option<&str>,
    ) -> CoreResult<(Vec<StaticIpRecord>, PaginationMeta)> {
        self.repo
            .list_static_ips(principal, page, account_id, region)
            .await
    }

    pub async fn get_static_ip(
        &self,
        principal: &AuthPrincipal,
        id: StaticIpId,
    ) -> CoreResult<StaticIpRecord> {
        self.repo
            .get_static_ip(principal, id)
            .await?
            .ok_or_else(not_found_no_oracle)
    }

    pub async fn list_disks(
        &self,
        principal: &AuthPrincipal,
        page: &PageRequest,
        account_id: Option<AccountId>,
        region: Option<&str>,
    ) -> CoreResult<(Vec<DiskRecord>, PaginationMeta)> {
        self.repo
            .list_disks(principal, page, account_id, region)
            .await
    }

    pub async fn get_disk(&self, principal: &AuthPrincipal, id: DiskId) -> CoreResult<DiskRecord> {
        self.repo
            .get_disk(principal, id)
            .await?
            .ok_or_else(not_found_no_oracle)
    }

    pub async fn allocate_static_ip(
        &self,
        principal_state: &PrincipalAuthzState,
        input: AllocateStaticIpInput,
        request_id: &RequestId,
    ) -> CoreResult<StaticIpActionOutcome> {
        let now = self.clock.now_utc();
        let principal = &principal_state.principal;
        authorize_principal_active(principal, principal_state.expires_at, now)?;
        require_mutable_role(principal)?;

        let name = validate_resource_name("name", &input.name)?;
        let region = validate_non_empty("region", &input.region)?;

        let owner_user_id = resolve_server_side_owner(principal, input.owner_user_id, None)?;
        let grant = self
            .enforce_account_grant(
                principal,
                owner_user_id,
                input.account_id,
                &region,
                "static_ip",
                now,
            )
            .await?;

        let (aws_account_id, is_enabled) = self
            .repo
            .get_account_aws_id(principal, input.account_id)
            .await?
            .ok_or_else(|| CoreError::new(ErrorCode::NotFound, "cloud account not found"))?;
        if !is_enabled {
            return Err(CoreError::new(
                ErrorCode::ResourceConflict,
                "cloud account is disabled",
            ));
        }

        if let Some(existing) = self
            .repo
            .get_static_ip_by_name(principal, input.account_id, &region, &name)
            .await?
        {
            return Err(CoreError::new(
                ErrorCode::ResourceConflict,
                format!("static IP '{name}' already exists in region {region}"),
            )
            .with_detail("existing_static_ip_id", existing.id.0.to_string()));
        }

        // Validate optional attach target BEFORE making any cloud call.
        let attach_target = if let Some(inst_id) = input.attach_instance_id {
            let inst = self
                .validate_instance_for_static_ip(
                    principal_state,
                    grant.as_ref(),
                    inst_id,
                    input.account_id,
                    &region,
                    now,
                )
                .await?;
            Some(inst)
        } else {
            None
        };

        let ctx = build_cloud_ctx(input.account_id, &aws_account_id, &region, request_id);

        // Single-attempt AllocateStaticIp + timeout reconciliation.
        let (alloc_ops, mut reconciled) = self
            .call_static_ip_mutation_with_reconcile(
                &ctx,
                "AllocateStaticIp",
                &name,
                None,
                Some(true),
                None,
                self.lightsail.allocate_static_ip(&ctx, &name),
            )
            .await?;

        let mut discovered = self.lookup_static_ip(&ctx, &name).await?;
        let mut attached_id: Option<InstanceId> = None;

        if let Some(ref target) = attach_target {
            let (attach_ops, attach_reconciled) = self
                .call_static_ip_mutation_with_reconcile(
                    &ctx,
                    "AttachStaticIp",
                    &name,
                    Some(&target.cloud_name),
                    Some(true),
                    Some(true),
                    self.lightsail
                        .attach_static_ip(&ctx, &name, &target.cloud_name),
                )
                .await?;
            reconciled |= attach_reconciled;
            let _ = attach_ops;
            attached_id = Some(target.id);
            discovered = self.lookup_static_ip(&ctx, &name).await?;
        }

        let ip_address = if let Some(ref d) = discovered {
            d.ip_address
        } else if let Some(ref target) = attach_target {
            self.lightsail
                .get_instance(&ctx, &target.cloud_name)
                .await?
                .and_then(|i| i.public_ipv4)
                .unwrap_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED))
        } else {
            IpAddr::V4(Ipv4Addr::UNSPECIFIED)
        };
        let arn = discovered
            .as_ref()
            .map(|d| d.arn.clone())
            .filter(|a| !a.is_empty())
            .or_else(|| {
                Some(format!(
                    "arn:aws:lightsail:{region}:{aws_account_id}:StaticIp/{name}"
                ))
            });

        let record = self
            .repo
            .insert_static_ip(
                principal,
                InsertStaticIpInput {
                    tenant_user_id: owner_user_id,
                    cloud_account_id: input.account_id,
                    region,
                    cloud_name: name,
                    arn,
                    ip_address,
                    attached_instance_id: attached_id,
                    synced_at: now,
                },
            )
            .await?;

        let idle_cost_warning = record.is_idle;
        let dns_hints = record.dns_binding_hints.clone();
        let op_id = alloc_ops.first().map(|o| o.id.clone());
        let message = if idle_cost_warning {
            "Static IP allocated (unattached; idle static IPs accrue AWS hourly charges)"
                .to_string()
        } else {
            "Static IP allocated and attached".to_string()
        };

        Ok(StaticIpActionOutcome {
            static_ip: record,
            operation_id: op_id,
            reconciled_after_timeout: reconciled,
            idle_cost_warning,
            dns_binding_hints: dns_hints,
            message,
        })
    }

    pub async fn attach_static_ip(
        &self,
        principal_state: &PrincipalAuthzState,
        static_ip_id: StaticIpId,
        target_instance_id: InstanceId,
        request_id: &RequestId,
    ) -> CoreResult<StaticIpActionOutcome> {
        let now = self.clock.now_utc();
        let principal = &principal_state.principal;
        authorize_principal_active(principal, principal_state.expires_at, now)?;
        require_mutable_role(principal)?;

        let sip = self.get_static_ip(principal, static_ip_id).await?;
        if sip.lifecycle_state == "released" {
            return Err(CoreError::new(
                ErrorCode::ResourceConflict,
                "static IP has already been released",
            ));
        }
        if let Some(current_inst) = sip.attached_instance_id {
            if current_inst == target_instance_id {
                return Ok(StaticIpActionOutcome {
                    idle_cost_warning: sip.is_idle,
                    dns_binding_hints: sip.dns_binding_hints.clone(),
                    static_ip: sip,
                    operation_id: None,
                    reconciled_after_timeout: false,
                    message: "Static IP is already attached to target instance".to_string(),
                });
            }
            return Err(CoreError::new(
                ErrorCode::ResourceConflict,
                "static IP is currently attached to another instance; detach or use migrate",
            )
            .with_detail("attached_instance_id", current_inst.0.to_string()));
        }

        let owner = sip.tenant_user_id.unwrap_or(principal.user_id);
        let grant = self
            .enforce_account_grant(
                principal,
                owner,
                sip.cloud_account_id,
                &sip.region,
                "static_ip",
                now,
            )
            .await?;

        let target = self
            .validate_instance_for_static_ip(
                principal_state,
                grant.as_ref(),
                target_instance_id,
                sip.cloud_account_id,
                &sip.region,
                now,
            )
            .await?;

        let ctx = build_cloud_ctx(
            sip.cloud_account_id,
            &sip.aws_account_id,
            &sip.region,
            request_id,
        );
        let (ops, reconciled) = self
            .call_static_ip_mutation_with_reconcile(
                &ctx,
                "AttachStaticIp",
                &sip.cloud_name,
                Some(&target.cloud_name),
                Some(true),
                Some(true),
                self.lightsail
                    .attach_static_ip(&ctx, &sip.cloud_name, &target.cloud_name),
            )
            .await?;

        let updated_ip = self
            .lookup_static_ip(&ctx, &sip.cloud_name)
            .await?
            .map(|d| d.ip_address);

        let record = self
            .repo
            .mark_static_ip_attached(principal, sip.id, target.id, updated_ip, now)
            .await?;
        let dns_hints = record.dns_binding_hints.clone();

        Ok(StaticIpActionOutcome {
            static_ip: record,
            operation_id: ops.first().map(|o| o.id.clone()),
            reconciled_after_timeout: reconciled,
            idle_cost_warning: false,
            dns_binding_hints: dns_hints,
            message: "Static IP attached to instance".to_string(),
        })
    }

    pub async fn detach_static_ip(
        &self,
        principal_state: &PrincipalAuthzState,
        static_ip_id: StaticIpId,
        request_id: &RequestId,
    ) -> CoreResult<StaticIpActionOutcome> {
        let now = self.clock.now_utc();
        let principal = &principal_state.principal;
        authorize_principal_active(principal, principal_state.expires_at, now)?;
        require_mutable_role(principal)?;

        let sip = self.get_static_ip(principal, static_ip_id).await?;
        if sip.lifecycle_state == "released" {
            return Err(CoreError::new(
                ErrorCode::ResourceConflict,
                "static IP has already been released",
            ));
        }
        let Some(attached_inst_id) = sip.attached_instance_id else {
            return Err(CoreError::new(
                ErrorCode::ResourceConflict,
                "static IP is not currently attached to any instance",
            ));
        };

        let owner = sip.tenant_user_id.unwrap_or(principal.user_id);
        let grant = self
            .enforce_account_grant(
                principal,
                owner,
                sip.cloud_account_id,
                &sip.region,
                "static_ip",
                now,
            )
            .await?;
        let inst = self
            .repo
            .get_instance_network_target(principal, attached_inst_id)
            .await?
            .ok_or_else(not_found_no_oracle)?;
        let res_ctx = to_resource_authz_ctx(&inst);
        authorize_resource_action(
            principal_state,
            grant.as_ref(),
            Some(&res_ctx),
            AuthzAction::ManageStaticIp,
            now,
        )?;

        let ctx = build_cloud_ctx(
            sip.cloud_account_id,
            &sip.aws_account_id,
            &sip.region,
            request_id,
        );
        let (ops, reconciled) = self
            .call_static_ip_mutation_with_reconcile(
                &ctx,
                "DetachStaticIp",
                &sip.cloud_name,
                Some(&inst.cloud_name),
                Some(true),
                Some(false),
                self.lightsail.detach_static_ip(&ctx, &sip.cloud_name),
            )
            .await?;

        let new_dyn_ipv4 = self
            .lightsail
            .get_instance(&ctx, &inst.cloud_name)
            .await
            .ok()
            .flatten()
            .and_then(|i| i.public_ipv4);

        let record = self
            .repo
            .mark_static_ip_detached(principal, sip.id, "active", new_dyn_ipv4, now)
            .await?;
        let dns_hints = record.dns_binding_hints.clone();

        Ok(StaticIpActionOutcome {
            static_ip: record,
            operation_id: ops.first().map(|o| o.id.clone()),
            reconciled_after_timeout: reconciled,
            idle_cost_warning: true,
            dns_binding_hints: dns_hints,
            message: "Static IP detached; idle static IPs continue accruing AWS hourly charges"
                .to_string(),
        })
    }

    pub async fn migrate_static_ip(
        &self,
        principal_state: &PrincipalAuthzState,
        static_ip_id: StaticIpId,
        target_instance_id: InstanceId,
        request_id: &RequestId,
    ) -> CoreResult<StaticIpMigrateOutcome> {
        let now = self.clock.now_utc();
        let principal = &principal_state.principal;
        authorize_principal_active(principal, principal_state.expires_at, now)?;
        require_mutable_role(principal)?;

        let sip = self.get_static_ip(principal, static_ip_id).await?;
        if sip.lifecycle_state == "released" {
            return Err(CoreError::new(
                ErrorCode::ResourceConflict,
                "static IP has already been released",
            ));
        }

        let owner = sip.tenant_user_id.unwrap_or(principal.user_id);
        let grant = self
            .enforce_account_grant(
                principal,
                owner,
                sip.cloud_account_id,
                &sip.region,
                "static_ip",
                now,
            )
            .await?;

        let target = self
            .validate_instance_for_static_ip(
                principal_state,
                grant.as_ref(),
                target_instance_id,
                sip.cloud_account_id,
                &sip.region,
                now,
            )
            .await?;

        let from_instance_id = sip.attached_instance_id;
        if from_instance_id == Some(target.id) {
            return Ok(StaticIpMigrateOutcome {
                dns_binding_hints: sip.dns_binding_hints.clone(),
                static_ip: sip,
                from_instance_id,
                to_instance_id: target.id,
                operation_id: None,
                reconciled_after_timeout: false,
                message: "Static IP is already attached to target instance".to_string(),
            });
        }

        let ctx = build_cloud_ctx(
            sip.cloud_account_id,
            &sip.aws_account_id,
            &sip.region,
            request_id,
        );
        let mut reconciled = false;

        if let Some(src_inst_id) = from_instance_id {
            let src_inst = self
                .repo
                .get_instance_network_target(principal, src_inst_id)
                .await?
                .ok_or_else(not_found_no_oracle)?;
            let src_ctx = to_resource_authz_ctx(&src_inst);
            authorize_resource_action(
                principal_state,
                grant.as_ref(),
                Some(&src_ctx),
                AuthzAction::ManageStaticIp,
                now,
            )?;

            self.repo
                .mark_static_ip_migrating(principal, sip.id, now)
                .await?;

            let detach_res = self
                .call_static_ip_mutation_with_reconcile(
                    &ctx,
                    "DetachStaticIp",
                    &sip.cloud_name,
                    Some(&src_inst.cloud_name),
                    Some(true),
                    Some(false),
                    self.lightsail.detach_static_ip(&ctx, &sip.cloud_name),
                )
                .await;

            match detach_res {
                Ok((_, det_rec)) => {
                    reconciled |= det_rec;
                    let src_dyn_ip = self
                        .lightsail
                        .get_instance(&ctx, &src_inst.cloud_name)
                        .await
                        .ok()
                        .flatten()
                        .and_then(|i| i.public_ipv4);
                    // Persist intermediate detached state (`lifecycle_state = 'migrating'`) so partial failures can recover!
                    self.repo
                        .mark_static_ip_detached(principal, sip.id, "migrating", src_dyn_ip, now)
                        .await?;
                }
                Err(err) => {
                    return Err(err.with_detail(
                        "migration_recovery_state",
                        "detach phase failed before target attachment",
                    ));
                }
            }
        } else {
            self.repo
                .mark_static_ip_migrating(principal, sip.id, now)
                .await?;
        }

        let attach_res = self
            .call_static_ip_mutation_with_reconcile(
                &ctx,
                "AttachStaticIp",
                &sip.cloud_name,
                Some(&target.cloud_name),
                Some(true),
                Some(true),
                self.lightsail
                    .attach_static_ip(&ctx, &sip.cloud_name, &target.cloud_name),
            )
            .await;

        let (attach_ops, att_rec) = match attach_res {
            Ok(ok) => ok,
            Err(err) => {
                // DB preserves `attached_instance_id = None, lifecycle_state = 'migrating'` for recovery.
                return Err(err
                    .with_detail("migration_recovery_state", "detached_pending_attach")
                    .with_detail("static_ip_id", sip.id.0.to_string())
                    .with_detail("target_instance_id", target.id.0.to_string()));
            }
        };
        reconciled |= att_rec;

        let updated_ip = self
            .lookup_static_ip(&ctx, &sip.cloud_name)
            .await?
            .map(|d| d.ip_address);

        let record = self
            .repo
            .mark_static_ip_attached(principal, sip.id, target.id, updated_ip, now)
            .await?;
        let dns_hints = record.dns_binding_hints.clone();

        Ok(StaticIpMigrateOutcome {
            static_ip: record,
            from_instance_id,
            to_instance_id: target.id,
            operation_id: attach_ops.first().map(|o| o.id.clone()),
            reconciled_after_timeout: reconciled,
            dns_binding_hints: dns_hints,
            message: "Static IP migrated to target instance".to_string(),
        })
    }

    pub async fn release_static_ip(
        &self,
        principal_state: &PrincipalAuthzState,
        static_ip_id: StaticIpId,
        force_detach_confirmed: bool,
        request_id: &RequestId,
    ) -> CoreResult<StaticIpActionOutcome> {
        let now = self.clock.now_utc();
        let principal = &principal_state.principal;
        authorize_principal_active(principal, principal_state.expires_at, now)?;
        require_mutable_role(principal)?;

        let sip = self.get_static_ip(principal, static_ip_id).await?;
        if sip.lifecycle_state == "released" {
            return Err(CoreError::new(
                ErrorCode::ResourceConflict,
                "static IP has already been released",
            ));
        }

        let owner = sip.tenant_user_id.unwrap_or(principal.user_id);
        self.enforce_account_grant(
            principal,
            owner,
            sip.cloud_account_id,
            &sip.region,
            "static_ip",
            now,
        )
        .await?;

        let dns_hints = sip.dns_binding_hints.clone();
        let ctx = build_cloud_ctx(
            sip.cloud_account_id,
            &sip.aws_account_id,
            &sip.region,
            request_id,
        );
        let mut reconciled = false;

        if let Some(attached_inst_id) = sip.attached_instance_id {
            if !force_detach_confirmed {
                let mut err = CoreError::new(
                    ErrorCode::ResourceConflict,
                    "static IP is currently attached to an instance; detach first or confirm force_detach",
                )
                .with_detail("attached_instance_id", attached_inst_id.0.to_string());
                for hint in &dns_hints {
                    err = err.with_detail(
                        "dns_binding_hint",
                        format!("{} ({}, {})", hint.fqdn, hint.record_mode, hint.status),
                    );
                }
                return Err(err);
            }

            let inst = self
                .repo
                .get_instance_network_target(principal, attached_inst_id)
                .await?;
            let (_, det_rec) = self
                .call_static_ip_mutation_with_reconcile(
                    &ctx,
                    "DetachStaticIp",
                    &sip.cloud_name,
                    inst.as_ref().map(|i| i.cloud_name.as_str()),
                    Some(true),
                    Some(false),
                    self.lightsail.detach_static_ip(&ctx, &sip.cloud_name),
                )
                .await?;
            reconciled |= det_rec;
            let dyn_ip = if let Some(ref i) = inst {
                self.lightsail
                    .get_instance(&ctx, &i.cloud_name)
                    .await
                    .ok()
                    .flatten()
                    .and_then(|info| info.public_ipv4)
            } else {
                None
            };
            self.repo
                .mark_static_ip_detached(principal, sip.id, "releasing", dyn_ip, now)
                .await?;
        }

        let (ops, rel_rec) = self
            .call_static_ip_mutation_with_reconcile(
                &ctx,
                "ReleaseStaticIp",
                &sip.cloud_name,
                None,
                Some(false),
                None,
                self.lightsail.release_static_ip(&ctx, &sip.cloud_name),
            )
            .await?;
        reconciled |= rel_rec;

        let record = self
            .repo
            .mark_static_ip_released(principal, sip.id, now)
            .await?;

        Ok(StaticIpActionOutcome {
            static_ip: record,
            operation_id: ops.first().map(|o| o.id.clone()),
            reconciled_after_timeout: reconciled,
            idle_cost_warning: false,
            dns_binding_hints: dns_hints,
            message: "Static IP released".to_string(),
        })
    }

    pub async fn preflight_release_static_ip(
        &self,
        principal_state: &PrincipalAuthzState,
        static_ip_id: StaticIpId,
        force_detach_confirmed: bool,
    ) -> CoreResult<StaticIpRecord> {
        let now = self.clock.now_utc();
        let principal = &principal_state.principal;
        authorize_principal_active(principal, principal_state.expires_at, now)?;
        require_mutable_role(principal)?;

        let sip = self.get_static_ip(principal, static_ip_id).await?;
        if sip.lifecycle_state == "released" {
            return Err(CoreError::new(
                ErrorCode::ResourceConflict,
                "static IP has already been released",
            ));
        }

        let owner = sip.tenant_user_id.unwrap_or(principal.user_id);
        self.enforce_account_grant(
            principal,
            owner,
            sip.cloud_account_id,
            &sip.region,
            "static_ip",
            now,
        )
        .await?;

        if let Some(attached_inst_id) = sip.attached_instance_id {
            if !force_detach_confirmed {
                let mut err = CoreError::new(
                    ErrorCode::ResourceConflict,
                    "static IP is currently attached to an instance; detach first or confirm force_detach",
                )
                .with_detail("attached_instance_id", attached_inst_id.0.to_string());
                for hint in &sip.dns_binding_hints {
                    err = err.with_detail(
                        "dns_binding_hint",
                        format!("{} ({}, {})", hint.fqdn, hint.record_mode, hint.status),
                    );
                }
                return Err(err);
            }
        }
        Ok(sip)
    }

    pub async fn preflight_delete_disk(
        &self,
        principal_state: &PrincipalAuthzState,
        disk_id: DiskId,
        force_detach_confirmed: bool,
    ) -> CoreResult<DiskRecord> {
        let now = self.clock.now_utc();
        let principal = &principal_state.principal;
        authorize_principal_active(principal, principal_state.expires_at, now)?;
        require_mutable_role(principal)?;

        if self.disk_client.is_none() {
            return Err(CoreError::new(
                ErrorCode::MaintenanceMode,
                "disk cloud mutation provider is not configured; refusing unverified local-only mutation",
            ));
        }

        let disk = self.get_disk(principal, disk_id).await?;
        if disk.is_system_disk {
            return Err(CoreError::new(
                ErrorCode::ValidationError,
                "cannot delete a system disk directly",
            ));
        }
        if disk.state == "deleted" {
            return Err(CoreError::new(
                ErrorCode::ResourceConflict,
                "disk has already been deleted",
            ));
        }

        let owner = disk.tenant_user_id.unwrap_or(principal.user_id);
        self.enforce_account_grant(
            principal,
            owner,
            disk.cloud_account_id,
            &disk.region,
            "destroy",
            now,
        )
        .await?;

        if let Some(attached_inst_id) = disk.attached_instance_id {
            if !force_detach_confirmed {
                return Err(CoreError::new(
                    ErrorCode::ResourceConflict,
                    "disk is currently attached to an instance; detach first before deleting",
                )
                .with_detail("attached_instance_id", attached_inst_id.0.to_string()));
            }
        }

        Ok(disk)
    }

    pub async fn create_disk(
        &self,
        principal_state: &PrincipalAuthzState,
        input: CreateDiskInput,
        request_id: &RequestId,
    ) -> CoreResult<DiskActionOutcome> {
        let now = self.clock.now_utc();
        let principal = &principal_state.principal;
        authorize_principal_active(principal, principal_state.expires_at, now)?;
        require_mutable_role(principal)?;

        let disk_client = self.disk_client.as_ref().ok_or_else(|| {
            CoreError::new(
                ErrorCode::MaintenanceMode,
                "disk cloud mutation provider is not configured; refusing unverified local-only mutation",
            )
        })?;

        let name = validate_resource_name("name", &input.name)?;
        let region = validate_non_empty("region", &input.region)?;
        if !(8..=16384).contains(&input.size_gb) {
            return Err(CoreError::new(
                ErrorCode::ValidationError,
                "disk size_gb must be between 8 and 16384 GiB",
            )
            .with_detail("size_gb", "must be in 8..=16384"));
        }

        let owner_user_id = resolve_server_side_owner(principal, input.owner_user_id, None)?;
        let grant = self
            .enforce_account_grant(
                principal,
                owner_user_id,
                input.account_id,
                &region,
                "create",
                now,
            )
            .await?;

        let (aws_account_id, is_enabled) = self
            .repo
            .get_account_aws_id(principal, input.account_id)
            .await?
            .ok_or_else(|| CoreError::new(ErrorCode::NotFound, "cloud account not found"))?;
        if !is_enabled {
            return Err(CoreError::new(
                ErrorCode::ResourceConflict,
                "cloud account is disabled",
            ));
        }

        let attach_target = if let Some(inst_id) = input.attach_instance_id {
            let inst = self
                .validate_instance_for_disk(
                    principal_state,
                    grant.as_ref(),
                    inst_id,
                    input.account_id,
                    &region,
                    input.availability_zone.as_deref(),
                    now,
                )
                .await?;
            Some(inst)
        } else {
            None
        };

        let az = input
            .availability_zone
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string)
            .or_else(|| {
                attach_target
                    .as_ref()
                    .map(|i| i.availability_zone.clone())
                    .filter(|s| !s.is_empty())
            })
            .unwrap_or_else(|| format!("{region}a"));

        let ctx = build_cloud_ctx(input.account_id, &aws_account_id, &region, request_id);
        let mut tags = BTreeMap::new();
        tags.insert("ManagedBy".to_string(), "CloudPilot".to_string());
        tags.insert("OwnerID".to_string(), owner_user_id.0.to_string());

        let (ops, mut reconciled) = self
            .call_disk_mutation_with_reconcile(
                &ctx,
                "CreateDisk",
                &name,
                Some(true),
                None,
                disk_client.create_disk(&ctx, &name, &az, input.size_gb, &tags),
            )
            .await?;
        let mut op_id = ops.first().map(|o| o.id.clone());

        if let Some(ref target) = attach_target {
            let (att_ops, att_rec) = self
                .call_disk_mutation_with_reconcile(
                    &ctx,
                    "AttachDisk",
                    &name,
                    Some(true),
                    Some(true),
                    disk_client.attach_disk(&ctx, &name, &target.cloud_name, "/dev/xvdf"),
                )
                .await?;
            reconciled |= att_rec;
            if let Some(id) = att_ops.first().map(|o| o.id.clone()) {
                op_id = Some(id);
            }
        }

        let arn = Some(format!(
            "arn:aws:lightsail:{region}:{aws_account_id}:Disk/{name}"
        ));
        let disk = self
            .repo
            .insert_disk(
                principal,
                InsertDiskInput {
                    tenant_user_id: owner_user_id,
                    cloud_account_id: input.account_id,
                    region,
                    cloud_name: name,
                    arn,
                    size_gb: input.size_gb,
                    iops: None,
                    is_auto_snapshot: input.is_auto_snapshot,
                    attached_instance_id: attach_target.as_ref().map(|t| t.id),
                    synced_at: now,
                },
            )
            .await?;

        let orphan_cost_warning = disk.orphan_cost_warning;
        let message = if orphan_cost_warning {
            "Disk created (unattached; orphan disks continue accruing AWS storage charges)"
                .to_string()
        } else {
            "Disk created and attached".to_string()
        };

        Ok(DiskActionOutcome {
            disk,
            operation_id: op_id,
            reconciled_after_timeout: reconciled,
            orphan_cost_warning,
            message,
        })
    }

    pub async fn attach_disk(
        &self,
        principal_state: &PrincipalAuthzState,
        disk_id: DiskId,
        target_instance_id: InstanceId,
        disk_path: Option<&str>,
        request_id: &RequestId,
    ) -> CoreResult<DiskActionOutcome> {
        let now = self.clock.now_utc();
        let principal = &principal_state.principal;
        authorize_principal_active(principal, principal_state.expires_at, now)?;
        require_mutable_role(principal)?;

        let disk_client = self.disk_client.as_ref().ok_or_else(|| {
            CoreError::new(
                ErrorCode::MaintenanceMode,
                "disk cloud mutation provider is not configured; refusing unverified local-only mutation",
            )
        })?;

        let disk = self.get_disk(principal, disk_id).await?;
        if disk.is_system_disk {
            return Err(CoreError::new(
                ErrorCode::ValidationError,
                "cannot attach or re-attach a system disk",
            ));
        }
        if disk.state == "deleted" {
            return Err(CoreError::new(
                ErrorCode::ResourceConflict,
                "disk has already been deleted",
            ));
        }
        if let Some(current_inst) = disk.attached_instance_id {
            if current_inst == target_instance_id {
                return Ok(DiskActionOutcome {
                    orphan_cost_warning: false,
                    disk,
                    operation_id: None,
                    reconciled_after_timeout: false,
                    message: "Disk is already attached to target instance".to_string(),
                });
            }
            return Err(CoreError::new(
                ErrorCode::ResourceConflict,
                "disk is already attached to another instance; detach first",
            )
            .with_detail("attached_instance_id", current_inst.0.to_string()));
        }

        let owner = disk.tenant_user_id.unwrap_or(principal.user_id);
        let grant = self
            .enforce_account_grant_any(
                principal,
                owner,
                disk.cloud_account_id,
                &disk.region,
                &["static_ip", "create"],
                now,
            )
            .await?;

        let target = self
            .validate_instance_for_disk(
                principal_state,
                grant.as_ref(),
                target_instance_id,
                disk.cloud_account_id,
                &disk.region,
                None,
                now,
            )
            .await?;

        let ctx = build_cloud_ctx(
            disk.cloud_account_id,
            &disk.aws_account_id,
            &disk.region,
            request_id,
        );
        let path = disk_path.unwrap_or("/dev/xvdf");
        let (ops, reconciled) = self
            .call_disk_mutation_with_reconcile(
                &ctx,
                "AttachDisk",
                &disk.cloud_name,
                Some(true),
                Some(true),
                disk_client.attach_disk(&ctx, &disk.cloud_name, &target.cloud_name, path),
            )
            .await?;
        let op_id = ops.first().map(|o| o.id.clone());

        let updated = self
            .repo
            .mark_disk_attached(principal, disk.id, target.id, now)
            .await?;

        Ok(DiskActionOutcome {
            disk: updated,
            operation_id: op_id,
            reconciled_after_timeout: reconciled,
            orphan_cost_warning: false,
            message: "Disk attached to instance".to_string(),
        })
    }

    pub async fn detach_disk(
        &self,
        principal_state: &PrincipalAuthzState,
        disk_id: DiskId,
        request_id: &RequestId,
    ) -> CoreResult<DiskActionOutcome> {
        let now = self.clock.now_utc();
        let principal = &principal_state.principal;
        authorize_principal_active(principal, principal_state.expires_at, now)?;
        require_mutable_role(principal)?;

        let disk_client = self.disk_client.as_ref().ok_or_else(|| {
            CoreError::new(
                ErrorCode::MaintenanceMode,
                "disk cloud mutation provider is not configured; refusing unverified local-only mutation",
            )
        })?;

        let disk = self.get_disk(principal, disk_id).await?;
        if disk.is_system_disk {
            return Err(CoreError::new(
                ErrorCode::ValidationError,
                "cannot detach a system disk",
            ));
        }
        if disk.state == "deleted" {
            return Err(CoreError::new(
                ErrorCode::ResourceConflict,
                "disk has already been deleted",
            ));
        }
        let Some(attached_inst_id) = disk.attached_instance_id else {
            return Err(CoreError::new(
                ErrorCode::ResourceConflict,
                "disk is not currently attached to any instance",
            ));
        };

        let owner = disk.tenant_user_id.unwrap_or(principal.user_id);
        let grant = self
            .enforce_account_grant_any(
                principal,
                owner,
                disk.cloud_account_id,
                &disk.region,
                &["static_ip", "create", "destroy"],
                now,
            )
            .await?;

        let inst = self
            .repo
            .get_instance_network_target(principal, attached_inst_id)
            .await?
            .ok_or_else(not_found_no_oracle)?;
        let res_ctx = to_resource_authz_ctx(&inst);
        authorize_resource_action(
            principal_state,
            grant.as_ref(),
            Some(&res_ctx),
            AuthzAction::ManageStaticIp,
            now,
        )?;

        let ctx = build_cloud_ctx(
            disk.cloud_account_id,
            &disk.aws_account_id,
            &disk.region,
            request_id,
        );
        let (ops, reconciled) = self
            .call_disk_mutation_with_reconcile(
                &ctx,
                "DetachDisk",
                &disk.cloud_name,
                Some(true),
                Some(false),
                disk_client.detach_disk(&ctx, &disk.cloud_name),
            )
            .await?;
        let op_id = ops.first().map(|o| o.id.clone());

        let updated = self
            .repo
            .mark_disk_detached(principal, disk.id, now)
            .await?;
        let orphan_cost_warning = updated.orphan_cost_warning;

        Ok(DiskActionOutcome {
            disk: updated,
            operation_id: op_id,
            reconciled_after_timeout: reconciled,
            orphan_cost_warning,
            message: "Disk detached; unattached disks continue accruing AWS storage charges"
                .to_string(),
        })
    }

    pub async fn delete_disk(
        &self,
        principal_state: &PrincipalAuthzState,
        disk_id: DiskId,
        force_detach_confirmed: bool,
        request_id: &RequestId,
    ) -> CoreResult<DiskActionOutcome> {
        let now = self.clock.now_utc();
        let disk = self
            .preflight_delete_disk(principal_state, disk_id, force_detach_confirmed)
            .await?;
        let principal = &principal_state.principal;
        let disk_client = self.disk_client.as_ref().ok_or_else(|| {
            CoreError::new(
                ErrorCode::MaintenanceMode,
                "disk cloud mutation provider is not configured; refusing unverified local-only mutation",
            )
        })?;

        let ctx = build_cloud_ctx(
            disk.cloud_account_id,
            &disk.aws_account_id,
            &disk.region,
            request_id,
        );
        let mut reconciled = false;

        if disk.attached_instance_id.is_some() && force_detach_confirmed {
            let (_, det_rec) = self
                .call_disk_mutation_with_reconcile(
                    &ctx,
                    "DetachDisk",
                    &disk.cloud_name,
                    Some(true),
                    Some(false),
                    disk_client.detach_disk(&ctx, &disk.cloud_name),
                )
                .await?;
            reconciled |= det_rec;
            self.repo
                .mark_disk_detached(principal, disk.id, now)
                .await?;
        }

        let (ops, del_rec) = self
            .call_disk_mutation_with_reconcile(
                &ctx,
                "DeleteDisk",
                &disk.cloud_name,
                Some(false),
                None,
                disk_client.delete_disk(&ctx, &disk.cloud_name, false),
            )
            .await?;
        reconciled |= del_rec;
        let op_id = ops.first().map(|o| o.id.clone());

        let deleted = self.repo.mark_disk_deleted(principal, disk.id, now).await?;

        Ok(DiskActionOutcome {
            disk: deleted,
            operation_id: op_id,
            reconciled_after_timeout: reconciled,
            orphan_cost_warning: false,
            message: "Disk deleted".to_string(),
        })
    }

    pub async fn get_instance_firewall(
        &self,
        principal: &AuthPrincipal,
        instance_id: InstanceId,
        request_id: &RequestId,
    ) -> CoreResult<InstanceFirewallState> {
        let now = self.clock.now_utc();
        authorize_principal_active(principal, None, now)?;

        let inst = self
            .repo
            .get_instance_network_target(principal, instance_id)
            .await?
            .ok_or_else(not_found_no_oracle)?;
        let db_rules = self
            .repo
            .list_firewall_rules(principal, instance_id)
            .await?;
        let ctx = build_cloud_ctx(
            inst.cloud_account_id,
            &inst.aws_account_id,
            &inst.region,
            request_id,
        );

        let cloud_ports = match self
            .lightsail
            .get_instance_port_states(&ctx, &inst.cloud_name)
            .await
        {
            Ok(ports) => ports,
            Err(err)
                if matches!(
                    err.code,
                    ErrorCode::ResourceConflict | ErrorCode::ValidationError
                ) =>
            {
                let cached_rules: Vec<FirewallRuleInput> = db_rules
                    .iter()
                    .map(|r| FirewallRuleInput {
                        protocol: r.protocol.clone(),
                        from_port: r.from_port,
                        to_port: r.to_port,
                        cidrs: r.cidrs.clone(),
                        ipv6_cidrs: r.ipv6_cidrs.clone(),
                        cidr_list_aliases: r.cidr_list_aliases.clone(),
                    })
                    .collect();
                return Ok(InstanceFirewallState {
                    instance_id: inst.id,
                    rules: cached_rules,
                    verified_at: now,
                    version: inst.version,
                    sync_state: "stale_instance_transition".to_string(),
                    private_network_notice: HOST_PRIVATE_NETWORK_BOUNDARY_NOTICE.to_string(),
                });
            }
            Err(err) => return Err(err),
        };
        let live_rules = ports_to_firewall_rules(&cloud_ports);

        let sync_state = if db_rules.is_empty() {
            "synced".to_string()
        } else {
            let db_as_inputs: Vec<FirewallRuleInput> = db_rules
                .iter()
                .map(|r| FirewallRuleInput {
                    protocol: r.protocol.clone(),
                    from_port: r.from_port,
                    to_port: r.to_port,
                    cidrs: r.cidrs.clone(),
                    ipv6_cidrs: r.ipv6_cidrs.clone(),
                    cidr_list_aliases: r.cidr_list_aliases.clone(),
                })
                .collect();
            if rules_canonical_key(&db_as_inputs) == rules_canonical_key(&live_rules) {
                "synced".to_string()
            } else {
                "drift_detected".to_string()
            }
        };

        Ok(InstanceFirewallState {
            instance_id: inst.id,
            rules: live_rules,
            verified_at: now,
            version: inst.version,
            sync_state,
            private_network_notice: HOST_PRIVATE_NETWORK_BOUNDARY_NOTICE.to_string(),
        })
    }

    pub async fn update_instance_firewall(
        &self,
        principal_state: &PrincipalAuthzState,
        instance_id: InstanceId,
        expected_version: i64,
        requested_rules: Vec<FirewallRuleInput>,
        preserve_unselected: bool,
        request_id: &RequestId,
    ) -> CoreResult<FirewallUpdateOutcome> {
        let now = self.clock.now_utc();
        let principal = &principal_state.principal;
        authorize_principal_active(principal, principal_state.expires_at, now)?;
        require_mutable_role(principal)?;

        let normalized_req = validate_and_normalize_firewall_rules(&requested_rules)?;
        detect_intra_request_conflicts(&normalized_req)?;

        let inst = self
            .repo
            .get_instance_network_target(principal, instance_id)
            .await?
            .ok_or_else(not_found_no_oracle)?;
        let owner = inst.tenant_user_id.unwrap_or(principal.user_id);
        let grant = self
            .enforce_account_grant(
                principal,
                owner,
                inst.cloud_account_id,
                &inst.region,
                "firewall",
                now,
            )
            .await?;

        let res_ctx = to_resource_authz_ctx(&inst);
        authorize_resource_action(
            principal_state,
            grant.as_ref(),
            Some(&res_ctx),
            AuthzAction::ManageFirewall,
            now,
        )?;

        if inst.version != expected_version {
            return Err(CoreError::new(
                ErrorCode::ResourceConflict,
                format!(
                    "firewall optimistic version mismatch: expected {expected_version}, found {}",
                    inst.version
                ),
            ));
        }

        let ctx = build_cloud_ctx(
            inst.cloud_account_id,
            &inst.aws_account_id,
            &inst.region,
            request_id,
        );
        let current_cloud_ports = self
            .lightsail
            .get_instance_port_states(&ctx, &inst.cloud_name)
            .await?;
        let current_cloud_rules = ports_to_firewall_rules(&current_cloud_ports);

        let db_rules = self
            .repo
            .list_firewall_rules(principal, instance_id)
            .await?;
        if !db_rules.is_empty() {
            let db_as_inputs: Vec<FirewallRuleInput> = db_rules
                .iter()
                .map(|r| FirewallRuleInput {
                    protocol: r.protocol.clone(),
                    from_port: r.from_port,
                    to_port: r.to_port,
                    cidrs: r.cidrs.clone(),
                    ipv6_cidrs: r.ipv6_cidrs.clone(),
                    cidr_list_aliases: r.cidr_list_aliases.clone(),
                })
                .collect();
            if rules_canonical_key(&db_as_inputs) != rules_canonical_key(&current_cloud_rules) {
                let _ = self
                    .repo
                    .mark_instance_firewall_sync_state(
                        principal,
                        instance_id,
                        "drift_detected",
                        now,
                    )
                    .await;
                return Err(CoreError::new(
                    ErrorCode::ResourceConflict,
                    "external firewall drift detected between CloudPilot and AWS Lightsail; refresh firewall state before updating",
                )
                .with_detail("conflict_code", "CONFLICT_EXTERNAL"));
            }
        }

        let (final_rules, preserved_count) = if preserve_unselected {
            merge_firewall_preserving_unselected(&current_cloud_rules, &normalized_req)?
        } else {
            (normalized_req, 0)
        };

        if final_rules.len() > 60 {
            return Err(CoreError::new(
                ErrorCode::QuotaExceeded,
                "Lightsail firewall allows at most 60 public port rules",
            ));
        }

        let target_ports = firewall_rules_to_ports(&final_rules);
        let intent_at = self.clock.now_utc();
        let call_res = tokio::time::timeout(
            self.mutation_timeout,
            self.lightsail
                .put_instance_public_ports(&ctx, &inst.cloud_name, &target_ports),
        )
        .await;

        let (ops, reconciled) = match call_res {
            Ok(Ok(ops)) => (ops, false),
            Ok(Err(err))
                if !matches!(
                    err.code,
                    ErrorCode::ProviderTimeout | ErrorCode::UnknownOutcome
                ) =>
            {
                return Err(err);
            }
            Ok(Err(_)) | Err(_) => {
                let op_match = self
                    .reconcile_operation_read_only(
                        &ctx,
                        &inst.cloud_name,
                        "PutInstancePublicPorts",
                        intent_at,
                    )
                    .await?;
                let readback_ports = self
                    .lightsail
                    .get_instance_port_states(&ctx, &inst.cloud_name)
                    .await?;
                let readback_rules = ports_to_firewall_rules(&readback_ports);
                if op_match.is_some()
                    && rules_canonical_key(&readback_rules) == rules_canonical_key(&final_rules)
                {
                    (op_match.into_iter().collect(), true)
                } else {
                    return Err(CoreError::new(
                        ErrorCode::UnknownOutcome,
                        "PutInstancePublicPorts timed out with unconfirmed cloud outcome",
                    ));
                }
            }
        };

        // Mandatory cloud read-back verification (`VM-04` / `CP-VM04-002`).
        let verified_ports = self
            .lightsail
            .get_instance_port_states(&ctx, &inst.cloud_name)
            .await?;
        let verified_rules = ports_to_firewall_rules(&verified_ports);
        if rules_canonical_key(&verified_rules) != rules_canonical_key(&final_rules) {
            let _ = self
                .repo
                .mark_instance_firewall_sync_state(principal, instance_id, "drift_detected", now)
                .await;
            return Err(CoreError::new(
                ErrorCode::ResourceConflict,
                "cloud firewall read-back verification mismatch: actual Lightsail port states do not match requested rules",
            )
            .with_detail("conflict_code", "READBACK_MISMATCH"));
        }

        let (new_version, _saved) = self
            .repo
            .replace_instance_firewall_rules(
                principal,
                instance_id,
                expected_version,
                &verified_rules,
                "synced",
                now,
            )
            .await?;

        Ok(FirewallUpdateOutcome {
            instance_id,
            rules: verified_rules,
            verified_at: now,
            version: new_version,
            operation_id: ops.first().map(|o| o.id.clone()),
            reconciled_after_timeout: reconciled,
            preserved_unselected_count: preserved_count,
            private_network_notice: HOST_PRIVATE_NETWORK_BOUNDARY_NOTICE.to_string(),
        })
    }

    pub async fn list_firewall_templates(
        &self,
        principal: &AuthPrincipal,
        page: &PageRequest,
    ) -> CoreResult<(Vec<FirewallTemplateRecord>, PaginationMeta)> {
        self.repo.list_firewall_templates(principal, page).await
    }

    pub async fn create_firewall_template(
        &self,
        principal_state: &PrincipalAuthzState,
        name: String,
        description: Option<String>,
        is_host_firewall_template: bool,
        rules: Vec<FirewallRuleInput>,
    ) -> CoreResult<FirewallTemplateRecord> {
        let now = self.clock.now_utc();
        let principal = &principal_state.principal;
        authorize_principal_active(principal, principal_state.expires_at, now)?;
        require_mutable_role(principal)?;

        let clean_name = validate_non_empty("name", &name)?;
        if clean_name.len() > 128 {
            return Err(CoreError::new(
                ErrorCode::ValidationError,
                "name must not exceed 128 characters",
            ));
        }
        let desc = description
            .as_deref()
            .map(str::trim)
            .unwrap_or("")
            .to_string();
        if desc.len() > 500 {
            return Err(CoreError::new(
                ErrorCode::ValidationError,
                "description must not exceed 500 characters",
            ));
        }
        let normalized_rules = validate_and_normalize_firewall_rules(&rules)?;
        detect_intra_request_conflicts(&normalized_rules)?;

        self.repo
            .create_firewall_template(
                principal,
                CreateFirewallTemplateInput {
                    tenant_user_id: Some(principal.user_id),
                    name: clean_name,
                    is_system_preset: false,
                    is_host_firewall_template,
                    rules: normalized_rules,
                    description: desc,
                },
            )
            .await
    }

    pub async fn update_firewall_template(
        &self,
        principal_state: &PrincipalAuthzState,
        id: Uuid,
        name: String,
        description: Option<String>,
        rules: Vec<FirewallRuleInput>,
    ) -> CoreResult<FirewallTemplateRecord> {
        let now = self.clock.now_utc();
        let principal = &principal_state.principal;
        authorize_principal_active(principal, principal_state.expires_at, now)?;
        require_mutable_role(principal)?;

        let existing = self
            .repo
            .get_firewall_template(principal, id)
            .await?
            .ok_or_else(not_found_no_oracle)?;
        if existing.is_system_preset && !principal.role.is_super_admin() {
            return Err(CoreError::new(
                ErrorCode::Forbidden,
                "cannot modify system preset firewall template",
            ));
        }

        let clean_name = validate_non_empty("name", &name)?;
        if clean_name.len() > 128 {
            return Err(CoreError::new(
                ErrorCode::ValidationError,
                "name must not exceed 128 characters",
            ));
        }
        let desc = description
            .as_deref()
            .map(str::trim)
            .unwrap_or("")
            .to_string();
        if desc.len() > 500 {
            return Err(CoreError::new(
                ErrorCode::ValidationError,
                "description must not exceed 500 characters",
            ));
        }
        let normalized_rules = validate_and_normalize_firewall_rules(&rules)?;
        detect_intra_request_conflicts(&normalized_rules)?;

        self.repo
            .update_firewall_template(principal, id, &clean_name, &desc, &normalized_rules)
            .await?
            .ok_or_else(not_found_no_oracle)
    }

    pub async fn delete_firewall_template(
        &self,
        principal_state: &PrincipalAuthzState,
        id: Uuid,
    ) -> CoreResult<bool> {
        let now = self.clock.now_utc();
        let principal = &principal_state.principal;
        authorize_principal_active(principal, principal_state.expires_at, now)?;
        require_mutable_role(principal)?;

        let existing = self
            .repo
            .get_firewall_template(principal, id)
            .await?
            .ok_or_else(not_found_no_oracle)?;
        if existing.is_system_preset && !principal.role.is_super_admin() {
            return Err(CoreError::new(
                ErrorCode::Forbidden,
                "cannot delete system preset firewall template",
            ));
        }

        let deleted = self.repo.delete_firewall_template(principal, id).await?;
        if !deleted {
            return Err(not_found_no_oracle());
        }
        Ok(true)
    }

    pub async fn seed_host_private_boundary_template(
        &self,
        admin_principal: &AuthPrincipal,
    ) -> CoreResult<FirewallTemplateRecord> {
        if !admin_principal.role.is_super_admin() {
            return Err(CoreError::new(
                ErrorCode::Forbidden,
                "super_admin role required to seed system firewall preset",
            ));
        }
        let spec = default_host_private_network_deny_template();
        self.repo
            .ensure_host_private_boundary_template(
                admin_principal,
                &spec.name,
                &spec.description,
                &spec.public_rules,
            )
            .await
    }

    pub async fn set_instance_ip_address_type(
        &self,
        principal_state: &PrincipalAuthzState,
        instance_id: InstanceId,
        ip_address_type: IpAddressType,
        request_id: &RequestId,
    ) -> CoreResult<DualStackUpdateOutcome> {
        let now = self.clock.now_utc();
        let principal = &principal_state.principal;
        authorize_principal_active(principal, principal_state.expires_at, now)?;
        require_mutable_role(principal)?;

        let inst = self
            .repo
            .get_instance_network_target(principal, instance_id)
            .await?
            .ok_or_else(not_found_no_oracle)?;
        let owner = inst.tenant_user_id.unwrap_or(principal.user_id);
        let grant = self
            .enforce_account_grant(
                principal,
                owner,
                inst.cloud_account_id,
                &inst.region,
                "static_ip",
                now,
            )
            .await?;

        let res_ctx = to_resource_authz_ctx(&inst);
        authorize_resource_action(
            principal_state,
            grant.as_ref(),
            Some(&res_ctx),
            AuthzAction::ManageStaticIp,
            now,
        )?;

        if ip_address_type == IpAddressType::Ipv6 && inst.is_static_ip {
            return Err(CoreError::new(
                ErrorCode::ResourceConflict,
                "cannot switch instance to ipv6-only while a static IPv4 is attached; detach static IP first",
            ));
        }

        let ctx = build_cloud_ctx(
            inst.cloud_account_id,
            &inst.aws_account_id,
            &inst.region,
            request_id,
        );
        let intent_at = self.clock.now_utc();
        let call_res = tokio::time::timeout(
            self.mutation_timeout,
            self.lightsail
                .set_ip_address_type(&ctx, &inst.cloud_name, ip_address_type),
        )
        .await;

        let (ops, reconciled) = match call_res {
            Ok(Ok(ops)) => (ops, false),
            Ok(Err(err))
                if !matches!(
                    err.code,
                    ErrorCode::ProviderTimeout | ErrorCode::UnknownOutcome
                ) =>
            {
                return Err(err);
            }
            Ok(Err(_)) | Err(_) => {
                // Single-attempt read-only reconciliation (no mutation retry!).
                let ops = self
                    .reconcile_operation_read_only(
                        &ctx,
                        &inst.cloud_name,
                        "SetIpAddressType",
                        intent_at,
                    )
                    .await?;
                let verified_inst = self
                    .lightsail
                    .get_instance(&ctx, &inst.cloud_name)
                    .await
                    .ok()
                    .flatten();
                if ops.is_some()
                    || verified_inst
                        .as_ref()
                        .is_some_and(|i| i.ip_address_type == ip_address_type)
                {
                    (ops.into_iter().collect(), true)
                } else {
                    return Err(CoreError::new(
                        ErrorCode::UnknownOutcome,
                        "SetIpAddressType timed out with unconfirmed cloud outcome",
                    ));
                }
            }
        };

        let cloud_inst: Option<LightsailInstanceInfo> = self
            .lightsail
            .get_instance(&ctx, &inst.cloud_name)
            .await
            .ok()
            .flatten();
        let (pub_v4, ipv6s) = match cloud_inst {
            Some(ci) => (ci.public_ipv4, ci.ipv6_addresses),
            None => (inst.public_ipv4, inst.ipv6_addresses),
        };

        let updated = self
            .repo
            .update_instance_ip_address_type(
                principal,
                inst.id,
                ip_address_type,
                pub_v4,
                &ipv6s,
                now,
            )
            .await?;

        Ok(DualStackUpdateOutcome {
            instance: updated,
            operation_id: ops.first().map(|o| o.id.clone()),
            reconciled_after_timeout: reconciled,
        })
    }

    async fn enforce_account_grant(
        &self,
        principal: &AuthPrincipal,
        owner_user_id: UserId,
        account_id: AccountId,
        region: &str,
        required_action: &str,
        now: DateTime<Utc>,
    ) -> CoreResult<Option<UserAccountGrant>> {
        self.enforce_account_grant_any(
            principal,
            owner_user_id,
            account_id,
            region,
            &[required_action],
            now,
        )
        .await
    }

    async fn enforce_account_grant_any(
        &self,
        principal: &AuthPrincipal,
        owner_user_id: UserId,
        account_id: AccountId,
        region: &str,
        accepted_actions: &[&str],
        now: DateTime<Utc>,
    ) -> CoreResult<Option<UserAccountGrant>> {
        if principal.role.is_super_admin() {
            return Ok(None);
        }
        if owner_user_id != principal.user_id {
            return Err(not_found_no_oracle());
        }
        let grant = self
            .c02_repo
            .find_grant_for_user(principal, owner_user_id, account_id)
            .await?
            .ok_or_else(|| {
                CoreError::new(
                    ErrorCode::Forbidden,
                    "No active account grant authorizes this operation",
                )
            })?;
        if grant.status != cp_core::GrantStatus::Active {
            return Err(CoreError::new(
                ErrorCode::Forbidden,
                "Account grant is revoked or frozen",
            ));
        }
        if grant.expires_at.is_some_and(|exp| exp <= now) {
            return Err(CoreError::new(
                ErrorCode::Forbidden,
                "Account grant has expired",
            ));
        }
        if !accepted_actions
            .iter()
            .any(|req| grant.allowed_actions.iter().any(|a| a == req))
        {
            return Err(CoreError::new(
                ErrorCode::Forbidden,
                format!(
                    "Account grant does not allow any of: {}",
                    accepted_actions.join(", ")
                ),
            ));
        }
        if let Some(ref allowed_regions) = grant.allowed_regions {
            if !allowed_regions.iter().any(|r| r == region) {
                return Err(CoreError::new(
                    ErrorCode::Forbidden,
                    format!("Region '{region}' is not in the account grant allowlist"),
                ));
            }
        }
        Ok(Some(grant))
    }

    async fn validate_instance_for_static_ip(
        &self,
        principal_state: &PrincipalAuthzState,
        grant: Option<&UserAccountGrant>,
        instance_id: InstanceId,
        expected_account_id: AccountId,
        expected_region: &str,
        now: DateTime<Utc>,
    ) -> CoreResult<InstanceNetworkTarget> {
        let inst = self
            .repo
            .get_instance_network_target(&principal_state.principal, instance_id)
            .await?
            .ok_or_else(not_found_no_oracle)?;

        let res_ctx = to_resource_authz_ctx(&inst);
        authorize_resource_action(
            principal_state,
            grant,
            Some(&res_ctx),
            AuthzAction::ManageStaticIp,
            now,
        )?;

        if inst.cloud_account_id != expected_account_id {
            return Err(CoreError::new(
                ErrorCode::ValidationError,
                "target instance belongs to a different cloud account",
            )
            .with_detail("target_instance_id", instance_id.0.to_string()));
        }
        if inst.region != expected_region {
            return Err(CoreError::new(
                ErrorCode::ValidationError,
                format!(
                    "target instance is in region '{}', expected '{expected_region}'",
                    inst.region
                ),
            )
            .with_detail("target_instance_id", instance_id.0.to_string()));
        }
        if inst.ip_address_type == IpAddressType::Ipv6 {
            return Err(CoreError::new(
                ErrorCode::ValidationError,
                "cannot attach static IPv4 to an IPv6-only instance",
            )
            .with_detail("target_instance_id", instance_id.0.to_string()));
        }
        Ok(inst)
    }

    #[allow(clippy::too_many_arguments)]
    async fn validate_instance_for_disk(
        &self,
        principal_state: &PrincipalAuthzState,
        grant: Option<&UserAccountGrant>,
        instance_id: InstanceId,
        expected_account_id: AccountId,
        expected_region: &str,
        expected_az: Option<&str>,
        now: DateTime<Utc>,
    ) -> CoreResult<InstanceNetworkTarget> {
        let inst = self
            .repo
            .get_instance_network_target(&principal_state.principal, instance_id)
            .await?
            .ok_or_else(not_found_no_oracle)?;

        let res_ctx = to_resource_authz_ctx(&inst);
        authorize_resource_action(
            principal_state,
            grant,
            Some(&res_ctx),
            AuthzAction::ManageStaticIp,
            now,
        )?;

        if inst.cloud_account_id != expected_account_id {
            return Err(CoreError::new(
                ErrorCode::ValidationError,
                "target instance belongs to a different cloud account",
            ));
        }
        if inst.region != expected_region {
            return Err(CoreError::new(
                ErrorCode::ValidationError,
                format!(
                    "target instance is in region '{}', expected '{expected_region}'",
                    inst.region
                ),
            ));
        }
        if let Some(az) = expected_az.map(str::trim).filter(|s| !s.is_empty()) {
            if !inst.availability_zone.is_empty() && inst.availability_zone != az {
                return Err(CoreError::new(
                    ErrorCode::ValidationError,
                    format!(
                        "disk availability zone '{az}' does not match instance AZ '{}'",
                        inst.availability_zone
                    ),
                ));
            }
        }
        Ok(inst)
    }

    async fn lookup_static_ip(
        &self,
        ctx: &CloudCallContext,
        name: &str,
    ) -> CoreResult<Option<DiscoveredStaticIp>> {
        let Some(ref companions) = self.companions else {
            return Ok(None);
        };
        let list = companions.get_static_ips(ctx).await?;
        Ok(list.into_iter().find(|s| s.name == name))
    }

    #[allow(clippy::too_many_arguments)]
    async fn call_static_ip_mutation_with_reconcile<F>(
        &self,
        ctx: &CloudCallContext,
        op_type: &str,
        static_ip_name: &str,
        instance_name: Option<&str>,
        expect_exists: Option<bool>,
        expect_attached: Option<bool>,
        fut: F,
    ) -> CoreResult<(Vec<LightsailOperationInfo>, bool)>
    where
        F: std::future::Future<Output = CoreResult<Vec<LightsailOperationInfo>>>,
    {
        let intent_at = self.clock.now_utc();
        let res = tokio::time::timeout(self.mutation_timeout, fut).await;
        match res {
            Ok(Ok(ops)) => Ok((ops, false)),
            Ok(Err(err))
                if !matches!(
                    err.code,
                    ErrorCode::ProviderTimeout | ErrorCode::UnknownOutcome
                ) =>
            {
                Err(err)
            }
            Ok(Err(_)) | Err(_) => {
                // Single read-only reconciliation pass (no mutation retry!).
                let op_match = self
                    .reconcile_operation_read_only(ctx, static_ip_name, op_type, intent_at)
                    .await?;
                if let Some(op) = op_match {
                    return Ok((vec![op], true));
                }

                if let Some(ref companions) = self.companions {
                    if let Ok(sips) = companions.get_static_ips(ctx).await {
                        let found = sips.into_iter().find(|s| s.name == static_ip_name);
                        let state_confirmed = match (expect_exists, expect_attached, found) {
                            (Some(false), _, None) => true,
                            (Some(true), Some(true), Some(sip)) => {
                                sip.is_attached
                                    && instance_name.is_none_or(|iname| {
                                        sip.attached_to.as_deref() == Some(iname)
                                    })
                            }
                            (Some(true), Some(false), Some(sip)) => !sip.is_attached,
                            (Some(true), None, Some(_)) => true,
                            _ => false,
                        };
                        if state_confirmed {
                            return Ok((Vec::new(), true));
                        }
                    }
                }

                Err(CoreError::new(
                    ErrorCode::UnknownOutcome,
                    format!("{op_type} timed out with unconfirmed cloud outcome"),
                )
                .with_detail("resource_name", static_ip_name))
            }
        }
    }

    async fn call_disk_mutation_with_reconcile<F>(
        &self,
        ctx: &CloudCallContext,
        op_type: &str,
        disk_name: &str,
        expect_exists: Option<bool>,
        expect_attached: Option<bool>,
        fut: F,
    ) -> CoreResult<(Vec<LightsailOperationInfo>, bool)>
    where
        F: std::future::Future<Output = CoreResult<Vec<LightsailOperationInfo>>>,
    {
        let intent_at = self.clock.now_utc();
        let res = tokio::time::timeout(self.mutation_timeout, fut).await;
        match res {
            Ok(Ok(ops)) => Ok((ops, false)),
            Ok(Err(err))
                if !matches!(
                    err.code,
                    ErrorCode::ProviderTimeout | ErrorCode::UnknownOutcome
                ) =>
            {
                Err(err)
            }
            Ok(Err(_)) | Err(_) => {
                let op_match = self
                    .reconcile_operation_read_only(ctx, disk_name, op_type, intent_at)
                    .await?;
                if let Some(op) = op_match {
                    return Ok((vec![op], true));
                }

                if let Some(ref companions) = self.companions {
                    if let Ok(disks) = companions.get_disks(ctx).await {
                        let found = disks.into_iter().find(|d| d.name == disk_name);
                        let state_confirmed = match (expect_exists, expect_attached, found) {
                            (Some(false), _, None) => true,
                            (Some(true), Some(true), Some(d)) => d.is_attached,
                            (Some(true), Some(false), Some(d)) => !d.is_attached,
                            (Some(true), None, Some(_)) => true,
                            _ => false,
                        };
                        if state_confirmed {
                            return Ok((Vec::new(), true));
                        }
                    }
                }

                Err(CoreError::new(
                    ErrorCode::UnknownOutcome,
                    format!("{op_type} timed out with unconfirmed cloud outcome"),
                )
                .with_detail("resource_name", disk_name))
            }
        }
    }

    async fn reconcile_operation_read_only(
        &self,
        ctx: &CloudCallContext,
        resource_name: &str,
        expected_op_type: &str,
        intent_at: DateTime<Utc>,
    ) -> CoreResult<Option<LightsailOperationInfo>> {
        let Ok(ops) = self
            .lightsail
            .get_operations_for_resource(ctx, resource_name)
            .await
        else {
            return Ok(None);
        };
        let window_start = intent_at - ChronoDuration::seconds(5);
        Ok(ops.into_iter().find(|op| {
            op.operation_type.eq_ignore_ascii_case(expected_op_type)
                && op.status.eq_ignore_ascii_case("succeeded")
                && op.created_at >= window_start
        }))
    }
}

fn require_mutable_role(principal: &AuthPrincipal) -> CoreResult<()> {
    if principal.role.can_mutate() {
        Ok(())
    } else {
        Err(CoreError::new(
            ErrorCode::Forbidden,
            "Read-only users cannot perform mutating operations",
        ))
    }
}

fn validate_non_empty(field: &str, raw: &str) -> CoreResult<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(
            CoreError::new(ErrorCode::ValidationError, format!("{field} is required"))
                .with_detail(field, "must not be empty"),
        );
    }
    Ok(trimmed.to_string())
}

fn validate_resource_name(field: &str, raw: &str) -> CoreResult<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 128 {
        return Err(CoreError::new(
            ErrorCode::ValidationError,
            format!("{field} must be 1..=128 characters"),
        )
        .with_detail(field, "invalid length"));
    }
    if !trimmed
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return Err(CoreError::new(
            ErrorCode::ValidationError,
            format!("{field} contains invalid characters"),
        )
        .with_detail(field, "allowed characters: alphanumeric, '-', '_', '.'"));
    }
    Ok(trimmed.to_string())
}

fn build_cloud_ctx(
    account_id: AccountId,
    aws_account_id: &str,
    region: &str,
    request_id: &RequestId,
) -> CloudCallContext {
    let aws_acc = AwsAccountId::parse(aws_account_id)
        .unwrap_or_else(|_| AwsAccountId("000000000000".to_string()));
    CloudCallContext {
        account_id,
        aws_account_id: aws_acc,
        region: region.to_string(),
        credential_id: CredentialId(Uuid::nil()),
        credential_version: 1,
        request_id: request_id.clone(),
    }
}

fn to_resource_authz_ctx(inst: &InstanceNetworkTarget) -> ResourceAuthzContext {
    ResourceAuthzContext {
        resource_id: inst.id.0,
        resource_kind: ResourceKind::Instance,
        cloud_account_id: inst.cloud_account_id,
        tenant_user_id: inst.tenant_user_id,
        ownership_status: inst.ownership_status,
        lifecycle_state: inst.lifecycle_state,
        resource_generation: inst.resource_generation,
        region: inst.region.clone(),
        bundle_id: Some(inst.bundle_id.clone()),
        blueprint_id: Some(inst.blueprint_id.clone()),
        destroy_protected: inst.destroy_protected,
        manual_lock: inst.manual_lock,
        circuit_breaker_locked: inst.circuit_breaker_locked,
        monitoring_excluded: inst.monitoring_excluded,
    }
}

fn validate_and_normalize_firewall_rules(
    rules: &[FirewallRuleInput],
) -> CoreResult<Vec<FirewallRuleInput>> {
    if rules.len() > 60 {
        return Err(CoreError::new(
            ErrorCode::ValidationError,
            "at most 60 firewall rules may be specified",
        )
        .with_detail("rules", "max 60 rules"));
    }

    let mut normalized = Vec::with_capacity(rules.len());
    for (idx, rule) in rules.iter().enumerate() {
        let proto = rule.protocol.trim().to_ascii_lowercase();
        if !matches!(proto.as_str(), "tcp" | "udp" | "icmp" | "icmpv6" | "all") {
            return Err(CoreError::new(
                ErrorCode::ValidationError,
                format!("unsupported firewall protocol '{}'", rule.protocol),
            )
            .with_detail(
                format!("rules[{idx}].protocol"),
                "must be tcp, udp, icmp, icmpv6, or all",
            ));
        }

        if rule.from_port > rule.to_port {
            return Err(CoreError::new(
                ErrorCode::ValidationError,
                "firewall rule from_port must be <= to_port",
            )
            .with_detail(format!("rules[{idx}]"), "from_port > to_port"));
        }
        match proto.as_str() {
            "tcp" | "udp" => {
                if !(0..=65535).contains(&rule.from_port) || !(0..=65535).contains(&rule.to_port) {
                    return Err(CoreError::new(
                        ErrorCode::ValidationError,
                        "TCP/UDP firewall ports must be between 0 and 65535",
                    )
                    .with_detail(format!("rules[{idx}]"), "port out of range 0..=65535"));
                }
            }
            _ => {
                if !(-1..=65535).contains(&rule.from_port) || !(-1..=65535).contains(&rule.to_port)
                {
                    return Err(CoreError::new(
                        ErrorCode::ValidationError,
                        "firewall ports must be between -1 and 65535",
                    )
                    .with_detail(format!("rules[{idx}]"), "port out of range -1..=65535"));
                }
            }
        }

        let mut v4_set = BTreeSet::new();
        let mut v6_set = BTreeSet::new();
        for raw_cidr in rule.cidrs.iter().chain(rule.ipv6_cidrs.iter()) {
            let trimmed = raw_cidr.trim();
            if trimmed.is_empty() {
                continue;
            }
            let parsed: IpNet = trimmed.parse().map_err(|_| {
                CoreError::new(
                    ErrorCode::ValidationError,
                    format!("invalid CIDR '{trimmed}' in firewall rule"),
                )
                .with_detail(format!("rules[{idx}].cidrs"), "invalid IPv4/IPv6 CIDR")
            })?;
            match parsed {
                IpNet::V4(_) => {
                    v4_set.insert(parsed.to_string());
                }
                IpNet::V6(_) => {
                    v6_set.insert(parsed.to_string());
                }
            }
        }

        let aliases: Vec<String> = rule
            .cidr_list_aliases
            .iter()
            .map(|a| a.trim().to_string())
            .filter(|a| !a.is_empty())
            .collect();
        if v4_set.is_empty() && v6_set.is_empty() && aliases.is_empty() {
            return Err(CoreError::new(
                ErrorCode::ValidationError,
                "firewall rule must specify at least one IPv4 CIDR, IPv6 CIDR, or CIDR alias",
            )
            .with_detail(format!("rules[{idx}].cidrs"), "must not be empty"));
        }

        normalized.push(FirewallRuleInput {
            protocol: proto,
            from_port: rule.from_port,
            to_port: rule.to_port,
            cidrs: v4_set.into_iter().collect(),
            ipv6_cidrs: v6_set.into_iter().collect(),
            cidr_list_aliases: aliases,
        });
    }
    Ok(normalized)
}

fn protocols_overlap(a: &str, b: &str) -> bool {
    a == b || a == "all" || b == "all"
}

fn port_ranges_overlap(a_from: i32, a_to: i32, b_from: i32, b_to: i32) -> bool {
    a_from <= b_to && b_from <= a_to
}

fn detect_intra_request_conflicts(rules: &[FirewallRuleInput]) -> CoreResult<()> {
    for i in 0..rules.len() {
        for j in (i + 1)..rules.len() {
            let a = &rules[i];
            let b = &rules[j];
            if protocols_overlap(&a.protocol, &b.protocol)
                && port_ranges_overlap(a.from_port, a.to_port, b.from_port, b.to_port)
            {
                return Err(CoreError::new(
                    ErrorCode::ResourceConflict,
                    format!(
                        "conflicting firewall rules: {}/({}-{}) overlaps {}/({}-{})",
                        a.protocol, a.from_port, a.to_port, b.protocol, b.from_port, b.to_port
                    ),
                )
                .with_detail("conflict_code", "INTRA_REQUEST_OVERLAP"));
            }
        }
    }
    Ok(())
}

fn merge_firewall_preserving_unselected(
    existing: &[FirewallRuleInput],
    requested: &[FirewallRuleInput],
) -> CoreResult<(Vec<FirewallRuleInput>, usize)> {
    let mut merged = Vec::new();
    let mut preserved_count = 0usize;

    for ex in existing {
        let exact_match = requested.iter().any(|req| {
            req.protocol == ex.protocol
                && req.from_port == ex.from_port
                && req.to_port == ex.to_port
        });
        if exact_match {
            continue;
        }
        if let Some(conflicting) = requested.iter().find(|req| {
            protocols_overlap(&req.protocol, &ex.protocol)
                && port_ranges_overlap(req.from_port, req.to_port, ex.from_port, ex.to_port)
        }) {
            return Err(CoreError::new(
                ErrorCode::ResourceConflict,
                format!(
                    "requested rule {}/({}-{}) conflicts with existing preserved rule {}/({}-{})",
                    conflicting.protocol,
                    conflicting.from_port,
                    conflicting.to_port,
                    ex.protocol,
                    ex.from_port,
                    ex.to_port
                ),
            )
            .with_detail("conflict_code", "PRESERVED_RULE_CONFLICT"));
        }
        preserved_count += 1;
        merged.push(ex.clone());
    }

    merged.extend(requested.iter().cloned());
    Ok((merged, preserved_count))
}

fn ports_to_firewall_rules(ports: &[LightsailPortInfo]) -> Vec<FirewallRuleInput> {
    let mut out = Vec::with_capacity(ports.len());
    for p in ports {
        let mut v4_set = BTreeSet::new();
        let mut v6_set = BTreeSet::new();
        for c in &p.cidrs {
            let trimmed = c.trim();
            if let Ok(parsed) = trimmed.parse::<IpNet>() {
                match parsed {
                    IpNet::V4(_) => {
                        v4_set.insert(parsed.to_string());
                    }
                    IpNet::V6(_) => {
                        v6_set.insert(parsed.to_string());
                    }
                }
            } else if !trimmed.is_empty() {
                v4_set.insert(trimmed.to_string());
            }
        }
        out.push(FirewallRuleInput {
            protocol: p.protocol.trim().to_ascii_lowercase(),
            from_port: p.from_port,
            to_port: p.to_port,
            cidrs: v4_set.into_iter().collect(),
            ipv6_cidrs: v6_set.into_iter().collect(),
            cidr_list_aliases: p.cidr_list_aliases.clone(),
        });
    }
    out
}

fn firewall_rules_to_ports(rules: &[FirewallRuleInput]) -> Vec<LightsailPortInfo> {
    rules
        .iter()
        .map(|r| {
            let mut cidrs = r.cidrs.clone();
            for v6 in &r.ipv6_cidrs {
                if !cidrs.contains(v6) {
                    cidrs.push(v6.clone());
                }
            }
            LightsailPortInfo {
                protocol: r.protocol.clone(),
                from_port: r.from_port,
                to_port: r.to_port,
                cidrs,
                cidr_list_aliases: r.cidr_list_aliases.clone(),
            }
        })
        .collect()
}

type CanonicalFirewallRule = (String, i32, i32, Vec<String>, Vec<String>);

fn rules_canonical_key(rules: &[FirewallRuleInput]) -> Vec<CanonicalFirewallRule> {
    let mut keys: Vec<_> = rules
        .iter()
        .map(|r| {
            let mut all_cidrs = BTreeSet::new();
            for c in r.cidrs.iter().chain(r.ipv6_cidrs.iter()) {
                if let Ok(parsed) = c.trim().parse::<IpNet>() {
                    all_cidrs.insert(parsed.to_string());
                } else {
                    all_cidrs.insert(c.trim().to_string());
                }
            }
            let aliases: BTreeSet<String> = r
                .cidr_list_aliases
                .iter()
                .map(|a| a.trim().to_string())
                .filter(|a| !a.is_empty())
                .collect();
            (
                r.protocol.trim().to_ascii_lowercase(),
                r.from_port,
                r.to_port,
                all_cidrs.into_iter().collect::<Vec<_>>(),
                aliases.into_iter().collect::<Vec<_>>(),
            )
        })
        .collect();
    keys.sort();
    keys
}

pub fn _check_compute_contract(_state: InstanceLifecycleState) {}
