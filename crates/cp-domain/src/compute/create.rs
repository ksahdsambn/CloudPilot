//! Task D01: Regional catalog, price check, launch templates, encrypted startup scripts,
//! dual-stack networking, per-item creation plans, anti-race quota reservation, and rollback.

use chrono::{DateTime, Utc};
use cp_core::{
    AccountId, AuthPrincipal, AwsAccountId, BatchId, Clock, CloudCallContext, CoreError,
    CoreResult, CreateLightsailInstanceSpec, CredentialId, Currency, ErrorCode, InstanceId,
    InstancePlatform, IpAddressType, LightsailClient, LightsailInstanceInfo, LightsailPortInfo,
    Money, PageRequest, PaginationMeta, QuotaReservationId, RequestId, SecretCipher, UserId,
};
use cp_db::repos::c02::C02Repo;
use cp_db::repos::c03::C03Repo;
use cp_db::repos::d01::{
    CatalogBlueprintRecord, CatalogBundleRecord, CreateTemplateRepoInput, CreationBatchDetail,
    CreationPlanRecord, D01Repo, EncryptedScriptBlob, FirewallRuleSpec, LaunchTemplateRecord,
    NewCreationBatchInput, NewCreationPlanInput, PersistCreatedInstanceInput,
    UpdateTemplateRepoInput,
};
use cp_providers::aws::credentials::SystemClock;
use cp_providers::secrets::AesGcmSecretCipher;
use rust_decimal::Decimal;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::sync::Arc;
use uuid::Uuid;

use crate::authz::{
    authorize_create, resolve_server_side_owner, CreateScopeRequest, PrincipalAuthzState,
};
use crate::quotas::{
    next_utc_midnight, next_utc_month_start, PartialReservationResolution, QuotaActionType,
    QuotaMetricDto, QuotaReservationItem, QuotaReservationRequest, QuotaReservationService,
    UserQuotaSummaryDto,
};

pub const MAX_BATCH_CREATE_COUNT: u32 = 20;
const RESERVED_TAG_KEYS: &[&str] = &[
    "ManagedBy",
    "OwnerID",
    "AccountID",
    "ResourceID",
    "BatchID",
    "PlanID",
];

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct BundleCatalogItemDto {
    pub bundle_id: String,
    pub name: String,
    pub cpu_count: i32,
    pub ram_size_gb: f64,
    pub disk_size_gb: i32,
    pub transfer_per_month_gb: i32,
    pub supported_platforms: Vec<InstancePlatform>,
    pub price_per_month: Money,
    pub price_source: String,
    pub updated_at: DateTime<Utc>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct BlueprintCatalogItemDto {
    pub blueprint_id: String,
    pub name: String,
    pub platform: InstancePlatform,
    #[serde(rename = "type")]
    pub blueprint_type: String,
    pub version: Option<String>,
    pub min_power: i32,
    pub is_active: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct LaunchTemplateDto {
    pub id: String,
    pub name: String,
    pub version: i64,
    pub owner_user_id: String,
    pub account_id: String,
    pub region: String,
    pub blueprint_id: String,
    pub bundle_id: String,
    pub ip_address_type: IpAddressType,
    pub has_startup_script: bool,
    pub startup_script_sha256: Option<String>,
    pub authorized_user_ids: Vec<String>,
    pub firewall_template_id: Option<String>,
    pub description: String,
    pub is_admin_shared: bool,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CreateTemplateRequestDto {
    pub name: String,
    #[serde(default)]
    pub account_id: Option<String>,
    pub region: String,
    pub blueprint_id: String,
    pub bundle_id: String,
    #[serde(default = "default_ip_address_type")]
    pub ip_address_type: IpAddressType,
    #[serde(default)]
    pub startup_script: Option<String>,
    #[serde(default)]
    pub firewall_template_id: Option<String>,
    #[serde(default)]
    pub authorized_user_ids: Vec<String>,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default)]
    pub is_admin_shared: Option<bool>,
    #[serde(default)]
    pub platform: Option<InstancePlatform>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CreateInstanceRequestDto {
    pub account_id: String,
    pub region: String,
    #[serde(default)]
    pub availability_zone: Option<String>,
    pub blueprint_id: String,
    pub bundle_id: String,
    #[serde(default = "default_ip_address_type")]
    pub ip_address_type: IpAddressType,
    #[serde(default)]
    pub ssh_key_id: Option<String>,
    #[serde(default)]
    pub generate_new_key: bool,
    #[serde(default)]
    pub user_data_script: Option<String>,
    pub name_prefix: String,
    #[serde(default)]
    pub alias_prefix: Option<String>,
    #[serde(default = "default_count_one")]
    pub count: u32,
    #[serde(default)]
    pub tags: BTreeMap<String, String>,
    #[serde(default)]
    pub firewall_template_id: Option<String>,
    #[serde(default)]
    pub ddns_binding_template: Option<Value>,
    #[serde(default)]
    pub traffic_rule_id: Option<String>,
    #[serde(default)]
    pub schedule_id: Option<String>,
    #[serde(default)]
    pub expires_at: Option<DateTime<Utc>>,
    #[serde(default)]
    pub template_id: Option<String>,
    #[serde(default = "default_true")]
    pub protection_locked: bool,
    #[serde(default)]
    pub max_price_limit: Option<Money>,
    #[serde(default)]
    pub beneficiary_user_id: Option<String>,
}

const fn default_ip_address_type() -> IpAddressType {
    IpAddressType::Dualstack
}

const fn default_count_one() -> u32 {
    1
}

const fn default_true() -> bool {
    true
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct InstancePreviewResponseDto {
    pub eligible: bool,
    pub blockers: Vec<String>,
    pub count: u32,
    pub price_available: bool,
    pub estimated_monthly_cost: Money,
    pub quota_after: UserQuotaSummaryDto,
    pub aws_service_quota_ok: Option<bool>,
}

#[derive(Clone, Debug)]
pub struct PreparedCreateCommand {
    pub account_id: AccountId,
    pub aws_account_id: AwsAccountId,
    pub effective_owner: UserId,
    pub region: String,
    pub availability_zone: String,
    pub blueprint_id: String,
    pub bundle_id: String,
    pub platform: InstancePlatform,
    pub equivalence_group_key: Option<String>,
    pub ip_address_type: IpAddressType,
    pub ssh_key_id: Option<Uuid>,
    pub key_pair_name: Option<String>,
    pub generate_new_key: bool,
    pub user_data_plaintext: Option<String>,
    pub user_data_sha256: Option<String>,
    pub name_prefix: String,
    pub alias_prefix: String,
    pub count: u32,
    pub unit_monthly_price: Option<Money>,
    pub currency: Currency,
    pub sanitized_tags: BTreeMap<String, String>,
    pub firewall_rules: Vec<FirewallRuleSpec>,
    pub template_id: Option<Uuid>,
    pub protection_locked: bool,
    pub ddns_binding_template: Option<Value>,
    pub traffic_rule_id: Option<Uuid>,
    pub schedule_id: Option<Uuid>,
    pub expires_at: Option<DateTime<Utc>>,
    pub active_credential_id: Option<Uuid>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ProvisionedItemOutcome {
    pub plan_id: Uuid,
    pub sequence_no: i32,
    pub cloud_name: String,
    pub display_alias: String,
    pub instance_id: Option<InstanceId>,
    pub cloud_operation_id: Option<String>,
    pub step_state: String,
    pub error: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct BatchProvisionResult {
    pub batch_id: BatchId,
    pub quota_reservation_id: QuotaReservationId,
    pub status: String,
    pub succeeded_count: u32,
    pub failed_count: u32,
    pub unknown_count: u32,
    pub items: Vec<ProvisionedItemOutcome>,
}

#[derive(Clone)]
pub struct ComputeCreateService {
    d01_repo: D01Repo,
    c02_repo: C02Repo,
    c03_repo: C03Repo,
    lightsail: Option<Arc<dyn LightsailClient>>,
    cipher: Option<Arc<dyn SecretCipher>>,
    clock: Arc<dyn Clock>,
}

impl std::fmt::Debug for ComputeCreateService {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ComputeCreateService")
            .field("has_lightsail", &self.lightsail.is_some())
            .field("has_cipher", &self.cipher.is_some())
            .finish()
    }
}

impl ComputeCreateService {
    #[must_use]
    pub fn new(d01_repo: D01Repo, c02_repo: C02Repo, c03_repo: C03Repo) -> Self {
        Self {
            d01_repo,
            c02_repo,
            c03_repo,
            lightsail: None,
            cipher: None,
            clock: Arc::new(SystemClock),
        }
    }

    #[must_use]
    pub fn with_lightsail(mut self, lightsail: Arc<dyn LightsailClient>) -> Self {
        self.lightsail = Some(lightsail);
        self
    }

    #[must_use]
    pub fn with_cipher(mut self, cipher: Arc<dyn SecretCipher>) -> Self {
        self.cipher = Some(cipher);
        self
    }

    #[must_use]
    pub fn with_clock(mut self, clock: Arc<dyn Clock>) -> Self {
        self.clock = clock;
        self
    }

    #[must_use]
    pub fn d01_repo(&self) -> &D01Repo {
        &self.d01_repo
    }

    #[must_use]
    pub fn c02_repo(&self) -> &C02Repo {
        &self.c02_repo
    }

    #[must_use]
    pub fn quota_service(&self) -> QuotaReservationService {
        QuotaReservationService::with_clock(self.c03_repo.clone(), Arc::clone(&self.clock))
    }

    pub async fn list_bundles(
        &self,
        principal: &AuthPrincipal,
        account_id: Option<AccountId>,
        region: Option<&str>,
        platform: Option<InstancePlatform>,
    ) -> CoreResult<Vec<BundleCatalogItemDto>> {
        let mut records = self
            .d01_repo
            .list_catalog_bundles(principal, account_id, region, platform)
            .await?;

        if records.is_empty() {
            if let (Some(ls), Some(acc_id), Some(reg)) = (&self.lightsail, account_id, region) {
                let reg_trimmed = reg.trim();
                if !reg_trimmed.is_empty() {
                    if let Ok(snap) = self
                        .d01_repo
                        .load_create_preflight_snapshot(
                            principal,
                            principal.user_id,
                            acc_id,
                            reg_trimmed,
                            "__catalog__",
                            "__catalog__",
                        )
                        .await
                    {
                        if let Some(aws_acc) = snap.aws_account_id {
                            let ctx = CloudCallContext {
                                account_id: acc_id,
                                aws_account_id: aws_acc,
                                region: reg_trimmed.to_string(),
                                credential_id: CredentialId(
                                    snap.active_credential_id.unwrap_or_else(Uuid::new_v4),
                                ),
                                credential_version: 1,
                                request_id: RequestId::new(),
                            };
                            if let Ok(bundles) = ls.get_bundles(&ctx).await {
                                let now = self.clock.now_utc();
                                let _ = self
                                    .d01_repo
                                    .upsert_catalog_from_lightsail(reg_trimmed, &bundles, &[], now)
                                    .await;
                                records = bundles
                                    .into_iter()
                                    .filter(|b| b.is_active)
                                    .filter(|b| {
                                        platform.is_none_or(|p| {
                                            b.supported_platforms
                                                .iter()
                                                .any(|sp| normalize_platform(sp) == p)
                                        })
                                    })
                                    .map(|b| CatalogBundleRecord {
                                        region: reg_trimmed.to_string(),
                                        bundle_id: b.bundle_id,
                                        equivalence_group_key: None,
                                        name: b.name,
                                        cpu_count: b.cpu_count,
                                        ram_size_gb: b.ram_size_gb,
                                        disk_size_gb: b.disk_size_gb,
                                        monthly_transfer_bytes: (b.transfer_per_month_gb >= 0)
                                            .then(|| {
                                                i64::from(b.transfer_per_month_gb)
                                                    * 1024
                                                    * 1024
                                                    * 1024
                                            }),
                                        price_amount: Decimal::from_f64_retain(b.price_usd),
                                        currency: Currency::USD,
                                        price_source: "aws_catalog".to_string(),
                                        supported_platforms: b
                                            .supported_platforms
                                            .iter()
                                            .map(|sp| normalize_platform(sp))
                                            .collect(),
                                        is_active: b.is_active,
                                        fetched_at: now,
                                    })
                                    .collect();
                            }
                        }
                    }
                }
            }
        }

        records.into_iter().map(bundle_record_to_dto).collect()
    }

    pub async fn list_blueprints(
        &self,
        principal: &AuthPrincipal,
        account_id: Option<AccountId>,
        region: Option<&str>,
        platform: Option<InstancePlatform>,
    ) -> CoreResult<Vec<BlueprintCatalogItemDto>> {
        let mut records = self
            .d01_repo
            .list_catalog_blueprints(principal, account_id, region, platform)
            .await?;

        if records.is_empty() {
            if let (Some(ls), Some(acc_id)) = (&self.lightsail, account_id) {
                let reg_str = region.unwrap_or("us-east-1").trim();
                if let Ok(snap) = self
                    .d01_repo
                    .load_create_preflight_snapshot(
                        principal,
                        principal.user_id,
                        acc_id,
                        reg_str,
                        "__catalog__",
                        "__catalog__",
                    )
                    .await
                {
                    if let Some(aws_acc) = snap.aws_account_id {
                        let ctx = CloudCallContext {
                            account_id: acc_id,
                            aws_account_id: aws_acc,
                            region: reg_str.to_string(),
                            credential_id: CredentialId(
                                snap.active_credential_id.unwrap_or_else(Uuid::new_v4),
                            ),
                            credential_version: 1,
                            request_id: RequestId::new(),
                        };
                        if let Ok(bps) = ls.get_blueprints(&ctx).await {
                            let now = self.clock.now_utc();
                            let _ = self
                                .d01_repo
                                .upsert_catalog_from_lightsail(reg_str, &[], &bps, now)
                                .await;
                            records = bps
                                .into_iter()
                                .filter(|bp| bp.is_active)
                                .filter(|bp| platform.is_none_or(|p| bp.platform == p))
                                .map(|bp| CatalogBlueprintRecord {
                                    region: reg_str.to_string(),
                                    blueprint_id: bp.blueprint_id,
                                    name: bp.name,
                                    platform: bp.platform,
                                    blueprint_type: bp.blueprint_type,
                                    min_power: bp.min_power,
                                    is_active: bp.is_active,
                                    fetched_at: now,
                                })
                                .collect();
                        }
                    }
                }
            }
        }

        Ok(records.into_iter().map(blueprint_record_to_dto).collect())
    }

    pub async fn create_template(
        &self,
        principal: &AuthPrincipal,
        req: CreateTemplateRequestDto,
    ) -> CoreResult<LaunchTemplateDto> {
        validate_template_request(&req)?;
        let template_id = Uuid::new_v4();
        let account_id = parse_optional_account_id(req.account_id.as_deref())?;
        let platform = infer_platform(req.platform, &req.blueprint_id);
        let is_admin_shared = req.is_admin_shared.unwrap_or(false);

        if is_admin_shared && !principal.role.is_super_admin() {
            return Err(CoreError::new(
                ErrorCode::Forbidden,
                "Only super_admin can share launch templates",
            ));
        }
        if !req.authorized_user_ids.is_empty() && !principal.role.is_super_admin() {
            return Err(CoreError::new(
                ErrorCode::Forbidden,
                "Only super_admin can set template authorized_user_ids",
            ));
        }

        let config_json = build_template_config_json(&req)?;
        let script_blob =
            self.encrypt_template_script(template_id, req.startup_script.as_deref())?;

        let rec = self
            .d01_repo
            .create_template(
                principal,
                CreateTemplateRepoInput {
                    id: template_id,
                    cloud_account_id: account_id,
                    name: req.name.trim().to_string(),
                    description: req.description.unwrap_or_default().trim().to_string(),
                    is_admin_shared,
                    region: req.region.trim().to_string(),
                    platform,
                    blueprint_id: req.blueprint_id.trim().to_string(),
                    bundle_id: req.bundle_id.trim().to_string(),
                    network_type: req.ip_address_type,
                    config_json,
                    script: script_blob,
                },
            )
            .await?;

        Ok(template_record_to_dto(rec))
    }

    pub async fn get_template(
        &self,
        principal: &AuthPrincipal,
        template_id: Uuid,
    ) -> CoreResult<Option<LaunchTemplateDto>> {
        let rec = self.d01_repo.get_template(principal, template_id).await?;
        Ok(rec.map(template_record_to_dto))
    }

    pub async fn list_templates(
        &self,
        principal: &AuthPrincipal,
        page: &PageRequest,
    ) -> CoreResult<(Vec<LaunchTemplateDto>, PaginationMeta)> {
        let (rows, meta) = self.d01_repo.list_templates(principal, page).await?;
        let items = rows.into_iter().map(template_record_to_dto).collect();
        Ok((items, meta))
    }

    pub async fn update_template(
        &self,
        principal: &AuthPrincipal,
        template_id: Uuid,
        req: CreateTemplateRequestDto,
    ) -> CoreResult<Option<LaunchTemplateDto>> {
        validate_template_request(&req)?;
        let account_id = parse_optional_account_id(req.account_id.as_deref())?;
        let platform = infer_platform(req.platform, &req.blueprint_id);
        let config_json = build_template_config_json(&req)?;

        let script_opt = match req.startup_script.as_deref() {
            None => None,
            Some("") => Some(None),
            Some(script) => Some(self.encrypt_template_script(template_id, Some(script))?),
        };

        let rec = self
            .d01_repo
            .update_template(
                principal,
                template_id,
                UpdateTemplateRepoInput {
                    cloud_account_id: account_id,
                    name: req.name.trim().to_string(),
                    description: req.description.unwrap_or_default().trim().to_string(),
                    is_admin_shared: req.is_admin_shared,
                    region: req.region.trim().to_string(),
                    platform,
                    blueprint_id: req.blueprint_id.trim().to_string(),
                    bundle_id: req.bundle_id.trim().to_string(),
                    network_type: req.ip_address_type,
                    config_json,
                    script: script_opt,
                },
            )
            .await?;

        Ok(rec.map(template_record_to_dto))
    }

    pub async fn delete_template(
        &self,
        principal: &AuthPrincipal,
        template_id: Uuid,
    ) -> CoreResult<bool> {
        self.d01_repo.delete_template(principal, template_id).await
    }

    pub async fn clone_template(
        &self,
        principal: &AuthPrincipal,
        source_id: Uuid,
    ) -> CoreResult<Option<LaunchTemplateDto>> {
        let Some(src) = self.d01_repo.get_template(principal, source_id).await? else {
            return Ok(None);
        };
        let new_id = Uuid::new_v4();
        let reencrypted = if let (Some(ct), Some(kv), Some(nonce), Some(_sha)) = (
            src.encrypted_startup_script.as_ref(),
            src.script_key_version,
            src.script_nonce.as_ref(),
            src.script_sha256.as_ref(),
        ) {
            let plaintext = self.decrypt_template_script(source_id, ct, kv, nonce)?;
            self.encrypt_template_script(new_id, Some(&plaintext))?
        } else {
            None
        };

        let cloned_name = format!("{} (copy)", src.name);
        let cloned = self
            .d01_repo
            .clone_template(principal, source_id, new_id, cloned_name, reencrypted)
            .await?;
        Ok(cloned.map(template_record_to_dto))
    }

    pub async fn preview_create(
        &self,
        principal: &AuthPrincipal,
        req: &CreateInstanceRequestDto,
    ) -> CoreResult<InstancePreviewResponseDto> {
        validate_create_request_basic(req)?;
        let account_id = parse_account_id(&req.account_id)?;
        let req_owner = parse_optional_user_id(req.beneficiary_user_id.as_deref())?;
        let effective_owner = resolve_server_side_owner(principal, None, req_owner)?;
        let now = self.clock.now_utc();

        let snapshot = self
            .d01_repo
            .load_create_preflight_snapshot(
                principal,
                effective_owner,
                account_id,
                req.region.trim(),
                req.bundle_id.trim(),
                req.blueprint_id.trim(),
            )
            .await?;

        let principal_state = PrincipalAuthzState {
            principal: principal.clone(),
            expires_at: None,
        };
        authorize_create(
            &principal_state,
            snapshot.grant.as_ref(),
            &CreateScopeRequest {
                cloud_account_id: account_id,
                region: req.region.trim().to_string(),
                bundle_id: Some(req.bundle_id.trim().to_string()),
                blueprint_id: Some(req.blueprint_id.trim().to_string()),
                requested_owner_user_id: None,
                beneficiary_user_id: req_owner,
            },
            now,
        )?;

        if !snapshot.account_exists {
            return Err(CoreError::new(
                ErrorCode::NotFound,
                "Cloud account not found",
            ));
        }

        let mut blockers = Vec::new();
        if !snapshot.account_enabled {
            blockers.push("cloud_account_disabled".to_string());
        }
        if snapshot.traffic_create_blocked {
            blockers.push(
                snapshot
                    .traffic_block_reason
                    .clone()
                    .unwrap_or_else(|| "traffic_rule_block_create_on_exceed".to_string()),
            );
        }

        let platform = snapshot
            .blueprint
            .as_ref()
            .map(|b| b.platform)
            .unwrap_or_else(|| infer_platform(None, &req.blueprint_id));

        if platform == InstancePlatform::Linux && req.ssh_key_id.is_none() && !req.generate_new_key
        {
            blockers.push("linux_requires_ssh_key_or_generate_new_key".to_string());
        } else if let Some(ref key_id_raw) = req.ssh_key_id {
            if let Ok(key_uuid) = Uuid::parse_str(key_id_raw.trim()) {
                if self
                    .d01_repo
                    .find_ssh_key_for_create(
                        principal,
                        effective_owner,
                        account_id,
                        req.region.trim(),
                        key_uuid,
                    )
                    .await?
                    .is_none()
                {
                    blockers.push("ssh_key_not_found_or_unauthorized".to_string());
                }
            } else {
                blockers.push("invalid_ssh_key_id".to_string());
            }
        }

        if let Some(ref tpl_id_raw) = req.template_id {
            if let Ok(tpl_uuid) = Uuid::parse_str(tpl_id_raw.trim()) {
                if self
                    .d01_repo
                    .get_template(principal, tpl_uuid)
                    .await?
                    .is_none()
                {
                    blockers.push("template_not_found_or_unauthorized".to_string());
                }
            } else {
                blockers.push("invalid_template_id".to_string());
            }
        }

        let (price_available, unit_price_opt, currency) = match snapshot.bundle.as_ref() {
            Some(b) => match b.price_amount {
                Some(p) => (true, Some(Money::from_decimal(p, b.currency)?), b.currency),
                None => (false, None, b.currency),
            },
            None => (false, None, Currency::USD),
        };

        let estimated_monthly_cost = match unit_price_opt {
            Some(unit) => {
                let total_dec = unit.to_decimal() * Decimal::from(req.count);
                Money::from_decimal(total_dec, currency)?
            }
            None => Money::from_decimal(Decimal::ZERO, currency)?,
        };

        if !price_available
            && (req.max_price_limit.is_some()
                || snapshot.quota.as_ref().is_some_and(|q| {
                    q.max_bundle_price.is_some() || q.monthly_cost_limit.is_some()
                }))
        {
            blockers.push("price_unavailable_for_ceiling_check".to_string());
        }

        if let (Some(max_limit), Some(unit)) = (req.max_price_limit, unit_price_opt) {
            if unit.currency != max_limit.currency || unit.to_decimal() > max_limit.to_decimal() {
                blockers.push("bundle_price_exceeds_request_max_price_limit".to_string());
            }
        }

        let quota_svc = self.quota_service();
        let summary_before = quota_svc
            .get_user_quota_summary(principal, effective_owner)
            .await?
            .unwrap_or_else(|| empty_quota_summary(effective_owner, now));

        if let Some(ref q) = snapshot.quota {
            if q.valid_until.is_some_and(|vu| vu <= now) {
                blockers.push("user_quota_expired".to_string());
            }
            if let Some(ref allowed_reg) = q.allowed_regions {
                if !allowed_reg
                    .iter()
                    .any(|r| r == "*" || r == req.region.trim())
                {
                    blockers.push("region_not_in_user_quota".to_string());
                }
            }
            if let Some(ref allowed_b) = q.allowed_bundles {
                if !allowed_b
                    .iter()
                    .any(|b| b == "*" || b == req.bundle_id.trim())
                {
                    blockers.push("bundle_not_in_user_quota".to_string());
                }
            }
            if let Some(ref allowed_bp) = q.allowed_blueprints {
                if !allowed_bp
                    .iter()
                    .any(|bp| bp == "*" || bp == req.blueprint_id.trim())
                {
                    blockers.push("blueprint_not_in_user_quota".to_string());
                }
            }
            if let (Some(max_bp), Some(unit)) = (q.max_bundle_price, unit_price_opt) {
                if unit.currency != max_bp.currency || unit.to_decimal() > max_bp.to_decimal() {
                    blockers.push("bundle_price_exceeds_user_max_bundle_price".to_string());
                }
            }

            let cnt_i32 = i32::try_from(req.count).unwrap_or(i32::MAX);
            let used_inst = snapshot
                .counter
                .as_ref()
                .map_or(0, |c| c.active_instances_count + c.reserved_instances_count);
            if used_inst + cnt_i32 > q.max_instances {
                blockers.push("quota_exceeded_instances".to_string());
            }
            let today = now.date_naive();
            let used_daily = snapshot.counter.as_ref().map_or(0, |c| {
                if c.daily_create_utc_date == today {
                    c.daily_creates_used + c.daily_creates_reserved
                } else {
                    0
                }
            });
            if used_daily + cnt_i32 > q.max_daily_creates {
                blockers.push("quota_exceeded_daily_creates".to_string());
            }
        } else {
            blockers.push("no_user_quota_configured".to_string());
        }

        let aws_service_quota_ok = evaluate_aws_service_quotas(
            &snapshot.service_quotas,
            snapshot.bundle.as_ref().map_or(1, |b| b.cpu_count),
            req.count,
            &mut blockers,
        );

        let quota_after =
            project_quota_after(summary_before, req.count, estimated_monthly_cost, now);

        Ok(InstancePreviewResponseDto {
            eligible: blockers.is_empty(),
            blockers,
            count: req.count,
            price_available,
            estimated_monthly_cost,
            quota_after,
            aws_service_quota_ok,
        })
    }

    pub async fn prepare_create_command(
        &self,
        principal: &AuthPrincipal,
        req: &CreateInstanceRequestDto,
    ) -> CoreResult<PreparedCreateCommand> {
        validate_create_request_basic(req)?;
        let account_id = parse_account_id(&req.account_id)?;
        let req_owner = parse_optional_user_id(req.beneficiary_user_id.as_deref())?;
        let effective_owner = resolve_server_side_owner(principal, None, req_owner)?;
        let now = self.clock.now_utc();

        // Optional launch template resolution + re-verification.
        let mut template_script: Option<String> = None;
        let mut template_fw_id: Option<Uuid> = None;
        let template_id = match req
            .template_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            Some(raw) => {
                let tpl_uuid = Uuid::parse_str(raw).map_err(|_| {
                    CoreError::new(ErrorCode::ValidationError, "invalid template_id UUID")
                })?;
                let tpl = self
                    .d01_repo
                    .get_template(principal, tpl_uuid)
                    .await?
                    .ok_or_else(|| {
                        CoreError::new(ErrorCode::NotFound, "Launch template not found")
                    })?;
                template_fw_id = tpl.firewall_template_id();
                if let (Some(ct), Some(kv), Some(nonce)) = (
                    tpl.encrypted_startup_script.as_ref(),
                    tpl.script_key_version,
                    tpl.script_nonce.as_ref(),
                ) {
                    template_script = Some(self.decrypt_template_script(tpl.id, ct, kv, nonce)?);
                }
                Some(tpl.id)
            }
            None => None,
        };

        let snapshot = self
            .d01_repo
            .load_create_preflight_snapshot(
                principal,
                effective_owner,
                account_id,
                req.region.trim(),
                req.bundle_id.trim(),
                req.blueprint_id.trim(),
            )
            .await?;

        let principal_state = PrincipalAuthzState {
            principal: principal.clone(),
            expires_at: None,
        };
        authorize_create(
            &principal_state,
            snapshot.grant.as_ref(),
            &CreateScopeRequest {
                cloud_account_id: account_id,
                region: req.region.trim().to_string(),
                bundle_id: Some(req.bundle_id.trim().to_string()),
                blueprint_id: Some(req.blueprint_id.trim().to_string()),
                requested_owner_user_id: None,
                beneficiary_user_id: req_owner,
            },
            now,
        )?;

        if !snapshot.account_exists {
            return Err(CoreError::new(
                ErrorCode::NotFound,
                "Cloud account not found",
            ));
        }
        if !snapshot.account_enabled {
            return Err(CoreError::new(
                ErrorCode::ResourceConflict,
                "Cloud account is disabled",
            ));
        }
        if snapshot.traffic_create_blocked {
            return Err(CoreError::new(
                ErrorCode::BreakerLocked,
                "Instance creation is blocked by active traffic circuit-breaker policy",
            ));
        }

        let aws_account_id = snapshot.aws_account_id.ok_or_else(|| {
            CoreError::new(
                ErrorCode::InternalError,
                "missing aws_account_id on account",
            )
        })?;

        let platform = snapshot
            .blueprint
            .as_ref()
            .map(|b| b.platform)
            .unwrap_or_else(|| infer_platform(None, &req.blueprint_id));

        let (ssh_key_id, key_pair_name) = if let Some(ref key_raw) = req.ssh_key_id {
            let key_uuid = Uuid::parse_str(key_raw.trim()).map_err(|_| {
                CoreError::new(ErrorCode::ValidationError, "invalid ssh_key_id UUID")
            })?;
            let key = self
                .d01_repo
                .find_ssh_key_for_create(
                    principal,
                    effective_owner,
                    account_id,
                    req.region.trim(),
                    key_uuid,
                )
                .await?
                .ok_or_else(|| CoreError::new(ErrorCode::NotFound, "SSH key not found"))?;
            (Some(key_uuid), Some(key.cloud_key_name))
        } else if platform == InstancePlatform::Linux && !req.generate_new_key {
            return Err(CoreError::new(
                ErrorCode::ValidationError,
                "Linux instance creation requires ssh_key_id or generate_new_key=true",
            )
            .with_detail("ssh_key_id", "required for Linux instances"));
        } else {
            (None, None)
        };

        let fw_tpl_id = match req
            .firewall_template_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            Some(raw) => Some(Uuid::parse_str(raw).map_err(|_| {
                CoreError::new(
                    ErrorCode::ValidationError,
                    "invalid firewall_template_id UUID",
                )
            })?),
            None => template_fw_id,
        };
        let firewall_rules = if let Some(fw_id) = fw_tpl_id {
            self.d01_repo
                .find_firewall_template_rules(principal, fw_id)
                .await?
                .ok_or_else(|| CoreError::new(ErrorCode::NotFound, "Firewall template not found"))?
        } else {
            Vec::new()
        };

        let (unit_monthly_price, currency) = match snapshot.bundle.as_ref() {
            Some(b) => match b.price_amount {
                Some(p) => (Some(Money::from_decimal(p, b.currency)?), b.currency),
                None => (None, b.currency),
            },
            None => (None, Currency::USD),
        };

        if let Some(max_limit) = req.max_price_limit {
            let Some(unit) = unit_monthly_price else {
                return Err(CoreError::new(
                    ErrorCode::ValidationError,
                    "Bundle price unavailable; cannot satisfy max_price_limit constraint",
                ));
            };
            if unit.currency != max_limit.currency || unit.to_decimal() > max_limit.to_decimal() {
                return Err(CoreError::new(
                    ErrorCode::QuotaExceeded,
                    "Requested bundle price exceeds max_price_limit",
                ));
            }
        }

        let mut aws_blockers = Vec::new();
        let _ = evaluate_aws_service_quotas(
            &snapshot.service_quotas,
            snapshot.bundle.as_ref().map_or(1, |b| b.cpu_count),
            req.count,
            &mut aws_blockers,
        );
        if !aws_blockers.is_empty() {
            return Err(CoreError::new(
                ErrorCode::QuotaExceeded,
                format!(
                    "AWS service quota insufficient: {}",
                    aws_blockers.join(", ")
                ),
            ));
        }

        let availability_zone = req
            .availability_zone
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string)
            .or_else(|| snapshot.availability_zones.first().cloned())
            .unwrap_or_else(|| format!("{}a", req.region.trim()));

        let user_data_plaintext = req
            .user_data_script
            .as_deref()
            .filter(|s| !s.is_empty())
            .map(ToString::to_string)
            .or(template_script);
        let user_data_sha256 = user_data_plaintext
            .as_deref()
            .map(|s| hex::encode(Sha256::digest(s.as_bytes())));

        let traffic_rule_id = req
            .traffic_rule_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| {
                Uuid::parse_str(s).map_err(|_| {
                    CoreError::new(ErrorCode::ValidationError, "invalid traffic_rule_id UUID")
                })
            })
            .transpose()?;
        let schedule_id = req
            .schedule_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| {
                Uuid::parse_str(s).map_err(|_| {
                    CoreError::new(ErrorCode::ValidationError, "invalid schedule_id UUID")
                })
            })
            .transpose()?;

        let sanitized_tags = sanitize_user_tags(&req.tags);
        let alias_prefix = req
            .alias_prefix
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(req.name_prefix.trim())
            .to_string();

        Ok(PreparedCreateCommand {
            account_id,
            aws_account_id,
            effective_owner,
            region: req.region.trim().to_string(),
            availability_zone,
            blueprint_id: req.blueprint_id.trim().to_string(),
            bundle_id: req.bundle_id.trim().to_string(),
            platform,
            equivalence_group_key: snapshot
                .bundle
                .as_ref()
                .and_then(|b| b.equivalence_group_key.clone()),
            ip_address_type: req.ip_address_type,
            ssh_key_id,
            key_pair_name,
            generate_new_key: req.generate_new_key,
            user_data_plaintext,
            user_data_sha256,
            name_prefix: req.name_prefix.trim().to_string(),
            alias_prefix,
            count: req.count,
            unit_monthly_price,
            currency,
            sanitized_tags,
            firewall_rules,
            template_id,
            protection_locked: req.protection_locked,
            ddns_binding_template: req.ddns_binding_template.clone(),
            traffic_rule_id,
            schedule_id,
            expires_at: req.expires_at,
            active_credential_id: snapshot.active_credential_id,
        })
    }

    /// Build deterministic per-instance creation plan records (`instance_creation_batches` +
    /// `instance_creation_plans`) with unique `cloud_name`s and authoritative DB tags/intent.
    #[must_use]
    pub fn build_batch_plan_input(
        &self,
        prepared: &PreparedCreateCommand,
        batch_id: BatchId,
        quota_reservation_id: Option<QuotaReservationId>,
    ) -> NewCreationBatchInput {
        let mut plans = Vec::with_capacity(prepared.count as usize);
        for seq in 1..=prepared.count {
            let plan_id = Uuid::new_v4();
            let cloud_name =
                generate_unique_cloud_name(&prepared.name_prefix, batch_id, seq, plan_id);
            let display_alias = if prepared.count == 1 {
                prepared.alias_prefix.clone()
            } else {
                format!("{}-{seq:02}", prepared.alias_prefix)
            };

            let mut tags = build_authoritative_tags(
                &prepared.sanitized_tags,
                prepared.effective_owner,
                prepared.account_id,
                batch_id,
                plan_id,
            );
            if let Some(kp) = prepared
                .key_pair_name
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                tags.insert("KeyPairName".to_string(), kp.to_string());
            }
            if let Some(kid) = prepared.ssh_key_id {
                tags.insert("ssh_key_id".to_string(), kid.to_string());
            }
            if prepared.ddns_binding_template.is_some() {
                tags.insert("IntentDdns".to_string(), "pending".to_string());
            }
            if let Some(tr_id) = prepared.traffic_rule_id {
                tags.insert("IntentTrafficRuleID".to_string(), tr_id.to_string());
            }
            if let Some(sched_id) = prepared.schedule_id {
                tags.insert("IntentScheduleID".to_string(), sched_id.to_string());
            }
            if let Some(exp) = prepared.expires_at {
                tags.insert("IntentExpiresAt".to_string(), exp.to_rfc3339());
            }

            plans.push(NewCreationPlanInput {
                id: plan_id,
                sequence_no: seq as i32,
                cloud_name,
                display_alias,
                managed_tags: serde_json::to_value(&tags).unwrap_or_else(|_| json!({})),
            });
        }

        NewCreationBatchInput {
            batch_id,
            tenant_user_id: prepared.effective_owner,
            cloud_account_id: prepared.account_id,
            region: prepared.region.clone(),
            requested_count: prepared.count as i32,
            template_id: prepared.template_id,
            quota_reservation_id,
            plans,
        }
    }

    /// End-to-end atomic quota reservation + batch pre-reservation + `LightsailClient::create_instances`
    /// execution + dual-stack verification + conflict handling + failed-create quota rollback.
    pub async fn create_and_provision(
        &self,
        principal: &AuthPrincipal,
        req: &CreateInstanceRequestDto,
        idempotency_key: &str,
    ) -> CoreResult<BatchProvisionResult> {
        let lightsail = self.lightsail.as_ref().ok_or_else(|| {
            CoreError::new(
                ErrorCode::InternalError,
                "LightsailClient is not configured on ComputeCreateService",
            )
        })?;

        let prepared = self.prepare_create_command(principal, req).await?;
        let quota_svc = self.quota_service();
        let quota_req = QuotaReservationRequest::for_instance_op(
            QuotaActionType::CreateInstance,
            prepared.effective_owner,
            prepared.account_id,
            idempotency_key,
            vec![QuotaReservationItem {
                region: prepared.region.clone(),
                bundle_id: prepared.bundle_id.clone(),
                blueprint_id: prepared.blueprint_id.clone(),
                unit_monthly_price: prepared.unit_monthly_price,
                count: prepared.count,
            }],
        );
        let reservation = quota_svc.reserve_core(principal, quota_req).await?;

        let batch_id = BatchId::new_v4();
        let batch_input =
            self.build_batch_plan_input(&prepared, batch_id, Some(reservation.reservation_id));
        let detail = self
            .d01_repo
            .create_batch_and_plans(principal, &batch_input)
            .await?;

        self.execute_batch_plans(
            principal,
            lightsail.as_ref(),
            &prepared,
            &detail,
            reservation.reservation_id,
        )
        .await
    }

    /// Execute creation plans against `LightsailClient` and commit/rollback quota accurately.
    pub async fn execute_batch_plans(
        &self,
        principal: &AuthPrincipal,
        lightsail: &dyn LightsailClient,
        prepared: &PreparedCreateCommand,
        detail: &CreationBatchDetail,
        reservation_id: QuotaReservationId,
    ) -> CoreResult<BatchProvisionResult> {
        let batch_id = detail.batch.id;
        let now = self.clock.now_utc();
        let mut items = Vec::with_capacity(detail.plans.len());
        let mut succeeded_count: u32 = 0;
        let mut failed_count: u32 = 0;
        let mut unknown_count: u32 = 0;

        let cloud_ctx = CloudCallContext {
            account_id: prepared.account_id,
            aws_account_id: prepared.aws_account_id.clone(),
            region: prepared.region.clone(),
            credential_id: CredentialId(prepared.active_credential_id.unwrap_or_else(Uuid::new_v4)),
            credential_version: 1,
            request_id: RequestId::new(),
        };

        for plan in &detail.plans {
            let mut active_cloud_name = plan.cloud_name.clone();
            self.d01_repo
                .mark_plan_cloud_creating(principal, batch_id, plan.id, None)
                .await?;

            // Resolve SSH key: never fallback to shared region default key.
            let mut resolved_key_name = prepared.key_pair_name.clone();
            if resolved_key_name.is_none()
                && prepared.platform == InstancePlatform::Linux
                && prepared.generate_new_key
            {
                let unique_kp_name = format!(
                    "cp-kp-{}-{}",
                    &batch_id.0.simple().to_string()[..8],
                    plan.sequence_no
                );
                let kp_tags = build_authoritative_tags(
                    &BTreeMap::new(),
                    prepared.effective_owner,
                    prepared.account_id,
                    batch_id,
                    plan.id,
                );
                match lightsail
                    .create_key_pair(&cloud_ctx, &unique_kp_name, &kp_tags)
                    .await
                {
                    Ok((_fp, _privkey)) => {
                        resolved_key_name = Some(unique_kp_name);
                    }
                    Err(err) => {
                        failed_count += 1;
                        let _ = self
                            .d01_repo
                            .update_plan_state(
                                principal,
                                batch_id,
                                plan.id,
                                "failed",
                                Some(&err.message),
                            )
                            .await;
                        items.push(ProvisionedItemOutcome {
                            plan_id: plan.id,
                            sequence_no: plan.sequence_no,
                            cloud_name: active_cloud_name,
                            display_alias: plan.display_alias.clone(),
                            instance_id: None,
                            cloud_operation_id: None,
                            step_state: "failed".to_string(),
                            error: Some(err.message),
                        });
                        continue;
                    }
                }
            }

            let mut plan_tags = build_authoritative_tags(
                &prepared.sanitized_tags,
                prepared.effective_owner,
                prepared.account_id,
                batch_id,
                plan.id,
            );

            let mut create_res = None;
            for attempt in 0..2 {
                if attempt > 0 {
                    active_cloud_name = generate_unique_cloud_name(
                        &prepared.name_prefix,
                        batch_id,
                        plan.sequence_no as u32,
                        Uuid::new_v4(),
                    );
                    let _ = self
                        .d01_repo
                        .mark_plan_cloud_creating(
                            principal,
                            batch_id,
                            plan.id,
                            Some(&active_cloud_name),
                        )
                        .await;
                }

                let spec = CreateLightsailInstanceSpec {
                    instance_name: active_cloud_name.clone(),
                    availability_zone: prepared.availability_zone.clone(),
                    blueprint_id: prepared.blueprint_id.clone(),
                    bundle_id: prepared.bundle_id.clone(),
                    key_pair_name: resolved_key_name.clone(),
                    user_data: prepared.user_data_plaintext.clone(),
                    ip_address_type: prepared.ip_address_type,
                    tags: plan_tags.clone(),
                };

                match lightsail.create_instances(&cloud_ctx, &spec).await {
                    Ok(ops) => {
                        create_res = Some(Ok(ops));
                        break;
                    }
                    Err(err) if err.code == ErrorCode::ResourceConflict && attempt == 0 => {
                        // Cloud name collision in AWS -> regenerate unique cloud_name once.
                        continue;
                    }
                    Err(err) => {
                        create_res = Some(Err(err));
                        break;
                    }
                }
            }

            let ops = match create_res {
                Some(Ok(ops)) => ops,
                Some(Err(err)) => {
                    if err.code == ErrorCode::ProviderTimeout {
                        unknown_count += 1;
                        let _ = self
                            .d01_repo
                            .update_plan_state(
                                principal,
                                batch_id,
                                plan.id,
                                "unknown_outcome",
                                Some(&err.message),
                            )
                            .await;
                        items.push(ProvisionedItemOutcome {
                            plan_id: plan.id,
                            sequence_no: plan.sequence_no,
                            cloud_name: active_cloud_name,
                            display_alias: plan.display_alias.clone(),
                            instance_id: None,
                            cloud_operation_id: None,
                            step_state: "unknown_outcome".to_string(),
                            error: Some(err.message),
                        });
                    } else {
                        failed_count += 1;
                        let _ = self
                            .d01_repo
                            .update_plan_state(
                                principal,
                                batch_id,
                                plan.id,
                                "failed",
                                Some(&err.message),
                            )
                            .await;
                        items.push(ProvisionedItemOutcome {
                            plan_id: plan.id,
                            sequence_no: plan.sequence_no,
                            cloud_name: active_cloud_name,
                            display_alias: plan.display_alias.clone(),
                            instance_id: None,
                            cloud_operation_id: None,
                            step_state: "failed".to_string(),
                            error: Some(err.message),
                        });
                    }
                    continue;
                }
                None => continue,
            };

            let cloud_op_id = ops.first().map(|o| o.id.clone());

            // Fetch live instance details and enforce dual-stack networking if requested.
            let mut info_opt = lightsail
                .get_instance(&cloud_ctx, &active_cloud_name)
                .await
                .ok()
                .flatten();

            if prepared.ip_address_type == IpAddressType::Dualstack {
                let needs_dualstack = info_opt.as_ref().is_some_and(|info| {
                    info.ip_address_type != IpAddressType::Dualstack
                        || info.ipv6_addresses.is_empty()
                });
                if needs_dualstack
                    && lightsail
                        .set_ip_address_type(
                            &cloud_ctx,
                            &active_cloud_name,
                            IpAddressType::Dualstack,
                        )
                        .await
                        .is_ok()
                {
                    if let Ok(Some(refreshed)) =
                        lightsail.get_instance(&cloud_ctx, &active_cloud_name).await
                    {
                        info_opt = Some(refreshed);
                    }
                }
            }

            if !prepared.firewall_rules.is_empty() {
                let ports: Vec<LightsailPortInfo> = prepared
                    .firewall_rules
                    .iter()
                    .map(|r| LightsailPortInfo {
                        protocol: r.protocol.clone(),
                        from_port: r.from_port,
                        to_port: r.to_port,
                        cidrs: r.cidrs.clone(),
                        cidr_list_aliases: r.cidr_list_aliases.clone(),
                    })
                    .collect();
                let _ = lightsail
                    .put_instance_public_ports(&cloud_ctx, &active_cloud_name, &ports)
                    .await;
            }

            let persist_input = build_persist_input_from_info(
                plan,
                prepared,
                principal.user_id,
                &active_cloud_name,
                cloud_op_id.clone(),
                resolved_key_name.as_deref(),
                info_opt.as_ref(),
                &mut plan_tags,
            );

            let inst_id = self
                .d01_repo
                .persist_created_instance_and_complete_plan(principal, persist_input, now)
                .await?;

            // Push authoritative ResourceID tag to Lightsail resource (best-effort).
            let mut res_tag = BTreeMap::new();
            res_tag.insert("ResourceID".to_string(), inst_id.0.to_string());
            let _ = lightsail
                .tag_resource(&cloud_ctx, &active_cloud_name, &res_tag)
                .await;

            succeeded_count += 1;
            items.push(ProvisionedItemOutcome {
                plan_id: plan.id,
                sequence_no: plan.sequence_no,
                cloud_name: active_cloud_name,
                display_alias: plan.display_alias.clone(),
                instance_id: Some(inst_id),
                cloud_operation_id: cloud_op_id,
                step_state: "completed".to_string(),
                error: None,
            });
        }

        // Resolve quota reservation accurately: commit succeeded, release failed, hold unknown.
        let quota_svc = self.quota_service();
        let unit_cost_dec = prepared
            .unit_monthly_price
            .map_or(Decimal::ZERO, |m| m.to_decimal());

        if failed_count == 0 && unknown_count == 0 && succeeded_count > 0 {
            quota_svc.commit(principal, reservation_id).await?;
        } else if succeeded_count == 0 && unknown_count == 0 && failed_count > 0 {
            quota_svc.release(principal, reservation_id).await?;
        } else if succeeded_count == 0 && failed_count == 0 && unknown_count > 0 {
            quota_svc
                .mark_reconciling_unknown(principal, reservation_id)
                .await?;
        } else {
            let partial = PartialReservationResolution::for_instance_batch(
                succeeded_count as i32,
                failed_count as i32,
                unknown_count as i32,
                unit_cost_dec,
            );
            quota_svc
                .resolve_partial(principal, reservation_id, partial)
                .await?;
        }

        let batch_status = self
            .d01_repo
            .get_creation_batch(principal, batch_id)
            .await?
            .map_or_else(|| "unknown".to_string(), |d| d.batch.status);

        Ok(BatchProvisionResult {
            batch_id,
            quota_reservation_id: reservation_id,
            status: batch_status,
            succeeded_count,
            failed_count,
            unknown_count,
            items,
        })
    }

    /// Reconcile a single `unknown_outcome` creation plan after a cloud timeout (`ProviderTimeout`).
    pub async fn reconcile_unknown_plan(
        &self,
        principal: &AuthPrincipal,
        batch_id: BatchId,
        plan_id: Uuid,
        aws_account_id: AwsAccountId,
        prepared: &PreparedCreateCommand,
    ) -> CoreResult<ProvisionedItemOutcome> {
        let lightsail = self.lightsail.as_ref().ok_or_else(|| {
            CoreError::new(
                ErrorCode::InternalError,
                "LightsailClient is not configured on ComputeCreateService",
            )
        })?;
        let detail = self
            .d01_repo
            .get_creation_batch(principal, batch_id)
            .await?
            .ok_or_else(|| CoreError::new(ErrorCode::NotFound, "Creation batch not found"))?;
        let plan = detail
            .plans
            .iter()
            .find(|p| p.id == plan_id)
            .cloned()
            .ok_or_else(|| CoreError::new(ErrorCode::NotFound, "Creation plan not found"))?;

        let cloud_ctx = CloudCallContext {
            account_id: prepared.account_id,
            aws_account_id,
            region: prepared.region.clone(),
            credential_id: CredentialId(prepared.active_credential_id.unwrap_or_else(Uuid::new_v4)),
            credential_version: 1,
            request_id: RequestId::new(),
        };

        let unit_cost_dec = prepared
            .unit_monthly_price
            .map_or(Decimal::ZERO, |m| m.to_decimal());
        let quota_svc = self.quota_service();

        match lightsail.get_instance(&cloud_ctx, &plan.cloud_name).await? {
            Some(info) => {
                let mut plan_tags = build_authoritative_tags(
                    &prepared.sanitized_tags,
                    prepared.effective_owner,
                    prepared.account_id,
                    batch_id,
                    plan.id,
                );
                let persist_input = build_persist_input_from_info(
                    &plan,
                    prepared,
                    principal.user_id,
                    &plan.cloud_name,
                    plan.cloud_operation_id.clone(),
                    info.tags.get("KeyPairName").map(String::as_str),
                    Some(&info),
                    &mut plan_tags,
                );
                let inst_id = self
                    .d01_repo
                    .persist_created_instance_and_complete_plan(
                        principal,
                        persist_input,
                        self.clock.now_utc(),
                    )
                    .await?;
                if let Some(qres_id) = detail.batch.quota_reservation_id {
                    let _ = quota_svc
                        .resolve_partial(
                            principal,
                            qres_id,
                            PartialReservationResolution::for_instance_batch(
                                1,
                                0,
                                0,
                                unit_cost_dec,
                            ),
                        )
                        .await;
                }
                Ok(ProvisionedItemOutcome {
                    plan_id: plan.id,
                    sequence_no: plan.sequence_no,
                    cloud_name: plan.cloud_name,
                    display_alias: plan.display_alias,
                    instance_id: Some(inst_id),
                    cloud_operation_id: plan.cloud_operation_id,
                    step_state: "completed".to_string(),
                    error: None,
                })
            }
            None => {
                self.d01_repo
                    .update_plan_state(
                        principal,
                        batch_id,
                        plan.id,
                        "failed",
                        Some("reconciled absent in Lightsail"),
                    )
                    .await?;
                if let Some(qres_id) = detail.batch.quota_reservation_id {
                    let _ = quota_svc
                        .resolve_partial(
                            principal,
                            qres_id,
                            PartialReservationResolution::for_instance_batch(
                                0,
                                1,
                                0,
                                unit_cost_dec,
                            ),
                        )
                        .await;
                }
                Ok(ProvisionedItemOutcome {
                    plan_id: plan.id,
                    sequence_no: plan.sequence_no,
                    cloud_name: plan.cloud_name,
                    display_alias: plan.display_alias,
                    instance_id: None,
                    cloud_operation_id: plan.cloud_operation_id,
                    step_state: "failed".to_string(),
                    error: Some("reconciled absent in Lightsail".to_string()),
                })
            }
        }
    }

    fn encrypt_template_script(
        &self,
        template_id: Uuid,
        script: Option<&str>,
    ) -> CoreResult<Option<EncryptedScriptBlob>> {
        let Some(raw) = script else {
            return Ok(None);
        };
        if raw.is_empty() {
            return Ok(None);
        }
        let cipher = self.cipher.as_ref().ok_or_else(|| {
            CoreError::new(
                ErrorCode::EncryptionError,
                "SecretCipher is required to encrypt template startup scripts at rest",
            )
        })?;
        let key_version = cipher.current_key_version();
        let aad = AesGcmSecretCipher::build_aad(
            "instance_template",
            &template_id.to_string(),
            key_version,
        )?;
        let payload = cipher.encrypt(&aad, raw.as_bytes())?;
        let sha256 = Sha256::digest(raw.as_bytes()).to_vec();
        Ok(Some(EncryptedScriptBlob {
            ciphertext: payload.ciphertext,
            key_version: payload.key_version,
            nonce: payload.nonce,
            sha256,
        }))
    }

    fn decrypt_template_script(
        &self,
        template_id: Uuid,
        ciphertext: &[u8],
        key_version: i32,
        nonce: &[u8],
    ) -> CoreResult<String> {
        let cipher = self.cipher.as_ref().ok_or_else(|| {
            CoreError::new(
                ErrorCode::EncryptionError,
                "SecretCipher is required to decrypt template startup scripts",
            )
        })?;
        let aad = AesGcmSecretCipher::build_aad(
            "instance_template",
            &template_id.to_string(),
            key_version,
        )?;
        let payload = cp_core::EncryptedPayload {
            key_version,
            nonce: nonce.to_vec(),
            ciphertext: ciphertext.to_vec(),
        };
        let plain = cipher.decrypt(&aad, &payload)?;
        String::from_utf8(plain.to_vec()).map_err(|e| {
            CoreError::new(
                ErrorCode::EncryptionError,
                format!("decrypted startup script is not valid UTF-8: {e}"),
            )
        })
    }
}

pub fn generate_unique_cloud_name(
    prefix: &str,
    batch_id: BatchId,
    sequence_no: u32,
    plan_id: Uuid,
) -> String {
    let mut sanitized: String = prefix
        .trim()
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.' {
                c
            } else {
                '-'
            }
        })
        .collect();
    if sanitized.is_empty() {
        sanitized = "cp".to_string();
    }
    if sanitized.len() > 36 {
        sanitized.truncate(36);
    }
    let batch_short = &batch_id.0.simple().to_string()[..8];
    let plan_short = &plan_id.simple().to_string()[..6];
    format!("{sanitized}-{batch_short}-{sequence_no:02}-{plan_short}")
}

#[must_use]
pub fn sanitize_user_tags(raw: &BTreeMap<String, String>) -> BTreeMap<String, String> {
    raw.iter()
        .filter(|(k, _)| {
            let trimmed = k.trim();
            !trimmed.is_empty()
                && !trimmed.starts_with("cp:")
                && !RESERVED_TAG_KEYS
                    .iter()
                    .any(|reserved| reserved.eq_ignore_ascii_case(trimmed))
        })
        .map(|(k, v)| (k.trim().to_string(), v.trim().to_string()))
        .collect()
}

#[must_use]
pub fn build_authoritative_tags(
    user_tags: &BTreeMap<String, String>,
    owner_user_id: UserId,
    account_id: AccountId,
    batch_id: BatchId,
    plan_id: Uuid,
) -> BTreeMap<String, String> {
    let mut tags = sanitize_user_tags(user_tags);
    tags.insert("ManagedBy".to_string(), "CloudPilot".to_string());
    tags.insert("OwnerID".to_string(), owner_user_id.0.to_string());
    tags.insert("AccountID".to_string(), account_id.0.to_string());
    tags.insert("BatchID".to_string(), batch_id.0.to_string());
    tags.insert("PlanID".to_string(), plan_id.to_string());
    tags
}

#[allow(clippy::too_many_arguments)]
fn build_persist_input_from_info(
    plan: &CreationPlanRecord,
    prepared: &PreparedCreateCommand,
    actor_user_id: UserId,
    cloud_name: &str,
    cloud_operation_id: Option<String>,
    resolved_key_name: Option<&str>,
    info_opt: Option<&LightsailInstanceInfo>,
    tags: &mut BTreeMap<String, String>,
) -> PersistCreatedInstanceInput {
    let (
        arn,
        availability_zone,
        cloud_created_at,
        power_state,
        ip_address_type,
        public_ipv4,
        private_ipv4,
        ipv6_addresses,
        is_static_ip,
    ) = match info_opt {
        Some(info) => (
            Some(info.arn.clone()),
            info.availability_zone.clone(),
            Some(info.created_at),
            info.state,
            info.ip_address_type,
            info.public_ipv4,
            info.private_ipv4,
            info.ipv6_addresses.clone(),
            info.is_static_ip,
        ),
        None => (
            None,
            prepared.availability_zone.clone(),
            None,
            cp_core::InstancePowerState::Pending,
            prepared.ip_address_type,
            None,
            None,
            Vec::new(),
            false,
        ),
    };

    if let Some(kp) = resolved_key_name
        .or(prepared.key_pair_name.as_deref())
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        tags.insert("KeyPairName".to_string(), kp.to_string());
    }
    if let Some(kid) = prepared.ssh_key_id {
        tags.insert("ssh_key_id".to_string(), kid.to_string());
    }
    if prepared.ddns_binding_template.is_some() {
        tags.insert("IntentDdns".to_string(), "pending".to_string());
    }
    if let Some(tr_id) = prepared.traffic_rule_id {
        tags.insert("IntentTrafficRuleID".to_string(), tr_id.to_string());
    }
    if let Some(sched_id) = prepared.schedule_id {
        tags.insert("IntentScheduleID".to_string(), sched_id.to_string());
    }
    if let Some(exp) = prepared.expires_at {
        tags.insert("IntentExpiresAt".to_string(), exp.to_rfc3339());
    }

    PersistCreatedInstanceInput {
        plan_id: plan.id,
        batch_id: plan.batch_id,
        actor_user_id,
        tenant_user_id: prepared.effective_owner,
        cloud_account_id: prepared.account_id,
        aws_account_id: prepared.aws_account_id.clone(),
        region: prepared.region.clone(),
        availability_zone,
        cloud_name: cloud_name.to_string(),
        display_alias: plan.display_alias.clone(),
        arn,
        cloud_created_at,
        platform: prepared.platform,
        blueprint_id: prepared.blueprint_id.clone(),
        bundle_id: prepared.bundle_id.clone(),
        equivalence_group_key: prepared.equivalence_group_key.clone(),
        power_state,
        ip_address_type,
        public_ipv4,
        private_ipv4,
        ipv6_addresses,
        is_static_ip,
        static_ip_name: None,
        destroy_protected: prepared.protection_locked,
        tags: tags.clone(),
        cloud_operation_id,
        firewall_rules: prepared.firewall_rules.clone(),
        step_state: "completed".to_string(),
    }
}

fn validate_create_request_basic(req: &CreateInstanceRequestDto) -> CoreResult<()> {
    if req.region.trim().is_empty() {
        return Err(
            CoreError::new(ErrorCode::ValidationError, "region is required")
                .with_detail("region", "must not be empty"),
        );
    }
    if req.blueprint_id.trim().is_empty() {
        return Err(
            CoreError::new(ErrorCode::ValidationError, "blueprint_id is required")
                .with_detail("blueprint_id", "must not be empty"),
        );
    }
    if req.bundle_id.trim().is_empty() {
        return Err(
            CoreError::new(ErrorCode::ValidationError, "bundle_id is required")
                .with_detail("bundle_id", "must not be empty"),
        );
    }
    let name_len = req.name_prefix.trim().len();
    if !(1..=64).contains(&name_len) {
        return Err(CoreError::new(
            ErrorCode::ValidationError,
            "name_prefix length must be between 1 and 64",
        )
        .with_detail("name_prefix", "length must be 1..=64"));
    }
    if !(1..=MAX_BATCH_CREATE_COUNT).contains(&req.count) {
        return Err(CoreError::new(
            ErrorCode::ValidationError,
            format!("count must be between 1 and {MAX_BATCH_CREATE_COUNT}"),
        )
        .with_detail("count", "must be 1..=20"));
    }
    Ok(())
}

fn validate_template_request(req: &CreateTemplateRequestDto) -> CoreResult<()> {
    let name_len = req.name.trim().len();
    if !(1..=128).contains(&name_len) {
        return Err(CoreError::new(
            ErrorCode::ValidationError,
            "template name length must be between 1 and 128",
        )
        .with_detail("name", "length must be 1..=128"));
    }
    if req.region.trim().is_empty()
        || req.blueprint_id.trim().is_empty()
        || req.bundle_id.trim().is_empty()
    {
        return Err(CoreError::new(
            ErrorCode::ValidationError,
            "region, blueprint_id, and bundle_id are required",
        ));
    }
    Ok(())
}

fn build_template_config_json(req: &CreateTemplateRequestDto) -> CoreResult<Value> {
    let mut obj = serde_json::Map::new();
    if let Some(ref fw) = req.firewall_template_id {
        let trimmed = fw.trim();
        if !trimmed.is_empty() {
            let uuid = Uuid::parse_str(trimmed).map_err(|_| {
                CoreError::new(
                    ErrorCode::ValidationError,
                    "invalid firewall_template_id UUID",
                )
            })?;
            obj.insert(
                "firewall_template_id".to_string(),
                Value::String(uuid.to_string()),
            );
        }
    }
    if !req.authorized_user_ids.is_empty() {
        let mut parsed = Vec::with_capacity(req.authorized_user_ids.len());
        for raw in &req.authorized_user_ids {
            let uuid = Uuid::parse_str(raw.trim()).map_err(|_| {
                CoreError::new(
                    ErrorCode::ValidationError,
                    "invalid authorized_user_id UUID",
                )
            })?;
            parsed.push(Value::String(uuid.to_string()));
        }
        obj.insert("authorized_user_ids".to_string(), Value::Array(parsed));
    }
    Ok(Value::Object(obj))
}

fn parse_account_id(raw: &str) -> CoreResult<AccountId> {
    Uuid::parse_str(raw.trim())
        .map(AccountId)
        .map_err(|_| CoreError::new(ErrorCode::ValidationError, "invalid account_id UUID"))
}

fn parse_optional_account_id(raw: Option<&str>) -> CoreResult<Option<AccountId>> {
    match raw.map(str::trim).filter(|s| !s.is_empty()) {
        None => Ok(None),
        Some(s) => parse_account_id(s).map(Some),
    }
}

fn parse_optional_user_id(raw: Option<&str>) -> CoreResult<Option<UserId>> {
    match raw.map(str::trim).filter(|s| !s.is_empty()) {
        None => Ok(None),
        Some(s) => Uuid::parse_str(s)
            .map(UserId)
            .map(Some)
            .map_err(|_| CoreError::new(ErrorCode::ValidationError, "invalid user_id UUID")),
    }
}

fn normalize_platform(raw: &str) -> InstancePlatform {
    if raw.trim().to_ascii_lowercase().contains("win") {
        InstancePlatform::Windows
    } else {
        InstancePlatform::Linux
    }
}

fn infer_platform(explicit: Option<InstancePlatform>, blueprint_id: &str) -> InstancePlatform {
    if let Some(p) = explicit {
        return p;
    }
    if blueprint_id.to_ascii_lowercase().contains("windows") {
        InstancePlatform::Windows
    } else {
        InstancePlatform::Linux
    }
}

fn evaluate_aws_service_quotas(
    quotas: &[cp_db::repos::d01::ServiceQuotaRecord],
    bundle_vcpus: i32,
    count: u32,
    blockers: &mut Vec<String>,
) -> Option<bool> {
    if quotas.is_empty() {
        return None;
    }
    let mut known_any = false;
    let mut ok = true;
    for q in quotas {
        if q.is_unknown {
            continue;
        }
        let (Some(limit), Some(used)) = (q.limit_value, q.used_value) else {
            continue;
        };
        known_any = true;
        if q.quota_code == "L-D8F9C32A" {
            if used + f64::from(count) > limit {
                ok = false;
                blockers.push("aws_service_quota_running_instances_exceeded".to_string());
            }
        } else if q.quota_code == "L-4259AF9B" {
            let needed_vcpus = f64::from(bundle_vcpus.max(1)) * f64::from(count);
            if used + needed_vcpus > limit {
                ok = false;
                blockers.push("aws_service_quota_vcpus_exceeded".to_string());
            }
        }
    }
    known_any.then_some(ok)
}

fn empty_quota_summary(user_id: UserId, now: DateTime<Utc>) -> UserQuotaSummaryDto {
    let zero_metric = QuotaMetricDto {
        limit: Some(0),
        used: 0,
        reserved: 0,
        remaining: Some(0),
        reset_at: None,
    };
    UserQuotaSummaryDto {
        user_id: user_id.0.to_string(),
        allowed_account_ids: Vec::new(),
        allowed_regions: Vec::new(),
        allowed_bundles: Vec::new(),
        allowed_blueprints: Vec::new(),
        instances: zero_metric.clone(),
        daily_creates: QuotaMetricDto {
            reset_at: Some(next_utc_midnight(now)),
            ..zero_metric.clone()
        },
        monthly_traffic_bytes: zero_metric.clone(),
        daily_ip_rotations: zero_metric.clone(),
        ddns_records: zero_metric,
        monthly_budget: None,
        monthly_budget_used: None,
        monthly_budget_reserved: None,
        max_instance_price: None,
        allow_destroy: false,
        allow_auto_destroy: false,
        valid_until: None,
        monthly_budget_billed: None,
        monthly_budget_committed_estimate: None,
        monthly_budget_remaining: None,
        monthly_budget_reset_at: Some(next_utc_month_start(now)),
        currency_budgets: Vec::new(),
    }
}

fn project_quota_after(
    mut summary: UserQuotaSummaryDto,
    count: u32,
    estimated_cost: Money,
    now: DateTime<Utc>,
) -> UserQuotaSummaryDto {
    let cnt_i64 = i64::from(count);
    summary.instances.used += cnt_i64;
    if let Some(rem) = summary.instances.remaining.as_mut() {
        *rem = (*rem - cnt_i64).max(0);
    }
    summary.daily_creates.used += cnt_i64;
    if let Some(rem) = summary.daily_creates.remaining.as_mut() {
        *rem = (*rem - cnt_i64).max(0);
    }
    if summary.daily_creates.reset_at.is_none() {
        summary.daily_creates.reset_at = Some(next_utc_midnight(now));
    }
    if let Some(ref mut committed) = summary.monthly_budget_committed_estimate {
        if committed.currency == estimated_cost.currency {
            if let Ok(next_committed) = committed.checked_add(&estimated_cost) {
                *committed = next_committed;
            }
        }
    }
    if let Some(ref mut used) = summary.monthly_budget_used {
        if used.currency == estimated_cost.currency {
            if let Ok(next_used) = used.checked_add(&estimated_cost) {
                *used = next_used;
            }
        }
    }
    if summary.monthly_budget_reset_at.is_none() {
        summary.monthly_budget_reset_at = Some(next_utc_month_start(now));
    }
    for cb in &mut summary.currency_budgets {
        if cb.currency == estimated_cost.currency {
            if let Ok(next_c) = cb.committed_estimated_cost.checked_add(&estimated_cost) {
                cb.committed_estimated_cost = next_c;
            }
            if let Ok(next_t) = cb.total_used_cost.checked_add(&estimated_cost) {
                cb.total_used_cost = next_t;
            }
        }
    }
    summary
}

fn bundle_record_to_dto(rec: CatalogBundleRecord) -> CoreResult<BundleCatalogItemDto> {
    let price_per_month =
        Money::from_decimal(rec.price_amount.unwrap_or(Decimal::ZERO), rec.currency)?;
    let transfer_per_month_gb = rec
        .monthly_transfer_bytes
        .map(|b| (b / (1024 * 1024 * 1024)) as i32)
        .unwrap_or(0);
    Ok(BundleCatalogItemDto {
        bundle_id: rec.bundle_id,
        name: rec.name,
        cpu_count: rec.cpu_count,
        ram_size_gb: rec.ram_size_gb,
        disk_size_gb: rec.disk_size_gb,
        transfer_per_month_gb,
        supported_platforms: rec.supported_platforms,
        price_per_month,
        price_source: rec.price_source,
        updated_at: rec.fetched_at,
    })
}

fn blueprint_record_to_dto(rec: CatalogBlueprintRecord) -> BlueprintCatalogItemDto {
    BlueprintCatalogItemDto {
        blueprint_id: rec.blueprint_id,
        name: rec.name,
        platform: rec.platform,
        blueprint_type: rec.blueprint_type,
        version: None,
        min_power: rec.min_power,
        is_active: rec.is_active,
    }
}

fn template_record_to_dto(rec: LaunchTemplateRecord) -> LaunchTemplateDto {
    let authorized_user_ids = rec
        .authorized_user_ids()
        .into_iter()
        .map(|u| u.0.to_string())
        .collect();
    let firewall_template_id = rec.firewall_template_id().map(|id| id.to_string());
    LaunchTemplateDto {
        id: rec.id.to_string(),
        name: rec.name,
        version: rec.version,
        owner_user_id: rec.tenant_user_id.0.to_string(),
        account_id: rec
            .cloud_account_id
            .map(|a| a.0.to_string())
            .unwrap_or_default(),
        region: rec.region,
        blueprint_id: rec.blueprint_id,
        bundle_id: rec.bundle_id,
        ip_address_type: rec.network_type,
        has_startup_script: rec.encrypted_startup_script.is_some(),
        startup_script_sha256: rec.script_sha256.as_ref().map(hex::encode),
        authorized_user_ids,
        firewall_template_id,
        description: rec.description,
        is_admin_shared: rec.is_admin_shared,
        created_at: rec.created_at,
        updated_at: rec.updated_at,
    }
}
