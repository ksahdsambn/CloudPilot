//! Deployable least-privilege IAM policy templates, rendering, and setup guidance (`AWS-01.4`).

use cp_core::{
    AuthPrincipal, AwsAccountId, CoreError, CoreResult, CredentialKind, ErrorCode,
    PermissionCapability, PermissionCheckItem, PermissionCheckStatus,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;

pub const TEMPLATE_READONLY_DISCOVERY: &str =
    include_str!("../../../../../design/aws/iam_policies/readonly-discovery.json");
pub const TEMPLATE_COMPUTE_CREATE: &str =
    include_str!("../../../../../design/aws/iam_policies/compute-create.json");
pub const TEMPLATE_COMPUTE_LIFECYCLE: &str =
    include_str!("../../../../../design/aws/iam_policies/compute-lifecycle.json");
pub const TEMPLATE_COMPUTE_DESTROY_MANAGED: &str =
    include_str!("../../../../../design/aws/iam_policies/compute-destroy-managed.json");
pub const TEMPLATE_NETWORK_DNS_ROUTE53: &str =
    include_str!("../../../../../design/aws/iam_policies/network-dns-route53.json");
pub const TEMPLATE_COST_BILLING_BUDGETS: &str =
    include_str!("../../../../../design/aws/iam_policies/cost-billing-budgets.json");
pub const TEMPLATE_ASSUME_ROLE_TRUST: &str =
    include_str!("../../../../../design/aws/iam_policies/assume-role-trust-template.json");
pub const TEMPLATE_ASSUME_ROLE_SESSION_POLICY: &str =
    include_str!("../../../../../design/aws/iam_policies/assume-role-session-policy.json");

/// Maximum plaintext inline session policy length allowed by AWS STS `AssumeRole`.
pub const MAX_STS_INLINE_POLICY_CHARS: usize = 2048;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PolicyTemplateRenderParams {
    pub aws_account_id: String,
    pub managed_prefix: String,
    pub hosted_zone_id: String,
    pub allowed_subdomain_pattern: String,
    pub source_principal_arn: String,
    pub external_id: String,
}

impl PolicyTemplateRenderParams {
    #[must_use]
    pub fn for_account(aws_account_id: &AwsAccountId) -> Self {
        Self {
            aws_account_id: aws_account_id.0.clone(),
            managed_prefix: "cp-".to_string(),
            hosted_zone_id: "Z0123456789ABCDEFGHIJ".to_string(),
            allowed_subdomain_pattern: "*.dyn.example.com".to_string(),
            source_principal_arn: format!(
                "arn:aws:iam::{}:role/cloudpilot-runtime",
                aws_account_id.0
            ),
            external_id: "cp-ext-replace-with-high-entropy-secret".to_string(),
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct IamPolicyTemplatesBundle {
    pub readonly_json: String,
    pub operator_json: String,
    pub destroy_scoped_json: String,
    pub trust_policy_json: String,
    pub compute_create_json: String,
    pub compute_lifecycle_json: String,
    pub network_dns_route53_json: String,
    pub cost_billing_budgets_json: String,
    pub session_policy_minified_json: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct CredentialSetupGuidance {
    pub auth_mode: CredentialKind,
    pub summary: String,
    pub steps: Vec<String>,
    pub validation_commands: Vec<String>,
    pub security_notes: Vec<String>,
}

/// Minify an IAM JSON document and validate it fits within AWS STS's 2,048-character limit.
pub fn minify_and_validate_inline_policy(raw_json: &str) -> CoreResult<String> {
    let parsed: Value = serde_json::from_str(raw_json).map_err(|err| {
        CoreError::new(
            ErrorCode::ValidationError,
            format!("inline session policy is not valid JSON: {err}"),
        )
    })?;
    let minified = serde_json::to_string(&parsed).map_err(|err| {
        CoreError::new(
            ErrorCode::ValidationError,
            format!("failed to serialize inline session policy: {err}"),
        )
    })?;
    if minified.len() > MAX_STS_INLINE_POLICY_CHARS {
        return Err(CoreError::new(
            ErrorCode::ValidationError,
            format!(
                "minified inline STS session policy is {} bytes, exceeding AWS STS 2048-char limit",
                minified.len()
            ),
        ));
    }
    Ok(minified)
}

/// Return the default minified `assume-role-session-policy.json` (verified `<= 2048` bytes).
pub fn default_minified_assume_role_session_policy() -> CoreResult<String> {
    minify_and_validate_inline_policy(TEMPLATE_ASSUME_ROLE_SESSION_POLICY)
}

fn substitute_placeholders(
    template: &str,
    params: &PolicyTemplateRenderParams,
) -> CoreResult<String> {
    if params.managed_prefix.trim().is_empty() {
        return Err(CoreError::new(
            ErrorCode::ValidationError,
            "managed_prefix must not be empty for scoped IAM templates",
        ));
    }
    let rendered = template
        .replace("${AWS_ACCOUNT_ID}", &params.aws_account_id)
        .replace("${MANAGED_PREFIX}", &params.managed_prefix)
        .replace("${HOSTED_ZONE_ID}", &params.hosted_zone_id)
        .replace(
            "${ALLOWED_SUBDOMAIN_PATTERN}",
            &params.allowed_subdomain_pattern,
        )
        .replace("${SOURCE_PRINCIPAL_ARN}", &params.source_principal_arn)
        .replace("${CLOUDPILOT_EXTERNAL_ID}", &params.external_id);

    let _: Value = serde_json::from_str(&rendered).map_err(|err| {
        CoreError::new(
            ErrorCode::InternalError,
            format!("rendered IAM template is invalid JSON: {err}"),
        )
    })?;
    Ok(rendered)
}

fn merge_policy_statements(policies: &[&str]) -> CoreResult<String> {
    let mut all_statements: Vec<Value> = Vec::new();
    for raw in policies {
        let parsed: Value = serde_json::from_str(raw).map_err(|err| {
            CoreError::new(
                ErrorCode::InternalError,
                format!("failed to parse IAM policy JSON for operator bundle: {err}"),
            )
        })?;
        if let Some(arr) = parsed.get("Statement").and_then(Value::as_array) {
            all_statements.extend(arr.iter().cloned());
        }
    }
    let doc = serde_json::json!({
        "Version": "2012-10-17",
        "Statement": all_statements,
    });
    serde_json::to_string_pretty(&doc).map_err(|err| {
        CoreError::new(
            ErrorCode::InternalError,
            format!("failed to serialize merged operator IAM policy: {err}"),
        )
    })
}

/// Render all deployable IAM policy JSON templates from `design/aws/iam_policies/`.
pub fn render_iam_policy_templates(
    params: &PolicyTemplateRenderParams,
) -> CoreResult<IamPolicyTemplatesBundle> {
    let readonly_json = substitute_placeholders(TEMPLATE_READONLY_DISCOVERY, params)?;
    let compute_create_json = substitute_placeholders(TEMPLATE_COMPUTE_CREATE, params)?;
    let compute_lifecycle_json = substitute_placeholders(TEMPLATE_COMPUTE_LIFECYCLE, params)?;
    let destroy_scoped_json = substitute_placeholders(TEMPLATE_COMPUTE_DESTROY_MANAGED, params)?;
    let network_dns_route53_json = substitute_placeholders(TEMPLATE_NETWORK_DNS_ROUTE53, params)?;
    let cost_billing_budgets_json = substitute_placeholders(TEMPLATE_COST_BILLING_BUDGETS, params)?;
    let trust_policy_json = substitute_placeholders(TEMPLATE_ASSUME_ROLE_TRUST, params)?;
    let session_policy_minified_json =
        minify_and_validate_inline_policy(TEMPLATE_ASSUME_ROLE_SESSION_POLICY)?;

    let operator_json = merge_policy_statements(&[
        &compute_create_json,
        &compute_lifecycle_json,
        &network_dns_route53_json,
        &cost_billing_budgets_json,
    ])?;

    Ok(IamPolicyTemplatesBundle {
        readonly_json,
        operator_json,
        destroy_scoped_json,
        trust_policy_json,
        compute_create_json,
        compute_lifecycle_json,
        network_dns_route53_json,
        cost_billing_budgets_json,
        session_policy_minified_json,
    })
}

/// Generate mode-specific IAM setup guidance and verification steps (`AWS-01.4`).
#[must_use]
pub fn build_setup_guidance(
    auth_mode: CredentialKind,
    aws_account_id: &AwsAccountId,
) -> CredentialSetupGuidance {
    match auth_mode {
        CredentialKind::AccessKey => CredentialSetupGuidance {
            auth_mode,
            summary: format!(
                "Dedicated IAM User + Access Key for AWS account {} (no console password; least-privilege policies separated by concern).",
                aws_account_id.0
            ),
            steps: vec![
                "1. Create separate managed IAM policies from readonly_json, compute_create_json, compute_lifecycle_json, and destroy_scoped_json (plus optional network_dns_route53_json and cost_billing_budgets_json).".to_string(),
                "2. Create a dedicated IAM user (e.g. cloudpilot-svc) with programmatic access only and attach only the policies required for enabled panel features.".to_string(),
                "3. Generate an Access Key and bind it in CloudPilot; secrets are encrypted at rest with AES-256-GCM bound to (cloud_credential, cred_id, key_version).".to_string(),
                "4. Run read-only capability verification (sts:GetCallerIdentity + discovery + monitoring + dns + billing).".to_string(),
                "5. To rotate keys without downtime: create a second IAM Access Key, submit rotate in CloudPilot (verifies matching 12-digit AWS Account ID before overwriting), then deactivate and delete the old IAM key.".to_string(),
            ],
            validation_commands: vec![
                "aws sts get-caller-identity".to_string(),
                "aws lightsail get-regions --include-availability-zones --region us-east-1".to_string(),
                format!(
                    "aws iam simulate-principal-policy --policy-source-arn arn:aws:iam::{}:user/cloudpilot-svc --action-names lightsail:DeleteInstance --resource-arns arn:aws:lightsail:us-east-1:{}:Instance/external-prod-db",
                    aws_account_id.0, aws_account_id.0
                ),
            ],
            security_notes: vec![
                "Unattended auto-destroy requires BOTH account-scoped Lightsail Instance ARN (arn:aws:lightsail:*:<account>:Instance/*) AND aws:ResourceTag/ManagedBy=CloudPilot condition (Lightsail ARNs use random UUIDs).".to_string(),
                "Raw AWS list responses (Lightsail Get*, Route53 ListHostedZones) are filtered server-side by CloudPilot RBAC and PostgreSQL RLS.".to_string(),
            ],
        },
        CredentialKind::AssumeRole => CredentialSetupGuidance {
            auth_mode,
            summary: format!(
                "Cross-account or workload IAM Role + STS AssumeRole for AWS account {} with mandatory ExternalId and no fallback to source credentials.",
                aws_account_id.0
            ),
            steps: vec![
                "1. Grant the source identity (runtime workload role or dedicated source IAM user) ONLY sts:AssumeRole on the target Role ARN — never grant direct Lightsail/Route53 permissions on the source identity.".to_string(),
                "2. In the target account, render trust_policy_json with your SOURCE_PRINCIPAL_ARN and a high-entropy CLOUDPILOT_EXTERNAL_ID (2..1224 chars) and require sts:RoleSessionName matching cloudpilot-*.".to_string(),
                "3. Attach readonly_json and desired scoped policies (operator_json / destroy_scoped_json) to the target role.".to_string(),
                "4. Configure Role ARN, ExternalId, session name (cloudpilot-*), and duration (900..3600s) in CloudPilot. Temporary STS credentials remain strictly in memory.".to_string(),
                "5. Optionally attach the minified assume-role session policy (<= 2048 bytes) for further session-level restriction.".to_string(),
            ],
            validation_commands: vec![
                format!(
                    "aws sts assume-role --role-arn arn:aws:iam::{}:role/CloudPilotTargetRole --role-session-name cloudpilot-smoke-fail --external-id wrong-external-id",
                    aws_account_id.0
                ),
                format!(
                    "aws sts assume-role --role-arn arn:aws:iam::{}:role/CloudPilotTargetRole --role-session-name cloudpilot-smoke-test --external-id \"$CLOUDPILOT_EXTERNAL_ID\"",
                    aws_account_id.0
                ),
            ],
            security_notes: vec![
                "CloudPilot strictly forbids falling back to source credentials when sts:AssumeRole fails.".to_string(),
                "STS session cache is isolated by (credential_id, credential_version, role_arn, external_id) and purged immediately on disable/revocation.".to_string(),
                "Inline session policies are minified and strictly capped at 2,048 bytes per AWS STS limits.".to_string(),
            ],
        },
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CapabilityMatrixDescriptor {
    pub category: PermissionCapability,
    pub action: &'static str,
    pub api_name: &'static str,
    pub resource_type: &'static str,
    pub iam_permission: &'static str,
    pub deny_behavior: &'static str,
}

pub const CAPABILITY_MATRIX_DESCRIPTORS: &[CapabilityMatrixDescriptor] = &[
    CapabilityMatrixDescriptor {
        category: PermissionCapability::Discovery,
        action: "Verify identity & discover regions, bundles, blueprints, instances, quotas",
        api_name: "sts:GetCallerIdentity, lightsail:GetRegions, GetBundles, GetBlueprints, GetInstances, servicequotas:ListServiceQuotas",
        resource_type: "* (server-side filtered by CloudPilot)",
        iam_permission: "sts:GetCallerIdentity, lightsail:GetRegions, lightsail:GetBundles, lightsail:GetBlueprints, lightsail:GetInstances, servicequotas:ListServiceQuotas",
        deny_behavior: "Mark credential invalid or discovery missing; block account registration/rotation; never delete cached inventory.",
    },
    CapabilityMatrixDescriptor {
        category: PermissionCapability::Monitoring,
        action: "Collect 300s instance network & CPU traffic metrics",
        api_name: "lightsail:GetInstanceMetricData",
        resource_type: "*",
        iam_permission: "lightsail:GetInstanceMetricData",
        deny_behavior: "Mark monitoring missing; record collection gap; never coerce missing traffic metrics to 0.",
    },
    CapabilityMatrixDescriptor {
        category: PermissionCapability::Create,
        action: "Create Lightsail instances, key pairs & initial tags",
        api_name: "lightsail:CreateInstances, lightsail:CreateKeyPair, lightsail:TagResource",
        resource_type: "arn:aws:lightsail:*:<account>:Instance/<managed_prefix>*",
        iam_permission: "lightsail:CreateInstances, lightsail:CreateKeyPair, lightsail:TagResource (ManagedBy=CloudPilot)",
        deny_behavior: "Fail preflight/creation cleanly with ProviderAccessDenied; release reserved user quota slot.",
    },
    CapabilityMatrixDescriptor {
        category: PermissionCapability::Lifecycle,
        action: "Start, stop, reboot, SSH/RDP access, snapshots & disks",
        api_name: "lightsail:StartInstance, StopInstance, RebootInstance, GetInstanceAccessDetails, CreateInstanceSnapshot",
        resource_type: "arn:aws:lightsail:*:<account>:Instance/<managed_prefix>* (ManagedBy=CloudPilot)",
        iam_permission: "lightsail:StartInstance, lightsail:StopInstance, lightsail:RebootInstance, lightsail:GetInstanceAccessDetails, lightsail:CreateInstanceSnapshot",
        deny_behavior: "Fail job immediately without blind retry; record AWS RequestId in audit log.",
    },
    CapabilityMatrixDescriptor {
        category: PermissionCapability::Delete,
        action: "Manual delete instances, static IPs, snapshots & disks",
        api_name: "lightsail:DeleteInstance, ReleaseStaticIp, DeleteInstanceSnapshot, DeleteDisk, DeleteKeyPair",
        resource_type: "arn:aws:lightsail:*:<account>:Instance/<managed_prefix>*",
        iam_permission: "lightsail:DeleteInstance, lightsail:ReleaseStaticIp, lightsail:DeleteInstanceSnapshot, lightsail:DeleteDisk, lightsail:DeleteKeyPair",
        deny_behavior: "Fail deletion cleanly and preserve resource + tombstone audit trail.",
    },
    CapabilityMatrixDescriptor {
        category: PermissionCapability::Network,
        action: "Firewall rules, static IP allocate/attach/detach & IPv6 mode",
        api_name: "lightsail:PutInstancePublicPorts, AllocateStaticIp, AttachStaticIp, DetachStaticIp, SetIpAddressType",
        resource_type: "arn:aws:lightsail:*:<account>:Instance/*, StaticIp/*",
        iam_permission: "lightsail:PutInstancePublicPorts, lightsail:AllocateStaticIp, lightsail:AttachStaticIp, lightsail:DetachStaticIp, lightsail:SetIpAddressType",
        deny_behavior: "Abort network mutation, preserve last synced firewall state, surface permission error.",
    },
    CapabilityMatrixDescriptor {
        category: PermissionCapability::Dns,
        action: "Route 53 hosted zone discovery & scoped DDNS record updates",
        api_name: "route53:ListHostedZones, GetHostedZone, ListResourceRecordSets, ChangeResourceRecordSets, GetChange",
        resource_type: "arn:aws:route53:::hostedzone/<HOSTED_ZONE_ID>",
        iam_permission: "route53:ListHostedZones, route53:GetHostedZone, route53:ListResourceRecordSets, route53:ChangeResourceRecordSets, route53:GetChange",
        deny_behavior: "Mark DNS capability missing; preserve existing managed DNS records and alert user.",
    },
    CapabilityMatrixDescriptor {
        category: PermissionCapability::Billing,
        action: "Query AWS credits, budgets, and cost snapshots",
        api_name: "billing:GetCredits, budgets:DescribeBudgets, ce:GetCostAndUsage, ce:GetCostForecast",
        resource_type: "*, arn:aws:budgets::<account>:budget/*",
        iam_permission: "billing:GetCredits, budgets:ViewBudget, ce:GetCostAndUsage, ce:GetCostForecast",
        deny_behavior: "Display unauthorized status; never fill missing costs/credits with 0; never auto-destroy on missing cost data.",
    },
    CapabilityMatrixDescriptor {
        category: PermissionCapability::AutoDestroyScoped,
        action: "Unattended auto-destroy scoped strictly to CloudPilot-managed namespace",
        api_name: "lightsail:DeleteInstance (resource-level prefix + ManagedBy=CloudPilot)",
        resource_type: "arn:aws:lightsail:*:<account>:Instance/<managed_prefix>* (Condition: aws:ResourceTag/ManagedBy=CloudPilot)",
        iam_permission: "lightsail:DeleteInstance constrained to managed prefix + ManagedBy=CloudPilot",
        deny_behavior: "Disable unattended auto-destroy for account/targets and surface missing scope conditions.",
    },
];

#[must_use]
pub fn descriptor_for_capability(cap: PermissionCapability) -> &'static CapabilityMatrixDescriptor {
    CAPABILITY_MATRIX_DESCRIPTORS
        .iter()
        .find(|d| d.category == cap)
        .unwrap_or(&CAPABILITY_MATRIX_DESCRIPTORS[0])
}

/// Convert a [`PermissionCheckItem`] into the OpenAPI `PermissionCheckItem` JSON shape.
#[must_use]
pub fn to_openapi_permission_item(item: &PermissionCheckItem) -> Value {
    let desc = descriptor_for_capability(item.capability);
    let auto_destroy_eligible = item.capability == PermissionCapability::AutoDestroyScoped
        && item.status == PermissionCheckStatus::Verified;
    serde_json::json!({
        "category": item.capability,
        "action": desc.action,
        "api_name": desc.api_name,
        "resource_type": desc.resource_type,
        "iam_permission": desc.iam_permission,
        "status": item.status,
        "deny_behavior": if item.detail.is_empty() {
            desc.deny_behavior.to_string()
        } else {
            format!("{} ({})", desc.deny_behavior, item.detail)
        },
        "auto_destroy_eligible": auto_destroy_eligible,
        "checked_at": item.checked_at,
    })
}

pub fn _require_admin_marker(_p: &AuthPrincipal) {}
