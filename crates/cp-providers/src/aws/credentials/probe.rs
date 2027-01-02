//! 9-category read-only IAM capability probe and `auto_destroy_scoped` constraint verifier (`AWS-01.3`, `AWS-01.4`).

use async_trait::async_trait;
use chrono::{DateTime, Duration as ChronoDuration, Utc};
use cp_core::{
    BillingClient, BudgetsClient, Clock, CloudCallContext, CoreError, CoreResult, ErrorCode,
    LightsailClient, PermissionCapability, PermissionCheckItem, PermissionCheckStatus,
    Route53Client, ServiceQuotasClient, StsClient,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::HashSet;
use std::sync::Arc;

/// Result of inspecting IAM policy statements for write & scoped auto-destroy capabilities.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyCapabilityAssessment {
    pub create_status: Option<PermissionCheckStatus>,
    pub create_detail: String,
    pub lifecycle_status: Option<PermissionCheckStatus>,
    pub lifecycle_detail: String,
    pub delete_status: Option<PermissionCheckStatus>,
    pub delete_detail: String,
    pub network_status: Option<PermissionCheckStatus>,
    pub network_detail: String,
    pub auto_destroy_scoped_status: Option<PermissionCheckStatus>,
    pub auto_destroy_missing_conditions: Vec<String>,
}

/// Optional read-only IAM policy inspector (e.g. `iam:SimulatePrincipalPolicy` or static attached policy analyzer).
#[async_trait]
pub trait IamPolicyInspector: Send + Sync {
    async fn inspect_policies(
        &self,
        ctx: &CloudCallContext,
        caller_arn: &str,
        inline_session_policy: Option<&str>,
    ) -> CoreResult<PolicyCapabilityAssessment>;
}

/// Static IAM JSON policy document analyzer used for offline validation, session-policy
/// intersection checks, and test suites (`AWS-01.4`).
#[derive(Clone, Debug)]
pub struct StaticPolicyAnalyzer {
    policy_documents: Vec<Value>,
    managed_prefix: String,
}

impl StaticPolicyAnalyzer {
    pub fn from_policy_jsons(
        raw_docs: &[&str],
        managed_prefix: impl Into<String>,
    ) -> CoreResult<Self> {
        let mut parsed = Vec::with_capacity(raw_docs.len());
        for raw in raw_docs {
            let doc: Value = serde_json::from_str(raw).map_err(|err| {
                CoreError::new(
                    ErrorCode::ValidationError,
                    format!("invalid IAM policy JSON in StaticPolicyAnalyzer: {err}"),
                )
            })?;
            parsed.push(doc);
        }
        Ok(Self {
            policy_documents: parsed,
            managed_prefix: managed_prefix.into(),
        })
    }

    #[must_use]
    pub fn evaluate(
        &self,
        aws_account_id: &str,
        inline_session_policy: Option<&str>,
    ) -> PolicyCapabilityAssessment {
        let mut docs = self.policy_documents.clone();
        let session_doc = inline_session_policy.and_then(|s| serde_json::from_str::<Value>(s).ok());
        if let Some(ref sd) = session_doc {
            if docs.is_empty() {
                docs.push(sd.clone());
            }
        }

        let eval_action = |action: &str| -> bool {
            let allowed_by_identity = docs_allow_action(&docs, action);
            if !allowed_by_identity {
                return false;
            }
            if let Some(ref sd) = session_doc {
                docs_allow_action(std::slice::from_ref(sd), action)
            } else {
                true
            }
        };

        let create_ok =
            eval_action("lightsail:CreateInstances") && eval_action("lightsail:TagResource");
        let lifecycle_ok = eval_action("lightsail:StartInstance")
            && eval_action("lightsail:StopInstance")
            && eval_action("lightsail:RebootInstance");
        let delete_ok = eval_action("lightsail:DeleteInstance");
        let network_ok = eval_action("lightsail:PutInstancePublicPorts")
            && eval_action("lightsail:AllocateStaticIp")
            && eval_action("lightsail:AttachStaticIp");

        let mut missing_conditions = Vec::new();
        let auto_destroy_scoped_status = if !delete_ok {
            missing_conditions.push("missing lightsail:DeleteInstance permission".to_string());
            PermissionCheckStatus::Missing
        } else {
            let (has_prefix, has_tag_condition, has_unscoped_wildcard) =
                check_delete_instance_scoping(&docs, aws_account_id, &self.managed_prefix);
            let session_has_tag_cond = session_doc
                .as_ref()
                .map(|sd| {
                    let (_, tag_ok, _) = check_delete_instance_scoping(
                        std::slice::from_ref(sd),
                        aws_account_id,
                        &self.managed_prefix,
                    );
                    tag_ok
                })
                .unwrap_or(true);

            if !has_prefix {
                missing_conditions.push(format!(
                    "missing account-scoped Instance ARN constraint arn:aws:lightsail:*:{aws_account_id}:Instance/*"
                ));
            }
            if !has_tag_condition || !session_has_tag_cond {
                missing_conditions
                    .push("missing Condition aws:ResourceTag/ManagedBy=CloudPilot".to_string());
            }
            if has_unscoped_wildcard {
                missing_conditions.push(
                    "unscoped DeleteInstance on Resource '*' without ManagedBy=CloudPilot condition"
                        .to_string(),
                );
            }
            if missing_conditions.is_empty() {
                PermissionCheckStatus::Verified
            } else {
                PermissionCheckStatus::Missing
            }
        };

        PolicyCapabilityAssessment {
            create_status: Some(if create_ok {
                PermissionCheckStatus::Verified
            } else {
                PermissionCheckStatus::Missing
            }),
            create_detail: if create_ok {
                String::new()
            } else {
                "missing lightsail:CreateInstances or lightsail:TagResource".to_string()
            },
            lifecycle_status: Some(if lifecycle_ok {
                PermissionCheckStatus::Verified
            } else {
                PermissionCheckStatus::Missing
            }),
            lifecycle_detail: if lifecycle_ok {
                String::new()
            } else {
                "missing StartInstance/StopInstance/RebootInstance".to_string()
            },
            delete_status: Some(if delete_ok {
                PermissionCheckStatus::Verified
            } else {
                PermissionCheckStatus::Missing
            }),
            delete_detail: if delete_ok {
                String::new()
            } else {
                "missing lightsail:DeleteInstance".to_string()
            },
            network_status: Some(if network_ok {
                PermissionCheckStatus::Verified
            } else {
                PermissionCheckStatus::Missing
            }),
            network_detail: if network_ok {
                String::new()
            } else {
                "missing PutInstancePublicPorts/AllocateStaticIp/AttachStaticIp".to_string()
            },
            auto_destroy_scoped_status: Some(auto_destroy_scoped_status),
            auto_destroy_missing_conditions: missing_conditions,
        }
    }
}

#[async_trait]
impl IamPolicyInspector for StaticPolicyAnalyzer {
    async fn inspect_policies(
        &self,
        ctx: &CloudCallContext,
        _caller_arn: &str,
        inline_session_policy: Option<&str>,
    ) -> CoreResult<PolicyCapabilityAssessment> {
        Ok(self.evaluate(&ctx.aws_account_id.0, inline_session_policy))
    }
}

fn action_matches(pattern: &str, action: &str) -> bool {
    if pattern == "*" || pattern.eq_ignore_ascii_case(action) {
        return true;
    }
    if let Some(prefix) = pattern.strip_suffix('*') {
        return action
            .to_ascii_lowercase()
            .starts_with(&prefix.to_ascii_lowercase());
    }
    false
}

fn string_list_from_value(val: Option<&Value>) -> Vec<&str> {
    match val {
        Some(Value::String(s)) => vec![s.as_str()],
        Some(Value::Array(arr)) => arr.iter().filter_map(Value::as_str).collect(),
        _ => Vec::new(),
    }
}

fn docs_allow_action(docs: &[Value], action: &str) -> bool {
    let mut allowed = false;
    for doc in docs {
        let statements = doc
            .get("Statement")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        for stmt in statements {
            let effect = stmt.get("Effect").and_then(Value::as_str).unwrap_or("");
            let actions = string_list_from_value(stmt.get("Action"));
            if actions.iter().any(|p| action_matches(p, action)) {
                if effect.eq_ignore_ascii_case("Deny") && stmt.get("Condition").is_none() {
                    return false;
                }
                if effect.eq_ignore_ascii_case("Allow") {
                    allowed = true;
                }
            }
        }
    }
    allowed
}

fn check_delete_instance_scoping(
    docs: &[Value],
    aws_account_id: &str,
    managed_prefix: &str,
) -> (bool, bool, bool) {
    let mut has_prefix = false;
    let mut has_tag_condition = false;
    let mut has_unscoped_wildcard = false;

    for doc in docs {
        let statements = doc
            .get("Statement")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        for stmt in statements {
            let effect = stmt.get("Effect").and_then(Value::as_str).unwrap_or("");
            if !effect.eq_ignore_ascii_case("Allow") {
                continue;
            }
            let actions = string_list_from_value(stmt.get("Action"));
            if !actions
                .iter()
                .any(|p| action_matches(p, "lightsail:DeleteInstance"))
            {
                continue;
            }

            let resources = string_list_from_value(stmt.get("Resource"));
            let tag_cond = stmt
                .get("Condition")
                .and_then(|c| c.get("StringEquals"))
                .and_then(|se| se.get("aws:ResourceTag/ManagedBy"))
                .and_then(Value::as_str)
                == Some("CloudPilot");

            if tag_cond {
                has_tag_condition = true;
            }

            for res in resources {
                if res == "*" {
                    if !tag_cond {
                        has_unscoped_wildcard = true;
                    }
                    continue;
                }
                let expected_account_instance_wildcard =
                    format!("arn:aws:lightsail:*:{aws_account_id}:Instance/*");
                let expected_prefix_exact =
                    format!("arn:aws:lightsail:*:{aws_account_id}:Instance/{managed_prefix}");
                if res == expected_account_instance_wildcard
                    || (!managed_prefix.is_empty()
                        && (res.starts_with(&expected_prefix_exact)
                            || (res.contains(&format!(":Instance/{managed_prefix}"))
                                && res.ends_with('*'))))
                {
                    has_prefix = true;
                }
            }
        }
    }

    (has_prefix, has_tag_condition, has_unscoped_wildcard)
}

/// Complete dependency bundle required to run the 9-category read-only capability probe.
pub struct CapabilityProbeClients {
    pub sts: Arc<dyn StsClient>,
    pub lightsail: Arc<dyn LightsailClient>,
    pub service_quotas: Arc<dyn ServiceQuotasClient>,
    pub route53: Arc<dyn Route53Client>,
    pub billing: Arc<dyn BillingClient>,
    pub budgets: Arc<dyn BudgetsClient>,
    pub policy_inspector: Option<Arc<dyn IamPolicyInspector>>,
    pub clock: Arc<dyn Clock>,
}

/// Output of running the 9-category read-only IAM capability probe (`AWS-01.3`, `AWS-01.4`).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CapabilityProbeReport {
    pub valid: bool,
    pub aws_account_id: Option<String>,
    pub caller_arn: Option<String>,
    pub tested_at: DateTime<Utc>,
    pub auto_destroy_capable: bool,
    pub auto_destroy_missing_conditions: Vec<String>,
    pub checks: Vec<PermissionCheckItem>,
    pub missing_permissions: Vec<String>,
}

/// Execute strictly read-only capability probes across all 9 canonical IAM categories.
pub async fn run_read_only_capability_probe(
    clients: &CapabilityProbeClients,
    ctx: &CloudCallContext,
    inline_session_policy: Option<&str>,
) -> CapabilityProbeReport {
    let tested_at = clients.clock.now_utc();
    let mut checks = Vec::with_capacity(9);
    let mut missing_permissions = Vec::new();
    let mut seen_missing = HashSet::new();

    let mut push_missing = |perm: &str| {
        if seen_missing.insert(perm.to_string()) {
            missing_permissions.push(perm.to_string());
        }
    };

    // 1. Identity + Discovery
    let caller_identity = match clients.sts.get_caller_identity(ctx).await {
        Ok(id) => Some(id),
        Err(err) => {
            let status = if err.code == ErrorCode::ProviderAccessDenied {
                push_missing("sts:GetCallerIdentity");
                PermissionCheckStatus::Missing
            } else {
                PermissionCheckStatus::Unverified
            };
            checks.push(PermissionCheckItem {
                capability: PermissionCapability::Discovery,
                status,
                detail: format!("sts:GetCallerIdentity failed: {}", err.message),
                checked_at: tested_at,
            });
            for cap in [
                PermissionCapability::Monitoring,
                PermissionCapability::Create,
                PermissionCapability::Lifecycle,
                PermissionCapability::Delete,
                PermissionCapability::Network,
                PermissionCapability::Dns,
                PermissionCapability::Billing,
                PermissionCapability::AutoDestroyScoped,
            ] {
                checks.push(PermissionCheckItem {
                    capability: cap,
                    status: PermissionCheckStatus::Unverified,
                    detail: "skipped because caller identity verification failed".to_string(),
                    checked_at: tested_at,
                });
            }
            return CapabilityProbeReport {
                valid: false,
                aws_account_id: None,
                caller_arn: None,
                tested_at,
                auto_destroy_capable: false,
                auto_destroy_missing_conditions: vec![
                    "caller identity could not be verified".to_string()
                ],
                checks,
                missing_permissions,
            };
        }
    };

    let identity = caller_identity.expect("checked Some above");
    let mut discovery_missing = Vec::new();
    let mut discovery_transient = Vec::new();
    let mut first_instance_name: Option<String> = None;

    match clients.lightsail.get_regions(ctx).await {
        Ok(_) => {}
        Err(e) if e.code == ErrorCode::ProviderAccessDenied => {
            discovery_missing.push("lightsail:GetRegions");
        }
        Err(e) => discovery_transient.push(format!("GetRegions: {}", e.message)),
    }
    match clients.lightsail.get_bundles(ctx).await {
        Ok(_) => {}
        Err(e) if e.code == ErrorCode::ProviderAccessDenied => {
            discovery_missing.push("lightsail:GetBundles");
        }
        Err(e) => discovery_transient.push(format!("GetBundles: {}", e.message)),
    }
    match clients.lightsail.get_blueprints(ctx).await {
        Ok(_) => {}
        Err(e) if e.code == ErrorCode::ProviderAccessDenied => {
            discovery_missing.push("lightsail:GetBlueprints");
        }
        Err(e) => discovery_transient.push(format!("GetBlueprints: {}", e.message)),
    }
    match clients.lightsail.get_instances(ctx).await {
        Ok(instances) => {
            first_instance_name = instances.first().map(|i| i.name.clone());
        }
        Err(e) if e.code == ErrorCode::ProviderAccessDenied => {
            discovery_missing.push("lightsail:GetInstances");
        }
        Err(e) => discovery_transient.push(format!("GetInstances: {}", e.message)),
    }
    match clients
        .service_quotas
        .list_service_quotas(ctx, "lightsail")
        .await
    {
        Ok(_) => {}
        Err(e) if e.code == ErrorCode::ProviderAccessDenied => {
            discovery_missing.push("servicequotas:ListServiceQuotas");
        }
        Err(e) => discovery_transient.push(format!("ListServiceQuotas: {}", e.message)),
    }

    let (discovery_status, discovery_detail) = if !discovery_missing.is_empty() {
        for p in &discovery_missing {
            push_missing(p);
        }
        (
            PermissionCheckStatus::Missing,
            format!("missing permissions: {}", discovery_missing.join(", ")),
        )
    } else if !discovery_transient.is_empty() {
        (
            PermissionCheckStatus::Unverified,
            format!("transient probe errors: {}", discovery_transient.join("; ")),
        )
    } else {
        (PermissionCheckStatus::Verified, String::new())
    };
    checks.push(PermissionCheckItem {
        capability: PermissionCapability::Discovery,
        status: discovery_status,
        detail: discovery_detail,
        checked_at: tested_at,
    });

    // 2. Monitoring (read-only GetInstanceMetricData)
    let probe_instance = first_instance_name
        .as_deref()
        .unwrap_or("cp-iam-probe-nonexistent");
    let end = tested_at;
    let start = end - ChronoDuration::minutes(10);
    let (monitoring_status, monitoring_detail) = match clients
        .lightsail
        .get_instance_metric_data(ctx, probe_instance, "NetworkIn", start, end, 300)
        .await
    {
        Ok(_) => (PermissionCheckStatus::Verified, String::new()),
        // NotFound on probe name proves IAM authorized lightsail:GetInstanceMetricData.
        Err(e) if e.code == ErrorCode::NotFound => (PermissionCheckStatus::Verified, String::new()),
        Err(e) if e.code == ErrorCode::ProviderAccessDenied => {
            push_missing("lightsail:GetInstanceMetricData");
            (
                PermissionCheckStatus::Missing,
                "missing permission: lightsail:GetInstanceMetricData".to_string(),
            )
        }
        Err(e) => (
            PermissionCheckStatus::Unverified,
            format!("transient monitoring probe error: {}", e.message),
        ),
    };
    checks.push(PermissionCheckItem {
        capability: PermissionCapability::Monitoring,
        status: monitoring_status,
        detail: monitoring_detail,
        checked_at: tested_at,
    });

    // 3..6 & 9. Policy-inspected mutation categories (`create`, `lifecycle`, `delete`, `network`, `auto_destroy_scoped`)
    let policy_assessment = if let Some(inspector) = &clients.policy_inspector {
        match inspector
            .inspect_policies(ctx, &identity.arn, inline_session_policy)
            .await
        {
            Ok(a) => a,
            Err(err) => PolicyCapabilityAssessment {
                create_detail: format!("policy inspection unavailable: {}", err.message),
                lifecycle_detail: format!("policy inspection unavailable: {}", err.message),
                delete_detail: format!("policy inspection unavailable: {}", err.message),
                network_detail: format!("policy inspection unavailable: {}", err.message),
                auto_destroy_missing_conditions: vec![format!(
                    "IAM policy inspection unavailable ({})",
                    err.message
                )],
                ..Default::default()
            },
        }
    } else {
        PolicyCapabilityAssessment {
            create_detail: "write capability unverified in read-only probe".to_string(),
            lifecycle_detail: "write capability unverified in read-only probe".to_string(),
            delete_detail: "write capability unverified in read-only probe".to_string(),
            network_detail: "write capability unverified in read-only probe".to_string(),
            auto_destroy_missing_conditions: vec![
                "resource-level ARN prefix (${MANAGED_PREFIX}*) and aws:ResourceTag/ManagedBy=CloudPilot condition could not be verified without IAM policy simulation".to_string(),
            ],
            ..Default::default()
        }
    };

    let create_status = policy_assessment
        .create_status
        .unwrap_or(PermissionCheckStatus::Unverified);
    if create_status == PermissionCheckStatus::Missing {
        push_missing("lightsail:CreateInstances");
    }
    checks.push(PermissionCheckItem {
        capability: PermissionCapability::Create,
        status: create_status,
        detail: policy_assessment.create_detail,
        checked_at: tested_at,
    });

    let lifecycle_status = policy_assessment
        .lifecycle_status
        .unwrap_or(PermissionCheckStatus::Unverified);
    if lifecycle_status == PermissionCheckStatus::Missing {
        push_missing("lightsail:StartInstance/StopInstance/RebootInstance");
    }
    checks.push(PermissionCheckItem {
        capability: PermissionCapability::Lifecycle,
        status: lifecycle_status,
        detail: policy_assessment.lifecycle_detail,
        checked_at: tested_at,
    });

    let delete_status = policy_assessment
        .delete_status
        .unwrap_or(PermissionCheckStatus::Unverified);
    if delete_status == PermissionCheckStatus::Missing {
        push_missing("lightsail:DeleteInstance");
    }
    checks.push(PermissionCheckItem {
        capability: PermissionCapability::Delete,
        status: delete_status,
        detail: policy_assessment.delete_detail,
        checked_at: tested_at,
    });

    let network_status = policy_assessment
        .network_status
        .unwrap_or(PermissionCheckStatus::Unverified);
    if network_status == PermissionCheckStatus::Missing {
        push_missing("lightsail:PutInstancePublicPorts/AllocateStaticIp");
    }
    checks.push(PermissionCheckItem {
        capability: PermissionCapability::Network,
        status: network_status,
        detail: policy_assessment.network_detail,
        checked_at: tested_at,
    });

    // 7. DNS (read-only Route53 ListHostedZones)
    let (dns_status, dns_detail) = match clients.route53.list_hosted_zones(ctx).await {
        Ok(_) => (PermissionCheckStatus::Verified, String::new()),
        Err(e) if e.code == ErrorCode::ProviderAccessDenied => {
            push_missing("route53:ListHostedZones");
            (
                PermissionCheckStatus::Missing,
                "missing permission: route53:ListHostedZones".to_string(),
            )
        }
        Err(e) => (
            PermissionCheckStatus::Unverified,
            format!("transient route53 probe error: {}", e.message),
        ),
    };
    checks.push(PermissionCheckItem {
        capability: PermissionCapability::Dns,
        status: dns_status,
        detail: dns_detail,
        checked_at: tested_at,
    });

    // 8. Billing (free read-only billing:GetCredits & budgets:DescribeBudgets; avoids $0.01 ce:GetCostAndUsage)
    let mut billing_missing = Vec::new();
    let mut billing_transient = Vec::new();

    match clients.billing.get_credits(ctx).await {
        Ok((_, cp_core::CostDataStatus::PermissionDenied)) => {
            billing_missing.push("billing:GetCredits");
        }
        Ok((_, cp_core::CostDataStatus::Unavailable)) => {
            billing_transient.push("billing:GetCredits unavailable".to_string());
        }
        Ok(_) => {}
        Err(e) if e.code == ErrorCode::ProviderAccessDenied => {
            billing_missing.push("billing:GetCredits");
        }
        Err(e) => billing_transient.push(format!("GetCredits: {}", e.message)),
    }

    match clients.budgets.describe_budgets(ctx).await {
        Ok((_, cp_core::CostDataStatus::PermissionDenied)) => {
            billing_missing.push("budgets:ViewBudget");
        }
        Ok((_, cp_core::CostDataStatus::Unavailable)) => {
            billing_transient.push("budgets:DescribeBudgets unavailable".to_string());
        }
        Ok(_) => {}
        Err(e) if e.code == ErrorCode::ProviderAccessDenied => {
            billing_missing.push("budgets:ViewBudget");
        }
        Err(e) => billing_transient.push(format!("DescribeBudgets: {}", e.message)),
    }

    let (billing_status, billing_detail) = if !billing_missing.is_empty() {
        for p in &billing_missing {
            push_missing(p);
        }
        (
            PermissionCheckStatus::Missing,
            format!("missing permissions: {}", billing_missing.join(", ")),
        )
    } else if !billing_transient.is_empty() {
        (
            PermissionCheckStatus::Unverified,
            format!(
                "transient billing probe errors: {}",
                billing_transient.join("; ")
            ),
        )
    } else {
        (PermissionCheckStatus::Verified, String::new())
    };
    checks.push(PermissionCheckItem {
        capability: PermissionCapability::Billing,
        status: billing_status,
        detail: billing_detail,
        checked_at: tested_at,
    });

    // 9. auto_destroy_scoped
    let auto_destroy_status = policy_assessment
        .auto_destroy_scoped_status
        .unwrap_or(PermissionCheckStatus::Unverified);
    let auto_destroy_capable = auto_destroy_status == PermissionCheckStatus::Verified
        && policy_assessment.auto_destroy_missing_conditions.is_empty();
    let auto_destroy_detail = if auto_destroy_capable {
        "verified resource ARN prefix + ManagedBy=CloudPilot tag condition".to_string()
    } else {
        policy_assessment.auto_destroy_missing_conditions.join("; ")
    };
    if auto_destroy_status == PermissionCheckStatus::Missing {
        push_missing("lightsail:DeleteInstance[ManagedBy=CloudPilot+prefix]");
    }
    checks.push(PermissionCheckItem {
        capability: PermissionCapability::AutoDestroyScoped,
        status: auto_destroy_status,
        detail: auto_destroy_detail,
        checked_at: tested_at,
    });

    CapabilityProbeReport {
        valid: true,
        aws_account_id: Some(identity.aws_account_id.0),
        caller_arn: Some(identity.arn),
        tested_at,
        auto_destroy_capable,
        auto_destroy_missing_conditions: policy_assessment.auto_destroy_missing_conditions,
        checks,
        missing_permissions,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::aws::credentials::policies::{
        render_iam_policy_templates, PolicyTemplateRenderParams,
    };
    use cp_core::AwsAccountId;

    #[test]
    fn static_policy_analyzer_accepts_rendered_uuid_arn_templates_and_rejects_unscoped() {
        let params =
            PolicyTemplateRenderParams::for_account(&AwsAccountId("123456789012".to_string()));
        let bundle = render_iam_policy_templates(&params).expect("render templates");
        let analyzer = StaticPolicyAnalyzer::from_policy_jsons(
            &[
                &bundle.readonly_json,
                &bundle.compute_create_json,
                &bundle.compute_lifecycle_json,
                &bundle.destroy_scoped_json,
            ],
            "cp-",
        )
        .expect("parse rendered policies");
        let ok = analyzer.evaluate("123456789012", None);
        assert_eq!(ok.create_status, Some(PermissionCheckStatus::Verified));
        assert_eq!(ok.lifecycle_status, Some(PermissionCheckStatus::Verified));
        assert_eq!(ok.delete_status, Some(PermissionCheckStatus::Verified));
        assert_eq!(ok.network_status, Some(PermissionCheckStatus::Verified));
        assert_eq!(
            ok.auto_destroy_scoped_status,
            Some(PermissionCheckStatus::Verified)
        );
        assert!(ok.auto_destroy_missing_conditions.is_empty());

        let missing_tag = r#"{
            "Version": "2012-10-17",
            "Statement": [{
                "Effect": "Allow",
                "Action": ["lightsail:DeleteInstance"],
                "Resource": "arn:aws:lightsail:*:123456789012:Instance/*"
            }]
        }"#;
        let bad_tag = StaticPolicyAnalyzer::from_policy_jsons(&[missing_tag], "cp-")
            .expect("parse")
            .evaluate("123456789012", None);
        assert_eq!(
            bad_tag.auto_destroy_scoped_status,
            Some(PermissionCheckStatus::Missing)
        );

        let unscoped_star = r#"{
            "Version": "2012-10-17",
            "Statement": [{
                "Effect": "Allow",
                "Action": ["lightsail:DeleteInstance"],
                "Resource": "*"
            }]
        }"#;
        let bad_star = StaticPolicyAnalyzer::from_policy_jsons(&[unscoped_star], "cp-")
            .expect("parse")
            .evaluate("123456789012", None);
        assert_eq!(
            bad_star.auto_destroy_scoped_status,
            Some(PermissionCheckStatus::Missing)
        );
    }
}
