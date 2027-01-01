# CloudPilot AWS IAM Policies — Setup & Testing Guide (`AWS-01`, `AWS-02`)

This directory contains deployable, least-privilege AWS IAM policy templates split by operational concern per `REQUIREMENTS.md` Section 5 (`AWS-01`) and Section 6 (`VM-03`).

---

## 1. Policy Inventory & Separation of Concerns

| File | Concern | Required? | Key Constraints / Notes |
| --- | --- | --- | --- |
| `readonly-discovery.json` | Identity check, Lightsail discovery, `GetInstanceMetricData`, Service Quotas | Yes (Baseline) | **Excludes** `lightsail:GetInstanceAccessDetails` (sensitive SSH/RDP access) and all mutations. |
| `compute-create.json` | Instance, snapshot-restore, disk, key-pair, and static-IP creation | Optional (if create enabled) | Enforces `aws:RequestTag/ManagedBy = CloudPilot` on `CreateInstances`, `CreateKeyPair`, `CreateDisk`, `TagResource`, and snapshot restores. |
| `compute-lifecycle.json` | Start/stop/reboot, firewall, static IP bind/unbind, disk attach/detach, snapshots, tagging, `GetInstanceAccessDetails` | Optional (if lifecycle enabled) | Scoped to `${MANAGED_PREFIX}*` ARNs and `aws:ResourceTag/ManagedBy = CloudPilot`. Separates `GetInstanceAccessDetails` in its own `Sid` (`LightsailManagedInstanceSensitiveAccess`) so operators can omit it if SSH/RDP retrieval is disabled. Explicitly denies `UntagResource` removing `ManagedBy`. |
| `compute-destroy-managed.json` | Destructive cleanup (`DeleteInstance`, `ReleaseStaticIp`, `DeleteInstanceSnapshot`, `DeleteDisk`, `DeleteDiskSnapshot`, `DeleteKeyPair`) | Optional (required for delete / auto-destroy) | Requires **both** `${MANAGED_PREFIX}*` ARN scope and `aws:ResourceTag/ManagedBy = CloudPilot`. Excludes `lightsail:DeleteAutoSnapshot` (AWS IAM supports `*` only). |
| `network-dns-route53.json` | Route 53 hosted-zone discovery & scoped DDNS (`A`/`AAAA`) updates | Optional (if Route 53 DDNS used) | Scoped to specific `hostedzone/${HOSTED_ZONE_ID}`, `A`/`AAAA` only, and `NormalizedRecordNames` pattern `${ALLOWED_SUBDOMAIN_PATTERN}`. |
| `cost-billing-budgets.json` | Cost Explorer (`GetCostAndUsage`, `GetCostForecast`), Billing (`GetCredits`), Budgets (`ViewBudget`) | Optional (for `COST-01`) | Read-only financial visibility. Cost Explorer API calls incur `$0.01` per paginated request. |
| `assume-role-trust-template.json` | Target account IAM Role trust policy | Mode B (`AssumeRole`) only | Requires exact `${SOURCE_PRINCIPAL_ARN}`, `${CLOUDPILOT_EXTERNAL_ID}`, and `cloudpilot-*` session name prefix. |
| `assume-role-session-policy.json` | Inline STS `AssumeRole` session guardrail policy | Mode B (`AssumeRole`) optional cap | Minified length is `1,714` chars (strictly `< 2,048` AWS STS inline policy limit). Intersects with target role permissions. |

### Managed Namespace & Auto-Destroy Precondition (`AWS-01.4`, `VM-03`)

- CloudPilot creates all managed resources with deterministic names prefixed by `cp-` (or custom `${MANAGED_PREFIX}`) and tags `ManagedBy=CloudPilot`, `OwnerID=<uuid>`, `ResourceID=<uuid>`.
- **Unattended auto-destroy (`NET-03` / `JOB-02`)**: CloudPilot MUST verify that the target resource resides inside the CloudPilot-managed namespace (`${MANAGED_PREFIX}*` + `ManagedBy=CloudPilot`) and that resource-level IAM constraints are active. For pre-existing AWS resources claimed via `AWS-02` that lack `${MANAGED_PREFIX}*` or `ManagedBy=CloudPilot`, `compute-destroy-managed.json` will return `AccessDenied`, and CloudPilot disables unattended auto-destroy for those targets with an explicit reason.

---

## 2. Template Placeholders

Replace every `${...}` placeholder before deploying to AWS IAM:

| Placeholder | Description | Example |
| --- | --- | --- |
| `${AWS_ACCOUNT_ID}` | 12-digit target AWS Account ID | `123456789012` |
| `${MANAGED_PREFIX}` | Deterministic CloudPilot cloud resource name prefix (set to `cp-` for strict namespace isolation; do **not** use `""` in production) | `cp-` |
| `${HOSTED_ZONE_ID}` | Authorized Route 53 Hosted Zone ID | `Z0123456789ABCDEFGHIJ` |
| `${ALLOWED_SUBDOMAIN_PATTERN}` | Lowercase Route 53 normalized DNS name wildcard (no trailing dot) | `*.dyn.example.com` |
| `${SOURCE_PRINCIPAL_ARN}` | IAM Role or User ARN in the source/deployment account allowed to call `sts:AssumeRole` | `arn:aws:iam::111122223333:role/cloudpilot-runtime` |
| `${CLOUDPILOT_EXTERNAL_ID}` | High-entropy random External ID (`2..1224` chars, `[A-Za-z0-9+=,.@:/-]`, no whitespace) | `cp-ext-9f8a7b6c5d4e3f2a1b0c` |

---

## 3. Setup Steps

### Mode A: Dedicated IAM User + Access Key (`AWS-01.1`)

1. **Create IAM Policy objects** from the rendered JSON files (e.g., `CloudPilotReadOnlyDiscovery`, `CloudPilotComputeCreate`, `CloudPilotComputeLifecycle`, `CloudPilotComputeDestroyManaged`, optionally `CloudPilotRoute53Ddns` and `CloudPilotCostBillingBudgets`).
   - *Tip*: IAM allows up to 10 managed policies per IAM user/role. Combining or attaching these 4–6 managed policies stays well within the 10-policy quota.
2. **Create a dedicated IAM User** (e.g. `cloudpilot-svc`) with **no console password** and attach only the policies enabled for that account.
3. **Create an Access Key** (`Application running outside AWS`), store it in CloudPilot (encrypted at rest with AES-256-GCM using the Docker Secret master key).
4. **Verify identity**: CloudPilot runs `sts:GetCallerIdentity` and checks each capability group (`discovery`, `metrics`, `create`, `lifecycle`, `destroy`, `route53`, `billing`) without performing any mutations.
5. **Key rotation**: Create a second Access Key on `cloudpilot-svc`, update CloudPilot (which validates `sts:GetCallerIdentity` returns the **same** 12-digit `Account` ID before overwriting), then deactivate and delete the old Access Key in IAM.

### Mode B: IAM Role + STS `AssumeRole` (`AWS-01.2`)

1. **Source identity**: Grant the CloudPilot runtime role (or source IAM user) **only** `sts:AssumeRole` on the target Role ARN:
   ```json
   {
     "Version": "2012-10-17",
     "Statement": [
       {
         "Sid": "AllowAssumeCloudPilotTargetRole",
         "Effect": "Allow",
         "Action": "sts:AssumeRole",
         "Resource": "arn:aws:iam::${AWS_ACCOUNT_ID}:role/CloudPilotTargetRole"
       }
     ]
   }
   ```
   The source identity MUST NOT hold direct Lightsail/Route53/Billing permissions on the target account; CloudPilot strictly forbids falling back to source credentials if `AssumeRole` fails.
2. **Target account role**:
   - Render `assume-role-trust-template.json` with `${SOURCE_PRINCIPAL_ARN}` and `${CLOUDPILOT_EXTERNAL_ID}` and create `CloudPilotTargetRole`.
   - Attach the desired capability policies (`readonly-discovery.json`, `compute-create.json`, `compute-lifecycle.json`, `compute-destroy-managed.json`, etc.) to `CloudPilotTargetRole`.
3. **Configure CloudPilot**: Enter `Role ARN`, source credential reference (or workload role), `ExternalId`, `RoleSessionName` (`cloudpilot-<account-slug>`), and `DurationSeconds` (recommended `900`–`3600` seconds).
4. **Session Policy (`assume-role-session-policy.json`)**:
   - When CloudPilot passes `Policy` to `sts:AssumeRole`, it MUST strip whitespace (`json.dumps(doc, separators=(",", ":"))`) to stay strictly under AWS STS's **2,048-character** plaintext limit (`1,714` chars as shipped) and monitor `SessionTokenUtilization` in the STS response to avoid `PackedPolicyTooLarge`.
   - If you need per-zone/per-region session restrictions that exceed 2,048 chars, attach a managed policy in the target account and pass up to 10 `PolicyArns` instead of an inline `Policy`.

---

## 4. Validation & Testing Steps

### Step 1: JSON Syntax & STS Size Check

Run locally or in CI before applying to AWS:

```bash
for f in design/aws/iam_policies/*.json; do
  python3 -m json.tool "$f" > /dev/null && echo "OK: $f"
done

python3 -c '
import json, pathlib
s = pathlib.Path("design/aws/iam_policies/assume-role-session-policy.json").read_text()
m = json.dumps(json.loads(s), separators=(",", ":"))
print("Minified session policy length:", len(m))
assert len(m) <= 2048, f"Exceeds 2048 char STS limit: {len(m)}"
'
```

### Step 2: Offline Policy Simulation (`aws iam simulate-principal-policy`)

Replace `${...}` placeholders and test both positive and negative cases (requires `iam:SimulatePrincipalPolicy` in an admin/audit session):

```bash
ROLE_ARN="arn:aws:iam::${AWS_ACCOUNT_ID}:role/CloudPilotTargetRole"

# 1. Positive: Read-only discovery
aws iam simulate-principal-policy \
  --policy-source-arn "$ROLE_ARN" \
  --action-names lightsail:GetInstances lightsail:GetInstanceMetricData lightsail:GetBundles

# 2. Negative: Delete untagged or non-prefixed instance MUST be implicitDeny
aws iam simulate-principal-policy \
  --policy-source-arn "$ROLE_ARN" \
  --action-names lightsail:DeleteInstance \
  --resource-arns "arn:aws:lightsail:us-east-1:${AWS_ACCOUNT_ID}:Instance/external-prod-db"

# 3. Negative: Untagging ManagedBy MUST be explicitDeny
aws iam simulate-principal-policy \
  --policy-source-arn "$ROLE_ARN" \
  --action-names lightsail:UntagResource \
  --resource-arns "arn:aws:lightsail:us-east-1:${AWS_ACCOUNT_ID}:Instance/cp-test-01" \
  --context-entries ContextKeyName=aws:TagKeys,ContextKeyValues=ManagedBy,ContextKeyType=stringList \
                    ContextKeyName=aws:ResourceTag/ManagedBy,ContextKeyValues=CloudPilot,ContextKeyType=string

# 4. Negative: Route 53 TXT record or apex domain mutation MUST be implicitDeny
aws iam simulate-principal-policy \
  --policy-source-arn "$ROLE_ARN" \
  --action-names route53:ChangeResourceRecordSets \
  --resource-arns "arn:aws:route53:::hostedzone/${HOSTED_ZONE_ID}" \
  --context-entries ContextKeyName=route53:ChangeResourceRecordSetsRecordTypes,ContextKeyValues=TXT,ContextKeyType=stringList \
                    ContextKeyName=route53:ChangeResourceRecordSetsActions,ContextKeyValues=UPSERT,ContextKeyType=stringList \
                    ContextKeyName=route53:ChangeResourceRecordSetsNormalizedRecordNames,ContextKeyValues=example.com,ContextKeyType=stringList
```

### Step 3: Live Read-Only & AssumeRole Smoke Verification

```bash
# 1. Verify wrong ExternalId fails with AccessDenied
aws sts assume-role \
  --role-arn "arn:aws:iam::${AWS_ACCOUNT_ID}:role/CloudPilotTargetRole" \
  --role-session-name "cloudpilot-smoke-fail" \
  --external-id "wrong-external-id" && echo "ERROR: should fail" || echo "OK: rejected wrong ExternalId"

# 2. Verify valid AssumeRole + inline session policy succeeds
CREDS=$(aws sts assume-role \
  --role-arn "arn:aws:iam::${AWS_ACCOUNT_ID}:role/CloudPilotTargetRole" \
  --role-session-name "cloudpilot-smoke-test" \
  --external-id "${CLOUDPILOT_EXTERNAL_ID}" \
  --policy "$(python3 -c 'import json; print(json.dumps(json.load(open("design/aws/iam_policies/assume-role-session-policy.json")), separators=(",", ":")))')" \
  --output json)

export AWS_ACCESS_KEY_ID=$(echo "$CREDS" | python3 -c 'import sys,json; print(json.load(sys.stdin)["Credentials"]["AccessKeyId"])')
export AWS_SECRET_ACCESS_KEY=$(echo "$CREDS" | python3 -c 'import sys,json; print(json.load(sys.stdin)["Credentials"]["SecretAccessKey"])')
export AWS_SESSION_TOKEN=$(echo "$CREDS" | python3 -c 'import sys,json; print(json.load(sys.stdin)["Credentials"]["SessionToken"])')

# 3. Read-only discovery smoke checks (zero mutations, zero Cost Explorer charge)
aws sts get-caller-identity
aws lightsail get-regions --include-availability-zones --region us-east-1
aws lightsail get-bundles --region us-east-1 --query 'bundles[0].{bundleId:bundleId,price:price,transferPerMonthInGb:transferPerMonthInGb}'
aws lightsail get-instances --region us-east-1
aws service-quotas list-service-quotas --service-code lightsail --region us-east-1

# 4. Billing & Budgets read-only checks (us-east-1 global control plane)
# Note: ce:GetCostAndUsage incurs $0.01 per paginated request.
aws budgets describe-budgets --account-id "${AWS_ACCOUNT_ID}" --region us-east-1
aws billing get-credits --account-id "${AWS_ACCOUNT_ID}" --start-date "$(date -u -d '30 days ago' +%s)" --region us-east-1
```
