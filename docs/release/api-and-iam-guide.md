# CloudPilot 开放 API 与最小权限 IAM 策略手册（API-01 / AWS-01）

本手册为自动化脚本、第三方集成及 AWS IAM 管理员提供 `/api/v1/*` REST 与 SSE 接口契约、认证与高危确认凭证规范、统一错误体与限流策略，以及经过实测验证的最小权限 AWS IAM JSON 策略模板。

---

## 1. `/api/v1/*` REST 与 SSE 接口规范（`API-01`）

完整接口定义见仓库 [`design/http/openapi.yaml`](../../design/http/openapi.yaml)（OpenAPI 3.1.0）与 [`design/http/README.md`](../../design/http/README.md)。

### 1.1 全局请求与数据约定

- **时间格式**：全部时间戳为 UTC ISO-8601（例如 `2026-12-31T10:00:00Z`）。
- **流量与金额精度**：流量以整数 `bytes`（`int64`）传输；金额使用定点结构体 `FixedPointMoney`（`amount_minor` + `scale` + 3 位 ISO-4217 `currency`）。
- **分页与排序**：列表端点支持 `page`（默认 `1`）与 `per_page`（默认 `50`、上限 `200`），排序始终附带唯一主键以保证稳定分页。
- **链路追踪**：每个请求与响应均包含 `X-Request-Id` 请求头（未提供时由服务端生成），并在报错与审计日志中透传。
- **异步长任务**：涉及云端异步变更的操作返回 `202 Accepted`，响应体包含 `job_id` 或 `batch_id`、当前状态及查询路径（`GET /api/v1/jobs/{id}`、`POST /api/v1/jobs/{id}/cancel`）。

### 1.2 认证方式

| 调用场景 | 认证方式 | 附加安全要求 |
| --- | --- | --- |
| **浏览器同源面板** | `HttpOnly` + `SameSite=Lax` Cookie (`cp_session`) | 所有 `POST` / `PUT` / `PATCH` / `DELETE` 必须携带匹配的 `X-CSRF-Token` 请求头；生产 HTTPS 环境需设置 `CP_COOKIE_SECURE=true` |
| **开放 API / CLI / 自动化** | `Authorization: Bearer cp_tok_<secret>` | 无需 Cookie 与 `X-CSRF-Token`；权限受令牌 `scopes` 与用户当前角色/账号授权交集约束 |

### 1.3 SSE 实时事件流（`GET /api/v1/events/stream`）

- 响应头：`Content-Type: text/event-stream; charset=utf-8`、`Cache-Control: no-cache, no-transform`。
- **15 秒心跳**：服务端每 15 秒发送 `event: ping`。
- **断点续传**：支持客户端重连时传递 `Last-Event-ID`（`01...` ULID 事件编号）。
- **租户隔离与立即断流**：服务端严格按当前认证主体与 PostgreSQL RLS 过滤事件；一旦发生用户禁用、改密、撤权、会话注销或令牌撤销，服务端立即推送终结事件 `event: session.revoked` 并关闭流。
- **反代配置**：若前置 Caddy 或 Nginx，必须对该路径关闭响应缓冲（见 `deploy/Caddyfile.example` 与 `deploy/nginx.conf.example`）。

---

## 2. API 令牌作用域、有效期、轮换与限流（`C11`）

### 2.1 令牌生命周期与作用域

- **管理接口**：
  - `GET /api/v1/api-tokens`（列举当前用户令牌元数据与 `last_used_at`）
  - `POST /api/v1/api-tokens`（创建令牌：明文 `cp_tok_...` **仅在创建响应中返回一次**，服务端仅存 SHA-256 摘要）
  - `POST /api/v1/api-tokens/{id}/rotate`（轮换新密钥并立即吊销旧密钥）
  - `POST /api/v1/api-tokens/{id}/revoke` 或 `DELETE /api/v1/api-tokens/{id}`（立即吊销）
- **作用域分层（`crates/cp-domain/src/access.rs`，单令牌最多 64 个 scope）**：
  - **只读（`Read`）**：`read`、`logs:export`、`audit:export`、以及所有 `<domain>:read`（如 `instances:read`、`traffic:read`、`cost:read`）。
  - **普通成员写（`MemberWrite`）**：`<domain>:<action>`，例如 `instances:create`、`instances:write`、`instances:destroy`、`snapshots:write`、`network:write`、`dns:write`、`schedules:write`。
  - **仅超级管理员（`SuperAdminOnly`）**：`*`、`admin`、`accounts:write`、`accounts:sync`、`accounts:manage`、`users:*`、`quotas:*`、`backups:*`、`system:*`。普通 `member` 或 `readonly` 用户请求包含越权 scope 时将被立即拒绝（`403 FORBIDDEN`）。
- **运行时实时交集校验**：每次 API 调用不仅检查令牌 `scopes` 与显式 `expires_at`，还会实时联查用户当前状态（`active`）、`token_version`、角色及对应云账号 `user_account_grants`；**管理员撤销用户某账号授权后，未过期的旧令牌对该账号立即失效**。

### 2.2 滑动窗口速率限制

- 每枚 API 令牌可配置独立的每分钟请求上限 `rate_limit_per_min`（默认 **`120` req/min**，允许范围 **`1..6000`**）。
- 超出 60 秒滑动窗口上限时，服务返回 `429 Too Many Requests`（`code: "RATE_LIMITED"`，`retryable: true`），并在响应头返回 `Retry-After: <seconds>`。

---

## 3. 幂等键（`Idempotency-Key`）与高危二次确认（`X-Confirmation-Token`）

### 3.1 `Idempotency-Key` 幂等约定

- **适用范围**：所有业务变更写请求均支持/要求携带 `Idempotency-Key` 请求头（建议使用 UUIDv4 或 ULID）；仅认证会话接口（`/api/v1/auth/login`、`/api/v1/auth/logout` 等）显式豁免。
- **保留周期**：服务端将幂等记录持久化至关联异步任务进入终态后**至少 24 小时**。
- **重放与冲突语义**：
  - 相同认证主体 + 相同操作 + 相同参数摘要重放：不重复创建任务或调用 AWS，直接返回原状态码与原响应体，并附带 `X-Idempotency-Replayed: true`。
  - 相同 `Idempotency-Key` 但参数摘要不一致：返回 `409 IDEMPOTENCY_KEY_CONFLICT`。

### 3.2 5 分钟重认证与 `X-Confirmation-Token`

高危操作（如销毁实例 `destroy`、解除销毁保护锁、开启自动销毁授权、批量销毁、修改用户配额、删除云账号、隔离恢复备份、人工恢复变更模式等）强制要求两步确认：

1. **5 分钟重认证窗口（`REAUTH_WINDOW_SECS = 300`）**：
   - 若距离上次交互验证超过 300 秒，请求确认凭证会返回 `403 REAUTH_REQUIRED`。
   - 调用 `POST /api/v1/auth/reauth` 验证当前密码/TOTP/Passkey 刷新 5 分钟窗口。
2. **计算规范化参数摘要（`params_digest`）**：
   - 对实际业务请求参数 JSON 递归按对象 Key 字典序排序并序列化为紧凑 UTF-8 JSON（无多余空白），计算 SHA-256 十六进制摘要（格式 `"sha256:<64位小写hex>"`，对应 `crates/cp-core/src/vectors.rs::canonical_params_digest`）。
3. **签发单次确认凭证**：
   - 调用 `POST /api/v1/auth/confirmations`，提交 `action`、目标资源精确代次 `resources`（含 `generation`）及 `params_digest`。
   - 服务端返回有效期 **5 分钟（`300` 秒）、仅限单次消费** 的 `cp_cnf_...` 确认令牌。
4. **携带请求头执行**：
   - 在目标高危请求中附加请求头 `X-Confirmation-Token: cp_cnf_<...>` 与 `Idempotency-Key: <uuid>`。
   - 若缺少确认令牌返回 `403 CONFIRMATION_REQUIRED`；若令牌过期返回 `403 CONFIRMATION_EXPIRED`；若提交主体不匹配或参数与 `params_digest` 不一致返回 `403 CONFIRMATION_MISMATCH`；若令牌已被消费或目标资源代次已变化（如实例在云端被同名重建）返回 `409 RESOURCE_CONFLICT`。

---

## 4. 统一错误信封与 HTTP 状态码（`crates/cp-core/src/error.rs` 与 `crates/cp-http`）

所有非 2xx 响应均遵循统一 JSON 错误体（`ErrorResponse`）：

```json
{
  "code": "CONFIRMATION_REQUIRED",
  "message": "High-risk action requires a valid single-use confirmation token",
  "request_id": "req_01JFA9X2K8M3Q4R5S6T7V8W9YZ",
  "retryable": false
}
```

以下状态码与 `code` 字段均已逐一对照 `crates/cp-core/src/error.rs`（`ErrorCode::http_status` / `ErrorCode::as_str`）及 `crates/cp-http/src/routes/*.rs` 路由级覆写核实：

| HTTP 状态码 | 运行时 `code` | 语义与客户端处理 |
| --- | --- | --- |
| `401` | `UNAUTHORIZED` / `UNAUTHENTICATED` / `MFA_REQUIRED` | 未登录、凭据缺失/过期/会话与令牌已被吊销（`UNAUTHORIZED`/`UNAUTHENTICATED`），或需完成 MFA 验证（`MFA_REQUIRED`）；收到后停止 SSE 并重新认证 |
| `403` | `FORBIDDEN` / `FORBIDDEN_SCOPE`（通知路由 `D16.rs`）/ `DNS_ZONE_UNAUTHORIZED` / `MFA_ENROLLMENT_REQUIRED` / `CSRF_INVALID` / `REAUTH_REQUIRED` / `CONFIRMATION_REQUIRED` / `CONFIRMATION_MISMATCH` / `CONFIRMATION_EXPIRED` / `PROTECTION_LOCKED` / `BREAKER_LOCKED`（启停/创建等常规动作）/ `EGRESS_BLOCKED` / `PROVIDER_ACCESS_DENIED` | 角色/账号授权/令牌作用域或 DNS 区域授权不足、CSRF/MFA 注册校验失败、5 分钟重认证或 `X-Confirmation-Token` 缺失/不匹配/过期、保护锁或常规熔断锁拦截、出站 SSRF 阻断或云端权限不足 |
| `404` | `NOT_FOUND` | 资源不存在**或属于其他租户/超出 RLS 可见范围**（统一 `404 NOT_FOUND` 防止存在性枚举） |
| `409` | `RESOURCE_CONFLICT` / `IDEMPOTENCY_KEY_CONFLICT` / `QUOTA_EXCEEDED` / `BREAKER_LOCKED`（`D29.rs` 换 IP 路由覆写）/ `UNKNOWN_OUTCOME` / `EMERGENCY_CHANNEL_MISSING` / `ACCOUNT_ID_MISMATCH` / `DNS_CONFLICT_DETECTED` / `VERSION_CONFLICT` / `QUOTA_EXCEEDED_DDNS` | 资源冲突（含引导已关闭、最后 MFA/最后管理员保护、维护锁、资源代次不匹配、并发互斥与确认令牌已消费）、`Idempotency-Key` 冲突、配额/月预算/价格上限/AWS 配额预检超限（`QUOTA_EXCEEDED` 并在 `details[].code` 携带细分如 `QUOTA_EXCEEDED_BUDGET` / `QUOTA_EXCEEDED_PRICE`）、换 IP 熔断锁拦截或未知状态任务待对账 |
| `422` | `VALIDATION_ERROR` / `STATIC_IP_ATTACHED` / `IPV6_ONLY_UNSUPPORTED` / `CLOUD_CREDENTIAL_INVALID` / `EGRESS_TARGET_BLOCKED` | 参数校验失败（含缺少 Linux `ssh_key_id`、设置 `max_price_limit` 但套餐价格未知等，均返回 `VALIDATION_ERROR`）、静态 IP/IPv6-only 实例拒绝换 IP（`D29.rs`）、云凭据无效或出站目标地址被拦截 |
| `429` | `RATE_LIMITED` / `PROVIDER_THROTTLED` / `UPSTREAM_THROTTLED` | 触发 API 令牌/登录限流或上游云端限流（`retryable: true`）；按 `Retry-After` 响应头退避重试 |
| `503` / `504` / `502` / `500` | `MAINTENANCE_MODE` / `NOT_BOOTSTRAPPED` / `SERVICE_UNAVAILABLE` / `UPSTREAM_TIMEOUT` (`503`)；`PROVIDER_TIMEOUT` (`504`)；`UPSTREAM_BAD_GATEWAY` (`502`)；`DATABASE_ERROR` / `ENCRYPTION_ERROR` / `INTERNAL_ERROR` (`500`) | 维护/对账暂停、未引导、服务不可用或上游超时/网关错误与服务端内部错误（消息已严格脱敏，附带 `request_id`） |

---

## 5. 最小权限 AWS IAM JSON 策略（`design/aws/iam_policies/`）

CloudPilot 将所有内置 IAM 模板存放在 `design/aws/iam_policies/`（由 `crates/cp-providers/src/aws/credentials/policies.rs` 内嵌渲染）。以下为直接与源码对齐的生产级最小权限策略：

> **高危销毁警告（`lightsail:DeleteInstance` 与 `auto_destroy`）**  
> 1. **必须为受管实例启用资源标签与前缀隔离**：在创建与销毁策略中强制约束 `aws:RequestTag/ManagedBy = "CloudPilot"`、`aws:ResourceTag/ManagedBy = "CloudPilot"` 及实例 ARN 前缀（如 `${MANAGED_PREFIX}*`），并显式 `Deny` 移除 `ManagedBy` 标签（`lightsail:UntagResource`），防止外部误删同账号下的非 CloudPilot 资源。  
> 2. **无人值守自动销毁（`auto_destroy`）**：仅当账号 9 维探测中 `auto_destroy_scoped` 验证通过（确认 `lightsail:DeleteInstance` 存在标签与命名空间隔离），且满足 3 次连续采样与预告回执门禁后才允许启用；建议生产账号在不需要无人值守自动销毁时**完全不授予**自动化角色 `lightsail:DeleteInstance` 权限。

### 5.1 跨账号 `sts:AssumeRole` 信任策略（`assume-role-trust-template.json`）

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "AllowCloudPilotSourceIdentityAssumeRole",
      "Effect": "Allow",
      "Principal": {
        "AWS": "<SOURCE_PRINCIPAL_ARN>"
      },
      "Action": "sts:AssumeRole",
      "Condition": {
        "StringEquals": {
          "sts:ExternalId": "<CLOUDPILOT_EXTERNAL_ID>"
        },
        "StringLike": {
          "sts:RoleSessionName": "cloudpilot-*"
        }
      }
    }
  ]
}
```

### 5.2 只读发现与 Service Quotas 策略（`readonly-discovery.json`）

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "StsCallerIdentityCheck",
      "Effect": "Allow",
      "Action": [
        "sts:GetCallerIdentity"
      ],
      "Resource": "*"
    },
    {
      "Sid": "LightsailDiscoveryAndMetricsReadOnly",
      "Effect": "Allow",
      "Action": [
        "lightsail:GetRegions",
        "lightsail:GetBundles",
        "lightsail:GetBlueprints",
        "lightsail:GetInstances",
        "lightsail:GetInstance",
        "lightsail:GetInstanceState",
        "lightsail:GetInstancePortStates",
        "lightsail:GetInstanceMetricData",
        "lightsail:GetStaticIps",
        "lightsail:GetStaticIp",
        "lightsail:GetKeyPairs",
        "lightsail:GetKeyPair",
        "lightsail:GetInstanceSnapshots",
        "lightsail:GetInstanceSnapshot",
        "lightsail:GetAutoSnapshots",
        "lightsail:GetDisks",
        "lightsail:GetDisk",
        "lightsail:GetDiskSnapshots",
        "lightsail:GetDiskSnapshot",
        "lightsail:GetOperation",
        "lightsail:GetOperations",
        "lightsail:GetOperationsForResource"
      ],
      "Resource": "*"
    },
    {
      "Sid": "LightsailInstanceCostEstimateReadOnly",
      "Effect": "Allow",
      "Action": [
        "lightsail:GetCostEstimate"
      ],
      "Resource": [
        "arn:aws:lightsail:*:111122223333:Instance/*",
        "arn:aws:lightsail:*:111122223333:Disk/*"
      ]
    },
    {
      "Sid": "ServiceQuotasLightsailReadOnly",
      "Effect": "Allow",
      "Action": [
        "servicequotas:ListServiceQuotas",
        "servicequotas:GetAWSDefaultServiceQuota"
      ],
      "Resource": "*"
    },
    {
      "Sid": "ServiceQuotasLightsailSpecificRead",
      "Effect": "Allow",
      "Action": [
        "servicequotas:GetServiceQuota"
      ],
      "Resource": "arn:aws:servicequotas:*:111122223333:lightsail/*",
      "Condition": {
        "StringEquals": {
          "servicequotas:service": "lightsail"
        }
      }
    }
  ]
}
```

### 5.3 实例创建与打标策略（`compute-create.json`）

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "LightsailCreateTaggedResources",
      "Effect": "Allow",
      "Action": [
        "lightsail:CreateInstances",
        "lightsail:CreateKeyPair",
        "lightsail:CreateDisk"
      ],
      "Resource": "*",
      "Condition": {
        "StringEquals": {
          "aws:RequestTag/ManagedBy": "CloudPilot"
        }
      }
    },
    {
      "Sid": "LightsailCreateInstancesFromManagedSnapshot",
      "Effect": "Allow",
      "Action": [
        "lightsail:CreateInstancesFromSnapshot"
      ],
      "Resource": "arn:aws:lightsail:*:111122223333:InstanceSnapshot/cp-*",
      "Condition": {
        "StringEquals": {
          "aws:ResourceTag/ManagedBy": "CloudPilot",
          "aws:RequestTag/ManagedBy": "CloudPilot"
        }
      }
    },
    {
      "Sid": "LightsailCreateDiskFromManagedSnapshot",
      "Effect": "Allow",
      "Action": [
        "lightsail:CreateDiskFromSnapshot"
      ],
      "Resource": "arn:aws:lightsail:*:111122223333:DiskSnapshot/cp-*",
      "Condition": {
        "StringEquals": {
          "aws:ResourceTag/ManagedBy": "CloudPilot",
          "aws:RequestTag/ManagedBy": "CloudPilot"
        }
      }
    },
    {
      "Sid": "LightsailCreateUntaggedApiResources",
      "Effect": "Allow",
      "Action": [
        "lightsail:AllocateStaticIp",
        "lightsail:ImportKeyPair"
      ],
      "Resource": "*"
    },
    {
      "Sid": "LightsailApplyManagedTagsOnCreate",
      "Effect": "Allow",
      "Action": [
        "lightsail:TagResource"
      ],
      "Resource": [
        "arn:aws:lightsail:*:111122223333:Instance/cp-*",
        "arn:aws:lightsail:*:111122223333:KeyPair/cp-*",
        "arn:aws:lightsail:*:111122223333:Disk/cp-*",
        "arn:aws:lightsail:*:111122223333:StaticIp/cp-*",
        "arn:aws:lightsail:*:111122223333:InstanceSnapshot/cp-*",
        "arn:aws:lightsail:*:111122223333:DiskSnapshot/cp-*"
      ],
      "Condition": {
        "StringEquals": {
          "aws:RequestTag/ManagedBy": "CloudPilot"
        }
      }
    }
  ]
}
```

### 5.4 受管实例生命周期、防火墙、快照、静态 IP 与防摘标策略（`compute-lifecycle.json`）

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "LightsailManagedInstanceLifecycle",
      "Effect": "Allow",
      "Action": [
        "lightsail:StartInstance",
        "lightsail:StopInstance",
        "lightsail:RebootInstance",
        "lightsail:OpenInstancePublicPorts",
        "lightsail:CloseInstancePublicPorts",
        "lightsail:PutInstancePublicPorts",
        "lightsail:SetIpAddressType"
      ],
      "Resource": "arn:aws:lightsail:*:111122223333:Instance/cp-*",
      "Condition": {
        "StringEquals": {
          "aws:ResourceTag/ManagedBy": "CloudPilot"
        }
      }
    },
    {
      "Sid": "LightsailManagedInstanceSensitiveAccess",
      "Effect": "Allow",
      "Action": [
        "lightsail:GetInstanceAccessDetails"
      ],
      "Resource": "arn:aws:lightsail:*:111122223333:Instance/cp-*",
      "Condition": {
        "StringEquals": {
          "aws:ResourceTag/ManagedBy": "CloudPilot"
        }
      }
    },
    {
      "Sid": "LightsailManagedInstanceSnapshotCreate",
      "Effect": "Allow",
      "Action": [
        "lightsail:CreateInstanceSnapshot"
      ],
      "Resource": "arn:aws:lightsail:*:111122223333:Instance/cp-*",
      "Condition": {
        "StringEquals": {
          "aws:ResourceTag/ManagedBy": "CloudPilot",
          "aws:RequestTag/ManagedBy": "CloudPilot"
        }
      }
    },
    {
      "Sid": "LightsailManagedStaticIpBindUnbind",
      "Effect": "Allow",
      "Action": [
        "lightsail:AttachStaticIp",
        "lightsail:DetachStaticIp"
      ],
      "Resource": [
        "arn:aws:lightsail:*:111122223333:Instance/cp-*",
        "arn:aws:lightsail:*:111122223333:StaticIp/cp-*"
      ],
      "Condition": {
        "StringEquals": {
          "aws:ResourceTag/ManagedBy": "CloudPilot"
        }
      }
    },
    {
      "Sid": "LightsailManagedDiskAttachDetach",
      "Effect": "Allow",
      "Action": [
        "lightsail:AttachDisk",
        "lightsail:DetachDisk"
      ],
      "Resource": [
        "arn:aws:lightsail:*:111122223333:Disk/cp-*",
        "arn:aws:lightsail:*:111122223333:Instance/cp-*"
      ],
      "Condition": {
        "StringEquals": {
          "aws:ResourceTag/ManagedBy": "CloudPilot"
        }
      }
    },
    {
      "Sid": "LightsailManagedDiskSnapshotCreate",
      "Effect": "Allow",
      "Action": [
        "lightsail:CreateDiskSnapshot"
      ],
      "Resource": [
        "arn:aws:lightsail:*:111122223333:Disk/cp-*",
        "arn:aws:lightsail:*:111122223333:Instance/cp-*"
      ],
      "Condition": {
        "StringEquals": {
          "aws:ResourceTag/ManagedBy": "CloudPilot",
          "aws:RequestTag/ManagedBy": "CloudPilot"
        }
      }
    },
    {
      "Sid": "LightsailApplyTagsToNewManagedSnapshots",
      "Effect": "Allow",
      "Action": [
        "lightsail:TagResource"
      ],
      "Resource": [
        "arn:aws:lightsail:*:111122223333:InstanceSnapshot/cp-*",
        "arn:aws:lightsail:*:111122223333:DiskSnapshot/cp-*"
      ],
      "Condition": {
        "StringEquals": {
          "aws:RequestTag/ManagedBy": "CloudPilot"
        }
      }
    },
    {
      "Sid": "LightsailManagedMetadataTagUpdate",
      "Effect": "Allow",
      "Action": [
        "lightsail:TagResource",
        "lightsail:UntagResource"
      ],
      "Resource": [
        "arn:aws:lightsail:*:111122223333:Instance/cp-*",
        "arn:aws:lightsail:*:111122223333:StaticIp/cp-*",
        "arn:aws:lightsail:*:111122223333:Disk/cp-*",
        "arn:aws:lightsail:*:111122223333:KeyPair/cp-*",
        "arn:aws:lightsail:*:111122223333:InstanceSnapshot/cp-*",
        "arn:aws:lightsail:*:111122223333:DiskSnapshot/cp-*"
      ],
      "Condition": {
        "StringEquals": {
          "aws:ResourceTag/ManagedBy": "CloudPilot"
        }
      }
    },
    {
      "Sid": "DenyRemovingManagedByOwnershipMarker",
      "Effect": "Deny",
      "Action": [
        "lightsail:UntagResource"
      ],
      "Resource": "*",
      "Condition": {
        "ForAnyValue:StringEquals": {
          "aws:TagKeys": [
            "ManagedBy"
          ]
        }
      }
    }
  ]
}
```

### 5.5 受管资源销毁策略（`compute-destroy-managed.json` — 需严格按前缀与标签隔离）

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "LightsailDestroyManagedComputeAndNetwork",
      "Effect": "Allow",
      "Action": [
        "lightsail:DeleteInstance",
        "lightsail:ReleaseStaticIp",
        "lightsail:DeleteInstanceSnapshot",
        "lightsail:DeleteDisk",
        "lightsail:DeleteDiskSnapshot",
        "lightsail:DeleteKeyPair"
      ],
      "Resource": [
        "arn:aws:lightsail:*:111122223333:Instance/cp-*",
        "arn:aws:lightsail:*:111122223333:StaticIp/cp-*",
        "arn:aws:lightsail:*:111122223333:InstanceSnapshot/cp-*",
        "arn:aws:lightsail:*:111122223333:Disk/cp-*",
        "arn:aws:lightsail:*:111122223333:DiskSnapshot/cp-*",
        "arn:aws:lightsail:*:111122223333:KeyPair/cp-*"
      ],
      "Condition": {
        "StringEquals": {
          "aws:ResourceTag/ManagedBy": "CloudPilot"
        }
      }
    }
  ]
}
```

### 5.6 费用、Billing Credits 与 AWS Budgets 策略（`cost-billing-budgets.json`）

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "CostExplorerReadOnly",
      "Effect": "Allow",
      "Action": [
        "ce:GetCostAndUsage",
        "ce:GetCostForecast"
      ],
      "Resource": [
        "arn:aws:billing::111122223333:billingview/*",
        "*"
      ]
    },
    {
      "Sid": "BillingCreditsReadOnly",
      "Effect": "Allow",
      "Action": [
        "billing:GetCredits"
      ],
      "Resource": "*"
    },
    {
      "Sid": "BudgetsReadOnly",
      "Effect": "Allow",
      "Action": [
        "budgets:ViewBudget"
      ],
      "Resource": "arn:aws:budgets::111122223333:budget/*"
    }
  ]
}
```

### 5.7 Route 53 受限区域 DDNS 策略（`network-dns-route53.json`）

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "Route53ListZones",
      "Effect": "Allow",
      "Action": [
        "route53:ListHostedZones",
        "route53:ListHostedZonesByName"
      ],
      "Resource": "*"
    },
    {
      "Sid": "Route53ReadChangeStatus",
      "Effect": "Allow",
      "Action": [
        "route53:GetChange"
      ],
      "Resource": "arn:aws:route53:::change/*"
    },
    {
      "Sid": "Route53ReadAuthorizedHostedZone",
      "Effect": "Allow",
      "Action": [
        "route53:GetHostedZone",
        "route53:ListResourceRecordSets"
      ],
      "Resource": "arn:aws:route53:::hostedzone/<HOSTED_ZONE_ID>"
    },
    {
      "Sid": "Route53ScopedDdnsRecordWrite",
      "Effect": "Allow",
      "Action": [
        "route53:ChangeResourceRecordSets"
      ],
      "Resource": "arn:aws:route53:::hostedzone/<HOSTED_ZONE_ID>",
      "Condition": {
        "ForAllValues:StringEquals": {
          "route53:ChangeResourceRecordSetsRecordTypes": [
            "A",
            "AAAA"
          ],
          "route53:ChangeResourceRecordSetsActions": [
            "CREATE",
            "UPSERT",
            "DELETE"
          ]
        },
        "ForAllValues:StringLike": {
          "route53:ChangeResourceRecordSetsNormalizedRecordNames": [
            "*.dyn.example.com"
          ]
        }
      }
    }
  ]
}
```

> **STS 内联会话策略提示**：若通过 `assume-role-session-policy.json` 附加内联会话策略，请确保压缩后的 JSON 长度不超过 AWS STS 上限 **`2,048` 字节**（`MAX_STS_INLINE_POLICY_CHARS = 2048`）。
