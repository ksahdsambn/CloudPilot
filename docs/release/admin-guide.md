# CloudPilot 管理员手册（ID-01 / ID-02 / ID-03 / AWS-01 / AWS-02 / LOG-01）

本手册面向平台超级管理员（`super_admin`），说明冷启动引导、强制 MFA、RBAC 权限模型、共享模式 B 账号授权、14 维用户配额、AWS 双模式凭据与 IAM 探测、主密钥/备份密钥托管与轮换，以及不可篡改审计导出与保留策略。

---

## 1. 冷启动引导与首位超级管理员（`ID-01`）

### 1.1 未初始化安全门禁

数据库迁移完成后，若系统尚无任何 `super_admin` 用户：
- `GET /healthz` 与 `GET /readyz` 均可返回就绪（`bootstrapped: false`），便于编排器检测容器存活。
- `bootstrap_gate_middleware` 会拦截所有业务 API，仅放行 `/healthz`、`/readyz`、`/metrics`、`/api/v1/system/health/live`、`/api/v1/system/health/ready`、`/api/v1/auth/bootstrap/status` 与 `/api/v1/auth/bootstrap`。

### 1.2 签发单次引导令牌（CLI）

在运行主机本地执行管理子命令（`crates/cloudpilot/src/cli.rs`）：

```sh
docker compose exec cloudpilot cloudpilot admin bootstrap
```

关键安全行为（已核对 `crates/cp-domain/src/identity/service.rs`）：
- **15 分钟有效期**：`DEFAULT_BOOTSTRAP_TTL_SECS = 900`（15 分钟）。
- **单次使用与仅本地终端输出**：生成前缀为 `cp_boot_` 的高熵令牌，数据库 `setup_tokens` 仅持久化其 SHA-256 摘要；明文令牌**仅打印至本地 CLI stdout**，严禁写入结构化日志或经由 HTTP 接口返回。
- **支持参数**：该子命令当前无额外 CLI 开关（直接执行 `cloudpilot admin bootstrap` 即可，不接受 `--email` / `--password` 等参数；后续在浏览器或调用 `POST /api/v1/auth/bootstrap` 提交用户名、邮箱与密码完成初始化）。
- **首次管理员竞争与永久关闭**：`POST /api/v1/auth/bootstrap` 在数据库事务内消费唯一引导令牌并创建首位 `super_admin`；并发请求至多成功 1 次，完成后 `bootstrapped` 置为 `true`，引导入口永久关闭（后续调用返回 `409 RESOURCE_CONFLICT`）。

---

## 2. 认证、强制 MFA 与 RBAC 角色模型（`ID-01` / `ID-02`）

### 2.1 强制超级管理员 MFA 与认证方式

- **密码哈希**：使用 `Argon2id`（`argon2`）加盐存储，登录入口内置防爆破限速（默认 5 分钟窗口最多失败 5 次，触发 60 秒锁定）。
- **超级管理员强制 MFA**：`super_admin` 必须在首次登录或会话期完成至少一种 MFA 绑定，否则 `mfa_enforcement_middleware` 将阻断所有业务操作并引导至 MFA 注册入口：
  - **TOTP（动态口令）**：`POST /api/v1/auth/mfa/totp/setup`（10 分钟设置窗口，签发发行方 `CloudPilot` 二维码/密钥与一次性恢复码）→ `POST /api/v1/auth/mfa/totp/confirm` → 验证后生效；禁止删空最后一种 MFA（`409 RESOURCE_CONFLICT`）。
  - **WebAuthn Passkey（通行密钥）**：`POST /api/v1/auth/passkeys/register/options` + `verify` 注册设备；支持无密码 Passkey 登录（`/api/v1/auth/passkey/login/options` + `verify`）。注意：`CP_PUBLIC_ORIGIN` 必须与浏览器访问协议/域名严格一致（见 [运维手册](./operations-upgrade-recovery.md)）。
  - **一次性恢复码**：使用后立即失效，仅用于紧急恢复。
- **最后管理员保护**：系统禁止禁用、降级或删除最后一名可登录的 `super_admin`（`409 RESOURCE_CONFLICT`）。
- **会话与 CSRF 防护**：浏览器登录签发 `HttpOnly; SameSite=Lax`（HTTPS 启用 `Secure`）的 `cp_session` Cookie（默认 24 小时有效期），所有非安全方法（`POST`/`PUT`/`PATCH`/`DELETE`）必须同时携带匹配的 `X-CSRF-Token` 请求头。支持在 `/api/v1/auth/sessions` 查看或吊销单个/全部其他设备会话。

### 2.2 三角色 RBAC 与生命周期策略

CloudPilot 严格定义 3 个规范角色（匹配数据库枚举与 OpenAPI `UserRole`）：

| 角色 (`role`) | 核心权限边界 |
| --- | --- |
| `super_admin` | 全局管理：用户与邀请管理、14 维配额、AWS 云账号/凭据接入与轮换、共享账号授权、未分配资源认领、资源转移、全局流量池/熔断解锁/受控开机、DNS 服务商与区域授权、系统级通知与出站白名单、审计全集、加密备份与隔离恢复 |
| `member` | 受限自助：在被授予的云账号、区域、套餐、镜像与动作白名单及个人 14 维配额内，创建并管理**仅归属本人**的 Lightsail 实例、模板、密钥、快照、防火墙、磁盘、静态 IP、换 IP、排程、DDNS 绑定与通知渠道 |
| `readonly` | 只读审计：仅可查看本人可见范围内（或被授予只读范围）的实例、流量、费用与日志，禁止执行任何变更写操作（触发 `403 FORBIDDEN`） |

用户生命周期默认有效期：
- **邀请注册**：管理员通过 `POST /api/v1/invitations` 签发邀请，默认有效期 **24 小时**（`DEFAULT_INVITE_TTL_HOURS = 24`），用户通过 `POST /api/v1/invitations/accept` 激活后过期或可被撤销（`POST /api/v1/invitations/{id}/revoke`）。
- **密码重置**：`POST /api/v1/auth/password/reset-request` 签发单次重置令牌，默认有效期 **15 分钟**（`DEFAULT_PASSWORD_RESET_TTL_SECS = 900`）。
- **强制下线与改密**：管理员执行 `POST /api/v1/users/{id}/disable` 或 `/force-logout`、或用户自行修改密码时，立即递增 `users.token_version`、撤销全部活跃会话与 API 令牌，并主动切断该用户的 SSE 事件流（推送 `session.revoked`）。

---

## 3. AWS 云账号接入、凭据模式与能力探测（`AWS-01` / `AWS-02`）

### 3.1 两种认证模式（面板登录与 AWS 授权完全独立）

管理员通过 `POST /api/v1/accounts` 创建云账号并通过 `POST /api/v1/accounts/{id}/credentials` 绑定凭据（或通过 `/credentials/{cred_id}/rotate` 轮换）：

1. **模式 1：`access_key`（Access Key ID + Secret Access Key）**
   - 适合独立 IAM 用户或非跨账号环境，Secret 使用 AES-256-GCM 绑定对象 AAD 加密落库，界面/日志仅显示脱敏掩码（`access_key_id_masked`）。
2. **模式 2：`assume_role`（IAM Role + STS AssumeRole + External ID，生产推荐）**
   - 配置目标 `role_arn`、强随机 `external_id_value`（防止混淆代理人攻击 Confused Deputy）、`session_name`（前缀建议 `cloudpilot-*`）及 `session_duration_seconds`（合法范围 `900..3600` 秒）。
   - CloudPilot 内置 `StsSessionCache` 按到期前安全提前量自动刷新临时凭证，并在接入与轮换时强制校验 `sts:GetCallerIdentity` 返回的 12 位 `aws_account_id` 与目标账号一致，不匹配立即拒绝。

> **合规与安全提示**：切勿在配置文件或工单中明文粘贴真实的 AWS 密钥。有关最小权限 IAM JSON 策略模板，请参阅 [API 与最小 IAM 策略手册](./api-and-iam-guide.md)。

### 3.2 9 维 IAM 能力矩阵探测

每次创建、轮换或执行 `POST /api/v1/accounts/{id}/credentials/{cred_id}/test` 时，系统运行 9 组只读探测与策略检查（`GET /api/v1/accounts/{id}/permissions`）：
- `discovery`（`sts:GetCallerIdentity`, `lightsail:Get*`, `servicequotas:ListServiceQuotas`）
- `monitoring`（`lightsail:GetInstanceMetricData`）
- `create`（`lightsail:CreateInstances`, `CreateKeyPair`, `TagResource`）
- `lifecycle`（`StartInstance`, `StopInstance`, `RebootInstance`, `GetInstanceAccessDetails`, `CreateInstanceSnapshot`）
- `delete`（`DeleteInstance`, `ReleaseStaticIp`, `DeleteInstanceSnapshot`, `DeleteDisk`, `DeleteKeyPair`）
- `network`（`PutInstancePublicPorts`, `AllocateStaticIp`, `AttachStaticIp`, `DetachStaticIp`, `SetIpAddressType`）
- `dns`（`route53:ListHostedZones`, `GetHostedZone`, `ListResourceRecordSets`, `ChangeResourceRecordSets`, `GetChange`）
- `billing`（`billing:GetCredits`, `budgets:ViewBudget`, `ce:GetCostAndUsage`, `ce:GetCostForecast`）
- `auto_destroy_scoped`（核验 `lightsail:DeleteInstance` 是否严格限定于 `ManagedBy=CloudPilot` 与受管名称前缀）

任意类别缺失均标记为 `missing` 或 `unverified` 并给出降级行为说明，不会虚报就绪；`auto_destroy_scoped != verified` 时自动禁用该账号的无人值守自动销毁。

### 3.3 多区域同步与未分配资源认领（`AWS-02`）

- **同步节律**：接入即扫描，支持手动刷新（`POST /api/v1/accounts/{id}/sync`）与单区故障重试（`POST /api/v1/accounts/{id}/regions/{region}/retry`），默认每 **30 分钟**（`sync_interval_seconds = 1800`）增量对账、定期 **6 小时**全量核验。
- **故障区保护**：若某一区域 API 超时或被拒绝，系统保留该区域最后已知状态并标记同步异常，**绝不因单区采集失败而误删实例记录**。
- **未分配资源隔离**：AWS 侧外部新建或尚未归属的实例进入未分配池（`/api/v1/unassigned-resources`），在管理员通过 `POST /api/v1/unassigned-resources/{id}/claim`（列表见 `GET /api/v1/accounts/{id}/unassigned`）显式认领/分配给指定用户前，**普通用户完全不可见**。外部直接修改 AWS 标签不会越权变更 CloudPilot 所有权。

---

## 4. 共享模式 B、账号授权与 14 维用户配额（`ID-02` / `ID-03`）

### 4.1 共享模式 B 隔离原则

CloudPilot 采用**共享模式 B**：
- 管理员集中持有并管理 AWS 云账号与原始凭据；普通用户**永远无法查看**原始 Access Key、AssumeRole 配置、账号级总账单或他人的任何资源。
- 任一实例在任一时刻至多归属于一名 `tenant_user_id`；数据库层通过 **PostgreSQL 强制行级安全策略（FORCE RLS）** 隔离所有业务表，任何跨租户 URL/ID/批量目标探测均统一返回 `404 NOT_FOUND` 以防存在性枚举。
- 管理员通过 `PUT /api/v1/accounts/{id}/grants/{user_id}` 授予租户对某账号的精细权限：
  - `allowed_actions`（如 `create`、`start`、`stop`、`reboot`、`rotate_ip`、`snapshot`、`firewall`、`static_ip`、`dns`、`destroy`）
  - `allowed_regions`、`allowed_bundles`、`allowed_blueprints`
  - `expires_at`（授权有效期）与 `status`（`active` / `revoked` / `frozen`）与递增 `grant_version`
- **撤权即时生效**：撤销授权或冻结后，已进入排队队列但尚未执行的任务在出队预检阶段会因 `grant_version`/状态不匹配而被拒绝，**保证 0 次越权云调用**。
- **所有权转移**：管理员可将实例从用户 A 转移至用户 B（`POST /api/v1/ownership-transfers`，预览见 `POST /api/v1/ownership-transfers/preview` 或访问管理转移接口），系统先展示依赖资源预览（静态 IP、磁盘、快照、DDNS、排程），转移时冻结并取消原用户遗留任务，保留管理员安全锁。

### 4.2 14 维用户配额与并发原子预留

管理员通过 `PUT /api/v1/users/{id}/quotas`（需要 5 分钟重认证 + `X-Confirmation-Token` + `Idempotency-Key`）配置完整的 **14 维配额**（对照 `crates/cp-domain/src/quotas/types.rs`）：

| 序号 | 配置字段 (`UpdateUserQuotaRequest`) | 说明与重置周期 |
| --- | --- | --- |
| 1 | `allowed_account_ids` | 允许使用的云账号明确 UUID 列表（逐项按 UUID 校验，传 `["*"]` 会返回 `ValidationError`；省略或传 `null` 表示不额外限制账号列表，仍受 `user_account_grants` 约束；仅 `allowed_regions` / `allowed_bundles` / `allowed_blueprints` 支持 `["*"]` 表示不限） |
| 2 | `allowed_regions` | 允许创建的 AWS 区域白名单 |
| 3 | `allowed_bundles` | 允许创建的 Lightsail 套餐规格白名单 |
| 4 | `allowed_blueprints` | 允许使用的系统/应用镜像蓝图白名单 |
| 5 | `max_instances` | 同时持有的最大活跃 + 预留实例总数上限 |
| 6 | `daily_create_limit` | 每日（UTC `00:00:00` 重置）允许创建的实例数量上限 |
| 7 | `monthly_traffic_bytes_limit` | 每月（UTC 每月 1 日 `00:00:00` 重置）用户级总流量上限（整数字节） |
| 8 | `monthly_budget` | 每月用户级费用预算上限（按币种分列比较，含已出账 + 已提交估算 + 预留） |
| 9 | `max_instance_price` | 单台实例允许选择的最高套餐月价上限（超限返回 `409 QUOTA_EXCEEDED` 且 `details[].code = "QUOTA_EXCEEDED_PRICE"`；若请求携带 `max_price_limit` 且套餐价格未知则返回 `422 VALIDATION_ERROR`） |
| 10 | `daily_ip_rotation_limit` | 每日（UTC `00:00:00` 重置）允许执行的动态换 IP 次数上限 |
| 11 | `max_ddns_records` | 允许持有的活跃 DDNS 绑定记录数上限 |
| 12 | `allow_destroy` | 是否允许用户手动销毁（`destroy`）自己名下的实例 |
| 13 | `allow_auto_destroy` | 是否允许用户为其名下实例开启无人值守自动销毁授权 |
| 14 | `valid_until` | 用户配额/账号访问的整体过期时间（UTC ISO-8601） |

**并发防超配**：所有创建、批量、复制与快照恢复均走同一 `QuotaReservationService` 原子事务预留槽位（`used + reserved <= limit`）；若仅剩 1 台名额而并发到达 20 次请求，至多成功预留 1 台，其余立即返回 `409 QUOTA_EXCEEDED`（`details[].code` 携带具体超限维度如 `QUOTA_EXCEEDED_INSTANCE_COUNT`；若账号/销毁权限被禁则返回 `403 FORBIDDEN`）；若云端失败则精确释放预留，若云端返回超时/未知状态则保持预留直到对账确认（避免幽灵超配）。

---

## 5. 主密钥、备份密钥托管与版本化轮换（`OPS-01` / `OPS-02`）

### 5.1 初始化与受限权限

部署时通过 `./scripts/init-secrets`（内部非 root 调用 `cloudpilot secrets init --dir <DIR>`）在 `./secrets`（权限 `0700`）幂等生成 3 个独立文件（权限 `0400`）：
- `master_key`：AES-256 主密钥（32 字节），用于加密数据库内的云凭据、DNS 密钥、通知凭据等。
- `db_password`：PostgreSQL 密码文件。
- `backup_key`：独立 AES-256 备份加密密钥（系统强制校验 **`backup_key` 不得与 `master_key` 相同**）。

> **不可恢复丢失警告**：若丢失 `master_key` 或 `backup_key` 且无离线加密备份副本，数据库中的历史加密凭据与 `.cpbak` 加密备份归档将**永久无法解密**！请使用密码库或硬件加密介质离线保管所有版本密钥。

### 5.2 主密钥版本化与轮换

`crates/cp-providers/src/secrets.rs` 中的 `MasterKeyRing::from_secrets_dir` 自动识别 `CP_SECRETS_DIR`（容器内默认 `/run/secrets`）下的多版本主密钥文件：
- `master_key` → 版本 `1`
- `master_key_v<N>`、`master_key.v<N>` 或 `master_key_<N>`（`N >= 1`）→ 版本 `N`

**安全轮换建议流程**：
1. 在停机维护或密文重加密前，保留旧版本 `master_key`（v1）文件仍在密钥目录内，确保旧密文可解密。
2. 生成新的 32 字节高熵密钥文件 `master_key_v2`（权限 `0400`），挂载至容器 `/run/secrets/master_key_v2`；服务加载 `MasterKeyRing` 时自动以最高版本号作为新写入的活跃加密版本，同时保留对 v1 密文的向后解密能力。
3. 结合 `POST /api/v1/accounts/{id}/credentials/{cred_id}/rotate` 定期轮换 AWS Access Key / AssumeRole External ID，并在确认全部历史密文已完成重加密迁移后，再下线旧版本密钥文件（**同时将历史各版 `backup_key` 与 `master_key` 保留在离线密钥库中，以备恢复旧版 `.cpbak` 归档**）。

---

## 6. 审计日志、脱敏导出与保留策略（`LOG-01`）

- **不可篡改与全链路关联**：`audit_logs` 对业务角色为只追加（Append-Only）。每条记录完整关联 `actor_user_id`、`beneficiary_user_id`、`auth_identity_type`、`source_ip`、`entry_point`、`cloud_account_id`、`region`、`resource_generation`、`action`、`policy_id`、`threshold_evidence`、`before_state`/`after_state`、`request_id`、`aws_request_id`、`attempt_count`、`duration_ms` 与 `outcome`。
- **日志视图与导出**：
  - `GET /api/v1/logs/audit`（操作审计）
  - `GET /api/v1/logs/cloud-api`（云端 API 调用追踪）
  - `GET /api/v1/logs/logins`（登录、MFA 与会话事件）
  - `GET /api/v1/logs/system`（系统作业、同步与备份事件）
  - `GET /api/v1/logs/audit/export`（流式导出）与 `POST /api/v1/logs/exports` + `GET /api/v1/logs/exports/{id}/download`（异步脱敏导出任务）
- **严格脱敏**：所有日志与导出严禁包含明文主密钥、会话 Token、API 令牌明文、SSH 私钥、完整开机脚本、SMTP 密码或 Webhook URL/签名密钥。
- **数据保留与备份策略配置（数据库持久化 + Admin API/UI，非环境变量解析）**：
  - 注意：`.env.example` / `compose.yaml` 中出现的 `CP_AUDIT_RETENTION_DAYS`、`CP_METRICS_RETENTION_DAYS`、`CP_LOG_RETENTION_DAYS`、`CP_BACKUP_RETENTION_COUNT` 与 `CP_BACKUP_SCHEDULE` **不会被 `RuntimeConfig::from_lookup` 解析**；实际策略由数据库与管理员接口管理：
  - **PostgreSQL `data_retention_policies` 默认保留期**（`migrations/0011_audit_backups_retention_overview.sql`）：
    - `traffic_metric_buckets_300s`：`45` 天（需先验证月度账期归档；计量核心硬上限 `RETENTION_300S_DAYS = 63`）
    - `traffic_rollups_hourly`：`365` 天（需先验证月度账期归档；计量核心硬上限 `RETENTION_HOURLY_DAYS = 455`）
    - `traffic_rollups_daily`：`1095` 天
    - `audit_logs`：`365` 天；`cloud_api_logs`：`90` 天；`login_audit_logs`：`180` 天
    - `jobs`：`90` 天；`notification_outbox`：`90` 天；`backup_records`：`30` 天
  - **备份排程与副本保留数**：通过 `GET/PUT /api/v1/system/backups/schedule` 管理，默认每日 `0 2 * * *`（UTC）、`retain_count = 7`（强制最低保留 `7` 份）。
__EOF__
