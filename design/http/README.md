# CloudPilot HTTP & UI 契约说明（API-01 / UI-01）

本目录冻结 CloudPilot 控制台与开放接口的统一 HTTP 契约：

- [`openapi.yaml`](./openapi.yaml)：基于 OpenAPI 3.1.0 的 `/api/v1` 全量接口、安全方案、分页、幂等、错误响应及自定义 DNS/通知 Webhook JSON Schema 契约。
- [`ui-matrix.md`](./ui-matrix.md)：覆盖全部 11 个导航分区与公开引导路由的 `super_admin` / `member` / `readonly` 三角色权限矩阵、禁用原因、移动端响应式及 WCAG 2.1 AA 无障碍规范。

---

## 1. 客户端类型与代码生成策略（TypeScript Codegen）

为满足 `PERF-01`（首屏核心 JS 压缩后 `<= 250 KiB`）并消除前后端类型漂移，前端与契约测试统一采用 **零运行时开销的静态类型生成** 策略：

### 1.1 生成工具与产物路径

- **生成器**：`openapi-typescript`（devDependency，仅参与构建与 CI 校验，不进入生产包）。
- **推荐轻量调用器**：`openapi-fetch`（或基于原生 `fetch` 的薄封装 `web/src/api/client.ts`，仅 ~2 KiB gzip）。
- **生成命令**（在仓库根目录执行，由集成代理在契约冻结/更新后统一刷新提交）：

```sh
npx openapi-typescript design/http/openapi.yaml -o web/src/api/schema.d.ts
```

- **CI 防漂移校验**：CI 流水线执行重新生成并检查 `git diff --exit-code web/src/api/schema.d.ts`，确保前端类型与 `design/http/openapi.yaml` 字节级一致。

### 1.2 薄客户端封装约定（`web/src/api/client.ts`）

所有前端请求与自动化客户端必须遵守以下拦截器行为：

1. **认证与 CSRF**：
   - 浏览器同源会话使用 `credentials: 'include'` 自动携带 `HttpOnly` + `Secure` + `SameSite` Cookie (`cp_session`)，并在所有非安全方法（`POST`、`PUT`、`PATCH`、`DELETE`）自动注入 `X-CSRF-Token` 请求头。
   - 开放 API / CLI 使用 `Authorization: Bearer <token>`（不依赖 CSRF 头）。
2. **写操作幂等键（`Idempotency-Key`）**：
   - 所有变更写操作自动或显式生成 UUIDv4 / ULID 作为 `Idempotency-Key` 请求头；表单重复点击在客户端复用同一次提交的 `Idempotency-Key`，避免重复下发云端动作。
   - 服务端保留幂等记录至关联任务进入终态后至少 24 小时；同键不同参数返回 `409 IDEMPOTENCY_KEY_CONFLICT`。
3. **高危确认凭证流（Re-auth + `X-Confirmation-Token`）**：
   - 规范化请求参数 JSON（按 key 字典序序列化，UTF-8 无多余空白），计算 `params_digest = "sha256:" + hex(sha256(canonical_json))`。
   - 调用 `POST /api/v1/auth/confirmations` 传入 `action`、`resources`（含精确 `generation`）与 `params_digest`；若返回 `403 REAUTH_REQUIRED`，引导用户完成 `POST /api/v1/auth/reauth` 后重试。
   - 取得 5 分钟单次 `confirmation_token` 后写入 `X-Confirmation-Token` 请求头提交目标动作。
4. **数值与时间类型约定**：
   - 流量以整数 `bytes`（`int64`）传输，前端仅在展示层区分十进制（`GB`/`TB`）与二进制（`GiB`/`TiB`）格式化，禁止在客户端做浮点数累计。
   - 金额使用 `FixedPointMoney`（`amount_minor` + `scale` + `currency`），不同币种分列展示，禁止跨币种相加或以 `0` 填补 `availability != "available"` 的缺失账单。
   - 所有时间戳为 UTC ISO-8601，按用户配置的 IANA 时区格式化显示，排程界面同时呈现 UTC 与当地时刻。
5. **限流与错误解析**：
   - 收到 `429` 时读取响应头 `Retry-After`（秒）驱动倒计时提示与退避重试。
   - 统一解析 `ErrorResponse`（`code`、`message`、`request_id`、`retryable`、`details`），在错误提示条展示 `request_id` 便于审计关联。

---

## 2. SSE 断线重连与状态续订契约（`/api/v1/events/stream`）

面板长任务进度、批量任务、实例状态收敛、流量熔断、销毁倒计时与 DNS 同步通过 `GET /api/v1/events/stream` 实时推送。

### 2.1 传输格式与权限隔离

- 响应 `Content-Type: text/event-stream; charset=utf-8`，`Cache-Control: no-cache, no-transform`。
- 服务端严格按当前认证主体与 PostgreSQL RLS 过滤事件；用户被禁用、改密、撤权、会话注销或令牌撤销时，服务端**立即关闭 SSE 连接**并尽量下发终结事件 `session.revoked`。
- 每条业务事件遵循标准 SSE 帧格式：

```text
id: 01JFA9X2K8M3Q4R5S6T7V8W9YZ
event: job.updated
data: {"event_id":"01JFA9X2K8M3Q4R5S6T7V8W9YZ","event_type":"job.updated","occurred_at":"2026-12-31T10:00:05Z","payload":{"job_id":"job_123","status":"succeeded","target_id":"inst_456"}}

```

### 2.2 心跳与重连退避（Reconnect & Resume）

1. **心跳保活**：服务端每 **15 秒** 发送一次 `event: ping` 心跳帧（`data: {"event_id":"...","event_type":"ping","occurred_at":"...","payload":{}}`）。客户端若连续 **35 秒** 未收到任何帧或注释，判定连接半开失活，主动关闭并进入重连流程。
2. **断点续订**：
   - 浏览器原生 `EventSource` 自动携带 `Last-Event-ID` 请求头；使用 `fetch` 流式读取（如携带 `Authorization: Bearer` 或自定义头）时，客户端可在重连请求携带 `Last-Event-ID` 头或 `?after_event_id=<last_event_id>` 查询参数。
   - 页面刷新后从 `sessionStorage` / 持久化列表页恢复订阅：若本地保留最近 `last_event_id`，优先按该游标补发增量；无游标或游标已过期时拉取 REST 快照重建视图。
3. **指数退避与抖动**：重连延迟按 `1s → 2s → 4s → 8s → 16s → 上限 30s` 指数增长，并叠加 `±20%` 随机抖动。
4. **鉴权失效终止**：握手返回 `401` / `403`，或收到 `session.revoked` 事件时，**立即停止重连循环**，清理本地会话状态并跳转 `/login`。
5. **缺口兜底（`resync_required`）**：当客户端断线时间超过服务端事件回放缓冲窗口（或游标无效）时，服务端推送 `event: resync_required`。客户端收到后应主动触发当前激活视图的 REST 增量重拉（如 `/api/v1/overview`、`/api/v1/jobs`、`/api/v1/instances`、`/api/v1/destruction-countdowns`）。

### 2.3 SSE 事件类型目录

| `event_type` | 触发场景 | 关键 `payload` 字段 |
| --- | --- | --- |
| `ping` | 15s 周期保活 | `{}` |
| `job.updated` | 任务状态变更（排队/执行/等待云端/等待复核/重试/成功/失败/取消/未知） | `job_id`, `batch_id?`, `job_type`, `target_id?`, `status`, `attempt_count`, `error_code?` |
| `batch.updated` | 批量任务汇总计数推进 | `batch_id`, `succeeded_count`, `failed_count`, `pending_count`, `cancelled_count` |
| `instance.updated` | 实例状态、IP、保护锁、代次或同步时间更新 | `instance_id`, `generation`, `state`, `public_ipv4?`, `active_lock_types` |
| `traffic.breaker_updated` | 流量熔断锁触发、受控开机或解除 | `lock_id`, `instance_id`, `status`, `period` |
| `countdown.updated` | 自动销毁倒计时开始、取消、延长或提交 | `countdown_id`, `instance_id`, `status`, `version`, `execute_after` |
| `dns.sync_updated` | DDNS 记录同步成功、部分失败或发现外部冲突 | `binding_id`, `sync_status`, `a_status`, `aaaa_status` |
| `account.sync_updated` | 云账号区域同步进度变更 | `account_id`, `region?`, `overall_status` |
| `notification.delivery_updated` | 通知发件箱受理或投递结果变更 | `delivery_id`, `channel_id`, `status` |
| `backup.updated` | 加密备份创建/校验/恢复进度变更 | `backup_id`, `status` |
| `session.revoked` | 会话被管理员强制注销、禁用、改密或备份恢复后失效 | `reason` |
| `resync_required` | 断线过久超出事件缓冲窗口，要求前端 REST 重同步 | `reason`, `suggested_endpoints` |

---

## 3. 全局错误码表（Error Code Catalog）

所有错误响应体统一遵循 `ErrorResponse` Schema：

```json
{
  "code": "PROTECTION_LOCKED",
  "message": "实例当前处于销毁保护锁定状态，请先解除保护锁",
  "request_id": "req_01JFA9Z8M7K6J5H4G3F2E1D0CB",
  "retryable": false,
  "details": null
}
```

### 3.1 认证、会话与高危确认错误

| `code` | HTTP | `retryable` | 含义与触发条件 | 客户端/UI 处理建议 |
| --- | --- | --- | --- | --- |
| `UNAUTHENTICATED` | `401` | `false` | 缺少凭证、Cookie 过期或会话/API 令牌已失效 | 跳转 `/login` 或提示重新签发令牌 |
| `INVALID_CREDENTIALS` | `401` | `false` | 用户名/密码、TOTP、恢复码或 Passkey 验证失败 | 提示核对凭据并保留输入焦点 |
| `MFA_REQUIRED` | `401` | `false` | 账号已启用 MFA，需完成二次验证 | 切换至 MFA 输入步骤 |
| `MFA_ENROLLMENT_REQUIRED` | `403` | `false` | 超级管理员未绑定 TOTP 或 Passkey | 强制引导至 `/settings/security` 完成绑定 |
| `CSRF_INVALID` | `403` | `false` | 缺少或无效的 `X-CSRF-Token` | 刷新 `/api/v1/auth/me` 或重新登录 |
| `REAUTH_REQUIRED` | `403` | `false` | 距离上次重认证已超过 5 分钟 | 弹出 Re-auth 弹窗后重放请求 |
| `CONFIRMATION_TOKEN_REQUIRED` | `403` | `false` | 缺少 `X-Confirmation-Token` | 发起 `/api/v1/auth/confirmations` 并弹出确认框 |
| `CONFIRMATION_TOKEN_INVALID` | `403` | `false` | 确认令牌过期（>5 分钟）、已消费、主体不匹配或 `params_digest` 不一致 | 提示重新确认并刷新最新资源代次 |
| `SESSION_REVOKED` | `401` | `false` | 用户被禁用、改密、强制注销或备份恢复导致会话失效 | 停止 SSE 重连并跳转 `/login` |
| `BOOTSTRAP_CLOSED` | `409` | `false` | 系统已完成初始化，禁止再次调用 `/auth/bootstrap` | 重定向至 `/login` |
| `BOOTSTRAP_TOKEN_INVALID` | `403` | `false` | 初始化令牌错误或已超过 15 分钟有效期 | 提示在主机重新运行管理命令生成令牌 |

### 3.2 权限、归属与多租户隔离错误

| `code` | HTTP | `retryable` | 含义与触发条件 | 客户端/UI 处理建议 |
| --- | --- | --- | --- | --- |
| `FORBIDDEN_ROLE` | `403` | `false` | 当前角色（如 `readonly` 或 `member`）无权执行该动作 | 显示权限不足原因，隐藏/禁用对应入口 |
| `FORBIDDEN_SCOPE` | `403` | `false` | API 令牌缺少所需 `scope`，或操作超出账号/区域授权 | 提示令牌权限范围或向管理员申请授权 |
| `RESOURCE_NOT_FOUND` | `404` | `false` | 资源不存在，或属于其他用户/超出 RLS 可见范围（统一 404 防枚举） | 提示资源不存在或无权访问并返回列表页 |
| `LAST_SUPER_ADMIN_PROTECTED` | `409` | `false` | 试图禁用/降级最后一名可登录超级管理员 | 提示必须先创建另一名可登录超级管理员 |
| `LAST_MFA_PROTECTED` | `409` | `false` | 超级管理员试图删除最后一种 MFA 方式 | 提示先绑定新的 TOTP 或 Passkey |

### 3.3 配额、预算与资源前置校验错误

| `code` | HTTP | `retryable` | 含义与触发条件 | 客户端/UI 处理建议 |
| --- | --- | --- | --- | --- |
| `QUOTA_EXCEEDED` | `422` | `false` | 超出用户实例上限、日创建上限、月流量、月预算、日换 IP 次数或 DDNS 数量 | 在 `details` 展示具体超限维度、当前已用/预留与重置时间 |
| `PRICE_CEILING_EXCEEDED` | `422` | `false` | 所选套餐价格高于用户 `max_instance_price` 或请求 `max_price_limit` | 提示更换更低规格套餐或联系管理员调整上限 |
| `PRICE_UNAVAILABLE` | `422` | `false` | 未能获取已验证套餐价格且请求受硬性价格上限约束 | 提示稍后同步目录或取消硬性价格限制 |
| `BUDGET_EXCEEDED_PAUSED` | `403` | `false` | 触发预算超限暂停创建策略 | 展示预算实际/预估使用情况 |
| `AWS_SERVICE_QUOTA_EXCEEDED` | `422` | `false` | 超出目标 AWS 账号区域 Lightsail 服务配额 | 展示区域配额与当前使用量，建议更换区域 |
| `SSH_KEY_REQUIRED` | `422` | `false` | Linux 创建未显式指定本人有效公钥或生成新密钥（禁止回落共享默认密钥） | 引导选择或新建个人区域 SSH 密钥 |

### 3.4 状态锁、并发、幂等与生命周期错误

| `code` | HTTP | `retryable` | 含义与触发条件 | 客户端/UI 处理建议 |
| --- | --- | --- | --- | --- |
| `IDEMPOTENCY_KEY_CONFLICT` | `409` | `false` | 相同 `Idempotency-Key` 携带了不同的动作或参数 | 生成新的 `Idempotency-Key` 或提示参数已变更 |
| `RESOURCE_GENERATION_MISMATCH` | `409` | `false` | 目标资源代次（如同名重建或状态已变更）与确认/请求期望不一致 | 刷新实例详情获取最新 `generation` 后重新确认 |
| `PROTECTION_LOCKED` | `409` | `false` | 实例处于销毁保护锁状态，拒绝手动/批量/自动销毁 | 引导先解除保护锁并完成 Re-auth |
| `BREAKER_LOCK_ACTIVE` | `409` | `false` | 实例存在未解除的流量熔断锁，禁止开机或换 IP | 引导查看熔断证据、等待新账期或申请受控开机 |
| `MAINTENANCE_LOCK_ACTIVE` | `409` | `false` | 实例存在人工停机或维护锁 | 引导先释放维护锁或等待锁定到期 |
| `MUTEX_JOB_IN_PROGRESS` | `409` | `false` | 目标资源已有互斥变更任务正在执行 | 跳转 `/automation/jobs/{job_id}` 观察进度 |
| `INVALID_INSTANCE_STATE` | `409` | `false` | 实例当前云端状态不允许该操作（如对已停机实例换 IP） | 刷新实例状态后执行合法操作 |
| `STATIC_IP_ROTATION_UNSUPPORTED` | `422` | `false` | 静态 IPv4 或 IPv6-only 实例不支持动态公网 IPv4 轮换 | 提示改用静态 IP 绑定/解绑流程 |
| `JOB_NOT_CANCELLABLE` | `409` | `false` | 任务已进入终态或正在提交不可逆云端请求，禁止宣称取消 | 提示等待终态或管理员核验结果 |
| `COUNTDOWN_COMMITTING` | `409` | `false` | 销毁倒计时已进入原子提交阶段，无法取消/延长 | 提示立即核验云端实际结果与审计日志 |
| `VERSION_CONFLICT` | `409` | `false` | 乐观锁版本过期（防火墙规则、倒计时、DNS 记录、策略） | 重新拉取最新版本号后合并提交 |
| `OWNERSHIP_TRANSFER_BLOCKED` | `409` | `false` | 目标用户配额不足或无法证实旧访问撤销，阻断所有权转移 | 展示 preview 返回的 `blockers` 清单 |

### 3.5 云凭据、DNS、通知、运维与限流错误

| `code` | HTTP | `retryable` | 含义与触发条件 | 客户端/UI 处理建议 |
| --- | --- | --- | --- | --- |
| `ACCOUNT_ID_MISMATCH` | `409` | `false` | 轮换/新增凭据经 `GetCallerIdentity` 验证与原 AWS Account ID 不一致 | 拒绝覆盖，提示核对输入凭据 |
| `CLOUD_CREDENTIAL_INVALID` | `422` | `false` | Access Key 或 STS AssumeRole（含 External ID）验证失败 | 引导进入 `/accounts/{id}` 检查权限矩阵与凭据状态 |
| `AUTO_DESTROY_IAM_INELIGIBLE` | `403` | `false` | 当前 AWS 凭据缺少资源级约束或受管命名空间独占写权限，禁止自动销毁 | 展示缺失条件，保持自动销毁禁用 |
| `DNS_CONFLICT_DETECTED` | `409` | `false` | 发现外部修改、重复记录或同名 CNAME 冲突 | 跳转 `/dns/bindings/{id}` 查看 diff 并手动裁决 |
| `DNS_ZONE_UNAUTHORIZED` | `403` | `false` | 域名后缀、操作类型或记录数超出管理员授予的 DNS 区域权限 | 提示核对授权后缀与记录限额 |
| `EGRESS_TARGET_BLOCKED` | `422` | `false` | 通知/DNS Webhook 或 SMTP 目标解析到未授权内网、回环、链路本地或云元数据地址（`169.254.169.254`） | 提示改用公网 HTTPS 端点或由管理员配置内网白名单 |
| `DESTRUCTION_NOTICE_CHANNEL_REQUIRED` | `409` | `false` | 未配置可用的预告通知渠道，阻止启用/依赖它的自动销毁动作 | 引导前往 `/notifications/channels` 完成配置并测试 |
| `BACKUP_DECRYPTION_FAILED` | `422` | `false` | 备份密钥不匹配或加密归档完整性校验失败 | 停止恢复流程，提示检查挂载的备份密钥文件 |
| `MAINTENANCE_MODE_REQUIRED` | `409` | `false` | 执行备份恢复必须先开启维护模式 | 提示在恢复参数确认启用维护模式 |
| `VALIDATION_ERROR` | `422` | `false` | 请求体或查询参数校验失败（如页大小 > 200、阈值非升序、无效 IANA 时区） | 遍历 `details` 高亮对应表单字段 |
| `RATE_LIMITED` | `429` | `true` | 触发用户、API 令牌或上游云限流保护 | 读取 `Retry-After` 秒数后退避重试 |
| `UPSTREAM_THROTTLED` | `429` | `true` | AWS / DNS / 通知上游返回限流 | 读取 `Retry-After` 退避，交由后台队列重试 |
| `UPSTREAM_TIMEOUT` | `503` | `true` | 上游云端请求超时（非幂等写操作已转入未知待核验态） | 禁止盲目重放；引导查看关联任务状态 |
| `SERVICE_UNAVAILABLE` | `503` | `true` | 服务处于维护模式或数据库连接暂不可用 | 遵循重试提示或检查 `/api/v1/system/health/ready` |

