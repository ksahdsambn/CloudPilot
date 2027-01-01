# CloudPilot 用户操作手册（VM-01..04 / NET-01..03 / JOB-02..03 / DNS-01 / MSG-01）

本手册面向 CloudPilot 租户成员（`member`）与只读用户（`readonly`），说明实例全生命周期操作、三级流量账本与半额度区域、熔断锁与自动销毁安全门禁、IANA 时区定时排程与 DST 规则、5 种 DNS 适配器，以及 5 种通知渠道与免打扰（DND）策略。

---

## 1. 实例生命周期管理（`VM-01` 至 `VM-04`）

### 1.1 创建实例、批量创建与模板

1. **查询可用目录**：通过 `GET /api/v1/catalog/bundles` 与 `GET /api/v1/catalog/blueprints`（在您的配额与账号授权范围内）选择实例套餐、镜像蓝图与可用区域。
2. **创建前预览**：调用 `POST /api/v1/instances/preview`（或批量 `POST /api/v1/batches/preview`）校验配额剩余、价格上限（`max_instance_price`）、区域套餐可用性与预估月费。
3. **SSH 密钥强约束（Linux）**：创建 Linux 实例**必须**显式指定本人有效 SSH 公钥（`ssh_key_id`）或设置 `generate_new_key=true`，系统**严禁**回落到 CloudPilot 不可控的账号默认共享密钥（否则返回 `422 VALIDATION_ERROR`，`details[].field = "ssh_key_id"`）。
   - 通过 `POST /api/v1/ssh-keys` 新建密钥对时，私钥仅提供一次性下载（`POST /api/v1/ssh-keys/{id}/download-private`），下载后服务端不再保留明文私钥下载通道。
4. **单台与批量创建**：
   - 单台或同批多台创建：`POST /api/v1/instances` 或 `POST /api/v1/batches`。
   - 系统按每台实例生成独立计划与唯一云端名称，部分失败时仅对失败项执行恢复或重试（`POST /api/v1/batches/{id}/retry-failed` / `POST /api/v1/batches/{id}/cancel-pending`），不会重复创建已成功实例。
5. **模板管理**：支持将常用镜像、套餐、初始化脚本与网络/策略配置保存为版本化模板（`/api/v1/templates`），并支持克隆（`POST /api/v1/templates/{id}/clone`）。

### 1.2 实例操作、SSH/RDP 访问、防火墙、快照、磁盘与静态 IP

- **电源与状态同步**：
  - 支持单台（`POST /api/v1/instances/{id}/start`、`/stop`、`/reboot`、`/sync` 或 `POST /api/v1/instances/{id}/actions`）与批量操作（`POST /api/v1/instances/batch/preview`、`/start`、`/stop`、`/reboot`）。
  - 批量请求若混入越权目标或超出作用域的资源，**整批立即拒绝**（`404` 防枚举或 `403`）。
- **SSH 与 Windows RDP 访问**：
  - 通过 `GET /api/v1/instances/{id}/access` 获取连接信息（对应 AWS `lightsail:GetInstanceAccessDetails`）。
  - Windows RDP 密码受显式敏感操作保护，需通过 `POST /api/v1/instances/{id}/access/reveal-rdp` 触发揭示并记录审计日志。
- **防火墙与模板**：
  - 通过 `PUT /api/v1/instances/{id}/firewall` 管理入站端口规则（并回读 AWS `GetInstancePortStates` 核验），支持复用预设防火墙模板（`/api/v1/firewall-templates`）。
- **快照与自动快照策略**：
  - 手动创建/恢复/删除快照（`/api/v1/snapshots`、`POST /api/v1/snapshots/{id}/restore`），以及配置定期自动快照与保留策略（`/api/v1/snapshot-policies`）。
- **附加磁盘**：
  - 支持创建、挂载、卸载与删除附加块存储磁盘（`/api/v1/disks`、`/attach`、`/detach`）。
- **静态 IPv4 与双栈/IPv6**：
  - 静态 IP 分配、绑定、解绑、同区域实例间迁移与释放（`/api/v1/static-ips`、`/attach`、`/detach`、`/migrate`）。
  - 支持设置实例网络协议类型（`dualstack` / `ipv4` / `ipv6`，对应 AWS `SetIpAddressType`）。

### 1.3 动态公网 IPv4 轮换（`JOB-03`）

- **严格前置条件**：仅允许**可操作且处于 `running` 状态**的**动态公网 IPv4** 实例执行换 IP（`POST /api/v1/instances/{id}/rotate-ip`）。
  - 若实例已绑定**静态 IPv4** 或为 **IPv6-only** 实例，接口分别直接返回 `422 STATIC_IP_ATTACHED` 或 `422 IPV6_ONLY_UNSUPPORTED`（`crates/cp-http/src/routes/D29.rs`），**零停机、零误操作**；静态 IPv4 应改用静态 IP 解绑/重新分配/绑定流程。
  - 执行前校验每日换 IP 配额（`daily_ip_rotation_limit`）、维护锁、保护锁与流量熔断锁。
- **安全执行流程**：
  1. 记录旧公网 IPv4 与运行状态 → 展示预计短暂中断提示。
  2. 执行 `StopInstance` 并等待实例进入 `stopped` 状态。
  3. 再次核验授权、熔断锁与人工锁后执行 `StartInstance`，等待实例 `running` 并取得新公网 IPv4。
  4. 比对新旧地址并记录至 IP 历史（`GET /api/v1/instances/{id}/ip-history`）；若新旧地址未变则明确报告而不隐瞒。
  5. 联动双栈 DNS 更新；若仅 DNS 更新失败，支持通过 `POST /api/v1/instances/{id}/rotate-ip/retry-dns` 仅重试 DNS 而**不重复停机换 IP**。
- **自动换 IP 策略与批次**：支持配置按每 N 小时、指定时间、Cron 与冷却窗口的自动轮换策略（`/api/v1/ip-rotation-policies`）及受控依次批量轮换（`/api/v1/ip-rotation-batches`）。单次换 IP 任务在崩溃恢复后**至多执行一轮停机与启动**，若停机期间触发熔断或撤权则暂停开机并告警。

---

## 2. 三级流量账本与 6 个半额度区域（`NET-01` / `NET-02`）

### 2.1 三级流量核算架构

CloudPilot 严格以**整数字节（`int64`）**核算流量，并按 AWS UTC 月度账期 `[month_start, next_month_start)` 统计，显式区分十进制单位（`1 GB = 10^9 B`, `1 TB = 10^12 B`）与二进制单位（`1 GiB = 2^30 B`）：

1. **一级（实例级 300 秒配对桶）**：
   - 通过 `lightsail:GetInstanceMetricData` 采集 `NetworkIn` 与 `NetworkOut` 配对数据，存入 300 秒粒度桶（`GET /api/v1/traffic/instances/{id}/buckets`）。
   - 日窗口与小时窗口重叠自动去重；延迟修订仅增量更新对应桶；缺失采样标记为缺口而**绝不以 `0` 填充触发误判**。
2. **二级（用户级月度账本）**：
   - 汇总用户本人名下所有实例当月已发生流量（含已删除/已重建实例的历史贡献），对照 `monthly_traffic_bytes_limit` 核算使用率（`GET /api/v1/traffic/me/summary`）。
3. **三级（账号 × 区域 × 等效规格共享池账本）**：
   - 依据 AWS Lightsail 同账号同区域同套餐规格共享月度流量池规则（`GET /api/v1/traffic/pools`、`GET /api/v1/traffic/pools/{id}/ledger`），自动将双栈与 IPv6-only 规格归并到同一等效规格组（如 `nano_3_0` 与 `nano_ipv6_3_0` 均归一化为 `nano_3_0`）。
   - 同规格组内删除重建实例时，历史已用流量持续计入当月池账本，且已删除实例不会重复叠加池总额度。
   - 池账本明确标注完整度状态：`complete`（完整）、`estimated`（含估算）或 `incomplete`（存在采集缺口）。

### 2.2 6 个半额度区域与防重复折半不变量

依据 AWS Lightsail 区域流量规则及仓库实装（`crates/cp-core/src/vectors.rs` 与 `crates/cp-domain/src/metering/core/quota.rs` 中的 `HALF_ALLOWANCE_REGIONS`），以下 **6 个亚太与南美区域** 的月度免费传输额度为标准同价位套餐的 **50%（半额度）**：

| 区域代码 | 区域名称 | 流量额度倍率 |
| --- | --- | --- |
| `ap-south-1` | 亚太 · 孟买 | 50%（半额度） |
| `ap-southeast-2` | 亚太 · 悉尼 | 50%（半额度） |
| `ap-southeast-3` | 亚太 · 雅加达 | 50%（半额度） |
| `ap-southeast-5` | 亚太 · 马来西亚 | 50%（半额度） |
| `ap-east-1` | 亚太 · 香港 | 50%（半额度） |
| `sa-east-1` | 南美 · 圣保罗 | 50%（半额度） |

> 注：东京（`ap-northeast-1`）与新加坡（`ap-southeast-1`）在 Lightsail 中为 **100% 全额度**区域，请勿与上述 6 个半额度区域混淆。

**防重复折半不变量**：AWS 区域级 `GetBundles` 与 `GetInstances` 返回的 `transferPerMonthInGb` **已经包含 AWS 官方区域折半结果**。CloudPilot 严格规定：**仅当回退至版本化静态兜底套餐表（`cloudfuse-3f2c97d-2026.01`）解析未知/离线套餐时，才对这 6 个区域应用一次 `0.5x` 折半**；绝不对 AWS API 已折半的数值再次乘以 `0.5`。

---

## 3. 流量熔断锁、自动销毁安全门禁与 `unmonitor` / `destroy` 区别（`NET-03` / `VM-03`）

### 3.1 多级流量策略与熔断锁

- 用户或管理员可在 `/api/v1/traffic/rules` 配置升序多级阈值规则（如 80% / 85% / 90% 通知，95% 停机，100% 熔断），支持百分比基点（`bps`）与精确字节阈值及冷却期。
- 触发停机/熔断时，系统立即创建**熔断锁（`breaker_locks`）**并投递 **Priority-0 紧急强停任务**（`BreakerEmergencyForceStop`），优先于所有普通批处理执行。
- **全路径服从熔断锁**：只要熔断锁未解除，任何手动开机、批量开机、定时开机、换 IP 与外部 API 开机请求一律被拦截（`ErrorCode::BreakerLocked`，开机/创建等常规动作返回 `403 BREAKER_LOCKED`，`POST /api/v1/instances/{id}/rotate-ip` 轮换路由返回 `409 BREAKER_LOCKED`）。
- **熔断解除与跨月受控开机**：
  - 管理员或获授权路径可通过 `POST /api/v1/traffic/breaker-locks/{id}/release`（在确认新账期已重置或阈值已合规调整后）释放熔断锁。
  - 若跨 UTC 月初尚未采集到新账期完整样本，管理员可执行受控开机（`POST /api/v1/traffic/breaker-locks/{id}/controlled-start`），实例开机后进入 **15 分钟（`900s`）强制监控窗口**，若 15 分钟内未获得完整新采样则自动再次停机。

### 3.2 自动销毁安全门禁（全量多重联锁）

无人值守自动销毁默认**关闭**，必须同时满足以下全部硬性门禁方可执行：
1. **权限与账号策略**：用户配额开启 `allow_auto_destroy = true`，实例开启 `auto_destroy_authorized = true`，且对应 AWS 账号的 9 维权限探测中 `auto_destroy_scoped == verified`（IAM 严格限制于 `ManagedBy=CloudPilot`）。
2. **保护锁与维护锁**：实例未开启销毁保护锁（`destroy_protected = false`），且当前无活跃维护锁（`/api/v1/maintenance-locks`）。
3. **数据完整度与连续确认**：共享池与实例流量账本必须为 `PoolLedgerCompleteness::Complete`（缺失或超时样本均禁止销毁），且流量路径必须达到**连续 3 次不同且完整新采样均超限确认**（`DEFAULT_CONSECUTIVE_REQUIRED = 3`）。
4. **预告回执门禁（Pre-Notice Receipt Gate）**：开启自动销毁前必须至少存在一条有效紧急通知渠道（否则拦截 `EMERGENCY_CHANNEL_MISSING`）。进入销毁流程时先发送预告通知并进入倒计时（默认 **30 分钟**，`DEFAULT_COUNTDOWN_MINUTES = 30`，最长 `10080` 分钟）；**若全部预告通知渠道投递均失败（`AllFailed`），系统强制中止本次自动销毁并告警！**
5. **可取消与延期倒计时**：在倒计时原子提交前（进入 `COUNTDOWN_COMMITTING` 之前），用户或管理员可随时通过 `POST /api/v1/destruction-countdowns/{id}/cancel` 取消，或通过 `POST /api/v1/destruction-countdowns/{id}/extend` 延期。

### 3.3 移除监控（`unmonitor`）vs 销毁实例（`destroy`）

CloudPilot 将两个操作在 UI 文案、权限与接口上严格隔离（`DELETE /api/v1/instances/{id}?mode=unmonitor|destroy` 及独立 `/unmonitor`、`/destroy` 入口）：

| 对比维度 | 移除监控 (`unmonitor` / `remove_monitoring`) | 销毁实例 (`destroy`) |
| --- | --- | --- |
| **执行角色** | 仅 `super_admin` | 拥有 `allow_destroy` 权限的所有者或 `super_admin` |
| **AWS 云端实例** | **保留运行！不会调用 `DeleteInstance`** | **调用 AWS `DeleteInstance` 永久终止云端实例** |
| **AWS 计费影响** | **AWS 仍按原套餐继续计费！** | 实例停止计费（未释放的静态 IP/快照/磁盘另计） |
| **关联资源** | 保留云端资源，仅从 CloudPilot 活跃监控池排除并保留当月账本 | 按选项决定是否创建销毁前快照、撤回受管 DNS、释放静态 IP、卸载/删除磁盘并写墓碑记录 |
| **安全确认** | 无需高危销毁确认口令（仅移除管理关系） | 需先完成 `GET /destroy-precheck`，并在 5 分钟重认证后携带单次 `X-Confirmation-Token` |

---

## 4. 定时排程、到期管理与 DST 夏令时规则（`JOB-02`）

通过 `/api/v1/schedules` 创建定时任务（支持 `one_shot`、`daily`、`weekly`、`cron`、`after_create`、`after_runtime`、`expires_at`），执行动作支持 `start`、`stop`、`reboot`、`rotate_ip`、`snapshot`、`notify`、`expire_stop`、`expire_destroy`。

- **完整 IANA 时区与 DST 处理**（`crates/cp-domain/src/schedule/cron.rs`）：
  - 仅接受标准 IANA 时区（如 `Asia/Shanghai`、`America/New_York`、`UTC`），拒绝固定偏移字符串（如 `UTC+8`）。创建前可通过 `POST /api/v1/schedules/preview` 预览未来 5 次执行时刻。
  - **春季向前跳变（Spring-Forward，不存在的本地时刻）**：自动跳过该不存在时刻，避免误触发或报错卡死。
  - **秋季向后回拨（Fall-Back，重复出现的本地时刻）**：**仅在最早出现的那个瞬间执行 1 次**，绝不因时钟回拨而重复执行。
- **错失执行窗口（Misfire Window）**：
  - 非销毁类任务在默认 **10 分钟（`600` 秒）**错失窗口内合并补执行 1 次；超过窗口则跳过并发送通知。
  - **到期销毁保护**：`expire_destroy` 任务若错过执行窗口（例如停机恢复或维护锁到期后），**绝不直接补删云端实例**，而是自动转入人工核验态（`WaitingManualVerification`）并重新发送通知；延期（`/schedules/{id}/extend`）或取消随时生效。

---

## 5. 五种 DNS 适配器与 DDNS 自动收敛（`DNS-01`）

CloudPilot 内置 5 种独立 DNS 服务商适配器（`/api/v1/dns/providers`）：
1. **Cloudflare**（`cloudflare`）：支持 Token 校验、`proxied` 开关、TTL 与记录级精准更新。
2. **AWS Route 53**（`route53`）：复用或绑定独立 Route 53 凭据，支持 Hosted Zone、ChangeBatch 异步状态查询（`GetChange`）。
3. **阿里云 DNS**（`alidns`）：原生签名接入阿里云解析 API。
4. **腾讯云 DNSPod**（`dnspod`）：原生接入 DNSPod API。
5. **自定义 DNS Webhook**（`custom_webhook`）：按版本化契约（Schema `1.0`）发送带 HMAC 签名、时间戳与幂等键的查询/变更/撤回请求，并受出站 SSRF 校验器保护。

**核心安全规则**：
- 管理员在 `/api/v1/dns/zones` 分配授权区域、子域名后缀边界与数量上限；用户仅可在授权前缀下创建绑定（`/api/v1/dns/bindings`），阻止越权覆盖、同名 CNAME 冲突与跨用户抢占。
- 支持 `a_only`、`aaaa_only` 与 `dualstack`（A 与 AAAA 独立报告成功/失败，互不掩盖）。
- **外部冲突保护**：若检测到云端记录被外部修改、存在重复记录或共享记录集包含其他非受管成员，系统暂停写入并生成差异对比（`GET /api/v1/dns/bindings/{id}/diff`），由用户通过 `/sync` 或 `/resolve-conflict` 确认处理；实例释放动态 IP 或销毁时按策略自动撤回受管记录。

---

## 6. 五种通知渠道与免打扰（DND）策略（`MSG-01`）

用户可在 `/api/v1/notifications/channels` 独立配置并测试 5 种通知渠道，在 `/api/v1/notifications/rules` 订阅感兴趣事件：

| 渠道 (`kind`) | 关键配置项 | 特点与测试说明 |
| --- | --- | --- |
| `telegram` | Bot Token、Chat ID、可选 Topic/Thread ID | 支持发送结果校验与 Markdown 脱敏模板 |
| `bark` | 服务地址（支持自建 Bark）、设备 Key、分组 | 适配 iOS 推送；自建内网地址需管理员加入出站白名单 |
| `email` | SMTP 主机、端口、TLS 模式、认证凭据、发件人/收件人 | 验证 SMTP 握手与投递受理 |
| `discord` | Discord Webhook URL、频道配置 | 自动处理消息长度分片与 `429` 限流退避 |
| `custom_webhook` | HTTPS URL、HMAC 签名密钥 | 携带版本化 JSON（`1.0`）、时间戳、事件 ID 与签名头，支持失败重试 |

- **免打扰时段（Quiet Hours / DND）与紧急例外**：
  - 每个渠道支持配置 `quiet_hours_start`、`quiet_hours_end`、IANA `quiet_iana_timezone`（含跨午夜区间如 `23:00`–`07:00` 及 DST 边界安全解析）以及 `allow_urgent_override`。
  - 非紧急通知（`info` / `warning`）在免打扰时段内自动延迟至免打扰结束时刻投递；当 `allow_urgent_override = true` 时，**`critical` 级别事件与自动销毁预告（`traffic.breaker_auto_destroy`）立即穿透免打扰发送**，确保紧急销毁前必达。
- **出站安全（SSRF 防护）**：所有通知与自定义 DNS Webhook 在解析 DNS、跟踪重定向及建立实际套接字连接前，统一经过 `EgressValidator` 校验，严格拦截未授权私有网段、回环地址、链路本地与云元数据端点（`169.254.169.254`）；自建内网服务仅在管理员通过管理面板或 `GET/PUT/POST /api/v1/system/egress-allowlist` 及 `DELETE /api/v1/system/egress-allowlist/{id}`（数据库持久化，`RuntimeConfig` 不读取 `CP_EGRESS_ALLOWLIST` 环境变量）显式放行对应 CIDR 后方可访问。
- **日报、历史与重发**：支持配置汇总日报（`/api/v1/notifications/digest`）、查询发送历史（`/api/v1/notifications/history`）、手动重发（`POST /api/v1/notifications/history/{id}/resend`）及退订（`POST /api/v1/notifications/unsubscribe`）。
