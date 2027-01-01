# CloudPilot 费用、配额降级与风险披露（COST-01 / AWS-02 / 第 16 节边界）

使用 CloudPilot 管理 AWS Lightsail 与配套云资源前，管理员与所有用户应充分知悉以下 AWS 计费机制、账单数据时效限制、权限降级行为与产品范围边界。

---

## 1. AWS Lightsail 计费与持续扣费风险警告

### 1.1 实例关机（`StopInstance`）与移除监控（`unmonitor`）均不停止 AWS 计费

- **关机仍按全月套餐计费**：根据 AWS Lightsail 官方计费规则，执行关机（`StopInstance`）仅停止操作系统运行并释放动态公网 IPv4，**Lightsail 实例仍保留底层预留计算与存储容量，AWS 将继续按其套餐小时/月费率持续计费！**
- **移除监控（`unmonitor` / `remove_monitoring`）不销毁云端资源**：管理员在 CloudPilot 中执行移除监控仅将该实例移出面板活跃纳管池，**不会调用 AWS `DeleteInstance`**；实例在 AWS 控制台依然存在并持续产生费用。
- **停止实例套餐计费的唯一方式**：只有显式执行销毁实例（`destroy`）并确认 AWS `DeleteInstance` 成功后，实例本体才会停止计费。

### 1.2 闲置静态 IP、快照与附加磁盘持续计费

- **未绑定静态 IP（Idle Static IP）**：在 AWS Lightsail 中，已分配的静态 IP 绑定到运行中实例时通常包含在免费规则内，但**一旦与实例解绑（detached）或实例被销毁/关机而静态 IP 未释放（`ReleaseStaticIp`），AWS 将按小时对闲置静态 IP 收取费用**。销毁或释放前请在“网络 / 静态 IP”页核对是否一并释放。
- **快照与附加磁盘**：手动实例快照、自动快照与已创建的块存储磁盘（即使已从实例卸载 `detach`）均按 GB/月持续产生存储费用。

---

## 2. Cost Explorer 按次查询计费与 24–48 小时账单延迟披露（`COST-01`）

### 2.1 `ce:GetCostAndUsage` / `ce:GetCostForecast` 按请求计费

- AWS Cost Explorer API（`ce:GetCostAndUsage` 与 `ce:GetCostForecast`）属于**AWS 收费 API**（通常按 **`$0.01` / 每次分页请求** 计费，具体以 AWS 当期账单定价为准）；而 `billing:GetCredits` 与 `budgets:ViewBudget` / `DescribeBudgets` 属于免费 API。
- 为控制查询成本，CloudPilot 采取以下保护措施（已核对 `crates/cp-providers/src/cost.rs`）：
  1. **每日缓存与手刷限频**：默认每日自动同步一次账单快照，手动刷新（`POST /api/v1/cost/refresh`）受频率限制保护，并在界面/接口提示 `DEFAULT_QUERY_COST_NOTICE`（明确告知按分页请求产生 `$0.01` 查询费）。
  2. **分页上限硬保护**：单次 Cost Explorer 查询最多拉取 `MAX_COST_EXPLORER_PAGES = 50` 页（Budgets 最多 `MAX_BUDGETS_PAGES = 25` 页），防止异常数据导致无限翻页产生高额 API 账单。

### 2.2 账单 24–48 小时延迟与严禁据此销毁

- **账单数据存在延迟**：AWS Cost Explorer 消费明细通常存在 **24 至 48 小时** 的数据延迟与后续调整，不能反映最近几小时内刚刚创建或突发使用的精确账单。
- **严禁将延迟或估算账单用于销毁决策**：CloudPilot 在费用中心与用户配额中**严格区分**：
  - `billed_cost`（AWS 已出账消费，含延迟）
  - `committed_estimated_cost`（本地已提交资源估算）
  - `reserved_cost`（并发预留中的估算金额）
  **系统绝不因 Cost Explorer 延迟、缺失或仅凭估算费用触发任何资源停止或自动销毁动作**；超预算策略最多仅拦截**新建实例**请求（返回 `409 QUOTA_EXCEEDED`，且 `details[].code = "QUOTA_EXCEEDED_BUDGET"`）。
- **多币种分列展示**：不同 ISO-4217 币种的费用与预算严格分列核算，严禁跨币种直接相加。
- **合并付款账号去重**：同一 `payer_account_id` 下的多个成员账号在汇总统计时按来源与账期去重，避免重复累加全组织账单与赠金。

---

## 3. `billing:GetCredits` 权限与空赠金优雅降级

在多租户、受限 IAM 角色或未启用 AWS Billing Console 细粒度授权的账号中，调用 `billing:GetCredits`（`us-east-1` 全局端点）常返回 `AccessDeniedException` 或空列表。CloudPilot 按以下原则处理（`crates/cp-providers/src/cost.rs` & `design/http/README.md`）：

1. **禁止以 `0` 填补未知值**：若 `billing:GetCredits` 返回 `AccessDenied` / `AccessDeniedException` / `UnauthenticatedException`，系统将其映射为 `ErrorCode::ProviderAccessDenied`，并将赠金面板状态显式标记为 **`无权限（unauthorized / not_permitted）`** 或 **`暂不可用（unavailable）`**，**绝不伪造 `$0.00` 余额误导管理员**。
2. **明确区分“无赠金”与“无权限”**：当接口调用成功但账号下确实无可用 Credits 时，显式记录为 **已核实空结果（available / 0 credits）** 並保留更新时间戳与适用产品/过期时间字段。
3. **不影响核心算力调度**：Billing/Cost Explorer/Budgets 权限缺失仅影响费用中心对应卡片的展示精度，**不会阻断**云账号发现、实例启停、流量采集或健康运行。

---

## 4. Service Quotas 未知态与套餐流量静态兜底披露（`AWS-02` / `NET-01`）

### 4.1 AWS Service Quotas 缺失或受限时的降级行为

- 在区域同步期间，CloudPilot 调用 `servicequotas:ListServiceQuotas`、`servicequotas:GetServiceQuota` 与 `servicequotas:GetAWSDefaultServiceQuota` 查询账号在各区域的 Lightsail 配额上限。
- 若账号缺少 `servicequotas:*` 权限或某区域临时不可达（`crates/cp-providers/src/aws/inventory.rs`）：
  - 对应区域配额快照将显式标记 **`is_unknown = true` 且 `limit_value = None`**（前端展示为“未知/未授权”），**绝不以 `0` 替代未知上限**。
  - 实际创建实例时，若未知区域配额导致 AWS 侧拒绝，系统如实透传 AWS 错误并立即释放本地预留配额槽位。

### 4.2 套餐月流量额度解析与静态兜底表

- CloudPilot 优先以 AWS 区域级 `lightsail:GetBundles` / `GetInstances` 返回的实时月流量额度为准（该数值已包含 AWS 区域折半修正，**绝不重复折半**）。
- 仅当离线或 AWS 目录暂不可用而命中未知套餐时，才回退到版本化静态套餐兜底表（`STATIC_BUNDLE_TABLE_VERSION = "cloudfuse-3f2c97d-2026.01"`，有效期明确可查），并对 6 个半额度区域（`ap-south-1`、`ap-southeast-2`、`ap-southeast-3`、`ap-southeast-5`、`ap-east-1`、`sa-east-1`）应用一次 `0.5x` 折半。若套餐在静态表中亦未知，系统标记缺失而**绝不触发自动停机或自动销毁**。

---

## 5. 第 16 节唯一延期范围：多云计算扩展边界

根据 `REQUIREMENTS.md` 第 16 节与 `CF-01` 合规策略（`compliance/policy.json`），当前正式发布版本**仅实现并交付 AWS Lightsail 计算控制平面**（含配套 STS、Service Quotas、Billing、Cost Explorer、Budgets、Route 53，以及 5 种独立 DNS 适配器与 5 种通知渠道）。

以下多云计算平台扩展明确列为**后续版本待办（当前未实现）**：
- [ ] AWS EC2
- [ ] 阿里云 ECS
- [ ] 腾讯云 Lighthouse
- [ ] Google Cloud
- [ ] Microsoft Azure
- [ ] Oracle Cloud
- [ ] DigitalOcean
- [ ] Vultr
- [ ] 其他具备官方 API 的云计算服务商

**合规定律约束**：
- 前端控制台不展示上述未实现平台的空入口、假按钮或静态演示数据。
- 构建产物与 `Cargo.lock` 严禁引入任何闲置计算 SDK（如 `aws-sdk-ec2`、`aliyun-*`、`google-cloud-*`、`azure_*`、`vultr`、`digitalocean`），由 `python3 compliance/audit_deps.py --require-docker` 在每次构建与发布时自动强制检查。
