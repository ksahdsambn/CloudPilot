# CloudPilot 范围排除项（第 16 节）与实现核对依据（第 17 节）

本文档对应 `REQUIREMENTS.md` 第 16 节与第 17 节，作为 `acceptance/ops/` 拆解产物之一，明确当前交付边界与官方参考核对依据。

## 1. 唯一延期范围：多云计算扩展待办（REQUIREMENTS.md 第 16 节）

### 1.1 架构与交付约束
- **保留简洁的云服务能力接口**：领域层与服务接口保留扩展点（如 `crates/cp-core` 中的云服务商抽象边界），但当前版本**仅构建、测试并发布 AWS Lightsail 计算实现**。
- **前端禁止展示空入口**：面板导航、创建向导、账号接入与设置页面不得为未实现的计算云商展示占位菜单、灰色敬请期待按钮或空页面。
- **构建禁止引入闲置计算 SDK**：`Cargo.toml`、`Cargo.lock` 与发布镜像不得引入未使用的第三方云计算 SDK（由 `CF-01` / `B12` / `E08` 在 CI 与镜像审计中核验）。
- **明确仍在本次交付范围内的配套能力（非延期项）**：
  - 五种 DNS 适配器（Cloudflare、AWS Route 53、阿里云 DNS、腾讯云 DNSPod、自定义 DNS Webhook）均在本次交付范围内（`DNS-01`）。
  - 五种通知渠道（Telegram、Bark、Email、Discord、自定义 Webhook）均在本次交付范围内（`MSG-01`）。
  - 两种 AWS 凭据授权（Access Key + Secret Access Key、IAM Role + STS AssumeRole）及必要 AWS 配套服务（STS、Cost Explorer、Billing `GetCredits`、AWS Budgets、Service Quotas、Route 53）均在本次交付范围内（`AWS-01`、`COST-01`、`DNS-01`）。

### 1.2 延期多云计算待办清单（不得计入本次验收通过条件，亦不得出现未声明的占位实现）
- [ ] AWS EC2
- [ ] 阿里云 ECS（注：阿里云 DNS 属于本次 `DNS-01` 交付，仅计算侧 ECS 延期）
- [ ] 腾讯云 Lighthouse（注：腾讯云 DNSPod 属于本次 `DNS-01` 交付，仅计算侧 Lighthouse 延期）
- [ ] Google Cloud
- [ ] Microsoft Azure
- [ ] Oracle Cloud
- [ ] DigitalOcean
- [ ] Vultr
- [ ] 其他具备官方 API 的云计算服务商

## 2. 实现核对依据（REQUIREMENTS.md 第 17 节）

下表完整收录 `REQUIREMENTS.md` 第 17 节列出的官方核对依据及其对应的模块验收核对点：

| 主题 | 参考来源 URL | 对应需求编号与核对要点 |
| --- | --- | --- |
| Lightsail 防火墙范围 | https://docs.aws.amazon.com/en_en/lightsail/latest/userguide/understanding-firewall-and-port-mappings-in-amazon-lightsail.html | `VM-04`、`UI-01`：核对 IPv4/IPv6 端口映射、协议与 CIDR 规则能力及回读一致性 |
| Lightsail IAM 资源与条件 | https://docs.aws.amazon.com/service-authorization/latest/reference/list_lightsail.html | `AWS-01`、`ID-02`：核对最小 IAM 策略、资源 ARN 格式及条件键约束 |
| Lightsail 删除实例 | https://docs.aws.amazon.com/lightsail/2016-11-28/api-reference/API_DeleteInstance.html | `VM-03`、`JOB-01`、`NET-03`：核对 `DeleteInstance` 非幂等删除、关联快照/静态 IP 处理及删除后消失核验 |
| Lightsail 网络指标定义与采样 | https://docs.aws.amazon.com/lightsail/2016-11-28/api-reference/API_GetInstanceMetricData.html | `NET-01`、`PERF-01`：核对 `NetworkIn`/`NetworkOut`、采样周期、UTC 窗口、延迟修订及采样配额 |
| Lightsail 实例访问详情 | https://docs.aws.amazon.com/cli/latest/reference/lightsail/get-instance-access-details.html | `VM-04`、`VM-01`：核对 SSH/RDP 访问详情获取、Windows 密码就绪判断与受控访问 |
| Lightsail Windows 自定义密钥 | https://docs.aws.amazon.com/en_en/lightsail/latest/userguide/use-non-default-key-with-windows-based-instance-in-lightsail.html | `VM-04`、`VM-01`：核对 Windows 实例使用非默认自定义密钥解密密码的要求 |
| CloudFuse 固定版本源码 | https://github.com/imengying/CloudFuse/tree/3f2c97d1385a3899900b094575c923213d20c66e | `CF-01`、`NET-01`、`JOB-02`、`DNS-01`：核对 `quota.rs`、`lightsail.rs`、`cron.rs`、`ddns.rs` 等移植算法基线 |
| CloudFuse MIT 许可 | https://github.com/imengying/CloudFuse/blob/3f2c97d1385a3899900b094575c923213d20c66e/LICENSE | `CF-01`、`QA-01`：核对 MIT 许可保留要求及与本项目 Apache-2.0 许可证共存合规 |
| AWS IAM 身份与凭据最佳实践 | https://docs.aws.amazon.com/IAM/latest/UserGuide/best-practices.html | `AWS-01`、`LOG-01`：核对 STS AssumeRole、External ID、凭据轮换与最小权限实践 |
| Lightsail API Operations | https://docs.aws.amazon.com/lightsail/2016-11-28/api-reference/API_Operations.html | `AWS-02`、`VM-01..04`、`JOB-03`：核对所有 Lightsail 操作签名、分页、错误码与异步状态 |
| Lightsail 创建实例 | https://docs.aws.amazon.com/lightsail/2016-11-28/api-reference/API_CreateInstances.html | `VM-01`、`ID-03`、`JOB-01`：核对 `CreateInstances` 批量限制、标签、用户脚本、双栈与非幂等恢复 |
| Lightsail 流量共享与计费 | https://docs.aws.amazon.com/lightsail/latest/userguide/amazon-lightsail-faq-data-transfer-allowance.html | `NET-01`、`NET-02`：核对同账号同区域同规格同协议共享池与配额折算规则 |
| Lightsail IP 生命周期 | https://docs.aws.amazon.com/en_en/lightsail/latest/userguide/understanding-public-ip-and-private-ip-addresses-in-amazon-lightsail.html | `JOB-03`、`VM-04`、`DNS-01`：核对动态公网 IP 启停释放机制、静态 IP 绑定及 IPv6 地址特性 |
| Lightsail 停机计费说明 | https://aws.amazon.com/lightsail/faq/ | `VM-03`、`NET-03`、`COST-01`：核对实例 `stopped` 状态仍持续计费（区别于销毁释放）提示 |
| AWS Cost Explorer 费用查询 | https://docs.aws.amazon.com/aws-cost-management/latest/APIReference/API_GetCostAndUsage.html | `COST-01`：核对 `GetCostAndUsage` UTC 时间粒度、成本口径、币种与查询计费提示 |
| AWS Billing 赠金查询 | https://docs.aws.amazon.com/cli/latest/reference/billing/get-credits.html | `COST-01`：核对 `billing:GetCredits` 返回结构、适用产品、有效期、共享状态与 `AccessDeniedException` 处理 |
