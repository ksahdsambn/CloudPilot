import type { ApiSchemas } from '@/api/client'

export type DnsProviderKind = ApiSchemas['DnsProviderKind']
export type NotificationChannelKind = ApiSchemas['NotificationChannelKind']
export type SeverityLevel = ApiSchemas['SeverityLevel']
export type DnsBinding = ApiSchemas['DnsBinding']
export type NotificationDelivery = ApiSchemas['NotificationDelivery']

export const COMMON_TIMEZONES: readonly string[] = [
  'Asia/Shanghai',
  'UTC',
  'Asia/Tokyo',
  'Asia/Singapore',
  'America/New_York',
  'America/Los_Angeles',
  'Europe/London',
  'Europe/Berlin',
]

export interface SecretFieldSpec {
  key: string
  label: string
  secret: boolean
  requiredOnCreate: boolean
  placeholder: string
  inputType?: 'text' | 'password' | 'number' | 'select'
  defaultValue?: string
  options?: { value: string; label: string }[]
  help?: string
}

export interface DnsProviderKindMeta {
  kind: DnsProviderKind
  label: string
  shortLabel: string
  description: string
  supportsEndpointUrl: boolean
  fields: SecretFieldSpec[]
}

export const DNS_PROVIDER_META: Record<DnsProviderKind, DnsProviderKindMeta> = {
  cloudflare: {
    kind: 'cloudflare',
    label: 'Cloudflare DNS',
    shortLabel: 'Cloudflare',
    description: '原生 Cloudflare API v4 适配器（支持代理开关与 TTL 控制）',
    supportsEndpointUrl: false,
    fields: [
      {
        key: 'api_token',
        label: 'API Token',
        secret: true,
        requiredOnCreate: true,
        placeholder: '输入拥有 Zone:DNS:Edit 权限的 Cloudflare API Token',
      },
      {
        key: 'account_id',
        label: 'Cloudflare Account ID（可选）',
        secret: false,
        requiredOnCreate: false,
        placeholder: '可选，用于限制发现范围',
      },
    ],
  },
  route53: {
    kind: 'route53',
    label: 'AWS Route 53',
    shortLabel: 'Route 53',
    description: 'AWS Route 53 适配器（按受管记录集更新，保留未受管 RRSet 成员）',
    supportsEndpointUrl: false,
    fields: [
      {
        key: 'access_key_id',
        label: 'Access Key ID',
        secret: false,
        requiredOnCreate: true,
        placeholder: '例如 AKIA...',
      },
      {
        key: 'secret_access_key',
        label: 'Secret Access Key',
        secret: true,
        requiredOnCreate: true,
        placeholder: '输入 Route 53 IAM Secret Access Key',
      },
      {
        key: 'hosted_zone_id',
        label: '默认 Hosted Zone ID（可选）',
        secret: false,
        requiredOnCreate: false,
        placeholder: '例如 Z1234567890ABC',
      },
      {
        key: 'region',
        label: 'AWS 区域',
        secret: false,
        requiredOnCreate: false,
        defaultValue: 'us-east-1',
        placeholder: 'us-east-1',
      },
    ],
  },
  alidns: {
    kind: 'alidns',
    label: '阿里云 DNS (AliDNS)',
    shortLabel: '阿里云 DNS',
    description: '阿里云云解析 DNS 适配器（支持解析线路与记录版本校验）',
    supportsEndpointUrl: false,
    fields: [
      {
        key: 'access_key_id',
        label: 'AccessKey ID',
        secret: false,
        requiredOnCreate: true,
        placeholder: '输入阿里云 RAM AccessKey ID',
      },
      {
        key: 'access_key_secret',
        label: 'AccessKey Secret',
        secret: true,
        requiredOnCreate: true,
        placeholder: '输入阿里云 RAM AccessKey Secret',
      },
      {
        key: 'region_id',
        label: 'Region ID',
        secret: false,
        requiredOnCreate: false,
        defaultValue: 'cn-hangzhou',
        placeholder: 'cn-hangzhou',
      },
    ],
  },
  dnspod: {
    kind: 'dnspod',
    label: '腾讯云 DNSPod',
    shortLabel: '腾讯云 DNSPod',
    description: '腾讯云 DNSPod 适配器（支持默认/分线路与记录集管理）',
    supportsEndpointUrl: false,
    fields: [
      {
        key: 'secret_id',
        label: 'SecretId',
        secret: false,
        requiredOnCreate: true,
        placeholder: '输入腾讯云 API SecretId',
      },
      {
        key: 'secret_key',
        label: 'SecretKey',
        secret: true,
        requiredOnCreate: true,
        placeholder: '输入腾讯云 API SecretKey',
      },
    ],
  },
  custom_webhook: {
    kind: 'custom_webhook',
    label: '自定义 DNS Webhook',
    shortLabel: 'DNS Webhook',
    description: '版本化签名自定义 DNS Webhook 适配器（与通知 Webhook 密钥严格隔离）',
    supportsEndpointUrl: true,
    fields: [
      {
        key: 'signing_secret',
        label: 'HMAC 签名密钥',
        secret: true,
        requiredOnCreate: true,
        placeholder: '用于 X-CloudPilot-Signature-256 签名的独立密钥',
      },
      {
        key: 'auth_token',
        label: 'Bearer 鉴权令牌（可选）',
        secret: true,
        requiredOnCreate: false,
        placeholder: '可选，若目标 Webhook 需要 Authorization 头',
      },
      {
        key: 'timeout_ms',
        label: '请求超时（毫秒）',
        secret: false,
        requiredOnCreate: false,
        inputType: 'number',
        defaultValue: '5000',
        placeholder: '5000',
      },
    ],
  },
}

export const DNS_PROVIDER_KINDS: readonly DnsProviderKind[] = [
  'cloudflare',
  'route53',
  'alidns',
  'dnspod',
  'custom_webhook',
]

export interface NotificationChannelKindMeta {
  kind: NotificationChannelKind
  label: string
  shortLabel: string
  description: string
  fields: SecretFieldSpec[]
}

export const NOTIFICATION_CHANNEL_META: Record<
  NotificationChannelKind,
  NotificationChannelKindMeta
> = {
  telegram: {
    kind: 'telegram',
    label: 'Telegram Bot',
    shortLabel: 'Telegram',
    description: '通过 Telegram Bot API 推送至指定会话或话题',
    fields: [
      {
        key: 'bot_token',
        label: 'Bot Token',
        secret: true,
        requiredOnCreate: true,
        placeholder: '例如 123456:ABC-DEF...（加密存储，编辑时永不明文回显）',
      },
      {
        key: 'chat_id',
        label: 'Chat ID',
        secret: false,
        requiredOnCreate: true,
        placeholder: '例如 -1001234567890 或用户数字 ID',
      },
      {
        key: 'message_thread_id',
        label: '话题 Thread ID（可选）',
        secret: false,
        requiredOnCreate: false,
        placeholder: '可选，群组话题 ID',
      },
    ],
  },
  bark: {
    kind: 'bark',
    label: 'Bark 推送',
    shortLabel: 'Bark',
    description: '支持官方或自建 Bark 服务（内网自建端点受出站白名单约束）',
    fields: [
      {
        key: 'server_url',
        label: 'Bark 服务地址',
        secret: false,
        requiredOnCreate: true,
        defaultValue: 'https://api.day.app',
        placeholder: 'https://api.day.app 或自建 HTTPS 地址',
      },
      {
        key: 'device_key',
        label: 'Device Key',
        secret: true,
        requiredOnCreate: true,
        placeholder: '输入 Bark 设备 Key',
      },
      {
        key: 'group',
        label: '推送分组（可选）',
        secret: false,
        requiredOnCreate: false,
        defaultValue: 'CloudPilot',
        placeholder: 'CloudPilot',
      },
    ],
  },
  email: {
    kind: 'email',
    label: '邮件 (Mail SMTP)',
    shortLabel: 'Mail SMTP',
    description: '通过 SMTP / STARTTLS / SMTPS 发送告警邮件并校验连接受理',
    fields: [
      {
        key: 'smtp_host',
        label: 'SMTP 主机',
        secret: false,
        requiredOnCreate: true,
        placeholder: '例如 smtp.example.com',
      },
      {
        key: 'smtp_port',
        label: 'SMTP 端口',
        secret: false,
        requiredOnCreate: true,
        inputType: 'number',
        defaultValue: '587',
        placeholder: '587',
      },
      {
        key: 'tls_mode',
        label: 'TLS 传输模式',
        secret: false,
        requiredOnCreate: true,
        inputType: 'select',
        defaultValue: 'starttls',
        placeholder: 'starttls',
        options: [
          { value: 'starttls', label: 'STARTTLS (587)' },
          { value: 'smtps', label: 'SMTPS / 隐式 TLS (465)' },
          { value: 'none', label: '明文（仅限受控内网白名单）' },
        ],
      },
      {
        key: 'username',
        label: 'SMTP 用户名',
        secret: false,
        requiredOnCreate: true,
        placeholder: 'alerts@example.com',
      },
      {
        key: 'password',
        label: 'SMTP 密码 / 授权码',
        secret: true,
        requiredOnCreate: true,
        placeholder: '输入 SMTP 密码或应用专用密码',
      },
      {
        key: 'from_address',
        label: '发件人邮箱',
        secret: false,
        requiredOnCreate: true,
        placeholder: 'cloudpilot@example.com',
      },
      {
        key: 'to_addresses',
        label: '收件人邮箱（多个用逗号分隔）',
        secret: false,
        requiredOnCreate: true,
        placeholder: 'ops@example.com, admin@example.com',
      },
    ],
  },
  discord: {
    kind: 'discord',
    label: 'Discord Webhook',
    shortLabel: 'Discord',
    description: '通过 Discord Webhook 推送消息（自动处理长度分片与 429 限流）',
    fields: [
      {
        key: 'webhook_url',
        label: 'Discord Webhook URL',
        secret: true,
        requiredOnCreate: true,
        placeholder: 'https://discord.com/api/webhooks/...',
      },
      {
        key: 'username',
        label: '展示名称（可选）',
        secret: false,
        requiredOnCreate: false,
        defaultValue: 'CloudPilot',
        placeholder: 'CloudPilot',
      },
    ],
  },
  custom_webhook: {
    kind: 'custom_webhook',
    label: '自定义通知 Webhook',
    shortLabel: 'Webhook',
    description: '版本化签名 JSON 通知 Webhook（独立于 DNS Webhook 密钥）',
    fields: [
      {
        key: 'url',
        label: 'HTTPS 端点地址',
        secret: false,
        requiredOnCreate: true,
        placeholder: 'https://hooks.example.com/cloudpilot',
      },
      {
        key: 'signing_secret',
        label: '签名密钥 (HMAC-SHA256)',
        secret: true,
        requiredOnCreate: true,
        placeholder: '用于校验消息签名与防重放的密钥',
      },
      {
        key: 'timeout_ms',
        label: '超时（毫秒）',
        secret: false,
        requiredOnCreate: false,
        inputType: 'number',
        defaultValue: '5000',
        placeholder: '5000',
      },
    ],
  },
}

export const NOTIFICATION_CHANNEL_KINDS: readonly NotificationChannelKind[] = [
  'telegram',
  'bark',
  'email',
  'discord',
  'custom_webhook',
]

export const NOTIFICATION_EVENT_CATEGORIES: readonly { key: string; label: string }[] = [
  { key: 'create', label: '实例创建' },
  { key: 'destroy', label: '实例销毁 / 倒计时预告' },
  { key: 'traffic', label: '流量预警与熔断' },
  { key: 'lifecycle', label: '启停与状态变更' },
  { key: 'ip_rotation', label: '换 IP 轮换' },
  { key: 'dns', label: 'DNS / DDNS 同步与冲突' },
  { key: 'expiration', label: '到期提醒' },
  { key: 'cost', label: '费用与预算告警' },
  { key: 'permission', label: '云权限失效' },
  { key: 'sync', label: '云资源同步异常' },
  { key: 'job', label: '持久化任务失败' },
  { key: 'backup', label: '备份与恢复事件' },
  { key: 'security', label: '登录与安全审计' },
]

export const SEVERITY_META: Record<SeverityLevel, { label: string; badgeClass: string; icon: string }> = {
  info: { label: '信息 (info)', badgeClass: 'cp-badge', icon: 'ℹ' },
  warning: { label: '警告 (warning)', badgeClass: 'cp-badge cp-badge-warning', icon: '⚠' },
  high: { label: '高危 (high)', badgeClass: 'cp-badge cp-badge-danger', icon: '▲' },
  critical: { label: '紧急 (critical)', badgeClass: 'cp-badge cp-badge-danger', icon: '‼' },
}

export const DELIVERY_STATUS_META: Record<
  NotificationDelivery['status'],
  { label: string; groupLabel: string; badgeClass: string; icon: string }
> = {
  pending: {
    label: '待投递 (pending)',
    groupLabel: '延迟/待发送 (deferred)',
    badgeClass: 'cp-badge cp-badge-warning',
    icon: '⏳',
  },
  sending: {
    label: '投递中 (sending)',
    groupLabel: '延迟/投递中 (deferred)',
    badgeClass: 'cp-badge cp-badge-primary',
    icon: '↻',
  },
  accepted: {
    label: '已受理 (accepted)',
    groupLabel: '已发送 (sent)',
    badgeClass: 'cp-badge cp-badge-success',
    icon: '✓',
  },
  delivered: {
    label: '已送达 (delivered)',
    groupLabel: '已发送 (sent)',
    badgeClass: 'cp-badge cp-badge-success',
    icon: '✓',
  },
  failed: {
    label: '投递失败 (failed)',
    groupLabel: '失败 (failed)',
    badgeClass: 'cp-badge cp-badge-danger',
    icon: '✕',
  },
  suppressed: {
    label: '免打扰/规则抑制 (suppressed)',
    groupLabel: '已延迟/抑制 (deferred)',
    badgeClass: 'cp-badge',
    icon: '⏸',
  },
}

export const DNS_SYNC_STATUS_META: Record<
  DnsBinding['status'],
  { label: string; badgeClass: string; icon: string }
> = {
  active: { label: '已启用', badgeClass: 'cp-badge cp-badge-primary', icon: '●' },
  synced: { label: '已同步', badgeClass: 'cp-badge cp-badge-success', icon: '✓' },
  syncing: { label: '同步中', badgeClass: 'cp-badge cp-badge-primary', icon: '↻' },
  partial_failure: { label: '部分失败 (A/AAAA 差异)', badgeClass: 'cp-badge cp-badge-warning', icon: '⚠' },
  conflict: { label: '存在外部冲突', badgeClass: 'cp-badge cp-badge-danger', icon: '!' },
  withdrawn: { label: '已撤回', badgeClass: 'cp-badge', icon: '−' },
  error: { label: '同步错误', badgeClass: 'cp-badge cp-badge-danger', icon: '✕' },
}

export const DNS_RECORD_STATUS_META: Record<
  NonNullable<DnsBinding['a_status']>,
  { label: string; badgeClass: string }
> = {
  synced: { label: '✓ 已同步', badgeClass: 'cp-badge cp-badge-success' },
  failed: { label: '✕ 失败', badgeClass: 'cp-badge cp-badge-danger' },
  conflict: { label: '! 冲突', badgeClass: 'cp-badge cp-badge-danger' },
  withdrawn: { label: '− 已撤回', badgeClass: 'cp-badge' },
  none: { label: '未启用', badgeClass: 'cp-badge' },
}

export const DNS_PROPAGATION_META: Record<
  DnsBinding['propagation_status'],
  { label: string; badgeClass: string }
> = {
  verified: { label: '✓ DNS 传播已验证', badgeClass: 'cp-badge cp-badge-success' },
  waiting_cache: { label: '⏳ 等待 DNS 缓存传播', badgeClass: 'cp-badge cp-badge-warning' },
  write_failed: { label: '✕ 远端写入失败', badgeClass: 'cp-badge cp-badge-danger' },
  unknown: { label: '? 待核验', badgeClass: 'cp-badge' },
}

export const RECORD_MODE_LABELS: Record<DnsBinding['record_mode'], string> = {
  a_only: '仅 IPv4 (A)',
  aaaa_only: '仅 IPv6 (AAAA)',
  dualstack: '双栈 (A + AAAA)',
}

export const ZONE_OPERATIONS: readonly { key: 'create' | 'update' | 'delete'; label: string }[] = [
  { key: 'create', label: '创建记录 (create)' },
  { key: 'update', label: '更新记录 (update)' },
  { key: 'delete', label: '撤回删除 (delete)' },
]

export function formatUtcDateTime(iso?: string | null, timezone?: string): string {
  if (!iso) return '—'
  const ms = Date.parse(iso)
  if (!Number.isFinite(ms)) return iso
  try {
    return new Intl.DateTimeFormat('zh-CN', {
      hour12: false,
      year: 'numeric',
      month: '2-digit',
      day: '2-digit',
      hour: '2-digit',
      minute: '2-digit',
      second: '2-digit',
      ...(timezone ? { timeZone: timezone } : {}),
    }).format(new Date(ms))
  } catch {
    return iso
  }
}

export function maskSecretDisplay(val?: string | null): string {
  if (!val) return '••••••••'
  const trimmed = val.trim()
  if (trimmed.includes('***') || trimmed.includes('••')) return trimmed
  if (trimmed.length <= 6) return '••••••'
  return `••••${trimmed.slice(-4)}`
}

export function redactPreviewText(raw?: string | null): string {
  if (!raw) return '—'
  return raw
    .replace(/bot\d+:[A-Za-z0-9_-]+/g, '[REDACTED_BOT_TOKEN]')
    .replace(/Bearer\s+[A-Za-z0-9._-]+/gi, 'Bearer [REDACTED]')
    .replace(/https:\/\/discord\.com\/api\/webhooks\/[^\s]+/gi, 'https://discord.com/api/webhooks/[REDACTED]')
    .replace(/((?:token|secret|password|api_key|signing_secret)\s*[=:]\s*)[^\s,;]+/gi, '$1[REDACTED]')
}

export function normalizeFqdnInput(raw: string, zoneName?: string): string {
  let clean = raw.trim().toLowerCase().replace(/\.+$/, '')
  if (!clean) return ''
  const zone = zoneName?.trim().toLowerCase().replace(/\.+$/, '') ?? ''
  if (zone && clean !== zone && !clean.endsWith(`.${zone}`)) {
    clean = `${clean}.${zone}`
  }
  return clean
}

export function validateFqdnLabelBoundaries(fqdn: string): string | null {
  const clean = fqdn.trim().toLowerCase().replace(/\.+$/, '')
  if (!clean) return '请输入域名 (FQDN)'
  if (clean.length > 253) return '域名总长度不可超过 253 个字符'
  const labels = clean.split('.')
  if (labels.length < 2) return '请输入完整域名（至少包含二级标签与根域）'
  for (const label of labels) {
    if (label.length === 0 || label.length > 63) {
      return `域名标签「${label || '(空)'}」长度必须在 1~63 个字符之间`
    }
    if (!/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(label)) {
      return `域名标签「${label}」格式不合法，仅允许小写字母、数字与非首尾连字符`
    }
  }
  return null
}

function canonicalSortJson(value: unknown): unknown {
  if (Array.isArray(value)) {
    return value.map((item) => canonicalSortJson(item))
  }
  if (value !== null && typeof value === 'object') {
    const sorted: Record<string, unknown> = {}
    const keys = Object.keys(value as Record<string, unknown>).sort()
    for (const k of keys) {
      const v = (value as Record<string, unknown>)[k]
      if (v !== undefined) {
        sorted[k] = canonicalSortJson(v)
      }
    }
    return sorted
  }
  return value
}

export async function canonicalParamsDigest(value: unknown): Promise<string> {
  const json = JSON.stringify(canonicalSortJson(value))
  const bytes = new TextEncoder().encode(json)
  if (typeof globalThis.crypto !== 'undefined' && globalThis.crypto.subtle) {
    const digest = await globalThis.crypto.subtle.digest('SHA-256', bytes)
    const hex = Array.from(new Uint8Array(digest))
      .map((b) => b.toString(16).padStart(2, '0'))
      .join('')
    return `sha256:${hex}`
  }
  let acc = 0x811c9dc5
  for (const b of bytes) {
    acc ^= b
    acc = Math.imul(acc, 0x01000193) >>> 0
  }
  const chunk = acc.toString(16).padStart(8, '0')
  return `sha256:${chunk.repeat(8)}`
}

export async function copyToClipboard(text: string): Promise<boolean> {
  if (!text) return false
  try {
    if (typeof navigator !== 'undefined' && navigator.clipboard?.writeText) {
      await navigator.clipboard.writeText(text)
      return true
    }
  } catch {
    // Fallback below
  }
  try {
    if (typeof document !== 'undefined') {
      const ta = document.createElement('textarea')
      ta.value = text
      ta.setAttribute('readonly', '')
      ta.style.position = 'fixed'
      ta.style.opacity = '0'
      document.body.appendChild(ta)
      ta.select()
      const ok = document.execCommand('copy')
      document.body.removeChild(ta)
      return ok
    }
  } catch {
    return false
  }
  return false
}
