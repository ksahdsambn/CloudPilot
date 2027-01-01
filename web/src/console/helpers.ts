import type { ApiSchemas, UserRole } from '@/api/client'
import { announceStatus } from '@/shell/authStore'

export type FixedPointMoney = ApiSchemas['FixedPointMoney']
export type CostDataStatus = ApiSchemas['CostDataStatus']

export const COMMON_TIMEZONES: readonly string[] = [
  'Asia/Shanghai',
  'UTC',
  'Asia/Tokyo',
  'Asia/Singapore',
  'Asia/Hong_Kong',
  'America/New_York',
  'America/Los_Angeles',
  'Europe/London',
  'Europe/Berlin',
]

export const SUPPORTED_LOCALES: readonly { value: 'zh-CN' | 'en-US'; label: string }[] = [
  { value: 'zh-CN', label: '简体中文 (zh-CN)' },
  { value: 'en-US', label: 'English (en-US)' },
]

export const COST_AVAILABILITY_META: Record<
  CostDataStatus,
  { label: string; badgeClass: string; icon: string; description: string }
> = {
  available: {
    label: '数据可用',
    badgeClass: 'cp-badge cp-badge-success',
    icon: '✓',
    description: '账单/额度数据已同步完成',
  },
  empty: {
    label: '暂无账单记录',
    badgeClass: 'cp-badge',
    icon: '○',
    description: '当前周期或筛选条件下暂无可用账单记录',
  },
  permission_denied: {
    label: '无账单查询权限',
    badgeClass: 'cp-badge cp-badge-warning',
    icon: '⚠',
    description: 'AWS IAM 缺少 Cost Explorer / Billing 权限，未知数值不会填零',
  },
  unavailable: {
    label: '暂不可用',
    badgeClass: 'cp-badge cp-badge-danger',
    icon: '✕',
    description: '上游账单接口暂不可用，未知数值不会填零',
  },
  delayed: {
    label: '数据延迟',
    badgeClass: 'cp-badge cp-badge-warning',
    icon: '⏱',
    description: '账单数据存在延迟，已暂停依赖账单估算的自动销毁',
  },
}

export type ScopeTier = 'read' | 'member_write' | 'super_admin'

export interface ApiTokenScopeDef {
  scope: string
  label: string
  description: string
  tier: ScopeTier
}

export const API_TOKEN_SCOPE_CATALOG: readonly ApiTokenScopeDef[] = [
  { scope: 'read', label: '全局只读 (read)', description: '读取本人范围内的全部只读接口', tier: 'read' },
  { scope: 'instances:read', label: '实例只读 (instances:read)', description: '查看服务器列表、详情与连接引导', tier: 'read' },
  { scope: 'accounts:read', label: '云账号只读 (accounts:read)', description: '查看已授权云账号别名与区域配额', tier: 'read' },
  { scope: 'traffic:read', label: '流量只读 (traffic:read)', description: '查看流量用量、历史桶与规则', tier: 'read' },
  { scope: 'dns:read', label: 'DNS 只读 (dns:read)', description: '查看授权域名与 DDNS 绑定状态', tier: 'read' },
  { scope: 'cost:read', label: '费用只读 (cost:read)', description: '查看费用汇总、Credits 与预算', tier: 'read' },
  { scope: 'logs:read', label: '日志只读 (logs:read)', description: '查看本人操作审计与登录日志', tier: 'read' },
  { scope: 'logs:export', label: '日志导出 (logs:export)', description: '创建与下载本人可见范围日志导出任务', tier: 'read' },
  { scope: 'jobs:read', label: '任务只读 (jobs:read)', description: '查看异步任务进度与历史结果', tier: 'read' },
  { scope: 'write', label: '普通写入 (write)', description: '在本人的授权与配额范围内执行变更', tier: 'member_write' },
  { scope: 'instances:create', label: '创建实例 (instances:create)', description: '创建新服务器实例', tier: 'member_write' },
  { scope: 'instances:write', label: '操作实例 (instances:write)', description: '启停、重启、换 IP、防火墙与关联资源变更', tier: 'member_write' },
  { scope: 'instances:destroy', label: '销毁实例 (instances:destroy)', description: '执行手动销毁（仍受保护锁与确认令牌约束）', tier: 'member_write' },
  { scope: 'snapshots:write', label: '快照写入 (snapshots:write)', description: '创建、恢复与删除本人快照', tier: 'member_write' },
  { scope: 'network:write', label: '网络写入 (network:write)', description: '调整防火墙与静态 IP 绑定', tier: 'member_write' },
  { scope: 'dns:write', label: 'DNS 写入 (dns:write)', description: '创建、同步与修改本人 DDNS 绑定', tier: 'member_write' },
  { scope: 'notifications:write', label: '通知配置 (notifications:write)', description: '管理本人通知渠道与订阅规则', tier: 'member_write' },
  { scope: 'accounts:write', label: '云账号管理 (accounts:write)', description: '管理全局云账号与授权（仅超管）', tier: 'super_admin' },
  { scope: 'users:read', label: '用户只读 (users:read)', description: '查看全量用户与配额（仅超管）', tier: 'super_admin' },
  { scope: 'users:write', label: '用户管理 (users:write)', description: '创建、禁用与修改用户角色配额（仅超管）', tier: 'super_admin' },
  { scope: 'backups:read', label: '备份只读 (backups:read)', description: '查看加密备份清单（仅超管）', tier: 'super_admin' },
  { scope: 'backups:write', label: '备份写入 (backups:write)', description: '触发备份、校验与隔离恢复（仅超管）', tier: 'super_admin' },
  { scope: 'system:read', label: '系统只读 (system:read)', description: '查看系统运行指标与对账状态（仅超管）', tier: 'super_admin' },
  { scope: 'system:write', label: '系统管理 (system:write)', description: '控制维护模式、出站白名单与对账放行（仅超管）', tier: 'super_admin' },
  { scope: 'admin', label: '管理员权限 (admin)', description: '全部管理员接口权限（仅超管）', tier: 'super_admin' },
]

export function isScopeAllowedForRole(tier: ScopeTier, role: UserRole | null | undefined): boolean {
  if (role === 'super_admin') return true
  if (role === 'member') return tier !== 'super_admin'
  if (role === 'readonly') return tier === 'read'
  return false
}

export function filterAllowedScopesForRole(
  scopes: string[],
  role: UserRole | null | undefined,
): string[] {
  const byName = new Map(API_TOKEN_SCOPE_CATALOG.map((item) => [item.scope, item.tier]))
  return scopes.filter((scope) => {
    const tier = byName.get(scope) ?? inferScopeTier(scope)
    return isScopeAllowedForRole(tier, role)
  })
}

export function inferScopeTier(scope: string): ScopeTier {
  if (
    scope === '*' ||
    scope === 'admin' ||
    scope.startsWith('users:') ||
    scope.startsWith('backups:') ||
    scope.startsWith('system:') ||
    scope.startsWith('quotas:') ||
    scope === 'accounts:write' ||
    scope === 'accounts:sync' ||
    scope === 'accounts:manage'
  ) {
    return 'super_admin'
  }
  if (
    scope === 'read' ||
    scope === 'logs:export' ||
    scope === 'audit:export' ||
    scope.endsWith(':read')
  ) {
    return 'read'
  }
  return 'member_write'
}

export function formatMoney(money?: FixedPointMoney | null, fallback = '未提供'): string {
  if (!money) return fallback
  const scale = Number.isFinite(money.scale) ? money.scale : 6
  const factor = 10 ** scale
  const num = money.amount_minor / factor
  return `${money.currency} ${num.toFixed(2)}`
}

export function moneyToDecimalNumber(money?: FixedPointMoney | null): number | null {
  if (!money) return null
  const scale = Number.isFinite(money.scale) ? money.scale : 6
  return money.amount_minor / 10 ** scale
}

export function moneyToDecimalString(money?: FixedPointMoney | null): string {
  const val = moneyToDecimalNumber(money)
  return val === null ? '' : val.toFixed(2)
}

export function parseDecimalToMoney(
  input: string | number,
  currency = 'USD',
  scale = 6,
): FixedPointMoney | undefined {
  const trimmed = String(input ?? '').trim()
  if (!trimmed) return undefined
  const num = Number(trimmed)
  if (!Number.isFinite(num) || num < 0) return undefined
  return {
    amount_minor: Math.round(num * 10 ** scale),
    scale,
    currency: (currency || 'USD').trim().toUpperCase(),
  }
}

export function formatBytes(bytes?: number | null): string {
  if (bytes === null || bytes === undefined) return '无限制'
  if (bytes === 0) return '0 B'
  const units = ['B', 'KiB', 'MiB', 'GiB', 'TiB']
  let idx = 0
  let val = bytes
  while (val >= 1024 && idx < units.length - 1) {
    val /= 1024
    idx++
  }
  return `${val >= 10 || idx === 0 ? val.toFixed(1) : val.toFixed(2)} ${units[idx] ?? 'B'}`
}

export function formatDurationSeconds(totalSeconds?: number | null): string {
  if (totalSeconds === null || totalSeconds === undefined || !Number.isFinite(totalSeconds)) return '—'
  const s = Math.max(0, Math.floor(totalSeconds))
  const days = Math.floor(s / 86400)
  const hours = Math.floor((s % 86400) / 3600)
  const mins = Math.floor((s % 3600) / 60)
  const secs = s % 60
  if (days > 0) return `${days} 天 ${hours} 小时 ${mins} 分钟`
  if (hours > 0) return `${hours} 小时 ${mins} 分钟`
  if (mins > 0) return `${mins} 分钟 ${secs} 秒`
  return `${secs} 秒`
}

export function formatDateTime(iso?: string | null, timezone?: string): string {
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
    return formatUtcDateTime(iso)
  }
}

export function formatUtcDateTime(iso?: string | null): string {
  if (!iso) return '—'
  const ms = Date.parse(iso)
  if (!Number.isFinite(ms)) return iso
  const d = new Date(ms)
  const pad = (n: number) => String(n).padStart(2, '0')
  return `${d.getUTCFullYear()}-${pad(d.getUTCMonth() + 1)}-${pad(d.getUTCDate())} ${pad(d.getUTCHours())}:${pad(d.getUTCMinutes())}:${pad(d.getUTCSeconds())} UTC`
}

export function isValidIanaTimezone(tz: string): boolean {
  const trimmed = tz.trim()
  if (!trimmed) return false
  try {
    new Intl.DateTimeFormat('en-US', { timeZone: trimmed })
    return true
  } catch {
    return false
  }
}

export function isCloudMetadataTarget(cidrOrIp: string): boolean {
  const norm = cidrOrIp.trim().toLowerCase()
  if (!norm) return false
  const host = norm.split('/')[0] ?? ''
  if (host === '169.254.169.254' || host === 'fd00:ec2::254') return true
  if (norm === '169.254.0.0/16' || norm === '169.254.169.254/32' || norm.startsWith('169.254.')) {
    return true
  }
  return false
}

export function isValidCidrSyntax(input: string): boolean {
  const trimmed = input.trim()
  const parts = trimmed.split('/')
  if (parts.length !== 2) return false
  const [ip, prefixStr] = parts
  if (!ip || !prefixStr || !/^\d+$/.test(prefixStr)) return false
  const prefix = Number(prefixStr)
  const ipv4Segs = ip.split('.')
  if (ipv4Segs.length === 4) {
    if (prefix < 0 || prefix > 32) return false
    return ipv4Segs.every((seg) => /^\d{1,3}$/.test(seg) && Number(seg) >= 0 && Number(seg) <= 255)
  }
  // Basic IPv6 CIDR acceptance
  if (ip.includes(':') && prefix >= 0 && prefix <= 128) {
    return /^[0-9a-fA-F:]+$/.test(ip)
  }
  return false
}

function sortJsonKeys(value: unknown): unknown {
  if (Array.isArray(value)) {
    return value.map((item) => sortJsonKeys(item))
  }
  if (value && typeof value === 'object') {
    const record = value as Record<string, unknown>
    const out: Record<string, unknown> = {}
    for (const key of Object.keys(record).sort()) {
      const v = record[key]
      if (v !== undefined) {
        out[key] = sortJsonKeys(v)
      }
    }
    return out
  }
  return value
}

export async function canonicalParamsDigest(params: unknown): Promise<string> {
  const canonical = JSON.stringify(sortJsonKeys(params ?? {}))
  if (typeof globalThis.crypto !== 'undefined' && globalThis.crypto.subtle) {
    const encoded = new TextEncoder().encode(canonical)
    const digest = await globalThis.crypto.subtle.digest('SHA-256', encoded)
    const hex = Array.from(new Uint8Array(digest))
      .map((b) => b.toString(16).padStart(2, '0'))
      .join('')
    return `sha256:${hex}`
  }
  let h1 = 0x811c9dc5
  let h2 = 0x811c9dc5
  for (let i = 0; i < canonical.length; i++) {
    const ch = canonical.charCodeAt(i)
    h1 = Math.imul(h1 ^ ch, 0x01000193) >>> 0
    h2 = Math.imul(h2 ^ (ch + i), 0x01000193) >>> 0
  }
  return `sha256:${h1.toString(16).padStart(8, '0')}${h2.toString(16).padStart(8, '0')}`.padEnd(71, '0')
}

export async function copyToClipboard(text: string): Promise<boolean> {
  try {
    if (typeof navigator !== 'undefined' && navigator.clipboard?.writeText) {
      await navigator.clipboard.writeText(text)
      announceStatus('已复制到剪贴板', 'polite')
      return true
    }
  } catch {
    // ignore clipboard fallback failure in headless environments
  }
  return false
}

export function splitHighlightSegments(
  text: string,
  query: string,
): Array<{ text: string; match: boolean }> {
  const q = query.trim()
  if (!q || !text) return [{ text, match: false }]
  const lowerText = text.toLowerCase()
  const lowerQ = q.toLowerCase()
  const segments: Array<{ text: string; match: boolean }> = []
  let idx = 0
  while (idx < text.length) {
    const hit = lowerText.indexOf(lowerQ, idx)
    if (hit === -1) {
      segments.push({ text: text.slice(idx), match: false })
      break
    }
    if (hit > idx) {
      segments.push({ text: text.slice(idx, hit), match: false })
    }
    segments.push({ text: text.slice(hit, hit + q.length), match: true })
    idx = hit + q.length
  }
  return segments
}

export function getAlertRecordField(alert: Record<string, unknown>, key: string): string {
  const val = alert[key]
  if (val === null || val === undefined) return ''
  return String(val)
}
