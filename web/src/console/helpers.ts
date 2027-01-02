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

function formatFixedPointAbs(abs: number, scale: number): string {
  const safeScale = Math.max(0, Math.min(12, Math.trunc(Number.isFinite(scale) ? scale : 6)))
  if (abs === 0 || abs >= 0.01) {
    return abs.toFixed(2)
  }
  const precision = Math.max(2, safeScale)
  const raw = abs.toFixed(precision)
  const trimmed = raw.replace(/0+$/, '').replace(/\.$/, '')
  return trimmed === '0' ? raw : trimmed
}

export function formatMoney(money?: FixedPointMoney | null, fallback = '未提供'): string {
  if (!money) return fallback
  const scale = Number.isFinite(money.scale) ? money.scale : 6
  const factor = 10 ** scale
  const num = money.amount_minor / factor
  if (!Number.isFinite(num)) return fallback
  const sign = num < 0 ? '-' : ''
  return `${money.currency} ${sign}${formatFixedPointAbs(Math.abs(num), scale)}`
}

export function moneyToDecimalNumber(money?: FixedPointMoney | null): number | null {
  if (!money) return null
  const scale = Number.isFinite(money.scale) ? money.scale : 6
  return money.amount_minor / 10 ** scale
}

export function moneyToDecimalString(money?: FixedPointMoney | null): string {
  if (!money) return ''
  const val = moneyToDecimalNumber(money)
  if (val === null || !Number.isFinite(val)) return ''
  const scale = Number.isFinite(money.scale) ? money.scale : 6
  const sign = val < 0 ? '-' : ''
  return `${sign}${formatFixedPointAbs(Math.abs(val), scale)}`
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

export interface NarrowedTrafficTrendPoint {
  label: string
  timestamp?: string
  bytesIn: number | null
  bytesOut: number | null
  totalBytes: number | null
  completeness: string
  qualityLabel?: string
  isLegacyTotalOnly: boolean
}

export interface NarrowedOverviewAlert {
  id: string
  countdownId: string | null
  breakerLockId: string | null
  instanceId: string | null
  kind: string
  severity: string
  status: string
  title: string
  message: string
  route: string
  scheduledDestroyAt: string | null
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value)
}

function toFiniteNullableNumber(value: unknown): number | null {
  if (typeof value === 'number' && Number.isFinite(value)) {
    return value
  }
  return null
}

function toNonEmptyString(value: unknown): string | null {
  if (typeof value === 'string') {
    const trimmed = value.trim()
    return trimmed.length > 0 ? trimmed : null
  }
  return null
}

function formatCompletenessLabel(completeness: string): string | undefined {
  switch (completeness) {
    case 'complete':
      return undefined
    case 'partial':
      return '部分采样（缺失窗口不填零）'
    case 'stale':
      return '采样延迟'
    case 'missing':
      return '采样缺失'
    default:
      return undefined
  }
}

/**
 * Type Guard narrowing for `OverviewResponse.traffic_summary.trend` (`{ [key: string]: unknown }[]`).
 * Never coerces `null` or missing fields to `0` so gaps remain disconnected in charts.
 */
export function isOverviewTrafficTrendRecord(
  item: unknown,
): item is Record<string, unknown> {
  return isRecord(item)
}

export function narrowOverviewTrafficTrend(
  rawTrend: readonly unknown[] | null | undefined,
): NarrowedTrafficTrendPoint[] {
  if (!Array.isArray(rawTrend)) return []
  const out: NarrowedTrafficTrendPoint[] = []

  rawTrend.forEach((raw, idx) => {
    if (!isOverviewTrafficTrendRecord(raw)) return
    const dateStr = toNonEmptyString(raw.date)
    const labelStr = toNonEmptyString(raw.label) ?? toNonEmptyString(raw.bucket)
    const displayLabel = labelStr ?? (dateStr ? dateStr.slice(5) : `T${idx + 1}`)
    const timestamp = dateStr ?? labelStr ?? undefined

    const bytesIn = toFiniteNullableNumber(raw.bytes_in)
    const bytesOut = toFiniteNullableNumber(raw.bytes_out)
    const totalBytes =
      toFiniteNullableNumber(raw.bytes) ??
      toFiniteNullableNumber(raw.total_bytes) ??
      toFiniteNullableNumber(raw.used_bytes)

    const completeness = toNonEmptyString(raw.completeness) ?? 'complete'
    const isLegacyTotalOnly =
      bytesIn === null && bytesOut === null && totalBytes !== null

    out.push({
      label: displayLabel,
      timestamp,
      bytesIn,
      bytesOut,
      totalBytes,
      completeness,
      qualityLabel: formatCompletenessLabel(completeness),
      isLegacyTotalOnly,
    })
  })

  return out
}

export function isOverviewAlertRecord(item: unknown): item is Record<string, unknown> {
  return isRecord(item)
}

export function narrowOverviewPendingAlerts(
  rawAlerts: readonly unknown[] | null | undefined,
): NarrowedOverviewAlert[] {
  if (!Array.isArray(rawAlerts)) return []
  const out: NarrowedOverviewAlert[] = []

  rawAlerts.forEach((raw, idx) => {
    if (!isOverviewAlertRecord(raw)) return
    const countdownId = toNonEmptyString(raw.countdown_id)
    const breakerLockId = toNonEmptyString(raw.breaker_lock_id)
    const instanceId = toNonEmptyString(raw.instance_id)
    const id =
      toNonEmptyString(raw.id) ??
      countdownId ??
      breakerLockId ??
      `alert-${idx}`
    const kind = toNonEmptyString(raw.kind) ?? 'system_alert'
    const severity = toNonEmptyString(raw.severity) ?? 'warning'
    const status = toNonEmptyString(raw.status) ?? ''
    const title = toNonEmptyString(raw.title) ?? kind
    const message =
      toNonEmptyString(raw.message) ??
      toNonEmptyString(raw.reason) ??
      '请及时核查对应实例或规则状态。'
    const route = toNonEmptyString(raw.route) ?? ''
    const scheduledDestroyAt = toNonEmptyString(raw.scheduled_destroy_at)

    out.push({
      id,
      countdownId,
      breakerLockId,
      instanceId,
      kind,
      severity,
      status,
      title,
      message,
      route,
      scheduledDestroyAt,
    })
  })

  return out
}

export function formatBinaryTraffic(bytes?: number | null): string {
  if (bytes === null || bytes === undefined || !Number.isFinite(bytes)) return '—'
  if (bytes === 0) return '0 B'
  const sign = bytes < 0 ? '-' : ''
  const abs = Math.abs(bytes)
  const units = ['B', 'KiB', 'MiB', 'GiB', 'TiB'] as const
  let idx = 0
  let val = abs
  while (val >= 1024 && idx < units.length - 1) {
    val /= 1024
    idx++
  }
  const unit = units[idx] ?? 'B'
  if (idx === 0) return `${sign}${Math.round(val)} ${unit}`
  const decimals = val >= 100 ? 0 : val >= 10 ? 1 : 2
  return `${sign}${Number(val.toFixed(decimals))} ${unit}`
}

export function formatMoneyCompact(money?: FixedPointMoney | null, fallback = '暂无账单'): string {
  if (!money) return fallback
  const scale = Number.isFinite(money.scale) ? money.scale : 6
  const num = money.amount_minor / 10 ** scale
  if (!Number.isFinite(num)) return fallback
  const abs = Math.abs(num)
  const formatted = formatFixedPointAbs(abs, scale)
  const sign = num < 0 ? '-' : ''
  const symbols: Record<string, string> = {
    USD: '$',
    EUR: '€',
    GBP: '£',
    JPY: '¥',
    CNY: '¥',
  }
  const sym = symbols[money.currency.toUpperCase()]
  if (sym) {
    return `${sign}${sym}${formatted}`
  }
  return `${sign}${money.currency} ${formatted}`
}

export const JOB_STATUS_LABELS: Record<ApiSchemas['JobStatus'], string> = {
  queued: '排队中',
  running: '执行中',
  waiting_cloud: '等待云端',
  waiting_verification: '等待复核',
  retrying: '退避重试',
  succeeded: '已成功',
  failed: '已失败',
  cancelled: '已取消',
  unknown_outcome: '结果未知',
}

export function getJobStatusLabel(status: string): string {
  return (JOB_STATUS_LABELS as Record<string, string>)[status] ?? status
}

export function getJobStatusBadgeClass(status: string): string {
  switch (status) {
    case 'succeeded':
      return 'cp-badge-success'
    case 'failed':
    case 'unknown_outcome':
      return 'cp-badge-danger'
    case 'queued':
    case 'running':
    case 'waiting_cloud':
    case 'waiting_verification':
    case 'retrying':
      return 'cp-badge-warning'
    default:
      return ''
  }
}

const ALERT_SEVERITY_LABELS: Record<string, string> = {
  info: '提示',
  warning: '警告',
  high: '高危',
  critical: '紧急',
}

const ALERT_STATUS_LABELS: Record<string, string> = {
  active: '生效中',
  pending: '待执行',
  scheduled: '已排期',
  triggered: '已触发',
  locked: '已熔断',
  reconciling: '待对账',
  unknown_outcome: '结果未知',
  cancelled: '已取消',
  resolved: '已解决',
}

const COST_PERIOD_LABELS: Record<string, string> = {
  current_month: '本月累计',
  last_month: '上月账期',
  last_30d: '近 30 天',
  last_7d: '近 7 天',
}

export function formatCostPeriodLabel(period?: string | null): string {
  const key = (period ?? '').trim()
  if (!key) return '本月累计'
  return COST_PERIOD_LABELS[key] ?? key
}

export function formatAlertStatusLabel(status?: string | null): string {
  const key = (status ?? '').trim()
  if (!key) return ''
  return ALERT_STATUS_LABELS[key] ?? key
}

export function formatAlertBadgeLabel(
  severity?: string | null,
  status?: string | null,
): string {
  const sevKey = (severity ?? '').trim()
  if (sevKey && ALERT_SEVERITY_LABELS[sevKey]) {
    return ALERT_SEVERITY_LABELS[sevKey]
  }
  const stKey = (status ?? '').trim()
  if (stKey && ALERT_STATUS_LABELS[stKey]) {
    return ALERT_STATUS_LABELS[stKey]
  }
  return sevKey || stKey || '待处理'
}

export function parseUtcDatetimeLocalInput(raw: string): number {
  const trimmed = raw.trim()
  if (!trimmed) return Number.NaN
  if (/(Z|[+-]\d{2}:\d{2})$/i.test(trimmed)) {
    return Date.parse(trimmed)
  }
  if (/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}$/.test(trimmed)) {
    return Date.parse(`${trimmed}:00Z`)
  }
  if (/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?$/.test(trimmed)) {
    return Date.parse(`${trimmed}Z`)
  }
  return Date.parse(trimmed)
}

function isEarlierIso(a: string, b: string): boolean {
  const ta = Date.parse(a)
  const tb = Date.parse(b)
  if (Number.isFinite(ta) && Number.isFinite(tb)) {
    return ta < tb
  }
  return a < b
}

export function isPostRestoreReconciliationPending(
  recon?: ApiSchemas['ReconciliationState'] | null,
): boolean {
  if (!recon?.last_restore_at) return false
  if (!recon.last_reconciled_at) return true
  return isEarlierIso(recon.last_reconciled_at, recon.last_restore_at)
}

export function canResumeReconciledMutations(
  recon?: ApiSchemas['ReconciliationState'] | null,
): boolean {
  if (!recon) return false
  if (!recon.mutations_paused) return false
  if (recon.reconciliation_running) return false
  if (isPostRestoreReconciliationPending(recon)) return false
  return true
}

export function getReconciliationResumeBlockReason(
  recon?: ApiSchemas['ReconciliationState'] | null,
): string {
  if (!recon || !recon.mutations_paused) return ''
  if (recon.reconciliation_running) {
    return '只读对账扫描正在运行中，请等待对账完成后再解除写冻结。'
  }
  if (isPostRestoreReconciliationPending(recon)) {
    return '最近一次备份恢复后尚未完成只读对账扫描，请先执行并等待只读对账完成。'
  }
  return ''
}
