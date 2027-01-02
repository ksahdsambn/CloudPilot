import type { ApiSchemas } from '@/api/client'
import type { CpIconName } from '@/components/CpIcon.vue'

export type JobStatus = ApiSchemas['JobStatus']
export type ScheduleKind = ApiSchemas['ScheduleKind']
export type ScheduleActionKind = ApiSchemas['ScheduleActionKind']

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

export const ALL_JOB_STATUSES: readonly JobStatus[] = [
  'queued',
  'running',
  'waiting_cloud',
  'waiting_verification',
  'retrying',
  'succeeded',
  'failed',
  'cancelled',
  'unknown_outcome',
]

export const PRIMARY_JOB_STATUSES: readonly JobStatus[] = [
  'running',
  'waiting_cloud',
  'waiting_verification',
  'failed',
]

export const SECONDARY_JOB_STATUSES: readonly JobStatus[] = [
  'queued',
  'retrying',
  'succeeded',
  'cancelled',
  'unknown_outcome',
]

export const TERMINAL_JOB_STATUSES: ReadonlySet<JobStatus> = new Set([
  'succeeded',
  'failed',
  'cancelled',
])

export const UNKNOWN_OUTCOME_NOTICE = '云端结果尚未确认，请先核验'

export const JOB_STATUS_META: Record<
  JobStatus,
  {
    label: string
    icon: string
    cpIcon: CpIconName
    badgeClass: string
    dotClass: string
    terminal: boolean
  }
> = {
  queued: {
    label: '排队中',
    icon: '⏳',
    cpIcon: 'clock',
    badgeClass: 'cp-badge',
    dotClass: 'cp-status-dot--neutral',
    terminal: false,
  },
  running: {
    label: '执行中',
    icon: '▶',
    cpIcon: 'play',
    badgeClass: 'cp-badge cp-badge-primary',
    dotClass: 'cp-status-dot--success',
    terminal: false,
  },
  waiting_cloud: {
    label: '等待云端',
    icon: '☁',
    cpIcon: 'accounts',
    badgeClass: 'cp-badge cp-badge-primary',
    dotClass: 'cp-status-dot--success',
    terminal: false,
  },
  waiting_verification: {
    label: '等待复核',
    icon: '⚑',
    cpIcon: 'eye',
    badgeClass: 'cp-badge cp-badge-warning',
    dotClass: 'cp-status-dot--warning',
    terminal: false,
  },
  retrying: {
    label: '退避重试',
    icon: '↻',
    cpIcon: 'refresh',
    badgeClass: 'cp-badge cp-badge-warning',
    dotClass: 'cp-status-dot--warning',
    terminal: false,
  },
  succeeded: {
    label: '已成功',
    icon: '✓',
    cpIcon: 'check',
    badgeClass: 'cp-badge cp-badge-success',
    dotClass: 'cp-status-dot--success',
    terminal: true,
  },
  failed: {
    label: '已失败',
    icon: '✕',
    cpIcon: 'warning',
    badgeClass: 'cp-badge cp-badge-danger',
    dotClass: 'cp-status-dot--danger',
    terminal: true,
  },
  cancelled: {
    label: '已取消',
    icon: '—',
    cpIcon: 'close',
    badgeClass: 'cp-badge',
    dotClass: 'cp-status-dot--neutral',
    terminal: true,
  },
  unknown_outcome: {
    label: '结果未知',
    icon: '?',
    cpIcon: 'info',
    badgeClass: 'cp-badge cp-badge-danger',
    dotClass: 'cp-status-dot--danger',
    terminal: false,
  },
}

export function isTerminalJobStatus(status: JobStatus | undefined | null): boolean {
  return Boolean(status && TERMINAL_JOB_STATUSES.has(status))
}

/**
 * Prevents late or duplicate SSE events from regressing a terminal job status
 * back to a non-terminal status or a different terminal state, and ignores
 * stale updates older than the currently known updatedAt timestamp.
 */
export function shouldAcceptJobStatusUpdate(opts: {
  currentStatus?: JobStatus | null
  incomingStatus?: JobStatus | null
  currentUpdatedAt?: string | null
  incomingUpdatedAt?: string | null
}): boolean {
  const { currentStatus, incomingStatus, currentUpdatedAt, incomingUpdatedAt } = opts
  if (!incomingStatus) return false
  if (currentStatus && isTerminalJobStatus(currentStatus)) {
    // Once terminal (succeeded/failed/cancelled), never regress to non-terminal or mutate terminal state
    return false
  }
  if (currentUpdatedAt && incomingUpdatedAt) {
    const curMs = Date.parse(currentUpdatedAt)
    const incMs = Date.parse(incomingUpdatedAt)
    if (Number.isFinite(curMs) && Number.isFinite(incMs) && incMs < curMs) {
      return false
    }
  }
  return true
}

export function mergeJobSseUpdate<T extends { status: JobStatus; updated_at: string; finished_at?: string | null }>(
  current: T,
  incoming: {
    status?: JobStatus
    updated_at?: string
    finished_at?: string | null
    error_code?: string | null
    error_message?: string | null
  },
): T {
  if (
    !shouldAcceptJobStatusUpdate({
      currentStatus: current.status,
      incomingStatus: incoming.status,
      currentUpdatedAt: current.updated_at,
      incomingUpdatedAt: incoming.updated_at,
    })
  ) {
    return current
  }
  const nextStatus = incoming.status ?? current.status
  return {
    ...current,
    status: nextStatus,
    updated_at: incoming.updated_at ?? current.updated_at,
    finished_at: incoming.finished_at !== undefined ? incoming.finished_at : current.finished_at,
    ...('error_code' in current && incoming.error_code !== undefined
      ? { error_code: incoming.error_code }
      : {}),
    ...('error_message' in current && incoming.error_message !== undefined
      ? { error_message: incoming.error_message }
      : {}),
  }
}

export const PRIORITY_LANE_OPTIONS: readonly { value: string; label: string }[] = [
  { value: 'all', label: '全部优先级通道' },
  { value: '0', label: '通道 0 · 保护与熔断关键动作' },
  { value: '1', label: '通道 1 · 交互操作' },
  { value: '2', label: '通道 2 · 定时排程' },
  { value: '3', label: '通道 3 · 后台采集' },
]

export const SCHEDULE_KIND_LABELS: Record<ScheduleKind, string> = {
  one_shot: '一次性',
  daily: '每日',
  weekly: '每周',
  cron: '五字段 Cron',
  after_create: '创建后运行时长',
  after_runtime: '累计运行时长',
  expires_at: '指定日期到期',
}

export const SCHEDULE_ACTION_LABELS: Record<ScheduleActionKind, string> = {
  start: '开机 (start)',
  stop: '关机 (stop)',
  reboot: '重启 (reboot)',
  rotate_ip: '轮换 IP (rotate_ip)',
  snapshot: '创建快照 (snapshot)',
  notify: '发送提醒 (notify)',
  expire_stop: '到期关机 (expire_stop)',
  expire_destroy: '到期销毁 (expire_destroy)',
}

export const IP_ROTATION_MODE_LABELS: Record<
  ApiSchemas['IpRotationPolicy']['interval_mode'],
  string
> = {
  every_n_hours: '每隔 N 小时',
  daily: '每日定时',
  weekly: '每周定时',
  cron: '五字段 Cron',
}

export const LOCK_TYPE_LABELS: Record<ApiSchemas['MaintenanceLock']['lock_type'], string> = {
  manual_stop: '人工停机锁',
  maintenance: '维护锁',
}

export const LOCK_PRIORITY_TIERS: readonly {
  tier: number
  title: string
  detail: string
}[] = [
  {
    tier: 1,
    title: '第 1 级（最高）：资源终态与账号/实例禁用',
    detail: '已销毁（deleted / tombstoned）或已禁用的账号/实例阻断一切后续动作。',
  },
  {
    tier: 2,
    title: '第 2 级：销毁保护锁与流量熔断/预算锁',
    detail: 'protection_locked 阻止自动/手动销毁；traffic_breaker 锁阻止自动开机与换 IP。',
  },
  {
    tier: 3,
    title: '第 3 级：人工停机锁与维护锁',
    detail: '由本页设定，阻断定时开机与自动换 IP，直至显式解除或到达 expires_at。',
  },
  {
    tier: 4,
    title: '第 4 级：定时启停与到期策略',
    detail: '按 IANA 时区与 10 分钟错过合并窗口执行（销毁错过窗口转待复核）。',
  },
  {
    tier: 5,
    title: '第 5 级（最低）：自动换 IP 策略',
    detail: '仅在运行中、动态公网 IPv4 且无各级锁阻断时按冷却与日上限依次执行。',
  },
]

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

function validateCronToken(token: string, min: number, max: number): boolean {
  if (!token) return false
  const parts = token.split(',')
  for (const part of parts) {
    const [rangePart, stepPart, ...rest] = part.split('/')
    if (rest.length > 0 || !rangePart) return false
    if (stepPart !== undefined) {
      if (!/^\d+$/.test(stepPart)) return false
      const step = Number(stepPart)
      if (!Number.isInteger(step) || step <= 0) return false
    }
    if (rangePart === '*') {
      continue
    }
    const dashParts = rangePart.split('-')
    if (dashParts.length === 1) {
      if (!/^\d+$/.test(dashParts[0]!)) return false
      const val = Number(dashParts[0])
      if (val < min || val > max) return false
    } else if (dashParts.length === 2) {
      if (!/^\d+$/.test(dashParts[0]!) || !/^\d+$/.test(dashParts[1]!)) return false
      const start = Number(dashParts[0])
      const end = Number(dashParts[1])
      if (start < min || end > max || start > end) return false
    } else {
      return false
    }
  }
  return true
}

export function validateFiveFieldCron(expr: string): { valid: boolean; error?: string } {
  const trimmed = expr.trim()
  if (!trimmed) {
    return { valid: false, error: 'Cron 表达式不能为空' }
  }
  const fields = trimmed.split(/\s+/)
  if (fields.length !== 5) {
    return { valid: false, error: '必须为标准五字段 Cron（分 时 日 月 周），例如 0 3 * * *' }
  }
  const bounds: readonly [number, number, string][] = [
    [0, 59, '分钟 (0-59)'],
    [0, 23, '小时 (0-23)'],
    [1, 31, '日期 (1-31)'],
    [1, 12, '月份 (1-12)'],
    [0, 7, '星期 (0-7)'],
  ]
  for (let i = 0; i < 5; i++) {
    const [min, max, label] = bounds[i]!
    if (!validateCronToken(fields[i]!, min, max)) {
      return { valid: false, error: `第 ${i + 1} 字段 ${label} 格式无效：${fields[i]}` }
    }
  }
  return { valid: true }
}

export function canCancelJobStatus(status: JobStatus): boolean {
  return status === 'queued' || status === 'retrying' || status === 'waiting_verification'
}

export function canRetryJobStatus(status: JobStatus): boolean {
  return status === 'failed'
}

export function canResolveUnknownJobStatus(status: JobStatus): boolean {
  return status === 'unknown_outcome' || status === 'waiting_verification'
}

export function extractPriorityLane(job: ApiSchemas['JobDetail'] | ApiSchemas['JobSummary']): string | null {
  if ('input_refs' in job && job.input_refs && typeof job.input_refs === 'object') {
    const lane = (job.input_refs as Record<string, unknown>).priority_lane
    if (lane !== undefined && lane !== null) {
      return String(lane)
    }
  }
  return null
}

export interface IpRotationPreflightResult {
  eligible: boolean
  reasons: string[]
}

export function checkInstanceIpRotationPreflight(
  inst: ApiSchemas['InstanceSummary'],
): IpRotationPreflightResult {
  const reasons: string[] = []
  if (inst.is_static_ip) {
    reasons.push('当前实例已绑定静态 IPv4，不支持动态公网 IPv4 轮换')
  }
  if (inst.ip_address_type === 'ipv6') {
    reasons.push('当前实例为仅 IPv6（ipv6-only），不支持动态公网 IPv4 轮换')
  }
  if (inst.active_lock_types.includes('breaker')) {
    reasons.push('当前实例处于流量熔断锁，禁止自动换 IP 或开机')
  }
  if (inst.active_lock_types.includes('manual_stop')) {
    reasons.push('当前实例存在人工停机锁，已拦截自动换 IP')
  }
  if (inst.active_lock_types.includes('maintenance')) {
    reasons.push('当前实例存在维护锁，已拦截自动换 IP')
  }
  if (!inst.monitored) {
    reasons.push('当前实例已移除监控，不参与自动化轮换')
  }
  if (inst.state !== 'running') {
    reasons.push(`当前实例状态为 ${inst.state}，仅运行中（running）实例可执行换 IP`)
  }
  return {
    eligible: reasons.length === 0,
    reasons,
  }
}

export function formatUtcDateTime(iso: string | null | undefined): string {
  if (!iso) return '—'
  const d = new Date(iso)
  if (Number.isNaN(d.getTime())) return iso
  return d.toISOString().replace('T', ' ').slice(0, 19) + ' UTC'
}

export function formatInTimezone(iso: string | null | undefined, timeZone: string): string {
  if (!iso) return '—'
  const d = new Date(iso)
  if (Number.isNaN(d.getTime())) return iso
  const tz = isValidIanaTimezone(timeZone) ? timeZone : 'UTC'
  return (
    new Intl.DateTimeFormat('zh-CN', {
      timeZone: tz,
      year: 'numeric',
      month: '2-digit',
      day: '2-digit',
      hour: '2-digit',
      minute: '2-digit',
      second: '2-digit',
      hour12: false,
    }).format(d) + ` (${tz})`
  )
}

export function toDatetimeLocalValue(iso: string | null | undefined): string {
  if (!iso) return ''
  const d = new Date(iso)
  if (Number.isNaN(d.getTime())) return ''
  const pad = (n: number) => String(n).padStart(2, '0')
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}T${pad(d.getHours())}:${pad(d.getMinutes())}`
}

export function fromDatetimeLocalValue(localStr: string): string | null {
  const trimmed = localStr.trim()
  if (!trimmed) return null
  const d = new Date(trimmed)
  if (Number.isNaN(d.getTime())) return null
  return d.toISOString()
}

function canonicalizeJson(value: unknown): string {
  if (value === null || typeof value !== 'object') {
    return JSON.stringify(value)
  }
  if (Array.isArray(value)) {
    return '[' + value.map((item) => canonicalizeJson(item)).join(',') + ']'
  }
  const entries = Object.entries(value as Record<string, unknown>)
    .filter(([, v]) => v !== undefined)
    .sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))
  return (
    '{' +
    entries.map(([k, v]) => JSON.stringify(k) + ':' + canonicalizeJson(v)).join(',') +
    '}'
  )
}

function fallbackSha256Hex(input: string): string {
  let h1 = 0x811c9dc5
  let h2 = 0x9e3779b9
  let h3 = 0x85ebca6b
  let h4 = 0xc2b2ae35
  for (let i = 0; i < input.length; i++) {
    const c = input.charCodeAt(i)
    h1 = Math.imul(h1 ^ c, 0x01000193) >>> 0
    h2 = Math.imul(h2 ^ (c + i), 0x01000193) >>> 0
    h3 = Math.imul(h3 ^ (c * 31), 0x01000193) >>> 0
    h4 = Math.imul(h4 ^ (c ^ 0x5a), 0x01000193) >>> 0
  }
  const chunk = [h1, h2, h3, h4, h1 ^ h3, h2 ^ h4, h1 ^ h2, h3 ^ h4]
    .map((n) => n.toString(16).padStart(8, '0'))
    .join('')
  return chunk.slice(0, 64)
}

export async function canonicalParamsDigest(params: unknown): Promise<string> {
  const canonical = canonicalizeJson(params)
  if (typeof globalThis.crypto !== 'undefined' && globalThis.crypto.subtle) {
    const data = new TextEncoder().encode(canonical)
    const digest = await globalThis.crypto.subtle.digest('SHA-256', data)
    const hex = Array.from(new Uint8Array(digest))
      .map((b) => b.toString(16).padStart(2, '0'))
      .join('')
    return `sha256:${hex}`
  }
  return `sha256:${fallbackSha256Hex(canonical)}`
}
