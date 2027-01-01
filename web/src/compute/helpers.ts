import type { ApiSchemas } from '@/api/client'
import { announceStatus } from '@/shell/authStore'

export const COMMON_LIGHTSAIL_REGIONS: readonly { id: string; name: string }[] = [
  { id: 'ap-southeast-1', name: '亚太（新加坡）' },
  { id: 'ap-northeast-1', name: '亚太（东京）' },
  { id: 'ap-northeast-2', name: '亚太（首尔）' },
  { id: 'us-east-1', name: '美国东部（弗吉尼亚）' },
  { id: 'us-east-2', name: '美国东部（俄亥俄）' },
  { id: 'us-west-2', name: '美国西部（俄勒冈）' },
  { id: 'eu-west-1', name: '欧洲（爱尔兰）' },
  { id: 'eu-central-1', name: '欧洲（法兰克福）' },
]

export function formatMoney(money?: ApiSchemas['FixedPointMoney'] | null): string {
  if (!money) return '价格待确认'
  const scale = Number.isFinite(money.scale) ? money.scale : 6
  const factor = 10 ** scale
  const num = money.amount_minor / factor
  return `${money.currency} ${num.toFixed(2)}`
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

export function formatUtcDateTime(iso?: string | null): string {
  if (!iso) return '—'
  const ms = Date.parse(iso)
  if (!Number.isFinite(ms)) return iso
  const d = new Date(ms)
  const pad = (n: number) => String(n).padStart(2, '0')
  return `${d.getUTCFullYear()}-${pad(d.getUTCMonth() + 1)}-${pad(d.getUTCDate())} ${pad(d.getUTCHours())}:${pad(d.getUTCMinutes())}:${pad(d.getUTCSeconds())} UTC`
}

export function instanceStateMeta(state: ApiSchemas['InstanceSummary']['state']): {
  label: string
  badgeClass: string
} {
  switch (state) {
    case 'running':
      return { label: '运行中', badgeClass: 'cp-badge cp-badge-success' }
    case 'stopped':
      return { label: '已关机', badgeClass: 'cp-badge' }
    case 'pending':
    case 'stopping':
    case 'rebooting':
      return { label: state === 'pending' ? '创建/启动中' : state === 'stopping' ? '关机中' : '重启中', badgeClass: 'cp-badge cp-badge-primary' }
    case 'deleting':
    case 'deleted':
      return { label: state === 'deleting' ? '销毁中' : '已销毁', badgeClass: 'cp-badge cp-badge-danger' }
    case 'unmonitored':
      return { label: '已移除监控（云端可能仍运行）', badgeClass: 'cp-badge cp-badge-warning' }
    default:
      return { label: '状态未知', badgeClass: 'cp-badge cp-badge-warning' }
  }
}

export function lockTypeMeta(
  lockType: ApiSchemas['InstanceSummary']['active_lock_types'][number],
): { label: string; badgeClass: string } {
  switch (lockType) {
    case 'breaker':
      return { label: '流量熔断锁', badgeClass: 'cp-badge cp-badge-danger' }
    case 'maintenance':
      return { label: '维护锁', badgeClass: 'cp-badge cp-badge-warning' }
    case 'manual_stop':
      return { label: '人工停机锁', badgeClass: 'cp-badge cp-badge-warning' }
    case 'protection':
      return { label: '销毁保护锁', badgeClass: 'cp-badge cp-badge-primary' }
    case 'deletion_countdown':
      return { label: '待销毁倒计时', badgeClass: 'cp-badge cp-badge-danger' }
  }
}

export function jobStatusMeta(status: ApiSchemas['JobStatus']): {
  label: string
  badgeClass: string
  terminal: boolean
} {
  switch (status) {
    case 'queued':
      return { label: '排队中', badgeClass: 'cp-badge', terminal: false }
    case 'running':
      return { label: '执行中', badgeClass: 'cp-badge cp-badge-primary', terminal: false }
    case 'waiting_cloud':
      return { label: '等待云端确认', badgeClass: 'cp-badge cp-badge-primary', terminal: false }
    case 'waiting_verification':
      return { label: '等待结果核验', badgeClass: 'cp-badge cp-badge-primary', terminal: false }
    case 'retrying':
      return { label: '待重试', badgeClass: 'cp-badge cp-badge-warning', terminal: false }
    case 'unknown_outcome':
      return { label: '结果未知（核验中）', badgeClass: 'cp-badge cp-badge-warning', terminal: true }
    case 'succeeded':
      return { label: '已完成', badgeClass: 'cp-badge cp-badge-success', terminal: true }
    case 'failed':
      return { label: '失败', badgeClass: 'cp-badge cp-badge-danger', terminal: true }
    case 'cancelled':
      return { label: '已取消', badgeClass: 'cp-badge', terminal: true }
    default:
      return { label: String(status), badgeClass: 'cp-badge', terminal: false }
  }
}

export function snapshotStateMeta(state: ApiSchemas['SnapshotItem']['state']): {
  label: string
  badgeClass: string
} {
  switch (state) {
    case 'available':
      return { label: '可用', badgeClass: 'cp-badge cp-badge-success' }
    case 'pending':
      return { label: '创建中', badgeClass: 'cp-badge cp-badge-primary' }
    case 'deleting':
    case 'deleted':
      return { label: state === 'deleting' ? '删除中' : '已删除', badgeClass: 'cp-badge cp-badge-warning' }
    case 'error':
      return { label: '异常', badgeClass: 'cp-badge cp-badge-danger' }
  }
}

export function countdownStatusMeta(status: ApiSchemas['DestructionCountdown']['status']): {
  label: string
  badgeClass: string
  active: boolean
} {
  switch (status) {
    case 'pending_pre_notice':
    case 'countdown_waiting':
      return { label: '倒计时等待销毁', badgeClass: 'cp-badge cp-badge-danger', active: true }
    case 'pre_commit_verifying':
    case 'snapshotting_prereq':
    case 'committing':
    case 'deleting_cloud':
    case 'cleaning_up_dependents':
      return { label: '正在执行销毁流程', badgeClass: 'cp-badge cp-badge-danger', active: true }
    case 'cancelled':
      return { label: '已取消', badgeClass: 'cp-badge', active: false }
    case 'completed':
      return { label: '已完成销毁', badgeClass: 'cp-badge cp-badge-danger', active: false }
    default:
      return { label: status, badgeClass: 'cp-badge cp-badge-warning', active: false }
  }
}

export function parseTagsInput(raw: string): Record<string, string> {
  const out: Record<string, string> = {}
  for (const line of raw.split(/[\n,;]+/)) {
    const trimmed = line.trim()
    if (!trimmed) continue
    const eq = trimmed.indexOf('=')
    if (eq > 0) {
      const k = trimmed.slice(0, eq).trim()
      const v = trimmed.slice(eq + 1).trim()
      if (k) out[k] = v
    }
  }
  return out
}

export function formatTagsInput(tags?: Record<string, string> | null): string {
  if (!tags) return ''
  return Object.entries(tags)
    .map(([k, v]) => `${k}=${v}`)
    .join(', ')
}

export function isValidCidrList(cidrs: string[], isIpv6 = false): boolean {
  if (cidrs.length === 0) return false
  for (const item of cidrs) {
    const trimmed = item.trim()
    if (!trimmed) return false
    if (isIpv6) {
      if (!trimmed.includes(':') || !trimmed.includes('/')) return false
    } else {
      if (!/^\d{1,3}(\.\d{1,3}){3}\/\d{1,2}$/.test(trimmed)) return false
    }
  }
  return true
}

export async function copyToClipboard(text: string, label = '内容'): Promise<boolean> {
  if (typeof navigator !== 'undefined' && navigator.clipboard?.writeText) {
    try {
      await navigator.clipboard.writeText(text)
      announceStatus(`已复制${label}到剪贴板`, 'polite')
      return true
    } catch {
      return false
    }
  }
  return false
}

export function downloadTextFile(filename: string, content: string, mimeType = 'text/plain;charset=utf-8'): void {
  if (typeof document === 'undefined' || typeof URL === 'undefined') return
  const blob = new Blob([content], { type: mimeType })
  const url = URL.createObjectURL(blob)
  const link = document.createElement('a')
  link.href = url
  link.download = filename
  document.body.appendChild(link)
  link.click()
  document.body.removeChild(link)
  URL.revokeObjectURL(url)
}

export function toDatetimeLocalValue(iso?: string | null): string {
  if (!iso) return ''
  const ms = Date.parse(iso)
  if (!Number.isFinite(ms)) return ''
  const d = new Date(ms)
  const pad = (n: number) => String(n).padStart(2, '0')
  return `${d.getUTCFullYear()}-${pad(d.getUTCMonth() + 1)}-${pad(d.getUTCDate())}T${pad(d.getUTCHours())}:${pad(d.getUTCMinutes())}`
}

export function fromDatetimeLocalValue(val: string): string | null {
  const trimmed = val.trim()
  if (!trimmed) return null
  const ms = Date.parse(trimmed.endsWith('Z') ? trimmed : `${trimmed}:00Z`)
  if (!Number.isFinite(ms)) return null
  return new Date(ms).toISOString()
}
